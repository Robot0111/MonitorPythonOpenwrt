import gzip
import ipaddress
import os
from pathlib import Path
import tempfile
import time
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from client_traffic import ClientTraffic, CloudflareSockets, Lan, Seen, dhcpv6_identities
from dns_evidence import DnsEvidence, dns_answers
from xray_capture import XrayCapture


class XrayArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        (self.root / "capture/xray").mkdir(parents=True)
        self.capture = XrayCapture(self.root, {"min_free_bytes": 0}, lambda *args: None, None)
        self.enterContext(patch.object(self.capture, "in_use", return_value=False))

    def archive(self, name, age, suffix=""):
        stamp = int(time.time()) - age * 86400
        path = self.capture.directory / f"{name}.r86s-{stamp}-100{suffix}"
        path.write_bytes(b"original log entry\n")
        os.utime(path, (stamp, stamp))
        return path

    def test_compresses_legacy_archive_and_preserves_age(self):
        path = self.archive("access.log", 30)
        age = path.stat().st_mtime
        active = self.capture.directory / "access.log"
        active.write_bytes(b"active\n")
        self.capture.maintain()
        compressed = path.with_name(path.name + ".gz")
        self.assertEqual(gzip.decompress(compressed.read_bytes()), b"original log entry\n")
        self.assertEqual(compressed.stat().st_mtime, age)
        self.assertFalse(path.exists())
        self.assertEqual(active.read_bytes(), b"active\n")

    def test_expires_both_archive_formats_after_60_days(self):
        expired = self.archive("error.log", 61)
        expired_gzip = self.archive("access.log", 61, ".gz")
        recent = self.archive("error.log", 59, ".gz")
        self.capture.maintain()
        self.assertFalse(expired.exists())
        self.assertFalse(expired_gzip.exists())
        self.assertTrue(recent.exists())

    def test_defers_compression_if_space_or_writer_is_busy(self):
        path = self.archive("error.log", 20)
        with patch.object(self.capture, "can_stage", return_value=False):
            self.capture.maintain()
        self.assertTrue(path.exists())
        with patch.object(self.capture, "in_use", return_value=True):
            self.capture.maintain()
        self.assertTrue(path.exists())

    def test_publish_failure_retains_readable_original(self):
        path = self.archive("error.log", 20)
        with patch.object(self.capture, "sync_directory", side_effect=OSError("write failed")):
            self.capture.maintain()
        self.assertEqual(path.read_bytes(), b"original log entry\n")
        self.capture.maintain()
        compressed = path.with_name(path.name + ".gz")
        self.assertEqual(gzip.decompress(compressed.read_bytes()), b"original log entry\n")
        self.assertFalse(path.exists())


class ServiceAttributionTests(unittest.TestCase):
    def test_dhcpv6_requires_exact_active_lease_and_corroborated_mac(self):
        mac = "00:00:5e:00:53:3c"
        lease = {"duid": "0003000100005e00533c", "hostname": "gateway.lan", "valid": 100,
                 "ipv6-addr": [{"address": "2001:db8::c1b/128", "valid-lifetime": 100},
                               {"address": "2001:db8::c1c/128", "valid-lifetime": 0}],
                 "ipv6-prefix": [{"address": "2001:db8:0:1::/64", "valid-lifetime": 100}]}
        payload = {"device": {"br-lan": {"leases": [lease]}}}
        macs, names, delegated = dhcpv6_identities(payload, {"br-lan"}, {}, {})
        self.assertEqual(macs, {})
        self.assertEqual(names, {"2001:db8::c1b": "gateway.lan"})
        self.assertEqual(delegated, [ipaddress.IPv6Network("2001:db8:0:1::/64")])
        verified = {"br-lan": {mac}}
        macs, _, _ = dhcpv6_identities(payload, {"br-lan"}, {}, verified)
        self.assertEqual(macs, {"2001:db8::c1b": mac})
        conflicting = {("br-lan", "2001:db8::c1b"): "00:11:22:33:44:55"}
        macs, names, _ = dhcpv6_identities(payload, {"br-lan"}, conflicting, verified)
        self.assertEqual((macs, names), ({}, {}))
    def test_scope_counts_only_internet_for_lan_and_wireguard_clients(self):
        lan = Lan.__new__(Lan)
        lan.local = {"192.168.2.1", "172.28.0.1"}
        lan.networks = tuple(map(ipaddress.ip_network, ("192.168.2.0/24", "172.28.0.0/16", "2600:1::/64")))
        lan.excluded = ()
        self.assertIsNone(lan.scope(SimpleNamespace(source="172.28.0.2", target="192.168.2.20")))
        self.assertIsNone(lan.scope(SimpleNamespace(source="192.168.2.3", target="2600:1::20")))
        self.assertIsNone(lan.scope(SimpleNamespace(source="192.168.2.3", target="10.3.1.4")))
        self.assertEqual(lan.scope(SimpleNamespace(source="172.28.0.2", target="8.8.8.8")), "internet")

    def test_cloudflare_uses_only_router_owned_edge_connections(self):
        sockets = CloudflareSockets()
        sockets.ports.add((17, 40420))
        lan = Lan.__new__(Lan)
        lan.router_addresses = {"192.168.2.1"}
        lan.networks = [ipaddress.ip_network("192.168.2.0/24")]
        row = {"source_port": 40420, "target_port": 7844, "protocol": 17, "target": "198.41.192.7"}
        self.assertTrue(sockets.matches(SimpleNamespace(source="192.168.2.1", **row), lan))
        self.assertFalse(sockets.matches(SimpleNamespace(source="192.168.2.2", **row), lan))
        self.assertFalse(sockets.matches(SimpleNamespace(source="192.168.2.1", **(row | {"target_port": 443})), lan))

    def test_dns_evidence_is_scoped_and_rejects_shared_ip(self):
        def answer(domain):
            name = b"".join(bytes((len(label),)) + label for label in domain.split(b".")) + b"\x00"
            return (struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + name
                    + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                    + ipaddress.ip_address("203.0.113.20").packed)

        def frame(domain):
            answer_data = answer(domain)
            udp = struct.pack("!4H", 53, 50001, len(answer_data) + 8, 0) + answer_data
            header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 1, 0, 64, 17, 0,
                                 ipaddress.ip_address("192.168.2.1").packed, ipaddress.ip_address("192.168.2.2").packed)
            return b"\x08\x00" + bytes(18) + header + udp

        self.assertEqual(list(dns_answers(answer(b"example.com"))), [("203.0.113.20", "example.com", 60)])
        lan = SimpleNamespace(local={"192.168.2.1"}, networks=[ipaddress.ip_network("192.168.2.0/24")])
        evidence = DnsEvidence(False)
        evidence.layout = 276
        evidence.record(frame(b"example.com"), lan, 100, 100)
        self.assertEqual(evidence.lookup("192.168.2.2", "203.0.113.20", 100), "example.com")
        self.assertIsNone(evidence.lookup("192.168.2.3", "203.0.113.20", 100))
        evidence.record(frame(b"another.example"), lan, 105, 105)
        self.assertIsNone(evidence.lookup("192.168.2.2", "203.0.113.20", 105))
        self.assertIsNone(evidence.lookup("192.168.2.2", "203.0.113.20", 166))

    def test_flows_with_shared_destinations_keep_separate_service_counts(self):
        collector = ClientTraffic.__new__(ClientTraffic)
        collector.cloudflare = CloudflareSockets()
        collector.prev = {
            "one": Seen(0, 0, 0, "00:11:22:33:44:55", "one.test", "proxy", "xray"),
            "two": Seen(0, 0, 0, "00:11:22:33:44:55", "two.test", "proxy", "xray"),
        }
        collector.pending = {}
        collector.lan = type("Lan", (), {"scope": lambda _, row: "internet",
                                        "client_name": lambda _, address, mac: "client.lan"})()
        collector.regions = type("Regions", (), {"lookup": lambda _, target: "foreign"})()
        base = {"source": "192.168.2.2", "target": "203.0.113.10", "target_port": 443,
                "protocol": 6, "offloaded": False, "rx": 1}
        collector.advance(SimpleNamespace(key="one", tx=10, **base), 1, True)
        collector.advance(SimpleNamespace(key="two", tx=20, **base), 1, True)
        rows = collector.pending.values()
        self.assertEqual({row["target_name"]: row["tx_bytes"] for row in rows}, {"one.test": 10, "two.test": 20})
        self.assertTrue(all(row["client_hostname"] == "client.lan" for row in rows))
