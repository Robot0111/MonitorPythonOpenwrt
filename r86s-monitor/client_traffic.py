"""Read-only OpenWrt connection accounting for the locally monitored LAN segments."""
import bisect
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import datetime as dt
import errno
import functools
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

from dns_evidence import DnsEvidence

NL_HEADER = struct.Struct("=IHHII")
ATTR_HEADER = struct.Struct("=HH")
NF_CONNTRACK = 1 << 8
NETLINK_NETFILTER = 12
CT_NEW, CT_GET, CT_DELETE = 0, 1, 2

MAX_PENDING = 3072
MAX_CONNECTIONS = 32768
MAX_ROUTE_AGE = 300
LAN_DEVICES = ("br-lan", "macvlan", "wg0")
ACCESS = re.compile(r"^(?P<at>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\s+.*?\bfrom (?P<src>\S+) accepted (?P<dest>\S+)")
TAGS = re.compile(r"(?:^|[\s\[])[^\s\[\]>]+\s*(?:->|>>|>)\s*(?P<tag>direct|proxy)(?:\]|\s|$)")
STANDALONE_TAG = re.compile(r"\[\s*(?P<tag>direct|proxy)\s*\]\s*$")
MAC = re.compile(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def attributes(raw):
    result = {}
    offset = 0
    while offset + ATTR_HEADER.size <= len(raw):
        length, kind = ATTR_HEADER.unpack_from(raw, offset)
        if length < ATTR_HEADER.size or offset + length > len(raw):
            raise ValueError("invalid conntrack attribute length")
        result[kind & 0x3fff] = raw[offset + ATTR_HEADER.size:offset + length]
        offset += (length + 3) & ~3
    return result


def messages(packet):
    offset = 0
    while offset + NL_HEADER.size <= len(packet):
        length, kind, flags, sequence, _ = NL_HEADER.unpack_from(packet, offset)
        if length < NL_HEADER.size or offset + length > len(packet):
            raise ValueError("invalid netlink message length")
        yield kind, flags, sequence, packet[offset + NL_HEADER.size:offset + length]
        offset += (length + 3) & ~3


def unsigned(raw):
    return int.from_bytes(raw, "big") if raw else None


@dataclass(frozen=True)
class Connection:
    key: tuple
    source: str
    target: str
    source_port: int | None
    target_port: int | None
    protocol: int
    tx: int | None
    rx: int | None
    offloaded: bool


def connection(raw):
    ct = attributes(raw[4:])
    original = attributes(ct.get(1, b""))
    addresses = attributes(original.get(1, b""))
    protocol = attributes(original.get(2, b""))
    source = addresses.get(1) or addresses.get(3)
    target = addresses.get(2) or addresses.get(4)
    proto = unsigned(protocol.get(1))
    if source is None or target is None or proto not in (6, 17):
        return None
    source = str(ip.ip_address(source))
    target = str(ip.ip_address(target))
    sport, dport = unsigned(protocol.get(2)), unsigned(protocol.get(3))
    tx = unsigned(attributes(ct.get(9, b"")).get(2))
    rx = unsigned(attributes(ct.get(10, b"")).get(2))
    identity = (ct.get(12), ct.get(18), source, target, sport, dport, proto)
    status = unsigned(ct.get(3)) or 0
    return Connection(identity, source, target, sport, dport, proto, tx, rx,
                      bool(status & ((1 << 14) | (1 << 15))))


def dump_connections():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as stream:
        stream.bind((0, 0))
        stream.settimeout(1.5)
        stream.sendto(NL_HEADER.pack(20, NF_CONNTRACK | CT_GET, 0x301, 1, 0) + b"\0" * 4, (0, 0))
        end = time.monotonic() + 3
        while time.monotonic() < end:
            packet, _, flags, _ = stream.recvmsg(262144)
            if flags & socket.MSG_TRUNC:
                raise OSError("truncated conntrack dump")
            for kind, flags, sequence, raw in messages(packet):
                if sequence != 1:
                    continue
                if flags & 0x10:
                    raise OSError("interrupted conntrack dump")
                if kind == 3:
                    if len(raw) >= 4 and struct.unpack_from("=i", raw)[0] != 0:
                        raise OSError("failed conntrack dump")
                    return
                if kind == 2:
                    error = struct.unpack_from("=i", raw)[0]
                    if error:
                        raise OSError(-error, os.strerror(-error))
                    continue
                if kind == NF_CONNTRACK | CT_NEW:
                    row = connection(raw)
                    if row is not None:
                        yield row
        raise TimeoutError("conntrack snapshot timed out")


def read_varint(raw, start):
    value = 0
    for shift in range(0, 64, 7):
        if start >= len(raw):
            break
        byte = raw[start]
        start += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, start
    raise ValueError("invalid GeoIP varint")


def proto_fields(raw):
    pos = 0
    while pos < len(raw):
        tag, pos = read_varint(raw, pos)
        wire = tag & 7
        if wire == 0:
            value, pos = read_varint(raw, pos)
        elif wire in (1, 2, 5):
            length = 8 if wire == 1 else 4
            if wire == 2:
                length, pos = read_varint(raw, pos)
            stop = pos + length
            if stop > len(raw):
                raise ValueError("truncated GeoIP entry")
            value, pos = raw[pos:stop], stop
        else:
            raise ValueError("unexpected GeoIP wire type")
        yield tag >> 3, value


def export_service_domains(source, destination):
    """Publish only unambiguous exact/suffix rules from selected GeoSite service lists."""
    labels = {
        "youtube": "YouTube", "google": "Google", "taobao": "淘宝", "tmall": "淘宝",
        "jd": "京东", "bilibili": "哔哩哔哩", "douyin": "抖音", "wechat": "微信",
        "xiaohongshu": "小红书", "baidu": "百度", "openai": "ChatGPT", "apple": "Apple",
        "microsoft": "Microsoft", "github": "GitHub", "netflix": "Netflix", "steam": "Steam",
        "telegram": "Telegram", "tiktok": "TikTok", "twitter": "X", "discord": "Discord",
        "instagram": "Instagram", "facebook": "Facebook",
    }
    source = Path(source)
    version = source.stat()
    if destination.exists() and destination.stat().st_mtime_ns >= version.st_mtime_ns:
        return
    with source.open("rb") as handle:
        raw = handle.read((64 << 20) + 1)
    if len(raw) > 64 << 20:
        raise ValueError("GeoSite file exceeds 64 MiB")
    matches = defaultdict(set)
    for field, entry in proto_fields(memoryview(raw)):
        if field != 1 or isinstance(entry, int):
            continue
        fields = list(proto_fields(entry))
        name = next((bytes(value).decode("ascii").lower() for tag, value in fields if tag == 1), None)
        if name not in labels:
            continue
        for tag, rule in fields:
            if tag != 2 or isinstance(rule, int):
                continue
            values = dict(proto_fields(rule))
            kind = {2: "domain", 3: "exact"}.get(values.get(1))
            if kind is None:
                continue
            domain = bytes(values.get(2, b"")).decode("ascii").lower().rstrip(".")
            if "." in domain and re.fullmatch(r"[a-z0-9.-]{1,253}", domain):
                matches[(kind, domain)].add(labels[name])
    # Broad parent categories often include concrete services. The API's built-in
    # service-domain catalog covers common overlaps; leave other overlaps unclassified.
    rows = [f"{kind}\t{domain}\t{next(iter(names))}\n"
            for (kind, domain), names in sorted(matches.items()) if len(names) == 1]
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.writelines(rows)
            handle.flush()
            os.fsync(handle.fileno())
            os.chmod(temporary, 0o644)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def merged(ranges):
    starts, ends = [], []
    for low, high in sorted(ranges):
        if ends and low <= ends[-1] + 1:
            ends[-1] = max(ends[-1], high)
        else:
            starts.append(low)
            ends.append(high)
    return starts, ends


class Regions:
    def __init__(self, path):
        self.ranges = {}
        try:
            with Path(path).open("rb") as handle:
                raw = handle.read(64 * 1024 * 1024 + 1)
            if len(raw) > 64 * 1024 * 1024:
                raise ValueError("GeoIP file is too large")
            ranges = defaultdict(list)
            for tag, entry in proto_fields(memoryview(raw)):
                if tag != 1 or isinstance(entry, int):
                    continue
                country, networks, invert = b"", [], False
                for field, value in proto_fields(entry):
                    if field == 1:
                        country = bytes(value).lower()
                    elif field == 2:
                        networks.append(value)
                    elif field == 3:
                        invert = bool(value)
                if invert or len(country) != 2 or not country.isalpha():
                    continue
                scope = "cn" if country == b"cn" else "foreign"
                for cidr in networks:
                    fields = dict(proto_fields(cidr))
                    address = fields.get(1, b"")
                    size = len(address) * 8
                    prefix = fields.get(2, 0)
                    if size in (32, 128) and isinstance(prefix, int) and 0 <= prefix <= size:
                        low = int.from_bytes(address, "big") >> (size - prefix) << (size - prefix)
                        ranges[(scope, size)].append((low, low + (1 << (size - prefix)) - 1))
            self.ranges = {key: merged(intervals) for key, intervals in ranges.items()}
        except (OSError, ValueError, TypeError):
            self.ranges = {}

    @functools.lru_cache(maxsize=8192)
    def lookup(self, address):
        parsed = ip.ip_address(address)
        value = int(parsed)
        labels = []
        for scope in ("cn", "foreign"):
            starts, ends = self.ranges.get((scope, parsed.max_prefixlen), ((), ()))
            at = bisect.bisect_right(starts, value) - 1
            if at >= 0 and value <= ends[at]:
                labels.append(scope)
        return labels[0] if len(labels) == 1 else "unknown"


def endpoint(value):
    protocol, _, address = value.partition(":")
    known = {"tcp": 6, "udp": 17}.get(protocol)
    if known is not None:
        value = address
    value = value.removeprefix("//")
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal() or not 0 < int(port) <= 65535:
        return None
    host = host.strip("[]").lower().rstrip(".")
    if not host or len(host) > 253:
        return None
    try:
        host = str(ip.ip_address(host))
    except ValueError:
        if not re.fullmatch(r"[a-z0-9_.-]+", host):
            return None
    return host, int(port), known


class Routes:
    def __init__(self, path, utc):
        self.path = path
        self.utc = utc
        self.identity = None
        self.offset = 0
        self.first_line = b""
        self.by_client = {}

    def read(self, at):
        for key, candidates in list(self.by_client.items()):
            while candidates and candidates[0][0] < at - MAX_ROUTE_AGE:
                candidates.popleft()
            if not candidates:
                self.by_client.pop(key, None)
        try:
            with self.path.open("rb") as source:
                stat = os.fstat(source.fileno())
                identity = (stat.st_dev, stat.st_ino)
                first_line = source.readline(4096)
                if self.identity != identity:
                    self.offset = max(0, stat.st_size - 524288)
                    if self.offset:
                        source.seek(self.offset)
                        self.offset = source.tell() + len(source.readline(4096))
                elif stat.st_size < self.offset or (self.first_line and first_line != self.first_line):
                    self.offset = 0
                self.identity = identity
                self.first_line = first_line if first_line.endswith(b"\n") else b""
                source.seek(self.offset)
                for _ in range(4096):
                    end = source.tell()
                    line = source.readline(4096)
                    if not line.endswith(b"\n"):
                        if len(line) == 4096:
                            self.offset = source.tell()
                        else:
                            self.offset = end
                        break
                    self.offset = source.tell()
                    self.add(line.decode("utf-8", "replace"), at)
        except OSError:
            pass

    def add(self, line, now):
        match = ACCESS.match(line)
        if not match or len(self.by_client) >= MAX_CONNECTIONS:
            return
        source, dest = endpoint(match["src"]), endpoint(match["dest"])
        if not source or not dest:
            return
        try:
            ip.ip_address(source[0])
            stamp = dt.datetime.strptime(match["at"], "%Y/%m/%d %H:%M:%S")
            if self.utc:
                stamp = stamp.replace(tzinfo=dt.timezone.utc)
            at = stamp.timestamp()
        except ValueError:
            return
        if not now - MAX_ROUTE_AGE <= at <= now + 5:
            return
        tag = TAGS.search(line, match.end()) or STANDALONE_TAG.search(line, match.end())
        route = tag["tag"] if tag else "unknown"
        self.by_client.setdefault(source[:2], deque(maxlen=12)).append((at, dest, route))

    def find(self, row, begin, now):
        candidates = []
        for at, (host, port, proto), route in self.by_client.get((row.source, row.source_port), ()):
            if not begin - 4 <= at <= now + 5 or proto not in (None, row.protocol) or port != row.target_port:
                continue
            try:
                if ip.ip_address(host) != ip.ip_address(row.target):
                    continue
                host = None
            except ValueError:
                pass
            candidates.append((host, route))
        # A single candidate can enrich the LAN-side count. Retain unknown on conflicting names or routes.
        unique = set(candidates)
        return next(iter(unique)) if len(unique) == 1 else (None, "unknown")


def local_json(*args):
    try:
        return json.loads(subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        check=True, timeout=1.5).stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def dhcpv6_identities(payload, devices, neighbors, known_macs):
    """Return exact active address leases; a delegated prefix identifies no individual host."""
    interface_leases = payload.get("device", payload) if isinstance(payload, dict) else {}
    mac_leases, names, delegated = defaultdict(set), defaultdict(set), []
    if not isinstance(interface_leases, dict):
        return {}, {}, delegated
    for iface in devices:
        data = interface_leases.get(iface, {})
        if not isinstance(data, dict):
            continue
        for lease in data.get("leases") or []:
            if not isinstance(lease, dict) or lease.get("valid") == 0:
                continue
            for prefix in lease.get("ipv6-prefix") or []:
                try:
                    if prefix.get("valid-lifetime") != 0:
                        delegated.append(ip.IPv6Network(prefix["address"], strict=False))
                except (KeyError, ValueError, TypeError, AttributeError):
                    continue
            duid = str(lease.get("duid", "")).lower()
            duid_mac = None
            # DUID-LL and DUID-LLT carry a MAC for Ethernet. It may be from a different NIC,
            # so require observation or an active IPv4 lease on the same link before using it.
            if re.fullmatch(r"(?:00030001|00010001[0-9a-f]{8})[0-9a-f]{12}", duid):
                candidate = ":".join(re.findall("..", duid[-12:]))
                if candidate in known_macs.get(iface, ()):
                    duid_mac = candidate
            hostname = lease.get("hostname")
            for addr in lease.get("ipv6-addr") or []:
                try:
                    parsed = ip.IPv6Interface(addr["address"])
                except (KeyError, ValueError, TypeError):
                    continue
                if parsed.network.prefixlen != 128 or addr.get("valid-lifetime") == 0:
                    continue
                address = str(parsed.ip)
                observed = neighbors.get((iface, address))
                # A live disagreement is not evidence for applying the lease name or DUID.
                if observed and duid_mac and observed != duid_mac:
                    continue
                if observed or duid_mac:
                    mac_leases[address].add(observed or duid_mac)
                if isinstance(hostname, str) and hostname and hostname != "*":
                    names[address].add(hostname)
    unambiguous_macs = {address: next(iter(values)) for address, values in mac_leases.items() if len(values) == 1}
    unambiguous_names = {address: next(iter(values)) for address, values in names.items()
                         if len(values) == 1 and len(mac_leases[address]) <= 1}
    return unambiguous_macs, unambiguous_names, delegated


class Lan:
    def __init__(self, devices, excluded):
        self.devices = set(devices)
        self.excluded = tuple(ip.ip_network(item) for item in excluded)
        self.networks = []
        self.local = set()
        self.router_addresses = set()
        self.macs = {}
        self.names = {}
        self.names_by_mac = {}
        self.refresh()

    def refresh(self):
        local, router_addresses, networks, macs, names = set(), set(), [], {}, {}
        networks_by_device, known_macs = defaultdict(list), defaultdict(set)
        for link in local_json("ip", "-j", "addr", "show"):
            for address in link.get("addr_info", []):
                try:
                    prefix = ip.ip_interface(f"{address['local']}/{address['prefixlen']}")
                    router_addresses.add(str(prefix.ip))
                    if link.get("ifname") not in self.devices:
                        continue
                    local.add(str(prefix.ip))
                    if not prefix.ip.is_link_local:
                        networks.append(prefix.network)
                        networks_by_device[link["ifname"]].append(prefix.network)
                except (KeyError, ValueError):
                    pass
        if networks:
            self.local, self.networks = local, networks
        if router_addresses:
            self.router_addresses = router_addresses
        neighbors, seen_macs = {}, defaultdict(set)
        for entry in local_json("ip", "-j", "neigh", "show"):
            iface, mac = entry.get("dev"), entry.get("lladdr")
            state = entry.get("state") or []
            if iface not in self.devices or not MAC.fullmatch(mac or "") or "FAILED" in state or "INCOMPLETE" in state:
                continue
            try:
                address = str(ip.ip_address(entry.get("dst")))
            except ValueError:
                continue
            neighbors[iface, address] = mac.lower()
            seen_macs[address].add(mac.lower())
            known_macs[iface].add(mac.lower())
        for address, options in seen_macs.items():
            if len(options) == 1:
                macs[address] = next(iter(options))
        try:
            for line in Path("/tmp/dhcp.leases").read_text().splitlines():
                try:
                    expiry, mac, address, name, *_ = line.split()
                    parsed = ip.IPv4Address(address)
                    if not MAC.fullmatch(mac) or (expiry != "0" and int(expiry) <= time.time()):
                        continue
                except ValueError:
                    continue
                mac = mac.lower()
                if len(seen_macs[address]) > 1:
                    continue
                if macs.setdefault(address, mac) != mac:
                    continue
                matched = [iface for iface, subnets in networks_by_device.items() if any(parsed in net for net in subnets)]
                if len(matched) == 1:
                    known_macs[matched[0]].add(mac)
                if name != "*":
                    names[address] = name
        except OSError:
            pass
        v6_macs, v6_names, delegated = dhcpv6_identities(local_json("ubus", "call", "dhcp", "ipv6leases"),
                                                       self.devices, neighbors, known_macs)
        for address in list(macs):
            if ":" in address and address not in v6_macs and any(ip.IPv6Address(address) in net for net in delegated):
                macs.pop(address)
        for address, mac in v6_macs.items():
            if len(seen_macs[address]) <= 1:
                macs.setdefault(address, mac)
        names_by_mac = {}
        for source in (names, v6_names):
            candidates = defaultdict(set)
            for address, hostname in source.items():
                if (mac := macs.get(address)) and len(seen_macs[address]) <= 1:
                    candidates[mac].add(hostname)
            for mac, hostnames in candidates.items():
                if len(hostnames) == 1:
                    names_by_mac.setdefault(mac, next(iter(hostnames)))
        names.update({address: name for address, name in v6_names.items() if len(seen_macs[address]) <= 1})
        self.macs, self.names = macs, names
        self.names_by_mac = names_by_mac

    def client_name(self, address, mac):
        if mac is not None:
            return self.names_by_mac.get(mac)
        return self.names.get(address)

    def contains(self, address):
        return any(address in subnet for subnet in self.networks)

    def scope(self, row):
        source, target = ip.ip_address(row.source), ip.ip_address(row.target)
        if (row.source in self.local or not self.contains(source) or self.contains(target) or target.is_multicast
                or any(source in network or target in network for network in self.excluded)):
            return None
        return "internet" if target.is_global else None


class CloudflareSockets:
    """Match host-native cloudflared transport sockets to conntrack flows."""

    def __init__(self):
        self.ports = set()

    def refresh(self):
        owned = set()
        try:
            pids = subprocess.run(["pidof", "cloudflared"], capture_output=True, text=True,
                                  timeout=1, check=False).stdout.split()
            for pid in pids:
                if not pid.isdecimal():
                    continue
                for fd in Path(f"/proc/{pid}/fd").iterdir():
                    try:
                        match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
                        if match:
                            owned.add(match[1])
                    except OSError:
                        continue
        except (OSError, subprocess.SubprocessError):
            pass
        self.ports.clear()
        if not owned:
            return
        for file, protocol in (("tcp", 6), ("tcp6", 6), ("udp", 17), ("udp6", 17)):
            try:
                with Path(f"/proc/net/{file}").open() as handle:
                    next(handle, None)
                    for line in handle:
                        fields = line.split()
                        if len(fields) > 9 and fields[9] in owned:
                            self.ports.add((protocol, int(fields[1].rsplit(":", 1)[1], 16)))
            except (OSError, ValueError, IndexError):
                continue

    def matches(self, row, lan):
        return (row.target_port == 7844 and (row.protocol, row.source_port) in self.ports
                and row.source in lan.router_addresses and ip.ip_address(row.target).is_global
                and not lan.contains(ip.ip_address(row.target)))


class ReverseNames:
    def __init__(self):
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="traffic-ptr")
        self.pending = {}
        self.cache = {}

    @staticmethod
    def resolve(address):
        try:
            return socket.gethostbyaddr(address)[0].rstrip(".")[:253]
        except OSError:
            return None

    def get(self, address):
        now = time.monotonic()
        for key, pending in list(self.pending.items()):
            if pending.done():
                if len(self.cache) >= 4096:
                    self.cache.pop(next(iter(self.cache)), None)
                self.cache[key] = (now + 3600, pending.result())
                self.pending.pop(key)
        cached = self.cache.get(address)
        if cached and cached[0] >= now:
            return cached[1]
        if address not in self.pending and len(self.pending) < 12:
            self.pending[address] = self.executor.submit(self.resolve, address)
        return None


@dataclass
class Seen:
    tx: int | None
    rx: int | None
    begin: float
    mac: str | None
    name: str | None = None
    route: str = "unknown"
    name_source: str | None = None


class ClientTraffic:
    def __init__(self, config, root):
        cfg = config.get("client_traffic") or {}
        self.regions = Regions(cfg.get("geoip_file", "/usr/share/xray/geoip.dat"))
        self.lan = Lan(cfg.get("lan_devices", LAN_DEVICES), cfg.get("exclude_networks", ()))
        self.routes = Routes(root / "capture/xray/access.log", cfg.get("xray_log_utc", True))
        self.names = ReverseNames()
        self.dns = DnsEvidence(cfg.get("dns_evidence", True))
        self.cloudflare = CloudflareSockets()
        self.socket = None
        self.prev = {}
        self.pending = {}
        self.partial = False
        self.started = False
        self.retry_at = 0

    def events(self):
        if self.socket is None and time.monotonic() >= self.retry_at:
            self.retry_at = time.monotonic() + 30
            try:
                with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as stream:
                    stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
                    stream.bind((0, 5))  # CT_NEW and CT_DESTROY multicast groups
                    stream.setblocking(False)
                    self.socket = stream.dup()
            except OSError:
                self.partial = True
        if self.socket is None:
            return
        now = time.time()
        self.dns.read(self.lan, now)
        self.routes.read(now)
        for _ in range(4096):
            try:
                packet, _, flags, _ = self.socket.recvmsg(262144)
                if flags & socket.MSG_TRUNC:
                    self.partial = True
                    continue
                for kind, flags, _, raw in messages(packet):
                    if kind == 4:
                        self.partial = True
                        continue
                    if kind not in (NF_CONNTRACK | CT_NEW, NF_CONNTRACK | CT_DELETE):
                        continue
                    row = connection(raw)
                    if row is None:
                        continue
                    if kind == NF_CONNTRACK | CT_NEW:
                        if self.started and row.key not in self.prev and self.counted(row):
                            self.advance(row, now, allow_new=True, creation=True)
                    else:
                        if self.started and row.key in self.prev:
                            self.advance(row, now, allow_new=False)
                        elif self.started and self.counted(row) and (row.tx or row.rx):
                            self.partial = True
                        self.prev.pop(row.key, None)
            except BlockingIOError:
                return
            except (OSError, ValueError) as error:
                self.partial = True
                if not isinstance(error, OSError) or error.errno != errno.ENOBUFS:
                    self.socket.close()
                    self.socket = None
                return
        self.partial = True

    def counted(self, row):
        return self.lan.scope(row) == "internet" or self.cloudflare.matches(row, self.lan)

    def snapshot(self):
        self.lan.refresh()
        self.cloudflare.refresh()
        now = time.time()
        self.routes.read(now)
        self.events()
        existing = set(self.prev)
        try:
            rows = [row for row in dump_connections() if self.counted(row)]
        except (OSError, ValueError):
            self.partial = True
            return self.finish("unavailable" if not self.pending else "ok")
        if not self.lan.networks:
            self.started = False
            return self.finish("unavailable")
        if not self.started:
            self.prev = {row.key: Seen(row.tx, row.rx, now, self.lan.macs.get(row.source)) for row in rows}
            self.started = True
            self.events()
            return self.finish("warming_up")
        active = set()
        for row in rows:
            active.add(row.key)
            self.advance(row, now, allow_new=True)
        self.events()
        for key in existing - active:
            if self.prev.pop(key, None) is not None:
                self.partial = True
        return self.finish("ok")

    def advance(self, row, now, allow_new, creation=False):
        seen = self.prev.get(row.key)
        new = seen is None
        if new:
            if not allow_new or len(self.prev) >= MAX_CONNECTIONS:
                self.partial = True
                return
            seen = Seen(0, 0, now, self.lan.macs.get(row.source))
            self.prev[row.key] = seen
        if row.tx is None or row.rx is None or row.offloaded:
            if not creation or row.offloaded:
                self.partial = True
                seen.tx, seen.rx = row.tx, row.rx
                return
            tx = rx = 0
        elif seen.tx is None or seen.rx is None or row.tx < seen.tx or row.rx < seen.rx:
            seen.tx, seen.rx = row.tx, row.rx
            self.partial = True
            return
        else:
            tx, rx = row.tx - seen.tx, row.rx - seen.rx
            seen.tx, seen.rx = row.tx, row.rx
        if not (tx or rx or new):
            return
        cloudflare = self.cloudflare.matches(row, self.lan)
        if not cloudflare and self.lan.scope(row) != "internet":
            return
        if seen.mac is None:
            seen.mac = self.lan.macs.get(row.source)
        if seen.name_source != "xray" or seen.route == "unknown":
            name, route = self.routes.find(row, seen.begin, now)
            if route != "unknown":
                seen.route = route
            if name:
                seen.name, seen.name_source = name, "xray"
        if cloudflare:
            seen.name, seen.name_source = "argotunnel.com", "tunnel"
        elif seen.name_source != "xray" and now - seen.begin <= 30:
            name = self.dns.lookup(row.source, row.target, now)
            if name:
                seen.name, seen.name_source = name, "dns"
            elif seen.name_source == "dns":
                seen.name = seen.name_source = None
        if not seen.name:
            seen.name = self.names.get(row.target)
            seen.name_source = "ptr" if seen.name else None
        region = self.regions.lookup(row.target)
        # Distinct confirmed names can share an address and port on a CDN.
        # Keep their byte counts separate even within the same sample.
        key = ("internet", region, seen.route, row.source, seen.mac, row.target,
               row.target_port, "tcp" if row.protocol == 6 else "udp", seen.name, seen.name_source)
        item = self.pending.get(key)
        if item is None:
            if len(self.pending) >= MAX_PENDING:
                self.partial = True
                return
            values = ("scope", "region", "route", "client_ip", "client_mac", "target_ip", "target_port", "protocol",
                      "target_name", "target_name_source")
            item = dict(zip(values, key), tx_bytes=0, rx_bytes=0, connections=0)
            self.pending[key] = item
        if hostname := self.lan.client_name(row.source, seen.mac):
            item["client_hostname"] = hostname
        item["tx_bytes"] += tx
        item["rx_bytes"] += rx
        item["connections"] += int(new)

    def finish(self, state):
        for row in self.pending.values():
            if not row.get("target_name") and row["scope"] == "internet":
                name = self.names.get(row["target_ip"])
                if name:
                    row.update(target_name=name, target_name_source="ptr")
        result = {"state": state, "partial": self.partial or self.socket is None,
                  "flows": list(self.pending.values())}
        self.pending = {}
        self.partial = False
        return result
