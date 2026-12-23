import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import alerts
import monitor


class AlertTests(unittest.TestCase):
    def test_resource_extremes_and_deduplication(self):
        mib = 1024 ** 2
        sample = monitor.resource_extremes([
            {"cpu_percent": 91.5, "memory": {"MemAvailable": 300 * mib, "SwapTotal": 0, "SwapFree": 0}},
            {"cpu_percent": 20, "memory": {"MemAvailable": 900 * mib}},
        ])
        self.assertEqual(91.5, sample["cpu_percent"])
        self.assertEqual(300, sample["mem_available_mib"])
        self.assertNotIn("swap_used_mib", sample)
        config = {"thresholds": {"cpu_percent": 90, "mem_available_mib": 320}}
        state = {"active": {}}
        with patch.object(alerts, "send") as send:
            alerts.check_resources(config, state, {"resources": sample})
            self.assertEqual(1, send.call_count)
            self.assertIn("可用内存", send.call_args.args[2])
            alerts.check_resources(config, state, {"resources": sample})
            alerts.check_resources(config, state, {})
            self.assertEqual(1, send.call_count)
            alerts.check_resources(config, state, {"resources": {"cpu_percent": 20}})
            alerts.check_resources(config, state, {"resources": sample})
            self.assertEqual(2, send.call_count)

    def test_cloudflared_inner_level_takes_precedence(self):
        prefix = "Thu Nov 26 12:03:45 2026 daemon.err cloudflared[13662]: 2026-11-26T04:03:45Z "
        for provided, expected in [("INF", "info"), ("WRN", "warn"), ("ERR", "err")]:
            self.assertEqual(expected, monitor.severity(prefix + provided + " message"))
        self.assertEqual("err", monitor.severity(prefix + "missing level"))
        self.assertEqual("err", monitor.severity(prefix.replace("cloudflared[", "another-service[") + "INF message"))

    def test_cloudflared_classification_retains_recovery_and_origin_evidence(self):
        prefix = "Fri Nov 27 08:32:42 2026 daemon.err cloudflared[13662]: 2026-11-27T00:32:42Z "
        summary = {"critical_logs": {}, "cloudflare_links": {}, "cloudflare_origins": {}}
        for detail, expected in [
            ('ERR failed to accept incoming stream requests error="timeout" connIndex=0', "warn"),
            ('INF Registered tunnel connection connIndex=0', "info"),
            ('ERR Request failed error="stream 77 canceled by remote with error code 0"', "info"),
            ('ERR error="connection refused" originService=http://192.168.50.22:8080', "err"),
        ]:
            raw = prefix + detail
            self.assertEqual(expected, monitor.severity(raw))
            monitor.summarize_log_event(summary, {"raw": raw, "severity": expected})
        self.assertEqual({"0": True}, summary["cloudflare_links"])
        self.assertEqual({"http://192.168.50.22:8080": True}, summary["cloudflare_origins"])
        self.assertEqual({}, summary["critical_logs"])

    def test_only_critical_and_persistent_tunnel_conditions_notify_once(self):
        state = {"active": {}}
        quiet = {"critical_logs": {}, "cloudflare_links": {}, "cloudflare_origins": {}}
        def check(at, **logs):
            alerts.check_log_alerts({}, state, {"log_summary": quiet | logs}, at)

        with tempfile.TemporaryDirectory() as temp, patch.object(alerts, "STATE", Path(temp) / "state.json"), \
                patch.object(alerts, "send") as send:
            check(1000, cloudflare_links={"0": False})
            check(1300, cloudflare_links={"0": True})
            self.assertEqual(0, send.call_count)
            check(1600, critical_logs={"fault": "critical test failure"})
            check(1900, critical_logs={"fault": "critical test failure"})
            self.assertEqual(1, send.call_count)
            check(2200)
            check(2500)
            check(2800, critical_logs={"fault": "critical test failure"})
            self.assertEqual(2, send.call_count)
            down = {str(index): False for index in range(4)}
            check(3100, cloudflare_links=down)
            check(3400)
            check(3700)
            self.assertEqual(2, send.call_count)
            check(4000)
            check(4300)
            self.assertEqual(3, send.call_count)
            check(4600, cloudflare_links={"1": True})
            check(4900, cloudflare_links=down)
            check(5800)
            self.assertEqual(4, send.call_count)

    def test_stale_heartbeat_alerts_once_without_contacting_router(self):
        config = dict(domain="example.org")
        with tempfile.TemporaryDirectory() as temp, patch.object(alerts, "STATE", Path(temp) / "state.json"), \
                patch.object(alerts, "newest_sample", return_value=(20, {})), \
                patch.object(alerts, "send") as send, patch.object(alerts, "resolve") as dns:
            state = alerts.check(config, {}, 1000)
            alerts.check(config, state, 1060)
            self.assertEqual(1, send.call_count)
            dns.assert_not_called()

    def test_ipv6_change_grace_and_resolved_ddns(self):
        config = dict(domain="example.org")
        ipv6 = "2001:4860::1"
        with tempfile.TemporaryDirectory() as temp, patch.object(alerts, "STATE", Path(temp) / "state.json"), \
                patch.object(alerts, "newest_sample", return_value=(850, {"wan_up": True, "ipv6": [ipv6]})), \
                patch.object(alerts, "send") as send, patch.object(alerts, "resolve", return_value=set()) as dns:
            state = alerts.check(config, {}, 1000)
            send.assert_not_called()
            state = alerts.check(config, state, 1200)
            self.assertIn("ddns", state["notified"])
            dns.return_value = {ipv6}
            state = alerts.check(config, state, 1250)
            self.assertNotIn("ddns", state["notified"])
