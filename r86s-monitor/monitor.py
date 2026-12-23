#!/usr/bin/env python3
"""R86S file-first logging, sampling, sealed batches and independent uploading."""
import argparse
import collections
import datetime as dt
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import uuid

UTC = dt.timezone.utc
STOP = False
DIRECTORY_INTERVAL_SECONDS = 900
DIRECTORY_TIMEOUT_SECONDS = 10
NETWORK_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,40}")
COUNTER_NAME = re.compile(r"[A-Za-z0-9_-]{1,40}")
CLOUDFLARED_LOG = re.compile(
    r"\bdaemon\.\w+\s+cloudflared(?:\[\d+\])?:\s+"
    r"\d{4}-\d{2}-\d{2}T\S+\s+(TRC|DBG|INF|WRN|ERR|FTL|PNC)\s+(.*)"
)
CLOUDFLARE_LINK_FAILURE = re.compile(
    r"failed to (?:dial a quic connection|accept incoming stream requests|serve tunnel connection)|"
    r"^Serve tunnel error|^Connection terminated", re.I
)
CRITICAL_LEVELS = {"emerg", "alert", "crit", "panic"}


def now():
    return dt.datetime.now(UTC).isoformat(timespec="milliseconds")


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    with temp.open("wb") as handle:
        handle.write(encode(value))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)
    fsync_dir(path.parent)


def fsync_dir(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return default


def run(args, timeout=5):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"{args[0]} exited {proc.returncode}: {proc.stderr[:200]}")
    return proc.stdout


def classify(message):
    if re.search(r"\bkern\.|kernel:|NETDEV WATCHDOG|Call Trace:|Out of memory", message):
        return "kernel"
    if re.search(r"dnsmasq|odhcpd|smartdns", message, re.I):
        return "dns-dhcp"
    if re.search(r"netifd|pppd|pppoe|udhcpc|odhcp6c|wireguard", message, re.I):
        return "network"
    if re.search(r"dropbear|sshd|rpcd|uhttpd|authentication", message, re.I):
        return "authentication"
    if re.search(r"xray|cloudflared", message, re.I):
        return "proxy-tunnel"
    if re.search(r"firewall|REJECT|DROP.*IN=", message):
        return "firewall"
    return "system"


def severity(message):
    # OpenWrt can label all stderr output as err. Use cloudflared's own level
    # only when it appears in the expected position in a cloudflared syslog line.
    cloudflared = CLOUDFLARED_LOG.search(message)
    if cloudflared:
        level, detail = cloudflared.groups()
        if level == "ERR" and re.search(r"stream \d+ canceled by remote with error code 0\b", detail):
            return "info"
        if level == "ERR" and CLOUDFLARE_LINK_FAILURE.search(detail):
            return "warn"
        return {
            "TRC": "debug", "DBG": "debug", "INF": "info", "WRN": "warn",
            "ERR": "err", "FTL": "crit", "PNC": "crit",
        }[level]
    found = re.search(r"\b(?:kern|daemon|auth|authpriv|user|cron|syslog)\.(\w+)\b", message)
    return found.group(1) if found else "unknown"


def summarize_log_event(summary, row):
    raw = row.get("raw")
    if not isinstance(raw, str):
        return
    cloudflared = CLOUDFLARED_LOG.search(raw)
    if cloudflared:
        level, detail = cloudflared.groups()
        index = re.search(r"\bconnIndex=([0-3])\b", detail)
        if index and (detail.startswith("Registered tunnel connection")
                      or (level == "ERR" and CLOUDFLARE_LINK_FAILURE.search(detail))):
            summary["cloudflare_links"][index.group(1)] = detail.startswith("Registered tunnel connection")
        if level == "ERR" and "connection refused" in detail.lower():
            origin = re.search(r"\boriginService=(https?://[^\s\"'/]+)", detail)
            if origin and len(summary["cloudflare_origins"]) < 32:
                summary["cloudflare_origins"][origin.group(1)[:200]] = True
    if row.get("severity") not in CRITICAL_LEVELS:
        return
    # Strip the timestamp and volatile counters so repeating incidents share a key.
    message = re.sub(r"^\S+ \S+\s+\d+ \d\d:\d\d:\d\d \d{4} ", "", raw)
    message = re.sub(r"^\[\s*\d+\.\d+\]\s*", "", message)
    signature = re.sub(r"\b(?:0x[0-9a-fA-F]+|\d+)\b", "#", message)
    signature = hashlib.sha256(signature.encode()).hexdigest()[:24]
    if len(summary["critical_logs"]) < 32:
        summary["critical_logs"][signature] = message[:360]


def ipv6_addresses(device):
    addresses = {}
    for line in Path("/proc/net/if_inet6").read_text().splitlines():
        address, _, prefix, _, flags, name = line.split()
        if name == device and not int(flags, 16) & 0x48:  # DAD failed or tentative
            parsed = ipaddress.IPv6Address(int(address, 16))
            if parsed.is_global:
                length = int(prefix, 16)
                network = ipaddress.IPv6Network((parsed, length), strict=False)
                addresses[str(parsed)] = {
                    "address": str(parsed), "prefix": str(network),
                    "suffix": str(ipaddress.IPv6Address(int(parsed) & int(network.hostmask))) if length < 128 else None,
                }
    return [addresses[key] for key in sorted(addresses)]


RESOURCE_MINIMUMS = {"mem_available_mib", "overlay_free_mib", "docker_free_gib", "archive_free_gib"}


def resource_extremes(samples):
    result = {}
    mib = 1024 ** 2
    gib = 1024 ** 3
    for sample in samples:
        memory = sample.get("memory", {})
        swap_total = memory.get("SwapTotal")
        swap_free = memory.get("SwapFree")
        available = memory.get("MemAvailable")
        load = sample.get("load", [])
        conntrack = sample.get("conntrack", {})
        count, limit = conntrack.get("count"), conntrack.get("max")
        metrics = {
            "cpu_percent": sample.get("cpu_percent"),
            "load1": load[0] if load else None,
            "mem_available_mib": available / mib if available is not None else None,
            "swap_used_mib": (swap_total - swap_free) / mib
                if swap_total and swap_free is not None and 0 <= swap_free <= swap_total else None,
            "temperature_c": max(sample.get("temperatures_c", {}).values(), default=None),
            "iowait_percent": sample.get("iowait_percent"),
            "disk_await_ms": max((disk["await_ms"] for disk in sample.get("disk_io", {}).values()
                                  if "await_ms" in disk), default=None),
            "conntrack_percent": 100 * count / limit if count is not None and limit else None,
        }
        for key, mount, unit in (
                ("overlay_free_mib", "/overlay", mib), ("docker_free_gib", "/docker", gib),
                ("archive_free_gib", "/fourT", gib)):
            free = sample.get("disks", {}).get(mount, {}).get("free_bytes")
            metrics[key] = free / unit if free is not None else None
        for name, value in metrics.items():
            if value is None:
                continue
            combine = min if name in RESOURCE_MINIMUMS else max
            result[name] = combine(result.get(name, value), value)
    return result


def prune(root, retention_days, oracle_managed=False):
    """Never remove pending/building batches, symlinks, config, or other disks."""
    root = Path(root).resolve()
    cutoff = time.time() - retention_days * 86400
    removed = 0
    parts = ("snapshots",) if oracle_managed else ("raw", "metrics", "snapshots", "batches/sent")
    for part in parts:
        folder = root / part
        if not folder.exists():
            continue
        for parent, dirs, files in os.walk(folder, topdown=False, followlinks=False):
            for name in files:
                path = Path(parent) / name
                if path.is_symlink() or not path.is_file():
                    continue
                if not path.resolve().is_relative_to(root):
                    raise RuntimeError("retention escaped monitoring root")
                if path.stat().st_mtime < cutoff:
                    path.unlink()
                    removed += 1
            for name in dirs:
                path = Path(parent) / name
                if not path.is_symlink():
                    try:
                        path.rmdir()
                    except OSError:
                        pass
    for path in (root / "state").glob("r86s-*.ack.json"):
        if oracle_managed:
            archive = path.name.removesuffix(".ack.json") + ".tar.gz"
            if any((root / "batches" / part / archive).exists() for part in ("ready", "sent")):
                continue
        if path.is_file() and not path.is_symlink() and path.stat().st_mtime < cutoff:
            path.unlink()
            removed += 1
    return removed


class Monitor:
    def __init__(self, config):
        self.cfg = config
        self.root = Path(config["root"])
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.cursors = {}
        self.active = None
        self.cpu_previous = None
        self.disk_previous = {}
        self.directory_usage = {}
        self.directory_worker = None
        self.next_directory_scan = 0
        self.bandwidth_worker = None
        self.bandwidth_interfaces = ()
        self.next_bandwidth_scan = 0
        self.sources = []
        self.mount_cache = None
        self.docker_error = None
        self.client_traffic = None
        self.last_proxy_counters = None
        self.xray_capture = None
        self.public_address = {}
        self.applications = {}
        self.next_application_scan = 0
        self.xray_error = None

    def guard(self):
        target = self.cfg["mount"]
        mounts = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
        entry = next((row for row in mounts if row[1] == target), None)
        if not entry or "rw" not in entry[3].split(","):
            raise RuntimeError("4TB disk is not mounted read-write")
        token = (entry[0], os.stat(target).st_dev)
        if not self.mount_cache or self.mount_cache[0] != token or time.monotonic() - self.mount_cache[1] > 60:
            info = run(["block", "info", entry[0]])
            if f'UUID="{self.cfg["uuid"]}"' not in info:
                raise RuntimeError("monitoring mount UUID mismatch")
            self.mount_cache = (token, time.monotonic())
        if shutil.disk_usage(target).free < self.cfg.get("min_free_bytes", 1073741824):
            raise RuntimeError("4TB disk free space below 1GiB; capture paused")

    def initialise(self):
        self.guard()
        for part in ("raw", "metrics", "snapshots", "state", "capture/system", "batches/building", "batches/ready", "batches/sent"):
            (self.root / part).mkdir(parents=True, exist_ok=True)
        self.cursors = load_json(self.root / "state/cursors.json", {})
        previous = load_json(self.root / "state/latest-sample.json", {})
        self.public_address = previous.get("public_ipv6") or {}
        if not self.public_address.get("lastKnown"):
            self.public_address["lastKnown"] = [{"address": address} for address in previous.get("wan_ipv6", [])]
        self.xray_error = previous.get("applications", {}).get("xray", {}).get("lastError")
        for folder in sorted((self.root / "batches/building").iterdir()):
            if folder.is_dir() and not folder.is_symlink():
                self.seal(folder)
        self.new_batch()
        snapshot = self.root / "snapshots" / f"boot-{self.boot}.json"
        if not snapshot.exists():
            data = {"captured_at": now(), "boot_id": self.boot}
            for key, args in (("dmesg", ["dmesg"]), ("board", ["ubus", "call", "system", "board"])):
                try:
                    data[key] = run(args, 5)
                except Exception as exc:
                    data[key + "_error"] = str(exc)
            atomic_json(snapshot, data)
        saved_snapshot = load_json(snapshot, {})
        day = dt.datetime.now(UTC).strftime("%Y-%m-%d")
        self.append(f"raw/{day}/boot-snapshot.jsonl", [{"event_id": hashlib.sha256(("boot-snapshot:" + self.boot).encode()).hexdigest(),
                    "host_id": self.cfg["host_id"], "collector_boot_id": self.boot, "observed_at": now(),
                    "category": "boot-snapshot", "severity": "info", "source": "dmesg-and-board", "snapshot": saved_snapshot}], "events.jsonl")

    def new_batch(self):
        batch_id = "r86s-" + dt.datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
        self.active = self.root / "batches/building" / batch_id
        self.active.mkdir()
        atomic_json(self.active / "metadata.json", {"batch_id": batch_id, "boot_id": self.boot, "created_at": now(), "host_id": self.cfg["host_id"]})
        self.batch_start = time.monotonic()

    def append(self, relative, records, batch_name):
        if not records:
            return
        data = b"".join(encode(record) for record in records)
        for path in (self.root / relative, self.active / batch_name):
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("ab") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())

    def discover(self):
        sources = [("system", str(self.root / "capture/system/current.log.old"), False),
                   ("system", str(self.root / "capture/system/current.log"), False)]
        for pattern in self.cfg.get("app_globs", []):
            paths = [Path(p) for p in glob.glob(pattern)]
            for path in sorted(paths, key=lambda p: p.stat().st_mtime if p.exists() else 0):
                if self.xray_capture and self.xray_capture.managed(path):
                    continue
                if path.is_file() and not path.is_symlink() and not path.name.endswith((".gz", ".db", ".cache")):
                    sources.append(("app:" + path.name, str(path), False))
        if not self.cfg.get("collect_docker_logs", False):
            self.sources = list(dict.fromkeys(sources))
            return
        try:
            ids = run(["docker", "ps", "-aq"], 4).split()
            if ids:
                rows = run(["docker", "inspect", "--format", "{{.Name}} {{.LogPath}}", *ids], 5)
                for row in rows.splitlines():
                    name, _, file_path = row.partition(" ")
                    path = Path(file_path)
                    if file_path and path.is_absolute() and "/containers/" in str(path):
                        for rotated in sorted(path.parent.glob(path.name + ".*")):
                            if rotated.is_file() and not rotated.name.endswith(".gz"):
                                sources.append(("docker:" + name.lstrip("/"), str(rotated), True))
                        sources.append(("docker:" + name.lstrip("/"), str(path), True))
            self.docker_error = None
        except Exception as exc:
            self.docker_error = str(exc)
            sources.extend(source for source in self.sources if source[0].startswith("docker:"))
        self.sources = list(dict.fromkeys(sources))

    def tail(self, label, file_path, docker=False):
        path = Path(file_path)
        if not path.is_file() or path.is_symlink():
            return
        with path.open("rb") as handle:
            stat = os.fstat(handle.fileno())
            key = f"{label}:{stat.st_dev}:{stat.st_ino}"
            first_line = handle.readline(1048577)
            if not first_line.endswith(b"\n"):
                return
            cursor = dict(self.cursors.get(key, {"offset": 0, "generation": hashlib.sha256(first_line).hexdigest()}))
            if stat.st_size < cursor["offset"]:
                cursor = {"offset": 0, "generation": uuid.uuid4().hex}
            handle.seek(cursor["offset"])
            grouped = collections.defaultdict(list)
            for _ in range(1000):
                offset = handle.tell()
                line = handle.readline(1048577)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    handle.seek(offset)
                    break
                raw = line.decode("utf-8", "replace").rstrip("\r\n")
                event = {"event_id": hashlib.sha256(f"{key}:{cursor['generation']}:{offset}:".encode() + line).hexdigest(),
                         "host_id": self.cfg["host_id"], "collector_boot_id": self.boot,
                         "observed_at": now(), "source": label, "source_file": str(path), "source_offset": offset,
                         "category": "docker" if docker else classify(raw), "severity": severity(raw), "raw": raw}
                if docker:
                    try:
                        parsed = json.loads(raw)
                        event.update({"event_at": parsed.get("time"), "stream": parsed.get("stream"), "message": parsed.get("log", "").rstrip("\n")})
                    except ValueError:
                        event["parse_error"] = "invalid Docker JSON; original retained"
                grouped[event["category"]].append(event)
                if event["severity"] in {"err", "crit", "alert", "emerg"} and re.search(
                        r"\b(?:xray(?:\[\d+\])?:|Xray\b)", raw, re.I):
                    self.xray_error = {"at": now(), "text": raw[:240]}
                cursor["offset"] = handle.tell()
            day = dt.datetime.now(UTC).strftime("%Y-%m-%d")
            for category, events in grouped.items():
                self.append(f"raw/{day}/{category}.jsonl", events, "events.jsonl")
            cursor["last_seen"] = time.time()
            self.cursors[key] = cursor

    def sample(self):
        sample = {"sample_id": uuid.uuid4().hex, "host_id": self.cfg["host_id"], "boot_id": self.boot, "sampled_at": now(), "errors": {}}
        sample["uptime_seconds"] = float(Path("/proc/uptime").read_text().split()[0])
        sample["load"] = [float(v) for v in Path("/proc/loadavg").read_text().split()[:3]]
        memory = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Dirty", "Writeback"):
                memory[key] = int(value.split()[0]) * 1024
        sample["memory"] = memory
        cpu = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        if self.cpu_previous:
            delta = [a-b for a,b in zip(cpu, self.cpu_previous)]
            total = sum(delta)
            if total > 0:
                sample["cpu_percent"] = round(100 * (1 - (delta[3] + delta[4]) / total), 2)
                sample["iowait_percent"] = round(100 * delta[4] / total, 2)
        self.cpu_previous = cpu
        temperatures = {}
        for file_path in glob.glob("/sys/class/hwmon/hwmon*/temp*_input"):
            try:
                temperatures[file_path] = int(Path(file_path).read_text()) / 1000
            except (OSError, ValueError):
                pass
        sample["temperatures_c"] = temperatures
        sample["disks"] = self.filesystem_usage(sample["errors"])
        sample["disk_io"] = {}
        for line in Path("/proc/diskstats").read_text().splitlines():
            fields = line.split()
            if fields[2] not in ("sda", "sdb", "mmcblk0"):
                continue
            stats = [int(v) for v in fields[3:]]
            record = {"reads": stats[0], "read_sectors": stats[2], "read_ms": stats[3], "writes": stats[4], "write_sectors": stats[6], "write_ms": stats[7], "in_flight": stats[8], "busy_ms": stats[9]}
            previous = self.disk_previous.get(fields[2])
            if previous:
                completed = record["reads"] + record["writes"] - previous["reads"] - previous["writes"]
                if completed > 0:
                    record["await_ms"] = round((record["read_ms"] + record["write_ms"] - previous["read_ms"] - previous["write_ms"]) / completed, 3)
            self.disk_previous[fields[2]] = record.copy()
            sample["disk_io"][fields[2]] = record
        self.sample_network(sample)
        device = self.cfg.get("ddns_ipv6_device") or sample.get("internet_interface")
        if device:
            try:
                addresses = ipv6_addresses(device)
                sample["wan_ipv6"] = [item["address"] for item in addresses]
                last = self.public_address.get("lastKnown", [])
                if addresses and {item["address"] for item in addresses} != {item["address"] for item in last}:
                    self.public_address.update(previous=last, changedAt=sample["sampled_at"])
                if addresses:
                    self.public_address["lastKnown"] = addresses
                self.public_address.update(device=device, current=addresses)
                sample["public_ipv6"] = self.public_address
            except (OSError, ValueError) as exc:
                sample["errors"]["wan_ipv6"] = str(exc)
        if self.client_traffic:
            sample["client_traffic"] = self.client_traffic.snapshot()
        try:
            sample["conntrack"] = {name: int(Path("/proc/sys/net/netfilter/nf_conntrack_" + name).read_text()) for name in ("count", "max")}
        except OSError as exc:
            sample["errors"]["conntrack"] = str(exc)
        if self.cfg.get("collect_docker_metrics", False):
            try:
                output = run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], 5)
                sample["containers"] = [json.loads(line) for line in output.splitlines() if line.strip()]
                states = run(["docker", "ps", "-aq"], 3).split()
                if states:
                    output = run(["docker", "inspect", "--format", '{"name":{{json .Name}},"restart_count":{{.RestartCount}},"state":{{json .State}}}', *states], 4)
                    sample["container_states"] = [json.loads(line) for line in output.splitlines() if line.strip()]
            except Exception as exc:
                sample["errors"]["docker"] = str(exc)
        day = dt.datetime.now(UTC).strftime("%Y-%m-%d")
        self.append(f"metrics/{day}/samples.jsonl", [sample], "metrics.jsonl")
        tick = time.monotonic()
        if tick >= self.next_application_scan:
            self.applications = self.sample_applications(sample)
            self.next_application_scan = tick + 60
        atomic_json(self.root / "state/latest-sample.json", {
            **sample, "applications": self.applications, "directories": self.directory_snapshot(),
        })
        return sample

    def sample_applications(self, sample):
        xray = {"state": "unknown", "lastError": self.xray_error}
        docker = {"state": "unavailable", "containers": []}
        try:
            probe = subprocess.run(["pidof", "xray"], capture_output=True, text=True, timeout=2)
            if probe.returncode == 0:
                starts = [int(Path(f"/proc/{int(pid)}/stat").read_text().rpartition(")")[2].split()[19])
                          for pid in probe.stdout.split()]
                xray.update(state="running", uptimeSeconds=max(0, int(
                    sample["uptime_seconds"] - min(starts) / os.sysconf("SC_CLK_TCK"))))
            elif probe.returncode == 1:
                xray["state"] = "stopped"
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            pass
        xray["outbounds"] = [{"name": name.removeprefix("xray:"), "rxBytes": row.get("rx_bytes"),
                              "txBytes": row.get("tx_bytes")}
                             for name, row in sample.get("network", {}).items() if name.startswith("xray:")]
        try:
            ids = run(["docker", "ps", "-aq"], 3).split()
            if ids:
                template = ('{"name":{{json .Name}},"state":{{json .State.Status}},'
                            '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},'
                            '"restartCount":{{.RestartCount}},"startedAt":{{json .State.StartedAt}}}')
                records = run(["docker", "inspect", "--format", template, *ids], 5)
                docker["containers"] = [json.loads(line) for line in records.splitlines() if line.strip()]
            docker["state"] = "ready"
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            return {"sampledAt": sample["sampled_at"], "xray": xray, "docker": docker}
        if any(row["state"] == "running" for row in docker["containers"]):
            try:
                stats = run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], 5)
                stats = {row["Name"]: row for row in (json.loads(line) for line in stats.splitlines() if line.strip())}
                for row in docker["containers"]:
                    usage = stats.get(row["name"].lstrip("/"), {})
                    row.update(cpu=usage.get("CPUPerc"), memory=usage.get("MemUsage"))
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
                docker["state"] = "partial"
        return {"sampledAt": sample["sampled_at"], "xray": xray, "docker": docker}

    def sample_network(self, sample):
        network = {f"eth{i}": {"kind": "ethernet"} for i in range(5)}
        network.update({"br-lan": {"kind": "bridge"}, "pppoe-wan": {"kind": "wan"},
                        "pppoe-IPTV": {"kind": "iptv", "iptv": True}})
        iptv_sections = {str(name).casefold() for name in self.cfg.get("iptv_interfaces", ["IPTV"])}
        try:
            rows = json.loads(run(["ubus", "call", "network.interface", "dump"], 3))["interface"]
            for row in rows:
                section = row["interface"]
                proto = row.get("proto")
                device = row.get("l3_device")
                if section == "wan":
                    sample["wan"] = {k: row.get(k) for k in ("up", "pending", "uptime", "l3_device", "device")}
                    if not device and proto == "pppoe":
                        device = "pppoe-wan"
                    if isinstance(device, str) and device.startswith("pppoe-") and NETWORK_NAME.fullmatch(device):
                        sample["internet_interface"] = device
                        network[device] = self.interface_state(row, "wan")
                elif section.casefold() in iptv_sections or "iptv" in section.casefold():
                    name = device or (f"pppoe-{section}" if proto == "pppoe" else section)
                    if NETWORK_NAME.fullmatch(name) and not re.fullmatch(r"eth\d+", name):
                        network[name] = {**self.interface_state(row, "iptv"), "iptv": True}
                elif proto == "wireguard":
                    name = device or section
                    if NETWORK_NAME.fullmatch(name):
                        network[name] = self.interface_state(row, "wireguard")
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
            sample["errors"]["wan"] = str(exc)
            try:
                row = json.loads(run(["ubus", "call", "network.interface.wan", "status"], 3))
                sample["wan"] = {k: row.get(k) for k in ("up", "pending", "uptime", "l3_device", "device")}
                if row.get("l3_device") == "pppoe-wan" or row.get("proto") == "pppoe" and not row.get("l3_device"):
                    sample["internet_interface"] = "pppoe-wan"
                    network["pppoe-wan"] = self.interface_state(row, "wan")
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                pass

        if shutil.which("wg"):
            try:
                names = run(["wg", "show", "interfaces"], 2).split()
                for name in names:
                    if NETWORK_NAME.fullmatch(name):
                        network.setdefault(name, {"kind": "wireguard"})
                if names:
                    self.wireguard_handshakes(network)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                pass

        luci_devices = {}
        try:
            luci_devices = json.loads(run(["ubus", "call", "luci-rpc", "getNetworkDevices"], 2))
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            pass
        for name, record in network.items():
            self.link_counters(name, record, luci_devices.get(name, {}).get("stats", {}))
        sample["network"] = network
        self.bandwidth_interfaces = tuple(name for name, record in network.items()
                                          if record.get("ifindex") and not record.get("iptv")
                                          and (name == sample.get("internet_interface")
                                               or record.get("kind") == "wireguard"))
        self.sample_optional_counters(sample, "xray_stats", self.xray_counters)
        self.sample_proxy_traffic(sample)
        self.sample_optional_counters(sample, "forwarded_traffic", self.forwarded_counters)

    @staticmethod
    def interface_state(row, kind):
        state = "up" if row.get("up") else "down" if row.get("up") is False else "unknown"
        if row.get("pending"):
            state = "pending"
        return {"kind": kind, "operstate": state, "device": row.get("device")}

    @staticmethod
    def link_counters(name, record, luci_stats):
        base = Path("/sys/class/net") / name
        try:
            state = (base / "operstate").read_text().strip()
            record["ifindex"] = int((base / "ifindex").read_text())
            if state != "unknown" or "operstate" not in record:
                record["operstate"] = state
        except (OSError, ValueError):
            record.setdefault("operstate", "missing")
            return
        for key, file in (("carrier", "carrier"), ("speed_mbps", "speed"),
                          *((key, "statistics/" + key) for key in (
                              "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"))):
            try:
                value = luci_stats.get(key)
                if key in ("carrier", "speed_mbps") or type(value) is not int or value < 0:
                    value = int((base / file).read_text())
                if value >= 0:
                    record[key] = bool(value) if key == "carrier" else value
            except (OSError, ValueError):
                # Link state can change while sysfs is being read.
                pass

    @staticmethod
    def wireguard_handshakes(network):
        handshakes = {}
        for line in run(["wg", "show", "all", "latest-handshakes"], 2).splitlines():
            name, _, epoch = line.split()
            handshakes[name] = max(handshakes.get(name, 0), int(epoch))
        for name, epoch in handshakes.items():
            if epoch > 0 and network.get(name, {}).get("kind") == "wireguard":
                network[name]["last_handshake_at"] = dt.datetime.fromtimestamp(epoch, UTC).isoformat()

    def sample_optional_counters(self, sample, key, reader):
        config = self.cfg.get(key)
        if config:
            try:
                sample["network"].update(reader(config))
            except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
                sample["errors"][key] = str(exc)[:200]

    @staticmethod
    def xray_counters(config):
        server = config["server"]
        match = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})", server)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("Xray StatsService must use a loopback address")
        tags = {tag for tag in config["outbounds"][:16] if COUNTER_NAME.fullmatch(tag) and "iptv" not in tag.casefold()}
        if not tags:
            return {}
        stats = json.loads(run(["xray", "api", "statsquery", f"--server={server}", "-pattern", "outbound>>>"], 4))
        counters = {}
        for row in stats.get("stat", []):
            parts = row["name"].split(">>>")
            if len(parts) == 4 and parts[0] == "outbound" and parts[1] in tags and parts[2] == "traffic":
                key = {"uplink": "tx_bytes", "downlink": "rx_bytes"}.get(parts[3])
                value = int(row.get("value", 0))
                if key and value >= 0:
                    counters.setdefault("xray:" + parts[1], {"kind": "xray", "operstate": "up"})[key] = value
        return counters

    def sample_proxy_traffic(self, sample):
        proxy = sample["network"].get("xray:proxy", {})
        rx, tx = proxy.get("rx_bytes"), proxy.get("tx_bytes")
        if type(rx) is not int or type(tx) is not int:
            self.last_proxy_counters = None
            return
        try:
            pid, = run(["pidof", "xray"], 2).split()
            # starttime distinguishes a restarted Xray even if both counters have already increased.
            started = Path(f"/proc/{int(pid)}/stat").read_text().rpartition(")")[2].split()[19]
        except (OSError, ValueError, IndexError, RuntimeError, subprocess.TimeoutExpired):
            self.last_proxy_counters = None
            return
        previous = self.last_proxy_counters
        current = (pid, started, rx, tx)
        self.last_proxy_counters = current
        if previous and previous[:2] == current[:2] and rx >= previous[2] and tx >= previous[3]:
            sample["proxy_traffic"] = {"rx_bytes": rx - previous[2], "tx_bytes": tx - previous[3]}

    @staticmethod
    def forwarded_counters(config):
        pairs = [item for item in config[:16] if item.get("iptv_excluded") is True]
        if not pairs:
            return {}
        document = json.loads(run(["nft", "-j", "-a", "list", "counters"], 4))
        counters = {}
        for entry in document["nftables"]:
            row = entry.get("counter")
            if row:
                counters[(row["family"], row["table"], row["name"])] = row
        results = {}
        for pair in pairs:
            name = pair["name"]
            if not COUNTER_NAME.fullmatch(name) or "iptv" in name.casefold():
                continue
            key = (pair.get("family", "inet"), pair["table"])
            rx = counters.get((*key, pair["rx"]))
            tx = counters.get((*key, pair["tx"]))
            if rx and tx and pair["rx"] != pair["tx"]:
                results["forwarded:" + name] = {
                    "kind": "forwarded", "operstate": "up", "iptv_excluded": True,
                    "rx_bytes": rx["bytes"], "tx_bytes": tx["bytes"],
                    "counter_id": f"{key[0]}/{key[1]}:{pair['rx']}:{rx.get('handle')}:{pair['tx']}:{tx.get('handle')}",
                }
        return results

    def schedule_bandwidth(self, tick):
        if (self.cfg.get("luci_realtime", True) and self.bandwidth_interfaces and tick >= self.next_bandwidth_scan
                and (self.bandwidth_worker is None or not self.bandwidth_worker.is_alive())):
            self.next_bandwidth_scan = tick + 3
            self.bandwidth_worker = threading.Thread(target=self.capture_bandwidth,
                args=(self.bandwidth_interfaces[:4],), name="luci-bandwidth", daemon=True)
            self.bandwidth_worker.start()

    def capture_bandwidth(self, names):
        epoch = int(time.time())
        end = epoch // 3 * 3
        payload = {}
        for name in names:
            try:
                request = json.dumps({"mode": "interface", "device": name})
                rows = json.loads(run(["ubus", "call", "luci", "getRealtimeStats", request], 2))["result"]
                windows = self.bandwidth_windows(rows, end)
                if windows:
                    payload[name] = {"interfaceName": name, "from": self.epoch_iso(end - 180),
                                     "to": self.epoch_iso(end), "windowSeconds": 3, "scope": "luci",
                                     "mayIncludeIptv": False, "windows": windows}
            except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.TimeoutExpired):
                continue
        try:
            atomic_json(self.root / "state/latest-bandwidth.json",
                        {"sampledAt": self.epoch_iso(epoch), "interfaces": payload})
        except OSError as exc:
            print(f"r86s-monitor LuCI bandwidth snapshot failed: {exc}", flush=True)

    @staticmethod
    def epoch_iso(epoch):
        return dt.datetime.fromtimestamp(epoch, UTC).isoformat()

    @classmethod
    def bandwidth_windows(cls, rows, end):
        # LuCI returns time, RX bytes, RX packets, TX bytes and TX packets.
        values = {row[0]: (row[1], row[3]) for row in rows if isinstance(row, list) and len(row) >= 5
                  and all(type(row[index]) is int and row[index] >= 0 for index in (0, 1, 3))
                  and end - 190 <= row[0] <= end}
        points = sorted(values.items())
        bins = {}
        for (start, (old_rx, old_tx)), (stop, (new_rx, new_tx)) in zip(points, points[1:]):
            bucket = (stop - 1) // 3 * 3
            if bucket < end - 180 or not 0 < stop - start <= 3 or new_rx < old_rx or new_tx < old_tx:
                continue
            if start < bucket:
                continue  # A gap spanning two buckets cannot be attributed accurately.
            window = bins.setdefault(bucket, {"start": cls.epoch_iso(bucket), "rxBytes": 0, "txBytes": 0,
                                               "sampleCount": 0, "durationSeconds": 0})
            window["rxBytes"] += new_rx - old_rx
            window["txBytes"] += new_tx - old_tx
            window["sampleCount"] += 1
            window["durationSeconds"] += stop - start
        return list(bins.values())

    def filesystem_usage(self, errors):
        mounts = {}
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            entry, separator, filesystem = line.partition(" - ")
            if separator:
                fields = entry.split()
                root, target = (re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), field)
                                for field in fields[3:5])
                kind, device, options = filesystem.split(maxsplit=2)
                mounts[target] = (fields[2], device, root, kind, options)
        results = {}
        for mount in dict.fromkeys(("/overlay", "/docker", "/mnt", self.cfg["mount"], "/")):
            if mount not in mounts:
                # Optional data disks can be absent. A directory on the root filesystem is not its own mount.
                continue
            try:
                filesystem_id, device, mount_root, kind, options = mounts[mount]
                stat_device = os.stat(mount).st_dev
                usage = shutil.disk_usage(mount)
                if filesystem_id != f"{os.major(stat_device)}:{os.minor(stat_device)}":
                    raise OSError("mount changed during sampling")
                if mount == "/" and kind == "overlay":
                    upperdir = next((part.removeprefix("upperdir=") for part in options.split(",")
                                     if part.startswith("upperdir=")), "")
                    backing = results.get("/overlay")
                    if backing and (upperdir == "/overlay" or upperdir.startswith("/overlay/")):
                        # The root overlay and its writable backing show the same disk space.
                        results[mount] = {**backing, "mount_root": mount_root, "device": device}
                    continue
                results[mount] = {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free,
                                  "filesystem_id": filesystem_id, "device": device, "mount_root": mount_root}
            except OSError as exc:
                errors[mount] = str(exc)
        return results

    def directory_snapshot(self):
        previous = list(self.directory_usage.values())
        tick = time.monotonic()
        if tick >= self.next_directory_scan and (self.directory_worker is None or not self.directory_worker.is_alive()):
            self.next_directory_scan = tick + DIRECTORY_INTERVAL_SECONDS
            self.directory_worker = threading.Thread(target=self.measure_directories, name="directory-usage", daemon=True)
            self.directory_worker.start()
        return previous

    def measure_directories(self):
        mount = Path(self.cfg["mount"])
        configured = self.cfg.get("directory_paths", [str(mount / "oracle/oradata"), str(self.root)])
        results = self.directory_usage.copy()
        for path in dict.fromkeys(configured):
            directory = Path(path)
            if not directory.is_absolute() or not directory.is_dir() or directory.is_symlink():
                results.pop(path, None)
                continue
            try:
                kib = int(run(["du", "-s", "-k", "-x", path], DIRECTORY_TIMEOUT_SECONDS).split(maxsplit=1)[0])
                results[path] = {"path": path, "used_bytes": kib * 1024, "measured_at": now()}
            except (IndexError, OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                # Keep the last complete measurement and its original timestamp after a scan failure.
                continue
        self.directory_usage = results

    def seal(self, folder=None):
        folder = folder or self.active
        meta = load_json(folder / "metadata.json", {})
        for part in ("ready", "sent"):
            existing = self.root / "batches" / part / (folder.name + ".tar.gz")
            if existing.exists():
                with tarfile.open(existing, "r:gz") as archive:
                    recorded = json.load(archive.extractfile("manifest.json"))
                    if recorded.get("batch_id") != folder.name:
                        raise RuntimeError("existing batch identity mismatch; staging retained")
                    for member, expected in recorded["files"].items():
                        data = archive.extractfile(member).read()
                        if hashlib.sha256(data).hexdigest() != expected["sha256"]:
                            raise RuntimeError("existing batch checksum mismatch; staging retained")
                shutil.rmtree(folder)
                return existing
        counts = collections.Counter()
        categories = collections.Counter()
        log_summary = {"critical_logs": {}, "cloudflare_links": {}, "cloudflare_origins": {}}
        samples = []
        for file_name in ("events.jsonl", "metrics.jsonl"):
            path = folder / file_name
            if not path.exists():
                path.touch()
            with path.open("rb+") as handle:
                valid_end = 0
                for line in handle:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        break
                    counts[file_name] += 1
                    valid_end += len(line)
                    if file_name == "events.jsonl":
                        categories[row.get("category", "unknown")] += 1
                        summarize_log_event(log_summary, row)
                    else:
                        samples.append(row)
                handle.truncate(valid_end)
                handle.flush()
                os.fsync(handle.fileno())
        if not sum(counts.values()):
            shutil.rmtree(folder)
            return None
        def values(function):
            found = []
            for sample in samples:
                try:
                    value = function(sample)
                    if value is not None:
                        found.append(value)
                except (KeyError, ValueError):
                    pass
            return found
        cpu = values(lambda s: s.get("cpu_percent"))
        mem = values(lambda s: s["memory"]["MemAvailable"])
        temps = values(lambda s: max(s["temperatures_c"].values(), default=None))
        summary = {**meta, "sealed_at": now(), "events": counts["events.jsonl"], "samples": len(samples), "categories": dict(categories),
                   "cpu_max_percent": max(cpu, default=None), "memory_available_min_bytes": min(mem, default=None), "temperature_max_c": max(temps, default=None),
                   "first_sample_at": samples[0]["sampled_at"] if samples else None, "last_sample_at": samples[-1]["sampled_at"] if samples else None,
                   "sample_errors": sum(bool(s.get("errors")) for s in samples)}
        duration = max(0, (dt.datetime.fromisoformat(summary["sealed_at"]) - dt.datetime.fromisoformat(meta["created_at"])).total_seconds())
        summary.update({"window_seconds": round(duration, 3), "sample_interval_seconds": self.cfg["sample_seconds"],
                        "expected_samples": max(1, int(duration // self.cfg["sample_seconds"]))})
        summary["summary_calculation_version"] = 2
        summary["missing_samples_estimate"] = max(0, summary["expected_samples"] - len(samples))
        if samples:
            last = samples[-1]
            summary["alert_sample"] = {
                "wan_up": last.get("wan", {}).get("up"),
                "wan_uptime": last.get("wan", {}).get("uptime"),
                "ipv6": last.get("wan_ipv6"),
                "resources": resource_extremes(samples),
                "log_summary": log_summary,
            }
        atomic_json(folder / "summary.json", summary)
        files = {}
        for file_name in ("events.jsonl", "metrics.jsonl", "summary.json"):
            path = folder / file_name
            files[file_name] = {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        manifest = {**meta, "sealed_at": summary["sealed_at"], "files": files, "counts": dict(counts), "format_version": 1}
        atomic_json(folder / "manifest.json", manifest)
        ready = self.root / "batches/ready" / (folder.name + ".tar.gz")
        temporary = ready.with_suffix(".tmp")
        with tarfile.open(temporary, "w:gz", compresslevel=3) as archive:
            for file_name in ("events.jsonl", "metrics.jsonl", "summary.json", "manifest.json"):
                archive.add(folder / file_name, arcname=file_name, recursive=False)
        with temporary.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(temporary, ready)
        fsync_dir(ready.parent)
        shutil.rmtree(folder)
        return ready

    def collect(self):
        lock = Path("/var/run/r86s-monitor-collect.lock").open("w")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.initialise()
        from client_traffic import ClientTraffic, export_service_domains
        from xray_capture import XrayCapture
        self.xray_capture = XrayCapture(self.root, self.cfg, atomic_json, run)
        self.client_traffic = ClientTraffic(self.cfg, self.root)
        try:
            export_service_domains(self.cfg.get("geosite_file", "/usr/share/xray/geosite.dat"),
                                   self.root / "state/service-geosite.tsv")
        except (OSError, ValueError, TypeError) as exc:
            print(f"r86s-monitor: GeoSite export unavailable: {exc}", file=sys.stderr)
        next_sample = next_discover = next_cleanup = next_xray = 0
        failures = 0
        while not STOP:
            try:
                self.guard()
                tick = time.monotonic()
                self.client_traffic.events()
                if tick >= next_discover:
                    self.discover()
                    next_discover = tick + 60
                for source in self.sources:
                    self.tail(*source)
                atomic_json(self.root / "state/cursors.json", self.cursors)
                if tick >= next_sample:
                    self.sample()
                    next_sample = tick + self.cfg["sample_seconds"]
                if tick >= next_xray:
                    try:
                        self.xray_capture.maintain()
                    except (OSError, ValueError) as exc:
                        print(f"r86s-monitor Xray log rotation: {exc}", flush=True)
                    next_xray = tick + 60
                self.schedule_bandwidth(tick)
                active_size = sum(p.stat().st_size for p in self.active.glob("*.jsonl"))
                if tick - self.batch_start >= self.cfg["batch_seconds"] or active_size >= 8 * 1024 * 1024 or Path("/var/run/r86s-monitor-seal").exists():
                    self.seal()
                    self.new_batch()
                    Path("/var/run/r86s-monitor-seal").unlink(missing_ok=True)
                if tick >= next_cleanup:
                    prune(self.root, self.cfg["retention_days"], self.cfg.get("oracle_managed_retention", False))
                    self.cursors = {k: v for k, v in self.cursors.items() if v.get("last_seen", 0) > time.time() - 31 * 86400}
                    next_cleanup = tick + 3600
                atomic_json("/tmp/r86s-monitor-status.json", {"updated_at": now(), "status": "running", "active_batch": self.active.name, "sources": len(self.sources), "docker_discovery_error": self.docker_error})
                failures = 0
            except Exception as exc:
                failures += 1
                atomic_json("/tmp/r86s-monitor-status.json", {"updated_at": now(), "status": "error", "error": str(exc)})
                if failures == 1 or failures % 60 == 0:
                    print(f"r86s-monitor capture error: {exc}", flush=True)
            time.sleep(2)
        self.client_traffic.dns.close()
        self.guard()
        self.seal()

    def upload_once(self):
        self.guard()
        for archive in sorted((self.root / "batches/ready").glob("r86s-*.tar.gz"))[:12]:
            batch_id = archive.name.removesuffix(".tar.gz")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            size = archive.stat().st_size
            with archive.open("rb") as handle:
                proc = subprocess.run(["ssh", "-F", self.cfg["ssh_config"], "r86s-aws", f"receive {batch_id} {digest} {size}"], stdin=handle, capture_output=True, timeout=90)
            if proc.returncode:
                raise RuntimeError("AWS upload failed: " + proc.stderr.decode(errors="replace")[:240])
            ack = json.loads(proc.stdout)
            if ack.get("batch_id") != batch_id or ack.get("sha256") != digest or ack.get("status") not in ("accepted", "duplicate"):
                raise RuntimeError("AWS acknowledgement mismatch")
            atomic_json(self.root / "state" / (batch_id + ".ack.json"), ack)
            os.replace(archive, self.root / "batches/sent" / archive.name)
            fsync_dir(self.root / "batches/sent")
            atomic_json(self.root / "state/latest-upload.json", {**ack, "confirmed_at": now()})

    def upload(self):
        lock = Path("/var/run/r86s-monitor-upload.lock").open("w")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        next_upload = 0
        while not STOP:
            tick = time.monotonic()
            trigger = Path("/var/run/r86s-monitor-upload-now")
            if tick >= next_upload or trigger.exists():
                try:
                    self.upload_once()
                    # Batches are created every 300s; ship promptly after sealing,
                    # rather than letting two independent 300s timers add latency.
                    next_upload = time.monotonic() + 10
                    trigger.unlink(missing_ok=True)
                    atomic_json("/tmp/r86s-monitor-upload-status.json",
                                {"updated_at": now(), "status": "running"})
                except Exception as exc:
                    atomic_json("/tmp/r86s-monitor-upload-status.json",
                                {"updated_at": now(), "status": "error", "upload_error": str(exc)})
                    next_upload = time.monotonic() + 60
                    print(f"r86s-monitor upload: {exc}", flush=True)
            time.sleep(2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("collect", "upload", "check", "upload-once"))
    parser.add_argument("--config", default="/etc/r86s-monitor/config.json")
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text())
    monitor = Monitor(config)
    if args.mode == "check":
        monitor.guard()
        print(json.dumps({"mounted": True, "root": str(monitor.root), "boot_id": monitor.boot}))
    elif args.mode == "upload-once":
        lock = Path("/var/run/r86s-monitor-upload.lock").open("w")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        monitor.upload_once()
    else:
        getattr(monitor, args.mode)()


if __name__ == "__main__":
    def stop(signum, frame):
        global STOP
        STOP = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    main()
