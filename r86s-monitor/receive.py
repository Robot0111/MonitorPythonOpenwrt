#!/usr/bin/python3
"""Forced SSH command: accepts bounded, checksummed R86S archives only."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import tarfile
import tempfile
import time

ROOT = Path(os.environ.get("R86S_RECEIVE_ROOT", "/srv/r86s-monitor"))
MAX_BYTES = 64 * 1024 * 1024
MEMBERS = {"events.jsonl", "metrics.jsonl", "summary.json", "manifest.json"}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def fsync_dir(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, data):
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w") as handle:
        json.dump(data, handle, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    fsync_dir(path.parent)


def verify(path, batch_id):
    with tarfile.open(path, "r:gz") as archive:
        found = set()
        data = {}
        total = 0
        for member in archive:
            if member.name not in MEMBERS or member.name in found or not member.isfile():
                raise ValueError("unexpected, duplicate or non-regular archive member")
            total += member.size
            if member.size > 32 * 1024 * 1024 or total > 64 * 1024 * 1024:
                raise ValueError("expanded archive exceeds limit")
            data[member.name] = archive.extractfile(member).read(member.size + 1)
            found.add(member.name)
        if found != MEMBERS:
            raise ValueError("archive is missing required files")
    manifest = json.loads(data["manifest.json"])
    if manifest.get("batch_id") != batch_id or set(manifest.get("files", {})) != MEMBERS - {"manifest.json"}:
        raise ValueError("manifest identity or member list mismatch")
    for name, expected in manifest["files"].items():
        if len(data[name]) != expected["bytes"] or hashlib.sha256(data[name]).hexdigest() != expected["sha256"]:
            raise ValueError("manifest checksum mismatch")
    summary = json.loads(data["summary.json"])
    if summary.get("batch_id") != batch_id:
        raise ValueError("summary batch mismatch")
    return manifest, summary


def accept(batch_id, digest, size, stream):
    if not re.fullmatch(r"r86s-\d{8}T\d{6}Z-[a-f0-9]{12}", batch_id):
        raise ValueError("invalid batch ID")
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or not 0 < size <= MAX_BYTES:
        raise ValueError("invalid checksum or archive size")
    if shutil.disk_usage(ROOT).free < 1024 * 1024 * 1024:
        raise RuntimeError("cloud free space below 1GiB")
    destination = ROOT / "archive" / (batch_id + ".tar.gz")
    if destination.exists():
        if hashlib.sha256(destination.read_bytes()).hexdigest() != digest:
            raise ValueError("batch ID already exists with different contents")
        # Consume input so SSH does not terminate an active upload with SIGPIPE.
        remaining = size
        repeated_hash = hashlib.sha256()
        while remaining:
            chunk = stream.read(min(1048576, remaining))
            if not chunk:
                raise ValueError("truncated duplicate upload")
            remaining -= len(chunk)
            repeated_hash.update(chunk)
        if repeated_hash.hexdigest() != digest:
            raise ValueError("duplicate upload checksum mismatch")
        _, summary = verify(destination, batch_id)
        atomic_json(ROOT / "summaries" / (batch_id + ".json"), {**summary, "cloud_received_at": now()})
        ack = {"batch_id": batch_id, "sha256": digest, "status": "duplicate", "received_at": now()}
        atomic_json(ROOT / "acknowledgements" / (batch_id + ".json"), ack)
        atomic_json(ROOT / "latest-upload.json", ack)
        return ack
    fd, temporary_name = tempfile.mkstemp(prefix=batch_id + ".", suffix=".part", dir=ROOT / "incoming")
    temporary = Path(temporary_name)
    try:
        checksum = hashlib.sha256()
        remaining = size
        with os.fdopen(fd, "wb") as handle:
            while remaining:
                chunk = stream.read(min(1048576, remaining))
                if not chunk:
                    raise ValueError("truncated upload")
                handle.write(chunk)
                checksum.update(chunk)
                remaining -= len(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        if checksum.hexdigest() != digest:
            raise ValueError("upload checksum mismatch")
        manifest, summary = verify(temporary, batch_id)
        os.replace(temporary, destination)
        fsync_dir(destination.parent)
        atomic_json(ROOT / "summaries" / (batch_id + ".json"), {**summary, "cloud_received_at": now()})
        ack = {"batch_id": batch_id, "sha256": digest, "status": "accepted", "received_at": now(), "bytes": size}
        atomic_json(ROOT / "acknowledgements" / (batch_id + ".json"), ack)
        atomic_json(ROOT / "latest-upload.json", ack)
        return ack
    finally:
        temporary.unlink(missing_ok=True)


def cleanup():
    root = ROOT.resolve()
    cutoff = time.time() - 30 * 86400
    removed = 0
    for part in ("archive", "summaries", "acknowledgements", "incoming"):
        folder = root / part
        for path in folder.iterdir():
            if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root) and path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
    atomic_json(root / "last-cleanup.json", {"at": now(), "removed": removed})


def ddns_observation():
    try:
        state = json.loads((ROOT / "alerts-state.json").read_text())
        if not isinstance(state.get("domain"), str) or not isinstance(state.get("aaaa", []), list):
            return None
        checked = dt.datetime.fromtimestamp(state["dns_checked_at"], dt.timezone.utc)
    except (AttributeError, KeyError, OSError, OverflowError, TypeError, ValueError):
        return None
    return {"domain": state["domain"], "checkedAt": checked.isoformat(),
            "addresses": state.get("aaaa", []), "error": state.get("dns_error")}


def main():
    os.umask(0o077)
    import signal
    signal.alarm(120)
    if sys.argv[1:] == ["--cleanup"]:
        cleanup()
        return
    parts = shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    if len(parts) == 2 and parts[0] == "heartbeat" and re.fullmatch(r"[a-f0-9-]{36}", parts[1]):
        result = {"received_at": now(), "boot_id": parts[1], "host_id": "r86s"}
        atomic_json(ROOT / "heartbeat.json", result)
    elif len(parts) == 4 and parts[0] == "receive":
        result = accept(parts[1], parts[2], int(parts[3]), sys.stdin.buffer)
        dns = ddns_observation()
        if dns is not None:
            result["ddns"] = dns
    else:
        raise ValueError("only receive and heartbeat commands are permitted")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("r86s receiver: " + str(exc), file=sys.stderr)
        sys.exit(1)
