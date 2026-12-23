import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import time
import unittest
from types import SimpleNamespace

import monitor
import receive


class MonitoringSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="r86s-monitor-test-")
        self.root = Path(self.temp.name) / "local"
        for part in ("batches/building", "batches/ready", "batches/sent", "state", "raw", "metrics"):
            (self.root / part).mkdir(parents=True, exist_ok=True)
        self.agent = monitor.Monitor({"root": str(self.root), "host_id": "test", "sample_seconds": 30, "retention_days": 30})
        self.agent.new_batch()
        receive.ROOT = Path(self.temp.name) / "cloud"
        for part in ("incoming", "archive", "summaries", "acknowledgements"):
            (receive.ROOT / part).mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.temp.cleanup()

    def events(self):
        path = self.agent.active / "events.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def make_batch(self):
        self.agent.append("raw/test/events.jsonl", [{"event_id": "one", "category": "kernel", "raw": "test"}], "events.jsonl")
        return self.agent.seal()

    def test_rotation_tracks_inode_not_filename(self):
        current = self.root / "current.log"
        current.write_text("first\n")
        self.agent.tail("system", str(current))
        old = self.root / "current.log.old"
        current.rename(old)
        current.write_text("second\n")
        self.agent.tail("system", str(old))
        self.agent.tail("system", str(current))
        self.assertEqual([e["raw"] for e in self.events()], ["first", "second"])

    def test_docker_opt_out_performs_no_docker_calls(self):
        original_run = monitor.run
        def forbidden(*args, **kwargs):
            raise AssertionError("Docker must not be called when disabled")
        monitor.run = forbidden
        try:
            self.agent.discover()
        finally:
            monitor.run = original_run
        self.assertFalse(any(s[0].startswith("docker:") for s in self.agent.sources))

    def test_partial_line_is_not_committed_early(self):
        path = self.root / "partial.log"
        path.write_bytes(b"first\npart")
        self.agent.tail("system", str(path))
        with path.open("ab") as f:
            f.write(b"ial\n")
        self.agent.tail("system", str(path))
        self.assertEqual([e["raw"] for e in self.events()], ["first", "partial"])

    def test_replay_has_stable_event_id(self):
        path = self.root / "replay.log"
        path.write_text("same record\n")
        self.agent.tail("system", str(path))
        original = self.events()[0]["event_id"]
        self.agent.cursors = {}
        self.agent.tail("system", str(path))
        self.assertEqual(self.events()[1]["event_id"], original)

    def test_failed_destination_does_not_advance_cursor(self):
        path = self.root / "failure.log"
        path.write_text("first\n")
        self.agent.tail("system", str(path))
        saved = json.loads(json.dumps(self.agent.cursors))
        with path.open("a") as f:
            f.write("second\n")
        original_append = self.agent.append
        def fail(*args):
            raise OSError("simulated full disk")
        self.agent.append = fail
        with self.assertRaises(OSError):
            self.agent.tail("system", str(path))
        self.agent.append = original_append
        self.assertEqual(self.agent.cursors, saved)

    def test_sealed_manifest_checksums(self):
        archive = self.make_batch()
        manifest, summary = receive.verify(archive, archive.name.removesuffix(".tar.gz"))
        self.assertEqual(summary["events"], 1)
        self.assertEqual(manifest["counts"]["events.jsonl"], 1)

    def test_five_minute_sealing_jitter_does_not_report_missing_sample(self):
        metadata_path = self.agent.active / "metadata.json"
        metadata = json.loads(metadata_path.read_text())
        metadata["created_at"] = "2026-11-16T00:00:00+00:00"
        monitor.atomic_json(metadata_path, metadata)
        rows = [{"sampled_at": f"2026-11-16T00:0{i//2}:{(i%2)*30:02d}+00:00", "errors": {}} for i in range(10)]
        self.agent.append("metrics/test.jsonl", rows, "metrics.jsonl")
        original = monitor.now
        monitor.now = lambda: "2026-11-16T00:05:00.807+00:00"
        try:
            ready = self.agent.seal()
        finally:
            monitor.now = original
        _, summary = receive.verify(ready, ready.name.removesuffix(".tar.gz"))
        self.assertEqual(summary["expected_samples"], 10)
        self.assertEqual(summary["missing_samples_estimate"], 0)

    def test_crash_after_publication_keeps_identical_archive(self):
        building = self.agent.active
        # Simulate the crash interval after publishing ready and before staging deletion.
        original_rmtree = monitor.shutil.rmtree
        monitor.shutil.rmtree = lambda path: None
        try:
            ready = self.make_batch()
        finally:
            monitor.shutil.rmtree = original_rmtree
        before = ready.read_bytes()
        self.agent.seal(building)
        self.assertEqual(ready.read_bytes(), before)
        self.assertFalse(building.exists())

    def test_upload_accept_and_duplicate(self):
        archive = self.make_batch()
        payload = archive.read_bytes()
        batch_id = archive.name.removesuffix(".tar.gz")
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(receive.accept(batch_id, digest, len(payload), io.BytesIO(payload))["status"], "accepted")
        # Verify a lost acknowledgement can be recovered without duplication.
        (receive.ROOT / "summaries" / (batch_id + ".json")).unlink()
        self.assertEqual(receive.accept(batch_id, digest, len(payload), io.BytesIO(payload))["status"], "duplicate")
        self.assertTrue((receive.ROOT / "summaries" / (batch_id + ".json")).exists())
        self.assertEqual(len(list((receive.ROOT / "archive").iterdir())), 1)

    def test_bad_upload_is_not_acknowledged(self):
        archive = self.make_batch()
        payload = archive.read_bytes()
        batch_id = archive.name.removesuffix(".tar.gz")
        with self.assertRaises(ValueError):
            receive.accept(batch_id, "0" * 64, len(payload), io.BytesIO(payload))
        self.assertEqual(list((receive.ROOT / "archive").iterdir()), [])
        self.assertEqual(list((receive.ROOT / "incoming").iterdir()), [])

    def test_sender_preserves_batch_when_acknowledgement_is_wrong(self):
        archive = self.make_batch()
        self.agent.guard = lambda: None
        self.agent.cfg["ssh_config"] = "test-only"
        original = monitor.subprocess.run
        monitor.subprocess.run = lambda *a, **k: SimpleNamespace(returncode=0, stdout=b'{"batch_id":"wrong","sha256":"wrong","status":"accepted"}', stderr=b'')
        try:
            with self.assertRaises(RuntimeError):
                self.agent.upload_once()
        finally:
            monitor.subprocess.run = original
        self.assertTrue(archive.exists())
        self.assertEqual(list((self.root / "batches/sent").iterdir()), [])

    def test_sender_moves_batch_only_after_verified_acknowledgement(self):
        archive = self.make_batch()
        data = archive.read_bytes()
        batch_id = archive.name.removesuffix(".tar.gz")
        digest = hashlib.sha256(data).hexdigest()
        self.agent.guard = lambda: None
        self.agent.cfg["ssh_config"] = "test-only"
        original = monitor.subprocess.run
        def accepted(*args, **kwargs):
            self.assertEqual(kwargs["stdin"].read(), data)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"batch_id": batch_id, "sha256": digest, "status": "accepted"}).encode(), stderr=b'')
        monitor.subprocess.run = accepted
        try:
            self.agent.upload_once()
        finally:
            monitor.subprocess.run = original
        self.assertFalse(archive.exists())
        self.assertTrue((self.root / "batches/sent" / archive.name).exists())
        self.assertEqual(json.loads((self.root / "state/latest-upload.json").read_text())["sha256"], digest)

    def test_rejects_traversal_and_nonregular_archive_members(self):
        archive = Path(self.temp.name) / "bad.tar.gz"
        with tarfile.open(archive, "w:gz") as f:
            entry = tarfile.TarInfo("../outside")
            entry.size = 1
            f.addfile(entry, io.BytesIO(b"x"))
        with self.assertRaises(ValueError):
            receive.verify(archive, "test")

    def test_retention_preserves_pending_and_external_symlinks(self):
        old = time.time() - 40 * 86400
        expired = self.root / "raw/expired.jsonl"
        expired.write_text("old")
        os.utime(expired, (old, old))
        pending = self.root / "batches/ready/pending.tar.gz"
        pending.write_text("must remain")
        os.utime(pending, (old, old))
        external = Path(self.temp.name) / "outside.txt"
        external.write_text("must remain")
        os.utime(external, (old, old))
        (self.root / "raw/external-link").symlink_to(external)
        monitor.prune(self.root, 30)
        self.assertFalse(expired.exists())
        self.assertTrue(pending.exists())
        self.assertTrue(external.exists())

    def test_oracle_managed_retention_preserves_unconfirmed_local_history(self):
        old = time.time() - 40 * 86400
        raw = self.root / "raw/expired.jsonl"
        archive = self.root / "batches/sent/r86s-example.tar.gz"
        ack = self.root / "state/r86s-example.ack.json"
        orphan_ack = self.root / "state/r86s-orphan.ack.json"
        snapshot = self.root / "snapshots/old.json"
        snapshot.parent.mkdir()
        for path in (raw, archive, ack, orphan_ack, snapshot):
            path.write_text("old")
            os.utime(path, (old, old))

        monitor.prune(self.root, 30, oracle_managed=True)

        self.assertTrue(raw.exists())
        self.assertTrue(archive.exists())
        self.assertTrue(ack.exists())
        self.assertFalse(orphan_ack.exists())
        self.assertFalse(snapshot.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
