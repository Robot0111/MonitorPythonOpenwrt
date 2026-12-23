"""Maintain the private Xray source logs on the guarded monitoring disk."""
import datetime as dt
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time


LOG_NAMES = ("access.log", "error.log")
RETENTION_SECONDS = 60 * 86_400
ROTATE_BYTES = 64 << 20
COPY_BLOCK = 1 << 20
MAX_COPY_GROWTH = 4 << 20
ARCHIVE_NAME = re.compile(r"(access\.log|error\.log)\.r86s-(\d+)-(\d+)(\.gz)?")
LOOPBACK = re.compile(r"(?:127\.0\.0\.1|\[::1\]):(\d{1,5})")


class XrayCapture:
    def __init__(self, root, config, write_json, run):
        self.root = root.resolve()
        self.directory = self.root / "capture/xray"
        self.state_file = self.root / "state/xray-log-retention.json"
        self.config = config
        self.write_json = write_json
        self.run = run

    def paths(self, name):
        """Return recognised archive files and the current log."""
        if name not in LOG_NAMES or not self.directory_ready():
            return []
        archives = []
        for path in self.directory.iterdir():
            match = ARCHIVE_NAME.fullmatch(path.name)
            if match and match[1] == name and self.file_info(path) is not None:
                archives.append((int(match[2]), path))
        active = self.directory / name
        result = [path for _, path in sorted(archives)]
        if self.file_info(active) is not None:
            result.append(active)
        return result

    def managed(self, path):
        return path.parent == self.directory and any(
            path.name == name or path.name.startswith((name + ".", "." + name + ".")) for name in LOG_NAMES
        )

    def directory_ready(self):
        try:
            return (self.directory.is_dir() and self.directory.resolve() == self.directory
                    and self.directory.stat().st_dev == self.root.stat().st_dev)
        except OSError:
            return False

    @staticmethod
    def file_info(path):
        try:
            details = path.lstat()
            return details if stat.S_ISREG(details.st_mode) and details.st_nlink == 1 else None
        except FileNotFoundError:
            return None

    def maintain(self):
        if not self.directory_ready():
            return
        now = int(time.time())
        today = self.local_day(now)
        try:
            state = json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            state = {}
        previously_active = state.get("active_days", {})
        active_days = {}
        rotated = []
        deferred = []
        errors = []
        expired = []
        compressible = []
        server = self.logger_server()
        for name in LOG_NAMES:
            for path in self.paths(name):
                try:
                    details = self.file_info(path)
                    if details is None:
                        continue
                    archive = ARCHIVE_NAME.fullmatch(path.name)
                    if archive:
                        # A writer may still hold the old inode after a rename; keep the last write too.
                        if max(int(archive[2]), details.st_mtime) <= now - RETENTION_SECONDS:
                            expired.append((path, details))
                        elif not archive[4] and details.st_size:
                            compressible.append((path, details))
                        continue

                    key = f"{details.st_dev}:{details.st_ino}"
                    active_days[key] = previously_active.get(key, min(today, self.local_day(details.st_mtime)))
                    if not details.st_size or (active_days[key] == today and details.st_size < ROTATE_BYTES):
                        continue
                    result = self.rotate(path, details, now, server is not None)
                    if result is None:
                        deferred.append(name)
                    else:
                        active_days[key] = today
                        rotated.append({"path": str(result), "name": name,
                                        "mode": "reopen" if server else "copytruncate"})
                except OSError as error:
                    errors.append(f"{name}: {error}")

        if rotated and server:
            try:
                self.run(["xray", "api", "restartlogger", f"--server={server}"], 4)
            except Exception as error:
                # The rotated inode stays discoverable and protected while Xray is using it.
                errors.append(f"logger reopen: {error}")
        for path, details in expired:
            try:
                if not self.in_use(self.identity(details)) and self.same_file(path, details):
                    path.unlink()
            except OSError as error:
                errors.append(f"{path.name}: {error}")

        # Compress at most one archive each pass. Older, previously uncompressed
        # files migrate through the same path without touching the active logs.
        for path, details in compressible:
            try:
                if not self.can_stage(details.st_size + details.st_size // 50 + COPY_BLOCK):
                    continue
                if self.in_use(self.identity(details)):
                    continue
                self.compress(path, details)
            except OSError as error:
                errors.append(f"{path.name}: {error}")
            break

        if rotated or deferred or errors or active_days != previously_active or expired:
            self.write_json(self.state_file, {
                "active_days": active_days,
                "last_rotations": rotated or state.get("last_rotations", []),
                "deferred": deferred,
                "errors": errors,
                "updated_at": now,
            })

    @staticmethod
    def local_day(epoch):
        return dt.datetime.fromtimestamp(epoch).date().toordinal()

    @staticmethod
    def identity(details):
        return details.st_dev, details.st_ino

    def logger_server(self):
        address = self.config.get("xray_logger_api")
        match = LOOPBACK.fullmatch(address) if isinstance(address, str) else None
        return address if match and 1 <= int(match[1]) <= 65535 else None

    def same_file(self, path, details):
        current = self.file_info(path)
        return current is not None and self.snapshot(current) == self.snapshot(details)

    @staticmethod
    def snapshot(details):
        return details.st_dev, details.st_ino, details.st_size, details.st_mtime_ns

    def rotate(self, path, details, now, reopen):
        archive = path.with_name(f"{path.name}.r86s-{now}-{details.st_ino}")
        if not self.same_file(path, details) or archive.exists() or archive.is_symlink():
            return None
        if reopen:
            os.rename(path, archive)
            try:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IMODE(details.st_mode))
            except FileExistsError:
                # Xray already opened a new inode at the configured pathname.
                return archive
            try:
                os.fchown(descriptor, details.st_uid, details.st_gid)
                os.fchmod(descriptor, stat.S_IMODE(details.st_mode))
            finally:
                os.close(descriptor)
            return archive
        if not self.can_stage(details.st_size + MAX_COPY_GROWTH):
            return None
        return self.copy_then_truncate(path, archive, details)

    def copy_then_truncate(self, path, archive, details):
        # Xray's writer appends to the original inode. Copy it first and leave it
        # intact if it grows faster than the bounded catch-up. Without LoggerService,
        # an append between the final fstat and ftruncate can still be lost.
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "r+b", buffering=0) as active:
            initial = os.fstat(active.fileno())
            if self.snapshot(initial) != self.snapshot(details):
                return None
            temporary = archive.with_name("." + archive.name + ".tmp")
            copy_descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            published = False
            truncated = False
            try:
                with os.fdopen(copy_descriptor, "wb") as copy:
                    for _ in range(4):
                        current = os.fstat(active.fileno())
                        remaining = current.st_size - active.tell()
                        if remaining < 0 or current.st_size > initial.st_size + MAX_COPY_GROWTH:
                            return None
                        while remaining > 0:
                            chunk = active.read(min(COPY_BLOCK, remaining))
                            if not chunk:
                                return None
                            copy.write(chunk)
                            remaining -= len(chunk)
                        copy.flush()
                        os.fsync(copy.fileno())
                        if self.snapshot(os.fstat(active.fileno())) == self.snapshot(current):
                            break
                    else:
                        return None
                if not self.same_file(path, current):
                    return None
                # Make the checked archive durable before clearing the live inode.
                os.link(temporary, archive)
                published = True
                temporary.unlink()
                self.sync_directory()
                final = os.fstat(active.fileno())
                if self.snapshot(final) != self.snapshot(current):
                    return None
                os.ftruncate(active.fileno(), 0)
                truncated = True
                os.fsync(active.fileno())
                return archive
            finally:
                temporary.unlink(missing_ok=True)
                if published and not truncated:
                    archive.unlink()

    def can_stage(self, size):
        reserve = self.config.get("min_free_bytes", 1 << 30)
        return shutil.disk_usage(self.directory).free >= reserve + size

    def compress(self, path, details):
        output = path.with_name(path.name + ".gz")
        temporary = output.with_name("." + output.name + ".tmp")
        if self.file_info(temporary) is not None:
            temporary.unlink()
        source_descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(source_descriptor, "rb") as source:
            if self.snapshot(os.fstat(source.fileno())) != self.snapshot(details):
                return
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as raw:
                    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=1, mtime=0) as compressed:
                        shutil.copyfileobj(source, compressed, length=COPY_BLOCK)
                    raw.flush()
                    os.utime(temporary, ns=(details.st_atime_ns, details.st_mtime_ns))
                    os.fsync(raw.fileno())
                if not self.same_file(path, details):
                    return
                os.replace(temporary, output)
                self.sync_directory()
                path.unlink()
                self.sync_directory()
            finally:
                temporary.unlink(missing_ok=True)

    def sync_directory(self):
        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def in_use(identity):
        """An unreadable descriptor table leaves the archive protected."""
        for process in Path("/proc").iterdir():
            if not process.name.isdecimal():
                continue
            try:
                for descriptor in (process / "fd").iterdir():
                    try:
                        details = descriptor.stat()
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                    if identity == (details.st_dev, details.st_ino):
                        return True
            except (FileNotFoundError, ProcessLookupError):
                continue
            except PermissionError:
                return True
        return False
