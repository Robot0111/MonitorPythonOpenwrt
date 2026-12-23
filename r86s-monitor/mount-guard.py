#!/usr/bin/env python3
"""Scope the native log writer's mount guard to this monitoring directory."""
import os
from pathlib import Path
import shutil
import sys

target = Path("/etc/init.d/log")
backup = Path(sys.argv[1]).resolve()
allowed = Path("/fourT/openwrt-monitor/backups").resolve()
if backup.parent != allowed or not backup.is_dir():
    raise RuntimeError("invalid backup directory")
text = target.read_text()
marker = "# R86S_MONITOR_MOUNT_GUARD"
if marker in text:
    print("Native log mount guard already installed")
else:
    needle = '\tmkdir -p "$(dirname "${log_file}")"\n'
    if text.count(needle) != 1:
        raise RuntimeError("native log script differs; refusing to patch")
    guard = ('\t' + marker + '\n'
             '\tcase "$log_file" in\n'
             '\t\t/fourT/openwrt-monitor/*)\n'
             '\t\t\t/usr/bin/python3 /usr/libexec/r86s-monitor/monitor.py check >/dev/null 2>&1 || return 0\n'
             '\t\t\t;;\n'
             '\tesac\n')
    shutil.copy2(target, backup / "native-log.init")
    temporary = target.with_name("log.r86s-monitor.tmp")
    temporary.write_text(text.replace(needle, guard + needle, 1))
    temporary.chmod(target.stat().st_mode & 0o777)
    os.replace(temporary, target)
    print("Installed native log writer UUID/mount guard")
