#!/usr/bin/python3
import datetime as dt
from pathlib import Path
import re
import shutil
import subprocess

subprocess.run(["runuser", "-u", "ubuntu", "--", "/usr/bin/python3", "/usr/local/libexec/r86s-monitor-receive", "--cleanup"], check=True)
root = Path("/var/log/r86s").resolve()
cutoff = dt.date.today() - dt.timedelta(days=30)
for folder in root.iterdir():
    if folder.is_dir() and not folder.is_symlink() and re.fullmatch(r"\d{4}-\d{2}-\d{2}", folder.name):
        if dt.date.fromisoformat(folder.name) < cutoff and folder.resolve().parent == root:
            shutil.rmtree(folder)
