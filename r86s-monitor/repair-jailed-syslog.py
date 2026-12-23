#!/usr/bin/env python3
"""Repair the stale dnsmasq jail socket after a logd restart, only if needed."""
import os
from pathlib import Path
import subprocess
import time


def stale_dnsmasq():
    host = os.stat("/dev/log")
    stale = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if (proc / "comm").read_text().strip() != "dnsmasq":
                continue
            socket = os.stat(proc / "root/dev/log")
            if (socket.st_dev, socket.st_ino) != (host.st_dev, host.st_ino):
                stale.append(int(proc.name))
        except OSError:
            continue
    return stale


if __name__ == "__main__":
    stale = stale_dnsmasq()
    if stale:
        print("Restarting dnsmasq to reconnect its stale syslog socket:", stale)
        subprocess.run(["/etc/init.d/dnsmasq", "restart"], check=True, timeout=30)
        time.sleep(2)
        if stale_dnsmasq():
            raise RuntimeError("dnsmasq syslog socket is still stale")
    print("dnsmasq syslog socket check passed")
