#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
for file in config.json ssh_config known_hosts; do
    if [ ! -s "$file" ]; then
        printf 'Missing deployment file: %s\n' "$file" >&2
        exit 1
    fi
done
python3 -m py_compile monitor.py
python3 monitor.py check --config config.json
ROOT=/fourT/openwrt-monitor
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$ROOT/backups/$STAMP" "$ROOT/capture/system" "$ROOT/raw" "$ROOT/metrics" "$ROOT/snapshots" "$ROOT/state" "$ROOT/batches/building" "$ROOT/batches/ready" "$ROOT/batches/sent"
cp -p /etc/config/system "$ROOT/backups/$STAMP/system"
cp -p /etc/config/fstab "$ROOT/backups/$STAMP/fstab"
uci export system > "$ROOT/backups/$STAMP/system.uci"
if [ -f /etc/init.d/r86s-monitor ]; then
    cp -p /etc/init.d/r86s-monitor "$ROOT/backups/$STAMP/router.init"
    /etc/init.d/r86s-monitor stop
fi
if [ -d /etc/r86s-monitor ]; then
    cp -a /etc/r86s-monitor "$ROOT/backups/$STAMP/config"
fi
mkdir -p /etc/r86s-monitor /usr/libexec/r86s-monitor
cp monitor.py client_traffic.py dns_evidence.py xray_capture.py repair-jailed-syslog.py /usr/libexec/r86s-monitor/
cp config.json ssh_config /etc/r86s-monitor/
cp router.init /etc/init.d/r86s-monitor
chmod 700 /etc/r86s-monitor /usr/libexec/r86s-monitor
chmod 600 /etc/r86s-monitor/config.json /etc/r86s-monitor/ssh_config
chmod 755 /etc/init.d/r86s-monitor
if [ ! -e "$ROOT/state/service-rules.tsv" ]; then
    (set -C; cat service-rules.tsv > "$ROOT/state/service-rules.tsv")
fi
if [ ! -f /etc/r86s-monitor/aws_ed25519 ]; then
    ssh-keygen -q -t ed25519 -N '' -C r86s-monitor-to-aws -f /etc/r86s-monitor/aws_ed25519
    if readlink /usr/bin/ssh-keygen 2>/dev/null | grep -q dropbear; then
        dropbearconvert dropbear openssh /etc/r86s-monitor/aws_ed25519 /etc/r86s-monitor/aws_ed25519.openssh
        mv /etc/r86s-monitor/aws_ed25519 /etc/r86s-monitor/aws_ed25519.dropbear
        mv /etc/r86s-monitor/aws_ed25519.openssh /etc/r86s-monitor/aws_ed25519
    fi
fi
chmod 600 /etc/r86s-monitor/aws_ed25519
python3 mount-guard.py "$ROOT/backups/$STAMP"
# Host key obtained through the authenticated AWS administration connection.
cp known_hosts /etc/r86s-monitor/known_hosts
chmod 600 /etc/r86s-monitor/known_hosts
logread > "$ROOT/snapshots/pre-install-$STAMP-system.log"
dmesg > "$ROOT/snapshots/pre-install-$STAMP-dmesg.log"
printf 'Backup: %s\n' "$ROOT/backups/$STAMP"
cat /etc/r86s-monitor/aws_ed25519.pub
# Activation is separate so AWS key authorization and validation happen first.
