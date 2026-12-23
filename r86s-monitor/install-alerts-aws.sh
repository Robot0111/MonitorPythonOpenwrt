#!/bin/sh
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo 'Run this installer with sudo'; exit 1; }
python3 -m py_compile alerts.py
install -d -m 755 /usr/local/libexec
install -m 755 -o root -g root alerts.py /usr/local/libexec/r86s-monitor-alerts
install -m 755 -o root -g root alert-ssh-command.sh /usr/local/libexec/r86s-monitor-alert-ssh
cat > /etc/systemd/system/r86s-monitor-alerts.service <<'EOF'
[Unit]
Description=Check R86S WAN and DDNS and send configured email alerts
After=network-online.target

[Service]
Type=oneshot
User=ubuntu
UMask=0077
ExecStart=/usr/local/libexec/r86s-monitor-alerts check
TimeoutStartSec=45
EOF
cat > /etc/systemd/system/r86s-monitor-alerts.timer <<'EOF'
[Unit]
Description=Check R86S alert conditions every minute

[Timer]
OnBootSec=2min
OnUnitInactiveSec=1min

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now r86s-monitor-alerts.timer
