#!/bin/sh
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo 'Run this installer with sudo'; exit 1; }
python3 -m py_compile receive.py cloud-cleanup.py
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP=/var/backups/r86s-monitor/$STAMP
install -d -m 700 "$BACKUP"
cp -a /etc/rsyslog.conf /etc/rsyslog.d "$BACKUP/"
install -d -o ubuntu -g ubuntu -m 700 /srv/r86s-monitor /srv/r86s-monitor/incoming /srv/r86s-monitor/archive /srv/r86s-monitor/acknowledgements /srv/r86s-monitor/summaries
install -d -o syslog -g adm -m 750 /var/log/r86s
install -d -m 755 /usr/local/libexec
install -m 755 -o root -g root receive.py /usr/local/libexec/r86s-monitor-receive
install -m 755 -o root -g root cloud-cleanup.py /usr/local/libexec/r86s-monitor-cleanup
install -m 644 -o root -g root rsyslog.conf /etc/rsyslog.d/25-r86s-monitor.conf
if ! rsyslogd -N1; then
    if [ -f "$BACKUP/rsyslog.d/25-r86s-monitor.conf" ]; then
        cp "$BACKUP/rsyslog.d/25-r86s-monitor.conf" /etc/rsyslog.d/25-r86s-monitor.conf
    else
        rm /etc/rsyslog.d/25-r86s-monitor.conf
    fi
    exit 1
fi
cat > /etc/logrotate.d/r86s-monitor <<'EOF'
/var/log/r86s/*/*.log {
    daily
    rotate 2
    maxsize 50M
    missingok
    notifempty
    compress
    delaycompress
    su syslog adm
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}
EOF
cat > /etc/systemd/system/r86s-monitor-cleanup.service <<'EOF'
[Unit]
Description=Remove R86S monitoring records older than 30 days
[Service]
Type=oneshot
ExecStart=/usr/local/libexec/r86s-monitor-cleanup
EOF
cat > /etc/systemd/system/r86s-monitor-cleanup.timer <<'EOF'
[Unit]
Description=Daily R86S monitoring retention
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now r86s-monitor-cleanup.timer
systemctl restart rsyslog
systemctl is-active rsyslog
ss -lnt | grep '127.0.0.1:1514'
printf 'Backup: %s\n' "$BACKUP"
