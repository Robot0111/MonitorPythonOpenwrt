#!/bin/sh
set -eu
python3 /usr/libexec/r86s-monitor/monitor.py check
uci set system.@system[0].log_buffer_size='1024'
uci set system.@system[0].log_size='65536'
uci set system.@system[0].log_file='/fourT/openwrt-monitor/capture/system/current.log'
uci set system.@system[0].log_remote='0'
uci set system.@system[0].log_hostname='r86s'
uci commit system
/etc/init.d/r86s-monitor enable
/etc/init.d/r86s-monitor restart
/etc/init.d/log restart
python3 /usr/libexec/r86s-monitor/repair-jailed-syslog.py
logger -t r86s-monitor 'Monitoring enabled: persistent files, 30s metrics and 5min archive uploads'
