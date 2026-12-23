#!/bin/sh
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo '请以 root 运行'; exit 1; }
service=/etc/init.d/r86s-monitor
target=/usr/libexec/r86s-monitor/monitor.py
[ -f "$target" ] && [ -x "$service" ] || { echo '未找到现有 R86S 采集器'; exit 1; }
[ -z "$(uci changes system)" ] || { echo 'system 配置有未提交的改动'; exit 1; }
remote=$(uci -q get system.@system[0].log_remote || :)
if [ "$remote" = 1 ]; then
    [ "$(uci -q get system.@system[0].log_ip)" = 127.0.0.1 ] &&
        [ "$(uci -q get system.@system[0].log_port)" = 10514 ] ||
        { echo '远程 syslog 不是 R86S 专用转发'; exit 1; }
fi
python3 -m py_compile monitor.py
sh -n router.init
backup="/fourT/openwrt-monitor/backups/alerts-$(date -u +%Y%m%dT%H%M%SZ)-$$"
umask 077
mkdir "$backup"
cp -p "$target" "$backup/monitor.py"
cp -p "$service" "$backup/router.init"
cp -p /etc/config/system "$backup/system"
rollback() {
    cp -p "$backup/monitor.py" "$target"
    cp -p "$backup/router.init" "$service"
    if [ "$remote" = 1 ]; then
        uci revert system
        cp -p "$backup/system" /etc/config/system
        /etc/init.d/log restart
    fi
    "$service" restart
}
cp monitor.py "$target.new"
chmod 755 "$target.new"
mv "$target.new" "$target"
if ! { cp router.init "$service" && chmod 755 "$service" &&
       { [ "$remote" != 1 ] ||
         { uci set 'system.@system[0].log_remote=0' && uci commit system &&
           /etc/init.d/log restart; }; } &&
       "$service" restart; }; then
    rollback
    exit 1
fi
printf '已更新采集器为批次上传，备份在 %s\n' "$backup"
