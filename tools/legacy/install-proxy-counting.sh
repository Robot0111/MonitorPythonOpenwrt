#!/bin/sh
set -eu
stage=/tmp/vigil-internet-update-20261124
installed=/usr/libexec/r86s-monitor
backup=/fourT/openwrt-monitor/backups/internet-only-20261124/xray-and-collector
xray=/etc/xray/config.json
monitor=/etc/r86s-monitor/config.json
cd "$stage"
python3 -m py_compile monitor.py client_traffic.py dns_evidence.py xray_capture.py
python3 -m unittest test_monitor test_xray_capture

python3 - <<'PY'
from pathlib import Path
import json,socket
config=json.loads(Path('/etc/xray/config.json').read_text())
assert 'api' not in config, 'Existing Xray API configuration requires manual merge'
assert len([o for o in config['outbounds'] if o.get('tag')=='proxy' and o.get('protocol')=='vless'])==1
with socket.socket() as probe:
    probe.bind(('127.0.0.1',10085))
config['api']={'tag':'vigil-traffic-stats','listen':'127.0.0.1:10085','services':['StatsService']}
config.setdefault('stats',{})
system=config.setdefault('policy',{}).setdefault('system',{})
system.update(statsOutboundUplink=True,statsOutboundDownlink=True)
monitor=json.loads(Path('/etc/r86s-monitor/config.json').read_text())
setup=monitor.setdefault('client_traffic',{})
if 'lan_devices' in setup and 'wg0' not in setup['lan_devices']:
    setup['lan_devices'].append('wg0')
monitor['xray_stats']={'server':'127.0.0.1:10085','outbounds':['proxy']}
for name, data in [('xray-next.json',config),('monitor-next.json',monitor)]:
    p=Path(name)
    p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
    p.chmod(0o600)
PY
XRAY_LOCATION_ASSET=/usr/share/xray xray run -test -format json -config "$stage/xray-next.json"
mkdir -p "${backup%/*}"
chmod 700 "${backup%/*}"
mkdir -m 700 "$backup"
cp -p "$xray" "$backup/xray-config.json"
cp -p "$monitor" "$backup/monitor-config.json"
for file in monitor.py client_traffic.py; do cp -p "$installed/$file" "$backup/$file"; done

rollback() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then
        cp -p "$backup/xray-config.json" "$xray"
        cp -p "$backup/monitor-config.json" "$monitor"
        for file in monitor.py client_traffic.py; do cp -p "$backup/$file" "$installed/$file"; done
    fi
    exit "$rc"
}
trap rollback EXIT
cp -p "$stage/xray-next.json" "$xray.vigil-next"
mv "$xray.vigil-next" "$xray"
cp -p "$stage/monitor-next.json" "$monitor.vigil-next"
mv "$monitor.vigil-next" "$monitor"
for file in monitor.py client_traffic.py; do
    cp "$file" "$installed/$file.new"
    chmod 600 "$installed/$file.new"
    mv "$installed/$file.new" "$installed/$file"
done
trap - EXIT
echo 'Configuration validated and installed. No services restarted.'
exit 0
