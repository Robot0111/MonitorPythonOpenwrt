#!/usr/bin/python3
"""Check R86S lease and DDNS health from the cloud host."""
import datetime as dt
from email.message import EmailMessage
from email.utils import format_datetime
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import smtplib
import socket
import ssl
import sys
import tempfile
import time

ROOT = Path(os.environ.get("R86S_ALERT_ROOT", "/srv/r86s-monitor"))
CONFIG = ROOT / "alerts-config.json"
STATE = ROOT / "alerts-state.json"
RESOURCE_LIMITS = {
    "cpu_percent": ("CPU 使用率", "%", "≥", 100),
    "load1": ("1 分钟负载", "", "≥", None),
    "mem_available_mib": ("可用内存", " MiB", "≤", None),
    "swap_used_mib": ("Swap 已用", " MiB", "≥", None),
    "temperature_c": ("最高温度", " °C", "≥", None),
    "overlay_free_mib": ("/overlay 剩余", " MiB", "≤", None),
    "docker_free_gib": ("/docker 剩余", " GiB", "≤", None),
    "archive_free_gib": ("/fourT 剩余", " GiB", "≤", None),
    "iowait_percent": ("I/O 等待", "%", "≥", 100),
    "disk_await_ms": ("磁盘 I/O 平均延迟峰值", " ms", "≥", None),
    "conntrack_percent": ("连接跟踪使用率", "%", "≥", 100),
}
LOG_RECOVERY_SECONDS = 600
TUNNEL_ALERT_SECONDS = 900
BEIJING_TIME = dt.timezone(dt.timedelta(hours=8))


def display_time(value):
    return f"{value:%Y-%m-%d %H:%M:%S}（北京时间）"


def read(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def save(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, ensure_ascii=False)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def configure(current, update):
    domain = update.get("domain", "").strip().rstrip(".").lower()
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", domain):
        raise ValueError("请填写有效的 DDNS 域名")
    sender = update.get("sender", "").strip()
    recipient = update.get("recipient", "").strip()
    mail = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
    if not re.fullmatch(r"[0-9]+@qq\.com", sender) or not re.fullmatch(mail, recipient):
        raise ValueError("请填写 QQ 发件邮箱和有效的收件邮箱")
    code = update.get("code", "").strip()
    if not code and sender == current.get("sender"):
        code = current.get("code", "")
    enabled = update.get("enabled") is True
    if enabled and not code:
        raise ValueError("启用告警需要 QQ SMTP 授权码")
    thresholds = update.get("thresholds", current.get("thresholds", {}))
    if not isinstance(thresholds, dict) or thresholds.keys() - RESOURCE_LIMITS.keys():
        raise ValueError("资源阈值包含未知指标")
    for name, value in thresholds.items():
        label, _, _, maximum = RESOURCE_LIMITS[name]
        if (type(value) not in (float, int) or not 0 <= value <= 10 ** 12
                or (maximum is not None and value > maximum)):
            raise ValueError(f"{label}阈值无效")
    return dict(domain=domain, sender=sender, recipient=recipient, code=code, enabled=enabled, thresholds=thresholds)


def send(config, subject, detail):
    if not config.get("code"):
        raise ValueError("请先保存 QQ SMTP 授权码")
    message = EmailMessage()
    message["From"] = config["sender"]
    message["To"] = config["recipient"]
    message["Subject"] = "[R86S] " + subject
    sent_at = dt.datetime.now(BEIJING_TIME)
    message["Date"] = format_datetime(sent_at)
    message.set_content(f"{detail}\n\n发送时间 {display_time(sent_at)}")
    with smtplib.SMTP_SSL("smtp.qq.com", 465, timeout=15, context=ssl.create_default_context()) as smtp:
        smtp.login(config["sender"], config["code"])
        smtp.send_message(message)


def newest_sample(now):
    # Batch IDs include seal time. Use the sample time so delayed uploads
    # cannot make the router appear online or roll the baseline back.
    for path in sorted((ROOT / "summaries").glob("r86s-*.json"), reverse=True)[:25]:
        try:
            batch = read(path, {})
            at = dt.datetime.fromisoformat(batch["last_sample_at"]).timestamp()
            if at <= now + 120:
                return at, batch.get("alert_sample", {})
        except (KeyError, TypeError, ValueError):
            continue
    return None, {}


def resolve(domain):
    try:
        return {str(ipaddress.IPv6Address(row[4][0])) for row in
                socket.getaddrinfo(domain, None, socket.AF_INET6, socket.SOCK_STREAM)}
    except socket.gaierror as exc:
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
            return set()
        raise


def check_resources(config, state, sample):
    thresholds = config.get("thresholds", {})
    values = sample.get("resources", {})
    notified = set(state.get("resource_notified", [])) & thresholds.keys()
    new = {}
    for name, threshold in thresholds.items():
        value = values.get(name)
        if type(value) not in (int, float) or not math.isfinite(value):
            continue
        label, unit, sign, _ = RESOURCE_LIMITS[name]
        exceeded = value <= threshold if sign == "≤" else value >= threshold
        if exceeded:
            detail = f"{label} {value:.2f}{unit}，触发阈值 {sign} {threshold:g}{unit}"
            state["active"]["resource:" + name] = detail
            if name not in notified:
                new[name] = detail
        else:
            notified.discard(name)
    if new:
        send(config, "资源达到告警阈值", "\n".join(new.values()))
        notified.update(new)
    state["resource_notified"] = sorted(notified)


def check_log_alerts(config, state, sample, at):
    summary = sample.get("log_summary")
    if not isinstance(summary, dict):
        return
    previous_at = state.get("log_sample_at", 0)
    if at <= previous_at:
        for key, incident in state.get("log_incidents", {}).items():
            if incident["notified"] and "detail" in incident:
                state["active"]["log:" + key] = incident["detail"]
        return
    links = state.setdefault("cloudflare_links", {})
    links.update(summary.get("cloudflare_links", {}))
    faults = {"critical:" + key: detail for key, detail in summary.get("critical_logs", {}).items()}
    faults.update({"origin:" + origin: f"Cloudflare 持续无法连接源站 {origin}"
                   for origin in summary.get("cloudflare_origins", {})})
    if all(links.get(str(index)) is False for index in range(4)):
        faults["tunnel"] = "Cloudflare 的四条隧道连接均报告异常，尚未记录到重连。"

    incidents = state.setdefault("log_incidents", {})
    for key, incident in list(incidents.items()):
        if key in faults:
            continue
        # Only fresh batches count toward the end of a repeating log incident.
        incident["quiet_batches"] = incident.get("quiet_batches", 0) + 1
        if key == "tunnel" or (incident["quiet_batches"] >= 2 and at - incident["last_seen"] >= LOG_RECOVERY_SECONDS):
            del incidents[key]
        elif incident["notified"] and "detail" in incident:
            state["active"]["log:" + key] = incident["detail"]
    new = []
    for key, detail in faults.items():
        incident = incidents.setdefault(key, {"first_seen": at, "last_seen": at, "notified": False})
        if key.startswith("origin:") and at - incident["last_seen"] > TUNNEL_ALERT_SECONDS and not incident["notified"]:
            incident["first_seen"] = at
        incident.update(last_seen=at, quiet_batches=0, detail=detail)
        if key.startswith("critical:") or at - incident["first_seen"] >= TUNNEL_ALERT_SECONDS:
            state["active"]["log:" + key] = detail
            if not incident["notified"]:
                new.append((incident, detail))
    state["log_sample_at"] = at
    if new:
        send(config, "严重日志故障", "\n".join(detail for _, detail in new))
        for incident, _ in new:
            incident["notified"] = True
        save(STATE, state)


def check(config, state, now):
    domain = config["domain"]
    if state.get("domain") != domain:
        state = {"domain": domain}
    at, sample = newest_sample(now)
    active = {}
    if (at is None or now - at > 900):
        active["stale"] = "超过 15 分钟没有收到最新采样，最后采样时间：" + (
            display_time(dt.datetime.fromtimestamp(at, BEIJING_TIME)) if at is not None else "尚无")
    else:
        if sample.get("wan_up") is False:
            active["pppoe"] = "采样显示 WAN 已断开。"
        uptime = sample.get("wan_uptime")
        if sample.get("wan_up") is True and type(uptime) is int and uptime >= 0:
            session_start = at - uptime
            previous_start = state.get("pppoe_session_start")
            if previous_start is not None and session_start > previous_start + 10:
                state["pppoe_reconnected_at"] = session_start
            state["pppoe_session_start"] = session_start
        reconnected = state.get("pppoe_reconnected_at")
        if reconnected is not None and now - reconnected < 900:
            active["reconnect"] = "PPPoE 会话已重新建立，时间：" + display_time(
                dt.datetime.fromtimestamp(reconnected, BEIJING_TIME))
        addresses = set(sample.get("ipv6") or [])
        if addresses:
            previous = set(state.get("ipv6", []))
            if not previous or not previous & addresses:
                state["ipv6_changed_at"] = at
            state["ipv6"] = sorted(addresses)
            state["dns_checked_at"] = now
            try:
                records = resolve(domain)
                state["aaaa"] = sorted(records)
                if now - state["ipv6_changed_at"] >= 300 and not records & addresses:
                    active["ddns"] = f"{domain}\n路由器 IPv6：{', '.join(sorted(addresses))}\n"
                    active["ddns"] += f"公网 AAAA：{', '.join(sorted(records)) or '无'}"
            except socket.gaierror:
                state["dns_error"] = "DNS 查询超时或暂不可用"
                # An inconclusive query should neither announce recovery nor rearm the alert.
                if "ddns" in state.get("notified", []):
                    active["ddns"] = "等待 DNS 核实"
            else:
                state.pop("dns_error", None)
    state.update(last_sample_at=at, checked_at=now, active=active)
    notified = set(state.get("notified", [])) & active.keys()
    for name in sorted(active.keys() - notified):
        send(config, {"stale": "路由器上报中断", "pppoe": "WAN 断开",
                      "reconnect": "PPPoE 已重连", "ddns": "DDNS IPv6 未更新"}[name], active[name])
        notified.add(name)
        state["notified"] = sorted(notified)
        save(STATE, state)
    state["notified"] = sorted(notified)
    if at is not None and now - at <= 900:
        check_log_alerts(config, state, sample, at)
    check_resources(config, state, sample if at is not None and now - at <= 900 else {})
    return state


def main():
    operation = sys.argv[1] if len(sys.argv) == 2 else ""
    if operation not in {"status", "configure", "test", "check"}:
        raise ValueError("unsupported operation")
    with (ROOT / "alerts.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = read(CONFIG, {})
        state = read(STATE, {})
        if operation == "configure":
            config = configure(config, json.loads(sys.stdin.buffer.read(8193)))
            save(CONFIG, config)
        elif operation == "test":
            send(config, "测试邮件", "Vigil 告警邮件发送测试。")
        elif operation == "check" and config.get("enabled"):
            state = check(config, state, time.time())
            save(STATE, state)
        print(json.dumps({"config": {k: v for k, v in config.items() if k != "code"},
                          "has_code": bool(config.get("code")),
                          "state": {k: v for k, v in state.items() if k != "log_incidents"}},
                         ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, smtplib.SMTPException) as error:
        print(json.dumps({"error": str(error) if isinstance(error, ValueError) else
                          "AWS 告警操作失败，请检查 DNS、SMTP 或文件权限。"}, ensure_ascii=False))
        sys.exit(1)
