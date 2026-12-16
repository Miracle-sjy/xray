"""Deterministic, local-only analysis of Xray's systemd journal output."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
import re
from typing import Iterable


ACCEPT_RE = re.compile(
    r"from (?:(?:tcp|udp):)?(?P<source>\[[^\]]+\]|[^:\s]+):\d+\s+"
    r"accepted\s+(?P<transport>tcp|udp):(?P<target>.+?):(?P<port>\d+)"
    r"(?:\s+\[(?P<route>[^\]]+)\])?"
    r"(?:\s+email:\s*(?P<email>\S+))?",
    re.IGNORECASE,
)

UNIDENTIFIED_DEVICE = "__unidentified__"

FAILURE_MARKERS = (
    " error", "failed", "failure", "timeout", "timed out", "refused",
    "connection reset", "unreachable", "no route", "panic", "fatal",
)
WARNING_MARKERS = (" warning", "[warning]", "not safe", "deprecated")
FAILURE_RE = re.compile("|".join(re.escape(m) for m in FAILURE_MARKERS), re.IGNORECASE)
WARNING_RE = re.compile("|".join(re.escape(m) for m in WARNING_MARKERS), re.IGNORECASE)
SHORT_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})([+-]\d{2})(\d{2}) ")
MAX_DETAIL_TARGETS = 60


def _timestamp(line: str) -> str:
    fast = SHORT_ISO_RE.match(line)
    if fast:
        return f"{fast.group(1)}{fast.group(2)}:{fast.group(3)}"
    token = line.split(" ", 1)[0]
    try:
        return datetime.fromisoformat(token).isoformat(timespec="seconds")
    except ValueError:
        try:
            return datetime.strptime(token, "%Y-%m-%dT%H:%M:%S%z").isoformat(timespec="seconds")
        except ValueError:
            return ""


def analyze_logs(log_text: str, active: bool, window: str) -> dict:
    """Analyze an in-memory string while preserving the public test API."""
    return analyze_log_lines(log_text.splitlines(), active, window)


def analyze_log_lines(log_lines: Iterable[str], active: bool, window: str) -> dict:
    """Return facts, bounded inferences, and suggested actions for the UI."""
    clients: Counter[str] = Counter()
    targets: Counter[str] = Counter()
    routes: Counter[str] = Counter()
    client_last_seen: dict[str, str] = {}
    client_targets_map: dict[str, Counter[str]] = defaultdict(Counter)
    target_clients: dict[str, Counter[str]] = defaultdict(Counter)
    target_client_first_seen: dict[tuple[str, str], str] = {}
    target_client_last_seen: dict[tuple[str, str], str] = {}
    devices: Counter[str] = Counter()
    device_sources: dict[str, Counter[str]] = defaultdict(Counter)
    device_targets: dict[str, Counter[str]] = defaultdict(Counter)
    device_source_first_seen: dict[tuple[str, str], str] = {}
    device_source_last_seen: dict[tuple[str, str], str] = {}
    device_target_first_seen: dict[tuple[str, str], str] = {}
    device_target_last_seen: dict[tuple[str, str], str] = {}
    device_last_seen: dict[str, str] = {}
    line_count = accepted = failure_count = warning_count = restart_count = 0
    last_activity = ""

    accept_search = ACCEPT_RE.search
    failure_search = FAILURE_RE.search
    warning_search = WARNING_RE.search

    for raw_line in log_lines:
        line = raw_line.rstrip("\r\n")
        if not line or not line.strip():
            continue
        line_count += 1

        match = accept_search(line)
        if match:
            source = match.group("source").strip("[]")
            target = match.group("target").strip("[]").lower()
            route = (match.group("route") or "未标注").lower()
            device = (match.group("email") or "").strip() or UNIDENTIFIED_DEVICE
            timestamp = _timestamp(line)
            accepted += 1
            clients[source] += 1
            targets[target] += 1
            routes[route] += 1
            client_last_seen[source] = timestamp
            client_targets_map[source][target] += 1
            target_clients[target][source] += 1
            devices[device] += 1
            device_sources[device][source] += 1
            device_targets[device][target] += 1
            if timestamp:
                last_activity = timestamp
                pair = (target, source)
                first_seen = target_client_first_seen.get(pair)
                pair_last_seen = target_client_last_seen.get(pair)
                if not first_seen or timestamp < first_seen:
                    target_client_first_seen[pair] = timestamp
                if not pair_last_seen or timestamp > pair_last_seen:
                    target_client_last_seen[pair] = timestamp
                prev_dev_ts = device_last_seen.get(device, "")
                if timestamp > prev_dev_ts:
                    device_last_seen[device] = timestamp
                device_source_pair = (device, source)
                device_target_pair = (device, target)
                first_source = device_source_first_seen.get(device_source_pair)
                last_source = device_source_last_seen.get(device_source_pair)
                first_target = device_target_first_seen.get(device_target_pair)
                last_target = device_target_last_seen.get(device_target_pair)
                if not first_source or timestamp < first_source:
                    device_source_first_seen[device_source_pair] = timestamp
                if not last_source or timestamp > last_source:
                    device_source_last_seen[device_source_pair] = timestamp
                if not first_target or timestamp < first_target:
                    device_target_first_seen[device_target_pair] = timestamp
                if not last_target or timestamp > last_target:
                    device_target_last_seen[device_target_pair] = timestamp
            continue

        if failure_search(line):
            failure_count += 1

        if warning_search(line):
            lowered = line.lower()
            if not ("[warning] core: xray" in lowered and "started" in lowered):
                warning_count += 1

        if "systemd[1]: Started Xray Service" in line:
            restart_count += 1

    unique_clients = len(clients)
    issues: list[dict] = []

    if not active:
        issues.append({
            "severity": "critical",
            "title": "Xray 服务未运行",
            "finding": "事实：systemctl 当前没有返回 active。",
            "interpretation": "判断：代理入口目前不可用。",
            "action": "建议：先查看 journalctl -u xray -n 100，修复配置或端口错误后再重启服务。",
            "confidence": "高",
        })
    else:
        issues.append({
            "severity": "success",
            "title": "Xray 服务正在运行",
            "finding": f"事实：服务状态为 active；所选时间范围内识别到 {accepted} 条已接受连接。",
            "interpretation": "判断：服务进程和日志读取链路正常。连接成功不等于每个目标网站都能访问。",
            "action": "建议：若客户端仍无法上网，再结合下方失败记录和客户端日志定位。",
            "confidence": "高",
        })

    if failure_count:
        issues.append({
            "severity": "critical" if failure_count >= 10 else "warning",
            "title": f"发现 {failure_count} 条失败或超时记录",
            "finding": "事实：所选时间范围内出现 error、failed、timeout、refused 或 reset 等失败关键词。",
            "interpretation": "推测：可能是目标站点不可达、DNS/网络波动或服务配置问题；仅凭关键词不能断定 Xray 故障。",
            "action": "建议：若失败数持续增长，先检查常用目标是否可达，再检查服务器 DNS 和出站网络。",
            "confidence": "中",
        })

    if warning_count:
        issues.append({
            "severity": "warning",
            "title": f"发现 {warning_count} 条警告或安全提示",
            "finding": "事实：所选时间范围内出现 warning、deprecated 或 not safe 等提示。",
            "interpretation": "判断：这些信息未必影响当前连接，但值得单独核对。",
            "action": "建议：若警告数持续增长，再通过服务器日志定位对应配置。",
            "confidence": "高",
        })

    if unique_clients >= 3:
        top_ips = "、".join(ip for ip, _ in clients.most_common(5))
        issues.append({
            "severity": "warning",
            "title": f"检测到 {unique_clients} 个公网来源 IP",
            "finding": f"事实：所选时间范围内的来源包括 {top_ips}。",
            "interpretation": "推测：可能是你自己的多设备、动态网络或链式代理，也可能是节点凭据被其他人使用；不能仅凭 IP 数量认定泄露。",
            "action": "建议：对照“来源 IP”表确认是否都属于你；若不认识，立即更换 VLESS UUID 和二维码。",
            "confidence": "中",
        })
    elif unique_clients == 2:
        issues.append({
            "severity": "info",
            "title": "所选时间范围内有 2 个来源 IP",
            "finding": "事实：两处公网来源使用了该节点。",
            "interpretation": "推测：常见原因是电脑与手机、网络切换或动态公网 IP。",
            "action": "建议：在来源 IP 表中确认两者均可解释。",
            "confidence": "中",
        })

    unidentified_count = devices.get(UNIDENTIFIED_DEVICE, 0)
    if unidentified_count:
        issues.append({
            "severity": "info",
            "title": f"有 {unidentified_count} 条连接缺少设备身份",
            "finding": "事实：这些访问日志没有 VLESS email 标签，无法对应到已登记设备。",
            "interpretation": "判断：通常是旧日志，或仍在使用未分配设备标签的共享凭据。",
            "action": "建议：为每台设备使用独立 UUID 和 email 标签；历史记录仍只能按来源 IP 查看。",
            "confidence": "高",
        })

    if restart_count >= 3:
        issues.append({
            "severity": "warning",
            "title": f"时间范围内服务启动了 {restart_count} 次",
            "finding": "事实：systemd 多次记录 Started Xray Service。",
            "interpretation": "推测：可能是人工部署，也可能是进程异常退出后自动重启。",
            "action": "建议：如果近期没有人工操作，检查每次启动前的错误行和 systemctl status xray。",
            "confidence": "中",
        })

    if routes.get("direct", 0):
        issues.append({
            "severity": "info",
            "title": "日志中的 [direct] 是服务器正常出站",
            "finding": f"事实：识别到 {routes['direct']} 条连接使用 direct 出站标签。",
            "interpretation": "判断：这表示流量已到达美国服务器，再由服务器直接访问目标；不表示客户端绕过了代理。",
            "action": "建议：无需因 [direct] 字样调整客户端路由。",
            "confidence": "高",
        })

    if active and not accepted:
        issues.append({
            "severity": "info",
            "title": "所选时间范围内没有已接受连接",
            "finding": "事实：完整扫描该时间范围后没有匹配到 accepted 记录。",
            "interpretation": "推测：可能没有客户端使用，或当前日志级别没有记录访问。",
            "action": "建议：连接一次节点后立即刷新，或扩大时间范围。",
            "confidence": "中",
        })

    if not active:
        level, headline = "critical", "代理服务当前不可用"
    elif failure_count:
        level, headline = "warning", "服务在线，但所选时间范围内存在失败记录"
    elif unique_clients >= 3:
        level, headline = "warning", "服务在线，但来源 IP 需要确认"
    elif warning_count:
        level, headline = "warning", "服务在线，但存在需要核对的警告"
    else:
        level, headline = "healthy", "服务运行正常，未发现明确故障"

    top_clients = []
    for ip, count in clients.most_common(8):
        target_counter = client_targets_map[ip]
        client_targets = [
            {
                "target": target,
                "count": target_count,
                "share": round(target_count * 100 / count, 1) if count else 0,
                "first_seen": target_client_first_seen.get((target, ip), ""),
                "last_seen": target_client_last_seen.get((target, ip), ""),
            }
            for target, target_count in target_counter.most_common(MAX_DETAIL_TARGETS)
        ]
        top_clients.append({
            "ip": ip,
            "count": count,
            "share": round(count * 100 / accepted, 1) if accepted else 0,
            "last_seen": client_last_seen.get(ip, ""),
            "target_count": len(target_counter),
            "targets": client_targets,
        })
    top_targets = []
    for target, count in targets.most_common(12):
        sources = [
            {
                "ip": ip,
                "count": source_count,
                "first_seen": target_client_first_seen.get((target, ip), ""),
                "last_seen": target_client_last_seen.get((target, ip), ""),
            }
            for ip, source_count in target_clients[target].most_common(20)
        ]
        first_times = [item["first_seen"] for item in sources if item["first_seen"]]
        last_times = [item["last_seen"] for item in sources if item["last_seen"]]
        top_targets.append({
            "target": target,
            "count": count,
            "share": round(count * 100 / accepted, 1) if accepted else 0,
            "source_count": len(target_clients[target]),
            "first_seen": min(first_times) if first_times else "",
            "last_seen": max(last_times) if last_times else "",
            "sources": sources,
        })

    device_summaries = []
    for device_id, count in devices.most_common():
        sources = [
            {
                "ip": ip,
                "count": source_count,
                "share": round(source_count * 100 / count, 1) if count else 0,
                "first_seen": device_source_first_seen.get((device_id, ip), ""),
                "last_seen": device_source_last_seen.get((device_id, ip), ""),
            }
            for ip, source_count in device_sources[device_id].most_common(20)
        ]
        dev_target_counter = device_targets[device_id]
        targets_for_device = [
            {
                "target": target,
                "count": target_count,
                "share": round(target_count * 100 / count, 1) if count else 0,
                "first_seen": device_target_first_seen.get((device_id, target), ""),
                "last_seen": device_target_last_seen.get((device_id, target), ""),
            }
            for target, target_count in dev_target_counter.most_common(MAX_DETAIL_TARGETS)
        ]
        device_summaries.append({
            "id": device_id,
            "name": "历史未标识流量" if device_id == UNIDENTIFIED_DEVICE else device_id,
            "identified": device_id != UNIDENTIFIED_DEVICE,
            "registered": False,
            "count": count,
            "source_count": len(device_sources[device_id]),
            "target_count": len(dev_target_counter),
            "last_seen": device_last_seen.get(device_id, ""),
            "sources": sources,
            "targets": targets_for_device,
        })

    return {
        "level": level,
        "headline": headline,
        "scope": f"已完整扫描所选时间范围内的 {line_count} 行日志（{window}）；属于规则诊断而非完整审计。",
        "metrics": {
            "accepted": accepted,
            "unique_clients": unique_clients,
            "device_identities": sum(1 for device in devices if device != UNIDENTIFIED_DEVICE),
            "failures": failure_count,
            "warnings": warning_count,
            "restarts": restart_count,
            "last_activity": last_activity,
        },
        "issues": issues,
        "top_clients": top_clients,
        "top_targets": top_targets,
        "devices": device_summaries,
        "routes": dict(routes),
    }
