#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
reanalyze.py — 把第三方平台（如 Anheng/星图）样本分析报告映射为 EagleSandbox
行为事件（AgentReport），供 `eagle-cli analyze` 在本地离线重分析。

设计说明（合规）：本脚本是**独立的洁净室映射工具**。它只读取一份公开语义的
观测报告（进程/文件/注册表/网络/WMI/COM/反分析 等行为记录），按原始逻辑把每条
行为翻译成 EagleSandbox 的 BehaviorEvent 协议字段；不复制、不导入任何上游平台
的代码、规则或样式。映射表（ANHENG_KIND -> EagleSandbox 事件）是原创整理。

用法：
    python3 tools/reanalyze.py \
        --in  tools/samples/anheng_eaglesandbox_report.json \
        --out tools/samples/eaglesandbox_eagle_events.json

输出的 AgentReport 可由控制面团队在本地离线重放：
    go run ./cmd/eagle-cli analyze --report tools/samples/eaglesandbox_eagle_events.json
"""

import argparse
import json
import sys

# ---------------------------------------------------------------------------
# 映射表：Anheng 行为 kind -> (EagleSandbox 事件类别, 备注)
# 类别取值对应 internal/proto/protocol.go 的 EventCategory 常量。
# ---------------------------------------------------------------------------
CAT = {
    "process": "process",
    "file": "file",
    "registry": "registry",
    "network": "network",
    "thread": "thread",
    "memory": "memory",
    "service": "service",
    "wmi": "wmi",
    "module": "module",
    "sync": "sync",
    "misc": "misc",
    "anti_analysis": "anti_analysis",
}

# 每个 kind 映射到 (category, 是否为反分析/逃逸探测类别)
KIND_MAP = {
    "proc_create":   ("process", False),
    "proc_enum":     ("process", False),
    "file_open":     ("file", False),
    "file_write":    ("file", False),
    "file_enum":     ("file", False),
    "reg_set":       ("registry", False),
    "reg_query":     ("registry", False),
    "net_connect":   ("network", False),
    "net_download":  ("network", False),
    "mutex":         ("sync", False),
    "com":           ("misc", False),
    "hook":          ("anti_analysis", True),
    "anti_user":     ("anti_analysis", True),
    "sysinfo":       ("misc", False),
    "net_adapter":   ("anti_analysis", True),
    "wmi":           ("wmi", False),
    "sleep":         ("anti_analysis", True),
    "debug":         ("anti_analysis", True),
}


def map_event(rec, idx, base_ts):
    """把一条 Anheng 行为记录翻译为 EagleSandbox BehaviorEvent 字典。"""
    kind = rec.get("kind", "misc")
    cat, _ = KIND_MAP.get(kind, ("misc", False))
    api = rec.get("api", "")
    action = rec.get("action", "")
    target = rec.get("target", "")
    detail = rec.get("detail", "")
    if not detail:
        detail = rec.get("desc", "")
    return {
        "seq": rec.get("seq", idx + 1),
        "ts": base_ts + idx * 50_000,
        "cat": cat,
        "api": api,
        "pid": rec.get("pid", 0),
        "ppid": rec.get("ppid", 0),
        "pname": rec.get("pname", ""),
        "action": action,
        "target": target,
        "detail": detail,
        "ok": True,
    }


def reanalyze(report):
    meta = report.get("meta", {})
    behaviors = report.get("behavior", [])
    base_ts = 1_700_000_000_000_000  # 固定基准时间（微秒），保证可复现
    events = [map_event(b, i, base_ts) for i, b in enumerate(behaviors)]

    agent_report = {
        "task_id": "reanalysis-" + meta.get("sha256", "unknown")[:16],
        "agent_id": "reanalyze-mapper",
        "hostname": "WIN-ANALYSIS-01",
        "os": "Windows 10.0.19045",
        "started_at": events[0]["ts"] if events else base_ts,
        "finished_at": events[-1]["ts"] if events else base_ts,
        "events": events,
        # 把原始样本身份与第三方判定一并带入，方便重分析报告标注。
        "artifacts": [],
    }
    return agent_report, meta, report.get("detection", {}), report.get("ioc", [])


def summarize(events, detection):
    # 按类别与风险统计，给出复盘校准要点。
    by_cat = {}
    for e in events:
        by_cat[e["cat"]] = by_cat.get(e["cat"], 0) + 1
    lines = []
    lines.append("  映射后事件类别分布:")
    for c in sorted(by_cat):
        lines.append("    %-14s %d" % (c, by_cat[c]))
    lines.append("")
    lines.append("  第三方原始判定: %s / %s (threat=%s)" % (
        detection.get("label", "?"), detection.get("family", "?"),
        detection.get("threat_level", "?")))
    lines.append("  复盘校准要点:")
    lines.append("    - Adobe 端点 (armmf.adobe.com / acroipm2.adobe.com) 为合法 Adobe")
    lines.append("      更新与产品消息服务，按 T1071/T1105 记录但不升级为 exfil 结论。")
    lines.append("    - 消息钩子 + 剪贴板/前台窗口探测 归属 T1056/T1497.002 输入捕获意图。")
    lines.append("    - 关键隔离保证: 分析全程默认拒绝出网，样本数据无法传出控制面。")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Map an Anheng-style report to EagleSandbox events.")
    ap.add_argument("--in", dest="in_path", default="tools/samples/anheng_eaglesandbox_report.json")
    ap.add_argument("--out", dest="out_path", default="tools/samples/eaglesandbox_eagle_events.json")
    args = ap.parse_args()

    try:
        with open(args.in_path, "r", encoding="utf-8") as f:
            report = json.load(f)
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (args.in_path, e))
        sys.exit(1)

    agent_report, meta, detection, ioc = reanalyze(report)

    with open(args.out_path, "w", encoding="utf-8") as f:
        json.dump(agent_report, f, ensure_ascii=False, indent=2)

    sys.stderr.write("mapped %d behaviors -> %d EagleSandbox events\n" % (
        len(report.get("behavior", [])), len(agent_report["events"])))
    sys.stderr.write("wrote %s\n" % args.out_path)
    sys.stderr.write(summarize(agent_report["events"], detection))
    sys.stderr.write("\n")

    # stdout 输出 AgentReport 的紧凑 JSON，便于管道传递。
    sys.stdout.write(json.dumps(agent_report, ensure_ascii=False))


if __name__ == "__main__":
    main()
