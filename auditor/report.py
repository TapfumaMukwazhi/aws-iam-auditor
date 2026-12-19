"""Turns findings into a readable summary and saved report files."""
import json
import os
from datetime import datetime, timezone


def summarize(findings):
    summary = {"total": len(findings), "HIGH": 0, "MEDIUM": 0, "LOW": 0, "ERROR": 0}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1
    return summary


def format_text(findings):
    s = summarize(findings)
    now = datetime.now(timezone.utc)
    lines = [
        "AWS IAM Audit Report",
        f"Generated: {now:%Y-%m-%d %H:%M} UTC",
        f"Total: {s['total']} | HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | LOW: {s['LOW']}",
        "",
    ]
    if not findings:
        lines.append("No issues found.")
    for f in findings:
        lines.append(f"[{f['severity']}] {f['check']} -> {f['resource']}")
        lines.append(f"    {f['detail']}")
        if f.get("ai_explanation"):
            lines.append("    AI suggestion (review before acting):")
            for ai_line in f["ai_explanation"].splitlines():
                lines.append(f"      {ai_line}")
    return "\n".join(lines)


def save_reports(findings, folder="reports"):
    os.makedirs(folder, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(folder, f"iam-audit-{stamp}.json")
    txt_path = os.path.join(folder, f"iam-audit-{stamp}.txt")
    with open(json_path, "w") as fh:
        json.dump({"summary": summarize(findings), "findings": findings}, fh, indent=2)
    with open(txt_path, "w") as fh:
        fh.write(format_text(findings))
    return [json_path, txt_path]