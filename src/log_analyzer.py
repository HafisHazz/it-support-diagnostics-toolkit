"""IT Support log parser for incident triage, severity counts, and recurring error signatures."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>INFO|WARN|WARNING|ERROR|CRITICAL)\s+"
    r"\[(?P<component>[^\]]+)\]\s+(?P<message>.+)$"
)


def parse_log_file(log_path: str | Path) -> dict[str, object]:
    """Parse structured incident log lines and summarize severity and top recurring errors."""
    path = Path(log_path)
    severity_counts: Counter[str] = Counter()
    component_errors: Counter[str] = Counter()
    signature_counts: Counter[str] = Counter()
    critical_events: list[dict[str, str]] = []
    total_lines = 0

    with path.open(encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            total_lines += 1
            match = LOG_PATTERN.match(line)
            if not match:
                severity_counts["UNPARSED"] += 1
                continue

            level = match.group("level")
            if level == "WARNING":
                level = "WARN"
            component = match.group("component")
            message = match.group("message")
            severity_counts[level] += 1

            if level in {"ERROR", "CRITICAL"}:
                component_errors[component] += 1
                # Strip user/ip/numeric noise to group recurring incident signatures
                normalized_sig = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", message)
                normalized_sig = re.sub(r"user=\S+", "user=<USER>", normalized_sig)
                signature_counts[f"[{component}] {normalized_sig}"] += 1
                critical_events.append({
                    "timestamp": match.group("timestamp"),
                    "level": level,
                    "component": component,
                    "message": message,
                })

    return {
        "log_file": str(path),
        "total_lines": total_lines,
        "severity_counts": dict(severity_counts),
        "top_error_components": [
            {"component": comp, "count": cnt}
            for comp, cnt in component_errors.most_common(5)
        ],
        "top_error_signatures": [
            {"signature": sig, "count": cnt}
            for sig, cnt in signature_counts.most_common(5)
        ],
        "recent_critical_events": critical_events[-10:],
    }
