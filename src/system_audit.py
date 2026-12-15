"""Endpoint system health auditing (OS, CPU, disk thresholds, and environment checks)."""

from __future__ import annotations

import os
import platform
import shutil
from datetime import datetime, timezone
from pathlib import Path


def evaluate_disk_status(used_pct: float, warn_pct: float = 80.0, crit_pct: float = 90.0) -> str:
    """Classify disk utilization into OK, WARN, or CRITICAL."""
    if used_pct >= crit_pct:
        return "CRITICAL"
    if used_pct >= warn_pct:
        return "WARN"
    return "OK"


def collect_system_health(target_path: str | Path = ".", warn_pct: float = 80.0, crit_pct: float = 90.0) -> dict[str, object]:
    """Gather cross-platform endpoint hardware, OS, and storage health metrics."""
    resolved = Path(target_path).resolve()
    usage = shutil.disk_usage(resolved)
    total_gb = round(usage.total / (1024 ** 3), 2)
    used_gb = round(usage.used / (1024 ** 3), 2)
    free_gb = round(usage.free / (1024 ** 3), 2)
    used_pct = round((usage.used / usage.total) * 100.0, 2) if usage.total else 0.0

    return {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_cores": os.cpu_count() or 1,
        "disk": {
            "path": str(resolved),
            "total_gb": total_gb,
            "used_gb": used_gb,
            "free_gb": free_gb,
            "used_pct": used_pct,
            "status": evaluate_disk_status(used_pct, warn_pct=warn_pct, crit_pct=crit_pct),
        },
    }
