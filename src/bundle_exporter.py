"""Generate ticket-ready L2 escalation diagnostic bundles (JSON, Markdown, HTML)."""

from __future__ import annotations

import json
from pathlib import Path


def export_diagnostic_bundle(
    report: dict[str, object],
    output_dir: str | Path,
) -> dict[str, Path]:
    """Write JSON, Markdown, and HTML diagnostic reports to output_dir."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    json_path = out / "diagnostic_report.json"
    md_path = out / "diagnostic_report.md"
    html_path = out / "diagnostic_report.html"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    sys_info = report.get("system", {})
    disk = sys_info.get("disk", {})
    logs = report.get("logs", {})
    net = report.get("network", [])

    net_lines = "\n".join(
        f"- `{n.get('host')}:{n.get('port')}` -> **{'UP' if n.get('reachable') else 'DOWN'}** ({n.get('latency_ms')} ms)"
        for n in net
    ) or "- Network checks skipped (`--offline` mode)"

    sig_lines = "\n".join(
        f"- ({s['count']}x) `{s['signature']}`"
        for s in logs.get("top_error_signatures", [])
    ) or "- No error signatures parsed"

    md_text = f"""# IT Support Diagnostic Escalation Bundle

## Endpoint Summary
- **Hostname:** `{sys_info.get('hostname', 'N/A')}`
- **OS:** {sys_info.get('os', 'N/A')} ({sys_info.get('architecture', '')})
- **CPU Cores:** {sys_info.get('cpu_cores', 'N/A')}
- **Disk Usage:** {disk.get('used_gb', 0)} GB / {disk.get('total_gb', 0)} GB ({disk.get('used_pct', 0)}% - **{disk.get('status', 'OK')}**)

## Network & Port Probes
{net_lines}

## Log Triage Summary
- **Total Lines:** {logs.get('total_lines', 0)}
- **Severity Breakdown:** `{json.dumps(logs.get('severity_counts', {}))}`

### Top Recurring Error Signatures
{sig_lines}
"""
    md_path.write_text(md_text, encoding="utf-8")

    payload = json.dumps(report)
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>IT Support Diagnostic Report</title>
<style>
  body {{ background:#0f172a; color:#f8fafc; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; padding:2rem; }}
  .wrap {{ max-width:1050px; margin:0 auto; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:1rem; margin:1.25rem 0; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:1rem 1.2rem; }}
  .lbl {{ font-size:0.75rem; color:#94a3b8; text-transform:uppercase; }}
  .val {{ font-size:1.35rem; font-weight:700; margin-top:0.25rem; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.88rem; margin-top:0.5rem; }}
  th, td {{ padding:0.55rem; border-bottom:1px solid #334155; text-align:left; }}
  .badge {{ padding:0.15rem 0.55rem; border-radius:999px; font-size:0.75rem; font-weight:600; }}
  .OK {{ background:#064e3b; color:#6ee7b7; }}
  .WARN {{ background:#78350f; color:#fcd34d; }}
  .CRITICAL {{ background:#7f1d1d; color:#fca5a5; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>IT Support Endpoint &amp; Incident Diagnostic Bundle</h1>
  <div class="grid" id="summary"></div>
  <div class="card"><h2>Top Recurring Error Signatures</h2><table><thead><tr><th>Count</th><th>Signature</th></tr></thead><tbody id="sigs"></tbody></table></div>
</div>
<script>
const R = {payload};
const sys = R.system || {{}};
const disk = sys.disk || {{}};
const sev = (R.logs && R.logs.severity_counts) || {{}};
document.getElementById("summary").innerHTML = [
  ["Hostname", sys.hostname || "-", sys.os || ""],
  ["Disk Health", (disk.used_pct || 0) + "% Used", `<span class="badge ${{disk.status || 'OK'}}">${{disk.status || 'OK'}}</span>`],
  ["Errors / Critical", (sev.ERROR || 0) + " / " + (sev.CRITICAL || 0), (R.logs ? R.logs.total_lines : 0) + " log lines scanned"],
  ["CPU Cores", sys.cpu_cores || "-", "Python " + (sys.python_version || "")]
].map(([l,v,s]) => `<div class="card"><div class="lbl">${{l}}</div><div class="val">${{v}}</div><div>${{s}}</div></div>`).join("");

const sigs = (R.logs && R.logs.top_error_signatures) || [];
document.getElementById("sigs").innerHTML = sigs.map(s => `<tr><td><strong>${{s.count}}x</strong></td><td><code>${{s.signature}}</code></td></tr>`).join("") || "<tr><td colspan='2'>No errors</td></tr>";
</script>
</body>
</html>
"""
    html_path.write_text(html, encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "html": html_path}
