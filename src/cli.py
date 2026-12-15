"""CLI entrypoint for the IT Support & Endpoint Diagnostics Toolkit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.bundle_exporter import export_diagnostic_bundle
from src.log_analyzer import parse_log_file
from src.network_probe import check_dns, check_tcp_port
from src.system_audit import collect_system_health

DEFAULT_LOG = Path(__file__).resolve().parent.parent / "samples" / "app_incident.log"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "reports"


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IT Support Endpoint & Network Diagnostics CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Run system health, optional network probes, and log triage")
    audit_cmd.add_argument("--log", default=str(DEFAULT_LOG), help="Path to incident log file")
    audit_cmd.add_argument("--output", default=str(DEFAULT_OUT), help="Output directory for diagnostic bundle")
    audit_cmd.add_argument("--offline", action="store_true", help="Skip external DNS/port probes")
    audit_cmd.add_argument("--targets", nargs="*", default=["1.1.1.1:443", "8.8.8.8:53"], help="host:port pairs")

    logs_cmd = sub.add_parser("logs", help="Analyze an incident log file")
    logs_cmd.add_argument("log_file", help="Path to log file")

    port_cmd = sub.add_parser("check-port", help="Test TCP connectivity to host:port")
    port_cmd.add_argument("host")
    port_cmd.add_argument("port", type=int)

    args = parser.parse_args(argv)

    if args.command == "logs":
        print(json.dumps(parse_log_file(args.log_file), indent=2))
        return 0

    if args.command == "check-port":
        print(json.dumps(check_tcp_port(args.host, args.port), indent=2))
        return 0

    network_results = []
    dns_results = []
    if not args.offline:
        dns_results.append(check_dns("github.com"))
        for item in args.targets:
            host, port_str = item.split(":")
            network_results.append(check_tcp_port(host, int(port_str)))

    bundle = {
        "system": collect_system_health(),
        "dns": dns_results,
        "network": network_results,
        "logs": parse_log_file(args.log),
    }
    paths = export_diagnostic_bundle(bundle, args.output)
    print(json.dumps({k: str(v) for k, v in paths.items()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
