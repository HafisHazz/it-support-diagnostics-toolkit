"""Network troubleshooting utilities: DNS resolution, TCP port probes, and TLS cert checks."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone


def check_dns(hostname: str) -> dict[str, object]:
    """Measure DNS A/AAAA resolution latency for a hostname."""
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(hostname, None)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        ips = sorted({item[4][0] for item in infos})
        return {"hostname": hostname, "resolved": True, "ips": ips, "latency_ms": elapsed_ms, "error": None}
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {"hostname": hostname, "resolved": False, "ips": [], "latency_ms": elapsed_ms, "error": str(exc)}


def check_tcp_port(host: str, port: int, timeout_sec: float = 2.0) -> dict[str, object]:
    """Test TCP reachability and handshake latency to host:port."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return {"host": host, "port": port, "reachable": True, "latency_ms": elapsed_ms, "error": None}
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {"host": host, "port": port, "reachable": False, "latency_ms": elapsed_ms, "error": str(exc)}


def check_tls_expiry(hostname: str, port: int = 443, timeout_sec: float = 3.0) -> dict[str, object]:
    """Inspect a remote HTTPS/TLS certificate and calculate days remaining until expiry."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter", "")
        expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expiry_dt - datetime.now(timezone.utc)).days
        return {
            "hostname": hostname,
            "port": port,
            "valid": days_left > 0,
            "expires_utc": expiry_dt.isoformat(),
            "days_remaining": days_left,
            "error": None,
        }
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"hostname": hostname, "port": port, "valid": False, "expires_utc": None, "days_remaining": None, "error": str(exc)}
