# IT Support & Endpoint Diagnostics Toolkit

Cross-platform **IT Support / Service Desk Diagnostics CLI** built in Python (zero external dependencies) to speed up L1/L2 troubleshooting, incident log triage, network port verification, and L2 escalation handoffs.

## Capabilities
1. **Endpoint Health Audit (`src/system_audit.py`):** Checks OS/architecture, CPU cores, and disk space with configurable `OK / WARN / CRITICAL` thresholds.
2. **Network & TLS Troubleshooting (`src/network_probe.py`):** Measures DNS resolution latency, verifies TCP port reachability (HTTPS, RDP, SMB, SMTP, SSH), and checks TLS certificate days-to-expiry.
3. **Incident Log Analyzer (`src/log_analyzer.py`):** Parses structured logs, aggregates severity counts (`INFO`, `WARN`, `ERROR`, `CRITICAL`), and groups recurring error signatures (e.g., AD account lockouts, VPN IKEv2 timeouts, DB pool exhaustion).
4. **Escalation Bundle Exporter (`src/bundle_exporter.py`):** Exports JSON, Markdown, and interactive HTML diagnostic reports ready to attach to Jira / ServiceNow / Zendesk tickets.

## Quick Start

```bash
# Run full endpoint + log audit offline and generate reports
python -m src.cli audit --offline

# Analyze an incident log directly
python -m src.cli logs samples/app_incident.log

# Check TCP port reachability
python -m src.cli check-port 1.1.1.1 443

# Run automated tests
python -m unittest discover -s tests -v
```
