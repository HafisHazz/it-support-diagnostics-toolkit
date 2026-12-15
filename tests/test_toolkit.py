"""Automated unit tests for IT Support Diagnostics Toolkit."""

import socket
import tempfile
import threading
import unittest
from pathlib import Path

from src.bundle_exporter import export_diagnostic_bundle
from src.log_analyzer import parse_log_file
from src.network_probe import check_tcp_port
from src.system_audit import collect_system_health, evaluate_disk_status


class TestDiagnosticsToolkit(unittest.TestCase):
    def test_disk_thresholds(self) -> None:
        self.assertEqual(evaluate_disk_status(55.0), "OK")
        self.assertEqual(evaluate_disk_status(82.5), "WARN")
        self.assertEqual(evaluate_disk_status(94.0), "CRITICAL")

    def test_log_analyzer_groups_recurring_errors(self) -> None:
        sample_log = Path(__file__).resolve().parent.parent / "samples" / "app_incident.log"
        summary = parse_log_file(sample_log)
        self.assertEqual(summary["total_lines"], 12)
        self.assertEqual(summary["severity_counts"]["ERROR"], 6)
        self.assertEqual(summary["severity_counts"]["CRITICAL"], 1)
        top_sig = summary["top_error_signatures"][0]
        self.assertEqual(top_sig["count"], 3)

    def test_local_tcp_port_probe_and_bundle_export(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def accept_once() -> None:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                pass

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        try:
            probe = check_tcp_port("127.0.0.1", port, timeout_sec=1.5)
            self.assertTrue(probe["reachable"])
        finally:
            srv.close()

        with tempfile.TemporaryDirectory() as tmp:
            bundle = {
                "system": collect_system_health(),
                "network": [probe],
                "logs": parse_log_file(Path(__file__).resolve().parent.parent / "samples" / "app_incident.log"),
            }
            outputs = export_diagnostic_bundle(bundle, tmp)
            self.assertTrue(outputs["json"].exists())
            self.assertTrue(outputs["markdown"].exists())
            self.assertTrue(outputs["html"].exists())


if __name__ == "__main__":
    unittest.main()
