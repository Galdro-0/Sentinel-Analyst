import csv
import json
from pathlib import Path
import tempfile
import unittest

from procmon_adapter import convert, sha256_file
from agent_analyse import analyse


class ProcmonAdapterTests(unittest.TestCase):
    def fixture(self, folder, rows):
        path = Path(folder) / "capture.csv"
        manifest = Path(folder) / "manifest.json"
        columns = ["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"]
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            for operation, pid, target, status in rows:
                writer.writerow({"Time of Day": "09:00:00.0000000", "Process Name": "powershell.exe", "PID": pid,
                                 "Operation": operation, "Path": target, "Result": status, "Detail": "fixture"})
        manifest.write_text(json.dumps({"status": "success", "declared_benign": True, "collector_pid": 42,
                                       "demo_file": "C:\\Lab\\demo.txt", "csv_sha256": sha256_file(path)}), encoding="utf-8")
        return path, manifest

    def test_exact_scope_and_no_write_inferred_from_open(self):
        with tempfile.TemporaryDirectory() as folder:
            path, manifest = self.fixture(folder, [
                ("CreateFile", "42", "C:\\Lab\\demo.txt", "SUCCESS"),
                ("WriteFile", "43", "C:\\Lab\\demo.txt", "SUCCESS"),
                ("WriteFile", "42", "C:\\Lab\\demo.txt.bak", "SUCCESS"),
                ("WriteFile", "42", "C:\\Lab\\demo.txt", "SUCCESS")])
            report = convert(path, manifest)
            self.assertEqual(len(report["dynamic"]["events"]), 1)
            self.assertEqual(report["dynamic"]["events"][0]["id"], "procmon:csv:5")
            self.assertEqual(report["adapter_coverage"]["matching_operations"]["CreateFile"], 1)
            result = analyse(report)
            self.assertEqual(result["adapter_coverage"]["normalized_write_events"], 1)
            self.assertIn("Les lectures, ouvertures et autres opérations restent uniquement dans le CSV.", result["limitations"])

    def test_failed_unknown_status_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            path, manifest = self.fixture(folder, [("WriteFile", "42", "C:\\Lab\\demo.txt", "ACCESS DENIED"),
                                                  ("WriteFile", "42", "C:\\Lab\\demo.txt", "REPARSE")])
            self.assertEqual([e["status"] for e in convert(path, manifest)["dynamic"]["events"]], ["failed", "unknown"])

    def test_modified_source_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path, manifest = self.fixture(folder, [("WriteFile", "42", "C:\\Lab\\demo.txt", "SUCCESS")])
            with path.open("a") as stream:
                stream.write("modified")
            with self.assertRaisesRegex(ValueError, "empreinte"):
                convert(path, manifest)

    def test_no_supported_event_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path, manifest = self.fixture(folder, [("ReadFile", "42", "C:\\Lab\\demo.txt", "SUCCESS")])
            with self.assertRaisesRegex(ValueError, "Aucune opération"):
                convert(path, manifest)


if __name__ == "__main__":
    unittest.main()
