from copy import deepcopy
import io
import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from agent_analyse import analyse, validate
from interface_services import export_markdown
from lmstudio_connector import findings
import virustotal_connector as vt

SHA256 = "a" * 64
TEST_KEY = "unit-test-key-not-a-real-credential"


def file_fixture():
    return {"data": {"id": SHA256, "type": "file", "attributes": {
        "sha256": SHA256, "size": 2048, "meaningful_name": "demo_benigne.exe", "type_description": "Win32 EXE",
        "last_analysis_date": 1700000000,
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 2},
        "pe_info": {"import_list": [{"library_name": "KERNEL32.dll", "imported_functions": ["WriteFile"]}]}
    }}}


def behaviour_fixture():
    # Jeu de données entièrement synthétique, sans requête externe.
    return {"data": {
        "files_written": ["C:\\Lab\\demo.txt"], "calls_highlighted": ["RegSetValueExW"],
        "ip_traffic": [{"destination_ip": "192.0.2.10", "destination_port": 443, "transport_layer_protocol": "TCP"}],
        "http_conversations": [{"url": "https://telemetrie.example.test/status", "response_status_code": 200}],
        "registry_keys_set": [{"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "demo.exe"}],
        "mitre_attack_techniques": [{"id": "T1547.001", "signature_description": "Signalement externe synthétique"}]
    }}


class NormalizationTests(unittest.TestCase):
    def test_hash_validation_and_scope(self):
        self.assertEqual(vt.normalize_sha256(" " + SHA256.upper() + " "), SHA256)
        for value in ("../download", "x" * 64, "a" * 32, None):
            with self.subTest(value=value), self.assertRaises(vt.VirusTotalError):
                vt.normalize_sha256(value)
        with self.assertRaises(vt.VirusTotalError):
            vt.normalize(file_fixture(), SHA256, declared_benign=False)

    def test_file_only_is_not_a_clean_verdict(self):
        result = analyse(vt.normalize(file_fixture(), SHA256, declared_benign=True))
        self.assertEqual(result["verdict"], "non_determine")
        self.assertFalse(result["coverage"]["dynamic"])
        self.assertFalse(result["attack_hypotheses"])
        self.assertEqual(result["sensitive_apis"][0]["basis"], "import_statique")
        self.assertEqual(result["candidate_iocs"][0]["value"], SHA256)
        self.assertIsNotNone(result["external_enrichment"]["last_analysis_date_utc"])

    def test_summary_preserves_unknown_status_and_separates_external_techniques(self):
        report = vt.normalize(file_fixture(), SHA256, declared_benign=True, behaviour_payload=behaviour_fixture(), behaviour_status="available")
        result = analyse(report)
        self.assertEqual(len(result["behaviors"]), 4)
        self.assertEqual({e["status"] for e in result["behaviors"]}, {"unknown"})
        self.assertFalse(result["attack_hypotheses"])
        self.assertEqual(result["external_enrichment"]["reported_attack_techniques"][0]["id"], "T1547.001")
        self.assertFalse(any(e["type"] == "registry_set" for e in report["dynamic"]["events"]))
        self.assertEqual(len(result["candidate_iocs"]), 5)
        ids = {e["id"] for e in result["evidence"]}
        for section in ("behaviors", "candidate_iocs", "sensitive_apis"):
            for item in result[section]:
                self.assertTrue(set(item["evidence_ids"]) <= ids)
        self.assertIn("metadata:virustotal", ids)
        self.assertEqual(findings(result)[-1]["fact"]["evidence_ids"], ["metadata:virustotal"])

    def test_missing_date_is_not_replaced_by_retrieval_date(self):
        payload = file_fixture()
        payload["data"]["attributes"].pop("last_analysis_date")
        report = vt.normalize(payload, SHA256, declared_benign=True)
        self.assertIsNone(report["external_enrichment"]["last_analysis_date_utc"])

    def test_tactics_use_catalog_identity_and_retain_external_provenance(self):
        summary = behaviour_fixture()
        summary["data"]["mitre_attack_techniques"].extend([
            {"id": "T1059.001", "signature_description": "Fixture"},
            {"id": "T1059.001", "signature_description": "Même technique"},
            {"id": "T9999", "signature_description": "Identifiant fictif"},
        ])
        report = vt.normalize(file_fixture(), SHA256, declared_benign=True,
                              behaviour_payload=summary, behaviour_status="available")
        report["dynamic"]["events"].append({"id": "local-test", "type": "process_enumeration", "status": "success"})
        result = analyse(report)
        tactics = result["attack_tactics"]
        self.assertEqual(tactics["catalog"]["version"], "20.1")
        self.assertEqual(tactics["unmapped_external_techniques"], ["T9999"])
        self.assertEqual([item["id"] for item in result["attack_hypotheses"]], ["T1057"])
        self.assertEqual({
            (row["technique_id"], row["tactic_id"], row["origin"]) for row in tactics["mappings"]
        }, {
            ("T1057", "TA0007", "local_rule"),
            ("T1059.001", "TA0002", "virustotal"),
            ("T1547.001", "TA0003", "virustotal"),
            ("T1547.001", "TA0004", "virustotal"),
        })
        row = next(row for row in tactics["mappings"] if row["technique_id"] == "T1059.001")
        self.assertEqual(row["evidence_ids"], ["metadata:virustotal"])
        self.assertEqual(row["source_pointers"], ["data.mitre_attack_techniques[1]", "data.mitre_attack_techniques[2]"])

    def test_mismatched_or_malformed_file_identity_rejected(self):
        for value in ("b" * 64, 123, None):
            payload = file_fixture()
            payload["data"]["id"] = value
            with self.subTest(value=value), self.assertRaises(vt.VirusTotalError):
                vt.normalize(payload, SHA256, declared_benign=True)

    def test_import_limit_and_invalid_values_are_explicit(self):
        payload = file_fixture()
        payload["data"]["attributes"]["pe_info"]["import_list"][0]["imported_functions"] = ["WriteFile"] * 501
        report = vt.normalize(payload, SHA256, declared_benign=True)
        self.assertEqual(len(report["static"]["imports"]), 500)
        self.assertEqual(report["adapter_coverage"]["omitted_items"], 1)
        self.assertTrue(any("omis" in text for text in report["adapter_coverage"]["limitations"]))
        summary = behaviour_fixture()
        summary["data"]["ip_traffic"] = [{"destination_ip": True}, {"destination_ip": "999.1.1.1"}]
        report = vt.normalize(file_fixture(), SHA256, declared_benign=True, behaviour_payload=summary, behaviour_status="available")
        self.assertFalse(any(e.get("destination") == "0.0.0.1" for e in report["dynamic"]["events"]))

    def test_metadata_ids_cannot_collide_with_source_ids(self):
        report = vt.normalize(file_fixture(), SHA256, declared_benign=True)
        report["static"]["imports"][0]["id"] = "metadata:sample.sha256"
        with self.assertRaisesRegex(ValueError, "réservé"):
            validate(report)

    def test_markdown_keeps_external_source_and_separate_techniques(self):
        result = analyse(vt.normalize(file_fixture(), SHA256, declared_benign=True, behaviour_payload=behaviour_fixture(), behaviour_status="available"))
        text = export_markdown(result)
        self.assertIn("Informations externes VirusTotal", text)
        self.assertIn("T1547.001", text)
        self.assertIn("TA0003 Persistance", text)
        self.assertIn("Signalement de VirusTotal", text)
        self.assertIn("undetected ne signifie pas bénin", text)


class FetchTests(unittest.TestCase):
    def test_no_key_or_no_scope_makes_no_request(self):
        with patch.dict(os.environ, {"VT_API_KEY": ""}), patch.object(vt, "_request_json") as request:
            with self.assertRaises(vt.VirusTotalError):
                vt.fetch_report(SHA256, declared_benign=True)
            request.assert_not_called()
        with patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(vt, "_request_json") as request:
            with self.assertRaises(vt.VirusTotalError):
                vt.fetch_report(SHA256, declared_benign=False)
            request.assert_not_called()

    def test_optional_behaviour_failure_keeps_file_metadata(self):
        for code in ("forbidden", "not_found", "quota_exceeded", "network_error"):
            with self.subTest(code=code), patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(vt, "_request_json", side_effect=[(file_fixture(), "file_digest"), vt.VirusTotalError(code, "Indisponible")]):
                report = vt.fetch_report(SHA256, declared_benign=True)
                self.assertNotIn("dynamic", report)
                self.assertEqual(report["external_enrichment"]["behaviour"]["status"], code)
                self.assertTrue(report["static"]["imports"])
                self.assertNotIn(TEST_KEY, json.dumps(report))

    def test_explicit_session_key_is_forwarded_without_environment_key(self):
        with patch.dict(os.environ, {"VT_API_KEY": ""}), patch.object(vt, "_request_json", return_value=(file_fixture(), "digest")) as request:
            vt.fetch_report(SHA256, declared_benign=True, include_behaviour=False, api_key=TEST_KEY)
            request.assert_called_once_with("files/" + SHA256, TEST_KEY)

    def test_success_uses_only_two_read_routes(self):
        with patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(vt, "_request_json", side_effect=[(file_fixture(), "file_digest"), (behaviour_fixture(), "behaviour_digest")]) as request:
            report = vt.fetch_report(SHA256, declared_benign=True)
        self.assertEqual([call.args[0] for call in request.call_args_list], ["files/" + SHA256, "files/" + SHA256 + "/behaviour_summary"])
        self.assertEqual(report["external_enrichment"]["behaviour"]["status"], "available")
        self.assertNotIn(TEST_KEY, json.dumps(analyse(report)))

    def test_null_behaviour_summary_keeps_file_report(self):
        with patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(
            vt, "_request_json", side_effect=[(file_fixture(), "file_digest"), ({"data": None}, "dynamic_digest")]
        ):
            report = vt.fetch_report(SHA256, declared_benign=True)
        self.assertNotIn("dynamic", report)
        self.assertEqual(report["external_enrichment"]["behaviour"]["status"], "no_behaviour")
        self.assertIn("Résumé dynamique : aucun résumé fourni", export_markdown(analyse(report)))

    def test_behaviour_not_requested_and_malformed_summary(self):
        with patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(vt, "_request_json", return_value=(file_fixture(), "digest")) as request:
            report = vt.fetch_report(SHA256, declared_benign=True, include_behaviour=False)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(report["external_enrichment"]["behaviour"]["status"], "not_requested")
        with patch.dict(os.environ, {"VT_API_KEY": TEST_KEY}), patch.object(vt, "_request_json", side_effect=[(file_fixture(), "file_digest"), ({"data": {"attributes": None}}, "dynamic_digest")]):
            report = vt.fetch_report(SHA256, declared_benign=True)
        self.assertNotIn("dynamic", report)
        self.assertEqual(report["external_enrichment"]["behaviour"]["status"], "invalid_response")


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.rate_patch = patch.object(vt, "_take_request_slot")
        self.rate_patch.start()
        self.addCleanup(self.rate_patch.stop)

    def test_request_is_get_without_body_and_key_stays_in_header(self):
        raw = json.dumps(file_fixture()).encode()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = raw
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(vt, "build_opener", return_value=opener):
            payload, digest = vt._request_json("files/" + SHA256, TEST_KEY)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertIsNone(request.data)
        self.assertNotIn(TEST_KEY, request.full_url)
        self.assertEqual(request.get_header("X-apikey"), TEST_KEY)
        self.assertEqual(len(digest), 64)

    def test_http_errors_are_sanitized_including_redirect(self):
        for status, code in ((401, "unauthorized"), (403, "forbidden"), (404, "not_found"), (429, "quota_exceeded"), (302, "redirect_blocked")):
            error = HTTPError("https://www.virustotal.com", status, TEST_KEY, None, io.BytesIO(TEST_KEY.encode()))
            opener = MagicMock()
            opener.open.side_effect = error
            with self.subTest(status=status), patch.object(vt, "build_opener", return_value=opener), self.assertRaises(vt.VirusTotalError) as caught:
                vt._request_json("files/" + SHA256, TEST_KEY)
            self.assertEqual(caught.exception.code, code)
            self.assertNotIn(TEST_KEY, str(caught.exception))
        self.assertIsNone(vt.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.test"))

    def test_unapproved_route_never_calls_http(self):
        with patch.object(vt, "build_opener") as opener, self.assertRaises(vt.VirusTotalError):
            vt._request_json("files/" + SHA256 + "/download", TEST_KEY)
        opener.assert_not_called()

    def test_network_error_and_invalid_body_are_not_echoed(self):
        opener = MagicMock()
        opener.open.side_effect = URLError(TEST_KEY)
        with patch.object(vt, "build_opener", return_value=opener), self.assertRaises(vt.VirusTotalError) as caught:
            vt._request_json("files/" + SHA256, TEST_KEY)
        self.assertNotIn(TEST_KEY, str(caught.exception))
        opener.open.side_effect = None
        response = MagicMock()
        opener.open.return_value = response
        response.__enter__.return_value.read.return_value = TEST_KEY.encode()
        with patch.object(vt, "build_opener", return_value=opener), self.assertRaises(vt.VirusTotalError) as caught:
            vt._request_json("files/" + SHA256, TEST_KEY)
        self.assertNotIn(TEST_KEY, str(caught.exception))


class RateLimitTests(unittest.TestCase):
    def test_four_calls_per_minute_without_sleep(self):
        with patch.object(vt, "_request_times", vt.deque()), patch.object(vt.time, "monotonic", return_value=0):
            for _ in range(4):
                vt._take_request_slot()
            with self.assertRaises(vt.VirusTotalError):
                vt._take_request_slot()
            with patch.object(vt.time, "monotonic", return_value=61):
                vt._take_request_slot()
            self.assertEqual(len(vt._request_times), 1)


if __name__ == "__main__":
    unittest.main()
