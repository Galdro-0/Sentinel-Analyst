from copy import deepcopy
import json
from io import BytesIO
import os
from pathlib import Path
from time import monotonic
import unittest
from unittest.mock import patch

from interface_services import antivirus_counts, export_markdown, keep_history, models_at, run_analysis
from mitre_attack import catalog, catalog_description
from mitre_taxii import TaxiiError

try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

ROOT = Path(__file__).resolve().parents[1]


class InterfaceServicesTests(unittest.TestCase):
    def test_antivirus_total_labels_no_detection_as_no_signal(self):
        self.assertEqual(antivirus_counts({"undetected": 59}), [("Aucun signalement", 59)])

    def test_history_is_bounded_and_does_not_change_with_current_result(self):
        history = []
        result = {"behaviors": [{"status": "unknown"}]}
        for index in range(7):
            history = keep_history(history, result, str(index))
        result["behaviors"][0]["status"] = "success"
        self.assertEqual(len(history), 5)
        self.assertEqual(history[0]["label"], "6")
        self.assertEqual(history[0]["result"]["behaviors"][0]["status"], "unknown")

    def test_markdown_export_escapes_report_content_and_preserves_evidence(self):
        report = json.loads((ROOT / "exemples/rapport_benin.json").read_text(encoding="utf-8"))
        report["sample"]["id"] = "<script>alert(1)</script> [clic](HTTPS://example.test)"
        output = export_markdown(run_analysis(report, "fixture", "digest"))
        self.assertNotIn("<script>", output)
        self.assertNotIn("[clic](", output)
        self.assertNotIn("HTTPS://", output)
        self.assertIn("d2", output)
        self.assertIn("échoué selon la source", output)

    def test_remote_model_server_rejected_before_request(self):
        with self.assertRaisesRegex(ValueError, "locale"):
            models_at("https://example.com")


@unittest.skipIf(AppTest is None, "Installer requirements-interface.txt pour les tests de l'interface")
class InterfaceFlowTests(unittest.TestCase):
    def app(self):
        app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
        self.assertEqual(len(app.exception), 0)
        return app

    def analyze_example(self):
        report = json.loads((ROOT / "exemples/rapport_benin.json").read_text(encoding="utf-8"))
        report["external_enrichment"] = {"provider": "VirusTotal"}
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch(
            "virustotal_connector.fetch_report", return_value=report
        ):
            app = self.app()
            app.text_input(key="vt_sha256").set_value("a" * 64).run()
            app.button(key="analyse").click().run()
        self.assertEqual(len(app.exception), 0)
        return app

    def test_example_analysis_and_evidence(self):
        app = self.analyze_example()
        self.assertEqual([metric.value for metric in app.metric], ["4", "4", "1", "2"])
        self.assertIn("d2", app.selectbox(key="evidence_select_True").options)
        self.assertEqual(app.session_state["result"]["verdict"], "non_determine")
        app.radio(key="evidence_scope_True").set_value("Dynamique").run()
        self.assertIn("d2", app.selectbox(key="evidence_select_True").options)
        self.assertNotIn("s1", app.selectbox(key="evidence_select_True").options)

    def test_dashboard_shortcuts_open_filtered_results_and_evidence(self):
        app = self.analyze_example()
        app.button(key="open_status_failed_True").click().run()
        self.assertEqual(app.session_state["result_tabs_True"], "Comportements")
        self.assertEqual(app.multiselect(key="status_filter_True").value, ["failed"])
        app.text_input(key="evidence_search_True").set_value("observation-inexistante").run()
        self.assertEqual(app.selectbox(key="evidence_select_True").options, [])
        app.button(key="open_technique_evidence_True").click().run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.session_state["result_tabs_True"], "Preuves")
        self.assertEqual(app.selectbox(key="evidence_select_True").value,
                         app.session_state["result"]["attack_hypotheses"][0]["evidence_ids"][0])

    def test_activity_combines_type_and_target_filters(self):
        app = self.analyze_example()
        app.selectbox(key="activity_type_True").set_value("network_connection").run()
        app.text_input(key="activity_query_True").set_value("telemetrie.example.test").run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("1 événement(s) affiché(s) sur 4", [caption.value for caption in app.caption])
        app.text_input(key="activity_query_True").set_value("domaine-inexistant").run()
        self.assertIn("Aucun événement ne correspond aux filtres.", [info.value for info in app.info])

    def test_event_replay_advances_pauses_and_resets(self):
        app = self.analyze_example()
        app.button(key="open_status_success_True").click().run()
        app.button(key="replay_toggle_True").click().run()
        self.assertEqual(app.button(key="replay_toggle_True").label, "Pause")
        app.session_state["activity_replay_True"]["started"] = monotonic() - 2.1
        app.button(key="replay_toggle_True").click().run()
        state = app.session_state["activity_replay_True"]
        self.assertIsNone(state["started"])
        self.assertGreaterEqual(state["position"], 2)
        app.button(key="replay_reset_True").click().run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.session_state["activity_replay_True"]["position"], 0)

    def test_model_failure_keeps_analysis(self):
        app = self.analyze_example()
        with patch("lmstudio_connector.explain", side_effect=OSError("serveur indisponible")):
            app.button(key="generate_llm").click().run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.session_state["result"]["llm"]["status"], "fallback")
        self.assertEqual(len(app.session_state["result"]["behaviors"]), 4)

    def test_history_has_a_separate_snapshot(self):
        app = self.analyze_example()
        app.radio(key="page").set_value("Historique de session").run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(len(app.metric), 4)
        self.assertNotIn("generate_llm", [button.key for button in app.button])

    def test_virustotal_missing_key_disables_request(self):
        with patch.dict(os.environ, {"VT_API_KEY": ""}), patch("virustotal_connector.fetch_report") as request:
            app = self.app()
            self.assertEqual(app.radio(key="source_mode").value, "VirusTotal")
            self.assertNotIn("Sources de rapports", [expander.label for expander in app.expander])
            self.assertEqual(len(app.checkbox), 0)
            app.text_input(key="vt_sha256").set_value("a" * 64).run()
            self.assertEqual(len(app.exception), 0)
            self.assertTrue(app.button(key="analyse").disabled)
            request.assert_not_called()

    def test_taxii_refresh_updates_connected_analysis_and_preserves_offline_catalog(self):
        report = json.loads((ROOT / "exemples/rapport_benin.json").read_text(encoding="utf-8"))
        report["external_enrichment"] = {"provider": "VirusTotal"}
        updated = deepcopy(catalog())
        updated["catalog"].update(version="99.1", source_type="taxii")
        updated["techniques"]["T1057"]["name"] = "Process Discovery from TAXII"
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch(
            "virustotal_connector.fetch_report", return_value=report,
        ) as vt_fetch, patch(
            "mitre_taxii.fetch_catalog", side_effect=[TaxiiError("Indisponible."), updated, TaxiiError("Indisponible.")],
        ) as taxii_fetch:
            app = self.app()
            taxii_fetch.assert_not_called()
            key = "refresh_attack_catalog"
            app.button(key=key).click().run()
            self.assertIn("Le catalogue précédent reste actif.", app.warning[0].value)
            self.assertIn(catalog_description(catalog()["catalog"]), [item.value for item in app.caption])
            app.button(key=key).click().run()
            app.button(key=key).click().run()
            vt_fetch.assert_not_called()
            app.text_input(key="vt_sha256").set_value("a" * 64).run()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(taxii_fetch.call_count, 3)
            result = app.session_state["result"]
            self.assertEqual(result["attack_tactics"]["catalog"]["version"], "99.1")
            self.assertIn("Enterprise ATT&amp;CK 99.1 · MITRE TAXII 2.1", export_markdown(result))
            self.assertTrue(any(row["technique"] == "Process Discovery from TAXII"
                                for row in result["attack_tactics"]["mappings"]))

            app.radio(key="source_mode").set_value("Laboratoire pédagogique").run()
            self.assertNotIn(key, [button.key for button in app.button])
            app.checkbox(key="example_report").check().run()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(app.session_state["result"]["attack_tactics"]["catalog"], catalog()["catalog"])
            self.assertEqual(taxii_fetch.call_count, 3)
            vt_fetch.assert_called_once()

    def test_virustotal_session_key_enables_explicit_consultation(self):
        from virustotal_connector import normalize
        sha256 = "a" * 64
        report = normalize({"data": {"id": sha256, "type": "file", "attributes": {}}},
                           sha256, declared_benign=None)
        with patch.dict(os.environ, {"VT_API_KEY": ""}), patch("virustotal_connector.fetch_report", return_value=report) as request:
            app = self.app()
            app.text_input(key="vt_sha256").set_value(sha256).run()
            self.assertTrue(app.button(key="analyse").disabled)
            app.text_input(key="vt_session_key").set_value("session-test-key").run()
            self.assertFalse(app.button(key="analyse").disabled)
            request.assert_not_called()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            request.assert_called_once_with(sha256, declared_benign=None, include_behaviour=True, api_key="session-test-key")
            self.assertIn("Bénignité non attestée pour cette consultation VirusTotal.",
                          app.session_state["result"]["limitations"])
            self.assertNotIn("session-test-key", repr(app.session_state["history"]))

    def test_file_import_sends_only_its_local_hash_on_submit(self):
        report = json.loads((ROOT / "exemples/rapport_benin.json").read_text(encoding="utf-8"))
        report["sample"]["sha256"] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch(
            "streamlit.file_uploader", side_effect=lambda *args, key, **kwargs: BytesIO(b"abc") if key == "vt_file" else None,
        ), patch("virustotal_connector.fetch_report", return_value=report) as request:
            app = self.app()
            self.assertFalse(any(field.key == "vt_sha256" for field in app.text_input))
            request.assert_not_called()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertIn("empreinte_calculee_localement", next(
                item["origins"] for item in app.session_state["result"]["candidate_iocs"] if item["type"] == "sha256"
            ))
            request.assert_called_once_with(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                declared_benign=True,
                include_behaviour=True,
                api_key=None,
            )

    def test_virustotal_result_and_explicit_fetch_only(self):
        from virustotal_connector import normalize
        payload = {"data": {"id": "a" * 64, "type": "file", "attributes": {"last_analysis_stats": {"undetected": 20}}}}
        report = normalize(payload, "a" * 64, declared_benign=True, behaviour_status="forbidden", behaviour_message="Accès limité")
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch("virustotal_connector.fetch_report", return_value=report) as request:
            app = self.app()
            app.text_input(key="vt_sha256").set_value("a" * 64).run()
            self.assertFalse(app.button(key="analyse").disabled)
            app.text_input(key="vt_session_key").set_value("session-override-key").run()
            request.assert_not_called()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(request.call_args.kwargs["api_key"], "session-override-key")
            self.assertEqual(app.session_state["result"]["external_enrichment"]["provider"], "VirusTotal")
            self.assertEqual(app.session_state["result"]["verdict"], "non_determine")
            self.assertEqual(request.call_count, 1)
            app.text_input(key="vt_sha256").set_value("b" * 64).run()
            self.assertEqual(len(app.metric), 0)
            self.assertEqual(request.call_count, 1)

    def test_virustotal_recommendation_opens_its_source(self):
        from virustotal_connector import normalize

        sample_hash = "a" * 64
        payload = {"data": {"id": sample_hash, "type": "file", "attributes": {}}}
        report = normalize(payload, sample_hash, declared_benign=True, behaviour_status="available",
                           behaviour_payload={"data": {"files_written": [r"C:\Lab\trace.txt"],
                                                       "mitre_attack_techniques": [{"id": "T1059.001"}]}})
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch(
            "virustotal_connector.fetch_report", return_value=report
        ):
            app = self.app()
            app.text_input(key="vt_sha256").set_value(sample_hash).run()
            app.button(key="analyse").click().run()
            recommendation = app.session_state["result"]["recommendations"][0]
            self.assertIn("chemin de l’écriture rapportée", recommendation["action"])
            self.assertEqual(recommendation["evidence_ids"], ["vt:files_written:0"])
            app.text_input(key="evidence_search_True").set_value("aucune-preuve").run()
            app.button(key="open_recommendation_evidence_True_0_0").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(app.session_state["result_tabs_True"], "Preuves")
            self.assertEqual(app.selectbox(key="evidence_select_True").value, "vt:files_written:0")
            tactics = next(table.value for table in app.dataframe if "Tactique" in table.value.columns)
            self.assertEqual(tactics["Tactique"].tolist(), ["TA0002 · Exécution"])
            self.assertEqual(tactics["Provenance"].tolist(), ["Signalement de VirusTotal"])
            self.assertFalse(app.session_state["result"]["attack_hypotheses"])
            app.button(key="open_virustotal_evidence_True").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(app.selectbox(key="evidence_select_True").value, "metadata:virustotal")

    def test_virustotal_errors_do_not_crash_interface(self):
        from virustotal_connector import VirusTotalError
        with patch.dict(os.environ, {"VT_API_KEY": "unit-test-key"}), patch("virustotal_connector.fetch_report", side_effect=VirusTotalError("quota_exceeded", "Quota atteint")):
            app = self.app()
            app.text_input(key="vt_sha256").set_value("a" * 64).run()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(len(app.error), 1)
            self.assertEqual(len(app.metric), 0)

    def test_laboratory_mode_uses_local_example_without_virustotal(self):
        with patch("virustotal_connector.fetch_report") as fetch:
            app = self.app()
            app.radio(key="source_mode").set_value("Laboratoire pédagogique").run()
            app.checkbox(key="example_report").check().run()
            app.button(key="analyse").click().run()
            self.assertEqual(len(app.exception), 0)
            self.assertFalse(any(field.key == "vt_session_key" for field in app.text_input))
            self.assertEqual(len(app.session_state["result"]["attack_hypotheses"]), 4)
            app.radio(key="page").set_value("Historique de session").run()
            self.assertEqual(len(app.exception), 0)
            self.assertEqual(len(app.metric), 4)
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
