import io
import json
import unittest
from unittest.mock import patch
from lmstudio_connector import endpoint, explain, validate_response


class ConnectorTests(unittest.TestCase):
    def test_local_endpoints(self):
        for url in ("http://127.0.0.1:1234", "http://localhost:1234/v1/"):
            self.assertTrue(endpoint(url).endswith("/v1/chat/completions"))

    def test_nonlocal_rejected(self):
        for url in ("https://example.com", "http://192.0.2.1:1234", "http://localhost:1234/path", "http://user@localhost:1234", "http://localhost:1234?x=1"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                endpoint(url)

    def test_explanation_keeps_original_fact(self):
        fact = {"status": "failed", "evidence_ids": ["d1"]}
        output = validate_response({"explanations": [{"finding_id": "b:0", "explanation": "Connexion échouée [d1]."}]},
                                   [{"finding_id": "b:0", "fact": fact}])
        self.assertEqual(output[0]["fact"], fact)
        self.assertTrue(output[0]["review_required"])

    def test_invalid_and_unknown_references(self):
        for value in ({}, {"explanations": []}, {"explanations": [{"finding_id": "invented", "explanation": "texte"}]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_response(value, [])

    def test_cli_fallback_without_server(self):
        from contextlib import redirect_stdout, redirect_stderr
        from pathlib import Path
        from agent_analyse import main
        report = Path(__file__).resolve().parents[1] / "exemples/rapport_benin.json"
        output = io.StringIO()
        with patch("lmstudio_connector.explain", side_effect=OSError("indisponible")), redirect_stdout(output), redirect_stderr(io.StringIO()):
            code = main([str(report), "--llm", "--format", "json"])
        result = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(result["llm"]["status"], "fallback")
        self.assertEqual(result["verdict"], "non_determine")
        self.assertTrue(result["evidence"])

    def test_large_external_technique_list_leaves_local_findings_available_to_gemma(self):
        from lmstudio_connector import MAX_INPUT

        techniques = [{"id": "T1057", "description": "x" * 1000} for _ in range(20)]
        result = {"verdict": "non_determine", "coverage": {}, "limitations": [],
                  "behaviors": [{"evidence_ids": ["d1"]}], "candidate_iocs": [],
                  "sensitive_apis": [], "attack_hypotheses": [], "recommendations": [],
                  "external_enrichment": {"provider": "VirusTotal", "reported_attack_techniques": techniques}}
        message = {"explanations": [{"finding_id": "behaviors:0", "explanation": "Voir d1."}]}
        envelope = {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(message)}}]}
        with patch("lmstudio_connector.build_opener") as opener:
            http = opener.return_value.open
            http.return_value = io.BytesIO(json.dumps(envelope).encode())
            output = explain(result)
            request = json.loads(http.call_args.args[0].data)
        content = request["messages"][1]["content"]
        self.assertLessEqual(len(content), MAX_INPUT)
        self.assertEqual([fact["finding_id"] for fact in json.loads(content)["findings"]],
                         ["behaviors:0", "external_enrichment:0"])
        self.assertEqual(len(result["external_enrichment"]["reported_attack_techniques"]), 20)
        self.assertIn("limite de taille", output["context_notice"])

    def test_gemma_4_uses_direct_generation_for_structured_explanations(self):
        result = {"verdict": "non_determine", "coverage": {}, "limitations": [],
                  "behaviors": [{"evidence_ids": ["d1"]}], "candidate_iocs": [],
                  "sensitive_apis": [], "attack_hypotheses": [], "recommendations": []}
        content = json.dumps({"explanations": [{"finding_id": "behaviors:0", "explanation": "Voir d1."}]})
        envelope = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": content}}]}).encode()
        for model in ("google/gemma-4-e4b", "qwen/qwen2.5-coder-14b"):
            with self.subTest(model=model), patch("lmstudio_connector.build_opener") as opener:
                http = opener.return_value.open
                http.return_value = io.BytesIO(envelope)
                output = explain(result, model=model)
                payload = json.loads(http.call_args.args[0].data)
                self.assertEqual(payload.get("reasoning_effort"), "none" if "gemma-4-" in model else None)
                self.assertEqual(output["explanations"][0]["fact"]["evidence_ids"], ["d1"])


if __name__ == "__main__":
    unittest.main()
