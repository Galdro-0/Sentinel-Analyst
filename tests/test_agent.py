import copy
import json
import unittest
from pathlib import Path
from agent_analyse import analyse, indicators, markdown, unique_keys


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((Path(__file__).resolve().parents[1] / "exemples/rapport_benin.json").read_text(encoding="utf-8"))

    def test_example_and_traceability(self):
        result = analyse(self.report)
        self.assertEqual({x["id"] for x in result["attack_hypotheses"]}, {"T1057", "T1547.001"})
        ids = {e["id"] for e in result["evidence"]}
        for section in ("behaviors", "candidate_iocs", "sensitive_apis", "attack_hypotheses", "recommendations"):
            for entry in result[section]:
                self.assertTrue(set(entry["evidence_ids"]) <= ids)
        self.assertEqual(result["verdict"], "non_determine")

    def test_static_alone(self):
        del self.report["dynamic"]
        result = analyse(self.report)
        self.assertFalse(result["attack_hypotheses"])
        self.assertFalse(result["behaviors"])

    def test_annotated_laboratory_report_and_additional_rules(self):
        path = Path(__file__).resolve().parents[1] / "exemples/declaration_laboratoire.json"
        input_report = json.loads(path.read_text(encoding="utf-8"))
        expected = {"T1057": ["d1"], "T1007": ["d2"], "T1082": ["d3"], "T1547.001": ["d4"]}
        result = analyse(input_report)
        self.assertEqual({row["id"]: row["evidence_ids"] for row in result["attack_hypotheses"]}, expected)
        for event in input_report["dynamic"]["events"][1:3]:
            event["status"] = "unknown"
        self.assertEqual({row["id"] for row in analyse(input_report)["attack_hypotheses"]}, {"T1057", "T1547.001"})
        input_report["dynamic"]["events"][2]["target"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "Cible système attendue"):
            analyse(input_report)

    def test_failed_unknown(self):
        for status in ("failed", "unknown"):
            for event in self.report["dynamic"]["events"]:
                event["status"] = status
            self.assertFalse(analyse(self.report)["attack_hypotheses"])

    def test_api_alone(self):
        self.report["dynamic"]["events"] = [{"id": "a1", "type": "api_call", "api": "CreateToolhelp32Snapshot", "status": "success"}]
        self.assertFalse(analyse(self.report)["attack_hypotheses"])

    def test_registry_near_matches(self):
        event = self.report["dynamic"]["events"][2]
        self.report["dynamic"]["events"] = [event]
        key = event["key"]
        for candidate in (key + "Backup", key + "\\Child", "HKCU\\Other\\Run"):
            event["key"] = candidate
            self.assertFalse(analyse(self.report)["attack_hypotheses"])

    def test_preserves_failed_origin(self):
        urls = [i for i in analyse(self.report)["candidate_iocs"] if i["type"] == "url"]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0]["evidence_ids"], ["s2", "d2"])
        self.assertIn("connexion_failed", urls[0]["origins"])

    def test_invalid_inputs(self):
        for mutate in (lambda r: r["sample"].update(declared_benign=False),
                       lambda r: r["dynamic"]["events"][0].update(id="s1"),
                       lambda r: r["dynamic"]["events"][0].update(status="maybe"),
                       lambda r: r["dynamic"]["events"][0].update(type=[])):
            report = copy.deepcopy(self.report)
            mutate(report)
            with self.assertRaises(ValueError):
                analyse(report)

    def test_ip_validation(self):
        self.assertNotIn(("ip", "999.1.1.1"), indicators("999.1.1.1"))
        self.assertIn(("ip", "2001:db8::1"), indicators("2001:db8::1"))

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"a":1,"a":2}', object_pairs_hook=unique_keys)

    def test_markdown_data_cannot_close_fence(self):
        self.report["sample"]["id"] = '```\n<script>alert(1)</script>'
        output = markdown(analyse(self.report))
        self.assertIn("````json\n", output)
        self.assertTrue(output.endswith("\n````\n"))


if __name__ == "__main__":
    unittest.main()
