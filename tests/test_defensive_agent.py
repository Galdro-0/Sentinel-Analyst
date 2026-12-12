import json
from pathlib import Path
import unittest

from agent_analyse import analyse
from defensive_agent import prepare_context, validate_proposals
from interface_services import read_local_report


class DefensiveAgentTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "exemples/declaration_laboratoire.json"
        self.report = read_local_report(path.read_bytes())
        self.result = analyse(self.report)
        self.context, self.selected = prepare_context(self.result)
        self.aliases = {entry["id"]: alias for alias, entry in self.selected.items()}

    def test_refuses_bad_associations_and_preserves_the_original_facts(self):
        process, static, gap = (self.aliases[ref] for ref in ("d1", "s1", "d5"))
        result = validate_proposals({
            "proposals": [
                {"kind": "correlation", "reference": "none", "proofs": [static, process], "reason": "Deux traces concordantes."},
                {"kind": "gap", "reference": "none", "proofs": [gap], "reason": "Résultat d’écriture absent."},
                {"kind": "technique", "reference": "T1057", "proofs": [gap], "reason": "Référence sans support."},
                {"kind": "technique", "reference": "T1057", "proofs": [process, static], "reason": "Une preuve étrangère à la règle."},
                {"kind": "correlation", "reference": "none", "proofs": [gap, "introuvable"], "reason": "Preuve absente."},
                {"kind": "technique", "reference": "T1057", "proofs": [process], "reason": "Inventaire rapporté."},
            ],
            "review": "La réussite de l’écriture reste inconnue.",
        }, self.context, self.selected)
        self.assertEqual(result["checks"], {"examined": 6, "accepted": 3, "rejected": 3})
        self.assertEqual(result["proposals"][0]["evidence_ids"], ["s1", "d1"])
        self.assertEqual(result["proposals"][2]["origin"], "local_rule")
        self.assertEqual(len(self.result["attack_hypotheses"]), 4)

    def test_local_report_requires_benign_declaration_even_with_virustotal_metadata(self):
        self.report["sample"]["declared_benign"] = None
        self.report["external_enrichment"] = {"provider": "VirusTotal"}
        with self.assertRaisesRegex(ValueError, "déclarer un échantillon bénin"):
            read_local_report(json.dumps(self.report).encode())
        with self.assertRaisesRegex(ValueError, "dupliquée"):
            read_local_report(b'{"sample": {}, "sample": {}}')
