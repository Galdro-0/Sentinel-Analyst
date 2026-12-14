from io import BytesIO
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from mitre_taxii import COLLECTION_ID, OBJECTS_URL, TaxiiError, fetch_catalog


def mitre_reference(identifier):
    return [{"source_name": "mitre-attack", "external_id": identifier}]


def objects_envelope(objects, token=None):
    envelope = {"objects": objects, "more": token is not None}
    if token is not None:
        envelope["next"] = token
    return BytesIO(json.dumps(envelope).encode("utf-8"))


class TaxiiTests(unittest.TestCase):
    def test_paginated_catalog_preserves_tactic_links_and_filters_inactive_techniques(self):
        tactic = {
            "type": "x-mitre-tactic", "id": "x-mitre-tactic--discovery", "name": "Discovery",
            "x_mitre_shortname": "discovery", "external_references": mitre_reference("TA0007"),
        }
        technique = {
            "type": "attack-pattern", "id": "attack-pattern--process-discovery", "name": "Process Discovery",
            "external_references": mitre_reference("T1057"),
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "discovery"}],
        }
        first_page = [
            {"type": "x-mitre-collection", "id": COLLECTION_ID, "x_mitre_version": "99.1"},
            {"type": "x-mitre-matrix", "id": "x-mitre-matrix--enterprise", "name": "Enterprise ATT&CK",
             "tactic_refs": [tactic["id"]]},
            tactic,
        ]
        cursor = "next+token/?&"
        with patch("mitre_taxii.build_opener") as factory:
            opener = factory.return_value
            opener.open.side_effect = [
                objects_envelope(first_page, cursor),
                objects_envelope([technique, {**technique, "revoked": True},
                                  {**technique, "x_mitre_deprecated": True}]),
            ]
            result = fetch_catalog()
        self.assertEqual(result["catalog"]["version"], "99.1")
        self.assertEqual(result["catalog"]["source"], OBJECTS_URL)
        self.assertEqual(result["tactics"]["TA0007"]["label"], "Découverte")
        self.assertEqual(result["techniques"], {"T1057": {"name": "Process Discovery", "tactics": ["TA0007"]}})
        requests = [call.args[0] for call in opener.open.call_args_list]
        self.assertEqual([req.get_method() for req in requests], ["GET", "GET"])
        self.assertEqual(requests[0].get_header("Accept"), "application/taxii+json;version=2.1")
        for request in requests:
            self.assertEqual(request.full_url.partition("?")[0], OBJECTS_URL)
        first_query, second_query = [parse_qs(urlsplit(req.full_url).query) for req in requests]
        self.assertEqual(set(first_query), {"limit", "match[type]"})
        self.assertEqual(second_query, {**first_query, "next": [cursor]})

    def test_repeating_pagination_token_is_rejected(self):
        with patch("mitre_taxii.build_opener") as factory:
            opener = factory.return_value
            opener.open.side_effect = [objects_envelope([], "same"), objects_envelope([], "same")]
            with self.assertRaisesRegex(TaxiiError, "pagination"):
                fetch_catalog()
        self.assertEqual(opener.open.call_count, 2)

    def test_empty_or_incomplete_collection_is_rejected(self):
        with patch("mitre_taxii.build_opener") as factory:
            factory.return_value.open.return_value = objects_envelope([])
            with self.assertRaises(TaxiiError):
                fetch_catalog()
