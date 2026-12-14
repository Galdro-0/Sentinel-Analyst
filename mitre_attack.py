"""Associe les techniques citées aux tactiques du référentiel MITRE ATT&CK."""

from functools import cache
import json
from pathlib import Path


TACTIC_ORIGINS = {
    "local_rule": "Hypothèse du moteur",
    "virustotal": "Signalement de VirusTotal",
}


@cache
def catalog():
    path = Path(__file__).resolve().parent / "data" / "mitre_attack_enterprise.json"
    return json.loads(path.read_text(encoding="utf-8"))


def catalog_description(metadata):
    origin = "MITRE TAXII 2.1" if metadata.get("source_type") == "taxii" else "catalogue fourni avec le projet"
    return f"Enterprise ATT&CK {metadata['version']} · {origin}"


def map_tactics(hypotheses, external, *, reference=None):
    if reference is None:
        reference = catalog()
    reported = external.get("reported_attack_techniques") if external.get("provider") == "VirusTotal" else None
    sources = {"local_rule": hypotheses, "virustotal": reported if isinstance(reported, list) else []}
    mappings = {}
    unmapped = set()

    for origin, techniques in sources.items():
        for entry in techniques:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            technique_id = entry["id"]
            technique = reference["techniques"].get(technique_id)
            if technique is None:
                if origin == "virustotal":
                    unmapped.add(technique_id)
                continue

            evidence = ["metadata:virustotal"] if origin == "virustotal" else entry["evidence_ids"]
            pointer = entry.get("source_pointer")
            for tactic_id in technique["tactics"]:
                row = mappings.setdefault((origin, tactic_id, technique_id), {
                    "tactic_id": tactic_id,
                    "tactic": reference["tactics"][tactic_id]["label"],
                    "technique_id": technique_id,
                    "technique": technique["name"],
                    "origin": origin,
                    "evidence_ids": [],
                    "source_pointers": [],
                })
                row["evidence_ids"].extend(ref for ref in evidence if ref not in row["evidence_ids"])
                if isinstance(pointer, str) and pointer not in row["source_pointers"]:
                    row["source_pointers"].append(pointer)

    return {
        "catalog": reference["catalog"].copy(),
        "mappings": list(mappings.values()),
        "unmapped_external_techniques": sorted(unmapped),
    }
