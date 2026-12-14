"""Synthèse défensive de rapports pédagogiques, sans exécution d'échantillons."""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from mitre_attack import map_tactics

VERSION = "2026-12-12.2"
MAX_BYTES = 5 * 1024 * 1024
API_GROUPS = {
    "mémoire interprocessus": {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"},
    "registre": {"RegSetValueExA", "RegSetValueExW"},
    "réseau": {"connect", "WinHttpConnect", "WinHttpSendRequest"},
    "processus": {"CreateToolhelp32Snapshot", "Process32FirstW", "EnumProcesses"},
    "fichiers": {"CreateFileW", "WriteFile", "DeleteFileW"},
    "clavier": {"GetAsyncKeyState", "SetWindowsHookExW"},
}
FIELDS = {"api_call": ("api",), "process_enumeration": (),
          "service_enumeration": (), "system_information_query": ("target",),
          "registry_set": ("key", "value_name", "data"),
          "network_connection": ("destination",), "file_write": ("path",)}
BEHAVIOR_REVIEW_ACTIONS = {
    "file_write": "Ouvrir la preuve et vérifier si le chemin de l’écriture rapportée correspond à l’activité attendue du programme.",
    "network_connection": "Comparer la destination rapportée au trafic attendu du programme dans les journaux réseau du laboratoire.",
    "api_call": "Ouvrir la preuve et vérifier si l’appel d’API rapporté correspond à une fonction attendue du programme.",
}
DISCOVERY_RULES = {
    "process_enumeration": ("T1057", "Inventaire des processus rapporté comme réussi.",
                            "Comparer l’inventaire aux fonctions attendues du programme."),
    "service_enumeration": ("T1007", "Inventaire des services rapporté comme réussi.",
                            "Vérifier si l’inventaire des services correspond au rôle du programme."),
    "system_information_query": ("T1082", "Lecture d’informations système rapportée comme réussie.",
                                 "Comparer les informations système consultées au scénario de test."),
}
SYSTEM_INFORMATION_TARGETS = {"os_version", "architecture", "hostname", "hardware"}
RUN_KEY = re.compile(r"(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\Software\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce)", re.I)


def text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 8192:
        raise ValueError("Texte non vide de 8192 caractères maximum attendu")
    return value


def items(value):
    if not isinstance(value, list) or len(value) > 10000:
        raise ValueError("Liste de 10000 éléments maximum attendue")
    return value


def validate(report):
    if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report["schema_version"] != 1:
        raise ValueError("schema_version doit être l'entier 1")
    sample = report.get("sample")
    if not isinstance(sample, dict):
        raise ValueError("Section sample obligatoire")
    external = report.get("external_enrichment")
    declaration = sample.get("declared_benign")
    unattested_lookup = ("declared_benign" in sample and declaration is None
                         and isinstance(external, dict) and external.get("provider") == "VirusTotal")
    if declaration is not True and not unattested_lookup:
        raise ValueError("sample.declared_benign=true obligatoire pour les rapports du laboratoire")
    text(sample.get("id"))
    if "sha256" in sample and (not isinstance(sample["sha256"], str) or not re.fullmatch(r"[a-fA-F0-9]{64}", sample["sha256"])):
        raise ValueError("sample.sha256 doit contenir une empreinte SHA-256 hexadécimale de 64 caractères")
    for metadata_field in ("adapter_coverage", "collection", "external_enrichment"):
        if metadata_field in report and not isinstance(report[metadata_field], dict):
            raise ValueError(f"{metadata_field} doit être un objet")
    for limitation in items(report.get("adapter_coverage", {}).get("limitations", [])):
        text(limitation)
    if not {"static", "dynamic"}.intersection(report):
        raise ValueError("Une section static ou dynamic est requise")
    ids = set()
    for section in ("static", "dynamic"):
        if section not in report:
            continue
        block = report[section]
        if not isinstance(block, dict):
            raise ValueError("Section d'analyse invalide")
        text(block.get("source"))
        for field in (("imports", "strings") if section == "static" else ("events",)):
            for item in items(block.get(field, [])):
                if not isinstance(item, dict):
                    raise ValueError("Observation invalide")
                eid = text(item.get("id"))
                if eid.startswith("metadata:"):
                    raise ValueError("Le préfixe metadata: est réservé aux preuves de métadonnées")
                if eid in ids:
                    raise ValueError("Identifiant de preuve dupliqué")
                ids.add(eid)
                if field != "events":
                    text(item.get("value"))
                    continue
                kind = item.get("type")
                if not isinstance(kind, str) or kind not in FIELDS:
                    raise ValueError("Type d'événement inconnu")
                if item.get("status") not in ("success", "failed", "unknown"):
                    raise ValueError("Statut success, failed ou unknown requis")
                for key in FIELDS[kind]:
                    text(item.get(key))
                if kind == "system_information_query" and item["target"] not in SYSTEM_INFORMATION_TARGETS:
                    raise ValueError("Cible système attendue : os_version, architecture, hostname ou hardware")
    return report


def indicators(value):
    result = set()
    for url in re.findall(r"https?://[^\s<>\"']+", value, re.I):
        try:
            host = urlsplit(url).hostname
            if host:
                result.add(("url", url))
                try:
                    result.add(("ip", str(ipaddress.ip_address(host))))
                except ValueError:
                    result.add(("domaine", host.lower()))
        except ValueError:
            pass
    for token in [value.strip(), *re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", value)]:
        try:
            result.add(("ip", str(ipaddress.ip_address(token))))
        except ValueError:
            pass
    if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value.lower()):
        result.add(("domaine", value.lower()))
    return sorted(result)


def analyse(report, *, local_file_sha256=None, attack_catalog=None):
    validate(report)
    provenance_note = ("Bénignité déclarée, non vérifiée." if report["sample"]["declared_benign"] is True
                       else "Bénignité non attestée pour cette consultation VirusTotal.")
    result = {"schema_version": 1, "ruleset_version": VERSION,
              "sample_id": report["sample"]["id"], "verdict": "non_determine",
              "behaviors": [], "candidate_iocs": [], "sensitive_apis": [],
              "attack_hypotheses": [], "evidence": [],
              "coverage": {s: s in report for s in ("static", "dynamic")},
              "recommendations": [],
              "limitations": [provenance_note, "Les rapports ne sont pas vérifiés indépendamment.",
                              "Un import ne démontre pas une exécution ; un comportement ne prouve pas une intention malveillante.",
                              "Catalogue API et règles ATT&CK partiels ; aucun score de malveillance."]}
    candidates = {}

    def ioc(kind, value, eid, origin):
        entry = candidates.setdefault((kind, value), {"type": kind, "value": value,
                    "status": "candidat_non_qualifie", "evidence_ids": [], "origins": []})
        if eid not in entry["evidence_ids"]:
            entry["evidence_ids"].append(eid)
        if origin not in entry["origins"]:
            entry["origins"].append(origin)

    def api(name, eid, basis, status):
        bare = name.rsplit("!", 1)[-1]
        for group, names in API_GROUPS.items():
            if bare in names:
                result["sensitive_apis"].append({"name": name, "category": group,
                    "basis": basis, "status": status, "evidence_ids": [eid]})

    for section in ("static", "dynamic"):
        block = report.get(section, {})
        for field in (("imports", "strings") if section == "static" else ("events",)):
            for item in block.get(field, []):
                eid = item["id"]
                result["evidence"].append({"id": eid, "source": block["source"],
                    "location": f"{section}.{field}", "observation": item.copy()})
                if field == "imports":
                    api(item["value"], eid, "import_statique", "execution_non_demontree")
                elif field == "strings":
                    for kind, value in indicators(item["value"]):
                        ioc(kind, value, eid, "chaine_statique")
                else:
                    kind, status = item["type"], item["status"]
                    result["behaviors"].append({"type": kind, "status": status, "evidence_ids": [eid]})
                    if kind == "api_call":
                        api(item["api"], eid, "appel_rapporte", status)
                    elif kind == "network_connection":
                        for itype, value in indicators(item["destination"]):
                            ioc(itype, value, eid, f"connexion_{status}")
                    elif kind == "file_write":
                        ioc("chemin", item["path"], eid, f"ecriture_{status}")
                    elif kind == "registry_set":
                        ioc("registre", item["key"], eid, f"ecriture_{status}")
                    rule = DISCOVERY_RULES.get(kind) if status == "success" else None
                    if status == "success" and kind == "registry_set" and RUN_KEY.fullmatch(item["key"].rstrip("\\")):
                        rule = ("T1547.001", "Écriture Run/RunOnce rapportée comme réussie.",
                                "Examiner la valeur et la cible Run/RunOnce, puis les comparer à l’état initial.")
                    if rule:
                        tid, reason, action = rule
                        result["attack_hypotheses"].append({"id": tid, "reason": reason,
                            "confidence": "moderee", "qualification": "compatible_sans_attribution_malveillante",
                            "reference": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/", "evidence_ids": [eid]})
                        result["recommendations"].append({"action": action, "evidence_ids": [eid]})
    if "sha256" in report["sample"]:
        sample_hash = report["sample"]["sha256"].lower()
        evidence_id = "metadata:sample.sha256"
        calculated_locally = sample_hash == local_file_sha256
        source = ("SHA-256 calculé localement à partir du fichier importé" if calculated_locally
                  else "SHA-256 repris depuis les métadonnées du rapport")
        origin = "empreinte_calculee_localement" if calculated_locally else "empreinte_fournie_non_recalculee"
        result["evidence"].append({"id": evidence_id, "source": source,
                                   "location": "sample.sha256", "observation": {"sha256": sample_hash}})
        ioc("sha256", sample_hash, evidence_id, origin)
    result["candidate_iocs"] = list(candidates.values())
    result["recommendations"] = recommendations(result)
    if "adapter_coverage" in report:
        result["adapter_coverage"] = report["adapter_coverage"].copy()
        result["limitations"].extend(report["adapter_coverage"].get("limitations", []))
    if "collection" in report:
        result["collection"] = report["collection"].copy()
    if "external_enrichment" in report:
        result["external_enrichment"] = report["external_enrichment"].copy()
        if report["external_enrichment"].get("provider") == "VirusTotal":
            result["evidence"].append({"id": "metadata:virustotal", "source": "VirusTotal ; informations externes, sources et dates détaillées dans l'observation",
                                       "location": "external_enrichment", "observation": report["external_enrichment"].copy()})
    result["attack_tactics"] = map_tactics(
        result["attack_hypotheses"], result.get("external_enrichment", {}), reference=attack_catalog,
    )
    return result


def recommendations(result):
    actions = {}
    for item in result["recommendations"]:
        actions.setdefault(item["action"], []).extend(item["evidence_ids"])
    referenced = set()
    for behavior in result["behaviors"]:
        kind = behavior["type"]
        if kind in BEHAVIOR_REVIEW_ACTIONS and kind not in referenced:
            referenced.add(kind)
            actions[BEHAVIOR_REVIEW_ACTIONS[kind]] = behavior["evidence_ids"]
    if result["sensitive_apis"] and not result["behaviors"]:
        actions["Examiner l’import statique, puis rechercher un appel correspondant dans les traces dynamiques."] = result["sensitive_apis"][0]["evidence_ids"]
    fingerprint = next((ioc for ioc in result["candidate_iocs"] if ioc["type"] == "sha256"), None)
    if fingerprint:
        actions["Vérifier la signature et l’éditeur de la copie du fichier si elle est disponible."] = fingerprint["evidence_ids"]
    candidate = next((ioc for ioc in result["candidate_iocs"] if ioc["type"] != "sha256"), None)
    if candidate:
        actions["Qualifier l’indicateur dans son contexte. Comparer sa présence à une activité bénigne de référence avant de décider d’un blocage."] = candidate["evidence_ids"][:3]
    if not actions:
        actions["Consulter un rapport de laboratoire contenant des observations pour poursuivre le triage."] = []
    return [{"action": action, "evidence_ids": refs} for action, refs in actions.items()]


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Clé JSON dupliquée")
        obj[key] = value
    return obj


def markdown(result):
    # Bloc littéral délimité au-delà de toute séquence de backticks des données.
    data = json.dumps(result, ensure_ascii=False, indent=2)
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", data)), default=0))
    return "# Synthèse défensive\n\nVerdict : non déterminé. IOC candidats à valider.\n\n" + fence + "json\n" + data + "\n" + fence + "\n"


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    parser.add_argument("--llm", action="store_true", help="Ajouter une reformulation via LM Studio local")
    parser.add_argument("--model", default="google/gemma-4-e4b")
    parser.add_argument("--lmstudio-url", default="http://127.0.0.1:1234")
    args = parser.parse_args(argv)
    try:
        if args.report.suffix.lower() != ".json":
            raise ValueError("Un rapport .json est requis")
        with args.report.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Taille maximale : 5 Mio")
        result = analyse(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_keys))
        result["input_sha256"] = hashlib.sha256(raw).hexdigest()
        if args.llm:
            from lmstudio_connector import explain
            try:
                result["llm"] = explain(result, model=args.model, base_url=args.lmstudio_url)
            except (ValueError, OSError, RecursionError) as exc:
                result["llm"] = {"status": "fallback", "model": args.model, "reason": str(exc)}
                print(f"LM Studio : {exc}. Synthèse déterministe conservée.", file=sys.stderr)
        print(json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json" else markdown(result))
        return 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
