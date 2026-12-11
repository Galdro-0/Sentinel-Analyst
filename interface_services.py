"""Services de l'interface locale ; aucune exécution d'échantillon."""
from copy import deepcopy
import hashlib
import html
import json
from pathlib import Path
import re
import tempfile
from urllib.request import Request, ProxyHandler, build_opener

from agent_analyse import MAX_BYTES, analyse, unique_keys, validate
from lmstudio_connector import NoRedirect, endpoint
from procmon_adapter import MAX_CSV_BYTES, convert


def read_json(raw, limit=MAX_BYTES):
    if not raw or len(raw) > limit:
        raise ValueError("Le fichier est vide ou dépasse la limite de 5 Mio.")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_keys)


def read_report(raw):
    report = read_json(raw)
    if isinstance(report, dict) and "sample_id" in report and "sample" not in report:
        raise ValueError("Ce fichier est une synthèse. Importez le rapport source avec une section sample.")
    validate(report)
    return report


def run_analysis(report, source_name, source_digest, *, local_file_sha256=None):
    result = analyse(report, local_file_sha256=local_file_sha256)
    result["input_sha256"] = source_digest
    result["interface_source"] = source_name
    return result


def antivirus_counts(stats):
    if not isinstance(stats, dict):
        return []
    labels = {
        "undetected": "Aucun signalement",
        "harmless": "Classé inoffensif",
        "malicious": "Signalé comme malveillant",
        "suspicious": "Signalé comme suspect",
        "timeout": "Délai dépassé",
        "confirmed-timeout": "Délai dépassé confirmé",
        "failure": "Erreur du moteur",
        "type-unsupported": "Type de fichier non pris en charge",
    }
    return [(labels.get(category, category), count) for category, count in stats.items()
            if type(count) is int and count >= 0]


def convert_uploads(csv_raw, manifest_raw):
    if not csv_raw or len(csv_raw) > MAX_CSV_BYTES:
        raise ValueError("Le CSV est vide ou dépasse 128 Mio.")
    read_json(manifest_raw)  # Rejette les clés dupliquées avant l'adaptateur.
    with tempfile.TemporaryDirectory(prefix="agent-procmon-") as temporary:
        csv_path = Path(temporary) / "capture.csv"
        manifest_path = Path(temporary) / "manifest.json"
        csv_path.write_bytes(csv_raw)
        manifest_path.write_bytes(manifest_raw)
        return convert(csv_path, manifest_path)


def serialize_report(report):
    return json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")


def models_at(base_url):
    url = endpoint(base_url).removesuffix("/chat/completions") + "/models"
    with build_opener(ProxyHandler({}), NoRedirect()).open(Request(url), timeout=4) as response:
        raw = response.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError("Réponse LM Studio trop volumineuse.")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ValueError("Liste des modèles invalide.")
    return [item["id"] for item in payload["data"]
            if isinstance(item, dict) and isinstance(item.get("id"), str)
            and "embed" not in item["id"].lower()]


def keep_history(history, result, source_label):
    """Historique borné et propre à la session du navigateur."""
    snapshot = {"label": source_label, "result": deepcopy(result)}
    return [snapshot, *history][:5]


def safe_markdown(value):
    value = "".join(c if c.isprintable() else " " for c in str(value))
    value = html.escape(value, quote=False)
    value = re.sub(r"([\\`*_{}\[\]()#!|])", r"\\\1", value)
    return re.sub(r"https?://", lambda match: "hxxps://" if match.group().lower().startswith("https") else "hxxp://", value, flags=re.I)


def export_markdown(result):
    lines = ["# Synthèse d'analyse défensive", "", "Échantillon : " + safe_markdown(result["sample_id"]),
             "", "Verdict : **non déterminé**. Les indicateurs restent candidats.", ""]
    labels = {"success": "réussi selon la source", "failed": "échoué selon la source", "unknown": "inconnu"}
    sections = [("Comportements", "behaviors"), ("Indicateurs candidats", "candidate_iocs"),
                ("API sensibles", "sensitive_apis"), ("Hypothèses ATT&CK", "attack_hypotheses"),
                ("Recommandations", "recommendations")]
    for title, key in sections:
        lines.extend(["## " + title, ""])
        for item in result[key]:
            if key == "behaviors":
                text = f"{item['type']} : {labels.get(item['status'], item['status'])}"
            elif key == "candidate_iocs":
                text = f"{item['type']} : {item['value']} — candidat non qualifié"
            elif key == "sensitive_apis":
                text = f"{item['name']} — {item['category']} — {item['basis']} — {item['status']}"
            elif key == "attack_hypotheses":
                text = f"{item['id']} : {item['reason']} Confiance : {item['confidence']}."
            else:
                text = item["action"]
            refs = ", ".join(item.get("evidence_ids", [])) or "conseil général"
            lines.append("- " + safe_markdown(text) + " (preuves : " + safe_markdown(refs) + ")")
        if not result[key]:
            lines.append("Aucun élément identifié dans les données fournies.")
        lines.append("")
    if result.get("llm", {}).get("status") == "generated_review_required":
        lines.extend(["## Explications IA — à relire", ""])
        if result["llm"].get("context_notice"):
            lines.extend([safe_markdown(result["llm"]["context_notice"]), ""])
        for explanation in result["llm"]["explanations"]:
            lines.append("- " + safe_markdown(explanation["explanation"]) + " — " + safe_markdown(explanation["finding_id"]))
        lines.append("")
    external = result.get("external_enrichment", {})
    if external.get("provider") == "VirusTotal":
        lines.extend(["## Informations externes VirusTotal", "",
                      "SHA-256 consulté : " + safe_markdown(external.get("sha256", "non fourni")),
                      "Consultation UTC : " + safe_markdown(external.get("retrieved_at_utc", "non fournie")),
                      "Date de dernière analyse UTC : " + safe_markdown(external.get("last_analysis_date_utc") or "non fournie"),
                      "Les catégories antivirus ci-dessous sont des avis externes ; undetected ne signifie pas bénin.", ""])
        for label, count in antivirus_counts(external.get("analysis_stats")):
            lines.append(f"- {safe_markdown(label)} : {count} moteur(s)")
        behaviour = external.get("behaviour", {})
        if isinstance(behaviour, dict):
            status = behaviour.get("status")
            summary = {
                "available": "reçu",
                "no_behaviour": "aucun résumé fourni",
                "not_requested": "non demandé",
            }.get(status, behaviour.get("message") or "indisponible")
            lines.extend(["", "Résumé dynamique : " + safe_markdown(summary), ""])
        lines.extend(["Techniques signalées par VirusTotal, distinctes des hypothèses de notre moteur :", ""])
        for technique in external.get("reported_attack_techniques", []) if isinstance(external.get("reported_attack_techniques"), list) else []:
            if isinstance(technique, dict):
                lines.append("- " + safe_markdown(technique.get("id", "")) + " : " + safe_markdown(technique.get("description") or "description non fournie"))
        lines.extend(["", "Preuve des informations externes : metadata:virustotal.", ""])
    lines.extend(["## Limites", ""])
    lines.extend("- " + safe_markdown(value) for value in result["limitations"])
    lines.extend(["", "## Preuves et provenance", ""])
    for evidence in result["evidence"]:
        lines.append("- " + safe_markdown(json.dumps(evidence, ensure_ascii=False)))
    lines.extend(["", "SHA-256 du rapport normalisé : " + safe_markdown(result.get("input_sha256", "non fourni")),
                  "", "Version des règles : " + safe_markdown(result["ruleset_version"]), ""])
    return "\n".join(lines)


def filename_for(result):
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", result["sample_id"]).strip("-")[:60] or "analyse"
    return "synthese-" + slug
