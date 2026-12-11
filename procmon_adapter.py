"""Convertit les WriteFile d'une collecte pédagogique Procmon vers JSON v1.

Les lectures et les autres opérations restent dans le CSV source. L'adaptateur
ne transforme pas CreateFile, qui peut seulement ouvrir un fichier, en écriture.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys

from agent_analyse import validate

MAX_CSV_BYTES = 128 * 1024 * 1024
REQUIRED_COLUMNS = {"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"}
FAILURES = {"ACCESS DENIED", "NAME NOT FOUND", "PATH NOT FOUND", "DISK FULL", "MEDIA WRITE PROTECTED"}


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def convert(csv_path, manifest_path):
    csv_path, manifest_path = Path(csv_path), Path(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict) or manifest.get("status") != "success" or manifest.get("declared_benign") is not True:
        raise ValueError("Une collecte pédagogique réussie et déclarée bénigne est requise")
    if type(manifest.get("collector_pid")) is not int or manifest["collector_pid"] <= 0:
        raise ValueError("PID de collecte invalide")
    if not isinstance(manifest.get("demo_file"), str) or not manifest["demo_file"].strip():
        raise ValueError("Chemin exact du fichier de démonstration requis")
    if csv_path.stat().st_size > MAX_CSV_BYTES:
        raise ValueError("CSV supérieur à 128 Mio")
    digest = sha256_file(csv_path)
    if digest != manifest.get("csv_sha256"):
        raise ValueError("L'empreinte du CSV ne correspond pas au manifeste")
    events = []
    matched_operations = Counter()
    total_rows = 0
    expected_pid = str(manifest["collector_pid"])
    expected_path = manifest["demo_file"].casefold()
    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not REQUIRED_COLUMNS.issubset(reader.fieldnames or []):
            raise ValueError("En-tête Procmon anglais attendu ; format non pris en charge")
        for line_number, row in enumerate(reader, start=2):
            total_rows += 1
            if row.get("PID") != expected_pid or (row.get("Path") or "").casefold() != expected_path:
                continue
            operation = row.get("Operation") or ""
            matched_operations[operation] += 1
            if operation != "WriteFile":
                continue
            raw_status = row.get("Result") or ""
            status = "success" if raw_status == "SUCCESS" else ("failed" if raw_status in FAILURES else "unknown")
            events.append({"id": f"procmon:csv:{line_number}", "type": "file_write", "status": status,
                           "path": row["Path"], "timestamp": row.get("Time of Day") or "non fourni",
                           "source_line": line_number, "raw_observation": dict(row)})
            if len(events) > 10000:
                raise ValueError("Plus de 10000 écritures ; réduire le périmètre de collecte")
    if not events:
        raise ValueError("Aucune opération WriteFile pour le PID et le chemin exacts du manifeste")
    result = {
        "schema_version": 1,
        "sample": {"id": "demo-fichier-" + str(manifest.get("session_id", "sans-identifiant")),
                   "declared_benign": True, "description": "Scénario fixe de manipulation d'un fichier texte ; aucun malware exécuté."},
        "dynamic": {"source": f"Process Monitor {manifest.get('procmon_version', 'version inconnue')} ; CSV SHA256={digest} ; PID={expected_pid} ; filtre chemin exact", "events": events},
        "collection": {"manifest_sha256": sha256_file(manifest_path), "csv_sha256": digest,
                       "sandbox_configuration": manifest.get("sandbox_configuration"),
                       "started_utc": manifest.get("started_utc"), "finished_utc": manifest.get("finished_utc")},
        "adapter_coverage": {"name": "procmon-writefile-demo", "version": "1.0",
                             "total_csv_rows": total_rows, "matching_operations": dict(matched_operations),
                             "normalized_write_events": len(events),
                             "limitations": ["Seuls les WriteFile du PID et du chemin exacts sont normalisés.",
                                             "Les lectures, ouvertures et autres opérations restent uniquement dans le CSV.",
                                             "L'horodatage CSV est une heure brute, sans date ni fuseau déduits.",
                                             "Le PID est filtré dans cette capture courte ; aucune identité de processus durable n'est inférée."]},
    }
    if manifest.get("sandbox_configuration") == "existing_session_network_configuration_not_verified":
        result["adapter_coverage"]["limitations"].append("Collecte dans la session Sandbox existante ; paramètres réseau non vérifiés.")
    validate(result)
    return result


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(convert(args.csv, args.manifest), ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, csv.Error, RecursionError) as exc:
        print(f"Erreur d'adaptation : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
