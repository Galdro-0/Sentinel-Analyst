"""Rejoue exclusivement le scénario bénin fixe dans une Sandbox déjà ouverte.

Aucun paramètre ne permet de fournir un programme ou une commande arbitraire.
Le moteur d'analyse et le LLM ne pilotent pas ce lanceur.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agent_analyse import analyse, markdown
from procmon_adapter import convert


def select_environment(payload, requested=None):
    if not isinstance(payload, dict) or not isinstance(payload.get("WindowsSandboxEnvironments"), list):
        raise ValueError("Réponse inattendue de la commande wsb list.")
    ids = []
    for item in payload["WindowsSandboxEnvironments"]:
        if not isinstance(item, dict) or not isinstance(item.get("Id"), str):
            raise ValueError("Identifiant de Sandbox invalide.")
        ids.append(str(uuid.UUID(item["Id"])))
    if requested:
        requested = str(uuid.UUID(requested))
        if requested not in ids:
            raise ValueError("La Sandbox demandée n'est pas en cours d'exécution.")
        return requested
    if not ids:
        raise ValueError("Ouvrez Windows Sandbox, attendez son bureau, puis relancez cette commande.")
    if len(ids) != 1:
        raise ValueError("Plusieurs Sandbox sont présentes ; préciser --sandbox-id.")
    return ids[0]


def call_wsb(executable, *arguments, timeout=20):
    completed = subprocess.run([executable, *arguments], capture_output=True,
                               encoding="utf-8-sig", errors="replace", timeout=timeout)
    if completed.returncode:
        raise ValueError("Windows Sandbox a refusé l'opération : " + (completed.stderr or completed.stdout).strip())
    output = completed.stdout.strip()
    payload = json.loads(output) if output else {}
    if isinstance(payload, dict) and payload.get("ExitCode", 0) != 0:
        raise ValueError("La commande de démonstration a échoué dans la Sandbox ; consulter son manifeste si présent.")
    return payload


def finalize_capture(folder):
    folder = Path(folder)
    report = convert(folder / "capture.csv", folder / "manifest.json")
    raw = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
    (folder / "rapport_normalise.json").write_bytes(raw)
    result = analyse(report)
    result["input_sha256"] = hashlib.sha256(raw).hexdigest()
    (folder / "synthese.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (folder / "synthese.md").write_text(markdown(result), encoding="utf-8")
    return result


def collect(requested=None):
    executable = shutil.which("wsb.exe") or shutil.which("wsb")
    if not executable:
        raise ValueError("La CLI wsb n'est pas disponible sur ce poste.")
    tools = ROOT / "laboratoire" / "Outils"
    reports = ROOT / "laboratoire" / "Rapports"
    script = tools / "collecte_benigne.ps1"
    if not script.is_file() or not (tools / "ProcessMonitor" / "Procmon64.exe").is_file():
        raise ValueError("Le scénario ou Process Monitor est absent du dossier laboratoire/Outils.")
    reports.mkdir(exist_ok=True)
    sandbox_id = select_environment(call_wsb(executable, "list", "--raw"), requested)
    print("Sandbox ouverte identifiée. Ses paramètres réseau ne sont pas vérifiés.", flush=True)
    call_wsb(executable, "share", "--id", sandbox_id, "--host-path", str(tools),
             "--sandbox-path", "C:\\Lab\\Outils", "--raw")
    call_wsb(executable, "share", "--id", sandbox_id, "--host-path", str(reports),
             "--sandbox-path", "C:\\Lab\\Rapports", "--allow-write", "--raw")
    before = set(reports.glob("*/manifest.json"))
    # Transmission du seul script local connu comme commande PowerShell Unicode.
    # Aucun changement de politique d'exécution et aucun texte fourni par le LLM.
    encoded = base64.b64encode(script.read_text(encoding="utf-8").encode("utf-16le")).decode("ascii")
    command = "powershell.exe -NoProfile -EncodedCommand " + encoded
    print("Collecte du scénario bénin : création, lecture et modification d'un fichier texte…", flush=True)
    call_wsb(executable, "exec", "--id", sandbox_id, "--run-as", "ExistingLogin",
             "--command", command, "--raw", timeout=180)
    new_manifests = set(reports.glob("*/manifest.json")) - before
    if len(new_manifests) != 1:
        raise ValueError("Impossible d'identifier une collecte unique ; consulter laboratoire/Rapports.")
    manifest_path = new_manifests.pop()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if manifest.get("status") != "success":
        raise ValueError("Collecte incomplète dans " + str(manifest_path.parent) + " : " + str(manifest.get("error", "raison inconnue")))
    result = finalize_capture(manifest_path.parent)
    print("Rapports créés dans : " + str(manifest_path.parent), flush=True)
    print(f"{len(result['behaviors'])} opération(s) d'écriture normalisée(s). Ouvrez ensuite l'interface locale.")
    return manifest_path.parent


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sandbox-id", help="Facultatif : identifiant d'une Sandbox déjà ouverte")
    args = parser.parse_args(argv)
    try:
        collect(args.sandbox_id)
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
        print("Collecte non terminée : " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
