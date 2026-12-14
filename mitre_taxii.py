"""Lecture et normalisation du catalogue Enterprise ATT&CK via MITRE TAXII 2.1."""

from datetime import datetime, timezone
from http.client import HTTPException
import json
import re
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from mitre_attack import catalog


COLLECTION_ID = "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019"
OBJECTS_URL = f"https://attack-taxii.mitre.org/api/v21/collections/{COLLECTION_ID}/objects/"
OBJECT_TYPES = ("x-mitre-collection", "x-mitre-matrix", "x-mitre-tactic", "attack-pattern")
MAX_RESPONSE_BYTES = 24 * 1024 * 1024
MAX_PAGES = 8


class TaxiiError(ValueError):
    """Le catalogue distant n'a pas pu être actualisé."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_objects():
    opener = build_opener(_NoRedirect())
    query = {"match[type]": ",".join(OBJECT_TYPES), "limit": 1000}
    objects = []
    consumed = 0
    tokens = set()
    for _ in range(MAX_PAGES):
        request = Request(OBJECTS_URL + "?" + urlencode(query), headers={
            "Accept": "application/taxii+json;version=2.1",
            "User-Agent": "Sentinel-Analyst/1.0",
        })
        try:
            remaining = MAX_RESPONSE_BYTES - consumed
            with opener.open(request, timeout=12) as response:
                raw = response.read(remaining + 1)
            consumed += len(raw)
            if consumed > MAX_RESPONSE_BYTES:
                raise TaxiiError("La réponse MITRE TAXII dépasse la taille acceptée.")
            page = json.loads(raw)
        except HTTPError as exc:
            exc.close()
            raise TaxiiError(f"MITRE TAXII a répondu avec le code HTTP {exc.code}.") from exc
        except (OSError, HTTPException) as exc:
            raise TaxiiError("MITRE TAXII est inaccessible.") from exc
        except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
            raise TaxiiError("MITRE TAXII a renvoyé une réponse JSON invalide.") from exc

        if not isinstance(page, dict) or not isinstance(page.get("objects"), list):
            raise TaxiiError("La réponse MITRE TAXII ne contient pas de liste d’objets.")
        objects.extend(page["objects"])
        more = page.get("more", False)
        if more is False:
            return objects
        token = page.get("next")
        if more is not True or not isinstance(token, str) or not 0 < len(token) <= 512 or token in tokens:
            raise TaxiiError("La pagination MITRE TAXII est invalide.")
        tokens.add(token)
        query["next"] = token

    raise TaxiiError("Le catalogue MITRE TAXII a demandé trop de pages.")


def _mitre_id(obj, pattern):
    references = obj.get("external_references", [])
    for ref in references if isinstance(references, list) else []:
        if not isinstance(ref, dict) or ref.get("source_name") != "mitre-attack":
            continue
        identifier = ref.get("external_id")
        if isinstance(identifier, str) and re.fullmatch(pattern, identifier):
            return identifier
    raise TaxiiError("Un objet STIX ne contient pas d’identifiant ATT&CK valide.")


def _required_text(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise TaxiiError(f"Le champ STIX {key} est absent ou invalide.")
    return value


def _normalize(objects):
    active = {kind: {} for kind in OBJECT_TYPES}
    for obj in objects:
        if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
            raise TaxiiError("Le catalogue MITRE TAXII contient un objet STIX invalide.")
        kind = obj["type"]
        if kind not in active or obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue
        identifier = _required_text(obj, "id")
        if identifier in active[kind]:
            raise TaxiiError("Le catalogue MITRE TAXII contient des objets STIX en double.")
        active[kind][identifier] = obj

    collection = active["x-mitre-collection"].get(COLLECTION_ID, {})
    version = _required_text(collection, "x_mitre_version")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", version):
        raise TaxiiError("Le numéro de version du catalogue MITRE TAXII est invalide.")

    matrix = next((obj for obj in active["x-mitre-matrix"].values()
                   if obj.get("name") == "Enterprise ATT&CK"), {})
    refs = matrix.get("tactic_refs")
    if not isinstance(refs, list) or not refs:
        raise TaxiiError("La matrice Enterprise ATT&CK ne contient pas de tactiques.")

    bundled_tactics = catalog()["tactics"]
    tactics = {}
    tactic_ids = {}
    for ref in refs:
        tactic = active["x-mitre-tactic"].get(ref) if isinstance(ref, str) else None
        if tactic is None:
            raise TaxiiError("Une tactique de la matrice Enterprise ATT&CK est manquante.")
        shortname = _required_text(tactic, "x_mitre_shortname")
        name = _required_text(tactic, "name")
        tactic_id = _mitre_id(tactic, r"TA\d{4}")
        if shortname in tactic_ids or tactic_id in tactics:
            raise TaxiiError("La matrice Enterprise ATT&CK contient une tactique en double.")
        tactic_ids[shortname] = tactic_id
        tactics[tactic_id] = {"name": name, "label": bundled_tactics.get(tactic_id, {}).get("label", name)}

    techniques = {}
    for technique in active["attack-pattern"].values():
        technique_id = _mitre_id(technique, r"T\d{4}(?:\.\d{3})?")
        phases = technique.get("kill_chain_phases", [])
        if not isinstance(phases, list) or any(not isinstance(phase, dict) for phase in phases):
            raise TaxiiError("Une technique ATT&CK contient des phases invalides.")
        shortnames = {_required_text(phase, "phase_name") for phase in phases
                      if phase.get("kill_chain_name") == "mitre-attack"}
        technique_tactics = sorted(tactic_ids[shortname] for shortname in shortnames if shortname in tactic_ids)
        if not technique_tactics or technique_id in techniques:
            raise TaxiiError(f"La technique {technique_id} est en double ou sans tactique Enterprise.")
        techniques[technique_id] = {"name": _required_text(technique, "name"), "tactics": technique_tactics}
    if not techniques:
        raise TaxiiError("Le catalogue MITRE TAXII ne contient aucune technique Enterprise active.")

    return {
        "catalog": {
            "name": "Enterprise ATT&CK",
            "version": version,
            "source": OBJECTS_URL,
            "source_type": "taxii",
            "retrieved_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "tactics": tactics,
        "techniques": techniques,
    }


def fetch_catalog():
    """Récupère un catalogue MITRE complet avant de remplacer celui de la session."""
    return _normalize(_read_objects())
