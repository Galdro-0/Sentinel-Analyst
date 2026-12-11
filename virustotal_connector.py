"""Lecture seule de rapports VirusTotal par SHA-256. Aucun upload ni rescan."""
from collections import deque
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from agent_analyse import validate

BASE_URL = "https://www.virustotal.com/api/v3"
MAX_RESPONSE = 8 * 1024 * 1024
MAX_ITEMS = 500
MAX_VALUE = 1024
ANALYSIS_CATEGORIES = ("malicious", "suspicious", "harmless", "undetected", "timeout", "confirmed-timeout", "failure", "type-unsupported")
_request_times = deque()
_request_lock = threading.Lock()


class VirusTotalError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_sha256(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", value.strip()):
        raise VirusTotalError("invalid_hash", "Une empreinte SHA-256 de 64 caractères hexadécimaux est requise.")
    return value.strip().lower()


def api_key_present():
    return bool(os.environ.get("VT_API_KEY", "").strip())


def _take_request_slot():
    # Limite conservatrice pour ce processus, pas un suivi du quota total du compte.
    now = time.monotonic()
    with _request_lock:
        while _request_times and now - _request_times[0] >= 60:
            _request_times.popleft()
        if len(_request_times) >= 4:
            raise VirusTotalError("local_rate_limit", "Quatre requêtes ont déjà été tentées par cette application durant la dernière minute. Réessayez plus tard.")
        _request_times.append(now)


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Clé JSON dupliquée")
        result[key] = value
    return result


def _request_json(route, api_key, timeout=20):
    if not re.fullmatch(r"files/[a-f0-9]{64}(?:/behaviour_summary)?", route):
        raise VirusTotalError("invalid_endpoint", "Cette opération VirusTotal n'est pas autorisée par le connecteur.")
    if not isinstance(api_key, str) or not api_key or len(api_key) > 512 or not api_key.isascii() or any(c.isspace() or not c.isprintable() for c in api_key):
        raise VirusTotalError("invalid_key", "Le format de la clé API VirusTotal est invalide.")
    _take_request_slot()
    request = Request(BASE_URL + "/" + route, method="GET",
                      headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": "AtelierAnalyse/1.0"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        messages = {
            401: ("unauthorized", "Clé VirusTotal absente, incorrecte ou refusée (401)."),
            403: ("forbidden", "Le compte ne permet pas l'accès à ce rapport (403)."),
            404: ("not_found", "Rapport introuvable dans VirusTotal (404). Cela ne prouve pas que le fichier est bénin."),
            429: ("quota_exceeded", "Quota VirusTotal atteint (429). Réessayez plus tard ; aucun nouvel essai automatique n'est lancé."),
        }
        if 300 <= exc.code < 400:
            raise VirusTotalError("redirect_blocked", "Redirection VirusTotal refusée ; la clé n'est pas transmise à une autre destination.") from None
        code, message = messages.get(exc.code, ("http_error", f"VirusTotal n'a pas fourni le rapport demandé (HTTP {exc.code})."))
        # Ne pas restituer le corps ni la représentation de l'erreur : ils peuvent contenir des secrets.
        raise VirusTotalError(code, message) from None
    except (URLError, OSError, TimeoutError):
        raise VirusTotalError("network_error", "Connexion à VirusTotal impossible ou délai dépassé. Les analyses locales restent disponibles.") from None
    if len(raw) > MAX_RESPONSE:
        raise VirusTotalError("response_too_large", "Le rapport VirusTotal dépasse la limite de 8 Mio.")
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_json_object)
    except (ValueError, RecursionError):
        raise VirusTotalError("invalid_response", "VirusTotal a renvoyé un rapport JSON illisible ou ambigu.") from None
    if not isinstance(payload, dict):
        raise VirusTotalError("invalid_response", "Le rapport VirusTotal n'est pas un objet JSON.")
    return payload, hashlib.sha256(raw).hexdigest()


def _short(value):
    return value if isinstance(value, str) and value.strip() and len(value) <= MAX_VALUE else None


def _list(value):
    return value if isinstance(value, list) else []


def _utc_timestamp(value):
    if type(value) is not int or value < 0:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def _behaviour_attributes(payload):
    if isinstance(payload, dict) and "data" in payload and payload["data"] is None:
        raise VirusTotalError("no_behaviour", "VirusTotal n’a fourni aucun résumé dynamique pour ce fichier.")
    container = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(container, dict):
        raise VirusTotalError("invalid_response", "Le résumé comportemental VirusTotal est invalide.")
    if "attributes" in container:
        if not isinstance(container["attributes"], dict):
            raise VirusTotalError("invalid_response", "Les attributs comportementaux sont invalides.")
        return container["attributes"], "data.attributes"
    return container, "data"


def normalize(file_payload, sha256, *, declared_benign, behaviour_payload=None,
              behaviour_status="not_requested", behaviour_message=None, file_digest=None,
              behaviour_digest=None, retrieved_at=None):
    sha256 = normalize_sha256(sha256)
    if declared_benign is not True and declared_benign is not None:
        raise VirusTotalError("scope_required", "Le contrat du projet exige un échantillon pédagogique déclaré bénin ; cette déclaration n'est pas vérifiée par VirusTotal.")
    data = file_payload.get("data") if isinstance(file_payload, dict) else None
    if not isinstance(data, dict) or not isinstance(data.get("id"), str) or data["id"].lower() != sha256 or data.get("type") != "file" or not isinstance(data.get("attributes"), dict):
        raise VirusTotalError("invalid_response", "Le rapport de fichier ne correspond pas au SHA-256 demandé.")
    attributes = data["attributes"]
    if "sha256" in attributes and attributes["sha256"] != sha256:
        raise VirusTotalError("invalid_response", "L'empreinte contenue dans le rapport est incohérente.")
    retrieved_at = retrieved_at or datetime.now(timezone.utc).isoformat()
    file_url = BASE_URL + "/files/" + sha256
    behaviour_url = file_url + "/behaviour_summary"
    static = {"source": f"VirusTotal GET {file_url} ; consultation {retrieved_at} ; réponse SHA256={file_digest or 'non fourni'}", "imports": [], "strings": []}
    events = []
    omitted = 0
    pe_info = attributes.get("pe_info")
    for library_index, library in enumerate(_list(pe_info.get("import_list") if isinstance(pe_info, dict) else None)):
        if not isinstance(library, dict):
            omitted += 1
            continue
        library_name = _short(library.get("library_name"))
        for function_index, function in enumerate(_list(library.get("imported_functions"))):
            name = _short(function)
            qualified = f"{library_name}!{name}" if library_name and name else None
            if not qualified or len(qualified) > MAX_VALUE or len(static["imports"]) >= MAX_ITEMS:
                omitted += 1
                continue
            static["imports"].append({"id": f"vt:import:{library_index}:{function_index}", "value": qualified,
                "source_pointer": f"data.attributes.pe_info.import_list[{library_index}].imported_functions[{function_index}]"})
    metadata = {
        "provider": "VirusTotal", "sha256": sha256, "retrieved_at_utc": retrieved_at,
        "file_endpoint": file_url, "file_response_sha256": file_digest,
        "last_analysis_date_utc": _utc_timestamp(attributes.get("last_analysis_date")),
        "file_info": {key: attributes[key] for key in ("meaningful_name", "type_description") if _short(attributes.get(key))},
        "analysis_stats": {key: value for key, value in attributes.get("last_analysis_stats", {}).items()
                           if key in ANALYSIS_CATEGORIES and type(value) is int and value >= 0}
                          if isinstance(attributes.get("last_analysis_stats"), dict) else {},
        "behaviour": {"status": behaviour_status, "message": behaviour_message,
                      "endpoint": behaviour_url if behaviour_status != "not_requested" else None,
                      "response_sha256": behaviour_digest},
        "reported_attack_techniques": [], "registry_observations": [],
        "evidence_id": "metadata:virustotal",
    }
    if type(attributes.get("size")) is int and attributes["size"] >= 0:
        metadata["file_info"]["size"] = attributes["size"]
    behaviour = None
    prefix = "data"
    if behaviour_status == "available":
        behaviour, prefix = _behaviour_attributes(behaviour_payload)

    def event(kind, field, index, value, target, extra=None):
        nonlocal omitted
        if not _short(value) or len(events) >= MAX_ITEMS:
            omitted += 1
            return
        item = {"id": f"vt:{field}:{index}", "type": kind, "status": "unknown", target: value,
                "source_pointer": f"{prefix}.{field}[{index}]", "raw_observation": {"field": field, "value": value}}
        if extra:
            item["raw_observation"].update(extra)
        events.append(item)

    if behaviour is not None:
        for index, value in enumerate(_list(behaviour.get("files_written"))):
            event("file_write", "files_written", index, value, "path")
        for index, value in enumerate(_list(behaviour.get("calls_highlighted"))):
            event("api_call", "calls_highlighted", index, value, "api")
        for index, connection in enumerate(_list(behaviour.get("ip_traffic"))):
            if not isinstance(connection, dict):
                omitted += 1
                continue
            if not _short(connection.get("destination_ip")):
                omitted += 1
                continue
            try:
                destination = str(ipaddress.ip_address(connection.get("destination_ip")))
            except ValueError:
                omitted += 1
                continue
            extra = {"destination_port": connection.get("destination_port"), "transport_layer_protocol": connection.get("transport_layer_protocol")}
            # Ne conserver que les types simples et bornés documentés.
            extra = {k: v for k, v in extra.items() if type(v) is int or _short(v)}
            event("network_connection", "ip_traffic", index, destination, "destination", extra)
        for index, conversation in enumerate(_list(behaviour.get("http_conversations"))):
            value = _short(conversation.get("url")) if isinstance(conversation, dict) else None
            try:
                parts = urlsplit(value or "")
                valid_url = parts.scheme.lower() in ("http", "https") and bool(parts.hostname)
            except ValueError:
                valid_url = False
            if not value or not valid_url:
                omitted += 1
                continue
            event("network_connection", "http_conversations", index, value, "destination")
        for index, technique in enumerate(_list(behaviour.get("mitre_attack_techniques"))):
            if not isinstance(technique, dict) or not isinstance(technique.get("id"), str) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique["id"]) or len(metadata["reported_attack_techniques"]) >= 100:
                omitted += 1
                continue
            metadata["reported_attack_techniques"].append({"id": technique["id"],
                "description": _short(technique.get("signature_description")),
                "source_pointer": f"{prefix}.mitre_attack_techniques[{index}]"})
        for index, registry in enumerate(_list(behaviour.get("registry_keys_set"))):
            if not isinstance(registry, dict) or not _short(registry.get("key")) or len(metadata["registry_observations"]) >= 100:
                omitted += 1
                continue
            metadata["registry_observations"].append({"key": registry["key"], "value": _short(registry.get("value")),
                "source_pointer": f"{prefix}.registry_keys_set[{index}]"})
    limitations = [
        "VirusTotal est une source externe : les observations ne sont pas reproduites dans votre laboratoire.",
        "Les statistiques antivirus sont des avis externes, pas un verdict de ce moteur ; undetected ne signifie pas bénin.",
        "Les résumés de sandbox ne fournissent pas ici de statut d'opération détaillé : les événements importés restent inconnus.",
        "Les comportements peuvent inclure ceux de processus enfants ; ni leur ordre ni leur attribution exclusive ne sont reconstruits.",
        "Seuls les imports PE, fichiers écrits, API signalées, trafic IP et conversations HTTP sont normalisés.",
        "Les techniques ATT&CK et le registre rapportés par VirusTotal sont conservés séparément, sans confirmation par nos règles.",
        "Les réponses brutes ne sont pas stockées sur disque ; les extraits, emplacements et empreintes de réponse sont conservés.",
    ]
    if behaviour_status != "available":
        limitations.append("Aucun résumé dynamique importé : " + (behaviour_message or "non demandé"))
    if omitted:
        limitations.append(f"{omitted} élément(s) ont été omis car invalides, trop longs ou au-delà des limites d'import.")
    report = {"schema_version": 1, "sample": {"id": "virustotal-" + sha256, "sha256": sha256, "declared_benign": declared_benign},
              "static": static, "external_enrichment": metadata,
              "adapter_coverage": {"name": "virustotal-v1", "version": "1.0", "normalized_imports": len(static["imports"]),
                                   "normalized_events": len(events), "omitted_items": omitted, "limitations": limitations}}
    if behaviour is not None:
        report["dynamic"] = {"source": f"VirusTotal GET {behaviour_url} ; résumé agrégé ; consultation {retrieved_at} ; réponse SHA256={behaviour_digest or 'non fourni'}", "events": events}
    validate(report)
    return report


def fetch_report(sha256, *, declared_benign, include_behaviour=True, api_key=None):
    sha256 = normalize_sha256(sha256)
    if declared_benign is not True and declared_benign is not None:
        raise VirusTotalError("scope_required", "Confirmez la déclaration pédagogique de bénignité requise par le projet.")
    if api_key is None:
        api_key = os.environ.get("VT_API_KEY", "")
    api_key = api_key.strip()
    if not api_key:
        raise VirusTotalError("missing_key", "Saisissez la clé API dans l’interface ou configurez VT_API_KEY sur le serveur local.")
    file_payload, file_digest = _request_json("files/" + sha256, api_key)
    # Vérifier l'identité du rapport avant de dépenser une seconde requête.
    normalize(file_payload, sha256, declared_benign=declared_benign, file_digest=file_digest)
    behaviour_payload = None
    behaviour_digest = None
    behaviour_status = "not_requested"
    behaviour_message = None
    if include_behaviour:
        try:
            behaviour_payload, behaviour_digest = _request_json("files/" + sha256 + "/behaviour_summary", api_key)
            _behaviour_attributes(behaviour_payload)
            behaviour_status = "available"
        except VirusTotalError as exc:
            behaviour_status, behaviour_message = exc.code, str(exc)
    return normalize(file_payload, sha256, declared_benign=declared_benign, behaviour_payload=behaviour_payload,
                     behaviour_status=behaviour_status, behaviour_message=behaviour_message,
                     file_digest=file_digest, behaviour_digest=behaviour_digest)
