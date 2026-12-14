"""Interface locale : python -m streamlit run app.py."""
import hashlib
import json
from pathlib import Path
from time import monotonic

import streamlit as st

from agent_analyse import MAX_BYTES
from defensive_agent import PROPOSAL_LABELS, investigate
from interface_services import (antivirus_counts, export_markdown, filename_for, keep_history,
                                models_at, read_local_report, run_analysis, serialize_report)
from lmstudio_connector import explain
from mitre_attack import TACTIC_ORIGINS, catalog, catalog_description
from mitre_taxii import TaxiiError, fetch_catalog
from virustotal_connector import VirusTotalError, api_key_present, fetch_report, normalize_sha256

STATUS = {"success": "Réussi", "failed": "Échoué", "unknown": "Inconnu",
          "execution_non_demontree": "Exécution non démontrée"}
BEHAVIORS = {"file_write": "Écriture de fichier", "registry_set": "Écriture dans le registre",
             "process_enumeration": "Inventaire des processus", "network_connection": "Connexion réseau",
             "service_enumeration": "Inventaire des services", "system_information_query": "Lecture d’informations système",
             "api_call": "Appel d’API"}
EVENT_TARGET_FIELDS = {"file_write": "path", "registry_set": "key",
                       "network_connection": "destination", "api_call": "api", "system_information_query": "target"}
SECTIONS = {"behaviors": "Comportements", "candidate_iocs": "Indicateurs", "sensitive_apis": "API sensibles",
            "attack_hypotheses": "ATT&CK", "recommendations": "Recommandations", "external_enrichment": "Avis externes VirusTotal"}
FRONTEND = Path(__file__).resolve().parent / "frontend"

st.set_page_config(page_title="Sentinel Analyst · Analyse comportementale et cyberdéfense", page_icon=":material/shield:", layout="wide")
evidence_hero = st.components.v2.component(
    "sentinel_malware_hero",
    html=(FRONTEND / "evidence_hero.html").read_text(encoding="utf-8"),
    css=(FRONTEND / "evidence_hero.css").read_text(encoding="utf-8"),
    js=(FRONTEND / "evidence_hero.mjs").read_text(encoding="utf-8"),
)
st.markdown("""
<style>
.stAppHeader {background:#0b1420;}
[data-testid="stAppDeployButton"] {display:none;}
.block-container {padding-top:4rem; padding-bottom:3.5rem; max-width:1400px;}
.lab-brand {display:flex; align-items:center; gap:.75rem; margin:.35rem 0 .7rem;}
.lab-monogram {display:grid; place-items:center; width:2.4rem; height:2.4rem;
  flex:none; background:#56dbc1; color:#0b1420; border-radius:9px; font-weight:800; font-size:.83rem;}
.lab-brand strong, .lab-brand small {display:block;}
.lab-brand strong {color:#f5f8ff; font-size:1.03rem;}
.lab-brand small {color:#a9c3d9; font-size:.8rem;}
.lab-rule {height:1px; background:#304057; margin:1rem 0;}
.st-key-report_panel, .st-key-reading_panel {background:#142334; border-radius:12px;}
.st-key-activity_detail_True, .st-key-activity_detail_False {
  background:#112335; border-radius:12px;
}
.lab-replay-live {color:#76efcf; font-weight:650; display:flex; align-items:center; gap:.55rem;}
.lab-replay-live::before {content:""; width:.55rem; height:.55rem; border-radius:50%;
  background:currentColor; animation:lab-replay-pulse 1.2s ease-out infinite;}
@keyframes lab-replay-pulse {from {box-shadow:0 0 0 0 #76efcf99;} to {box-shadow:0 0 0 .45rem #76efcf00;}}
@media (prefers-reduced-motion: reduce) {.lab-replay-live::before {animation:none;}}
.st-key-report_panel [data-testid="stVerticalBlockBorderWrapper"],
.st-key-reading_panel [data-testid="stVerticalBlockBorderWrapper"] {border-radius:12px;}
[data-testid="stMetric"] {background:#142334; border:1px solid #304057; border-top:3px solid #56dbc1;
  border-radius:12px; padding:14px 16px;}
[data-testid="stMetricValue"] {font-variant-numeric:tabular-nums; color:#e9f1fa;}
[data-testid="stMetricLabel"] {white-space:normal; min-height:2.1rem;}
[data-testid="stBaseButton-primary"] {color:#0b1420; font-weight:650;}
.st-key-result_tabs_True button[data-baseweb="tab"][aria-selected="true"],
.st-key-result_tabs_False button[data-baseweb="tab"][aria-selected="true"] {color:#56dbc1;}
[class*="st-key-status_success_"] button {border-color:#4d927c; background:#152c2b;}
[class*="st-key-status_failed_"] button {border-color:#ba707d; background:#30212d;}
[class*="st-key-status_unknown_"] button {border-color:#a88b57; background:#2b2830;}
[data-testid="stText"] {overflow-wrap:anywhere;}
[data-testid="stRadio"] [role="radiogroup"] {flex-wrap:wrap;}
button[data-baseweb="tab"] {padding-inline:.8rem; min-height:44px;}
@media (max-width: 640px) {
  .block-container {padding-top:3rem;}
  [data-testid="stMetricLabel"] {min-height:0;}
}
</style>
""", unsafe_allow_html=True)  # Balisage statique uniquement, jamais du contenu de rapport.


def attack_catalog_for_session():
    with st.expander("Catalogue MITRE ATT&CK"):
        if st.button("Actualiser via MITRE TAXII", key="refresh_attack_catalog", icon=":material/sync:"):
            try:
                with st.spinner("Récupération du catalogue Enterprise ATT&CK…"):
                    st.session_state["taxii_catalog"] = fetch_catalog()
                st.success("Catalogue actualisé pour les prochaines analyses de cette session.")
            except TaxiiError as exc:
                st.warning(f"{exc} Le catalogue précédent reste actif.")
        current = st.session_state.get("taxii_catalog")
        reference = current if current is not None else catalog()
        st.caption(catalog_description(reference["catalog"]))
        st.caption(f"{len(reference['tactics'])} tactiques · {len(reference['techniques'])} techniques et sous-techniques actives")
    return current


def virustotal_source():
    st.subheader("Rapport VirusTotal")
    environment_key_available = api_key_present()
    session_key = st.text_input(
        "Clé API VirusTotal", type="password", key="vt_session_key", max_chars=512,
        help="La clé saisie est utilisée en mémoire dans cette session locale.",
    ).strip() or None
    if session_key:
        st.caption("La clé sera vérifiée à la récupération du rapport.")
    elif environment_key_available:
        st.caption("Le serveur dispose d’une clé. Vous pouvez en saisir une autre pour cette session.")
    else:
        st.info("Collez votre clé API VirusTotal pour activer la consultation.")
    uploaded_file = st.file_uploader(
        "Choisir le fichier à analyser",
        key="vt_file",
        max_upload_size=32,
        help="Fichier de laboratoire, 32 Mio maximum. Le serveur local lit les octets pour calculer l’empreinte.",
    )
    if uploaded_file is None:
        with st.expander("Rechercher avec une empreinte connue"):
            sha256 = st.text_input(
                "Empreinte SHA-256 du fichier", key="vt_sha256", max_chars=128,
                help="Saisissez les 64 caractères hexadécimaux pour consulter un rapport existant sans attester la bénignité du fichier.",
            )
    else:
        with uploaded_file.getbuffer() as file_bytes:
            sha256 = hashlib.sha256(file_bytes).hexdigest()
        st.caption("Empreinte SHA-256 calculée sur ce PC")
        st.code(sha256, language=None)
    st.caption("Pour importer un fichier du laboratoire, utilisez un échantillon bénin. La recherche VirusTotal transmet uniquement son empreinte.")
    normalized = None
    if sha256:
        try:
            normalized = normalize_sha256(sha256)
        except ValueError as exc:
            st.warning(str(exc))
    local_file_sha256 = normalized if uploaded_file is not None else None
    token = (normalized or sha256, local_file_sha256)
    if not normalized or not (environment_key_available or session_key):
        return token, "VirusTotal", None, local_file_sha256
    return token, "VirusTotal · " + normalized, lambda: fetch_report(
        normalized, declared_benign=True if uploaded_file is not None else None,
        include_behaviour=True, api_key=session_key,
    ), local_file_sha256


def show_table(rows, empty_message):
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.info(empty_message)


def local_report_source():
    st.subheader("Rapport pédagogique local")
    st.caption("Analyse d’un rapport JSON v1 déclaré bénin. Le mode local utilise le disque et, à la demande, LM Studio sur la boucle locale.")
    if st.checkbox("Utiliser l’exemple synthétique fourni", key="example_report"):
        raw = (FRONTEND.parent / "exemples" / "declaration_laboratoire.json").read_bytes()
        label = "Exemple pédagogique synthétique"
    else:
        upload = st.file_uploader("Importer le rapport JSON", type=["json"], key="local_report", max_upload_size=5)
        if upload is None:
            return None, "Laboratoire", None, None
        raw, label = upload.getvalue(), f"Laboratoire · {upload.name}"
    return hashlib.sha256(raw).hexdigest(), label, lambda: read_local_report(raw), None


def reference_text(item):
    return ", ".join(item.get("evidence_ids", [])) or "Conseil général"


def show_external_context(external):
    st.subheader("Rapport externe VirusTotal")
    info = external.get("file_info") if isinstance(external.get("file_info"), dict) else {}
    st.text("SHA-256 : " + str(external.get("sha256", "non fourni")))
    if info.get("meaningful_name"):
        st.text("Nom rapporté : " + str(info["meaningful_name"]))
    if info.get("type_description"):
        st.text("Type rapporté : " + str(info["type_description"]))
    st.caption("Consultation UTC : " + str(external.get("retrieved_at_utc") or "non fournie"))
    st.caption("Dernière analyse externe UTC : " + str(external.get("last_analysis_date_utc") or "non fournie"))
    counts = antivirus_counts(external.get("analysis_stats"))
    if counts:
        show_table([{"Résultat antivirus": label, "Nombre de moteurs": count}
                    for label, count in counts], "Statistiques non disponibles.")
    st.caption("Chaque nombre indique combien de moteurs ont rendu ce résultat. Preuve : metadata:virustotal.")
    behaviour = external.get("behaviour") if isinstance(external.get("behaviour"), dict) else {}
    if behaviour.get("status") == "available":
        st.info("Résumé dynamique récupéré. Ses opérations sont importées avec un statut inconnu lorsque le résumé ne fournit pas de résultat détaillé.")
    elif behaviour.get("status") == "not_requested":
        st.caption("Résumé dynamique non demandé.")
    elif behaviour.get("status") == "no_behaviour":
        st.info("VirusTotal n’a fourni aucun résumé dynamique pour ce fichier.")
    else:
        st.warning("Résumé dynamique non importé. Les informations du fichier restent disponibles.")
        st.text(str(behaviour.get("message") or "Rapport absent, accès limité ou erreur réseau."))


def show_explanations(result, allow_generation):
    st.subheader("Comprendre avec l’IA")
    st.caption("Gemma explique les constats. Les preuves et les statuts du moteur restent la référence.")
    if allow_generation and st.button("Générer les explications", key="generate_llm", icon=":material/auto_awesome:"):
        timeout = st.session_state["model_timeout"]
        with st.spinner(f"Le modèle local rédige les explications… délai maximal : {timeout // 60} minute(s)."):
            try:
                result["llm"] = explain(result, model=st.session_state["model_name"], base_url=st.session_state["lmstudio_url"], timeout=timeout)
            except (ValueError, OSError, RecursionError) as exc:
                result["llm"] = {"status": "fallback", "reason": str(exc)}
        if st.session_state.get("history"):
            st.session_state["history"][0]["result"] = json.loads(json.dumps(result))
    llm = result.get("llm", {})
    if llm.get("status") == "fallback":
        if "timed out" in llm.get("reason", "").lower():
            st.warning("Le modèle n’a pas répondu dans le délai choisi. L’analyse et les preuves sont conservées. Vous pouvez augmenter le délai dans Connexion au modèle.")
        else:
            st.warning("Les explications IA ne sont pas disponibles. L’analyse et les preuves sont conservées.")
        with st.expander("Détail de la connexion"):
            st.text(llm.get("reason", "Erreur inconnue"))
    elif llm.get("status") == "generated_review_required":
        st.warning("Texte généré à relire : les références sont vérifiées, pas l’exactitude de chaque phrase.")
        if llm.get("context_notice"):
            st.caption(llm["context_notice"])
        for entry in llm["explanations"]:
            with st.container(border=True):
                st.caption(SECTIONS.get(entry["finding_id"].split(":")[0], "Constat"))
                st.text(entry["explanation"])
                if entry["fact"].get("evidence_ids"):
                    st.caption("Preuves : " + reference_text(entry["fact"]))
                else:
                    st.caption("Conseil général")
    else:
        st.info("L’analyse fonctionne sans modèle. Active LM Studio pour ajouter les explications.")


def show_agent(result, allow_generation):
    st.subheader("Analyse assistée par Gemma")
    st.caption("Gemma rapproche les observations, relève les preuves insuffisantes et propose des hypothèses à vérifier.")
    if allow_generation and st.button("Lancer l’analyse assistée", key="run_agent", icon=":material/neurology:"):
        with st.spinner("Gemma examine les preuves disponibles…"):
            try:
                result["agent"] = investigate(result, st.session_state["model_name"], st.session_state["lmstudio_url"],
                                              st.session_state["model_timeout"])
            except (ValueError, OSError, RecursionError) as exc:
                result["agent"] = {"status": "fallback", "reason": str(exc)}
        if st.session_state.get("history"):
            st.session_state["history"][0]["result"] = json.loads(json.dumps(result))
    agent = result.get("agent")
    if not agent:
        return
    if agent["status"] == "fallback":
        st.warning("Analyse assistée indisponible. La synthèse Python et ses preuves restent disponibles.")
        st.text(agent["reason"])
        return
    checks = agent["checks"]
    st.caption(f"{agent['observations_in_context']} preuves transmises. "
               f"Python a retenu {checks['accepted']} proposition(s) sur {checks['examined']} après contrôle des références.")
    suffix = str(allow_generation)
    for index, entry in enumerate(agent["proposals"]):
        with st.container(border=True):
            st.markdown("**" + PROPOSAL_LABELS[entry["kind"]] + "**")
            if entry["kind"] == "technique":
                st.text(f"{entry['technique_id']} · {entry['technique']} · {TACTIC_ORIGINS[entry['origin']]}")
            elif entry["kind"] == "recommendation":
                st.text(entry["action"])
            st.text(entry["reason"])
            st.caption("Preuves : " + reference_text(entry))
            st.button("Ouvrir la première preuve", key=f"open_agent_proof_{suffix}_{index}",
                      on_click=open_result_tab, args=(suffix, "Preuves"),
                      kwargs={"evidence_id": entry["evidence_ids"][0]})
    with st.expander("Auto-évaluation de Gemma"):
        st.text(agent["model_review"])
        st.caption("Le contrôle Python porte sur les références et les types de propositions. Relisez leur interprétation.")


def open_result_tab(suffix, tab, *, evidence_id=None, status=None):
    if evidence_id is not None:
        st.session_state[f"evidence_scope_{suffix}"] = "Toutes"
        st.session_state[f"evidence_search_{suffix}"] = ""
        st.session_state[f"evidence_select_{suffix}"] = evidence_id
    if status is not None:
        st.session_state[f"status_filter_{suffix}"] = [status]
        st.session_state[f"activity_type_{suffix}"] = "all"
        st.session_state[f"activity_query_{suffix}"] = ""
    st.session_state[f"result_tabs_{suffix}"] = tab


def show_replay(result, suffix):
    events = result["behaviors"]
    state_key = f"activity_replay_{suffix}"
    report_id = result["input_sha256"]
    state = st.session_state.get(state_key)
    if state is None or state["report_id"] != report_id:
        state = {"report_id": report_id, "position": 0, "started": None, "speed": 1}
        st.session_state[state_key] = state
    active_tab = st.session_state.get(f"result_tabs_{suffix}") == "Comportements"

    @st.fragment(run_every=0.4 if state["started"] is not None and active_tab else None)
    def player():
        with st.container(border=True):
            st.subheader("Relecture des événements")
            st.caption("Les événements défilent dans l’ordre du rapport. Le lecteur réutilise une collecte existante.")
            running = state["started"] is not None
            position = state["position"]
            if running:
                elapsed = monotonic() - state["started"]
                position = min(len(events), position + int(elapsed * state["speed"]))
                if position == len(events):
                    state.update(position=position, started=None)
                    st.rerun()
            controls = st.columns([1, 1.4, 2], vertical_alignment="bottom")
            speed = controls[2].selectbox(
                "Vitesse", [1, 2, 4], format_func=lambda value: f"{value}×",
                key=f"replay_speed_{suffix}", disabled=running,
            )
            label = "Pause" if running else "Rejouer" if position == len(events) else "Lecture"
            if controls[0].button(label, key=f"replay_toggle_{suffix}", width="stretch",
                                  icon=":material/pause:" if running else ":material/play_arrow:"):
                if running:
                    state.update(position=position, started=None)
                else:
                    state.update(position=0 if position == len(events) else position,
                                 started=monotonic(), speed=speed)
                st.rerun()
            if controls[1].button("Remettre à zéro", key=f"replay_reset_{suffix}", width="stretch",
                                  disabled=not running and position == 0):
                state.update(position=0, started=None)
                st.rerun()
            st.progress(position / len(events), text=f"{position} / {len(events)} événements lus")
            if running:
                st.html('<div class="lab-replay-live">Relecture en cours</div>')
            if position:
                st.table([
                    {"Ordre": index + 1, "Activité": BEHAVIORS.get(event["type"], event["type"]),
                     "Statut rapporté": STATUS[event["status"]], "Preuve": reference_text(event)}
                    for index, event in enumerate(events[max(0, position - 4):position], start=max(0, position - 4))
                ])
            else:
                st.caption("Appuyez sur Lecture pour afficher le premier événement.")

    player()


def show_activity(result, suffix):
    st.subheader("Explorateur d’activité")
    events = result["behaviors"]
    if not events:
        st.info("Le rapport ne contient aucune observation dynamique.")
        return
    show_replay(result, suffix)

    evidence_by_id = {item["id"]: item for item in result["evidence"]}
    event_types = sorted({event["type"] for event in events}, key=lambda kind: BEHAVIORS.get(kind, kind))
    filter_key = f"status_filter_{suffix}"
    st.session_state.setdefault(filter_key, ["success", "failed", "unknown"])
    type_column, status_column = st.columns(2)
    with type_column:
        kind = st.selectbox("Type d’activité", ["all", *event_types],
                            format_func=lambda value: "Tous les types" if value == "all" else BEHAVIORS.get(value, value),
                            key=f"activity_type_{suffix}")
    with status_column:
        statuses = st.multiselect("Filtrer par résultat", ["success", "failed", "unknown"],
                                  format_func=lambda value: STATUS[value], key=filter_key)
    query = st.text_input("Rechercher dans les événements", placeholder="Domaine, chemin, API ou preuve",
                          key=f"activity_query_{suffix}").strip().casefold()

    rows = []
    for event in events:
        if event["status"] not in statuses or (kind != "all" and event["type"] != kind):
            continue
        evidence = next((evidence_by_id[ref] for ref in event["evidence_ids"] if ref in evidence_by_id), None)
        observation = evidence["observation"] if evidence else {}
        target_field = EVENT_TARGET_FIELDS.get(event["type"])
        target = observation.get(target_field, "") if target_field else ""
        label = BEHAVIORS.get(event["type"], event["type"])
        if query and not any(query in str(value).casefold() for value in (label, target, reference_text(event))):
            continue
        rows.append(({"Activité": label, "Statut rapporté": STATUS[event["status"]],
                      "Cible observée": target or "—", "Preuve": reference_text(event)}, evidence))

    st.caption(f"{len(rows)} événement(s) affiché(s) sur {len(events)}")
    if not rows:
        st.info("Aucun événement ne correspond aux filtres.")
        return

    table_column, detail_column = st.columns([3, 2], gap="medium")
    with table_column:
        st.caption("Sélectionnez une ligne pour examiner l’observation associée.")
        identity = json.dumps([result.get("input_sha256"), kind, sorted(statuses), query])
        table_id = hashlib.sha256(identity.encode()).hexdigest()[:16]
        selection = st.dataframe(
            [row for row, _ in rows], hide_index=True, height=300,
            key=f"activity_table_{suffix}_{table_id}", on_select="rerun", selection_mode="single-row",
        )
    with detail_column, st.container(border=True, key=f"activity_detail_{suffix}"):
        st.subheader("Détail de l’événement")
        index = selection.selection.rows[0] if selection.selection.rows else None
        if index is None or not 0 <= index < len(rows):
            st.caption("Le détail s’affiche lorsque vous choisissez une ligne.")
            return
        row, evidence = rows[index]
        st.text(row["Activité"])
        st.caption(row["Statut rapporté"])
        if evidence:
            st.caption("Source")
            st.text(evidence["source"])
            st.json(evidence["observation"], expanded=False)
            st.button("Ouvrir dans Preuves", icon=":material/travel_explore:",
                      key=f"open_activity_evidence_{suffix}", on_click=open_result_tab,
                      args=(suffix, "Preuves"), kwargs={"evidence_id": evidence["id"]})
        else:
            st.caption("Observation source indisponible pour cet événement.")


def display_result(result, allow_generation=True):
    suffix = str(allow_generation)
    st.markdown('<div class="lab-rule"></div>', unsafe_allow_html=True)
    st.subheader("Résultats de l’analyse")
    st.text(result["sample_id"])
    st.caption("Verdict indéterminé")
    coverage = result["coverage"]
    adapter = result.get("adapter_coverage", {})
    static_status = "disponible" if coverage["static"] else "absente"
    dynamic_status = "disponible" if coverage["dynamic"] else "absente"
    if adapter.get("name") == "virustotal-v1":
        if coverage["static"] and adapter.get("normalized_imports") == 0:
            static_status = "métadonnées du fichier uniquement"
        if coverage["dynamic"] and adapter.get("normalized_events") == 0:
            dynamic_status = "résumé reçu, aucun événement importé"
    st.caption(f"Statique : {static_status} · Dynamique : {dynamic_status} · {len(result['evidence'])} preuve(s)")
    for column, key, label in zip(st.columns(4), ["behaviors", "candidate_iocs", "sensitive_apis", "attack_hypotheses"],
                                  ["Comportements", "Indicateurs candidats", "API sensibles", "Hypothèses ATT&CK"]):
        column.metric(label, len(result[key]))
    summary, behaviors, indicators, techniques, evidence_tab, export_tab = st.tabs(
        ["Synthèse", "Comportements", "Indicateurs", "API & ATT&CK", "Preuves", "Exporter"],
        key=f"result_tabs_{suffix}", on_change="rerun",
    )
    with summary:
        external = result.get("external_enrichment", {})
        if external.get("provider") == "VirusTotal":
            show_external_context(external)
            st.divider()
        left, right = st.columns([1.2, 1], gap="large")
        with left:
            st.subheader("Activité observée")
            counts = {status: sum(e["status"] == status for e in result["behaviors"]) for status in ("success", "failed", "unknown")}
            if result["behaviors"]:
                st.caption("Sélectionnez un statut pour ouvrir les événements correspondants.")
                for column, (status, count) in zip(st.columns(3), counts.items()):
                    with column, st.container(key=f"status_{status}_{suffix}"):
                        st.button(
                            f"{STATUS[status]} · {count}", key=f"open_status_{status}_{suffix}",
                            disabled=count == 0, width="stretch", on_click=open_result_tab,
                            args=(suffix, "Comportements"), kwargs={"status": status},
                        )
            else:
                st.write("Aucun événement dynamique importé. Les imports statiques indiquent des capacités potentielles.")
            st.write("**Couverture des sources**")
            st.write("Analyse statique : " + static_status)
            st.write("Analyse dynamique : " + dynamic_status)
            if adapter.get("name") == "virustotal-v1":
                st.info("Import VirusTotal partiel : imports PE, fichiers écrits, API signalées et communications IP/HTTP. Les autres champs ne sont pas tous normalisés.")
                with st.expander("Détail des données importées"):
                    st.json(adapter)
        with right:
            st.subheader("Vérifications recommandées")
            for index, item in enumerate(result["recommendations"]):
                st.text(item["action"])
                evidence_ids = item["evidence_ids"]
                if not evidence_ids:
                    st.caption("Conseil général")
                    continue
                visible_refs = evidence_ids[:3]
                extra = len(evidence_ids) - len(visible_refs)
                st.caption("Preuves : " + ", ".join(visible_refs)
                           + (f" (+{extra} dans l’export)" if extra else ""))
                for ref_index, evidence_id in enumerate(visible_refs):
                    label = "Ouvrir la preuve" if len(evidence_ids) == 1 else f"Ouvrir la preuve {ref_index + 1}"
                    st.button(label, icon=":material/travel_explore:",
                              key=f"open_recommendation_evidence_{suffix}_{index}_{ref_index}",
                              on_click=open_result_tab, args=(suffix, "Preuves"), kwargs={"evidence_id": evidence_id})
        with st.expander("Limites de cette analyse"):
            for value in result["limitations"]:
                st.text("• " + value)
        st.divider()
        show_agent(result, allow_generation)
        show_explanations(result, allow_generation)
    with behaviors:
        show_activity(result, suffix)
    with indicators:
        st.subheader("Indicateurs candidats")
        st.caption("Valeurs à vérifier dans leur contexte. Aucune réputation malveillante n’est établie.")
        search = st.text_input("Rechercher une valeur", key="ioc_search_" + str(allow_generation))
        show_table([{"Type": e["type"], "Valeur": e["value"], "Qualification": "Candidat non qualifié",
                     "Origines": ", ".join(e["origins"]), "Preuves": reference_text(e)}
                    for e in result["candidate_iocs"] if search.casefold() in e["value"].casefold()],
                   "Aucun indicateur ne correspond à la recherche.")
    with techniques:
        st.subheader("API sensibles")
        show_table([{"API": e["name"], "Catégorie": e["category"], "Origine": "Import statique" if e["basis"] == "import_statique" else "Appel rapporté",
                     "Résultat": STATUS.get(e["status"], e["status"]), "Preuves": reference_text(e)} for e in result["sensitive_apis"]],
                   "Aucune API du catalogue identifiée dans les données fournies.")
        st.caption("Un import signale une capacité potentielle ; il ne démontre pas l’appel de la fonction.")
        st.subheader("Hypothèses ATT&CK")
        show_table([{"Technique": e["id"], "Justification": e["reason"], "Confiance": "Modérée, qualitative",
                     "Preuves": reference_text(e)} for e in result["attack_hypotheses"]],
                   "Aucune hypothèse ATT&CK justifiée par les règles actuelles. Cela ne prouve pas l’absence d’autres comportements.")
        hypotheses = result["attack_hypotheses"]
        if hypotheses:
            hypothesis = st.selectbox(
                "Technique à examiner", range(len(hypotheses)),
                format_func=lambda index: f"{hypotheses[index]['id']} · {reference_text(hypotheses[index])}",
                key=f"selected_technique_{suffix}",
            )
            evidence_ids = hypotheses[hypothesis]["evidence_ids"]
            if evidence_ids:
                st.button("Ouvrir l’observation liée", icon=":material/travel_explore:",
                          key=f"open_technique_evidence_{suffix}", on_click=open_result_tab,
                          args=(suffix, "Preuves"), kwargs={"evidence_id": evidence_ids[0]})
        tactics = result.get("attack_tactics")
        if tactics:
            st.subheader("Tactiques associées selon MITRE ATT&CK")
            st.caption(catalog_description(tactics["catalog"]))
            st.caption("La provenance indique qui a proposé la technique. Les signalements de VirusTotal restent à vérifier.")
            show_table([{
                "Tactique": f"{row['tactic_id']} · {row['tactic']}",
                "Technique": f"{row['technique_id']} · {row['technique']}",
                "Provenance": TACTIC_ORIGINS[row["origin"]],
                "Preuves": reference_text(row),
                "Champ d’origine": ", ".join(row["source_pointers"]),
            } for row in tactics["mappings"]], "Aucune tactique associée aux techniques disponibles.")
            if tactics["unmapped_external_techniques"]:
                st.caption("Identifiants externes absents du catalogue actif : " + ", ".join(tactics["unmapped_external_techniques"]))
        external = result.get("external_enrichment", {})
        if external.get("provider") == "VirusTotal":
            st.subheader("Techniques signalées par VirusTotal")
            st.caption("Ces signalements externes sont distincts des hypothèses calculées par nos règles et ne sont pas comptés dans leur compteur. Preuve : metadata:virustotal.")
            reported = external.get("reported_attack_techniques", [])
            show_table([{"Technique rapportée": entry.get("id"), "Description externe": entry.get("description"),
                         "Qualification": "Signalement externe non revérifié"} for entry in reported if isinstance(entry, dict)] if isinstance(reported, list) else [],
                       "Aucune technique rapportée dans les champs importés.")
            if reported:
                st.button("Ouvrir la source VirusTotal", icon=":material/travel_explore:",
                          key=f"open_virustotal_evidence_{suffix}", on_click=open_result_tab,
                          args=(suffix, "Preuves"), kwargs={"evidence_id": "metadata:virustotal"})
            with st.expander("Observations de registre rapportées par VirusTotal"):
                observations = external.get("registry_observations", [])
                st.json(observations if isinstance(observations, list) else [])
                st.caption("Ces valeurs restent hors du modèle registry_set : le résumé ne permet pas toujours d’identifier séparément la clé, le nom de valeur et le résultat.")
    with evidence_tab:
        st.subheader("Explorer les preuves")
        evidence_by_id = {entry["id"]: entry for entry in result["evidence"]}
        if evidence_by_id:
            scope = st.radio(
                "Filtrer les preuves", ["Toutes", "Statique", "Dynamique", "Métadonnées"],
                horizontal=True, key="evidence_scope_" + str(allow_generation),
            )
            prefix = {"Statique": "static.", "Dynamique": "dynamic."}.get(scope)
            search = st.text_input("Rechercher dans les preuves", placeholder="Identifiant, source ou valeur",
                                   key=f"evidence_search_{suffix}").strip().casefold()
            matching_ids = [entry_id for entry_id, evidence in evidence_by_id.items()
                            if (scope == "Toutes" or (prefix and evidence["location"].startswith(prefix))
                                or (scope == "Métadonnées" and entry_id.startswith("metadata:")))
                            and (not search or search in json.dumps(evidence, ensure_ascii=False).casefold())]
            st.caption(f"{len(matching_ids)} preuve(s) sur {len(evidence_by_id)}")
            selected_id = st.selectbox("Identifiant de preuve", matching_ids, key=f"evidence_select_{suffix}")
            if selected_id is None:
                st.info("Aucune preuve dans cette catégorie.")
            else:
                item = evidence_by_id[selected_id]
                st.caption("Source")
                st.text(item["source"])
                st.caption("Emplacement : " + item["location"])
                st.json(item["observation"])
        else:
            st.info("Aucune observation n’est disponible dans ce rapport.")
        with st.expander("Provenance et empreintes"):
            st.json({"sha256_rapport_normalise": result.get("input_sha256"), "version_regles": result["ruleset_version"],
                     "source_externe": result.get("external_enrichment", {})})
        st.caption("Une empreinte identifie des octets ; elle ne certifie pas la véracité du rapport.")
    with export_tab:
        st.subheader("Conserver la synthèse")
        st.write("Le JSON préserve les valeurs originales. Le Markdown regroupe les conclusions, les preuves et les limites ; les URL y sont neutralisées.")
        left, right = st.columns(2)
        basename = filename_for(result)
        left.download_button("Télécharger le JSON", data=json.dumps(result, ensure_ascii=False, indent=2), file_name=basename + ".json",
                             mime="application/json", icon=":material/download:", key="download_json_" + str(allow_generation))
        right.download_button("Télécharger le Markdown", data=export_markdown(result), file_name=basename + ".md",
                              mime="text/markdown", icon=":material/download:", key="download_md_" + str(allow_generation))
        st.caption("Les explications IA sont incluses si elles ont été générées. Les fichiers ont la même sensibilité que leurs sources.")


def main():
    st.session_state.setdefault("history", [])
    with st.sidebar:
        st.markdown(
            '<div class="lab-brand"><span class="lab-monogram" aria-hidden="true">SA</span>'
            '<div><strong>Sentinel Analyst</strong><small>Laboratoire antivirus</small></div></div>',
            unsafe_allow_html=True,
        )
        st.divider()
        page = st.radio("Espace de travail", ["Nouvelle analyse", "Historique de session", "Guide rapide"], key="page")
        st.divider()
        with st.expander("Connexion au modèle"):
            st.text_input("Modèle LM Studio", value="google/gemma-4-e4b", key="model_name")
            st.text_input("Adresse locale", value="http://127.0.0.1:1234", key="lmstudio_url")
            st.selectbox("Délai maximal des explications", [60, 120, 240, 300], index=2,
                         format_func=lambda seconds: f"{seconds // 60} minute(s)", key="model_timeout")
            if st.button("Vérifier LM Studio", key="check_connection"):
                try:
                    names = models_at(st.session_state["lmstudio_url"])
                    st.session_state["connection"] = (st.session_state["lmstudio_url"], names, None)
                except (ValueError, OSError, RecursionError) as exc:
                    st.session_state["connection"] = (st.session_state["lmstudio_url"], [], str(exc))
            connection = st.session_state.get("connection")
            if connection and connection[0] == st.session_state["lmstudio_url"]:
                if connection[2]:
                    st.warning("Serveur non disponible à cette adresse.")
                    st.text(connection[2])
                else:
                    st.success("LM Studio répond.")
                    st.caption("Modèles disponibles :")
                    st.text("\n".join(connection[1]) or "Aucun modèle de conversation listé.")
            else:
                st.caption("La connexion est testée uniquement à votre demande.")
        st.divider()
        st.caption("Rapports pédagogiques · Traitement local")
        st.caption("L’interface importe des observations ; elle ne lance aucun échantillon.")
    if page == "Guide rapide":
        st.title("Guide rapide")
        st.subheader("Votre parcours en quatre étapes")
        for title, detail in [
            ("1 · Choisir une source", "Consultez VirusTotal avec une clé API ou importez un rapport JSON pédagogique en mode local."),
            ("2 · Lancer l’analyse", "Le moteur valide le rapport puis organise les observations, les indicateurs et les règles ATT&CK."),
            ("3 · Examiner les preuves", "Les identifiants présents dans chaque tableau donnent accès aux observations sources dans l’onglet Preuves."),
            ("4 · Analyser avec Gemma et exporter", "Avec LM Studio actif, lancez l’analyse assistée, vérifiez les preuves puis téléchargez la synthèse.")]:
            with st.container(border=True):
                st.write("**" + title + "**")
                st.write(detail)
        return
    if page == "Historique de session":
        st.title("Historique de session")
        st.subheader("Les dernières analyses de ce navigateur")
        st.caption("Cinq analyses maximum, en mémoire. Un rechargement complet ou l’arrêt du serveur peut effacer cet historique ; utilisez l’export pour les conserver.")
        history = st.session_state["history"]
        if not history:
            st.info("Aucune analyse pour le moment. Commencez dans Nouvelle analyse.")
            return
        index = st.selectbox("Analyse à consulter", range(len(history)),
                             format_func=lambda i: f"{i + 1} · {history[i]['label']}", key="history_select")
        display_result(history[index]["result"], allow_generation=False)
        return
    evidence_hero(key="evidence_hero")
    source_column, reading_column = st.columns([2, 1], gap="medium")
    with source_column, st.container(border=True, key="report_panel"):
        mode = st.radio("Mode d’analyse", ["VirusTotal", "Laboratoire pédagogique"], horizontal=True, key="source_mode")
        attack_catalog = attack_catalog_for_session() if mode == "VirusTotal" else None
        source = virustotal_source if mode == "VirusTotal" else local_report_source
        source_token, source_label, loader, local_file_sha256 = source()
        ready = loader is not None
        token = (mode, source_token)
        if st.session_state.get("source_token") != token:
            st.session_state["source_token"] = token
            st.session_state.pop("result", None)
        action = "Récupérer et analyser" if mode == "VirusTotal" else "Analyser le rapport"
        if st.button(action, type="primary", disabled=not ready, key="analyse",
                     icon=":material/manage_search:"):
            try:
                with st.spinner("Analyse du rapport…"):
                    report = loader()
                    raw = serialize_report(report)
                    if len(raw) > MAX_BYTES:
                        raise ValueError("Le rapport normalisé dépasse la limite de 5 Mio.")
                    digest = hashlib.sha256(raw).hexdigest()
                    result = run_analysis(
                        report, source_label, digest,
                        local_file_sha256=local_file_sha256, attack_catalog=attack_catalog,
                    )
                    st.session_state["result"] = result
                    st.session_state["history"] = keep_history(st.session_state["history"], result, source_label)
            except VirusTotalError as exc:
                st.session_state.pop("result", None)
                if exc.code == "not_found":
                    st.info("VirusTotal ne trouve aucun rapport pour ce SHA-256. L’empreinte reste disponible ci-dessus.")
                else:
                    st.error("La consultation du rapport VirusTotal a échoué.")
                    st.text(str(exc))
            except (ValueError, OSError, RecursionError) as exc:
                st.session_state.pop("result", None)
                st.error("Le rapport n’a pas pu être analysé.")
                st.text(str(exc))
    with reading_column, st.container(border=True, key="reading_panel"):
        st.subheader("Avancement")
        current = st.session_state.get("result")
        st.progress(1.0 if current else 0.5 if ready else 0.0,
                    text="Synthèse prête" if current else "Prêt à analyser" if ready else "En attente du rapport")
        if current:
            counts = [
                {"Source": "Statique", "Preuves": sum(e["location"].startswith("static.") for e in current["evidence"])},
                {"Source": "Dynamique", "Preuves": sum(e["location"].startswith("dynamic.") for e in current["evidence"])},
            ]
            st.bar_chart(counts, x="Source", y="Preuves", horizontal=True, height=150)
            st.caption("Ouvrez l’onglet Preuves pour retrouver chaque observation.")
        else:
            st.caption("Les observations statiques et dynamiques apparaîtront ici après l’analyse.")
    if "result" in st.session_state:
        display_result(st.session_state["result"])


if __name__ == "__main__":
    main()
