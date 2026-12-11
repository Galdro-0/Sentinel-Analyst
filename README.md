# Sentinel Analyst

Agent IA pour l’analyse assistée de malware dans un laboratoire pédagogique. L’application récupère les résultats d’analyse statique et dynamique disponibles sur VirusTotal, puis produit une synthèse reliée aux preuves. Gemma peut expliquer les constats via LM Studio.

![Interface de Sentinel Analyst avec les résultats et l’explorateur de preuves](docs/images/sentinel-analyst.png)

*Capture de l’application avec le rapport VirusTotal de Process Monitor, un outil Windows légitime utilisé pour la démonstration.*

## Comment fonctionne le projet

```mermaid
flowchart TD
    A["Fichier bénin choisi dans Streamlit"] --> B["Calcul local du SHA-256"]
    B -->|"Recherche par empreinte"| C["VirusTotal · rapport du fichier et résumé dynamique si disponible"]
    C --> D["Normalisation des observations au format JSON v1"]
    D --> E["Moteur Python · validation, règles et références aux preuves"]
    L["Rapport JSON v1 · analyse en ligne de commande"] --> E
    E --> F["Synthèse · comportements, IOC candidats, API sensibles, hypothèses ATT&CK et recommandations"]
    F --> H["Consultation des preuves et export JSON ou Markdown"]
    F -.->|Constats structurés| G["Gemma via LM Studio · explications facultatives"]
    G -.->|Explications à relire| H
```

L’application transmet le SHA-256 à VirusTotal pour rechercher des rapports existants. Le fichier sert au calcul de l’empreinte sur le serveur local. Le moteur attribue des hypothèses ATT&CK selon ses règles et cite les observations correspondantes. Les explications de Gemma sont ajoutées à la synthèse pour relecture.

## Démarrer sur Windows

L’interface de base requiert Git et Python 3.11 ou plus récent.

```powershell
git clone https://github.com/Galdro-0/Sentinel-Analyst.git
cd Sentinel-Analyst
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-interface.lock.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

1. Ouvrez [l’application locale](http://127.0.0.1:8502). Saisissez votre clé VirusTotal dans le champ masqué, ou fournissez-la via `VT_API_KEY` dans l’environnement du serveur.
2. Choisissez un fichier bénin du laboratoire, dans la limite de 32 Mio, puis cliquez sur **Récupérer et analyser**. Vous pouvez aussi rechercher une empreinte connue. VirusTotal doit déjà disposer d’un rapport pour ce SHA-256.
3. Consultez les résultats. Dans **Synthèse**, cliquez sur **Ouvrir la preuve** lorsqu’une recommandation cite une observation. Utilisez **Exporter** pour sauvegarder la synthèse.
4. Pour les explications facultatives, chargez Gemma dans LM Studio et démarrez son serveur local sur `http://127.0.0.1:1234`. Dans **Connexion au modèle**, vérifiez la connexion, puis cliquez sur **Générer les explications** dans la synthèse.

## Tester hors ligne

Le rapport synthétique inclus permet de vérifier le moteur sans clé API et sans modèle. Les tests utilisent des réponses simulées pour les services externes.

```powershell
.\.venv\Scripts\python.exe -X utf8 agent_analyse.py exemples/rapport_benin.json --format json
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

## Périmètre

- Une analyse statique peut signaler une API importée. L’analyse dynamique décrit les opérations rapportées avec leur statut. Une opération sans résultat renseigné reçoit le statut `unknown`.
- La présence d’un indicateur candidat appelle une vérification dans son contexte. Le moteur conserve un verdict indéterminé et limite la correspondance ATT&CK aux règles documentées.
- Gemma explique les constats existants. Les références sont contrôlées et le texte généré reste à relire.
- La collecte de démonstration dans Windows Sandbox s’effectue séparément et utilise un scénario bénin fixe. L’interface Streamlit consulte des rapports existants et ne lance aucun échantillon.

Consultez la [conception technique](CONCEPTION.md) pour le format JSON, les règles et les limites, et le [guide du laboratoire](laboratoire/README.md) pour reproduire la collecte bénigne.
