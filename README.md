# Sentinel Analyst

Agent IA pour l’analyse assistée de malware. L’application consulte le rapport d’un fichier dans VirusTotal et récupère automatiquement son résumé dynamique lorsqu’il est disponible. Le moteur produit une synthèse reliée aux preuves et Gemma peut expliquer les constats via LM Studio.

![Interface de Sentinel Analyst avec les résultats et l’explorateur de preuves](docs/images/sentinel-analyst.png)

*Capture de l’explorateur de preuves après la consultation d’un rapport VirusTotal existant.*

## Comment fonctionne le projet

```mermaid
flowchart TD
    A["Fichier bénin choisi dans Streamlit"] --> B["Calcul local du SHA-256"]
    B -->|"Recherche par empreinte"| C["VirusTotal · rapport du fichier et résumé dynamique si disponible"]
    C --> D["Normalisation des observations au format JSON v1"]
    D --> E["Moteur Python · validation, règles et références aux preuves"]
    E --> F["Synthèse · comportements, IOC candidats, API sensibles, hypothèses ATT&CK et recommandations"]
    F --> H["Consultation des preuves et export JSON ou Markdown"]
    F -.->|Constats structurés| G["Gemma via LM Studio · explications facultatives"]
    G -.->|Explications à relire| H
```

Le fichier reste sur le serveur local pour le calcul du SHA-256. VirusTotal reçoit l’empreinte et retourne le rapport du fichier si elle est connue. L’application demande ensuite le résumé dynamique. Si ce résumé est indisponible, la synthèse s’appuie sur le rapport du fichier. Gemma peut expliquer les constats de cette synthèse, que l’utilisateur relit avant de les utiliser.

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
2. Choisissez un fichier bénin, dans la limite de 32 Mio, puis cliquez sur **Récupérer et analyser**. Vous pouvez aussi rechercher une empreinte connue. VirusTotal doit déjà disposer d’un rapport pour ce SHA-256.
3. Consultez les résultats. Dans **Synthèse**, cliquez sur **Ouvrir la preuve** lorsqu’une recommandation cite une observation. Utilisez **Exporter** pour sauvegarder la synthèse.
4. Pour les explications facultatives, chargez `google/gemma-4-e4b` dans LM Studio et démarrez son serveur local sur `http://127.0.0.1:1234`. Dans **Connexion au modèle**, vérifiez la connexion, puis cliquez sur **Générer les explications** dans la synthèse.

## Tester hors ligne

Les tests utilisent un rapport synthétique et des réponses simulées pour vérifier le moteur, le résumé dynamique et la connexion au modèle sans clé API.

```powershell
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

## Périmètre

- Une analyse statique peut signaler une API importée. L’analyse dynamique décrit les opérations rapportées avec leur statut. Une opération sans résultat renseigné reçoit le statut `unknown`.
- La présence d’un indicateur candidat appelle une vérification dans son contexte. Le moteur conserve un verdict indéterminé et limite la correspondance ATT&CK aux règles documentées.
- Gemma explique les constats existants. Les références sont contrôlées et le texte généré reste à relire.
- L’interface consulte des rapports existants et ne lance aucun échantillon.

Consultez la [conception technique](CONCEPTION.md) pour le format JSON, les règles et les limites.
