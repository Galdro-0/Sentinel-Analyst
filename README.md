# Sentinel Analyst

**Agent intelligent pour l’analyse comportementale de fichiers et l’assistance à la cyberdéfense.** Sentinel Analyst exploite des rapports statiques et dynamiques pour produire une synthèse reliée aux preuves. Gemma, via LM Studio, peut examiner les observations et proposer des vérifications défensives.

![Interface de Sentinel Analyst avec les résultats et l’explorateur de preuves](docs/images/sentinel-analyst.png)

*Capture de l’explorateur de preuves après la consultation d’un rapport VirusTotal existant.*

## Comment fonctionne le projet

```mermaid
flowchart TD
    A["Fichier bénin choisi dans Streamlit"] --> B["Calcul local du SHA-256"]
    B -->|"Recherche par empreinte"| C["VirusTotal · rapport du fichier et résumé dynamique si disponible"]
    C --> D["Normalisation des observations au format JSON v1"]
    L["Laboratoire pédagogique · import JSON v1 ou exemple fourni"] --> E
    D --> E["Moteur Python · validation, règles et références aux preuves"]
    E --> M["Association des techniques aux tactiques ATT&CK"]
    R["Catalogue Enterprise ATT&CK intégré"] --> M
    T["MITRE TAXII 2.1 · actualisation à la demande en mode VirusTotal"] -.-> M
    M --> F["Synthèse · comportements, IOC candidats, API sensibles, hypothèses ATT&CK et recommandations"]
    F --> H["Consultation des preuves et export JSON ou Markdown"]
    F -.->|Observations sélectionnées| G["Gemma local · corrélations, lacunes, ATT&CK, priorités"]
    G --> V["Python · contrôle des références et de la provenance"]
    V --> H
```

- **VirusTotal.** Sentinel Analyst calcule le SHA-256 sur le poste et consulte le rapport existant par empreinte. Il demande ensuite le résumé dynamique, lorsque disponible. Ce parcours utilise l’API externe VirusTotal et requiert Internet.
- **MITRE ATT&CK.** En mode VirusTotal, ouvrez **Catalogue MITRE ATT&CK**, puis cliquez sur **Actualiser via MITRE TAXII**. L’API publique de MITRE fournit la version courante du référentiel Enterprise. La requête contient uniquement les paramètres de la collection. La version chargée s’applique aux prochaines analyses de la session. Si la mise à jour échoue, le catalogue déjà disponible reste actif. [Données et outils MITRE ATT&CK](https://attack.mitre.org/resources/attack-data-and-tools/)
- **Laboratoire pédagogique.** Le rapport JSON v1 provient d’un exercice sur un échantillon bénin. Analysez-le en local ou chargez l’exemple synthétique fourni. Dans ce mode, Sentinel Analyst n’appelle pas VirusTotal. Avec le modèle déjà téléchargé et le serveur LM Studio local démarré, cette analyse fonctionne hors ligne.

## Démarrer sur Windows

L’interface requiert Python 3.11 ou plus récent. Ouvrez PowerShell à la racine du dépôt ou de l’archive décompressée.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-interface.lock.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

1. Ouvrez l’interface et choisissez votre source d’analyse. [Ouvrir Sentinel Analyst](http://127.0.0.1:8502)
2. Pour **VirusTotal**, saisissez votre clé dans le champ masqué ou renseignez `VT_API_KEY` dans l’environnement du serveur. Choisissez un fichier bénin de 32 Mio maximum ou saisissez une empreinte, puis cliquez sur **Récupérer et analyser**.
3. Pour **Laboratoire pédagogique**, importez un rapport JSON v1 de 5 Mio maximum ou cochez **Utiliser l’exemple synthétique fourni**. Cliquez sur **Analyser le rapport**.
4. Pour utiliser l’agent, chargez `google/gemma-4-e4b` dans LM Studio, puis démarrez son serveur sur `http://127.0.0.1:1234`. Dans **Connexion au modèle**, vérifiez la connexion, puis cliquez sur **Lancer l’analyse assistée** dans **Synthèse**. Ouvrez les preuves pour relire les propositions, puis sauvegardez la synthèse dans **Exporter**.

## Tester hors ligne

Le [rapport synthétique du laboratoire](exemples/declaration_laboratoire.json) illustre les quatre règles locales. Les tests utilisent des réponses simulées pour vérifier les connecteurs VirusTotal et MITRE TAXII ainsi que la connexion au modèle. Ils s’exécutent hors ligne et sans clé API.

```powershell
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

## Périmètre

- Une analyse statique peut signaler une API importée. L’analyse dynamique décrit les opérations rapportées avec leur statut. Une opération sans résultat renseigné reçoit le statut `unknown`.
- La présence d’un indicateur candidat appelle une vérification dans son contexte. Le moteur conserve un verdict indéterminé. Les hypothèses ATT&CK locales viennent des règles documentées.
- L’onglet **API & ATT&CK** associe les techniques proposées par le moteur ou signalées par VirusTotal aux tactiques du catalogue actif. La version et l’origine du catalogue sont inscrites dans la synthèse. Le mode laboratoire et la ligne de commande utilisent le catalogue Enterprise ATT&CK 20.1 fourni avec le projet.
- Gemma propose des corrélations, signale les preuves insuffisantes, évalue les techniques candidates et priorise des vérifications défensives. Python valide les références et rattache chaque technique ou action à son origine. La signification des corrélations et du texte généré reste à relire.
- Les recommandations couvrent, selon les observations disponibles, la signature du fichier, la comparaison avec les traces réseau attendues et la qualification des IOC avant blocage.
- L’interface consulte des rapports existants et ne lance aucun échantillon.

Consultez la [conception technique](CONCEPTION.md) pour le format JSON, les règles et les limites.
