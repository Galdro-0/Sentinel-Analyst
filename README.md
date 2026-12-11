# Sentinel Analyst

Agent IA pour l’analyse assistée de malware. Pour un premier essai sans compte VirusTotal ni modèle local, utilisez `python -X utf8 agent_analyse.py exemples/rapport_benin.json` depuis la racine du projet.

Le [plan de réalisation et la recherche documentaire](recherches/PLAN_PROJET.md) détaillent le périmètre, les outils proposés, le laboratoire, le schéma et un planning estimatif sur huit semaines. Les fonctions proposées ne sont pas toutes implémentées.

Ce prototype Python 3.11+ exploite des **rapports d'analyse déjà disponibles**, pour un échantillon déclaré bénin. Il produit les comportements rapportés, les IOC candidats, les API sensibles, les hypothèses ATT&CK et les recommandations, avec leurs preuves. Le moteur ne lance aucun échantillon et ne contacte pas les destinations citées dans les observations. Les options LM Studio et VirusTotal contactent uniquement leurs services respectifs, à la demande.

## Lancement

### Interface graphique locale

Double-cliquer sur `lancer_interface.bat`, puis ouvrir [l’interface locale](http://127.0.0.1:8502).

Pour une installation sur un autre poste, depuis le dossier du projet :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-interface.lock.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

L'environnement `.venv` contient les dépendances de l'interface, séparément du moteur. Streamlit 1.67.0 est la version vérifiée ; `requirements-interface.lock.txt` conserve les versions des dépendances installées. Le serveur est lié à `127.0.0.1`, la télémétrie Streamlit est désactivée dans `.streamlit/config.toml`. Aucun déploiement public n'est configuré.

L'interface propose :

- la consultation de rapports existants VirusTotal par SHA-256, avec clé API saisie dans l’interface ou fournie par l’environnement du serveur ;
- les comportements et statuts, indicateurs filtrables, API, hypothèses ATT&CK et recommandations ;
- l'accès aux observations originales par identifiant de preuve et aux limites de couverture ;
- la vérification de LM Studio et la génération d'explications à la demande ;
- les exports JSON et Markdown lisible, ainsi qu'un historique des cinq dernières analyses de la session.

L’interface traite les rapports en mémoire. Exporter les résultats avant d’arrêter le serveur ou de fermer la session.

Dans « Connexion au modèle », le délai maximal de génération est réglable de 1 à 5 minutes, avec 4 minutes par défaut pour l'interface. La CLI conserve son délai par défaut de 120 secondes. Un dépassement du délai ne supprime pas les résultats déterministes.

L'interface ne lance pas le collecteur Sandbox, d'échantillon ou de commande générée par le modèle. Elle reçoit uniquement des rapports. Les textes issus des sources et du LLM sont affichés comme données ; ils ne sont pas injectés dans le balisage HTML de l'interface.

### Ligne de commande

Pour créer un nouveau rapport de la démonstration bénigne, ouvrir d'abord Windows Sandbox et attendre son bureau, puis exécuter **sur le Windows principal**, depuis le dossier du projet :

```powershell
.\.venv\Scripts\python.exe -X utf8 laboratoire/collecter_demo.py
```

Le lanceur produit les traces, le manifeste, le rapport normalisé et les synthèses dans un nouveau dossier de `laboratoire/Rapports`, dont il affiche le chemin. Il ne lance que le scénario fixe de création, lecture et modification d'un fichier texte. Utilisez la CLI pour analyser le rapport normalisé. Voir [le guide du laboratoire](laboratoire/README.md).

```powershell
python -X utf8 agent_analyse.py exemples/rapport_benin.json
python -X utf8 agent_analyse.py exemples/rapport_benin.json --format json
python -X utf8 -m unittest discover -s tests -v
```

Pour inclure les tests fonctionnels de l'interface, utiliser son environnement :

```powershell
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

La bibliothèque standard suffit. La sortie est émise sur stdout ; les erreurs gérées sur stderr avec le code 2. Le code 0 indique un traitement réussi. Pour conserver un résultat sous PowerShell :

```powershell
New-Item -ItemType Directory -Force sorties | Out-Null
python -X utf8 agent_analyse.py exemples/rapport_benin.json --format json | Set-Content -Encoding utf8 sorties/synthese.json
```

## Contrat JSON v1

Voir [l'exemple complet](exemples/rapport_benin.json).

- `schema_version` : entier `1`.
- `sample` : objet avec `id` non vide et `declared_benign: true`. C'est une déclaration de périmètre, pas une vérification de bénignité.
- `sample.sha256` : facultatif, 64 caractères hexadécimaux. L'empreinte fournie est conservée comme indicateur candidat, sans être recalculée sur un fichier local.
- `static` et/ou `dynamic` : au moins une section avec `source` non vide.
- `static.imports` et `static.strings` : listes d'objets `{ "id": "s1", "value": "texte" }`.
- `dynamic.events` : liste d'événements avec `id`, `type`, `status`.
- Chaque identifiant de preuve doit être unique. Les listes absentes sont vides.

| Type | Champs supplémentaires requis |
| --- | --- |
| `api_call` | `api` |
| `process_enumeration` | Aucun |
| `registry_set` | `key`, `value_name`, `data` |
| `network_connection` | `destination` |
| `file_write` | `path` |

Les statuts sont `success`, `failed`, `unknown`. Ne pas convertir une simple présence d'API en comportement réussi. Limites : 5 Mio par fichier, 10 000 éléments par liste, 8 192 caractères par champ textuel contrôlé. Les identifiants de preuve sont uniques et le préfixe `metadata:` est réservé. Les champs supplémentaires sont ignorés par les règles mais peuvent être conservés dans les preuves ; ils ne sont pas validés récursivement. Expurger les données sensibles avant import. Les clés JSON dupliquées sont rejetées.

Les formats bruts d'outils nécessitent un adaptateur vers ce contrat. Un premier adaptateur `procmon_adapter.py` est disponible pour les écritures de fichiers du scénario bénin fixe collecté dans Windows Sandbox. Il ne constitue pas un import universel de Procmon : seuls le PID et le chemin exacts du manifeste sont traités, les autres opérations sont explicitement exclues de sa couverture. Voir [le laboratoire et les résultats réels](laboratoire/README.md). Les exécutables, PCAP et autres exports de sandbox ne sont pas directement pris en charge par le moteur.

## Interprétation

Un import signale une capacité potentielle. Un événement dynamique restitue ce qu'affirme sa source, avec son résultat déclaré. Les indicateurs extraits restent candidats : aucune réputation ni preuve de compromission n'est établie. L'agent peut reconnaître URL HTTP(S), hôtes, domaines entiers, IPv4, IPv6 entières, chemins et clés de registre. La déduplication conserve les origines, y compris les tentatives échouées.

Les hypothèses ATT&CK sont limitées à deux règles : T1057 sur inventaire explicite des processus réussi ; T1547.001 sur écriture réussie dans les clés Run/RunOnce reconnues. La confiance `moderee` est qualitative et fixe. Le lancement au démarrage et l'intention malveillante ne sont pas démontrés.

Le JSON est destiné à l'exploitation structurée. Le Markdown présente la même synthèse dans un bloc de données littéral, avec une délimitation adaptée aux caractères contenus dans l'entrée. Le champ `input_sha256` est l'empreinte des **octets du rapport**, pas du binaire, et ne certifie pas l'authenticité de la source.

Le verdict reste `non_determine`. Le moteur est déterministe ; une reformulation LLM locale est disponible en option. Voir [la conception](CONCEPTION.md) pour les frontières de confiance et limites.

## Connexion à LM Studio

Charger `google/gemma-4-e4b` dans LM Studio et activer son serveur local sur `http://127.0.0.1:1234`, puis lancer :

```powershell
python -X utf8 agent_analyse.py exemples/rapport_benin.json --llm --format json
```

Le connecteur `lmstudio_connector.py` utilise l'API locale `/v1/chat/completions`, sans paquet Python tiers. Les options `--model` et `--lmstudio-url` permettent de changer de modèle et de port. Seules les adresses HTTP de boucle locale sont autorisées ; les redirections sont refusées et le proxy système n'est pas utilisé.

Le résultat ajoute `llm.status` : `generated_review_required` pour une réponse structurée exploitable, `fallback` si le modèle est indisponible ou sa réponse rejetée. Les faits déterministes ne sont jamais remplacés. Chaque explication référence un constat existant et conserve sa donnée originale. Les références et le format sont vérifiés ; **le sens du texte n'est pas automatiquement certifié**. Une hallucination peut encore apparaître dans une explication libre : relecture humaine obligatoire avant utilisation.

Le modèle reçoit les constats structurés, la couverture et les limites ; le registre brut des preuves n'est pas envoyé. Les valeurs des constats peuvent néanmoins contenir du texte non fiable. Aucun outil ni commande d'exécution n'est fourni au modèle. Une synthèse supérieure à 14 000 caractères n'est pas envoyée ; le délai réseau est borné à 120 secondes et la réponse à 256 Kio. La borne de caractères ne garantit pas un nombre exact de tokens : un dépassement de contexte provoque le repli.

Sans `--llm`, la CLI d'analyse des rapports locaux n'effectue aucun appel réseau. Avec `--llm`, son connecteur contacte le serveur local configuré. Dans l'interface, le choix VirusTotal entraîne séparément les consultations décrites ci-dessous ; la configuration des modèles et services de LM Studio relève de l'utilisateur.

## Analyser un rapport du laboratoire

Utilisez la commande suivante depuis la racine du projet avec le fichier JSON v1 produit par le collecteur.

```powershell
python -X utf8 agent_analyse.py "laboratoire/Rapports/<collecte>/rapport_normalise.json"
```

## Source VirusTotal — SHA-256

Dans **Nouvelle analyse**, l’interface consulte les rapports VirusTotal. Coller la clé dans le champ masqué et choisir un fichier du laboratoire (32 Mio maximum). Le serveur local calcule son SHA-256 en mémoire. La rubrique **Rechercher avec une empreinte connue** permet de consulter un rapport existant sans importer le fichier ni attester sa bénignité. Choisir un échantillon bénin du laboratoire, puis cliquer sur **Récupérer et analyser**. L’interface demande automatiquement le résumé de sandbox après réception du rapport du fichier. Ce bouton transmet l'empreinte à VirusTotal pour rechercher un rapport existant.

Le connecteur `virustotal_connector.py` ne réalise que deux types de GET vers `https://www.virustotal.com/api/v3` :

- `/files/{sha256}` pour le rapport existant du fichier ;
- `/files/{sha256}/behaviour_summary` pour le résumé dynamique.

Le connecteur communique uniquement l'empreinte du fichier au service externe. Le binaire reste sur le serveur local et sert uniquement au calcul du SHA-256. La clé reste dans l'en-tête d'authentification HTTPS. Le connecteur refuse les redirections et ignore le proxy système.

### Configurer la clé

Dans **Nouvelle analyse**, coller la clé dans le champ masqué **Clé API VirusTotal**. La clé est utilisée en mémoire dans la session locale. Pour lancer Streamlit avec une clé fournie par PowerShell, arrêter l'ancien serveur avec Ctrl+C dans sa console, puis utiliser une nouvelle fenêtre dans le dossier du projet :

```powershell
$vtSecret = Read-Host "Clé API VirusTotal" -AsSecureString
$env:VT_API_KEY = [System.Net.NetworkCredential]::new("", $vtSecret).Password
Remove-Variable vtSecret
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Cette configuration dure pour la session PowerShell. Le formulaire utilise en priorité la variable d'environnement du serveur. Sans clé, le bouton est désactivé.

### Données importées et limites

Les imports PE (`pe_info.import_list`) deviennent des capacités statiques potentielles. Les listes `files_written`, `calls_highlighted`, `ip_traffic` et `http_conversations` deviennent des événements de **statut inconnu**, car le résumé ne donne pas toujours un résultat d'opération exploitable. Même un code HTTP ne devient pas une preuve générale de réussite de toutes les opérations.

Les statistiques antivirus et les techniques ATT&CK signalées par VirusTotal sont affichées comme informations externes, séparément des hypothèses du moteur. Le registre rapporté est conservé dans les métadonnées : le résumé ne permet pas toujours d'identifier un nom de valeur et un résultat précis. Le compteur ATT&CK principal reste celui des règles locales. Un nombre nul de détections n'est pas une preuve de bénignité.

La source, la date de consultation UTC, la date d'analyse si fournie, les emplacements de champs et les empreintes des réponses sont conservés. Les réponses complètes ne sont pas enregistrées sur disque. L'import est borné à 500 imports, 500 événements, 100 techniques externes, 100 observations de registre et 1024 caractères par valeur ; les éléments omis sont signalés. Les réponses réseau sont limitées à 8 Mio et 20 secondes par requête.

Un rapport de fichier absent (404), une clé refusée (401), un accès limité (403), un quota atteint (429) et une erreur réseau sont expliqués sans restituer le corps d'erreur ni la clé. Si seul le résumé dynamique échoue, les données du fichier restent analysables. La disponibilité des données dépend du fichier et des droits du compte.

Une limite locale en mémoire protège contre plus de quatre tentatives par minute dans le processus de l'application. Elle ne remplace pas les quotas du compte, partagés avec ses autres usages ; il n'y a ni polling ni réessai automatique. Respecter les [conditions et quotas officiels](https://docs.virustotal.com/reference/public-vs-premium-api), notamment les restrictions de l'API publique.

Sources de l'adaptateur : [rapport de fichier](https://docs.virustotal.com/reference/file-info), [imports PE](https://docs.virustotal.com/reference/file-object-pe-info), [résumé comportemental](https://docs.virustotal.com/reference/file-all-behaviours-summary), [champs comportementaux](https://docs.virustotal.com/reference/file-behaviour-summary).

Les tests automatisés utilisent des réponses synthétiques et n'appellent pas l'API réelle. Une clé valide et un SHA-256 de votre corpus autorisé sont nécessaires pour vérifier l'accès réel de votre compte.
