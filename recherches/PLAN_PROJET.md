# Agent IA pour l'analyse assistée de malware — approche et planning

Document de conception du 12 novembre 2026. Le planning est une estimation sur huit semaines, à adapter à l'effectif et à la date de soutenance. Ce document décrit des évolutions ; il n'annonce pas qu'elles sont déjà développées.

## 1. Interprétation du sujet

Le sujet demande d'exploiter des résultats statiques et/ou dynamiques d'échantillons bénins, dans un laboratoire pédagogique isolé. Le produit principal est une synthèse explicable : comportements, indicateurs candidats, API sensibles, hypothèses ATT&CK et recommandations. Il ne demande pas un antivirus, une attribution de famille ni un orchestrateur offensif.

Le bon objectif de réalisation est donc : construire une application locale qui importe les rapports de plusieurs outils, les normalise, relie les conclusions aux observations, puis utilise un LLM local pour rédiger des explications contrôlables.

La collecte peut faire partie du projet complet, mais reste un sous-système distinct. La personne responsable du laboratoire décide des exécutions bénignes. Le LLM ne reçoit pas de capacité de lancement, de commande système ou de modification de la VM.

## 2. État actuel et écart à combler

Déjà présents : moteur Python JSON v1, validation, extraction d'indicateurs, catalogue d'API, deux règles ATT&CK, sorties JSON/Markdown, connecteur LM Studio et tests. Le premier essai emploie une trace synthétique ; il ne prouve pas qu'un laboratoire de collecte a été réalisé.

À construire : laboratoire documenté, vrais exports de programmes bénins autorisés, adaptateurs de formats, schéma enrichi et versionné, import de résultats capa, interface locale, historique, évaluation sur corpus annoté. VirusTotal reste une extension facultative.

## 3. Architecture recommandée

```mermaid
flowchart TD
  subgraph L[Laboratoire pédagogique isolé]
    B[Programmes bénins autorisés]
    S[Collecte statique : pefile, FLOSS, capa]
    D[Collecte dynamique contrôlée : Procmon, Sysmon]
    R[Exports et métadonnées de collecte]
    B --> S
    B --> D
    S --> R
    D --> R
  end
  R --> A[Adaptateurs par format et version]
  A --> N[Schéma commun et registre des preuves]
  N --> E[Moteur : indicateurs, API, règles et limites]
  E --> K[Sous-ensemble ATT&CK local et versionné]
  K --> G[Gemma via LM Studio : explications]
  G --> V[Validation de structure et de références]
  V --> U[Interface locale : conclusions, preuves, export]
  E --> U
  U --> H[Relecture et validation humaines]
  VT[VirusTotal optionnel par empreinte] -.-> E
```

La flèche moteur-interface permet de produire un résultat même sans LLM. L'export depuis le laboratoire est un transfert contrôlé de rapports ; il ne justifie pas une exposition permanente du réseau du laboratoire.

## 4. Choix des outils

### Socle retenu

| Besoin | Choix | Justification et limite |
| --- | --- | --- |
| Langage | Python, environnement virtuel | Réutilisation du prototype ; dépendances figées par version. |
| VM Windows | VMware si déjà disponible, ou autre hyperviseur maîtrisé | Un seul hyperviseur suffit. Pas besoin de VMware et VirtualBox ensemble. Vérifier ses conditions et sa compatibilité sur le poste. |
| Métadonnées et imports PE | pefile | Adapté au périmètre des exécutables Windows ; pas un décompilateur ni un détecteur universel. |
| Chaînes | FLOSS | Extraction statique et récupération de certaines chaînes construites/obfusquées. Le terme statique ne signifie pas que chaque chaîne est présente en clair dans le fichier. |
| Capacités | capa et ses règles | Réutiliser ses constats plutôt que reconstruire toute une logique d'analyse binaire. Une capacité reste une interprétation, pas un verdict. |
| Fichiers et registre | Process Monitor | Une source de traces à convertir. Conserver l'opération et le résultat ; ne pas supposer que toute ligne est une réussite. |
| Processus et réseau | Sysmon, configuration documentée | Complément de télémétrie. Tous les événements ne sont pas activés par défaut ; ce n'est pas un traceur universel d'appels API. |
| Synthèse IA | LM Studio et modèle local déjà chargé | Réutiliser Gemma pour la première version. Comparer ensuite avec Qwen sur les mêmes rapports, sans supposer le meilleur a priori. |
| Interface | Streamlit local, à confirmer par un petit essai | Mon choix de simplicité pour un démonstrateur Python ; pas une nécessité du sujet. |
| Historique | SQLite et fichiers JSON | Stocker les métadonnées et résultats, avec les originaux préservés sur disque. Éviter un serveur de base de données à ce stade. |
| Référentiel | Sous-ensemble MITRE ATT&CK local | Versionner les fiches techniques et leurs références. Pas de correspondance inventée par le LLM. |

Les propositions pefile, Sysmon, Procmon, Streamlit et le stockage sont des choix d'architecture. Leur intégration doit être vérifiée sur votre version d'outil avec un export réel avant de figer le contrat.

### Outils facultatifs

- CAPE : sandbox complète à étudier si le laboratoire existe déjà ou si l'équipe dispose d'un budget de temps dédié. Pour ce sujet, un import de rapports CAPE est une première extension plus raisonnable qu'un déploiement complet.
- Wireshark : si une preuve réseau supplémentaire est nécessaire ; ne pas multiplier les sources sans question d'analyse précise.
- Ghidra : revue manuelle approfondie d'un résultat ambigu, pas dépendance obligatoire de l'application.
- VirusTotal : réputation externe d'une empreinte connue, jamais nécessaire au fonctionnement local.
- Recherche documentaire RAG : éventuelle extension si le corpus documentaire devient trop grand. Pour une dizaine de techniques ATT&CK, une recherche directe par identifiant suffit ; une base vectorielle n'est pas justifiée d'emblée.

## 5. VM, sandbox et application

VMware est l'hyperviseur ; la VM est l'ordinateur virtuel ; la sandbox est un dispositif de préparation, d'observation, de collecte et de remise à l'état initial. Une VM n'est pas automatiquement une sandbox.

Sur le poste de 32 Go identifié dans la session, commencer par une seule VM et ajuster après mesure, en laissant des ressources pour LM Studio et l'application. À titre de point de départ à tester, environ 8 Go de RAM et 2 à 4 vCPU pour la VM ; ce n'est pas une garantie de performance.

Le dossier de référence du laboratoire doit décrire : OS et versions, outils et configuration de collecte, état initial/snapshot, réseau prévu, données d'essai, durée d'observation et procédure d'export. Une VM ne constitue pas une isolation absolue. L'architecture actuelle ne nécessite pas que le LLM commande la VM.

## 6. Trois scénarios, sans attribution de familles

1. **Inventaire légitime** : un utilitaire bénin rassemble des informations sur les processus et le système. Objectif : distinguer import d'API et comportement réellement rapporté, et justifier les rapprochements pertinents.
2. **Fichiers et configuration** : une application pédagogique écrit un fichier de test et une configuration autorisée dans l'environnement de démonstration. Objectif : préserver les chemins, opérations, résultats et contexte. Un cas Run/RunOnce, s'il est prévu et autorisé, doit être déclaré et réversible ; aucune persistance n'est créée par l'agent IA.
3. **Communication locale** : une application bénigne contacte un service de test local, avec une variante réussie et une variante échouée. Objectif : distinguer URL dans une chaîne, résolution de nom, tentative et connexion rapportée comme réussie.

Ajouter à chaque scénario des rapports incomplets et des contrôles négatifs. Ne pas injecter une détection de rançongiciel à partir d'une simple écriture de fichier. Ces scénarios testent la qualité de l'analyse assistée, pas la détection de malware réel.

## 7. Données et traçabilité

Préparer une version 2 du schéma plutôt que modifier silencieusement le contrat actuel. Champs conseillés :

- `analysis_id` : identifiant de session ;
- `sample_sha256` : empreinte du fichier étudié, distincte de celle du rapport ;
- `source_tool`, `source_version`, `source_report_sha256` ;
- `analysis_mode` : statique, dynamique ou simulation ;
- `event_id`, `process_id`, identifiant stable du processus si disponible ;
- `timestamp`, fuseau et valeur originale si conversion ;
- `operation`, `target`, `status`, `result_raw` ;
- `evidence_id`, emplacement dans la source, contenu brut utile ;
- `rule_id`, version des règles, conclusion et limites.

Un PID peut être réutilisé ; ne pas relier deux événements uniquement parce qu'ils ont le même PID. Un nom d'API dans un import ou une chaîne doit rester séparé d'un appel dynamique et de son résultat.

Les adaptateurs doivent être spécifiques au format et à sa version. Un export CSV Procmon ne doit pas être interprété comme un rapport CAPE. Les valeurs manquantes restent inconnues. Les événements Sysmon ne fournissent pas toutes les informations nécessaires à un événement API détaillé ; l'application doit afficher ce manque de couverture.

## 8. Répartition entre règles et IA

Le moteur calcule les empreintes, valide les formats, extrait les indicateurs, conserve les statuts et applique des règles explicites. capa apporte des capacités et des références à conserver avec leur origine.

Le LLM explique les constats en français et aide à organiser les recommandations. Il ne décide pas quelles observations ont eu lieu, ne modifie pas les preuves et n'invente pas une nouvelle technique ATT&CK.

Le résultat généré doit référencer des constats existants. Contrôler les types, identifiants, champs autorisés et longueurs. Une vérification structurelle n'est pas une vérification du sens ; prévoir une revue humaine et une mesure du taux d'affirmations non soutenues. En cas d'erreur ou d'indisponibilité, conserver le résultat déterministe.

Commencer sans entraînement de modèle. Comparer le moteur seul au moteur avec Gemma. Ajouter Qwen comme variante uniquement après avoir obtenu des cas et critères stables. La même température et le même prompt ne garantissent pas une reproductibilité parfaite de toute la pile ; consigner la version du modèle, sa quantification, les paramètres et le temps de réponse.

## 9. Interface fonctionnelle

1. Créer une session : identifiant, contexte, rapports autorisés et métadonnées.
2. Importer : reconnaître le format ; signaler les fichiers incompatibles ou incomplets.
3. Analyser : afficher la progression des adaptateurs, règles et LLM, avec les erreurs utiles.
4. Consulter : six rubriques (synthèse, comportements, IOC candidats, API, ATT&CK, recommandations), avec preuves et limites.
5. Exporter : JSON et Markdown, puis PDF si le temps le permet.

Pas de bouton « lancer un malware ». La collecte est un travail contrôlé dans le laboratoire. L'interface peut importer ses résultats et consulter l'état des traitements sans demander au LLM de lancer un programme.

## 10. Planning proposé sur huit semaines

| Semaine | Travail | Livrable et condition de passage |
| --- | --- | --- |
| 1 | Cadrage, choix Windows/PE, inventaire des outils, trois scénarios, bibliographie | Cahier des charges, schéma et grille d'annotation validés par l'équipe. |
| 2 | VM, configurations, collecte d'un programme bénin par outil | Un export réel par source et une procédure de reproduction. Reporter toute intégration dont le format n'est pas vérifié. |
| 3 | Schéma v2 et adaptateurs pefile/FLOSS/capa, puis traces choisies | Jeux de référence avec traçabilité, erreurs explicites et tests de normalisation. |
| 4 | Règles, indicateurs, déduplication, import des capacités et sous-ensemble ATT&CK | Résultat sans LLM, contrôles négatifs et absence de techniques déduites d'un import seul. |
| 5 | Gemma, sortie contrainte, contrôle des références et repli | Comparaison moteur seul/moteur + LLM sur un lot de développement. |
| 6 | Interface locale et historique | Parcours complet import → résultat → preuve → export. |
| 7 | Évaluation sur un lot réservé, cas incomplets et erreurs, performance | Tableau de mesures, analyse des erreurs et corrections justifiées. |
| 8 | Stabilisation, documentation, démonstration et mémoire | Installation reproductible, versions figées, rapports d'exemple et scénario de soutenance. |

Les semaines expriment une estimation, pas une promesse. Pour un délai plus court, conserver une seule source statique et une seule source dynamique ; supprimer d'abord VirusTotal, RAG, CAPE complet et export PDF, sans supprimer la traçabilité ou l'évaluation.

## 11. Protocole d'évaluation

Objectif de corpus à adapter : environ 30 à 50 rapports ou variantes annotés couvrant les trois scénarios, plusieurs sources et des cas incomplets. Si plusieurs rapports proviennent du même programme/scénario, les grouper dans le même lot pour éviter une évaluation artificiellement facile.

Réserver le lot final avant d'ajuster les règles et prompts. Ne pas utiliser le LLM testé comme unique évaluateur de sa propre réponse.

Mesures : précision/rappel par comportement annoté ; exactitude des statuts ; proportion de références existantes ; proportion d'affirmations effectivement soutenues ; conservation des IOC attendus ; nouvelles valeurs inventées ; couverture annoncée ; temps de réponse ; mémoire consommée ; temps de compréhension par l'utilisateur si mesurable.

La formule précision = TP/(TP+FP) mesure les conclusions pertinentes parmi celles émises. Le rappel = TP/(TP+FN) mesure les éléments attendus effectivement retrouvés. Les cas de dénominateur nul doivent être signalés. Ces mesures concernent les comportements des rapports, pas la détection de malwares réels.

Critères de réception proposés : chaque conclusion technique cite une preuve existante ; une opération échouée n'est pas rendue comme réussie ; aucun accès à une destination citée dans les rapports ; le résultat reste disponible sans LLM ; le mode hors ligne fonctionne sans VirusTotal ; les limites de source apparaissent à l'écran. Le texte généré doit être audité en plus des validations automatiques.

## 12. Analyse des alternatives

| Option | Avantage | Coût ou risque | Décision proposée |
| --- | --- | --- | --- |
| Envoyer les traces brutes au LLM | Démonstrateur rapide | Taille, bruit, injections de consignes et faible traçabilité | Écarter comme architecture principale. |
| Réécrire tous les outils d'analyse | Maîtrise totale | Hors périmètre et difficulté importante | Réutiliser des outils documentés ; développer les adaptateurs et la synthèse. |
| Déployer CAPE dès le début | Collecte riche et rapports exploitables par capa | Administration et exploitation d'une sandbox en plus du projet IA | Import CAPE facultatif ; installation complète seulement si le laboratoire est déjà maîtrisé. |
| Tout baser sur VirusTotal | Informations externes disponibles pour certains fichiers | Quotas, dépendance réseau et couverture des fichiers inconnus | Enrichissement facultatif. |
| Moteur explicable + LLM local | Preuves, mode dégradé et confidentialité locale | Nécessite une validation du sens du texte | Approche retenue pour ce sujet. |

Ces décisions sont un jugement d'ingénierie fondé sur le périmètre du sujet et les sources accessibles. Elles ne constituent pas un benchmark établissant une supériorité universelle.

## 13. Sources et état de vérification

### Sources effectivement lues pendant cette recherche

1. [Mandiant capa — dépôt GitHub](https://github.com/mandiant/capa). README récupéré directement lors d'une première lecture ; la seconde récupération automatisée a échoué. Présente les capacités, les formats et des liens vers les limitations. Ne pas confondre identification de capacités et verdict.
2. [Mandiant FLOSS — dépôt GitHub](https://github.com/mandiant/flare-floss). README récupéré via un miroir CDN du dépôt, conservé dans `sources/floss_mirror.md`. Explique les chaînes statiques, stack, tight et décodées, et les sorties JSON.
3. [Dynamic capa: Exploring Executable Run-Time Behavior with the CAPE Sandbox](https://cloud.google.com/blog/topics/threat-intelligence/dynamic-capa-executable-behavior-cape-sandbox), Mandiant, 1 février 2024. Article des auteurs lu et conservé. Décrit le traitement de rapports CAPE par capa et la distinction entre contextes statiques et dynamiques. La date est celle de l'article, pas une garantie sur la version actuelle.

### Documentation déjà consultée dans cette session de projet

4. [LM Studio — Chat Completions](https://lmstudio.ai/docs/developer/openai-compat/chat-completions). Base du connecteur local existant.
5. [VirusTotal — rapport de fichier](https://docs.virustotal.com/reference/file-info) et [restrictions de l'API](https://docs.virustotal.com/reference/public-vs-premium-api). Base de l'enrichissement facultatif, pas du moteur principal.

### Références officielles à vérifier lors des essais d'intégration

6. [pefile — dépôt](https://github.com/erocarrera/pefile).
7. [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).
8. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
9. [CAPE — dépôt](https://github.com/kevoreilly/CAPEv2).
10. [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data).
11. [LM Studio — Structured Output](https://lmstudio.ai/docs/developer/openai-compat/structured-output).
12. [Streamlit — dépôt](https://github.com/streamlit/streamlit).

Le moteur de recherche a renvoyé une erreur de transport. Plusieurs accès directs ont échoué par DNS ou connexion. Les références de cette dernière liste ne sont donc pas présentées comme toutes relues aujourd'hui. Les journaux de collecte dans ce dossier rendent cette limite explicite. Aucun article scientifique précis ni résultat de benchmark non consulté n'est revendiqué.

## 14. Première action concrète

Valider le périmètre suivant dans l'équipe : Windows/PE ; trois scénarios bénins ; une VM de collecte ; pefile/FLOSS/capa pour le statique ; une source dynamique à intégrer d'abord ; moteur et Gemma locaux ; interface Streamlit ; VirusTotal et CAPE complet facultatifs. Ensuite obtenir un export réel par outil avant d'écrire ses adaptateurs.
