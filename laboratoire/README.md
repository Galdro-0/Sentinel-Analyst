# Laboratoire Windows Sandbox

Configuration préparée pour les démonstrations avec programmes déclarés bénins. Windows Sandbox est lancé manuellement, séparément de l'agent et du LLM. Ce fichier ne lance aucun programme à son ouverture.

## Créer un nouveau rapport avec une seule commande

1. Installer [Process Monitor de Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) en extrayant l'archive officielle dans `laboratoire/Outils/ProcessMonitor`. Vérifier que `Procmon64.exe` est présent à cet emplacement.
2. Ouvrir `AnalysePedagogique.wsb` et attendre le bureau de la sandbox. Récupérer les fichiers utiles d'une éventuelle session précédente avant de la fermer.
3. Dans PowerShell **sur le Windows principal**, depuis la racine du projet, lancer :

```powershell
.\.venv\Scripts\python.exe -X utf8 laboratoire/collecter_demo.py
```

Le lanceur détecte une session existante, partage les deux dossiers du laboratoire et transmet uniquement le scénario bénin fixe à la sandbox. Il ne lance jamais Process Monitor sur l'hôte, ne permet pas de choisir un programme arbitraire, et ne modifie aucune politique d'exécution persistante. Il ne ferme aucune session. La configuration réseau d'une session déjà ouverte reste annoncée comme non vérifiée.

Après la collecte, il affiche un nouveau sous-dossier de `laboratoire/Rapports` contenant le PML, le CSV, le manifeste, le JSON normalisé et les synthèses du moteur. Depuis la racine du projet, lancez `python -X utf8 agent_analyse.py "laboratoire/Rapports/<collecte>/rapport_normalise.json"` pour relire une collecte. Ajoutez `--llm` pour générer les explications via LM Studio.

Si une capture Procmon est déjà en cours dans la sandbox, le scénario refuse de démarrer pour ne pas arrêter une autre capture. Les erreurs laissent les fichiers déjà produits disponibles pour diagnostic. Le nombre d'opérations varie entre les essais ; ne pas imposer exactement trois écritures à chaque collecte.

Les tests automatiques du lanceur contrôlent la sélection de session et la propagation des erreurs. Le lanceur a également été vérifié de bout en bout le 13 novembre 2026 : nouvelle collecte réelle dans `Rapports/20261113T151028Z-5fcd852c`, puis création du rapport normalisé et des synthèses, avec trois opérations d'écriture normalisées.

## Premier essai réalisé le 13 novembre 2026

Process Monitor 4.13 a été téléchargé depuis `https://download.sysinternals.com/files/ProcessMonitor.zip` ; ses signatures Microsoft ont été vérifiées. L'archive et les exécutables sont exclus de Git : ne pas redistribuer le logiciel avec le code du projet sans examiner sa licence.

Une session Windows Sandbox était déjà ouverte. La tentative de démarrage d'une autre instance a échoué avec `CO_E_APPSINGLEUSE`. La collecte a donc utilisé la session existante, via la CLI `wsb`, en partageant uniquement les dossiers Outils et Rapports. Les paramètres réseau de cette session ne sont pas vérifiés ; les options du fichier WSB n'ont pas été appliquées rétroactivement. La session existante n'a pas été fermée.

Le scénario fixe `Outils/collecte_benigne.ps1` crée, lit et modifie un fichier texte temporaire à l'intérieur de la sandbox. Il n'exécute aucun échantillon externe, ne crée aucune persistance et ne réalise aucune communication réseau volontaire. Il lance et arrête uniquement la capture Procmon créée pour ce scénario, en refusant de commencer si une capture Procmon est déjà en cours.

L'appel direct à un fichier PS1 a rencontré la politique d'exécution de la session. Le contenu connu du scénario a ensuite été transmis comme commande PowerShell via `wsb exec` ; aucune politique d'exécution persistante n'a été modifiée. Ce scénario doit rester une fonction de démonstration contrôlée, jamais une commande générée par le LLM.

Le premier essai est documenté dans `Rapports/20261113T092720Z-f4464d52/`. Le ZIP de remise livre le rapport normalisé de cet essai et sa synthèse commentée par Gemma. Les fichiers de collecte bruts listés ci-dessous proviennent du poste de développement :

- `manifest.json` : provenance, version, PID, horaires et empreintes des sources ;
- `capture.pml` et `capture.csv` : collecte réelle ;
- `rapport_normalise.json` : observations adaptées à JSON v1 ;
- `synthese.json` et `synthese.md` : résultats du moteur.
- `synthese_avec_llm.json` : six explications générées par Gemma dans LM Studio, à relire.

Le CSV contient 119113 observations globales. L'adaptateur ne conserve dans le modèle v1 que les trois `WriteFile` du PID de démonstration et du fichier exact : deux réussis et un de statut inconnu. Les lectures et autres opérations sont présentes dans la source, mais ne sont pas normalisées en comportements dans cette première version. Aucune technique ATT&CK ne doit être déduite de ces seules écritures.

## Rejouer l'adaptation d'une collecte existante

Depuis la racine du projet, utiliser la collecte `20261113T151028Z-5fcd852c` fournie dans l'archive. La conversion s'effectue sur l'hôte à partir des fichiers livrés.

```powershell
$collecte = 'laboratoire/Rapports/20261113T151028Z-5fcd852c'
python -X utf8 procmon_adapter.py "$collecte/capture.csv" --manifest "$collecte/manifest.json" | Set-Content -Encoding utf8 rapport_rejoue.json
python -X utf8 agent_analyse.py rapport_rejoue.json --format json
```

Ajouter `--llm` à la seconde commande si LM Studio est actif. L'adaptateur vérifie l'empreinte CSV du manifeste, le format des colonnes, le PID et le chemin exact ; il refuse une collecte sans écriture reconnue. Cette vérification compare des fichiers locaux, sans authentifier leur producteur.

## Configuration proposée

- `AnalysePedagogique.wsb` : réseau et presse-papiers désactivés, 8192 Mo de mémoire demandés.
- Le lanceur associe `Outils` à `C:\Lab\Outils` en lecture seule et `Rapports` à `C:\Lab\Rapports` en lecture-écriture. Il résout les chemins depuis le dossier où le projet est extrait.

Le dossier Rapports est un accès en écriture à l'hôte : le réserver uniquement aux exports pédagogiques. Il se situe dans OneDrive dans cet environnement et peut donc être synchronisé selon les réglages du compte ; ne pas le qualifier de stockage exclusivement local. Ne pas y placer de secrets. Aucun autre dossier de l'hôte n'est partagé par ce fichier.

Le fichier WSB initialise la session. Les deux dossiers sont associés par le lanceur au moment de la collecte. Pour une utilisation manuelle de Procmon, les partager au besoin dans la session ouverte.

## Première collecte à réaliser

1. Télécharger sur l'hôte les outils depuis leurs sources officielles et placer les fichiers dans `Outils` : commencer par Process Monitor pour un essai de collecte. Prévoir pefile/FLOSS/capa pour les rapports statiques ; tous ne sont pas nécessaires au premier essai.
2. Placer seulement les programmes bénins autorisés dans ce même dossier d'entrée.
3. Ouvrir manuellement `AnalysePedagogique.wsb` et associer les dossiers du laboratoire à la session. Réserver les exécutions pédagogiques à cette session contrôlée. Le LLM reste sur le poste principal.
4. Copier les outils vers un répertoire de travail interne à la sandbox si leur fonctionnement nécessite des écritures, puis vérifier leur compatibilité. Ne pas supposer que tous les outils à pilotes fonctionneront sans essai.
5. Pour le premier scénario, observer une application bénigne connue qui crée un fichier de test dans la sandbox. Filtrer la collecte pour ce processus et conserver le contexte de l'essai.
6. Exporter la trace native et, si disponible, un CSV dans `C:\Lab\Rapports`. Ajouter une note avec le programme, l'empreinte si disponible, la version de l'outil, les filtres et les horaires.
7. Vérifier sur l'hôte que les rapports sont présents avant de fermer la sandbox. L'état interne de Windows Sandbox est temporaire ; les installations internes ne doivent pas être supposées persistantes après fermeture.
8. Développer et tester un adaptateur à partir de cet export réel. La CLI actuelle attend un JSON normalisé : elle ne lit pas directement un CSV Procmon ou un PML.

Le réseau étant désactivé, cette première configuration n'est pas destinée à une collecte réseau avec service distant. Une démonstration réseau pourra utiliser deux processus de test à l'intérieur de la sandbox, sans activer Internet.

## Architecture

Windows Sandbox + outils → exports dans Rapports → adaptateur Python → moteur d'analyse → Gemma via LM Studio sur l'hôte → synthèse avec preuves.

La configuration n'installe ni sandbox automatisée CAPE, ni Sysmon, ni outil de collecte. Les téléchargements, installations et essais restent à effectuer. Cette étape ne fournit pas de détection ou d'exécution de malware réel.

## Références

- [Présentation Microsoft Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview)
- [Configuration Microsoft avec fichiers WSB](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file)
- [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)

Le 29 novembre 2026, une nouvelle session a été ouverte avec `AnalysePedagogique.wsb`. Le lanceur y a partagé les dossiers et a produit la collecte `Rapports/20261129T200031Z-7cdc0435/` avec trois écritures normalisées. La table de routage de cette session ne contenait de route par défaut ni en IPv4 ni en IPv6. Le contrôle réseau a été effectué séparément du lanceur, qui indique toujours que ses propres vérifications ne couvrent pas les réglages réseau.
