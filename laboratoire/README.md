# Laboratoire Windows Sandbox

Ce parcours permet de produire un rapport dynamique en observant un scénario fixe de création, lecture et modification d’un fichier texte. Le lanceur travaille dans une instance de Windows Sandbox ouverte manuellement. Le rapport produit se lit avec la CLI de Sentinel Analyst.

## Créer un rapport

1. Activez Windows Sandbox sur votre poste Windows et vérifiez que `wsb` est disponible dans PowerShell.
2. Téléchargez [Process Monitor depuis Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) et extrayez l’archive dans `laboratoire/Outils/ProcessMonitor`. Vérifiez que `Procmon64.exe` est présent dans ce dossier.
3. Ouvrez `laboratoire/AnalysePedagogique.wsb` et attendez que le bureau de la sandbox s’affiche.
4. Depuis PowerShell sur le poste principal, lancez le collecteur à la racine du projet.

```powershell
.\.venv\Scripts\python.exe -X utf8 laboratoire/collecter_demo.py
```

Le collecteur affiche le chemin du nouveau dossier dans `laboratoire/Rapports`. Il contient `capture.pml`, `capture.csv`, `manifest.json`, `rapport_normalise.json` et les synthèses JSON et Markdown.

## Lire le rapport

Remplacez `<collecte>` par le nom du dossier affiché. L’option `--llm` ajoute les explications si le serveur local de LM Studio est actif.

```powershell
.\.venv\Scripts\python.exe -X utf8 agent_analyse.py "laboratoire/Rapports/<collecte>/rapport_normalise.json" --format json
```

## Périmètre de la collecte

- `AnalysePedagogique.wsb` désactive le réseau et le presse-papiers et demande 8 Gio de mémoire. Le lanceur annonce que les réglages d’une session déjà ouverte restent à vérifier.
- Pendant la collecte, `Outils` est partagé en lecture seule et `Rapports` en lecture-écriture. Réservez `Rapports` aux sorties de la démonstration.
- `procmon_adapter.py` compare l’empreinte du CSV à celle du manifeste. Il conserve les écritures `WriteFile` du PID et du fichier de démonstration. Les statuts inconnus restent inconnus et le nombre d’opérations peut varier.
- Pour relancer la démonstration, terminez d’abord toute autre capture Process Monitor dans la sandbox. Le script refuse de démarrer si une capture est déjà active.

Les captures locales et Process Monitor sont exclus du dépôt. Le [README principal](../README.md) présente le parcours VirusTotal dans l’interface.
