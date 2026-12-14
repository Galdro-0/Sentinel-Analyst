# Conception de l'agent

## Architecture

Le [schéma du projet](README.md#comment-fonctionne-le-projet) présente les entrées VirusTotal et JSON local, le moteur Python et l’analyse assistée par Gemma.

Le traitement est une chaîne d'analyse de données, sans boucle d'action sur une machine cible. Les chemins, noms d'API et URL du rapport restent du texte. L'agent ne les ouvre pas, ne les appelle pas et ne les suit pas.

## Raisonnement et preuves

Chaque conclusion technique référence les identifiants de ses observations. Le registre `evidence` conserve la source, la section et le contenu fourni. Les recommandations liées à des faits renvoient aux événements, à l’empreinte ou aux indicateurs à examiner. Les conseils généraux apparaissent quand les données sont insuffisantes.

Les quatre règles exigent un événement dynamique explicite au statut `success`. Un import ou un appel générique reste une observation à examiner. Une correspondance ATT&CK décrit un comportement qui peut aussi apparaître dans un logiciel légitime.

| Technique | Observation exigée |
| --- | --- |
| [T1057 · Process Discovery](https://attack.mitre.org/techniques/T1057/) | Inventaire des processus. |
| [T1007 · System Service Discovery](https://attack.mitre.org/techniques/T1007/) | Inventaire des services. |
| [T1082 · System Information Discovery](https://attack.mitre.org/techniques/T1082/) | Lecture explicite du système, de l’architecture, du nom d’hôte ou du matériel. |
| [T1547.001 · Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Dans ce projet, écriture dans une clé Run ou RunOnce reconnue. L’exécution de la cible reste à vérifier. |

Le moteur associe les identifiants de technique aux tactiques du catalogue Enterprise ATT&CK actif. Le mode laboratoire et la ligne de commande utilisent le catalogue 20.1 fourni dans `data/mitre_attack_enterprise.json`. En mode VirusTotal, une mise à jour à la demande récupère la collection Enterprise via l’API publique TAXII 2.1 de MITRE. Le connecteur extrait la version, les tactiques de la matrice et les liens des techniques STIX actives vers leurs tactiques. Il réutilise les traductions françaises disponibles. L’export JSON indique la version du catalogue utilisé, sa source et, pour TAXII, sa date de récupération. [Données MITRE ATT&CK](https://attack.mitre.org/resources/attack-data-and-tools/)

Chaque ligne conserve l’origine de la technique, les références de preuve et, pour VirusTotal, le pointeur du champ source lorsqu’il est disponible. Les identifiants externes absents du catalogue actif restent visibles dans le rapport. Le rapprochement avec MITRE valide la correspondance entre les identifiants et leurs tactiques. La vérification du comportement à l’origine d’un signalement demeure du ressort de l’analyste.

## Format des rapports locaux

Le [rapport synthétique](exemples/declaration_laboratoire.json) illustre le contrat JSON v1. `schema_version` vaut `1`. L’objet `sample` contient un `id` et `declared_benign: true`. L’empreinte `sample.sha256` est facultative. Le rapport contient au moins une section `static` ou `dynamic` avec une `source`.

- `static.imports` et `static.strings` contiennent des objets avec `id` et `value`.
- `dynamic.events` contient des objets avec `id`, `type` et `status`. Les statuts autorisés sont `success`, `failed` et `unknown`.
- `api_call` requiert `api`. `file_write` requiert `path`. `network_connection` requiert `destination`. `registry_set` requiert `key`, `value_name` et `data`. `process_enumeration` et `service_enumeration` utilisent les champs communs. `system_information_query` requiert un `target`. Les cibles couvertes par T1082 sont `os_version`, `architecture`, `hostname` et `hardware`.

Les identifiants de preuve sont uniques et le préfixe `metadata:` est réservé. La CLI et l’import JSON limitent la taille du rapport à 5 Mio. Le validateur borne chaque liste à 10 000 éléments et les champs textuels contrôlés à 8 192 caractères. Les clés JSON dupliquées sont rejetées.

## Frontières de confiance

Les données du rapport sont non vérifiées. `success` signifie « la source affirme la réussite ». Une empreinte permet de comparer des octets, pas d'attester leur contenu. L'agent ne contrôle pas que les observations proviennent réellement du même échantillon.

Le processus Python hérite des permissions de l’utilisateur. Le résumé dynamique provient de la collecte réalisée par VirusTotal. Les sorties ont la même sensibilité que leurs sources.

Aucun plugin fourni par une entrée n'est chargé ; aucune commande issue du rapport n'est exécutée. Il n'y a pas de désérialisation d'objets Python ni d'accès réseau dans le moteur.

## Limites

Catalogue d'API partiel, orienté Windows ; noms comparés exactement après retrait du préfixe DLL. Extraction d'URL simplifiée sans validation exhaustive de leur syntaxe. Pas de réputation externe, de détection de famille, d'analyse mémoire, d'analyse temporelle ou de corrélation entre rapports. Les événements ne sont pas triés par horodatage. Les indicateurs sont dédupliqués par type et valeur textuelle, sans canonisation complète des URL et chemins.

La synthèse déterministe est reproductible pour une même entrée, une même version de règles et un même environnement logiciel. Les propositions de Gemma peuvent varier et portent sur un contexte de taille limitée. Les listes de preuves peuvent demander un coût supplémentaire sur les rapports très répétitifs.

## Analyse assistée par Gemma

Depuis la synthèse, `defensive_agent.py` sélectionne un nombre limité d’observations statiques et dynamiques et transmet leurs extraits à Gemma. Le modèle peut relier deux preuves, expliquer quelle information manque, choisir une technique candidate ou prioriser une action défensive appuyée par les observations. Il fournit aussi une auto-évaluation de ses propositions.

Python contrôle les références, les sources, les statuts admissibles pour une lacune et le rattachement de chaque technique ou action aux preuves autorisées. Les propositions acceptées et le comptage des contrôles entrent dans les exports. La validation est structurelle. La pertinence d’une corrélation et la véracité du texte relèvent de la relecture humaine.

## Explication optionnelle des constats

Le connecteur `lmstudio_connector.py`, activé par `--llm`, transmet uniquement les constats structurés, la couverture et les limites à l'API locale de LM Studio. Aucun outil d'exécution n'est fourni. Le modèle produit un objet JSON `explanations`, dont chaque entrée référence un `finding_id` existant. L'application conserve le fait original et ses `evidence_ids` à côté du texte généré, sans modifier les observations ni les hypothèses du moteur.

Les instructions qualifient les chaînes comme données non fiables et interdisent d'inventer des IOC ou des techniques. Un schéma contraint structure la réponse, puis un validateur contrôle les identifiants, l'unicité, les types et les longueurs. Ce contrôle ne détecte pas toutes les hallucinations ni les contradictions dans le texte libre : les explications portent `review_required=true` et restent à relire. Le registre brut des preuves n'est pas envoyé. Les constats peuvent néanmoins contenir des chaînes non fiables ; les consignes ne garantissent pas l'immunité aux injections de prompt.

Les URL sont restreintes à la boucle locale, les proxys sont désactivés et les redirections refusées. Une erreur réseau, un dépassement de contexte, une génération tronquée ou une réponse invalide ajoute un statut `fallback` ; la synthèse déterministe est conservée. Sans l'option `--llm`, le moteur reste sans appel réseau. Le connecteur ne contrôle pas les services que LM Studio peut lui-même utiliser : choisir un modèle local.

## Interface locale

`app.py` fournit une interface Streamlit, et `interface_services.py` ses services d'import, d'export et de connexion locale. Le serveur écoute sur la boucle locale, avec protection XSRF et sans collecte de statistiques Streamlit. Il n'est pas conçu pour être exposé publiquement.

En mode VirusTotal, Streamlit calcule le SHA-256 en mémoire et analyse les observations récupérées. En mode Laboratoire pédagogique, le moteur reçoit le JSON fourni ou l’exemple synthétique. Le parcours local utilise uniquement le serveur du modèle sur la boucle locale lorsque l’utilisateur lance une génération.

Pour une démonstration isolée, lancer Streamlit et LM Studio dans le laboratoire autorisé, avec le modèle déjà disponible et l’accès Internet coupé. Le mode Laboratoire pédagogique utilise cet environnement tel qu’il est configuré.

Le changement de fichier ou d’empreinte retire le résultat précédent. L’historique conserve les cinq dernières analyses en mémoire dans la session du navigateur. Les explications LLM sont signalées comme devant être relues. Les exports JSON et Markdown comprennent les limites et les preuves. Le Markdown neutralise la mise en forme issue des données et les URL HTTP(S).

Les tests Streamlit AppTest couvrent le parcours d’analyse, le changement de fichier ou d’empreinte, l’historique et le repli en cas d’erreur du modèle. Les services d’interface sont testés sur les entrées ambiguës, les références, les exports et le refus des serveurs de modèles distants.

## Source externe VirusTotal

Le connecteur `virustotal_connector.py` consulte des rapports existants par SHA-256, via des requêtes GET HTTPS sur le domaine officiel. La clé provient du champ masqué en session Streamlit ou de `VT_API_KEY`. Elle sert à l’en-tête d’authentification. Les réponses d’erreur brutes sont masquées, et la synthèse, l’historique et les messages LLM excluent la clé.

L’interface demande d’utiliser un échantillon bénin du laboratoire. L’identité du rapport doit correspondre au SHA-256 demandé. Les extraits normalisés conservent leurs pointeurs de source. Les métadonnées enregistrent les empreintes des réponses et la date de récupération.

Les statuts dynamiques absents du résumé ne sont pas inventés. Les techniques ATT&CK externes et observations de registre sont conservées à part, sans être promues en hypothèses calculées par le moteur. Les avis antivirus ne déterminent pas le verdict. Le LLM reçoit ces avis avec une qualification externe et des preuves, sans clé API.

Streamlit demande le résumé dynamique après le rapport du fichier. Si le résumé est indisponible, le rapport du fichier reste exploitable. L’interface indique les limites du compte, les erreurs réseau et l’absence de rapport. Une limite locale borne les tentatives d’analyse. Le quota demeure partagé avec les autres usages du compte VirusTotal.

Les tests couvrent les réponses synthétiques complètes, l'absence de clé, les restrictions de compte, les statuts inconnus, les données malformées, les empreintes incohérentes, la séparation des conclusions externes et locales, les quotas, les erreurs sans fuite de clé et les parcours Streamlit. Un test authentifié réel reste conditionné à la configuration de la clé utilisateur.

## Évaluation

Les tests contrôlent les correspondances attendues, les imports seuls, les opérations échouées/inconnues, les clés de registre ressemblantes, la conservation des origines, l'intégrité des références de preuve et plusieurs entrées invalides.

Pour évaluer la qualité au-delà des tests : corpus bénin annoté par l'encadrant, séparation entre conception des règles et évaluation, mesure de précision/rappel par comportement, revue des indicateurs légitimes et de la justification des conclusions. Aucun taux de détection malware ne peut être annoncé à partir du seul corpus pédagogique bénin.
