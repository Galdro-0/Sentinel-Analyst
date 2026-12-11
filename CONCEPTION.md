# Conception de l'agent

## Architecture

```mermaid
flowchart TD
  A[Rapports pédagogiques importés ou collectés dans Windows Sandbox] --> B[Adaptateurs vers JSON v1]
  B --> C[Lecture bornée et validation]
  C --> D[Registre des preuves et provenance]
  D --> E[API et comportements]
  D --> F[Indicateurs candidats dédupliqués]
  E --> G[Deux règles ATT&CK explicables]
  F --> H[Synthèse JSON ou Markdown]
  G --> H
  H --> I[Relecture humaine et recommandations]
```

Le traitement est une chaîne d'analyse de données, sans boucle d'action sur une machine cible. Les chemins, noms d'API et URL du rapport restent du texte. L'agent ne les ouvre pas, ne les appelle pas et ne les suit pas.

## Premier collecteur pédagogique

Le 13 novembre 2026, un scénario fixe de création, lecture et modification d'un fichier texte a été exécuté dans la session Windows Sandbox existante avec Process Monitor 4.13. Le collecteur est distinct du moteur et du LLM ; il ne prend aucune commande générée en entrée et ne lance aucun échantillon externe.

Les exports PML/CSV sont conservés avec un manifeste. `procmon_adapter.py` vérifie l'empreinte CSV, puis sélectionne les WriteFile du PID et du chemin exacts. Il préserve les statuts bruts et classe les codes non reconnus comme inconnus. Les CreateFile ne deviennent pas automatiquement des écritures. Les autres opérations restent dans les sources et sont annoncées hors couverture.

Le moteur conserve les métadonnées optionnelles `collection` et `adapter_coverage`, ainsi que les limites de l'adaptateur. Cette première collecte n'apporte aucune observation statique et aucune hypothèse ATT&CK justifiée. La configuration réseau de la session déjà ouverte n'a pas été vérifiée ; les paramètres du fichier WSB préparé n'ont pas été appliqués à cette session.

## Raisonnement et preuves

Chaque conclusion technique référence les identifiants de ses observations. Le registre `evidence` conserve la source, la section et le contenu fourni. Les recommandations générales n'ont pas de preuve particulière ; les recommandations liées à une technique citent son événement.

Un import statique ne crée aucune technique. Même un appel `CreateToolhelp32Snapshot` ne suffit pas à T1057 sans événement d'inventaire explicite réussi. Les statuts échoués ou inconnus ne déclenchent pas les deux règles ATT&CK. Une écriture Run/RunOnce est rapprochée de T1547.001, mais ne démontre pas l'exécution de la cible.

Références du sous-ensemble utilisé : [T1057](https://attack.mitre.org/techniques/T1057/) et [T1547.001](https://attack.mitre.org/techniques/T1547/001/). Le catalogue n'est pas synchronisé automatiquement.

## Frontières de confiance

Les données du rapport sont non vérifiées. `success` signifie « la source affirme la réussite ». Une empreinte permet de comparer des octets, pas d'attester leur contenu. L'agent ne contrôle pas que les observations proviennent réellement du même échantillon.

Le processus Python hérite des permissions de l'utilisateur : ce programme ne fournit pas une sandbox. L'isolement pédagogique relève d'un environnement distinct, avec droits adaptés, données maîtrisées et réseau restreint si nécessaire. Les sorties ont la même sensibilité que leurs sources.

Aucun plugin fourni par une entrée n'est chargé ; aucune commande issue du rapport n'est exécutée. Il n'y a pas de désérialisation d'objets Python ni d'accès réseau dans le moteur.

## Limites

Catalogue d'API partiel, orienté Windows ; noms comparés exactement après retrait du préfixe DLL. Extraction d'URL simplifiée sans validation exhaustive de leur syntaxe. Pas de réputation externe, de détection de famille, d'analyse mémoire, d'analyse temporelle ou de corrélation entre rapports. Les événements ne sont pas triés par horodatage. Les indicateurs sont dédupliqués par type et valeur textuelle, sans canonisation complète des URL et chemins.

Le résultat est reproductible pour une même entrée, une même version de règles et un même environnement logiciel. Les listes de preuves peuvent demander un coût supplémentaire sur les rapports très répétitifs. Les bornes de taille ne constituent pas une protection exhaustive contre l'épuisement de ressources.

## Reformulation IA locale optionnelle

Le connecteur `lmstudio_connector.py`, activé par `--llm`, transmet uniquement les constats structurés, la couverture et les limites à l'API locale de LM Studio. Aucun outil d'exécution n'est fourni. Le modèle produit un objet JSON `explanations`, dont chaque entrée référence un `finding_id` existant. L'application conserve le fait original et ses `evidence_ids` à côté du texte généré, sans modifier les observations ni les hypothèses du moteur.

Les instructions qualifient les chaînes comme données non fiables et interdisent d'inventer des IOC ou des techniques. Un schéma contraint structure la réponse, puis un validateur contrôle les identifiants, l'unicité, les types et les longueurs. Ce contrôle ne détecte pas toutes les hallucinations ni les contradictions dans le texte libre : les explications portent `review_required=true` et restent à relire. Le registre brut des preuves n'est pas envoyé. Les constats peuvent néanmoins contenir des chaînes non fiables ; les consignes ne garantissent pas l'immunité aux injections de prompt.

Les URL sont restreintes à la boucle locale, les proxys sont désactivés et les redirections refusées. Une erreur réseau, un dépassement de contexte, une génération tronquée ou une réponse invalide ajoute un statut `fallback` ; la synthèse déterministe est conservée. Sans l'option `--llm`, le moteur reste sans appel réseau. Le connecteur ne contrôle pas les services que LM Studio peut lui-même utiliser : choisir un modèle local.

## Interface locale

`app.py` fournit une interface Streamlit, et `interface_services.py` ses services d'import, d'export et de connexion locale. Le serveur écoute sur la boucle locale, avec protection XSRF et sans collecte de statistiques Streamlit. Il n'est pas conçu pour être exposé publiquement.

Le moteur est appelé directement, sans shell ni sous-processus. Les imports JSON sont bornés et rejettent les clés dupliquées. Les imports CSV passent par un répertoire temporaire à noms fixes ; les noms des fichiers importés ne déterminent pas les chemins écrits. Le manifeste et l'empreinte sont vérifiés par l'adaptateur. Le serveur n'exécute aucun fichier importé.

Les résultats de l'ancienne source sont retirés lors d'un changement de source, pour éviter une confusion de provenance. L'historique est une copie en mémoire des cinq dernières analyses, propre à la session du navigateur. Les explications LLM sont séparées des faits et signalées comme devant être relues. Le JSON et le Markdown téléchargés comprennent les limites et preuves. Le Markdown neutralise la mise en forme issue des données et les URL HTTP(S).

Les tests Streamlit AppTest couvrent le parcours d'analyse, le changement de source, l'historique et le repli en cas d'erreur du modèle. Les services d'interface sont testés sur les entrées ambiguës, les références, les exports et le refus des serveurs de modèles distants.

## Source externe VirusTotal

Le connecteur `virustotal_connector.py` consulte seulement des rapports existants par SHA-256, via des GET HTTPS sur le domaine officiel. Il lit `VT_API_KEY` à chaque demande et n'en conserve pas une copie dans les états Streamlit, rapports ou messages LLM. Les corps d'erreur et représentations d'exceptions réseau ne sont pas affichés, pour éviter de restituer une clé éventuellement reflétée par une erreur. Le connecteur refuse les redirections et les routes autres que le rapport de fichier et son résumé comportemental.

La déclaration de bénignité est explicite dans l'interface et reste non vérifiée. L'identité du rapport de fichier doit correspondre au SHA-256 demandé. Les extraits normalisés ont des pointeurs de source ; les métadonnées conservent les empreintes des réponses et la date de récupération, sans affirmer que ces réponses ont été reproduites ou authentifiées par l'application au-delà du transport HTTPS.

Les statuts dynamiques absents du résumé ne sont pas inventés. Les techniques ATT&CK externes et observations de registre sont conservées à part, sans être promues en hypothèses calculées par le moteur. Les avis antivirus ne déterminent pas le verdict. Le LLM reçoit ces avis avec une qualification externe et des preuves, sans clé API.

La requête dynamique est facultative. Son échec conserve le rapport de fichier. Les limites de compte, erreurs réseau et rapports absents restent visibles. Les imports et tailles sont bornés, et une limite locale en mémoire de quatre requêtes par minute ne prétend pas suivre le quota global du compte. Sans choix VirusTotal et sans clic sur le bouton de consultation, aucun appel à ce service n'est effectué.

Les tests couvrent les réponses synthétiques complètes, l'absence de clé, les restrictions de compte, les statuts inconnus, les données malformées, les empreintes incohérentes, la séparation des conclusions externes et locales, les quotas, les erreurs sans fuite de clé et les parcours Streamlit. Un test authentifié réel reste conditionné à la configuration de la clé utilisateur.

## Évaluation

Les tests contrôlent les correspondances attendues, les imports seuls, les opérations échouées/inconnues, les clés de registre ressemblantes, la conservation des origines, l'intégrité des références de preuve et plusieurs entrées invalides.

Pour évaluer la qualité au-delà des tests : corpus bénin annoté par l'encadrant, séparation entre conception des règles et évaluation, mesure de précision/rappel par comportement, revue des indicateurs légitimes et de la justification des conclusions. Aucun taux de détection malware ne peut être annoncé à partir du seul corpus pédagogique bénin.
