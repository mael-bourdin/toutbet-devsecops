# Atelier 3 - Intégrité des environnements

## Étape 1 - Modélisation des environnements

### Chaîne d'approvisionnement logicielle

Du clavier du développeur au serveur de production. Les cadres rouges en pointillés sont les zones de confiance ;
les points de contrôle sécurité sont numérotés **C1 à C12**.

```mermaid
flowchart LR
  subgraph Z1["Poste développeur (semi-maîtrisé)"]
    DEV["Développeur"] --> IDE["IDE VS Code<br/>extensions, SonarLint"]
    IDE --> GIT["Dépôt Git local<br/>hook pre-commit gitleaks (C1)"]
    DEV --> CC["Agent LLM Claude Code<br/>CLI locale"]
    CC -- "lecture / écriture fichiers,<br/>exécution shell (C2 permissions)" --> GIT
    CTX["Données de contexte<br/>code source, CLAUDE.md,<br/>backlog, STRIDE, prompts"] --> CC
    MCPL["Serveurs MCP locaux<br/>(stdio, ex. Semgrep MCP)"] <--> CC
    ENV[".env local<br/>(ignoré par git)"]
  end
  subgraph Z2["Fournisseurs LLM (cloud, hors UE)"]
    LLM["API Anthropic<br/>modèle Claude"]
    MCPR["Serveurs MCP distants<br/>(HTTP + OAuth)"]
  end
  subgraph Z3["Registres publics (non maîtrisés)"]
    PYPI[("PyPI<br/>fastapi, sqlalchemy, pyjwt...")]
    GHA[("GitHub Marketplace<br/>actions tierces")]
  end
  subgraph Z4["Dépôt centralisé GitHub"]
    REPO["Dépôt mael-bourdin/toutbet-devsecops<br/>branche main protégée (C4),<br/>revue PR obligatoire (C5)"]
    DEP["Dependabot (C6)"]
    SEC[("GitHub Secrets<br/>environnements CI")]
  end
  subgraph Z5["Intégration continue (GitHub Actions)"]
    CI["Runner éphémère ubuntu-latest<br/>tests unitaires + E2E (C7),<br/>bandit (C8), pip-audit / Semgrep SCA (C9),<br/>gitleaks (C10)"]
  end
  subgraph Z6["Production"]
    REG[("Registre d'images<br/>image signée (C11)")]
    SRV["Serveur FastAPI"]
    VAULT[("Coffre de secrets / KMS (C12)")]
  end

  CC -- "TB-A · HTTPS : prompt + extraits du code" --> LLM
  CC -- "TB-A" --> MCPR
  GIT -- "TB-B · git push HTTPS/SSH, commits signés (C3)" --> REPO
  PYPI -- "TB-C · pip install, versions épinglées" --> IDE
  PYPI -- "TB-C" --> CI
  GHA -- "TB-C · actions épinglées par SHA" --> CI
  DEP --> REPO
  REPO -- "TB-D · déclenchement push / PR" --> CI
  SEC -- "TB-D · secrets injectés" --> CI
  CI -- "TB-E · build + signature" --> REG
  REG -- "TB-E · déploiement" --> SRV
  VAULT -- "TB-F · secrets à l'exécution" --> SRV
  classDef zone stroke:#d62828,stroke-width:3px,stroke-dasharray:6 4
  class Z1,Z2,Z3,Z4,Z5,Z6 zone
```

### Outils utilisés

| Maillon | Outil | Localisation |
|---|---|---|
| IDE | VS Code + SonarLint | Poste développeur (macOS) |
| Assistant de génération | Claude Code (CLI, agent LLM) | Poste développeur ; inférence sur l'API Anthropic (cloud, États-Unis) |
| Données de contexte du LLM | Code du dépôt, `CLAUDE.md`, backlog, matrice STRIDE, prompts (`docs/prompts.md`) | Poste développeur, envoyées à l'API à chaque requête |
| Serveurs MCP | Locaux (stdio, ex. Semgrep MCP) ou distants (HTTP + OAuth) | Locaux : poste ; distants : cloud de l'éditeur |
| Dépôt local | Git | Poste développeur |
| Dépôt centralisé | GitHub `mael-bourdin/toutbet-devsecops` | Cloud GitHub |
| Gestion des dépendances | pip, PyPI, Dependabot | Registre public / GitHub |
| Intégration continue | GitHub Actions | Runners hébergés par GitHub |
| Analyse | bandit, pip-audit, gitleaks, Semgrep (SAST, SCA, secrets) | CI + Semgrep Cloud |

### Frontières de confiance

| ID | Frontière | Ce qui la traverse |
|---|---|---|
| TB-A | Poste développeur <-> fournisseurs LLM / MCP distants | Prompts, extraits de code, sorties d'outils ; en retour du code généré et des appels d'outils |
| TB-B | Poste développeur <-> dépôt centralisé | Commits poussés |
| TB-C | Registres publics <-> poste / CI | Paquets PyPI, actions GitHub tierces |
| TB-D | Dépôt <-> pipeline CI | Code, workflows, secrets de CI |
| TB-E | CI <-> registre d'images <-> production | Artefact construit puis déployé |
| TB-F | Coffre de secrets <-> application | Clés JWT, HMAC d'audit, secret webhook PSP |

### Menaces sur l'environnement

| # | Menace | Frontière | STRIDE | Point de contrôle |
|---|---|---|---|---|
| M1 | Secret commité par erreur (`.env`, clé dans le code) | TB-B | I | C1 hook gitleaks, C10 gitleaks en CI, `.gitignore` |
| M2 | Injection de prompt via un fichier, une issue ou une réponse MCP : l'agent exécute une commande malveillante ou exfiltre des secrets | TB-A | T, I, E | C2 mode permissions (confirmation des commandes shell), pas d'accès au `.env`, revue humaine du diff |
| M3 | Code généré vulnérable ou dépendance « hallucinée » (slopsquatting) | TB-A, TB-C | T | C5 revue PR, C8 SAST, C9 SCA, versions épinglées |
| M4 | Fuite de code propriétaire / données vers le fournisseur LLM | TB-A | I | Pas de secret ni de donnée réelle dans le contexte, compte organisation sans entraînement sur les données |
| M5 | Serveur MCP tiers compromis ou malveillant | TB-A | S, T, E | Liste blanche de serveurs MCP, MCP locaux en priorité, jetons OAuth à portée minimale |
| M6 | Typosquatting / paquet PyPI compromis | TB-C | T | Versions épinglées, Dependabot avec délai de 7 jours (`cooldown`), C9 SCA |
| M7 | Action GitHub tierce détournée (étiquette mutable) | TB-C | T, E | Actions épinglées par SHA de commit |
| M8 | Usurpation d'identité de commit / vol du compte GitHub | TB-B | S | C3 commits signés, MFA GitHub, C4 branche protégée |
| M9 | Modification malveillante d'un workflow pour voler les secrets de CI (PR externe) | TB-D | T, I, E | `permissions: contents: read`, secrets non exposés aux PR de forks, CODEOWNERS sur `.github/` |
| M10 | Altération de l'artefact entre la CI et la production | TB-E | T | C11 image signée (cosign) + SBOM, vérification de signature au déploiement |
| M11 | Extension d'IDE malveillante | Poste | T, I | Extensions de confiance uniquement, revue régulière |
| M12 | Secrets de production exposés à l'application ou aux logs | TB-F | I | C12 coffre de secrets, refus de démarrer sans secret, pas de log des secrets |

## Étape 2 - Software Bill of Materials

Scan `semgrep ci` du 2026-12-02 sur la branche `atelier-3` (Semgrep 1.187.0, 19 212 règles Supply Chain :
malveillance, basique, atteignabilité). Projet Semgrep : `local_scan/toutbet-devsecops`.

### Vulnérabilités (SCA)

| Source | Périmètre | Résultat |
|---|---|---|
| Semgrep Supply Chain | 14 dépendances directes (`requirements.txt`, `requirements-dev.txt`) | **0 vulnérabilité**, 0 paquet malveillant |
| pip-audit 2.10 (base PyPA / OSV) | Arbre complet, dépendances transitives incluses | **0 vulnérabilité** (`reports/sbom/pip_audit.txt`) |

Aucun CVE, donc aucun score EPSS à exploiter aujourd'hui. Les dépendances obsolètes sont donc priorisées selon
leur exposition : d'abord ce qui tourne en production et traite des données non fiables, puis l'outillage.
Quand un CVE apparaîtra, l'ordre sera : atteignable (Semgrep reachability) puis EPSS décroissant, puis CVSS.

### Dépendances obsolètes ou à risque, par priorité

| Priorité | Dépendance | Version | Dernière | Exposition | Action |
|---|---|---|---|---|---|
| P1 | `bandit`, `pip-audit` | non épinglée | 1.9.4 / 2.10.1 | Outils de CI : une version compromise publiée sur PyPI s'exécute dans le pipeline | Épingler la version (et idéalement le hash `--require-hashes`) |
| P1 | dépendances transitives | non verrouillées | - | Seules les 14 directes sont épinglées : starlette, cryptography, anyio... sont résolues à chaque installation, et invisibles pour Semgrep | Générer un fichier verrouillé avec hashes (`pip-compile --generate-hashes` ou `uv lock`) |
| P2 | `fastapi` | 0.142.2 | 0.165.0 | Exposée à Internet, 23 versions mineures de retard (correctifs Starlette) | Monter de version (PR Dependabot existante) |
| P2 | `uvicorn` | 0.54.0 | 0.55.0 | Serveur HTTP frontal | Monter de version |
| P2 | `sqlalchemy` | 2.1.1 | 2.1.9 | Accès base, 8 correctifs | Monter de version (PR Dependabot) |
| P2 | `pydantic` | 2.13.5 | 2.14.4 | Validation des entrées | Monter de version (PR Dependabot) |
| P3 | `email-validator` | 2.3.0 | 2.4.0 | Validation de l'inscription | Monter de version |
| P4 | `pytest`, `httpx`, `reportlab`, `locust`, `schemathesis` | 9.1.1, 0.28.1, 5.0.1, 2.47.0, 4.34.1 | 9.2.0, 0.29.0, 5.1.3, 2.48.0, 4.34.4 | Développement uniquement, absentes de l'image de production | Mise à jour groupée Dependabot |
| OK | `argon2-cffi`, `pyjwt` | 25.1.0, 2.15.1 | à jour | Cryptographie | - |

### Licences (Supply Chain / Dependencies)

| Licence | Dépendances | Type | Contrainte |
|---|---|---|---|
| MIT | fastapi, sqlalchemy, pydantic, argon2-cffi, pyjwt, pytest, locust, schemathesis | Permissive | Conserver la mention de copyright |
| BSD-3-Clause | uvicorn, httpx | Permissive | Mention de copyright, pas d'usage du nom des auteurs |
| Unlicense | email-validator | Domaine public | Aucune |
| « non-standard » (ReportLab Open Source License, de type BSD) | reportlab | Permissive | Non reconnue par Semgrep : à valider manuellement ; outil de génération du rapport uniquement |
| Non disponible (version non épinglée) | bandit, pip-audit | Apache-2.0 d'après PyPI | Permissive ; outils de CI non distribués |

**Aucune licence copyleft (GPL, AGPL, LGPL)** : rien n'oblige à publier le code de ToutBet'. L'AGPL serait
la plus dangereuse pour une API exposée en ligne ; elle est à bloquer dans la politique de licences Semgrep.

### SBOM

Export CycloneDX 1.7 JSON depuis Semgrep : `reports/sbom/sbom_cyclonedx_1.7.json` (14 composants), à joindre
en annexe du rapport.

## Étape 3 - Pipeline CI et secrets

### Pipeline CI

Fichier : [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), déclenché à chaque `push` et `pull_request`.

| Job | Contrôle | Point de contrôle |
|---|---|---|
| `tests` | Tests unitaires (user stories + abuse stories), SAST bandit, audit pip-audit | C7, C8, C9 |
| `secrets` | gitleaks sur tout l'historique | C10 |
| `e2e` (nouveau) | Démarre uvicorn 4 workers puis rejoue les 20 abuse stories en HTTP (`tests/e2e`) ; journal serveur et rapport JUnit conservés 14 jours | C7 |

Durcissement du job `e2e` : actions épinglées par SHA, `permissions: contents: read` au niveau du workflow,
`persist-credentials: false` (le jeton GitHub n'est pas laissé sur le disque du runner), délai maximal de 15 min.
Vérifié en local (20 tests passés) et par `semgrep --config p/github-actions --config p/secrets` (0 alerte).

Les secrets du job `e2e` sont **éphémères** : trois valeurs aléatoires (`openssl rand -hex 32`) générées au début
de l'étape et gardées dans ce seul shell. Elles ne passent ni par `GITHUB_ENV`, ni par le journal, ni par un
fichier, et n'existent plus à la fin du run. Aucun secret GitHub n'est donc nécessaire pour tester, et une PR
venant d'un fork peut exécuter les tests sans accéder à un secret réel.

### Stratégie des secrets

Secrets de l'application : `TOUTBET_JWT_SECRET` (signature des JWT), `TOUTBET_AUDIT_KEY` (HMAC du journal d'audit
et des reçus), `TOUTBET_PSP_WEBHOOK_SECRET` (vérification des webhooks PSP), et en production l'URL PostgreSQL avec
son mot de passe et les clés API PSP/KYC.

**Principe : le pipeline ne connaît jamais la valeur des secrets de production ; il transmet seulement le droit
de les lire.**

#### Définition par le pipeline de déploiement continu (non réalisé)

| Environnement | Où vit le secret | Comment le pipeline l'utilise |
|---|---|---|
| CI (tests) | Nulle part : généré à chaque run | Voir ci-dessus |
| Préproduction / production | Coffre de secrets (HashiCorp Vault ou AWS Secrets Manager / GCP Secret Manager), un chemin par environnement | Le job de déploiement s'authentifie au coffre par **OIDC GitHub** (`permissions: id-token: write`) : jeton signé par GitHub, valable quelques minutes, accepté seulement pour ce dépôt, la branche `main` et l'environnement GitHub `production` (relecteur obligatoire, atelier 4). Aucune clé longue durée n'est stockée dans GitHub Secrets. |

- Le pipeline ne lit pas la valeur des secrets : il déploie l'image signée et attribue au service une identité
  (compte de service / rôle IAM) autorisée à lire `toutbet/<environnement>/*`, en lecture seule.
- Création et rotation : faites dans le coffre par le responsable sécurité, jamais en CI. Valeurs générées
  aléatoirement (>= 32 octets), rotation tous les 90 jours et immédiate en cas de fuite. Une rotation de la clé
  JWT déconnecte les utilisateurs (jetons de 15 min) ; la clé d'audit est versionnée pour pouvoir encore
  vérifier les anciens maillons.
- Séparation : secrets distincts par environnement ; un développeur n'a accès qu'à ceux de développement
  (`.env` local, non versionné, `.env.example` sans valeur).
- Traçabilité : chaque lecture est journalisée par le coffre (qui, quand, quelle version).

#### Récupération par l'application

1. Au démarrage du conteneur, l'identité du service s'authentifie au coffre (Vault Agent, ou pilote CSI
   Secrets Store sous Kubernetes) et récupère les secrets.
2. Ils sont injectés en **variables d'environnement** du processus (ou fichiers en mémoire `tmpfs`), jamais
   écrits dans l'image, le dépôt ou les journaux.
3. L'application les lit uniquement dans `app/config.py` (`_required`) et **refuse de démarrer** si un secret
   manque ou fait moins de 32 caractères : pas de valeur par défaut qui passerait inaperçue en production.
4. Les secrets ne sont jamais renvoyés par l'API ni journalisés (règle Semgrep maison `toutbet-logging`,
   atelier 4) ; gitleaks en CI bloque tout secret commité par erreur.
5. Rotation : redémarrage progressif des instances après mise à jour dans le coffre, sans modifier le code ni
   l'image.
