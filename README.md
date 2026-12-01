# Mini-projet : Détection d'attaques par force brute dans des logs SSH

## Description

Ce projet implémente un outil Python défensif d'analyse de logs SSH. Il lit un fichier de logs ligne par ligne, extrait les événements d'authentification pertinents, détecte des activités suspectes (force brute, énumération d'utilisateurs, compromission suspecte), calcule des statistiques, génère des graphiques et produit un rapport Markdown automatique.

Le projet est conçu pour un usage académique et n'effectue **aucune** opération réseau offensive.

## Objectifs

- Parser des logs SSH avec `re` et `pathlib`.
- Modéliser les événements avec une dataclass immuable et une énumération.
- Détecter des comportements suspects via des règles modulaires.
- Produire des statistiques et visualisations avec `pandas` et `matplotlib`.
- Calculer l'empreinte SHA-256 du fichier analysé.
- Générer un rapport automatique et un audit de sécurité Bandit.

## Architecture du projet

```text
ssh-brute-force-detector/
│
├── data/
│   └── SSH_2k.log                  # Jeu de données (à fournir)
│
├── src/
│   ├── __init__.py
│   ├── models.py                   # LogEntry, EventType, LOG_YEAR
│   ├── parser.py                   # LogParser, lecture ligne par ligne (yield)
│   ├── detectors.py                # Alert, Detector, règles de détection
│   ├── engine.py                   # DetectionEngine
│   ├── statistics.py               # Analyse pandas + graphiques matplotlib
│   └── report.py                   # SHA-256, génération rapport Markdown
│
├── tests/
│   ├── test_parser.py
│   ├── test_bruteforce.py
│   ├── test_enumeration.py
│   └── test_compromise.py
│
├── reports/
│   ├── figures/
│   ├── report.md                   # Rapport généré
│   └── bandit_report.txt           # Résultat Bandit
│
├── main.py                         # Point d'entrée CLI
├── requirements.txt
├── README.md
└── analyse_critique.md
```

## Installation

Prérequis : Python 3.10+ recommandé.

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# Linux/macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

## Dépendances

Dépendances externes (voir `requirements.txt`) :

- `pandas` : analyse statistique.
- `matplotlib` : visualisations.
- `pytest` : tests unitaires.
- `bandit` : audit de sécurité statique.

Modules standard utilisés : `argparse`, `pathlib`, `re`, `dataclasses`, `enum`, `abc`, `collections`, `datetime`, `hashlib`.

## Exécution

Commande principale :

```bash
python main.py data/SSH_2k.log --threshold 5 --window 10 --users 5
```

### Paramètres CLI

- `logfile` (positionnel) : chemin du fichier de logs SSH.
- `--threshold` : nombre d'échecs pour détecter une force brute (défaut : 5, entier >= 1).
- `--window` : fenêtre glissante en minutes pour les détections temporelles (défaut : 10, entier >= 1).
- `--users` : nombre d'utilisateurs distincts pour l'énumération (défaut : 5, entier >= 1).
- `--output` : chemin du rapport Markdown (défaut : `reports/report.md`).

Les valeurs invalides sont rejetées avec un message d'erreur.

## Règles de détection

### 1. Force brute (`BruteForceDetector`)

- Déclenchement : même IP avec au moins `N` échecs d'authentification dans une fenêtre glissante de `T` minutes.
- `N` = `--threshold`, `T` = `--window`.
- Les connexions acceptées ne sont pas comptées comme échecs.
- Implémentation efficace avec `collections.deque` (événements expirés supprimés avant évaluation).

### 2. Énumération d'utilisateurs (`UserEnumerationDetector`)

- Déclenchement : même IP tente au moins `K` noms d'utilisateur **distincts** dans la fenêtre.
- `K` = `--users`.
- Les répétitions du même nom d'utilisateur ne gonflent pas le compteur.

### 3. Compromission suspecte (`CompromiseDetector`)

- Déclenchement : connexion acceptée depuis une IP ayant généré plusieurs échecs **avant** la réussite, dans la fenêtre précédente.
- Seuil par défaut : `max(2, threshold // 2)` échecs, fenêtre `--window`.
- Gravité : `CRITICAL`.

## Tests

Lancer tous les tests :

```bash
pytest -v
```

Les tests couvrent le parsing (types d'événements, lignes malformées, compteurs, horodatage), chaque détecteur (positif, négatif, seuil/borne) et le comportement de fenêtre glissante.

## Rapport et sorties

- Rapport Markdown : `reports/report.md` (ou chemin `--output`).
- Graphiques : `reports/figures/top_ips_failures.png`, `reports/figures/hourly_attempts.png`.
- Audit Bandit : `reports/bandit_report.txt`.

Le rapport inclut : résumé numérique, compteurs de lignes, statistiques, empreinte SHA-256, date/heure d'analyse, alertes par gravité, graphiques et recommandations.

## Hypothèse sur l'année

Les logs SSH du dataset Loghub ne contiennent pas l'année. Le projet utilise une année explicite **2025** (`LOG_YEAR` dans `src/models.py`) pour construire les objets `datetime`. Ce choix est documenté dans le code et le rapport généré.

## Audit de sécurité

Exécuter Bandit :

```bash
bandit -r src/ -f txt -o reports/bandit_report.txt
```

Le rapport Bandit doit être conservé dans `reports/bandit_report.txt`. Toute alerte restante doit être corrigée ou justifiée.
