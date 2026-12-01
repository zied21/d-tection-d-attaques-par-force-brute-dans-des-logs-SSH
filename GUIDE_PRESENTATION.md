# Guide complet de présentation — Mini-projet SSH Brute-Force Detector

Ce document explique **tout le projet** : objectif, fonctionnement, code, algorithmes, résultats réels, limites et déroulé de démonstration. Il est conçu pour te permettre de présenter le projet avec confiance.

---

## 1. Résumé rapide (à dire en 30 secondes)

> Ce projet est un outil Python défensif qui analyse un fichier de logs SSH. Il lit les logs ligne par ligne, extrait les événements d’authentification avec des expressions régulières, détecte des comportements suspects (force brute, énumération d’utilisateurs, compromission suspecte), calcule des statistiques, génère des graphiques et produit un rapport Markdown automatique. Le projet inclut aussi des tests pytest, un audit de sécurité Bandit et une analyse critique.

---

## 2. Contexte et objectif

### Contexte
On se place dans un **SOC** (Security Operations Center, centre opérationnel de sécurité). Un serveur SSH a été exposé sur Internet. On dispose de ses journaux d’authentification et on veut identifier des tentatives d’intrusion.

### Objectif
Développer un outil Python qui :
- parse des logs SSH bruts ;
- détecte des activités suspectes ;
- produit un rapport exploitable par une équipe sécurité.

### Contrainte importante
Le projet est **entièrement défensif** : on analyse des données existantes. Aucune attaque, aucun scan réseau, aucune connexion offensive.

---

## 3. Données utilisées

### Fichier principal
- `data/SSH_2k.log` : ~2000 lignes, dataset Loghub (logs réels anonymisés).

### Format typique
```text
Dec 10 06:55:46 LabSZ-server sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
Dec 10 07:08:28 LabSZ-server sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2
```

### Particularités du dataset
- **Pas d’année** dans les logs : on choisit une année explicite `2025` (`LOG_YEAR` dans `src/models.py`) pour construire des `datetime`. Ce choix est documenté.
- **Lignes non pertinentes** : certaines lignes ne sont pas des événements d’authentification ciblés (PAM, reverse DNS, préludes, etc.). Elles doivent être ignorées proprement et comptabilisées.
- **Lignes mal formées** : ne doivent jamais faire planter le programme.

---

## 4. Architecture du projet

```text
ssh-brute-force-detector/
├── data/
│   └── SSH_2k.log
├── src/
│   ├── __init__.py
│   ├── models.py        # Modèles de données : EventType, LogEntry, LOG_YEAR
│   ├── parser.py        # Lecture + regex + parsing ligne par ligne
│   ├── detectors.py     # Alert, Severity, Detector ABC, 3 détecteurs
│   ├── engine.py        # Exécution des détecteurs et tri des alertes
│   ├── statistics.py    # Pandas + graphiques matplotlib
│   └── report.py        # SHA-256 + génération du rapport Markdown
├── tests/
│   ├── test_parser.py
│   ├── test_bruteforce.py
│   ├── test_enumeration.py
│   └── test_compromise.py
├── reports/
│   ├── figures/
│   │   ├── top_ips_failures.png
│   │   └── hourly_attempts.png
│   ├── report.md
│   └── bandit_report.txt
├── main.py              # Point d’entrée CLI
├── requirements.txt
├── README.md
├── analyse_critique.md
└── GUIDE_PRESENTATION.md
```

### Rôle de chaque module

| Fichier | Rôle |
|---|---|
| `src/models.py` | Définit les types d’événements et la structure d’un log parsé. |
| `src/parser.py` | Lit le fichier, applique les regex, crée des `LogEntry`, compte les lignes. |
| `src/detectors.py` | Contient les règles de détection et le format d’alerte. |
| `src/engine.py` | Orchestre les détecteurs et trie les alertes. |
| `src/statistics.py` | Calcule les indicateurs et génère les graphiques. |
| `src/report.py` | Calcule le SHA-256 et écrit `report.md`. |
| `main.py` | Relie tout : CLI → parsing → détection → stats → rapport. |

---

## 5. Flux d’exécution (ce qui se passe quand on lance le programme)

Commande :

```bash
python main.py data/SSH_2k.log --threshold 5 --window 10 --users 5
```

### Pipeline

1. **`main.py` parse les arguments CLI** avec `argparse` et valide les valeurs.
2. **`LogParser` lit le fichier** ligne par ligne avec `pathlib` et un générateur `yield`.
3. Chaque ligne est analysée par regex :
   - si reconnue → création d’un `LogEntry` ;
   - si mal formée/non pertinente → ignorée, compteur incrémenté.
4. Les entrées sont passées au **`DetectionEngine`**, qui exécute les 3 détecteurs.
5. **`StatsAnalyzer`** construit un DataFrame pandas et calcule les statistiques.
6. **`StatsAnalyzer.generate_charts()`** crée 2 graphiques PNG.
7. **`ReportGenerator`** calcule le SHA-256 du log en lecture par blocs et génère `reports/report.md`.
8. **`main.py` affiche un résumé** console.

> Note technique honnête : le parser lit le fichier ligne par ligne sans charger tout le fichier en mémoire. Ensuite, `main.py` matérialise les `LogEntry` reconnus dans une liste (`list(parser.parse())`) pour pouvoir faire détection, statistiques et rapport. Le gros fichier brut n’est pas chargé entièrement en une seule chaîne.

---

## 6. Étape 1 — Parsing et modélisation

### 6.1. `EventType` (Enum)

Défini dans `src/models.py`. Représente le type d’événement :

- `FAILED_PASSWORD` : échec de mot de passe pour un utilisateur existant.
- `INVALID_USER` : échec pour un utilisateur invalide.
- `ACCEPTED_PASSWORD` : connexion réussie.
- `DISCONNECTED_AUTH` : déconnexion pendant la phase d’authentification/preauth.
- `CONNECTION_CLOSED` : connexion fermée par une IP/utilisateur en authentification.
- `OTHER` : prévu par le modèle (non utilisé comme sortie principale du parser actuel).

Les types `DISCONNECTED_AUTH` et `CONNECTION_CLOSED` sont des événements SSH pertinents présents dans le dataset ; ils sont reconnus et comptés.

### 6.2. `LogEntry` (dataclass immuable)

```python
@dataclass(frozen=True)
class LogEntry:
    timestamp: datetime
    ip: str
    username: str
    event_type: EventType
```

- `frozen=True` = immuable : une fois créé, on ne modifie plus l’objet. C’est plus sûr et cohérent pour l’analyse.
- `is_failure` : propriété qui renvoie `True` pour `FAILED_PASSWORD` ou `INVALID_USER`.

### 6.3. `LogParser`

Fichier : `src/parser.py`.

#### Lecture
- Utilise `Path(log_path).open(...)`.
- Lit ligne par ligne dans une boucle `for raw_line in handle`.
- `yield entry` pour produire un générateur.

#### Regex
- `LOG_PATTERN` : extrait la date syslog (`Dec 10 06:55:46`), host, service `sshd`, pid, message.
- Regex spécifiques au message :
  - échec utilisateur invalide : `Failed password for invalid user ... from <ip> ...`
  - échec utilisateur valide : `Failed password for <user> from <ip> ...`
  - succès : `Accepted password for <user> from <ip> ...`
  - déconnexion auth : `Received disconnect ... [preauth]` / `Disconnected from authenticating user ...`
  - connexion fermée : `Connection closed by ... <ip> ...`

#### Année
Les logs n’ont pas d’année. On parse avec `LOG_YEAR = 2025` :

```python
datetime.strptime(f"{self.year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
```

#### Compteurs
Le parser maintient :
- `total_lines` : nombre total de lignes lues.
- `parsed_lines` : lignes reconnues comme événements.
- `ignored_lines` : lignes vides, mal formées ou non pertinentes.

Ces compteurs restent accessibles après parsing.

#### Robustesse
- Fichier absent → `FileNotFoundError`.
- Chemin non fichier → `ValueError`.
- Ligne non reconnue → `None`, comptée comme ignorée, pas d’arrêt du programme.

---

## 7. Étape 2 — Moteur de détection

### 7.1. `Severity` et `Alert`

Fichier : `src/detectors.py`.

- `Severity` : `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (IntEnum pour trier facilement).
- `Alert` contient : sévérité, type de règle, IP, nombre d’événements, début, fin, description.

### 7.2. `Detector` (classe abstraite)

```python
class Detector(ABC):
    @abstractmethod
    def detect(self, entries: list[LogEntry]) -> list[Alert]:
        ...
```

Cela rend le moteur **extensible** : pour ajouter une règle, on crée une nouvelle classe qui hérite de `Detector`.

### 7.3. `BruteForceDetector`

**But** : détecter une IP qui génère beaucoup d’échecs en peu de temps.

**Paramètres** :
- `threshold` = N (défaut 5)
- `window_minutes` = T (défaut 10)

**Logique** :
1. Trier les événements par timestamp.
2. Ne garder que les échecs (`entry.is_failure`).
3. Pour chaque IP, maintenir une `deque` des échecs dans la fenêtre.
4. Ajouter l’événement courant ; retirer à gauche les événements trop anciens (`< now - window`).
5. Si la taille de la fenêtre >= N, déclencher une alerte (une fois par épisode de dépassement).

**Pourquoi une deque ?**
- Ajout à droite : O(1)
- Suppression des anciens à gauche : O(1) amorti
- Chaque événement entre/sort au plus une fois → **O(E)**.

### 7.4. `UserEnumerationDetector`

**But** : détecter une IP qui teste beaucoup de noms d’utilisateurs différents.

**Paramètres** :
- `user_threshold` = K (défaut 5)
- `window_minutes` = T (défaut 10)

**Logique** :
1. Considérer les événements d’auth pertinents (échecs + succès).
2. Maintenir par IP une `deque` et un compteur `username -> occurrences`.
3. À l’expiration, décrémenter le compteur ; supprimer le username à 0.
4. Le nombre d’utilisateurs distincts = `len(counts)`.
5. Si distincts >= K, alerte.

**Point important** : on compte des **utilisateurs distincts**, pas le nombre total de tentatives. `root, root, root` ne compte que pour 1.

### 7.5. `CompromiseDetector`

**But** : détecter un succès suspect après plusieurs échecs récents depuis la **même IP**.

**Paramètres** :
- `failure_threshold` (défaut 3 dans la classe ; dans `main.py` on utilise `max(2, threshold // 2)`)
- `window_minutes` (défaut 10)

**Logique** :
1. Pour chaque IP, garder une `deque` d’échecs dans la fenêtre.
2. Sur un échec : ajouter à la deque.
3. Sur un succès `ACCEPTED_PASSWORD` : compter les échecs **strictement avant** le succès et dans la fenêtre.
4. Si >= seuil → alerte `CRITICAL`.
5. Vider la deque après alerte pour éviter des doublons liés au même burst.

**Pourquoi CRITICAL ?** Un succès après échecs peut indiquer qu’un attaquant a fini par trouver le bon mot de passe.

### 7.6. `DetectionEngine`

Fichier : `src/engine.py`.

- Reçoit une liste de détecteurs.
- Exécute chaque détecteur sur les entrées.
- Agrège toutes les alertes.
- Trie par : **sévérité décroissante**, puis date de début, puis fin, puis IP.

---

## 8. Étape 3 — Statistiques, visualisation, sécurité, rapport

### 8.1. Statistiques pandas (`src/statistics.py`)

`StatsAnalyzer` construit un DataFrame avec : timestamp, ip, username, event_type, is_failure, is_invalid_user.

Statistiques calculées :
1. **Top 10 IP par échecs** : `groupby(ip).size()` sur `is_failure == True`.
2. **Distribution horaire** : extraire l’heure (`0-23`), compter les tentatives.
3. **Usernames les plus ciblés** : `groupby(username).size()`.
4. **Proportion d’échecs sur utilisateurs invalides** : moyenne de `is_invalid_user` parmi les échecs.

### 8.2. Graphiques matplotlib

Deux graphiques générés dans `reports/figures/` :
- `top_ips_failures.png` : barres horizontales, top 10 IP par échecs.
- `hourly_attempts.png` : barres par heure (0-23).

Chaque graphe a un titre, des axes étiquetés, des unités lisibles.

### 8.3. SHA-256 (`src/report.py`)

```python
digest = hashlib.sha256()
with file_path.open("rb") as handle:
    for chunk in iter(lambda: handle.read(8192), b""):
        digest.update(chunk)
```

- Lecture **par blocs** : le fichier n’est pas chargé entier en mémoire.
- Hash inclus dans `report.md` pour traçabilité/intégrité de la preuve analysée.

### 8.4. Rapport automatique

`ReportGenerator.generate(...)` produit un Markdown contenant :
- résumé numérique ;
- compteurs lignes lues/reconnues/ignorées ;
- empreinte SHA-256 ;
- date/heure d’analyse ;
- année utilisée (`LOG_YEAR`) ;
- alertes classées par gravité ;
- tableaux statistiques ;
- graphiques ;
- 3 recommandations de remédiation.

### 8.5. Recommandations (à savoir expliquer)

1. **Authentification par clé SSH** : plus résistante à la force brute que les mots de passe.
2. **Désactiver le login root direct** : réduit la surface d’attaque ; l’attaquant doit trouver un user puis élever ses privilèges.
3. **Bloquer automatiquement les IP suspectes** (Fail2ban/firewall) : limite la vitesse des attaques et réduit le bruit.

### 8.6. Audit Bandit

Commande :

```bash
python -m bandit -r src/ -f txt -o reports/bandit_report.txt
```

Résultat : **No issues identified**. Deux faux positifs B105 (Bandit pensait que `failed_password`/`accepted_password` étaient des secrets hardcodés) ont été supprimés avec `#nosec B105` car ce sont des libellés d’énumération, pas des secrets.

### 8.7. Bonnes pratiques respectées

- Pas de secrets en dur.
- Pas de chemins absolus imposés.
- Pas de `eval()`, `exec()`, `subprocess(shell=True)`.
- Validation des arguments CLI (`positive_int`).
- Gestion des erreurs fichier (`FileNotFoundError`, `OSError`, `ValueError`).
- Lecture fichier par blocs/générateur.

---

## 9. Tests

### Lancer les tests

```bash
python -m pytest -v
```

### Résultat actuel
**22 tests passés**.

### Couverture par fichier

| Fichier | Ce qu’il teste |
|---|---|
| `tests/test_parser.py` | Parsing des 3 types principaux, lignes mal formées, compteurs, fichier manquant, timestamp/année/missing info. |
| `tests/test_bruteforce.py` | Cas positif, négatif, borne, expiration fenêtre glissante, succès ignorés. |
| `tests/test_enumeration.py` | Cas positif, négatif, borne, répétition même username non comptée, expiration fenêtre. |
| `tests/test_compromise.py` | Cas positif, négatif, borne, même IP/failures avant succès, expiration fenêtre. |

---

## 10. Résultats réels sur `SSH_2k.log`

Ces résultats ont été obtenus par exécution réelle :

```bash
python main.py data/SSH_2k.log --threshold 5 --window 10 --users 5
```

| Indicateur | Valeur |
|---|---:|
| Lignes lues | 2000 |
| Lignes reconnues | 1022 |
| Lignes ignorées | 978 |
| Événements analysés | 1022 |
| Échecs d’authentification | 519 |
| Connexions acceptées | 1 |
| Proportion échecs utilisateurs invalides | 25.82% |
| Alertes totales | 15 |
| Brute Force MEDIUM | 10 |
| User Enumeration MEDIUM | 5 |
| Compromise CRITICAL | 0 |

### Top 5 IP (échecs)
| IP | Échecs |
|---|---:|
| 183.62.140.253 | 286 |
| 187.141.143.180 | 80 |
| 103.99.0.122 | 46 |
| 112.95.230.3 | 26 |
| 185.190.58.151 | 17 |

### Pourquoi 978 lignes ignorées ?
Ce n’est pas une erreur. Elles sont ignorées proprement et comptabilisées. Exemples typiques :
- `pam_unix(...)` : messages PAM techniques, souvent redondants avec `Failed password`.
- `Invalid user ...` (prélude) : redondant avec le `Failed password for invalid user ...` qui suit.
- `reverse mapping ... POSSIBLE BREAK-IN ATTEMPT!` : message DNS/preauth, pas un événement auth au format retenu.
- `Disconnecting: Too many authentication failures ...` : pertinent sécurité, mais pas d’IP extractible dans ce format de message.
- `Did not receive identification string ...` : preauth.
- Quelques cas rares : `PAM service...`, `fatal: Write failed...`, déconnexion non preauth.

Un correctif a été fait pendant la validation : le parser accepte maintenant les espaces variables dans les messages `Failed/Accepted password`, ce qui a permis de récupérer une ligne réelle avec double espace (`invalid user  0101`).

### Pourquoi 0 alerte de compromission ?
Il n’y a qu’**une seule connexion acceptée** dans le dataset : `fztu` depuis `119.137.62.142` à `2025-12-10 09:32:20`. Cette IP n’a **aucun échec précédent** dans les événements analysés. La règle `CompromiseDetector` exige des échecs antérieurs depuis la même IP dans la fenêtre avant le succès. Donc 0 alerte CRITICAL est correct.

---

## 11. Analyse critique (ce qu’il faut savoir défendre)

### Faux positifs possibles
- **NAT / proxy partagé** : plusieurs utilisateurs légitimes derrière une même IP publique → leurs échecs peuvent s’additionner.
- **Erreur humaine** : un utilisateur qui oublie son mot de passe peut dépasser un seuil.
- **Script mal configuré** : service automatisé avec ancien mot de passe.

### Faux négatifs possibles
- **Attaque lente** : l’attaquant espace les tentatives au-delà de la fenêtre.
- **Attaque distribuée** : botnet avec beaucoup d’IP, chacune sous le seuil.
- **Identifiants déjà volés** : succès sans échecs préalables → pas détecté par CompromiseDetector.
- **Formats non couverts** : variation de logs non reconnue par les regex.

### Limites
- Analyse hors ligne (pas temps réel).
- Corrélation principalement par IP.
- Seuils statiques.
- Les `LogEntry` reconnus sont gardés en mémoire pour analyse complète (acceptable pour 2k lignes, à optimiser pour très gros volumes).

### Améliorations possibles
- Suivi temps réel (`tail -f`), alerting.
- Seuils adaptatifs / baselines.
- Corrélation par ASN, géolocalisation, réputation IP.
- Intégration réponse active (Fail2ban/firewall).
- Support de formats de logs supplémentaires.

---

## 12. Comment lancer le projet (démo)

### Installation
```powershell
cd "C:\Users\zied\Desktop\ISI\projet python"
python -m pip install -r requirements.txt
```

### Analyse
```powershell
python main.py data/SSH_2k.log --threshold 5 --window 10 --users 5
```

### Tests
```powershell
python -m pytest -v
```

### Audit sécurité
```powershell
python -m bandit -r src/ -f txt -o reports/bandit_report.txt
```

### Fichiers à montrer pendant la démo
- `src/parser.py` : générateur + regex + compteurs.
- `src/detectors.py` : `deque`, fenêtre glissante, 3 règles.
- `reports/report.md` : résultat final.
- `reports/figures/` : graphiques.
- `reports/bandit_report.txt` : audit propre.

---

## 13. Plan de présentation oral (5–8 minutes)

1. **Contexte (30s)** : SOC, logs SSH exposés, outil défensif.
2. **Entrée (30s)** : `SSH_2k.log`, format, pas d’année, lignes ignorées.
3. **Architecture (1 min)** : modules et rôles.
4. **Parsing (1 min)** : `pathlib`, générateur, regex, `LogEntry` immuable, `EventType`, compteurs.
5. **Détection (2 min)** : 3 détecteurs, fenêtre glissante `deque`, complexité O(E), `DetectionEngine`.
6. **Analyse & rapport (1 min)** : pandas, 2 graphiques, SHA-256 par blocs, rapport Markdown, 3 recommandations.
7. **Qualité (1 min)** : 22 tests pytest, Bandit, bonnes pratiques.
8. **Résultats & limites (1 min)** : chiffres réels, 978 ignorées expliquées, 0 compromission justifiée, NAT/faux positifs/faux négatifs.

---

## 14. Questions probables du jury (avec réponses courtes)

**Q : Pourquoi un générateur `yield` ?**  
R : Pour lire le fichier ligne par ligne et éviter de charger tout le fichier brut en mémoire. C’est plus efficace pour les gros logs.

**Q : Pourquoi `@dataclass(frozen=True)` ?**  
R : Pour avoir un objet simple, lisible et immuable. On évite les modifications accidentelles des événements parsés.

**Q : Pourquoi `deque` ?**  
R : Elle permet d’ajouter à droite et retirer les anciens à gauche en O(1), idéal pour une fenêtre glissante. Chaque événement est traité au plus une fois.

**Q : Comment vous gérez les lignes mal formées ?**  
R : Elles ne font pas planter le programme : le parser retourne `None`, incrémente `ignored_lines`, et continue.

**Q : Pourquoi il y a 978 lignes ignorées ?**  
R : Ce sont surtout des messages PAM, des préludes `Invalid user`, du reverse DNS, ou des messages preauth non représentés comme événements d’auth dans notre modèle. Ils sont comptabilisés, pas perdus silencieusement.

**Q : Pourquoi 0 alerte de compromission ?**  
R : Il y a une seule connexion réussie dans le dataset, et l’IP correspondante n’a aucun échec précédent. La règle exige échecs + succès pour la même IP dans la fenêtre.

**Q : Pourquoi l’année 2025 ?**  
R : Les logs Loghub n’incluent pas l’année. On a choisi 2025 explicitement et on l’a documenté pour rendre la conversion en `datetime` déterministe.

**Q : Bandit a trouvé des problèmes ?**  
R : Deux faux positifs B105 sur des libellés d’enum, pas des mots de passe réels. Ils ont été justifiés avec `#nosec B105`; l’audit final ne remonte aucune issue.

**Q : Quelles sont les limites principales ?**  
R : Faux positifs (NAT), faux négatifs (attaques lentes/distribuées), seuils statiques, analyse hors ligne, dépendance au format de log.

---

## 15. Commandes utiles de vérification

```powershell
# Structure
Get-ChildItem -Recurse -File | Where-Object { $_.FullName -notmatch '__pycache__|\.pytest_cache' }

# Tests
python -m pytest -v

# Exécution sur le vrai dataset
python main.py data/SSH_2k.log --threshold 5 --window 10 --users 5

# Audit sécurité
python -m bandit -r src/ -f txt -o reports/bandit_report.txt
```