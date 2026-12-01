# Rapport d'analyse SSH - Détection d'attaques par force brute

## 1. Résumé numérique

- **Fichier analysé** : `data/SSH_2k.log`
- **Date et heure d'analyse** : 2026-11-30 23:40:58+01:00
- **Empreinte SHA-256** : `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`
- **Année utilisée pour les horodatages** : 2025 (les logs Loghub ne contiennent pas l'année ; choix explicite documenté)
- **Lignes lues** : 2000
- **Lignes reconnues** : 1022
- **Lignes ignorées** : 978
- **Événements d'authentification analysés** : 1022
- **Échecs d'authentification** : 520
- **Connexions acceptées** : 1
- **Proportion d'échecs sur utilisateurs invalides** : 25.96%

## 2. Alertes par gravité

- LOW : 0
- MEDIUM : 15
- HIGH : 0
- CRITICAL : 0

### Détail des alertes

| severity | rule_type | ip | event_count | start | end | description |
| --- | --- | --- | --- | --- | --- | --- |
| MEDIUM | Brute Force | 112.95.230.3 | 5 | 2025-12-10 07:27:52 | 2025-12-10 07:28:03 | 112.95.230.3 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | Brute Force | 123.235.32.19 | 5 | 2025-12-10 07:32:27 | 2025-12-10 07:34:10 | 123.235.32.19 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | Brute Force | 5.188.10.180 | 5 | 2025-12-10 08:24:35 | 2025-12-10 08:25:11 | 5.188.10.180 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | User Enumeration | 5.188.10.180 | 5 | 2025-12-10 08:24:35 | 2025-12-10 08:26:00 | 5.188.10.180 attempted authentication with 5 distinct usernames within 10 minutes. |
| MEDIUM | Brute Force | 185.190.58.151 | 5 | 2025-12-10 09:07:58 | 2025-12-10 09:09:42 | 185.190.58.151 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | Brute Force | 103.99.0.122 | 5 | 2025-12-10 09:11:21 | 2025-12-10 09:11:34 | 103.99.0.122 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | User Enumeration | 103.99.0.122 | 5 | 2025-12-10 09:11:21 | 2025-12-10 09:11:34 | 103.99.0.122 attempted authentication with 5 distinct usernames within 10 minutes. |
| MEDIUM | Brute Force | 187.141.143.180 | 5 | 2025-12-10 09:12:48 | 2025-12-10 09:13:10 | 187.141.143.180 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | User Enumeration | 187.141.143.180 | 5 | 2025-12-10 09:12:48 | 2025-12-10 09:17:12 | 187.141.143.180 attempted authentication with 5 distinct usernames within 10 minutes. |
| MEDIUM | Brute Force | 60.2.12.12 | 5 | 2025-12-10 10:04:54 | 2025-12-10 10:05:22 | 60.2.12.12 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | Brute Force | 119.4.203.64 | 5 | 2025-12-10 10:14:01 | 2025-12-10 10:14:10 | 119.4.203.64 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | Brute Force | 183.62.140.253 | 5 | 2025-12-10 10:54:29 | 2025-12-10 10:54:37 | 183.62.140.253 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | User Enumeration | 183.62.140.253 | 5 | 2025-12-10 10:54:29 | 2025-12-10 10:55:43 | 183.62.140.253 attempted authentication with 5 distinct usernames within 10 minutes. |
| MEDIUM | Brute Force | 103.99.0.122 | 5 | 2025-12-10 11:03:39 | 2025-12-10 11:03:56 | 103.99.0.122 generated 5 failed authentication attempts within 10 minutes. |
| MEDIUM | User Enumeration | 103.99.0.122 | 5 | 2025-12-10 11:03:39 | 2025-12-10 11:03:56 | 103.99.0.122 attempted authentication with 5 distinct usernames within 10 minutes. |

## 3. Analyse statistique

### Top 10 des adresses IP avec le plus d'échecs

| ip | failures |
| --- | --- |
| 183.62.140.253 | 286 |
| 187.141.143.180 | 80 |
| 103.99.0.122 | 46 |
| 112.95.230.3 | 26 |
| 5.188.10.180 | 18 |
| 185.190.58.151 | 17 |
| 123.235.32.19 | 7 |
| 119.4.203.64 | 6 |
| 52.80.34.196 | 5 |
| 60.2.12.12 | 5 |

### Distribution horaire des tentatives d'authentification

| hour | attempts |
| --- | --- |
| 0 | 0 |
| 1 | 0 |
| 2 | 0 |
| 3 | 0 |
| 4 | 0 |
| 5 | 0 |
| 6 | 2 |
| 7 | 88 |
| 8 | 44 |
| 9 | 258 |
| 10 | 340 |
| 11 | 290 |
| 12 | 0 |
| 13 | 0 |
| 14 | 0 |
| 15 | 0 |
| 16 | 0 |
| 17 | 0 |
| 18 | 0 |
| 19 | 0 |
| 20 | 0 |
| 21 | 0 |
| 22 | 0 |
| 23 | 0 |

### Utilisateurs les plus ciblés

| username | attempts |
| --- | --- |
| unknown | 501 |
| root | 370 |
| admin | 44 |
| oracle | 6 |
| support | 6 |
| test | 5 |
| uucp | 5 |
| user | 4 |
| 1234 | 3 |
| ftp | 3 |

## 4. Graphiques

![top_ips_failures](figures/top_ips_failures.png)
![hourly_attempts](figures/hourly_attempts.png)

## 5. Recommandations de remédiation

1. **Authentification SSH par clés plutôt que par mot de passe** : les clés cryptographiques sont beaucoup plus résistantes aux attaques par force brute et au credential stuffing que les mots de passe, surtout lorsqu'ils sont faibles ou réutilisés.
2. **Désactiver la connexion directe de l'utilisateur root** : interdire l'accès SSH direct à `root` réduit la surface d'attaque en obligeant l'attaquant à deviner un nom d'utilisateur valide avant de tenter une élévation de privilèges contrôlée.
3. **Bloquer automatiquement les adresses IP répétitivement suspectes** : des mécanismes comme Fail2ban ou des règles firewall temporaires limitent la vitesse des attaques, réduisent le bruit dans les logs et rendent les campagnes de force brute beaucoup moins efficaces.

## 6. Limites

Cette analyse repose sur un fichier statique. Les seuils peuvent produire des faux positifs (par exemple NAT partagé) ou des faux négatifs (attaques lentes/distribuées). Voir `analyse_critique.md` pour la discussion détaillée.
