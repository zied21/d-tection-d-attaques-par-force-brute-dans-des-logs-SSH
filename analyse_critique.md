# Analyse critique — Détection d'attaques par force brute dans des logs SSH

## 1. Justification des seuils de détection

Les seuils par défaut ont été choisis pour fournir un compromis simple et explicable dans un contexte pédagogique, tout en restant configurables via la ligne de commande.

- **Force brute — `--threshold 5`, `--window 10` minutes** : cinq échecs d'authentification depuis la même IP en dix minutes constituent un signal plausible de tentative automatisée, surtout sur un petit jeu de données comme SSH_2k.log. Un utilisateur légitime peut se tromper une ou deux fois, mais cinq échecs rapprochés sont moins fréquents. Le seuil reste ajustable selon le contexte (exposition du serveur, politique de mots de passe, volume normal).
- **Énumération d'utilisateurs — `--users 5`, fenêtre 10 minutes** : tenter cinq noms d'utilisateur distincts depuis la même IP dans une courte fenêtre suggère une exploration de comptes plutôt qu'une simple erreur de saisie. Le comptage porte sur les **utilisateurs distincts** pour éviter de surévaluer les tentatives répétées sur un même compte.
- **Compromission suspecte — `max(2, threshold // 2)` échecs puis succès, fenêtre 10 minutes** : une connexion réussie après plusieurs échecs récents depuis la même IP est un signal critique. Le seuil est volontairement plus bas que la force brute car la combinaison "échecs + succès" augmente la confiance dans un risque de compromission. La gravité CRITICAL permet de prioriser l'investigation.

Ces seuils ne sont pas universels : ils doivent être calibrés avec des données de production, le profil des utilisateurs et la sensibilité du service.

## 2. Faux positifs possibles

Les règles basées sur des seuils statiques peuvent générer des alertes injustifiées :

- **Passerelle NAT / proxy partagé** : plusieurs utilisateurs légitimes peuvent partager une même IP publique. Des erreurs de mot de passe indépendantes peuvent être agrégées et dépasser le seuil de force brute ou d'énumération. C'est le cas typique d'un réseau d'entreprise, d'un campus ou d'un FAI utilisant la traduction d'adresses.
- **Automatisation légitime** : scripts de sauvegarde, sondes de supervision, ou outils de déploiement mal configurés peuvent générer des échecs répétés après rotation de mot de passe.
- **Utilisateur ayant oublié son mot de passe** : une personne peut dépasser le seuil en essayant plusieurs variantes en peu de temps.
- **Fenêtre temporelle trop large** : une fenêtre de 10 minutes peut regrouper des incidents indépendants, surtout sur des serveurs très sollicités.

## 3. Faux négatifs possibles

Le système peut aussi manquer des attaques réelles :

- **Attaques lentes (low and slow)** : un attaquant qui espace ses tentatives au-delà de la fenêtre glissante évite le déclenchement.
- **Attaques distribuées** : un botnet peut répartir les tentatives sur de nombreuses IP, chacune restant sous le seuil.
- **Compromission sans échecs préalables** : si l'attaquant possède déjà des identifiants valides (phishing, fuite de base), la règle de compromission ne se déclenche pas.
- **Formats de logs non couverts** : des événements SSH pertinents mais absents des expressions régulières sont ignorés. Le parseur compte ces lignes comme ignorées, mais la détection associée est perdue.
- **Absence d'année dans les logs** : l'année est fixée arbitrairement à 2025. Ce choix n'affecte pas la détection interne sur un fichier homogène, mais peut poser problème lors de corrélations multi-fichiers ou à cheval sur une année.

## 4. Limitations de l'outil

- **Analyse hors ligne** : l'outil traite un fichier statique, pas un flux temps réel. Il ne bloque pas activement une attaque en cours.
- **Corrélation limitée à l'IP source** : les règles ne corrèlent pas par utilisateur ciblé, par ASN, par plage réseau, ou par empreinte de client.
- **Pas de connaissance du contexte** : le programme ne sait pas si une IP appartient à un VPN d'entreprise, à un administrateur connu, ou à une plage attendue.
- **Règles statiques** : les seuils fixes ne s'adaptent pas automatiquement au comportement normal observé.
- **Dépendance au format de log** : des variantes de configuration SSH/syslog peuvent réduire la couverture de parsing.
- **Mémoire pour les événements analysés** : le fichier n'est jamais chargé entièrement en mémoire pendant la lecture, mais la liste des `LogEntry` reconnus est conservée pour permettre détection, statistiques et rapport. Pour de très grands volumes, un pipeline en flux/agrégats incrémentaux serait préférable.

## 5. Améliorations possibles

- **Détection temps réel** : ingestion continue (tail/syslog/journald) avec alerting immédiat.
- **Seuils adaptatifs** : baser les seuils sur des statistiques historiques ou des modèles comportementaux.
- **Corrélation enrichie** : prendre en compte l'ASN, la géolocalisation, le user-agent SSH, les plages internes, ou la réputation IP.
- **Réponse active** : intégration avec Fail2ban, firewall, ou IAM pour blocage temporaire après validation.
- **Persistance et tableau de bord** : stocker les alertes dans une base et visualiser les tendances.
- **Support de formats supplémentaires** : journald JSON, logs cloud, formats OpenSSH variés, et normalisation via un schéma commun.
- **Évaluation formelle** : tester sur des jeux de données étiquetés pour mesurer précision, rappel, faux positifs et faux négatifs.