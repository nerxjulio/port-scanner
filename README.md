# Port Scanner — Java

Scanner de ports TCP multithreadé (= utilise plusieurs fils d'exécution en parallèle pour aller vite) écrit en Java from scratch.

## Fonctionnalités
- Scan d'une plage d'IPs (ex: 192.168.1.1 → 192.168.1.254)
- Scan d'une plage de ports **ou d'un préréglage "ports courants"** (22 ports usuels : 21, 22, 80, 443, 3306, ...) pour un scan rapide sans taper de plage
- Scan en parallèle via `ExecutorService` (= gestionnaire de threads Java), avec un **ordre de ports aléatoire** à chaque scan (évite un balayage strictement séquentiel, trivialement repérable)
- Distingue les ports **fermés** (connexion activement refusée) des ports **filtrés** (aucune réponse dans le délai imparti → probablement bloqué par un pare-feu), comme le fait nmap
- Détection de bannière passive (SSH, FTP, SMTP, ...) **et sonde HTTP active** : si un port web ne dit rien spontanément, le scanner envoie une requête `HEAD /` minimale pour récupérer l'en-tête `Server`
- Nettoyage des bannières binaires (ex: handshake MySQL) pour un affichage lisible et un export CSV/JSON toujours valide
- Reconnaissance des services connus (22 → SSH, 80 → HTTP, 3306 → MySQL, ...)
- Validation des saisies (IP, ports, threads, timeout) avec re-demande en cas d'erreur au lieu de planter
- Garde-fou : confirmation demandée avant de lancer un scan de plus de 200 000 combinaisons IP × port
- Timeout et nombre de threads configurables
- **Export CSV ou JSON** horodaté (nom généré automatiquement pour ne jamais écraser un scan précédent)
- Barre de progression dans la console (rafraîchie sans spammer le terminal sur les gros scans)
- Sortie colorée dans un terminal interactif (désactivée automatiquement si la sortie est redirigée/pipée)
- **Mode ligne de commande** pour scripter des scans sans passer par les prompts interactifs
- Message d'avertissement si Ctrl+C interrompt un scan en cours

## Prérequis
- Java 17+

## Compiler et lancer

### Mode interactif
```bash
cd src
javac PortScanner.java
java PortScanner
```

Le programme demande :
- IP de départ (ex: `192.168.1.1`)
- IP de fin (ex: `192.168.1.254`)
- Sélection des ports : préréglage "ports courants" ou plage personnalisée (ex: `1` → `1024`)
- Nombre de threads (ex: `200`)
- Timeout par port en ms (ex: `300`)
- Export des résultats : `n` (aucun), `csv` ou `json`, avec possibilité de choisir le nom du fichier

### Mode ligne de commande (scriptable)
```bash
java PortScanner <ipDepart> <ipFin> <portDepart> <portFin> <nbThreads> <timeoutMs> [fichier.csv|fichier.json]
```

Le format d'export est déduit de l'extension du fichier (`.json` → JSON, sinon CSV).

Exemple :
```bash
java PortScanner 192.168.1.1 192.168.1.254 1 1024 200 300 scan_reseau.json
```

## Exemple de sortie
```
=== Résultats ===
192.168.1.1 : port 22 (SSH) OUVERT -> SSH-2.0-OpenSSH_8.2
192.168.1.1 : port 80 (HTTP) OUVERT -> Server: Apache/2.4.41

2 ouvert(s), 259990 fermé(s), 4 filtré(s) sur 260096 combinaisons scannées.
Temps total : 1m 12s (~3612 ports/s)
Résultats exportés dans : scan_192_168_1_1_a_192_168_1_254_20260822_171500.csv
```

## Avertissement légal
Cet outil est destiné uniquement à des fins éducatives et de test sur des réseaux dont vous avez l'autorisation explicite. Scanner des réseaux sans autorisation est illégal.

## Contexte
Projet réalisé pour apprendre Java en pratiquant la programmation réseau et le multithreading (= exécution simultanée de plusieurs tâches), dans le cadre d'un parcours en cybersécurité.
