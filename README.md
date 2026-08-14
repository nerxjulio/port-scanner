# Port Scanner — Java

Scanner de ports TCP multithreadé (= utilise plusieurs fils d'exécution en parallèle pour aller vite) écrit en Java from scratch.

## Fonctionnalités
- Scan d'une plage d'IPs (ex: 192.168.1.1 → 192.168.1.254)
- Scan d'une plage de ports en parallèle via `ExecutorService` (= gestionnaire de threads Java)
- Détection de bannière (= essaie de lire ce que le service derrière le port renvoie)
- Timeout configurable
- Export des résultats en CSV
- Barre de progression dans la console

## Prérequis
- Java 17+

## Compiler et lancer
```bash
cd src
javac PortScanner.java
java PortScanner
```

Le programme demande :
- IP de départ (ex: `192.168.1.1`)
- IP de fin (ex: `192.168.1.254`)
- Plage de ports à scanner (ex: `1-1024`)
- Timeout en ms (ex: `200`)
- Nombre de threads (ex: `100`)

## Exemple de sortie
```
[OUVERT] 192.168.1.1:80 — Apache/2.4.41
[OUVERT] 192.168.1.1:22 — SSH-2.0-OpenSSH_8.2
Résultats exportés → scan_192_168_1_1.csv
```

## Avertissement légal
Cet outil est destiné uniquement à des fins éducatives et de test sur des réseaux dont vous avez l'autorisation explicite. Scanner des réseaux sans autorisation est illégal.

## Contexte
Projet réalisé pour apprendre Java en pratiquant la programmation réseau et le multithreading (= exécution simultanée de plusieurs tâches), dans le cadre d'un parcours en cybersécurité.
