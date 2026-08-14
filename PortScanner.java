import java.io.FileWriter;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Scanner;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Scanner de ports TCP multithreadé.
 *
 * Fonctionnalités :
 *  - Scan d'une plage de ports en parallèle (rapide grâce à ExecutorService)
 *  - Détection de bannière (essaie de lire ce que le service renvoie)
 *  - Timeout configurable
 *  - Export des résultats en CSV
 *  - Barre de progression simple dans la console
 */
public class PortScanner {

    // Résultat d'un scan de port : on regroupe les infos dans une petite classe
    // On ajoute maintenant le champ "host" pour savoir à quelle IP appartient le résultat
    static class ScanResult {
        String host;
        int port;
        boolean open;
        String banniere;

        ScanResult(String host, int port, boolean open, String banniere) {
            this.host = host;
            this.port = port;
            this.open = open;
            this.banniere = banniere;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        Scanner sc = new Scanner(System.in);

        // --- Nouvelle partie : plage d'IPs ---
        System.out.print("IP de départ (ex: 192.168.1.1) : ");
        String ipDepart = sc.nextLine().trim();

        System.out.print("IP de fin (ex: 192.168.1.254) : ");
        String ipFin = sc.nextLine().trim();

        List<String> hosts = genererPlageIP(ipDepart, ipFin);
        System.out.println(hosts.size() + " adresse(s) IP à scanner.");

        System.out.print("Port de départ : ");
        int startPort = Integer.parseInt(sc.nextLine().trim());

        System.out.print("Port de fin : ");
        int endPort = Integer.parseInt(sc.nextLine().trim());

        System.out.print("Nombre de threads (ex: 200) : ");
        int nbThreads = Integer.parseInt(sc.nextLine().trim());

        System.out.print("Timeout par port en ms (ex: 300) : ");
        int timeoutMs = Integer.parseInt(sc.nextLine().trim());

        long debut = System.currentTimeMillis();

        List<ScanResult> resultats = scanner(hosts, startPort, endPort, nbThreads, timeoutMs);

        long fin = System.currentTimeMillis();

        // Trier par IP puis par port pour un affichage lisible
        resultats.sort((a, b) -> {
            int cmpHost = a.host.compareTo(b.host);
            return cmpHost != 0 ? cmpHost : Integer.compare(a.port, b.port);
        });

        System.out.println("\n=== Résultats ===");
        int nbOuverts = 0;
        for (ScanResult r : resultats) {
            if (r.open) {
                nbOuverts++;
                String info = (r.banniere != null && !r.banniere.isEmpty())
                        ? " -> " + r.banniere
                        : "";
                System.out.println(r.host + " : port " + r.port + " OUVERT" + info);
            }
        }

        long totalCombinaisons = (long) hosts.size() * (endPort - startPort + 1);
        System.out.println("\n" + nbOuverts + " port(s) ouvert(s) sur " + totalCombinaisons + " combinaisons scannées.");
        System.out.println("Temps total : " + (fin - debut) + " ms");

        System.out.print("\nExporter en CSV ? (o/n) : ");
        if (sc.nextLine().trim().equalsIgnoreCase("o")) {
            exporterCSV(resultats, "scan_multi_ip.csv");
        }

        sc.close();
    }

    /**
     * Génère la liste de toutes les IPs entre ipDepart et ipFin (incluses).
     * Fonctionne pour des IPs dans le même sous-réseau /24 (ex: 192.168.1.1 à 192.168.1.254).
     * On convertit chaque IP en entier, on incrémente, puis on reconvertit en texte.
     */
    static List<String> genererPlageIP(String ipDepart, String ipFin) {
        long debut = ipVersEntier(ipDepart);
        long fin = ipVersEntier(ipFin);

        List<String> ips = new ArrayList<>();
        for (long i = debut; i <= fin; i++) {
            ips.add(entierVersIp(i));
        }
        return ips;
    }

    // Convertit "192.168.1.5" en un seul long (ex: 3232235781)
    static long ipVersEntier(String ip) {
        String[] parts = ip.split("\\.");
        long resultat = 0;
        for (String part : parts) {
            resultat = (resultat << 8) + Integer.parseInt(part);
        }
        return resultat;
    }

    // Fait l'inverse : reconvertit un long en "192.168.1.5"
    static String entierVersIp(long ip) {
        return ((ip >> 24) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               (ip & 0xFF);
    }

    /**
     * Lance le scan en parallèle sur la plage [startPort, endPort].
     * Utilise un pool de threads fixe pour ne pas surcharger le système
     * (contrairement à créer un Thread par port, qui serait catastrophique
     * sur une plage de 65535 ports).
     */
    static List<ScanResult> scanner(List<String> hosts, int startPort, int endPort,
                                     int nbThreads, int timeoutMs) throws InterruptedException {

        ExecutorService pool = Executors.newFixedThreadPool(nbThreads);
        List<Future<ScanResult>> futures = new ArrayList<>();
        AtomicInteger compteur = new AtomicInteger(0);
        int totalPorts = endPort - startPort + 1;
        long totalCombinaisons = (long) hosts.size() * totalPorts;

        // Double boucle : pour chaque IP, pour chaque port -> une tâche soumise au pool
        // Le pool (nbThreads) régule combien tournent EN MÊME TEMPS, peu importe le nombre
        // total de combinaisons. C'est ça qui évite de saturer le système.
        for (String host : hosts) {
            for (int port = startPort; port <= endPort; port++) {
                final int p = port;
                final String h = host;
                futures.add(pool.submit(() -> {
                    ScanResult r = scannerUnPort(h, p, timeoutMs);
                    long fait = compteur.incrementAndGet();
                    afficherProgression(fait, totalCombinaisons);
                    return r;
                }));
            }
        }

        List<ScanResult> resultats = Collections.synchronizedList(new ArrayList<>());
        for (Future<ScanResult> f : futures) {
            try {
                resultats.add(f.get()); // récupère le résultat de chaque thread
            } catch (ExecutionException e) {
                // on ignore les erreurs individuelles pour ne pas arrêter tout le scan
            }
        }

        pool.shutdown();
        System.out.println(); // saut de ligne après la barre de progression
        return resultats;
    }

    /**
     * Teste un port unique. Si ouvert, tente en plus de lire une bannière
     * (les premiers octets envoyés par le service, ex: version SSH/HTTP).
     */
    static ScanResult scannerUnPort(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);

            String banniere = "";
            try {
                socket.setSoTimeout(500); // court timeout pour lire la bannière
                byte[] buffer = new byte[256];
                int nbLus = socket.getInputStream().read(buffer);
                if (nbLus > 0) {
                    banniere = new String(buffer, 0, nbLus).trim().replaceAll("[\\r\\n]+", " ");
                }
            } catch (IOException ignored) {
                // certains services n'envoient rien tant qu'on ne leur parle pas
                // (ex: HTTP attend une requête) -> pas grave, on laisse la bannière vide
            }

            return new ScanResult(host, port, true, banniere);

        } catch (IOException e) {
            return new ScanResult(host, port, false, null);
        }
    }

    static void afficherProgression(long fait, long total) {
        long pourcentage = (fait * 100) / total;
        System.out.print("\rProgression : " + pourcentage + "% (" + fait + "/" + total + ")   ");
    }

    static void exporterCSV(List<ScanResult> resultats, String nomFichier) {
        try (FileWriter writer = new FileWriter(nomFichier)) {
            writer.write("ip,port,statut,banniere\n");
            for (ScanResult r : resultats) {
                if (r.open) {
                    String b = r.banniere == null ? "" : r.banniere.replace(",", ";");
                    writer.write(r.host + "," + r.port + ",OUVERT," + b + "\n");
                }
            }
            System.out.println("Résultats exportés dans : " + nomFichier);
        } catch (IOException e) {
            System.out.println("Erreur lors de l'export CSV : " + e.getMessage());
        }
    }
}
