import java.io.FileWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Scanner;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Scanner de ports TCP multithreadé.
 *
 * Fonctionnalités :
 *  - Scan d'une plage d'IPs et d'une plage (ou d'une liste) de ports en parallèle (ExecutorService)
 *  - Préréglage "ports courants" pour un scan rapide sans taper de plage
 *  - Distinction fermé (connexion refusée) / filtré (aucune réponse, probable pare-feu)
 *  - Détection de bannière (passive, + sonde HTTP active pour les ports web)
 *  - Reconnaissance des services connus (22 -> SSH, 80 -> HTTP, ...)
 *  - Ordre de scan aléatoire (évite un balayage strictement séquentiel)
 *  - Timeout et nombre de threads configurables, avec validation des saisies
 *  - Confirmation demandée avant un scan très volumineux (garde-fou)
 *  - Export CSV ou JSON horodaté
 *  - Mode interactif (prompts) ou mode ligne de commande pour scripter les scans
 *  - Sortie colorée dans un terminal (désactivée automatiquement si redirigée)
 */
public class PortScanner {

    private static final int PORT_MIN = 1;
    private static final int PORT_MAX = 65535;
    private static final long SEUIL_CONFIRMATION = 200_000; // combinaisons IP x ports
    private static final int SEUIL_THREADS_ELEVE = 1000;

    // Ports HTTP "en clair" pour lesquels on tente une sonde active si le service ne parle pas en premier
    private static final Set<Integer> PORTS_HTTP = Set.of(80, 8080, 8000, 8888, 3000, 5000, 591);

    private static final Map<Integer, String> SERVICES_CONNUS = Map.ofEntries(
            Map.entry(21, "FTP"), Map.entry(22, "SSH"), Map.entry(23, "Telnet"),
            Map.entry(25, "SMTP"), Map.entry(53, "DNS"), Map.entry(80, "HTTP"),
            Map.entry(110, "POP3"), Map.entry(139, "NetBIOS"), Map.entry(143, "IMAP"),
            Map.entry(443, "HTTPS"), Map.entry(445, "SMB"), Map.entry(993, "IMAPS"),
            Map.entry(995, "POP3S"), Map.entry(1433, "MSSQL"), Map.entry(3306, "MySQL"),
            Map.entry(3389, "RDP"), Map.entry(5432, "PostgreSQL"), Map.entry(5900, "VNC"),
            Map.entry(6379, "Redis"), Map.entry(8080, "HTTP-alt"), Map.entry(8443, "HTTPS-alt"),
            Map.entry(27017, "MongoDB")
    );

    // Préréglage "scan rapide" : les ports des services connus, triés
    private static final List<Integer> PORTS_COURANTS = SERVICES_CONNUS.keySet().stream().sorted().toList();

    // Couleurs ANSI : désactivées automatiquement si la sortie est redirigée/pipée
    private static final boolean COULEURS = System.console() != null;

    enum EtatPort { OUVERT, FERME, FILTRE }

    static class ScanResult {
        String host;
        int port;
        EtatPort etat;
        String banniere;

        ScanResult(String host, int port, EtatPort etat, String banniere) {
            this.host = host;
            this.port = port;
            this.etat = etat;
            this.banniere = banniere;
        }

        String service() {
            return SERVICES_CONNUS.getOrDefault(port, "");
        }
    }

    // Regroupe toute la configuration d'un scan, qu'elle vienne des prompts ou des arguments CLI
    static class Config {
        List<String> hosts;
        String ipDepart;
        String ipFin;
        List<Integer> ports;
        int nbThreads;
        int timeoutMs;
        String exportFormat;   // "csv", "json" ou null (pas d'export)
        String exportFilename; // null -> nom généré automatiquement
    }

    public static void main(String[] args) throws InterruptedException {
        afficherEnTeteLegal();

        Config cfg = (args.length >= 6) ? configDepuisArgs(args) : configInteractive();
        if (cfg == null) {
            return; // erreur ou annulation déjà signalée à l'utilisateur
        }

        // Si l'utilisateur interrompt un scan long (Ctrl+C), on prévient plutôt que de couper sec
        // (le flag évite que ce message s'affiche aussi lors d'une sortie normale du programme)
        AtomicBoolean scanEnCours = new AtomicBoolean(true);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (scanEnCours.get()) {
                System.out.println("\n" + jaune("Scan interrompu par l'utilisateur."));
            }
        }));

        long debut = System.currentTimeMillis();
        List<ScanResult> resultats = scanner(cfg.hosts, cfg.ports, cfg.nbThreads, cfg.timeoutMs);
        long duree = System.currentTimeMillis() - debut;
        scanEnCours.set(false);

        resultats.sort((a, b) -> {
            int cmpHost = a.host.compareTo(b.host);
            return cmpHost != 0 ? cmpHost : Integer.compare(a.port, b.port);
        });

        afficherResultats(resultats, cfg, duree);

        if (cfg.exportFormat != null) {
            String nomFichier = cfg.exportFilename != null ? cfg.exportFilename : nomFichierParDefaut(cfg, cfg.exportFormat);
            if (cfg.exportFormat.equals("json")) {
                exporterJSON(resultats, nomFichier);
            } else {
                exporterCSV(resultats, nomFichier);
            }
        }
    }

    // ---------- Configuration : mode interactif ----------

    static Config configInteractive() {
        Scanner sc = new Scanner(System.in);
        Config cfg = new Config();

        System.out.print("IP de départ (ex: 192.168.1.1) : ");
        String ipDepart = lireIpValide(sc);
        System.out.print("IP de fin (ex: 192.168.1.254) : ");
        String ipFin = lireIpValide(sc);

        if (ipVersEntier(ipDepart) > ipVersEntier(ipFin)) {
            String tmp = ipDepart;
            ipDepart = ipFin;
            ipFin = tmp;
            System.out.println(jaune("IPs inversées, je les ai remises dans l'ordre."));
        }
        cfg.ipDepart = ipDepart;
        cfg.ipFin = ipFin;
        cfg.hosts = genererPlageIP(ipDepart, ipFin);
        System.out.println(cfg.hosts.size() + " adresse(s) IP à scanner.");

        System.out.println("Sélection des ports :");
        System.out.println("  1) Ports courants (" + PORTS_COURANTS.size() + " ports usuels : 21, 22, 80, 443, 3306, ...) — rapide");
        System.out.println("  2) Plage personnalisée");
        int choixPorts = lireEntier(sc, "Choix (1 ou 2) : ", 1, 2);
        if (choixPorts == 1) {
            cfg.ports = PORTS_COURANTS;
        } else {
            int startPort = lireEntier(sc, "Port de départ : ", PORT_MIN, PORT_MAX);
            int endPort = lireEntier(sc, "Port de fin : ", PORT_MIN, PORT_MAX);
            if (endPort < startPort) {
                int tmp = startPort;
                startPort = endPort;
                endPort = tmp;
                System.out.println(jaune("Ports inversés, je les ai remis dans l'ordre."));
            }
            cfg.ports = genererPlagePorts(startPort, endPort);
        }

        long combinaisons = (long) cfg.hosts.size() * cfg.ports.size();
        if (combinaisons > SEUIL_CONFIRMATION) {
            System.out.println(jaune("Attention : " + combinaisons + " combinaisons IP x port à scanner, "
                    + "cela peut être long."));
            System.out.print("Continuer quand même ? (o/n) : ");
            if (!sc.nextLine().trim().equalsIgnoreCase("o")) {
                System.out.println("Scan annulé.");
                return null;
            }
        }

        cfg.nbThreads = lireEntier(sc, "Nombre de threads (ex: 200) : ", 1, 100_000);
        if (cfg.nbThreads > SEUIL_THREADS_ELEVE) {
            System.out.println(jaune("Attention : un nombre de threads aussi élevé peut saturer le système."));
        }
        cfg.timeoutMs = lireEntier(sc, "Timeout par port en ms (ex: 300) : ", 1, 60_000);

        System.out.print("Exporter les résultats ? (n / csv / json) : ");
        String format = sc.nextLine().trim().toLowerCase();
        if (format.equals("csv") || format.equals("json")) {
            cfg.exportFormat = format;
            System.out.print("Nom du fichier (Entrée = nom automatique) : ");
            String nom = sc.nextLine().trim();
            cfg.exportFilename = nom.isEmpty() ? null : nom;
        }

        return cfg;
    }

    // ---------- Configuration : mode ligne de commande (scriptable) ----------
    // Usage : java PortScanner <ipDepart> <ipFin> <portDepart> <portFin> <nbThreads> <timeoutMs> [fichier.csv|fichier.json]

    static Config configDepuisArgs(String[] args) {
        try {
            String ipDepart = args[0];
            String ipFin = args[1];
            if (!ipValide(ipDepart) || !ipValide(ipFin)) {
                System.err.println(rouge("Adresse IP invalide."));
                return null;
            }
            if (ipVersEntier(ipDepart) > ipVersEntier(ipFin)) {
                String tmp = ipDepart;
                ipDepart = ipFin;
                ipFin = tmp;
            }

            int startPort = Integer.parseInt(args[2]);
            int endPort = Integer.parseInt(args[3]);
            if (!portValide(startPort) || !portValide(endPort)) {
                System.err.println(rouge("Les ports doivent être compris entre " + PORT_MIN + " et " + PORT_MAX + "."));
                return null;
            }
            if (endPort < startPort) {
                int tmp = startPort;
                startPort = endPort;
                endPort = tmp;
            }

            int nbThreads = Integer.parseInt(args[4]);
            int timeoutMs = Integer.parseInt(args[5]);
            if (nbThreads < 1 || timeoutMs < 1) {
                System.err.println(rouge("nbThreads et timeoutMs doivent être positifs."));
                return null;
            }

            Config cfg = new Config();
            cfg.ipDepart = ipDepart;
            cfg.ipFin = ipFin;
            cfg.hosts = genererPlageIP(ipDepart, ipFin);
            cfg.ports = genererPlagePorts(startPort, endPort);
            cfg.nbThreads = nbThreads;
            cfg.timeoutMs = timeoutMs;
            if (args.length >= 7) {
                cfg.exportFilename = args[6];
                cfg.exportFormat = args[6].toLowerCase().endsWith(".json") ? "json" : "csv";
            }

            System.out.println(cfg.hosts.size() + " adresse(s) IP à scanner (mode ligne de commande).");
            return cfg;

        } catch (NumberFormatException e) {
            System.err.println(rouge("Arguments invalides. Usage :"));
            System.err.println("java PortScanner <ipDepart> <ipFin> <portDepart> <portFin> <nbThreads> <timeoutMs> [fichier.csv|fichier.json]");
            return null;
        }
    }

    // ---------- Saisie / validation ----------

    static String lireIpValide(Scanner sc) {
        while (true) {
            String ip = sc.nextLine().trim();
            if (ipValide(ip)) {
                return ip;
            }
            System.out.print(rouge("IP invalide (format attendu : a.b.c.d, chaque partie entre 0 et 255). Réessayer : "));
        }
    }

    static boolean ipValide(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            try {
                int v = Integer.parseInt(part);
                if (v < 0 || v > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    static boolean portValide(int port) {
        return port >= PORT_MIN && port <= PORT_MAX;
    }

    static int lireEntier(Scanner sc, String prompt, int min, int max) {
        while (true) {
            System.out.print(prompt);
            String saisie = sc.nextLine().trim();
            try {
                int valeur = Integer.parseInt(saisie);
                if (valeur < min || valeur > max) {
                    System.out.println(rouge("Valeur hors limites (" + min + " à " + max + ")."));
                    continue;
                }
                return valeur;
            } catch (NumberFormatException e) {
                System.out.println(rouge("Ce n'est pas un nombre entier valide."));
            }
        }
    }

    /**
     * Génère la liste de toutes les IPs entre ipDepart et ipFin (incluses).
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

    static List<Integer> genererPlagePorts(int startPort, int endPort) {
        List<Integer> ports = new ArrayList<>();
        for (int p = startPort; p <= endPort; p++) {
            ports.add(p);
        }
        return ports;
    }

    static long ipVersEntier(String ip) {
        String[] parts = ip.split("\\.");
        long resultat = 0;
        for (String part : parts) {
            resultat = (resultat << 8) + Integer.parseInt(part);
        }
        return resultat;
    }

    static String entierVersIp(long ip) {
        return ((ip >> 24) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               (ip & 0xFF);
    }

    // ---------- Scan ----------

    /**
     * Lance le scan en parallèle pour tous les hosts x ports.
     * Utilise un pool de threads fixe pour ne pas surcharger le système
     * (contrairement à créer un Thread par port, qui serait catastrophique
     * sur une plage de 65535 ports).
     */
    static List<ScanResult> scanner(List<String> hosts, List<Integer> ports,
                                     int nbThreads, int timeoutMs) throws InterruptedException {

        ExecutorService pool = Executors.newFixedThreadPool(nbThreads);
        List<Future<ScanResult>> futures = new ArrayList<>();
        AtomicInteger compteur = new AtomicInteger(0);
        long totalCombinaisons = (long) hosts.size() * ports.size();

        // Ordre aléatoire : évite un balayage strictement séquentiel port par port,
        // plus proche d'un scan réel et moins trivialement reconnaissable.
        List<Integer> ordrePorts = new ArrayList<>(ports);
        Collections.shuffle(ordrePorts);

        for (String host : hosts) {
            for (int port : ordrePorts) {
                final int p = port;
                final String h = host;
                futures.add(pool.submit(() -> {
                    ScanResult r = scannerUnPort(h, p, timeoutMs);
                    compteur.incrementAndGet();
                    // On relit la valeur courante (au lieu de garder celle capturée à l'incrément) pour éviter
                    // que la barre de progression n'affiche des pourcentages qui reculent quand les tâches
                    // terminent dans le désordre.
                    afficherProgression(compteur.get(), totalCombinaisons);
                    return r;
                }));
            }
        }

        List<ScanResult> resultats = Collections.synchronizedList(new ArrayList<>());
        for (Future<ScanResult> f : futures) {
            try {
                resultats.add(f.get());
            } catch (ExecutionException e) {
                // on ignore les erreurs individuelles pour ne pas arrêter tout le scan
            }
        }

        pool.shutdown();
        if (totalCombinaisons > 0) {
            System.out.println(); // saut de ligne après la barre de progression
        }
        return resultats;
    }

    /**
     * Teste un port unique.
     * - OUVERT : la connexion TCP réussit ; on tente en plus de lire une bannière passive,
     *   puis une sonde HTTP active si le port est un port web connu et n'a rien dit.
     * - FERME : le système distant a activement refusé la connexion (RST) -> rien n'écoute.
     * - FILTRE : aucune réponse dans le délai imparti -> probablement bloqué par un pare-feu.
     */
    static ScanResult scannerUnPort(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(500);

            String banniere = lireBanniere(socket);
            if (banniere.isEmpty() && PORTS_HTTP.contains(port)) {
                banniere = sonderHttp(socket, host);
            }

            return new ScanResult(host, port, EtatPort.OUVERT, nettoyerBanniere(banniere));

        } catch (ConnectException e) {
            return new ScanResult(host, port, EtatPort.FERME, null);
        } catch (SocketTimeoutException e) {
            return new ScanResult(host, port, EtatPort.FILTRE, null);
        } catch (IOException e) {
            return new ScanResult(host, port, EtatPort.FERME, null);
        }
    }

    /**
     * Beaucoup de services binaires (ex: le handshake MySQL) renvoient des octets de contrôle
     * bruts dans leurs premiers octets. On les retire pour garder un affichage lisible et un
     * export CSV/JSON valide (des caractères de contrôle non échappés cassent le JSON).
     */
    static String nettoyerBanniere(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    static String lireBanniere(Socket socket) {
        try {
            byte[] buffer = new byte[256];
            int nbLus = socket.getInputStream().read(buffer);
            if (nbLus > 0) {
                return new String(buffer, 0, nbLus, StandardCharsets.UTF_8).trim().replaceAll("[\\r\\n]+", " ");
            }
        } catch (IOException ignored) {
            // certains services n'envoient rien tant qu'on ne leur parle pas
            // (ex: HTTP attend une requête) -> pas grave, on laisse la bannière vide
        }
        return "";
    }

    static String sonderHttp(Socket socket, String host) {
        try {
            OutputStream out = socket.getOutputStream();
            String requete = "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
            out.write(requete.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            byte[] buffer = new byte[512];
            int nbLus = socket.getInputStream().read(buffer);
            if (nbLus <= 0) {
                return "";
            }
            String reponse = new String(buffer, 0, nbLus, StandardCharsets.UTF_8);
            for (String ligne : reponse.split("\r\n")) {
                if (ligne.toLowerCase().startsWith("server:")) {
                    return ligne.trim();
                }
            }
            String[] lignes = reponse.split("\r\n");
            return lignes.length > 0 ? lignes[0].trim() : "";

        } catch (IOException e) {
            return "";
        }
    }

    // Met à jour la barre de progression sans spammer la console sur les gros scans
    static void afficherProgression(long fait, long total) {
        if (total <= 0) {
            return;
        }
        long pas = Math.max(1, total / 200); // ~200 rafraîchissements max sur tout le scan
        if (fait != total && fait % pas != 0) {
            return;
        }
        long pourcentage = (fait * 100) / total;
        System.out.print("\rProgression : " + pourcentage + "% (" + fait + "/" + total + ")   ");
    }

    // ---------- Affichage des résultats ----------

    static void afficherResultats(List<ScanResult> resultats, Config cfg, long dureeMs) {
        System.out.println("\n" + gras("=== Résultats ==="));
        int nbOuverts = 0, nbFermes = 0, nbFiltres = 0;
        for (ScanResult r : resultats) {
            switch (r.etat) {
                case OUVERT -> {
                    nbOuverts++;
                    String service = r.service().isEmpty() ? "" : " (" + r.service() + ")";
                    String info = (r.banniere != null && !r.banniere.isEmpty()) ? " -> " + r.banniere : "";
                    System.out.println(r.host + " : port " + vert(String.valueOf(r.port)) + service + " " + vert("OUVERT") + info);
                }
                case FERME -> nbFermes++;
                case FILTRE -> nbFiltres++;
            }
        }

        long totalCombinaisons = (long) cfg.hosts.size() * cfg.ports.size();
        double portsParSeconde = dureeMs > 0 ? (totalCombinaisons * 1000.0 / dureeMs) : totalCombinaisons;

        System.out.println("\n" + nbOuverts + " ouvert(s), " + nbFermes + " fermé(s), " + nbFiltres
                + " filtré(s) sur " + totalCombinaisons + " combinaisons scannées.");
        System.out.println("Temps total : " + formaterDuree(dureeMs) + " (~" + Math.round(portsParSeconde) + " ports/s)");
    }

    static String formaterDuree(long ms) {
        if (ms < 1000) {
            return ms + " ms";
        }
        long totalSec = ms / 1000;
        long min = totalSec / 60;
        long sec = totalSec % 60;
        return min > 0 ? (min + "m " + sec + "s") : (sec + "." + (ms % 1000) / 100 + "s");
    }

    static String nomFichierParDefaut(Config cfg, String format) {
        String base = "scan_" + cfg.ipDepart.replace('.', '_');
        if (!cfg.ipDepart.equals(cfg.ipFin)) {
            base += "_a_" + cfg.ipFin.replace('.', '_');
        }
        String horodatage = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        return base + "_" + horodatage + "." + format;
    }

    static void exporterCSV(List<ScanResult> resultats, String nomFichier) {
        try (FileWriter writer = new FileWriter(nomFichier)) {
            writer.write("ip,port,service,statut,banniere\n");
            for (ScanResult r : resultats) {
                if (r.etat == EtatPort.OUVERT) {
                    String b = r.banniere == null ? "" : r.banniere.replace(",", ";");
                    writer.write(r.host + "," + r.port + "," + r.service() + ",OUVERT," + b + "\n");
                }
            }
            System.out.println("Résultats exportés dans : " + nomFichier);
        } catch (IOException e) {
            System.out.println(rouge("Erreur lors de l'export CSV : " + e.getMessage()));
        }
    }

    static void exporterJSON(List<ScanResult> resultats, String nomFichier) {
        StringBuilder sb = new StringBuilder("[\n");
        boolean premier = true;
        for (ScanResult r : resultats) {
            if (r.etat != EtatPort.OUVERT) {
                continue;
            }
            if (!premier) {
                sb.append(",\n");
            }
            premier = false;
            String b = r.banniere == null ? "" : r.banniere;
            sb.append("  {\"ip\": \"").append(r.host)
              .append("\", \"port\": ").append(r.port)
              .append(", \"service\": \"").append(r.service())
              .append("\", \"statut\": \"OUVERT\", \"banniere\": \"").append(echapperJson(b))
              .append("\"}");
        }
        sb.append(premier ? "]" : "\n]");

        try (FileWriter writer = new FileWriter(nomFichier)) {
            writer.write(sb.toString());
            System.out.println("Résultats exportés dans : " + nomFichier);
        } catch (IOException e) {
            System.out.println(rouge("Erreur lors de l'export JSON : " + e.getMessage()));
        }
    }

    static String echapperJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    // ---------- Divers ----------

    static void afficherEnTeteLegal() {
        System.out.println(cyan("Port Scanner Java — usage éducatif uniquement, sur des réseaux dont vous avez l'autorisation."));
    }

    static String couleur(String code, String texte) {
        return COULEURS ? code + texte + "[0m" : texte;
    }

    static String vert(String s) { return couleur("[32m", s); }
    static String rouge(String s) { return couleur("[31m", s); }
    static String cyan(String s) { return couleur("[36m", s); }
    static String jaune(String s) { return couleur("[33m", s); }
    static String gras(String s) { return couleur("[1m", s); }
}
