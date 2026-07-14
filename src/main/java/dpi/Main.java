package dpi;

/**
 * CLI entry point for the Java DPI Engine.
 * Equivalent of the main() functions in main_working.cpp and dpi_mt.cpp
 *
 * Usage:
 *   java -jar dpi.jar <input.pcap> <output.pcap> [options]
 *
 * Options:
 *   --mt                     Use multi-threaded engine (default: single-threaded)
 *   --lbs  <N>               Number of Load Balancer threads (default: 2, requires --mt)
 *   --fps  <N>               Number of FastPath threads per LB (default: 2, requires --mt)
 *   --block-app  <AppName>   Block an application by name (repeatable)
 *   --block-ip   <IP>        Block a source IP address (repeatable)
 *   --block-domain <substr>  Block any SNI containing this substring (repeatable)
 *
 * Examples:
 *   java -jar dpi.jar test_dpi.pcap output.pcap
 *   java -jar dpi.jar test_dpi.pcap output.pcap --block-app YouTube --block-app TikTok
 *   java -jar dpi.jar test_dpi.pcap output.pcap --mt --lbs 2 --fps 2 --block-ip 192.168.1.50
 */
public class Main {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputPath  = args[0];
        String outputPath = args[1];

        // ── Parse CLI options ──────────────────────────────────
        RuleManager rules     = new RuleManager();
        boolean     multiThread = false;
        int         numLbs    = 2;
        int         numFps    = 2;

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--mt"           -> multiThread = true;
                case "--lbs"          -> numLbs = Integer.parseInt(args[++i]);
                case "--fps"          -> numFps = Integer.parseInt(args[++i]);
                case "--block-app"    -> rules.blockApp(parseApp(args[++i]));
                case "--block-ip"     -> rules.blockIp(args[++i]);
                case "--block-domain" -> rules.blockDomain(args[++i]);
                default -> {
                    System.err.println("Unknown option: " + args[i]);
                    printUsage();
                    System.exit(1);
                }
            }
        }

        // ── Print banner ───────────────────────────────────────
        printBanner(multiThread, numLbs, numFps);

        // ── Run the chosen engine ──────────────────────────────
        long startMs = System.currentTimeMillis();

        if (multiThread) {
            DpiEngineMt engine = new DpiEngineMt(numLbs, numFps, rules);
            engine.run(inputPath, outputPath);
        } else {
            DpiEngine engine = new DpiEngine(rules);
            engine.run(inputPath, outputPath);
            engine.printReport();
        }

        long elapsed = System.currentTimeMillis() - startMs;
        System.out.printf("%n[Done] Processed in %d ms. Output written to: %s%n",
            elapsed, outputPath);
    }

    // ── Helpers ────────────────────────────────────────────────────

    /**
     * Parse an app name string (case-insensitive) to an AppType.
     * Exits with an error if the name is not recognised.
     */
    private static AppType parseApp(String name) {
        String upper = name.trim().toUpperCase();
        // Handle common aliases
        upper = switch (upper) {
            case "TIKTOK", "TIK_TOK" -> "TIKTOK";
            case "YOUTUBE", "YT"     -> "YOUTUBE";
            case "FB", "FACEBOOK"    -> "FACEBOOK";
            default -> upper;
        };
        try {
            return AppType.valueOf(upper);
        } catch (IllegalArgumentException e) {
            System.err.printf("Unknown app name '%s'. Valid names: %s%n",
                name, validAppNames());
            System.exit(1);
            return null;
        }
    }

    private static String validAppNames() {
        StringBuilder sb = new StringBuilder();
        for (AppType a : AppType.values()) {
            if (a != AppType.UNKNOWN) sb.append(a.displayName()).append(", ");
        }
        if (!sb.isEmpty()) sb.setLength(sb.length() - 2);
        return sb.toString();
    }

    private static void printBanner(boolean mt, int lbs, int fps) {
        String bar = "═".repeat(62);
        System.out.println("╔" + bar + "╗");
        if (mt) {
            System.out.printf("║%s║%n", centre("DPI ENGINE v2.0 (Multi-threaded)", 62));
            System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %3d%8s║%n",
                lbs, fps, lbs * fps, "");
        } else {
            System.out.printf("║%s║%n", centre("DPI ENGINE v2.0 (Single-threaded)", 62));
        }
        System.out.println("╚" + bar + "╝");
        System.out.println();
    }

    private static void printUsage() {
        System.out.println("Usage: java -jar dpi.jar <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --mt                      Use multi-threaded engine");
        System.out.println("  --lbs <N>                 Number of load balancer threads (default: 2)");
        System.out.println("  --fps <N>                 FastPath threads per LB (default: 2)");
        System.out.println("  --block-app  <AppName>    Block an application (e.g. YouTube, TikTok)");
        System.out.println("  --block-ip   <IP>         Block a source IP address");
        System.out.println("  --block-domain <substr>   Block any SNI containing this substring");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -jar dpi.jar capture.pcap filtered.pcap");
        System.out.println("  java -jar dpi.jar capture.pcap out.pcap --block-app YouTube --block-app TikTok");
        System.out.println("  java -jar dpi.jar capture.pcap out.pcap --mt --lbs 2 --fps 4 --block-domain facebook");
        System.out.println();
        System.out.println("Valid app names: " + validAppNames());
    }

    private static String centre(String s, int width) {
        int pad = (width - s.length()) / 2;
        return " ".repeat(Math.max(0, pad)) + s
             + " ".repeat(Math.max(0, width - s.length() - pad));
    }
}
