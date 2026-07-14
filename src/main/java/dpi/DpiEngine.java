package dpi;

import java.io.IOException;
import java.util.*;

/**
 * Single-threaded DPI engine.
 * Java equivalent of the processing loop in main_working.cpp
 *
 * All work happens on one thread:
 *   read → parse → classify → rule-check → forward/drop → report
 */
public class DpiEngine {

    private final RuleManager rules;

    /** Flow table: 5-tuple → Flow state. */
    private final Map<FiveTuple, Flow> flows = new LinkedHashMap<>();

    // Counters
    private long totalPackets = 0;
    private long totalBytes   = 0;
    private long tcpPackets   = 0;
    private long udpPackets   = 0;
    private long forwarded    = 0;
    private long dropped      = 0;

    private static final int PORT_HTTP  = 80;
    private static final int PORT_HTTPS = 443;
    private static final int PORT_DNS   = 53;

    public DpiEngine(RuleManager rules) {
        this.rules = rules;
    }

    /**
     * Process an entire PCAP file and write passing packets to outputPath.
     *
     * @param inputPath  path to input .pcap file
     * @param outputPath path to output .pcap file (filtered)
     */
    public void run(String inputPath, String outputPath) throws IOException {
        System.out.println("[Reader] Processing packets...");

        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            reader.open(inputPath);
            writer.open(outputPath);

            RawPacket    raw    = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();

            while (reader.readNextPacket(raw)) {
                totalPackets++;
                totalBytes += raw.data.length;

                // ── Parse headers ──────────────────────────────
                if (!PacketParser.parse(raw, parsed)) {
                    // Non-IP or malformed — forward unchanged
                    forwarded++;
                    writer.writePacket(raw);
                    parsed = new ParsedPacket();
                    continue;
                }

                if (parsed.hasTcp) tcpPackets++;
                if (parsed.hasUdp) udpPackets++;

                FiveTuple tuple = parsed.toFiveTuple();

                // ── Look up or create flow ─────────────────────
                Flow flow = flows.computeIfAbsent(tuple, Flow::new);
                flow.packetCount++;
                flow.byteCount += raw.data.length;

                // ── DPI classification ─────────────────────────
                if (!flow.classified && parsed.payloadLength > 5) {
                    classify(parsed, flow);
                }

                // ── Check blocking rules ───────────────────────
                if (!flow.blocked) {
                    if (rules.isBlocked(parsed.srcIp, flow.appType, flow.sni)) {
                        flow.blocked = true;
                    }
                }

                // ── Forward or drop ────────────────────────────
                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writer.writePacket(raw);
                }

                parsed = new ParsedPacket();   // reset for next packet
            }

            System.out.printf("[Reader] Done reading %d packets%n", totalPackets);
        }
    }

    // ── DPI: attempt to classify a flow from this packet's payload ──

    private void classify(ParsedPacket pkt, Flow flow) {
        // TLS SNI
        if (pkt.dstPort == PORT_HTTPS || pkt.srcPort == PORT_HTTPS) {
            SniExtractor.extractTlsSni(pkt.payload).ifPresent(flow::classify);
            if (flow.classified) return;
            flow.appType = AppType.HTTPS;
        }

        // HTTP Host
        if (pkt.dstPort == PORT_HTTP || pkt.srcPort == PORT_HTTP) {
            SniExtractor.extractHttpHost(pkt.payload).ifPresent(flow::classify);
            if (flow.classified) return;
            flow.appType = AppType.HTTP;
        }

        // DNS
        if (pkt.dstPort == PORT_DNS || pkt.srcPort == PORT_DNS) {
            flow.appType = AppType.DNS;
            flow.classified = true;
        }
    }

    // ── Reporting ───────────────────────────────────────────────────

    /** Print the full processing report to stdout. */
    public void printReport() {
        String bar = "═".repeat(62);
        System.out.println("╔" + bar + "╗");
        System.out.println("║" + centre("PROCESSING REPORT", 62) + "║");
        System.out.println("╠" + bar + "╣");
        printRow("Total Packets",  totalPackets);
        printRow("Total Bytes",    totalBytes);
        printRow("TCP Packets",    tcpPackets);
        printRow("UDP Packets",    udpPackets);
        System.out.println("╠" + bar + "╣");
        printRow("Forwarded",      forwarded);
        printRow("Dropped",        dropped);
        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("APPLICATION BREAKDOWN", 62) + "║");
        System.out.println("╠" + bar + "╣");

        // Count packets per AppType
        Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        for (Flow f : flows.values()) {
            appCounts.merge(f.appType, f.packetCount, Long::sum);
        }

        appCounts.entrySet().stream()
            .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
            .forEach(e -> {
                AppType app = e.getKey();
                long count  = e.getValue();
                double pct  = totalPackets > 0 ? (count * 100.0 / totalPackets) : 0;
                boolean blk = rules.getBlockedApps().contains(app);
                String bar2 = "#".repeat(Math.min((int)(pct / 2), 20));
                String label = String.format("%-12s %5d %5.1f%% %-20s%s",
                    app.displayName(), count, pct, bar2, blk ? " (BLOCKED)" : "");
                System.out.printf("║ %-60s ║%n", label);
            });

        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("DETECTED DOMAINS / SNIs", 62) + "║");
        System.out.println("╠" + bar + "╣");

        flows.values().stream()
            .filter(f -> !f.sni.isEmpty())
            .sorted(Comparator.comparing(f -> f.sni))
            .distinct()
            .forEach(f -> System.out.printf("║  %-58s ║%n",
                String.format("%-35s -> %s", f.sni, f.appType.displayName())));

        System.out.println("╚" + bar + "╝");
    }

    private void printRow(String label, long value) {
        System.out.printf("║ %-40s %19d ║%n", label + ":", value);
    }

    private String centre(String s, int width) {
        int pad = (width - s.length()) / 2;
        return " ".repeat(Math.max(0, pad)) + s + " ".repeat(Math.max(0, width - s.length() - pad));
    }

    public Map<FiveTuple, Flow> getFlows() { return flows; }
}
