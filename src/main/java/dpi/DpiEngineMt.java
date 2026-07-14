package dpi;

import java.io.IOException;
import java.util.*;

/**
 * Multi-threaded DPI engine.
 * Java equivalent of dpi_mt.cpp
 *
 * Thread architecture (mirrors the C++ version exactly):
 *
 *   Reader thread (main thread)
 *       │  hash(5-tuple) % numLbs
 *       ├──► LB-0 queue ──► LB-0 thread ──┬── hash % numFps ──► FP-0 queue ──► FP-0 thread
 *       └──► LB-1 queue ──► LB-1 thread ──┘                  └──► FP-1 queue ──► FP-1 thread
 *                                                                       │
 *                                                               output queue
 *                                                                       │
 *                                                           Output-writer thread → output.pcap
 */
public class DpiEngineMt {

    private final int         numLbs;
    private final int         numFpsPerLb;   // FPs per LB (total FPs = numLbs * numFpsPerLb)
    private final RuleManager rules;

    private static final int QUEUE_CAPACITY = 4096;

    public DpiEngineMt(int numLbs, int numFpsPerLb, RuleManager rules) {
        this.numLbs       = numLbs;
        this.numFpsPerLb  = numFpsPerLb;
        this.rules        = rules;
    }

    /**
     * Run the multi-threaded pipeline.
     *
     * @param inputPath  path to input .pcap file
     * @param outputPath path to output .pcap file
     */
    public void run(String inputPath, String outputPath) throws IOException, InterruptedException {
        int totalFps = numLbs * numFpsPerLb;
        ProcessingStats stats = new ProcessingStats(numLbs, totalFps);

        // ── Build queues ───────────────────────────────────────
        List<ThreadSafeQueue<WorkPacket>> lbQueues  = new ArrayList<>(numLbs);
        List<ThreadSafeQueue<WorkPacket>> fpQueues  = new ArrayList<>(totalFps);
        ThreadSafeQueue<WorkPacket>       outQueue  = new ThreadSafeQueue<>(QUEUE_CAPACITY);

        for (int i = 0; i < numLbs;   i++) lbQueues.add(new ThreadSafeQueue<>(QUEUE_CAPACITY));
        for (int i = 0; i < totalFps; i++) fpQueues.add(new ThreadSafeQueue<>(QUEUE_CAPACITY));

        // ── Build FastPath threads ─────────────────────────────
        List<FastPath> fastPaths = new ArrayList<>(totalFps);
        List<Thread>   fpThreads = new ArrayList<>(totalFps);
        for (int i = 0; i < totalFps; i++) {
            FastPath fp = new FastPath(i, fpQueues.get(i), outQueue, rules, stats);
            fastPaths.add(fp);
            Thread t = new Thread(fp, "FP-" + i);
            fpThreads.add(t);
            t.start();
        }

        // ── Build LoadBalancer threads ─────────────────────────
        // Each LB dispatches to a slice of the FP pool.
        List<Thread> lbThreads = new ArrayList<>(numLbs);
        for (int i = 0; i < numLbs; i++) {
            // This LB owns FP indices [i*numFpsPerLb .. (i+1)*numFpsPerLb)
            int start = i * numFpsPerLb;
            List<ThreadSafeQueue<WorkPacket>> myFpQueues =
                fpQueues.subList(start, start + numFpsPerLb);

            LoadBalancer lb = new LoadBalancer(i, lbQueues.get(i), myFpQueues, stats);
            Thread t = new Thread(lb, "LB-" + i);
            lbThreads.add(t);
            t.start();
        }

        // ── Output writer thread ───────────────────────────────
        Thread writerThread = buildWriterThread(outputPath, outQueue, stats);
        writerThread.start();

        // ── Reader (runs on main thread) ───────────────────────
        System.out.println("[Reader] Processing packets...");
        try (PcapReader reader = new PcapReader()) {
            reader.open(inputPath);
            RawPacket raw = new RawPacket();

            while (reader.readNextPacket(raw)) {
                ParsedPacket parsed = new ParsedPacket();
                boolean ok = PacketParser.parse(raw, parsed);

                if (!ok) {
                    // Non-IP packet — count and forward directly via output queue
                    stats.totalPackets.increment();
                    stats.totalBytes.add(raw.data.length);
                    stats.forwarded.increment();
                    // Wrap in a dummy WorkPacket so the writer can output it
                    outQueue.push(new WorkPacket(raw, parsed));
                    raw = new RawPacket();
                    continue;
                }

                WorkPacket wp = new WorkPacket(raw, parsed);

                // Route to a Load Balancer via hash of 5-tuple
                int lbIdx = Math.abs(wp.tuple.hashCode()) % numLbs;
                lbQueues.get(lbIdx).push(wp);

                raw = new RawPacket();  // new object for next iteration
            }
            System.out.printf("[Reader] Done reading %d packets%n",
                stats.totalPackets.sum() + stats.dropped.sum());
        }

        // ── Shutdown cascade ───────────────────────────────────
        // 1. Signal LB queues — LB threads will shut FP queues when done
        for (ThreadSafeQueue<WorkPacket> q : lbQueues) q.shutdown();
        for (Thread t : lbThreads) t.join();

        // LBs have already shut FP queues; wait for FPs to drain
        for (Thread t : fpThreads) t.join();

        // FPs are done writing to outQueue; shut the output queue
        outQueue.shutdown();
        writerThread.join();

        // ── Print report ───────────────────────────────────────
        printReport(fastPaths, stats);
    }

    // ── Output writer thread ───────────────────────────────────────

    private Thread buildWriterThread(String outputPath,
                                     ThreadSafeQueue<WorkPacket> outQueue,
                                     ProcessingStats stats) {
        return new Thread(() -> {
            try (PcapWriter writer = new PcapWriter()) {
                writer.open(outputPath);
                while (true) {
                    WorkPacket wp = outQueue.pop();
                    if (wp == null) break;
                    writer.writePacket(wp.raw);
                }
            } catch (IOException e) {
                System.err.println("[Writer] IO error: " + e.getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "OutputWriter");
    }

    // ── Report ─────────────────────────────────────────────────────

    private void printReport(List<FastPath> fastPaths, ProcessingStats stats) {
        long total     = stats.totalPackets.sum();
        long bytes     = stats.totalBytes.sum();
        long tcp       = stats.tcpPackets.sum();
        long udp       = stats.udpPackets.sum();
        long fwd       = stats.forwarded.sum();
        long drop      = stats.dropped.sum();

        String bar = "═".repeat(62);
        System.out.println("╔" + bar + "╗");
        System.out.println("║" + centre("DPI ENGINE v2.0 (Multi-threaded)", 62) + "║");
        System.out.printf ("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %3d%8s║%n",
            numLbs, numFpsPerLb, numLbs * numFpsPerLb, "");
        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("PROCESSING REPORT", 62) + "║");
        System.out.println("╠" + bar + "╣");
        printRow("Total Packets", total);
        printRow("Total Bytes",   bytes);
        printRow("TCP Packets",   tcp);
        printRow("UDP Packets",   udp);
        System.out.println("╠" + bar + "╣");
        printRow("Forwarded",     fwd);
        printRow("Dropped",       drop);
        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("THREAD STATISTICS", 62) + "║");
        System.out.println("╠" + bar + "╣");
        for (int i = 0; i < stats.numLbs(); i++)
            System.out.printf("║  LB%-2d dispatched: %40d ║%n", i, stats.getLbDispatched(i));
        for (int i = 0; i < stats.numFps(); i++)
            System.out.printf("║  FP%-2d processed:  %40d ║%n", i, stats.getFpProcessed(i));
        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("APPLICATION BREAKDOWN", 62) + "║");
        System.out.println("╠" + bar + "╣");

        // Aggregate flows from all FP threads
        Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        List<Flow> allFlows = new ArrayList<>();
        for (FastPath fp : fastPaths) {
            fp.getFlows().values().forEach(f -> {
                appCounts.merge(f.appType, f.packetCount, Long::sum);
                allFlows.add(f);
            });
        }

        appCounts.entrySet().stream()
            .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
            .forEach(e -> {
                AppType app  = e.getKey();
                long count   = e.getValue();
                double pct   = total > 0 ? (count * 100.0 / total) : 0;
                boolean blk  = rules.getBlockedApps().contains(app);
                String hBar  = "#".repeat(Math.min((int)(pct / 2), 20));
                String label = String.format("%-12s %5d %5.1f%% %-20s%s",
                    app.displayName(), count, pct, hBar, blk ? " (BLOCKED)" : "");
                System.out.printf("║ %-60s ║%n", label);
            });

        System.out.println("╠" + bar + "╣");
        System.out.println("║" + centre("DETECTED DOMAINS / SNIs", 62) + "║");
        System.out.println("╠" + bar + "╣");

        allFlows.stream()
            .filter(f -> !f.sni.isEmpty())
            .sorted(Comparator.comparing(f -> f.sni))
            .forEach(f -> System.out.printf("║  %-58s ║%n",
                String.format("%-35s -> %s", f.sni, f.appType.displayName())));

        System.out.println("╚" + bar + "╝");
    }

    private void printRow(String label, long value) {
        System.out.printf("║ %-40s %19d ║%n", label + ":", value);
    }

    private String centre(String s, int width) {
        int pad = (width - s.length()) / 2;
        return " ".repeat(Math.max(0, pad)) + s
             + " ".repeat(Math.max(0, width - s.length() - pad));
    }
}
