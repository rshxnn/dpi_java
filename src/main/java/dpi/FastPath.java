package dpi;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Fast-Path (FP) worker thread.
 * Java equivalent of FastPath in fast_path.h / fast_path.cpp
 *
 * Each FP thread:
 *  1. Pops WorkPackets from its input queue
 *  2. Looks up (or creates) the Flow for the packet's 5-tuple
 *  3. Runs DPI: extracts SNI from TLS Client Hello or HTTP Host
 *  4. Evaluates blocking rules
 *  5. Either drops the packet or forwards it to the output queue
 *
 * Because the reader uses consistent hashing, the same 5-tuple always
 * arrives at the same FP thread — so each FP has its own private flow
 * table with no locking needed.
 */
public class FastPath implements Runnable {

    private final int                       id;
    private final ThreadSafeQueue<WorkPacket> inputQueue;
    private final ThreadSafeQueue<WorkPacket> outputQueue;
    private final RuleManager               rules;
    private final ProcessingStats           stats;

    /** Private, unsynchronised flow table — only this thread reads/writes it. */
    private final Map<FiveTuple, Flow> flows = new HashMap<>();

    /** HTTP port (80) and HTTPS port (443). */
    private static final int PORT_HTTP  = 80;
    private static final int PORT_HTTPS = 443;

    public FastPath(int id,
                    ThreadSafeQueue<WorkPacket> inputQueue,
                    ThreadSafeQueue<WorkPacket> outputQueue,
                    RuleManager rules,
                    ProcessingStats stats) {
        this.id          = id;
        this.inputQueue  = inputQueue;
        this.outputQueue = outputQueue;
        this.rules       = rules;
        this.stats       = stats;
    }

    @Override
    public void run() {
        try {
            while (true) {
                WorkPacket wp = inputQueue.pop();
                if (wp == null) break;   // queue shut down and empty
                process(wp);
                stats.incFpProcessed(id);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        // Drain any remaining items
        try {
            WorkPacket wp;
            while ((wp = inputQueue.pop()) != null) {
                process(wp);
                stats.incFpProcessed(id);
            }
        } catch (InterruptedException ignored) {}
    }

    private void process(WorkPacket wp) {
        ParsedPacket pkt = wp.parsed;

        // ── Update global counters ─────────────────────────────
        stats.totalPackets.increment();
        stats.totalBytes.add(wp.raw.data.length);
        if (pkt.hasTcp) stats.tcpPackets.increment();
        if (pkt.hasUdp) stats.udpPackets.increment();

        // ── Look up or create flow ─────────────────────────────
        Flow flow = flows.computeIfAbsent(wp.tuple, Flow::new);
        flow.packetCount++;
        flow.byteCount += wp.raw.data.length;

        // ── DPI: extract SNI / Host if not yet classified ──────
        if (!flow.classified && pkt.payloadLength > 5) {
            tryClassify(pkt, flow);
        }

        // ── Apply blocking rules ───────────────────────────────
        if (!flow.blocked) {
            if (rules.isBlocked(pkt.srcIp, flow.appType, flow.sni)) {
                flow.blocked = true;
            }
        }

        // ── Forward or drop ────────────────────────────────────
        if (flow.blocked) {
            stats.dropped.increment();
        } else {
            stats.forwarded.increment();
            try {
                outputQueue.push(wp);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void tryClassify(ParsedPacket pkt, Flow flow) {
        // TLS SNI (HTTPS traffic on port 443)
        if (pkt.dstPort == PORT_HTTPS || pkt.srcPort == PORT_HTTPS) {
            Optional<String> sni = SniExtractor.extractTlsSni(pkt.payload);
            if (sni.isPresent()) {
                flow.classify(sni.get());
                return;
            }
        }

        // HTTP Host header (plain HTTP on port 80)
        if (pkt.dstPort == PORT_HTTP || pkt.srcPort == PORT_HTTP) {
            Optional<String> host = SniExtractor.extractHttpHost(pkt.payload);
            if (host.isPresent()) {
                flow.classify(host.get());
                return;
            }
        }

        // DNS queries (port 53) — mark as DNS AppType
        if (pkt.dstPort == 53 || pkt.srcPort == 53) {
            flow.appType = AppType.DNS;
            flow.classified = true;
        }

        // Plain HTTPS without SNI seen yet — mark as HTTPS
        if (!flow.classified) {
            if (pkt.dstPort == PORT_HTTPS || pkt.srcPort == PORT_HTTPS) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.dstPort == PORT_HTTP || pkt.srcPort == PORT_HTTP) {
                flow.appType = AppType.HTTP;
            }
        }
    }

    /** Expose the flow table for reporting after all threads finish. */
    public Map<FiveTuple, Flow> getFlows() { return flows; }
    public int getId() { return id; }
}
