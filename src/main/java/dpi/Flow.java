package dpi;

/**
 * Tracks the state of a single network flow (connection).
 * In C++ this was an inline struct inside the flow hash map.
 */
public class Flow {

    public final FiveTuple tuple;

    /** Domain name extracted from TLS SNI or HTTP Host header. */
    public String sni = "";

    /** Classified application type for this flow. */
    public AppType appType = AppType.UNKNOWN;

    /** True once we have identified the app type (SNI seen). */
    public boolean classified = false;

    /** True if this flow has been blocked by a rule. */
    public boolean blocked = false;

    /** Total packets belonging to this flow. */
    public long packetCount = 0;

    /** Total bytes belonging to this flow. */
    public long byteCount = 0;

    public Flow(FiveTuple tuple) {
        this.tuple = tuple;
    }

    /**
     * Update app classification from an extracted SNI.
     * Called when the TLS Client Hello (or HTTP Host) is seen.
     */
    public void classify(String extractedSni) {
        if (classified) return;          // already done
        this.sni = extractedSni;
        this.appType = AppType.fromSni(extractedSni);
        this.classified = true;
    }

    @Override
    public String toString() {
        return String.format("Flow{%s, app=%s, sni='%s', blocked=%b, pkts=%d}",
            tuple, appType.displayName(), sni, blocked, packetCount);
    }
}
