package dpi;

import java.util.concurrent.atomic.LongAdder;

/**
 * Shared, thread-safe statistics counters.
 * Used by FastPath threads and the output writer.
 */
public class ProcessingStats {

    public final LongAdder totalPackets  = new LongAdder();
    public final LongAdder totalBytes    = new LongAdder();
    public final LongAdder tcpPackets    = new LongAdder();
    public final LongAdder udpPackets    = new LongAdder();
    public final LongAdder forwarded     = new LongAdder();
    public final LongAdder dropped       = new LongAdder();

    // Per-thread dispatch counters (indexed by thread id)
    private final long[] lbDispatched;
    private final long[] fpProcessed;

    public ProcessingStats(int numLbs, int numFps) {
        lbDispatched = new long[numLbs];
        fpProcessed  = new long[numFps];
    }

    public synchronized void incLbDispatched(int lbIdx) { lbDispatched[lbIdx]++; }
    public synchronized void incFpProcessed(int fpIdx)  { fpProcessed[fpIdx]++; }

    public long getLbDispatched(int i) { return lbDispatched[i]; }
    public long getFpProcessed(int i)  { return fpProcessed[i]; }
    public int  numLbs()               { return lbDispatched.length; }
    public int  numFps()               { return fpProcessed.length; }
}
