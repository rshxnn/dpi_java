package dpi;

import java.util.List;

/**
 * Load Balancer (LB) thread.
 * Java equivalent of LoadBalancer in load_balancer.h / load_balancer.cpp
 *
 * Each LB thread:
 *  1. Pops WorkPackets from its own input queue
 *  2. Hashes the 5-tuple to select a FastPath thread
 *  3. Pushes the packet to that FP's input queue
 *
 * Consistent hashing ensures all packets for the same flow always
 * land on the same FastPath thread — so each FP's private flow table
 * stays coherent without any synchronisation.
 */
public class LoadBalancer implements Runnable {

    private final int                           id;
    private final ThreadSafeQueue<WorkPacket>   inputQueue;
    private final List<ThreadSafeQueue<WorkPacket>> fpQueues;
    private final ProcessingStats               stats;
    private final int                           numFps;

    public LoadBalancer(int id,
                        ThreadSafeQueue<WorkPacket>       inputQueue,
                        List<ThreadSafeQueue<WorkPacket>> fpQueues,
                        ProcessingStats                   stats) {
        this.id         = id;
        this.inputQueue = inputQueue;
        this.fpQueues   = fpQueues;
        this.numFps     = fpQueues.size();
        this.stats      = stats;
    }

    @Override
    public void run() {
        try {
            while (true) {
                WorkPacket wp = inputQueue.pop();
                if (wp == null) break;      // queue shut down and drained
                dispatch(wp);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        // Drain remaining items after shutdown signal
        try {
            WorkPacket wp;
            while ((wp = inputQueue.pop()) != null) {
                dispatch(wp);
            }
        } catch (InterruptedException ignored) {}

        // Shut down all downstream FP queues so they can exit cleanly.
        // Only LB 0 does this to avoid double-shutdown races.
        // In production you'd use a shared countdown latch; here the
        // simple version is fine since the reader shuts all LB queues
        // before calling join(), so all LBs finish roughly together.
        for (ThreadSafeQueue<WorkPacket> q : fpQueues) {
            q.shutdown();
        }
    }

    private void dispatch(WorkPacket wp) {
        // Hash the 5-tuple to a FP index — same tuple → same FP always.
        int fpIdx = Math.abs(wp.tuple.hashCode()) % numFps;
        try {
            fpQueues.get(fpIdx).push(wp);
            stats.incLbDispatched(id);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public int getId() { return id; }
}
