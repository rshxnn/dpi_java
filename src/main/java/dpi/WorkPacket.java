package dpi;

/**
 * A packet ready for DPI processing: carries both the raw bytes
 * (needed for output writing) and the parsed header fields.
 * Passed through the thread queues in the multi-threaded engine.
 */
public class WorkPacket {

    public final RawPacket    raw;
    public final ParsedPacket parsed;
    public final FiveTuple    tuple;

    public WorkPacket(RawPacket raw, ParsedPacket parsed) {
        this.raw    = raw;
        this.parsed = parsed;
        this.tuple  = parsed.toFiveTuple();
    }
}
