package dpi;

/**
 * Raw packet as read from a PCAP file.
 * Java equivalent of the RawPacket struct (inline in pcap_reader.h).
 */
public class RawPacket {

    /** Timestamp seconds (from PCAP packet header). */
    public long tsSec;

    /** Timestamp microseconds (from PCAP packet header). */
    public long tsUsec;

    /** Original on-wire length (may be larger than data.length if truncated). */
    public long origLen;

    /** Captured bytes (exactly incl_len bytes from the PCAP record). */
    public byte[] data;

    public RawPacket() {}
}
