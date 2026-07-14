package dpi;

/**
 * Parsed protocol fields extracted from a RawPacket.
 * Java equivalent of ParsedPacket struct in packet_parser.h
 */
public class ParsedPacket {

    // ── Ethernet ───────────────────────────────────────────────
    public String srcMac  = "";
    public String dstMac  = "";
    public int    etherType = 0;   // e.g. 0x0800 = IPv4

    // ── IP ─────────────────────────────────────────────────────
    public boolean hasIp    = false;
    public long    srcIp    = 0;   // unsigned 32-bit stored in long
    public long    dstIp    = 0;
    public int     ttl      = 0;
    public int     protocol = 0;   // 6=TCP, 17=UDP
    public int     ipHeaderLen = 0;

    // ── TCP ────────────────────────────────────────────────────
    public boolean hasTcp      = false;
    public int     srcPort     = 0;
    public int     dstPort     = 0;
    public long    seqNum      = 0;
    public long    ackNum      = 0;
    public int     tcpFlags    = 0;  // SYN=0x02, ACK=0x10, FIN=0x01, RST=0x04
    public int     tcpHeaderLen = 0;

    // ── UDP ────────────────────────────────────────────────────
    public boolean hasUdp   = false;
    // srcPort / dstPort reused for UDP

    // ── Payload ────────────────────────────────────────────────
    /** Slice of the original raw data starting at transport payload. */
    public byte[] payload     = new byte[0];
    public int    payloadOffset = 0;  // offset into RawPacket.data
    public int    payloadLength = 0;

    /** Five-tuple derived from parsed fields. */
    public FiveTuple toFiveTuple() {
        return new FiveTuple(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    public boolean isSynFlag() { return (tcpFlags & 0x02) != 0; }
    public boolean isFinFlag() { return (tcpFlags & 0x01) != 0; }
    public boolean isRstFlag() { return (tcpFlags & 0x04) != 0; }
}
