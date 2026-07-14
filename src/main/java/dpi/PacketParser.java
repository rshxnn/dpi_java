package dpi;

/**
 * Parses Ethernet, IPv4, TCP, and UDP headers from raw packet bytes.
 * Java equivalent of PacketParser in packet_parser.h / packet_parser.cpp
 *
 * All multi-byte fields in network packets are big-endian.
 * Java's byte type is signed (-128..127); we mask with 0xFF to get 0..255.
 */
public class PacketParser {

    // EtherType constants
    private static final int ETHERTYPE_IPV4 = 0x0800;
    private static final int ETHERTYPE_ARP  = 0x0806;

    // IP protocol numbers
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;
    public static final int PROTO_ICMP = 1;

    // Fixed header lengths
    private static final int ETH_HEADER_LEN = 14;
    private static final int IP_MIN_LEN     = 20;
    private static final int TCP_MIN_LEN    = 20;
    private static final int UDP_HEADER_LEN =  8;

    /**
     * Parse a raw Ethernet frame into a ParsedPacket.
     *
     * @param raw  source bytes
     * @param out  ParsedPacket to fill in
     * @return true if at least an Ethernet + IP header was successfully parsed
     */
    public static boolean parse(RawPacket raw, ParsedPacket out) {
        byte[] d = raw.data;
        if (d == null || d.length < ETH_HEADER_LEN) return false;

        // ── Ethernet header (14 bytes) ─────────────────────────
        // Bytes 0-5:   destination MAC
        // Bytes 6-11:  source MAC
        // Bytes 12-13: EtherType
        out.dstMac   = macToString(d, 0);
        out.srcMac   = macToString(d, 6);
        out.etherType = readUint16BE(d, 12);

        if (out.etherType != ETHERTYPE_IPV4) return false;  // only handle IPv4

        // ── IPv4 header ────────────────────────────────────────
        // Byte 0: version (high 4 bits) + IHL (low 4 bits, in 32-bit words)
        int ipStart = ETH_HEADER_LEN;
        if (d.length < ipStart + IP_MIN_LEN) return false;

        int ihl = (d[ipStart] & 0x0F) * 4;   // header length in bytes
        if (ihl < IP_MIN_LEN) return false;

        out.hasIp      = true;
        out.ttl        = d[ipStart + 8] & 0xFF;
        out.protocol   = d[ipStart + 9] & 0xFF;
        out.srcIp      = readUint32BE(d, ipStart + 12);
        out.dstIp      = readUint32BE(d, ipStart + 16);
        out.ipHeaderLen = ihl;

        int transportStart = ipStart + ihl;

        // ── Transport layer ────────────────────────────────────
        if (out.protocol == PROTO_TCP) {
            if (d.length < transportStart + TCP_MIN_LEN) return true;

            out.hasTcp   = true;
            out.srcPort  = readUint16BE(d, transportStart);
            out.dstPort  = readUint16BE(d, transportStart + 2);
            out.seqNum   = readUint32BE(d, transportStart + 4);
            out.ackNum   = readUint32BE(d, transportStart + 8);

            // Data offset (high 4 bits of byte 12) * 4 = header length
            int dataOffset = (d[transportStart + 12] & 0xF0) >> 4;
            out.tcpHeaderLen = dataOffset * 4;
            out.tcpFlags     = d[transportStart + 13] & 0xFF;

            int payloadStart = transportStart + out.tcpHeaderLen;
            out.payloadOffset = payloadStart;
            out.payloadLength = Math.max(0, d.length - payloadStart);
            if (out.payloadLength > 0) {
                out.payload = new byte[out.payloadLength];
                System.arraycopy(d, payloadStart, out.payload, 0, out.payloadLength);
            }

        } else if (out.protocol == PROTO_UDP) {
            if (d.length < transportStart + UDP_HEADER_LEN) return true;

            out.hasUdp  = true;
            out.srcPort = readUint16BE(d, transportStart);
            out.dstPort = readUint16BE(d, transportStart + 2);

            int payloadStart = transportStart + UDP_HEADER_LEN;
            out.payloadOffset = payloadStart;
            out.payloadLength = Math.max(0, d.length - payloadStart);
            if (out.payloadLength > 0) {
                out.payload = new byte[out.payloadLength];
                System.arraycopy(d, payloadStart, out.payload, 0, out.payloadLength);
            }
        }

        return true;
    }

    // ── Byte-reading helpers (big-endian / network order) ──────

    /** Read unsigned 16-bit big-endian value. */
    public static int readUint16BE(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
    }

    /** Read unsigned 32-bit big-endian value into a long. */
    public static long readUint32BE(byte[] buf, int off) {
        return ((long)(buf[off    ] & 0xFF) << 24)
             | ((long)(buf[off + 1] & 0xFF) << 16)
             | ((long)(buf[off + 2] & 0xFF) <<  8)
             | ((long)(buf[off + 3] & 0xFF));
    }

    /** Format 6 MAC bytes as "xx:xx:xx:xx:xx:xx". */
    private static String macToString(byte[] buf, int off) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
            buf[off] & 0xFF, buf[off+1] & 0xFF, buf[off+2] & 0xFF,
            buf[off+3] & 0xFF, buf[off+4] & 0xFF, buf[off+5] & 0xFF);
    }
}
