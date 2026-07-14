package dpi;

import java.util.Objects;

/**
 * Uniquely identifies a network flow/connection.
 * Java equivalent of struct FiveTuple in types.h
 *
 * Fields use long/int to hold unsigned values safely:
 *  - srcIp / dstIp  : 32-bit unsigned stored in long
 *  - srcPort / dstPort : 16-bit unsigned stored in int
 *  - protocol        : 8-bit unsigned stored in int (6=TCP, 17=UDP)
 */
public final class FiveTuple {

    public final long  srcIp;
    public final long  dstIp;
    public final int   srcPort;
    public final int   dstPort;
    public final int   protocol;

    public FiveTuple(long srcIp, long dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp    = srcIp;
        this.dstIp    = dstIp;
        this.srcPort  = srcPort;
        this.dstPort  = dstPort;
        this.protocol = protocol;
    }

    /** Convert a packed 32-bit IP (stored in long) to dotted-decimal string. */
    public static String ipToString(long ip) {
        return String.format("%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >>  8) & 0xFF,
             ip        & 0xFF);
    }

    /** Parse dotted-decimal string to packed 32-bit long. */
    public static long parseIp(String dotted) {
        String[] parts = dotted.split("\\.");
        long result = 0;
        for (String part : parts) {
            result = (result << 8) | (Long.parseLong(part) & 0xFF);
        }
        return result;
    }

    public String srcIpString() { return ipToString(srcIp); }
    public String dstIpString() { return ipToString(dstIp); }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple t)) return false;
        return srcIp == t.srcIp && dstIp == t.dstIp
            && srcPort == t.srcPort && dstPort == t.dstPort
            && protocol == t.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    @Override
    public String toString() {
        String proto = (protocol == 6) ? "TCP" : (protocol == 17) ? "UDP" : String.valueOf(protocol);
        return String.format("%s:%d -> %s:%d [%s]",
            srcIpString(), srcPort, dstIpString(), dstPort, proto);
    }
}
