package dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets from a PCAP file (libpcap format).
 * Java equivalent of PcapReader in pcap_reader.h / pcap_reader.cpp
 *
 * PCAP file format:
 *   Global header (24 bytes) — read once
 *   For each packet:
 *     Packet header (16 bytes): ts_sec, ts_usec, incl_len, orig_len
 *     Packet data   (incl_len bytes)
 */
public class PcapReader implements Closeable {

    // ── PCAP magic numbers ─────────────────────────────────────
    private static final long MAGIC_LE   = 0xa1b2c3d4L;  // little-endian file
    private static final long MAGIC_BE   = 0xd4c3b2a1L;  // big-endian file (rare)

    // ── State ──────────────────────────────────────────────────
    private DataInputStream in;
    private ByteOrder       fileOrder = ByteOrder.LITTLE_ENDIAN;
    private int             linkType  = 0;
    private long            packetCount = 0;

    private static final int GLOBAL_HEADER_LEN = 24;
    private static final int PACKET_HEADER_LEN = 16;

    /**
     * Open and validate a PCAP file.
     * @param path path to .pcap file
     * @throws IOException if the file is not a valid PCAP
     */
    public void open(String path) throws IOException {
        FileInputStream fis = new FileInputStream(path);
        in = new DataInputStream(new BufferedInputStream(fis, 65536));

        // ── Read global header (24 bytes) ──────────────────────
        byte[] hdr = new byte[GLOBAL_HEADER_LEN];
        readFully(hdr);

        // Determine byte order from magic number
        long magic = readUint32LE(hdr, 0);
        if (magic == MAGIC_LE) {
            fileOrder = ByteOrder.LITTLE_ENDIAN;
        } else if (magic == MAGIC_BE) {
            fileOrder = ByteOrder.BIG_ENDIAN;
        } else {
            throw new IOException(String.format(
                "Not a valid PCAP file (bad magic: 0x%08X)", magic));
        }

        // version_major (2), version_minor (4), thiszone, sigfigs, snaplen
        // network (link type — 1 = Ethernet)
        linkType = (int) readUint32(hdr, 20);

        System.out.printf("[PcapReader] Opened '%s' — link type %d, byte order %s%n",
            path, linkType, fileOrder);
    }

    /**
     * Read the next packet from the file.
     * @param out RawPacket to populate
     * @return true if a packet was read, false at EOF
     * @throws IOException on read error or truncated file
     */
    public boolean readNextPacket(RawPacket out) throws IOException {
        // ── Packet header (16 bytes) ───────────────────────────
        byte[] phdr = new byte[PACKET_HEADER_LEN];
        int read = tryReadFully(phdr);
        if (read == 0) return false;           // clean EOF
        if (read < PACKET_HEADER_LEN)
            throw new IOException("Truncated packet header at packet " + packetCount);

        out.tsSec   = readUint32(phdr,  0);
        out.tsUsec  = readUint32(phdr,  4);
        long inclLen = readUint32(phdr, 8);
        out.origLen  = readUint32(phdr, 12);

        // ── Packet data ────────────────────────────────────────
        if (inclLen > 65535)
            throw new IOException("Unreasonable packet length: " + inclLen);

        out.data = new byte[(int) inclLen];
        readFully(out.data);

        packetCount++;
        return true;
    }

    public long getPacketCount() { return packetCount; }
    public int  getLinkType()    { return linkType; }

    @Override
    public void close() throws IOException {
        if (in != null) in.close();
    }

    // ── Byte-order-aware helpers ───────────────────────────────

    private long readUint32(byte[] buf, int offset) {
        if (fileOrder == ByteOrder.LITTLE_ENDIAN) return readUint32LE(buf, offset);
        else                                       return readUint32BE(buf, offset);
    }

    private static long readUint32LE(byte[] buf, int off) {
        return ((long)(buf[off    ] & 0xFF))
             | ((long)(buf[off + 1] & 0xFF) <<  8)
             | ((long)(buf[off + 2] & 0xFF) << 16)
             | ((long)(buf[off + 3] & 0xFF) << 24);
    }

    private static long readUint32BE(byte[] buf, int off) {
        return ((long)(buf[off    ] & 0xFF) << 24)
             | ((long)(buf[off + 1] & 0xFF) << 16)
             | ((long)(buf[off + 2] & 0xFF) <<  8)
             | ((long)(buf[off + 3] & 0xFF));
    }

    // ── IO helpers ─────────────────────────────────────────────

    private void readFully(byte[] buf) throws IOException {
        int off = 0, rem = buf.length;
        while (rem > 0) {
            int n = in.read(buf, off, rem);
            if (n < 0) throw new EOFException("Unexpected EOF");
            off += n; rem -= n;
        }
    }

    /** Returns 0 on clean EOF, PACKET_HEADER_LEN on success, throws on corrupt data. */
    private int tryReadFully(byte[] buf) throws IOException {
        int firstByte = in.read();
        if (firstByte < 0) return 0;   // clean EOF
        buf[0] = (byte) firstByte;
        int off = 1, rem = buf.length - 1;
        while (rem > 0) {
            int n = in.read(buf, off, rem);
            if (n < 0) return off;     // short read — let caller throw
            off += n; rem -= n;
        }
        return buf.length;
    }
}
