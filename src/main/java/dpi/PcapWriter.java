package dpi;

import java.io.*;

/**
 * Writes packets to a PCAP file.
 * Java equivalent of the output-file logic scattered across main_working.cpp
 */
public class PcapWriter implements Closeable {

    private DataOutputStream out;
    private long packetsWritten = 0;

    private static final long MAGIC    = 0xa1b2c3d4L;
    private static final int  LINK_ETH = 1;

    public void open(String path) throws IOException {
        FileOutputStream fos = new FileOutputStream(path);
        out = new DataOutputStream(new BufferedOutputStream(fos, 65536));
        writeGlobalHeader();
        System.out.printf("[PcapWriter] Writing to '%s'%n", path);
    }

    /** Write a packet that passed the blocking rules. */
    public void writePacket(RawPacket raw) throws IOException {
        // Packet header: ts_sec, ts_usec, incl_len, orig_len (all LE uint32)
        writeUint32LE(raw.tsSec);
        writeUint32LE(raw.tsUsec);
        writeUint32LE(raw.data.length);
        writeUint32LE(raw.origLen);
        out.write(raw.data);
        packetsWritten++;
    }

    public long getPacketsWritten() { return packetsWritten; }

    @Override
    public void close() throws IOException {
        if (out != null) out.close();
    }

    // ── Helpers ────────────────────────────────────────────────

    private void writeGlobalHeader() throws IOException {
        writeUint32LE(MAGIC);         // magic number
        writeUint16LE(2);             // version_major
        writeUint16LE(4);             // version_minor
        writeUint32LE(0);             // thiszone (UTC)
        writeUint32LE(0);             // sigfigs
        writeUint32LE(65535);         // snaplen
        writeUint32LE(LINK_ETH);      // network (Ethernet)
    }

    private void writeUint32LE(long v) throws IOException {
        out.write((int)( v        & 0xFF));
        out.write((int)((v >>  8) & 0xFF));
        out.write((int)((v >> 16) & 0xFF));
        out.write((int)((v >> 24) & 0xFF));
    }

    private void writeUint16LE(int v) throws IOException {
        out.write(v & 0xFF);
        out.write((v >> 8) & 0xFF);
    }
}
