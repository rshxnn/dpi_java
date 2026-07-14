package dpi;

import java.util.Optional;

/**
 * Extracts domain names from TLS Client Hello (SNI) and HTTP Host headers.
 * Java equivalent of SNIExtractor and HTTPHostExtractor in sni_extractor.h/cpp
 *
 * TLS Client Hello structure (simplified):
 *   Byte 0:    Content Type = 0x16 (Handshake)
 *   Bytes 1-2: TLS version
 *   Bytes 3-4: Record length
 *   Byte 5:    Handshake type = 0x01 (Client Hello)
 *   Bytes 6-8: Handshake length (3 bytes)
 *   Bytes 9-10: Client version
 *   Bytes 11-42: Random (32 bytes)
 *   Byte 43:   Session ID length (N)
 *   ... session ID (N bytes) ...
 *   ... cipher suites ...
 *   ... compression methods ...
 *   ... extensions ...
 *     SNI extension type = 0x0000
 */
public class SniExtractor {

    private static final int TLS_CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int TLS_HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int TLS_EXT_SNI                = 0x0000;
    private static final int SNI_TYPE_HOSTNAME          = 0x00;

    /** Minimum payload size needed for a plausible Client Hello. */
    private static final int MIN_CLIENT_HELLO_LEN = 50;

    /**
     * Try to extract an SNI hostname from a TLS Client Hello payload.
     *
     * @param payload raw TCP payload bytes
     * @return Optional containing the hostname, or empty if not found / not a CH
     */
    public static Optional<String> extractTlsSni(byte[] payload) {
        if (payload == null || payload.length < MIN_CLIENT_HELLO_LEN) return Optional.empty();

        // ── TLS record header ──────────────────────────────────
        if ((payload[0] & 0xFF) != TLS_CONTENT_TYPE_HANDSHAKE) return Optional.empty();

        // ── Handshake header ───────────────────────────────────
        // Byte 5: handshake type
        if ((payload[5] & 0xFF) != TLS_HANDSHAKE_CLIENT_HELLO) return Optional.empty();

        // Skip to Client Hello body (after record hdr 5B + handshake hdr 4B = 9)
        int offset = 9;

        // Client version (2 bytes)
        if (offset + 2 > payload.length) return Optional.empty();
        offset += 2;

        // Random (32 bytes)
        offset += 32;
        if (offset >= payload.length) return Optional.empty();

        // Session ID length (1 byte)
        if (offset >= payload.length) return Optional.empty();
        int sessionIdLen = payload[offset] & 0xFF;
        offset += 1 + sessionIdLen;
        if (offset + 2 > payload.length) return Optional.empty();

        // Cipher suites length (2 bytes)
        int cipherSuitesLen = readUint16(payload, offset);
        offset += 2 + cipherSuitesLen;
        if (offset >= payload.length) return Optional.empty();

        // Compression methods length (1 byte)
        int compressionLen = payload[offset] & 0xFF;
        offset += 1 + compressionLen;
        if (offset + 2 > payload.length) return Optional.empty();

        // Extensions total length (2 bytes)
        int extTotalLen = readUint16(payload, offset);
        offset += 2;
        int extEnd = offset + extTotalLen;
        if (extEnd > payload.length) extEnd = payload.length;

        // ── Walk extensions looking for SNI (type 0x0000) ──────
        while (offset + 4 <= extEnd) {
            int extType = readUint16(payload, offset);
            int extLen  = readUint16(payload, offset + 2);
            offset += 4;

            if (extType == TLS_EXT_SNI) {
                // SNI extension body:
                //   SNI list length (2 bytes)
                //   SNI type       (1 byte)  — 0x00 = hostname
                //   SNI length     (2 bytes)
                //   SNI value      (SNI length bytes)
                if (offset + 5 > extEnd) return Optional.empty();

                // skip list-length (2 bytes) and SNI type (1 byte)
                int sniType = payload[offset + 2] & 0xFF;
                if (sniType != SNI_TYPE_HOSTNAME) {
                    offset += extLen;
                    continue;
                }

                int sniLen = readUint16(payload, offset + 3);
                int sniStart = offset + 5;
                if (sniStart + sniLen > payload.length) return Optional.empty();

                return Optional.of(new String(payload, sniStart, sniLen));
            }

            offset += extLen;
        }

        return Optional.empty();
    }

    /**
     * Extract the HTTP Host header value from an HTTP/1.x request payload.
     * Returns empty if the payload doesn't look like an HTTP request.
     */
    public static Optional<String> extractHttpHost(byte[] payload) {
        if (payload == null || payload.length < 16) return Optional.empty();

        String text;
        try {
            text = new String(payload, 0, Math.min(payload.length, 4096), "US-ASCII");
        } catch (Exception e) {
            return Optional.empty();
        }

        // Verify it looks like an HTTP request (GET, POST, HEAD, PUT, DELETE…)
        if (!text.startsWith("GET ")  && !text.startsWith("POST ")
         && !text.startsWith("HEAD ") && !text.startsWith("PUT ")
         && !text.startsWith("DELETE ") && !text.startsWith("CONNECT ")
         && !text.startsWith("OPTIONS ")) {
            return Optional.empty();
        }

        // Find "Host:" header (case-insensitive search)
        int idx = text.toLowerCase().indexOf("\nhost:");
        if (idx < 0) return Optional.empty();

        int valueStart = idx + 6; // skip "\nhost:"
        while (valueStart < text.length() && text.charAt(valueStart) == ' ') valueStart++;

        int valueEnd = text.indexOf('\r', valueStart);
        if (valueEnd < 0) valueEnd = text.indexOf('\n', valueStart);
        if (valueEnd < 0) valueEnd = text.length();

        String host = text.substring(valueStart, valueEnd).trim();
        // Strip port if present (e.g. "example.com:8080" → "example.com")
        int colonIdx = host.indexOf(':');
        if (colonIdx > 0) host = host.substring(0, colonIdx);

        return host.isEmpty() ? Optional.empty() : Optional.of(host);
    }

    // ── Helper ─────────────────────────────────────────────────

    private static int readUint16(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
    }
}
