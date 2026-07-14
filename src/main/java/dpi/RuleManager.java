package dpi;

import java.util.HashSet;
import java.util.Set;

/**
 * Holds and evaluates blocking rules.
 * Java equivalent of RuleManager in rule_manager.h (multi-threaded version).
 *
 * Three rule types (matching the C++ original):
 *  1. IP blacklist   — block all traffic from a source IP
 *  2. App blacklist  — block all flows of a given AppType
 *  3. Domain list    — block any flow whose SNI contains the substring
 */
public class RuleManager {

    private final Set<Long>    blockedIps     = new HashSet<>();
    private final Set<AppType> blockedApps    = new HashSet<>();
    private final Set<String>  blockedDomains = new HashSet<>();

    // ── Rule registration ──────────────────────────────────────

    /** Block all traffic from a dotted-decimal source IP. */
    public void blockIp(String ip) {
        blockedIps.add(FiveTuple.parseIp(ip));
        System.out.printf("[Rules] Blocked IP: %s%n", ip);
    }

    /** Block all flows of a given application type (e.g. AppType.YOUTUBE). */
    public void blockApp(AppType app) {
        blockedApps.add(app);
        System.out.printf("[Rules] Blocked app: %s%n", app.displayName());
    }

    /** Block any flow whose SNI contains the given substring (case-insensitive). */
    public void blockDomain(String domainSubstring) {
        blockedDomains.add(domainSubstring.toLowerCase());
        System.out.printf("[Rules] Blocked domain substring: %s%n", domainSubstring);
    }

    // ── Evaluation ─────────────────────────────────────────────

    /**
     * Check whether a flow should be blocked.
     * Mirrors the three-stage check in the C++ isBlocked() method.
     *
     * @param srcIp   source IP (packed 32-bit in long)
     * @param appType classified application type
     * @param sni     extracted SNI / HTTP Host value (may be empty)
     * @return true if the flow matches any blocking rule
     */
    public boolean isBlocked(long srcIp, AppType appType, String sni) {
        // 1. IP blacklist
        if (blockedIps.contains(srcIp)) return true;

        // 2. App blacklist
        if (appType != AppType.UNKNOWN && blockedApps.contains(appType)) return true;

        // 3. Domain substring match
        if (!sni.isEmpty()) {
            String lowerSni = sni.toLowerCase();
            for (String sub : blockedDomains) {
                if (lowerSni.contains(sub)) return true;
            }
        }

        return false;
    }

    /** Convenience overload accepting a dotted-decimal IP string. */
    public boolean isBlocked(String srcIpStr, AppType appType, String sni) {
        return isBlocked(FiveTuple.parseIp(srcIpStr), appType, sni);
    }

    // ── Diagnostics ────────────────────────────────────────────

    public Set<Long>    getBlockedIps()     { return blockedIps; }
    public Set<AppType> getBlockedApps()    { return blockedApps; }
    public Set<String>  getBlockedDomains() { return blockedDomains; }

    public boolean isEmpty() {
        return blockedIps.isEmpty() && blockedApps.isEmpty() && blockedDomains.isEmpty();
    }
}
