package dpi;

/**
 * Application types identified by DPI engine.
 * Java equivalent of C++ enum class AppType in types.h
 */
public enum AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    TWITTER,
    INSTAGRAM,
    TIKTOK,
    NETFLIX,
    AMAZON,
    GITHUB,
    REDDIT,
    WHATSAPP,
    TELEGRAM;

    /**
     * Map an SNI hostname to an AppType.
     * Java equivalent of sniToAppType() in types.cpp
     */
    public static AppType fromSni(String sni) {
        if (sni == null || sni.isEmpty()) return UNKNOWN;
        String lower = sni.toLowerCase();

        if (lower.contains("youtube") || lower.contains("googlevideo")) return YOUTUBE;
        if (lower.contains("facebook") || lower.contains("fbcdn"))      return FACEBOOK;
        if (lower.contains("twitter") || lower.contains("twimg"))        return TWITTER;
        if (lower.contains("instagram"))                                  return INSTAGRAM;
        if (lower.contains("tiktok"))                                     return TIKTOK;
        if (lower.contains("netflix"))                                    return NETFLIX;
        if (lower.contains("amazon") || lower.contains("amazonaws"))     return AMAZON;
        if (lower.contains("github"))                                     return GITHUB;
        if (lower.contains("reddit"))                                     return REDDIT;
        if (lower.contains("whatsapp"))                                   return WHATSAPP;
        if (lower.contains("telegram"))                                   return TELEGRAM;
        if (lower.contains("google"))                                     return GOOGLE;

        return UNKNOWN;
    }

    /** Map an AppType to a human-readable display name. */
    public String displayName() {
        return switch (this) {
            case UNKNOWN   -> "Unknown";
            case HTTP      -> "HTTP";
            case HTTPS     -> "HTTPS";
            case DNS       -> "DNS";
            case GOOGLE    -> "Google";
            case YOUTUBE   -> "YouTube";
            case FACEBOOK  -> "Facebook";
            case TWITTER   -> "Twitter";
            case INSTAGRAM -> "Instagram";
            case TIKTOK    -> "TikTok";
            case NETFLIX   -> "Netflix";
            case AMAZON    -> "Amazon";
            case GITHUB    -> "GitHub";
            case REDDIT    -> "Reddit";
            case WHATSAPP  -> "WhatsApp";
            case TELEGRAM  -> "Telegram";
        };
    }
}
