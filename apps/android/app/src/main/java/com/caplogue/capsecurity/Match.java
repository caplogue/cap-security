package com.caplogue.capsecurity;

import java.net.URI;
import java.util.Locale;

/**
 * Which saved login may be filled into which form (audit T-37), the same rule as the browser extension
 * (apps/extension/src/site.ts, audit T-35): the exact host by default, "www." aside, so login.example.com
 * and shop.example.com do not share a password; an item may opt in to its whole registrable domain
 * (body.match = "domain"; the vault page works the domain out, this only checks the host lies under it).
 * Outside a browser an item matches an app only through its URL androidapp://&lt;package&gt;.
 *
 * The vault page picks the item; the app checks the pick again here before anything is filled.
 * Plain Java (tested on the computer: test/MatchTest.java).
 */
public final class Match {
    private Match() {}

    public static boolean loopback(String host) {
        return host.equals("localhost") || host.equals("[::1]") || host.equals("::1") || host.matches("127\\.\\d+\\.\\d+\\.\\d+");
    }

    /** The host of a URL or a bare host, lower case, without a trailing dot or a leading "www."; null if it has none or is not http(s). */
    public static String hostKey(String url) {
        if (url == null) return null;
        String s = url.trim();
        if (s.isEmpty()) return null;
        if (!s.matches("(?i)^[a-z][a-z0-9+.-]*:.*")) s = "https://" + s;
        String host;
        try {
            URI u = new URI(s);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("https") && !scheme.equals("http")) return null;
            host = u.getHost();
        } catch (Exception e) {
            return null;
        }
        if (host == null || host.isEmpty()) return null;
        host = host.toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
        return host.startsWith("www.") && host.length() > 4 ? host.substring(4) : host;
    }

    private static boolean under(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /**
     * True when the item (its URL, its match mode and, for "domain", the registrable domain the page worked
     * out) may fill a form on web host `web`, or in app `app` when web is null.
     */
    public static boolean allowed(String itemUrl, boolean domainMode, String domain, String web, String app) {
        if (itemUrl == null) return false;
        if (web == null || web.isEmpty()) {
            if (app == null || app.isEmpty()) return false;
            String s = itemUrl.trim();
            return s.regionMatches(true, 0, "androidapp://", 0, 13) && s.substring(13).equals(app);
        }
        String page = hostKey(web);
        String item = hostKey(itemUrl);
        if (page == null || item == null) return false;
        if (page.equals(item)) return true;
        if (!domainMode || domain == null) return false;
        String d = domain.trim().toLowerCase(Locale.ROOT);
        // an IP address or localhost has no registrable domain; a bare suffix ("com") is never one
        if (d.isEmpty() || !d.contains(".") || d.startsWith(".") || loopback(page) || page.matches("[0-9.]+")) return false;
        return under(page, d) && under(item, d);
    }
}
