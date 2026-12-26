package com.caplogue.capsecurity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The web vault inside the app (v0.37). Plain Java with no Android classes, so it can be
 * tested on a computer (test/BundleTest.java). Same rules as the desktop app (apps/desktop/src/serve.mjs).
 *
 * The vault's files ship inside the app and every one is checked against build.json when the
 * app starts: a missing or changed file stops the app. Requests for those files never reach the
 * network, so the code that handles the master password is the code that was installed.
 */
public final class Bundle {
    /** Reads a file of the bundled vault, or returns null when it is not there. */
    public interface Source {
        byte[] read(String name);
    }

    /** World's bridge: where IDKit talks to from the vault's page (apps/server/src/cspweb.ts WORLDID_BRIDGE). */
    public static final String WORLDID_BRIDGE = "https://bridge.worldcoin.org";

    /**
     * The same policy the server sends with the web vault (apps/server/src/cspweb.ts cspWeb). frame-src
     * names the Turnstile check's own origin (turnstile.txt, MASVS-PLATFORM-2) and nothing else: the
     * server's pages never run inside the vault's origin in the app. connect-src names World's bridge
     * only when the server has World ID (worldid.txt, #2473).
     */
    public static String cspWeb(String turnstileOrigin) {
        return cspWeb(turnstileOrigin, false);
    }

    public static String cspWeb(String turnstileOrigin, boolean worldId) {
        return "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; "
            + "connect-src 'self' https://api.pwnedpasswords.com" + (worldId ? " " + WORLDID_BRIDGE : "") + "; manifest-src 'self'; frame-src "
            + (turnstileOrigin == null || turnstileOrigin.isEmpty() ? "'none'" : turnstileOrigin)
            + "; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
            + "require-trusted-types-for 'script'";
    }

    /** cspWeb without a Turnstile origin (no frames at all). */
    public static final String CSP_WEB = cspWeb("");

    /** Headers the app sends with its own files. */
    public static Map<String, String> headers(String turnstileOrigin) {
        return headers(turnstileOrigin, false);
    }

    public static Map<String, String> headers(String turnstileOrigin, boolean worldId) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Security-Policy", cspWeb(turnstileOrigin, worldId));
        h.put("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
        h.put("X-Content-Type-Options", "nosniff");
        h.put("X-Frame-Options", "DENY");
        h.put("Referrer-Policy", "no-referrer");
        h.put("Cross-Origin-Opener-Policy", "same-origin");
        h.put("Cross-Origin-Resource-Policy", "same-origin");
        h.put("Cache-Control", "no-store, no-transform");
        return Collections.unmodifiableMap(h);
    }

    public static final Map<String, String> HEADERS = headers("");

    /**
     * The Turnstile check's origin from turnstile.txt (written at build time from CAP_TURNSTILE_ORIGIN),
     * or "" when there is none or it is not a plain https origin apart from the vault's.
     */
    public static String turnstileOriginOf(String raw, String vaultOrigin) {
        if (raw == null) return "";
        String t = raw.trim();
        if (t.isEmpty()) return "";
        String o = originOf(t);
        if (o == null || !o.equals(t) || !o.startsWith("https://") || o.equals(vaultOrigin)) return "";
        return o;
    }

    /** worldid.txt (written at build time from CAP_WORLDID): "1" = the server has World ID. Anything else, or no file: not. */
    public static boolean worldIdOf(String raw) {
        return raw != null && raw.trim().equals("1");
    }

    /** Pages that only the server has (they are not part of the web vault's build). */
    private static final String[] SERVER_ONLY = {"/verify-destination", "/verify-email", "/turnstile", "/.well-known/", "/security.txt", "/mcp"};

    public final Map<String, byte[]> files;
    public final String build;

    private Bundle(Map<String, byte[]> files, String build) {
        this.files = files;
        this.build = build;
    }

    /** Thrown when the bundled vault cannot be vouched for. */
    public static final class Broken extends Exception {
        public Broken(String m) {
            super(m);
        }
    }

    /** Reads every file named in build.json and checks its SHA-256. */
    public static Bundle load(Source src) throws Broken {
        byte[] raw = src.read("build.json");
        if (raw == null) throw new Broken("the web vault inside the app is missing build.json");
        Map<String, String> manifest = parseFlat(new String(raw, StandardCharsets.UTF_8));
        Map<String, byte[]> files = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : manifest.entrySet()) {
            String name = e.getKey();
            if (name.isEmpty() || name.contains("/") || name.contains("\\") || name.startsWith(".")) throw new Broken("bad file name in build.json: " + name);
            byte[] body = src.read(name);
            if (body == null) throw new Broken("the web vault inside the app is missing " + name);
            if (!sha256(body).equals(e.getValue())) throw new Broken("the web vault inside the app was changed: " + name);
            files.put(name, body);
        }
        if (!files.containsKey("index.html") || !files.containsKey("app.js")) throw new Broken("the web vault inside the app is incomplete");
        return new Bundle(Collections.unmodifiableMap(files), sha256(raw).substring(0, 16));
    }

    /** "https://host[:port]" of a URL, lower-cased, or null. */
    public static String originOf(String url) {
        try {
            java.net.URI u = new java.net.URI(url);
            if (u.getScheme() == null || u.getHost() == null) return null;
            return u.getScheme().toLowerCase() + "://" + u.getHost().toLowerCase() + (u.getPort() == -1 ? "" : ":" + u.getPort());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Which bundled file answers a request, or null to let it go to the network.
     * Only GET and HEAD for the vault's own origin are answered from the app.
     */
    public String route(String origin, String url, String method, boolean navigate) {
        if (!origin.equals(originOf(url))) return null;
        if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) return null;
        String p;
        try {
            p = new java.net.URI(url).getPath();
        } catch (Exception e) {
            return null;
        }
        if (p == null || p.isEmpty()) p = "/";
        if (isServerPath(p)) return null;
        if (p.equals("/") || p.equals("/index.html")) return "index.html";
        String name = p.substring(1);
        // build.json is the server's; the app's own copy is not something to serve
        if (!name.equals("build.json") && files.containsKey(name)) return name;
        // any other page of the vault (links like /emergency) opens the app's own page
        if (navigate) return "index.html";
        return null;
    }

    /**
     * True for a page only the server has (/verify-email, /turnstile…) on the vault's origin: the app
     * never loads one there (MASVS-PLATFORM-2). Its code is not the app's and it may load other
     * scripts, which in the vault's origin would reach the device keys' bridges and the vault's
     * storage. A tap on such a link opens the outside browser instead (MainActivity).
     */
    public static boolean isServerPage(String origin, String url) {
        if (!origin.equals(originOf(url))) return false;
        String p;
        try {
            p = new java.net.URI(url).getPath();
        } catch (Exception e) {
            return false;
        }
        if (p == null || p.isEmpty()) return false;
        return isServerPath(p) && !(p.equals("/api") || p.startsWith("/api/"));
    }

    static boolean isServerPath(String p) {
        if (p.equals("/api") || p.startsWith("/api/")) return true;
        for (String s : SERVER_ONLY) {
            if (s.endsWith("/") ? p.startsWith(s) : p.equals(s) || p.startsWith(s + "/")) return true;
        }
        return false;
    }

    private static final Map<String, String> TYPES = Map.of(
        ".html", "text/html", ".js", "text/javascript", ".css", "text/css", ".svg", "image/svg+xml", ".ico", "image/x-icon",
        ".png", "image/png", ".webmanifest", "application/manifest+json", ".json", "application/json");

    public static String typeOf(String name) {
        int i = name.lastIndexOf('.');
        String t = i < 0 ? null : TYPES.get(name.substring(i));
        return t == null ? "application/octet-stream" : t;
    }

    /** True for types the page reads as text (the WebView takes the charset separately). */
    public static boolean isText(String type) {
        return type.startsWith("text/") || type.endsWith("json") || type.equals("image/svg+xml");
    }

    static String sha256(byte[] b) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(b);
            StringBuilder s = new StringBuilder();
            for (byte x : d) s.append(String.format("%02x", x));
            return s.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** build.json is one flat object of "name": "hex" strings; nothing else is accepted. */
    static Map<String, String> parseFlat(String json) throws Broken {
        Map<String, String> out = new LinkedHashMap<>();
        String s = json.trim();
        if (!s.startsWith("{") || !s.endsWith("}")) throw new Broken("build.json is not an object");
        s = s.substring(1, s.length() - 1).trim();
        int i = 0;
        while (i < s.length()) {
            int[] k = new int[1];
            String key = readString(s, i, k);
            i = skip(s, k[0]);
            if (i >= s.length() || s.charAt(i) != ':') throw new Broken("build.json is malformed");
            int[] v = new int[1];
            String val = readString(s, skip(s, i + 1), v);
            if (out.put(key, val) != null) throw new Broken("build.json names a file twice: " + key);
            i = skip(s, v[0]);
            if (i < s.length()) {
                if (s.charAt(i) != ',') throw new Broken("build.json is malformed");
                i = skip(s, i + 1);
            }
        }
        if (out.isEmpty()) throw new Broken("build.json is empty");
        return out;
    }

    private static int skip(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    /** A JSON string without escapes (file names and hex); end[0] is the index after it. */
    private static String readString(String s, int i, int[] end) throws Broken {
        if (i >= s.length() || s.charAt(i) != '"') throw new Broken("build.json is malformed");
        int e = s.indexOf('"', i + 1);
        if (e < 0) throw new Broken("build.json is malformed");
        String v = s.substring(i + 1, e);
        if (v.indexOf('\\') >= 0) throw new Broken("build.json is malformed");
        end[0] = e + 1;
        return v;
    }
}
