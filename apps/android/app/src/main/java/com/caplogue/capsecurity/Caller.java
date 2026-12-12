package com.caplogue.capsecurity;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * #1660: who is asking the phone's passkey provider, and for which site (plain Java, test/PasskeyTest.java).
 *
 * A browser (an app on Credential Manager's privileged list, checked by its signing key in
 * CallingAppInfo.getOrigin) says which web page asks: its origin. The rpId must then be that page's host or a
 * parent domain of it (WebAuthn's rule, the extension's allowedRpId in packages/core passkey.ts; the vault
 * page checks the public suffix list once more, as the extension does).
 *
 * Any other app has no web origin: its origin is "android:apk-key-hash:" + its signing key's SHA-256, and it
 * may use a site's passkeys only when the site says so in its Digital Asset Links file
 * (https://&lt;rpId&gt;/.well-known/assetlinks.json: relation delegate_permission/common.get_login_creds, target
 * android_app with this package and this key). Without that file, or with any doubt, the request is refused.
 */
public final class Caller {
    private Caller() {}

    public static final String GET_LOGIN_CREDS = "delegate_permission/common.get_login_creds";

    /** The origin and rpId this request is answered for. */
    public static final class Ok {
        public final String origin, rpId;
        /** true: an app checked through Digital Asset Links (not a browser) */
        public final boolean app;

        Ok(String origin, String rpId, boolean app) {
            this.origin = origin;
            this.rpId = rpId;
            this.app = app;
        }
    }

    /** A DNS name that may be an rpId: letters, digits, "-" and ".", at least one dot, no IP address. */
    public static boolean hostname(String h) {
        if (h == null || h.length() > 253 || !h.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) return false;
        return !h.matches("[0-9.]+");
    }

    private static String clean(String rp) {
        return rp == null ? null : rp.trim().toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
    }

    /** A browser's request: the page's origin as the browser gave it, the rpId the page asked for (null = its host). */
    public static Ok web(String origin, String requestedRp) throws Passkey.Refused {
        URI u;
        try {
            u = new URI(origin);
        } catch (Exception e) {
            throw new Passkey.Refused("SecurityError", "the browser gave no usable origin");
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
        boolean local = scheme.equals("http") && host.equals("localhost");
        if (!scheme.equals("https") && !local) throw new Passkey.Refused("SecurityError", "passkeys only on https pages");
        if (u.getRawPath() != null && !u.getRawPath().isEmpty() && !u.getRawPath().equals("/")) throw new Passkey.Refused("SecurityError", "an origin has no path");
        if (!local && !hostname(host)) throw new Passkey.Refused("SecurityError", "an IP address cannot have passkeys");
        String rp = requestedRp == null || requestedRp.isEmpty() ? host : clean(requestedRp);
        if (rp.equals(host)) return new Ok(origin.replaceAll("/$", ""), rp, false);
        if (!hostname(rp) || !host.endsWith("." + rp)) throw new Passkey.Refused("SecurityError", "the page asked for another site's passkeys");
        return new Ok(origin.replaceAll("/$", ""), rp, false);
    }

    /** An app's WebAuthn origin (what Credential Manager puts in its clientDataJSON): android:apk-key-hash:&lt;base64url SHA-256&gt;. */
    public static String apkOrigin(byte[] signingCert) {
        return "android:apk-key-hash:" + Passkey.b64u(Passkey.sha256(signingCert));
    }

    /** "AB:CD:…" of the certificate's SHA-256 (Digital Asset Links' form). */
    public static String fingerprint(byte[] signingCert) {
        byte[] d = Passkey.sha256(signingCert);
        StringBuilder b = new StringBuilder();
        for (byte x : d) b.append(b.length() == 0 ? "" : ":").append(String.format("%02X", x & 0xff));
        return b.toString();
    }

    /** True when the site's assetlinks.json lets this package, signed with this key, use its sign-in credentials. */
    @SuppressWarnings("unchecked")
    public static boolean dalAllows(String assetlinks, String pkg, byte[] signingCert) {
        if (assetlinks == null || pkg == null || signingCert == null) return false;
        Object all;
        try {
            all = Json.parse(assetlinks);
        } catch (Json.Bad e) {
            return false;
        }
        if (!(all instanceof List)) return false;
        String fp = fingerprint(signingCert);
        for (Object s : (List<Object>) all) {
            if (!(s instanceof Map)) continue;
            Map<String, Object> st = (Map<String, Object>) s;
            if (!Json.a(st, "relation").contains(GET_LOGIN_CREDS)) continue;
            Map<String, Object> t = Json.o(st, "target");
            if (!"android_app".equals(Json.s(t, "namespace")) || !pkg.equals(Json.s(t, "package_name"))) continue;
            for (Object f : Json.a(t, "sha256_cert_fingerprints")) if (f instanceof String && ((String) f).trim().equalsIgnoreCase(fp)) return true;
        }
        return false;
    }

    /**
     * An app's request. The rpId must be named (an app has no host to default to) and the site's
     * assetlinks.json (fetched by the caller from https://&lt;rpId&gt;/.well-known/assetlinks.json; null when it
     * could not be read) must allow this package and key.
     */
    public static Ok app(String pkg, byte[] signingCert, String requestedRp, String assetlinks, String ownPackage) throws Passkey.Refused {
        if (pkg == null || pkg.equals(ownPackage)) throw new Passkey.Refused("NotAllowedError", "not for this app");
        if (signingCert == null) throw new Passkey.Refused("SecurityError", "the app's signing key is unknown");
        String rp = clean(requestedRp);
        if (!hostname(rp)) throw new Passkey.Refused("SecurityError", "the app named no site");
        if (!dalAllows(assetlinks, pkg, signingCert)) throw new Passkey.Refused("SecurityError", rp + " does not link " + pkg + " to its passkeys");
        return new Ok(apkOrigin(signingCert), rp, true);
    }
}
