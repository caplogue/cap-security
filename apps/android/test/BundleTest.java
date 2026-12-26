import com.caplogue.capsecurity.Bundle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/** Checks Bundle.java on the computer (no phone): the hash check and which requests stay inside the app. */
public class BundleTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    static boolean broken(Bundle.Source s) {
        try {
            Bundle.load(s);
            return false;
        } catch (Bundle.Broken e) {
            return true;
        }
    }

    public static void main(String[] a) throws Exception {
        Path dir = Path.of(a[0]);
        Map<String, byte[]> real = new HashMap<>();
        try (var st = Files.list(dir)) {
            for (Path p : (Iterable<Path>) st::iterator) real.put(p.getFileName().toString(), Files.readAllBytes(p));
        }
        Bundle b = Bundle.load(real::get);
        ok(b.files.containsKey("index.html") && b.files.containsKey("app.js"), "the built vault loads (" + b.files.size() + " files, build " + b.build + ")");
        String o = "https://vault.example.com";
        ok("index.html".equals(b.route(o, o + "/", "GET", true)), "/ is the app's index.html");
        ok("app.js".equals(b.route(o, o + "/app.js", "GET", false)), "app.js comes from the app");
        ok("app.js".equals(b.route(o, o + "/app.js", "HEAD", false)), "HEAD too");
        ok(b.route(o, o + "/app.js", "POST", false) == null, "POST goes to the server");
        ok(b.route(o, o + "/api/sync", "GET", false) == null, "the API goes to the server");
        ok(b.route(o, o + "/api", "GET", true) == null, "/api goes to the server");
        ok(b.route(o, o + "/verify-email?t=1", "GET", true) == null, "server-only pages go to the server");
        ok(b.route(o, o + "/.well-known/security.txt", "GET", true) == null, ".well-known goes to the server");
        ok(b.route(o, o + "/build.json", "GET", false) == null, "build.json is never served from the app");
        ok("index.html".equals(b.route(o, o + "/emergency", "GET", true)), "other vault pages open the app's page");
        ok(b.route(o, o + "/nothing.js", "GET", false) == null, "an unknown file is not made up");
        ok(b.route(o, "https://evil.example.com/app.js", "GET", false) == null, "another origin is never answered");
        ok(b.route(o, "https://vault.example.com.evil.com/app.js", "GET", false) == null, "a look-alike origin is not either");
        ok(b.route(o, "http://vault.example.com/app.js", "GET", false) == null, "nor plain http");

        // MASVS-PLATFORM-2: the server's own pages never load in the vault's origin inside the app
        for (String p : new String[] {"/turnstile", "/verify-email?t=1", "/verify-destination", "/.well-known/security.txt", "/security.txt", "/mcp"}) {
            ok(Bundle.isServerPage(o, o + p), p + " is a server page the app never loads in the vault's origin");
        }
        ok(!Bundle.isServerPage(o, o + "/api/sync") && !Bundle.isServerPage(o, o + "/api"), "the API is not a page (it goes to the server)");
        ok(!Bundle.isServerPage(o, o + "/") && !Bundle.isServerPage(o, o + "/emergency") && !Bundle.isServerPage(o, o + "/app.js"), "the vault's own pages are the app's");
        ok(!Bundle.isServerPage(o, "https://check.example.com/turnstile"), "the check on its own origin is not the vault's");
        String t = "https://check.example.com";
        ok(t.equals(Bundle.turnstileOriginOf(t + "\n", o)), "turnstile.txt names the check's origin");
        ok("".equals(Bundle.turnstileOriginOf(null, o)) && "".equals(Bundle.turnstileOriginOf("", o)), "no turnstile.txt = no frame");
        for (String bad : new String[] {o, "http://check.example.com", t + "/turnstile", "https://*.example.com", "javascript:alert(1)"}) {
            ok("".equals(Bundle.turnstileOriginOf(bad, o)), "turnstile.txt " + bad + " is refused");
        }
        // every file of the vault in the app frames that origin only (none when there is none)
        ok(Bundle.headers(t).get("Content-Security-Policy").contains("frame-src " + t + ";"), "the policy frames the check's origin only");
        ok(Bundle.headers("").get("Content-Security-Policy").contains("frame-src 'none';") && !Bundle.CSP_WEB.contains("'self'; frame-ancestors"), "without it, no frame at all (not 'self')");
        ok(!Bundle.headers(t).get("Content-Security-Policy").matches(".*frame-src[^;]*'self'.*"), "the vault's origin is never framed");
        // #2473: World's bridge is in connect-src only when the server has World ID (worldid.txt = "1")
        ok(Bundle.worldIdOf("1\n") && !Bundle.worldIdOf(null) && !Bundle.worldIdOf("") && !Bundle.worldIdOf("0") && !Bundle.worldIdOf("https://evil.example") && !Bundle.worldIdOf("1 https://evil.example"), "worldid.txt is 1 or nothing");
        ok(Bundle.headers(t, true).get("Content-Security-Policy").contains("connect-src 'self' https://api.pwnedpasswords.com https://bridge.worldcoin.org; manifest-src"), "with World ID the policy lets the page reach World's bridge");
        ok(Bundle.headers(t, false).get("Content-Security-Policy").contains("connect-src 'self' https://api.pwnedpasswords.com; manifest-src") && Bundle.headers(t).equals(Bundle.headers(t, false)) && !Bundle.CSP_WEB.contains("worldcoin"), "without it the bridge stays closed");
        ok(Bundle.cspWeb(t, true).replace(" https://bridge.worldcoin.org", "").equals(Bundle.cspWeb(t, false)), "World ID changes connect-src only");

        Map<String, byte[]> changed = new HashMap<>(real);
        byte[] js = changed.get("app.js").clone();
        js[0] ^= 1;
        changed.put("app.js", js);
        ok(broken(changed::get), "a changed file stops the app");
        Map<String, byte[]> missing = new HashMap<>(real);
        missing.remove("app.css");
        ok(broken(missing::get), "a missing file stops the app");
        Map<String, byte[]> noManifest = new HashMap<>(real);
        noManifest.remove("build.json");
        ok(broken(noManifest::get), "no build.json stops the app");
        for (String bad : new String[] {"[]", "{}", "{\"a\\u0062\":\"x\"}", "{\"x\":\"1\",\"x\":\"1\"}", "{\"../x\":\"1\"}", "{\"x\":1}"}) {
            Map<String, byte[]> m = new HashMap<>(real);
            m.put("build.json", bad.getBytes(StandardCharsets.UTF_8));
            ok(broken(m::get), "build.json " + bad + " is refused");
        }
        ok("text/javascript".equals(Bundle.typeOf("app.js")) && Bundle.isText("text/javascript") && !Bundle.isText("image/png"), "types");
        ok("https://a.b:8443".equals(Bundle.originOf("https://A.b:8443/x?y")) && Bundle.originOf("nonsense") == null, "originOf");

        System.out.println(fails == 0 ? "all passed" : fails + " failed");
        System.exit(fails == 0 ? 0 : 1);
    }
}
