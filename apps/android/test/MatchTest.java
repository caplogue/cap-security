import com.caplogue.capsecurity.Match;

/** Checks Match.java on the computer (no phone): which saved login may fill which form (audit T-37). */
public class MatchTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    public static void main(String[] a) {
        ok(Match.allowed("https://example.com/login", false, null, "example.com", null), "the same host fills");
        ok(Match.allowed("https://www.example.com/", false, null, "example.com", null), "www. is the same site");
        ok(Match.allowed("example.com", false, null, "www.example.com", null), "a bare host in the item");
        ok(!Match.allowed("https://login.example.com", false, null, "shop.example.com", null), "another host of the same domain does not fill (exact by default)");
        ok(Match.allowed("https://login.example.com", true, "example.com", "shop.example.com", null), "match=domain: another host of the domain fills");
        ok(!Match.allowed("https://example.com", true, "example.com", "example.com.evil.test", null), "example.com.evil.test never fills example.com");
        ok(!Match.allowed("https://example.com", true, "com", "evil.com", null), "a bare suffix is never a domain");
        ok(!Match.allowed("https://example.com", false, null, "examp1e.com", null), "a look-alike does not fill");
        ok(!Match.allowed("http://localhost:8787/", false, null, "127.0.0.1", null), "localhost and 127.0.0.1 are different");
        ok(Match.allowed("http://localhost:8787/login", false, null, "localhost", null), "localhost (any port) fills localhost");
        ok(!Match.allowed("ftp://example.com", false, null, "example.com", null), "only http(s) item URLs fill web pages");
        ok(!Match.allowed("https://example.com", false, null, null, "com.example"), "a web item does not fill an app");
        ok(Match.allowed("androidapp://com.example", false, null, null, "com.example"), "androidapp://<package> fills that app");
        ok(!Match.allowed("androidapp://com.example", false, null, null, "com.example.evil"), "and no other app");
        ok(!Match.allowed("androidapp://com.example", false, null, "example.com", null), "an app item does not fill a web page");
        ok(!Match.allowed(null, false, null, "example.com", null), "an item without a URL fills nothing");
        if (fails > 0) {
            System.out.println(fails + " failed");
            System.exit(1);
        }
        System.out.println("match: all passed");
    }
}
