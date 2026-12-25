import com.caplogue.capsecurity.SaveNameAccess;

/** #3370: which names the vault page may save into Downloads, and the picker's types (SaveName.java, no phone). */
public class SaveNameTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    public static void main(String[] a) {
        ok("cap-security-recovery-code.txt".equals(SaveNameAccess.check("cap-security-recovery-code.txt")), "the recovery code's name is kept");
        ok("請求書 2026-12.pdf".equals(SaveNameAccess.check("請求書 2026-12.pdf")), "a Japanese name with a space is kept");
        for (String bad : new String[] {"../x.txt", "a/b.txt", "a\\b.txt", "C:x.txt", "/etc/passwd", "..", ".hidden", "x..txt", " lead.txt", "trail.txt ", "a\nb.txt", "a\u0000b", "a\u202ett.exe", "a*b", "a?b", "a|b", "", null}) {
            ok(SaveNameAccess.check(bad) == null, "refused: " + (bad == null ? "null" : bad.replace("\n", "\\n").replace("\u0000", "\\0").replace("\u202e", "\\u202e")));
        }
        ok(SaveNameAccess.check("x".repeat(121)) == null && SaveNameAccess.check("x".repeat(120)) != null, "at most 120 characters");
        ok("text/plain".equals(SaveNameAccess.type("text/plain;charset=utf-8")), "the type without its parameters");
        ok("application/octet-stream".equals(SaveNameAccess.type("text/html<script>")) && "application/octet-stream".equals(SaveNameAccess.type(null)), "an odd type is octet-stream");
        String[] t = SaveNameAccess.mimeTypes(new String[] {"application/json,.csv", " text/csv ", "image/*", ".1pux"});
        ok(java.util.Arrays.equals(t, new String[] {"application/json", "text/csv", "image/*"}), "the picker gets the MIME types of accept, not the extensions");
        ok(SaveNameAccess.MAX_BYTES >= 25 * 1024 * 1024, "room for a 25 MB attachment");
        if (fails > 0) {
            System.out.println(fails + " failed");
            System.exit(1);
        }
    }
}
