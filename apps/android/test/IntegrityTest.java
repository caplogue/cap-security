import com.caplogue.capsecurity.Integrity;
import java.util.List;
import java.util.Set;

/** Checks Integrity.java on the computer (no phone): each sign is seen, and a clean phone shows nothing. */
public class IntegrityTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    static final class Fake implements Integrity.Probe {
        Set<String> files = Set.of();
        String tags = "release-keys";
        String type = "user";
        boolean dbg = false;
        String status = "Name:\tcapsecurity\nState:\tS (sleeping)\nTracerPid:\t0\n";
        String maps = "7f00 r-xp /system/lib64/libc.so\n7f10 r-xp /data/app/com.caplogue.capsecurity/base.apk\n";
        List<String> certs = List.of("aa11");
        List<String> history = List.of();

        public boolean exists(String p) { return files.contains(p); }
        public String buildTags() { return tags; }
        public String buildType() { return type; }
        public boolean debuggerAttached() { return dbg; }
        public String procStatus() { return status; }
        public String procMaps() { return maps; }
        public List<String> signingCerts() { return certs; }
        public List<String> signingHistory() { return history; }
    }

    public static void main(String[] a) {
        ok(Integrity.check(new Fake(), "AA:11").isEmpty(), "a clean phone with the real signature shows nothing");
        ok(Integrity.check(new Fake(), "").isEmpty(), "no expected certificate in this build: the signature is not checked");

        Fake f = new Fake();
        f.files = Set.of("/data/adb/magisk");
        ok(Integrity.check(f, "").equals(List.of(Integrity.ROOT)), "Magisk's folder = root");
        f = new Fake();
        f.tags = "test-keys";
        ok(Integrity.check(f, "").equals(List.of(Integrity.ROOT)), "a test-keys system = root");
        f = new Fake();
        f.tags = "dev-keys";
        f.type = "userdebug";
        ok(Integrity.check(f, "").equals(List.of(Integrity.ROOT)), "a userdebug system (adb root, su hidden in /system/xbin) = root");
        f.type = "eng";
        ok(Integrity.check(f, "").equals(List.of(Integrity.ROOT)), "an eng system = root");

        f = new Fake();
        f.dbg = true;
        ok(Integrity.check(f, "").equals(List.of(Integrity.DEBUGGER)), "a Java debugger = debugger");
        f = new Fake();
        f.status = "Name:\tx\nTracerPid:\t4321\n";
        ok(Integrity.check(f, "").equals(List.of(Integrity.DEBUGGER)), "a ptrace tracer = debugger");
        f = new Fake();
        f.status = null;
        ok(Integrity.check(f, "").isEmpty(), "an unreadable /proc/self/status is not a finding");

        f = new Fake();
        f.maps += "7f20 r-xp /data/local/tmp/re.frida.server/frida-agent-64.so\n";
        ok(Integrity.check(f, "").equals(List.of(Integrity.HOOK)), "frida in the process = hook");

        f = new Fake();
        f.certs = List.of("bb22");
        ok(Integrity.check(f, "aa11, cc33").equals(List.of(Integrity.RESIGNED)), "signed by another key = resigned");
        ok(Integrity.check(f, "aa11,BB:22").isEmpty(), "either listed key (upload or Play's) is accepted");
        f.certs = List.of();
        ok(Integrity.check(f, "aa11").equals(List.of(Integrity.RESIGNED)), "no certificate at all = resigned");

        // #4074: Play's app signing key upgrade. The install is signed with the new key, the old one is in the lineage
        String play = "11:53:A1:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:89:04";
        String upload = "09:E1:E5:95:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:1B:ED";
        String expected = play + "," + upload;
        f = new Fake();
        f.certs = List.of("11:53:a1:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:89:04".replace(":", ""));
        ok(Integrity.check(f, expected).isEmpty(), "installed from Play, signed with Play's app signing key = no warning");
        f.certs = List.of("e512ec00");
        ok(Integrity.check(f, expected).equals(List.of(Integrity.RESIGNED)), "signed by the upgraded key without lineage = resigned (the old behaviour of 0.39.3)");
        f.history = List.of(play.replace(":", "").toLowerCase(), "e512ec00");
        ok(Integrity.check(f, expected).isEmpty(), "upgraded key whose lineage holds Play's key = no warning");
        f.history = List.of("dead01", "e512ec00");
        ok(Integrity.check(f, expected).equals(List.of(Integrity.RESIGNED)), "a lineage of unrelated keys = resigned");
        f.certs = List.of("e512ec00", "beef");
        f.history = List.of(play.replace(":", ""));
        ok(Integrity.check(f, expected).equals(List.of(Integrity.RESIGNED)), "several signers: the lineage is not used, each must be listed");
        f = new Fake();
        f.certs = List.of("bb22");
        ok(Integrity.check(f, "aa11,cc33").equals(List.of(Integrity.RESIGNED)), "an unrelated value in CAP_CERTS = resigned");

        f = new Fake();
        f.files = Set.of("/system/xbin/su");
        f.dbg = true;
        f.maps = "libxposed_art.so";
        f.certs = List.of("ff");
        ok(Integrity.check(f, "aa").equals(List.of(Integrity.ROOT, Integrity.DEBUGGER, Integrity.HOOK, Integrity.RESIGNED)), "all four, in a fixed order");

        if (fails > 0) {
            System.out.println(fails + " failed");
            System.exit(1);
        }
    }
}
