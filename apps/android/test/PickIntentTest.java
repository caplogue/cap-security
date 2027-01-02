import com.caplogue.capsecurity.PickIntent;

/** #5707 (MASA 1.5.1.4): the autofill picker opens only for our own service's intent (PickIntent.java, no phone). */
public class PickIntentTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    public static void main(String[] a) {
        String own = "com.caplogue.capsecurity";
        ok(PickIntent.accepted(PickIntent.ACTION, own, own), "our action and our package: the picker opens");
        ok(!PickIntent.accepted(null, own, own), "no action (the old intent): refused");
        ok(!PickIntent.accepted("android.intent.action.MAIN", own, own), "another action: refused");
        ok(!PickIntent.accepted(PickIntent.ACTION, null, own), "no package named: refused");
        ok(!PickIntent.accepted(PickIntent.ACTION, "com.example.other", own), "another package: refused");
        ok(!PickIntent.accepted(PickIntent.ACTION, own, null) && !PickIntent.accepted(PickIntent.ACTION, "", ""), "our own package unknown: refused");
        ok(PickIntent.ACTION.startsWith(own + ".action."), "the action is in our own namespace");
        if (fails > 0) {
            System.out.println(fails + " failure(s)");
            System.exit(1);
        }
        System.out.println("PickIntentTest: all passed");
    }
}
