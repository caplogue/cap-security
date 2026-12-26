package com.caplogue.capsecurity;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * MASVS-RESILIENCE-1/2/4 (#1519): signs that this phone or this copy of the app cannot be trusted
 * (root, a debugger or a hooking tool attached, an app signed by someone else).
 *
 * What it does with them (仮決め ?ask): the vault still opens, but the gate shows a warning first.
 * The vault is end-to-end encrypted and its source is public (AGPL), so a determined attacker with
 * root can bypass any check made inside the app; the warning is for the owner, who may not know.
 * Plain Java with a Probe so test/IntegrityTest.java runs it on the computer (no phone).
 */
public final class Integrity {
    private Integrity() {}

    /** What the phone looks like. MainActivity reads the real one; the test fakes it. */
    public interface Probe {
        boolean exists(String path);

        /** android.os.Build.TAGS */
        String buildTags();

        /** android.os.Build.TYPE ("user" on phones in shops; "userdebug" / "eng" let adb run as root) */
        String buildType();

        /** android.os.Debug.isDebuggerConnected() || waitingForDebugger() */
        boolean debuggerAttached();

        /** The text of /proc/self/status, or null. */
        String procStatus();

        /** The text of /proc/self/maps, or null (only the names are looked at). */
        String procMaps();

        /** SHA-256 (hex, lower case) of each certificate the installed app is signed with now. */
        List<String> signingCerts();

        /**
         * SHA-256 (hex, lower case) of every certificate in the signing lineage (APK signature scheme v3 key
         * rotation), oldest first and the current one last; empty when the app has several signers or no lineage.
         * Google Play's app signing key upgrade (#4074) signs installs on Android 13+ with the new key and carries
         * the old one here: each step of the lineage is signed by the key before it, so someone who re-signs the
         * app cannot put our key into their lineage.
         */
        List<String> signingHistory();
    }

    /** Where su and the root managers put their files. */
    static final String[] ROOT_PATHS = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su", "/vendor/bin/su",
        "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/system/app/Superuser.apk",
        "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap", "/sbin/.magisk", "/cache/.disable_magisk",
    };

    /** Libraries a hooking tool loads into the app. */
    static final String[] HOOKS = {"frida", "gum-js-loop", "xposed", "lsposed", "substrate", "edxp", "zygisk"};

    public static final String ROOT = "root";
    public static final String DEBUGGER = "debugger";
    public static final String HOOK = "hook";
    public static final String RESIGNED = "resigned";

    /**
     * What is wrong, in a fixed order (empty = nothing seen).
     *
     * @param expectedCerts SHA-256 of the certificates a real copy is signed with, comma separated
     *     (the upload key and Google Play's app signing key); empty = not known in this build, no check
     */
    public static List<String> check(Probe p, String expectedCerts) {
        List<String> found = new ArrayList<>();
        if (rooted(p)) found.add(ROOT);
        if (p.debuggerAttached() || tracerPid(p.procStatus()) > 0) found.add(DEBUGGER);
        if (hooked(p.procMaps())) found.add(HOOK);
        if (resigned(p.signingCerts(), p.signingHistory(), expectedCerts)) found.add(RESIGNED);
        return Collections.unmodifiableList(found);
    }

    static boolean rooted(Probe p) {
        String tags = p.buildTags();
        if (tags != null && tags.contains("test-keys")) return true;
        // a userdebug / eng system gives root to anyone with adb (`adb root`). Its su sits in /system/xbin,
        // which is root:shell 0750 there, so an app cannot even see the file: the build type is the sign
        String type = p.buildType();
        if ("userdebug".equals(type) || "eng".equals(type)) return true;
        for (String path : ROOT_PATHS) if (p.exists(path)) return true;
        return false;
    }

    /** TracerPid of /proc/self/status (a debugger or ptrace hook), 0 when none or unreadable. */
    static int tracerPid(String status) {
        if (status == null) return 0;
        for (String line : status.split("\n")) {
            if (line.startsWith("TracerPid:")) {
                try {
                    return Integer.parseInt(line.substring("TracerPid:".length()).trim());
                } catch (NumberFormatException e) {
                    return 0;
                }
            }
        }
        return 0;
    }

    static boolean hooked(String maps) {
        if (maps == null) return false;
        String m = maps.toLowerCase(Locale.ROOT);
        for (String h : HOOKS) if (m.contains(h)) return true;
        return false;
    }

    static boolean resigned(List<String> certs, List<String> history, String expected) {
        if (expected == null || expected.trim().isEmpty()) return false;
        if (certs == null || certs.isEmpty()) return true;
        List<String> ok = new ArrayList<>();
        for (String e : expected.split(",")) {
            String s = norm(e);
            if (!s.isEmpty()) ok.add(s);
        }
        boolean all = true;
        for (String c : certs) if (!ok.contains(norm(c))) all = false;
        if (all) return false;
        // one signer whose key was rotated (Play's key upgrade): ours if a key we know is in its lineage
        if (certs.size() == 1 && history != null) for (String h : history) if (ok.contains(norm(h))) return false;
        return true;
    }

    private static String norm(String s) {
        return s == null ? "" : s.trim().replace(":", "").toLowerCase(Locale.ROOT);
    }
}
