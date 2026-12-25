package com.caplogue.capsecurity;

/**
 * #3370 (点検書 F-2): which file names and types the vault page may save into Downloads (SaveBridge). Plain Java, so
 * the computer tests it (test/SaveNameTest.java). A name with a path in it (/ \ : ..), a control character, a leading
 * dot or more than 120 characters is refused: the page names a file, never a place.
 */
final class SaveName {
    /** The largest file the page may hand over (an attachment is at most 25 MB; base64 and JSON on top). */
    static final int MAX_BYTES = 26 * 1024 * 1024;
    static final int MAX_NAME = 120;

    private SaveName() {}

    /** The name as it is, or null when it may not be used. */
    static String check(String name) {
        if (name == null) return null;
        String n = name.trim();
        if (n.isEmpty() || n.length() > MAX_NAME || !n.equals(name)) return null;
        if (n.startsWith(".") || n.contains("..")) return null;
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            if (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') return null;
            // no bidi overrides: "txt.exe" shown as "exe.txt"
            if (c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069) return null;
        }
        return n;
    }

    /** The MIME type as a plain type/subtype (parameters such as charset dropped), or application/octet-stream. */
    static String type(String t) {
        if (t == null) return "application/octet-stream";
        String base = t.split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT);
        return base.matches("[a-z]{1,20}/[a-z0-9][a-z0-9.+-]{0,80}") ? base : "application/octet-stream";
    }

    /** #3370 (F-3): the MIME types of an input's accept attribute for the picker (".json"-style extensions: left to "all files"). */
    static String[] mimeTypes(String[] accept) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (accept != null) for (String a : accept) for (String t : a.split(",")) {
            String x = t.trim().toLowerCase(java.util.Locale.ROOT);
            if (x.matches("[a-z*]{1,20}/[a-z0-9*][a-z0-9.+*-]{0,80}")) out.add(x);
        }
        return out.toArray(new String[0]);
    }
}
