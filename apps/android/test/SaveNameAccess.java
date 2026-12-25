package com.caplogue.capsecurity;

/** Opens the package-private SaveName to the computer test (test/SaveNameTest.java). */
public final class SaveNameAccess {
    public static final int MAX_BYTES = SaveName.MAX_BYTES;

    public static String check(String n) {
        return SaveName.check(n);
    }

    public static String type(String t) {
        return SaveName.type(t);
    }

    public static String[] mimeTypes(String[] a) {
        return SaveName.mimeTypes(a);
    }
}
