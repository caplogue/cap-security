package com.caplogue.capsecurity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * #1660: a small JSON reader and string writer in plain Java, so the passkey request, the response and a
 * site's Digital Asset Links file are read the same way on the phone and in the tests on the computer
 * (test/PasskeyTest.java; org.json exists only on the phone).
 *
 * Objects come back as Map (in order), arrays as List, numbers as Double, plus String, Boolean and NULL.
 * {@link #str} writes a string exactly as JavaScript's JSON.stringify does, so a clientDataJSON built here is
 * byte for byte the one the browser and the vault's own authenticator (packages/core passkey.ts) build.
 */
public final class Json {
    private Json() {}

    /** JSON null (a Map cannot hold Java null as "present"). */
    public static final Object NULL = new Object() {
        @Override
        public String toString() {
            return "null";
        }
    };

    public static final class Bad extends Exception {
        Bad(String m) {
            super(m);
        }
    }

    public static Object parse(String s) throws Bad {
        if (s == null) throw new Bad("no JSON");
        int[] at = {0};
        Object v = value(s, at, 0);
        skip(s, at);
        if (at[0] != s.length()) throw new Bad("text after the JSON");
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> object(String s) throws Bad {
        Object v = parse(s);
        if (!(v instanceof Map)) throw new Bad("not a JSON object");
        return (Map<String, Object>) v;
    }

    private static void skip(String s, int[] at) {
        while (at[0] < s.length() && " \t\r\n".indexOf(s.charAt(at[0])) >= 0) at[0]++;
    }

    private static Object value(String s, int[] at, int depth) throws Bad {
        if (depth > 64) throw new Bad("JSON nested too deep");
        skip(s, at);
        if (at[0] >= s.length()) throw new Bad("JSON ends early");
        char c = s.charAt(at[0]);
        if (c == '{') {
            at[0]++;
            Map<String, Object> m = new LinkedHashMap<>();
            skip(s, at);
            if (at[0] < s.length() && s.charAt(at[0]) == '}') {
                at[0]++;
                return m;
            }
            while (true) {
                skip(s, at);
                if (at[0] >= s.length() || s.charAt(at[0]) != '"') throw new Bad("expected a key");
                String k = string(s, at);
                skip(s, at);
                if (at[0] >= s.length() || s.charAt(at[0]) != ':') throw new Bad("expected :");
                at[0]++;
                m.put(k, value(s, at, depth + 1));
                skip(s, at);
                if (at[0] >= s.length()) throw new Bad("JSON ends early");
                char d = s.charAt(at[0]++);
                if (d == '}') return m;
                if (d != ',') throw new Bad("expected , or }");
            }
        }
        if (c == '[') {
            at[0]++;
            List<Object> l = new ArrayList<>();
            skip(s, at);
            if (at[0] < s.length() && s.charAt(at[0]) == ']') {
                at[0]++;
                return l;
            }
            while (true) {
                l.add(value(s, at, depth + 1));
                skip(s, at);
                if (at[0] >= s.length()) throw new Bad("JSON ends early");
                char d = s.charAt(at[0]++);
                if (d == ']') return l;
                if (d != ',') throw new Bad("expected , or ]");
            }
        }
        if (c == '"') return string(s, at);
        if (s.startsWith("true", at[0])) {
            at[0] += 4;
            return Boolean.TRUE;
        }
        if (s.startsWith("false", at[0])) {
            at[0] += 5;
            return Boolean.FALSE;
        }
        if (s.startsWith("null", at[0])) {
            at[0] += 4;
            return NULL;
        }
        int b = at[0];
        while (at[0] < s.length() && "+-0123456789.eE".indexOf(s.charAt(at[0])) >= 0) at[0]++;
        if (b == at[0]) throw new Bad("unexpected character");
        try {
            return Double.parseDouble(s.substring(b, at[0]));
        } catch (NumberFormatException e) {
            throw new Bad("bad number");
        }
    }

    private static String string(String s, int[] at) throws Bad {
        at[0]++; // the opening quote
        StringBuilder b = new StringBuilder();
        while (true) {
            if (at[0] >= s.length()) throw new Bad("string not closed");
            char c = s.charAt(at[0]++);
            if (c == '"') return b.toString();
            if (c < 0x20) throw new Bad("control character in a string");
            if (c != '\\') {
                b.append(c);
                continue;
            }
            if (at[0] >= s.length()) throw new Bad("string not closed");
            char e = s.charAt(at[0]++);
            switch (e) {
                case '"': b.append('"'); break;
                case '\\': b.append('\\'); break;
                case '/': b.append('/'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break;
                case 't': b.append('\t'); break;
                case 'u':
                    if (at[0] + 4 > s.length()) throw new Bad("bad \\u escape");
                    try {
                        b.append((char) Integer.parseInt(s.substring(at[0], at[0] + 4), 16));
                    } catch (NumberFormatException x) {
                        throw new Bad("bad \\u escape");
                    }
                    at[0] += 4;
                    break;
                default:
                    throw new Bad("bad escape");
            }
        }
    }

    /** A JSON string as JSON.stringify writes it (well-formed: a lone surrogate becomes \\udxxx). */
    public static String str(String v) {
        StringBuilder b = new StringBuilder(v.length() + 2).append('"');
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); continue;
                case '\\': b.append("\\\\"); continue;
                case '\b': b.append("\\b"); continue;
                case '\f': b.append("\\f"); continue;
                case '\n': b.append("\\n"); continue;
                case '\r': b.append("\\r"); continue;
                case '\t': b.append("\\t"); continue;
                default:
            }
            boolean lone = false;
            if (Character.isHighSurrogate(c)) lone = i + 1 >= v.length() || !Character.isLowSurrogate(v.charAt(i + 1));
            else if (Character.isLowSurrogate(c)) lone = i == 0 || !Character.isHighSurrogate(v.charAt(i - 1));
            if (c < 0x20 || lone) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    // ---------- reading helpers (absent or the wrong type = the fallback) ----------

    public static String s(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v instanceof String ? (String) v : null;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> o(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> a(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v instanceof List ? (List<Object>) v : new ArrayList<>();
    }
}
