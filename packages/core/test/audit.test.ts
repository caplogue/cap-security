import { describe, expect, it } from "vitest";
import { PWNED_RANGE_URL, auditLabel, auditPasswords, checkPwned, isWeak, parseRange, sha1Hex } from "../src/audit.ts";

/** A fake HIBP range API that records every URL and header it receives. */
function fakeHibp(leaked: Record<string, number>, fail = false) {
  const seen: { url: string; padding: string | null; body: string | null }[] = [];
  const fn = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    seen.push({ url, padding: new Headers(init.headers).get("Add-Padding"), body: (init.body as string) ?? null });
    if (fail) throw new Error("network down");
    const prefix = url.slice(PWNED_RANGE_URL.length);
    const lines = ["0000000000000000000000000000000000A:0"]; // padding row
    for (const [hash, n] of Object.entries(leaked)) if (hash.startsWith(prefix)) lines.push(`${hash.slice(5)}:${n}`);
    return new Response(lines.join("\r\n"));
  }) as typeof fetch;
  return { fn, seen };
}

describe("password audit", () => {
  it("only the first 5 characters of the SHA-1 leave the device", async () => {
    const pw = "correct horse battery staple";
    const h = await sha1Hex(pw);
    expect(h).toMatch(/^[0-9A-F]{40}$/);
    const hibp = fakeHibp({ [h]: 3 });
    const r = await checkPwned([pw, pw], hibp.fn);
    expect(r.get(pw)).toEqual({ status: "leaked", count: 3 });
    expect(hibp.seen).toHaveLength(1);
    const sent = JSON.stringify(hibp.seen);
    expect(hibp.seen[0]!.url).toBe(PWNED_RANGE_URL + h.slice(0, 5));
    expect(hibp.seen[0]!.padding).toBe("true");
    expect(hibp.seen[0]!.body).toBeNull();
    expect(sent).not.toContain(pw);
    expect(sent.toUpperCase()).not.toContain(h.slice(5));
  });

  it("parses ranges and ignores padding rows", () => {
    const m = parseRange("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\n");
    expect(m.get("0018A45C4D1DEF81644B54AB7F969B88D65")).toBe(1);
    expect(m.get("00D4F6E8FA6EECAD2A3AA415EEC418D38EC")).toBe(0);
  });

  it("lists leaked, reused and weak passwords, problems first", async () => {
    const leakedPw = "Summer2024!";
    const hibp = fakeHibp({ [await sha1Hex(leakedPw)]: 12345 });
    const rows = await auditPasswords(
      [
        { id: "a", title: "Bank", password: "x7#Kq9!vLm2@Rt5$" },
        { id: "b", title: "Shop", password: leakedPw },
        { id: "c", title: "Mail", password: "same-Password-99!" },
        { id: "d", title: "Chat", password: "same-Password-99!" },
        { id: "e", title: "Old", password: "abc123" },
        { id: "f", title: "Note only" },
      ],
      hibp.fn,
    );
    // leaked first, then reused, then weak, then the rest (by title within a group)
    expect(rows.map((r) => r.id)).toEqual(["b", "d", "c", "e", "a"]);
    expect(rows.find((r) => r.id === "b")!.leaked).toEqual({ status: "leaked", count: 12345 });
    expect(rows.find((r) => r.id === "c")!.reusedWith).toEqual(["d"]);
    expect(rows.find((r) => r.id === "e")!.weak).toBe(true);
    expect(auditLabel(rows.find((r) => r.id === "a")!)).toEqual(["no problems found"]);
    expect(auditLabel(rows.find((r) => r.id === "b")!)).toEqual(["leaked (12,345 times)"]);
  });

  it("a failed lookup is 'unknown', never safe", async () => {
    for (const hibp of [fakeHibp({}, true)]) {
      const rows = await auditPasswords([{ id: "a", title: "Bank", password: "x7#Kq9!vLm2@Rt5$" }], hibp.fn);
      expect(rows[0]!.leaked.status).toBe("unknown");
      expect(auditLabel(rows[0]!)).toEqual(["leak check: unknown"]);
      expect(auditLabel(rows[0]!).join()).not.toMatch(/no problems|safe/);
    }
    const http503 = (async () => new Response("busy", { status: 503 })) as unknown as typeof fetch;
    expect((await checkPwned(["whatever-password-1"], http503)).get("whatever-password-1")).toEqual({ status: "unknown", error: "HTTP 503" });
  });

  it("weakness is rough but catches the obvious", () => {
    for (const w of ["abc123", "password12", "aaaaaaaaaaaaaaaa", "1234567890abcdef", "qwertyuiopasdf"]) expect(isWeak(w)).toBe(true);
    for (const s of ["x7#Kq9!vLm2@Rt5$", "correct horse battery staple"]) expect(isWeak(s)).toBe(false);
  });
});
