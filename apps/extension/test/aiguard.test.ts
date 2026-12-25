// #2905: AI guard — the table of sites, when the watcher is registered, what the vault gives it.
import { describe, expect, it, vi } from "vitest";
import { AIGUARD_ORIGINS, AI_SITES, aiSiteOf, aiguardScripts, isAiPage, vaultWords } from "../src/aiguard.ts";
import { OPTIONAL_HOSTS } from "../src/manifest.ts";

describe("AI sites", () => {
  it("four sites, each an https origin the manifest already lets the extension ask for", () => {
    expect(AI_SITES.map((s) => s.id)).toEqual(["chatgpt", "gemini", "claude", "copilot"]);
    expect(AIGUARD_ORIGINS).toEqual(["https://chatgpt.com/*", "https://gemini.google.com/*", "https://claude.ai/*", "https://copilot.microsoft.com/*"]);
    // covered by optional_host_permissions "https://*/*": no new permission in the store
    expect(OPTIONAL_HOSTS).toContain("https://*/*");
    for (const o of AIGUARD_ORIGINS) expect(o).toMatch(/^https:\/\/[a-z.]+\/\*$/);
  });
  it("knows the sites by exact host only", () => {
    expect(aiSiteOf("chatgpt.com")?.id).toBe("chatgpt");
    expect(aiSiteOf("Claude.AI")?.id).toBe("claude");
    expect(aiSiteOf("evilchatgpt.com")).toBeNull();
    expect(aiSiteOf("chatgpt.com.example")).toBeNull();
    expect(isAiPage("https://gemini.google.com/app")).toBe(true);
    expect(isAiPage("http://claude.ai/")).toBe(false);
    expect(isAiPage("https://example.com/")).toBe(false);
    expect(isAiPage("not a url")).toBe(false);
  });
});

describe("aiguardScripts", () => {
  it("nothing when off, or when the browser granted none of the sites (a refusal)", () => {
    expect(aiguardScripts(false, [...AIGUARD_ORIGINS])).toEqual([]);
    expect(aiguardScripts(true, [])).toEqual([]);
    expect(aiguardScripts(true, ["https://example.com/*"])).toEqual([]);
  });
  it("only the granted AI sites, top frame, isolated world", () => {
    const [s] = aiguardScripts(true, ["https://claude.ai/*", "https://chatgpt.com/*", "https://other.example/*"]);
    expect(s.matches).toEqual(["https://chatgpt.com/*", "https://claude.ai/*"]);
    expect(s.js).toEqual(["aiguard-page.js"]);
    expect(s.allFrames).toBe(false);
    expect(s.world).toBe("ISOLATED");
  });
});

describe("vaultWords", () => {
  const it_ = (body: Record<string, unknown> | null, deleted = false) => ({ vault_id: "v", id: Math.random().toString(), revision: 1, deleted, updated_at: 0, body }) as never;
  it("usernames and full names, not emails, not short ASCII, longest first, once each", () => {
    const w = vaultWords([
      it_({ title: "Google", username: "yamada.t" }),
      it_({ title: "Work", username: "taro@example.com" }),
      it_({ title: "Home", full_name: "山田 太郎" }),
      it_({ title: "x", username: "abc" }),
      it_({ title: "y", username: "山田" }),
      it_({ title: "z", username: "yamada.t" }),
      it_({ title: "gone", username: "deleteduser" }, true),
      it_(null),
    ]);
    expect(w).toEqual(["yamada.t", "山田 太郎", "山田"]);
  });
  it("titles never become words (a login named Google must not hide the word Google)", () => {
    expect(vaultWords([it_({ title: "Google Workspace" })])).toEqual([]);
  });
});

describe("requestAiGuard", () => {
  async function load(granted: boolean) {
    const store: Record<string, unknown> = {};
    const request = vi.fn(async () => granted);
    vi.resetModules();
    vi.stubGlobal("chrome", {
      permissions: { request, contains: async () => granted },
      storage: { local: { get: async (k: string[]) => Object.fromEntries(k.map((x) => [x, store[x]])), set: async (o: Record<string, unknown>) => Object.assign(store, o) } },
    });
    const m = await import("../src/aiguard.ts");
    return { m, store, request };
  }
  it("asks for exactly the four sites and stores the setting on a grant", async () => {
    const { m, store, request } = await load(true);
    expect(await m.requestAiGuard()).toBe(true);
    expect(request).toHaveBeenCalledWith({ origins: [...AIGUARD_ORIGINS] });
    expect(store.aiGuard).toBe(true);
    expect(await m.aiguardSetting()).toBe(true);
    vi.unstubAllGlobals();
  });
  it("a refusal leaves it off", async () => {
    const { m, store } = await load(false);
    expect(await m.requestAiGuard()).toBe(false);
    expect(store.aiGuard).toBe(false);
    expect(m.aiguardScripts(await m.aiguardSetting(), await m.grantedAiOrigins())).toEqual([]);
    vi.unstubAllGlobals();
  });
});

describe("#2906 company rules", async () => {
  const { addPending, decide, effectiveRules, parseRules } = await import("../src/aiguard.ts");
  it("the browser's policy wins over the server's; junk is dropped", () => {
    expect(effectiveRules({ phone: "block" }, { phone: "notify", email: "block" })).toEqual({ phone: "block" });
    expect(effectiveRules(null, { email: "block" })).toEqual({ email: "block" });
    expect(effectiveRules({ text: "x" }, { phone: "erase" })).toEqual({});
    expect(parseRules({ phone: "notify", bogus: "block" })).toEqual({ phone: "notify" });
  });
  it("redact asks with as-is allowed; block takes as-is away; notify only counts", () => {
    expect(decide(["phone"], {})).toEqual({ mode: "ask", hide: ["phone"], asIs: true });
    expect(decide(["phone", "apikey"], { apikey: "block" })).toEqual({ mode: "ask", hide: ["phone", "apikey"], asIs: false });
    expect(decide(["email"], { email: "notify" })).toEqual({ mode: "pass" });
    expect(decide(["email", "phone"], { email: "notify" })).toEqual({ mode: "ask", hide: ["phone"], asIs: true });
  });
  it("pending counts: numbers of known kinds only", () => {
    let p = addPending({}, "2026-12-22", "claude", { phone: 2, apikey: 1 });
    p = addPending(p, "2026-12-22", "claude", { phone: 1, text: 5, email: "090-1234-5678", card: -1 });
    expect(p).toEqual({ "2026-12-22|claude": { phone: 3, apikey: 1 } });
    expect(JSON.stringify(p)).not.toContain("090");
  });
  it("chrome declares the policy schema (not a permission); the others do not", async () => {
    const { buildManifest } = await import("../src/manifest.ts");
    expect(buildManifest("chrome", "1.0.0").storage).toEqual({ managed_schema: "managed-schema.json" });
    expect(buildManifest("firefox", "1.0.0").storage).toBeUndefined();
  });
});

// #3103: what the person did with a paste — counted per kind, sent next to the counts, numbers only
import { AIGUARD_OUTCOME_KEY, OUTCOMES, addOutcomes, countBodies, decide, outcomesOf } from "../src/aiguard.ts";
import { readFileSync } from "node:fs";

describe("AI guard outcomes (#3103)", () => {
  const counts = { phone: 2, email: 1, apikey: 1 };
  it("redacted / pasted / cancelled / blocked per kind, from the decision and the button", () => {
    const ask = decide(Object.keys(counts), { email: "notify" });
    expect(outcomesOf(counts, ask, "masked")).toEqual({ redacted: { phone: 2, apikey: 1 }, pasted: { email: 1 } });
    expect(outcomesOf(counts, ask, "asis")).toEqual({ pasted: { phone: 2, email: 1, apikey: 1 } });
    expect(outcomesOf(counts, ask, "cancel")).toEqual({ cancelled: { phone: 2, email: 1, apikey: 1 } });
    const blocked = decide(Object.keys(counts), { apikey: "block" });
    expect(outcomesOf(counts, blocked, "cancel")).toEqual({ blocked: { phone: 2, email: 1, apikey: 1 } });
    expect(outcomesOf(counts, blocked, "asis")).toEqual({ blocked: { phone: 2, email: 1, apikey: 1 } }); // as is was taken away
    expect(outcomesOf({ email: 3 }, decide(["email"], { email: "notify" }), null)).toEqual({ pasted: { email: 3 } });
    expect(OUTCOMES).toEqual(["redacted", "pasted", "cancelled", "blocked"]);
  });
  it("adds up only known outcomes and kinds, whole numbers, capped", () => {
    let p = addOutcomes({}, "2026-12-24", "claude", { redacted: { phone: 2 }, pasted: { email: 1 } });
    p = addOutcomes(p, "2026-12-24", "claude", { redacted: { phone: 3, text: 9 }, deleted: { phone: 1 }, cancelled: { email: "090-1234-5678", apikey: 1.5 } });
    p = addOutcomes(p, "2026-12-24", "claude", { blocked: { apikey: 5000 } });
    expect(p).toEqual({ "2026-12-24|claude": { redacted: { phone: 5 }, pasted: { email: 1 }, blocked: { apikey: 1000 } } });
    expect(addOutcomes(p, "2026-12-24", "claude", "x")).toEqual(p);
  });
  it("the bodies sent are site, day, counts and outcomes only — no text, no found value", () => {
    const pending = { "2026-12-24|claude": { phone: 2 }, "2026-12-23|chatgpt": { email: 1 } };
    const outcomes = { "2026-12-24|claude": { redacted: { phone: 2 } }, "2026-12-24|gemini": { pasted: { email: 1 } } };
    const bodies = countBodies(pending, outcomes);
    expect(bodies.map((b) => b.body)).toEqual([
      { site: "chatgpt", day: "2026-12-23", counts: { email: 1 } }, // no outcomes: the old form
      { site: "claude", day: "2026-12-24", counts: { phone: 2 }, outcomes: { redacted: { phone: 2 } } },
      { site: "gemini", day: "2026-12-24", counts: {}, outcomes: { pasted: { email: 1 } } },
    ]);
    for (const { body } of bodies) {
      expect(Object.keys(body).every((k) => ["site", "day", "counts", "outcomes"].includes(k))).toBe(true);
      const nums = [...Object.values(body.counts), ...Object.values(body.outcomes ?? {}).flatMap((x) => Object.values(x ?? {}))];
      expect(nums.every((n) => Number.isInteger(n))).toBe(true);
    }
    expect(AIGUARD_OUTCOME_KEY).toBe("aiGuardOutcomes");
  });
  it("the page tells the background only counts and outcomes (no text in the messages)", () => {
    const page = readFileSync(new URL("../src/aiguard-page.ts", import.meta.url), "utf8");
    const posts = [...page.matchAll(/postMessage\(([^)]*)\)/g)].map((m) => m[1]);
    expect(posts.sort()).toEqual(["msg", '{ op: "words" }'].sort());
    expect(page).toMatch(/tell\(\{ op: "count", counts \}\)/);
    expect(page).toMatch(/tell\(\{ op: "outcome", outcomes \}\)/);
    expect(page).toMatch(/function tell\(msg: \{ op: "count"; counts: Partial<Record<RedactKind, number>> \} \| \{ op: "outcome"; outcomes: Outcomes \}\)/);
  });
});
