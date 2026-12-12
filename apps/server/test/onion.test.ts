// The onion entrance (docs/onion.md): the relay's header makes every Tor user one client, "onion",
// with raised per-address limits; Tor Browser is told about the .onion with Onion-Location.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { DEFAULT_KDF, newId, newVaultKey, toB64url, wrap } from "@cap/core";
import { ConfigError, loadConfig, POLICY } from "../src/config.ts";
import { limitFor, ONION_LIMIT_FACTOR } from "../src/http.ts";

const base = inject("baseUrl");
const key = inject("onionKey");
const origin = inject("onionOrigin");
const pepper = "p".repeat(32);

describe("onion entrance", () => {
  it("config: the origin must be a v3 onion and needs the relay key; a short key is refused", () => {
    const ok = `http://${"b".repeat(56)}.onion`;
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: ok, ONION_RELAY_KEY: "k".repeat(32) } as never)).not.toThrow();
    expect(() => loadConfig({ PEPPER: pepper, ONION_RELAY_KEY: "k".repeat(32) } as never)).not.toThrow();
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: ok } as never)).toThrow(ConfigError);
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: "https://x.onion", ONION_RELAY_KEY: "k".repeat(32) } as never)).toThrow(ConfigError);
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: `http://${"1".repeat(56)}.onion`, ONION_RELAY_KEY: "k".repeat(32) } as never)).toThrow(ConfigError);
    // vault.<onion>: one address for the site and the vault (deploy/onion/Caddyfile)
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: ok.replace("http://", "http://vault."), ONION_RELAY_KEY: "k".repeat(32) } as never)).not.toThrow();
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: ok.replace("http://", "http://a.b."), ONION_RELAY_KEY: "k".repeat(32) } as never)).toThrow(ConfigError);
    expect(() => loadConfig({ PEPPER: pepper, ONION_ORIGIN: ok.replace("http://", "http://-x."), ONION_RELAY_KEY: "k".repeat(32) } as never)).toThrow(ConfigError);
    expect(() => loadConfig({ PEPPER: pepper, ONION_RELAY_KEY: "short" } as never)).toThrow(ConfigError);
  });

  it("config: a self-hosted instance with half an onion setup gets a message that says what to fix", () => {
    const ok = `http://${"b".repeat(56)}.onion`;
    const key = "k".repeat(40);
    const msg = (env: Record<string, string>) => {
      try {
        loadConfig({ PEPPER: pepper, ...env } as never);
        return "";
      } catch (e) {
        expect(e).toBeInstanceOf(ConfigError);
        return (e as Error).message;
      }
    };
    // the origin without the key: put the key in first
    expect(msg({ ONION_ORIGIN: ok })).toMatch(/needs the secret ONION_RELAY_KEY.*docs\/onion\.md/);
    // the key alone is fine (the relay works before the onion is announced)
    expect(msg({ ONION_RELAY_KEY: key })).toBe("");
    // a key pasted with its line break, or with a space
    expect(msg({ ONION_RELAY_KEY: `${key}\n` })).toMatch(/without spaces or line breaks/);
    expect(msg({ ONION_RELAY_KEY: `${key} x` })).toMatch(/without spaces or line breaks/);
    expect(msg({ ONION_RELAY_KEY: "short" })).toMatch(/shorter than 32.*openssl rand/);
    // the origin written the way a browser shows it, or in capitals
    expect(msg({ ONION_ORIGIN: `${ok}/`, ONION_RELAY_KEY: key })).toMatch(/no path or trailing slash/);
    expect(msg({ ONION_ORIGIN: ok.toUpperCase().replace("HTTP", "http"), ONION_RELAY_KEY: key })).toMatch(/lowercase/);
    expect(msg({ ONION_ORIGIN: ok, ONION_RELAY_KEY: key })).toBe("");
  });

  it("only the onion client's own per-address keys are raised", () => {
    expect(limitFor("pre:onion", 100)).toBe(100 * ONION_LIMIT_FACTOR);
    expect(limitFor("ip:onion", 50)).toBe(50 * ONION_LIMIT_FACTOR);
    expect(limitFor("e:abc|onion", 10)).toBe(10);
    expect(limitFor("pre:10.0.0.1", 100)).toBe(100);
  });

  it("pages carry Onion-Location, the API and requests from the relay do not", async () => {
    const page = await fetch(`${base}/?a=1`, { headers: { "cf-connecting-ip": "10.9.9.1" } });
    expect(page.headers.get("onion-location")).toBe(`${origin}/?a=1`);
    const api = await fetch(`${base}/api/prelogin`, { method: "POST", body: "{}", headers: { "cf-connecting-ip": "10.9.9.1" } });
    expect(api.headers.get("onion-location")).toBeNull();
    const relayed = await fetch(`${base}/`, { headers: { "x-cap-relay": key } });
    expect(relayed.headers.get("onion-location")).toBeNull();
    const forged = await fetch(`${base}/`, { headers: { "x-cap-relay": "x".repeat(key.length), "cf-connecting-ip": "10.9.9.1" } });
    expect(forged.headers.get("onion-location")).toBe(`${origin}/`);
  });

  it("through the relay, everyone is one client with ten times the room; a wrong key is the caller's own address", async () => {
    const reg = (h: Record<string, string>) =>
      fetch(`${base}/api/register`, { method: "POST", body: "{}", headers: { "content-type": "application/json", ...h } }).then((r) => r.status);
    // registerMaxPerIp is 10: the relay passes 11 and more
    const viaRelay: number[] = [];
    for (let i = 0; i < 12; i++) viaRelay.push(await reg({ "x-cap-relay": key, "cf-connecting-ip": `10.8.0.${i}` }));
    expect(viaRelay).not.toContain(429);
    // a forged header counts under the real address and stops at the 11th
    const ip = "10.7.7.7";
    const forged: number[] = [];
    for (let i = 0; i < 11; i++) forged.push(await reg({ "x-cap-relay": "nope", "cf-connecting-ip": ip }));
    expect(forged.slice(0, 10)).not.toContain(429);
    expect(forged[10]).toBe(429);
  });

  // ---------- Tor Browser users must not lock each other out (SEC-003 Tor plan, step 2) ----------

  const uniq = (tag: string) => `${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const post = (url: string, path: string, body: unknown, h: Record<string, string>) =>
    fetch(url + path, { method: "POST", headers: { "content-type": "application/json", ...h }, body: JSON.stringify(body) });
  const relay = { "x-cap-relay": key };
  const direct = (ip: string) => ({ "cf-connecting-ip": ip });
  const randomAk = () => toB64url(crypto.getRandomValues(new Uint8Array(32)));

  /** An account made from a direct address of its own; returns its auth key. */
  async function account(email: string): Promise<string> {
    const ak = randomAk();
    const r = await post(base, "/api/register", {
      account_id: newId(), email, salt: toB64url(crypto.getRandomValues(new Uint8Array(16))), kdf: DEFAULT_KDF, ak,
      wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    }, direct(`10.66.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`));
    expect(r.status).toBe(201);
    return ak;
  }
  const login = (email: string, ak: string, h: Record<string, string>) => post(base, "/api/login", { email, ak }, h).then((r) => r.status);

  function sql(query: string) {
    execFileSync(process.execPath, [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--command", query], {
      cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8",
    });
  }

  it("through the relay, failed logins stop per account: 200 failing emails and a used-up ip:onion lock nobody else out", async () => {
    const other = uniq("tor-other");
    const otherAk = await account(other);
    // 200 Tor users each get one email wrong
    const failed: number[] = [];
    for (let i = 0; i < 200; i++) failed.push(await login(uniq(`tor-wrong${i}`), randomAk(), relay));
    expect(new Set(failed)).toEqual(new Set([401]));
    // even an ip:onion count far past any limit (as the old shared key would have) does not matter
    sql(`INSERT INTO login_limit (key, window_start, failures) VALUES ('ip:onion', ${Date.now()}, 100000)
         ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, failures = 100000`);
    expect(await login(other, otherAk, relay)).toBe(200);

    // the same email through the relay still stops at the per-email max, which is not raised
    const target = uniq("tor-target");
    const targetAk = await account(target);
    const tries: number[] = [];
    for (let i = 0; i < POLICY.loginMaxPerEmailIp; i++) tries.push(await login(target, randomAk(), relay));
    expect(new Set(tries)).toEqual(new Set([401]));
    expect(await login(target, targetAk, relay)).toBe(429);
    // 監査 T-07: the same per-email key counts through the relay too, so those 10 failures make every
    // address wait a minute; once the wait is over, the owner's own direct address is not held by the onion block
    expect(await login(target, targetAk, direct("10.65.0.1"))).toBe(429);
    const h = createHash("sha256").update(target).digest("hex");
    sql(`UPDATE login_limit SET window_start = ${Date.now() - 61_000} WHERE key = 'ew:${h}'`);
    expect(await login(target, targetAk, direct("10.65.0.1"))).toBe(200);
  });

  it("a direct address keeps both limits as before: per (email, ip) and per ip", async () => {
    const ip = "10.64.1.1";
    const target = uniq("ip-target");
    const targetAk = await account(target);
    for (let i = 0; i < POLICY.loginMaxPerEmailIp; i++) expect(await login(target, randomAk(), direct(ip))).toBe(401);
    expect(await login(target, targetAk, direct(ip))).toBe(429);

    const ip2 = "10.64.2.2";
    const other = uniq("ip-other");
    const otherAk = await account(other);
    for (let i = 0; i < POLICY.loginMaxPerIp; i++) expect(await login(uniq(`ip-wrong${i}`), randomAk(), direct(ip2))).toBe(401);
    // the shared ip:<address> key is used up: even a right password from that address waits
    expect(await login(other, otherAk, direct(ip2))).toBe(429);
    expect(await login(other, otherAk, direct("10.64.3.3"))).toBe(200);
  });

  it("prelogin through the relay counts per email, a direct address per address", async () => {
    const pre = (email: string, h: Record<string, string>) => post(base, "/api/prelogin", { email }, h).then((r) => r.status);
    const busy = uniq("pre-busy");
    const seen: number[] = [];
    for (let i = 0; i <= POLICY.preloginMaxPerIp; i++) seen.push(await pre(busy, relay));
    expect(seen.slice(0, POLICY.preloginMaxPerIp)).not.toContain(429);
    expect(seen[POLICY.preloginMaxPerIp]).toBe(429);
    expect(await pre(uniq("pre-calm"), relay)).toBe(200);

    const ip = "10.63.0.1";
    for (let i = 0; i < POLICY.preloginMaxPerIp; i++) expect(await pre(uniq(`pre-ip${i}`), direct(ip))).toBe(200);
    expect(await pre(uniq("pre-ip-last"), direct(ip))).toBe(429);
  });

  it("sign-up through the relay does not ask for Turnstile (the widget cannot pass on the .onion host); direct sign-up still does", async () => {
    const gate = inject("gateUrl");
    const health = (h: Record<string, string>) => fetch(`${gate}/api/health`, { headers: h }).then((r) => r.json() as Promise<{ turnstile: boolean }>);
    expect((await health(direct("10.62.0.1"))).turnstile).toBe(true);
    expect((await health(relay)).turnstile).toBe(false);
    const body = async () => ({
      account_id: newId(), email: uniq("tor-signup"), salt: toB64url(crypto.getRandomValues(new Uint8Array(16))), kdf: DEFAULT_KDF, ak: randomAk(),
      wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    });
    const noToken = await post(gate, "/api/register", await body(), direct("10.62.0.2"));
    expect(noToken.status).toBe(403);
    expect(await noToken.json()).toEqual({ error: "turnstile failed" });
    expect((await post(gate, "/api/register", await body(), relay)).status).toBe(201);
  });
});
