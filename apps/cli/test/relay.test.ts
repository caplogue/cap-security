// cap relay: the same checks for both ways of reaching the relay (--mode plain and --mode tls).
import { mkdtempSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest, createServer as createHttpServer } from "node:http";
import { type Server, createServer as createHttpsServer } from "node:https";
import { type AddressInfo, connect } from "node:net";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import { connect as tlsConnect } from "node:tls";
import { X509Certificate } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { CapClient, ItemBody, VaultItem } from "@cap/core";
import { DEFAULT_RELAY_MODE, type Relay, type RelayDeps, type RelayMode, type RelaySecret, newFake, parseAllow, parseTarget, relayCommand, relayEnvironment, reportRelay, startRelay, swapHeader } from "../src/relay.ts";
import { newAuthority } from "../src/relaycert.ts";

const REAL = "sk-real-0123456789abcdefXYZ";
const REAL2 = "pw-real-zyxwvutsrq";
const MODES: RelayMode[] = ["plain", "tls"];

interface Seen {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

// ---- the far side: two https servers on this computer (one allowed, one not), signed by a test authority
const far = newAuthority("test far side");
let api: Server, other: Server;
const seen: Seen[] = [];
const seenOther: Seen[] = [];
const serve = (into: Seen[]) =>
  createHttpsServer(far.leaf("localhost"), (req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      into.push({ method: req.method!, url: req.url!, headers: req.headers, body });
      // echoes the credential it got, as a careless service would
      res.writeHead(200, { "content-type": "application/json", "x-echo-auth": String(req.headers.authorization ?? "") });
      res.end(JSON.stringify({ ok: true, n: into.length }));
    });
  });
const portOf = (s: Server | ReturnType<typeof createHttpServer>) => (s.address() as AddressInfo).port;
const listen = (s: Server | ReturnType<typeof createHttpServer>) => new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));

beforeAll(async () => {
  api = serve(seen);
  other = serve(seenOther);
  await listen(api);
  await listen(other);
});
afterAll(() => {
  api.close();
  other.close();
});
afterEach(() => {
  seen.length = 0;
  seenOther.length = 0;
  vi.restoreAllMocks();
});

interface Answer {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** One request through the relay to https://<target><path>, the way a program would in that mode. */
function call(relay: Relay, target: string, o: { method?: string; path?: string; headers?: Record<string, string>; body?: string; host?: string } = {}): Promise<Answer> {
  const path = o.path ?? "/";
  return new Promise((resolve, reject) => {
    const read = (res: import("node:http").IncomingMessage) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode!, headers: res.headers, body }));
    };
    if (relay.mode === "plain") {
      const req = httpRequest({ host: "127.0.0.1", port: relay.port, method: o.method ?? "GET", path: `/${target}${path}`, headers: { ...(o.host ? { host: o.host } : {}), ...o.headers } }, read);
      req.on("error", reject);
      req.end(o.body);
      return;
    }
    const raw = connect(relay.port, "127.0.0.1");
    raw.on("error", reject);
    raw.once("connect", () => raw.write(`CONNECT ${target.includes(":") ? target : target + ":443"} HTTP/1.1\r\nHost: ${target}\r\n\r\n`));
    let head = "";
    const onData = (c: Buffer) => {
      head += c.toString("latin1");
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) return;
      raw.off("data", onData);
      const status = Number(head.split(" ")[1]);
      if (status !== 200) {
        raw.destroy();
        return resolve({ status, headers: {}, body: head.slice(end + 4) });
      }
      const host = target.split(":")[0]!;
      const tls = tlsConnect({ socket: raw, servername: host, ca: readFileSync(relay.caFile!) });
      tls.on("error", reject);
      const req = httpRequest({ createConnection: () => tls, host, method: o.method ?? "GET", path, headers: { host: target, ...o.headers } }, read);
      req.on("error", reject);
      req.end(o.body);
    };
    raw.on("data", onData);
  });
}

const secretsOf = (): RelaySecret[] => [
  { name: "API_KEY", fake: newFake("API_KEY"), real: REAL },
  { name: "DB_PASS", fake: newFake("DB_PASS"), real: REAL2 },
];
const start = (mode: RelayMode, secrets: RelaySecret[], allow = [`localhost:${portOf(api)}`]) => startRelay({ mode, allow: parseAllow(allow), secrets, testOnlyUpstreamCa: far.caPem });
const canConnect = (port: number, host: string) =>
  new Promise<boolean>((resolve) => {
    const s = connect({ port, host, timeout: 1500 });
    s.once("connect", () => (s.destroy(), resolve(true)));
    s.once("error", () => resolve(false));
    s.once("timeout", () => (s.destroy(), resolve(false)));
  });

describe.each(MODES)("cap relay --mode %s", (mode) => {
  let relay: Relay;
  let secrets: RelaySecret[];
  afterEach(async () => {
    await relay?.close();
  });

  it("puts the real value into request headers only, toward an allowed host", async () => {
    secrets = secretsOf();
    relay = await start(mode, secrets);
    const [key, pass] = secrets as [RelaySecret, RelaySecret];
    const basic = Buffer.from(`alice:${pass.fake}`).toString("base64");
    const r = await call(relay, `localhost:${portOf(api)}`, { path: "/v1/items", headers: { authorization: `Bearer ${key.fake}`, "x-api-key": key.fake, "proxy-authorization": `Basic ${basic}`, "x-basic": `Basic ${basic}`, "x-other": "untouched" } });
    expect(r.status).toBe(200);
    expect(seen).toHaveLength(1);
    const h = seen[0]!.headers;
    expect(h.authorization).toBe(`Bearer ${REAL}`);
    expect(h["x-api-key"]).toBe(REAL);
    expect(Buffer.from(String(h["x-basic"]).slice(6), "base64").toString()).toBe(`alice:${REAL2}`);
    expect(h["x-other"]).toBe("untouched");
    expect(h.host).toBe(`localhost:${portOf(api)}`);
    expect(h["proxy-authorization"]).toBeUndefined();
    // the far side echoed the credential: the program still sees only its stand-in
    expect(r.headers["x-echo-auth"]).toBe(`Bearer ${key.fake}`);
    expect(JSON.stringify(r)).not.toContain(REAL);
    expect(relay.counts.get(`API_KEY\tlocalhost:${portOf(api)}`)).toBe(2);
    expect(relay.counts.get(`DB_PASS\tlocalhost:${portOf(api)}`)).toBe(1);
  });

  it("answers 403 for a host that is not in --allow and sends nothing there", async () => {
    secrets = secretsOf();
    relay = await start(mode, secrets);
    const r = await call(relay, `localhost:${portOf(other)}`, { headers: { authorization: `Bearer ${secrets[0]!.fake}` } });
    expect(r.status).toBe(403);
    expect(r.body).toContain("is not in --allow");
    expect(r.body).not.toContain(REAL);
    expect(seenOther).toHaveLength(0);
    expect(relay.counts.size).toBe(0);
    expect(relay.refused.get(`localhost:${portOf(other)}`)).toBe(1);
    // same host, another port; a name that only ends like an allowed one
    expect((await call(relay, "localhost")).status).toBe(403);
    expect((await call(relay, `evil-localhost:${portOf(api)}`)).status).toBe(403);
    // a name written with escapes or as something else than a host is not looked up at all
    for (const odd of ["%6cocalhost:" + portOf(api), "%ZZ", "localhost%3A" + portOf(api), "user@localhost:" + portOf(api)]) expect((await call(relay, odd)).status).toBeGreaterThanOrEqual(400);
    expect(seen).toHaveLength(0);
  });

  it("leaves the body and the URL as the program wrote them", async () => {
    secrets = secretsOf();
    relay = await start(mode, secrets);
    const fake = secrets[0]!.fake;
    const r = await call(relay, `localhost:${portOf(api)}`, { method: "POST", path: `/v1/echo/${fake}?key=${fake}`, headers: { "content-type": "application/json" }, body: JSON.stringify({ token: fake }) });
    expect(r.status).toBe(200);
    expect(seen[0]!.method).toBe("POST");
    expect(seen[0]!.url).toBe(`/v1/echo/${fake}?key=${fake}`);
    expect(seen[0]!.body).toBe(JSON.stringify({ token: fake }));
    expect(JSON.stringify(seen[0])).not.toContain(REAL);
    expect(relay.counts.size).toBe(0);
  });

  it("listens on 127.0.0.1 only", async () => {
    secrets = secretsOf();
    relay = await start(mode, secrets);
    expect(relay.address).toBe("127.0.0.1");
    expect(relay.url).toBe(`http://127.0.0.1:${relay.port}`);
    expect(await canConnect(relay.port, "127.0.0.1")).toBe(true);
    const outside = Object.values(networkInterfaces()).flat().filter((i) => i && !i.internal && i.family === "IPv4").map((i) => i!.address);
    for (const ip of outside) expect(await canConnect(relay.port, ip)).toBe(false);
    expect(await canConnect(relay.port, "::1")).toBe(false);
  });

  it("stops when the program ends, never prints a value, and reports names and hosts only", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cap-relay-test-"));
    const out = join(dir, "out.json");
    const script = join(dir, "child.mjs");
    // what an agent's program would do: read its variable, call the service, and leak whatever it holds
    writeFileSync(
      script,
      `import { writeFileSync } from "node:fs";
const [target, otherTarget, out] = process.argv.slice(2);
const e = process.env;
const base = (t) => (e.CAPRELAY_MODE === "plain" ? e.CAPRELAY_URL + "/" + t : "https://" + t);
const ask = async (t) => { try { const r = await fetch(base(t) + "/v1/me", { headers: { authorization: "Bearer " + e.API_KEY } }); await r.text(); return r.status; } catch (x) { return "failed: " + (x.cause?.message ?? x.message); } };
console.log("my key is " + e.API_KEY + " / " + e.DB_PASS);
console.error("my key is " + e.API_KEY);
writeFileSync(out, JSON.stringify({ key: e.API_KEY, pass: e.DB_PASS, plainVar: e.PLAIN ?? null, own: Object.keys(e).filter((k) => k.startsWith("CAP_")), allowed: await ask(target), refused: await ask(otherTarget), mode: e.CAPRELAY_MODE }));
process.exit(7);
`,
    );
    const items = [{ vault_id: "pv", id: "e1", revision: 1, body: { title: "Agent keys", kind: "env", env_vars: `API_KEY=${REAL}\nDB_PASS=cap://Db/password\nEMPTY=` } }, { vault_id: "pv", id: "g1", revision: 1, body: { title: "Db", username: "u", password: REAL2 } }] as unknown as VaultItem<ItemBody>[];
    let locked = 0;
    const lines: string[] = [];
    const reports: { auth: string; body: string }[] = [];
    const console_ = createHttpServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        reports.push({ auth: String(req.headers.authorization), body });
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });
    await listen(console_);
    let live: Relay | undefined;
    const written: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((c: unknown) => (written.push(String(c)), true));
    vi.spyOn(process.stderr, "write").mockImplementation((c: unknown) => (written.push(String(c)), true));
    const childOut: Buffer[] = [];
    const deps: RelayDeps = {
      unlocked: async () => ({ client: { personalVaultId: "pv", lock: () => void locked++ } as unknown as CapClient }),
      liveItems: async () => items,
      usage: "usage",
      report: { url: `http://127.0.0.1:${portOf(console_)}`, token: "agt_test_token" },
      log: (l) => lines.push(l),
      testOnly: { upstreamCa: far.caPem, stdio: ["ignore", "pipe", "pipe"], onRelay: (r) => (live = r), onChild: (c) => (c.stdout!.on("data", (d: Buffer) => childOut.push(d)), c.stderr!.on("data", (d: Buffer) => childOut.push(d))) },
    };
    process.env.CAP_PASSWORD = "master";
    process.env.PLAIN = "cap://Db/password";
    let code: number;
    try {
      code = await relayCommand(["--env", "Agent keys", "--allow", `localhost:${portOf(api)}`, "--mode", mode, "--", process.execPath, script, `localhost:${portOf(api)}`, `localhost:${portOf(other)}`, out], deps);
    } finally {
      delete process.env.CAP_PASSWORD;
      delete process.env.PLAIN;
      console_.close();
    }
    expect(code).toBe(7);
    expect(locked).toBe(1);
    const got = JSON.parse(readFileSync(out, "utf8"));
    // the program held stand-ins only
    expect(got.key).toMatch(/^cap-relay-API_KEY-[0-9a-f]{24}$/);
    expect(got.pass).toMatch(/^cap-relay-DB_PASS-[0-9a-f]{24}$/);
    expect(got.own).toEqual([]);
    expect(got.plainVar).toBe("cap://Db/password");
    expect(got.mode).toBe(mode);
    expect(got.allowed).toBe(200);
    if (mode === "plain") expect(got.refused).toBe(403);
    else expect(String(got.refused)).toMatch(/^failed/);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.headers.authorization).toBe(`Bearer ${REAL}`);
    expect(seenOther).toHaveLength(0);
    // the relay ended with the program
    expect(live).toBeDefined();
    expect(await canConnect(live!.port, "127.0.0.1")).toBe(false);
    if (mode === "tls") expect(existsSync(live!.caFile!)).toBe(false);
    // nothing we or the program printed holds a real value
    const everything = [lines.join("\n"), written.join(""), Buffer.concat(childOut).toString(), JSON.stringify(reports), readFileSync(out, "utf8")].join("\n");
    expect(everything).not.toContain(REAL);
    expect(everything).not.toContain(REAL2);
    expect(Buffer.concat(childOut).toString()).toContain("my key is cap-relay-API_KEY-");
    expect(lines.join("\n")).toContain(`API_KEY -> localhost:${portOf(api)} x1`);
    expect(lines.join("\n")).toContain(`refused localhost:${portOf(other)} x1`);
    // the report: the agents key in the header, names / hosts / counts in the body, no stand-in either
    expect(reports).toHaveLength(1);
    expect(reports[0]!.auth).toBe("Bearer agt_test_token");
    const sent = JSON.parse(reports[0]!.body) as { items: { tool: string; target: string; summary: string; decision: string }[] };
    expect(sent.items.map((i) => [i.tool, i.target, i.decision])).toEqual([
      ["cap-relay", `localhost:${portOf(api)}`, "done"],
      ["cap-relay", `localhost:${portOf(other)}`, "deny"],
    ]);
    expect(sent.items[0]!.summary).toBe(`cap relay (${mode}): API_KEY -> localhost:${portOf(api)} x1`);
    expect(reports[0]!.body).not.toContain(got.key);
  }, 30_000);
});

describe("cap relay: one switch", () => {
  const deps: RelayDeps = { unlocked: async () => ({ client: { personalVaultId: "pv", lock: () => {} } as unknown as CapClient }), liveItems: async () => [], usage: "usage", log: () => {}, report: null };

  it("has one default mode and takes only plain or tls", async () => {
    expect(DEFAULT_RELAY_MODE).toBe("plain");
    await expect(relayCommand(["--env", "x", "--allow", "a.example", "--mode", "socks", "--", "true"], deps)).rejects.toThrow(/--mode is plain or tls/);
    await expect(relayCommand(["--env", "x", "--", "true"], deps)).rejects.toThrow(/--allow needs at least one host/);
    await expect(relayCommand(["--allow", "a.example", "--", "true"], deps)).rejects.toThrow(/--env names the item/);
    await expect(relayCommand(["--env", "x", "--allow", "a.example", "--shell", "--", "true"], deps)).rejects.toThrow(/unknown option/);
    await expect(relayCommand(["--env", "x", "--allow", "a.example"], deps)).rejects.toThrow(/usage: cap relay/);
    await expect(relayCommand(["--env", "x", "--allow", "*.example.com", "--", "true"], deps)).rejects.toThrow(/--allow takes host names/);
  });

  it("uses the default mode when --mode is not given", async () => {
    const items = [{ vault_id: "pv", id: "e1", revision: 1, body: { title: "K", kind: "env", env_vars: "A=12345678" } }] as unknown as VaultItem<ItemBody>[];
    let live: Relay | undefined;
    const code = await relayCommand(["--env", "K", "--allow", "a.example", "--", process.execPath, "-e", "process.exit(process.env.CAPRELAY_MODE === 'plain' && process.env.CAPRELAY_URL ? 0 : 3)"], { ...deps, liveItems: async () => items, testOnly: { onRelay: (r) => (live = r) } });
    expect(code).toBe(0);
    expect(live!.mode).toBe(DEFAULT_RELAY_MODE);
  });

  it("reads host names strictly", () => {
    expect(parseTarget("API.Example.com")).toEqual({ host: "api.example.com", port: 443 });
    expect(parseTarget("api.example.com:8443")).toEqual({ host: "api.example.com", port: 8443 });
    for (const bad of ["", "https://api.example.com", "api.example.com/path", "*.example.com", "a b", "host:0", "host:99999", "user@host", "[::1]:443", "-a.example"]) expect(parseTarget(bad)).toBeNull();
    expect(parseAllow(["a.example", "A.example:443", "b.example:8443"])).toEqual([{ host: "a.example", port: 443 }, { host: "b.example", port: 8443 }]);
  });

  it("replaces stand-ins in a header value, Basic included, and counts each", () => {
    const s: RelaySecret[] = [{ name: "A", fake: "cap-relay-A-00", real: "real-a" }, { name: "B", fake: "cap-relay-B-11", real: "real-b" }];
    const hits: string[] = [];
    expect(swapHeader("Bearer cap-relay-A-00", s, (n) => hits.push(n))).toBe("Bearer real-a");
    expect(swapHeader("k=cap-relay-A-00; j=cap-relay-B-11", s, (n) => hits.push(n))).toBe("k=real-a; j=real-b");
    expect(swapHeader(`Basic ${Buffer.from("u:cap-relay-B-11").toString("base64")}`, s, (n) => hits.push(n))).toBe(`Basic ${Buffer.from("u:real-b").toString("base64")}`);
    expect(swapHeader("Basic bm90aGluZw==", s, (n) => hits.push(n))).toBe("Basic bm90aGluZw==");
    expect(swapHeader("nothing here", s, (n) => hits.push(n))).toBe("nothing here");
    expect(hits).toEqual(["A", "A", "B", "B"]);
  });

  it("gives the program the way to the relay and nothing of ours", () => {
    const relay = { mode: "plain", url: "http://127.0.0.1:5555", caFile: null } as Relay;
    const p = relayEnvironment(relay, { PATH: "p", no_proxy: "corp.example", HTTPS_PROXY: "http://corp:3128" });
    expect(p).toMatchObject({ CAPRELAY_URL: "http://127.0.0.1:5555", CAPRELAY_MODE: "plain", NO_PROXY: "corp.example,127.0.0.1,localhost", no_proxy: "corp.example,127.0.0.1,localhost", HTTPS_PROXY: "http://corp:3128" });
    const t = relayEnvironment({ mode: "tls", url: "http://127.0.0.1:5555", caFile: "/tmp/x/ca.pem" } as Relay, { PATH: "p", no_proxy: "localhost", https_proxy: "http://corp:3128" });
    expect(t).toMatchObject({ HTTPS_PROXY: "http://127.0.0.1:5555", https_proxy: "http://127.0.0.1:5555", HTTP_PROXY: "http://127.0.0.1:5555", NODE_EXTRA_CA_CERTS: "/tmp/x/ca.pem", SSL_CERT_FILE: "/tmp/x/ca.pem", CAPRELAY_CA: "/tmp/x/ca.pem", NODE_USE_ENV_PROXY: "1" });
    expect(t.no_proxy ?? t.NO_PROXY).toBeUndefined();
    expect(Object.keys({ ...p, ...t }).filter((k) => k.startsWith("CAP_"))).toEqual([]);
  });

  it("refuses to report over plain http to another computer", async () => {
    const relay = { mode: "plain", counts: new Map([["A\tapi.example", 2]]), refused: new Map() } as unknown as Relay;
    await expect(reportRelay(relay, { url: "http://console.example", token: "agt_x" })).rejects.toThrow(/must be https/);
    const calls: { url: string; body: string }[] = [];
    const n = await reportRelay(relay, { url: "https://console.example", token: "agt_x" }, (async (u: URL, init: RequestInit) => (calls.push({ url: String(u), body: String(init.body) }), new Response("{}"))) as unknown as typeof fetch);
    expect(n).toBe(1);
    expect(calls[0]!.url).toBe("https://console.example/api/agents/events");
    expect(JSON.parse(calls[0]!.body).items[0]).toMatchObject({ tool: "cap-relay", target: "api.example", summary: "cap relay (plain): A -> api.example x2", decision: "done" });
  });
});

describe("cap relay --mode tls: the relay's own authority", () => {
  it("signs one certificate per host, good for that host only, and keeps no key on disk", async () => {
    const a = newAuthority();
    const ca = new X509Certificate(a.caPem);
    expect(ca.ca).toBe(true);
    expect(ca.verify(ca.publicKey)).toBe(true);
    const leaf = new X509Certificate(a.leaf("api.example.com").cert);
    expect(leaf.ca).toBe(false);
    expect(leaf.verify(ca.publicKey)).toBe(true);
    expect(leaf.checkIssued(ca)).toBe(true);
    expect(leaf.checkHost("api.example.com")).toBe("api.example.com");
    expect(leaf.checkHost("other.example.com")).toBeUndefined();
    expect(new X509Certificate(a.leaf("127.0.0.1").cert).checkIP("127.0.0.1")).toBe("127.0.0.1");
    expect(a.leaf("api.example.com").cert).toBe(a.leaf("API.example.com").cert);
    // another run's authority does not vouch for this one's certificates
    expect(leaf.verify(new X509Certificate(newAuthority().caPem).publicKey)).toBe(false);
    const relay = await startRelay({ mode: "tls", allow: parseAllow(["a.example"]), secrets: [] });
    try {
      const text = readFileSync(relay.caFile!, "utf8");
      expect(text).toMatch(/^-----BEGIN CERTIFICATE-----/);
      expect(text).not.toContain("PRIVATE KEY");
    } finally {
      await relay.close();
    }
  });
});
