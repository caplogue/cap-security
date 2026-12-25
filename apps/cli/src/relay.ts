// cap relay: a program uses a secret of the vault without ever holding it.
//
//   cap relay --env TITLE[,TITLE…] --allow HOST[,HOST…] [--mode plain|tls] [--port N] -- <command> [args…]
//
// The program is started with a stand-in (cap-relay-<NAME>-<random>) in place of every variable of the
// --env items. A relay listening on 127.0.0.1 only puts the real value back — in request headers only,
// and only toward a host of --allow. The body and the URL are never changed, so a stand-in sent anywhere
// else (or written to a log, a file, a prompt) stays a stand-in. A host that is not in --allow gets 403.
//
// Two ways to reach the relay (docs/RELAY.md compares them; the default is DEFAULT_RELAY_MODE):
//   plain  the program calls http://127.0.0.1:<port>/<host>/<path> and the relay calls https://<host>/<path>
//   tls    the program keeps its https:// URLs and goes through HTTPS_PROXY; the relay answers CONNECT and
//          ends TLS with a certificate of its own authority (relaycert.ts: this run only, key in memory)
import { type ChildProcess, spawn, type StdioOptions } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import { Agent, request as httpsRequest } from "node:https";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stderr } from "node:process";
import type { Duplex } from "node:stream";
import { TLSSocket, createSecureContext } from "node:tls";
import { type EnvDeps, runEnvironment, windowsLaunch } from "./envcmd.ts";
import { newAuthority } from "./relaycert.ts";

export type RelayMode = "plain" | "tls";
/** The mode used without --mode. The one place to change it. */
export const DEFAULT_RELAY_MODE: RelayMode = "plain";
const MODES: readonly RelayMode[] = ["plain", "tls"];

export const RELAY_USAGE = "usage: cap relay --env TITLE[,TITLE…] --allow HOST[,HOST…] [--mode plain|tls] [--port N] -- <command> [args…]";
const LOOPBACK = "127.0.0.1";
/** A real value shorter than this is not looked for in answers (it would match by chance). */
const SCRUB_MIN = 8;
const REPORT_TIMEOUT_MS = 10_000;
/** Headers that belong to one connection, not to the request. */
const HOP = new Set(["connection", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade", "te", "trailer", "host"]);

export interface RelayTarget {
  host: string;
  port: number;
}

const HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;

/** "api.example.com" (port 443) or "api.example.com:8443". Exact names only: no wildcard, no scheme, no path. */
export function parseTarget(text: string): RelayTarget | null {
  const m = /^([^:/\s]+)(?::(\d{1,5}))?$/.exec(text.trim().toLowerCase());
  if (!m || !HOST_RE.test(m[1]!)) return null;
  const port = m[2] ? Number(m[2]) : 443;
  return port >= 1 && port <= 65535 ? { host: m[1]!, port } : null;
}
const targetKey = (t: RelayTarget) => `${t.host}:${t.port}`;
const targetName = (t: RelayTarget) => (t.port === 443 ? t.host : targetKey(t));

export function parseAllow(list: string[]): RelayTarget[] {
  const out: RelayTarget[] = [];
  for (const a of list) {
    const t = parseTarget(a);
    if (!t) throw new Error(`cap relay: --allow takes host names (api.example.com or api.example.com:8443), not "${a}"`);
    if (!out.some((o) => targetKey(o) === targetKey(t))) out.push(t);
  }
  if (!out.length) throw new Error("cap relay: --allow needs at least one host (the relay sends nothing anywhere else)");
  return out;
}

/** One secret the program must not hold: its variable name, the stand-in the program gets and the real value. */
export interface RelaySecret {
  name: string;
  fake: string;
  real: string;
}

export const newFake = (name: string) => `cap-relay-${name}-${randomBytes(12).toString("hex")}`;

/**
 * One request header value with every stand-in replaced by its real value. `Authorization: Basic …` is
 * decoded first (the stand-in is inside the base64). `hit` is called once per replaced stand-in.
 */
export function swapHeader(value: string, secrets: RelaySecret[], hit: (name: string) => void): string {
  const swap = (text: string) => {
    let out = text;
    for (const s of secrets) {
      if (!out.includes(s.fake)) continue;
      out = out.split(s.fake).join(s.real);
      hit(s.name);
    }
    return out;
  };
  const basic = /^(Basic\s+)([A-Za-z0-9+/]+=*)\s*$/i.exec(value);
  if (basic) {
    const plain = Buffer.from(basic[2]!, "base64").toString("utf8");
    const swapped = swap(plain);
    if (swapped !== plain) return basic[1]! + Buffer.from(swapped, "utf8").toString("base64");
  }
  return swap(value);
}

/** An answer header on its way back: a real value the far side echoed becomes the stand-in again. */
function scrubHeader(value: string, secrets: RelaySecret[]): string {
  let out = value;
  for (const s of secrets) if (s.real.length >= SCRUB_MIN && out.includes(s.real)) out = out.split(s.real).join(s.fake);
  return out;
}

export interface RelayOptions {
  mode: RelayMode;
  allow: RelayTarget[];
  secrets: RelaySecret[];
  /** 0 (default) = any free port */
  port?: number;
  /** TEST ONLY: the authority the test's far side is signed by. Never set from a flag or the environment. */
  testOnlyUpstreamCa?: string;
}

export interface Relay {
  mode: RelayMode;
  /** the address it listens on: always 127.0.0.1 */
  address: string;
  port: number;
  url: string;
  /** tls mode: the file holding the relay authority's certificate (public), removed by close() */
  caFile: string | null;
  /** "<NAME>\t<host>" → how many times the stand-in was replaced */
  counts: Map<string, number>;
  /** hosts that were asked for but are not in --allow → how many times */
  refused: Map<string, number>;
  close(): Promise<void>;
}

const isLoopback = (addr: string | undefined) => addr === LOOPBACK || addr === "::ffff:127.0.0.1";

function refuse(res: ServerResponse, status: number, why: string) {
  res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", connection: "close" });
  res.end(`cap relay: ${why}\n`);
}

/** Starts the relay. It listens on 127.0.0.1 only and holds the real values in memory until close(). */
export async function startRelay(o: RelayOptions): Promise<Relay> {
  if (!MODES.includes(o.mode)) throw new Error(`cap relay: --mode is plain or tls, not "${o.mode}"`);
  const allowed = new Map(o.allow.map((t) => [targetKey(t), t]));
  const counts = new Map<string, number>();
  const refused = new Map<string, number>();
  const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
  const agent = new Agent({ keepAlive: true });
  const sockets = new Set<Duplex>();
  const track = (s: Duplex) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
  };

  /** Sends one request on to https://<target><path> with the stand-ins in its headers replaced. */
  function forward(req: IncomingMessage, res: ServerResponse, target: RelayTarget, path: string) {
    if (req.headers.upgrade) return refuse(res, 501, "connection upgrades (WebSocket) are not relayed");
    const headers: Record<string, string | string[]> = {};
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      const k = req.rawHeaders[i]!;
      if (HOP.has(k.toLowerCase())) continue;
      const v = swapHeader(req.rawHeaders[i + 1]!, o.secrets, (name) => bump(counts, `${name}\t${targetName(target)}`));
      const had = headers[k];
      headers[k] = had === undefined ? v : Array.isArray(had) ? [...had, v] : [had, v];
    }
    headers.host = targetName(target);
    const up = httpsRequest({ host: target.host, port: target.port, servername: target.host, method: req.method, path, headers, agent, ca: o.testOnlyUpstreamCa });
    up.on("response", (ans) => {
      const back: Record<string, string | string[]> = {};
      for (let i = 0; i + 1 < ans.rawHeaders.length; i += 2) {
        const k = ans.rawHeaders[i]!;
        if (k.toLowerCase() === "connection" || k.toLowerCase() === "keep-alive") continue;
        const v = scrubHeader(ans.rawHeaders[i + 1]!, o.secrets);
        const had = back[k];
        back[k] = had === undefined ? v : Array.isArray(had) ? [...had, v] : [had, v];
      }
      res.writeHead(ans.statusCode ?? 502, back);
      ans.pipe(res);
      ans.on("error", () => res.destroy());
    });
    // the reason names the host and Node's error code only (never a header)
    up.on("error", (e) => {
      if (res.headersSent) res.destroy();
      else refuse(res, 502, `could not reach ${targetName(target)} (${(e as NodeJS.ErrnoException).code ?? "error"})`);
    });
    req.on("error", () => up.destroy());
    res.on("close", () => up.destroy());
    req.pipe(up);
  }

  function notAllowed(name: string): string {
    bump(refused, name);
    return `${name} is not in --allow`;
  }

  let server: Server;
  let caFile: string | null = null;
  let caDir: string | null = null;

  if (o.mode === "plain") {
    // http://127.0.0.1:<port>/<host>/<path>
    server = createServer((req, res) => {
      if (!isLoopback(req.socket.remoteAddress)) return refuse(res, 403, "this computer only");
      const port = (server.address() as AddressInfo).port;
      const host = (req.headers.host ?? "").toLowerCase();
      // the page of another site cannot reach the relay under its own name (DNS rebinding)
      if (host !== `${LOOPBACK}:${port}` && host !== `localhost:${port}`) return refuse(res, 403, "call the relay as 127.0.0.1");
      const m = /^\/([^/?#]+)(\/[^#]*)?$/.exec(req.url ?? "");
      // the host is read as written: a name needs no % escape, so one with an escape is simply not a host
      const target = m ? parseTarget(m[1]!) : null;
      if (!m || !target) return refuse(res, 403, "the path starts with the host: /<host>/<path>");
      if (!allowed.has(targetKey(target))) return refuse(res, 403, notAllowed(targetName(target)));
      forward(req, res, target, m[2] ?? "/");
    });
  } else {
    // HTTPS_PROXY: CONNECT <host>:<port>, then TLS ended here with a certificate for that host
    const authority = newAuthority();
    const contexts = new Map<string, ReturnType<typeof createSecureContext>>();
    const targets = new WeakMap<Duplex, RelayTarget>();
    const inner = createServer((req, res) => {
      const target = targets.get(req.socket);
      if (!target) return refuse(res, 403, "no tunnel");
      forward(req, res, target, req.url ?? "/");
    });
    server = createServer((_req, res) => refuse(res, 403, "tls mode relays https only (CONNECT); plain http is not sent on"));
    server.on("connect", (req: IncomingMessage, socket: Socket, head: Buffer) => {
      const deny = (status: string, why: string) => socket.end(`HTTP/1.1 ${status}\r\ncontent-type: text/plain; charset=utf-8\r\nconnection: close\r\n\r\ncap relay: ${why}\n`);
      socket.on("error", () => socket.destroy());
      if (!isLoopback(socket.remoteAddress)) return deny("403 Forbidden", "this computer only");
      const target = parseTarget(req.url ?? "");
      if (!target) return deny("403 Forbidden", "CONNECT takes <host>:<port>");
      if (!allowed.has(targetKey(target))) return deny("403 Forbidden", notAllowed(targetName(target)));
      let ctx = contexts.get(target.host);
      if (!ctx) contexts.set(target.host, (ctx = createSecureContext({ ...authority.leaf(target.host), minVersion: "TLSv1.2" })));
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) socket.unshift(head);
      const tls = new TLSSocket(socket, { isServer: true, secureContext: ctx, ALPNProtocols: ["http/1.1"] });
      tls.on("error", () => tls.destroy());
      targets.set(tls, target);
      track(tls);
      inner.emit("connection", tls);
    });
    caDir = mkdtempSync(join(tmpdir(), "cap-relay-"));
    caFile = join(caDir, "ca.pem");
    writeFileSync(caFile, authority.caPem, { mode: 0o600 });
  }

  server.on("connection", track);
  server.on("clientError", (_e, socket) => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    // 127.0.0.1 only: never 0.0.0.0, never a name that could resolve elsewhere
    server.listen(o.port ?? 0, LOOPBACK, () => resolve());
  }).catch((e) => {
    if (caDir) rmSync(caDir, { recursive: true, force: true });
    throw e;
  });
  const { port, address } = server.address() as AddressInfo;
  let closed: Promise<void> | null = null;
  return {
    mode: o.mode,
    address,
    port,
    url: `http://${LOOPBACK}:${port}`,
    caFile,
    counts,
    refused,
    close: () =>
      (closed ??= new Promise<void>((resolve) => {
        server.close(() => resolve());
        for (const s of sockets) s.destroy();
        agent.destroy();
        if (caDir) rmSync(caDir, { recursive: true, force: true });
      })),
  };
}

/** What the program is given so that it reaches the relay (never a real value, never a CAP_… variable of ours). */
export function relayEnvironment(relay: Relay, base: Record<string, string>): Record<string, string> {
  const env = { ...base };
  const drop = (name: string) => {
    for (const k of Object.keys(env)) if (k.toUpperCase() === name) delete env[k];
  };
  env.CAPRELAY_MODE = relay.mode;
  if (relay.mode === "plain") {
    env.CAPRELAY_URL = relay.url;
    // a proxy already set for the program must not carry the call to the relay away from this computer
    const no = Object.entries(env).find(([k]) => k.toUpperCase() === "NO_PROXY")?.[1] ?? "";
    drop("NO_PROXY");
    env.NO_PROXY = env.no_proxy = [no, LOOPBACK, "localhost"].filter(Boolean).join(",");
  } else {
    for (const n of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"]) drop(n);
    env.HTTPS_PROXY = env.https_proxy = env.HTTP_PROXY = env.http_proxy = relay.url;
    env.NODE_USE_ENV_PROXY = "1";
    const ca = relay.caFile!;
    env.CAPRELAY_CA = env.NODE_EXTRA_CA_CERTS = env.SSL_CERT_FILE = env.REQUESTS_CA_BUNDLE = env.CURL_CA_BUNDLE = env.GIT_SSL_CAINFO = ca;
  }
  return env;
}

export interface RelayReport {
  /** the agents console, e.g. https://cloud.example.com (POST <url>/api/agents/events) */
  url: string;
  /** its agt_… key */
  token: string;
}

/**
 * Tells the agents console which secret names went to which hosts and how often
 * (names, hosts and counts only: never a value, never a stand-in).
 */
export async function reportRelay(relay: Relay, report: RelayReport, fetcher: typeof fetch = fetch): Promise<number> {
  const u = new URL("/api/agents/events", report.url);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && (u.hostname === LOOPBACK || u.hostname === "localhost"))) throw new Error("the report address must be https");
  const at = Math.floor(Date.now() / 1000);
  const items = [...relay.counts].map(([k, n]) => {
    const [name, host] = k.split("\t") as [string, string];
    return { tool: "cap-relay", target: host, summary: `cap relay (${relay.mode}): ${name} -> ${host} x${n}`, decision: "done", at };
  });
  for (const [host, n] of relay.refused) items.push({ tool: "cap-relay", target: host, summary: `cap relay (${relay.mode}): refused ${host} x${n} (not in --allow)`, decision: "deny", at });
  for (let i = 0; i < items.length; i += 100) {
    const r = await fetcher(u, {
      method: "POST",
      headers: { authorization: `Bearer ${report.token}`, "content-type": "application/json", "user-agent": "cap-relay/1" },
      body: JSON.stringify({ items: items.slice(i, i + 100) }),
      redirect: "manual",
      signal: AbortSignal.timeout(REPORT_TIMEOUT_MS),
    });
    await r.body?.cancel();
    if (!r.ok) throw new Error(`the agents console answered ${r.status}`);
  }
  return items.length;
}

export interface RelayDeps extends EnvDeps {
  /** where to send the counts; default = CAP_RELAY_REPORT_URL + CAP_RELAY_REPORT_TOKEN of our own environment */
  report?: RelayReport | null;
  /** our own lines (default: standard error). Never given a value. */
  log?: (line: string) => void;
  /** TEST ONLY (never from a flag or the environment) */
  testOnly?: { upstreamCa?: string; stdio?: StdioOptions; onRelay?: (relay: Relay) => void; onChild?: (child: ChildProcess) => void; fetcher?: typeof fetch };
}

export async function relayCommand(argv: string[], deps: RelayDeps): Promise<number> {
  const cut = argv.indexOf("--");
  if (cut < 0 || cut === argv.length - 1) throw new Error(RELAY_USAGE);
  const own = argv.slice(0, cut);
  const [cmd, ...args] = argv.slice(cut + 1) as [string, ...string[]];
  const titles: string[] = [];
  const hosts: string[] = [];
  let mode: RelayMode = DEFAULT_RELAY_MODE;
  let port = 0;
  const list = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);
  for (let i = 0; i < own.length; i++) {
    const a = own[i]!;
    const v = own[i + 1];
    if (a === "--env" && v) titles.push(...list(own[++i]!));
    else if (a === "--allow" && v) hosts.push(...list(own[++i]!));
    else if (a === "--mode" && v) {
      if (!MODES.includes(v as RelayMode)) throw new Error(`cap relay: --mode is plain or tls, not "${v}"`);
      mode = own[++i] as RelayMode;
    } else if (a === "--port" && v && /^\d{1,5}$/.test(v) && Number(v) <= 65535) port = Number(own[++i]);
    else throw new Error(`unknown option "${a}" (${RELAY_USAGE})`);
  }
  if (!titles.length) throw new Error(`cap relay: --env names the item whose variables are relayed (${RELAY_USAGE})`);
  const allow = parseAllow(hosts);
  const log = deps.log ?? ((line: string) => void stderr.write(line + "\n"));
  const env0 = process.env;
  const report = deps.report !== undefined ? deps.report : (env0.CAP_RELAY_REPORT_URL ?? "").trim() && (env0.CAP_RELAY_REPORT_TOKEN ?? "").trim() ? { url: env0.CAP_RELAY_REPORT_URL!.trim(), token: env0.CAP_RELAY_REPORT_TOKEN!.trim() } : null;

  const { client } = await deps.unlocked();
  let built: { env: Record<string, string>; names: string[] };
  try {
    const items = await deps.liveItems(client);
    // only the variables of the --env items are relayed (a cap:// value elsewhere in the environment is left as written)
    built = await runEnvironment({}, titles, items, client.personalVaultId);
  } finally {
    client.lock();
  }
  const secrets: RelaySecret[] = [];
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(env0)) if (v !== undefined && !k.toUpperCase().startsWith("CAP_")) env[k] = v;
  for (const name of built.names) {
    const real = built.env[name]!;
    if (!real) continue;
    const fake = newFake(name);
    secrets.push({ name, fake, real });
    env[name] = fake;
  }
  if (!secrets.length) throw new Error("cap relay: the --env items hold no variable with a value");

  const relay = await startRelay({ mode, allow, secrets, port, testOnlyUpstreamCa: deps.testOnly?.upstreamCa });
  let code: number;
  try {
    deps.testOnly?.onRelay?.(relay);
    const childEnv = relayEnvironment(relay, env);
    log(`cap relay: ${mode} mode on ${relay.url} · ${secrets.length} variable${secrets.length === 1 ? "" : "s"} replaced by stand-ins (${secrets.map((s) => s.name).join(", ")}) · allowed: ${allow.map(targetName).join(", ")}`);
    const { file, args: argv2, verbatim } = windowsLaunch(cmd, args, childEnv);
    code = await new Promise<number>((resolve, reject) => {
      // no shell (as cap run, 監査 T-33)
      const child = spawn(file, argv2, { stdio: deps.testOnly?.stdio ?? "inherit", env: childEnv, windowsHide: true, windowsVerbatimArguments: verbatim });
      deps.testOnly?.onChild?.(child);
      const pass = (sig: NodeJS.Signals) => void child.kill(sig);
      const sigs: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP"];
      for (const s of sigs) process.on(s, pass);
      const done = () => sigs.forEach((s) => process.off(s, pass));
      child.on("error", (e) => (done(), reject(e)));
      child.on("exit", (c, signal) => (done(), resolve(c ?? (signal ? 128 : 1))));
    });
  } finally {
    // the program ended: the relay ends with it (the real values leave memory with this process)
    await relay.close();
  }
  for (const [k, n] of relay.counts) log(`cap relay: ${k.replace("\t", " -> ")} x${n}`);
  for (const [host, n] of relay.refused) log(`cap relay: refused ${host} x${n} (not in --allow)`);
  if (report && (relay.counts.size || relay.refused.size)) {
    try {
      const n = await reportRelay(relay, report, deps.testOnly?.fetcher);
      log(`cap relay: reported ${n} line${n === 1 ? "" : "s"} to the agents console`);
    } catch (e) {
      log(`cap relay: the report was not sent (${(e as Error).message})`);
    }
  }
  return code;
}
