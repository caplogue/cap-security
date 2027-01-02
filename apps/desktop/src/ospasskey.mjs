// #1672: CAP SECURITY as a Windows 11 passkey provider (the webauthn.dll plugin authenticator).
//
// Windows hands a browser's (or an app's) passkey request to the plugin's COM server
// (native/passkey-plugin, cap-passkey-plugin.exe). That small exe checks the request was signed by Windows,
// decodes it and asks this app over a named pipe, one JSON line each way. The vault page then picks the
// passkey (or saves a new one) on the same /passkey screen the Android app uses (apps/web/src/ui/apppasskey.ts,
// the window.CAPPasskey bridge comes from preload.cjs), and this file makes the key pair or signs.
//
// What Windows gives the plugin is the rpId and the clientDataHash, not the challenge or the origin: the
// browser built clientDataJSON and checked the origin against the rpId itself. So the signature covers
// authenticatorData ∥ clientDataHash, exactly as in packages/core/src/passkey.ts (same flags, same
// AAGUID, same COSE key, same stored form), only without making clientDataJSON here.
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { createServer } from "node:net";

/** UP | UV | BE | BS, as packages/core/src/passkey.ts BASE_FLAGS: the vault keeps passkeys synced. */
export const BASE_FLAGS = 0x01 | 0x04 | 0x08 | 0x10;
export const FLAG_AT = 0x40;
/** CAP SECURITY's own AAGUID, as core AAGUID_HEX (#2547). Still "none" attestation. */
export const AAGUID = Buffer.from("34b898b0ae1549559f262a4132c48afb", "hex");
export const ES256 = -7;
/** The pipe the plugin exe calls (one per Windows user: the pipe namespace is per session, and the name has the user). */
export const pipeName = (user = process.env.USERNAME || "user") => `\\\\.\\pipe\\cap-security-passkey-${user.replace(/[^A-Za-z0-9_.-]/g, "_")}`;

const b64u = (b) => Buffer.from(b).toString("base64url");
const unb64u = (s) => Buffer.from(String(s ?? ""), "base64url");
const sha256 = (b) => createHash("sha256").update(b).digest();
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};

// CBOR, only what a COSE EC2 key needs (small ints and byte strings in a map)
function cborHead(major, n) {
  if (n < 24) return Buffer.of((major << 5) | n);
  if (n < 0x100) return Buffer.of((major << 5) | 24, n);
  return Buffer.of((major << 5) | 25, n >> 8, n & 0xff);
}
const cborInt = (n) => (n >= 0 ? cborHead(0, n) : cborHead(1, -1 - n));
const cborBytes = (b) => Buffer.concat([cborHead(2, b.length), b]);

/** COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}: the order core's cborEncode writes. */
export function coseKey(x, y) {
  return Buffer.concat([cborHead(5, 5), cborInt(1), cborInt(2), cborInt(3), cborInt(ES256), cborInt(-1), cborInt(1), cborInt(-2), cborBytes(x), cborInt(-3), cborBytes(y)]);
}

function checkReq(r) {
  if (!r || typeof r.rpId !== "string" || !r.rpId || r.rpId.length > 253) throw new Error("bad rpId");
  const h = unb64u(r.clientDataHash);
  if (h.length !== 32) throw new Error("bad clientDataHash");
  return h;
}

/**
 * A new passkey for a create request: the key pair, the authenticatorData with the attested credential
 * (what the plugin hands Windows; Windows wraps it as a "none" attestation) and the StoredPasskey the vault saves.
 * `rand` is for the test only (fixed bytes for a known credential id).
 */
export function makeCredential(r, { now = Date.now(), rand = randomBytes, keyPair } = {}) {
  checkReq(r);
  if (Array.isArray(r.algs) && r.algs.length && !r.algs.includes(ES256)) throw Object.assign(new Error("the site does not accept ES256"), { webauthn: "NotSupportedError" });
  const kp = keyPair ?? generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = kp.publicKey.export({ format: "jwk" });
  const x = unb64u(jwk.x);
  const y = unb64u(jwk.y);
  const credId = Buffer.from(rand(32));
  const authenticatorData = Buffer.concat([
    sha256(Buffer.from(r.rpId, "utf8")),
    Buffer.of(BASE_FLAGS | FLAG_AT),
    u32(0),
    AAGUID,
    Buffer.of(credId.length >> 8, credId.length & 0xff),
    credId,
    coseKey(x, y),
  ]);
  const stored = {
    credentialId: b64u(credId),
    rpId: r.rpId,
    userHandle: typeof r.userId === "string" ? r.userId : "",
    userName: String(r.userName ?? ""),
    userDisplayName: String(r.userDisplayName ?? ""),
    privateKey: b64u(kp.privateKey.export({ format: "der", type: "pkcs8" })),
    alg: ES256,
    created_at: now,
    prfSecret: b64u(rand(32)),
  };
  return { stored, authenticatorData, credentialId: credId };
}

/** Signs a login for a get request with a stored passkey: authenticatorData ∥ clientDataHash, ES256, DER. */
export function getAssertion(p, r) {
  const hash = checkReq(r);
  if (!p || p.rpId !== r.rpId) throw new Error("this passkey belongs to another site");
  if (Array.isArray(r.allow) && r.allow.length && !r.allow.includes(p.credentialId)) throw new Error("the site did not list this passkey");
  const authenticatorData = Buffer.concat([sha256(Buffer.from(r.rpId, "utf8")), Buffer.of(BASE_FLAGS), u32(0)]);
  const key = createPrivateKey({ key: unb64u(p.privateKey), format: "der", type: "pkcs8" });
  const signature = sign("sha256", Buffer.concat([authenticatorData, hash]), { key, dsaEncoding: "der" });
  return { authenticatorData, signature, credentialId: unb64u(p.credentialId), userHandle: unb64u(p.userHandle) };
}

/** Parses one request line from the plugin exe. Only the fields below are kept. */
export function parseRequest(line) {
  const j = JSON.parse(line);
  const strs = (v) => (Array.isArray(v) ? v.filter((s) => typeof s === "string" && /^[A-Za-z0-9_-]{1,1400}$/.test(s)) : []);
  const s = (v, n = 512) => (typeof v === "string" ? v.slice(0, n) : "");
  if (j?.v !== 1 || (j.op !== "create" && j.op !== "get")) throw new Error("bad request");
  const rpId = s(j.rpId, 253).toLowerCase();
  // an rpId is a domain name (WebAuthn): no scheme, port, path or spaces
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(rpId)) throw new Error("bad rpId");
  return {
    op: j.op, rpId, rpName: s(j.rpName), userId: s(j.userId, 128), userName: s(j.userName), userDisplayName: s(j.userDisplayName),
    clientDataHash: s(j.clientDataHash, 64), algs: Array.isArray(j.algs) ? j.algs.filter(Number.isInteger) : [],
    allow: strs(j.allow), exclude: strs(j.exclude), caller: s(j.caller, 260).replace(/[^\w .()-]/g, ""),
  };
}

/** The answer line for the plugin exe. */
export function answerCreate(made) {
  return { ok: true, authenticatorData: b64u(made.authenticatorData), credentialId: b64u(made.credentialId) };
}
export function answerGet(a, p) {
  return {
    ok: true, authenticatorData: b64u(a.authenticatorData), signature: b64u(a.signature), credentialId: b64u(a.credentialId),
    userHandle: b64u(a.userHandle), userName: p.userName ?? "", userDisplayName: p.userDisplayName ?? "",
  };
}

/**
 * The broker between the plugin exe (pipe) and the vault page (/passkey). One request at a time, and the newest
 * wins (#2468): a page's autofill get (conditional mediation) reaches the plugin too and can wait for minutes, so a
 * request that comes while another waits ends the older one (NotAllowedError "superseded") instead of being refused
 * as busy, and the page is shown again for the new one. Each request has a number (rid) the page gets with
 * "request" and sends back, so an answer meant for an older request never signs the newer one.
 * `show()` brings the window to /passkey; the page then asks through the bridge (handle()).
 */
export function passkeyBroker({ show, log = () => {}, timeoutMs = 5 * 60_000, makeOpts } = {}) {
  let cur = null; // {req, reply, made, timer, rid}
  let seq = 0;
  let gaveBack = null; // {rpId, caller, at}: the request the vault gave back to use its own key ("release")
  const finish = (answer) => {
    if (!cur) return;
    const c = cur;
    cur = null;
    clearTimeout(c.timer);
    log("passkey answer", c.req.op, answer.ok ? "ok" : [answer.error, answer.why].filter(Boolean).join(" "));
    c.reply(answer);
  };
  return {
    get pending() {
      return cur?.req ?? null;
    },
    /** A request line from the plugin; reply(answer) writes the answer line. */
    request(line, reply) {
      let req;
      try {
        req = parseRequest(line);
        checkReq(req);
      } catch (e) {
        reply({ ok: false, error: "NotAllowedError", why: String(e?.message ?? e) });
        return;
      }
      if (cur) finish({ ok: false, error: "NotAllowedError", why: "superseded" });
      gaveBack = null;
      const rid = String(++seq);
      cur = { req, reply, made: null, rid, timer: setTimeout(() => finish({ ok: false, error: "NotAllowedError", why: "timeout" }), timeoutMs) };
      log("passkey request", req.op, req.rpId, req.caller);
      show();
    },
    /**
     * The plugin hung up (Windows cancelled). With the request's reply function only that request is dropped:
     * a late hang-up of an older request must not end the newer one.
     */
    cancelled(reply) {
      if (cur && (!reply || cur.reply === reply)) finish({ ok: false, error: "NotAllowedError", why: "cancelled" });
    },
    /** #3220: the app is about to restart: the waiting request fails now, so the browser does not keep waiting. */
    abort(why) {
      finish({ ok: false, error: "NotAllowedError", why });
    },
    /** A message from the vault page (the same protocol as the Android bridge). Returns the answer for the page. */
    handle(m) {
      const id = typeof m?.id === "string" ? m.id : "";
      const out = (o) => ({ id, ...o });
      // Windows handles one passkey request at a time: while a site's request waits here, the security key that opens
      // the vault is refused at once (0x800706ff). The page gives the request back before it asks for that key.
      if (m?.op === "release") {
        if (!cur) return out({ ok: true, released: false });
        gaveBack = { rpId: cur.req.rpId, caller: cur.req.caller, at: Date.now() };
        finish({ ok: false, error: "NotAllowedError", why: "given back for the vault's own key" });
        return out({ ok: true, released: true });
      }
      if (m?.op === "request") {
        if (!cur) {
          const g = gaveBack;
          gaveBack = null; // said once
          return out(g && Date.now() - g.at < timeoutMs ? { ok: false, again: true, rpId: g.rpId, caller: g.caller } : { ok: false });
        }
        const r = cur.req;
        const rid = cur.rid;
        // Windows checked the caller's origin against the rpId; the page checks the rpId once more with the
        // extension's rule (allowedRpId: not an IP, not a public suffix) on https://<rpId>
        return out({ ok: true, rid, mode: r.op, origin: `https://${r.rpId}`, rpId: r.rpId, app: "", caller: r.caller, rpName: r.rpName, userName: r.userName, userDisplayName: r.userDisplayName, allow: r.allow, exclude: r.exclude });
      }
      if (!cur) return out({ ok: false, error: "no request" });
      // a page still showing an older request (it was superseded): its answer is not for this one
      if (typeof m.rid === "string" && m.rid && m.rid !== cur.rid) {
        log("passkey step refused", m?.op, cur.req.op, "older request");
        return out({ ok: false, error: "an older request" });
      }
      const r = cur.req;
      try {
        if (m.op === "cancel") {
          finish({ ok: false, error: m.error === "InvalidStateError" ? "InvalidStateError" : "NotAllowedError", why: `page ${String(m.error || "cancel").slice(0, 40)}` });
          return out({ ok: true });
        }
        if (m.op === "use" && r.op === "get") {
          const p = JSON.parse(String(m.passkey));
          const a = getAssertion(p, r);
          finish(answerGet(a, p));
          return out({ ok: true });
        }
        if (m.op === "make" && r.op === "create") {
          cur.made = makeCredential(r, makeOpts);
          return out({ ok: true, stored: cur.made.stored });
        }
        if (m.op === "saved" && r.op === "create" && cur.made && m.credentialId === cur.made.stored.credentialId) {
          finish(answerCreate(cur.made));
          return out({ ok: true });
        }
      } catch (e) {
        log("passkey step failed", m?.op, r.op, String(e?.message ?? e));
        return out({ ok: false, error: String(e?.message ?? e) });
      }
      log("passkey step refused", m?.op, r.op, m?.op === "saved" ? (cur.made ? "credential id differs" : "no key made") : "not now");
      return out({ ok: false, error: "not now" });
    },
  };
}

/** Listens on the pipe: one JSON line in, one JSON line out, then the plugin closes. */
export function servePipe(broker, { name = pipeName(), log = () => {} } = {}) {
  const server = createServer((sock) => {
    let buf = "";
    let done = false;
    const reply = (a) => {
      if (done) return;
      done = true;
      sock.end(JSON.stringify(a) + "\n");
    };
    sock.setEncoding("utf8");
    sock.on("data", (d) => {
      buf += d;
      if (buf.length > 256 * 1024) return sock.destroy();
      const nl = buf.indexOf("\n");
      if (nl >= 0 && !done) broker.request(buf.slice(0, nl), reply);
    });
    sock.on("close", () => {
      if (!done) {
        done = true;
        broker.cancelled(reply);
      }
    });
    sock.on("error", () => {});
  });
  server.on("error", (e) => log("passkey pipe", String(e?.message ?? e)));
  server.listen(name, () => log("passkey pipe on", name));
  return server;
}

/**
 * Makes Windows know CAP SECURITY as a passkey provider (#1672), in the background at start. The plugin exe and its
 * identity package ship in resources/passkey (native/passkey-plugin). Steps that are already done are skipped:
 * state -> (install the identity package) -> register. Every step only logs; nothing here blocks the app.
 * Returns the final state text ("enabled", "disabled", "absent ..."), or "" when the files are not shipped.
 */
export async function ensurePlugin({ dir, appExe, run, log = () => {} }) {
  const { existsSync } = await import("node:fs");
  const { join } = await import("node:path");
  const exe = join(dir, "cap-passkey-plugin.exe");
  const msix = join(dir, "cap-passkey.msix");
  if (!existsSync(exe)) {
    log("passkey plugin state", "not shipped");
    return "";
  }
  const step = async (args) => {
    const r = await run(exe, args);
    // #5782: one short line a step (the exe's own answer: "enabled", "absent 0x…", "registered"), never the arguments
    log("passkey plugin", args[0], String(r.out ?? "").trim().replace(/\s+/g, " ").slice(0, 200), r.code);
    return r;
  };
  let s = await step(["state"]);
  if (/^absent 0x80090011/.test(String(s.out)) && existsSync(msix)) {
    // no package identity yet: register the sparse package (needs a signature Windows trusts)
    const { pathToFileURL } = await import("node:url");
    const url = (p) => pathToFileURL(p).href;
    const i = await step(["install", url(msix), url(dir)]);
    if (i.code !== 0) return String(i.out ?? "").trim();
    s = await step(["state"]);
  }
  if (/^absent/.test(String(s.out))) {
    await step(["register", appExe]);
    s = await step(["state"]);
  }
  return String(s.out ?? "").trim();
}

/**
 * #5782: what this start does about the Windows passkey provider.
 * - "none": not Windows, or a test run.
 * - "store": the Microsoft Store package. Its exe runs with the Store package's identity, whose manifest does not
 *   declare a passkey provider, and the identity package for the installer (cap-passkey.msix) is not for it: the
 *   provider is not set up there, and passkey.log says so.
 * - "pipe": a run from the source tree (no resources/passkey): only the pipe.
 * - "prepare": the installed or portable app: the pipe, and state -> install -> register in the background.
 */
export function pluginPlan({ platform, packaged, windowsStore, test }) {
  if (platform !== "win32" || test) return "none";
  if (windowsStore) return "store";
  return packaged ? "prepare" : "pipe";
}

/** The line passkey.log gets at each start of the Store package (the same head as ensurePlugin's "state" line). */
export const STORE_SKIP = "skipped (Microsoft Store package)";

/**
 * #5782: starts what the plan says. `log` is the one that writes passkey.log, so every start leaves the
 * provider's state there (before, these lines went to the console only and a PC's log could not say why
 * Windows did not offer CAP SECURITY). Returns the pipe server, or null when there is none.
 */
export function startProvider({ plan, broker, dir, appExe, run, log = () => {}, serve = servePipe, ensure = ensurePlugin }) {
  if (plan === "none") return null;
  if (plan === "store") {
    log("passkey plugin state", STORE_SKIP);
    return null;
  }
  const server = serve(broker, { log });
  if (plan === "prepare") Promise.resolve(ensure({ dir, appExe, run, log })).catch((e) => log("passkey plugin", String(e?.message ?? e).slice(0, 200)));
  return server;
}

const SYNC_FIELDS = ["credentialId", "rpId", "rpName", "userHandle", "userName", "userDisplayName"];
let lastSync = "";
/**
 * #1672: tells Windows which passkeys the vault holds (plugin exe "sync": one flat JSON a line on stdin), so its
 * sign-in window lists them. Only the fields above leave the page; a list the same as the last one is not sent again.
 */
export async function syncPasskeyList({ exe, list, log = () => {}, spawnFn }) {
  if (!Array.isArray(list)) return false;
  const lines = list
    .filter((p) => p && typeof p.credentialId === "string" && typeof p.rpId === "string")
    .map((p) => JSON.stringify(Object.fromEntries(SYNC_FIELDS.map((k) => [k, typeof p[k] === "string" ? p[k] : ""]))))
    .sort()
    .join("\n");
  if (lines === lastSync) return true;
  const { existsSync } = await import("node:fs");
  if (!spawnFn && !existsSync(exe)) return false;
  const spawn = spawnFn ?? (await import("node:child_process")).spawn;
  const ok = await new Promise((res) => {
    let out = "";
    const c = spawn(exe, ["sync"], { windowsHide: true });
    const t = setTimeout(() => (c.kill(), res(false)), 30_000);
    c.stdout?.on("data", (d) => (out += d));
    c.on("error", () => (clearTimeout(t), res(false)));
    c.on("close", (code) => {
      clearTimeout(t);
      log("passkey sync", out.trim(), code);
      res(code === 0);
    });
    c.stdin.end(lines ? lines + "\n" : "");
  });
  if (ok) lastSync = lines;
  return ok;
}
