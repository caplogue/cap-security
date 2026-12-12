// #1667: WebAuthn extensions in a real Chromium, with the built passkey-page.js and
// passkey-bridge.js and a fake background that answers with the real @cap/core
// (createPasskey / getAssertionWith, the stored passkey kept as the background keeps it).
// A test page registers with credProps + prf + largeBlob, signs in twice asking PRF for
// the same salt (same 32 bytes both times, another salt differs), writes and reads a
// largeBlob, and reads getClientCapabilities / isUserVerifyingPlatformAuthenticatorAvailable.
//
//   node scripts/build.mjs && node test/passkey-ext-browser.mjs
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "..", "dist", "chrome");
const pageJs = readFileSync(join(dist, "passkey-page.js"), "utf8");
const bridgeJs = readFileSync(join(dist, "passkey-bridge.js"), "utf8");

const core = await build({ stdin: { contents: 'export { createPasskey, getAssertionWith } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { createPasskey, getAssertionWith } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};

const PAGE = `<!doctype html><meta charset=utf-8><body><h1>ext</h1><script>
const enc = (s) => new TextEncoder().encode(s);
const hex = (b) => b ? [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("") : null;
window.run = async () => {
  const out = {};
  out.uvpaa = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  out.caps = PublicKeyCredential.getClientCapabilities ? await PublicKeyCredential.getClientCapabilities() : null;
  const c = await navigator.credentials.create({ publicKey: {
    challenge: enc("register-challenge-1667"), rp: { name: "Test", id: "localhost" },
    user: { id: enc("user-1"), name: "me@example.com", displayName: "Me" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    extensions: { credProps: true, prf: { eval: { first: enc("salt-A") } }, largeBlob: { support: "preferred" } } } });
  const ce = c.getClientExtensionResults();
  out.create = { credProps: ce.credProps, prfEnabled: ce.prf && ce.prf.enabled, prfAtCreate: hex(ce.prf && ce.prf.results && ce.prf.results.first),
    prfIsBuffer: !!(ce.prf && ce.prf.results && ce.prf.results.first instanceof ArrayBuffer), largeBlob: ce.largeBlob };
  const get = async (extensions) => (await navigator.credentials.get({ publicKey: { challenge: enc("login-challenge-1667-x"), rpId: "localhost", extensions } })).getClientExtensionResults();
  const g1 = await get({ prf: { eval: { first: enc("salt-A"), second: enc("salt-B") } } });
  const g2 = await get({ prf: { evalByCredential: { [c.id]: { first: enc("salt-A") } } } });
  const g3 = await get({ prf: { eval: { first: enc("salt-C") } } });
  out.prf = { a1: hex(g1.prf.results.first), b1: hex(g1.prf.results.second), a2: hex(g2.prf.results.first), c: hex(g3.prf.results.first) };
  const w = await get({ largeBlob: { write: enc("hello large blob") } });
  const r = await get({ largeBlob: { read: true } });
  out.blob = { written: w.largeBlob && w.largeBlob.written, read: r.largeBlob && r.largeBlob.blob ? new TextDecoder().decode(r.largeBlob.blob) : null };
  try { await get({ largeBlob: { read: true, write: enc("x") } }); out.both = "no error"; } catch (e) { out.both = e.name; }
  // #1668: Signal API
  await PublicKeyCredential.signalUnknownCredential({ rpId: "localhost", credentialId: c.id });
  await PublicKeyCredential.signalAllAcceptedCredentials({ rpId: "localhost", userId: "dXNlci0x", allAcceptedCredentialIds: [c.id] });
  await PublicKeyCredential.signalCurrentUserDetails({ rpId: "localhost", userId: "dXNlci0x", name: "new@example.com", displayName: "New" });
  out.cred = c.id;
  out.origSignals = window.__origSignals;
  return out;
};
</script>`;

const server = createServer((_q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(PAGE)));
await new Promise((res) => server.listen(0, "127.0.0.1", res));
const base = `http://localhost:${server.address().port}`;

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  let stored = null; // the background's copy of the passkey (what the vault item holds)
  let saves = 0;
  const signals = [];
  await page.exposeFunction("__bg", async (msg) => {
    const q = msg.req;
    if (!q) return [];
    if (q.kind === "signal") {
      signals.push(q);
      return [{ seq: msg.seq, ok: true }];
    }
    if (q.kind === "create") {
      const made = await createPasskey({ origin: base, rpId: "localhost", challenge: q.challenge, userHandle: q.userId, userName: q.userName, userDisplayName: q.userDisplayName, algs: q.algs }, q.ext);
      stored = made.stored;
      return [{ seq: msg.seq, ok: true, result: made.response }];
    }
    const r = await getAssertionWith(stored, { origin: base, rpId: "localhost", challenge: q.challenge }, q.ext).catch((e) => ({ error: String(e) }));
    if (r.error) return [{ seq: msg.seq, ok: false, error: "NotSupportedError" }];
    if (r.changed) {
      stored = r.passkey;
      saves++;
    }
    return [{ seq: msg.seq, ok: true, result: r.assertion }];
  });
  await page.addInitScript(() => {
    const connect = () => {
      const ls = [];
      return {
        postMessage: (m) => void window.__bg(m).then((rs) => rs.forEach((r) => ls.forEach((cb) => cb(r)))),
        onMessage: { addListener: (cb) => ls.push(cb) },
        onDisconnect: { addListener: () => {} },
        disconnect: () => {},
      };
    };
    Object.defineProperty(window, "chrome", { value: { runtime: { connect, id: "x" } }, configurable: true, writable: true });
    // a computer without a platform authenticator: the browser's own answers say no
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(false);
    window.__origSignals = [];
    for (const n of ["signalUnknownCredential", "signalAllAcceptedCredentials", "signalCurrentUserDetails"]) PublicKeyCredential[n] = async () => void window.__origSignals.push(n);
    PublicKeyCredential.getClientCapabilities = async () => ({
      passkeyPlatformAuthenticator: false, userVerifyingPlatformAuthenticator: false, conditionalGet: false, conditionalCreate: false,
      "extension:prf": false, "extension:credProps": false, "extension:largeBlob": false, hybridTransport: true,
    });
  });
  await page.addInitScript({ content: pageJs });
  await page.addInitScript({ content: bridgeJs });
  await page.goto(`${base}/`);
  const out = await page.evaluate(() => window.run());

  ok(out.uvpaa === true, "4. isUserVerifyingPlatformAuthenticatorAvailable() is true on a site with vault passkeys on (the browser alone said false)");
  const caps = out.caps ?? {};
  ok(["passkeyPlatformAuthenticator", "conditionalGet", "extension:prf", "extension:credProps", "extension:largeBlob"].every((k) => caps[k] === true),
    `4. getClientCapabilities() shows the vault's support ${JSON.stringify(caps)}`);
  ok(caps.conditionalCreate === false && caps.hybridTransport === true, "4. the browser's other answers stay (conditionalCreate is the browser's own: the vault's create always asks in its window)");
  ok(out.create.credProps && out.create.credProps.rk === true, "1. credProps at registration: rk true");
  ok(out.create.prfEnabled === true && out.create.prfIsBuffer && out.create.prfAtCreate?.length === 64, "2. prf at registration: enabled, a 32-byte ArrayBuffer");
  ok(out.create.largeBlob && out.create.largeBlob.supported === true, "3. largeBlob at registration: supported");
  ok(out.prf.a1 === out.create.prfAtCreate && out.prf.a2 === out.prf.a1, "2. the same salt gives the same PRF value at registration, sign-in and via evalByCredential");
  ok(out.prf.b1 && out.prf.b1 !== out.prf.a1 && out.prf.c !== out.prf.a1, "2. another salt (second, or another eval) gives another value");
  ok(out.blob.written === true && out.blob.read === "hello large blob", "3. largeBlob: written, then read back");
  ok(saves === 1, "3. only the largeBlob write changed the stored passkey (PRF secret was made at registration)");
  ok(out.both === "NotSupportedError", "largeBlob read and write together are refused");
  ok(out.origSignals.join() === "signalUnknownCredential,signalAllAcceptedCredentials,signalCurrentUserDetails", "Signal API: the browser's own functions still run");
  await page.waitForTimeout(100);
  ok(signals.length === 3 && signals[0].op === "unknown" && signals[0].credentialId === out.cred && signals[0].rpId === "localhost"
    && signals[1].op === "accepted" && signals[1].ids[0] === out.cred && signals[1].userId === "dXNlci0x"
    && signals[2].op === "user" && signals[2].name === "new@example.com" && signals[2].displayName === "New", "Signal API: the three calls reach the background in their shapes");
  ok(errors.length === 0, `no page errors ${errors.join(" ")}`);
} finally {
  await browser.close();
  server.close();
}
if (failures) {
  console.log(`${failures} failed`);
  process.exit(1);
}
console.log("ext: all passed");
