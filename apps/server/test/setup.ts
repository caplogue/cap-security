// Starts the Worker locally (wrangler dev + local D1 in a temp dir) for the integration tests.
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createServer } from "node:http";
import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { TestProject } from "vitest/node";
import { killTrees, oneRunAtATime } from "./procs.mjs";
import { wantedValues } from "./wanted.ts";

const serverDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

/**
 * The test servers start from wrangler.jsonc with the operator's values taken out: the block
 * between the "--- hosted" markers (and the send_email binding) is removed and SIGNUP / ALIAS_DOMAIN
 * go back to the open defaults, so each test sets what it relies on with --var. Written next to
 * wrangler.jsonc (relative paths stay right) under a gitignored name.
 */
const testConfig = join(serverDir, "wrangler.test.local.jsonc");
function writeTestConfig() {
  const t = readFileSync(join(serverDir, "wrangler.jsonc"), "utf8")
    .replace(/\r\n/g, "\n")
    .replace(/,\n {4}\/\/ --- hosted edition[^\n]*\n[\s\S]*? {4}\/\/ --- end hosted edition ---\n/, "\n")
    .replace(/ {2}\/\/ --- hosted send_email ---\n[\s\S]*? {2}\/\/ --- end hosted send_email ---\n/, "")
    .replace(/ {2}\/\/ --- hosted ai ---\n[\s\S]*? {2}\/\/ --- end hosted ai ---\n/, "")
    .replace(/ {2}\/\/ --- hosted wp lab ---\n[\s\S]*? {2}\/\/ --- end hosted wp lab ---\n/, "")
    .replace(/ {4}\/\/ --- hosted pm ---\n[\s\S]*? {4}\/\/ --- end hosted pm ---\n/, "")
    .replace(/ {4}\/\/ --- hosted geoip ---\n[\s\S]*? {4}\/\/ --- end hosted geoip ---\n/, "")
    .replace(/ {4}\/\/ --- hosted backup lock ---\n[\s\S]*? {4}\/\/ --- end hosted backup lock ---\n/, "")
    .replace(/"SIGNUP": "[^"]*"/, '"SIGNUP": "invite"')
    .replace(/"ALIAS_DOMAIN": "[^"]*"/, '"ALIAS_DOMAIN": ""');
  if (t.includes("--- hosted") || t.includes("send_email")) throw new Error("test config: could not take out the hosted block of wrangler.jsonc");
  writeFileSync(testConfig, t);
}
writeTestConfig();

declare module "vitest" {
  export interface ProvidedContext {
    /** SIGNUP=open, no admin token; onion entrance on (ONION_ORIGIN, ONION_RELAY_KEY = onionKey) */
    baseUrl: string;
    onionKey: string;
    onionOrigin: string;
    /** SIGNUP=invite, with ADMIN_TOKEN; the audit log chained (AUDIT_KEY, AUDIT_RETENTION_DAYS 396, AUDIT_IP_DAYS 90) */
    inviteUrl: string;
    adminToken: string;
    /** SUPPORT_INTAKE_KEY on the inviteUrl server (test/cloud/support-intake.test.ts) */
    intakeKey: string;
    /** scoped admin tokens on the inviteUrl server (ADMIN_TOKENS, 監査 T-14): support only; invites only but expired */
    supportToken: string;
    expiredToken: string;
    /** ADMIN_TOKEN = adminToken behind a fake Cloudflare Access (ADMIN_ACCESS_AUD = accessAud, team "capteam"; certs at fakeCf /access/certs) */
    accessUrl: string;
    accessAud: string;
    /** PEM of the fake Access signing key (kid "a1"), for the tests to sign assertions with */
    accessKey: string;
    /** local D1 directory of the inviteUrl server */
    invitePersist: string;
    /** local D1 directory of the baseUrl server, for tests that inspect rows (wrangler d1 execute --local) */
    persist: string;
    /** everything the baseUrl Worker printed (stdout and stderr), appended as it runs */
    baseLog: string;
    /** the fake outside APIs (see fakeServices); GET /__calls lists what the Workers called */
    fakeCfUrl: string;
    /** #568: the baseUrl server's World ID relying party (fake verify at fakeCf /worldid): its app and rp ids, and the signing key (to check it never reaches a browser) */
    worldIdApp: string;
    worldIdRp: string;
    worldIdKey: string;
    /** SIGNUP=sso, SSO_REQUIRED=1, SCIM on — against the fake identity provider (fakeIdp) */
    ssoUrl: string;
    /** SIGNUP=sso with SSO_TRUST_EMAIL=1 (a provider that never says email_verified, audit T-22) */
    ssoTrustUrl: string;
    ssoPersist: string;
    scimToken: string;
    /** SIGNUP=open, aliases relayed through Email Sending (RELAY_API_BASE = fakeCf /relay) */
    relayUrl: string;
    relayPersist: string;
    /** SIGNUP=open with EMAIL_VERIFY=1 and Turnstile (siteverify = fakeCf /turnstile; "good" passes); the onion relay key is onionKey too */
    gateUrl: string;
    gatePersist: string;
    /** SIGNUP=open with REQUIRE_SECOND_FACTOR=hardware (ASVS V6.3.3, test/require-second.test.ts) */
    mfaUrl: string;
    /**
     * ADMIN_TWO_PERSON=1 (#1639, test/two-person.test.ts), SIGNUP=open (CLOUD=1 when the hosted edition is here).
     * ADMIN_TOKENS (accounts + pro): "alice" = twoTokens[0], "bob" = twoTokens[1], "test-smoke" = twoTokens[2]; "desk" (support) = twoTokens[3]
     */
    twoUrl: string;
    twoPersist: string;
    twoTokens: string[];
    serverDir: string;
    wrangler: string;
  }
}

interface Server {
  child?: ChildProcess;
  persist: string;
}

const servers: Server[] = [];

function stopAll() {
  // not `taskkill /T`: it can take the user's terminal with it (see procs.mjs)
  killTrees(servers.flatMap((s) => (s.child ? [s.child] : [])));
  servers.forEach(cleanUp);
}

function cleanUp(s: Server) {
  s.child = undefined;
  // On Windows workerd still holds the SQLite files for a moment after it is ended: retry, or
  // every run leaves a ~14 MB local D1 behind in the temp folder.
  const again = { maxRetries: 10, retryDelay: 300 };
  try {
    rmSync(s.persist, { recursive: true, force: true, ...again });
  } catch {}
  try {
    rmSync(`${s.persist}.log`, { force: true, ...again });
  } catch {}
}

/** A local D1 with all migrations applied, made on first use and copied by each server. */
let migrated: Server | undefined;
function migratedD1(): string {
  if (!migrated) {
    migrated = { persist: mkdtempSync(join(tmpdir(), "cap-test-")) };
    servers.push(migrated);
    execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "-c", testConfig, "--local", "--persist-to", migrated.persist], {
      cwd: serverDir,
      env,
      stdio: "pipe",
      // wrangler prints the whole migration table again after each one: 71 migrations passed the 1 MB default (#3369)
      maxBuffer: 64 * 1024 * 1024,
    });
  }
  return migrated.persist;
}

/** Fresh local D1 (all migrations) + `wrangler dev` with the given vars. Resolves to the base URL. */
async function start(port: number, vars: Record<string, string>): Promise<{ url: string; persist: string; logFile: string }> {
  const s: Server = { persist: mkdtempSync(join(tmpdir(), "cap-test-")) };
  servers.push(s);
  // Every server starts from the same freshly migrated D1: migrate once, copy for the rest.
  // (One `migrations apply` takes about a minute on a busy machine; seven of them in a row were
  // most of the run, and blocked the event loop while the first servers' deadlines ran out.)
  cpSync(migratedD1(), s.persist, { recursive: true });
  const varArgs = Object.entries(vars).flatMap(([k, v]) => ["--var", `${k}:${v}`]);
  const child = spawn(
    process.execPath,
    [wrangler, "dev", "-c", testConfig, "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", s.persist,
      // its own inspector port: several servers start at once, and picking a free one each raced (Address already in use)
      "--inspector-port", String(port + 1000),
      ...varArgs, "--test-scheduled", "--show-interactive-dev-session=false"],
    { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
  );
  s.child = child;
  let log = "";
  const logFile = `${s.persist}.log`;
  const onData = (d: Buffer) => {
    log += d;
    appendFileSync(logFile, d);
  };
  child.stdout!.on("data", onData);
  child.stderr!.on("data", onData);

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 240_000; // seven workerd start at once; slow when the machine is busy
  for (;;) {
    try {
      const r = await fetch(`${baseUrl}/api/health`);
      if (r.ok) return { url: baseUrl, persist: s.persist, logFile };
    } catch {}
    if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:
${log}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

/**
 * Fake outside APIs on one port: Turnstile (/turnstile), the support notice (/notify),
 * Email Sending (/relay) and the identity provider (/idp). GET /__calls lists what the
 * Workers called. `extra` answers anything else first (test/cloud adds its own fakes).
 */
export type FakeHandler = (method: string, path: string, body: any, raw: string, auth: string, res: import("node:http").ServerResponse, calls: Call[]) => boolean;
export interface Call {
  method: string;
  path: string;
  body: unknown;
}

/** #1671: two versions of the upstream passkey site list (fakeServices /passkeys/all.json). */
const PASSKEY_LISTS: Record<string, unknown> = {
  "1": {
    "example-shop.com": { passwordless: "allowed", documentation: "https://example-shop.com/help/passkeys" },
    "accounts.example-games.jp": { mfa: "allowed" },
    "wishlist.example": { contact: { twitter: "x" } },
  },
  "2": {
    "example-shop.com": { passwordless: "allowed", documentation: "https://example-shop.com/help/passkeys" },
    "accounts.example-games.jp": { mfa: "allowed" },
    "new.example.org": { passwordless: "allowed", mfa: "allowed" },
  },
};

function fakeServices(port: number, extra?: FakeHandler): Promise<{ url: string; close: () => void }> {
  const calls: Call[] = [];
  let passkeyVersion = "1";
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => (raw += d));
    req.on("end", () => {
      const path = req.url ?? "";
      if (path.startsWith("/idp/")) return fakeIdp(`http://127.0.0.1:${port}`, req.method ?? "", path, raw, req.headers.authorization ?? "", res);
      let body: any = null;
      try {
        body = raw ? JSON.parse(raw) : null;
      } catch {
        // a form body (the Google token request): handlers read `raw`
      }
      res.setHeader("content-type", "application/json");
      if (path === "/__calls") return res.end(JSON.stringify(calls));
      if (path === "/turnstile/siteverify") {
        calls.push({ method: req.method ?? "", path, body });
        const good = body?.secret === "ts-secret" && body?.response === "good";
        return res.end(JSON.stringify({ success: good, "error-codes": good ? [] : ["invalid-input-response"] }));
      }
      if (path === "/notify") {
        calls.push({ method: req.method ?? "", path, body: { ...body, key: req.headers["x-api-key"] ?? null } });
        return res.end("{}");
      }
      if (path === "/access/certs") return res.end(JSON.stringify({ keys: [accessJwk] }));
      // #1671: the passkey site list; POST /passkeys/version switches what it serves, "down" answers 503
      if (path === "/passkeys/version") {
        passkeyVersion = String(body?.v ?? "1");
        return res.end("{}");
      }
      if (path === "/passkeys/all.json") {
        calls.push({ method: req.method ?? "", path, body: null });
        if (passkeyVersion === "down") {
          res.statusCode = 503;
          return res.end("{}");
        }
        return res.end(JSON.stringify(PASSKEY_LISTS[passkeyVersion] ?? {}));
      }
      // #568: the World ID verify API. Answers success for the result as sent (each response's own nullifier);
      // a test puts what it wants changed in the result's "fake" field (the server forwards the result unchanged).
      if (path.startsWith("/worldid/api/v4/verify/")) {
        calls.push({ method: req.method ?? "", path, body });
        const responses: any[] = Array.isArray(body?.responses) ? body.responses : [];
        const answer = {
          success: true, environment: body?.environment, action: body?.action, nullifier: responses[0]?.nullifier,
          results: responses.map((x) => ({ identifier: x.identifier, success: true, nullifier: x.nullifier })),
          ...(body?.fake ?? {}),
        };
        res.statusCode = answer.success ? 200 : 400;
        return res.end(JSON.stringify(answer));
      }
      if (path.startsWith("/relay/")) {
        calls.push({ method: req.method ?? "", path, body });
        // an address starting "bounce-" is refused, like a destination Email Sending will not take
        res.statusCode = String(body?.to ?? "").startsWith("bounce-") ? 500 : 200;
        return res.end("{}");
      }
      if (extra?.(req.method ?? "", path, body, raw, req.headers.authorization ?? "", res, calls)) return;
      calls.push({ method: req.method ?? "", path, body });
      res.statusCode = 404;
      res.end(JSON.stringify({ success: false, errors: [{ code: 7003, message: "not found" }] }));
    });
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${port}`, close: () => server.close() })));
}

/**
 * A fake OpenID Connect provider at /idp for src/sso.ts. The test follows /api/sso/start to
 * /idp/authorize and adds test_email=<email> (and optionally test_verified=false,
 * test_aud=<other client>, test_nonce=<wrong>, test_deny=1, test_kid=<unknown>); the
 * provider then redirects back with a code. /idp/token checks the client secret and PKCE
 * and signs an RS256 id_token.
 */
const idpKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const idpJwk = { ...idpKey.publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" };
const accessKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const accessJwk = { ...accessKey.publicKey.export({ format: "jwk" }), kid: "a1", alg: "RS256", use: "sig" };
const idpCodes = new Map<string, Record<string, string>>();
const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
function signJwt(header: object, claims: object) {
  const data = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  return `${data}.${b64u(createSign("RSA-SHA256").update(data).sign(idpKey.privateKey))}`;
}
function fakeIdp(base: string, method: string, path: string, raw: string, auth: string, res: import("node:http").ServerResponse) {
  const iss = `${base}/idp`;
  const send = (status: number, v: unknown) => {
    res.statusCode = status;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(v));
  };
  const u = new URL(path, base);
  if (u.pathname === "/idp/.well-known/openid-configuration") {
    return send(200, { issuer: iss, authorization_endpoint: `${iss}/authorize`, token_endpoint: `${iss}/token`, jwks_uri: `${iss}/jwks` });
  }
  if (u.pathname === "/idp/jwks") return send(200, { keys: [idpJwk] });
  if (u.pathname === "/idp/authorize") {
    const q = Object.fromEntries(u.searchParams);
    const back = new URL(q.redirect_uri!);
    back.searchParams.set("state", q.state ?? "");
    if (q.test_deny) back.searchParams.set("error", "access_denied");
    else {
      const code = randomBytes(16).toString("hex");
      idpCodes.set(code, q);
      back.searchParams.set("code", code);
    }
    res.statusCode = 302;
    res.setHeader("location", back.toString());
    return res.end();
  }
  if (u.pathname === "/idp/token" && method === "POST") {
    if (auth !== "Basic " + Buffer.from("cap-test:idp-secret").toString("base64")) return send(401, { error: "invalid_client" });
    const f = Object.fromEntries(new URLSearchParams(raw));
    const q = idpCodes.get(f.code ?? "");
    idpCodes.delete(f.code ?? "");
    if (!q || f.grant_type !== "authorization_code" || f.redirect_uri !== q.redirect_uri) return send(400, { error: "invalid_grant" });
    if (b64u(createHash("sha256").update(f.code_verifier ?? "").digest()) !== q.code_challenge) return send(400, { error: "invalid_grant" });
    const now = Math.floor(Date.now() / 1000);
    const claims: Record<string, unknown> = {
      iss, sub: `u-${q.test_email}`, aud: q.test_aud ?? q.client_id, iat: now, exp: now + 300,
      nonce: q.test_nonce ?? q.nonce, email: q.test_email, email_verified: true,
    };
    // auth_time (#1474): now, or test_auth_age seconds ago, or left out with test_auth_age=none
    if (q.test_auth_age !== "none") claims.auth_time = now - Number(q.test_auth_age ?? 0);
    // nbf (#1480): test_nbf seconds from now (a token not valid yet when far enough ahead)
    if (q.test_nbf) claims.nbf = now + Number(q.test_nbf);
    // test_verified: true | false | "true" | "false" (as strings in the token) | none (left out)
    if (q.test_verified) {
      const v = { true: true, false: false, '"true"': "true", '"false"': "false" }[q.test_verified as string];
      if (v === undefined) delete claims.email_verified;
      else claims.email_verified = v;
    }
    // test_no_email: the address only as preferred_username / upn (what Entra ID sends without the optional claim)
    if (q.test_no_email) {
      delete claims.email;
      claims.preferred_username = q.test_email;
      claims.upn = q.test_email;
    }
    return send(200, { token_type: "Bearer", access_token: "x", id_token: signJwt({ alg: "RS256", typ: "JWT", kid: q.test_kid ?? "k1" }, claims) });
  }
  return send(404, { error: "not_found" });
}

// The hosted edition's tests (test/cloud/) bring their own servers and fakes; the open edition has none.
const cloudDir = join(dirname(fileURLToPath(import.meta.url)), "cloud");
export type StartServer = (port: number, vars: Record<string, string>) => Promise<{ url: string; persist: string }>;
interface CloudTests {
  fakes: FakeHandler;
  servers(project: TestProject, start: StartServer, ports: number[], fakeUrl: string, need?: Set<string> | null): Promise<void>;
}

export default async function setup(project: TestProject) {
  // npx vitest typed on the laptop: one run takes about 6.5 GB there, so it goes through npm test (scripts/test.mjs)
  if (process.platform === "win32" && !process.env.CAP_TEST_HERE && existsSync(join(serverDir, "../../../_claude/pc-scripts/fleet/captest.py")))
    throw new Error("この PC では直接流さない（1 回で約 6.5GB 使う）。`npm test -w @cap/server -- <試験のファイル>` を使うと別の計算機で流れる");
  const release = await oneRunAtATime();
  const port = 18000 + Math.floor(Math.random() * 2000);
  const adminToken = randomBytes(32).toString("base64url");
  const intakeKey = randomBytes(32).toString("base64url");
  const scimToken = randomBytes(32).toString("base64url");
  const supportToken = randomBytes(32).toString("base64url");
  const expiredToken = randomBytes(32).toString("base64url");
  const sha = (t: string) => createHash("sha256").update(t).digest("hex");
  const adminTokens = JSON.stringify([
    { name: "helpdesk", scope: ["support"], hash: sha(supportToken), expires: "2099-01-01T00:00:00Z" },
    { name: "old-invites", scope: ["invites"], hash: sha(expiredToken), expires: Date.now() - 1000 },
  ]);
  const twoTokens = [0, 1, 2, 3].map(() => randomBytes(32).toString("base64url"));
  const twoAdminTokens = JSON.stringify(
    ["alice", "bob", "test-smoke", "desk"].map((name, i) => ({ name, scope: i === 3 ? ["support"] : ["accounts", "pro"], hash: sha(twoTokens[i]!), expires: "2099-01-01T00:00:00Z" })),
  );
  const accessAud = randomBytes(16).toString("hex");
  const onionKey = randomBytes(32).toString("base64url");
  const worldIdKey = randomBytes(32).toString("hex");
  const onionOrigin = `http://${"a".repeat(50)}234567.onion`;
  const cloud: CloudTests | null = existsSync(join(cloudDir, "servers.ts")) ? await import(pathToFileURL(join(cloudDir, "servers.ts")).href) : null;
  const fakeCf = await fakeServices(port + 3, cloud?.fakes);
  // #4693: only the servers this run's files read (null = all of them)
  const need = await wantedValues(project);
  const started: string[] = [];
  const up = (name: string, reads: string[], p: number, vars: Record<string, string>) => {
    if (need && !reads.some((k) => need.has(k))) return Promise.resolve(null);
    started.push(name);
    return start(p, vars);
  };
  try {
    const [open, invite, sso, relay, gate, ssoTrust, access, mfa, two] = await Promise.all([
      // the vars the tests rely on are given here, not read from wrangler.jsonc (the open export blanks them)
      up("open", ["baseUrl", "persist", "baseLog"], port, { PEPPER: randomBytes(32).toString("hex"), SIGNUP: "open", ALIAS_DOMAIN: "alias.example.com",
        PUBLIC_ORIGIN: "https://vault.example.test", SECURITY_CONTACT: "mailto:security@example.test",
        ONION_ORIGIN: onionOrigin, ONION_RELAY_KEY: onionKey,
        WORLDID_APP_ID: "app_test_cap0001", WORLDID_RP_ID: "rp_0123456789abcdef", WORLDID_SIGNING_KEY: worldIdKey, WORLDID_VERIFY_BASE: `${fakeCf.url}/worldid` }),
      // the audit log is chained here (AUDIT_KEY) and kept 396 days, addresses 90 (test/auditchain.test.ts)
      up("invite", ["inviteUrl", "invitePersist"], port + 1, { PEPPER: randomBytes(32).toString("hex"), SIGNUP: "invite", ADMIN_TOKEN: adminToken, ADMIN_TOKENS: adminTokens, SUPPORT_NOTIFY_URL: `${fakeCf.url}/notify`, SUPPORT_NOTIFY_KEY: "notify-key", SUPPORT_INTAKE_KEY: intakeKey,
        AUDIT_KEY: randomBytes(32).toString("hex"), AUDIT_RETENTION_DAYS: "396", AUDIT_IP_DAYS: "90" }),
      up("sso", ["ssoUrl", "ssoPersist"], port + 5, {
        PEPPER: randomBytes(32).toString("hex"),
        SIGNUP: "sso",
        PUBLIC_ORIGIN: `http://127.0.0.1:${port + 5}`,
        SSO_REQUIRED: "1",
        SSO_ISSUER: `${fakeCf.url}/idp`,
        SSO_CLIENT_ID: "cap-test",
        SSO_CLIENT_SECRET: "idp-secret",
        SCIM_TOKEN: scimToken,
      }),
      up("relay", ["relayUrl", "relayPersist"], port + 6, {
        PEPPER: randomBytes(32).toString("hex"),
        SIGNUP: "open",
        ALIAS_DOMAIN: "relay.example.com",
        ALIAS_SENDER: "relay@mail.example.test",
        RELAY_API_BASE: `${fakeCf.url}/relay`,
        PUBLIC_ORIGIN: `http://127.0.0.1:${port + 6}`,
      }),
      up("gate", ["gateUrl", "gatePersist"], port + 7, {
        PEPPER: randomBytes(32).toString("hex"),
        SIGNUP: "open",
        EMAIL_VERIFY: "1",
        ALIAS_DOMAIN: "gate.example.com",
        ALIAS_SENDER: "relay@mail.example.test",
        RELAY_API_BASE: `${fakeCf.url}/relay`,
        PUBLIC_ORIGIN: `http://127.0.0.1:${port + 7}`,
        TURNSTILE_SITE_KEY: "1x00000000000000000000AA",
        TURNSTILE_SECRET: "ts-secret",
        TURNSTILE_VERIFY_URL: `${fakeCf.url}/turnstile/siteverify`,
        ONION_RELAY_KEY: onionKey,
        ADMIN_TOKEN: adminToken,
        PASSKEY_SITES_URL: `${fakeCf.url}/passkeys/all.json`,
      }),
      up("ssoTrust", ["ssoTrustUrl"], port + 8, {
        PEPPER: randomBytes(32).toString("hex"),
        SIGNUP: "sso",
        PUBLIC_ORIGIN: `http://127.0.0.1:${port + 8}`,
        SSO_ISSUER: `${fakeCf.url}/idp`,
        SSO_CLIENT_ID: "cap-test",
        SSO_CLIENT_SECRET: "idp-secret",
        SSO_TRUST_EMAIL: "1",
      }),
      up("access", ["accessUrl"], port + 9, {
        PEPPER: randomBytes(32).toString("hex"),
        SIGNUP: "invite",
        ADMIN_TOKEN: adminToken,
        ADMIN_ACCESS_AUD: accessAud,
        ADMIN_ACCESS_TEAM: "capteam",
        ADMIN_ACCESS_CERTS_URL: `${fakeCf.url}/access/certs`,
      }),
      up("mfa", ["mfaUrl"], port + 10, { PEPPER: randomBytes(32).toString("hex"), SIGNUP: "open", PUBLIC_ORIGIN: "https://mfa.example.test", REQUIRE_SECOND_FACTOR: "hardware" }),
      up("two", ["twoUrl", "twoPersist"], port + 11, { PEPPER: randomBytes(32).toString("hex"), SIGNUP: "open", ADMIN_TWO_PERSON: "1", ADMIN_TOKENS: twoAdminTokens, ...(cloud ? { CLOUD: "1" } : {}) }),
      cloud?.servers(project, (p, vars) => {
        started.push(p === port + 2 ? "cloud" : "sale");
        return start(p, { PEPPER: randomBytes(32).toString("hex"), ...vars });
      }, [port + 2, port + 4], fakeCf.url, need),
    ]);
    if (need) console.log(`test servers: ${started.length ? started.join(", ") : "none"} (only what the files of this run read; CAP_TEST_ALL_SERVERS=1 starts all)`);
    // a server that was not started provides nothing: inject() of its values is undefined in a file that was not searched
    if (gate) {
      project.provide("gateUrl", gate.url);
      project.provide("gatePersist", gate.persist);
    }
    if (mfa) project.provide("mfaUrl", mfa.url);
    if (two) {
      project.provide("twoUrl", two.url);
      project.provide("twoPersist", two.persist);
    }
    project.provide("twoTokens", twoTokens);
    if (relay) {
      project.provide("relayUrl", relay.url);
      project.provide("relayPersist", relay.persist);
    }
    if (sso) {
      project.provide("ssoUrl", sso.url);
      project.provide("ssoPersist", sso.persist);
    }
    if (ssoTrust) project.provide("ssoTrustUrl", ssoTrust.url);
    project.provide("scimToken", scimToken);
    project.provide("fakeCfUrl", fakeCf.url);
    project.provide("worldIdApp", "app_test_cap0001");
    project.provide("worldIdRp", "rp_0123456789abcdef");
    project.provide("worldIdKey", worldIdKey);
    if (open) {
      project.provide("baseUrl", open.url);
      project.provide("persist", open.persist);
      project.provide("baseLog", open.logFile);
    }
    project.provide("onionKey", onionKey);
    project.provide("onionOrigin", onionOrigin);
    project.provide("serverDir", serverDir);
    project.provide("wrangler", wrangler);
    if (invite) {
      project.provide("inviteUrl", invite.url);
      project.provide("invitePersist", invite.persist);
    }
    project.provide("adminToken", adminToken);
    project.provide("intakeKey", intakeKey);
    project.provide("supportToken", supportToken);
    project.provide("expiredToken", expiredToken);
    if (access) project.provide("accessUrl", access.url);
    project.provide("accessAud", accessAud);
    project.provide("accessKey", accessKey.privateKey.export({ format: "pem", type: "pkcs8" }) as string);
  } catch (e) {
    stopAll();
    fakeCf.close();
    release();
    throw e;
  }
  return () => {
    stopAll();
    fakeCf.close();
    release();
  };
}
