// 監査 T-13: the desktop app checks the Sigstore signature of its build.json and
// does not start when it does not verify. A stand-in for Sigstore (a certificate
// authority made with openssl, a transparency-log key) signs like cosign does.
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { verifyBuildSignature } from "../src/sigstore.mjs";
import { loadBundle } from "../src/serve.mjs";

const REPO = "caplogue/cap-security";
const ID = `https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`;
const GH = "https://token.actions.githubusercontent.com";
const work = mkdtempSync(join(tmpdir(), "cap-sigstore-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

const ossl = (...a) => execFileSync("openssl", a, { cwd: work, stdio: ["ignore", "pipe", "pipe"] });
const canonical = (v) =>
  Array.isArray(v) ? `[${v.map(canonical).join(",")}]` : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}` : JSON.stringify(v);

/** A certificate authority, and a leaf certificate for `san` / `issuer` signed by it. */
function ca(tag) {
  ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", `${tag}-ca.key`);
  ossl("req", "-x509", "-new", "-key", `${tag}-ca.key`, "-subj", `/O=sigstore.dev/CN=${tag}`, "-days", "2", "-out", `${tag}-ca.pem`,
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign");
  return { pem: readFileSync(join(work, `${tag}-ca.pem`)), tag };
}
function leaf(authority, san, issuer, name) {
  ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", `${name}.key`);
  ossl("req", "-new", "-key", `${name}.key`, "-subj", "/", "-out", `${name}.csr`);
  writeFileSync(join(work, `${name}.ext`), `subjectAltName=critical,URI:${san}\nkeyUsage=critical,digitalSignature\n1.3.6.1.4.1.57264.1.8=ASN1:UTF8String:${issuer}\n`);
  ossl("x509", "-req", "-in", `${name}.csr`, "-CA", `${authority.tag}-ca.pem`, "-CAkey", `${authority.tag}-ca.key`, "-CAcreateserial", "-days", "1", "-extfile", `${name}.ext`, "-out", `${name}.pem`);
  return { pem: readFileSync(join(work, `${name}.pem`)), key: readFileSync(join(work, `${name}.key`)) };
}

const rekor = generateKeyPairSync("ec", { namedCurve: "P-256" });
const rekorSpki = rekor.publicKey.export({ format: "der", type: "spki" });
const logId = createHash("sha256").update(rekorSpki).digest();

/** What cosign sign-blob --bundle writes, for `data` signed with `cert`. */
function bundleFor(data, cert, { logKey = rekor.privateKey, time = Math.floor(Date.now() / 1000) } = {}) {
  const signature = sign("sha256", data, cert.key);
  const digest = createHash("sha256").update(data).digest();
  const body = { apiVersion: "0.0.1", kind: "hashedrekord", spec: { data: { hash: { algorithm: "sha256", value: digest.toString("hex") } }, signature: { content: signature.toString("base64"), publicKey: { content: Buffer.from(cert.pem).toString("base64") } } } };
  const canonicalizedBody = Buffer.from(canonical(body)).toString("base64");
  const set = sign("sha256", Buffer.from(canonical({ body: canonicalizedBody, integratedTime: time, logID: logId.toString("hex"), logIndex: 7 })), logKey);
  return {
    mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: {
      certificate: { rawBytes: new X509Certificate(cert.pem).raw.toString("base64") },
      tlogEntries: [{ logIndex: "7", logId: { keyId: logId.toString("base64") }, kindVersion: { kind: "hashedrekord", version: "0.0.1" }, integratedTime: String(time), inclusionPromise: { signedEntryTimestamp: set.toString("base64") }, canonicalizedBody }],
    },
    messageSignature: { messageDigest: { algorithm: "SHA2_256", digest: digest.toString("base64") }, signature: signature.toString("base64") },
  };
}

let fulcio, root, good;
beforeAll(() => {
  fulcio = ca("fulcio");
  root = {
    certificateAuthorities: [{ certChain: { certificates: [{ rawBytes: new X509Certificate(fulcio.pem).raw.toString("base64") }] } }],
    tlogs: [{ logId: { keyId: logId.toString("base64") }, publicKey: { rawBytes: rekorSpki.toString("base64") } }],
  };
  good = leaf(fulcio, ID, GH, "good");
});

const data = Buffer.from(JSON.stringify({ "index.html": "a".repeat(64), "app.js": "b".repeat(64) }, null, 2) + "\n");

describe("verifyBuildSignature", () => {
  it("accepts a build.json signed by the release workflow of the repository", () => {
    const r = verifyBuildSignature(data, bundleFor(data, good), root, REPO);
    expect(r.identity).toBe(ID);
  });

  it("refuses a build.json changed by one byte", () => {
    const b = bundleFor(data, good);
    const changed = Buffer.from(data);
    changed[5] ^= 1;
    expect(() => verifyBuildSignature(changed, b, root, REPO)).toThrow(/another build.json|does not verify/);
  });

  it("refuses another repository, another workflow, another issuer", () => {
    expect(() => verifyBuildSignature(data, bundleFor(data, good), root, "someone/else")).toThrow(/signed by/);
    const other = leaf(fulcio, `https://github.com/${REPO}/.github/workflows/ci.yml@refs/heads/main`, GH, "otherwf");
    expect(() => verifyBuildSignature(data, bundleFor(data, other), root, REPO)).toThrow(/signed by/);
    const gitlab = leaf(fulcio, ID, "https://gitlab.com", "gitlab");
    expect(() => verifyBuildSignature(data, bundleFor(data, gitlab), root, REPO)).toThrow(/not GitHub Actions/);
  });

  it("refuses a certificate from another authority, and a log entry not signed by the log", () => {
    const rogue = leaf(ca("rogue"), ID, GH, "rogueleaf");
    expect(() => verifyBuildSignature(data, bundleFor(data, rogue), root, REPO)).toThrow(/certificate authority/);
    const fakeLog = generateKeyPairSync("ec", { namedCurve: "P-256" });
    expect(() => verifyBuildSignature(data, bundleFor(data, good, { logKey: fakeLog.privateKey }), root, REPO)).toThrow(/signed entry timestamp/);
    // logged when the short-lived certificate was not valid
    expect(() => verifyBuildSignature(data, bundleFor(data, good, { time: Math.floor(Date.now() / 1000) - 5 * 86400 }), root, REPO)).toThrow(/not valid when/);
    const noLog = bundleFor(data, good);
    noLog.verificationMaterial.tlogEntries = [];
    expect(() => verifyBuildSignature(data, noLog, root, REPO)).toThrow(/no transparency log entry/);
  });
});

describe("the desktop app does not start with a build.json whose signature does not verify", () => {
  function signedDir() {
    const d = mkdtempSync(join(work, "app-"));
    const files = { "index.html": "<!doctype html>", "app.js": "x" };
    const m = {};
    for (const [n, b] of Object.entries(files)) {
      writeFileSync(join(d, n), b);
      m[n] = createHash("sha256").update(b).digest("hex");
    }
    const raw = Buffer.from(JSON.stringify(m, null, 2) + "\n");
    writeFileSync(join(d, "build.json"), raw);
    writeFileSync(join(d, "build.json.sigstore.json"), JSON.stringify(bundleFor(raw, good)));
    writeFileSync(join(d, "trusted_root.json"), JSON.stringify(root));
    writeFileSync(join(d, "release.json"), JSON.stringify({ repository: REPO }));
    return d;
  }

  it("starts when the signature verifies", () => {
    const b = loadBundle(signedDir());
    expect(b.signed?.identity).toBe(ID);
    expect(b.files.has("build.json.sigstore.json")).toBe(false);
  });

  it("stops when build.json was changed (files changed to match it)", () => {
    const d = signedDir();
    writeFileSync(join(d, "app.js"), "evil");
    const m = JSON.parse(readFileSync(join(d, "build.json"), "utf8"));
    m["app.js"] = createHash("sha256").update("evil").digest("hex");
    writeFileSync(join(d, "build.json"), JSON.stringify(m, null, 2) + "\n");
    expect(() => loadBundle(d)).toThrow(/does not carry a valid release signature/);
  });

  it("stops when the signature or the trusted root is missing, or names another repository", () => {
    const a = signedDir();
    rmSync(join(a, "build.json.sigstore.json"));
    expect(() => loadBundle(a)).toThrow(/build.json.sigstore.json is missing/);
    const b = signedDir();
    rmSync(join(b, "trusted_root.json"));
    expect(() => loadBundle(b)).toThrow(/trusted_root.json is missing/);
    const c = signedDir();
    writeFileSync(join(c, "release.json"), JSON.stringify({ repository: "someone/else" }));
    expect(() => loadBundle(c)).toThrow(/valid release signature/);
  });

  it("a build of your own (no release.json) starts unsigned", () => {
    const d = signedDir();
    rmSync(join(d, "release.json"));
    expect(loadBundle(d).signed).toBeNull();
  });
});
