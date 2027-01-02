// #5728 (EU CRA Annex I (2)(c)): automatic updates of the downloaded desktop app (src/updater.mjs). Nothing here
// reaches the network: the update lists, the files and the Sigstore stand-in (as in sigstore.test.mjs) are made here.
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { channel, checkAuthenticode, checkOnce, compareVersions, LATER_MS, linuxManifestUrl, loadSettings, saveSettings } from "../src/updater.mjs";

// a publisher of the Windows installer made up for the tests (the real one is src/update-source.mjs)
const win = { latest: "https://updates.example/windows/latest.json", setup: "https://updates.example/windows/setup.exe", publisher: "EXAMPLE, INC.", page: "https://updates.example/" };
const [WIN_LATEST, WIN_SETUP] = [win.latest, win.setup];

const REPO = "caplogue/cap-security";
const ID = `https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`;
const GH = "https://token.actions.githubusercontent.com";
const work = mkdtempSync(join(tmpdir(), "cap-updater-"));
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

let fulcio, root, good, stranger;
beforeAll(() => {
  fulcio = ca("fulcio");
  root = {
    certificateAuthorities: [{ certChain: { certificates: [{ rawBytes: new X509Certificate(fulcio.pem).raw.toString("base64") }] } }],
    tlogs: [{ logId: { keyId: logId.toString("base64") }, publicKey: { rawBytes: rekorSpki.toString("base64") } }],
  };
  good = leaf(fulcio, ID, GH, "good");
  stranger = leaf(fulcio, "https://github.com/someone/else/.github/workflows/release.yml@refs/tags/v9", GH, "stranger");
});

const sha = (b) => createHash("sha256").update(b).digest("hex");
const exe = Buffer.from("MZ pretend installer of 0.43.0");
const appimage = Buffer.from("pretend AppImage 0.43.0");
const deb = Buffer.from("pretend deb 0.43.0");
const winList = (o = {}) => Buffer.from(JSON.stringify({ version: "0.43.0", publisher: win.publisher, at: "2027-01-01", setup: { key: "k", name: "cap-security-setup-0.43.0.exe", size: exe.length, sha256: sha(exe) }, ...o }));
const linuxList = (o = {}) =>
  Buffer.from(
    JSON.stringify({
      version: "0.43.0",
      appimage: { url: `https://github.com/${REPO}/releases/download/v0.43.0/cap-security-0.43.0-x86_64.AppImage`, name: "cap-security-0.43.0-x86_64.AppImage", sha256: sha(appimage) },
      deb: { url: `https://github.com/${REPO}/releases/download/v0.43.0/cap-security-0.43.0-amd64.deb`, name: "cap-security-0.43.0-amd64.deb", sha256: sha(deb) },
      ...o,
    }),
  );
/** a fake network: url -> bytes; every fetched url is kept */
const net = (map) => {
  const got = [];
  return { got, fetchBytes: async (url) => (got.push(url), map[url] ?? Promise.reject(new Error(`404 ${url}`))) };
};
const dir = () => mkdtempSync(join(tmpdir(), "cap-upd-"));

describe("updater: what is newer, and for which copy of the app", () => {
  it("compares versions", () => {
    expect(compareVersions("0.43.0", "0.42.1")).toBe(1);
    expect(compareVersions("0.42.1", "0.42.1")).toBe(0);
    expect(compareVersions("0.42.10", "0.42.9")).toBe(1);
    expect(compareVersions("1.0.0", "0.99.99")).toBe(1);
    expect(compareVersions("0.42.0", "0.42.1")).toBe(-1);
  });
  it("updates only the copies downloaded from the publisher's page or GitHub", () => {
    expect(channel({ platform: "win32", packaged: true, windowsStore: false, env: {}, win })).toBe("win");
    expect(channel({ platform: "win32", packaged: true, windowsStore: false, env: {}, win: { latest: "", setup: "", publisher: "", page: "" } })).toBe(null); // no update list named
    expect(channel({ platform: "win32", packaged: true, windowsStore: true, env: {} })).toBe(null); // the Store updates it
    expect(channel({ platform: "win32", packaged: true, windowsStore: false, env: { PORTABLE_EXECUTABLE_FILE: "x" } })).toBe(null);
    expect(channel({ platform: "linux", packaged: true, windowsStore: false, env: { APPIMAGE: "/a" } })).toBe("appimage");
    expect(channel({ platform: "linux", packaged: true, windowsStore: false, env: {} })).toBe("deb");
    expect(channel({ platform: "darwin", packaged: true, windowsStore: false, env: {} })).toBe(null);
    expect(channel({ platform: "win32", packaged: false, windowsStore: false, env: {} })).toBe(null);
  });
  it("is on by default; the choice and the 'later' time are kept", () => {
    const d = dir();
    expect(loadSettings(d)).toEqual({ auto: true, laterUntil: 0 });
    saveSettings(d, { auto: false, laterUntil: 5 });
    expect(loadSettings(d)).toEqual({ auto: false, laterUntil: 5 });
    rmSync(d, { recursive: true, force: true });
  });
});

describe("updater: Windows", () => {
  const base = (o) => ({ ch: "win", win, current: "0.42.1", settings: { auto: true, laterUntil: 0 }, now: 1000, saveSettings: () => {}, release: null, env: {}, openPath: () => {}, tell: () => {}, ...o });
  it("asks, and on 'now' runs the checked, signed installer silently", async () => {
    const d = dir();
    const n = net({ [WIN_LATEST]: winList(), [WIN_SETUP]: exe });
    const ran = [];
    const signed = [];
    const r = await checkOnce(base({ ...n, dir: d, ask: async () => "now", checkSignature: async (p) => signed.push(readFileSync(p).equals(exe)), spawn: (cmd, args) => (ran.push([cmd, args]), { unref() {} }) }));
    expect(r.done).toBe("quit");
    expect(signed).toEqual([true]);
    expect(ran).toEqual([[r.path, ["/S", "--updated", "--force-run"]]]);
    rmSync(d, { recursive: true, force: true });
  });
  it("runs nothing when the download is not the file the list names, or its signature is not ours", async () => {
    const d = dir();
    const ran = [];
    const spawn = (...a) => (ran.push(a), { unref() {} });
    await expect(checkOnce(base({ ...net({ [WIN_LATEST]: winList(), [WIN_SETUP]: Buffer.from("tampered") }), dir: d, ask: async () => "now", spawn }))).rejects.toThrow(/not the one/);
    const refuse = async () => {
      throw new Error("the installer is signed by EVIL, not EXAMPLE, INC.");
    };
    await expect(checkOnce(base({ ...net({ [WIN_LATEST]: winList(), [WIN_SETUP]: exe }), dir: d, ask: async () => "now", checkSignature: refuse, spawn }))).rejects.toThrow(/signed by EVIL/);
    expect(existsSync(join(d, "cap-security-setup-0.43.0.exe"))).toBe(false); // deleted
    await expect(checkOnce(base({ ...net({ [WIN_LATEST]: winList({ publisher: "Someone" }) }), dir: d, spawn }))).rejects.toThrow(/not one this app trusts/);
    expect(ran).toEqual([]);
    rmSync(d, { recursive: true, force: true });
  });
  it("'later' waits a day (no question meanwhile); a newer version is not there: nothing", async () => {
    const d = dir();
    let saved = null;
    const asked = [];
    const o = { ...net({ [WIN_LATEST]: winList(), [WIN_SETUP]: exe }), dir: d, checkSignature: async () => {}, spawn: () => ({ unref() {} }), saveSettings: (s) => (saved = s), ask: async (u) => (asked.push(u.version), "later") };
    expect((await checkOnce(base(o))).done).toBe("later");
    expect(saved.laterUntil).toBe(1000 + LATER_MS);
    expect((await checkOnce(base({ ...o, settings: saved, now: 2000 }))).done).toBe("waiting");
    expect(asked).toEqual(["0.43.0"]);
    expect((await checkOnce(base({ ...o, current: "0.43.0" }))).done).toBe("current");
    rmSync(d, { recursive: true, force: true });
  });
  it("off: only tells, downloads nothing", async () => {
    const n = net({ [WIN_LATEST]: winList(), [WIN_SETUP]: exe });
    const told = [];
    const r = await checkOnce(base({ ...n, settings: { auto: false, laterUntil: 0 }, tell: (u) => told.push(u.version), ask: async () => "now", spawn: () => ({ unref() {} }) }));
    expect(r.done).toBe("told");
    expect(told).toEqual(["0.43.0"]);
    expect(n.got).toEqual([WIN_LATEST]);
  });
  it("reads Windows' Authenticode answer: valid and the publisher only", async () => {
    await expect(checkAuthenticode("C:\\x.exe", async () => "Valid|EXAMPLE, INC.\r\n", win.publisher)).resolves.toBeUndefined();
    await expect(checkAuthenticode("C:\\x.exe", async () => "Valid|", "")).rejects.toThrow(/signed by someone unknown/); // no publisher named: nothing passes
    await expect(checkAuthenticode("C:\\x.exe", async () => "Valid|Someone Else", win.publisher)).rejects.toThrow(/signed by Someone Else/);
    await expect(checkAuthenticode("C:\\x.exe", async () => "NotSigned|", win.publisher)).rejects.toThrow(/not valid \(NotSigned\)/);
    await expect(checkAuthenticode("C:\\x.exe", async () => "HashMismatch|EXAMPLE, INC.", win.publisher)).rejects.toThrow(/not valid/);
  });
});

describe("updater: Linux (a Sigstore-signed list of the release)", () => {
  const url = linuxManifestUrl(REPO);
  const release = () => ({ repository: REPO, trustedRoot: root });
  const base = (o) => ({ current: "0.42.1", settings: { auto: true, laterUntil: 0 }, now: 1000, saveSettings: () => {}, release: release(), openPath: () => {}, tell: () => {}, spawn: () => ({ unref() {} }), checkSignature: null, ask: async () => "now", ...o });
  it("an AppImage replaces itself with the checked file", async () => {
    const d = dir();
    const target = join(d, "CAP SECURITY.AppImage");
    writeFileSync(target, "old");
    const list = linuxList();
    const n = net({ [url]: list, [`${url}.sigstore.json`]: Buffer.from(JSON.stringify(bundleFor(list, good))), [JSON.parse(list).appimage.url]: appimage });
    const r = await checkOnce(base({ ...n, ch: "appimage", dir: d, env: { APPIMAGE: target } }));
    expect(r.done).toBe("relaunch");
    expect(readFileSync(target).equals(appimage)).toBe(true);
    rmSync(d, { recursive: true, force: true });
  });
  it("a .deb is opened in the system's installer", async () => {
    const d = dir();
    const list = linuxList();
    const opened = [];
    const n = net({ [url]: list, [`${url}.sigstore.json`]: Buffer.from(JSON.stringify(bundleFor(list, good))), [JSON.parse(list).deb.url]: deb });
    const r = await checkOnce(base({ ...n, ch: "deb", dir: d, env: {}, openPath: (p) => opened.push(readFileSync(p).equals(deb)) }));
    expect(r.done).toBe("opened");
    expect(opened).toEqual([true]);
    rmSync(d, { recursive: true, force: true });
  });
  it("refuses a list signed by someone else, a changed list, and a build that is not from a signed release", async () => {
    const d = dir();
    const list = linuxList();
    const changed = linuxList({ version: "9.9.9" });
    const by = (b) => net({ [url]: list, [`${url}.sigstore.json`]: Buffer.from(JSON.stringify(b)) });
    await expect(checkOnce(base({ ...by(bundleFor(list, stranger)), ch: "appimage", dir: d, env: {} }))).rejects.toThrow(/signed by/);
    await expect(checkOnce(base({ ...net({ [url]: changed, [`${url}.sigstore.json`]: Buffer.from(JSON.stringify(bundleFor(list, good))) }), ch: "appimage", dir: d, env: {} }))).rejects.toThrow();
    await expect(checkOnce(base({ ...by(bundleFor(list, good)), ch: "appimage", dir: d, env: {}, release: null }))).rejects.toThrow(/signed release/);
    rmSync(d, { recursive: true, force: true });
  });
});
