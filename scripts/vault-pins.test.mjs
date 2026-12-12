// node --test scripts/vault-pins.test.mjs — the build-time pins of the mobile apps (MASVS-NETWORK-2)
import { test } from "node:test";
import assert from "node:assert/strict";
import { androidNetworkXml, iosInfoPlist, vaultPins } from "./vault-pins.mjs";

const A = "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=";
const B = "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=";
const now = new Date("2026-12-11T00:00:00Z");

test("an https server without CAP_VAULT_PINS stops the build", () => {
  assert.throws(() => vaultPins("https://vault.example.com", {}, now), /CAP_VAULT_PINS/);
});

test("the test server on localhost and CAP_VAULT_PINS=none are not pinned", () => {
  assert.equal(vaultPins("http://localhost:8797", {}, now), null);
  assert.equal(vaultPins("https://vault.example.com", { CAP_VAULT_PINS: "none" }, now), null);
});

test("pins need a backup and must be base64 SHA-256", () => {
  assert.throws(() => vaultPins("https://v.example", { CAP_VAULT_PINS: A }, now), /at least 2/);
  assert.throws(() => vaultPins("https://v.example", { CAP_VAULT_PINS: `${A},abc` }, now), /not a base64/);
  assert.throws(() => vaultPins("https://v.example", { CAP_VAULT_PINS: `${A},${B}`, CAP_VAULT_PIN_EXPIRES: "2026-01-01" }, now), /past/);
});

test("pins, de-duplicated, expire a year after the build by default", () => {
  const p = vaultPins("https://Vault.Example.com:443/x", { CAP_VAULT_PINS: `${A}, ${B},${A}` }, now);
  assert.deepEqual(p, { host: "vault.example.com", pins: [A, B], expires: "2027-12-11" });
});

test("Android: a pin-set for the server's host only", () => {
  const x = androidNetworkXml({ host: "vault.example.com", pins: [A, B], expires: "2027-12-11" });
  assert.match(x, /<domain includeSubdomains="false">vault\.example\.com<\/domain>/);
  assert.match(x, /<pin-set expiration="2027-12-11">/);
  assert.equal((x.match(/<pin digest="SHA-256">/g) || []).length, 2);
  assert.match(x, /cleartextTrafficPermitted="false"/);
});

test("iOS: NSPinnedDomains added before the end of the top-level dict", () => {
  const src = '<?xml version="1.0"?>\n<plist version="1.0">\n<dict>\n\t<key>A</key>\n\t<string>b</string>\n</dict>\n</plist>\n';
  const out = iosInfoPlist(src, { host: "vault.example.com", pins: [A, B], expires: "2027-12-11" });
  assert.ok(out.startsWith(src.slice(0, src.indexOf("</dict>"))));
  assert.match(out, /<key>NSPinnedDomains<\/key>[\s\S]*<key>vault\.example\.com<\/key>[\s\S]*SPKI-SHA256-BASE64/);
  assert.ok(out.endsWith("</dict>\n</plist>\n"));
  assert.equal(iosInfoPlist(src, null), src);
  assert.throws(() => iosInfoPlist(out, { host: "x", pins: [A, B] }), /already has/);
});
