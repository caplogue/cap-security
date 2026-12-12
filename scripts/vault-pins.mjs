#!/usr/bin/env node
// Identity pinning for the vault server (OWASP MASVS-NETWORK-2). The Android and iOS apps accept the
// server's certificate only when its chain contains one of these public keys (SHA-256 of the
// SubjectPublicKeyInfo, base64), so a proxy with another CA installed on the phone cannot read
// or change the traffic.
//
// The pins are given at build time, next to CAP_VAULT_ORIGIN, as CAP_VAULT_PINS:
//   CAP_VAULT_PINS="<base64>,<base64>,..."      the hashes themselves (at least 2: one is the backup)
//   CAP_VAULT_PINS=@path/to/pins.txt            a file with one hash per line ("#" starts a comment)
//   CAP_VAULT_PINS=none                         no pinning (say so explicitly; the build prints a warning)
// Pin the CA keys your certificates come from (the roots of every CA your host may switch to), not
// the leaf: leaf keys change at every renewal. CAP_VAULT_PIN_EXPIRES (YYYY-MM-DD, default: one year
// after the build) is when Android stops enforcing the pins, so an old app cannot lock itself out.
//
// Helper: print the pin of CA certificates (PEM files, e.g. from /etc/ssl/certs):
//   node scripts/vault-pins.mjs /etc/ssl/certs/ISRG_Root_X1.pem /etc/ssl/certs/ISRG_Root_X2.pem
import { readFileSync } from "node:fs";
import { createHash, X509Certificate } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const B64_SHA256 = /^[A-Za-z0-9+/]{43}=$/;

/** The pin (base64 SHA-256 of the SubjectPublicKeyInfo) of a PEM certificate. */
export function pinOf(pem) {
  const spki = new X509Certificate(pem).publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spki).digest("base64");
}

/**
 * The pins for a build of the app for `origin`: { host, pins: [..], expires } or null (no pinning:
 * the test server on localhost, or CAP_VAULT_PINS=none). Stops the build when an https server has
 * no pins, or fewer than 2, or one that is not a SHA-256 in base64.
 */
export function vaultPins(origin, env = process.env, now = new Date()) {
  const url = new URL(origin);
  if (url.protocol !== "https:") return null;
  const raw = (env.CAP_VAULT_PINS || "").trim();
  if (!raw) {
    throw new Error(
      "set CAP_VAULT_PINS to the public keys of your server's CAs (MASVS-NETWORK-2), e.g. CAP_VAULT_PINS=@pins.txt, or CAP_VAULT_PINS=none to build without pinning",
    );
  }
  if (raw === "none") {
    console.warn(`warning: CAP_VAULT_PINS=none: the app does not pin ${url.host} (MASVS-NETWORK-2)`);
    return null;
  }
  const text = raw.startsWith("@") ? readFileSync(resolve(raw.slice(1)), "utf8") : raw.replace(/,/g, "\n");
  const pins = [
    ...new Set(
      text
        .split("\n")
        .map((l) => l.replace(/#.*/, "").trim())
        .filter(Boolean),
    ),
  ];
  for (const p of pins) if (!B64_SHA256.test(p)) throw new Error(`CAP_VAULT_PINS: not a base64 SHA-256: ${p}`);
  if (pins.length < 2) throw new Error("CAP_VAULT_PINS: give at least 2 pins (a backup, for when the CA changes)");
  let expires = (env.CAP_VAULT_PIN_EXPIRES || "").trim();
  if (!expires) {
    const d = new Date(now.getTime() + 365 * 86400000);
    expires = d.toISOString().slice(0, 10);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expires) || Number.isNaN(Date.parse(expires))) throw new Error(`CAP_VAULT_PIN_EXPIRES: not YYYY-MM-DD: ${expires}`);
  if (Date.parse(expires) <= now.getTime()) throw new Error(`CAP_VAULT_PIN_EXPIRES is in the past: ${expires}`);
  return { host: url.hostname, pins, expires };
}

const xml = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** Android: the release build's network security config (app/src/release/res/xml/network.xml). */
export function androidNetworkXml(p) {
  return `<?xml version="1.0" encoding="utf-8"?>
<!-- Written by scripts/copy-web.mjs (do not edit, not in git): the release build's config. https only,
     system CAs only, and the vault server pinned to the public keys of its CAs (MASVS-NETWORK-2). -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="false">${xml(p.host)}</domain>
        <pin-set expiration="${p.expires}">
${p.pins.map((h) => `            <pin digest="SHA-256">${h}</pin>`).join("\n")}
        </pin-set>
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </domain-config>
</network-security-config>
`;
}

/** iOS: the NSAppTransportSecurity entry (NSPinnedDomains) to add to an Info.plist, as plist XML. */
export function iosAtsPlist(p) {
  return `	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSPinnedDomains</key>
		<dict>
			<key>${xml(p.host)}</key>
			<dict>
				<key>NSIncludesSubdomains</key>
				<false/>
				<key>NSPinnedCAIdentities</key>
				<array>
${p.pins.map((h) => `					<dict>\n						<key>SPKI-SHA256-BASE64</key>\n						<string>${h}</string>\n					</dict>`).join("\n")}
				</array>
			</dict>
		</dict>
	</dict>
`;
}

/** An Info.plist (text) with the pins added; the file must not have its own NSAppTransportSecurity. */
export function iosInfoPlist(src, p) {
  if (!p) return src;
  if (src.includes("<key>NSAppTransportSecurity</key>")) throw new Error("Info.plist already has NSAppTransportSecurity");
  const end = src.lastIndexOf("</dict>\n</plist>");
  if (end < 0) throw new Error("Info.plist: no top-level </dict></plist>");
  return src.slice(0, end) + iosAtsPlist(p) + src.slice(end);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const files = process.argv.slice(2);
  if (!files.length) {
    console.error("usage: node scripts/vault-pins.mjs <ca.pem>...");
    process.exit(2);
  }
  for (const f of files) {
    const pem = readFileSync(f, "utf8");
    console.log(`${pinOf(pem)}  # ${new X509Certificate(pem).subject.replace(/\n/g, ", ")}`);
  }
}
