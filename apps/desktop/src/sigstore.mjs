// Checks a Sigstore bundle over the app's build.json (監査 T-13), with no network
// and no extra dependency (node:crypto only).
//
// The release workflow (.github/workflows/release.yml) signs build.json with
// cosign's keyless signing. What is checked here, against the trust material
// shipped inside the app (Sigstore's trusted_root.json, taken at build time):
//
//   1. the signing certificate chains to a Fulcio certificate authority of the trusted root
//   2. it was issued to the release workflow of the repository (SAN URI) by GitHub's
//      OIDC issuer (Fulcio extension 1.3.6.1.4.1.57264.1.8, or .1 on older certificates)
//   3. the signature over build.json verifies under the certificate's key
//   4. the transparency log (Rekor) promised to include it: the signed entry timestamp
//      verifies under a log key of the trusted root, the entry names the same digest,
//      signature and certificate, and the certificate was valid at that time
//
// What is not checked: the Merkle inclusion proof and the CT log SCT (the signed
// entry timestamp already binds the log). Any failure throws: the app does not start.
import { X509Certificate, createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

const OIDC_ISSUER = "https://token.actions.githubusercontent.com";

const b64 = (s) => Buffer.from(String(s ?? ""), "base64");

/** Canonical JSON (sorted keys, no spaces) as Rekor signs it. */
function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

/** The value of a certificate extension that Fulcio writes as a DER UTF8String (or raw, on old certificates). */
function extensionText(cert, oid) {
  // node does not expose arbitrary extensions: find the OID in the DER and read the value after it
  const der = cert.raw;
  const enc = oidBytes(oid);
  const at = der.indexOf(enc);
  if (at < 0) return null;
  let i = at + enc.length;
  if (der[i] === 0x01) i += 3; // critical BOOLEAN
  if (der[i] !== 0x04) return null; // OCTET STRING
  const [len, off] = derLen(der, i + 1);
  let val = der.subarray(off, off + len);
  if (val[0] === 0x0c) {
    const [l2, o2] = derLen(val, 1);
    val = val.subarray(o2, o2 + l2);
  }
  return val.toString("utf8");
}

function oidBytes(oid) {
  const parts = oid.split(".").map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const stack = [p & 0x7f];
    for (let n = p >> 7; n > 0; n >>= 7) stack.unshift((n & 0x7f) | 0x80);
    out.push(...stack);
  }
  return Buffer.from([0x06, out.length, ...out]);
}

function derLen(buf, i) {
  const first = buf[i];
  if (first < 0x80) return [first, i + 1];
  const n = first & 0x7f;
  let len = 0;
  for (let k = 0; k < n; k++) len = (len << 8) | buf[i + 1 + k];
  return [len, i + 1 + n];
}

/** SAN URI of a certificate ("URI:…" in subjectAltName). */
function sanUri(cert) {
  const m = /(?:^|, )URI:([^,]+)/.exec(cert.subjectAltName ?? "");
  return m ? m[1] : null;
}

/**
 * Throws unless `bundle` (a Sigstore bundle, parsed JSON) is a valid signature
 * over `data` (the build.json bytes) by the release workflow of `repository`
 * ("owner/name"), under `trustedRoot` (Sigstore's trusted_root.json, parsed).
 * Returns { identity, integratedTime } on success.
 */
export function verifyBuildSignature(data, bundle, trustedRoot, repository) {
  if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repository ?? "")) throw new Error("no repository to check the signature against");
  const vm = bundle?.verificationMaterial;
  const certB64 = vm?.certificate?.rawBytes ?? vm?.x509CertificateChain?.certificates?.[0]?.rawBytes;
  if (!certB64) throw new Error("the signature has no certificate");
  const leaf = new X509Certificate(b64(certB64));

  // 1. the chain up to a Fulcio authority of the trusted root
  const cas = (trustedRoot?.certificateAuthorities ?? []).map((ca) => (ca.certChain?.certificates ?? []).map((c) => new X509Certificate(b64(c.rawBytes))));
  if (!cas.length) throw new Error("the trusted root names no certificate authority");
  const chained = cas.some((chain) => {
    let cur = leaf;
    for (const ca of chain) {
      if (!cur.checkIssued(ca) || !cur.verify(ca.publicKey)) return false;
      cur = ca;
    }
    return cur.checkIssued(cur) || cur.verify(cur.publicKey);
  });
  if (!chained) throw new Error("the signing certificate was not issued by Sigstore's certificate authority");

  // 2. who it was issued to
  const identity = sanUri(leaf);
  const prefix = `https://github.com/${repository}/.github/workflows/release.yml@`;
  if (!identity || !identity.startsWith(prefix)) throw new Error(`the build was signed by ${identity ?? "an unknown identity"}, not by ${prefix}…`);
  const issuer = extensionText(leaf, "1.3.6.1.4.1.57264.1.8") ?? extensionText(leaf, "1.3.6.1.4.1.57264.1.1");
  if (issuer !== OIDC_ISSUER) throw new Error(`the certificate was issued for ${issuer ?? "an unknown issuer"}, not GitHub Actions`);

  // 3. the signature over build.json
  const ms = bundle.messageSignature;
  if (!ms?.signature) throw new Error("the bundle has no message signature");
  const digest = createHash("sha256").update(data).digest();
  if (ms.messageDigest?.digest && !b64(ms.messageDigest.digest).equals(digest)) throw new Error("the signature is over another build.json");
  if (!cryptoVerify("sha256", data, leaf.publicKey, b64(ms.signature))) throw new Error("the signature over build.json does not verify");

  // 4. the transparency log's promise
  const entry = vm.tlogEntries?.[0];
  const set = entry?.inclusionPromise?.signedEntryTimestamp;
  if (!entry || !set) throw new Error("the signature carries no transparency log entry");
  const logIdHex = b64(entry.logId?.keyId).toString("hex");
  const tlog = (trustedRoot.tlogs ?? []).find((t) => b64(t.logId?.keyId).toString("hex") === logIdHex);
  if (!tlog) throw new Error("the transparency log is not one of the trusted root");
  const logKey = createPublicKey({ key: b64(tlog.publicKey?.rawBytes), format: "der", type: "spki" });
  const payload = canonical({ body: entry.canonicalizedBody, integratedTime: Number(entry.integratedTime), logID: logIdHex, logIndex: Number(entry.logIndex) });
  if (!cryptoVerify("sha256", Buffer.from(payload), logKey, b64(set))) throw new Error("the transparency log's signed entry timestamp does not verify");
  // the entry is about this signature
  let body;
  try {
    body = JSON.parse(b64(entry.canonicalizedBody).toString("utf8"));
  } catch {
    throw new Error("the transparency log entry cannot be read");
  }
  const spec = body?.spec ?? {};
  if (spec.data?.hash?.value !== digest.toString("hex")) throw new Error("the transparency log entry is for another build.json");
  if (!b64(spec.signature?.content).equals(b64(ms.signature))) throw new Error("the transparency log entry is for another signature");
  let logged = null;
  try {
    logged = new X509Certificate(b64(spec.signature?.publicKey?.content));
  } catch {}
  if (!logged || !logged.raw.equals(leaf.raw)) throw new Error("the transparency log entry names another certificate");
  // the short-lived certificate was valid when the log recorded the signature
  const at = Number(entry.integratedTime) * 1000;
  if (!(at >= Date.parse(leaf.validFrom) && at <= Date.parse(leaf.validTo))) throw new Error("the certificate was not valid when the signature was logged");
  return { identity, integratedTime: Number(entry.integratedTime) };
}
