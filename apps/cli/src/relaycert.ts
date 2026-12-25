// cap relay --mode tls: the certificates of the relay's own, short-lived authority.
//
// The authority lives in this process only: its private key is made at start, never written to disk and
// gone when the command ends. Only its certificate (public) is written to a 0600 file so the program can
// trust it. Each leaf is for exactly one host of --allow. Used by apps/cli/src/relay.ts (tls mode) only.
import { type KeyObject, createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { isIP } from "node:net";

// ---- a small DER writer (only what an X.509 v3 certificate needs)
function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p: Buffer[]) => tlv(0x30, ...p);
const set = (...p: Buffer[]) => tlv(0x31, ...p);
const octets = (b: Buffer) => tlv(0x04, b);
const bits = (b: Buffer, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const bool = (v: boolean) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const oid = (hex: string) => tlv(0x06, Buffer.from(hex, "hex"));
/** a positive INTEGER from raw bytes */
function int(b: Buffer): Buffer {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  const v = b.subarray(i);
  return tlv(0x02, v[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v);
}
const utc = (d: Date) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z", "ascii"));

const OID = {
  ecdsaSha256: "2a8648ce3d040302",
  cn: "550403",
  basicConstraints: "551d13",
  keyUsage: "551d0f",
  san: "551d11",
  eku: "551d25",
  ski: "551d0e",
  aki: "551d23",
  serverAuth: "2b06010505070301",
};
const name = (cn: string) => seq(set(seq(oid(OID.cn), tlv(0x0c, Buffer.from(cn, "utf8")))));
const ext = (id: string, critical: boolean, value: Buffer) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
const keyId = (pub: KeyObject) => createHash("sha256").update(pub.export({ type: "spki", format: "der" })).digest().subarray(0, 20);
const pem = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/(.{64})/g, "$1\n").trimEnd()}\n-----END CERTIFICATE-----\n`;

function certificate(o: { subject: string; issuer: string; pub: KeyObject; signer: KeyObject; days: number; extensions: Buffer[] }): Buffer {
  const now = Date.now();
  const alg = seq(oid(OID.ecdsaSha256));
  const tbs = seq(
    tlv(0xa0, int(Buffer.from([2]))), // v3
    int(Buffer.concat([Buffer.from([1]), randomBytes(15)])),
    alg,
    name(o.issuer),
    seq(utc(new Date(now - 3600_000)), utc(new Date(now + o.days * 86400_000))),
    name(o.subject),
    o.pub.export({ type: "spki", format: "der" }),
    tlv(0xa3, seq(...o.extensions)),
  );
  return seq(tbs, alg, bits(sign("sha256", tbs, { key: o.signer, dsaEncoding: "der" })));
}

/** How long the relay's certificates are good for: the authority dies with the command anyway. */
export const RELAY_CERT_DAYS = 30;

export interface RelayAuthority {
  /** the authority's certificate (PEM): the only part that is written to disk */
  caPem: string;
  /** key and certificate for one host (made once per host) */
  leaf(host: string): { key: string; cert: string };
}

/** A new authority (P-256). The private keys stay in memory. */
export function newAuthority(label = "cap relay (this computer, this run only)"): RelayAuthority {
  const ca = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const caId = keyId(ca.publicKey);
  const caDer = certificate({
    subject: label,
    issuer: label,
    pub: ca.publicKey,
    signer: ca.privateKey,
    days: RELAY_CERT_DAYS,
    extensions: [
      ext(OID.basicConstraints, true, seq(bool(true), int(Buffer.from([0])))), // CA, no CA below it
      ext(OID.keyUsage, true, bits(Buffer.from([0x04]), 2)), // keyCertSign
      ext(OID.ski, false, octets(caId)),
    ],
  });
  // one key for every leaf of this run
  const leafKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const leafPem = leafKey.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  const made = new Map<string, string>();
  return {
    caPem: pem(caDer),
    leaf(host) {
      const h = host.toLowerCase();
      let cert = made.get(h);
      if (!cert) {
        const ip = isIP(h);
        const alt = ip === 4 ? tlv(0x87, Buffer.from(h.split(".").map(Number))) : tlv(0x82, Buffer.from(h, "ascii"));
        if (ip === 6) throw new Error("cap relay: an IPv6 address cannot be a host of --allow");
        cert = pem(
          certificate({
            subject: h.slice(0, 64),
            issuer: label,
            pub: leafKey.publicKey,
            signer: ca.privateKey,
            days: RELAY_CERT_DAYS,
            extensions: [
              ext(OID.basicConstraints, true, seq()),
              ext(OID.keyUsage, true, bits(Buffer.from([0x80]), 7)), // digitalSignature
              ext(OID.eku, false, seq(oid(OID.serverAuth))),
              ext(OID.san, false, seq(alt)),
              ext(OID.ski, false, octets(keyId(leafKey.publicKey))),
              ext(OID.aki, false, seq(tlv(0x80, caId))),
            ],
          }),
        );
        made.set(h, cert);
      }
      return { key: leafPem, cert };
    },
  };
}
