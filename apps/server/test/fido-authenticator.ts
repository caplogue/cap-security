// A software authenticator for the FIDO2 conformance tests (#5715): it makes registration responses in every
// attestation format the server checks (none, packed self/full, fido-u2f, apple, android-key, android-safetynet,
// tpm) under a test CA, and the FIDO MDS BLOB (a JWT signed under a test MDS root) that lists the test models.
// Nothing here talks to the outside: the CA, the keys and the BLOB live only in the test process.
import { createHash, KeyObject, sign as nodeSign, webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import { AttributeTypeAndValue, AttributeValue, GeneralName, Name, RelativeDistinguishedName, SubjectAlternativeName } from "@peculiar/asn1-x509";
import { AuthorizationList, KeyDescription, SecurityLevel } from "@peculiar/asn1-android";
import { isoCBOR } from "@simplewebauthn/server/helpers";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const subtle = webcrypto.subtle;
const EC = { name: "ECDSA", namedCurve: "P-256" } as const;
const ES256 = { name: "ECDSA", hash: "SHA-256" } as const;

export const b64u = (b: Uint8Array | ArrayBuffer) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString("base64url");
const b64 = (b: Uint8Array | ArrayBuffer) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString("base64");
const sha256 = (...parts: Uint8Array[]) => new Uint8Array(createHash("sha256").update(Buffer.concat(parts)).digest());
const cat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));
const u16 = (n: number) => new Uint8Array([n >> 8, n & 255]);
const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const random = (n: number) => webcrypto.getRandomValues(new Uint8Array(n));
const derSign = (key: CryptoKey, data: Uint8Array) => new Uint8Array(nodeSign("sha256", data, { key: KeyObject.from(key), dsaEncoding: "der" }));

// ---------- certificates ----------

let serial = 1;
export type Ca = { cert: x509.X509Certificate; keys: CryptoKeyPair };
const year = 365 * 24 * 3600 * 1000;

export async function makeCa(name: string): Promise<Ca> {
  const keys = (await subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: (serial++).toString(16).padStart(2, "0"),
    name: `CN=${name}, O=CAP Test, C=JP`,
    notBefore: new Date(Date.now() - 3600_000),
    notAfter: new Date(Date.now() + year),
    signingAlgorithm: ES256,
    keys,
    extensions: [new x509.BasicConstraintsExtension(true, undefined, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true)],
  });
  return { cert, keys };
}

async function issue(ca: Ca, subject: string, publicKey: CryptoKey, extensions: x509.Extension[]) {
  return x509.X509CertificateGenerator.create({
    serialNumber: (serial++).toString(16).padStart(2, "0"),
    subject,
    issuer: ca.cert.subject,
    notBefore: new Date(Date.now() - 3600_000),
    notAfter: new Date(Date.now() + year),
    signingAlgorithm: ES256,
    publicKey,
    signingKey: ca.keys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true), ...extensions],
  });
}

/** id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4): OCTET STRING of the 16 AAGUID bytes */
const aaguidExt = (aaguid: Uint8Array) => new x509.Extension("1.3.6.1.4.1.45724.1.1.4", false, AsnConvert.serialize(new OctetString(aaguid)));

// ---------- the authenticator ----------

export type Format = "none" | "packed-self" | "packed" | "fido-u2f" | "apple" | "android-key" | "android-safetynet" | "tpm";
export const FORMATS: Format[] = ["none", "packed-self", "packed", "fido-u2f", "apple", "android-key", "android-safetynet", "tpm"];
/** each attested model's AAGUID (fido-u2f has none, by the format) */
export const AAGUIDS: Record<Format, string> = {
  none: "00000000-0000-0000-0000-000000000000",
  "packed-self": "5d1c3c41-0000-4c1e-9a00-000000000001",
  packed: "5d1c3c41-0000-4c1e-9a00-000000000002",
  "fido-u2f": "00000000-0000-0000-0000-000000000000",
  apple: "5d1c3c41-0000-4c1e-9a00-000000000003",
  "android-key": "5d1c3c41-0000-4c1e-9a00-000000000004",
  "android-safetynet": "5d1c3c41-0000-4c1e-9a00-000000000005",
  tpm: "5d1c3c41-0000-4c1e-9a00-000000000006",
};
const aaguidBytes = (s: string) => new Uint8Array(Buffer.from(s.replace(/-/g, ""), "hex"));

export type Credential = { id: Uint8Array; keys: CryptoKeyPair; cose: Uint8Array; x: Uint8Array; y: Uint8Array; counter: number; userHandle: string | null };

async function newCredential(): Promise<Credential> {
  const keys = (await subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array(await subtle.exportKey("raw", keys.publicKey));
  const x = raw.slice(1, 33);
  const y = raw.slice(33, 65);
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]));
  return { id: random(32), keys, cose, x, y, counter: 0, userHandle: null };
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

function authData(rpId: string, flags: number, counter: number, attested?: { aaguid: Uint8Array; cred: Credential }) {
  const head = cat(sha256(Buffer.from(rpId)), new Uint8Array([flags | (attested ? FLAG_AT : 0)]), u32(counter));
  return attested ? cat(head, attested.aaguid, u16(attested.cred.id.length), attested.cred.id, attested.cred.cose) : head;
}

const clientData = (type: string, challenge: string, origin: string) => new Uint8Array(Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false })));

export class SoftAuthenticator {
  readonly creds = new Map<string, Credential>();
  private constructor(readonly ca: Ca, readonly mdsRoot: Ca, readonly mdsSigner: { cert: x509.X509Certificate; keys: CryptoKeyPair }) {}

  static async create() {
    const ca = await makeCa("CAP Test Attestation Root");
    const mdsRoot = await makeCa("CAP Test MDS Root");
    const keys = (await subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
    const cert = await issue(mdsRoot, "CN=CAP Test MDS Signer, O=CAP Test, C=JP", keys.publicKey, []);
    return new SoftAuthenticator(ca, mdsRoot, { cert, keys });
  }

  /** The MDS BLOB (a JWT) listing every attested test model under the attestation root; `compromised` gets a bad status. */
  async blob(no: number, opts: { omit?: Format[]; compromised?: Format[]; signer?: { cert: x509.X509Certificate; keys: CryptoKeyPair } } = {}) {
    const signer = opts.signer ?? this.mdsSigner;
    const root = b64(this.ca.cert.rawData);
    const entries = (Object.keys(AAGUIDS) as Format[])
      .filter((f) => AAGUIDS[f] !== AAGUIDS.none && !opts.omit?.includes(f))
      .map((f) => ({
        aaguid: AAGUIDS[f],
        metadataStatement: {
          legalHeader: "test",
          aaguid: AAGUIDS[f],
          description: `CAP test authenticator (${f})`,
          authenticatorVersion: 1,
          protocolFamily: "fido2",
          schema: 3,
          upv: [{ major: 1, minor: 0 }],
          authenticationAlgorithms: ["secp256r1_ecdsa_sha256_raw"],
          publicKeyAlgAndEncodings: ["cose"],
          attestationTypes: f === "packed-self" ? ["basic_surrogate"] : f === "android-safetynet" || f === "apple" ? ["anonca", "basic_full"] : ["basic_full", "attca"],
          userVerificationDetails: [[{ userVerificationMethod: "presence_internal" }]],
          keyProtection: ["hardware"],
          matcherProtection: ["on_chip"],
          attachmentHint: ["external"],
          tcDisplay: [],
          attestationRootCertificates: [root],
          authenticatorGetInfo: { versions: ["FIDO_2_0"], aaguid: AAGUIDS[f].replace(/-/g, ""), algorithms: [{ type: "public-key", alg: -7 }] },
        },
        statusReports: [{ status: opts.compromised?.includes(f) ? "ATTESTATION_KEY_COMPROMISE" : "FIDO_CERTIFIED_L1", effectiveDate: "2026-01-01" }],
        timeOfLastStatusChange: "2026-01-01",
      }));
    const next = new Date(Date.now() + 30 * 24 * 3600_000).toISOString().slice(0, 10);
    const header = b64u(Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", x5c: [b64(signer.cert.rawData)] })));
    const payload = b64u(Buffer.from(JSON.stringify({ legalHeader: "test", no, nextUpdate: next, entries })));
    const sig = new Uint8Array(await subtle.sign(ES256, signer.keys.privateKey, Buffer.from(`${header}.${payload}`)));
    return `${header}.${payload}.${b64u(sig)}`;
  }

  /** navigator.credentials.create() as the tool sends it to attestation/result */
  async register(format: Format, options: { challenge: string; rp: { id?: string }; user: { id: string } }, origin: string, opts: { uv?: boolean; aaguid?: string } = {}) {
    const rpId = options.rp.id ?? new URL(origin).hostname;
    const cred = await newCredential();
    cred.userHandle = options.user.id;
    const aaguid = aaguidBytes(opts.aaguid ?? AAGUIDS[format]);
    const ad = authData(rpId, FLAG_UP | (opts.uv === false ? 0 : FLAG_UV), 0, { aaguid, cred });
    const cdj = clientData("webauthn.create", options.challenge, origin);
    const cdh = sha256(cdj);
    const { fmt, attStmt } = await this.statement(format, ad, cdh, cred, aaguid, rpId);
    const attestationObject = isoCBOR.encode(new Map<string, unknown>([["fmt", fmt], ["attStmt", attStmt], ["authData", ad]]) as never);
    this.creds.set(b64u(cred.id), cred);
    return {
      id: b64u(cred.id),
      rawId: b64u(cred.id),
      type: "public-key",
      response: { clientDataJSON: b64u(cdj), attestationObject: b64u(attestationObject) },
      getClientExtensionResults: {},
    };
  }

  /** navigator.credentials.get() as the tool sends it to assertion/result */
  async assert(credId: string, options: { challenge: string; rpId?: string }, origin: string, opts: { uv?: boolean; counter?: number; userHandle?: string | null } = {}) {
    const cred = this.creds.get(credId)!;
    const rpId = options.rpId ?? new URL(origin).hostname;
    cred.counter = opts.counter ?? cred.counter + 1;
    const ad = authData(rpId, FLAG_UP | (opts.uv === false ? 0 : FLAG_UV), cred.counter);
    const cdj = clientData("webauthn.get", options.challenge, origin);
    const signature = derSign(cred.keys.privateKey, cat(ad, sha256(cdj)));
    const userHandle = opts.userHandle === undefined ? cred.userHandle : opts.userHandle;
    return {
      id: credId,
      rawId: credId,
      type: "public-key",
      response: { clientDataJSON: b64u(cdj), authenticatorData: b64u(ad), signature: b64u(signature), ...(userHandle ? { userHandle } : {}) },
      getClientExtensionResults: {},
    };
  }

  private async attestationCert(subject: string, cred: Credential, aaguid: Uint8Array, more: x509.Extension[] = []) {
    const keys = (await subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
    const cert = await issue(this.ca, subject, keys.publicKey, [aaguidExt(aaguid), ...more]);
    return { keys, cert, der: new Uint8Array(cert.rawData) };
  }

  private async statement(format: Format, ad: Uint8Array, cdh: Uint8Array, cred: Credential, aaguid: Uint8Array, rpId: string): Promise<{ fmt: string; attStmt: Map<string, unknown> }> {
    const signed = cat(ad, cdh);
    switch (format) {
      case "none":
        return { fmt: "none", attStmt: new Map() };
      case "packed-self":
        return { fmt: "packed", attStmt: new Map<string, unknown>([["alg", -7], ["sig", derSign(cred.keys.privateKey, signed)]]) };
      case "packed": {
        const a = await this.attestationCert("CN=CAP Test Packed, OU=Authenticator Attestation, O=CAP Test, C=JP", cred, aaguid);
        return { fmt: "packed", attStmt: new Map<string, unknown>([["alg", -7], ["sig", derSign(a.keys.privateKey, signed)], ["x5c", [a.der]]]) };
      }
      case "fido-u2f": {
        const a = await this.attestationCert("CN=CAP Test U2F, O=CAP Test, C=JP", cred, aaguid);
        const pk = cat(new Uint8Array([4]), cred.x, cred.y);
        const base = cat(new Uint8Array([0]), sha256(Buffer.from(rpId)), cdh, cred.id, pk);
        return { fmt: "fido-u2f", attStmt: new Map<string, unknown>([["sig", derSign(a.keys.privateKey, base)], ["x5c", [a.der]]]) };
      }
      case "apple": {
        // the credential's own key in a certificate whose 1.2.840.113635.100.8.2 holds SEQUENCE { [1] { OCTET STRING nonce } }
        const nonce = sha256(signed);
        const ext = new x509.Extension("1.2.840.113635.100.8.2", false, cat(new Uint8Array([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]), nonce));
        const cert = await issue(this.ca, "CN=CAP Test Apple Credential, O=CAP Test, C=JP", cred.keys.publicKey, [ext]);
        return { fmt: "apple", attStmt: new Map<string, unknown>([["x5c", [new Uint8Array(cert.rawData)]]]) };
      }
      case "android-key": {
        const kd = new KeyDescription({
          attestationVersion: 3,
          attestationSecurityLevel: SecurityLevel.trustedEnvironment,
          keymasterVersion: 4,
          keymasterSecurityLevel: SecurityLevel.trustedEnvironment,
          attestationChallenge: new OctetString(cdh),
          uniqueId: new OctetString(new Uint8Array(0)),
          softwareEnforced: new AuthorizationList(),
          teeEnforced: new AuthorizationList(),
        });
        const ext = new x509.Extension("1.3.6.1.4.1.11129.2.1.17", false, AsnConvert.serialize(kd));
        const cert = await issue(this.ca, "CN=Android Keystore Key, O=CAP Test, C=JP", cred.keys.publicKey, [ext]);
        // signed with the credential key itself (its certificate is x5c[0])
        return { fmt: "android-key", attStmt: new Map<string, unknown>([["alg", -7], ["sig", derSign(cred.keys.privateKey, signed)], ["x5c", [new Uint8Array(cert.rawData)]]]) };
      }
      case "android-safetynet": {
        // as Google's service signs it: RS256 under an RSA certificate for attest.android.com
        const rsa = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" } as const;
        const keys = (await subtle.generateKey(rsa, true, ["sign", "verify"])) as CryptoKeyPair;
        const cert = await issue(this.ca, "CN=attest.android.com, O=CAP Test, C=JP", keys.publicKey, []);
        const header = b64u(Buffer.from(JSON.stringify({ alg: "RS256", x5c: [b64(cert.rawData)] })));
        const payload = b64u(Buffer.from(JSON.stringify({ nonce: b64(sha256(signed)), timestampMs: Date.now(), ctsProfileMatch: true, basicIntegrity: true })));
        const sig = new Uint8Array(await subtle.sign(rsa, keys.privateKey, Buffer.from(`${header}.${payload}`)));
        const jws = `${header}.${payload}.${b64u(sig)}`;
        return { fmt: "android-safetynet", attStmt: new Map<string, unknown>([["ver", "1"], ["response", new Uint8Array(Buffer.from(jws))]]) };
      }
      case "tpm": {
        // TPMT_PUBLIC: ECC P-256 key, name alg SHA-256
        const pubArea = cat(u16(0x0023), u16(0x000b), u32(0x00060472), u16(0), u16(0x0010), u16(0x0010), u16(0x0003), u16(0x0010), u16(32), cred.x, u16(32), cred.y);
        const name = cat(u16(0x000b), sha256(pubArea));
        // TPMS_ATTEST (TPM_ST_ATTEST_CERTIFY): extraData = SHA-256(authData || clientDataHash)
        const certInfo = cat(u32(0xff544347), u16(0x8017), u16(0), u16(32), sha256(signed), new Uint8Array(8), u32(1), u32(1), new Uint8Array([1]), new Uint8Array(8), u16(name.length), name, u16(0));
        const atv = (type: string, v: string) => new AttributeTypeAndValue({ type, value: new AttributeValue({ utf8String: v }) });
        const dn = new Name([new RelativeDistinguishedName([atv("2.23.133.2.1", "id:414D4400")]), new RelativeDistinguishedName([atv("2.23.133.2.2", "CAP-TEST")]), new RelativeDistinguishedName([atv("2.23.133.2.3", "id:00010000")])]);
        const san = new x509.Extension("2.5.29.17", true, AsnConvert.serialize(new SubjectAlternativeName([new GeneralName({ directoryName: dn })])));
        const eku = new x509.ExtendedKeyUsageExtension(["2.23.133.8.3"], false);
        const keys = (await subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
        const cert = await issue(this.ca, "", keys.publicKey, [aaguidExt(aaguid), san, eku]);
        return {
          fmt: "tpm",
          attStmt: new Map<string, unknown>([["ver", "2.0"], ["alg", -7], ["x5c", [new Uint8Array(cert.rawData)]], ["sig", derSign(keys.privateKey, certInfo)], ["certInfo", certInfo], ["pubArea", pubArea]]),
        };
      }
    }
  }
}
