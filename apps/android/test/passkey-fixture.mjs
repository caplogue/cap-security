// #1660: prints the fixed values test/PasskeyTest.java checks, made with the vault's own authenticator code
// (packages/core src/passkey.ts: cborEncode, prfEval, and the authenticator data layout createPasskey uses).
// node --experimental-strip-types test/passkey-fixture.mjs
import { cborEncode, prfEval } from "../../../packages/core/src/passkey.ts";

const x = Uint8Array.from({ length: 32 }, (_, i) => i);
const y = Uint8Array.from({ length: 32 }, (_, i) => 0xff - i);
const credId = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + (i % 16));
const cose = cborEncode(new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]));
const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("webauthn.io")));
const authData = new Uint8Array([...rpHash, 0x1d | 0x40, 0, 0, 0, 0, ...new Uint8Array(16), 0, credId.length, ...credId, ...cose]);
const att = cborEncode({ fmt: "none", attStmt: new Map(), authData });
const hex = (b) => Buffer.from(b).toString("hex");
console.log(JSON.stringify({ cose: hex(cose), authData: hex(authData), att: hex(att), prf: await prfEval("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "AQID") }, null, 2));
