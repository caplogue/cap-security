// RFC 4648 base32 (no padding), shared by TOTP secrets (totp.ts) and recovery codes
// (generate.ts). Internal: each caller cleans its input and words its own errors.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function b32encode(b: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const x of b) {
    value = ((value << 8) | x) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Upper-case A–Z2–7 only (callers clean first); null on any other character. Trailing bits are dropped. */
export function b32decode(s: string): Uint8Array<ArrayBuffer> | null {
  const out = new Uint8Array(Math.floor((s.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let o = 0;
  for (const c of s) {
    const i = B32.indexOf(c);
    if (i < 0) return null;
    value = ((value << 5) | i) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out[o++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return out;
}
