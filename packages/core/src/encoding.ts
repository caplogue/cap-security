// Byte helpers shared by client and server. No crypto here.

export type Bytes = Uint8Array<ArrayBuffer>;

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export const utf8 = (s: string): Bytes => enc.encode(s) as Bytes;
export const fromUtf8 = (b: Uint8Array): string => dec.decode(b);

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function randomBytes(n: number): Bytes {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/**
 * `s` without the run of `ch` at its end, in one pass from the end: the linear form of
 * s.replace(/ch+$/, "") (that regex rescans the run from every start, quadratic on a long
 * run that is not at the end; ASVS V1.3.12, scripts/lint-regex.mjs no-super-linear-move).
 */
export function trimTrailing(s: string, ch: string): string {
  if (ch.length !== 1) throw new Error("trimTrailing: one character");
  let i = s.length;
  while (i > 0 && s[i - 1] === ch) i--;
  return i === s.length ? s : s.slice(0, i);
}

export function toB64url(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) {
    s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  }
  return trimTrailing(btoa(s).replace(/\+/g, "-").replace(/\//g, "_"), "=");
}

export function fromB64url(s: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("invalid base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Random 128-bit identifier (base64url, 22 chars) for accounts and items. */
export const newId = (): string => toB64url(randomBytes(16));

export const ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
