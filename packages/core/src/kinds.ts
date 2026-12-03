// Item kinds (v0.16): login (the default, and every item written before
// kinds existed), payment card, address and secure note. A kind only decides
// which fields the apps show; every field lives inside the item body and is
// encrypted with the item's own key exactly like a password (no change to the
// key hierarchy or the wire format). Fields are flat strings so that exports
// and older clients keep them as they are.
import type { ItemBody } from "./client.ts";

import { envSummary } from "./envvars.ts";

export type ItemKind = "login" | "card" | "address" | "note" | "ssh" | "env";

export const ITEM_KINDS: readonly { value: ItemKind; label: string }[] = [
  { value: "login", label: "Login" },
  { value: "card", label: "Payment card" },
  { value: "address", label: "Address" },
  { value: "note", label: "Secure note" },
  { value: "ssh", label: "SSH key" },
  { value: "env", label: "Environment variables" },
];

export interface KindField {
  /** key in the item body */
  key: string;
  label: string;
  /** hidden by default, never in metadata given to AI tools, scrubbed from their answers */
  secret?: boolean;
  /** HTML autocomplete token for the vault's own form ("off" for secrets) */
  autocomplete?: string;
  inputmode?: "numeric" | "tel" | "email" | "text";
  placeholder?: string;
  /** several lines (a key file) */
  multiline?: boolean;
}

/** Fields of each kind besides title and notes (login's own fields are handled by the apps as before). */
export const KIND_FIELDS: Record<ItemKind, readonly KindField[]> = {
  login: [],
  card: [
    { key: "card_holder", label: "Name on card", autocomplete: "off" },
    { key: "card_number", label: "Card number", secret: true, autocomplete: "off", inputmode: "numeric" },
    { key: "card_expiry", label: "Expiry (MM/YY)", autocomplete: "off", inputmode: "numeric", placeholder: "MM/YY" },
    { key: "card_cvc", label: "Security code (CVC)", secret: true, autocomplete: "off", inputmode: "numeric" },
  ],
  address: [
    { key: "full_name", label: "Full name", autocomplete: "off" },
    { key: "address1", label: "Address line 1", autocomplete: "off" },
    { key: "address2", label: "Address line 2", autocomplete: "off" },
    { key: "city", label: "City", autocomplete: "off" },
    { key: "region", label: "State / prefecture", autocomplete: "off" },
    { key: "postal_code", label: "Postal code", autocomplete: "off" },
    { key: "country", label: "Country", autocomplete: "off" },
    { key: "phone", label: "Phone", autocomplete: "off", inputmode: "tel" },
    { key: "email", label: "Email", autocomplete: "off", inputmode: "email" },
  ],
  note: [],
  // v0.20 (ssh.ts): the private key file, its public line and fingerprint
  ssh: [
    { key: "ssh_private_key", label: "Private key", secret: true, autocomplete: "off", multiline: true, placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" },
    { key: "ssh_public_key", label: "Public key", autocomplete: "off", placeholder: "ssh-ed25519 AAAA…" },
    { key: "ssh_fingerprint", label: "Fingerprint", autocomplete: "off", placeholder: "SHA256:…" },
  ],
  // v0.21 (envvars.ts): .env text, handed to programs by `cap run`
  env: [{ key: "env_vars", label: "Variables (.env)", secret: true, autocomplete: "off", multiline: true, placeholder: "API_KEY=…" }],
};

/** Body fields that are secret in every kind. */
export const SECRET_BODY_FIELDS = ["password", "notes", "totp", "card_number", "card_cvc", "ssh_private_key", "env_vars"] as const;

export function itemKind(b: object): ItemKind {
  const k = (b as { kind?: unknown }).kind;
  return k === "card" || k === "address" || k === "note" || k === "ssh" || k === "env" ? k : "login";
}

export const normCardNumber = (s: string): string => s.replace(/[\s-]/g, "");

/** Luhn check of a card number (spaces and dashes ignored). */
export function luhnValid(s: string): boolean {
  const n = normCardNumber(s);
  if (!/^\d{12,19}$/.test(n)) return false;
  let sum = 0;
  for (let i = 0; i < n.length; i++) {
    let d = n.charCodeAt(n.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

/** Card network from the number's prefix, "" when unknown. */
export function cardBrand(s: string): string {
  const n = normCardNumber(s);
  if (/^4/.test(n)) return "Visa";
  if (/^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))/.test(n)) return "Mastercard";
  if (/^3[47]/.test(n)) return "American Express";
  if (/^35(2[89]|[3-8]\d)/.test(n)) return "JCB";
  if (/^(6011|65|64[4-9])/.test(n)) return "Discover";
  if (/^3(0[0-5]|[689])/.test(n)) return "Diners Club";
  if (/^62/.test(n)) return "UnionPay";
  return "";
}

/** "•••• 4242": the last four digits only. */
export function maskCardNumber(s: string | undefined): string {
  const n = normCardNumber(s ?? "");
  return n.length >= 4 ? `•••• ${n.slice(-4)}` : "";
}

/** null when `s` is empty or a valid MM/YY, else a message. */
export function cardExpiryError(s: string): string | null {
  const v = s.trim();
  if (!v) return null;
  const m = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(v);
  if (!m || Number(m[1]) < 1 || Number(m[1]) > 12) return "use MM/YY, e.g. 08/29";
  return null;
}

const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

/** The second line of an item in a list: never a full card number, a CVC or a note's text. */
export function itemSummary(b: ItemBody | Record<string, unknown>): string {
  switch (itemKind(b)) {
    case "card":
      return [cardBrand(str(b.card_number)), maskCardNumber(str(b.card_number)), str(b.card_expiry)].filter(Boolean).join(" ");
    case "address":
      return [str(b.city), str(b.country)].filter(Boolean).join(", ") || str(b.full_name);
    case "note":
      return "Secure note";
    case "ssh": {
      // "ED25519 SHA256:abc…": the key type and the start of the fingerprint, never the key
      const type = str(b.ssh_public_key).split(/\s+/)[0] ?? "";
      const label = type === "ssh-ed25519" ? "ED25519" : type === "ssh-rsa" ? "RSA" : type.startsWith("ecdsa-") ? "ECDSA" : "SSH key";
      const fp = str(b.ssh_fingerprint);
      return [label, fp ? fp.slice(0, 19) + (fp.length > 19 ? "…" : "") : ""].filter(Boolean).join(" ");
    }
    case "env":
      return envSummary(str(b.env_vars));
    default:
      return str(b.username);
  }
}
