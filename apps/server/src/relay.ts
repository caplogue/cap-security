// Alias mail relayed through Cloudflare Email Sending (v0.27).
//
// forward() only reaches addresses verified one by one in Email Routing, which a
// public service cannot ask of every user. With a relay the server re-sends the
// message from its own sender (ALIAS_SENDER, a domain onboarded to Email Sending),
// so it reaches any inbox — and so it may only send to an inbox the user proved
// is theirs (routes/aliases.ts: the destination check).
//
// The message is re-sent as it came, except the headers that would make the
// receiving side reject or misjudge it: the sender's own From (our DKIM cannot
// speak for their domain), their signatures and the trace headers. The original
// sender moves into the display name and Reply-To, so replies still go to them.
// Only the header block is touched; the body bytes are not decoded.
import type { Env, RelayConfig } from "./config.ts";
import { out } from "./outbound.ts";

/** Email Sending's limit for one message. */
export const RELAY_MAX_BYTES = 25 * 1024 * 1024;

/** Headers dropped before re-sending (lower case; a trailing "*" is a prefix). */
export const RELAY_DROP = [
  "from",
  "sender",
  "reply-to",
  "return-path",
  "dkim-signature",
  "arc-*",
  "authentication-results",
  "received-spf",
  "received",
  "delivered-to",
  "x-cap-*",
];

const dropped = (name: string) => {
  const n = name.toLowerCase();
  return RELAY_DROP.some((d) => (d.endsWith("*") ? n.startsWith(d.slice(0, -1)) : n === d));
};

/** bytes → string with one char per byte (binary safe both ways) */
const latin1 = (b: Uint8Array) => {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return s;
};
const bytesOf = (s: string) => Uint8Array.from(s, (ch) => ch.charCodeAt(0) & 0xff);
const noCrLf = (s: string) => s.replace(/[\r\n]+/g, " ").trim();

/** Decodes RFC 2047 words in UTF-8 / US-ASCII / ISO-8859-1. null = another charset (not shown). */
export function decodeWords(v: string): string | null {
  let bad = false;
  const out = v.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=(\s+(?==\?))?/gi, (_m, cs: string, enc: string, text: string) => {
    const charset = cs.toLowerCase().split("*")[0]!;
    if (!["utf-8", "us-ascii", "iso-8859-1"].includes(charset)) {
      bad = true;
      return "";
    }
    let bytes: Uint8Array;
    try {
      bytes =
        enc.toLowerCase() === "b"
          ? bytesOf(atob(text))
          : bytesOf(text.replace(/_/g, " ").replace(/=([0-9a-f]{2})/gi, (_x, h: string) => String.fromCharCode(parseInt(h, 16))));
    } catch {
      bad = true;
      return "";
    }
    return charset === "utf-8" ? new TextDecoder().decode(bytes) : latin1(bytes);
  });
  return bad ? null : out;
}

/** Display name and address of a From value (raw header text, unfolded). */
export function splitAddress(v: string): { name: string; addr: string } {
  const angle = /^(.*)<([^<>]*)>\s*$/s.exec(v);
  if (!angle) return { name: "", addr: v.trim().replace(/^<|>$/g, "") };
  let name = angle[1]!.trim();
  if (name.startsWith('"') && name.endsWith('"') && name.length >= 2) name = name.slice(1, -1).replace(/\\(.)/g, "$1");
  return { name, addr: angle[2]!.trim() };
}

/** One RFC 2047 phrase in UTF-8 base64, split into words under 76 characters on character boundaries. */
export function encodePhrase(text: string): string {
  const words: string[] = [];
  let chunk = "";
  const flush = () => {
    if (!chunk) return;
    const b = new TextEncoder().encode(chunk);
    words.push(`=?UTF-8?B?${btoa(latin1(b))}?=`);
    chunk = "";
  };
  for (const ch of text) {
    if (new TextEncoder().encode(chunk + ch).length > 45) flush();
    chunk += ch;
  }
  flush();
  return words.join("\r\n ");
}

/** The From display name of relayed mail: who really sent it, and that it came through an alias. */
export function relayDisplayName(fromValue: string | null): string {
  if (!fromValue) return "(unknown sender) via alias";
  const { name, addr } = splitAddress(fromValue);
  const shown = name ? decodeWords(name) : "";
  const cleanAddr = noCrLf(addr).slice(0, 254);
  const who = shown && shown !== cleanAddr ? `${noCrLf(shown).slice(0, 64)} (${cleanAddr})` : cleanAddr || "(unknown sender)";
  return `${who} via alias`;
}

export interface RelayHeaders {
  /** ALIAS_SENDER */
  sender: string;
  /** X-CAP-Sender-Auth of planEmail */
  senderAuth: string;
}

/**
 * The message to re-send: same body, headers rewritten as described above.
 * null = not a message (no header/body boundary).
 */
export function rewriteForRelay(raw: Uint8Array, h: RelayHeaders): Uint8Array | null {
  // The header block ends at the first empty line.
  let end = -1;
  let sepLen = 0;
  for (let i = 0; i < raw.length - 1; i++) {
    if (raw[i] === 0x0a && raw[i + 1] === 0x0a) {
      end = i + 1;
      sepLen = 1;
      break;
    }
    if (raw[i] === 0x0d && raw[i + 1] === 0x0a && raw[i + 2] === 0x0d && raw[i + 3] === 0x0a) {
      end = i + 2;
      sepLen = 2;
      break;
    }
  }
  if (end < 0) return null;
  const head = latin1(raw.subarray(0, end));
  const body = raw.subarray(end + sepLen);
  // Fields: a line that does not start with white space begins a new one.
  const fields: string[] = [];
  for (const line of head.split(/\r?\n/)) {
    if (line === "") continue;
    if (/^[ \t]/.test(line) && fields.length) fields[fields.length - 1] += "\r\n" + line;
    else fields.push(line);
  }
  const valueOf = (name: string) => {
    const f = fields.find((x) => x.slice(0, x.indexOf(":")).trim().toLowerCase() === name);
    if (!f) return null;
    // header bytes in UTF-8 (SMTPUTF8) are kept as latin1 chars here; read them as UTF-8
    return new TextDecoder().decode(bytesOf(noCrLf(f.slice(f.indexOf(":") + 1))));
  };
  const from = valueOf("from");
  const replyTo = valueOf("reply-to") ?? from;
  const kept = fields.filter((f) => f.includes(":") && !dropped(f.slice(0, f.indexOf(":")).trim()));
  const out = [
    `From: ${encodePhrase(relayDisplayName(from))} <${h.sender}>`,
    // Reply-To is copied byte for byte from what the sender wrote: it is theirs to set
    ...(replyTo ? [`Reply-To: ${latin1(new TextEncoder().encode(noCrLf(replyTo)))}`] : []),
    ...kept,
    "X-CAP-Alias: 1",
    `X-CAP-Sender-Auth: ${noCrLf(h.senderAuth).replace(/[^a-z]/g, "")}`,
  ];
  const headBytes = bytesOf(out.join("\r\n") + "\r\n\r\n");
  const msg = new Uint8Array(headBytes.length + body.length);
  msg.set(headBytes);
  msg.set(body, headBytes.length);
  return msg;
}

// ---------- sending ----------

/** Re-sends a rewritten message. Throws when Email Sending refuses it. */
export async function sendRaw(env: Env, relay: RelayConfig, to: string, raw: Uint8Array): Promise<void> {
  if (relay.apiBase) {
    const r = await out("relay")(`${relay.apiBase}/raw`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ from: relay.from, to, raw: latin1(raw) }),
    });
    if (!r.ok) throw new Error(`relay HTTP ${r.status}`);
    return;
  }
  const { EmailMessage } = await import("cloudflare:email");
  await env.SEND!.send(new EmailMessage(relay.from, to, new Response(raw).body!));
}

export interface PlainMail {
  to: string;
  subject: string;
  text: string;
  /** Another sender on the same sending domain set-up (default: the relay sender). */
  from?: string;
  replyTo?: string;
}

/** Sends a short notice from the relay sender (the destination check). */
export async function sendPlain(env: Env, relay: RelayConfig, appName: string, m: PlainMail): Promise<void> {
  if (relay.apiBase) {
    const r = await out("relay")(`${relay.apiBase}/plain`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...m, from: m.from || relay.from }),
    });
    if (!r.ok) throw new Error(`relay HTTP ${r.status}`);
    return;
  }
  await env.SEND!.send({
    from: { email: m.from || relay.from, name: appName },
    to: m.to,
    subject: m.subject,
    text: m.text,
    ...(m.replyTo ? { replyTo: m.replyTo } : {}),
  });
}
