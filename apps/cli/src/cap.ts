#!/usr/bin/env node
// cap — minimal CLI for a CAP SECURITY server.
// Stores only {server, email, token} in ~/.cap/session.json. The master password
// and all keys stay in memory for the duration of one command.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { stdin, stdout, stderr } from "node:process";
import { CapClient, DeviceKeyRequired, type DeviceKeyStore, auditLabel, auditPasswords, DEFAULT_KDF, type ExportKind, type ItemBody, PLAINTEXT_EXPORTS, buildExport, checkServerUrl, type DuplicateMode, DUPLICATE_MODES, generatePassword, IMPORT_SOURCE_NAMES, parseTotp, totpCode, totpUri, importNeedsPassword, itemKey, maskCardNumber, newId, readImport, describeSshPrivateKey, generateSshKey, parseSshPrivateKey, parseEnvText } from "@cap/core";
import { type TorSettings, torFetch, torSettings } from "@cap/core/tor";
import { type AgentKey, defaultAgentPath, serveAgent } from "./sshagent.ts";
import { describeError } from "./errors.ts";
import { fileManifestSeqs } from "./manifests.ts";
import { envCommand, injectCommand, readCommand, runCommand } from "./envcmd.ts";

const DIR = join(homedir(), ".cap");
const FILE = join(DIR, "session.json");
/** Device keys (v0.22) per account email. Kept apart from the session so logging out does not drop them. */
const DK_FILE = join(DIR, "devicekeys.json");

function readDeviceKeys(): Record<string, string> {
  try {
    return JSON.parse(readFileSync(DK_FILE, "utf8")) as Record<string, string>;
  } catch {
    return {};
  }
}

const fileDeviceKeys: DeviceKeyStore = {
  get: (email) => readDeviceKeys()[email.trim().toLowerCase()] ?? null,
  set: (email, key) => {
    const all = readDeviceKeys();
    all[email.trim().toLowerCase()] = key;
    mkdirSync(DIR, { recursive: true, mode: 0o700 });
    writeFileSync(DK_FILE, JSON.stringify(all, null, 2), { mode: 0o600 });
  },
  remove: (email) => {
    const all = readDeviceKeys();
    delete all[email.trim().toLowerCase()];
    writeFileSync(DK_FILE, JSON.stringify(all, null, 2), { mode: 0o600 });
  },
};

/** --tor or CAP_TOR=1 on this command line (a saved session may also ask for Tor). */
let torAsked = false;

/** Tor for this server: asked now, kept by the session that logged in through Tor, or a .onion server. */
function torFor(server: string, saved: Saved | null = null): TorSettings | null {
  return torSettings(torAsked || (saved?.tor === true && saved.server === server), server);
}

/**
 * A client that keeps device keys in ~/.cap/devicekeys.json and, when Tor is
 * wanted, sends every request through Tor's SOCKS port (never directly).
 */
function newClient(server: string, token?: string, saved: Saved | null = null): CapClient {
  const c = new CapClient(server, token);
  c.deviceKeys = fileDeviceKeys;
  // 監査 T-10: what this computer verified survives from one command to the next
  c.manifestSeqs = fileManifestSeqs(DIR, c.baseUrl);
  const tor = torFor(server, saved);
  if (tor) c.fetch = torFetch(tor);
  return c;
}

/**
 * Runs a password unlock; if the account uses a device key this computer does
 * not have yet, asks for it (or CAP_DEVICE_KEY) once, keeps it and tries again.
 */
async function withDeviceKey<T>(client: CapClient, email: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (!(e instanceof DeviceKeyRequired)) throw e;
    const key = process.env.CAP_DEVICE_KEY || (await askHidden("This account uses a device key. Device key: "));
    await client.rememberDeviceKey(email, key);
    return run();
  }
}

interface Saved {
  server: string;
  email: string;
  token: string;
  /** logged in through Tor (v0.40): every later command goes through Tor too */
  tor?: boolean;
}

/** Company sign-in: the browser does the identity provider's part, the person pastes the code it shows. */
async function ssoCode(client: CapClient): Promise<string> {
  if (process.env.CAP_SSO_CODE) return process.env.CAP_SSO_CODE.trim();
  stdout.write(`Sign in with your company account here, then paste the code it shows:

  ${client.ssoStartUrl("code")}

`);
  const code = (await askHidden("Code: ")).trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) throw new Error("that is not a sign-in code");
  return code;
}

const USAGE = `usage:
  cap register <email> [--server URL] [--invite CODE] [--sso] [--tor]
  cap login <email> [--server URL] [--sso] [--tor]
  cap ls [query]
  cap add <title> [--user NAME] [--url URL] [--password PW | --generate [LEN]] [--totp URI-OR-KEY]
  cap get <id-or-title> [--show]
  cap totp <id-or-title>            current two-step code and seconds left
  cap totp set <id-or-title> <otpauth://… URI or setup key>
  cap export [--format encrypted|json|csv] [--out FILE] [--yes-plaintext]
  cap import <FILE> [--duplicates skip|replace|keep]
  cap ssh add <KEYFILE> [--title T]  store an existing OpenSSH private key
  cap ssh new <title>                make an Ed25519 key in the vault, print its public key
  cap ssh agent [query] [--socket PATH]
                                     serve the vault's SSH keys to ssh, git and scp
  cap env <title> [--show]           the variables of an environment variables item
  cap env set <title> NAME=value…    add or change variables (makes the item if needed)
  cap env import <title> <.env|->    read variables from a .env file or standard input
  cap env unset <title> NAME…
  cap run [--env TITLE[,TITLE…]] -- <command> [args…]
                                     start a program with the variables; any variable whose
                                     value is cap://<item>/<field> gets the value it points at
  cap inject <template|-> [--out FILE [--force]]
                                     fill every {{ cap://<item>/<field> }} in a template
  cap read cap://<item>/<field>      print one value (field: password, username, otp, a variable…)
  cap audit
  cap logout

The master password is read from the terminal (or CAP_PASSWORD for scripting).
If the account uses a device key, it is asked once (or CAP_DEVICE_KEY) and kept in ~/.cap/devicekeys.json.
The server URL comes from --server, CAP_SERVER, or the saved session.
--tor (or CAP_TOR=1) sends everything through the local Tor (SOCKS5 127.0.0.1:9050, or
CAP_TOR_SOCKS=host:port; Tor Browser uses 127.0.0.1:9150). Tor resolves the server's name.
A login through Tor is remembered: later commands use Tor too. A .onion server always uses Tor.
If Tor cannot be reached the command stops; it never falls back to a direct connection.
On a server with SIGNUP=invite, pass the code from the admin with --invite (or CAP_INVITE).
On a server with company sign-in, --sso prints a link: sign in there with the company account
and paste the code it shows (or CAP_SSO_CODE). A code used by register also works for the next login.
export asks for the master password again and writes every item of every vault.
The default format is encrypted (an export password, or CAP_EXPORT_PASSWORD);
json and csv are in clear and need --yes-plaintext or a typed confirmation.
import reads a file from Bitwarden (JSON/CSV), 1Password (1PUX/CSV), Chrome, Edge,
Firefox, Safari (CSV) or a CAP SECURITY export into the personal vault. Items with the
same URL and username as one already there are skipped by default (--duplicates).
ssh agent keeps the keys in memory only and signs without asking; stop it with Ctrl+C.
Point ssh at it with SSH_AUTH_SOCK (the command prints the value to use).
audit lists leaked (Have I Been Pwned, only the first 5 characters of each SHA-1 are sent),
reused and weak passwords; a lookup that fails shows "leak check: unknown", never safe.
In cap://<item>/<field>, <item> is an id from cap ls or a title (write a space as %20).
cap run writes nothing to disk and does not pass CAP_PASSWORD on to the program.`;

function parseArgs(argv: string[]) {
  const pos: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[a.slice(2)] = next;
        i++;
      } else flags[a.slice(2)] = true;
    } else pos.push(a);
  }
  return { pos, flags };
}

function load(): Saved | null {
  try {
    return JSON.parse(readFileSync(FILE, "utf8")) as Saved;
  } catch {
    return null;
  }
}

function save(s: Saved) {
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  writeFileSync(FILE, JSON.stringify(s, null, 2), { mode: 0o600 });
}

/** Read a line without echoing it. */
function askHidden(prompt: string): Promise<string> {
  if (process.env.CAP_PASSWORD) return Promise.resolve(process.env.CAP_PASSWORD);
  if (!stdin.isTTY) throw new Error("no terminal to read the master password from (set CAP_PASSWORD for scripting)");
  return new Promise((resolve, reject) => {
    stderr.write(prompt);
    let buf = "";
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    const done = (err?: Error) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off("data", onData);
      stderr.write("\n");
      err ? reject(err) : resolve(buf);
    };
    const onData = (ch: string) => {
      for (const c of ch) {
        if (c === "\r" || c === "\n") return done();
        if (c === "\u0003") return done(new Error("cancelled"));
        if (c === "\u007f" || c === "\b") buf = buf.slice(0, -1);
        else buf += c;
      }
    };
    stdin.on("data", onData);
  });
}

function serverFrom(flags: Record<string, string | true>, saved: Saved | null): string {
  const s = (typeof flags.server === "string" && flags.server) || process.env.CAP_SERVER || saved?.server;
  if (!s) throw new Error("no server: pass --server URL or set CAP_SERVER");
  return checkServerUrl(s); // https only (http allowed for localhost and a .onion)
}

async function unlocked(): Promise<{ client: CapClient; saved: Saved }> {
  const saved = load();
  if (!saved) throw new Error("not logged in: run `cap login <email>`");
  const client = newClient(saved.server, saved.token, saved);
  const pw = await askHidden("Master password: ");
  await withDeviceKey(client, saved.email, () => client.unlock(saved.email, pw));
  return { client, saved };
}

function askExportPassword(prompt: string): Promise<string> {
  if (process.env.CAP_EXPORT_PASSWORD) return Promise.resolve(process.env.CAP_EXPORT_PASSWORD);
  const saved = process.env.CAP_PASSWORD;
  // CAP_PASSWORD is the master password; never reuse it silently as the export password.
  delete process.env.CAP_PASSWORD;
  return askHidden(prompt).finally(() => {
    if (saved !== undefined) process.env.CAP_PASSWORD = saved;
  });
}

/** A visible line from the terminal (for the plaintext confirmation). */
function askLine(prompt: string): Promise<string> {
  if (!stdin.isTTY) return Promise.resolve("");
  return new Promise((resolve) => {
    stderr.write(prompt);
    stdin.resume();
    stdin.setEncoding("utf8");
    stdin.once("data", (d) => {
      stdin.pause();
      resolve(String(d).trim());
    });
  });
}

async function liveItems(client: CapClient) {
  const { items } = await client.sync<ItemBody>();
  return items.filter((i) => !i.deleted && i.body);
}

/** Bare id for the personal vault, "<vault>/<id>" elsewhere: a bare id never names an item in a shared vault. */
const refOf = (personal: string | null, i: { vault_id: string; id: string }) => (i.vault_id === personal ? i.id : itemKey(i));

async function main() {
  const [cmd, ...all] = process.argv.slice(2);
  // --tor is a switch: take it out before parsing (so "--tor you@example.com" keeps the email),
  // but never from a program's own arguments after "--" (cap run).
  const end = all.indexOf("--");
  const own = end < 0 ? all : all.slice(0, end);
  torAsked = own.includes("--tor") || /^(1|true|yes|on)$/i.test(process.env.CAP_TOR ?? "");
  const rest = [...own.filter((a) => a !== "--tor"), ...(end < 0 ? [] : all.slice(end))];
  const envDeps = { unlocked, liveItems, usage: USAGE };
  // the program's own arguments (after --) are not ours to parse
  if (cmd === "run") {
    process.exitCode = await runCommand(rest, envDeps);
    return;
  }
  const { pos, flags } = parseArgs(rest);

  switch (cmd) {
    case "register": {
      const email = pos[0];
      if (!email) throw new Error(USAGE);
      const client = newClient(serverFrom(flags, load()));
      const pw = await askHidden("New master password: ");
      if (!process.env.CAP_PASSWORD && pw !== (await askHidden("Repeat master password: "))) throw new Error("passwords do not match");
      if (pw.length < 12) throw new Error("use at least 12 characters");
      const invite = typeof flags.invite === "string" ? flags.invite : process.env.CAP_INVITE || undefined;
      const ssoTicket = flags.sso ? await ssoCode(client) : undefined;
      const { recoveryCode } = await client.register(email, pw, DEFAULT_KDF, invite, ssoTicket);
      stdout.write(`Account created.\n\nRecovery code (shown once, store it offline):\n\n  ${recoveryCode}\n\n`);
      return;
    }
    case "login": {
      const email = pos[0];
      if (!email) throw new Error(USAGE);
      const server = serverFrom(flags, load());
      const client = newClient(server);
      const ssoTicket = flags.sso ? await ssoCode(client) : undefined;
      const pw = await askHidden("Master password: ");
      await withDeviceKey(client, email, () => client.login(email, pw, {
        ssoTicket,
        // a code from the authenticator app (or a backup code) is typed here; the security key belongs to
        // the web page, so it is touched there
        secondFactor: async (step) => {
          const codes = step.kinds.filter((k) => k === "totp" || k === "backup");
          if (codes.length) {
            const v = (await askLine(
              `Second step: the 6-digit code from your authenticator app${codes.includes("backup") ? " or a backup code" : ""} (empty: approve in the browser): `,
            )).trim();
            if (v) return step.finishCode(/^\d{6}$/.test(v.replace(/\s/g, "")) ? "totp" : "backup", v);
          }
          stdout.write(`This account asks for a second step. Open this link, check the device and address, and approve there:

  ${step.approveUrl}

Waiting (5 minutes)…
`);
          return step.poll();
        },
      }));
      save({ server, email, token: client.token!, ...(torFor(server) ? { tor: true } : {}) });
      client.lock();
      stdout.write(`Logged in as ${email}. Session saved to ${FILE} (token only).\n`);
      return;
    }
    case "logout": {
      const saved = load();
      if (saved) {
        // through Tor when the session was; if Tor is down the token is only forgotten here
        await newClient(saved.server, saved.token, saved).logout().catch(() => {});
        rmSync(FILE, { force: true });
      }
      stdout.write("Logged out.\n");
      return;
    }
    case "ls": {
      const { client } = await unlocked();
      const q = (pos[0] ?? "").toLowerCase();
      for (const it of await liveItems(client)) {
        const b = it.body!;
        if (q && !`${b.title} ${b.username ?? ""} ${b.url ?? ""}`.toLowerCase().includes(q)) continue;
        stdout.write(`${refOf(client.personalVaultId, it)}  ${b.title}${b.username ? `  (${b.username})` : ""}${b.url ? `  ${b.url}` : ""}\n`);
      }
      client.lock();
      return;
    }
    case "audit": {
      const { client } = await unlocked();
      const items = (await liveItems(client)).map((i) => ({ id: refOf(client.personalVaultId, i), title: i.body!.title, password: i.body!.password }));
      client.lock();
      // the leak lookup goes the same way as the vault (through Tor when asked)
      const rows = await auditPasswords(items, client.fetch);
      for (const r of rows) stdout.write(`${r.id}  ${r.title}  — ${auditLabel(r).join(", ")}\n`);
      const bad = rows.filter((r) => r.leaked.status !== "clean" || r.reusedWith.length || r.weak).length;
      stdout.write(`${rows.length} passwords checked, ${bad} need attention\n`);
      return;
    }
    case "add": {
      const title = pos[0];
      if (!title) throw new Error(USAGE);
      const password =
        typeof flags.password === "string"
          ? flags.password
          : flags.generate
            ? generatePassword({ length: typeof flags.generate === "string" ? Number(flags.generate) : 20 })
            : undefined;
      const body: ItemBody = { title };
      if (typeof flags.user === "string") body.username = flags.user;
      if (typeof flags.url === "string") body.url = flags.url;
      if (password) body.password = password;
      if (typeof flags.totp === "string") body.totp = totpUri(parseTotp(flags.totp));
      const { client } = await unlocked();
      const id = newId();
      await client.putItem(id, 0, body);
      client.lock();
      stdout.write(`Added ${id}  ${title}${flags.generate ? "  (generated password stored)" : ""}\n`);
      return;
    }
    case "get": {
      const key = pos[0];
      if (!key) throw new Error(USAGE);
      const { client } = await unlocked();
      const items = await liveItems(client);
      const personal = client.personalVaultId; // read before lock() forgets it
      const ref = (i: (typeof items)[number]) => refOf(personal, i);
      client.lock();
      const hit = items.find((i) => ref(i) === key) ?? items.find((i) => i.body!.title.toLowerCase() === key.toLowerCase());
      if (!hit) throw new Error("not found");
      // Key material inside the item (a passkey's private key, per-file keys) is printed only with --show.
      const { password, totp, ...rest } = hit.body!;
      const meta: Record<string, unknown> = { ...rest };
      if (!flags.show) {
        if (meta.passkey) meta.passkey = "(hidden, use --show)";
        // payment card (v0.16): last four digits only
        if (typeof meta.card_number === "string" && meta.card_number) meta.card_number = maskCardNumber(meta.card_number) || "(hidden, use --show)";
        if (meta.card_cvc) meta.card_cvc = "(hidden, use --show)";
        if (meta.ssh_private_key) meta.ssh_private_key = "(hidden, use --show)";
        // environment variables (v0.21): names only
        if (typeof meta.env_vars === "string" && meta.env_vars) {
          try {
            meta.env_vars = parseEnvText(meta.env_vars).map((v) => `${v.key}=********`);
          } catch {
            meta.env_vars = "(hidden, use --show)";
          }
        }
        if (Array.isArray(meta.attachments)) meta.attachments = meta.attachments.map((a) => (a as { name?: unknown }).name);
        delete meta.alias_nonce;
      }
      stdout.write(JSON.stringify({ id: ref(hit), revision: hit.revision, ...meta }, null, 2) + "\n");
      if (password) stdout.write(flags.show ? `password: ${password}\n` : "password: ******** (use --show to print)\n");
      if (typeof totp === "string" && totp) stdout.write(flags.show ? `totp: ${totp}\n` : "totp: ******** (cap totp for the code, --show for the secret)\n");
      return;
    }
    case "totp": {
      const setting = pos[0] === "set";
      const key = setting ? pos[1] : pos[0];
      if (!key || (setting && !pos[2])) throw new Error(USAGE);
      const spec = setting ? parseTotp(pos[2]!) : null;
      const { client } = await unlocked();
      try {
        const items = await liveItems(client);
        const personal = client.personalVaultId;
        const hit = items.find((i) => refOf(personal, i) === key) ?? items.find((i) => i.body!.title.toLowerCase() === key.toLowerCase());
        if (!hit) throw new Error("not found");
        if (spec) {
          const raw = pos[2]!.trim();
          await client.putItem(hit.id, hit.revision, { ...hit.body!, totp: /^otpauth:/i.test(raw) ? raw : totpUri(spec) }, hit.vault_id);
          stdout.write(`TOTP set on ${hit.body!.title}.\n`);
          return;
        }
        const t = hit.body!.totp;
        if (typeof t !== "string" || !t) throw new Error("this item has no TOTP secret (cap totp set <item> <uri>)");
        const r = await totpCode(t);
        stdout.write(`${r.code}  (${r.remaining} s left)\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "export": {
      const kind = (typeof flags.format === "string" ? flags.format : "encrypted") as ExportKind;
      if (!["encrypted", "json", "csv"].includes(kind)) throw new Error("--format must be encrypted, json or csv");
      if (PLAINTEXT_EXPORTS.includes(kind) && !flags["yes-plaintext"]) {
        stderr.write(
          `WARNING: a ${kind} export holds every password in clear. Anyone who gets the file can read them all.\n` +
            "Prefer --format encrypted. Delete the file as soon as you no longer need it.\n",
        );
        if ((await askLine('Type "plaintext" to continue: ')) !== "plaintext") throw new Error("export cancelled");
      }
      const saved = load();
      if (!saved) throw new Error("not logged in: run `cap login <email>`");
      const client = newClient(saved.server, saved.token, saved);
      const master = await askHidden("Master password: ");
      await withDeviceKey(client, saved.email, () => client.unlock(saved.email, master));
      try {
        const items = await client.exportItems(saved.email, master);
        let exportPassword: string | undefined;
        if (kind === "encrypted") {
          exportPassword = await askExportPassword("Export password: ");
          if (!process.env.CAP_EXPORT_PASSWORD && exportPassword !== (await askExportPassword("Repeat export password: "))) {
            throw new Error("export passwords do not match");
          }
          if (exportPassword.length < 12) throw new Error("use at least 12 characters for the export password");
        }
        const out = await buildExport(items, kind, exportPassword);
        const file = typeof flags.out === "string" ? flags.out : out.filename;
        writeFileSync(file, out.text, { mode: 0o600, flag: "wx" });
        stdout.write(`Exported ${items.length} items to ${file} (${kind}${kind === "encrypted" ? "" : ", IN CLEAR"}).\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "import": {
      const file = pos[0];
      if (!file) throw new Error(USAGE);
      const mode = (typeof flags.duplicates === "string" ? flags.duplicates : "skip") as DuplicateMode;
      if (!DUPLICATE_MODES.some((m) => m.value === mode)) throw new Error("--duplicates must be skip, replace or keep");
      const data = new Uint8Array(readFileSync(file));
      const r = await readImport(data, importNeedsPassword(data) ? await askExportPassword("Export password: ") : undefined);
      const { client } = await unlocked();
      try {
        const n = await client.importWithDuplicates(r.items, mode);
        stdout.write(
          `${IMPORT_SOURCE_NAMES[r.source]}: ${n.added} added, ${n.replaced} replaced, ${n.duplicates} duplicates` +
            `${mode === "skip" ? " skipped" : mode === "replace" ? " merged" : ""}, ${r.skipped.length} not imported, ` +
            `${r.partial.length} left out of imported items (personal vault).\n`,
        );
        for (const p of r.skipped) stdout.write(`  not imported: ${p.where}: ${p.reason}\n`);
        for (const p of r.partial) stdout.write(`  left out: ${p.where}: ${p.reason}\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "ssh": {
      await sshCommand(pos, flags);
      return;
    }
    case "env":
      await envCommand(pos, flags, envDeps);
      return;
    case "inject":
      await injectCommand(pos, flags, envDeps);
      return;
    case "read":
      await readCommand(pos, envDeps);
      return;
    default:
      stdout.write(USAGE + "\n");
      if (cmd && cmd !== "help" && cmd !== "--help") process.exitCode = 2;
  }
}

async function sshCommand(pos: string[], flags: Record<string, string | true>) {
  const sub = pos[0];
  if (sub === "add") {
    const file = pos[1];
    if (!file) throw new Error(USAGE);
    const text = readFileSync(file, "utf8");
    const d = await describeSshPrivateKey(text); // refuses passphrase and PEM keys with the way out
    const title = typeof flags.title === "string" ? flags.title : d.comment || file.replace(/^.*[\\/]/, "");
    const { client } = await unlocked();
    try {
      const id = newId();
      await client.putItem(id, 0, { title, kind: "ssh", ssh_private_key: text.trim() + "\n", ssh_public_key: d.publicKey, ssh_fingerprint: d.fingerprint });
      stdout.write(`Added ${id}  ${title}  ${d.fingerprint}\nYou can now delete ${file} (keep a backup elsewhere if you need one).\n`);
    } finally {
      client.lock();
    }
    return;
  }
  if (sub === "new") {
    const title = pos[1];
    if (!title) throw new Error(USAGE);
    const k = await generateSshKey(title);
    const { client } = await unlocked();
    try {
      const id = newId();
      await client.putItem(id, 0, { title, kind: "ssh", ssh_private_key: k.privateKey, ssh_public_key: k.publicKey, ssh_fingerprint: k.fingerprint });
      stdout.write(`Added ${id}  ${title}  ${k.fingerprint}\n\nPublic key (add it to GitHub, a server's authorized_keys, …):\n\n${k.publicKey}\n`);
    } finally {
      client.lock();
    }
    return;
  }
  if (sub === "agent") {
    const q = (pos[1] ?? "").toLowerCase();
    const { client } = await unlocked();
    const keys: AgentKey[] = [];
    try {
      for (const it of await liveItems(client)) {
        const b = it.body!;
        if (b.kind !== "ssh" || typeof b.ssh_private_key !== "string" || !b.ssh_private_key) continue;
        if (q && !b.title.toLowerCase().includes(q)) continue;
        try {
          const key = parseSshPrivateKey(b.ssh_private_key);
          keys.push({ key, label: key.comment || b.title });
        } catch (e) {
          stderr.write(`skipped ${b.title}: ${(e as Error).message}\n`);
        }
      }
    } finally {
      client.lock();
    }
    if (!keys.length) throw new Error(q ? `no SSH key matches "${pos[1]}"` : "no SSH keys in the vault (cap ssh add <keyfile> or cap ssh new <title>)");
    const path = typeof flags.socket === "string" ? flags.socket : defaultAgentPath(homedir());
    if (process.platform !== "win32") mkdirSync(DIR, { recursive: true, mode: 0o700 });
    await serveAgent(keys, path, (label) => stderr.write(`${new Date().toLocaleTimeString()}  signed with ${label}\n`));
    const set =
      process.platform === "win32"
        ? `$env:SSH_AUTH_SOCK = "${path}"   (PowerShell)\n  set SSH_AUTH_SOCK=${path}        (cmd)`
        : `export SSH_AUTH_SOCK=${path}`;
    stdout.write(
      `SSH agent running with ${keys.length} key${keys.length === 1 ? "" : "s"}: ${keys.map((k) => k.label).join(", ")}\n\nIn another terminal:\n\n  ${set}\n\nCtrl+C stops the agent and forgets the keys.\n`,
    );
    if (process.platform === "win32") stdout.write("If the Windows OpenSSH agent service is running, stop it first (Stop-Service ssh-agent) or use --socket.\n");
    return;
  }
  throw new Error(USAGE);
}

main().catch((e: unknown) => {
  stderr.write(`cap: ${describeError(e)}\n`);
  process.exitCode = 1;
});
