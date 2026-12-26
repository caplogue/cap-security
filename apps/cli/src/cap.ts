#!/usr/bin/env node
// cap — minimal CLI for a CAP SECURITY server.
// Stores {server, email, tor} in ~/.cap/session.json and the session token and
// device keys in the OS credential store (audit T-32, @cap/core/securestore).
// The master password and all vault keys stay in memory for one command.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { stdin, stdout, stderr } from "node:process";
import { CapClient, DeviceKeyRequired, parseServiceToken, type DeviceKeyStore, auditLabel, auditPasswords, DEFAULT_KDF, type ExportKind, type ItemBody, buildExport, checkServerUrl, type DuplicateMode, DUPLICATE_MODES, generatePassword, parseTotp, totpCode, totpUri, importNeedsPassword, itemKey, maskCardNumber, newId, readImport, describeSshPrivateKey, generateSshKey, parseSshPrivateKey, parseEnvText, masterPasswordProblem, masterPasswordMessage, checkMasterPasswordBreached, BREACHED_MESSAGE } from "@cap/core";
import { type TorSettings, torFetch, torSettings } from "@cap/core/tor";
import { SecureStoreUnavailable, capStore } from "@cap/core/securestore";
import { sessionKeyFromStore, sessionKeyToStore } from "@cap/core/proof";
import { type AgentKey, defaultAgentPath, serveAgent, terminalConfirm } from "./sshagent.ts";
import { approveMessage } from "./approve.ts";
import { describeError } from "./errors.ts";
import { fileManifestSeqs } from "./manifests.ts";
import { envCommand, injectCommand, readCommand, runCommand } from "./envcmd.ts";
import { relayCommand } from "./relay.ts";
import { processIo, secretArg, secretOption } from "./secretarg.ts";
import { machineToken, readMachine, removeMachine, writeMachine } from "./machine.ts";
import { exportFormat, importReport, plaintextWarning } from "./transfer.ts";
import { mcpCommand } from "./aimcp.ts";
import { loanCommand } from "./loan.ts";
import { timingStage, watchTiming } from "./timing.ts";

const DIR = join(homedir(), ".cap");
/** Session file (no token) + token and device keys in the OS credential store. */
const store = capStore({ dir: DIR, warn: (m) => stderr.write(`warning: ${m}\n`) });
const FILE = store.sessionFile;

/** --tor or CAP_TOR=1 on this command line (a saved session may also ask for Tor). */
let torAsked = false;
/** #3355: the command being run (named in the CAP_TIMING line). */
let currentCommand = "";

/** Tor for this server: asked now, kept by the session that logged in through Tor, or a .onion server. */
function torFor(server: string, saved: Saved | null = null): TorSettings | null {
  return torSettings(torAsked || (saved?.tor === true && saved.server === server), server);
}

/**
 * A client that keeps device keys in the OS credential store and, when Tor is
 * wanted, sends every request through Tor's SOCKS port (never directly).
 */
async function newClient(server: string, token?: string, saved: Saved | null = null): Promise<CapClient> {
  const c = new CapClient(server, token);
  // 監査 T-59: a new sign-in is bound to this computer; the private key goes to the OS credential store with
  // the token (saveLogin), and a kept session signs every request with it
  c.bindSessions = true;
  c.storableSessionKeys = true;
  if (token && saved?.proof) c.sessionKey = await sessionKeyFromStore(saved.proof);
  c.deviceKeys = store.deviceKeys;
  // ASVS V7.2.4 (#1476): the saved token is shared with the local MCP; an unlock here is a local decryption
  c.renewOnUnlock = false;
  // 監査 T-10: what this computer verified survives from one command to the next
  c.manifestSeqs = fileManifestSeqs(DIR, c.baseUrl);
  const tor = torFor(server, saved);
  if (tor) c.fetch = torFetch(tor);
  // #3355: CAP_TIMING=1 prints each step's time on stderr when the command ends
  watchTiming(c, currentCommand);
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
  /** the private key the session is bound to (監査 T-59), from the OS credential store */
  proof?: string;
  /** logged in through Tor (v0.40): every later command goes through Tor too */
  tor?: true;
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
  cap register <email> [--server URL] [--invite CODE] [--sso] [--tor] [--device-key]
  cap login <email> [--server URL] [--sso] [--tor]
  cap ls [query]
  cap add <title> [--user NAME] [--url URL] [--password [-] | --generate [LEN]] [--totp URI-OR-KEY]
                                     --password alone asks for it without echo; --password - reads it
                                     from standard input (a value after --password is refused)
  cap add … [--vault ID]             into a shared vault (cap vaults lists them)
  cap edit <id-or-title> [--title T] [--user NAME] [--url URL] [--password [-] | --generate [LEN]] [--totp URI-OR-KEY]
  cap rm <id-or-title>               move the item to the trash
  cap vaults                         the vaults you (or the service account) can open
  cap vaults new                     make a shared vault owned by you (prints its id)
  cap loan list [--vault ID]         your requests and loans, the vaults your company lends (Business)
  cap loan request <vault> --reason TEXT [--min MINUTES]
  cap loan approve <id> --vault ID --code CONTACT_CODE
  cap loan return <id>               end a loan now (borrower or owner)
  cap get <id-or-title> [--show]
  cap totp <id-or-title>            current two-step code and seconds left
  cap totp set <id-or-title> [-]     store the otpauth:// URI or setup key, typed without echo
                                     (or - : read from standard input)
  cap export [--format encrypted|json|csv|cxf] [--out FILE] [--yes-plaintext]
  cap import <FILE> [--duplicates skip|replace|keep]
  cap ssh add <KEYFILE> [--title T]  store an existing OpenSSH private key
  cap ssh new <title>                make an Ed25519 key in the vault, print its public key
  cap ssh agent [query] [--socket PATH]
                                     serve the vault's SSH keys to ssh, git and scp
  cap env <title> [--show]           the variables of an environment variables item
  cap env --names [query]            "<title><TAB><NAME>" for every env item (names only, no values)
  cap env set <title> NAME…          add or change variables, each value typed without echo
                                     (makes the item if needed; NAME=value is refused)
  cap env import <title> <.env|->    read variables from a .env file or standard input
                                     (set and import take --vault ID to make a new item in a shared vault)
  cap env unset <title> NAME…
  cap run [--env TITLE[,TITLE…]] -- <command> [args…]
                                     start a program with the variables; any variable whose
                                     value is cap://<item>/<field> gets the value it points at
  cap relay --env TITLE[,TITLE…] --allow HOST[,HOST…] [--port N] -- <command> [args…]
                                     start a program that never holds the values: it gets stand-ins, and a
                                     relay on 127.0.0.1 puts the real value into request headers toward the
                                     --allow hosts only (the program calls $CAPRELAY_URL/<host>/<path>)
  cap inject <template|-> [--out FILE [--force]] [--names]
                                     fill every {{ cap://<item>/<field> }} in a template; {{ cap-all://<title
                                     prefix>/<NAME> }} becomes {title: value} JSON; --names puts the names list
                                     (as cap env --names) and a NUL line first (one unlock for both)
  cap read cap://<item>/<field>      print one value (field: password, username, otp, a variable…)
  cap audit
  cap service ls                     service accounts you made, with their vaults
  cap service create <name> --vault <id>[:read|:write][,…] [--days N]
                                     a token that opens only those vaults (shown once)
  cap service grant <sa> <vault> [read|write]   give it one more vault (or change the role)
  cap service revoke <sa> <vault>    take a vault away (the vault gets a new key)
  cap service rm <sa>                delete it (every vault it held gets a new key)
  cap machine add <vault id> <name> [--days N]
                                     a machine key for this computer: reads that one shared vault,
                                     never writes; its token goes to the OS credential store and
                                     ~/.cap/machine.json names the vault (no secret in it)
  cap machine ls                     your machine keys: vault, last used (when and from where)
  cap machine rm <id>                revoke it (its next request is refused; the vault gets a new key)
  cap machine export <id>            print its token as one line for CAP_MACHINE_TOKEN (a cloud job)
  cap mcp [status]                   how the AI (local MCP, cap-mcp) writes: approve each write or automatic
  cap mcp setup --write approve      each add/change by the AI asks for the master password on a local page
  cap mcp setup --write auto --vault <id>[,…] [--name LABEL] [--days N]
                                     the AI writes only those shared vaults without asking (a service account)
  cap mcp off                        back to approve each write (deletes the AI's service account)
                                     setup prints the MCP settings to paste
  cap passwd                        change the master password (signs out other devices, removes MCP tokens)
  cap logout

The master password is read from the terminal (or CAP_PASSWORD for scripting).
With CAP_SERVICE_TOKEN set (a service account's token, from cap service create or the web vault), every
command signs in with it instead: no master password, only the vaults given to it, nothing saved here.
register, login, passwd, export, import and service are not available that way.
With ~/.cap/machine.json (cap machine add) or CAP_MACHINE_TOKEN set, cap read, cap run and cap inject use the
machine key the same way: no master password, its one vault, read only. CAP_MACHINE_TOKEN applies to every command.
If the account uses a device key, it is asked once (or CAP_DEVICE_KEY) and kept in the OS credential store (Windows Credential Manager, macOS Keychain, Linux Secret Service), as is the session token.
The server URL comes from --server, CAP_SERVER, or the saved session.
CAP_TIMING=1 prints, when the command ends, one line on stderr with the time of each step (prelogin, kdf, login,
vaults, sync …) in ms: no email, token, id or value is in it.
--tor (or CAP_TOR=1) sends everything through the local Tor (SOCKS5 127.0.0.1:9050, or
CAP_TOR_SOCKS=host:port; Tor Browser uses 127.0.0.1:9150). Tor resolves the server's name.
A login through Tor is remembered: later commands use Tor too. A .onion server always uses Tor.
If Tor cannot be reached the command stops; it never falls back to a direct connection.
On a server with SIGNUP=invite, pass the code from the admin with --invite (or CAP_INVITE).
On a server with company sign-in, --sso prints a link: sign in there with the company account
and paste the code it shows (or CAP_SSO_CODE). A code used by register also works for the next login.
export asks for the master password again and writes every item of every vault.
The default format is encrypted (an export password, or CAP_EXPORT_PASSWORD);
json, csv and cxf are in clear and need --yes-plaintext or a typed confirmation
(cxf = the FIDO Credential Exchange Format, passkeys with their private keys included).
import reads a file from Bitwarden (JSON/CSV), 1Password (1PUX/CSV), Chrome, Edge,
Firefox, Safari (CSV), a Credential Exchange (CXF) file or a CAP SECURITY export into the personal vault. Items with the
same URL and username as one already there are skipped by default (--duplicates).
ssh agent keeps the keys in memory only and asks on its terminal before every signature
("Sign with <key>? [y/N/a]": a = that key without asking for 5 minutes; no answer in 30 s or
no terminal = refused). RSA keys sign with SHA-2 only (ssh-rsa / SHA-1 requests are refused).
Stop it with Ctrl+C.
Point ssh at it with SSH_AUTH_SOCK (the command prints the value to use).
audit lists leaked (Have I Been Pwned, only the first 5 characters of each SHA-1 are sent),
reused and weak passwords; a lookup that fails shows "leak check: unknown", never safe.
In cap://<item>/<field>, <item> is an id from cap ls or a title (write a space as %20).
cap run writes nothing to disk and passes no CAP_… variable (CAP_PASSWORD, CAP_DEVICE_KEY…) on to the program.
Secrets are never taken as command-line values (they stay in the shell history and the process list).`;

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
  return store.load();
}

/** Refuses (SecureStoreUnavailable) rather than writing the token to a file. */
function save(s: Saved) {
  store.save(s);
}

/** Moves a token / device keys written by an older version into the OS store (once). */
function migrateLegacy() {
  try {
    const m = store.migrateLegacy();
    if (m.token || m.deviceKeys) stderr.write(`Moved ${m.token ? "the session token" : ""}${m.token && m.deviceKeys ? " and " : ""}${m.deviceKeys ? `${m.deviceKeys} device key(s)` : ""} into the OS credential store.\n`);
  } catch (e) {
    if (!(e instanceof SecureStoreUnavailable)) throw e;
    // left as is; load() still reads an old token and says so
  }
}

/** Read the master password without echoing it (or CAP_PASSWORD). */
function askHidden(prompt: string): Promise<string> {
  if (process.env.CAP_PASSWORD) return Promise.resolve(process.env.CAP_PASSWORD);
  if (!stdin.isTTY) throw new Error("no terminal to read the master password from (set CAP_PASSWORD for scripting)");
  return readHidden(prompt);
}

/** A secret other than the master password, typed without echo (監査 T-33; never CAP_PASSWORD). */
function askSecret(prompt: string): Promise<string> {
  if (!stdin.isTTY) return Promise.reject(new Error("no terminal to type the secret on: give - and pipe it to standard input"));
  return readHidden(prompt);
}

function readHidden(prompt: string): Promise<string> {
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

/**
 * CAP_SERVICE_TOKEN (v1.1): a service account's token. Every command then signs in with it, opens only
 * the vaults its owner gave it and asks for no master password; nothing is saved on this computer, and
 * the session it opens is closed when the command ends.
 */
const serviceToken = () => (process.env.CAP_SERVICE_TOKEN ?? "").trim() || null;

/** #1628: this command only reads values (cap read, run, inject): ~/.cap/machine.json may sign it in. */
let readingCommand = false;
/** A service account or machine key token for this command, or null (sign in as the person). */
const robotToken = () => serviceToken() ?? machineToken({ dir: DIR, env: process.env, reading: readingCommand, tokens: () => store.machineTokens });

async function serviceClient(token: string): Promise<{ client: CapClient; saved: Saved }> {
  const server = checkServerUrl(process.env.CAP_SERVER || parseServiceToken(token).server);
  const client = await newClient(server);
  await client.loginService(token);
  // the session ends with the command (its logout is in the audit log); #3359: timed for CAP_TIMING
  process.once("beforeExit", () => {
    const t0 = performance.now();
    void client
      .logout()
      .catch(() => {})
      .finally(() => timingStage("logout", performance.now() - t0));
  });
  return { client, saved: { server, email: "", token: "" } };
}

async function unlocked(): Promise<{ client: CapClient; saved: Saved }> {
  const sa = robotToken();
  if (sa) return serviceClient(sa);
  const saved = load();
  if (!saved) throw new Error("not logged in: run `cap login <email>`");
  const client = await newClient(saved.server, saved.token, saved);
  const pw = await askHidden("Master password: ");
  await withDeviceKey(client, saved.email, () => client.unlock(saved.email, pw));
  // #3353: the unlock no longer waits for a due rotation of a shared vault; a command still does it (best effort)
  await client.rotateDue();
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

/** The new master password for `cap passwd` (CAP_NEW_PASSWORD for scripting; never CAP_PASSWORD, the current one). */
function askNewMaster(prompt: string): Promise<string> {
  if (process.env.CAP_NEW_PASSWORD) return Promise.resolve(process.env.CAP_NEW_PASSWORD);
  if (!stdin.isTTY) throw new Error("no terminal to read the new master password from (set CAP_NEW_PASSWORD for scripting)");
  return readHidden(prompt);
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

/** An item by its ref (cap ls) or its title (case ignored); a title found in two places is refused. */
function findItem<T extends { vault_id: string; id: string; body: ItemBody | null }>(items: T[], personal: string | null, key: string): T {
  const byRef = items.find((i) => refOf(personal, i) === key);
  if (byRef) return byRef;
  const byTitle = items.filter((i) => i.body!.title.toLowerCase() === key.toLowerCase());
  if (byTitle.length > 1) throw new Error(`${byTitle.length} items are called "${key}": use the id from cap ls`);
  if (!byTitle[0]) throw new Error("not found");
  return byTitle[0];
}

/** --vault ID: a vault this account (or service account) can open. Absent: the default (personal, or the first writable). */
function vaultFlag(client: CapClient, flags: Record<string, string | true>): string | undefined {
  if (flags.vault === undefined) return undefined;
  const id = typeof flags.vault === "string" ? flags.vault : "";
  if (!client.vaults().some((v) => v.id === id)) throw new Error("unknown vault: see cap vaults");
  return id;
}

/** Commands a service account cannot run: they need the master password or touch the whole account. */
const NOT_FOR_SERVICE = new Set(["register", "login", "passwd", "export", "import", "service", "machine", "mcp", "loan"]);

async function main() {
  const [cmd, ...all] = process.argv.slice(2);
  currentCommand = cmd ?? "";
  // --tor is a switch: take it out before parsing (so "--tor you@example.com" keeps the email),
  // but never from a program's own arguments after "--" (cap run).
  const end = all.indexOf("--");
  const own = end < 0 ? all : all.slice(0, end);
  torAsked = own.includes("--tor") || /^(1|true|yes|on)$/i.test(process.env.CAP_TOR ?? "");
  const rest = [...own.filter((a) => a !== "--tor"), ...(end < 0 ? [] : all.slice(end))];
  if (cmd && cmd !== "help" && cmd !== "--help") migrateLegacy();
  // env --names only lists titles and variable names (no values): a machine key may answer it too
  // (2026-12-18 #1633: a script lists the names with it before cap inject; without this it asked for the master password)
  readingCommand = cmd === "read" || cmd === "run" || cmd === "relay" || cmd === "inject" || (cmd === "env" && own.includes("--names"));
  const io = processIo(askSecret);
  const envDeps = { unlocked, liveItems, usage: USAGE, io };
  // the program's own arguments (after --) are not ours to parse
  if (cmd === "run") {
    process.exitCode = await runCommand(rest, envDeps);
    return;
  }
  if (cmd === "relay") {
    process.exitCode = await relayCommand(rest, envDeps);
    return;
  }
  const { pos, flags } = parseArgs(rest);
  if (serviceToken() && cmd && NOT_FOR_SERVICE.has(cmd)) throw new Error(`cap ${cmd} is not available with CAP_SERVICE_TOKEN`);
  if ((process.env.CAP_MACHINE_TOKEN ?? "").trim() && cmd && NOT_FOR_SERVICE.has(cmd)) throw new Error(`cap ${cmd} is not available with CAP_MACHINE_TOKEN`);

  switch (cmd) {
    case "register": {
      const email = pos[0];
      if (!email) throw new Error(USAGE);
      const client = await newClient(serverFrom(flags, load()));
      const pw = await askHidden("New master password: ");
      if (!process.env.CAP_PASSWORD && pw !== (await askHidden("Repeat master password: "))) throw new Error("passwords do not match");
      // ASVS V6.2.4・V6.2.11・V6.2.12 (#1467): common, context-only and breached passwords are refused
      const weak = masterPasswordProblem(pw, email);
      if (weak) throw new Error(masterPasswordMessage(weak));
      // over --tor the HIBP lookup would go out directly, so it is skipped (same as a failed lookup)
      const breached = torAsked ? "unknown" : await checkMasterPasswordBreached(pw);
      if (breached === "breached") throw new Error(BREACHED_MESSAGE);
      if (breached === "unknown") process.stderr.write("warning: could not check the password against known breaches (offline?); continuing\n");
      const invite = typeof flags.invite === "string" ? flags.invite : process.env.CAP_INVITE || undefined;
      const ssoTicket = flags.sso ? await ssoCode(client) : undefined;
      // audit T-12: off by default here (the web turns it on): who moves the key between devices is the user's call
      const { recoveryCode, deviceKey } = await client.register(email, pw, DEFAULT_KDF, invite, ssoTicket, undefined, { deviceKey: flags["device-key"] === true });
      stdout.write(`Account created.\n\nRecovery code (shown once, store it offline):\n\n  ${recoveryCode}\n\n`);
      if (deviceKey) stdout.write(`Device key (kept on this computer; every other device asks for it once, store it with the recovery code):\n\n  ${deviceKey}\n\n`);
      return;
    }
    case "login": {
      const email = pos[0];
      if (!email) throw new Error(USAGE);
      const server = serverFrom(flags, load());
      const client = await newClient(server);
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
          stdout.write(approveMessage(step.approveUrl, step.match));
          return step.poll();
        },
      }));
      // #3353: a shared vault due a rotation is rotated before the keys leave memory (best effort)
      await client.rotateDue();
      const proof = client.sessionKey ? await sessionKeyToStore(client.sessionKey) : undefined;
      save({ server, email, token: client.token!, ...(torFor(server) ? { tor: true } : {}), ...(proof ? { proof } : {}) });
      client.lock();
      stdout.write(`Logged in as ${email}. Server and email saved to ${FILE}; the token is in the OS credential store.\n`);
      return;
    }
    case "passwd": {
      // ASVS V6.2.2 (#1469): the current password unlocks (checked on this device), then the new one is checked
      // like at sign-up (#1467) and the vault key is re-wrapped. The server signs out every other session.
      const { client, saved } = await unlocked();
      try {
        const next = await askNewMaster("New master password: ");
        if (!process.env.CAP_NEW_PASSWORD && next !== (await askNewMaster("Repeat new master password: "))) throw new Error("passwords do not match");
        const weak = masterPasswordProblem(next, saved.email);
        if (weak) throw new Error(masterPasswordMessage(weak));
        const breached = torAsked || saved.tor ? "unknown" : await checkMasterPasswordBreached(next);
        if (breached === "breached") throw new Error(BREACHED_MESSAGE);
        if (breached === "unknown") stderr.write("warning: could not check the password against known breaches; continuing\n");
        await client.changePassword(next);
        stdout.write("Master password changed. Other devices were signed out and remote MCP tokens were removed; this session stays signed in.\n");
      } finally {
        client.lock();
      }
      return;
    }
    case "logout": {
      const saved = load();
      if (saved) {
        // through Tor when the session was; if Tor is down the token is only forgotten here
        (await newClient(saved.server, saved.token, saved)).logout().catch(() => {});
        store.remove();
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
      if (flags.password !== undefined && flags.generate) throw new Error("give --password or --generate, not both");
      // 監査 T-33: --password alone asks without echo, --password - reads standard input; a value is refused
      const password = flags.generate
        ? generatePassword({ length: typeof flags.generate === "string" ? Number(flags.generate) : 20 })
        : await secretOption("password", flags.password, io, "Password for the item: ");
      const body: ItemBody = { title };
      if (typeof flags.user === "string") body.username = flags.user;
      if (typeof flags.url === "string") body.url = flags.url;
      if (password) body.password = password;
      if (typeof flags.totp === "string") body.totp = totpUri(parseTotp(flags.totp));
      const { client } = await unlocked();
      try {
        const id = newId();
        await client.putItem(id, 0, body, vaultFlag(client, flags));
        stdout.write(`Added ${id}  ${title}${flags.generate ? "  (generated password stored)" : ""}\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "edit": {
      const key = pos[0];
      if (!key) throw new Error(USAGE);
      if (flags.password !== undefined && flags.generate) throw new Error("give --password or --generate, not both");
      const password = flags.generate
        ? generatePassword({ length: typeof flags.generate === "string" ? Number(flags.generate) : 20 })
        : await secretOption("password", flags.password, io, "New password for the item: ");
      const { client } = await unlocked();
      try {
        const hit = findItem(await liveItems(client), client.personalVaultId, key);
        const body: ItemBody = { ...hit.body! };
        if (typeof flags.title === "string") body.title = flags.title;
        if (typeof flags.user === "string") body.username = flags.user;
        if (typeof flags.url === "string") body.url = flags.url;
        if (password) body.password = password;
        if (typeof flags.totp === "string") body.totp = totpUri(parseTotp(flags.totp));
        if (JSON.stringify(body) === JSON.stringify(hit.body)) throw new Error("nothing to change: give --title, --user, --url, --password or --generate");
        const rev = await client.putItem(hit.id, hit.revision, body, hit.vault_id);
        stdout.write(`Changed ${refOf(client.personalVaultId, hit)}  ${body.title}  (revision ${rev})${flags.generate ? "  (new generated password stored)" : ""}\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "rm": {
      const key = pos[0];
      if (!key) throw new Error(USAGE);
      const { client } = await unlocked();
      try {
        const hit = findItem(await liveItems(client), client.personalVaultId, key);
        await client.deleteItem(hit.id, hit.revision, hit.vault_id);
        stdout.write(`Removed ${refOf(client.personalVaultId, hit)}  ${hit.body!.title}\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "vaults": {
      const { client } = await unlocked();
      try {
        if (pos[0] === "new") {
          // a shared vault owned by this account (no name: it is shown by its id; members are added in the web vault)
          stdout.write(`${await client.createSharedVault()}  shared  owner\n`);
          return;
        }
        for (const v of client.vaults()) stdout.write(`${v.id}  ${v.kind}  ${v.role}${v.id === client.personalVaultId ? "  (personal)" : ""}\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "loan": {
      // #3106: lending a shared vault read only for a while (src/loan.ts)
      const { client } = await unlocked();
      try {
        await loanCommand(pos, flags, { client, out: (t) => void stdout.write(t) });
      } finally {
        client.lock();
      }
      return;
    }
    case "service":
      await serviceCommand(pos, flags);
      return;
    case "mcp": {
      // #2329: the person chooses how the AI writes (approve each write / automatic)
      const { client, saved } = await unlocked();
      try {
        await mcpCommand(pos, flags, { client, email: saved.email, tor: torFor(saved.server, saved) !== null, askPassword: askHidden, out: (t) => void stdout.write(t) });
      } finally {
        client.lock();
      }
      return;
    }
    case "machine":
      await machineCommand(pos, flags);
      return;
    case "get": {
      const key = pos[0];
      if (!key) throw new Error(USAGE);
      const { client } = await unlocked();
      const items = await liveItems(client);
      const personal = client.personalVaultId; // read before lock() forgets it
      const ref = (i: (typeof items)[number]) => refOf(personal, i);
      client.lock();
      const hit = findItem(items, personal, key);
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
      if (!key) throw new Error(USAGE);
      // 監査 T-33: the URI / setup key is typed without echo or read from standard input ("-"), never an argument
      const raw = setting ? (await secretArg("otpauth:// URI or setup key", pos[2], io, "otpauth:// URI or setup key: ")).trim() : "";
      const spec = setting ? parseTotp(raw) : null;
      const { client } = await unlocked();
      try {
        const items = await liveItems(client);
        const personal = client.personalVaultId;
        const hit = items.find((i) => refOf(personal, i) === key) ?? items.find((i) => i.body!.title.toLowerCase() === key.toLowerCase());
        if (!hit) throw new Error("not found");
        if (spec) {
          await client.putItem(hit.id, hit.revision, { ...hit.body!, totp: /^otpauth:/i.test(raw) ? raw : totpUri(spec) }, hit.vault_id);
          stdout.write(`TOTP set on ${hit.body!.title}.\n`);
          return;
        }
        const t = hit.body!.totp;
        if (typeof t !== "string" || !t) throw new Error("this item has no TOTP secret (cap totp set <item>)");
        const r = await totpCode(t);
        stdout.write(`${r.code}  (${r.remaining} s left)\n`);
      } finally {
        client.lock();
      }
      return;
    }
    case "export": {
      const kind: ExportKind = exportFormat(flags.format);
      const warning = plaintextWarning(kind);
      if (warning && !flags["yes-plaintext"]) {
        stderr.write(warning);
        if ((await askLine('Type "plaintext" to continue: ')) !== "plaintext") throw new Error("export cancelled");
      }
      const saved = load();
      if (!saved) throw new Error("not logged in: run `cap login <email>`");
      const client = await newClient(saved.server, saved.token, saved);
      const master = await askHidden("Master password: ");
      await withDeviceKey(client, saved.email, () => client.unlock(saved.email, master));
      await client.rotateDue(); // #3353: as unlocked() does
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
        stdout.write(importReport(r, n, mode));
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

/** cap service …: the signed-in person makes and manages service accounts (tokens for CI, scripts, the local MCP). */
async function serviceCommand(pos: string[], flags: Record<string, string | true>) {
  const sub = pos[0];
  const { client, saved } = await unlocked();
  try {
    const name = (id: string) => id.slice(0, 6);
    if (sub === "ls" || sub === undefined) {
      const list = await client.serviceAccounts();
      if (!list.length) stdout.write("No service accounts. Make one with: cap service create <name> --vault <id>[:write]\n");
      for (const a of list) {
        const exp = a.expires_at ? new Date(a.expires_at).toISOString().slice(0, 10) : "never";
        const used = a.last_used_at ? new Date(a.last_used_at).toISOString().slice(0, 16).replace("T", " ") : "not yet";
        stdout.write(`${a.id}  ${a.name}  expires ${exp}  last used ${used}\n`);
        // #1818: one made before service accounts had a post-quantum key: its vault keys stay X25519-sealed
        if (a.pq === false) stdout.write(`    old key (X25519 only): make a new one with cap service create, then cap service rm ${a.id}\n`);
        for (const v of a.vaults) stdout.write(`    ${v.vault_id}  ${v.role}\n`);
      }
      return;
    }
    if (sub === "create") {
      const title = pos[1];
      // --vault ID[:read|:write], repeatable as a comma list: --vault A:write,B
      const spec = typeof flags.vault === "string" ? flags.vault : "";
      if (!title || !spec) throw new Error("usage: cap service create <name> --vault <id>[:read|:write][,<id>…] [--days N]");
      const vaults = spec.split(",").map((x) => {
        const [vaultId, role = "read"] = x.trim().split(":");
        if (!vaultId || (role !== "read" && role !== "write")) throw new Error(`--vault ${x}: give <id>, <id>:read or <id>:write`);
        return { vaultId, role: role as "read" | "write" };
      });
      const days = typeof flags.days === "string" ? Number(flags.days) : undefined;
      const pw = await askHidden("Master password (again, to make a service account): ");
      const r = await client.createServiceAccount(title, saved.email, pw, { vaults, ...(days ? { days } : {}) });
      stdout.write(
        `Service account ${r.id} (${title}) made.\n\nToken (shown once; store it in your CI secrets or an environment variable, never in a file you commit):\n\n  ${r.token}\n\n` +
          `Use it with:  CAP_SERVICE_TOKEN=<token> cap ls   (or the local MCP: CAP_SERVICE_TOKEN in its env)\n`,
      );
      return;
    }
    const id = pos[1];
    if (!id) throw new Error(USAGE);
    if (sub === "grant") {
      const vault = pos[2];
      const role = pos[3] ?? "read";
      if (!vault || (role !== "read" && role !== "write")) throw new Error("usage: cap service grant <service id> <vault id> [read|write]");
      await client.grantServiceAccount(id, vault, role);
      stdout.write(`Service account ${name(id)} can now ${role === "write" ? "read and write" : "read"} vault ${vault}.\n`);
      return;
    }
    if (sub === "revoke") {
      const vault = pos[2];
      if (!vault) throw new Error("usage: cap service revoke <service id> <vault id>");
      await client.revokeServiceVault(id, vault);
      stdout.write(`Vault ${vault} taken away from ${name(id)}; the vault has a new key.\n`);
      return;
    }
    if (sub === "rm") {
      await client.deleteServiceAccount(id);
      stdout.write(`Service account ${name(id)} deleted; every vault it could open has a new key.\n`);
      return;
    }
    throw new Error(USAGE);
  } finally {
    client.lock();
  }
}

/** cap machine …: the signed-in person makes and revokes machine keys (#1628). */
async function machineCommand(pos: string[], flags: Record<string, string | true>) {
  const sub = pos[0];
  if (sub === "export") {
    // the token was kept only on the computer that made the key; nothing to unlock
    const id = pos[1];
    if (!id) throw new Error("usage: cap machine export <id>");
    const t = store.machineTokens.get(id);
    if (!t) throw new Error(`no token for machine key ${id} on this computer (it is kept only where cap machine add ran)`);
    stderr.write("This line opens the vault (read only) for whoever has it: put it in the job's secret settings as CAP_MACHINE_TOKEN, never in a file you commit.\n");
    stdout.write(t + "\n");
    return;
  }
  const { client, saved } = await unlocked();
  try {
    if (sub === "ls" || sub === undefined) {
      const here = readMachine(DIR)?.machine;
      const list = (await client.serviceAccounts()).filter((a) => a.kind === "machine");
      if (!list.length) stdout.write("No machine keys. Make one with: cap machine add <vault id> <name>\n");
      for (const a of list) {
        const exp = a.expires_at ? new Date(a.expires_at).toISOString().slice(0, 10) : "never";
        const used = a.last_used_at ? `${new Date(a.last_used_at).toISOString().slice(0, 16).replace("T", " ")} from ${a.last_used_ip ?? "?"}` : "not yet";
        stdout.write(`${a.id}  ${a.name}  vault ${a.vaults[0]?.vault_id ?? "(none)"}  expires ${exp}  last used ${used}${a.id === here ? "  (this computer)" : ""}\n`);
      }
      return;
    }
    if (sub === "add") {
      const [given, title] = [pos[1], pos[2]];
      if (!given || !title) throw new Error("usage: cap machine add <vault id> <name> [--days N]");
      const prev = readMachine(DIR);
      if (prev) throw new Error(`this computer already has machine key ${prev.machine} (${prev.name}): cap machine rm ${prev.machine} first`);
      // the vault's id, or its first 6+ characters as the web vault shows them ("Shared vault abc123")
      const hits = client.vaults().filter((v) => v.kind === "shared" && (v.id === given || (given.length >= 6 && v.id.startsWith(given))));
      if (hits.length !== 1) throw new Error(hits.length ? `${hits.length} shared vaults start with ${given}: give more of the id` : "unknown shared vault: see cap vaults");
      const vault = hits[0]!.id;
      const days = typeof flags.days === "string" ? Number(flags.days) : MACHINE_DAYS;
      const pw = await askHidden("Master password (again, to make a machine key): ");
      const r = await client.createServiceAccount(title, saved.email, pw, { vaults: [{ vaultId: vault, role: "read" }], kind: "machine", days });
      try {
        store.machineTokens.set(r.id, r.token);
      } catch (e) {
        // no credential store: the key would be unusable here, so it does not stay on the server either
        await client.deleteServiceAccount(r.id).catch(() => {});
        throw e;
      }
      writeMachine(DIR, { vault, machine: r.id, name: title });
      stdout.write(
        `Machine key ${r.id} (${title}) made: reads vault ${vault}, never writes${r.expires_at ? `, until ${new Date(r.expires_at).toISOString().slice(0, 10)}` : ""}.\n` +
          `Its token is in the OS credential store; ${join(DIR, "machine.json")} names the vault.\n` +
          `cap read, cap run and cap inject on this computer now use it without a password. For a cloud job: cap machine export ${r.id}\n`,
      );
      return;
    }
    if (sub === "rm") {
      const id = pos[1];
      if (!id) throw new Error("usage: cap machine rm <id>");
      const sa = (await client.serviceAccounts()).find((a) => a.id === id && a.kind === "machine");
      if (!sa) throw new Error("unknown machine key: see cap machine ls");
      await client.deleteServiceAccount(id);
      store.machineTokens.remove(id);
      if (readMachine(DIR)?.machine === id) removeMachine(DIR);
      stdout.write(`Machine key ${id} revoked: its next request is refused, and its vault has a new key.\n`);
      return;
    }
    throw new Error(USAGE);
  } finally {
    client.lock();
  }
}

/** How long a machine key lives unless --days says otherwise (the server's longest). */
const MACHINE_DAYS = 365;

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
      await client.putItem(id, 0, { title, kind: "ssh", ssh_private_key: text.trim() + "\n", ssh_public_key: d.publicKey, ssh_fingerprint: d.fingerprint }, vaultFlag(client, flags));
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
      await client.putItem(id, 0, { title, kind: "ssh", ssh_private_key: k.privateKey, ssh_public_key: k.publicKey, ssh_fingerprint: k.fingerprint }, vaultFlag(client, flags));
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
    await serveAgent(keys, path, (label) => stderr.write(`${new Date().toLocaleTimeString()}  signed with ${label}\n`), terminalConfirm({ input: stdin, output: stderr }));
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
