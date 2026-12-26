#!/usr/bin/env node
// cap-mcp — local MCP server (stdio) for CAP SECURITY.
// Reads {server, email, tor} from ~/.cap/session.json and the token and device keys
// from the OS credential store (written by `cap login`, audit T-32); read only.
// stdout carries the MCP protocol; operational messages go to stderr and never contain secrets.
//
// Flags:
//   --no-open        do not open the confirmation page in the browser (the URL is still returned)
//   --no-phone       do not also ask the owner's phone to approve unlock and fill (#2697, phone.ts)
//   --wait SECONDS   how long unlock/reveal wait for the user before returning the URL (default 45)
//   --secrets MODE   how secret values may leave (?984, #4522; policy.ts): confirm = list `reveal`, each time only
//                    after the master password on the local page / clipboard = `fill` only, the assistant never
//                    sees a value (default) / off = no value leaves at all (no reveal, no fill)
//   --allow-reveal   the older spelling of --secrets confirm. With CAP_SERVICE_TOKEN, confirm is held at clipboard.
//   --verify-audit   check the hash chain of ~/.cap/audit.log and exit (0 = intact, 1 = broken)
//   --tor            reach the server only through the local Tor (also CAP_TOR=1, CAP_TOR_SOCKS=host:port;
//                    a session saved by `cap login --tor` and a .onion server use Tor without it)
//
// CAP_SERVICE_TOKEN (v1.1): sign in with a service account token instead of the `cap login` session.
// Only the shared vaults the token was given are visible; adding, changing and fill show no confirmation
// page (the grant is the approval), delete_item asks on the local page, reveal is not available, and every
// use is still audited. CAP_SERVER overrides the server in the token.
import { homedir } from "node:os";
import { join } from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { SecureStoreUnavailable, capStore } from "@cap/core/securestore";
import { sessionKeyFromStore } from "@cap/core/proof";
import { torFetch, torSettings } from "@cap/core/tor";
import { parseServiceToken } from "@cap/core";
import { trimTrailing } from "@cap/core/encoding";
import { verify as verifyAudit } from "./auditlog.ts";
import { createCapMcp } from "./server.ts";
import { secretModeFromArgs } from "./policy.ts";
import type { Session } from "./vault.ts";

const store = capStore({ dir: join(homedir(), ".cap"), warn: (m) => process.stderr.write(`CAP SECURITY: ${m}\n`) });

/** Device keys written by `cap login`; read only here. */
const deviceKeys = {
  get: (email: string) => store.deviceKeys.get(email),
  set() {},
  remove() {},
};

const argv = process.argv.slice(2);

// --verify-audit: check the hash chain of ~/.cap/audit.log (audit T-31) and exit (0 ok, 1 broken)
if (argv.includes("--verify-audit")) {
  const r = verifyAudit(join(homedir(), ".cap"));
  process.stdout.write(
    r.ok
      ? `audit.log OK: ${r.chained} chained line(s)${r.legacy ? `, ${r.legacy} line(s) from before the chain` : ""}\n`
      : `audit.log BROKEN at line ${r.line}: ${r.reason}\n`,
  );
  process.exit(r.ok ? 0 : 1);
}

/** The service account session from CAP_SERVICE_TOKEN, or null when it is not set. Read once: the token does not change while running. */
function serviceSession(): Session | null {
  const token = process.env.CAP_SERVICE_TOKEN?.trim();
  if (!token) return null;
  const serverRaw = process.env.CAP_SERVER || parseServiceToken(token).server;
  const server = trimTrailing(serverRaw, "/");
  const u = new URL(server);
  if (u.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname) && !u.hostname.endsWith(".onion")) {
    throw new Error("CAP_SERVER must use https");
  }
  const tor = torSettings(argv.includes("--tor"), server);
  return { server, email: "service account", token: "", serviceToken: token, ...(tor ? { fetch: torFetch(tor) } : {}) };
}
const service = serviceSession();

function loadSession(): Session | null {
  if (service) return service;
  let s;
  try {
    s = store.load();
  } catch (e) {
    if (e instanceof SecureStoreUnavailable) {
      process.stderr.write(`CAP SECURITY: ${e.message}\n`);
      return null;
    }
    throw e;
  }
  if (!s) return null;
  // Throws on a bad CAP_TOR_SOCKS: better no vault than a request outside Tor.
  const tor = torSettings(argv.includes("--tor") || s.tor === true, s.server);
  return {
    server: s.server, email: s.email, token: s.token, deviceKeys, ...(tor ? { fetch: torFetch(tor) } : {}),
    ...(s.proof ? { sessionKey: sessionKeyFromStore(s.proof) } : {}),
  };
}
const waitIdx = argv.indexOf("--wait");
const waitSec = waitIdx >= 0 ? Number(argv[waitIdx + 1]) : 45;
const open = !argv.includes("--no-open");

const cap = createCapMcp({
  loadSession,
  openBrowser: open,
  ...(argv.includes("--no-phone") ? { phone: false as const } : {}),
  secretMode: secretModeFromArgs(argv, !!service),
  // Only wait when the page opens by itself; otherwise the user needs the URL right away.
  confirmWaitMs: open && Number.isFinite(waitSec) && waitSec > 0 ? Math.min(waitSec, 55) * 1000 : 0,
});

await cap.server.connect(new StdioServerTransport());
process.stderr.write(service ? "CAP SECURITY local MCP ready (service account)\n" : "CAP SECURITY local MCP ready (vault locked)\n");

const shutdown = () => {
  cap.close().finally(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
process.stdin.on("close", shutdown);
