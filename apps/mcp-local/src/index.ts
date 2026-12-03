#!/usr/bin/env node
// cap-mcp — local MCP server (stdio) for CAP SECURITY.
// Reads only {server, email, token} from ~/.cap/session.json (written by `cap login`).
// stdout carries the MCP protocol; operational messages go to stderr and never contain secrets.
//
// Flags:
//   --no-open        do not open the confirmation page in the browser (the URL is still returned)
//   --wait SECONDS   how long unlock/reveal wait for the user before returning the URL (default 45)
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createCapMcp } from "./server.ts";
import type { Session } from "./vault.ts";

const SESSION_FILE = join(homedir(), ".cap", "session.json");
const DK_FILE = join(homedir(), ".cap", "devicekeys.json");

/** Device keys written by `cap login`; read only. */
const deviceKeys = {
  get(email: string): string | null {
    try {
      return (JSON.parse(readFileSync(DK_FILE, "utf8")) as Record<string, string>)[email.trim().toLowerCase()] ?? null;
    } catch {
      return null;
    }
  },
  set() {},
  remove() {},
};

function loadSession(): Session | null {
  try {
    const s = JSON.parse(readFileSync(SESSION_FILE, "utf8")) as Partial<Session>;
    return typeof s.server === "string" && typeof s.email === "string" && typeof s.token === "string"
      ? { server: s.server, email: s.email, token: s.token, deviceKeys }
      : null;
  } catch {
    return null;
  }
}

const argv = process.argv.slice(2);
const waitIdx = argv.indexOf("--wait");
const waitSec = waitIdx >= 0 ? Number(argv[waitIdx + 1]) : 45;
const open = !argv.includes("--no-open");

const cap = createCapMcp({
  loadSession,
  openBrowser: open,
  // Only wait when the page opens by itself; otherwise the user needs the URL right away.
  confirmWaitMs: open && Number.isFinite(waitSec) && waitSec > 0 ? Math.min(waitSec, 55) * 1000 : 0,
});

await cap.server.connect(new StdioServerTransport());
process.stderr.write("CAP SECURITY local MCP ready (vault locked)\n");

const shutdown = () => {
  cap.close().finally(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
process.stdin.on("close", shutdown);
