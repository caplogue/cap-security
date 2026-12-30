// Runs the real-browser tests of the extension that need a vault (inline-ext-browser, save-offer-ext-browser,
// quick-lock-ext-browser) against a local one, so nobody has to start a server and make an account by hand:
//
//   node scripts/build.mjs && node test/with-local-vault.mjs test/quick-lock-ext-browser.mjs [more tests…] [--shots <dir>]
//
// It starts `wrangler dev --local` of apps/server on 127.0.0.1 with a temporary D1 (all migrations) and open
// sign-up, registers one new account per test (each test finds an empty vault), runs the tests one after another
// with CAP_E2E_SERVER / CAP_E2E_EMAIL / CAP_E2E_PASSWORD, then stops the server and removes the temporary folder.
// Nothing outside this machine is reached, and nothing is written into the repository.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { killTrees } from "../../server/test/procs.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

const args = process.argv.slice(2);
const shotsAt = args.indexOf("--shots");
const shots = shotsAt >= 0 ? args.splice(shotsAt, 2)[1] : null;
if (!args.length) {
  console.log("usage: node test/with-local-vault.mjs <test.mjs>… [--shots <dir>]");
  process.exit(2);
}

const persist = mkdtempSync(join(tmpdir(), "cap-extvault-"));
let child = null;
let failed = [];
try {
  execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
  const port = 24000 + Math.floor(Math.random() * 2000);
  // the operator's values of wrangler.jsonc are blanked: no mail, no Turnstile, no alias routing (as apps/web/test/first-screen.mjs)
  child = spawn(
    process.execPath,
    [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
      ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]),
      "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
    { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let log = "";
  child.stdout.on("data", (d) => (log = (log + d).slice(-20_000)));
  child.stderr.on("data", (d) => (log = (log + d).slice(-20_000)));
  const base = `http://localhost:${port}`;
  for (const deadline = Date.now() + 120_000; ; ) {
    try {
      if ((await fetch(`${base}/api/health`)).ok) break;
    } catch {}
    if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
    await new Promise((r) => setTimeout(r, 500));
  }
  console.log(`local vault: ${base}`);

  const core = await build({ stdin: { contents: 'export { CapClient } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
  const { CapClient } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);

  for (const [i, test] of args.entries()) {
    const email = `ext-${i}-${randomBytes(4).toString("hex")}@example.test`;
    const password = `Tq7-${randomBytes(12).toString("base64url")}`;
    await new CapClient(base).register(email, password);
    console.log(`\n===== ${test} =====`);
    const code = await new Promise((res) => {
      const t = spawn(process.execPath, [resolve(test), ...(shots ? [join(shots, test.replace(/^.*[\\/]/, "").replace(/\.mjs$/, ""))] : [])], {
        cwd: join(here, ".."),
        env: { ...process.env, CAP_E2E_SERVER: base, CAP_E2E_EMAIL: email, CAP_E2E_PASSWORD: password },
        stdio: "inherit",
      });
      t.on("exit", (c) => res(c ?? 1));
      t.on("error", () => res(1));
    });
    console.log(`===== ${test}: exit ${code} =====`);
    if (code !== 0) {
      failed.push(test);
      console.log(`--- the vault's last lines ---\n${log.slice(-3000)}`);
    }
  }
} finally {
  if (child) killTrees([child]);
  try {
    rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  } catch (e) {
    console.warn(`temp folder left: ${e.code}`);
  }
}
console.log(failed.length ? `\nfailed: ${failed.join(", ")}` : `\nwith-local-vault: ${args.length} test file(s) passed`);
process.exit(failed.length ? 1 : 0);
