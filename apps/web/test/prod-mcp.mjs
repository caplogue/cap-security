// Production run-through: remote MCP (#3368 / 点検 E-2 ②).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-mcp.mjs
//
// A throwaway account makes a read-only token on Security → AI agent access (with its master password,
// as a person does), then from outside the browser: POST /mcp initialize, tools/list (no create_alias for
// a read token), tools/call vault_health (the one item is counted) and list_aliases; a made-up token is
// 401; the token is revoked from the screen and is 401 at once; the account deletes itself.
// The remote MCP has no item search (the server cannot read titles): vault_health stands for "search".
import { base, chromium, cleanup, deleteSelf, finish, ok, register } from "./prod-lib.mjs";

const problems = [];
const rpc = async (token, method, params = {}, id = 1) => {
  const r = await fetch(base + "/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  return { status: r.status, body: await r.json().catch(() => null) };
};
const browser = await chromium.launch();
const acct = {};
let token = "";
try {
  await register(browser, "prodmcp", problems, acct);
  const p = acct.page;
  await p.goto(base + "/security/agents");
  await p.getByTestId("mcp-tokens").waitFor({ timeout: 60_000 });
  await p.locator('input[name="mcp-token-name"]').fill("prod-mcp check");
  await p.locator('select[name="mcp-token-days"]').selectOption("7");
  await p.locator('select[name="mcp-token-scope"]').selectOption("read");
  await p.locator('input[name="mcp-master"]').fill(acct.master);
  await p.getByRole("button", { name: "Create token" }).click();
  await p.getByTestId("mcp-token").waitFor({ timeout: 90_000 });
  token = ((await p.getByTestId("mcp-token").textContent()) ?? "").trim();
  ok(/^capmcp_[\w-]{20,}$/.test(token), "mcp: a read-only token is made on AI agent access (shown once)");
  ok(await p.getByTestId("mcp-tokens").getByText("prod-mcp check").waitFor({ timeout: 30_000 }).then(() => true, () => false), "mcp: the token is in the list");

  // #4298 / #4377: "Connect an AI" shows how to install cap and cap-mcp (4 lines from source in #4298, one npm line since #4380) and the link to the guide, at a desktop and a phone width
  for (const w of [1280, 390]) {
    await p.setViewportSize({ width: w, height: 900 });
    await p.goto(base + "/security/ai");
    const box = p.getByTestId("ai-install");
    const shown = await box.waitFor({ timeout: 60_000 }).then(() => true, () => false);
    const lines = shown ? ((await box.textContent()) ?? "").split("\n").filter((l) => l.trim()) : [];
    const guide = await p.getByTestId("ai-connect").locator('a[href$="/ai/setup/"]').isVisible().catch(() => false);
    const wide = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(shown && lines.length >= 1 && /^(npm install|git clone) /.test(lines[0]) && guide && wide <= 0, `mcp: Connect an AI shows the install lines and the guide link at ${w}px (lines ${lines.length}, guide ${guide}, overflow ${wide})`);
  }
  await p.setViewportSize({ width: 1280, height: 900 });
  await p.goto(base + "/security/agents"); // back to the list: the token is revoked from it below
  await p.getByTestId("mcp-tokens").getByText("prod-mcp check").waitFor({ timeout: 60_000 });

  const init = await rpc(token, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "prod-mcp", version: "1" } });
  ok(init.status === 200 && !!init.body?.result?.serverInfo, `mcp: initialize answers (${init.status} ${init.body?.result?.serverInfo?.name ?? init.body?.error?.message ?? ""})`);
  // #5426: the service's icons in serverInfo are this vault's own icon-512 / icon-192
  const icons = (init.body?.result?.serverInfo?.icons ?? []).map((x) => x?.src);
  ok(icons.length === 2 && [512, 192].every((n) => icons.includes(`${new URL(base).origin}/icon-${n}.png`)), `mcp: serverInfo.icons are this vault's icon-512 and icon-192 (${icons.join(" ")})`);
  const tools = await rpc(token, "tools/list", {}, 2);
  const names = (tools.body?.result?.tools ?? []).map((t) => t.name);
  ok(tools.status === 200 && names.includes("vault_health") && !names.includes("create_alias"), `mcp: tools/list for a read token (${names.join(", ")})`);
  // #4298 / #4377: every tool carries a title, at the top and in annotations.title (older apps read the latter)
  const untitled = (tools.body?.result?.tools ?? []).filter((t) => !t.title || t.annotations?.title !== t.title).map((t) => t.name);
  ok(names.length > 0 && untitled.length === 0, `mcp: every tool has title and annotations.title (${untitled.join(", ") || "all " + names.length})`);
  const health = await rpc(token, "tools/call", { name: "vault_health", arguments: {} }, 3);
  const text = JSON.stringify(health.body?.result ?? health.body?.error ?? null);
  ok(health.status === 200 && !health.body?.result?.isError && /\b1\b/.test(text), `mcp: tools/call vault_health counts the one item (${text.slice(0, 160)})`);
  const aliases = await rpc(token, "tools/call", { name: "list_aliases", arguments: {} }, 4);
  ok(aliases.status === 200 && !!aliases.body?.result, `mcp: tools/call list_aliases answers (${aliases.status})`);
  const fake = await rpc(`capmcp_${"A".repeat(43)}`, "tools/list");
  ok(fake.status === 401, `mcp: a made-up token is refused (${fake.status})`);

  const row = p.getByTestId("mcp-tokens").locator("li").filter({ hasText: "prod-mcp check" });
  await row.getByRole("button", { name: "Revoke" }).click();
  await p.getByTestId("mcp-tokens").getByText("No tokens.").waitFor({ timeout: 30_000 });
  const gone = await rpc(token, "tools/list", {}, 5);
  ok(gone.status === 401, `mcp: the revoked token is refused at once (${gone.status})`);
  token = "";

  await deleteSelf(acct);
  ok(true, "mcp: the throwaway account deleted itself (its tokens with it)");
  const bad = problems.filter((x) => !/status of 401/.test(x));
  ok(bad.length === 0, `mcp: no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `mcp: ${String(e?.message ?? e).split("\n")[0]}`);
  console.log(`problems so far: ${problems.join(" | ") || "none"}`);
} finally {
  // deleting the account removes its tokens (mcp_token rows go with the account)
  await cleanup(acct);
  await browser.close();
}
finish();
