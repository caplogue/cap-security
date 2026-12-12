// The approval window for a site's passkey request. Opened only by the
// background (windows.create), it talks over the same trusted UI port as the
// popup. It shows the site as the background read it from the tab URL, never
// as the page describes itself, and nothing is created or signed until the
// person presses the button here.
import { ext } from "./ext.ts";
import type { PasskeyPending, Request, Response } from "./protocol.ts";
import { UI_PORT } from "./protocol.ts";
import { startI18n } from "./i18n.ts";

startI18n();

const id = location.hash.slice(1);
const port = ext.runtime.connect({ name: UI_PORT });
let seq = 0;
const waiting = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();
port.onMessage.addListener((msg) => {
  const r = msg as Response;
  const w = waiting.get(r.seq);
  if (!w) return;
  waiting.delete(r.seq);
  if (r.ok) w.resolve(r.result);
  else w.reject(new Error(r.error));
});
function call<T>(req: Request): Promise<T> {
  const n = ++seq;
  return new Promise<T>((resolve, reject) => {
    waiting.set(n, { resolve: resolve as (v: unknown) => void, reject });
    port.postMessage({ seq: n, req });
  });
}

function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string | boolean> = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== false) el.setAttribute(k, v === true ? "" : v);
  el.append(...kids);
  return el;
}

const root = document.getElementById("app")!;
const status = h("p", { class: "status", role: "status" });
const say = (t: string, bad = false) => {
  status.textContent = t;
  status.classList.toggle("bad", bad);
};

async function decide(decision: "approve" | "deny" | "browser", item?: string, vault?: string) {
  say("");
  try {
    await call({ op: "pkDecide", id, decision, ...(item ? { item } : {}), ...(vault ? { vault } : {}) });
    window.close();
  } catch (e) {
    say(e instanceof Error ? e.message : String(e), true);
  }
}

function button(label: string, cls: string, on: () => void) {
  const b = h("button", { type: "button", class: cls }, label);
  b.addEventListener("click", on);
  return b;
}

async function render() {
  let p: PasskeyPending;
  try {
    p = await call<PasskeyPending>({ op: "pkPending", id });
  } catch (e) {
    root.replaceChildren(h("h1", {}, "CAP SECURITY"), h("p", { class: "status bad" }, e instanceof Error ? e.message : String(e)));
    return;
  }
  const site = h("p", { class: "site" }, h("strong", {}, p.rpId), p.origin !== `https://${p.rpId}` ? h("span", { class: "muted" }, ` (page: ${p.origin})`) : "");
  const title = h("h1", {}, p.kind === "create" ? "Save a passkey?" : "Sign in with a passkey?");
  const other = button("Use another passkey (browser or phone)", "ghost", () => void decide("browser"));
  const deny = button("Cancel", "ghost", () => void decide("deny"));

  if (!p.unlocked) {
    const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", placeholder: "Master password", required: true, autofocus: true });
    const form = h("form", {}, pw, h("button", { type: "submit" }, "Unlock"));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      say("Unlocking…");
      try {
        await call({ op: "unlock", password: pw.value });
        pw.value = "";
        await render();
      } catch (err) {
        say(err instanceof Error ? err.message : String(err), true);
      }
    });
    root.replaceChildren(h("h1", {}, "CAP SECURITY"), title, site, h("p", { class: "muted" }, "Unlock the vault to continue."), form, status, h("div", { class: "row" }, other, deny));
    pw.focus();
    return;
  }

  if (p.kind === "create") {
    // #1669: where to keep it. Only vaults this account may write to are listed; personal first (the default).
    if (!p.vaults.length) {
      root.replaceChildren(title, site, h("p", { class: "status bad" }, "None of your vaults can take a new passkey (read only)."), status, h("div", { class: "row" }, other, deny));
      return;
    }
    const pick = h("select", { name: "vault", "data-testid": "passkey-vault" }, ...p.vaults.map((v) => h("option", { value: v.id }, v.label)));
    const where =
      p.vaults.length > 1
        ? h("label", { class: "field" }, "Save to", pick)
        : h("p", { class: "muted" }, "Saved to: ", h("strong", {}, p.vaults[0]!.label));
    root.replaceChildren(
      title,
      site,
      h("p", {}, "Account: ", h("strong", {}, p.userName || "(no name)")),
      where,
      h("p", { class: "muted" }, "The passkey is kept encrypted in the vault and only used for this site. Everyone who can open a shared vault can use a passkey kept there."),
      button("Save passkey", "primary", () => void decide("approve", undefined, p.vaults.length > 1 ? pick.value : p.vaults[0]!.id)),
      status,
      h("div", { class: "row" }, other, deny),
    );
    return;
  }
  const list = h("ul", { class: "items" });
  for (const c of p.candidates) {
    const b = button(`${c.userName || "(no name)"} — ${c.title}`, "item", () => void decide("approve", c.id));
    b.append(h("span", { class: "vault" }, c.vault));
    list.append(h("li", {}, b));
  }
  root.replaceChildren(
    title,
    site,
    p.candidates.length ? list : h("p", { class: "muted" }, "No passkey for this site in your vault."),
    status,
    h("div", { class: "row" }, other, deny),
  );
}

void render();
