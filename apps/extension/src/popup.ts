// Popup. Talks to the background over one Port; builds the DOM with
// textContent only (no innerHTML, Trusted Types enforced by the CSP).
import { CLIPBOARD_CLEAR_MS, GENERATE_LENGTH } from "./config.ts";
import { ext } from "./ext.ts";
import type { ItemMeta, PageInfo, Request, Response, StateInfo } from "./protocol.ts";
import { UI_PORT } from "./protocol.ts";
import { ROLLBACK_TEXT } from "./rollback.ts";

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
  const id = ++seq;
  return new Promise<T>((resolve, reject) => {
    waiting.set(id, { resolve: resolve as (v: unknown) => void, reject });
    port.postMessage({ seq: id, req });
  });
}

type Attrs = Record<string, string | boolean>;
function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false) continue;
    el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids);
  return el;
}

const root = document.getElementById("app")!;
const status = h("p", { class: "status", role: "status" });

function say(text: string, bad = false) {
  status.textContent = text;
  status.classList.toggle("bad", bad);
}

async function run(fn: () => Promise<void>) {
  say("");
  try {
    await fn();
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // 監査 T-10: the background locked the vault; show the locked screen with the warning on top
    if (msg === ROLLBACK_TEXT) {
      try {
        return renderLocked(await call<StateInfo>({ op: "state" }));
      } catch {
        /* fall through to the status line */
      }
    }
    say(msg, true);
  }
}

async function copy(id: string, field: "username" | "password" | "alias", label: string) {
  const v = await call<string>({ op: "secret", id, field });
  if (!v) return say(`no ${label} saved`, true);
  await navigator.clipboard.writeText(v);
  await call({ op: "copied" });
  say(field === "password" ? `${label} copied; the clipboard is cleared in ${CLIPBOARD_CLEAR_MS / 1000} s` : `${label} copied`);
}

async function doFill(id: string) {
  const r = await call<{ ok: boolean; reason?: string }>({ op: "fill", id });
  if (r.ok) window.close();
  else say(r.reason ?? "could not fill", true);
}

/** A payment card or an address (v0.17): fill into this tab's top frame on a click. */
function formRow(it: ItemMeta, page: PageInfo): HTMLElement {
  const fillBtn = h("button", { type: "button", disabled: !page.fillable, title: page.fillable ? "" : "Only on https pages" }, "Fill");
  fillBtn.addEventListener("click", () =>
    run(async () => {
      const r = await call<{ ok: boolean; reason?: string }>({ op: "fillForm", id: it.id });
      if (r.ok) window.close();
      else say(r.reason ?? "could not fill", true);
    }),
  );
  return h(
    "li",
    { "data-kind": it.kind ?? "" },
    h("div", { class: "title" }, it.title || "(untitled)"),
    h("div", { class: "muted" }, [it.kind === "card" ? "Card" : "Address", it.hint ?? ""].filter(Boolean).join(" · ")),
    h("div", { class: "actions" }, fillBtn),
  );
}

function itemRow(it: ItemMeta, page: PageInfo, rerender: () => void): HTMLElement {
  if (it.kind === "card" || it.kind === "address") return formRow(it, page);
  const fillBtn = h("button", { type: "button", disabled: !(it.matches && page.fillable), title: it.matches ? "" : "Only on this item's own site" }, "Fill");
  fillBtn.addEventListener("click", () => run(() => doFill(it.id)));
  const cu = h("button", { type: "button", class: "ghost" }, "Copy user");
  cu.addEventListener("click", () => run(() => copy(it.id, "username", "username")));
  const cp = h("button", { type: "button", class: "ghost" }, "Copy password");
  cp.addEventListener("click", () => run(() => copy(it.id, "password", "password")));
  const actions = h("div", { class: "actions" }, fillBtn, cu, cp);
  if (it.hasTotp) {
    // codes only: the TOTP secret stays in the background
    const code = h("span", { class: "code", "data-testid": "totp-code" });
    const fc = h("button", { type: "button", disabled: !(it.matches && page.fillable), title: it.matches ? "" : "Only on this item's own site" }, "Fill code");
    fc.addEventListener("click", () =>
      run(async () => {
        const r = await call<{ ok: boolean; reason?: string }>({ op: "fillCode", id: it.id });
        if (r.ok) window.close();
        else say(r.reason ?? "could not fill the code", true);
      }),
    );
    const cc = h("button", { type: "button", class: "ghost" }, "Copy code");
    const show = async () => {
      const r = await call<{ code: string; remaining: number }>({ op: "totp", id: it.id });
      code.textContent = `${r.code} · ${r.remaining} s`;
      return r;
    };
    cc.addEventListener("click", () =>
      run(async () => {
        const r = await show();
        await navigator.clipboard.writeText(r.code);
        await call({ op: "copied" });
        say("code copied");
      }),
    );
    void show().catch(() => {});
    const timer = setInterval(() => (code.isConnected ? void show().catch(() => {}) : clearInterval(timer)), 1000);
    actions.append(fc, cc, code);
  }
  if (!it.hasAlias && it.site) {
    const al = h("button", { type: "button", class: "ghost" }, "Create alias");
    al.addEventListener("click", () =>
      run(async () => {
        const addr = await call<string>({ op: "alias", id: it.id });
        say(`alias ${addr} saved in “${it.title}”`);
        rerender();
      }),
    );
    actions.append(al);
  }
  return h(
    "li",
    {},
    h("div", { class: "title" }, it.title || "(untitled)"),
    h("div", { class: "muted" }, [it.username, it.site].filter(Boolean).join(" · ")),
    actions,
  );
}

function newLoginForm(page: PageInfo, rerender: () => void): HTMLElement {
  const title = h("input", { type: "text", name: "title", value: page.site ?? "", "aria-label": "Title" });
  const user = h("input", { type: "text", name: "username", autocomplete: "off", placeholder: "username or email", "aria-label": "Username" });
  const useAlias = h("input", { type: "checkbox", name: "alias" });
  const pw = h("input", { type: "text", name: "password", autocomplete: "off", spellcheck: "false", class: "mono", "aria-label": "Password" });
  const regen = h("button", { type: "button", class: "ghost" }, "New password");
  const gen = () => run(async () => void (pw.value = await call<string>({ op: "generate", length: GENERATE_LENGTH })));
  regen.addEventListener("click", gen);
  useAlias.addEventListener("change", () => {
    user.disabled = useAlias.checked;
  });
  const save = h("button", { type: "button", class: "ghost" }, "Save");
  const saveFill = h("button", { type: "button" }, "Save and fill");
  const submit = (fill: boolean) =>
    run(async () => {
      if (!pw.value) throw new Error("generate or enter a password first");
      const r = await call<{ username: string; filled: { ok: boolean; reason?: string } | null }>({
        op: "create",
        title: title.value,
        username: user.value.trim(),
        password: pw.value,
        alias: useAlias.checked,
        fill,
      });
      if (fill && r.filled?.ok) return window.close();
      say(fill && r.filled ? `saved; ${r.filled.reason ?? "could not fill"}` : `saved${r.username ? ` as ${r.username}` : ""}`, !!(fill && !r.filled?.ok));
      rerender();
    });
  save.addEventListener("click", () => submit(false));
  saveFill.addEventListener("click", () => submit(true));
  void gen();
  return h(
    "details",
    { class: "new" },
    h("summary", {}, "New login for this site"),
    h("label", {}, "Title", title),
    h("label", {}, "Username", user),
    h("label", { class: "check" }, useAlias, "Use a new email alias as the username"),
    h("label", {}, "Password", pw),
    h("div", { class: "actions" }, regen, save, saveFill),
  );
}

async function renderUnlocked() {
  const page = await call<PageInfo>({ op: "page" });
  const rerender = () => void run(renderUnlocked);
  const lockBtn = h("button", { type: "button", class: "ghost" }, "Lock");
  lockBtn.addEventListener("click", () => run(async () => (await call({ op: "lock" }), renderLocked())));
  const head = h(
    "header",
    {},
    h("div", {}, h("div", { class: "site" }, page.site ?? "no website"), h("div", { class: "muted" }, page.url ?? "")),
    lockBtn,
  );
  const list = h("ul", { class: "items" });
  if (!page.site) list.append(h("li", { class: "muted" }, "This tab is not a website."));
  else if (!page.items.length) list.append(h("li", { class: "muted" }, `No saved login for ${page.site}. Check the address bar: a look-alike name is a different site.`));
  for (const it of page.items) list.append(itemRow(it, page, rerender));
  if (page.site && !page.fillable) say("this page is not served over https; filling is off", true);

  const q = h("input", { type: "search", placeholder: "Search all items", "aria-label": "Search" });
  const results = h("ul", { class: "items" });
  let t: ReturnType<typeof setTimeout> | undefined;
  q.addEventListener("input", () => {
    clearTimeout(t);
    t = setTimeout(
      () =>
        run(async () => {
          if (!q.value.trim()) return void results.replaceChildren();
          const found = await call<ItemMeta[]>({ op: "search", query: q.value });
          results.replaceChildren(...found.map((it) => itemRow(it, page, rerender)));
        }),
      150,
    );
  });
  const formItems = page.forms ?? [];
  const forms = formItems.length
    ? h("details", { class: "new", "data-testid": "forms" }, h("summary", {}, `Cards and addresses (${formItems.length})`), h("ul", { class: "items" }, ...formItems.map((it) => formRow(it, page))))
    : "";
  root.replaceChildren(head, list, page.site && page.fillable ? newLoginForm(page, rerender) : "", forms, q, results, status);
}

function renderLocked(state?: StateInfo) {
  const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", "aria-label": "Master password", required: true });
  const dk = h("input", { type: "text", name: "device-key", autocomplete: "off", spellcheck: "false", class: "mono", "aria-label": "Device key", placeholder: "Device key (CAPK-…)" });
  dk.hidden = true;
  const btn = h("button", { type: "submit" }, "Unlock");
  const form = h("form", {}, h("p", { class: "muted" }, state?.email ?? ""), pw, dk, btn);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    btn.disabled = true;
    say("unlocking…");
    void run(async () => {
      try {
        await call(dk.hidden || !dk.value.trim() ? { op: "unlock", password: pw.value } : { op: "unlock", password: pw.value, deviceKey: dk.value });
        pw.value = "";
        await renderUnlocked();
      } catch (e) {
        if (/device key/.test(e instanceof Error ? e.message : String(e))) {
          dk.hidden = false;
          dk.focus();
        }
        throw e;
      } finally {
        btn.disabled = false;
      }
    });
  });
  // 監査 T-10: why the vault was locked
  const warn = state?.rollback ? h("p", { class: "rollback", role: "alert" }, state.rollback) : "";
  root.replaceChildren(h("header", {}, h("div", { class: "site" }, "CAP SECURITY")), warn, form, status);
  pw.focus();
}

function renderSetup() {
  const b = h("button", { type: "button" }, "Open settings");
  b.addEventListener("click", () => void ext.runtime.openOptionsPage());
  root.replaceChildren(h("p", {}, "Set your instance URL and email first."), b, status);
}

void run(async () => {
  const st = await call<StateInfo>({ op: "state" });
  if (!st.configured) renderSetup();
  else if (!st.unlocked) renderLocked(st);
  else await renderUnlocked();
});
