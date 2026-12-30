// Popup. Talks to the background over one Port; builds the DOM with
// textContent only (no innerHTML, Trusted Types enforced by the CSP).
import { CLIPBOARD_CLEAR_MS, GENERATE_LENGTH, NEW_LOGIN_DRAFT_KEY, NEW_LOGIN_DRAFT_MS } from "./config.ts";
import { ext } from "./ext.ts";
import type { ItemMeta, PageInfo, Request, Response, StateInfo } from "./protocol.ts";
import { UI_PORT } from "./protocol.ts";
import { ROLLBACK_TEXT } from "./rollback.ts";
import { startI18n } from "./i18n.ts";
import { inlineOfferView, markOfferAsked, noteOfferClosed, requestInline } from "./inline-setup.ts";
import { addPasskeySite, normalizePasskeyHost, passkeyOrigin, passkeySites } from "./passkey-setup.ts";

startI18n();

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
  if (it.site && it.host && it.host !== it.site) {
    // 監査 T-35: exact host by default; widening to every host of the domain is the person's choice, per item
    const wide = it.match === "domain";
    const mt = h(
      "button",
      { type: "button", class: "ghost", "data-testid": "match-toggle", title: wide ? `Used on every host of ${it.site}` : `Used on ${it.host} only` },
      wide ? `Only on ${it.host}` : `Use on all of ${it.site}`,
    );
    mt.addEventListener("click", () =>
      run(async () => {
        const m = await call<"host" | "domain">({ op: "setMatch", id: it.id, match: wide ? "host" : "domain" });
        say(m === "domain" ? `“${it.title}” is now used on every host of ${it.site}` : `“${it.title}” is now used on ${it.host} only`);
        rerender();
      }),
    );
    actions.append(mt);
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
    h("div", { class: "muted" }, [it.username, it.match === "domain" ? `all of ${it.site}` : it.host ?? it.site].filter(Boolean).join(" · ")),
    actions,
  );
}

/** #2446: the unsaved new login, kept in storage.session (memory only) so it survives closing the popup. */
interface NewLoginDraft {
  site: string;
  title: string;
  username: string;
  password: string;
  alias: boolean;
  at: number;
}

async function readDraft(site: string): Promise<NewLoginDraft | null> {
  try {
    const got = await ext.storage.session?.get([NEW_LOGIN_DRAFT_KEY]);
    const d = got?.[NEW_LOGIN_DRAFT_KEY] as NewLoginDraft | undefined;
    if (!d || typeof d !== "object" || d.site !== site || typeof d.password !== "string" || !(Date.now() - d.at < NEW_LOGIN_DRAFT_MS)) return null;
    return d;
  } catch {
    return null;
  }
}

function writeDraft(d: NewLoginDraft | null) {
  const s = ext.storage.session;
  if (!s) return;
  void (d ? s.set({ [NEW_LOGIN_DRAFT_KEY]: d }) : s.remove(NEW_LOGIN_DRAFT_KEY)).catch(() => {});
}

function newLoginForm(page: PageInfo, rerender: () => void): HTMLElement {
  const site = page.site ?? "";
  const title = h("input", { type: "text", name: "title", value: site, "aria-label": "Title" });
  const user = h("input", { type: "text", name: "username", autocomplete: "off", placeholder: "username or email", "aria-label": "Username" });
  const useAlias = h("input", { type: "checkbox", name: "alias" });
  const pw = h("input", { type: "text", name: "password", autocomplete: "off", spellcheck: "false", class: "mono", "aria-label": "Password" });
  const regen = h("button", { type: "button", class: "ghost" }, "New password");
  const readBtn = h("button", { type: "button", class: "ghost", "data-testid": "new-read" }, "Read from page");
  const save = h("button", { type: "button", class: "ghost", "data-testid": "new-save" }, "Save");
  const saveFill = h("button", { type: "button", "data-testid": "new-save-fill" }, "Save and fill");
  const hint = h("p", { class: "muted", "data-testid": "new-hint" });
  let busy = false;
  let typed = false; // the person touched the form: from then on it is kept as a draft
  /** Save is possible only with a username (or an alias) and a password, and not while a save is running. */
  const refresh = () => {
    user.disabled = useAlias.checked;
    const missing = !pw.value ? "Enter a password" : !useAlias.checked && !user.value.trim() ? "Enter the username or email" : "";
    save.disabled = saveFill.disabled = busy || !!missing;
    hint.textContent = missing;
    hint.hidden = !missing;
  };
  const keep = () => {
    if (!typed) return;
    writeDraft({ site, title: title.value, username: user.value, password: pw.value, alias: useAlias.checked, at: Date.now() });
  };
  const changed = () => {
    typed = true;
    refresh();
    keep();
  };
  for (const el of [title, user, pw]) el.addEventListener("input", changed);
  useAlias.addEventListener("change", changed);
  const gen = () =>
    run(async () => {
      pw.value = await call<string>({ op: "generate", length: GENERATE_LENGTH });
      refresh();
      keep();
    });
  regen.addEventListener("click", () => {
    typed = true;
    void gen();
  });
  readBtn.addEventListener("click", () =>
    run(async () => {
      const r = await call<{ username: string; password: string }>({ op: "readPage" });
      if (r.username && !useAlias.checked) user.value = r.username;
      if (r.password) pw.value = r.password;
      changed();
      say(r.username && r.password ? "Read the username and password from the page" : r.username ? "Read the username from the page" : "Read the password from the page");
    }),
  );
  const submit = (fill: boolean) => {
    if (busy) return;
    refresh();
    if (save.disabled) return;
    busy = true;
    refresh();
    void run(async () => {
      try {
        const r = await call<{ username: string; filled: { ok: boolean; reason?: string } | null }>({
          op: "create",
          title: title.value,
          username: user.value.trim(),
          password: pw.value,
          alias: useAlias.checked,
          fill,
        });
        writeDraft(null);
        if (fill && r.filled?.ok) return window.close();
        rerender();
        say(fill && r.filled ? `saved; ${r.filled.reason ?? "could not fill"}` : `saved${r.username ? ` as ${r.username}` : ""}`, !!(fill && !r.filled?.ok));
      } finally {
        busy = false;
        refresh();
      }
    });
  };
  save.addEventListener("click", () => submit(false));
  saveFill.addEventListener("click", () => submit(true));
  const box = h(
    "details",
    { class: "new", "data-testid": "new-login" },
    h("summary", {}, "New login for this site"),
    h("label", {}, "Title", title),
    h("label", {}, "Username", user),
    h("label", { class: "check" }, useAlias, "Use a new email alias as the username"),
    h("label", {}, "Password", pw),
    h("div", { class: "actions" }, readBtn, regen),
    hint,
    h("div", { class: "actions" }, save, saveFill),
  );
  refresh();
  void readDraft(site).then((d) => {
    if (d) {
      title.value = d.title;
      user.value = d.username;
      pw.value = d.password;
      useAlias.checked = d.alias;
      typed = true;
      box.open = true;
      refresh();
    } else void gen();
  });
  return box;
}

/** #2175: "save this login?" for a sign-in just sent in this tab (the password stays in the background). */
function saveBanner(page: PageInfo, rerender: () => void): HTMLElement | "" {
  const o = page.save;
  if (!o) return "";
  const decide = (decision: "save" | "later" | "never") =>
    run(async () => {
      const r = await call<{ saved: boolean; updated?: boolean }>({ op: "saveDecide", decision });
      rerender();
      if (r.saved) say(r.updated ? "Password updated" : "Login saved");
    });
  const save = h("button", { type: "button", "data-testid": "save-offer-save" }, o.update ? "Update" : "Save");
  const later = h("button", { type: "button", class: "ghost", "data-testid": "save-offer-later" }, "Not now");
  const never = h("button", { type: "button", class: "ghost", "data-testid": "save-offer-never" }, "Never for this site");
  save.addEventListener("click", () => decide("save"));
  later.addEventListener("click", () => decide("later"));
  never.addEventListener("click", () => decide("never"));
  return h(
    "section",
    { class: "save-offer", role: "region", "aria-label": "Save this login?", "data-testid": "save-offer" },
    h("div", { class: "site" }, o.update ? "Update the saved password?" : "Save this login?"),
    h("div", { class: "muted", translate: "no" }, o.username ? `${o.username} — ${o.origin}` : o.origin),
    h("div", { class: "actions" }, save, later, never),
  );
}

/**
 * #3367: one line while a newer version is in this browser's store. Where the browser can be asked to
 * look now (Chrome, Edge) there is one button: it fetches the update and restarts the extension with it.
 */
function newerLine(version?: string, old?: string): HTMLElement | "" {
  const v = version && /^[0-9.]{1,30}$/.test(version) ? version : "";
  // #3395 old: the vault's code is newer than this extension and the store has a newer copy (no red "!")
  if (!v && !old) return "";
  const note = h("span", { class: "newer-note", role: "status" });
  const line = h("p", { class: "newer", "data-testid": "newer" }, h("span", {}, old ?? "A new version is available."), v ? h("span", { translate: "no" }, ` ${v}`) : "", note);
  const ask = ext.runtime.requestUpdateCheck;
  if (typeof ask === "function") {
    const btn = h("button", { type: "button", class: "ghost", "data-testid": "newer-update" }, old ? "Update now" : "Update");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      note.textContent = "Updating…";
      try {
        // the new version starts as soon as the browser has it
        ext.runtime.onUpdateAvailable?.addListener(() => ext.runtime.reload?.());
        const r = await ask.call(ext.runtime);
        if (r?.status === "update_available") return;
      } catch {
        /* the browser refused the request: answered like an update that has not arrived */
      }
      note.textContent = "Your browser has not received it yet. It updates by itself, usually within a day.";
      btn.hidden = true;
    });
    line.insertBefore(btn, note);
  }
  return line;
}

/** #3395: red only when the code still differs after checking again; grey while checking */
function codeLines(st: StateInfo): HTMLElement | "" {
  if (st.code) return h("p", { class: "rollback", role: "alert", "data-testid": "code-danger" }, st.code);
  if (st.codeChecking) return h("p", { class: "muted checking", role: "status", "data-testid": "code-checking" }, st.codeChecking);
  return "";
}

async function renderUnlocked() {
  const page = await call<PageInfo>({ op: "page" });
  const st = await call<StateInfo>({ op: "state" });
  const rerender = () => void run(renderUnlocked);
  const lockBtn = h("button", { type: "button", class: "ghost" }, "Lock");
  // #3396: with the state, so the locked screen is the same as when the popup opens locked (the account, the ways out, the passkey button)
  lockBtn.addEventListener("click", () => run(async () => (await call({ op: "lock" }), renderLocked(await call<StateInfo>({ op: "state" }).catch(() => undefined)))));
  const head = h(
    "header",
    {},
    h("div", {}, h("div", { class: "site" }, page.site ?? "no website"), h("div", { class: "muted" }, page.url ?? "")),
    lockBtn,
  );
  const list = h("ul", { class: "items" });
  if (!page.site) list.append(h("li", { class: "muted" }, "This tab is not a website."));
  else if (!page.items.length && !page.related?.length) {
    list.append(h("li", { class: "muted" }, `No saved login for ${page.site}. Check the address bar: a look-alike name is a different site.`));
    // 監査 T-35: items used to match every host of a domain; say once why one may be missing here
    list.append(
      h("li", { class: "muted", "data-testid": "exact-host-note" }, "Logins now match the exact address (login.example.com is not www.example.com). Search for the item and choose “Use on all of …” to share it across a domain."),
    );
  }
  for (const it of page.items) list.append(itemRow(it, page, rerender));
  // #2533: logins saved for another host of this site; "Use on all of …" on one makes it fill here
  const related = page.related ?? [];
  if (page.site && related.length) {
    list.append(h("li", { class: "muted", "data-testid": "related-note" }, `Saved for another address of ${page.site}. Choose “Use on all of ${page.site}” to fill it here.`));
    for (const it of related) {
      const row = itemRow(it, page, rerender);
      row.setAttribute("data-testid", "related-item");
      list.append(row);
    }
  }
  // 監査 T-35: the shortcut opens the popup; one matching login is selected here and Enter fills it
  const logins = page.items.filter((it) => it.kind !== "card" && it.kind !== "address");
  const single = logins.length === 1 && page.fillable && logins[0]!.matches ? (list.querySelector("li:not(.muted) .actions button") as HTMLButtonElement | null) : null;
  if (single) {
    const row = single.closest("li");
    row?.classList.add("selected");
    row?.append(h("div", { class: "muted", "data-testid": "enter-hint" }, "Press Enter to fill"));
    single.setAttribute("data-testid", "selected-fill");
  }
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
  const codeWarn = codeLines(st);
  const newer = newerLine(st.update, st.codeOld);
  const pk = await passkeyRow(page).catch(() => "" as const);
  root.replaceChildren(head, codeWarn, newer, saveBanner(page, rerender), list, pk, page.site && page.fillable ? newLoginForm(page, rerender) : "", forms, q, results, passcodeRow(!!st.passcode, rerender), status);
  single?.focus();
}

/**
 * #2532: in Chrome and Edge the browser's own passkey dialog comes first (Google Password Manager / Windows Hello),
 * and the Windows plugin sits one level down. On a site added here the extension answers the page before that dialog,
 * so CAP SECURITY is the first choice ("use another passkey" still falls back to the browser). Same per-site grant as
 * the options page (監査 T-35: one host, never all pages).
 */
async function passkeyRow(page: PageInfo): Promise<HTMLElement | ""> {
  const host = page.url ? normalizePasskeyHost(page.url) : null;
  if (!host || !page.fillable) return "";
  const on = (await passkeySites()).includes(host) && (await ext.permissions.contains({ origins: [passkeyOrigin(host)] }));
  if (on) return h("p", { class: "muted", "data-testid": "pk-site-on" }, "Passkeys on this site: CAP SECURITY opens first.");
  const b = h("button", { type: "button", class: "ghost", "data-testid": "pk-site-add" }, "Use CAP SECURITY first for passkeys on this site");
  b.addEventListener("click", () => {
    say("");
    // in the click's user gesture: no await before it
    void ext.permissions.request({ origins: [passkeyOrigin(host)] }).then(async (granted) => {
      if (!granted) return say(`Passkeys need access to ${host}.`, true);
      try {
        await addPasskeySite(host);
      } catch (e) {
        return say(e instanceof Error ? e.message : String(e), true);
      }
      await run(renderUnlocked);
      say(`Passkeys turned on for ${host}. Reload its open tabs to use them there.`);
    });
  });
  return h("div", { class: "actions" }, b);
}

/** 監査 T-29: the number the approve page asks for (the background also puts it on the toolbar button). */
/** #5169: a four-digit box; full() runs as soon as the fourth digit is typed */
function pinBox(label: string, full: (pin: string) => void): HTMLInputElement {
  const i = h("input", { type: "password", inputmode: "numeric", maxlength: "4", autocomplete: "off", class: "pin", "aria-label": label, placeholder: "••••" });
  i.addEventListener("input", () => {
    i.value = i.value.replace(/[０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0)).replace(/\D/g, "").slice(0, 4);
    if (i.value.length === 4) full(i.value);
  });
  return i;
}

/** #5169: set, change or remove the passcode; open by itself until one is set */
function passcodeRow(set: boolean, rerender: () => void): HTMLElement {
  let first = "";
  const hint = h("p", { class: "muted" }, "Four digits open the vault after a lock, instead of the master password.");
  const box = pinBox("New passcode", (pin) => {
    if (!first) {
      first = pin;
      box.value = "";
      hint.textContent = "Type the same four digits again.";
      return;
    }
    const same = pin === first;
    first = "";
    box.value = "";
    if (!same) {
      hint.textContent = "The two did not match. Choose four digits again.";
      return;
    }
    void run(async () => {
      await call({ op: "passcodeSet", pin });
      rerender();
      say("Passcode set");
    });
  });
  const off = h("button", { type: "button", class: "ghost", "data-testid": "passcode-off" }, "Remove the passcode");
  off.hidden = !set;
  off.addEventListener("click", () =>
    run(async () => {
      await call({ op: "passcodeOff" });
      rerender();
    }),
  );
  const d = h("details", { class: "new", "data-testid": "passcode-row" }, h("summary", {}, set ? "Change the passcode" : "Set a four-digit passcode"), hint, box, off);
  d.open = !set;
  return d;
}

const matchLine = h("p", { class: "match", role: "status", "data-testid": "approve-match" });
function showMatch(n: number | undefined) {
  matchLine.hidden = n === undefined;
  matchLine.textContent = n === undefined ? "" : `On the approve page, pick ${n}`;
}

/** #5169: the four digits first, the master password one press away */
function renderPasscode(state: StateInfo) {
  const box = pinBox("Passcode", (pin) => {
    box.disabled = true;
    void run(async () => {
      say("unlocking…");
      try {
        const r = await call<{ ok: boolean; left?: number }>({ op: "passcode", pin });
        if (r.ok) return await renderUnlocked();
        if (!r.left) {
          renderLocked({ ...state, passcode: false });
          return say("Too many wrong tries. Open it with the master password.", true);
        }
        say(`Wrong passcode. ${r.left} tries left.`, true);
      } finally {
        box.value = "";
        box.disabled = false;
        if (box.isConnected) box.focus();
      }
    });
  });
  const other = h("button", { type: "button", class: "ghost", "data-testid": "passcode-master" }, "Use the master password");
  other.addEventListener("click", () => {
    say("");
    renderLocked({ ...state, passcode: false });
  });
  root.replaceChildren(
    h("header", {}, h("div", { class: "site" }, "CAP SECURITY")),
    h("div", {}, codeLines(state), newerLine(state.update, state.codeOld)),
    h("p", { class: "muted" }, state.email ?? ""),
    h("p", {}, "Enter your four-digit passcode"),
    box,
    status,
    h("div", { class: "actions" }, other),
  );
  box.focus();
}

function renderLocked(state?: StateInfo) {
  if (state?.passcode) return renderPasscode(state);
  const pw = h("input", { type: "password", name: "password", autocomplete: "current-password", "aria-label": "Master password", required: true });
  const dk = h("input", { type: "text", name: "device-key", autocomplete: "off", spellcheck: "false", class: "mono", "aria-label": "Device key", placeholder: "Device key (CAPK-…)" });
  dk.hidden = true;
  const btn = h("button", { type: "submit" }, "Unlock");
  // #3371 (G-3): the reason and "unlocking…" right under the field, not at the foot of the popup
  // #3396: the vault's own passkey, in a small window of the extension (the browser's passkey sheet would close this popup).
  // Shown only where it can work (state.passkey: Chrome 122+); the master password stays
  const pk = h("button", { type: "button", class: "ghost", "data-testid": "locked-passkey" }, "Unlock with a passkey");
  pk.hidden = !state?.passkey;
  pk.addEventListener("click", () =>
    run(async () => {
      await call({ op: "pkUnlockOpen" });
      window.close();
    }),
  );
  const form = h("form", {}, h("p", { class: "muted" }, state?.email ?? ""), pw, dk, status, h("div", { class: "actions" }, btn, pk));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    btn.disabled = true;
    // 監査 T-29: when the sign-in waits for approval in a tab, show the number to pick there
    const watch = setInterval(() => {
      void call<StateInfo>({ op: "state" }).then((st) => showMatch(st.approveMatch)).catch(() => {});
    }, 700);
    void run(async () => {
      say("unlocking…"); // #3371 (G-3): after run() clears the line, or it never shows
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
        clearInterval(watch);
        showMatch(undefined);
        btn.disabled = false;
      }
    });
  });
  // 監査 T-10: why the vault was locked; 監査 T-13: the vault page's code matched no signed release
  const warn = h("div", {}, state?.rollback ? h("p", { class: "rollback", role: "alert" }, state.rollback) : "", state?.waiting ? h("p", { class: "muted", "data-testid": "waiting" }, "No connection to the server. The vault opens by itself when the connection is back.") : "", state ? codeLines(state) : "", newerLine(state?.update, state?.codeOld));
  // #3371 (G-2): ways out of the locked screen — the settings, the vault in a tab, another account
  const settingsBtn = h("button", { type: "button", class: "ghost", "data-testid": "locked-settings" }, "Settings");
  settingsBtn.addEventListener("click", () => void ext.runtime.openOptionsPage());
  const vaultBtn = h("button", { type: "button", class: "ghost", "data-testid": "locked-vault" }, "Open the vault in the browser");
  vaultBtn.addEventListener("click", () => {
    if (state?.server) void ext.tabs.create({ url: state.server });
  });
  vaultBtn.hidden = !state?.server;
  const otherBtn = h("button", { type: "button", class: "ghost", "data-testid": "locked-other" }, "Use another account");
  otherBtn.addEventListener("click", () => void ext.tabs.create({ url: ext.runtime.getURL("options.html#account") }));
  const exits = h("div", { class: "actions locked-exits", "data-testid": "locked-exits" }, settingsBtn, vaultBtn, otherBtn);
  root.replaceChildren(h("header", {}, h("div", { class: "site" }, "CAP SECURITY")), warn, matchLine, form, exits);
  showMatch(state?.approveMatch);
  pw.focus();
}

// ---------- #2205: recommended setting — the icon in login fields ----------
const offerBox = h("div", { "data-testid": "inline-offer-box" });
root.before(offerBox);

async function renderOffer() {
  const view = await inlineOfferView().catch(() => "none" as const);
  if (view === "none") return void offerBox.replaceChildren();
  const turnOn = h("button", { type: "button", "data-testid": "inline-offer-on" }, "Turn it on");
  turnOn.addEventListener("click", () => void requestInline().then(() => renderOffer()));
  if (view === "card") {
    const later = h("button", { type: "button", class: "ghost", "data-testid": "inline-offer-later" }, "Not now");
    later.addEventListener("click", () => void markOfferAsked().then(() => renderOffer()));
    turnOn.classList.add("big");
    return void offerBox.replaceChildren(
      h(
        "section",
        { class: "inline-offer", role: "region", "aria-label": "Recommended setting", "data-testid": "inline-offer" },
        h("div", { class: "kicker" }, "Recommended setting"),
        h("div", { class: "site" }, "Icon in login fields"),
        h("p", { class: "muted" }, "Your saved username and password are filled in when a sign-in page opens. The icon in the field lets you pick another login."),
        turnOn,
        h("div", { class: "actions" }, later),
      ),
    );
  }
  const close = h("button", { type: "button", class: "ghost x", "aria-label": "Close", title: "Close", "data-testid": "inline-offer-close" }, "×");
  close.addEventListener("click", () => void noteOfferClosed().then(() => renderOffer()));
  turnOn.classList.add("link");
  offerBox.replaceChildren(h("p", { class: "inline-offer-line", "data-testid": "inline-offer-line" }, h("span", {}, "The icon in login fields is off."), turnOn, close));
}
void renderOffer();
ext.permissions.onAdded?.addListener(() => void renderOffer());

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
