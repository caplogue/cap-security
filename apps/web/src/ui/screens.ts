// ---------- screens ----------

import { ApiError, DeviceKeyRequired, folderNames, folderOf, hasTotp, type ItemBody, itemKey, itemKind, itemSummary, type VaultItem } from "@cap/core";
import { MIN_MASTER_PASSWORD } from "../config.ts";
import { loadSnapshot } from "../offline.ts";
import { createPasskey, passkeysAvailable } from "../webauthn.ts";
import { busy, type Child, errorBox, explain, field, h, show, subLine } from "./dom.ts";
import { client, items, linkInvite, state } from "./state.ts";
import { armAutoLock, disarmAutoLock, load, lockVault, signOut, unreadable } from "./autolock.ts";
import { offlineSection, renderOffline, savedAt, sentNotice } from "./offline.ts";
import { afterUnlock, guarded, passkeySignIn, refresh } from "./install.ts";
import { copy, renderAudit } from "./pwcheck.ts";
import { renderEdit } from "./attachments.ts";
import { renderSharing, vaultLabel, vaultOf } from "./vaults.ts";
import { renderAliases } from "./aliases.ts";
import { edition } from "../edition.ts";
import { exportSection } from "./transfer.ts";
import { deleteAccountSection } from "./account.ts";
import { emergencySection, mcpSection } from "./mcp.ts";
import { securityKeysSection, webSecondFactor } from "./seckeys.ts";
import { deviceKeySection } from "./devicekey.ts";
import { emailBanner, turnstileBox } from "./emailcheck.ts";
import { trashLink } from "./trash.ts";
import { supportLink } from "./support.ts";

export function header(...actions: Child[]): HTMLElement {
  return h("header", { class: "bar" }, h("strong", { class: "brand", translate: "no" }, state.appName), h("div", { class: "actions" }, ...actions));
}

/** Company sign-in (OpenID Connect): leaves for the identity provider, comes back to main.ts with #sso=… */
function ssoButton(primary: boolean) {
  return h(
    "button",
    { type: "button", class: primary ? "primary full" : "ghost full", "data-testid": "sso", onclick: () => location.assign(client.ssoStartUrl("web")) },
    "Sign in with your company account",
  );
}

/** A code for the command line or the browser extension (#sso-code=…). */
export function renderSsoCode(code: string) {
  show(
    header(),
    h(
      "div",
      { class: "card" },
      h("h1", {}, "Your sign-in code"),
      h("p", { class: "muted" }, "Paste this code where you started signing in. It works once, for 10 minutes."),
      h("code", { class: "recovery", "data-testid": "sso-code", translate: "no" }, code),
      h("button", { type: "button", class: "primary full", onclick: (e: Event) => void copy(code, e.currentTarget as HTMLButtonElement) }, "Copy"),
      h("p", { class: "switch" }, h("button", { type: "button", class: "link", onclick: () => renderAuth("signin") }, "Use this browser instead")),
    ),
  );
}

export function renderAuth(mode: "signin" | "register", notice = "") {
  // Without a ticket from the company's identity provider there is nothing else to offer.
  if (state.sso.required && !state.ssoTicket) {
    show(
      header(),
      h(
        "div",
        { class: "card" },
        h("h1", {}, "Unlock your vault"),
        notice ? h("p", { class: "notice" }, notice) : null,
        h("p", { class: "muted" }, "This server signs you in through your company. Your master password still unlocks the vault and never leaves this device."),
        ssoButton(true),
      ),
    );
    return;
  }
  const err = errorBox();
  const emailIn = h("input", { type: "email", name: "email", autocomplete: "username", required: true, value: state.email, autofocus: !state.email });
  const pwIn = h("input", {
    type: "password",
    name: "password",
    autocomplete: mode === "register" ? "new-password" : "current-password",
    required: true,
    autofocus: !!state.email,
  });
  const pw2In = h("input", { type: "password", name: "password2", autocomplete: "new-password", required: true });
  const dkIn = h("input", { type: "text", name: "device-key", autocomplete: "off", spellcheck: false });
  const dkField = field("Device key", dkIn);
  dkField.hidden = true;
  const inviteIn = h("input", { type: "text", name: "invite", autocomplete: "off", spellcheck: false, required: true, value: linkInvite });
  const needInvite = mode === "register" && state.signup === "invite";
  const ticket = state.ssoTicket;
  const submit = h("button", { type: "submit", class: "primary" }, mode === "register" ? "Create account" : "Sign in");
  // shown once we know this device keeps an offline copy
  const offlineLink = h("p", { class: "switch", hidden: true }, h("button", { type: "button", class: "link", onclick: () => void renderOffline() }, "Open the offline copy"));
  if (mode === "signin") void loadSnapshot().then((s) => (offlineLink.hidden = !s));

  // open sign-up on a server with Turnstile asks for the check
  const check = mode === "register" && state.signup === "open" && state.turnstile ? turnstileBox() : null;
  const form = h(
    "form",
    {
      class: "card",
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        const em = emailIn.value.trim().toLowerCase();
        const pw = pwIn.value;
        if (mode === "register") {
          if (pw.length < MIN_MASTER_PASSWORD) return err.set(`Use at least ${MIN_MASTER_PASSWORD} characters.`);
          if (pw !== pw2In.value) return err.set("The two passwords do not match.");
        }
        if (check && !check.token()) return err.set("Complete the security check first.");
        const done = busy(submit, mode === "register" ? "Creating…" : "Unlocking…");
        try {
          let recovery = "";
          if (mode === "register")
            try {
              recovery = (await client.register(em, pw, undefined, needInvite ? inviteIn.value.trim() : undefined, ticket || undefined, check?.token())).recoveryCode;
            } finally {
              // a check is good once: a refused sign-up needs a new one
              check?.reset();
            }
          state.email = em;
          if (!dkField.hidden && dkIn.value.trim()) await client.rememberDeviceKey(em, dkIn.value);
          try {
            await client.login(em, pw, { secondFactor: webSecondFactor, ssoTicket: ticket || undefined });
            state.ssoTicket = "";
            pwIn.value = "";
            pw2In.value = "";
            await afterUnlock();
          } catch (e2) {
            // The account exists now and its recovery code is shown only once: show it even if signing in failed.
            if (!recovery) throw e2;
          }
          if (recovery) renderRecovery(recovery);
          else renderList();
        } catch (e2) {
          done();
          if (e2 instanceof DeviceKeyRequired) {
            dkField.hidden = false;
            dkIn.focus();
          }
          err.set(explain(e2));
        }
      },
    },
    h("h1", {}, mode === "register" ? "Create your vault" : "Unlock your vault"),
    notice ? h("p", { class: "notice" }, notice) : null,
    field("Email", emailIn),
    field("Master password", pwIn),
    mode === "register" ? field("Repeat master password", pw2In) : null,
    mode === "signin" ? dkField : null,
    needInvite ? field("Invite code", inviteIn) : null,
    check ? check.node : null,
    mode === "register"
      ? h("p", { class: "muted" }, "Your master password never leaves this device. Nobody, including the server owner, can reset it.")
      : null,
    err,
    submit,
    state.sso.on && !ticket ? ssoButton(false) : null,
    mode === "signin" && passkeysAvailable() && !state.sso.required
      ? h(
          "button",
          {
            type: "button",
            class: "ghost full",
            onclick: async (e: Event) => {
              err.set("");
              const em = emailIn.value.trim().toLowerCase();
              if (!em) return err.set("Enter your email first.");
              const done = busy(e.currentTarget as HTMLButtonElement, "Waiting for passkey…");
              try {
                await passkeySignIn(em);
              } catch (e2) {
                done();
                err.set(explain(e2));
              }
            },
          },
          passkeyLabel("signin"),
        )
      : null,
    mode === "signin"
      ? h("p", { class: "switch" }, h("button", { type: "button", class: "link", onclick: () => renderRecover(emailIn.value) }, "Forgot your master password?"))
      : null,
    offlineLink,
    state.signup === "closed" && mode === "signin"
      ? null
      : h(
          "p",
          { class: "switch" },
          h(
            "button",
            { type: "button", class: "link", onclick: () => renderAuth(mode === "register" ? "signin" : "register") },
            mode === "register" ? "I already have an account" : "Create an account",
          ),
        ),
  );
  show(header(), form);
}

/**
 * v0.36: in the desktop app the passkey on this computer is Windows Hello (or Touch ID on a Mac),
 * so the button says so. The system window still offers a phone or a security key too.
 */
function passkeyLabel(kind: "signin" | "unlock"): string {
  const ua = navigator.userAgent;
  if (/CAPSecurityDesktop\//.test(ua)) {
    if (/Windows/.test(ua)) return kind === "signin" ? "Sign in with Windows Hello" : "Unlock with Windows Hello";
    if (/Macintosh|Mac OS X/.test(ua)) return kind === "signin" ? "Sign in with Touch ID" : "Unlock with Touch ID";
  }
  return kind === "signin" ? "Sign in with a passkey" : "Unlock with a passkey";
}

function renderRecovery(code: string, replaced = false) {
  // Shown once: the idle timer must not replace this screen before the code is stored.
  disarmAutoLock();
  const next = () => {
    if (!client.accountId) return renderAuth("signin", "Sign in with your new master password.");
    armAutoLock();
    renderList();
  };
  const ok = h("input", { type: "checkbox", id: "saved" });
  const go = h("button", { type: "button", class: "primary", disabled: true, onclick: next }, "Continue");
  ok.addEventListener("change", () => (go.disabled = !ok.checked));
  show(
    header(),
    h(
      "section",
      { class: "card" },
      h("h1", {}, replaced ? "Your new recovery code" : "Your recovery code"),
      replaced ? h("p", { class: "notice" }, "Your master password was changed and the old recovery code no longer works.") : null,
      h("p", {}, "This is shown once. It is the only way back in if you forget your master password. Write it down and keep it offline."),
      h("code", { class: "recovery", "data-testid": "recovery-code" }, code),
      h("label", { class: "check" }, ok, h("span", {}, "I have stored the recovery code")),
      go,
    ),
  );
}

function renderRecover(prefill = "") {
  const err = errorBox();
  const emailIn = h("input", { type: "email", autocomplete: "username", required: true, value: prefill || state.email, autofocus: true });
  const codeIn = h("input", { type: "text", autocomplete: "off", spellcheck: "false", required: true, placeholder: "XXXX-XXXX-…" });
  const pwIn = h("input", { type: "password", autocomplete: "new-password", required: true });
  const pw2In = h("input", { type: "password", autocomplete: "new-password", required: true });
  const submit = h("button", { type: "submit", class: "primary" }, "Set new master password");
  show(
    header(),
    h(
      "form",
      {
        class: "card",
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const em = emailIn.value.trim().toLowerCase();
          if (pwIn.value.length < MIN_MASTER_PASSWORD) return err.set(`Use at least ${MIN_MASTER_PASSWORD} characters.`);
          if (pwIn.value !== pw2In.value) return err.set("The two passwords do not match.");
          const done = busy(submit, "Recovering…");
          try {
            const { recoveryCode, unlocked } = await client.recover(em, codeIn.value, pwIn.value);
            state.email = em;
            codeIn.value = pwIn.value = pw2In.value = "";
            // The old code is gone: the new one is shown whatever happens to the first sync.
            if (unlocked) await afterUnlock().catch(() => {});
            renderRecovery(recoveryCode, true);
          } catch (e2) {
            done();
            if (e2 instanceof ApiError && e2.status === 401) return err.set("That email and recovery code do not match.");
            err.set(e2 instanceof Error && e2.message === "invalid recovery code" ? "That is not a valid recovery code." : explain(e2));
          }
        },
      },
      h("h1", {}, "Recover your vault"),
      h("p", { class: "muted" }, "Your recovery code unlocks the vault on this device and sets a new master password. You will get a new recovery code."),
      field("Email", emailIn),
      field("Recovery code", codeIn),
      field("New master password", pwIn),
      field("Repeat new master password", pw2In),
      err,
      submit,
      h("p", { class: "switch" }, h("button", { type: "button", class: "link", onclick: () => renderAuth("signin") }, "Back to sign in")),
    ),
  );
}

export async function renderPasskeys(notice = "") {
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "passkeys" });
  const load = async () => {
    const r = await guarded(() => client.listPasskeys());
    if (!r) return;
    list.replaceChildren(
      ...r.passkeys.map((p) =>
        h(
          "li",
          { class: "pk" },
          h("span", {}, `Passkey added ${new Date(p.created_at).toLocaleString()}`),
          h(
            "button",
            {
              type: "button",
              class: "danger",
              onclick: async () => {
                if (!confirm("Remove this passkey? It will no longer unlock the vault.")) return;
                await guarded(() => client.deletePasskey(p.id));
                await load();
              },
            },
            "Remove",
          ),
        ),
      ),
    );
    if (!r.passkeys.length) list.append(h("li", { class: "muted pk" }, "No passkeys yet."));
  };
  const devList = h("ul", { class: "items", "data-testid": "sessions" });
  const devErr = errorBox();
  const revokeOthers = h("button", { type: "button", class: "ghost full" }, "Sign out all other devices");
  revokeOthers.addEventListener("click", async () => {
    if (!confirm("Sign out every other device? They will need the master password or a passkey again.")) return;
    await guarded(() => client.revokeSessions());
    await loadDevices();
  });
  const loadDevices = async () => {
    devErr.set("");
    const r = await guarded(() => client.listSessions());
    if (!r) return;
    devList.replaceChildren(
      ...r.sessions.map((s) =>
        h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", {}, deviceName(s.ua)),
            s.current ? h("span", { class: "tag" }, "This device") : null,
            h("span", { class: "sub" }, [s.ip ?? "", `last used ${new Date(s.last_seen_at).toLocaleString()}`].filter(Boolean).join(" · ")),
          ),
          s.current
            ? null
            : h(
                "button",
                {
                  type: "button",
                  class: "danger",
                  onclick: async () => {
                    try {
                      await guarded(() => client.revokeSessions(s.id));
                    } catch (e) {
                      devErr.set(explain(e));
                    }
                    await loadDevices();
                  },
                },
                "Sign out",
              ),
        ),
      ),
    );
    revokeOthers.hidden = r.sessions.length < 2;
  };
  const devices = h(
    "div",
    { class: "section" },
    h("h2", {}, "Signed-in devices"),
    h("p", { class: "muted" }, "Signing a device out ends its session. It cannot read the vault without the master password or a passkey anyway."),
    devList,
    devErr,
    revokeOthers,
  );
  const seckeys = securityKeysSection();
  const devkey = deviceKeySection();
  const mcp = mcpSection();
  const removal = deleteAccountSection();
  const backup = exportSection();
  const offlineCopy = offlineSection();
  const emergency = emergencySection();
  const plan = await edition.planSection();
  const add = h("button", { type: "button", class: "primary", disabled: !passkeysAvailable() }, "Add a passkey");
  add.addEventListener("click", async () => {
    err.set("");
    const done = busy(add, "Waiting for passkey…");
    try {
      const ch = await guarded(() => client.passkeyRegistrationOptions());
      if (!ch) return;
      const created = await createPasskey(ch);
      if (!created.prf) {
        done();
        return err.set(
          "This authenticator cannot unlock the vault (it does not support the PRF extension), so it was not added. Keep using your master password, or try another passkey provider.",
        );
      }
      await guarded(() => client.addPasskey(ch.challenge_id, created.credential, created.prf!));
      created.prf.fill(0);
      done();
      await load();
    } catch (e) {
      done();
      err.set(explain(e));
    }
  });
  show(
    header(
      h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back"),
      h("button", { type: "button", class: "ghost", onclick: () => lockVault() }, "Lock"),
    ),
    h(
      "section",
      { class: "card wide" },
      h("h1", {}, "Security"),
      h("h2", {}, "Passkeys"),
      notice ? h("p", { class: "notice" }, notice) : null,
      h(
        "p",
        { class: "muted" },
        "A passkey can unlock this vault instead of the master password. Only passkeys whose authenticator supports the PRF extension can be added. Your master password and recovery code keep working.",
      ),
      passkeysAvailable() ? null : h("p", { class: "notice" }, "This browser does not support passkeys."),
      list,
      err,
      add,
      seckeys.el,
      devkey.el,
      plan,
      devices,
      backup,
      offlineCopy.el,
      emergency.el,
      mcp.el,
      removal,
    ),
  );
  await load();
  devkey.load();
  await loadDevices();
  await seckeys.load();
  await offlineCopy.load();
  await emergency.load();
  await mcp.load();
}

/** "Chrome on Windows" from a user agent string; falls back to a short raw string. */
function deviceName(ua: string | null): string {
  if (!ua) return "Unknown device";
  if (/cap-cli|node/i.test(ua) && !/Mozilla/.test(ua)) return "Command line";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return browser && os ? `${browser} on ${os}` : browser || os || ua.slice(0, 60);
}

export function renderLocked(reason = "") {
  const err = errorBox();
  const pwIn = h("input", { type: "password", autocomplete: "current-password", required: true, autofocus: true });
  const submit = h("button", { type: "submit", class: "primary" }, "Unlock");
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => void signOut() }, "Sign out")),
    h(
      "form",
      {
        class: "card",
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const done = busy(submit, "Unlocking…");
          try {
            await client.unlock(state.email, pwIn.value);
            pwIn.value = "";
            await afterUnlock();
            renderList();
          } catch (e2) {
            done();
            if (e2 instanceof ApiError && e2.status === 401) {
              client.token = null;
              return renderAuth("signin", "Your session ended. Sign in again.");
            }
            err.set(explain(e2));
          }
        },
      },
      h("h1", { "data-testid": "locked" }, "Vault locked"),
      reason ? h("p", { class: "notice" }, reason) : null,
      h("p", { class: "muted", translate: "no" }, state.email),
      field("Master password", pwIn),
      err,
      submit,
      passkeysAvailable()
        ? h(
            "button",
            {
              type: "button",
              class: "ghost full",
              onclick: async (e: Event) => {
                err.set("");
                const done = busy(e.currentTarget as HTMLButtonElement, "Waiting for passkey…");
                try {
                  await passkeySignIn(state.email);
                } catch (e2) {
                  done();
                  err.set(explain(e2));
                }
              },
            },
            passkeyLabel("unlock"),
          )
        : null,
    ),
  );
}

export const hostOf = (url?: string) => {
  if (!url) return "";
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

export function matches(it: VaultItem, q: string): boolean {
  if (!q) return true;
  const b = it.body as ItemBody;
  return [b.title, b.username, b.url, b.notes, itemSummary(b), b.card_holder, b.full_name, folderOf(b)].some((v) => typeof v === "string" && v.toLowerCase().includes(q));
}

/** v0.31: the list shows only favorites (kept while the page is open). */
let favOnly = false;
/** v0.32: the folder shown ("" = all, NO_FOLDER = items without one). */
let folderPick = "";
const NO_FOLDER = " none"; // folder names are trimmed, so none starts with a space

export function renderList() {
  // Just unlocked after coming back from the card page: finish the subscription first.
  if (edition.pendingReturn()) return void renderPasskeys();
  const search = h("input", {
    type: "search",
    placeholder: "Search this vault",
    "aria-label": "Search",
    value: state.query,
    autofocus: true,
  });
  const list = h("ul", { class: "items", "data-testid": "items" });
  const count = h("p", { class: "muted" });
  // v0.31: favorites come first; the filter shows only them
  const favFilter = h("button", { type: "button", class: "ghost fav-filter", "aria-pressed": String(favOnly), "data-testid": "fav-filter" }, "★ Favorites");
  favFilter.addEventListener("click", () => {
    favOnly = !favOnly;
    draw();
  });
  const folderSel = h("select", { "aria-label": "Folder", "data-testid": "folder-filter", class: "folder-filter" });
  folderSel.addEventListener("change", () => {
    folderPick = folderSel.value;
    draw();
  });
  const inFolder = (it: VaultItem) => {
    if (!folderPick) return true;
    const f = folderOf(it.body as ItemBody);
    return folderPick === NO_FOLDER ? !f : f.toLowerCase() === folderPick.toLowerCase();
  };
  const isFav = (it: VaultItem) => (it.body as ItemBody | null)?.favorite === true;
  const canWrite = (it: VaultItem) => {
    const v = vaultOf(it.vault_id);
    return v.kind !== "emergency" && v.role !== "read";
  };
  const star = (it: VaultItem) => {
    const on = isFav(it);
    const label = on ? "Remove from favorites" : "Add to favorites";
    if (!canWrite(it)) return on ? h("span", { class: "fav on", title: "Favorite" }, "★") : null;
    const btn = h("button", { type: "button", class: on ? "fav on" : "fav", "aria-pressed": String(on), "aria-label": label, title: label, "data-testid": "fav" }, on ? "★" : "☆");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const body: ItemBody = { ...(it.body as ItemBody) };
      if (on) delete body.favorite;
      else body.favorite = true;
      try {
        const rev = await guarded(() => client.putItem(it.id, it.revision, body, it.vault_id));
        if (rev === undefined) return;
        items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) count.textContent = explain(e);
        await guarded(refresh);
      }
      draw();
    });
    return btn;
  };

  const draw = () => {
    const q = state.query.trim().toLowerCase();
    const anyFav = [...items.values()].some(isFav);
    if (!anyFav) favOnly = false;
    favFilter.hidden = !anyFav;
    favFilter.setAttribute("aria-pressed", String(favOnly));
    const names = folderNames([...items.values()].map((it) => it.body as ItemBody));
    if (folderPick && folderPick !== NO_FOLDER && !names.some((n) => n.toLowerCase() === folderPick.toLowerCase())) folderPick = "";
    if (!names.length) folderPick = "";
    folderSel.hidden = !names.length;
    folderSel.replaceChildren(
      h("option", { value: "" }, "All folders"),
      ...names.map((n) => h("option", { value: n, translate: "no" }, n)),
      h("option", { value: NO_FOLDER }, "No folder"),
    );
    folderSel.value = folderPick;
    const rows = [...items.values()]
      .filter((it) => it.body && matches(it, q) && (!favOnly || isFav(it)) && inFolder(it))
      .sort((a, b) => Number(isFav(b)) - Number(isFav(a)) || String((a.body as ItemBody).title).localeCompare(String((b.body as ItemBody).title)));
    list.replaceChildren(
      ...rows.map((it) => {
        const b = it.body as ItemBody;
        return h(
          "li",
          { class: "item-row" },
          h(
            "button",
            { type: "button", class: "item", onclick: () => renderEdit(it) },
            h("span", { class: "title", translate: b.title ? "no" : false }, b.title || "(untitled)"),
            subLine([
              [itemKind(b) === "note" ? "" : itemSummary(b), true],
              [itemKind(b) === "note" ? itemSummary(b) : "", false],
              [hostOf(b.url), true],
              [folderPick || !folderOf(b) ? "" : `📁 ${folderOf(b)}`, true],
              [hasTotp(b) ? "2FA" : "", false],
              [it.vault_id === client.personalVaultId ? "" : vaultLabel(vaultOf(it.vault_id)), false],
            ]),
          ),
          star(it),
        );
      }),
    );
    count.textContent =
      (items.size === 0 ? "No items yet." : `${rows.length} of ${items.size} items`) +
      (unreadable.size ? ` · ${unreadable.size} could not be decrypted on this device` : "");
  };
  search.addEventListener("input", () => {
    state.query = search.value;
    draw();
  });
  draw();

  const offline = client.isOffline;
  const snapNote = h("p", { class: "notice", "data-testid": "offline-note" });
  const newBtn = () => h("button", { type: "button", class: "primary", onclick: () => renderEdit(null) }, "New item");
  if (offline) {
    const n = client.pendingCount;
    const head = h("span", {}, "Offline copy.");
    const tail = n === 1 ? "1 change is kept on this device and sent when you sign in online." : n ? `${n} changes are kept on this device and sent when you sign in online.` : "Changes are kept on this device and sent when you sign in online.";
    snapNote.append(head, " ", h("span", {}, tail));
    void loadSnapshot().then((s) => {
      if (s) head.textContent = `Offline copy saved ${savedAt(s)}.`;
    });
  }
  if (offline)
    return show(
      header(h("button", { type: "button", class: "ghost", onclick: () => lockVault() }, "Lock")),
      h("section", { class: "card wide" }, h("h1", { class: "visually-hidden" }, "Items"), snapNote, h("div", { class: "row" }, search, folderSel, favFilter, newBtn()), count, list),
    );
  const sent = sentNotice.lines;
  sentNotice.lines = [];
  show(
    header(
      state.aliasesOn ? h("button", { type: "button", class: "ghost", onclick: () => void renderAliases() }, "Aliases") : null,
      h("button", { type: "button", class: "ghost", onclick: () => void renderSharing() }, "Sharing"),
      h("button", { type: "button", class: "ghost", onclick: () => void renderAudit() }, "Check"),
      h("button", { type: "button", class: "ghost", onclick: () => void renderPasskeys() }, "Security"),
      h("button", { type: "button", class: "ghost", onclick: () => lockVault() }, "Lock"),
      h("button", { type: "button", class: "ghost", onclick: () => void signOut() }, "Sign out"),
    ),
    h(
      "section",
      { class: "card wide" },
      h("h1", { class: "visually-hidden" }, "Items"),
      sent.length ? h("div", { class: "notice", "data-testid": "offline-sent" }, ...sent.map((l) => h("p", {}, l))) : null,
      emailBanner(),
      h("div", { class: "row" }, search, folderSel, favFilter, newBtn()),
      count,
      list,
      trashLink(),
      supportLink(),
    ),
  );
}
