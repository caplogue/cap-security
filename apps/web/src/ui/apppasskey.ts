// #1660: the Android app as the phone's passkey provider (apps/android CapCredentialService.java,
// PasskeyActivity.java): the vault opened at /passkey to sign in to a site or an app with one of the vault's
// passkeys, or to save a new one, when Android's passkey sheet chose CAP SECURITY.
//
// The app gives this page window.CAPPasskey (an androidx.webkit WebMessageListener that exists only in the
// vault's origin and answers only the top frame; answers come back as message events, JSON strings):
//   {id, op: "request"}  → {id, ok, mode: "get"|"create", origin, rpId, app, rpName, userName, userDisplayName,
//                           allow: [credential ids], exclude: [credential ids]}. origin and rpId were worked out
//                           by the app from the calling browser or app (Caller.java), never from the site alone
//   {id, op: "use", passkey}  the chosen passkey (the item's StoredPasskey as JSON): the app checks it is for
//                           this rpId and one the site listed, signs (Passkey.java) and closes
//   {id, op: "make"}     → {id, ok, stored}: a new key pair made in the app, to be saved in the vault
//   {id, op: "saved", credentialId}  the item was saved: the app answers the site and closes
//   {id, op: "cancel", error?}  closes; the site sees error (a WebAuthn error name) or NotAllowedError
// #1663: the iOS app's AutoFill extension gives the same bridge (apps/ios CredentialProviderViewController.swift) when
// iOS's passkey sheet chose CAP SECURITY: like Windows, iOS passes the rpId only, so origin is https://<rpId>, and the
// app signs iOS's clientDataHash.
// #1673: the Mac's credential provider extension (the same Swift source as iOS, user agent CAPSecurityMac/) gives the
// same bridge for Safari's and the Mac apps' passkey sheet. iOS and the Mac also keep the system's list of the vault's
// passkey names (ASCredentialIdentityStore): when the request says identities: true, the page sends identitiesOf()
// (rpId, user name, credential id, user handle; never a key) each time it opens and after a passkey was saved.
// #1672: the Windows desktop app gives the same bridge (apps/desktop/src/preload.cjs → ospasskey.mjs) when Windows 11's
// passkey window chose CAP SECURITY. Windows passes the rpId only (the browser checked the origin), so origin is
// https://<rpId> and caller is the asking program (msedge.exe…); the app signs from Windows' clientDataHash.
// A web page's rpId is checked once more here with the public suffix list (allowedRpId, the extension's rule).
// Only the chosen passkey leaves the page; nothing is written anywhere but the vault itself.
import { allowedRpId, type ItemBody, itemKey, newId, registrableDomain, type StoredPasskey, type VaultItem } from "@cap/core";
import { errorBox, h, show } from "./dom.ts";
import { t } from "../i18n/index.ts";
import { client, items } from "./state.ts";
import { route } from "./router.ts";
import { header } from "./screens.ts";

type Bridge = {
  postMessage(json: string): void;
  addEventListener(t: "message", f: (e: { data: unknown }) => void): void;
};

export interface PasskeyRequest {
  mode: "get" | "create";
  origin: string;
  rpId: string;
  app: string;
  rpName: string;
  userName: string;
  allow: string[];
  exclude: string[];
}

const passkeyOf = (it: VaultItem): StoredPasskey | null => {
  const p = (it.body as ItemBody | null)?.passkey as StoredPasskey | undefined;
  return !it.deleted && p && typeof p.rpId === "string" && typeof p.credentialId === "string" && typeof p.privateKey === "string" ? p : null;
};

/** The vault's passkeys this request may use: the same rpId, and one the site listed when it listed any. */
export function passkeysFor(r: Pick<PasskeyRequest, "rpId" | "allow">, all: Iterable<VaultItem>): { it: VaultItem; pk: StoredPasskey }[] {
  const out: { it: VaultItem; pk: StoredPasskey }[] = [];
  for (const it of all) {
    const pk = passkeyOf(it);
    if (pk && pk.rpId === r.rpId && (!r.allow.length || r.allow.includes(pk.credentialId))) out.push({ it, pk });
  }
  return out.sort((a, b) => (a.pk.userName || "").localeCompare(b.pk.userName || ""));
}

/** #1673: the names of the vault's passkeys for the system's list (no private key, no prf secret). */
export function identitiesOf(all: Iterable<VaultItem>): { rpId: string; userName: string; credentialId: string; userHandle: string }[] {
  const out: { rpId: string; userName: string; credentialId: string; userHandle: string }[] = [];
  for (const it of all) {
    const pk = passkeyOf(it);
    if (pk) out.push({ rpId: pk.rpId, userName: pk.userName || "", credentialId: pk.credentialId, userHandle: pk.userHandle || "" });
  }
  return out;
}

/** For a browser's page: the rpId the app gave must also pass the extension's rule (with the public suffix list). */
export function rpOk(r: Pick<PasskeyRequest, "origin" | "rpId" | "app">): boolean {
  if (r.app) return true; // an app: the site's Digital Asset Links were checked by the app
  let host: string;
  try {
    host = new URL(r.origin).hostname;
  } catch {
    return false;
  }
  return allowedRpId(r.origin, r.rpId, host === "localhost" ? null : registrableDomain(host)) === r.rpId;
}

function bridge(): Bridge | null {
  if (!/CAPSecurity(Android|Desktop|iOS|Mac)\//.test(navigator.userAgent)) return null;
  const b = (window as unknown as { CAPPasskey?: Bridge }).CAPPasskey;
  return b && typeof b.postMessage === "function" ? b : null;
}

function asker(b: Bridge) {
  const waiting = new Map<string, (a: Record<string, unknown>) => void>();
  b.addEventListener("message", (e) => {
    let a: Record<string, unknown>;
    try {
      a = JSON.parse(String(e.data)) as Record<string, unknown>;
    } catch {
      return;
    }
    const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
    if (!done) return;
    waiting.delete(a.id as string);
    done(a);
  });
  return (m: Record<string, string>) =>
    new Promise<Record<string, unknown>>((resolve) => {
      const id = crypto.randomUUID();
      waiting.set(id, resolve);
      b.postMessage(JSON.stringify({ ...m, id }));
    });
}

let ask: ReturnType<typeof asker> | null = null;

const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const str = (v: unknown) => (typeof v === "string" ? v : "");

async function renderPasskey() {
  const b = bridge();
  if (!b) return;
  ask ??= asker(b);
  const got = await ask({ op: "request" });
  const r: PasskeyRequest = {
    mode: got.mode === "create" ? "create" : "get",
    origin: str(got.origin), rpId: str(got.rpId), app: str(got.app), rpName: str(got.rpName), userName: str(got.userName),
    allow: strs(got.allow), exclude: strs(got.exclude),
  };
  const caller = str(got.caller);
  // #2468: the request's number; a newer request ends this one, and the app refuses answers with an older number
  const rid = str(got.rid);
  // Android closes the screen itself; the desktop window goes back to the vault (#1672)
  const leave = () => {
    if (!/CAPSecurityDesktop\//.test(navigator.userAgent)) return;
    history.replaceState(null, "", "/");
    dispatchEvent(new PopStateEvent("popstate"));
  };
  const cancel = (error = "") => void ask!({ op: "cancel", error, rid }).then(leave);
  // the site's request was given back to Windows so the vault's own key could be used (desktopkey.ts): say what is next
  if (got.ok !== true && got.again === true && r.rpId) {
    show(
      header(),
      h(
        "section",
        { class: "card", "data-testid": "passkey-again" },
        h("h1", {}, "Your vault is open"),
        h("p", {}, "Go back to the browser and choose the passkey once more. The vault stays open, so your key is not needed again."),
        h("p", { class: "muted", translate: "no" }, [r.rpId, caller].filter(Boolean).join(" · ")),
        h("p", {}, h("button", { type: "button", class: "primary", "data-testid": "passkey-again-ok", onclick: leave }, "OK")),
      ),
    );
    return;
  }
  if (got.ok !== true || !r.rpId) return cancel();
  // #1673: the system's list of passkey names, kept fresh from the vault that is open now
  const keepList = () => (got.identities === true ? ask!({ op: "identities", list: JSON.stringify(identitiesOf(items.values())), rid }) : Promise.resolve({}));
  void keepList();
  if (!rpOk(r)) return cancel("SecurityError");
  const err = errorBox();
  const site = h("strong", { translate: "no", "data-testid": "passkey-site" }, r.rpId);
  const cancelButton = (error = "") => h("button", { type: "button", class: "ghost", "data-testid": "passkey-cancel", onclick: () => cancel(error) }, "Cancel");
  const cancelBtn = cancelButton();
  const who = r.app || caller;
  const from = who ? h("p", { class: "muted", "data-testid": "passkey-from" }, h("span", {}, "Asked by the app "), h("span", { translate: "no" }, who)) : null;

  if (r.mode === "create") {
    const known = passkeysFor({ rpId: r.rpId, allow: [] }, items.values()).some((x) => r.exclude.includes(x.pk.credentialId));
    if (known) {
      show(header(), h("section", { class: "card", "data-testid": "passkey" }, h("h1", {}, "Save a passkey"), h("p", { "data-testid": "passkey-exists" }, "Your vault already has a passkey for this account."), h("p", {}, cancelButton("InvalidStateError"))));
      return;
    }
    const save = h("button", { type: "button", class: "primary", "data-testid": "passkey-save" }, "Save passkey");
    let busy = false;
    save.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      err.set("");
      let step = "make";
      try {
        const m = await ask!({ op: "make", rid });
        const stored = m.stored as StoredPasskey | undefined;
        if (m.ok !== true || !stored || stored.rpId !== r.rpId) throw new Error(str(m.error) || "no key");
        const body: ItemBody = { title: r.rpName || r.rpId, url: `https://${r.rpId}`, username: stored.userName, passkey: stored };
        const id = newId();
        step = "vault";
        const vaultId = client.personalVaultId;
        if (!vaultId) throw new Error("no personal vault");
        const rev = await client.putItem(id, 0, body, vaultId);
        const saved: VaultItem = { vault_id: vaultId, id, revision: rev, deleted: false, updated_at: Date.now(), body };
        items.set(itemKey(saved), saved);
        await keepList();
        step = "answer";
        const done = await ask!({ op: "saved", credentialId: stored.credentialId, rid });
        if (done.ok !== true) throw new Error(str(done.error));
        leave();
      } catch (e) {
        // the step and the reason, so a failed save can be told apart (#1672): make = the app's key, vault = the save, answer = the reply to Windows
        err.set(`${t("The passkey could not be saved.")} (${step}: ${str((e as Error)?.message ?? e) || "?"})`);
      } finally {
        busy = false;
      }
    });
    show(
      header(),
      h(
        "section",
        { class: "card", "data-testid": "passkey" },
        h("h1", {}, "Save a passkey"),
        h("p", { class: "muted" }, h("span", {}, "A new passkey for "), site),
        r.userName ? h("p", { translate: "no", "data-testid": "passkey-user" }, r.userName) : null,
        from,
        err,
        h("p", {}, save, " ", cancelBtn),
      ),
    );
    return;
  }

  const found = passkeysFor(r, items.values());
  const list = h("ul", { class: "items", "data-testid": "passkey-items" });
  for (const { it, pk } of found) {
    const btn = h(
      "button",
      { type: "button", class: "row", "data-testid": "passkey-item" },
      h("strong", { translate: "no" }, (it.body as ItemBody).title || r.rpId),
      pk.userName ? h("span", { class: "muted", translate: "no" }, ` ${pk.userName}`) : null,
    );
    btn.addEventListener("click", async () => {
      err.set("");
      const a = await ask!({ op: "use", passkey: JSON.stringify(pk), rid });
      if (a.ok !== true) err.set(t("This passkey could not be used."));
      else leave();
    });
    list.append(h("li", {}, btn));
  }
  show(
    header(),
    h(
      "section",
      { class: "card", "data-testid": "passkey" },
      h("h1", {}, "Sign in with a passkey"),
      h("p", { class: "muted" }, h("span", {}, "Passkeys saved for "), site),
      from,
      found.length ? list : h("p", { "data-testid": "passkey-none" }, "No passkey in your vault is saved for this site."),
      err,
      h("p", {}, cancelBtn),
    ),
  );
}

// only inside the Android app's passkey provider screen (the bridge exists there alone)
if (bridge()) route(/^\/passkey$/, () => renderPasskey());
