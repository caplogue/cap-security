// ---------- #2697 approve a computer's request on this phone ----------
//
// cap-mcp on a computer (the local MCP an AI assistant uses) asks to unlock the vault or to copy one field to that
// computer's clipboard. While this vault is open here, the request shows up as a card; approving it answers
// without the master password leaving this device (packages/core/src/approve.ts, docs/PHONE_APPROVAL.md):
// an unlock seals the vault key to that computer only, a copy is an HMAC only the vault key can make.
// The first request from a computer shows the 6-digit code to compare with the one the assistant shows; after
// "Remember this computer" its key is kept here (localStorage, not a secret) and a changed key is warned about.

import { ApiError, type PendingApproval } from "@cap/core";
import { busy, explain, h } from "./dom.ts";
import { client } from "./state.ts";
import { translateTree } from "../i18n/index.ts";

const POLL_MS = 4000;
const KNOWN = "cap.approvalDevices";
const ROOT_ID = "approval-cards";

let timer: ReturnType<typeof setInterval> | undefined;
const cards = new Map<string, HTMLElement>();

type Known = Record<string, string>; // device_id → the name it had when remembered

function known(): Known {
  try {
    const v = JSON.parse(localStorage.getItem(KNOWN) ?? "{}") as unknown;
    return v && typeof v === "object" ? (v as Known) : {};
  } catch {
    return {};
  }
}

function remember(deviceId: string, name: string) {
  try {
    localStorage.setItem(KNOWN, JSON.stringify({ ...known(), [deviceId]: name }));
  } catch {}
}

/** Starts looking for requests (after an unlock). */
export function startApprovals() {
  stopApprovals();
  void tick();
  timer = setInterval(() => void tick(), POLL_MS);
}

/** Stops and takes every card away (on lock and sign-out). */
export function stopApprovals() {
  if (timer) clearInterval(timer);
  timer = undefined;
  for (const el of cards.values()) el.remove();
  cards.clear();
  document.getElementById(ROOT_ID)?.remove();
}

async function tick() {
  if (!client.accountId || client.isOffline || client.isService) return;
  let list: PendingApproval[];
  try {
    list = await client.pendingApprovals();
  } catch (e) {
    // #5163: the sign-in has ended on the server (expired, or ended from another device) while this page stayed
    // open. Asking again every 4 seconds only adds a 401 each time (15 a minute into the operator's count of
    // refusals, which read as someone guessing); the next unlock or sign-in starts the looking again.
    if (e instanceof ApiError && e.status === 401) stopApprovals();
    return; // no network, or an older server: try again at the next tick
  }
  const ids = new Set(list.map((a) => a.id));
  for (const [id, el] of cards) {
    if (!ids.has(id) && !el.dataset.done) {
      el.remove();
      cards.delete(id);
    }
  }
  for (const a of list) if (!cards.has(a.id)) show(a);
}

function root(): HTMLElement {
  let r = document.getElementById(ROOT_ID);
  if (!r) {
    r = h("div", { id: ROOT_ID, class: "approval-cards" });
    document.body.append(r);
  }
  return r;
}

const FIELD: Record<string, string> = { password: "Password", username: "Username", notes: "Notes", totp: "One-time code" };

function show(a: PendingApproval) {
  const d = a.request.detail;
  const k = known();
  const isKnown = k[a.device_id] !== undefined;
  // a remembered name now arriving with another key: someone else may be asking under that name
  const nameReused = !isKnown && Object.values(k).includes(d.device);
  const remember_ = h("input", { type: "checkbox", checked: "" }) as HTMLInputElement;
  const err = h("p", { class: "error", role: "alert" });
  const approve = h("button", { class: "primary", type: "button", "data-testid": "approval-approve" }, "Approve");
  const deny = h("button", { type: "button", "data-testid": "approval-deny" }, "Deny");
  const card = h(
    "section",
    { class: "approval-card", role: "alertdialog", "aria-labelledby": `ap-${a.id}`, "data-testid": "approval-card", "data-kind": d.kind },
    h("h2", { id: `ap-${a.id}` }, d.kind === "unlock" ? "A computer asks to unlock your vault" : "A computer asks to copy from your vault"),
    h(
      "dl",
      {},
      h("dt", {}, "Computer"),
      h("dd", { "data-testid": "approval-device" }, d.device),
      ...(d.kind === "fill"
        ? [h("dt", {}, "Item"), h("dd", {}, d.title ?? ""), h("dt", {}, "Field"), h("dd", {}, FIELD[d.field ?? ""] ?? d.field ?? "")]
        : []),
      h("dt", {}, "Code"),
      h("dd", { class: "approval-code", "data-testid": "approval-code" }, a.code),
    ),
    nameReused
      ? h("p", { class: "approval-warn" }, "This computer name was remembered with a different key. Approve only if you set this computer up again yourself.")
      : null,
    isKnown
      ? h("p", { class: "muted" }, "A computer you remembered on this phone.")
      : h("p", { class: "approval-warn" }, "First request from this computer. Approve only if the code is the same as the one your AI assistant shows."),
    d.kind === "unlock"
      ? h("p", { class: "muted" }, "Your master password stays on this phone. The computer gets the key to open the vault until it locks again.")
      : h("p", { class: "muted" }, "The value goes to that computer's clipboard only and is not shown to the assistant."),
    isKnown ? null : h("label", { class: "check" }, remember_, " ", "Remember this computer"),
    err,
    h("div", { class: "row" }, approve, deny),
  );
  const answer = async (yes: boolean) => {
    const done = busy(yes ? approve : deny, yes ? "Approving…" : "Denying…");
    try {
      await client.answerApproval(a, yes);
      if (yes && !isKnown && remember_.checked) remember(a.device_id, d.device);
      card.dataset.done = "1";
      card.replaceChildren(h("p", { role: "status" }, yes ? "Approved. You can go back to your assistant." : "Denied. Nothing was sent."));
      translateTree(card);
      setTimeout(() => {
        card.remove();
        cards.delete(a.id);
      }, 4000);
    } catch (e) {
      done();
      err.textContent = explain(e);
    }
  };
  approve.addEventListener("click", () => void answer(true));
  deny.addEventListener("click", () => void answer(false));
  cards.set(a.id, card);
  root().append(card);
  translateTree(card);
}
