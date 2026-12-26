// Support (v0.41): write to the people who run this server and read their answer here.
// The text is not end-to-end encrypted (the operator has to read it), so the screen
// says plainly not to paste passwords or other secrets.
import type { SupportMessage, SupportTicket } from "@cap/core";
import { busy, errorBox, explain, h, show } from "./dom.ts";
import { client } from "./state.ts";
import { guarded } from "./install.ts";
import { header, renderList } from "./screens.ts";
import { at, go } from "./router.ts";
import { navOn } from "./shell.ts";
import { edition } from "../edition.ts";

const SUBJECT_MAX = 120;
const BODY_MAX = 4000;
const when = (t: number) => new Date(t).toLocaleString();
const STATUS: Record<SupportTicket["status"], string> = { open: "Waiting for an answer", answered: "Answered", closed: "Closed" };

const warning = () =>
  h(
    "p",
    { class: "notice", "data-testid": "support-warning" },
    "Do not write passwords, recovery codes or other secrets here. Messages are read by the operator and are not end-to-end encrypted. We will never ask for your master password.",
  );

/** The link under the item list. */
const sendError = (e: unknown) => {
  const m = e instanceof Error ? e.message : "";
  if (m.endsWith("too many open requests")) return "You have 5 open requests. Close one before opening another.";
  if (m.includes("this request is too long")) return "This conversation is too long. Open a new request.";
  return explain(e);
};

/** The Support pages: "list" = your requests (/support), "new" = write a new one (/support/new). */
export async function renderSupport(page: "list" | "new" = "list") {
  navOn(page === "new" ? "support/new" : "support/list");
  at(page === "new" ? "/support/new" : "/support");
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "support-list" });
  const subject = h("input", { type: "text", maxlength: String(SUBJECT_MAX), required: true, "data-testid": "support-subject", autocomplete: "off" });
  const body = h("textarea", { rows: "6", maxlength: String(BODY_MAX), required: true, "data-testid": "support-body" });
  const send = h("button", { type: "submit", "data-testid": "support-send" }, "Send");
  // #4442: the edition's own fields (the hosted one asks what it is about) and the line under the button
  const extra = page === "new" && edition.supportFields ? await edition.supportFields().catch(() => null) : null;
  const form = h(
    "form",
    { class: "support-form" },
    extra?.el ?? null,
    h("label", { class: "field" }, h("span", {}, "Subject"), subject),
    h("label", { class: "field" }, h("span", {}, "Message"), body),
    h("div", { class: "row end" }, send),
    extra?.under ?? null,
  );
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const s = subject.value.trim();
    const b = body.value.trim();
    if (!s || !b) return err.set("Write a subject and a message.");
    const done = busy(send, "Sending…");
    err.set("");
    try {
      const kind = extra?.values().topic;
      if (extra && !kind) {
        err.set("Choose what it is about.");
        return;
      }
      const t = await guarded(() => client.supportOpen(s, b, kind));
      if (t === undefined) return;
      void renderThread(t.id, true);
    } catch (e) {
      err.set(sendError(e));
    } finally {
      done();
    }
  });

  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back")),
    h(
      "section",
      { class: "card wide" },
      ...(page === "new"
        ? [
            h("h1", {}, "New request"),
            h("p", { class: "muted" }, "Ask the people who run this server. The answer appears here, and we email you when there is one."),
            warning(),
            err,
            form,
          ]
        : [
            h("h1", {}, "Your requests"),
            err,
            list,
            h("div", { class: "row end" }, h("button", { type: "button", class: "primary", "data-testid": "support-new", onclick: () => go("/support/new") }, "New request")),
          ]),
    ),
  );
  if (page === "new") return;
  list.replaceChildren(h("li", { class: "muted" }, "Loading…"));
  try {
    const rows = await guarded(() => client.supportList());
    if (rows === undefined) return;
    if (!rows.length) return list.replaceChildren(h("li", { class: "muted" }, "No requests yet."));
    list.replaceChildren(
      ...rows.map((t) =>
        h(
          "li",
          { class: "support-row" },
          h(
            "button",
            { type: "button", class: "link", "data-testid": "support-ticket", onclick: () => void renderThread(t.id) },
            h("span", { class: "title", translate: "no" }, t.subject),
          ),
          h("span", { class: `sub st-${t.status}` }, h("span", {}, STATUS[t.status]), " · ", h("span", { translate: "no" }, when(t.updated_at))),
        ),
      ),
    );
  } catch (e) {
    list.replaceChildren();
    err.set(explain(e));
  }
}

export async function renderThread(id: string, sent = false) {
  navOn("support/list");
  at(`/support/${id}`);
  const err = errorBox();
  const box = h("div", { class: "support-thread", "data-testid": "support-thread" });
  const back = h("button", { type: "button", class: "ghost", onclick: () => void renderSupport() }, "Back");
  const title = h("h1", { translate: "no" }, "");
  const state = h("p", { class: "muted", "data-testid": "support-status" }, "");
  const reply = h("textarea", { rows: "4", maxlength: String(BODY_MAX), "data-testid": "support-reply" });
  const sendBtn = h("button", { type: "submit", "data-testid": "support-reply-send" }, "Send");
  const closeBtn = h("button", { type: "button", class: "ghost", "data-testid": "support-close" }, "Close this request");
  const form = h("form", {}, h("label", { class: "field" }, h("span", {}, "Reply"), reply), h("div", { class: "row end" }, closeBtn, sendBtn));

  const msg = (m: SupportMessage) =>
    h(
      "div",
      { class: `support-msg ${m.author}` },
      h("p", { class: "sub" }, h("span", {}, m.author === "staff" ? "Support" : "You"), " · ", h("span", { translate: "no" }, when(m.created_at))),
      h("p", { class: "support-text", translate: "no" }, m.body),
    );

  const load = async () => {
    const r = await guarded(() => client.supportGet(id));
    if (r === undefined) return;
    title.textContent = r.ticket.subject;
    state.textContent = STATUS[r.ticket.status];
    closeBtn.hidden = r.ticket.status === "closed";
    box.replaceChildren(...r.messages.map(msg));
  };

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const b = reply.value.trim();
    if (!b) return err.set("Write a message.");
    const done = busy(sendBtn, "Sending…");
    err.set("");
    try {
      if ((await guarded(() => client.supportReply(id, b).then(() => true))) === undefined) return;
      reply.value = "";
      await load();
    } catch (e) {
      err.set(sendError(e));
    } finally {
      done();
    }
  });
  closeBtn.addEventListener("click", async () => {
    const done = busy(closeBtn, "Closing…");
    err.set("");
    try {
      if ((await guarded(() => client.supportClose(id).then(() => true))) === undefined) return;
      await load();
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
    }
  });

  show(
    header(back),
    h(
      "section",
      { class: "card wide" },
      title,
      state,
      sent ? h("p", { class: "notice", "data-testid": "support-sent" }, "Sent. We will answer here and email you when we do.") : null,
      warning(),
      err,
      box,
      form,
    ),
  );
  try {
    await load();
  } catch (e) {
    err.set(explain(e));
  }
}
