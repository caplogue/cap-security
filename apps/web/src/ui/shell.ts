// ---------- the signed-in frame: top bar, side menu, footer ----------
//
// The same layout (and class names) as the dashboard frame of the operator's other services:
// a top bar with the menu toggle, the name and a round account menu; a menu on the left
// (narrow on a wide screen when folded, a drawer on a small one); the screen; a footer.
// Built as DOM (the page's CSP allows no inline script and no innerHTML). Screens before the
// vault is open (sign-in, sign-up, the recovery code) keep the plain page.

import { h } from "./dom.ts";
import { translateTree } from "../i18n/index.ts";
import { go } from "./router.ts";
import { versionLine } from "./version.ts";

export type NavDef = {
  key: string;
  label: string;
  icon: string;
  /** the screen's path; a group (with children) has none of its own */
  href?: string;
  /** a group: closed in the menu until one of its pages is open */
  children?: NavDef[];
  /** hidden when this returns false (offline, a feature the server has off) */
  when?(): boolean;
  testid?: string;
};
export type ShellOptions = {
  appName: string;
  nav: NavDef[];
  lock(): void;
  signOut(): void;
  /** sections of the account menu (top right), between the signed-in address and signing out */
  account?: { label: string; items: NavDef[] }[];
  /** the signed-in address, at the top of the account menu */
  who(): string;
  /** whether to show the frame now (the vault is open) */
  open(): boolean;
  /** read when the frame is first shown (the edition is not loaded yet when the screens module is) */
  footer?(): { copyright: string; links: { href: string; label: string; /** a proper name: never translated */ name?: boolean }[]; siteTop?: string } | undefined;
  /** a band at the very top of every signed-in screen (none = no band) */
  band?(): HTMLElement | null;
};

// line icons (24×24, currentColor)
export const ICON = {
  items: "M4 6h16M4 12h16M4 18h10",
  alias: "M4 6h16v12H4zM4 7l8 6 8-6",
  share: "M8 12a3 3 0 1 1 0-.01M18 6a3 3 0 1 1 0-.01M18 18a3 3 0 1 1 0-.01M10.6 10.7l4.8-3M10.6 13.3l4.8 3",
  check: "M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
  security: "M8 15a4 4 0 1 1 0-.01M11 12l9-9M17 6l3 3",
  support: "M12 21a9 9 0 1 1 0-18 9 9 0 0 1 0 18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17h.01",
  menu: "M4 7h16M4 12h16M4 17h16",
  down: "M6 9l6 6 6-6",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  logout: "M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11",
  home: "M3 11l9-8 9 8M5 10v10h14V10",
};

const NS = "http://www.w3.org/2000/svg";
function icon(d: string): SVGSVGElement {
  const s = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" }))
    s.setAttribute(k, v);
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
}

const KEY = "cap_nav";
const html = document.documentElement;
let opts: ShellOptions | null = null;
let active = "items";
let plain = false;
let top: HTMLElement, side: HTMLElement, backdrop: HTMLElement, foot: HTMLElement, sideList: HTMLElement, whoBox: HTMLElement, menuBody: HTMLElement, menu: HTMLDetailsElement;

/** Marks the side menu's current entry (kept until another screen sets its own): a page key, "group/page" inside a group. */
export function navOn(key: string) {
  active = key;
}
/** The next screen shows without the frame (the recovery code right after signing up). */
export function plainNext() {
  plain = true;
}

function closeNav() {
  html.classList.remove("nav-open");
}

export function setupShell(o: ShellOptions) {
  opts = o;
  try {
    if (innerWidth > 900 && localStorage.getItem(KEY) === "mini") html.classList.add("mini");
  } catch {}
  const toggle = h("button", { class: "icb", id: "navtg", type: "button", "aria-label": "Open or close the menu", title: "Menu" }, icon(ICON.menu));
  toggle.addEventListener("click", () => {
    if (innerWidth > 900) {
      html.classList.toggle("mini");
      try {
        localStorage.setItem(KEY, html.classList.contains("mini") ? "mini" : "full");
      } catch {}
    } else html.classList.toggle("nav-open");
  });
  const lock = h("button", { class: "icb", type: "button", "aria-label": "Lock", title: "Lock", "data-testid": "shell-lock" }, icon(ICON.lock));
  lock.addEventListener("click", () => o.lock());
  whoBox = h("div", { class: "hd2" });
  const out = h("button", { type: "button" }, icon(ICON.logout), "Sign out");
  out.addEventListener("click", () => {
    menu.open = false;
    o.signOut();
  });
  menu = h(
    "details",
    { class: "skm um" },
    h("summary", { class: "icb", "aria-label": "Account", title: "Account", "data-testid": "account-menu" }, h("span", { class: "avatar", "aria-hidden": "true" })),
    h("div", { class: "dd r" }, whoBox, (menuBody = h("div", { class: "um-body" })), out, versionLine()),
  ) as HTMLDetailsElement;
  top = h(
    "header",
    { class: "top" },
    toggle,
    h("span", { class: "logo", translate: "no" }, o.appName),
    h("span", { class: "sp" }),
    lock,
    menu,
  );
  sideList = h("div", { class: "grp" });
  side = h("aside", { class: "side", "aria-label": "Menu" }, h("nav", {}, sideList));
  backdrop = h("div", { class: "backdrop" });
  backdrop.addEventListener("click", closeNav);
  foot = h("footer", { class: "ft" }, h("div", { class: "fi" }));
  document.addEventListener("click", (e) => {
    if (menu.open && !menu.contains(e.target as Node)) menu.open = false;
  });
  addEventListener("resize", () => {
    if (innerWidth > 900) closeNav();
  });
}

function navLink(n: NavDef, sub: boolean): HTMLElement {
  const on = n.key === active;
  const a = h("a", { href: n.href ?? "/", class: on ? (sub ? "it sub on" : "it on") : sub ? "it sub" : "it", title: n.label }, sub ? "" : icon(n.icon), h("span", { class: "lb" }, n.label));
  if (on) a.setAttribute("aria-current", "page");
  if (n.testid) a.setAttribute("data-testid", n.testid);
  a.addEventListener("click", (e) => {
    // a new tab or window keeps the browser's own handling
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    closeNav();
    active = n.key;
    go(n.href ?? "/");
  });
  return a;
}

/** An entry of the account menu: the same in-app navigation as the side menu, then the menu closes. */
function menuLink(n: NavDef): HTMLElement {
  const on = n.key === active;
  const a = h("a", { href: n.href ?? "/", class: on ? "on" : "" }, n.label);
  if (on) a.setAttribute("aria-current", "page");
  if (n.testid) a.setAttribute("data-testid", n.testid);
  a.addEventListener("click", (e) => {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    menu.open = false;
    active = n.key;
    go(n.href ?? "/");
  });
  return a;
}

/** Redraws the side menu in place (an entry's condition changed). */
export function redrawNav() {
  if (!opts || !side?.isConnected) return;
  drawNav(opts);
  translateTree(side);
}

function drawNav(o: ShellOptions) {
  const shown = (n: NavDef) => !n.when || n.when();
  sideList.replaceChildren(
    ...o.nav.filter(shown).map((n) => {
      if (!n.children) return navLink(n, false);
      const kids = n.children.filter(shown);
      const inside = kids.some((k) => k.key === active);
      const sum = h("summary", { class: inside ? "it in" : "it", title: n.label }, icon(n.icon), h("span", { class: "lb" }, n.label), h("span", { class: "chev", "aria-hidden": "true" }, icon(ICON.down)));
      if (n.testid) sum.setAttribute("data-testid", n.testid);
      const d = h("details", { class: "fold", open: inside }, sum, ...kids.map((k) => navLink(k, true))) as HTMLDetailsElement;
      // the narrow menu shows only icons: opening a group widens it first
      sum.addEventListener("click", (e) => {
        if (innerWidth > 900 && html.classList.contains("mini")) {
          e.preventDefault();
          html.classList.remove("mini");
          d.open = true;
        }
      });
      return d;
    }),
  );
  const shownKids = (items: NavDef[]) => items.filter(shown);
  const top = o.footer?.()?.siteTop;
  menuBody.replaceChildren(
    ...(o.account ?? []).flatMap((sec) => {
      const kids = shownKids(sec.items);
      return kids.length ? [h("div", { class: "hd" }, sec.label), ...kids.map(menuLink)] : [];
    }),
    // the service's public top page, as in the shared dashboard kit (siteTop)
    top ? h("a", { class: "um-top", href: top }, icon(ICON.home), "Site top") : "",
  );
  const who = o.who();
  whoBox.replaceChildren(h("b", {}, "Signed in"), h("small", { translate: "no" }, who));
  (menu.querySelector(".avatar") as HTMLElement).textContent = ([...who][0] ?? "?").toUpperCase();
}

/** The band for the top of the screen just shown (null = none, or the frame is not shown). */
export function shellBand(): HTMLElement | null {
  if (!opts?.band || !document.body.classList.contains("hs")) return null;
  const b = opts.band();
  if (b) translateTree(b);
  return b;
}
/** Puts the band of the current screen in place again (what it depends on changed). */
export function refreshBand(app: HTMLElement) {
  app.querySelector(":scope>[data-band]")?.remove();
  const b = shellBand();
  if (b) {
    b.setAttribute("data-band", "");
    app.prepend(b);
  }
}

/** Called by show() before each screen: puts the frame in place or takes it away. */
export function syncShell(app: HTMLElement) {
  if (!opts) return;
  const on = opts.open() && !plain;
  plain = false;
  document.body.classList.toggle("hs", on);
  const lang = document.querySelector<HTMLElement>("footer.lang");
  if (!on) {
    for (const el of [top, side, backdrop, foot]) el.remove();
    closeNav();
    if (lang && lang.parentElement !== document.body) document.body.append(lang);
    return;
  }
  drawNav(opts);
  menu.open = false;
  if (!top.isConnected) app.before(top, side, backdrop);
  if (!foot.isConnected) {
    const f = opts.footer?.();
    if (f && !foot.firstElementChild!.childElementCount)
      foot.firstElementChild!.append(h("span", { translate: "no" }, f.copyright), ...f.links.map((l) => h("a", { href: l.href, target: "_blank", rel: "noopener", translate: l.name ? "no" : false }, l.label)));
    app.after(foot);
  }
  if (lang && lang.parentElement !== foot.firstElementChild) foot.firstElementChild!.append(lang);
  for (const el of [top, side, foot]) translateTree(el);
}
