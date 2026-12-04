// ---------- one URL per screen ----------
//
// Every signed-in screen has its own path (/items, /items/<id>, /security/passkeys…), so a
// screen can be reloaded, bookmarked, opened in a new tab and reached with the browser's
// Back and Forward. A screen marks its path with at() when it draws; the browser's history
// and a fresh page load go through open(). While the vault is locked or signed out the path
// stays in the address bar, and the same screen opens once the vault is open again.
// The paths hold no item data: an item's path carries only its random id.

type Run = (m: RegExpMatchArray, q: URLSearchParams) => unknown;
const routes: { re: RegExp; run: Run }[] = [];
let ready = () => false;

/** Adds a screen: its path pattern (anchored) and how to draw it. */
export function route(re: RegExp, run: Run) {
  routes.push({ re, run });
}

/** Says when screens may open (the vault is open); until then history moves only change the address. */
export function whenReady(fn: () => boolean) {
  ready = fn;
}

/** Called by a screen as it draws: puts its path in the address bar (a new history entry when it changes). */
export function at(path: string) {
  const now = location.pathname + location.search;
  if (now === path) return;
  history.pushState(null, "", path);
}

/** Replaces the address without a new history entry (a redirect, e.g. "/" → "/items"). */
export function replaceAt(path: string) {
  if (location.pathname + location.search !== path) history.replaceState(null, "", path + location.hash);
}

/** Draws the screen of the current address. Returns false when no screen has this path. */
export function openCurrent(): boolean {
  const q = new URLSearchParams(location.search);
  for (const r of routes) {
    const m = location.pathname.match(r.re);
    if (m) {
      void r.run(m, q);
      return true;
    }
  }
  return false;
}

/** Goes to a path and draws its screen (the side menu's links). */
export function go(path: string) {
  at(path);
  if (!openCurrent()) {
    replaceAt("/items");
    openCurrent();
  }
}

addEventListener("popstate", () => {
  if (ready()) openCurrent();
});
