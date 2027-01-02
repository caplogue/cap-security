// Service worker of the web vault (v0.17): keeps the page itself so the vault
// opens with no connection. It never touches /api/* or /mcp, and holds no keys
// and no vault data (the opt-in offline copy lives in IndexedDB, encrypted).
// Network first: the cached page is used only when the network fails, so a
// new deployment is picked up at once. The cache name carries the build hash
// (filled in by scripts/build.mjs), so a new build replaces the old cache.
// #2704: it also shows the notification of a computer's approval request (Web Push, docs/PHONE_APPROVAL.md):
// the push holds only the kind and the computer's name; opening it brings the vault forward, where the card waits.
const CACHE = "cap-shell-%BUILD%";
const SHELL = ["/", "/app.js", "/app.css", "/manifest.webmanifest", "/favicon.svg", "/favicon.ico", "/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches
      .open(CACHE)
      .then((c) => c.addAll(SHELL.map((p) => new Request(p, { cache: "no-store" }))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("cap-shell-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/mcp") return;
  const isPage = req.mode === "navigate";
  if (!isPage && !SHELL.includes(url.pathname)) return;
  e.respondWith(
    fetch(req).catch(async () => {
      const hit = await caches.open(CACHE).then((c) => c.match(isPage ? "/" : url.pathname));
      return hit ?? Response.error();
    }),
  );
});

// ---------- #2704: a computer asks this phone to confirm ----------
// #5134 the words: the title says what is asked, the body is the computer's name and nothing more. Chrome on
// Android judges the text of every web notification on the phone and replaces what it finds suspicious with a
// warning; sentences such as "asks to unlock your vault. Open to check." were replaced every time. Measured on a
// phone with apps/web/test/push-warn-device.mjs before changing a word here (docs/PHONE_APPROVAL.md).
const PUSH_TEXT = {
  ja: { unlock: (d) => ["CAP SECURITY：保管庫を開く", d], fill: (d) => ["CAP SECURITY：コピー", d] },
  en: { unlock: (d) => ["CAP SECURITY", `${d}: unlock`], fill: (d) => ["CAP SECURITY", `${d}: copy`] },
};

self.addEventListener("push", (e) => {
  let d = {};
  try {
    d = e.data ? e.data.json() : {};
  } catch {}
  if (d.t !== "approval") return;
  const t = (self.navigator.language || "").toLowerCase().startsWith("ja") ? PUSH_TEXT.ja : PUSH_TEXT.en;
  const device = String(d.device || "").slice(0, 64) || "?";
  const [title, body] = (d.kind === "fill" ? t.fill : t.unlock)(device);
  e.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag: "cap-approval",
      renotify: true,
      icon: "/icon-192.png",
      data: { url: "/" },
    }),
  );
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const w of list) if (new URL(w.url).origin === self.location.origin && "focus" in w) return w.focus();
      return self.clients.openWindow("/");
    }),
  );
});
