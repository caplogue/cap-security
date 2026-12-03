// Service worker of the web vault (v0.17): keeps the page itself so the vault
// opens with no connection. It never touches /api/* or /mcp, and holds no keys
// and no vault data (the opt-in offline copy lives in IndexedDB, encrypted).
// Network first: the cached page is used only when the network fails, so a
// new deployment is picked up at once. The cache name carries the build hash
// (filled in by scripts/build.mjs), so a new build replaces the old cache.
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
