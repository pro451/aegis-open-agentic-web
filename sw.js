// Aegis service worker — offline demo, updates never stuck.
// Strategy: navigations + HTML network-first (fresh shell when online,
// cached shell offline); versioned assets (?v=12) cache-first; everything
// else stale-while-revalidate. Bump CACHE on every release; old caches
// are deleted on activate and skipWaiting + clients.claim take over fast.
const CACHE = "aegis-v12";
const CORE = [
  "./", "./index.html", "./api.html", "./404.html", "./styles.css?v=12", "./app.js?v=12",
  "./site.js?v=12", "./site-actions.js", "./trust/aegis-trust.js",
  "./trust/aegis-v11.js", "./trust/aegis-actions-core.js",
  "./sdk/aegis.js", "./sdk/aegis-widget.js?v=12", "./sdk/playground.js",
  "./sdk/keys.js", "./manifest.webmanifest", "./icon-192.png", "./icon-512.png",
  "./og-image.svg", "./agent-manifest.json", "./aegis.network.json",
  "./peers/safe-peer/agent-manifest.json",
  "./peers/safe-peer/harbor_library.network.json",
  "./peers/malicious-peer/agent-manifest.json",
  "./peers/malicious-peer/totallysafe_deals.network.json",
];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE)
    .then((c) => Promise.allSettled(CORE.map((u) => c.add(u))))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const { request } = e;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // peers/LLM: network only, never cached
  const isHtml = request.mode === "navigate" || url.pathname.endsWith(".html") || url.pathname.endsWith("/");
  if (isHtml) { // network-first: new deploys show immediately, offline falls back
    e.respondWith(fetch(request).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(request, copy));
      return res;
    }).catch(() => caches.match(request, { ignoreSearch: true })
      .then((hit) => hit || caches.match("./index.html"))));
    return;
  }
  e.respondWith(caches.match(request).then((hit) => {
    const refresh = fetch(request).then((res) => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(request, copy)); }
      return res;
    }).catch(() => hit);
    return hit || refresh; // stale-while-revalidate for assets + demo peers
  }));
});
