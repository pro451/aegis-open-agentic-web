// Hour 4: performance, accessibility, offline/PWA, submission-pack accuracy.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { REAL_PEERS } from "../trust/aegis-trust.js";

const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

test("service worker cannot cache an error shell or precache stale modules", () => {
  const sw = read("sw.js");
  assert.match(sw, /if \(res\.ok\) \{ \/\/ never cache a 404\/500/);
  assert.match(sw, /cache: "reload"/);
  assert.doesNotMatch(sw, /const CACHE = "aegis-v12";/); // bumped: unversioned modules changed
  for (const core of ["./index.html", "./trust/aegis-trust.js",
    "./peers/safe-peer/agent-manifest.json", "./peers/malicious-peer/agent-manifest.json",
    "./peers/safe-peer/harbor_library.network.json",
    "./peers/malicious-peer/totallysafe_deals.network.json"])
    assert.ok(sw.includes(`"${core}"`), `offline core missing ${core}`);
});

test("offline-ready is claimed only after the core cache is verified", () => {
  const app = read("app.js");
  assert.match(app, /serviceWorker\.ready/);
  assert.match(app, /caches\.match\("\.\/trust\/aegis-trust\.js"\)/);
});

test("assistant runtime boots deferred, and never on idle for Save-Data", () => {
  const site = read("site.js");
  assert.match(site, /IntersectionObserver/);
  assert.match(site, /saveData !== true\) setTimeout\(boot/);
  assert.doesNotMatch(site, /await AssistantMount\.start\(\);\n\}/);
});

test("heading order never skips a level; skip links land on focusable main", () => {
  for (const f of ["index.html", "api.html"]) {
    const html = read(f);
    const levels = [...html.matchAll(/<h([1-6])/g)].map((m) => +m[1]);
    let prev = 0;
    for (const lv of levels) { assert.ok(lv <= prev + 1, `${f}: h${prev} -> h${lv}`); prev = lv; }
    assert.match(html, /class="skip" href="#main"/);
    assert.match(html, /<main id="main" tabindex="-1">/);
  }
});

test("warn text and input focus meet contrast on every paper tone", () => {
  const css = read("styles.css");
  const lum = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255)
    .map((x) => x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)
    .reduce((s, x, i) => s + x * [0.2126, 0.7152, 0.0722][i], 0);
  const cr = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const warn = css.match(/--warn:(#[0-9a-f]{6})/)[1];
  for (const bg of ["#f6f1e5", "#fdfaf2", "#efe7d3"]) assert.ok(cr(warn, bg) >= 4.5, `warn on ${bg}`);
  assert.match(css, /input:focus,textarea:focus,select:focus\{outline:2px solid var\(--stamp\)/);
  assert.match(css, /prefers-reduced-data:reduce/);
  assert.match(css, /prefers-reduced-motion:reduce/);
});

test("meta/manifest accuracy: api.html canonical+og, og dims, no og-as-icon", () => {
  const api = read("api.html"), index = read("index.html");
  assert.match(api, /rel="canonical" href="https:\/\/pro451\.github\.io\/aegis-open-agentic-web\/api\.html"/);
  assert.match(api, /property="og:title"/);
  assert.match(index, /og:image:width" content="1200"/);
  const manifest = JSON.parse(read("manifest.webmanifest"));
  assert.ok(manifest.icons.every((i) => !i.src.includes("og-image")));
  assert.equal(manifest.lang, "en");
});

test("real-peer snapshot dates match the 2026-12-26 live re-verification", () => {
  for (const p of REAL_PEERS) {
    assert.equal(p.snapshot.date, "2026-12-24");
    assert.equal(p.snapshot.reverified, "2026-12-26");
  }
  assert.match(read("index.html"), /re-verified live 2026-12-26/);
});
