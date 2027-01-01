// v14: award editorial art direction hooks (design only, no behavior change).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

test("v14 hero gate plate, pull quotes and scan beams are present and labelled", () => {
  const html = read("index.html");
  assert.match(html, /class="gate-art"/);
  assert.match(html, /Fig\. 1 — The inspection gate/);
  assert.equal((html.match(/class="pull-quote/g) || []).length, 2);
  assert.equal((html.match(/class="scanbeam"/g) || []).length, 2);
  assert.match(html, /class="signing-desk"/);
  // CTA still precedes certificates (first-10-seconds rule survives the art).
  assert.ok(html.indexOf('id="btn-compare"') < html.indexOf('id="verdict-strip"'));
  assert.doesNotMatch(html, /[\u{1F300}-\u{1FAFF}\u2600-\u27BF]/u);
});

test("v14 art direction: ink bands, chapters, heat ledger, motion guards", () => {
  const css = read("styles.css");
  for (const hook of [".gate-art", ".pull-quote", "counter(chapter", ".ticker{background:var(--ink)",
    "#benchmark-coverage td:last-child", ".signing-desk", "@keyframes beamSweep", "@keyframes certScan"])
    assert.ok(css.includes(hook), `missing ${hook}`);
  assert.match(css, /prefers-reduced-motion:reduce\)\{\s*\.gate-beam/);
  assert.match(css, /prefers-reduced-data:reduce\)\{\s*\.gate-art\{display:none\}/);
  assert.doesNotMatch(css, /backdrop-filter/);
});

test("v14 version surfaces agree", () => {
  assert.match(read("index.html"), /styles\.css\?v=21/);
  assert.match(read("sw.js"), /const CACHE = "aegis-v21-r18"/);
  assert.match(read("trust/aegis-trust.js"), /AEGIS_VERSION = "21\.15\.0"/);
  assert.match(read("sdk/aegis.js"), /SDK_VERSION = "21\.15\.0"/);
});
