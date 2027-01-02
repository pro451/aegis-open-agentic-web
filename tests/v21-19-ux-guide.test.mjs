import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = (p) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
const html = read("index.html"), css = read("styles.css"), js = read("app.js");

test("first-time guide: 3 numbered steps before the demo actions", () => {
  assert.match(html, /id="start-guide"/);
  assert.equal((html.match(/data-guide-step/g) || []).length, 3);
  for (const t of ["Pick a peer", "Read the stamp", "Decide, then connect", "Walk me through it"])
    assert.ok(html.includes(t), t);
  assert.ok(html.indexOf('id="start-guide"') < html.indexOf('id="btn-judge"'));
});
test("walkthrough highlights steps and lands on the scan panel", () => {
  assert.match(js, /btn-guide/); assert.match(js, /guide-active/);
  assert.match(js, /scan-panel/); assert.match(css, /\.guide-steps li\.guide-active/);
});
test("density: short lede, trimmed nav, deep detail collapsed", () => {
  assert.match(html, /checks them first and stamps/);
  assert.ok((html.match(/<nav class="subnav"[\s\S]*?<\/nav>/)?.[0].match(/<a /g) || []).length <= 9);
  assert.match(html, /More proof &amp; install details/);
  assert.match(html, /What each version added/);
});
test("cards: equal-height aligned grids with footer pinned", () => {
  assert.match(css, /\.peer-grid\{align-items:stretch/);
  assert.match(css, /\.peer-card\{display:flex;flex-direction:column/);
  assert.match(css, /\.guide-steps\{[^}]*grid-template-columns:repeat\(3,1fr\)/);
  assert.match(css, /@media\(max-width:760px\)\{\.guide-steps\{grid-template-columns:1fr\}/);
});
test("version surfaces agree at v21.20, npm honestly still 21.13.0", () => {
  assert.equal(JSON.parse(read("package.json")).version, "21.20.0");
  assert.match(read("trust/aegis-trust.js"), /AEGIS_VERSION = "21\.20\.0"/);
  assert.match(read("sdk/aegis.js"), /SDK_VERSION = "21\.20\.0"/);
  assert.match(read("sdk/aegis-widget.js"), /WIDGET_VERSION = "21\.20\.0"/);
  assert.equal(JSON.parse(read("mcp/package.json")).version, "21.20.0");
  assert.equal(JSON.parse(read("openapi.json")).info.version, "21.20.0");
  assert.match(html, /288 tests/);
  assert.match(html, /aegis-trust-firewall@21\.13\.0<\/b> live/);
  assert.doesNotMatch(html, /aegis-trust-firewall@21\.20\.0/);
  assert.match(read("api.html"), /21\.20\.0/);
  assert.match(read("llms.txt"), /v21\.20\.0/);
});
