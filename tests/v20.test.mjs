import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");

test("v20: npm live copy, no stale not-published claim", () => {
  assert.doesNotMatch(html, /not published to npm/);
  assert.doesNotMatch(readme, /not published to npm/);
  assert.match(html, /npx -y aegis-trust-firewall/);
  assert.match(html, /aegis-trust-firewall@21\.13\.0/);
});

test("v20: MCP configs are copy-paste npx, no clone path to edit", () => {
  assert.doesNotMatch(html, /\/absolute\/path\/to\/aegis-open-agentic-web/);
  assert.equal((html.match(/"command": "npx"/g) || []).length, 2);
  assert.match(html, /claude mcp add aegis -- npx -y aegis-trust-firewall/);
});

test("v20: harbour ledger is honest and dated", () => {
  assert.match(html, /Harbour ledger<\/b> 2026-12-26/);
  assert.match(html, /aaqilmohamedkt/);
  assert.match(html, /PR #11 merged/);
  assert.match(html, /PR #12 merged/);
  assert.match(html, /1 fork · 0 stars/);
  assert.match(html, /Downloads: not reported yet by npm — no invented numbers/);
  assert.match(css, /\.harbour-ledger\{/);
});

test("v20: version markers", () => {
  assert.match(html, /styles\.css\?v=21/);
  assert.match(html, /288 tests/);
});
