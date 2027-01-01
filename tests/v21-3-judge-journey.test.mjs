// v21.3 Hour-4 judge-journey QA (390px + desktop visual pass).
// Regression guards for the defects that pass actually found.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = (p) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

test("v21.3 anchor nav: window.history, scan-history var must not shadow it", () => {
  const app = read("app.js");
  assert.match(app, /let history = deserializeHistory/);
  assert.match(app, /window\.history\.pushState\(null, "", a\.getAttribute\("href"\)\)/);
  assert.match(app, /window\.history\.replaceState\(null, "", encodeReportShare/);
  assert.doesNotMatch(app, /(?<!window\.)\bhistory\.(pushState|replaceState)/);
});

test("v21.3 games discoverable: Games label early in subnav and in mobile bar", () => {
  const html = read("index.html");
  const subnav = html.slice(html.indexOf('class="subnav"'), html.indexOf("</nav>", html.indexOf('class="subnav"')));
  assert.ok(subnav.indexOf(">Games<") > -1 && subnav.indexOf(">Games<") < subnav.indexOf(">Explain<"),
    "Games is the second subnav item, visible at 390px without scrolling the row");
  const bar = html.slice(html.indexOf('class="mobile-bar"'), html.indexOf("</nav>", html.indexOf('class="mobile-bar"')));
  assert.match(bar, /href="#newspaper-panel">Games</);
  assert.doesNotMatch(html, />Newspaper<\/a>/);
});

test("v21.3 phone CSS: single-row subnav, verdict card fits 390px", () => {
  const css = read("styles.css");
  const block = css.slice(css.indexOf("v21.3 judge journey"));
  assert.match(block, /\.subnav\{flex-wrap:nowrap;overflow-x:auto/);
  assert.match(block, /\.subnav a\{flex:none;padding-top:14px/);
  assert.match(block, /\.verdict-card\{padding:14px 12px 12px/);
  assert.match(block, /\.verdict-card b\{font-size:44px/);
  assert.ok(css.indexOf("v21.3 judge journey") > css.lastIndexOf(".verdict-card{border-width:3px"),
    "mobile block must come after the desktop certificate rules it overrides");
});

test("v21.3 a11y + stale copy: assistant input labelled, version copy current", () => {
  assert.match(read("runtime/ui.js"), /id="ns-input"[^>]*aria-label=/);
  const html = read("index.html");
  assert.match(html, /v21\.13\.0 live on npm/);
  assert.doesNotMatch(html, /v21\.1 ready/);
  assert.match(html, /261 tests/);
});
