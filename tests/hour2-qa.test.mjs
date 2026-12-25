import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { TOUR_STEPS } from "../trust/aegis-trust.js";

const read = (p) => readFile(new URL(p, import.meta.url), "utf8");

test("hour2: every tour target and subnav anchor resolves to a real element", async () => {
  const html = await read("../index.html");
  const ids = new Set([...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]));
  for (const step of TOUR_STEPS) assert.ok(ids.has(step.target), `tour target ${step.target}`);
  const subnav = html.match(/<nav class="subnav"[\s\S]*?<\/nav>/)[0];
  for (const m of subnav.matchAll(/href="#([^"]+)"/g))
    assert.ok(ids.has(m[1]), `subnav anchor #${m[1]}`);
  assert.equal(new Set([...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1])).size, ids.size,
    "no duplicate ids");
});

test("hour2: tour never scrollIntoView's the sticky subnav (page-jump bug)", async () => {
  const app = await read("../app.js");
  assert.ok(!/subnav a\[href=[\s\S]{0,120}scrollIntoView/.test(app));
  assert.match(app, /subnav\.scrollTo\(/); // horizontal centring only
  assert.match(app, /__aegisStory\?\.index/); // tour stops a running story first
});

test("hour2: anchor nav self-corrects and lazy panels cannot shift landings", async () => {
  const app = await read("../app.js");
  const css = await read("../styles.css");
  assert.match(app, /Anchor nav must land on the named section/);
  assert.match(css, /\.lazy\{content-visibility:visible/);
  assert.match(css, /section\{scroll-margin-top:64px\}/);
});

test("hour2: api.html nav labels survive phone widths; tap targets >=44px", async () => {
  const api = await read("../api.html");
  const css = await read("../styles.css");
  assert.ok(!api.includes('class="nav-label"'),
    "api nav has no icons, so hiding labels would leave empty links");
  assert.match(css, /\.topbar nav a\{display:inline-flex;align-items:center;min-height:44px/);
  assert.match(css, /summary\{display:flex;align-items:center;gap:8px;min-height:44px\}/);
  assert.match(css, /input\[type=number\]\{font-size:16px/);
});

test("hour2: compare pickers dedupe, share link confirms, dialog is labelled", async () => {
  const app = await read("../app.js");
  const html = await read("../index.html");
  assert.match(app, /one entry per distinct result/);
  assert.ok(html.includes('id="share-status"'));
  assert.match(app, /Share link for \$\{lastReport\.peer\.brand\}/);
  assert.ok(html.includes('aria-labelledby="consent-title"'));
  assert.ok(!html.includes("Both work on this phone"));
});
