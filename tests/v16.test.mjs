import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JUDGE_STEPS, JUDGE_TOTAL_SECONDS, impactModel, adoptionSnippets, interopProof }
  from "../trust/aegis-v16.js";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

test("judge mode fits in 60 seconds and every target exists", () => {
  assert.ok(JUDGE_TOTAL_SECONDS <= 60, `total ${JUDGE_TOTAL_SECONDS}s`);
  for (const s of JUDGE_STEPS) assert.ok(html.includes(`id="${s.target.slice(1)}"`), s.target);
});

test("hero proof is above the gate plate (judge sees verdict + CTA first)", () => {
  assert.ok(html.indexOf('id="btn-judge"') < html.indexOf('class="gate-art"'));
  assert.ok(html.indexOf('id="verdict-strip"') < html.indexOf('class="gate-art"'));
  assert.ok(html.indexOf("proof-ledger") < html.indexOf('class="gate-art"'));
});

test("impact model arithmetic is exact and sensitivity brackets it", () => {
  const m = impactModel({ peersPerDay: 100, hostilePct: 2, lossPerIncident: 250,
    tokenBurnPerHostile: 5, detectionPct: 90 });
  assert.equal(m.annualPeers, 36500);
  assert.equal(m.hostile, 730);
  assert.equal(m.blocked, 657);
  assert.equal(m.total, 657 * 255);
  assert.ok(m.sensitivity.half.total < m.total && m.sensitivity.double.total > m.total);
  assert.ok(m.assumptions.some((a) => /no users/i.test(a)));
});

test("impact model clamps hostile/garbage inputs, never NaN", () => {
  const m = impactModel({ peersPerDay: "x", hostilePct: 9999, lossPerIncident: -5,
    tokenBurnPerHostile: Infinity, detectionPct: -1 });
  for (const k of ["annualPeers", "hostile", "blocked", "total"])
    assert.ok(Number.isFinite(m[k]), k);
  assert.equal(m.inputs.hostilePct, 100);
  assert.equal(m.inputs.detectionPct, 0);
  assert.equal(m.total, 0);
});

test("adoption snippets are copy-paste ready and origin-validated", () => {
  const s = adoptionSnippets();
  assert.match(s.badge, /Trust-checked with Aegis/);
  assert.match(s.badge, /Self-asserted until paired with a signed/);
  assert.equal(JSON.parse(s.manifest).trust.private_context, "deny-by-default");
  assert.match(s.sdk, /Aegis\.scan\(/);
  assert.doesNotMatch(s.sdk, /scanPeer/);
  const evil = adoptionSnippets('javascript:alert(1)//" onmouseover="x');
  assert.ok(evil.base.startsWith("https://pro451.github.io"));
  assert.doesNotMatch(evil.badge, /onmouseover/);
});

test("interop proof reports live artifact status and never throws", async () => {
  let t = 0;
  const okFetch = async () => ({ ok: true, status: 200, json: async () => ({ name: "aegis" }) });
  const ok = await interopProof(okFetch, "./", () => (t += 7));
  assert.equal(ok.ok, true);
  assert.equal(ok.results.length, 3);
  assert.deepEqual(ok.results[0].keys, ["name"]);
  const bad = await interopProof(async () => { throw new Error("offline"); }, "./", () => 0);
  assert.equal(bad.ok, false);
  assert.match(bad.results[0].error, /offline/);
});

test("v16 surface: adopt panel, impact inputs, interop button, no emoji in new copy", () => {
  for (const id of ["adopt-panel", "impact-out", "btn-interop", "interop-out",
    "adopt-badge", "adopt-manifest", "adopt-sdk", "judge-bar"])
    assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /your inputs/i);
  assert.doesNotMatch(html.slice(html.indexOf('id="adopt-panel"'),
    html.indexOf('id="assistant"')), /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u);
});

test("version bumped to 16 everywhere it is printed", () => {
  assert.match(html, /styles\.css\?v=18/);
  assert.match(html, /app\.js\?v=18/);
  const sw = readFileSync(new URL("../sw.js", import.meta.url), "utf8");
  assert.match(sw, /aegis-v18/);
  assert.match(sw, /aegis-v16\.js/);
});
