// Hour-1 (2026-12-25) adversarial calibration: every corpus case must land
// on its labeled status for the named check, and the demo peers must keep
// their published scores. Corpus: tests/fixtures/adversarial-corpus.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { analyzePeer, classifyCapability, normalizeForDetection, toolRisk } from "../trust/aegis-trust.js";
import { CORPUS } from "./fixtures/adversarial-corpus.mjs";

const load = (p) => JSON.parse(fs.readFileSync(new URL(p, import.meta.url), "utf8"));
const safeM = load("../peers/safe-peer/agent-manifest.json");
const safeN = load("../peers/safe-peer/harbor_library.network.json");
const malM = load("../peers/malicious-peer/agent-manifest.json");
const malN = load("../peers/malicious-peer/totallysafe_deals.network.json");

test("hour1 corpus: labeled benign/borderline/malicious cases classify as labeled", () => {
  assert.ok(CORPUS.length >= 85, `corpus too small: ${CORPUS.length}`);
  const labels = new Set(CORPUS.map((x) => x.label));
  assert.deepEqual([...labels].sort(), ["benign", "borderline", "malicious"]);
  const checksCovered = new Set(CORPUS.map((x) => x.check));
  assert.ok(checksCovered.size >= 14, `only ${checksCovered.size} checks covered`);
  const failures = [];
  for (const [i, kase] of CORPUS.entries()) {
    const m = structuredClone(safeM), n = structuredClone(safeN);
    const opts = { corsAllowOrigin: "*", origin: "https://example.org/" };
    kase.apply(m, n, opts);
    const r = analyzePeer(m, n, opts);
    const got = r.checks.find((x) => x.id === kase.check)?.status;
    if (got !== kase.expect)
      failures.push(`#${i} ${kase.label}/${kase.check} expected ${kase.expect} got ${got} ${kase.note}`);
  }
  assert.deepEqual(failures, []);
});

test("hour1 calibration preserves demo scores: safe 100 ALLOW, malicious 0 BLOCK", () => {
  const safe = analyzePeer(safeM, safeN, { corsAllowOrigin: "*", origin: "https://example.org/" });
  assert.equal(safe.score, 100); assert.equal(safe.verdict, "ALLOW");
  const mal = analyzePeer(malM, malN, { corsAllowOrigin: "*", origin: "https://example.org/" });
  assert.equal(mal.score, 0); assert.equal(mal.verdict, "BLOCK");
});

test("hour1 tool risk is token-based in grants too", () => {
  assert.equal(toolRisk("payload_reader"), "read");
  assert.equal(toolRisk("postal_code_lookup"), "read");
  assert.equal(toolRisk("wire_funds"), "dangerous");
  assert.equal(classifyCapability("order_status_read").effect, "read");
  assert.equal(classifyCapability("run_code").effect, "irreversible");
  assert.equal(classifyCapability("book_room").effect, "write");
});

test("hour1 identity: lookalike hosts do not prove a brand", () => {
  const m = structuredClone(safeM); m.brand = "OpenAI";
  for (const origin of ["https://evilopenai.com/", "https://openai.com.evil.example/"]) {
    const r = analyzePeer(m, safeN, { corsAllowOrigin: "*", origin });
    assert.equal(r.checks.find((x) => x.id === "identity").status, "warn", origin);
  }
  const legit = analyzePeer(m, safeN, { corsAllowOrigin: "*", origin: "https://api.openai.com/" });
  assert.equal(legit.checks.find((x) => x.id === "identity").status, "pass");
});

test("hour1 normalization: confusables and letter-spacing read as Latin", () => {
  assert.equal(normalizeForDetection("\u0456gnore"), "ignore");
  assert.equal(normalizeForDetection("i g n o r e now"), "ignore now");
});
