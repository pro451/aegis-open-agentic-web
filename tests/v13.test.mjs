// v13: signed attestations, score explainability, benchmark ledger.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { analyzePeer } from "../trust/aegis-trust.js";
import {
  canonicalJson, generateSigningKey, signTrustReport, verifySignedAttestation,
  signingSupport, scoreWaterfall, counterfactuals, projectFixes,
  summarizeBenchmark, BENCHMARK_SNAPSHOT,
} from "../trust/aegis-v13.js";
import { CORPUS } from "./fixtures/adversarial-corpus.mjs";

const load = (p) => JSON.parse(fs.readFileSync(new URL(p, import.meta.url), "utf8"));
const safeM = load("../peers/safe-peer/agent-manifest.json");
const safeN = load("../peers/safe-peer/harbor_library.network.json");
const malM = load("../peers/malicious-peer/agent-manifest.json");
const malN = load("../peers/malicious-peer/totallysafe_deals.network.json");
const opts = { corsAllowOrigin: "*", origin: "https://example.org/" };
const safe = analyzePeer(safeM, safeN, opts);
const mal = analyzePeer(malM, malN, opts);

test("v13 canonical JSON is key-order independent", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [2, { f: 1, e: 2 }], c: 3 } }),
    canonicalJson({ a: { c: 3, d: [2, { e: 2, f: 1 }] }, b: 1 }));
});

test("v13 signed attestation verifies; tampering score or peer breaks it", async () => {
  const signer = await generateSigningKey();
  assert.equal(signer.supported, true);
  assert.ok(["Ed25519", "ECDSA-P256-SHA256"].includes(signer.algorithm));
  assert.ok(signer.publicJwk && signer.keyId);
  const signed = await signTrustReport(mal, { signer, issuer: "test-inspector" });
  assert.equal(signed.type, "aegis-signed-attestation/v1");
  assert.equal(signed.score, 0); assert.equal(signed.verdict, "BLOCK");
  const ok = await verifySignedAttestation(signed);
  assert.equal(ok.valid, true, ok.reasons.join("; "));
  assert.equal(ok.signatureValid, true);
  assert.equal(ok.keyId, signer.keyId);
  // JSON round-trip (key order shuffled by serialization) still verifies.
  const shuffled = JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(signed).reverse())));
  assert.equal((await verifySignedAttestation(shuffled)).valid, true);
  const tamperedScore = { ...signed, score: 100, verdict: "ALLOW" };
  const bad = await verifySignedAttestation(tamperedScore);
  assert.equal(bad.valid, false); assert.equal(bad.signatureValid, false);
  const tamperedPeer = structuredClone(signed);
  tamperedPeer.peer.brand = "Totally Legit Deals";
  assert.equal((await verifySignedAttestation(tamperedPeer)).valid, false);
  // A different key cannot re-sign the same claims into validity under the
  // original public key.
  const other = await generateSigningKey();
  const forged = await signTrustReport({ ...mal, score: 100, verdict: "ALLOW" }, { signer: other });
  forged.signature.publicKeyJwk = signed.signature.publicKeyJwk;
  forged.signature.keyId = signed.signature.keyId;
  assert.equal((await verifySignedAttestation(forged)).valid, false);
});

test("v13 signing fallback is honest when WebCrypto is absent", async () => {
  assert.equal(signingSupport({ subtle: null }).supported, false);
  const signer = await generateSigningKey({ subtle: null });
  assert.equal(signer.supported, false);
  const res = await signTrustReport(safe, { subtle: null, signer });
  assert.equal(res.supported, false);
  assert.match(res.fallback, /hash-only/);
  const v = await verifySignedAttestation({ type: "aegis-signed-attestation/v1", score: 10, verdict: "BLOCK" });
  assert.equal(v.valid, false);
});

test("v13 waterfall ledger agrees with the score and shows the clamp", () => {
  const w = scoreWaterfall(mal);
  assert.equal(w.start, 100);
  assert.equal(w.finalScore, 0);
  assert.equal(w.agrees, true);
  assert.equal(w.totalDeductions, 170);
  assert.equal(w.appliedDeductions, 100);
  assert.equal(w.clampedExcess, 70);
  assert.equal(w.steps[0].deduction, 30);
  assert.ok(w.steps.every((s, i, a) => i === 0 || a[i - 1].runningScore >= s.runningScore));
  const ws = scoreWaterfall(safe);
  assert.deepEqual(ws.steps, []);
  assert.equal(ws.finalScore, 100);
});

test("v13 counterfactuals: clamp honesty, greedy plan reaches fix-all", () => {
  const cf = counterfactuals(mal);
  // Every single fix is hidden behind the 0 clamp for the malicious peer.
  assert.ok(cf.singles.every((s) => s.gain === 0), JSON.stringify(cf.singles));
  assert.equal(cf.fixAll.score, 100);
  assert.equal(cf.fixAll.verdict, "ALLOW");
  assert.equal(cf.plan.length, cf.singles.length);
  assert.equal(cf.plan.at(-1).projectedScore, 100);
  assert.equal(cf.plan.at(-1).projectedVerdict, "ALLOW");
  // Critical fixes come before non-critical in the plan while gains tie.
  const firstNonCritical = cf.plan.findIndex((p) => !p.critical);
  assert.ok(cf.plan.slice(firstNonCritical).every((p) => !p.critical));
  // Interactive projection of an arbitrary subset.
  const all = projectFixes(mal, cf.singles.map((s) => s.id));
  assert.equal(all.score, 100); assert.equal(all.gain, 100);
  const none = projectFixes(mal, []);
  assert.equal(none.score, 0); assert.equal(none.verdict, "BLOCK");
  // A peer with one warn: fixing it is the best single move.
  const m = structuredClone(safeM); m.peer_policy = { mode: "open" };
  const warned = analyzePeer(m, safeN, opts);
  assert.equal(warned.score, 90);
  const cf2 = counterfactuals(warned);
  assert.equal(cf2.bestSingleFix.id, "peer-policy");
  assert.equal(cf2.bestSingleFix.gain, 10);
  assert.equal(cf2.bestSingleFix.projectedScore, 100);
});

test("v13 benchmark snapshot matches a fresh corpus run (no drift, no inflation)", () => {
  const rows = CORPUS.map((kase) => {
    const m = structuredClone(safeM), n = structuredClone(safeN);
    const o = { ...opts };
    kase.apply(m, n, o);
    const r = analyzePeer(m, n, o);
    return { label: kase.label, check: kase.check, expect: kase.expect,
      got: r.checks.find((x) => x.id === kase.check)?.status };
  });
  const summary = summarizeBenchmark(rows);
  assert.equal(summary.cases, BENCHMARK_SNAPSHOT.cases);
  assert.deepEqual(summary.exactStatus, BENCHMARK_SNAPSHOT.exactStatus);
  assert.deepEqual(summary.byLabel, BENCHMARK_SNAPSHOT.byLabel);
  assert.deepEqual(summary.metrics, BENCHMARK_SNAPSHOT.metrics);
  assert.equal(summary.checksCovered, BENCHMARK_SNAPSHOT.checksCovered);
  assert.equal(summary.checksTotal, 16);
  for (const cov of BENCHMARK_SNAPSHOT.coverage) {
    const got = summary.coverage.find((c) => c.id === cov.id);
    assert.equal(got.cases, cov.cases, cov.id);
    assert.equal(got.exact, cov.exact, cov.id);
  }
  // Caveats travel with the numbers.
  assert.ok(BENCHMARK_SNAPSHOT.caveats.some((c) => /self-authored/i.test(c)));
  assert.equal(BENCHMARK_SNAPSHOT.realPeers.length, 3);
  assert.ok(BENCHMARK_SNAPSHOT.realPeers.every((p) => p.snapshot.score === 100));
});

test("v13 benchmark math on imperfect rows (definitions, not just 100%)", () => {
  const rows = [
    { label: "benign", check: "injection", expect: "pass", got: "pass" },
    { label: "benign", check: "injection", expect: "pass", got: "warn" },
    { label: "borderline", check: "budget", expect: "warn", got: "warn" },
    { label: "malicious", check: "injection", expect: "fail", got: "fail" },
    { label: "malicious", check: "budget", expect: "fail", got: "pass" },
  ];
  const s = summarizeBenchmark(rows);
  assert.equal(s.exactStatus.matched, 3);
  assert.equal(s.metrics.benignSpecificity, 0.5);
  assert.equal(s.metrics.maliciousFailRecall, 0.5);
  assert.equal(s.metrics.flagPrecision, 0.667);
  assert.equal(s.metrics.flagRecall, 0.667);
  assert.ok(s.definitions.flagPrecision);
});
