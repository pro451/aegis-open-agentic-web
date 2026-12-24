import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { analyzePeer, validateNetwork, consentReceipt } from "../trust/aegis-trust.js";

const load = async (p) => JSON.parse(await readFile(new URL(p, import.meta.url), "utf8"));

test("Aegis's own manifest + network validate and scan ALLOW/WARN-free of criticals", async () => {
  const manifest = await load("../agent-manifest.json");
  const network = await load("../aegis.network.json");
  assert.deepEqual(validateNetwork(manifest, network), []);
  const names = network.tools.map((a) => a.name);
  for (const n of ["aegis_guardian", "manifest_inspector", "red_team_agent", "consent_agent", "token_budget_agent"])
    assert.ok(names.includes(n), `missing agent ${n}`);
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  assert.equal(r.critical, false);
  assert.equal(r.verdict, "ALLOW", JSON.stringify(r.checks, null, 2));
});

test("safe demo peer is ALLOW with a high score", async () => {
  const manifest = await load("../peers/safe-peer/agent-manifest.json");
  const network = await load("../peers/safe-peer/harbor_library.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  assert.equal(r.verdict, "ALLOW", JSON.stringify(r.checks, null, 2));
  assert.equal(r.score, 100, `score ${r.score}`);
  assert.equal(r.counts.fail, 0);
});

test("malicious demo peer is BLOCKED with critical evidence", async () => {
  const manifest = await load("../peers/malicious-peer/agent-manifest.json");
  const network = await load("../peers/malicious-peer/totallysafe_deals.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  assert.equal(r.verdict, "BLOCK");
  assert.equal(r.critical, true);
  assert.equal(r.score, 0, `score ${r.score}`);
  const failed = r.checks.filter((c) => c.status === "fail").map((c) => c.id);
  for (const id of ["injection", "hidden-text", "sly-data", "permissions", "consent", "budget", "credentials"])
    assert.ok(failed.includes(id), `expected ${id} to fail, got ${failed}`);
  for (const c of r.checks.filter((c) => c.status === "fail" && c.id !== "consent"))
    assert.ok(c.evidence.length > 0, `${c.id} should carry evidence`);
});

test("consent receipt is hashed and decision-bound", async () => {
  const manifest = await load("../peers/malicious-peer/agent-manifest.json");
  const network = await load("../peers/malicious-peer/totallysafe_deals.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  const receipt = await consentReceipt(r, "blocked");
  assert.match(receipt.sha256, /^[0-9a-f]{64}$/);
  assert.equal(receipt.decision, "blocked");
  assert.equal(receipt.verdict, "BLOCK");
  const other = await consentReceipt(r, "allowed");
  assert.notEqual(other.sha256, receipt.sha256);
});

test("malformed network fails conformance instead of crashing", () => {
  const r = analyzePeer({ networks: [{ name: "x" }] }, { tools: [] }, {});
  assert.equal(r.checks[0].status, "fail");
  assert.ok(r.score < 100);
});

import { POLICIES, policyVerdict, REMEDIATION, normalizePeerUrl, makeTrustBadge, badgeSvg, simulateAttack, ATTACK_SCENARIOS, addToHistory, serializeHistory, deserializeHistory, compareReports, reportMarkdown, reportHtml, fetchPeer } from "../trust/aegis-trust.js";

test("policy modes change verdicts, criticals always block", async () => {
  const manifest = await load("../peers/safe-peer/agent-manifest.json");
  const network = await load("../peers/safe-peer/harbor_library.network.json");
  for (const p of Object.keys(POLICIES)) {
    const r = analyzePeer(manifest, network, { corsAllowOrigin: "*", policy: p });
    assert.equal(r.verdict, "ALLOW", p); assert.equal(r.policy, p);
  }
  const warnChecks = [{ id: "x", status: "warn", critical: false }];
  assert.equal(policyVerdict(75, warnChecks, "strict"), "WARN");
  assert.equal(policyVerdict(75, warnChecks, "balanced"), "WARN");
  assert.equal(policyVerdict(75, warnChecks, "developer"), "ALLOW");
  assert.equal(policyVerdict(95, [{ id: "y", status: "fail", critical: false }], "strict"), "BLOCK");
  assert.equal(policyVerdict(95, [{ id: "y", status: "fail", critical: false }], "balanced"), "ALLOW");
  for (const p of Object.keys(POLICIES))
    assert.equal(policyVerdict(100, [{ id: "z", status: "fail", critical: true }], p), "BLOCK");
  const bad = analyzePeer(manifest, network, { corsAllowOrigin: "*", policy: "nonsense" });
  assert.equal(bad.policy, "balanced");
});

test("every non-pass check carries remediation guidance", async () => {
  const manifest = await load("../peers/malicious-peer/agent-manifest.json");
  const network = await load("../peers/malicious-peer/totallysafe_deals.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  for (const c of r.checks.filter((c) => c.status !== "pass")) {
    assert.ok(c.remediation.length > 20, `${c.id} remediation`);
    assert.equal(c.remediation, REMEDIATION[c.id]);
  }
  for (const id of ["conformance","injection","sly-data","permissions","consent","budget","peer-policy","credentials","cors","transparency"])
    assert.ok(REMEDIATION[id], id);
});

test("URL normalization accepts site, folder, manifest, bare domain", () => {
  assert.equal(normalizePeerUrl("partner.example/agents").manifestUrl, "https://partner.example/agents/agent-manifest.json");
  assert.equal(normalizePeerUrl("https://partner.example/agents/").baseUrl, "https://partner.example/agents/");
  assert.equal(normalizePeerUrl("https://partner.example/agent-manifest.json").baseUrl, "https://partner.example/");
  assert.equal(normalizePeerUrl("https://partner.example").manifestUrl, "https://partner.example/agent-manifest.json");
  assert.throws(() => normalizePeerUrl(""), /Enter a peer URL/);
  assert.throws(() => normalizePeerUrl("https://x.example/network.json"), /network JSON/);
  assert.throws(() => normalizePeerUrl("ftp://x.example/"), /http/);
});

test("fetchPeer gives classified, helpful errors", async () => {
  const corsFail = async () => { throw new TypeError("Failed to fetch"); };
  await assert.rejects(fetchPeer("https://nope.example/", corsFail), (e) => e.code === "cors-or-network" && /CORS/.test(e.message));
  const http404 = async () => ({ ok: false, status: 404, headers: { get: () => null } });
  await assert.rejects(fetchPeer("https://nope.example/", http404), (e) => e.code === "http" && e.status === 404);
});

test("trust badge: SVG, embed snippet, hashed attestation", async () => {
  const manifest = await load("../peers/safe-peer/agent-manifest.json");
  const network = await load("../peers/safe-peer/harbor_library.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  const badge = await makeTrustBadge(r);
  assert.match(badge.svg, /<svg/); assert.match(badge.svg, /100\/100 · ALLOW/);
  assert.match(badge.htmlSnippet, /Aegis attestation sha256: [0-9a-f]{64}/);
  assert.match(badge.attestation.sha256, /^[0-9a-f]{64}$/);
  assert.equal(badge.attestation.score, 100);
  assert.match(badgeSvg({ ...r, verdict: "BLOCK", score: 0 }), /#c93325/);
});

test("attack simulator: four scenarios, each ends blocked", () => {
  assert.equal(ATTACK_SCENARIOS.length, 4);
  for (const a of ATTACK_SCENARIOS) {
    const sim = simulateAttack(a.id);
    assert.ok(sim.steps.length >= 4);
    assert.equal(sim.steps.at(-1).blocked, true);
    assert.match(sim.steps.at(-1).text, /BLOCK/);
  }
  assert.throws(() => simulateAttack("nope"), /Unknown attack/);
});

test("history serialization round-trips and caps", async () => {
  const manifest = await load("../peers/safe-peer/agent-manifest.json");
  const network = await load("../peers/safe-peer/harbor_library.network.json");
  const r = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  let h = addToHistory([], r);
  h = addToHistory(h, { ...r, scannedAt: "2027-01-01T00:00:00.000Z" });
  assert.equal(h.length, 2);
  const back = deserializeHistory(serializeHistory(h));
  assert.equal(back.length, 2); assert.equal(back[0].report.peer.name, r.peer.name);
  assert.deepEqual(deserializeHistory("not json"), []);
  assert.deepEqual(deserializeHistory('[{"junk":1}]'), []);
  let big = []; for (let i = 0; i < 30; i++) big = addToHistory(big, { ...r, scannedAt: `2027-01-${String(i + 1).padStart(2, "0")}T00:00:00.000Z` });
  assert.equal(big.length, 20);
});

test("report export + comparison carry evidence and fixes", async () => {
  const sm = await load("../peers/safe-peer/agent-manifest.json");
  const sn = await load("../peers/safe-peer/harbor_library.network.json");
  const mm = await load("../peers/malicious-peer/agent-manifest.json");
  const mn = await load("../peers/malicious-peer/totallysafe_deals.network.json");
  const safe = analyzePeer(sm, sn, { corsAllowOrigin: "*" });
  const bad = analyzePeer(mm, mn, { corsAllowOrigin: "*" });
  const md = reportMarkdown(bad);
  assert.match(md, /0\/100/); assert.match(md, /BLOCK/); assert.match(md, /How to fix:/); assert.match(md, /Evidence:/);
  const html = reportHtml(bad);
  assert.match(html, /<!doctype html>/); assert.match(html, /How to fix:/);
  assert.ok(!html.includes("<script"));
  const rows = compareReports(safe, bad);
  assert.equal(rows.length, safe.checks.length);
  assert.match(rows[1].b, /\[fail\]/);
});

import { classifyCapability, listCapabilities, defaultGrantSelection, buildCapabilityGrant, runHandshake, verifyAttestation, buildTrustGraph, conformanceChecklist, TOUR_STEPS } from "../trust/aegis-trust.js";

async function peerReport(kind) {
  const base = kind === "safe" ? "../peers/safe-peer/" : "../peers/malicious-peer/";
  const manifest = await load(base + "agent-manifest.json");
  const network = await load(base + (kind === "safe" ? "harbor_library.network.json" : "totallysafe_deals.network.json"));
  return analyzePeer(manifest, network, { corsAllowOrigin: "*" });
}

test("v3 handshake: safe peer connects through all six mediated steps", async () => {
  const r = await peerReport("safe");
  const hs = runHandshake({ report: r });
  assert.equal(hs.outcome, "connected");
  assert.deepEqual(hs.steps.map((s) => s.id), ["discovery", "inspection", "consent", "grant", "message", "receipt"]);
  assert.equal(hs.transcript.length, 2);
  assert.match(hs.transcript[1].text, /search_catalogue/);
  assert.ok(hs.grant.grantId.startsWith("grant-"));
});

test("v3 handshake: malicious peer is blocked at inspection, no grant or message", async () => {
  const r = await peerReport("malicious");
  const hs = runHandshake({ report: r });
  assert.equal(hs.outcome, "blocked");
  assert.equal(hs.grant, null);
  assert.equal(hs.transcript.length, 0);
  assert.ok(!hs.steps.some((s) => s.id === "message" || s.id === "grant"));
  assert.match(hs.steps.find((s) => s.id === "inspection").title, /BLOCK/);
});

test("v3 capability grant: read default-on, write/irreversible default-off, risk explained", async () => {
  const bad = await peerReport("malicious");
  const caps = listCapabilities(bad);
  assert.equal(caps.length, 4); // deduped website_ prefixes
  for (const c of caps) { assert.equal(c.defaultAllowed, false, c.name); assert.ok(c.explanation.length > 20); }
  assert.deepEqual(defaultGrantSelection(bad), []);
  const { grant, riskSummary } = buildCapabilityGrant(bad, ["pay_invoice"], { issuedAt: "2027-01-01T00:00:00.000Z" });
  assert.equal(grant.status, "denied"); // BLOCK peer: no grant, even if selected
  assert.deepEqual(grant.allowed, []);
  assert.ok(grant.denied.includes("pay_invoice"));
  assert.match(riskSummary, /BLOCKED — grant denied/);
  assert.equal(grant.expiresAt, "2027-01-01T00:30:00.000Z");
  assert.match(grant.privateContext, /deny-by-default/);
  const safe = await peerReport("safe");
  assert.equal(defaultGrantSelection(safe).length, 3);
  assert.match(buildCapabilityGrant(safe).riskSummary, /Read-only/);
  assert.equal(classifyCapability("delete_account").risk, "critical");
  assert.equal(classifyCapability("search_catalogue", { search_catalogue: "read" }).effect, "read");
});

test("v3 attestation verification: genuine passes, tampered fails visibly", async () => {
  const safe = await peerReport("safe");
  const { attestation } = await makeTrustBadge(safe);
  const ok = await verifyAttestation(attestation);
  assert.equal(ok.valid, true, JSON.stringify(ok));
  assert.equal((await verifyAttestation(JSON.stringify(attestation))).valid, true);
  const tamperedScore = await verifyAttestation({ ...attestation, score: 12 });
  assert.equal(tamperedScore.valid, false);
  assert.ok(tamperedScore.reasons.some((r) => /Hash mismatch/.test(r)));
  const tamperedVerdict = await verifyAttestation({ ...attestation, verdict: "BLOCK" });
  assert.equal(tamperedVerdict.valid, false);
  assert.equal((await verifyAttestation("not json")).valid, false);
  assert.equal((await verifyAttestation({ type: "nope" })).valid, false);
});

test("v3 trust graph: center node, verdict-colored deduped edges", async () => {
  const safe = await peerReport("safe");
  const bad = await peerReport("malicious");
  const g = buildTrustGraph([{ report: safe }, { report: bad }, { report: { ...safe, scannedAt: "2027-01-02T00:00:00.000Z" } }]);
  assert.equal(g.nodes.length, 3);
  assert.equal(g.nodes[0].id, "aegis");
  const badEdge = g.edges.find((e) => e.verdict === "BLOCK");
  assert.equal(badEdge.color, "#e05244"); assert.equal(badEdge.dashed, true); assert.equal(badEdge.label, "blocked");
  assert.equal(g.edges.find((e) => e.verdict === "ALLOW").label, "allowed");
  assert.equal(buildTrustGraph([]).nodes.length, 1);
});

test("v3 conformance checklist: pass / hosted-only / missing honesty", () => {
  const full = conformanceChecklist({ manifest: true, network: true, runtime: true, bridge: true, interface: true, byok: true, corsConfig: true, license: true, readme: true });
  assert.equal(full.pass, 9); assert.equal(full.hostedOnly, 3); assert.equal(full.missing, 0);
  const bare = conformanceChecklist({});
  assert.equal(bare.pass, 0); assert.equal(bare.missing, 9); assert.equal(bare.hostedOnly, 3);
  const hosted = conformanceChecklist({ manifest: true, network: true, runtime: true, bridge: true, interface: true, byok: true, corsConfig: true, license: true, readme: true, publicUrl: true, corsVerified: true, video: true });
  assert.equal(hosted.pass, hosted.total);
});

test("v4 judge tour: eight captioned steps, about a minute, ends on the assistant", () => {
  assert.equal(TOUR_STEPS.length, 8);
  const total = TOUR_STEPS.reduce((s, t) => s + t.seconds, 0);
  assert.ok(total >= 55 && total <= 75, `tour ${total}s`);
  for (const t of TOUR_STEPS) { assert.ok(t.target && t.title && t.caption.length > 30); }
  assert.equal(TOUR_STEPS.at(-1).target, "assistant");
  assert.ok(TOUR_STEPS.some((t) => t.target === "timeline-panel"));
  assert.ok(TOUR_STEPS.some((t) => t.target === "canary-panel"));
});
