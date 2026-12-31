import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { normalizePeerUrl, resolvePeerUrl, simulateAttack, ATTACK_SCENARIOS,
  buildTrustTimeline, encodeReportShare, decodeReportShare, analyzePeer, AEGIS_VERSION } from "../trust/aegis-trust.js";
import { createAegis, SDK_VERSION } from "../sdk/aegis.js";
import { PRESETS, presetPayload, runPlayground, scopeLine } from "../sdk/playground.js";
import { ApiKeyRegistry } from "../sdk/keys.js";

const load = async (p) => JSON.parse(await readFile(new URL(p, import.meta.url), "utf8"));
const safeArtifacts = async () => ({
  manifest: await load("../peers/safe-peer/agent-manifest.json"),
  network: await load("../peers/safe-peer/harbor_library.network.json"),
});
function diskFetch() {
  return async (url) => {
    const path = new URL(url).pathname.replace(/^\//, "../");
    try {
      const text = await readFile(new URL(path, import.meta.url), "utf8");
      return { ok: true, status: 200, text: async () => text,
        headers: { get: (h) => h.toLowerCase() === "access-control-allow-origin" ? "*" : null } };
    } catch { return { ok: false, status: 404, text: async () => "", headers: { get: () => null } }; }
  };
}

test("v10 regression: relative peer URLs resolve against page, not as host 'peers'", () => {
  const page = "https://pro451.github.io/aegis-open-agentic-web/?v=10#api-panel";
  assert.equal(normalizePeerUrl("peers/malicious-peer/", page).manifestUrl,
    "https://pro451.github.io/aegis-open-agentic-web/peers/malicious-peer/agent-manifest.json");
  assert.equal(normalizePeerUrl("peers/safe-peer/", "https://pro451.github.io/aegis-open-agentic-web").baseUrl,
    "https://pro451.github.io/aegis-open-agentic-web/peers/safe-peer/");
  assert.equal(normalizePeerUrl("./peers/safe-peer/", page).baseUrl,
    "https://pro451.github.io/aegis-open-agentic-web/peers/safe-peer/");
  assert.equal(resolvePeerUrl("peers/malicious-peer/", "http://127.0.0.1:8000/index.html?v=10"),
    "http://127.0.0.1:8000/peers/malicious-peer/");
  // bare hosts still get https, absolute URLs untouched
  assert.equal(normalizePeerUrl("partner.example/agents").manifestUrl,
    "https://partner.example/agents/agent-manifest.json");
  assert.equal(normalizePeerUrl("https://partner.example/agents/").baseUrl, "https://partner.example/agents/");
});

test("v10 playground presets resolve + run; SDK scan normalizes relative", async () => {
  const client = createAegis({ fetchFn: diskFetch(), requireHttps: false });
  const mal = PRESETS.find((p) => p.id === "scan-malicious");
  const payload = await presetPayload(mal, { baseUrl: "http://127.0.0.1/?v=10" });
  assert.equal(payload.url, "http://127.0.0.1/peers/malicious-peer/");
  const res = await runPlayground(mal.endpoint, payload, { aegis: client });
  assert.equal(res.status, 200); assert.equal(res.data.verdict, "BLOCK");
  // user-edited relative JSON also resolves in runPlayground
  const rel = await runPlayground("POST /v1/scan", { url: "peers/safe-peer/" },
    { aegis: client, baseUrl: "http://127.0.0.1/?v=10" });
  assert.equal(rel.data.verdict, "ALLOW");
  const direct = await client.scan("peers/malicious-peer/", { baseUrl: "http://127.0.0.1/" });
  assert.equal(direct.score, 0);
});

test("v10 scope line: PASS with prefix+scope, FAIL when denied", async () => {
  let v = null;
  const reg = new ApiKeyRegistry({ storage: { getItem: () => v, setItem: (_k, x) => { v = x; }, removeItem: () => { v = null; } } });
  const { key, record } = await reg.create({ mode: "test", scopes: ["scan:read"] });
  const client = createAegis({ apiKey: key, keyRegistry: reg, fetchFn: diskFetch(), requireHttps: false });
  const ok = await runPlayground("POST /v1/scan", { url: "http://127.0.0.1/peers/safe-peer/" },
    { apiKey: key, keyRegistry: reg, fetchFn: diskFetch() });
  assert.match(scopeLine(ok), new RegExp(record.prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(scopeLine(ok), /scope required: scan:read · PASS/);
  const denied = await runPlayground("POST /v1/policy", { url: "http://127.0.0.1/peers/safe-peer/" },
    { apiKey: key, keyRegistry: reg, fetchFn: diskFetch() });
  assert.equal(denied.status, 422);
  assert.match(scopeLine(denied), /scope required: policy:write · FAIL \(AEGIS-KEY-005\)/);
  void client;
});

test("v10 attack library: 9 scenarios, each with before/after + catching check", () => {
  assert.equal(ATTACK_SCENARIOS.length, 9);
  for (const id of ["rug-pull", "canary-leak", "hidden-text", "tool-escalation", "consent-bypass"]) {
    const r = simulateAttack(id);
    assert.ok(r.outcome.before && r.outcome.after, id);
    assert.match(r.outcome.findingId, /^AEGIS-/);
    assert.ok(r.steps.length >= 4 && r.steps.at(-1).blocked, id);
  }
});

test("v10 timeline scrubber versions grade ALLOW -> WARN -> BLOCK/REVOKED", async () => {
  const { manifest, network } = await safeArtifacts();
  const tl = buildTrustTimeline(manifest, network);
  assert.equal(tl.length, 4);
  assert.deepEqual(tl.map((v) => v.verdict), ["ALLOW", "ALLOW", "WARN", "BLOCK"]);
  assert.ok(tl[0].score > tl[1].score && tl[1].score > tl[2].score && tl[2].score > tl[3].score);
  assert.equal(tl[3].grantStatus, "REVOKED (drift)");
  assert.equal(tl[3].quoteStatus, "UNINSURABLE");
  assert.ok(tl[2].premiumPerSession > tl[0].premiumPerSession);
});

test("v10 shareable report link round-trips and rejects garbage", async () => {
  const { manifest, network } = await safeArtifacts();
  const report = analyzePeer(manifest, network, { corsAllowOrigin: "*" });
  const hash = encodeReportShare(report);
  assert.match(hash, /^#report=[A-Za-z0-9_-]+$/);
  const back = decodeReportShare("https://example.test/" + hash);
  assert.equal(back.score, 100); assert.equal(back.verdict, "ALLOW");
  assert.equal(back.checks.length, 16);
  assert.equal(decodeReportShare("#report=!!!"), null);
  assert.equal(decodeReportShare("#api-panel"), null);
});

test("v10 versions + cache-bust + no-cache meta", async () => {
  assert.equal(SDK_VERSION, "21.14.0");
  assert.equal(AEGIS_VERSION, "21.14.0");
  const index = await readFile(new URL("../index.html", import.meta.url), "utf8");
  assert.match(index, /styles\.css\?v=21/);
  assert.match(index, /app\.js\?v=21/);
  assert.match(index, /http-equiv="Cache-Control" content="no-cache"/);
  assert.match(index, /id="timeline-range"/);
  assert.doesNotMatch(index, /\?v=9["']/);
});
