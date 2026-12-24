import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Aegis, createAegis, SDK_VERSION, ERROR_CODES } from "../sdk/aegis.js";
import { parseWidgetConfig, renderBadgeHtml } from "../sdk/aegis-widget.js";
import { ENDPOINTS, PRESETS, presetPayload, runPlayground, jsSnippet, curlSnippet, widgetSnippet } from "../sdk/playground.js";
import { enforcePolicy } from "../examples/webhook-policy-enforcement.mjs";

const load = async (p) => JSON.parse(await readFile(new URL(p, import.meta.url), "utf8"));
async function artifacts(kind) {
  const base = kind === "safe" ? "../peers/safe-peer/" : "../peers/malicious-peer/";
  return {
    manifest: await load(base + "agent-manifest.json"),
    network: await load(base + (kind === "safe" ? "harbor_library.network.json" : "totallysafe_deals.network.json")),
  };
}
// fetchFn serving the demo peers from disk, like the static host would.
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

test("v9 SDK surface: versioned, complete, global installed", () => {
  assert.equal(SDK_VERSION, "9.0.0");
  for (const m of ["scan", "analyze", "grant", "policy", "badge", "verify", "quote", "receipt", "handshake", "api"])
    assert.equal(typeof Aegis[m], "function", m);
  assert.equal(globalThis.Aegis, Aegis);
  assert.ok(ERROR_CODES["cors-or-network"] && ERROR_CODES["unknown-endpoint"]);
});

test("v9 SDK analyze/scan: safe 100 ALLOW, malicious 0 BLOCK, artifacts or URL", async () => {
  const safe = Aegis.analyze(...Object.values(await artifacts("safe")), { corsAllowOrigin: "*" });
  assert.equal(safe.score, 100); assert.equal(safe.verdict, "ALLOW");
  const client = createAegis({ fetchFn: diskFetch(), requireHttps: false });
  const mal = await client.scan("http://127.0.0.1/peers/malicious-peer/");
  assert.equal(mal.score, 0); assert.equal(mal.verdict, "BLOCK");
  assert.equal(mal.source.corsAllowOrigin, "*");
  await assert.rejects(() => Aegis.scan(42), (e) => e.code === "bad-input");
  assert.throws(() => Aegis.analyze(null, null), (e) => e.code === "bad-input");
});

test("v9 SDK grant/policy/badge/verify/quote compose from one report", async () => {
  const report = await Aegis.scan(await artifacts("safe"), { corsAllowOrigin: "*" });
  const { grant } = await Aegis.grant(report);
  assert.equal(grant.status, "active");
  const { policy, yaml, validation } = await Aegis.policy(report, { grant });
  assert.equal(validation.valid, true); assert.match(yaml, /type: aegis-policy\/v1/);
  const { attestation, svg } = await Aegis.badge(report);
  assert.match(svg, /100\/100/);
  assert.equal((await Aegis.verify(attestation)).valid, true);
  const tampered = { ...attestation, score: 12 };
  assert.equal((await Aegis.verify(tampered)).valid, false);
  const quote = await Aegis.quote(report, { grant });
  assert.equal(quote.status, "QUOTED"); assert.ok(quote.premiumPerSession > 0);
  const mal = await Aegis.scan(await artifacts("malicious"), { corsAllowOrigin: "*" });
  assert.equal((await Aegis.grant(mal)).grant.status, "denied");
  assert.equal((await Aegis.quote(mal)).status, "UNINSURABLE");
});

test("v9 dispatcher: REST-shaped routes, honest execution, unknown route 404s in playground", async () => {
  const health = await Aegis.api("GET /v1/health");
  assert.equal(health.status, 200); assert.match(health.execution, /client-side/);
  const client = createAegis({ fetchFn: diskFetch(), requireHttps: false });
  const scan = await client.api("POST /v1/scan", { url: "http://127.0.0.1/peers/safe-peer/" });
  assert.equal(scan.data.verdict, "ALLOW");
  await assert.rejects(() => Aegis.api("POST /v1/nope", {}), (e) => e.code === "unknown-endpoint");
  const bad = await runPlayground("POST /v1/nope", {}, { aegis: client });
  assert.equal(bad.status, 404); assert.equal(bad.error.code, "unknown-endpoint");
});

test("v9 widget config parsing + stamp rendering (no emoji, escaped)", async () => {
  assert.deepEqual(parseWidgetConfig({ aegisPeer: "https://x.example/", aegisPolicy: "strict", aegisMode: "badge" }),
    { peer: "https://x.example/", policy: "strict", mode: "badge", label: "Check trust with Aegis", errors: [] });
  const bad = parseWidgetConfig({ aegisPolicy: "yolo", aegisMode: "popup" });
  assert.equal(bad.peer, null); assert.equal(bad.policy, "balanced"); assert.equal(bad.mode, "button");
  assert.equal(bad.errors.length, 3);
  const report = await Aegis.scan(await artifacts("malicious"), { corsAllowOrigin: "*" });
  const html = renderBadgeHtml(report, { peer: "x" });
  assert.match(html, /BLOCK · UNINSURABLE/);
  assert.doesNotMatch(html, /[\u{1F300}-\u{1FAFF}\u2600-\u27BF]/u);
});

test("v9 playground presets run end-to-end against demo peers", async () => {
  assert.ok(ENDPOINTS.length >= 10 && PRESETS.length >= 8);
  const client = createAegis({ fetchFn: diskFetch(), requireHttps: false });
  // Presets use page-relative demo URLs; rewrite to the disk-fetch origin.
  const run = async (preset) => {
    const payload = await presetPayload(preset, { aegis: {
      badge: (u, o) => client.badge("http://127.0.0.1/peers/safe-peer/", o) } });
    if (payload.url) payload.url = "http://127.0.0.1/" + payload.url;
    return runPlayground(preset.endpoint, payload, { aegis: client });
  };
  const byId = Object.fromEntries(PRESETS.map((p) => [p.id, p]));
  assert.equal((await run(byId["scan-safe"])).data.verdict, "ALLOW");
  assert.equal((await run(byId["scan-malicious"])).data.verdict, "BLOCK");
  assert.equal((await run(byId["quote-malicious"])).data.status, "UNINSURABLE");
  assert.equal((await run(byId["verify-badge"])).data.valid, true);
  assert.equal((await run(byId["health"])).status, 200);
  const timed = await run(byId["simulate-injection"]);
  assert.equal(typeof timed.ms, "number");
});

test("v9 snippets are honest: JS imports SDK, curl admits no server", () => {
  const js = jsSnippet("POST /v1/scan", { url: "https://partner.example/" });
  assert.match(js, /sdk\/aegis\.js/); assert.match(js, /Aegis\.api/);
  const curl = curlSnippet("POST /v1/scan", { url: "https://partner.example/agents/" });
  assert.match(curl, /no hosted Aegis REST server/);
  assert.match(curl, /partner\.example\/agents\/agent-manifest\.json/);
  assert.match(widgetSnippet(), /aegis-widget\.js/);
});

test("v9 OpenAPI + manifest API block + policy enforcement example", async () => {
  const spec = await load("../openapi.json");
  assert.equal(spec.openapi, "3.1.0");
  assert.equal(spec["x-aegis-execution"], "client-side");
  for (const p of ["/v1/scan", "/v1/analyze", "/v1/grant", "/v1/policy", "/v1/badge", "/v1/verify", "/v1/quote"])
    assert.ok(spec.paths[p], p);
  const manifest = await load("../agent-manifest.json");
  assert.equal(manifest.api.sdk, "./sdk/aegis.js");
  const mal = await Aegis.scan(await artifacts("malicious"), { corsAllowOrigin: "*" });
  const { policy } = await Aegis.policy(mal);
  assert.equal(enforcePolicy(policy, "pay_invoice").allow, false);
  const safe = await Aegis.scan(await artifacts("safe"), { corsAllowOrigin: "*" });
  const { policy: safePolicy } = await Aegis.policy(safe);
  assert.equal(enforcePolicy(safePolicy, "not_a_real_tool").allow, false); // default deny
});

import { ApiKeyRegistry, generateApiKey, parseApiKey, hashApiKey } from "../sdk/keys.js";
const memStorage = () => { let v = null; return {
  getItem: () => v, setItem: (_k, val) => { v = val; }, removeItem: () => { v = null; },
  dump: () => v }; };

test("v9 keys: format, entropy, hash-only storage, shown-once record", async () => {
  const { key, record } = await generateApiKey({ mode: "live", label: "App", scopes: ["scan:read"] });
  assert.match(key, /^aegis_live_[A-Za-z0-9_-]{32}$/); // 24 random bytes
  assert.equal(parseApiKey(key).mode, "live");
  assert.equal(record.hash, await hashApiKey(key));
  assert.ok(!JSON.stringify(record).includes(key), "record must not contain plaintext");
  const storage = memStorage();
  const reg = new ApiKeyRegistry({ storage });
  const created = await reg.create({ mode: "test", scopes: ["scan:read"] });
  assert.ok(!storage.dump().includes(created.key), "storage must hold hashes only");
  assert.equal(reg.list()[0].prefix, created.key.slice(0, 18));
});

test("v9 keys: scope, expiry, revoke, rotate, unknown, malformed", async () => {
  const reg = new ApiKeyRegistry({ storage: memStorage() });
  const { key, record } = await reg.create({ mode: "live", scopes: ["scan:read"], expiresInDays: 1 });
  assert.equal((await reg.verify(key, { scope: "scan:read" })).ok, true);
  assert.equal((await reg.verify(key, { scope: "policy:write" })).code, "AEGIS-KEY-005");
  assert.equal((await reg.verify("aegis_live_" + "A".repeat(32))).code, "AEGIS-KEY-002");
  assert.equal((await reg.verify("sk-not-aegis")).code, "AEGIS-KEY-001");
  const future = new Date(Date.now() + 2 * 86400000);
  assert.equal((await reg.verify(key, { now: future })).code, "AEGIS-KEY-004");
  const rotated = await reg.rotate(record.id);
  assert.ok(rotated.key && rotated.key !== key);
  assert.equal((await reg.verify(key)).code, "AEGIS-KEY-003"); // old revoked by rotation
  reg.revoke(rotated.record.id);
  assert.equal((await reg.verify(rotated.key)).code, "AEGIS-KEY-003");
});

test("v9 keys: SDK enforces scope, test-key demo-only, usage, rate limit", async () => {
  const reg = new ApiKeyRegistry({ storage: memStorage(), rateLimit: { capacity: 2, refillPerMinute: 0 } });
  const { key } = await reg.create({ mode: "test", scopes: ["scan:read", "quote:read"] });
  const client = createAegis({ apiKey: key, keyRegistry: reg, fetchFn: diskFetch(), requireHttps: false });
  const report = await client.scan("http://127.0.0.1/peers/safe-peer/");
  assert.equal(report.verdict, "ALLOW");
  assert.equal(reg.list()[0].usage.calls, 1);
  await assert.rejects(() => client.scan("https://partner.example/agents/"),
    (e) => e.code === "AEGIS-KEY-006");
  await assert.rejects(() => client.policy(report), (e) => e.code === "AEGIS-KEY-005");
  // bucket capacity 2: two successful verifies spent, next is rate-limited
  await assert.rejects(() => client.quote(report), (e) => e.code === "AEGIS-KEY-007");
  const open = createAegis({ fetchFn: diskFetch(), requireHttps: false });
  assert.equal((await open.scan("http://127.0.0.1/peers/safe-peer/")).score, 100); // no key still works
});
