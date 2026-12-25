// Hour 3: API/SDK/widget/key security + interoperability regression tests.
// Each case was first reproduced against the pre-fix code with a hostile
// probe (auth bypass flags, manifest-bounced fetches, snippet injection…).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createAegis } from "../sdk/aegis.js";
import { ApiKeyRegistry, generateApiKey } from "../sdk/keys.js";
import { renderBadgeHtml, parseWidgetConfig } from "../sdk/aegis-widget.js";
import { ENDPOINTS, PRESETS, runPlayground, curlSnippet, widgetSnippet, jsSnippet } from "../sdk/playground.js";
import { fetchPeer, normalizePeerUrl, testByokConnection, simulateAttack, ATTACK_SCENARIOS } from "../trust/aegis-trust.js";
import { aegisActionDefinitions } from "../trust/aegis-actions-core.js";

const mem = () => { let v = null; return { getItem: () => v, setItem: (_k, x) => { v = x; }, removeItem: () => { v = null; } }; };
const jsonRes = (obj, extra = {}) => ({ ok: true, status: 200,
  headers: { get: () => "*" }, text: async () => JSON.stringify(obj), ...extra });
const manifestFetch = (hocon, calls) => async (url) => {
  calls.push(url);
  return jsonRes(url.includes("agent-manifest")
    ? { brand: "Peer", networks: [{ name: "n", hocon }] } : { tools: [] });
};

test("hour3: no caller flag bypasses key authorization; one count per call", async () => {
  const reg = new ApiKeyRegistry({ storage: mem() });
  const { key } = await reg.create({ mode: "live", scopes: ["grant:write"] });
  const calls = [];
  const client = createAegis({ apiKey: key, keyRegistry: reg, fetchFn: manifestFetch("./n.json", calls) });
  // grant-by-URL needs only grant:write (no hidden second scan:read check,
  // no double usage), and _internal in options/payload changes nothing.
  const g = await client.grant("https://peer.example/", { _internal: true });
  assert.ok(g.grant || g.status);
  assert.equal(reg.list()[0].usage.calls, 1);
  await assert.rejects(() => client.scan("https://peer.example/", { _internal: true }),
    (e) => e.code === "AEGIS-KEY-005");
  await assert.rejects(() => client.api("POST /v1/scan",
    { url: "https://peer.example/", _internal: true, requireHttps: false, fetchFn: manifestFetch("./n.json", []) }),
    (e) => e.code === "AEGIS-KEY-005");
  // Synchronous analyze cannot verify a key, so a keyed client refuses it
  // and the async dispatcher route (scan:read) is the enforced path.
  assert.throws(() => client.analyze({ networks: [] }, { tools: [] }),
    (e) => e.code === "AEGIS-KEY-005");
  await assert.rejects(() => client.api("POST /v1/analyze", { manifest: {}, network: {} }),
    (e) => e.code === "AEGIS-KEY-005");
});

test("hour3: test keys cannot reach real peers via any fetching method or lookalike URL", async () => {
  const reg = new ApiKeyRegistry({ storage: mem() });
  const { key } = await reg.create({ mode: "test",
    scopes: ["scan:read", "grant:write", "badge:write", "quote:read"] });
  const calls = [];
  const client = createAegis({ apiKey: key, keyRegistry: reg, fetchFn: manifestFetch("./n.json", calls) });
  for (const url of ["https://real.example/", "https://localhost.evil.example/",
                     "https://evil.example/peers/safe-peer/", "https://evil.example/?x=localhost"])
    await assert.rejects(() => client.scan(url), (e) => e.code === "AEGIS-KEY-006", url);
  await assert.rejects(() => client.grant("https://real.example/"), (e) => e.code === "AEGIS-KEY-006");
  await assert.rejects(() => client.badge("https://real.example/"), (e) => e.code === "AEGIS-KEY-006");
  assert.equal(calls.length, 0, "nothing was fetched for a real peer");
  const demo = await client.scan("peers/safe-peer/", { baseUrl: "http://127.0.0.1/app/" });
  assert.ok(demo.score >= 0);
});

test("hour3: hostile manifest cannot bounce the scanner to http/file/data/credentialed URLs", async () => {
  for (const hocon of ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd",
                       "data:application/json,{}", "https://user:pass@evil.example/x.json",
                       "javascript:alert(1)"]) {
    const calls = [];
    await assert.rejects(() => fetchPeer("https://peer.example/", manifestFetch(hocon, calls),
      { requireHttps: true }), (e) => ["insecure-origin", "bad-protocol", "bad-input"].includes(e.code), hocon);
    assert.equal(calls.length, 1, `only the manifest was fetched for ${hocon}`);
  }
  // Redirect downgrade reported via res.url is refused too.
  const redirecting = async () => jsonRes({ networks: [{ hocon: "./n.json" }] },
    { url: "http://internal.example/agent-manifest.json" });
  await assert.rejects(() => fetchPeer("https://peer.example/", redirecting, { requireHttps: true }),
    (e) => e.code === "insecure-origin");
  // Credentialed peer URLs are refused before any fetch; query/hash stripped.
  assert.throws(() => normalizePeerUrl("https://user:secret@peer.example/"), (e) => e.code === "bad-input");
  assert.equal(normalizePeerUrl("https://peer.example/agents/?token=1#x").baseUrl,
    "https://peer.example/agents/");
  // Cross-origin https network pointer still works (interop), size cap streams.
  const calls = [];
  const ok = await fetchPeer("https://peer.example/",
    manifestFetch("https://cdn.example/n.json", calls), { requireHttps: true });
  assert.equal(ok.networkUrl, "https://cdn.example/n.json");
  const big = async (url) => url.includes("manifest")
    ? jsonRes({ networks: [{ hocon: "./n.json" }] })
    : { ok: true, status: 200, headers: { get: () => "*" },
        body: { getReader: () => { let sent = false; return {
          read: async () => sent ? { done: true } : (sent = true, { done: false, value: new Uint8Array(2000) }),
          cancel: async () => {} }; } } };
  await assert.rejects(() => fetchPeer("https://peer.example/", big, { requireHttps: true, maxBytes: 1000 }),
    (e) => e.code === "too-large");
});

test("hour3: key generation/registry survive hostile inputs and corrupt storage", async () => {
  await assert.rejects(() => generateApiKey({ expiresInDays: NaN }), (e) => e.code === "AEGIS-KEY-004");
  await assert.rejects(() => generateApiKey({ expiresInDays: -5 }), (e) => e.code === "AEGIS-KEY-004");
  await assert.rejects(() => generateApiKey({ scopes: "scan:read" }), (e) => e.code === "AEGIS-KEY-005");
  await assert.rejects(() => generateApiKey({ now: "not-a-date" }), (e) => e.code === "AEGIS-KEY-001");
  const st = mem(); st.setItem("k", JSON.stringify({ not: "an array" }));
  const reg = new ApiKeyRegistry({ storage: st });
  assert.deepEqual(reg.list(), []);
  const { key, record } = await generateApiKey({});
  assert.equal((await reg.verify(key)).code, "AEGIS-KEY-002"); // no crash
  const st2 = mem(); const broken = { ...record }; delete broken.scopes;
  st2.setItem("k", JSON.stringify([broken, null, 42]));
  assert.deepEqual(new ApiKeyRegistry({ storage: st2 }).list(), []);
  // Prefix revoke only fires when unambiguous.
  const reg2 = new ApiKeyRegistry({ storage: mem() });
  const a = await reg2.create({}); await reg2.create({});
  const recs = reg2.list(); recs[1].prefix = recs[0].prefix; reg2.save(recs);
  assert.equal(reg2.revoke(recs[0].prefix), null);
  assert.equal(reg2.list().filter((r) => r.revokedAt).length, 0);
  assert.ok(reg2.revoke(a.record.id));
  // Clock going backwards neither mints nor drains rate-limit tokens.
  const reg3 = new ApiKeyRegistry({ storage: mem(), rateLimit: { capacity: 2, refillPerMinute: 60 } });
  assert.equal(reg3.consumeToken("x", 100000), true);
  assert.equal(reg3.consumeToken("x", 0), true);
  assert.equal(reg3.consumeToken("x", 0), false);
});

test("hour3: widget badge HTML cannot be injected through report fields", () => {
  const html = renderBadgeHtml({ score: "<img src=x onerror=alert(1)>", verdict: "ALLOW",
    peer: { brand: "<b>x</b>" }, scannedAt: "2026-12-25" });
  assert.ok(!html.includes("<img") && !html.includes("<b>x</b>"));
  assert.match(html, /aegis-score">–/);
  assert.match(renderBadgeHtml({ score: 250, verdict: 42 }), /aegis-stamp warn/);
  assert.match(renderBadgeHtml({ score: 250, verdict: "BLOCK" }), /100<span>/);
  assert.equal(parseWidgetConfig(null).peer, null);
});

test("hour3: playground snippets are injection-safe; payloads must be objects", async () => {
  const curl = curlSnippet("POST /v1/scan", { url: "https://x.example/$(touch${IFS}/tmp/pwn);id#" });
  const curlLine = curl.split("\n").find((l) => l.startsWith("curl -s '"));
  assert.ok(curlLine && curlLine.endsWith("agent-manifest.json'"), curl); // single-quoted: inert
  const widget = widgetSnippet('https://x.example/"><script>alert(1)</script>', 'button" onclick="alert(1)');
  assert.ok(!widget.includes("<script>alert") && !widget.includes("onclick"));
  assert.match(widget, /data-aegis-mode="button"/);
  assert.ok(!jsSnippet("POST /v1/scan", { url: "</script><script>alert(1)" }).includes("</script><script>"));
  const bad = await runPlayground("POST /v1/scan", "https://x.example/");
  assert.equal(bad.status, 422); assert.equal(bad.error.code, "bad-input");
  await assert.rejects(() => createAegis().api("POST /v1/scan", null), (e) => e.code === "bad-input");
  await assert.rejects(() => createAegis().api("POST /v1/scan extra", {}),
    (e) => e.code === "unknown-endpoint");
  assert.throws(() => simulateAttack("nope"), (e) => e.code === "bad-input");
});

test("hour3: BYOK key is only sent over https to a credential-free endpoint", async () => {
  let seen = null;
  const fetchFn = async (url, opts) => { seen = [url, opts]; return { ok: true, json: async () => ({ data: [{ id: "m" }] }) }; };
  for (const baseUrl of ["http://evil.example/v1", "https://user:pass@evil.example/v1", "not a url"]) {
    const r = await testByokConnection({ baseUrl, apiKey: "sk-secret", fetchFn });
    assert.equal(r.ok, false, baseUrl);
  }
  assert.equal(seen, null, "key never left the browser");
  const ok = await testByokConnection({ baseUrl: "https://api.otari.ai/v1?x=1", apiKey: "sk-secret", fetchFn });
  assert.equal(ok.ok, true);
  assert.equal(seen[0], "https://api.otari.ai/v1/models");
  assert.equal(seen[1].credentials, "omit");
});

test("hour3: OpenAPI, manifest, playground and bridge actions agree", async () => {
  const read = (p) => readFile(new URL(p, import.meta.url), "utf8");
  const openapi = JSON.parse(await read("../openapi.json"));
  const manifest = JSON.parse(await read("../agent-manifest.json"));
  const routes = Object.entries(openapi.paths)
    .flatMap(([path, ops]) => Object.keys(ops).map((m) => `${m.toUpperCase()} ${path}`)).sort();
  assert.deepEqual(ENDPOINTS.map((e) => e.label).sort(), routes);
  for (const route of routes) assert.ok(manifest.api.dispatcher.includes(route.split(" ")[1]), route);
  assert.deepEqual(
    openapi.paths["/v1/simulate"].post.requestBody.content["application/json"].schema
      .properties.scenario.enum.sort(),
    ATTACK_SCENARIOS.map((a) => a.id).sort());
  assert.deepEqual(openapi.paths["/v1/health"].get.security, []);
  assert.equal(openapi.paths["/v1/scan"].post["x-aegis-required-scope"], "scan:read");
  for (const preset of PRESETS) assert.ok(routes.includes(preset.endpoint), preset.id);
  // Bridge actions: same names the manifest advertises, malformed calls
  // refuse with ok:false instead of throwing through the bridge.
  const bridge = aegisActionDefinitions({ bridge: true, requireConsent: false });
  assert.deepEqual(bridge.map((d) => d.name).sort(),
    ["compare_demo_peers", "get_aegis_state", "quote_connection_risk",
     "scan_peer", "simulate_attack", "verify_attestation"]);
  assert.ok(bridge.every((d) => d.effect === "read" && d.availability === "bridge"));
  const byName = Object.fromEntries(bridge.map((d) => [d.name, d]));
  assert.equal((await byName.scan_peer.execute()).ok, false);
  assert.equal((await byName.scan_peer.execute({ peer_url: 42 })).ok, false);
  assert.equal((await byName.simulate_attack.execute({ scenario: "nope" })).ok, false);
  assert.equal((await byName.verify_attestation.execute({ attestation_json: 7 })).ok, false);
  // CORS for cross-origin module imports on non-Pages hosts.
  const headers = await read("../_headers");
  const vercel = await read("../vercel.json");
  for (const p of ["/sdk/", "/trust/", "/openapi.json"]) {
    assert.ok(headers.includes(p), `_headers ${p}`);
    assert.ok(vercel.includes(p.replace(/\/$/, "")), `vercel ${p}`);
  }
});
