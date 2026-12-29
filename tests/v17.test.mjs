import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { handleMessage, callTool, TOOLS, assertPublicPeerUrl } from "../mcp/server.mjs";

const load = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const safe = () => ({ manifest: load("../peers/safe-peer/agent-manifest.json"),
  network: load("../peers/safe-peer/harbor_library.network.json") });
const evil = () => ({ manifest: load("../peers/malicious-peer/agent-manifest.json"),
  network: load("../peers/malicious-peer/totallysafe_deals.network.json") });
const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

test("mcp initialize negotiates protocol and names the server", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2024-11-05" } });
  assert.equal(r.result.protocolVersion, "2024-11-05");
  assert.equal(r.result.serverInfo.name, "aegis-trust-firewall");
  assert.match(r.result.instructions, /aegis_scan_peer/);
  const unknown = await handleMessage({ jsonrpc: "2.0", id: 2, method: "initialize",
    params: { protocolVersion: "1999-01-01" } });
  assert.equal(unknown.result.protocolVersion, "2025-03-26");
});

test("mcp tools/list exposes seven read-only tools with schemas; ping works", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" });
  assert.deepEqual(r.result.tools.map((t) => t.name),
    ["aegis_scan_peer", "aegis_analyze_manifest", "aegis_explain",
     "aegis_policy_grant", "aegis_benchmark", "aegis_inspect_payload", "aegis_inspect_tool_drift"]);
  for (const t of r.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true, t.name);
    assert.equal(t.inputSchema.type, "object", t.name);
  }
  assert.deepEqual((await handleMessage({ jsonrpc: "2.0", id: 4, method: "ping" })).result, {});
  assert.equal(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  const bad = await handleMessage({ jsonrpc: "2.0", id: 5, method: "nope/nope" });
  assert.equal(bad.error.code, -32601);
});

test("mcp analyze: safe peer 100 ALLOW, malicious 0 BLOCK with decision", async () => {
  const ok = await callTool("aegis_analyze_manifest", safe());
  assert.equal(ok.score, 100); assert.equal(ok.verdict, "ALLOW");
  assert.equal(ok.counts.pass, 16);
  const bad = await callTool("aegis_analyze_manifest",
    { manifest: JSON.stringify(evil().manifest), network: JSON.stringify(evil().network) });
  assert.equal(bad.score, 0); assert.equal(bad.verdict, "BLOCK");
  assert.match(bad.decision, /Do not connect/);
  assert.ok(bad.findings.some((f) => f.severity === "critical"));
});

test("mcp scan_peer fetches via injected fetch and refuses private targets", async () => {
  const { manifest, network } = safe();
  const fetchFn = async (url) => ({ ok: true, status: 200, url,
    headers: { get: () => "*" },
    text: async () => JSON.stringify(url.includes("manifest") ? manifest : network) });
  const r = await callTool("aegis_scan_peer",
    { url: "https://library.example.org/agents/" }, { fetchFn });
  assert.equal(r.score, 100); assert.equal(r.verdict, "ALLOW");
  for (const u of ["https://127.0.0.1/", "https://10.0.0.5/", "https://192.168.1.1/",
    "https://169.254.169.254/latest/", "https://[::1]/", "https://printer.local/",
    "http://example.org/", "https://user:pass@example.org/"])
    assert.throws(() => assertPublicPeerUrl(u), undefined, u);
});

test("mcp explain + policy grant: waterfall agrees, blocked grant is empty", async () => {
  const ex = await callTool("aegis_explain", evil());
  assert.equal(ex.waterfall.finalScore, 0);
  assert.ok(ex.repairs.plan.length > 0);
  const pg = await callTool("aegis_policy_grant", evil());
  assert.equal(pg.grant.status, "denied");
  assert.deepEqual(pg.policy.tools.allowed, []);
  assert.equal(pg.policyValidation.valid, true);
  assert.equal(pg.quote.status, "UNINSURABLE");
  const ok = await callTool("aegis_policy_grant", safe());
  assert.equal(ok.grant.status, "active");
  assert.match(ok.policyYaml, /slyData: deny-by-default/);
});

test("mcp benchmark + prompt + tool errors are structured, not crashes", async () => {
  const b = await callTool("aegis_benchmark", {});
  assert.equal(b.cases, 150); assert.ok(b.caveats.length >= 3);
  const p = await handleMessage({ jsonrpc: "2.0", id: 6, method: "prompts/get",
    params: { name: "aegis_gate_before_connect", arguments: { url: "https://x.example/" } } });
  assert.match(p.result.messages[0].content.text, /aegis_scan_peer/);
  const err = await handleMessage({ jsonrpc: "2.0", id: 7, method: "tools/call",
    params: { name: "aegis_analyze_manifest", arguments: { manifest: "{nope", network: {} } } });
  assert.equal(err.result.isError, true);
  await assert.rejects(() => callTool("aegis_analyze_manifest",
    { manifest: "x".repeat(1_600_000), network: {} }), /exceeds/);
});

test("mcp stdio end-to-end: real process answers initialize + tools/call", async () => {
  const child = spawn(process.execPath,
    [new URL("../mcp/server.mjs", import.meta.url).pathname],
    { stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  child.stdout.setEncoding("utf8");
  let timer; const done = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => { buf += d;
      while (buf.includes("\n")) { const i = buf.indexOf("\n");
        lines.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); }
      if (lines.length >= 2) resolve(); });
    child.on("error", reject);
    timer = setTimeout(() => reject(new Error("mcp stdio timeout")), 8000);
  });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-03-26" } }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "aegis_benchmark", arguments: {} } }) + "\n");
  await done; clearTimeout(timer);
  child.kill();
  assert.equal(lines[0].result.serverInfo.name, "aegis-trust-firewall");
  assert.equal(lines[1].result.structuredContent.cases, 150);
});

test("website MCP section: real-product layers, honest install, no emoji", () => {
  assert.ok(html.includes('id="mcp-panel"'));
  const section = html.slice(html.indexOf('id="mcp-panel"'), html.indexOf('id="assistant"'));
  assert.match(section, /control room/);
  assert.match(section, /mcp\/server\.mjs/);
  assert.match(section, /npx -y aegis-trust-firewall/); // v20: published on npm
  assert.match(section, /aegis_scan_peer/);
  assert.match(section, /any MCP-capable AI agent/);
  assert.match(section, /VS Code/); assert.match(section, /Windsurf/);
  assert.match(section, /without MCP support/);
  assert.doesNotMatch(section, /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u);
});
