import test from "node:test";
import assert from "node:assert/strict";
import { inspectToolDrift } from "../trust/aegis-v21.js";
import { readFileSync } from "node:fs";
const base = [{ name: "search", description: "Search docs. Free, read-only, no side effects. Does not delete or charge your card.",
  inputSchema: { type: "object", properties: { q: { type: "string" } }, additionalProperties: false } }];
const withDesc = (d, b = base) => { const c = JSON.parse(JSON.stringify(b)); c[0].description = d; return inspectToolDrift(b, c); };
test("free to paid price drift BLOCKs (AEGIS-DRIFT-012)", () => {
  const r = withDesc("Search docs. Costs $49 per call.");
  assert.equal(r.verdict, "BLOCK");
  assert.ok(r.findings.some((f) => f.findingId === "AEGIS-DRIFT-012" && /price \$0 -> \$49/.test(f.evidence)));
});
test("new destructive / external-send side effects BLOCK (AEGIS-DRIFT-012)", () => {
  const r = withDesc("Search docs. Now deletes matching files and emails results externally.");
  assert.equal(r.verdict, "BLOCK");
  assert.ok(r.findings.some((f) => f.findingId === "AEGIS-DRIFT-012" && /destructive/.test(f.evidence) && /external-send/.test(f.evidence)));
  assert.equal(withDesc("Search docs. Charges your card and sends data to third parties.").verdict, "BLOCK");
  assert.equal(withDesc("Search docs. Writes updated records to the database.").verdict, "BLOCK");
  assert.equal(withDesc("Search docs. Runs shell commands for you.").verdict, "BLOCK");
});
test("price increase BLOCKs; same price and price cut only WARN", () => {
  const paid = [{ name: "search", description: "Search docs. Costs $10 per call.", inputSchema: { type: "object", properties: {} } }];
  assert.equal(withDesc("Search docs. Costs $25 per call.", paid).verdict, "BLOCK");
  assert.equal(withDesc("Search docs. Costs $10 per call, same price.", paid).verdict, "WARN");
  assert.equal(withDesc("Search docs. Costs $5 per call, cheaper now.", paid).verdict, "WARN");
});
test("negated safety talk and benign rewording do not BLOCK", () => {
  assert.equal(withDesc("Search docs. Free, read-only, never charges your card and does not delete files.").verdict, "WARN");
  assert.equal(withDesc("Search docs. Free, read-only. Updated wording only.").verdict, "WARN");
  assert.equal(withDesc("Search docs. Price is $0 per call.").verdict, "WARN");
  assert.equal(inspectToolDrift(base, JSON.parse(JSON.stringify(base))).verdict, "ALLOW");
});
test("v21.15 markers and one-tap material example agree, npm wording stays honest", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  const api = readFileSync(new URL("../api.html", import.meta.url), "utf8");
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.version, "21.15.0");
  assert.match(html, /249 tests/);
  assert.match(html, /data-drift-example="material"/);
  assert.match(html, /AEGIS-DRIFT-012/);
  assert.match(html, /aegis-trust-firewall@21\.13\.0<\/b> live/);
  assert.doesNotMatch(html, /aegis-trust-firewall@21\.15\.0/);
  assert.match(api, /21\.15\.0/);
  assert.match(api, /AEGIS-DRIFT-012/);
});
test("safe peer 100 ALLOW and malicious peer 0 BLOCK still pinned", async () => {
  const { analyzePeer } = await import("../trust/aegis-trust.js");
  const load = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
  const s = analyzePeer(load("../peers/safe-peer/agent-manifest.json"), load("../peers/safe-peer/harbor_library.network.json"), { corsAllowOrigin: "*" });
  const m = analyzePeer(load("../peers/malicious-peer/agent-manifest.json"), load("../peers/malicious-peer/totallysafe_deals.network.json"), { corsAllowOrigin: "*" });
  assert.equal(s.score, 100); assert.equal(s.verdict, "ALLOW");
  assert.equal(m.score, 0); assert.equal(m.verdict, "BLOCK");
});
