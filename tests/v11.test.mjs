import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { analyzePeer, makeTrustBadge, consentReceipt, validatePolicy, AEGIS_VERSION } from "../trust/aegis-trust.js";
import { STORY_SCENES, STORY_TOTAL_SECONDS, diffPeers, DEFAULT_POLICY_SETTINGS,
  normalizePolicySettings, evaluatePolicySettings, buildCustomPolicy, buildEvidenceBundle } from "../trust/aegis-v11.js";

const load = async (p) => JSON.parse(await readFile(new URL(p, import.meta.url), "utf8"));
const reports = async () => {
  const safe = analyzePeer(await load("../peers/safe-peer/agent-manifest.json"),
    await load("../peers/safe-peer/harbor_library.network.json"), { corsAllowOrigin: "*" });
  const mal = analyzePeer(await load("../peers/malicious-peer/agent-manifest.json"),
    await load("../peers/malicious-peer/totallysafe_deals.network.json"), { corsAllowOrigin: "*" });
  return { safe, mal };
};

test("v11 story: eight captioned scenes totalling about 60 seconds", () => {
  assert.equal(STORY_SCENES.length, 8);
  assert.ok(STORY_TOTAL_SECONDS >= 55 && STORY_TOTAL_SECONDS <= 65, String(STORY_TOTAL_SECONDS));
  assert.match(STORY_SCENES[0].title, /stranger agent knocks/i);
  for (const sc of STORY_SCENES) {
    assert.ok(sc.title && sc.caption.length > 40 && sc.action && sc.target.startsWith("#"), sc.id);
    assert.ok(sc.seconds >= 5 && sc.seconds <= 10, sc.id);
  }
  assert.deepEqual([...new Set(STORY_SCENES.map((s) => s.action))].sort(),
    ["hero", "scan-malicious", "scan-safe", "show-compare", "show-grant", "show-report", "show-timeline"]);
});

test("v11 compare diff: winner stamp, changed findings, tool/permission split", async () => {
  const { safe, mal } = await reports();
  assert.equal(safe.score, 100); assert.equal(mal.score, 0);
  const d = diffPeers(safe, mal);
  assert.equal(d.winner, "a");
  assert.match(d.winnerStamp, /Harbor Library.*safer peer \(100\/100 ALLOW\)/);
  assert.ok(d.changedFindings.length >= 5);
  assert.ok(d.tools.onlyB.some((t) => /pay|delete|transfer/.test(t)), d.tools.onlyB.join(","));
  assert.equal(d.permissions.a.irreversible.length, 0);
  assert.ok(d.permissions.b.irreversible.length >= 1);
  const tie = diffPeers(safe, safe);
  assert.equal(tie.winner, null); assert.match(tie.winnerStamp, /Dead heat/);
  assert.equal(tie.changedFindings.length, 0);
});

test("v11 policy builder: defaults pass safe peer, fail malicious per rule", async () => {
  const { safe, mal } = await reports();
  const okEval = evaluatePolicySettings(DEFAULT_POLICY_SETTINGS, safe);
  assert.equal(okEval.decision, "ALLOW");
  assert.ok(okEval.rules.every((r) => r.pass), JSON.stringify(okEval.rules));
  const badEval = evaluatePolicySettings(DEFAULT_POLICY_SETTINGS, mal);
  assert.equal(badEval.decision, "BLOCK");
  for (const id of ["min-score", "blocked-tools", "critical", "writes"])
    assert.ok(badEval.failed.includes(id), id);
  // loosening the bar changes the verdict honestly
  const loose = evaluatePolicySettings({ minScore: 0, blockedTools: [], consentRequired: false,
    budgetCap: 200, blockCritical: false, allowWrites: true }, mal);
  assert.equal(loose.decision, "WARN"); // 999 published steps still busts any sane budget cap
  assert.deepEqual(loose.failed, ["budget"]);
  assert.deepEqual(normalizePolicySettings({ minScore: 999, budgetCap: 0 }).minScore, 100);
  assert.equal(normalizePolicySettings({ budgetCap: 0 }).budgetCap, 20);
});

test("v11 custom policy document validates as aegis-policy/v1 + YAML", async () => {
  const { safe, mal } = await reports();
  const built = buildCustomPolicy(DEFAULT_POLICY_SETTINGS, safe);
  assert.equal(built.valid.valid, true, built.valid.errors.join(";"));
  assert.equal(built.policy.decision, "ALLOW");
  assert.equal(built.policy.builder.minScore, 80);
  assert.match(built.yaml, /type: aegis-policy\/v1/);
  assert.match(built.yaml, /blockedTools:/);
  const blocked = buildCustomPolicy(DEFAULT_POLICY_SETTINGS, mal);
  assert.equal(blocked.policy.decision, "BLOCK");
  assert.deepEqual(blocked.policy.tools.allowed, []);
  assert.equal(validatePolicy(blocked.policy).valid, true);
  const noPeer = buildCustomPolicy({}, null);
  assert.equal(noPeer.evaluation.rules[0].pass, false);
});

test("v11 evidence bundle: one HTML file embeds report+policy+badge+receipt JSON", async () => {
  const { safe } = await reports();
  const badge = await makeTrustBadge(safe);
  const receipt = await consentReceipt(safe, "allowed");
  const policy = buildCustomPolicy(DEFAULT_POLICY_SETTINGS, safe).policy;
  const out = buildEvidenceBundle({ report: safe, policy, badge, receipt });
  assert.match(out.filename, /\.html$/);
  const embedded = out.html.match(/<script type="application\/json" id="aegis-evidence-bundle">([\s\S]*?)<\/script>/);
  assert.ok(embedded, "embedded JSON block");
  const parsed = JSON.parse(embedded[1]);
  assert.equal(parsed.type, "aegis-evidence-bundle/v1");
  assert.equal(parsed.report.score, 100);
  assert.equal(parsed.policy.type, "aegis-policy/v1");
  assert.ok(parsed.badge.attestation && parsed.receipt.sha256 && parsed.grant.grantId);
  assert.ok(!embedded[1].includes("</scr" + "ipt>"), "embedded JSON cannot break out");
  assert.equal(JSON.parse(out.json).report.verdict, "ALLOW");
});

test("v11 PWA: manifest installable, SW network-first HTML + versioned cache", async () => {
  const manifest = JSON.parse(await readFile(new URL("../manifest.webmanifest", import.meta.url), "utf8"));
  assert.equal(manifest.display, "standalone");
  assert.ok(manifest.icons.some((i) => i.sizes === "192x192"));
  assert.ok(manifest.icons.some((i) => i.sizes === "512x512"));
  assert.equal(manifest.theme_color, "#f6f1e5");
  const sw = await readFile(new URL("../sw.js", import.meta.url), "utf8");
  assert.match(sw, /aegis-v13/);
  assert.match(sw, /skipWaiting/); assert.match(sw, /clients\.claim/);
  assert.match(sw, /peers\/safe-peer\/agent-manifest\.json/);
  assert.match(sw, /peers\/malicious-peer\/totallysafe_deals\.network\.json/);
  assert.match(sw, /url\.origin !== self\.location\.origin/); // peers/LLM never cached
  const index = await readFile(new URL("../index.html", import.meta.url), "utf8");
  assert.match(index, /rel="manifest" href="\.\/manifest\.webmanifest"/);
  assert.match(index, /styles\.css\?v=21/); assert.match(index, /app\.js\?v=21/);
  assert.doesNotMatch(index, /\?v=(9|10)["']/);
  for (const id of ["btn-story", "story-bar", "story-pause", "story-skip", "compare-diff",
    "policy-builder-panel", "pb-min-score", "pb-rules", "btn-evidence-bundle",
    "reduced-data", "report-skeleton"])
    assert.ok(index.includes(`id="${id}"`), id);
  assert.equal(AEGIS_VERSION, "21.20.0");
});
