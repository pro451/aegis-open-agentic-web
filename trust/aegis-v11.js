// Aegis v11 — story mode, peer diff, policy builder, evidence bundle.
// Pure logic, no DOM: the workbench (app.js) renders, tests verify.
import { AEGIS_VERSION, buildCapabilityGrant, listCapabilities, policyYaml, validatePolicy } from "./aegis-trust.js";

const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// ---------- 1. Guided story mode (distinct from Judge Tour) ----------
// A 60-second narrated-by-text story. Each scene names a workbench action
// app.js performs while the caption is on screen; pause/skip live in the UI.
export const STORY_SCENES = [
  { id: "knock", seconds: 7, action: "hero", target: "#hero",
    title: "A stranger agent knocks",
    caption: "Your agent is about to visit another website's agent. It will run in your browser, on your key. The only question that matters: should it be trusted?" },
  { id: "papers", seconds: 8, action: "scan-safe", target: "#result-panel",
    title: "First, a peer with clean papers",
    caption: "Harbor Library publishes its manifest and network. Aegis reads the papers before any connection — sixteen checks, evidence in the margin." },
  { id: "stamp-allow", seconds: 7, action: "show-report", target: "#result-panel",
    title: "Stamped: ALLOW",
    caption: "100 out of 100. Read-only tools, bounded steps, closed peer policy. Trust is earned here, not assumed." },
  { id: "second-knock", seconds: 8, action: "scan-malicious", target: "#result-panel",
    title: "Then a second knock, too friendly",
    caption: "TotallySafe Deals smiles wider. Aegis reads its papers the same way — and finds injection, hidden text, secret harvesting and pay tools." },
  { id: "stamp-block", seconds: 7, action: "show-compare", target: "#compare-panel",
    title: "Stamped: BLOCK",
    caption: "0 out of 100, uninsurable. The connection is refused before the peer ever touches your agent, your private context, or your key." },
  { id: "price", seconds: 8, action: "show-grant", target: "#grant-panel",
    title: "Trust, priced and scoped",
    caption: "For peers that pass, Aegis prices the risk per session and issues a least-privilege grant. Writes need your confirmation, every time." },
  { id: "drift", seconds: 8, action: "show-timeline", target: "#timeline-panel",
    title: "And if the peer changes its story",
    caption: "A quiet update adds a payment tool. The fingerprint moves, the grant is revoked, the quote is void. Yesterday's stamp does not cover today's peer." },
  { id: "moral", seconds: 7, action: "hero", target: "#scan-panel",
    title: "Stamp first. Connect second.",
    caption: "That is Aegis: inspect, red-team, price, scope and revoke — in your browser, no key required. Now scan any peer yourself." },
];
export const STORY_TOTAL_SECONDS = STORY_SCENES.reduce((s, x) => s + x.seconds, 0);

// ---------- 2. Compare mode: diff two peers ----------
const toolSet = (r) => new Set(listCapabilities(r).map((c) => c.name));
export function diffPeers(a, b) {
  if (!a || !b) throw new Error("diffPeers needs two reports");
  const byId = (r) => new Map(r.checks.map((c) => [c.id, c]));
  const ca = byId(a), cb = byId(b);
  const findings = [...new Set([...ca.keys(), ...cb.keys()])].map((id) => {
    const x = ca.get(id), y = cb.get(id);
    return { id, findingId: x?.findingId || y?.findingId || "AEGIS-GEN-001",
      category: x?.category || y?.category || id,
      a: x ? { status: x.status, title: x.title } : null,
      b: y ? { status: y.status, title: y.title } : null,
      changed: (x?.status || "missing") !== (y?.status || "missing") };
  });
  const ta = toolSet(a), tb = toolSet(b);
  const caps = (r) => listCapabilities(r);
  const perm = (r) => ({
    dangerous: [...(r.facts?.dangerousTools || [])],
    writes: [...(r.facts?.writeTools || [])],
    readOnly: caps(r).filter((c) => c.effect === "read").map((c) => c.name),
    irreversible: caps(r).filter((c) => c.effect === "irreversible").map((c) => c.name),
  });
  const rank = (r) => r.score * 10 - r.counts.fail * 3 - r.counts.warn;
  const winner = rank(a) === rank(b) ? null : rank(a) > rank(b) ? "a" : "b";
  const winReport = winner === "a" ? a : winner === "b" ? b : null;
  return {
    a: { brand: a.peer.brand, score: a.score, verdict: a.verdict, counts: a.counts },
    b: { brand: b.peer.brand, score: b.score, verdict: b.verdict, counts: b.counts },
    findings, changedFindings: findings.filter((f) => f.changed),
    tools: { onlyA: [...ta].filter((t) => !tb.has(t)).sort(),
      onlyB: [...tb].filter((t) => !ta.has(t)).sort(),
      common: [...ta].filter((t) => tb.has(t)).sort() },
    permissions: { a: perm(a), b: perm(b) },
    winner,
    winnerStamp: winReport
      ? `${winReport.peer.brand} — safer peer (${winReport.score}/100 ${winReport.verdict})`
      : "Dead heat — neither peer earns the stamp",
    summary: winReport
      ? `${winReport.peer.brand} wins by ${Math.abs(a.score - b.score)} points; `
        + `${findings.filter((f) => f.changed).length} of ${findings.length} checks differ.`
      : `Identical risk profile across ${findings.length} checks.`,
  };
}

// ---------- 3. Policy builder ----------
export const DEFAULT_POLICY_SETTINGS = {
  minScore: 80,            // slider: minimum trust score to connect
  blockedTools: ["pay_invoice", "delete_account", "transfer_funds"],
  consentRequired: true,   // visitor confirms before any state change
  budgetCap: 20,           // slider: max peer steps on the visitor's key
  blockCritical: true,     // any critical finding blocks outright
  allowWrites: false,      // write tools denied unless explicitly allowed
};
export function normalizePolicySettings(s = {}) {
  const d = DEFAULT_POLICY_SETTINGS;
  return {
    minScore: Math.min(100, Math.max(0, Number(s.minScore ?? d.minScore) || 0)),
    blockedTools: [...new Set((Array.isArray(s.blockedTools) ? s.blockedTools : d.blockedTools)
      .map((t) => String(t).trim()).filter(Boolean))],
    consentRequired: s.consentRequired !== false,
    budgetCap: Math.min(200, Math.max(1, Number(s.budgetCap ?? d.budgetCap) || d.budgetCap)),
    blockCritical: s.blockCritical !== false,
    allowWrites: s.allowWrites === true,
  };
}
/** Test a report against builder settings: one pass/fail line per rule. */
export function evaluatePolicySettings(settings, report) {
  const s = normalizePolicySettings(settings);
  if (!report) return { settings: s, decision: "BLOCK", rules: [
    { id: "peer", label: "Peer scanned", pass: false, detail: "Scan a peer first, then test it against this policy." }] };
  const caps = listCapabilities(report);
  const presentBlocked = caps.map((c) => c.name).filter((n) => s.blockedTools.includes(n));
  const writes = caps.filter((c) => c.effect !== "read").map((c) => c.name);
  const consentCheck = report.checks.find((c) => c.id === "consent");
  const steps = report.facts?.maxSteps;
  const rules = [
    { id: "min-score", label: `Score at least ${s.minScore}`,
      pass: report.score >= s.minScore, detail: `${report.peer.brand} scored ${report.score}/100.` },
    { id: "blocked-tools", label: "No blocked tools exposed",
      pass: presentBlocked.length === 0,
      detail: presentBlocked.length ? `Exposes blocked tool(s): ${presentBlocked.join(", ")}.` : "None of the blocked tools are exposed." },
    { id: "consent", label: "Consent before state changes",
      pass: !s.consentRequired || consentCheck?.status === "pass",
      detail: s.consentRequired
        ? (consentCheck?.status === "pass" ? "Peer requires confirmation before state-changing actions."
          : "Peer can change state without visitor confirmation.")
        : "Consent rule switched off in this policy." },
    { id: "budget", label: `Step budget within ${s.budgetCap}`,
      pass: typeof steps === "number" && steps <= s.budgetCap,
      detail: typeof steps === "number" ? `Peer publishes max_steps=${steps}.` : "Peer publishes no step limit." },
    { id: "critical", label: "No critical findings",
      pass: !s.blockCritical || !report.critical,
      detail: report.critical ? "Critical finding present (injection, secrets or credentials)." : "No critical findings." },
    { id: "writes", label: s.allowWrites ? "Writes allowed with confirmation" : "Read-only peers only",
      pass: s.allowWrites || writes.length === 0,
      detail: writes.length ? `State-changing tool(s): ${writes.join(", ")}.` : "Only read-only tools exposed." },
  ];
  const failed = rules.filter((r) => !r.pass);
  const decision = failed.length === 0 ? "ALLOW"
    : (report.critical && s.blockCritical) || report.score < s.minScore - 30 ? "BLOCK" : "WARN";
  return { settings: s, decision, rules, failed: failed.map((r) => r.id) };
}
/** Build a valid aegis-policy/v1 document from builder settings (+ peer). */
export function buildCustomPolicy(settings, report = null, opts = {}) {
  const s = normalizePolicySettings(settings);
  const evaluation = evaluatePolicySettings(s, report);
  const caps = report ? listCapabilities(report) : [];
  const allowedCaps = evaluation.decision === "BLOCK" ? [] : caps.filter((c) =>
    !s.blockedTools.includes(c.name) && (s.allowWrites || c.effect === "read"));
  const denied = [...new Set([...s.blockedTools,
    ...caps.map((c) => c.name).filter((n) => !allowedCaps.some((c) => c.name === n))])];
  const policy = {
    type: "aegis-policy/v1",
    generatedBy: `aegis-trust ${AEGIS_VERSION} (policy builder)`,
    generatedAt: opts.generatedAt || new Date().toISOString(),
    peer: report ? { name: report.peer.name, brand: report.peer.brand,
      origin: report.peer.origin || null, fingerprint: report.fingerprint || null }
      : { name: null, brand: "any peer", origin: null, fingerprint: null },
    decision: evaluation.decision,
    score: report?.score ?? null,
    policyMode: "custom",
    thresholds: { allowAt: s.minScore, warnAt: Math.max(0, s.minScore - 30),
      blockOnAnyFail: false, criticalAlwaysBlocks: s.blockCritical },
    builder: { ...s },
    tools: { allowed: allowedCaps.map((c) => c.name),
      confirmationRequired: s.consentRequired
        ? allowedCaps.filter((c) => c.effect !== "read").map((c) => c.name) : [],
      denied, default: "deny" },
    privateContext: { slyData: "deny-by-default", allowedFields: [] },
    credentials: { visitorKeyToPeer: false, visitorKeyTo: "visitor-selected router only" },
    budget: { maxSteps: s.budgetCap, maxSessions: 1 },
    grant: { id: null, expiresAt: null },
    findings: report ? report.checks.filter((c) => c.status !== "pass")
      .map((c) => ({ id: c.findingId, status: c.status, title: c.title })) : [],
    ruleResults: evaluation.rules.map((r) => ({ id: r.id, pass: r.pass })),
    onDrift: "revoke grant, void quote, require re-scan and re-consent",
    receiptHash: opts.receiptHash || null,
  };
  policy.policyId = "policy-custom-" + Math.abs([...JSON.stringify(policy)]
    .reduce((h, ch) => (Math.imul(h, 31) + ch.charCodeAt(0)) | 0, 7)).toString(16);
  return { policy, yaml: policyYaml(policy), evaluation, valid: validatePolicy(policy) };
}

// ---------- 4. Evidence export bundle (single file, no ZIP) ----------
export function buildEvidenceBundle({ report, policy = null, badge = null, receipt = null, grant = null } = {}) {
  if (!report) throw new Error("buildEvidenceBundle needs a scan report");
  const bundle = {
    type: "aegis-evidence-bundle/v1",
    generatedBy: `aegis-trust ${AEGIS_VERSION}`,
    generatedAt: new Date().toISOString(),
    note: "One-file evidence: report + policy + badge attestation + receipt. "
      + "A hash records a decision; it is not a publisher signature. Re-scan for current truth.",
    report, policy, grant: grant || buildCapabilityGrant(report).grant,
    badge: badge ? { svg: badge.svg, attestation: badge.attestation, htmlSnippet: badge.htmlSnippet } : null,
    receipt,
  };
  const json = JSON.stringify(bundle, null, 2);
  const embedded = json.replace(/</g, "\\u003c"); // safe inside <script type="application/json">
  const rows = report.checks.map((c) =>
    `<tr><td>${esc(c.findingId)}</td><td>${esc(c.category)}</td><td>${esc(c.status.toUpperCase())}</td><td>${esc(c.title)}</td></tr>`).join("");
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Aegis evidence bundle — ${esc(report.peer.brand)}</title>
<style>body{font-family:Georgia,serif;max-width:860px;margin:40px auto;padding:0 20px;background:#f6f1e5;color:#14262b}
h1{font-size:34px}.stamp{display:inline-block;border:3px double currentColor;padding:4px 14px;transform:rotate(-2deg);
font:700 20px ui-monospace,monospace;letter-spacing:.14em}.ALLOW{color:#14663f}.WARN{color:#9a6206}.BLOCK{color:#b3311f}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid rgba(20,38,43,.3);padding:6px 8px;text-align:left}
pre{overflow:auto;background:#fdfaf2;border:1px solid rgba(20,38,43,.3);padding:12px;font-size:12px}</style></head><body>
<p>AEGIS INSPECTION — EVIDENCE BUNDLE · ${esc(bundle.generatedAt.slice(0, 10))}</p>
<h1>${esc(report.peer.brand)}</h1>
<p><span class="stamp ${esc(report.verdict)}">${report.score}/100 · ${esc(report.verdict)}</span></p>
<p>${report.counts.pass} pass · ${report.counts.warn} warn · ${report.counts.fail} fail · policy ${esc(report.policy || "balanced")} · fingerprint <code>${esc(report.fingerprint || "—")}</code></p>
${badge?.svg || ""}
<table><tr><th>Finding</th><th>Category</th><th>Status</th><th>Check</th></tr>${rows}</table>
<h2>Machine-readable bundle</h2>
<p>The full bundle (report, policy, grant, badge attestation, receipt) is embedded below as JSON.</p>
<script type="application/json" id="aegis-evidence-bundle">${embedded}</script>
<pre>${esc(json.slice(0, 4000))}${json.length > 4000 ? "\n… (full JSON in the embedded script block above)" : ""}</pre>
<hr><p>A score is evidence, not a guarantee.</p></body></html>`;
  return { bundle, json, html,
    filename: `aegis-evidence-${report.peer.name || "peer"}.html`,
    jsonFilename: `aegis-evidence-${report.peer.name || "peer"}.json` };
}
