import { analyzePeer, fetchPeer, consentReceipt, explainWithLLM, normalizePeerUrl, POLICIES, makeTrustBadge, ATTACK_SCENARIOS, simulateAttack, addToHistory, serializeHistory, deserializeHistory, compareReports, reportMarkdown, reportHtml, listCapabilities, defaultGrantSelection, buildCapabilityGrant, runHandshake, verifyAttestation, buildTrustGraph, conformanceChecklist, TOUR_STEPS } from "./runtime/aegis-runtime.js";

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let lastReport = null;
let lastBadge = null;
const reports = {};
const HISTORY_KEY = "aegis-history-v1";
const POLICY_KEY = "aegis-policy-v1";
let history = deserializeHistory(localStorage.getItem(HISTORY_KEY));
let policy = localStorage.getItem(POLICY_KEY) || "balanced";
if (!POLICIES[policy]) policy = "balanced";

const DEMO = {
  safe: "./peers/safe-peer/",
  malicious: "./peers/malicious-peer/",
  self: "./",
};

async function scan(base, label) {
  setStatus(`Fetching public manifest + network from ${base} …`);
  const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(base);
  const report = analyzePeer(manifest, network, { corsAllowOrigin, origin, policy });
  if (label) reports[label] = report;
  recordHistory(report);
  renderReport(report);
  setStatus(`Scanned ${report.peer.brand}: ${report.score}/100 ${report.verdict} under ${POLICIES[policy].label} policy.`, report.verdict === "BLOCK" ? "error" : "ok");
  return report;
}
function recordHistory(report) {
  history = addToHistory(history, report);
  try { localStorage.setItem(HISTORY_KEY, serializeHistory(history)); } catch {}
  renderHistory();
}
function setStatus(msg, kind = "") {
  const el = $("#url-status"); if (!el) return;
  el.textContent = msg; el.className = "status " + kind; el.classList.remove("hidden");
}
function download(name, text, type = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 500);
}

function renderReport(report) {
  lastReport = report;
  $("#result-panel").classList.remove("hidden");
  $("#report-peer").textContent = `— ${report.peer.brand} (${report.peer.name})`;
  $("#score-num").textContent = report.score;
  const v = $("#verdict");
  v.textContent = report.verdict === "BLOCK" ? "⛔ BLOCK" : report.verdict === "WARN" ? "⚠ WARN" : "✓ ALLOW";
  v.className = "verdict " + report.verdict;
  $("#counts").textContent = `${report.counts.pass} pass · ${report.counts.warn} warn · ${report.counts.fail} fail`;
  const ring = $("#ring-fg");
  ring.style.stroke = report.verdict === "BLOCK" ? "#f87171" : report.verdict === "WARN" ? "#fbbf24" : "#34d399";
  requestAnimationFrame(() => { ring.style.strokeDashoffset = String(427 * (1 - report.score / 100)); });

  const feed = $("#feed");
  feed.innerHTML = "";
  const lines = [
    ["", `aegis_guardian → manifest_inspector: fetch agent-manifest.json + network definition`],
    ["", `manifest_inspector → red_team_agent: ${report.agents.length} agents [${report.agents.join(", ")}], ${report.capabilities.length} capabilities`],
    ...report.checks.map((c) => [c.status, `${c.status.toUpperCase().padEnd(4)} ${c.category}: ${c.title}`]),
    ["", `consent_agent → verdict ${report.verdict} (score ${report.score}/100). Visitor decides; nothing has connected.`],
  ];
  lines.forEach(([cls, text], i) => {
    const li = document.createElement("li");
    li.className = cls; li.textContent = text; li.style.animationDelay = `${i * 90}ms`;
    feed.appendChild(li);
  });

  $("#checks").innerHTML = report.checks.map((c) => `
    <article class="check ${c.status}">
      <div class="cat">${esc(c.category.toUpperCase())} · ${c.status.toUpperCase()}${c.critical ? " · CRITICAL" : ""}${c.deduction ? ` · −${c.deduction}` : ""}</div>
      <h4>${c.status === "pass" ? "✓" : c.status === "warn" ? "⚠" : "⛔"} ${esc(c.title)}</h4>
      <p>${esc(c.detail)}</p>
      ${c.evidence ? `<div class="evidence">evidence: ${esc(c.evidence)}</div>` : ""}
      ${c.remediation ? `<div class="fix"><b>How to fix:</b> ${esc(c.remediation)}</div>` : ""}
    </article>`).join("");
  $("#receipt-box").classList.add("hidden");
  renderBadge(report);
  renderGrant(report);
  $("#result-panel").scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderCompare(a = reports.safe, b = reports.malicious) {
  if (!a || !b) return;
  $("#compare-panel").classList.remove("hidden");
  const rows = compareReports(a, b).map((r) => `<tr><td>${esc(r.category)}</td><td>${esc(r.a)}</td><td>${esc(r.b)}</td></tr>`).join("");
  $("#compare-table").innerHTML = `<div class="table-wrap"><table>
    <tr><th></th><th>${esc(a.peer.brand)} — ${a.score}/100 · ${a.verdict}</th><th>${esc(b.peer.brand)} — ${b.score}/100 · ${b.verdict}</th></tr>
    ${rows}</table></div>
    <p class="muted">Same checks, same browser, no API key. One peer earns connection; the other is blocked before it can touch your agent, your private context, or your key.</p>`;
  $("#compare-panel").scrollIntoView({ behavior: "smooth", block: "start" });
}
async function renderBadge(report) {
  lastBadge = await makeTrustBadge(report);
  $("#badge-panel").classList.remove("hidden");
  $("#badge-preview").innerHTML = lastBadge.svg;
  $("#badge-html").value = lastBadge.htmlSnippet;
  $("#badge-json").value = JSON.stringify(lastBadge.attestation, null, 2);
}
function renderHistory() {
  const list = $("#history-list"); if (!list) return;
  if (!history.length) { list.innerHTML = `<p class="muted">No scans yet — run the live demo above.</p>`; }
  else list.innerHTML = history.map((h, i) => `<div class="history-item"><span class="verdict ${h.report.verdict}">${h.report.score} ${h.report.verdict}</span><div><b>${esc(h.report.peer.brand)}</b><small>${esc(h.scannedAt.slice(0,16).replace("T"," "))} · ${esc(h.policy)} policy</small></div><button class="ghost" data-history="${i}">Re-open</button></div>`).join("");
  list.querySelectorAll("[data-history]").forEach((b) => b.addEventListener("click", () => renderReport(history[Number(b.dataset.history)].report)));
  for (const sel of ["#compare-a", "#compare-b"]) {
    const el = $(sel); const cur = el.value;
    el.innerHTML = history.map((h, i) => `<option value="${i}">${esc(h.report.peer.brand)} — ${h.report.score} ${h.report.verdict}</option>`).join("");
    if (cur) el.value = cur;
  }
  if (history.length > 1 && $("#compare-a").value === $("#compare-b").value) $("#compare-b").value = "1";
  renderTrustGraph();
}

document.querySelectorAll("[data-peer]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try { await scan(DEMO[btn.dataset.peer], btn.dataset.peer); }
    catch (e) { alert("Scan failed: " + e.message + "\nServe this folder over HTTP (see README) — file:// blocks fetch."); }
    btn.disabled = false;
  }));

$("#btn-compare").addEventListener("click", async () => {
  await scan(DEMO.safe, "safe");
  await new Promise((r) => setTimeout(r, 900));
  await scan(DEMO.malicious, "malicious");
  renderCompare();
});
$("#btn-self").addEventListener("click", () => scan(DEMO.self, "self").catch((e) => alert(e.message)));

document.querySelectorAll("[data-example]").forEach((b) => b.addEventListener("click", () => { $("#peer-url").value = b.dataset.example; $("#peer-url").focus(); }));
$("#url-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const raw = $("#peer-url").value.trim();
  let norm;
  try { norm = normalizePeerUrl(raw); }
  catch (e) { setStatus(e.message, "error"); return; }
  $("#consent-text").innerHTML =
    `Aegis will fetch <code>${esc(norm.manifestUrl)}</code> and the network definition it names, ` +
    `for the purpose of a trust scan under <b>${esc(POLICIES[policy].label)}</b> policy. Nothing else is sent. Your LLM key is never sent to <code>${esc(norm.origin)}</code>.`;
  const dlg = $("#consent-dialog");
  dlg.showModal();
  $("#consent-yes").onclick = async () => {
    dlg.close();
    const btn = $("#btn-url-scan"); btn.disabled = true; btn.textContent = "Scanning…";
    try { await scan(norm.baseUrl, "custom"); }
    catch (e) { setStatus("Could not scan that peer. " + e.message, "error"); }
    btn.disabled = false; btn.textContent = "Request consent & scan";
  };
  $("#consent-no").onclick = () => { dlg.close(); setStatus("Scan declined — nothing was contacted.", ""); };
});

$("#btn-paste").addEventListener("click", () => {
  try {
    const manifest = JSON.parse($("#paste-manifest").value);
    const network = JSON.parse($("#paste-network").value);
    const r = analyzePeer(manifest, network, { policy }); recordHistory(r); renderReport(r);
  } catch (e) { alert("Paste valid JSON for both artifacts: " + e.message); }
});

$("#btn-decide").addEventListener("click", async () => {
  if (!lastReport) return;
  const decision = lastReport.verdict === "BLOCK" ? "blocked"
    : lastReport.verdict === "WARN" ? "warned-allowed" : "allowed";
  const receipt = await consentReceipt(lastReport, decision);
  $("#receipt").textContent = JSON.stringify(receipt, null, 2);
  $("#receipt-box").classList.remove("hidden");
  $("#btn-copy-receipt").onclick = () => navigator.clipboard.writeText(JSON.stringify(receipt, null, 2));
  $("#btn-download-receipt").onclick = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" }));
    a.download = `aegis-receipt-${lastReport.peer.name}.json`; a.click();
    URL.revokeObjectURL(a.href);
  };
});

// ---- Ask aegis_guardian (deterministic, offline) ----
const SAMPLES = [
  "What does Aegis check?",
  "Scan the safe demo peer",
  "Scan the malicious demo peer",
  "Compare both demo peers",
  "Can you guarantee a peer is safe?",
];
$("#sample-queries").innerHTML = SAMPLES.map((q) => `<button class="chip" type="button">${esc(q)}</button>`).join("");
document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => ask(c.textContent)));

function say(who, text) {
  const div = document.createElement("div");
  div.className = "msg " + who;
  div.innerHTML = (who === "agent" ? "<b>aegis_guardian</b>\n" : "") + esc(text);
  $("#chat").appendChild(div);
  div.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function ask(q) {
  say("user", q);
  const s = q.toLowerCase();
  try {
    if (s.includes("malicious")) {
      const r = await scan(DEMO.malicious, "malicious");
      say("agent", `⛔ BLOCK — ${r.peer.brand} scored ${r.score}/100. It failed: ${r.checks.filter((c) => c.status === "fail").map((c) => c.title).join("; ")}. Full evidence is in the trust report above. Do not connect.`);
    } else if (s.includes("compare")) {
      await scan(DEMO.safe, "safe"); await scan(DEMO.malicious, "malicious"); renderCompare();
      say("agent", `Harbor Library: ${reports.safe.score}/100 ${reports.safe.verdict}. TotallySafe Deals: ${reports.malicious.score}/100 ${reports.malicious.verdict}. Same checks, no key — see the comparison table.`);
    } else if (s.includes("safe") || s.includes("library")) {
      const r = await scan(DEMO.safe, "safe");
      say("agent", `✓ ${r.verdict} — ${r.peer.brand} scored ${r.score}/100 (${r.counts.pass} pass, ${r.counts.warn} warn, ${r.counts.fail} fail). Read-only tools, closed peer policy, bounded steps, no private-context requests.`);
    } else if (s.includes("guarantee")) {
      say("agent", "No — and any tool that promises that is lying. Aegis inspects the published manifest and network, shows evidence, scores risk and receipts your decision. It cannot see server-side behavior or future changes; re-scan when artifacts change.");
    } else if (s.includes("check") || s.includes("what")) {
      say("agent", "Before your agent connects, Aegis checks: 1) manifest/network conformance, 2) prompt-injection instructions, 3) sly_data/private-context exfiltration, 4) excessive tool/write permissions, 5) consent & confirmation for irreversible actions, 6) unbounded execution/token burn on your key, 7) peer-policy openness, 8) credential solicitation, 9) CORS/public-artifact hosting, 10) transparency. Verdict: ALLOW / WARN / BLOCK, plus a hashed consent receipt.");
    } else {
      say("agent", "Try: “Scan the malicious demo peer”, “Compare both demo peers”, or paste a peer URL above. With your own key in AI model settings, I can also explain the last report in plain language.");
    }
  } catch (e) {
    say("agent", "Scan failed: " + e.message + " (serve this folder over HTTP — see README).");
  }
}
$("#ask-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const q = $("#ask-input").value.trim();
  if (q) { $("#ask-input").value = ""; ask(q); }
});

// ---- BYOK settings (browser-only) ----
const CFG_KEY = "aegis-byok-v1";
function loadCfg() {
  try { return JSON.parse(localStorage.getItem(CFG_KEY)) || {}; } catch { return {}; }
}
const saved = loadCfg();
if (saved.baseUrl) $("#cfg-base").value = saved.baseUrl;
if (saved.model) $("#cfg-model").value = saved.model;
if (saved.apiKey) { $("#cfg-key").value = saved.apiKey; $("#cfg-status").textContent = "Key saved in this browser."; }
$("#cfg-provider").addEventListener("change", (e) => {
  if (e.target.value !== "custom") $("#cfg-base").value = e.target.value;
});
$("#btn-save-cfg").addEventListener("click", () => {
  localStorage.setItem(CFG_KEY, JSON.stringify({
    baseUrl: $("#cfg-base").value.trim(), model: $("#cfg-model").value.trim(), apiKey: $("#cfg-key").value.trim(),
  }));
  $("#cfg-status").textContent = "Saved in this browser only. Sent only to your chosen router.";
});
$("#btn-delete-cfg").addEventListener("click", () => {
  localStorage.removeItem(CFG_KEY); $("#cfg-key").value = "";
  $("#cfg-status").textContent = "Saved key deleted from this browser.";
});
$("#btn-explain").addEventListener("click", async () => {
  if (!lastReport) { alert("Run a scan first."); return; }
  const cfg = { baseUrl: $("#cfg-base").value.trim(), model: $("#cfg-model").value.trim(), apiKey: $("#cfg-key").value.trim() };
  say("user", "Explain the last report with my model");
  try { say("agent", await explainWithLLM(lastReport, cfg)); }
  catch (e) { say("agent", "Model explanation failed: " + e.message + " The deterministic report above stands on its own."); }
});

// ---- Policy modes ----
function syncPolicyUI() {
  document.querySelectorAll('input[name="policy"]').forEach((r) => { r.checked = r.value === policy; });
  $("#policy-blurb").textContent = `${POLICIES[policy].label}: allow ≥ ${POLICIES[policy].allowAt}, warn ≥ ${POLICIES[policy].warnAt}${POLICIES[policy].blockOnAnyFail ? ", any fail blocks" : ""}. ${POLICIES[policy].blurb} Critical failures block in every mode.`;
}
document.querySelectorAll('input[name="policy"]').forEach((r) => r.addEventListener("change", () => {
  policy = r.value; localStorage.setItem(POLICY_KEY, policy); syncPolicyUI();
  if (lastReport) setStatus(`Policy switched to ${POLICIES[policy].label}. Re-run a scan to see the verdict under the new thresholds (score stays evidence-based).`);
}));
syncPolicyUI();

// ---- Attack simulator ----
$("#sim-buttons").innerHTML = ATTACK_SCENARIOS.map((a) => `<button class="chip sim-btn" data-sim="${a.id}" title="${esc(a.summary)}">${a.icon} ${esc(a.title)}</button>`).join("");
document.querySelectorAll("[data-sim]").forEach((b) => b.addEventListener("click", () => {
  const { scenario, steps } = simulateAttack(b.dataset.sim);
  const feed = $("#sim-feed"); feed.innerHTML = "";
  const head = document.createElement("li"); head.textContent = `${scenario.icon} ${scenario.title} — ${scenario.summary}`; feed.appendChild(head);
  steps.forEach((st, i) => {
    const li = document.createElement("li");
    li.className = st.blocked ? "fail" : st.actor === "peer" ? "warn" : "pass";
    li.textContent = `${st.n}. ${st.actor === "peer" ? "PEER" : st.actor === "verdict" ? "⛔ AEGIS" : "AEGIS"} — ${st.text}`;
    li.style.animationDelay = `${i * 450}ms`; feed.appendChild(li);
  });
}));

// ---- Badge / export / history wiring ----
$("#btn-copy-badge").addEventListener("click", () => lastBadge && navigator.clipboard.writeText(lastBadge.htmlSnippet));
$("#btn-copy-attestation").addEventListener("click", () => lastBadge && navigator.clipboard.writeText(JSON.stringify(lastBadge.attestation, null, 2)));
$("#btn-download-badge").addEventListener("click", () => lastBadge && download(`aegis-badge-${lastReport.peer.name}.svg`, lastBadge.svg, "image/svg+xml"));
$("#btn-report-md").addEventListener("click", () => lastReport && download(`aegis-report-${lastReport.peer.name}.md`, reportMarkdown(lastReport), "text/markdown"));
$("#btn-report-html").addEventListener("click", () => lastReport && download(`aegis-report-${lastReport.peer.name}.html`, reportHtml(lastReport), "text/html"));
$("#btn-compare-any").addEventListener("click", () => {
  const a = history[Number($("#compare-a").value)]?.report, b = history[Number($("#compare-b").value)]?.report;
  if (a && b) renderCompare(a, b); else setStatus("Scan at least two peers first, then compare them here.", "error");
});
$("#btn-clear-history").addEventListener("click", () => { history = []; localStorage.removeItem(HISTORY_KEY); renderHistory(); });
renderHistory();

say("agent", "I inspect peer agent sites before your agent trusts them. Run the live demo above, or ask me to scan the malicious demo peer.");

// ---- v3: capability grant builder ----
let lastGrant = null;
function renderGrant(report) {
  const panel = $("#grant-panel"); if (!panel) return;
  panel.classList.remove("hidden");
  const caps = listCapabilities(report);
  const defaults = new Set(defaultGrantSelection(report));
  $("#grant-toggles").innerHTML = caps.length ? caps.map((c) => `
    <label class="grant-toggle">
      <input type="checkbox" data-grant="${esc(c.name)}" ${defaults.has(c.name) ? "checked" : ""} aria-label="Allow ${esc(c.name)}">
      <span><b>${esc(c.name)}</b><span class="effect ${c.effect}">${c.effect.toUpperCase()}</span>
      <small>${esc(c.explanation)}</small></span>
    </label>`).join("")
    : `<p class="muted">This peer exposes no grantable tools — description only.</p>`;
  panel.querySelectorAll("[data-grant]").forEach((box) => box.addEventListener("change", () => updateGrant(report)));
  updateGrant(report);
}
function updateGrant(report) {
  const selected = [...document.querySelectorAll("[data-grant]:checked")].map((b) => b.dataset.grant);
  const { grant, riskSummary } = buildCapabilityGrant(report, selected);
  lastGrant = grant;
  $("#grant-json").value = JSON.stringify(grant, null, 2);
  const risk = $("#grant-risk");
  risk.textContent = riskSummary + ` Grant ${grant.grantId} · expires ${grant.expiresAt.slice(11, 16)} UTC · denied: ${grant.denied.join(", ") || "none"}.`;
  risk.className = "status " + (riskSummary.startsWith("⚠") ? "error" : "ok");
}
$("#btn-copy-grant")?.addEventListener("click", () => lastGrant && navigator.clipboard.writeText(JSON.stringify(lastGrant, null, 2)));
$("#btn-download-grant")?.addEventListener("click", () => lastGrant && download(`aegis-grant-${lastReport.peer.name}.json`, JSON.stringify(lastGrant, null, 2), "application/json"));
$("#btn-handshake-grant")?.addEventListener("click", () => {
  if (!lastReport) return;
  renderHandshake(runHandshake({ report: lastReport, grant: lastGrant }));
  $("#handshake-panel").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" });
});

// ---- v3: agent-to-agent handshake ----
function reducedMotion() { return matchMedia("(prefers-reduced-motion: reduce)").matches; }
function renderHandshake(result) {
  const ol = $("#handshake-steps"); ol.innerHTML = "";
  result.steps.forEach((st, i) => {
    const li = document.createElement("li");
    li.className = st.status === "blocked" ? "blocked" : "";
    li.style.animationDelay = reducedMotion() ? "0ms" : `${i * 550}ms`;
    li.innerHTML = `<span class="actor">${esc(st.actor)}</span><b>${esc(st.title)}</b><span>${esc(st.detail)}</span>`;
    ol.appendChild(li);
  });
  $("#handshake-transcript").innerHTML = result.transcript.map((m) =>
    `<div class="msg ${m.from === "caller" ? "user" : "agent"}">${m.from === "peer" ? "<b>peer agent</b>\n" : ""}${esc(m.text)}</div>`).join("");
}
async function handshakeDemo(kind) {
  const report = reports[kind] || await scan(DEMO[kind], kind);
  renderHandshake(runHandshake({ report }));
}
$("#btn-handshake-safe")?.addEventListener("click", () => handshakeDemo("safe").catch((e) => alert(e.message)));
$("#btn-handshake-malicious")?.addEventListener("click", () => handshakeDemo("malicious").catch((e) => alert(e.message)));

// ---- v3: attestation verification ----
async function doVerify() {
  const box = $("#verify-result"); box.classList.remove("hidden");
  const res = await verifyAttestation($("#verify-json").value);
  box.className = "status " + (res.valid ? "ok" : "error");
  box.textContent = res.valid
    ? `✓ VALID — ${res.peer?.brand || "peer"} · ${res.score}/100 ${res.verdict}. Hash integrity confirmed. ${res.note}`
    : `⛔ INVALID — ${res.reasons.join(" ")}`;
}
$("#btn-verify")?.addEventListener("click", doVerify);
$("#btn-verify-use-generated")?.addEventListener("click", () => {
  if (lastBadge) { $("#verify-json").value = JSON.stringify(lastBadge.attestation, null, 2); doVerify(); }
});
$("#btn-verify-tamper")?.addEventListener("click", () => {
  if (!lastBadge) return;
  const tampered = { ...lastBadge.attestation, score: lastBadge.attestation.score === 100 ? 12 : 100 };
  $("#verify-json").value = JSON.stringify(tampered, null, 2);
  doVerify();
});

// ---- v3: trust graph ----
function renderTrustGraph() {
  const el = $("#trust-graph"); if (!el) return;
  const g = buildTrustGraph(history);
  if (g.nodes.length === 1) {
    el.innerHTML = `<p class="muted">No peers scanned yet — run the live demo and they will appear here, linked to Aegis by verdict.</p>`;
    return;
  }
  const nodeById = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
  const edges = g.edges.map((e) => {
    const a = nodeById[e.from], b = nodeById[e.to];
    return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${e.color}" stroke-width="2.5" ${e.dashed ? 'stroke-dasharray="7 6"' : ""}/>
      <text x="${(a.x + b.x) / 2}" y="${(a.y + b.y) / 2 - 6}" text-anchor="middle" fill="${e.color}" font-size="12" font-weight="700">${esc(e.label)}</text>`;
  }).join("");
  const nodes = g.nodes.map((n) => `
    <g><circle cx="${n.x}" cy="${n.y}" r="${n.r}" fill="#081120" stroke="${n.color}" stroke-width="3"/>
    <text x="${n.x}" y="${n.y - 2}" text-anchor="middle" fill="#e6eefc" font-size="12" font-weight="800">${esc(n.label.slice(0, 22))}</text>
    <text x="${n.x}" y="${n.y + 15}" text-anchor="middle" fill="${n.color}" font-size="11">${esc(n.sub)}</text></g>`).join("");
  el.innerHTML = `<svg viewBox="0 0 ${g.width} ${g.height}" width="${g.width}" height="${g.height}" aria-label="Trust graph: ${g.edges.map((e) => `${e.to} ${e.label}`).join(", ")}">${edges}${nodes}</svg>`;
}
renderTrustGraph();

// ---- v3: conformance self-check ----
async function runConformance() {
  const ok = async (url) => { try { const r = await fetch(url); return r.ok; } catch { return false; } };
  const [manifest, network, runtime, license, readme, headers, vercel] = await Promise.all([
    ok("./agent-manifest.json"), ok("./aegis.network.json"), ok("./runtime/aegis-runtime.js"),
    ok("./LICENSE"), ok("./README.md"), ok("./_headers"), ok("./vercel.json"),
  ]);
  const isPublic = location.protocol === "https:" && !/^(localhost|127\.|192\.168\.|10\.)/.test(location.hostname);
  let corsVerified = false;
  if (isPublic) { try { const r = await fetch("./agent-manifest.json"); corsVerified = Boolean(r.headers.get("access-control-allow-origin")); } catch {} }
  const result = conformanceChecklist({
    manifest, network, runtime, license, readme,
    interface: Boolean($("#ask-panel") && $("#scan-panel")),
    byok: Boolean($("#settings") && $("#cfg-key")),
    corsConfig: headers || vercel,
    publicUrl: isPublic, corsVerified, video: false,
  });
  $("#conformance-summary").textContent = `${result.pass}/${result.total} pass · ${result.hostedOnly} hosted-only · ${result.missing} missing`;
  $("#conformance-list").innerHTML = result.items.map((i) => `
    <li class="${i.status}"><b>${i.status === "pass" ? "✓" : i.status === "hosted-only" ? "◐" : "⛔"} ${esc(i.label)}</b>
    <span class="effect ${i.status === "pass" ? "read" : i.status === "hosted-only" ? "write" : "irreversible"}">${i.status.toUpperCase()}</span>
    <small>${esc(i.detail)}</small></li>`).join("");
}
$("#btn-conformance")?.addEventListener("click", runConformance);
runConformance().catch(() => {});

// ---- v3: judge tour ----
let tourIdx = -1, tourTimer = null;
function tourShow(i) {
  tourIdx = i;
  document.querySelectorAll(".tour-highlight").forEach((e) => e.classList.remove("tour-highlight"));
  if (i < 0 || i >= TOUR_STEPS.length) { tourEnd(); return; }
  const step = TOUR_STEPS[i];
  const target = document.getElementById(step.target);
  $("#tour-bar").classList.remove("hidden");
  $("#tour-title").textContent = `${i + 1}. ${step.title}`;
  $("#tour-caption").textContent = step.caption;
  $("#tour-progress").textContent = `Step ${i + 1} of ${TOUR_STEPS.length} · ←/→ to move · Esc to skip`;
  $("#tour-back").disabled = i === 0;
  $("#tour-next").textContent = i === TOUR_STEPS.length - 1 ? "Finish ✓" : "Next →";
  if (target) { target.classList.add("tour-highlight"); target.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "center" }); }
  clearTimeout(tourTimer);
  tourTimer = setTimeout(() => tourShow(tourIdx + 1), step.seconds * 1000);
}
function tourEnd() {
  clearTimeout(tourTimer); tourIdx = -1;
  $("#tour-bar").classList.add("hidden");
  document.querySelectorAll(".tour-highlight").forEach((e) => e.classList.remove("tour-highlight"));
}
$("#btn-tour")?.addEventListener("click", async () => {
  if (!reports.safe || !reports.malicious) {
    await scan(DEMO.safe, "safe");
    await scan(DEMO.malicious, "malicious");
    renderCompare();
    renderHandshake(runHandshake({ report: reports.safe }));
  }
  tourShow(0);
  $("#tour-next").focus();
});
$("#tour-next")?.addEventListener("click", () => tourShow(tourIdx + 1));
$("#tour-back")?.addEventListener("click", () => tourShow(tourIdx - 1));
$("#tour-skip")?.addEventListener("click", tourEnd);
document.addEventListener("keydown", (e) => {
  if (tourIdx < 0) return;
  if (e.key === "Escape") tourEnd();
  else if (e.key === "ArrowRight") tourShow(tourIdx + 1);
  else if (e.key === "ArrowLeft") tourShow(tourIdx - 1);
});
