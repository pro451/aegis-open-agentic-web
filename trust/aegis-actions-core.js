// Shared action definitions for Aegis's own page (site-actions.js) and for
// peer sites calling Aegis through its bridge (bridge/bridge-actions.js).
// Same names/inputs in both places so the published network instructions fit
// either context. All returns are compact summaries (well under 64 KB);
// full reports stay in the workbench UI.
import {
  analyzePeer, fetchPeer, consentReceipt, makeTrustBadge, simulateAttack,
  verifyAttestation, quoteInsurance, POLICIES, FINDING_IDS, AEGIS_VERSION,
} from "./aegis-trust.js";

const SITE_ROOT = new URL("../", import.meta.url).href;
export const DEMO_PEERS = {
  safe: new URL("peers/safe-peer/", SITE_ROOT).href,
  malicious: new URL("peers/malicious-peer/", SITE_ROOT).href,
};

// Page state shared with the workbench (app.js sets this after each scan).
let lastScanSummary = null;
export function setLastScanSummary(summary) { lastScanSummary = summary; }
export function summarizeReport(report) {
  return {
    peer: report.peer.brand, network: report.peer.name,
    score: report.score, verdict: report.verdict, policy: report.policy,
    counts: report.counts, fingerprint: report.fingerprint,
    findings: report.checks.filter((c) => c.status !== "pass").map((c) => ({
      findingId: c.findingId || FINDING_IDS[c.id], severity: c.severity,
      title: c.title, evidence: c.evidence, remediation: c.remediation,
    })),
    checksPassed: report.checks.filter((c) => c.status === "pass").map((c) => c.title),
    note: "A score is evidence, not a guarantee. The visitor decides; BLOCK means do not connect.",
  };
}

// Origins the visitor already approved in the workbench consent dialog.
const consentedOrigins = new Set();
export function markConsentedOrigin(origin) { if (origin) consentedOrigins.add(origin); }

function isDemoOrSameOrigin(url) {
  try {
    const u = new URL(url, SITE_ROOT);
    return u.href.startsWith(DEMO_PEERS.safe) || u.href.startsWith(DEMO_PEERS.malicious)
      || (typeof location !== "undefined" && u.origin === location.origin)
      || ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch { return false; }
}

/**
 * Consent gate for agent-initiated scans on Aegis's own page: an arbitrary
 * third origin is fetched only after the visitor approves that exact origin
 * in a dialog (spec consent-before-contact). Demo/same-origin/loopback and
 * already-consented origins pass. Declining refuses cleanly with ok:false.
 * Bridge calls skip this (the caller's consent card already ran; mitigations
 * in fetchPeer apply: GET only, credentials omitted, https, size/time caps).
 */
async function consentGate(peerUrl) {
  if (typeof document === "undefined" || isDemoOrSameOrigin(peerUrl)) return { ok: true };
  let origin;
  try { origin = new URL(peerUrl, SITE_ROOT).origin; } catch { return { ok: false, reason: "That peer URL is not valid." }; }
  if (consentedOrigins.has(origin)) return { ok: true };
  const approved = await new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.innerHTML = "";
    const h = document.createElement("h3"); h.textContent = "Consent to contact a peer origin?";
    const p = document.createElement("p");
    p.textContent = `The assistant wants Aegis to fetch the public agent-manifest.json and network definition from ${origin} for a trust scan. Nothing else is sent, and your LLM key is never sent to that origin.`;
    const yes = document.createElement("button"); yes.textContent = "Allow this one scan";
    const no = document.createElement("button"); no.textContent = "Decline";
    yes.addEventListener("click", () => dialog.close("yes"));
    no.addEventListener("click", () => dialog.close("no"));
    dialog.addEventListener("close", () => { dialog.remove(); resolve(dialog.returnValue === "yes"); });
    dialog.append(h, p, yes, no);
    document.body.append(dialog);
    dialog.showModal();
  });
  if (!approved) return { ok: false, reason: `Visitor declined contact with ${origin}; nothing was fetched.` };
  consentedOrigins.add(origin);
  return { ok: true };
}

async function scanPeer(peerUrl, policy, { requireConsent }) {
  // Bridge callers are other sites' models: validate inputs here, not just
  // in the JSON schema, so a malformed call refuses cleanly (ok:false)
  // instead of throwing through the bridge.
  if (typeof peerUrl !== "string" || !peerUrl.trim() || peerUrl.length > 500)
    return { ok: false, reason: "peer_url must be a URL string of at most 500 characters.", code: "bad-input" };
  if (policy !== undefined && !["strict", "balanced", "developer"].includes(policy))
    return { ok: false, reason: "policy must be strict, balanced or developer.", code: "bad-input" };
  if (requireConsent) {
    const gate = await consentGate(peerUrl);
    if (!gate.ok) return gate;
  }
  try {
    const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(peerUrl, fetch, { requireHttps: true });
    const report = analyzePeer(manifest, network, { corsAllowOrigin, origin, policy: policy || "balanced" });
    return { ok: true, report };
  } catch (e) {
    return { ok: false, reason: e.message, code: e.code || "scan-failed" };
  }
}

const policyProp = { type: "string", enum: ["strict", "balanced", "developer"],
  description: "Policy mode. Default balanced; critical failures block in every mode." };
const peerUrlProp = { type: "string", minLength: 1, maxLength: 500,
  description: "Peer site, folder or agent-manifest.json URL the visitor supplied, or a demo peer URL from website_get_aegis_state." };

/**
 * Build the action definitions. bridge=true marks shared reads for peer
 * sites (availability bridge, callerOrigins ["*"] — public facts only, no
 * writes ever). requireConsent gates arbitrary-origin scans on the own page.
 */
export function aegisActionDefinitions({ bridge = false, requireConsent = false } = {}) {
  const shared = bridge ? { availability: "bridge", callerOrigins: ["*"] } : {};
  const defs = [
    {
      name: "get_aegis_state", effect: "read", ...shared,
      description: "Read what Aegis checks, its policy modes, the demo peer URLs, and the last scan summary on this page if any. Call this first when the visitor asks what Aegis does, or before scanning a demo peer (it gives the exact demo URLs).",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async () => ({
        ok: true, aegisVersion: AEGIS_VERSION,
        whatAegisChecks: Object.entries(FINDING_IDS).map(([id, findingId]) => ({ id, findingId })),
        policies: Object.values(POLICIES).map((p) => ({ id: p.id, label: p.label, allowAt: p.allowAt, blurb: p.blurb })),
        demoPeers: { safe: DEMO_PEERS.safe, malicious: DEMO_PEERS.malicious,
          note: "Fictional demo peers: Harbor Library (safe) and TotallySafe Deals (hostile fixture)." },
        lastScan: bridge ? null : lastScanSummary,
        page: SITE_ROOT,
        limits: "Aegis inspects published artifacts only. It cannot guarantee safety, see server-side behaviour, or stop a peer changing after a scan — re-scan on change. It never asks for passwords, payment details or the visitor's key.",
      }),
    },
    {
      name: "scan_peer", effect: "read", ...shared,
      description: "Trust-scan a peer agent site the visitor named: fetch only its public manifest + network (GET, no credentials) and run deterministic checks. Call website_get_aegis_state first for demo peer URLs. Returns score, verdict and findings with evidence and fixes. On Aegis's own page the visitor is asked to approve a new origin before anything is fetched; if they decline, report that and do not retry.",
      inputSchema: { type: "object", additionalProperties: false, required: ["peer_url"],
        properties: { peer_url: peerUrlProp, policy: policyProp } },
      execute: async ({ peer_url, policy } = {}) => {
        const r = await scanPeer(peer_url, policy, { requireConsent });
        return r.ok ? { ok: true, ...summarizeReport(r.report) } : r;
      },
    },
    {
      name: "compare_demo_peers", effect: "read", ...shared,
      description: "Scan both fictional demo peers (Harbor Library safe, TotallySafe Deals malicious) and return both verdicts side by side. Call this when the visitor wants the demo or a comparison.",
      inputSchema: { type: "object", additionalProperties: false, properties: { policy: policyProp } },
      execute: async ({ policy } = {}) => {
        const safe = await scanPeer(DEMO_PEERS.safe, policy, { requireConsent: false });
        const malicious = await scanPeer(DEMO_PEERS.malicious, policy, { requireConsent: false });
        if (!safe.ok || !malicious.ok) return { ok: false, reason: "A demo peer could not be scanned from here." };
        return { ok: true, safe: summarizeReport(safe.report), malicious: summarizeReport(malicious.report) };
      },
    },
    {
      name: "quote_connection_risk", effect: "read", ...shared,
      description: "Price a connection to a peer: scan it, then return an illustrative insurance/risk quote (premium per session, coverage, deductible, exclusions, formula) from the trust score and grant scope. Blocked peers return UNINSURABLE. Call website_get_aegis_state first for demo peer URLs.",
      inputSchema: { type: "object", additionalProperties: false, required: ["peer_url"],
        properties: { peer_url: peerUrlProp, policy: policyProp,
          allow_write_tools: { type: "boolean", description: "Price the grant as if write tools were allowed too." },
          allow_irreversible_tools: { type: "boolean", description: "Price the grant as if irreversible tools were allowed too." } } },
      execute: async ({ peer_url, policy, allow_write_tools, allow_irreversible_tools } = {}) => {
        const r = await scanPeer(peer_url, policy, { requireConsent });
        if (!r.ok) return r;
        const { listCapabilities, defaultGrantSelection } = await import("./aegis-trust.js");
        let selected = defaultGrantSelection(r.report);
        if (allow_write_tools || allow_irreversible_tools) {
          selected = listCapabilities(r.report)
            .filter((c) => c.effect === "read"
              || (allow_write_tools && c.effect === "write")
              || (allow_irreversible_tools && c.effect === "irreversible"))
            .map((c) => c.name);
        }
        return { ok: true, quote: quoteInsurance(r.report, selected),
          scan: { score: r.report.score, verdict: r.report.verdict } };
      },
    },
    {
      name: "simulate_attack", effect: "read", ...shared,
      description: "Run a harmless fictional attack simulation and return where it dies. Call this when the visitor asks how an attack is blocked.",
      inputSchema: { type: "object", additionalProperties: false, required: ["scenario"],
        properties: { scenario: { type: "string",
          enum: ["injection", "sly-data", "silent-purchase", "token-loop"],
          description: "Which attack to simulate." } } },
      execute: async ({ scenario } = {}) => {
        try { return { ok: true, ...simulateAttack(scenario) }; }
        catch (e) { return { ok: false, reason: e.message, code: e.code || "bad-input" }; }
      },
    },
    {
      name: "verify_attestation", effect: "read", ...shared,
      description: "Verify an Aegis trust attestation JSON the visitor pasted: hash integrity, score/verdict consistency. A valid hash proves it was not edited after issue, not that the peer is safe now.",
      inputSchema: { type: "object", additionalProperties: false, required: ["attestation_json"],
        properties: { attestation_json: { type: "string", minLength: 2, maxLength: 8000,
          description: "The attestation JSON text." } } },
      execute: async ({ attestation_json } = {}) => {
        if (typeof attestation_json !== "string" || attestation_json.length < 2 || attestation_json.length > 8000)
          return { ok: false, reason: "attestation_json must be the attestation JSON text (max 8000 characters).", code: "bad-input" };
        return { ok: true, ...(await verifyAttestation(attestation_json)) };
      },
    },
  ];
  if (!bridge) {
    defs.push(
      {
        name: "generate_badge", effect: "read",
        description: "Scan a peer and generate its trust-badge attestation (hash, score, verdict). The embeddable SVG badge itself is shown in the workbench on this page. Call website_get_aegis_state first for demo peer URLs.",
        inputSchema: { type: "object", additionalProperties: false, required: ["peer_url"],
          properties: { peer_url: peerUrlProp, policy: policyProp } },
        execute: async ({ peer_url, policy } = {}) => {
          const r = await scanPeer(peer_url, policy, { requireConsent });
          if (!r.ok) return r;
          const badge = await makeTrustBadge(r.report);
          return { ok: true, attestation: badge.attestation,
            note: "Badge SVG + embed snippet are in the Trust badge panel of the workbench on this page." };
        },
      },
      {
        name: "issue_receipt", effect: "irreversible",
        description: "Only when the visitor asks: re-scan the peer and issue a hashed consent receipt recording their decision. The browser asks the visitor to confirm before this runs. Call website_get_aegis_state first for demo peer URLs.",
        inputSchema: { type: "object", additionalProperties: false, required: ["peer_url", "decision"],
          properties: { peer_url: peerUrlProp,
            decision: { type: "string", enum: ["allowed", "warned-allowed", "blocked", "declined"],
              description: "The visitor's decision being recorded." },
            policy: policyProp } },
        execute: async ({ peer_url, decision, policy } = {}) => {
          const r = await scanPeer(peer_url, policy, { requireConsent });
          if (!r.ok) return r;
          return { ok: true, receipt: await consentReceipt(r.report, decision),
            scan: { score: r.report.score, verdict: r.report.verdict } };
        },
      },
    );
  }
  return defs;
}
