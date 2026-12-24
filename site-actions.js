// Site actions Aegis registers with its runtime (MVP spec §3.1).
// Effects: read actions run freely; the write (issuing a receipt) requires
// visitor confirmation in the page before it runs.
import { analyzePeer, fetchPeer, consentReceipt } from "./runtime/aegis-runtime.js";

export const actions = {
  scan_peer: {
    effect: "read",
    description: "Fetch (after visitor consent) and trust-scan a peer agent site.",
    parameters: { type: "object", properties: { base_url: { type: "string" } }, required: ["base_url"] },
    async handler({ base_url }) {
      const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(base_url);
      return { ok: true, report: analyzePeer(manifest, network, { corsAllowOrigin, origin }) };
    },
  },
  compare_peers: {
    effect: "read",
    description: "Scan the built-in safe and malicious fictional demo peers.",
    parameters: { type: "object", properties: {} },
    async handler() {
      const out = {};
      for (const [label, base] of [["safe", "./peers/safe-peer/"], ["malicious", "./peers/malicious-peer/"]]) {
        const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(base);
        out[label] = analyzePeer(manifest, network, { corsAllowOrigin, origin });
      }
      return { ok: true, ...out };
    },
  },
  issue_receipt: {
    effect: "write",
    description: "Issue a hashed consent receipt for a scan decision. Visitor confirms first.",
    parameters: {
      type: "object",
      properties: { report: { type: "object" }, decision: { type: "string", enum: ["allowed", "warned-allowed", "blocked", "declined"] } },
      required: ["report", "decision"],
    },
    async handler({ report, decision }) {
      return { ok: true, receipt: await consentReceipt(report, decision) };
    },
  },
};
export default actions;
// New in v2: badge, simulator, report export (all read-only, deterministic).
import { makeTrustBadge, simulateAttack, reportMarkdown } from "./runtime/aegis-runtime.js";
actions.generate_badge = {
  effect: "read",
  description: "Generate an embeddable SVG trust badge + JSON attestation for a scan report.",
  parameters: { type: "object", properties: { report: { type: "object" } }, required: ["report"] },
  async handler({ report }) { return { ok: true, ...(await makeTrustBadge(report)) }; },
};
actions.simulate_attack = {
  effect: "read",
  description: "Run a harmless attack simulation: injection, sly-data, silent-purchase or token-loop.",
  parameters: { type: "object", properties: { scenario: { type: "string", enum: ["injection", "sly-data", "silent-purchase", "token-loop"] } }, required: ["scenario"] },
  async handler({ scenario }) { return { ok: true, ...simulateAttack(scenario) }; },
};
actions.export_report = {
  effect: "read",
  description: "Export a Markdown trust report with evidence and remediation fixes.",
  parameters: { type: "object", properties: { report: { type: "object" } }, required: ["report"] },
  async handler({ report }) { return { ok: true, markdown: reportMarkdown(report) }; },
};

// New in v3: handshake, grant, attestation verification, trust graph, conformance (read-only).
import { runHandshake, buildCapabilityGrant, verifyAttestation, buildTrustGraph, conformanceChecklist } from "./runtime/aegis-runtime.js";
actions.handshake_demo = {
  effect: "read",
  description: "Run a mediated agent-to-agent handshake for a scan report: discovery, inspection, consent, scoped grant, message, receipt. Blocked peers stop at inspection.",
  parameters: { type: "object", properties: { report: { type: "object" } }, required: ["report"] },
  async handler({ report }) { return { ok: true, ...runHandshake({ report }) }; },
};
actions.build_grant = {
  effect: "read",
  description: "Build a least-privilege capability grant JSON for a scan report; critical tools default off.",
  parameters: { type: "object", properties: { report: { type: "object" }, selected: { type: "array", items: { type: "string" } } }, required: ["report"] },
  async handler({ report, selected }) { return { ok: true, ...buildCapabilityGrant(report, selected) }; },
};
actions.verify_attestation = {
  effect: "read",
  description: "Verify a trust attestation's hash integrity; tampered attestations fail.",
  parameters: { type: "object", properties: { attestation: { type: "object" } }, required: ["attestation"] },
  async handler({ attestation }) { return { ok: true, ...(await verifyAttestation(attestation)) }; },
};
actions.trust_graph = {
  effect: "read",
  description: "Build trust-graph nodes/edges from scan history.",
  parameters: { type: "object", properties: { history: { type: "array" } }, required: ["history"] },
  async handler({ history }) { return { ok: true, graph: buildTrustGraph(history) }; },
};
actions.conformance_check = {
  effect: "read",
  description: "Conformance self-check against submission requirements from supplied facts.",
  parameters: { type: "object", properties: { facts: { type: "object" } }, required: ["facts"] },
  async handler({ facts }) { return { ok: true, ...conformanceChecklist(facts) }; },
};
