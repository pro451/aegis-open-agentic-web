// Gate-before-connect — Node >= 18 example.
// Run:  node examples/gate-before-connect.mjs https://partner.example/agents/
// The pattern every agent runtime should use: inspect first, connect second,
// scope the grant, receipt the decision. No key, no Aegis server.
import { Aegis } from "../sdk/aegis.js";

const peerUrl = process.argv[2] || "https://pro451.github.io/aegis-open-agentic-web/peers/safe-peer/";
const policy = process.argv[3] || "balanced";

// In a browser UI, ask the visitor to approve this exact origin first
// (consent-before-contact). In a CLI, the operator typing the URL is consent.
const report = await Aegis.scan(peerUrl, { policy });
console.log(`Aegis: ${report.peer.brand} — ${report.score}/100 ${report.verdict} (${policy})`);
for (const c of report.checks.filter((x) => x.status !== "pass"))
  console.log(`  [${c.findingId}] ${c.title}: ${c.evidence || c.detail}`);

if (report.verdict === "BLOCK") {
  const receipt = await Aegis.receipt(report, "blocked");
  console.error("Refusing to connect. Receipt:", receipt.sha256);
  process.exit(2);
}

const { grant, riskSummary } = await Aegis.grant(report, { purpose: "Gate-before-connect example" });
const quote = await Aegis.quote(report, { grant });
const { policy: enforced, validation } = await Aegis.policy(report, { grant });
console.log(riskSummary);
console.log(`Grant ${grant.grantId} until ${grant.expiresAt}; allowed:`,
  grant.allowed.map((a) => a.name).join(", ") || "(none)");
console.log(`Risk quote: $${quote.premiumPerSession}/session, coverage $${quote.coverageLimit} (illustrative)`);
console.log(`Policy ${enforced.policyId} valid=${validation.valid}; default=${enforced.tools.default},`,
  `confirmation required for: ${enforced.tools.confirmationRequired.join(", ") || "(none)"}`);

// Only now load/connect the peer network, enforcing `enforced` at call time:
// deny tools not in tools.allowed, confirm tools.confirmationRequired with
// the visitor showing destination + arguments, never forward sly_data
// secrets or the visitor key, and re-scan if the peer fingerprint drifts.
console.log("Gate passed — safe to connect under the scoped grant.");
