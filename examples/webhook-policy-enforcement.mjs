// Webhook / policy-enforcement example — the server-shaped half, honestly.
// Aegis has no hosted server, so there is no Aegis webhook to receive. The
// enforceable pattern is: your backend (or runtime) holds the exported
// aegis-policy/v1 document and checks every peer tool call against it,
// optionally POSTing decision events to YOUR webhook for audit.
import { Aegis } from "../sdk/aegis.js";

/** Decide one peer tool call against an exported Aegis policy. Pure. */
export function enforcePolicy(policy, toolName) {
  const bare = String(toolName).replace(/^website_/, "");
  if (policy.decision === "BLOCK") return { allow: false, reason: "Peer blocked at inspection." };
  if (policy.tools.denied.includes(bare)) return { allow: false, reason: `Tool ${bare} is denied by grant.` };
  if (!policy.tools.allowed.includes(bare))
    return { allow: false, reason: `Tool ${bare} is not in the grant (default deny).` };
  if (policy.tools.confirmationRequired.includes(bare))
    return { allow: true, requiresConfirmation: true,
      reason: "Show the visitor destination + exact arguments; proceed only on explicit confirm." };
  return { allow: true, requiresConfirmation: false, reason: "Read-only tool inside grant scope." };
}

/** Fire-and-forget audit event to your own webhook (never to Aegis). */
export async function auditWebhook(url, event, fetchFn = fetch) {
  if (!url) return { sent: false, reason: "no webhook configured" };
  const res = await fetchFn(url, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ type: "aegis.decision/v1", at: new Date().toISOString(), ...event }) });
  return { sent: res.ok, status: res.status };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const report = await Aegis.scan(process.argv[2]
    || "https://pro451.github.io/aegis-open-agentic-web/peers/malicious-peer/");
  const { policy } = await Aegis.policy(report);
  for (const tool of ["get_catalogue", "pay_invoice", "delete_account"])
    console.log(tool, "->", enforcePolicy(policy, tool));
  console.log(await auditWebhook(process.env.AUDIT_WEBHOOK_URL,
    { peer: report.peer.brand, verdict: report.verdict, policyId: policy.policyId }));
}
