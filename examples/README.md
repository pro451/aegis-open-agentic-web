# Examples

Runnable snippets for the trust firewall. No Aegis key or Aegis server:
the SDK fetches only the peer's public manifest and network after you
give it that peer's URL.

## Gate before you connect

[`gate-before-connect.mjs`](gate-before-connect.mjs) — scan a peer site,
connect only under the scoped grant when it is not `BLOCK`:

```bash
node examples/gate-before-connect.mjs https://pro451.github.io/aegis-open-agentic-web/peers/safe-peer/
node examples/gate-before-connect.mjs https://pro451.github.io/aegis-open-agentic-web/peers/malicious-peer/
```

The minimal form, for your own agent:

```js
import { Aegis } from "../sdk/aegis.js";

const report = await Aegis.scan("https://partner.example/agents/");

if (report.verdict === "BLOCK") {
  console.error(
    "Refusing to connect:",
    report.checks.filter((c) => c.status !== "pass").map((c) => c.title),
  );
} else {
  const { grant } = await Aegis.grant(report);
  // Connect only under this scoped grant; re-scan if the peer changes.
}
```

## Webhook policy enforcement

[`webhook-policy-enforcement.mjs`](webhook-policy-enforcement.mjs) — hold
the exported `aegis-policy/v1` document in your backend and check every
peer tool call against it, optionally posting decision events to your own
webhook for audit. Aegis itself has no hosted webhook.

## Browser demo

[`gate-before-connect.html`](gate-before-connect.html) — the same gate in
a page: enter a peer URL, press inspect, see the score, verdict, findings,
grant, and risk quote.
