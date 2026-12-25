# Examples

Runnable snippets for the trust firewall. No keys, no network: every example reads the demo peers in [`../peers/`](../peers) and the local detector.

## Gate before you connect

[`gate-before-connect.mjs`](gate-before-connect.mjs) — scan a peer's card and skills, connect only on `ALLOW`:

```bash
node examples/gate-before-connect.mjs peers/safe-agent.json   # ALLOW -> connect
node examples/gate-before-connect.mjs peers/malicious-agent.json # BLOCK -> refuse
```

The minimal form, for your own agent card:

```js
import { readFile } from 'node:fs/promises';
import { Aegis } from '../sdk/aegis.mjs';

const card = JSON.parse(await readFile('peers/safe-agent.json', 'utf8'));
const result = Aegis.scan(card.description, { skills: card.skills });

if (result.decision === 'BLOCK') {
  console.error('Refusing to connect:', result.reasons);
} else {
  // ALLOW: safe to hand off / call this peer.
}
```

## Webhook policy enforcement

[`webhook-policy-enforcement.mjs`](webhook-policy-enforcement.mjs) — apply the same gate to inbound webhook payloads before acting on them.

## Browser demo

[`gate-before-connect.html`](gate-before-connect.html) — the same gate in a page: paste a peer card, see the `ALLOW` / `BLOCK` decision and reasons.
