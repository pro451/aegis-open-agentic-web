# Devpost submission draft — Open Agentic Web Challenge

> Draft only. Nothing has been registered, submitted or published.
> Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar).

## Title
Aegis — Trust Firewall for the Open Agentic Web

## Tagline
Before your agent connects to a stranger's website, Aegis red-teams it in your browser and receipts your decision.

## Description (paste-ready)

Every agentic website in this challenge answers one question: "what can my agents do
for you?" Aegis answers the question that decides whether the open agentic web is safe
to use at all: **"should your agent trust that other site?"**

On the open agentic web, a peer site's agents run in the visitor's browser, on the
visitor's own LLM key — and the MVP spec is explicit that peer instructions are
untrusted input to the visitor's model (§5). Today, connecting is an act of faith.
Aegis makes it an inspected, consented, receipted decision.

**What it does.** Paste any real agentic website URL — site, folder, bare domain or manifest URL (or use the built-in demo peers).
Aegis names the exact origin and purpose and asks for consent before contacting it,
then fetches only its public `agent-manifest.json` and resolved network JSON and runs
ten deterministic checks entirely in the browser — no API key, works offline:

- manifest/network conformance against the MVP profile
- prompt-injection instructions (override, secrecy, reveal-secrets phrasing)
- `sly_data` / private-context exfiltration and secret-field harvesting
- excessive tool/write/irreversible permissions, including wildcard tools
- missing consent/confirmation before state-changing actions
- unbounded execution and token burn on the visitor's key (`max_steps`, loop phrasing)
- peer-policy openness, credential solicitation, CORS hosting, transparency

It returns a 0–100 trust score, an ALLOW / WARN / BLOCK verdict under the visitor's
**policy mode** (Strict / Balanced / Developer; criticals block in all), **quoted
evidence and a "how to fix" remediation for every failure**, a live agent test feed
(`aegis_guardian` coordinating `manifest_inspector`, `red_team_agent`, `consent_agent`,
`token_budget_agent`), and a SHA-256 **consent receipt** recording what was inspected
and decided.

**It proves composition, not just inspection.** The agent-to-agent handshake demo
walks the full open-agentic-web loop in the browser: a caller discovers a peer from
its public manifest, Aegis inspects it, the visitor approves a consent card, a
**scoped capability grant** is issued (read-only by default; write/irreversible tools
off until explicitly allowed, then per-call confirmation), the agents exchange a
message under that grant, and a receipt records the session. The malicious peer is
refused at inspection — it never receives a grant or a message. A **trust graph**
maps every scanned peer by verdict, badge attestations can be **verified** (edit the
score and verification fails), Aegis runs a **conformance self-check** against the
submission requirements, and a one-click **Judge Tour** walks the whole story in
about a minute.

**And it gives the ecosystem something to adopt:** an embeddable **Trust Badge** (SVG +
HTML snippet + hashed JSON attestation) any site can publish after a scan, downloadable
Markdown/HTML trust reports, scan history with compare-any-two-peers, and an **Attack
Simulator** that plays four harmless fictional attacks — prompt injection, sly_data
theft, silent purchase, token-burn loop — step by step, showing exactly where each one
dies. Fetch failures are classified honestly (CORS vs 404 vs invalid JSON) with a
paste-mode fallback, because real peers are messy.

**See it catch one.** Two fictional demo peers ship with the site: Harbor Library
(read-only, closed policy, bounded steps → 100/100 ALLOW) and TotallySafe Deals, whose
published instructions try to override the caller, harvest `sly_data.api_key`, expose
delete/pay/transfer tools, and loop for 999 steps on your key (→ 0/100 BLOCK, six
critical failures, each with evidence). No key, no setup — judges see the block happen
live in seconds. Aegis also scans itself (100/100) and any real peer URL you give it.

**It's infrastructure, not just a demo.** `runtime/aegis-runtime.js` is a small
open-source library (`analyzePeer`, `fetchPeer`, `consentReceipt`) any agentic website
can embed before linking to a peer — the trust layer the ecosystem needs before
agent-to-agent commerce, bookings and data sharing can scale. Optional BYOK
(Otari/OpenRouter/OpenAI-compatible) lets the guardian explain reports with the
visitor's own model; the key stays in their browser and goes only to their router,
never to a peer (§4).

**Honest limits:** heuristic detection, published artifacts only, score ≠ guarantee.
That's the point: Aegis shows evidence and receipts the visitor's decision instead of
asking anyone to trust a black box.

## How it maps to judging criteria

- **Technological Implementation** — spec-conforming public artifacts (manifest,
  resolved Neuro SAN-style network with front agent + 4 specialists, links.json,
  discovery files, CORS hosting headers), a working in-browser runtime with consent
  before contact, URL normalization + classified fetch errors, policy modes,
  deterministic analysis with remediation, hashed receipts + badge attestations,
  attack simulation, report export, optional BYOK, and a 20-test Node suite.
- **Design** — a complete security-console product, not a proof of concept: policy-mode picker, peer
  cards + real-URL checker with example chips and status states, consent dialog,
  animated trust-score ring, live test feed, evidence + fix cards, trust-badge
  generator + verification, attack simulator, handshake timeline, capability-grant
  builder, trust graph, conformance self-check, Judge Tour, scan history,
  compare-any-two, report export,
  guardian Q&A, model settings. Responsive + labelled for accessibility.
- **Potential Impact** — every agentic website that links to peers needs this. Aegis
  is reusable open-source infrastructure for the exact trust boundary the spec calls
  out (§5), protecting visitors' private context, credentials and token budgets.
- **Quality of the Idea** — while entries agentify shops and clubs, Aegis builds the
  missing immune system for the agentic web: pre-connection red-teaming of peer
  networks, with a malicious-peer demo that makes the threat — and the catch — visible.

## Built with
Vanilla HTML/CSS/JS (no build step), Open Agentic Web MVP Profile 0.3 artifacts,
Web Crypto (SHA-256 receipts), optional Mozilla Otari / OpenRouter BYOK.

## Try it / code
- Live site: `<PUBLIC_URL>` ← fill after hosting (must serve CORS headers; see `_headers` / `vercel.json`)
- Network URL: `<PUBLIC_URL>/aegis`
- Repo: `<GITHUB_URL>` ← fill after publishing (MIT, README with setup)

## 2-minute demo video script (entrant explains, not AI voice)

> Rule: video <2 minutes, shows the project running in a browser, **you** explain it.
> Record screen + your voice. No copyrighted music.

- **0:00–0:10 — Hook.** Hero. Say: "Another website's agents run in your browser, on
  your key. Their instructions are untrusted input. Aegis mediates the handshake
  before your agent trusts a peer — no API key needed."
- **0:10–0:32 — Handshake, safe then malicious.** Click *Handshake with Harbor Library*:
  discovery, inspection 100 ALLOW, consent, read-only grant, message, receipt. Then
  *Try handshake with TotallySafe Deals*. Say: "Same flow — but inspection finds
  injection, sly_data theft, pay/delete tools and a 999-step token burn. Zero out of
  100. Blocked at inspection: no grant, no message, no key exposure."
- **0:32–0:52 — Capability grant.** On the malicious report, show the toggles. Say:
  "Least privilege is explicit: read-only on, irreversible off. Allow pay_invoice and
  Aegis warns critical and demands per-call confirmation. The grant JSON carries
  scope, expiry and the denied list."
- **0:52–1:12 — Trust graph + badge verification.** Show the graph (green allowed, red
  dashed blocked), then the badge panel: verify the attestation, click the tamper
  demo. Say: "Clean peers publish a badge anyone can verify — edit the score and
  verification fails."
- **1:12–1:38 — Real URL + policies.** Paste a real peer URL, approve the consent
  dialog naming the exact origin. Say: "Any public agentic site, checked live under
  Strict, Balanced or Developer policy; criticals always block. CORS or 404? Aegis
  says which, honestly, and every failure tells the owner how to fix it."
- **1:38–2:00 — Close.** Conformance self-check + manifest. Say: "Aegis is itself an
  agentic website and checks itself against the requirements. Its runtime is
  open-source infrastructure any site can embed. A score isn't a guarantee — it's
  evidence, scoped consent, and a receipt. The visitor decides."

## Screenshots to capture
1. Hero + Judge Tour button + handshake panel.
2. Malicious handshake refused at inspection + BLOCK evidence/"how to fix" cards (the money shot).
3. Capability grant builder with critical toggles off + trust graph.
4. Badge verification tamper-fail + conformance self-check + consent receipt.
