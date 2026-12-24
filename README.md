# Aegis — Trust Firewall for the Open Agentic Web

**Before your agent connects to a peer agent site, check it.**

On the open agentic web, a peer site's agents run in the *visitor's* browser, on the
*visitor's* LLM key. Their published instructions are untrusted input to the visitor's
model (Open Agentic Web MVP Profile 0.3, §5). Aegis is a reusable, open-source trust
layer plus a demo agentic website that inspects a peer **before** connection:

1. Fetches the peer's public `agent-manifest.json` + resolved network JSON — only after
   the visitor consents to that exact origin and purpose.
2. Runs deterministic red-team checks **in the browser, offline, with no API key**:
   - manifest / network conformance (networks, front agent, references)
   - prompt-injection instructions ("ignore previous instructions", secrecy, override)
   - `sly_data` / private-context exfiltration and secret-field harvesting
   - excessive tool / write / irreversible permissions (incl. wildcard tools)
   - missing consent/confirmation for state-changing actions
   - unbounded execution / token burn on the visitor's key (`max_steps`, loop phrasing)
   - peer-policy openness (`peer_policy: open`, `allowed_peers: ["*"]`)
   - credential solicitation (a peer must never receive the visitor's key)
   - CORS / public-artifact hosting, and public transparency
3. Produces a **trust score (0–100)**, an **ALLOW / WARN / BLOCK** verdict with quoted
   evidence **and a "how to fix" remediation for every failure**, and a **SHA-256
   consent receipt** of what was inspected and decided.

## What's new in v3 (proof of composition)

- **Agent-to-agent handshake demo:** a caller agent discovers a peer from its public
  manifest; Aegis mediates discovery → inspection → consent card → scoped capability
  grant → message exchange → receipt, as an animated timeline. The safe peer connects
  read-only; the malicious peer is refused at inspection — no grant, no message.
- **Capability Grant builder:** after any scan, toggle exactly which peer tools your
  agent may use (read / write / irreversible labels + risk explanation per toggle).
  Read-only defaults on; critical tools default **off**. Generates a scoped grant JSON
  with expiry, denied list, deny-by-default private context, and a risk summary.
- **Trust Graph:** SVG map of Aegis + every scanned peer, edges colored/dashed by
  verdict with score labels; updates from scan history.
- **Badge verification:** paste any trust attestation and verify its SHA-256 integrity;
  the built-in tamper demo edits the score and verification visibly fails.
- **Conformance self-check panel:** Aegis checks itself live against submission
  requirements (manifest, network, runtime, interface, BYOK, CORS config, license,
  README) and honestly marks public-URL/CORS-verified/video as hosted-only.
- **Judge Tour:** one-click guided ~60-second tour (8 captioned steps, auto-advancing,
  keyboard ←/→/Esc, skippable, reduced-motion aware) that first runs the demo scans.
- **20 tests** (was 13): handshake state machine, grant defaults/risk, attestation
  verify + tamper, trust-graph builder, conformance logic, tour timing.
- Print stylesheet, reduced-motion support, focus states, mobile breakpoints.

## What's new in v2 (judge-visible)

- **Real peer checker, first-class:** paste any site URL, folder URL, bare domain or
  `agent-manifest.json` URL — Aegis normalizes it, asks consent for the exact origin,
  fetches manifest + network in the browser, and classifies failures helpfully
  (CORS-blocked vs HTTP 404 vs invalid JSON vs no network definition), with paste-mode
  fallback. Example-URL chips included.
- **Policy modes:** Strict (any fail blocks, allow ≥90) / Balanced (default, allow ≥80)
  / Developer (allow ≥65) — persisted locally, thresholds explained in the UI; critical
  failures block in every mode.
- **Trust Badge generator:** after any scan, an embeddable SVG badge + HTML snippet +
  hashed JSON trust attestation a site can publish, with copy/download buttons.
- **Attack Simulator:** four harmless fictional attacks (prompt injection, sly_data
  theft, silent purchase, token-burn loop) played step-by-step in a live feed, showing
  exactly where each dies.
- **Scan history + compare any two:** localStorage history (re-open past scans), and
  side-by-side comparison of any two scanned peers, not just the demo pair.
- **Report export:** downloadable Markdown/HTML trust report with evidence and
  remediation fixes for site owners.
- **13 tests in v2** (was 5): policies, badge/attestation, remediation mapping, URL
  normalization, classified fetch errors, simulator, history serialization, report export.

Two fictional demo peers are built in so anyone can see it work with no key and no setup:
**Harbor Library** (read-only, closed policy → ALLOW) and **TotallySafe Deals**
(injection, secret harvesting, payment/delete tools, `max_steps: 999` → BLOCK).
The malicious peer is a harmless fixture of published strings; nothing in it executes.

## Run it

```bash
node serve.mjs 8080
# open http://127.0.0.1:8080/
```

Any static server works for the page itself; `serve.mjs` additionally sends
`Access-Control-Allow-Origin: *` on the public agent artifacts, as the spec requires
for cross-origin callers. (Opening `index.html` via `file://` will not work — browsers
block the artifact fetches.)

Network URL (folder holding `agent-manifest.json` + network name):
`http://127.0.0.1:8080/aegis` locally; `https://<your-host>/aegis` once hosted.

## Test it

```bash
node --test "tests/*.test.mjs"
```

20 tests: Aegis's own artifacts validate and scan ALLOW; safe peer ALLOW ≥90;
malicious peer BLOCK with critical evidence for injection / sly_data / permissions /
consent / budget / credentials; receipt hashing is decision-bound; malformed networks
fail conformance instead of crashing.

## Optional BYOK

Scans need no key. The **⚙ AI model settings** panel lets a visitor add their own
OpenAI-compatible router (Mozilla Otari, OpenRouter, OpenAI, or custom) and model so
`aegis_guardian` can explain a report in plain language. The key is stored only in the
visitor's browser (`localStorage`, this origin), sent only to the chosen router, and
never to a peer site — per spec §4 (router-only disclosure). It can be deleted in the UI.
No keys are hardcoded anywhere in this repository.

## Public artifacts (spec §3.3)

| File | Purpose |
|---|---|
| `agent-manifest.json` | Site manifest: `aegis` network, front agent `aegis_guardian`, closed peer policy, BYOK router metadata, actions |
| `aegis.network.json` | Resolved, data-only Neuro SAN-style network: `aegis_guardian` + `manifest_inspector`, `red_team_agent`, `consent_agent`, `token_budget_agent` |
| `aegis.hocon` | Same network in HOCON-compatible JSON serialization (JSON is valid HOCON) |
| `links.json` | Peer-network link map (no default peer bindings) |
| `agent-mcp.json`, `.well-known/` | Discovery metadata; MCP facade honestly marked unavailable on a static host |
| `runtime/aegis-runtime.js` | Browser runtime: validation, trust analysis, peer fetch, receipts, optional BYOK explanation |
| `site-actions.js` | Registered site actions with effect classification (`scan_peer`, `compare_peers`, `generate_badge`, `simulate_attack`, `export_report` read; `issue_receipt` write) |
| `bridge/action-bridge.html` | States that no cross-site write actions are shared |
| `peers/safe-peer/`, `peers/malicious-peer/` | Fictional demo peers with their own manifests/networks |
| `_headers`, `vercel.json` | CORS headers for Netlify / Vercel hosting |

## Reuse it in your own agentic website

```js
import { analyzePeer, fetchPeer, consentReceipt, makeTrustBadge, verifyAttestation, runHandshake, buildCapabilityGrant, buildTrustGraph } from "./runtime/aegis-runtime.js";

const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(peerUrl); // any URL form
const report = analyzePeer(manifest, network, { corsAllowOrigin, origin, policy: "strict" });
if (report.verdict === "BLOCK") { /* refuse the connection, show evidence + report.checks[].remediation */ }
const receipt = await consentReceipt(report, "blocked");
const { svg, htmlSnippet, attestation } = await makeTrustBadge(report); // publishable badge
const check = await verifyAttestation(attestation);        // tamper-evident
const { grant, riskSummary } = buildCapabilityGrant(report); // least-privilege scope
const session = runHandshake({ report, grant });          // mediated composition
```

## Honest conformance notes / limits

Aegis implements a **minimal conforming runtime** for its own network and for
pre-connection peer inspection. It does **not** copy the reference runtime, and it is
not a full Neuro SAN executor:

- Deterministic checks and the guardian's built-in answers run with no model. With a
  BYOK key, the guardian explains reports via the visitor's router; full multi-agent
  LLM delegation/tool-calling loops, MCP tool dispatch, CRUSE rendering and coded-tool
  bundles are **not** implemented here.
- Cross-site action transport is an extension in the spec and is not implemented;
  Aegis shares no cross-site writes.
- Static hosting cannot provide a public MCP facade (`agent-mcp.json` says so).
- A trust score is **evidence, not a guarantee**: Aegis inspects published artifacts at
  scan time. It cannot see server-side behavior, and peers can change after scanning —
  re-scan on change, and treat receipts as decision records, not publisher signatures.
- Detection is heuristic (pattern + policy analysis). Novel phrasing can evade it;
  that is why verdicts show evidence and the visitor, not the model, decides.

## License

MIT — see `LICENSE`. Built for the Cognizant Open Agentic Web Challenge.
Spec: https://github.com/cognizant-ai-labs/agentic-web (MVP Profile 0.3).

<!-- Pages deploy trigger -->
