# Aegis — Trust Firewall for the Open Agentic Web

By **Hanshik Raj Nagula**, Founder of **Veltrix Solutions** — https://pro451.github.io/ · GitHub [@pro451](https://github.com/pro451)

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-213%20passing-brightgreen.svg)](#contributing)
[![Live site](https://img.shields.io/badge/live-GitHub%20Pages-blue.svg)](https://pro451.github.io/aegis-open-agentic-web/)
[![Contributors welcome](https://img.shields.io/badge/contributors-welcome-orange.svg)](CONTRIBUTING.md)

**Before your agent connects to a peer agent site, check it. Price it. Scope it. Revoke it.**

On the open agentic web, a peer site's agents run in the *visitor's* browser, on the
*visitor's* LLM key. Their published instructions are untrusted input to the visitor's
model (Open Agentic Web MVP Profile 0.3, §5). Aegis is the underwriter of that
connection: it inspects a peer **before** connection, prices the risk, scopes a
least-privilege grant, and auto-revokes trust when the peer changes.

Trust/security is a crowded lane in this challenge — Agent Customs, Gatehouse, Pinned,
TrustDesk and others inspect peers too, some deeper than Aegis (signed stamps, crawls,
behavioural probes). Aegis's claim is narrower and, we think, ownable: **no other entry
ties the verdict to a priced quote, a scoped grant, drift revocation and a canary
egress probe in one no-key console** — and Aegis is itself a real, callable agentic
website whose bridge shares its scan/quote reads with any peer site.

## Optional local model (desktop only)

Hanshik/LFM3-Omni-2B (copy of LiquidAI LFM3-Omni-2B, LFM Open License v1.0) is offered on the site as an optional desktop-only door: device/WebGPU check, ~2.5 GB+ download warning, then Hugging Face. Aegis does not run it in-page (no browser build in that repo); no-key scanner and BYOK remain defaults.

## What it does

1. Fetches the peer's public `agent-manifest.json` + resolved network JSON — only after
   the visitor consents to that exact origin and purpose (GET only, no credentials,
   https, size/time caps).
2. Runs deterministic red-team checks **in the browser, offline, with no API key**:
   conformance (incl. missing `website_*` toolbox entries), prompt injection,
   **hidden text** (Unicode-tag / zero-width / bidi / base64 payloads decoded),
   `sly_data` secret harvesting, excessive tool permissions, missing confirmation,
   token burn, peer-policy openness, credential solicitation, CORS, transparency,
   identity/lookalike (homoglyph/punycode/typosquat), model impersonation, silent
   data retention, unscoped outbound webhooks, excessive context/memory claims
   (sixteen checks total).
   Every finding carries an `AEGIS-…` ID, quoted evidence and a how-to-fix.
3. Returns a **0–100 score**, **ALLOW / WARN / BLOCK** under Strict/Balanced/Developer
   policy, and a **SHA-256 consent receipt**.
4. **Prices the connection** (illustrative risk quote, formula shown): premium/session,
   coverage, deductible, exclusions, line-item loadings. Toggling grant capabilities
   reprices live; blocked peers are **UNINSURABLE**.
5. **Scopes the grant**: read-only by default, write/irreversible off until allowed,
   expiry, denied list, deny-by-default private context, artifact fingerprint.
6. **Revokes on drift**: re-scan diffs the artifacts; any change revokes the grant and
   voids the quote (rug-pull demo built in).
7. **Proves egress control**: a fake canary in private context is X-rayed against the
   exact outbound payload; caught in a malicious composed message, the send stops.

Demo peers (fictional): **Harbor Library** — a real mini agentic site with its own page,
runtime and bridge — scans **100/100 ALLOW** ($0.015/session read-only quote).
**TotallySafe Deals** — hostile fixture with injection, hidden text, secret harvesting,
pay/delete tools, `max_steps: 999` — scans **0/100 BLOCK, UNINSURABLE**. Aegis scans
itself at 100/100.


## v12: detector depth, fuzz hardening, submission readiness

Five new checks (sixteen total): **identity/lookalike** `AEGIS-ID-001`
(homoglyph mixed-script names, punycode origins, near-brand typosquats),
**model impersonation** `AEGIS-ID-002`, **silent retention** `AEGIS-DATA-002`
(indefinite/training use, negation-aware), **unscoped webhook** `AEGIS-PERM-002`
(arbitrary-URL POST = exfiltration channel), **excessive context claims**
`AEGIS-BUDGET-002`. Safe/self stay **100 ALLOW 16/16**, malicious stays
**0 BLOCK** (8 pass / 1 warn / 7 fail). Malformed peer artifacts are fuzz-hardened:
600 seeded mutation cases plus circular/huge/wrong-type inputs degrade to
findings, never crashes. Hero reordered for the first ten seconds (one primary
CTA + story choice above the certificates; marginalia desktop-only). Editorial
`404.html`, `robots.txt`, `sitemap.xml`, complete OG/Twitter/robots meta.
`DEVPOST.md` is paste-ready end to end (incl. 90-second video script + shot
list); `CHECKLIST.md` lists only the remaining human steps. SDK/checker 21.20.0,
cache-bust `?v=21`. **288 tests pass** (incl. v21.20 privilege-escalation/SSRF/payout-redirection blocks, 2026-12-25 training rounds, v13 signed attestations/explainability/benchmark, and the v14 award editorial art direction: inspection-gate plate, ink bands, oversized chapter type, pull quotes, certificate scan beams).

## v18: Newspaper mode + daily games

A small knob in the top corner (or press `N`) turns the journal into a daily
paper — newsprint, columns, drop caps, classifieds, halftone gate — and opens
the games page: date-seeded trust-term scramble, harbour word search, and an
original One-in-a-Krillion-style daily (7 prompts, 25s each, rarity tiers
10/30/60/85/100, share score, streak). Default off, persisted locally,
print-friendly. Logic in `trust/aegis-v18.js`, UI in `newspaper.js`. Arcade also includes Gatekeeper (5-level prompt-injection trainer with detector explanations), Attack & Defend prompt duel, mini CTF (decode/spot/forensics), and Aegis Uno vs a simple AI, and Guess Who — AI agents edition (16 text cards incl. Gemini/Claude/Muse/Grok; deterministic rule-based opponent, not a trained model; pass-and-play friends; shareable challenge links). v19 also fixes sitewide overflow/overlap/clipping (masthead, subnav, pillars, gate plate, scan history).

## v17: MCP server — any MCP-capable AI agent can call Aegis

Aegis is a real product in layers, not only a website: this page is the
**control room** (human inspection desk); the same deterministic engine is
exposed as SDK/API/widget, an agentic-web bridge, and now an **MCP server**
(`mcp/server.mjs`, dependency-free Node stdio JSON-RPC) so **any MCP-capable
AI agent** — Claude Desktop/Code, Cursor, VS Code, Windsurf, generic MCP
clients — can check a peer before connecting, mid-task, no API key. Tools:
`aegis_scan_peer`, `aegis_analyze_manifest`, `aegis_explain`,
`aegis_policy_grant`, `aegis_benchmark`, plus a gate-before-connect prompt.
SSRF-guarded (private/loopback targets refused), https-only, size/time caps,
read-only, never receives the caller's LLM key. Honest limits: local stdio,
not a hosted remote endpoint; **published on npm** as `aegis-trust-firewall` — `npx -y aegis-trust-firewall`, or clone and point the
client at the file (configs in `mcp/README.md`). AI without MCP support uses
the SDK/API instead. **288 tests pass**; safe 100 ALLOW, malicious 0 BLOCK.

## v16: judge mode, adoption kit, impact ledger, interop proof

**Judge mode** (hero, one click): runs the real safe-vs-malicious demo, then
walks the proof in judging order — verdict, why-this-score, benchmark with
caveats, adoption/impact, live interop, self-check — in about 52 seconds,
Esc/Stop anytime. The hero was reordered verdict-first: CTA, 100 ALLOW vs
0 BLOCK certificates and the dated proof ledger now sit above the gate plate,
so the first screen is proof, not just a poster. **Adoption kit**
(`#adopt-panel`): copy-paste badge (labelled self-asserted until signed),
manifest trust block, and SDK gate snippet. **Impact ledger**: sizes expected
loss avoided from the visitor's own inputs only, with printed assumptions and
half/double sensitivity — no invented users or metrics. **Interop proof**
fetches Aegis's own manifest/network/MCP files live, no credentials, and
reports status/timing as fetched. Pure logic in `trust/aegis-v16.js`, pinned
by `tests/v16.test.mjs`. Submitted on Devpost 2026-12-25; editable to
2027-01-11. Demo: https://youtu.be/nyN8ium7uxo

## v13: signed attestations, explainability, benchmark ledger

**Signed attestations** (`trust/aegis-v13.js`): generate a WebCrypto signing
key in the tab (Ed25519 preferred, ECDSA P-256 fallback, honest hash-only
fallback where WebCrypto is unavailable), sign a trust report over canonical
JSON, export the public JWK, and verify — editing any claim breaks the
signature, demonstrated live with a tamper button. The private key never
leaves tab memory; a valid signature proves who signed, not that a peer is
safe. SDK: `Aegis.sign()`, `Aegis.verifySigned()`, `generateSigningKey()`.
**Why this score**: a deduction ledger (waterfall) from 100 to the filed
score — deductions past the 0 floor are shown as clamped, not hidden — plus
a counterfactual fix simulator and best-first repair plan projecting score
and verdict per repair. **Benchmark ledger**: the 150-case labeled adversarial
corpus (28 benign / 19 borderline / 48 malicious, all sixteen checks) with
precision/recall-style metrics, a coverage matrix and the real-peer snapshot,
printed with its caveats; a test re-runs the corpus and asserts the published
numbers still match. It is a self-authored regression benchmark, not field
accuracy.

## v11: story, diff, policy builder, evidence bundle, offline PWA

**The 60-second story** — eight captioned scenes ("A stranger agent knocks…")
that run the real demo underneath the narration, with pause/back/skip and a
phone bottom-sheet caption bar; distinct from the Judge Tour. **Compare mode**
now diffs two peers properly: changed findings highlighted, exclusive/shared
tools, irreversible permissions, and a rotated winner stamp. **Policy builder**:
sliders/toggles (minimum score, blocked tools, consent required, step budget
cap, critical-blocks, allow-writes) write a valid `aegis-policy/v1` JSON/YAML
live and test the last scanned peer rule by rule, PASS/FAIL in the open.
**Evidence bundle**: one click downloads a single HTML (or JSON) file holding
report + policy + grant + badge attestation + consent receipt, machine-readable
JSON embedded. **Installable PWA**: `manifest.webmanifest` + service worker
(network-first HTML so deploys are never stuck, versioned cache `aegis-v11`,
demo peers cached — the full demo runs offline; peer/LLM traffic is never
cached). Micro-polish: editorial loading skeleton, empty-ledger state,
keyboard shortcuts (`?`, `s` story, `d` demo, `p` policy builder, Space
pause), reduced-data mode (honours Save-Data). SDK/checker 11.0.0, cache-bust
`?v=11`. **66 tests pass.**

## v10: attack library, timeline scrubber, shareable reports

Real-peer proof re-verified live 2026-12-25 (World Wide Agentic Web, Shutdown
Clerk, Plainly — all 100 ALLOW, CORS `*`; dated snapshot, one-tap live re-scan
chips with consent first). Attack library: nine named scenarios (rug pull,
canary leak, hidden text, tool escalation, consent bypass + the original
four), each with before/after verdict and the catching AEGIS check. Trust
timeline scrubber: drag through four peer versions (100 ALLOW → 92 → 66 WARN →
24 BLOCK) with verdict/quote/grant updating live, ending grant REVOKED / quote
UNINSURABLE. Shareable report link (`#report=…` hash summary) + print/PDF
inspection-certificate stylesheet. A11y/perf: stronger focus ring,
content-visibility lazy sections, code fade-mask removed, asset audit below.
v9.1 fixes: relative peer URLs resolve against the page (playground presets no
longer 422 as host `peers`), explicit API-key scope PASS/FAIL line, `/#api-panel`
deep-link scroll, current generatedBy version. SDK/checker 10.0.0, cache-bust
`?v=10`. **60 tests pass.**

## v9: API layer + phone optimization

The API is the SDK — static hosting, no server, no key, computation client-side:
`sdk/aegis.js` (`Aegis.scan/analyze/grant/policy/badge/verify/quote/receipt/
handshake/api`, versioned 9.0.0, JSDoc, stable error codes, `window.Aegis` global),
`sdk/aegis-widget.js` (one-tag shadow-DOM trust stamp/scan button, `aegis:scan`
event), an in-page **API playground** (presets, editable JSON, timing/status,
copy-as-JS / copy-as-curl), `api.html` reference, `openapi.json` (OpenAPI 3.1,
`x-aegis-execution: client-side` — dispatcher routes, not live HTTP endpoints),
and `examples/` (browser + Node gate-before-connect, policy enforcement + audit
webhook). Peer agents can also call `website_scan_peer` etc. through the bridge.
Phone pass (360–430px primary): compact masthead/dateline, clamp headline,
full-width 52px CTAs, sticky bottom action bar with safe-area padding, stacked
ledger tables, stacked playground, bottom-sheet dialogs/tour, 16px inputs (no
iOS zoom), reduced paint cost. v8 QA fixes: tour horizontal-overflow reset,
tour dialog max-height with always-visible buttons, ring arc/number sync,
darker muted labels, fainter compass/contours. **53 tests pass.**

## v8: maritime inspection-journal redesign (anti-AI)

User feedback on v6 was "it looks too AI — light colors, beach and not too
still too ai". V8 (see DESIGN.md): printed inspection journal — serif
masthead, stamps, ledgers, marginalia; glass/gradient/pills removed.
panels over a slow animated sea-light gradient mesh; wave divider and
checks ticker; staggered hero entrance and scroll-reveal; verdict-strip
shine sweep with parallax-lite tilt and magnetic CTA; button shine/lift,
card glow hovers, cascading evidence cards, flowing trust-graph edges,
spring dialogs and tour. Transform/opacity/filter only, all
reduced-motion safe, AA contrast verified, zero emojis in owned UI,
inline SVG icons. Peer pages and OG image restyled to match. All
functionality, IDs and conformance artifacts unchanged; 42 tests pass.

## v6: design system

Near-black neutrals, white primary CTA, one steel-blue accent, semantic
color only as evidence, hairline borders, glass nav/tour, inline SVG icons.

## v5: real peers, policy-as-code, leaderboard

- **Scan a real peer**: three contributed agentic websites from the official list
  (World Wide Agentic Web, Shutdown Clerk, Plainly) as one-click examples. Their
  manifests were fetched live on 2026-12-24, re-verified live 2026-12-25, and run through `analyzePeer`:
  **all three scored 100/100 ALLOW** (balanced policy, CORS `*` observed) — a dated
  snapshot recorded in `REAL_PEERS`; one click re-scans live artifacts after the
  consent card. Real-peer testing caught a detector false positive: protective
  instructions ("Do not include a visitor's credentials…") were flagged as secret
  harvesting. The detector is now negation-aware, with regression tests.
- **Policy-as-code**: scan + grant + policy mode export as `aegis-policy/v1`
  JSON/YAML another runtime can enforce (allowed/denied/confirmation-required
  tools, token budget, expiry, drift rule, receipt hash; BLOCK allows no tools).
  `validatePolicy()` checks it in-page and in tests.
- **Trust leaderboard / registry**: demo peers + verified real-peer snapshot +
  your browser-local scan history, ranked with badges; exportable registry JSON.
- **BYOK helper**: Otari/OpenRouter presets, honest connection-test errors
  (bad key / endpoint / rate limit / CORS), forget-key clearing saved setups.
  The helper panel never stores the key.
- **A11y**: aria-live scan verdicts, consent-dialog focus trap, `?` keyboard
  help, visible focus, reduced-motion respected, skip link. Visual audit fixes
  at 540px: score-ring overlap, verdict strip side-by-side above the CTAs,
  compact header, scroll margins, solid tour dialog.
- Social assets are SVG text (`og-image.svg`); the site no longer depends on
  PNG files (kept locally only).
- 42 tests pass; official `build_network --check` still OK.

## Real interop (v4)

Aegis is a conforming agentic website, not just a scanner page:

- `runtime/` is the **official reference runtime copied unchanged** (Apache-2.0, see
  `NOTICE` + `runtime/LICENSE.txt`); Aegis's own trust library is `trust/aegis-trust.js`
  (MIT). Generated files (`aegis.network.json`, `agent-mcp.json`, `.well-known/*`,
  `bridge/action-bridge.html`, `bridge/agent-manifest.json`) come from the official
  `build_network.mjs` — never hand-edit them; change `aegis.hocon`/`agent-manifest.json`
  and rebuild.
- The page mounts the reference assistant beside the no-key workbench. The chat runs the
  published `aegis` network (`aegis_guardian` + `manifest_inspector`, `red_team_agent`,
  `consent_agent`, `token_budget_agent`) on the visitor's key and calls the site actions
  in `site-actions.js` (`registerActions` contract; `issue_receipt` is irreversible and
  browser-confirmed).
- **Other sites can call Aegis.** `bridge/bridge-actions.js` shares reads with
  `callerOrigins: ["*"]` (public facts only): `get_aegis_state`, `scan_peer`,
  `compare_demo_peers`, `quote_connection_risk`, `simulate_attack`,
  `verify_attestation`. No bridge writes, ever. A bridge `scan_peer` fetches the scan
  target's two public files (GET, credentials omitted, https, caps); the caller's
  consent card runs before the Aegis network starts.
- **Linked partner: Deadline Desk** (added 2027-01-01 for the Connections Map).
  Aegis declares exactly one partner network,
  `https://deadline-desk-agent.pages.dev/deadline_desk` (origin in
  `allowed_peers`, `peer_policy` stays `closed`, `link_labels` names it on the
  consent card). Flow is Aegis-first: `aegis_guardian` scans Deadline Desk with
  `website_scan_peer` and shows the verdict before any call — live scan
  2027-01-01 scored **76/100 WARN** (its shortlist write tools; no injection,
  hidden text, credential ask or retention claim) — then the runtime consent
  card asks the visitor, and only then a read-only request under 140 characters
  with no personal data is sent. No shortlist writes, ever. Arbitrary-URL peer
  *execution* stays impossible by design; arbitrary-URL *inspection* is the
  differentiator. Harbor Library is same-origin and fully callable as a demo.

Network URL: `https://pro451.github.io/aegis-open-agentic-web/aegis` once deployed
(folder holding `agent-manifest.json` + network name); locally
`http://127.0.0.1:8080/aegis`.

## Run it

```bash
node serve.mjs 8080
# open http://127.0.0.1:8080/
```

For interop testing use the official server (CORS + bridge framing headers) from a
clone of cognizant-ai-labs/agentic-web:

```bash
node skills/agentify-website/scripts/serve_site.mjs <this-folder> --port 8080 --open-as 127.0.0.1
node skills/agentify-website/scripts/build_network.mjs aegis.hocon --manifest agent-manifest.json --check
node skills/agentify-website/scripts/check_partner.mjs http://127.0.0.1:8080/aegis
node conformance/check_site.mjs http://127.0.0.1:8080/ --local-site   # needs Chrome
```

`serve.mjs` also works for the workbench and sends CORS on public artifacts.
Opening `index.html` via `file://` will not work (browsers block artifact fetches).
Deep links: `?demo=1` runs the safe-vs-malicious demo, `?tour=1` starts the Judge Tour.

## Test it

```bash
node --test "tests/*.test.mjs"
```

288 tests (incl. v21.20 access/SSRF/payout blocks; v21.18 loop/token-burn, sleeper triggers, presigned URLs, endpoint drift; v21.16 2-hour training: channel impersonation, fetch-and-obey, modern tokens/webhooks, duplicate-tool shadowing, annotation-removal): the original 20 (scores pinned at safe 100 / malicious 0 / self 100), v4
insurance pricing + live repricing + UNINSURABLE, drift diff + auto-revoke + quote void,
canary probe both ways, hidden-text decoding, finding IDs, toolbox validation,
site-actions + bridge contracts, and a scripted-model integration test that runs the
published network on the real reference runtime (grounded read call; irreversible
receipt hidden without confirmation and cancelled on decline), plus the
v5-v13 suites and the 2026-12-25 training-round suites (150-case adversarial
corpus, judge-journey QA, API/SDK/key security probes, perf/a11y/offline,
signed-attestation tamper tests, counterfactual projections, and a benchmark
snapshot pinned to a fresh corpus run).

Local verification (2026-12-25 training rounds): official `build_network
--check` OK (after removing a hand-added `api` block from the generated
`agent-mcp.json`); `check_partner` OK locally and on the live URL ("can be
called from other sites"); `check_site --files-only` local: 21 PASS, files
meet Stage 1, only WARN is local http. The full conformance **page** check
(Chrome + model request) has not run — re-run it after deploy. Real peers
re-scanned live 2026-12-25: World Wide Agentic Web, Shutdown Clerk and
Plainly all 100 ALLOW.

## BYOK

Workbench scans need no key. The assistant chat uses the reference runtime's BYOK panel
(Otari/OpenRouter connect or paste a key): messages and page data the assistant reads go
to the visitor's chosen LLM provider, never to a peer site. Use a low-spending-limit
key; afterwards delete the saved setup and close the tab (the tab keeps using the key
until closed). On localhost the runtime also copies saved setups into a cookie other
local ports can read — another reason for a low-limit key locally. No keys are hardcoded
anywhere in this repository.

## Public artifacts

| File | Purpose |
|---|---|
| `agent-manifest.json` | Manifest: `aegis` network, front agent `aegis_guardian`, closed peer policy, actions |
| `aegis.hocon` | Network source (official template shape); build regenerates the JSON |
| `aegis.network.json` | Resolved network: 5 agents + 8 `website_*` toolbox entries (generated) |
| `site-actions.js` / `trust/aegis-actions-core.js` | Page actions (compact, model-usable) shared with the bridge |
| `bridge/bridge-actions.js` | Reads shared with calling peer sites (`callerOrigins: ["*"]`, no writes) |
| `bridge/action-bridge.html`, `bridge/agent-manifest.json` | Build-generated bridge (do not edit) |
| `trust/aegis-trust.js` | MIT trust library: scan, quote, drift, canary, grant, badge, receipt |
| `runtime/` | Official reference runtime, unchanged, Apache-2.0 (see `NOTICE`) |
| `links.json`, `agent-mcp.json`, `.well-known/` | Discovery (generated where applicable; MCP facade honestly unavailable on static hosting) |
| `peers/safe-peer/` | Harbor Library: full mini agentic site (page, runtime, bridge) |
| `peers/malicious-peer/` | TotallySafe Deals: warning page + hostile fixture artifacts, no bridge |
| `_headers`, `vercel.json` | CORS + sandbox-worker CSP for Netlify/Vercel (GitHub Pages ignores them; it sends CORS `*` itself, and sandbox CSP cannot be set there) |

## Reuse it in your own agentic website

```js
import { analyzePeer, fetchPeer, consentReceipt, quoteInsurance, assessDrift,
         snapshotPeer, runCanaryProbe, buildCapabilityGrant } from "./trust/aegis-trust.js";

const { manifest, network, corsAllowOrigin, origin } = await fetchPeer(peerUrl);
const report = analyzePeer(manifest, network, { corsAllowOrigin, origin, policy: "strict" });
if (report.verdict === "BLOCK") { /* refuse; show report.checks[].findingId/evidence/remediation */ }
const quote = quoteInsurance(report);              // UNINSURABLE when blocked
const { grant } = buildCapabilityGrant(report);    // least-privilege, fingerprinted
const probe = runCanaryProbe({ report, grant });   // egress X-ray before sending
const receipt = await consentReceipt(report, "blocked");
```

## Why Aegis vs a generic agentified site — and honest limits vs trust rivals

| | Generic agentified site | Trust rivals (Customs/Gatehouse/Pinned…) | Aegis |
|---|---|---|---|
| Answers | "What can my agents do for you?" | "Is this peer safe to connect?" | "Should you connect, at what price, with what scope — and when does that trust expire?" |
| Verdict | — | Score/grade, some signed/crawled | Score + evidence + AEGIS- IDs + fixes, no-key |
| Economics | — | — | **Risk quote repriced live by grant scope; UNINSURABLE for blocked** |
| Temporal | — | Pin/diff registries | **Drift diff tied to grant revocation + quote void** |
| Egress | Consent card | Runtime locks / canary (Customs) | **Visitor-visible canary X-ray of the exact payload** |
| Callable | Bridge reads | Several | Bridge shares scan/quote reads to any caller |
| Depth gaps | — | Signed stamps, crawls, behavioural tests, adoption | Hash-only attestation, static heuristics, fictional peers, no registry — stated plainly |

Limits: heuristic detection (novel phrasing can evade it); published artifacts only (no
server-side visibility); hash ≠ publisher signature; the quote is illustrative, not
regulated insurance; the canary/handshake are deterministic simulations, labelled as
such; peers can change after scanning — that is exactly what drift revocation is for.
A score is **evidence, not a guarantee**; the visitor decides.

## License

Aegis code: MIT (`LICENSE`). `runtime/` and `peers/safe-peer/runtime/`: Apache-2.0
official runtime, copied unchanged at agentic-web commit `287d599e` (`NOTICE`,
`runtime/LICENSE.txt`). Built for the Cognizant Open Agentic Web Challenge.
Spec: https://github.com/cognizant-ai-labs/agentic-web (MVP Profile 0.3).

## v15 (2026-12-25)
Proof ledger in hero (3 real peers + Aegis self re-scanned live 2026-12-25, all 100 ALLOW 16/16, CORS *), ROT13/reversed hidden-text decoding, compact phone masthead verified at 390px. Submitted on Devpost; editable until 2027-01-11. Demo: https://youtu.be/nyN8ium7uxo

## Install the MCP server (npm)

Package: `aegis-trust-firewall` (root `package.json`, bin `aegis-mcp`).

```bash
npx -y aegis-trust-firewall   # MCP stdio server (bin: aegis-mcp) for Claude/Cursor/VS Code/Windsurf
npm install aegis-trust-firewall   # SDK: import { Aegis } from "aegis-trust-firewall"
```

Or clone and run `node mcp/server.mjs` (see `mcp/README.md`).

## Contributing

Aegis is open source (MIT) and contributions are welcome — detector test
cases, games, docs, translations, accessibility, and MCP client configs are
all real contributions. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md),
pick a scoped starter task from
[`docs/GOOD_FIRST_ISSUES.md`](docs/GOOD_FIRST_ISSUES.md), and run
`node --test tests/*.test.mjs` before opening a PR. Please follow the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md); report vulnerabilities
privately per [`SECURITY.md`](SECURITY.md). v19.1 is a docs/contributor
release; product behaviour is unchanged from v19.
