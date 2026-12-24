# Devpost submission draft — Open Agentic Web Challenge (v11)

> Draft only. Nothing has been registered, submitted or published.
> Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar).

## Title
Aegis — Trust Firewall for the Open Agentic Web

## Tagline
Trust isn't a score. It's a price, a scoped grant, and a revocation when the peer changes.

## Description (paste-ready)

Every agentic website answers "what can my agents do for you?" Aegis answers the
question that decides whether the open agentic web is safe to use at all: **"should
your agent trust that other site — and on what terms?"**

On the open agentic web, a peer site's agents run in the visitor's browser, on the
visitor's own LLM key, and the MVP spec is explicit that peer instructions are
untrusted input (§5). Trust/security is a crowded lane in this challenge, and Aegis
does not claim to have invented peer inspection. Its claim is the economic + temporal
layer nobody else built: **Aegis underwrites the connection.**

**Inspect.** Paste any real agentic website URL (or use the built-in demo peers).
Aegis names the exact origin and purpose and asks for consent before contacting it,
then fetches only its public manifest + network and runs eleven deterministic checks
in the browser — no API key: conformance (including missing `website_*` toolbox
entries that make the reference runtime refuse a network), prompt injection,
**hidden text decoded** (Unicode-tag, zero-width, bidi and base64 payloads),
`sly_data` secret harvesting, excessive permissions, missing confirmation, token
burn, peer-policy openness, credential solicitation, CORS, transparency. Verdict:
0–100, ALLOW/WARN/BLOCK under Strict/Balanced/Developer policy, every finding with an
`AEGIS-…` ID, quoted evidence and a how-to-fix. Harbor Library scans **100 ALLOW**;
TotallySafe Deals — injection, hidden instructions, secret theft, pay/delete tools,
999-step token burn — scans **0 BLOCK**.

**Price it.** The verdict becomes an illustrative risk quote: premium per session,
coverage limit, deductible, exclusions, and line-item loadings with the formula shown.
Read-only Harbor Library: **$0.015/session**. Toggle a write or payment tool into the
capability grant and the premium jumps live, coverage falls, exclusions appear.
TotallySafe Deals: **UNINSURABLE — no quote at any premium**, with the critical
findings as reasons. Least privilege is how you lower the price.

**Scope it, then revoke it.** The capability grant is read-only by default, writes off
until allowed, fingerprinted to the exact artifacts scanned. When the peer changes —
try the built-in rug-pull, where Harbor Library "updates" to add a payment tool and a
secret request — Aegis diffs the artifacts, **auto-revokes the grant and voids the
quote** before your agent reconnects. A **canary egress probe** plants a fake secret in
private context and X-rays the exact outbound payload: for the malicious peer the
canary is caught in the composed message and the send is stopped.

**And Aegis is itself a real agentic website.** It runs the official reference runtime
unchanged, mounts the assistant beside the no-key workbench (the published
`aegis_guardian` network on your own key, calling the same scan/quote/receipt actions,
receipt issuance browser-confirmed), and its **bridge shares scan and quote reads with
any calling peer site** — verified locally with the challenge's own `build_network`
(--check OK), `check_partner` ("can be called from other sites") and conformance file
checks (all PASS). Harbor Library is a full mini agentic site too. 42 tests, including
a scripted-model run of the published network on the real runtime.

**Honest limits:** heuristic detection, published artifacts only, hash attestation is
not a publisher signature, the quote is illustrative not regulated insurance, demo
peers are fictional. A score is evidence, not a guarantee — priced, scoped, revocable,
receipted. The visitor decides.

## How it maps to judging criteria

- **Technological Implementation** — official runtime + generated artifacts (build
  --check clean), bridge-shared reads, registerActions contract with consent-gated
  agent scans, hidden-text decoder, deterministic quote/drift/canary engines, 42 tests.
- **Design** — hero verdict strip (100 ALLOW vs 0 BLOCK above the fold), quote card
  repricing live, drift timeline with REVOKED/VOID stamps, canary payload X-ray,
  Judge Tour ending on the real assistant, OG share card, mobile/a11y P0 fixes.
- **Potential Impact** — reusable MIT trust library (`analyzePeer`, `quoteInsurance`,
  `assessDrift`, `runCanaryProbe`) any agentic site can embed, plus a callable
  scan/quote service other sites' agents can ask before linking to a peer.
- **Quality of the Idea** — in a crowded trust lane, Aegis reframes the verdict as
  underwriting: trust is priced, scoped and revoked. The demo makes it visible in
  seconds: UNINSURABLE, premium jump, grant revoked, canary caught.

## Built with
Vanilla HTML/CSS/JS, official Open Agentic Web reference runtime (Apache-2.0, copied
unchanged), MVP Profile 0.3 artifacts, Web Crypto SHA-256 receipts, BYOK via
Otari/OpenRouter.

## Try it / code
- Live site: https://pro451.github.io/aegis-open-agentic-web/ (deploy v8 before submitting)
- Network URL: https://pro451.github.io/aegis-open-agentic-web/aegis
- Repo: https://github.com/pro451/aegis-open-agentic-web

## FAQ / objections

- **"Isn't this just another scanner?"** Inspection is table stakes and rivals do parts
  deeper. Aegis's product moment is grant-scoping + pricing + revocation + canary in
  one console, callable by other agents through its bridge.
- **"Is the insurance real?"** No — it is an illustrative risk quote / exposure budget,
  labelled on the card, formula shown, every line item traceable to a check or grant
  toggle. It turns a score into money, the language of the agent economy.
- **"Can it guarantee safety?"** No, and it says so in the UI, the network instructions
  and the receipts. Published artifacts only; drift revocation covers change.
- **"Why no API key for the demo?"** Deterministic checks should not cost the visitor
  tokens. The assistant chat is there when they want the model, on their key.
- **"What stops a peer lying in its manifest?"** Nothing — which is why verdicts show
  evidence, grants are least-privilege, private context is deny-by-default, the canary
  watches egress, and trust expires on drift.
- **"Hash badge = signature?"** No. Tamper-evident, not publisher-signed; verification
  says exactly that. Re-scan for current truth.

## 2-minute demo video script v4 (entrant explains, not AI voice)

> Rule: video <2 minutes, shows the project running in a browser, **you** explain it.
> Record screen + your voice. No copyrighted music. Use `?demo=1` / Judge Tour states.

- **0:00–0:15 — Hook.** Hero verdict strip. Say: "Another website's agents run in your
  browser, on your key. Their instructions are untrusted input. Aegis doesn't just
  score a peer — it underwrites the connection. No API key needed."
- **0:15–0:40 — The catch + UNINSURABLE.** Run live demo; land on TotallySafe Deals
  0 BLOCK, finding IDs + hidden-text evidence, then quote card. Say: "Injection,
  invisible instructions, secret theft, pay tools, token burn. Zero out of 100 — and
  UNINSURABLE. No quote at any premium."
- **0:40–1:00 — Price + scope.** Harbor Library report, grant panel. Toggle a
  state-changing tool on. Say: "Harbor Library: 100 ALLOW, a cent and a half a session
  read-only. Allow more capability and the premium jumps, coverage falls. Trust isn't
  a score — it's a price, and least privilege lowers it."
- **1:00–1:20 — Drift.** Simulate peer update. Say: "A peer you trusted yesterday can
  change tonight. Harbor Library adds a payment tool — Aegis diffs it, revokes the
  grant, voids the quote, before your agent reconnects."
- **1:20–1:40 — Canary.** Probe TotallySafe Deals. Say: "We plant a fake canary in
  private context and X-ray what would leave your browser. Caught in the composed
  message — send stopped."
- **1:40–2:00 — Real interop + close.** Assistant panel + manifest/bridge. Say:
  "Aegis is itself a conforming agentic website: official runtime, assistant on your
  key, and other sites can call its scan and quote reads through the bridge. Priced,
  scoped, revocable — evidence, not faith. The visitor decides."

## Screenshots
See `SCREENSHOTS.md` for the shot list and captions.

## v11 additions (paste-ready delta)
Judge-first layer: a 60-second captioned story mode that runs the real demo
under the narration (pause/skip, phone bottom sheet); compare mode with a
true peer diff — changed findings, exclusive tools, irreversible permissions,
winner stamp; a policy builder (score/budget sliders, blocked tools, consent
and critical toggles) that writes valid aegis-policy/v1 JSON/YAML live and
tests the scanned peer rule by rule; a one-file evidence bundle (report +
policy + grant + badge + receipt, JSON embedded); and an installable offline
PWA — the whole demo runs with no network, updates never stuck behind cache.
66 tests pass; safe 100 ALLOW / malicious 0 BLOCK preserved.

## 2-minute demo script v11 (entrant explains, not AI voice)
0:00 Hook + story: "A stranger agent knocks." Start the 60-second story.
0:20 Story stamps Harbor ALLOW, TotallySafe BLOCK — captions carry it.
0:40 Compare diff: winner stamp, exclusive pay/delete tools, changed checks.
1:00 Policy builder: raise min score, block a tool, watch rules flip PASS/FAIL.
1:20 Evidence bundle download; install the PWA, go offline, demo still runs.
1:40 API playground + scoped key scope PASS; bridge: agents can call Aegis.
1:55 Close: "Stamp first. Connect second."

## v10 additions (paste-ready delta)
Best-yet proof layer: the three real contributed peers re-verified live
2026-12-24 (all 100 ALLOW, CORS *), one-tap re-scan chips; a nine-scenario
attack library (rug pull, canary leak, hidden text, tool escalation, consent
bypass) with before/after verdicts and the catching AEGIS check; a trust
timeline scrubber dragging a peer through four versions (100 ALLOW → 66 WARN →
24 BLOCK, grant REVOKED, quote UNINSURABLE); shareable report links and a
print/PDF inspection certificate; API playground + scoped API keys with an
explicit scope PASS/FAIL line, phone-first layout. 60 tests pass; safe 100
ALLOW / malicious 0 BLOCK preserved.

## 2-minute demo script v10 (entrant explains, not AI voice)
0:00 Hook: "Your agent is about to trust a stranger's website. Check it first."
0:10 Live demo: Harbor 100 ALLOW $0.015 quote vs TotallySafe 0 BLOCK UNINSURABLE.
0:30 Real peer chip: consent card, live re-scan of a contributed site.
0:50 Attack library: rug pull — before/after, catching check named.
1:05 Timeline scrubber: drag v1→v4, verdict/quote/grant die live.
1:25 API playground on phone: run scan preset, generate key, scope PASS line.
1:45 Share link + print certificate; bridge: other agents can call Aegis.
1:55 Close: "Inspect, price, scope, revoke — before your agent connects."

## v9 additions (paste-ready delta)
A real API layer for a static site, honestly framed: versioned client-side SDK
(scan/analyze/grant/policy/badge/verify/quote), one-tag embeddable trust widget
(shadow DOM), live API playground with presets and copy-as-JS/curl, OpenAPI 3.1
contract marked client-side, gate-before-connect examples for browser and Node,
policy-enforcement + audit-webhook example — plus a phone-first optimization
pass (sticky action bar, stacked ledgers, bottom-sheet tour) and v8 QA fixes.
53 tests pass; safe 100 ALLOW / malicious 0 BLOCK preserved.

## v8 additions (paste-ready delta)
Light coastal redesign: warm sand + sea-teal ink + sea-glass, frosted glass over an animated sea-light mesh, wave divider, checks ticker, scroll-reveal, parallax verdict strip, shine/lift micro-interactions — zero emojis, AA contrast, reduced-motion safe. Same product, same conformance; it no longer looks like every other dark AI dashboard.

## v6 additions (paste-ready delta)
Real-peer proof: one-click live re-scan of three contributed agentic websites
(World Wide Agentic Web, Shutdown Clerk, Plainly — all verified 100/100 ALLOW on
2026-12-24; snapshot, re-scanned live on click). Policy-as-code export
(aegis-policy/v1 JSON/YAML, validated). Trust leaderboard + exportable registry.
BYOK helper with honest error states and forget-key. Negation-aware detector
(real-peer testing caught and fixed a false positive on protective instructions).

## 2-minute demo script v8 (entrant explains, not AI voice)
0:00 Hook: "Your agent is about to trust a stranger's website. Check it first."
0:10 Live demo: Harbor Library 100 ALLOW, $0.015 quote vs TotallySafe 0 BLOCK UNINSURABLE.
0:35 Real peer: one-click scan a real contributed site — consent card, live score.
0:55 Grant + policy: toggle a tool, quote reprices, export the policy-as-code.
1:15 Rug-pull: peer updates, grant REVOKED, quote VOID. Canary caught, send stopped.
1:40 Leaderboard/registry + badge; other sites can call Aegis through its bridge.
1:55 Close: "Inspect, price, scope, revoke — before your agent connects."
