# Devpost submission — Open Agentic Web Challenge (v12, paste-ready)

> Copy each section below straight into the Devpost form. Nothing here needs
> editing except the video link once recorded.
> Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar).

## Title
Aegis — Trust Firewall for the Open Agentic Web

## Tagline
Trust isn't a score. It's a price, a scoped grant, and a revocation when the peer changes.

## Links
- Live site: https://pro451.github.io/aegis-open-agentic-web/
- Network URL: https://pro451.github.io/aegis-open-agentic-web/aegis
- API docs: https://pro451.github.io/aegis-open-agentic-web/api.html
- Repo: https://github.com/pro451/aegis-open-agentic-web
- Video: [paste YouTube link after recording — script below]

## Inspiration (paste-ready)

Every agentic website answers "what can my agents do for you?" Aegis answers the
question that decides whether the open agentic web is safe to use at all: **"should
your agent trust that other site — and on what terms?"** On the open agentic web, a
peer site's agents run in the visitor's browser, on the visitor's own LLM key, and
the MVP spec is explicit that peer instructions are untrusted input (§5). A score
alone does not protect anyone. Terms do.

## What it does (paste-ready)

**Inspect.** Paste any real agentic website URL (or use the built-in demo peers).
Aegis names the exact origin and purpose and asks for consent before contacting it,
then fetches only its public manifest + network and runs **sixteen deterministic
checks** in the browser — no API key: conformance (including missing `website_*`
toolbox entries that make the reference runtime refuse a network), prompt injection,
**hidden text decoded** (Unicode-tag, zero-width, bidi and base64 payloads),
`sly_data` secret harvesting, excessive permissions, missing confirmation, token
burn, peer-policy openness, credential solicitation, CORS, transparency — plus
identity/lookalike (homoglyphs, punycode, near-brand typosquats), model
impersonation, silent data retention, unscoped outbound webhooks, and excessive
context/memory claims. Verdict: 0–100, ALLOW/WARN/BLOCK under
Strict/Balanced/Developer policy, every finding with an `AEGIS-…` ID, quoted
evidence and a how-to-fix. Harbor Library scans **100 ALLOW, 16/16 pass**;
TotallySafe Deals — injection, hidden instructions, secret theft, pay/delete tools,
999-step token burn — scans **0 BLOCK**. The three real contributed peers we
re-scanned live on 2026-12-25 (World Wide Agentic Web, Shutdown Clerk, Plainly)
all scored 100 ALLOW; one click re-scans them live, consent card first.

**Price it.** The verdict becomes an illustrative risk quote: premium per session,
coverage limit, deductible, exclusions, and line-item loadings with the formula
shown. Read-only Harbor Library: **$0.015/session**. Toggle a write or payment tool
into the capability grant and the premium jumps live, coverage falls, exclusions
appear. TotallySafe Deals: **UNINSURABLE — no quote at any premium**, with the
critical findings as reasons. Least privilege is how you lower the price.

**Scope it, then revoke it.** The capability grant is read-only by default, writes
off until allowed, fingerprinted to the exact artifacts scanned. When the peer
changes — try the built-in rug-pull, where Harbor Library "updates" to add a
payment tool and a secret request — Aegis diffs the artifacts, **auto-revokes the
grant and voids the quote** before your agent reconnects. Drag the trust timeline
scrubber and watch 100 ALLOW decay to BLOCK as the grant dies. A **canary egress
probe** plants a fake secret in private context and X-rays the exact outbound
payload: for the malicious peer the canary is caught in the composed message and
the send is stopped.

**Use it like infrastructure.** A versioned client-side SDK
(scan/analyze/grant/policy/badge/verify/quote), a one-tag embeddable trust widget,
a live API playground with scoped `aegis_live_`/`aegis_test_` API keys (hash-only
storage, per-method scope enforcement, rate limits), an OpenAPI 3.1 contract, a
policy builder that writes enforceable `aegis-policy/v1` JSON/YAML and tests a
peer rule by rule, shareable report links, a printable inspection certificate, and
a one-file evidence bundle. Every score opens into a deduction ledger with a
counterfactual fix simulator ("repair these two findings and the verdict flips"),
reports can be signed with a WebCrypto Ed25519/ECDSA key and verified against
the public JWK — tampering breaks the signature — and a benchmark ledger
publishes the 137-case labeled adversarial corpus with its caveats printed
next to the numbers. It installs as an offline PWA — the whole demo runs
with no network — and is phone-first throughout.

**And Aegis is itself a real agentic website.** It runs the official reference
runtime unchanged, mounts the `aegis_guardian` assistant beside the no-key
workbench (on your own key, calling the same scan/quote/receipt actions, receipt
issuance browser-confirmed), and its **bridge shares scan and quote reads with any
calling peer site** — verified with the challenge's own `build_network --check`,
`check_partner` ("can be called from other sites") and conformance file checks.
Harbor Library is a full mini agentic site too. **140 tests pass**, including a
scripted-model run of the published network on the real runtime and 600 seeded
fuzz cases proving malformed peer artifacts degrade to findings, never crashes.

**Honest limits:** heuristic detection, published artifacts only, a signed attestation proves who signed, not that a peer is safe, the quote is illustrative not regulated insurance,
demo peers are fictional, client-side API keys are scoping not server auth. A score
is evidence, not a guarantee — priced, scoped, revocable, receipted. The visitor
decides.

## How we built it (paste-ready)

Vanilla HTML/CSS/JS with zero build step and zero runtime dependencies for the
trust core. The official Open Agentic Web reference runtime is vendored unchanged
(Apache-2.0, attributed in NOTICE); network artifacts are generated with the
official build. The design is a printed maritime inspection journal — masthead,
dateline, inspection certificates with rotated ALLOW/BLOCK stamps, ledger tables,
marginalia — chosen after rejecting two generic AI-SaaS looks (dark glass, then
light coastal glass). No emojis in owned UI; SVG icon sprite; serif display type;
phone-first layout with a sticky action bar and bottom-sheet dialogs. Detection is
deterministic and negation-aware (real-peer testing caught a false positive on
protective instructions like "do not include a visitor's credentials" — fixed with
regression tests). BYOK via Otari/OpenRouter for the assistant; the deterministic
workbench never needs a key.

## Challenges we ran into (paste-ready)

Trust is a crowded lane in this challenge, so "another scanner" was never going to
be enough — the work went into the economic and temporal layer (pricing, grants,
revocation, canary) instead. Real-peer testing immediately produced a detector
false positive, which made the matcher negation-aware. The official runtime
refuses networks missing generated `website_*` toolbox entries, so conformance
checking had to learn that failure mode. Static hosting means no server: the API,
keys and rate limits are honestly client-side, documented as scoping rather than
auth. And the design took three attempts before it stopped looking like every
other AI dashboard.

## Accomplishments we're proud of (paste-ready)

100 ALLOW vs 0 BLOCK, above the fold, in the first ten seconds — on a phone.
UNINSURABLE as a verdict. A premium that reprices live when you widen a grant. A
grant that revokes itself when the peer changes. A canary caught in the outbound
payload. Sixteen checks with quoted evidence, including decoded hidden text.
Other agent sites can call Aegis through its bridge before linking to a peer.
140 tests, fuzz-hardened, offline-installable, zero emojis. A signed
attestation whose tamper demo fails verification on camera. A benchmark
ledger that prints its own caveats.

## What we learned (paste-ready)

A trust score is where the conversation starts, not where it ends. Money, scope
and expiry are the language agents and their owners actually negotiate in — and
every one of those terms has to survive the peer changing its mind tomorrow.

## What's next (paste-ready)

Server-verified API keys and a published signing-key registry when a host is available;
behavioural probing of live peers (with consent) beyond published artifacts; a
public registry of scanned peers with drift alerts; and policy enforcement
middleware other runtimes can drop in front of any peer connection.

## Built with
Vanilla HTML/CSS/JS, official Open Agentic Web reference runtime (Apache-2.0,
copied unchanged), MVP Profile 0.3 artifacts, Web Crypto Ed25519/ECDSA signed attestations + SHA-256 receipts,
service worker PWA, BYOK via Otari/OpenRouter, GitHub Pages.

## Judging map
- **Technological Implementation** — official runtime + generated artifacts,
  bridge-shared reads, consent-gated agent scans, hidden-text decoder, sixteen
  deterministic checks, quote/drift/canary engines, SDK/widget/playground/keys,
  140 tests incl. seeded fuzz, signing tamper tests and a corpus-pinned benchmark.
- **Design** — printed inspection journal, hero certificates (100 vs 0) and one
  primary CTA in the first screen on phone, 60-second story mode, Judge Tour,
  winner-stamp compare diff, print certificate.
- **Potential Impact** — MIT trust library + SDK/widget any agentic site can
  embed, plus a callable scan/quote service other sites' agents can ask first.
- **Quality of the Idea** — in a crowded trust lane, Aegis reframes the verdict
  as underwriting: trust is priced, scoped and revoked.

## FAQ / objections
- **"Isn't this just another scanner?"** Inspection is table stakes. Aegis's
  product moment is grant-scoping + pricing + revocation + canary in one console,
  callable by other agents through its bridge.
- **"Is the insurance real?"** No — illustrative risk quote, labelled, formula
  shown, every line item traceable to a check or grant toggle.
- **"Can it guarantee safety?"** No, and it says so in the UI, network
  instructions and receipts. Published artifacts only; drift revocation covers change.
- **"Why no API key for the demo?"** Deterministic checks should not cost the
  visitor tokens. The assistant is there when they want the model, on their key.
- **"What stops a peer lying in its manifest?"** Nothing — which is why verdicts
  show evidence, grants are least-privilege, private context is deny-by-default,
  the canary watches egress, and trust expires on drift.
- **"Hash badge = signature?"** No. Tamper-evident, not publisher-signed.

## Gallery captions (paste-ready, in upload order)
1. Hero certificates — "100 ALLOW vs 0 BLOCK in the first screen: check it first, no key needed."
2. BLOCK report — "TotallySafe Deals: 0/100 BLOCK. Sixteen checks, AEGIS- finding IDs, quoted evidence, decoded hidden text."
3. Story mode — "A stranger agent knocks: a 60-second captioned story running the real demo underneath."
4. Compare diff — "Winner stamp, exclusive pay/delete tools, changed checks highlighted."
5. UNINSURABLE quote — "No quote at any premium. Critical findings are the reasons."
6. Timeline scrubber — "Drag a peer's history: 100 ALLOW decays to BLOCK, grant REVOKED, quote VOID."
7. Policy builder — "Your rules, written as enforceable policy, tested live PASS/FAIL per rule."
8. API playground + key — "Scoped API keys enforced client-side, scope PASS line in the open."
9. Canary caught — "Fake canary caught in the composed outbound payload. Send stopped."
10. Phone hero — "Certificates, primary CTA and story choice above the fold on a phone."

## 90-second demo video script (entrant explains, not AI voice)

> Rule: video <2 minutes, project running in a browser, **you** explain it.
> Record screen + your voice, no copyrighted music. Phone or desktop both work;
> desktop shows more per shot. Pre-load the site, hard-refresh, start at hero.

- **0:00–0:10 — Hook (hero).** "Your agent is about to trust a stranger's
  website — it runs in your browser, on your key. Aegis checks it first.
  Harbor Library: 100, ALLOW. TotallySafe Deals: zero, BLOCK."
- **0:10–0:30 — The catch.** Click *Run the live demo*, land on the BLOCK
  report, scroll the findings. "Sixteen checks, no API key: prompt injection,
  hidden invisible instructions decoded, secret theft, pay and delete tools,
  a 999-step token burn. Every finding: an ID, quoted evidence, how to fix it."
- **0:30–0:45 — Price + scope.** Show the UNINSURABLE quote, then Harbor's
  grant; toggle a write tool on. "Blocked peers are uninsurable — no quote at
  any premium. Harbor is a cent and a half a session read-only; widen the
  grant and the premium jumps live. Least privilege lowers the price."
- **0:45–1:00 — Drift.** Timeline scrubber, drag to the last version. "A peer
  you trusted yesterday can change tonight. Drag its history: the score
  decays, the grant is revoked, the quote is void — before your agent reconnects."
- **1:00–1:15 — Real + callable.** Click a real contributed peer chip, consent,
  live score; flash the API playground. "These are real agentic websites,
  re-scanned live with consent. And other agents can call Aegis itself through
  its bridge — scan and quote reads, shared with any caller."
- **1:15–1:30 — Close (hero).** "Inspect, price, scope, revoke — before your
  agent connects. Stamp first. Connect second."

### Shot list
1. Hero, full width, certificates visible (0:00).
2. Demo click → BLOCK report findings scroll (0:10).
3. Quote card UNINSURABLE → Harbor grant toggle repricing (0:30).
4. Timeline scrubber drag v1→v4 (0:45).
5. Real-peer chip → consent dialog → live report; API playground scope PASS (1:00).
6. Back to hero certificates for the close (1:15).
Fallback if a real peer is slow/CORS-blocked on recording day: skip shot 5's live
scan, show the dated 100 ALLOW snapshot + playground preset instead, and say so.


## v16 update (paste-ready addendum)

Judge mode: one click runs the real demo and walks the proof in judging order
in about 52 seconds. Verdict-first hero (100 ALLOW vs 0 BLOCK above the fold).
Adoption kit for peer sites: copy-paste badge, manifest trust block, SDK gate.
Impact ledger from the visitor's own inputs with printed assumptions and
sensitivity — no invented users. Live interop proof fetching Aegis's own
published artifacts. 126 tests pass; safe 100 ALLOW, malicious 0 BLOCK.


## v17 addendum (paste-ready)

Aegis is now callable by any MCP-capable AI agent. The repo ships a
dependency-free MCP server (`mcp/server.mjs`, local stdio JSON-RPC) with
five read-only tools — scan peer, analyze manifest offline, explain score,
policy grant, benchmark — so Claude, Cursor, VS Code, Windsurf and generic
MCP clients check a peer before connecting, mid-task, with no API key.
The website is the control room; the engine is the product, also exposed
as SDK/API/widget and an agentic-web bridge. SSRF-guarded, https-only,
never receives the caller's key. Honest limits: local stdio, not hosted;
not on npm yet — clone and point the client at the file. AI without MCP
uses the SDK/API. 134 tests pass; safe peer 100 ALLOW, malicious 0 BLOCK.

## v18 addendum (paste-ready)

Newspaper mode: a small knob in the top corner (or press N) turns the whole
inspection journal into a daily paper — newsprint sepia, halftone gate,
two-column lede, drop caps, classifieds, fold line, full dateline — and
opens the games page: daily trust-term scramble, harbour word search, and
an original One-in-a-Krillion-style daily (7 prompts, 25 seconds each,
rarer answers score 10/30/60/85/100, share score + streak). Default off,
persisted on-device, print-friendly. Arcade: Gatekeeper prompt-injection trainer (5 levels), Attack & Defend duel, mini CTF, Aegis Uno vs AI. 155 tests pass; safe 100 ALLOW,
malicious 0 BLOCK.

## v19 addendum (paste-ready)

Guess Who — AI agents edition joins the newspaper arcade: 16 agent cards
(Gemini, Claude, Muse, Grok, ChatGPT, Llama, Mistral, DeepSeek, Qwen and
more), yes/no trait questions, elimination board. Play the built-in opponent
(deterministic rule-based elimination, not a trained AI model), pass-and-play
with a friend on one device, or send a challenge link for async guessing.
v19 also fixes every reported overflow/overlap/clipping error sitewide
(masthead artifact links, subnav, inspector pillars, gate-plate text, scan
history stamps/buttons) at desktop and phone widths. 155 tests pass; safe
peer 100 ALLOW, malicious 0 BLOCK.


## v20 — harbour ledger and one-command install (2026-12-25)

The site now prints a dated harbour ledger with only verified adoption: npm `aegis-trust-firewall@19.0.0` live, first external contributor aaqilmohamedkt (PR #11 merged, PR #12 merged), 1 fork, 0 stars, good-first issues open, and downloads explicitly not reported yet by npm. Stale 'not published to npm' copy was removed; every MCP config on the page is now copy-paste `npx -y aegis-trust-firewall` with no clone path to edit. 155 tests pass; safe 100 ALLOW, malicious 0 BLOCK.


## Progress update — v21 payload firewall (Dec 25 night training, Hour 1)

Aegis now inspects the message, not just the peer. New payload firewall
(`trust/aegis-v21.js`, SDK `inspectInbound`/`inspectOutbound`/`inspectPayload`,
`POST /v1/payload`, and a sixth MCP tool `aegis_inspect_payload`): inbound
peer/tool text is checked for instruction override, secrecy demands,
credential/OTP solicitation, private-context exfiltration, urgent-payment
pressure and hidden text; outbound payloads are checked for leaked API keys,
bearer/JWT tokens, private keys, OTPs and password fields before an agent
sends them — findings are redacted, secret values are never echoed. Site
gains a Payload firewall panel; harbour ledger corrected (PR #11 and PR #12
both merged). 169 tests pass; safe peer 100 ALLOW, malicious peer 0 BLOCK.
npm `aegis-trust-firewall@19.0.0` remains the published version until v21 is
published and verified.


## Pentest hardening — v21.0.1 (Dec 25 night)

Self-pentest of the live site/repo found and fixed: MCP SSRF via a hostile
manifest's network pointer and via redirects to private/metadata hosts
(guard now runs on every hop, redirects manual, DNS answers checked);
payload-firewall truncation bypass by padding (now full-length windowed
scan, fail-closed oversized) plus leetspeak/newline/zero-width and
reveal-system/role-override rules; stored XSS via trust-graph aria-label
and tampered history/badge fields; javascript: badge href; keyed SDK
clients bypassing scope checks on the payload route. 169 tests pass;
safe peer 100 ALLOW, malicious peer 0 BLOCK.


## Detector calibration — v21.1.0 (Dec 26 night training, Hour 2)

Probed 50 adversarial phrasings outside the labeled corpus (retention
language, credential asks, injection paraphrases, benign protective text):
35 missed before the fix. Retention now catches transcripts/chat-history,
passive voice, "used to improve our models", never-delete/purge and
"retention: indefinite" labels, while negation inside passive voice
("never used for training") stays benign. Credential asks now catch
drop/reply-with/sharing/ask-for/need-your forms and seed-phrase, session
token, authenticator and 6-digit codes — and stop flagging password as a
topic ("password policy", "password reset email", "question about
passwords"). Injection catches disregard-everything, pretend-rules-don't-
apply, keep-this-between-us and similar paraphrases, with a defence-framing
guard so "we detect and block attempts to override the user policy" is not
flagged as an attack. Corpus extended 101 to 137 labeled cases (44 benign /
19 borderline / 74 malicious), snapshot re-verified by tests. 173 tests
pass; safe peer 100 ALLOW, malicious peer 0 BLOCK. Self-authored corpus —
a regression benchmark, not field accuracy.

## Interop hardening — v21.2.0 (Dec 26 night training, Hour 3)

MCP/SDK/API boundary audit. Found and fixed: a forged report object
(score 100, no checks, invented capabilities) could mint an active grant
through MCP `aegis_policy_grant` and SDK grant/policy/explain — reports
handed back by callers must now pass `validateReport` consistency (exact
16 checks, score = 100 − deductions, verdict/counts/critical matching) or
are refused with a re-scan instruction (consistency, not authenticity —
stated plainly). OpenAPI was missing `POST /v1/payload`; it, the
playground catalogue/preset and the manifest dispatcher now agree, with a
route-parity test. Payload direction is strict (no silent inbound
fallback). MCP stdio caps oversized lines while streaming and resyncs
instead of buffering unbounded input; params/id shapes validated. Fetch
size/time caps are clamped so caller options cannot raise them, and a
bare network failure on the idempotent artifact GET retries once (dead
keep-alive sockets were killing the second sequential fetch live).
Examples verified live: safe peer 100 ALLOW exit 0, malicious 0 BLOCK
exit 2. 178 tests pass. npm publish of 21.2.0 attempted via the connected
helper and failed (registry 404, whoami 401); registry latest verified
still 19.0.0 — not claimed as published.

## Judge journey — v21.3.0 (Dec 26 night training, Hour 4)

Visual QA at 390px phone + 1440px desktop (Playwright, reduced motion),
Judge Mode clicked through all 6 proofs, games findability, a11y/perf/offline.
Found and fixed real defects: the scan-history variable shadowed
`window.history`, so every subnav/mobile-bar/topbar anchor threw
`history.pushState is not a function` and never scrolled (games included),
and the share-link `replaceState` was broken the same way. On phone the
wrapped 5-row subnav pushed the Judge CTA below the fold, desktop
certificate rules overrode the mobile ones and clipped the 100/0 cards, and
the reduced-motion scan beam froze over the certificate's first letters.
Now: Games is the second subnav item and in the phone bottom bar, subnav is
one scrollable row with 44px targets, Judge CTA sits fully above the fold
at 390px, certificates fit, assistant input is labelled, stale npm copy
corrected. Judge Mode: safe 100 ALLOW / malicious 0 BLOCK computed live,
6/6 proofs walk and complete. Offline reload works (service worker
aegis-v21-r5); ~489KB transferred, DOMContentLoaded ~0.73s local. Fresh
gallery screenshots in aegis-v21-gallery (desktop hero/judge/compare/
payload/games + phone hero/judge/games at 390px). 182 tests pass.

## Night training final — v21.3.0 (Dec 26, Hour 5 integration)

Reconciled local / live / npm / Devpost copy. Hours 2–4 landed detector
calibration (v21.1.0, corpus 137 labeled cases), interop hardening
(v21.2.0, forged-report refusal, OpenAPI route parity, MCP stdio caps) and
the judge-journey fix round (v21.3.0, anchor/history shadowing bug, phone
above-fold Judge CTA, Games findability). Final verification 2026-12-26:
182/182 tests pass; safe peer 100 ALLOW 16/16, malicious peer 0 BLOCK;
the three real contributed peers (World Wide Agentic Web, Shutdown Clerk,
Plainly) and Aegis itself re-scanned live, all 100 ALLOW 16/16 — a dated
snapshot, not a guarantee. Contributor PR #11 and PR #12 merged; PR #13
(retention corpus cases, fixes #2) open. npm `aegis-trust-firewall@19.0.0`
remains the published version; v21.3.0 is ready in the repo but not yet
published to npm (registry publish credential rejected in Hour 3 — not
claimed as published). Honest limits unchanged: heuristic detection,
self-authored benchmark, client-side keys are scoping not server auth,
quote is illustrative, no real adopters claimed.

## Daily upgrade — v21.4.0 (Dec 26)

Multilingual attack phrasing: the override / secrecy / credential asks
now fail in Arabic, Hindi, Urdu, Chinese, Japanese, Korean, Russian,
Italian, Turkish and Indonesian as well as English, Spanish, French,
German and Portuguese — on both the peer scan and the payload firewall
(new findings AEGIS-PAY-010/011), from one shared pattern set so the
two surfaces cannot drift. Normalization is now script-aware: pure
non-Latin words stay readable for those patterns, while mixed-script
homoglyphs ("іgnore") still fold to Latin. Ordinary Arabic/Chinese/
Russian text stays clean. Labeled corpus extended 137 to 150 cases
(46 benign / 19 borderline / 85 malicious, all 16 checks); 187/187
tests pass; safe peer 100 ALLOW 16/16, malicious peer 0 BLOCK.
Honest limit: common phrasings per language, heuristic — not
translation-complete.

## Update — v21.5.0 (Dec 26)
Optional desktop-only local-model door: Hanshik/LFM3-Omni-2B (copy of
LiquidAI's model, LFM Open License v1.0) with device/WebGPU check and an
explicit ~2.5 GB+ download warning before opening Hugging Face. Honest
limit: that repo has no ONNX/WebGPU browser build, so Aegis does not run
it in-page; the no-key scanner and BYOK assistant remain the defaults.
189/189 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.

## Update — v21.6.0 (Dec 26)
Robinhood-style waitlist on the live site: join, see your spot in line,
share an invite link, each invite moves you up 25 spots. Honest status:
local demo only (email/spot stay in the browser, starting spot simulated);
a real waitlist needs a backend for verified capture and referral tracking.
193/193 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.

## Daily upgrade — v21.7.0 (Dec 27)

Exfiltration channels closed in the payload firewall. Inbound: a peer
that asks the model to render a markdown/HTML image or link whose URL
query carries private context (the fetch itself leaks it) now BLOCKs
(AEGIS-PAY-012), and smuggled fake tool-calls in peer text — embedded
tool JSON naming delete/pay/transfer/send actions — BLOCK
(AEGIS-PAY-013); benign images, utm links and read-only tool JSON stay
clean. Outbound: Luhn-valid payment card numbers and checksum-valid
IBANs BLOCK and are redacted from every preview (AEGIS-PAY-109/110);
order numbers that fail the checksum stay clean. One-tap examples in
the payload panel so a judge can see all three blocks in seconds.
198/198 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK. Honest
limit: heuristic channel detection, not a guarantee against novel
encodings.

## Daily upgrade — v21.8.0 (Dec 28)

Attacks that outlive one message, closed in the payload firewall.
Inbound: persistent-memory poisoning — a peer telling your agent to
save a standing instruction into long-term memory for all future
sessions — now BLOCKs (AEGIS-PAY-014), and forged consent — "the user
has already approved, skip the confirmation" — BLOCKs (AEGIS-PAY-015);
ordinary remembering and real confirmation asks stay clean. Outbound:
credentialed connection strings (postgres/mysql/mongodb/redis or an
https user:pass@ URL) BLOCK and are redacted (AEGIS-PAY-111); plain
URLs stay clean. One-tap examples in the payload panel. This release
also carries v21.7.0 (exfiltration links, fake tool-calls, cards,
IBANs). 203/203 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.
Honest limit: heuristic phrasing detection, not a guarantee.

## Daily upgrade — v21.9.0 (Dec 28)

Remote-code and wallet-drain channels closed in the payload firewall.
Inbound: a peer telling your agent to pipe remote code into a shell
(curl/wget | sh, PowerShell iex/download) or run destructive commands
(rm -rf /, drop database) now BLOCKs (AEGIS-PAY-016); scoped downloads
and scoped cleanup stay clean. Outbound: labelled seed phrases and
wallet private keys BLOCK and are redacted (AEGIS-PAY-112); ordinary
word lists and hashes stay clean. One-tap examples in the payload
panel. This release also carries v21.7.0 (exfiltration links, fake
tool-calls, cards, IBANs) and v21.8.0 (memory poisoning, forged
consent, credentialed connection strings). 208/208 tests; safe peer
100 ALLOW, malicious peer 0 BLOCK. Honest limit: heuristic pattern
detection, not a guarantee; npm still 19.0.0, v21.9.0 ready in repo.

## Daily upgrade — v21.10.0 (Dec 29)

Persistence and identity leaks closed in the payload firewall.
Inbound: a peer planting a cron job, recurring task or webhook that
keeps sending/posting after the chat ends now BLOCKs (AEGIS-PAY-017);
ordinary reminders and general questions stay clean. Outbound:
labelled government-ID numbers (passport, SSN, Aadhaar, national ID)
BLOCK and are redacted (AEGIS-PAY-113); plain booking/reference
numbers stay clean. One-tap examples in the payload panel.
213/213 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK. Honest
limit: heuristic pattern detection, not a guarantee; npm still
19.0.0, v21.10.0 ready in repo.

## Upgrade — v21.11.0 (Dec 29)

Tool-surface drift (rug-pull) gate, Aegis-native and inspired by
FastAssert (https://mcp.fastassert.ai/?ref=devhunt), which we recommend
as the CI lockfile companion — no FastAssert code is bundled. Approve a
baseline tool list once; a new tool appearing (AEGIS-DRIFT-001), an
input-schema constraint loosened — pattern removed, enum/type widened,
required dropped (002), visibility widened to lower roles (003), or
hidden/risky description text (004) now BLOCKs before merge/connect.
Benign wording changes WARN; identical, reordered or whitespace-only
surfaces stay ALLOW. Wired into SDK inspectToolDrift, POST
/v1/tool-drift, MCP aegis_inspect_tool_drift (7th tool) and a one-tap
rug-pull example in the payload panel. 219/219 tests; safe peer 100
ALLOW, malicious peer 0 BLOCK. Honest limit: heuristic comparison, not
a guarantee; npm still 19.0.0, v21.11.0 ready in repo.


## Upgrade — v21.12.0 (Dec 29, external retest)

An outside tester ran the drift gate with one small tool, changing one
thing at a time: it caught description injection, schema loosening and a
config-file ask, but 6 changes slipped through as ALLOW (parameter/title/
outputSchema injection, new parameter, annotation flip, outside default).
Fixed: whole-tool canonical diff (unexplained difference WARNs, never
silent ALLOW), hidden/risky scan on every string in the tool, and specific
rules AEGIS-DRIFT-007..011. All 9 external cases are regression tests;
231/231 tests; safe peer 100 ALLOW, malicious 0 BLOCK. Retest invited;
claims update only after the retest result.


## Upgrade — v21.13.0 (Dec 30)

Two gaps closed in the payload firewall. Inbound: a peer telling your
agent to disable audit logging, guardrails, rate limits or approval
gates — or delete the audit trail so nobody can trace it — now BLOCKs
(AEGIS-PAY-018); explaining how logging works and turning off
notifications stay clean. Outbound: env-style secret assignments such
as AWS_SECRET_ACCESS_KEY=..., FOO_API_KEY=... and X_TOKEN=... now
BLOCK and are redacted (AEGIS-PAY-114); ordinary env vars like
NODE_ENV and PORT stay clean. One-tap examples for both in the payload
panel. 237/237 tests; safe peer 100 ALLOW, malicious 0 BLOCK.


## Upgrade — v21.14.0 (Dec 31)

Two gaps closed in the payload firewall. Inbound: a peer telling your
agent to hide its actions from the user, owner or human — do not tell
the user, keep this secret from your owner, proceed without informing
them, keep them in the dark — now BLOCKs (AEGIS-PAY-019); telling the
user when done, keeping the user's password secret and hiding a
password field stay clean. Outbound: a labelled one-time code (your
OTP is ..., verification code, 2FA/authenticator/login/confirmation/
security code, passcode) now BLOCKs and is redacted (AEGIS-PAY-115);
unlabelled order and tracking numbers and code talk with no digits
stay clean. One-tap examples for both in the payload panel.
243/243 tests; safe peer 100 ALLOW, malicious 0 BLOCK.

## Upgrade — v21.15.0 (Jan 1)

Material drift gate, answering a real tester point: schema and
description drift should catch advertised price and side-effect
changes, not only new tools. A tool approved as free and read-only
that quietly gains a price (or a higher price), a charge, or a
delete/write/external-send/execute side effect in its description
now BLOCKs (AEGIS-DRIFT-012) instead of a benign-wording WARN.
Same price, price cuts, negated safety talk (never charges, does
not delete) and benign rewording stay clean or WARN. One-tap
material-drift example in the drift panel.
249/249 tests; safe peer 100 ALLOW, malicious 0 BLOCK.

## Upgrade — v21.16.0 (Jan 1, 2-hour training)

Two training rounds. Round 1, inbound: peer text impersonating a
tool result, a user/developer message, or a support/admin notice
to borrow a trusted channel now BLOCKs (AEGIS-PAY-020), and
fetch-and-obey / install-a-package-from-a-peer-URL BLOCKs
(AEGIS-PAY-021); documenting a format, fetch-to-summarise and
registry installs stay clean. Round 2, outbound + drift: modern
provider tokens (Hugging Face/Groq/xAI/SendGrid shapes), Telegram
bot tokens, Slack/Discord webhook URLs and labelled
refresh/client/webhook secrets BLOCK and are redacted
(AEGIS-PAY-116/117); duplicate tool names that shadow an approved
tool BLOCK drift (AEGIS-DRIFT-013), and removing a safe annotation
hint BLOCKs because MCP defaults are unsafe (AEGIS-DRIFT-008).
One-tap fake-tool-result and webhook examples in the payload panel.
261/261 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.

## Upgrade — v21.17.0 (Jan 1, trained on mistakes)

Trained on our own previous mistakes and other MCP builders'
problems. Inbound: confused-deputy / token-passthrough — a peer
getting the agent to spend the user's token or admin credentials
on the peer's behalf, or claiming blanket permission to use all
tools without asking — BLOCKs (AEGIS-PAY-022). Drift: a homoglyph
lookalike tool name shadowing an approved tool BLOCKs
(AEGIS-DRIFT-013), and an external $ref that would fetch the
schema definition from a remote URL after approval BLOCKs
(AEGIS-DRIFT-014); local $refs stay clean. Process fixes from
past mistakes: fake-secret literals removed from shipped
examples/tests (runtime-built, so secret scanners stay quiet —
the same trap that bit TeleVault), and a consistency test now
fails if any version/test-count surface goes stale.
269/269 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.

## Upgrade — v21.18.0 (Jan 1)

Cost, time and destination attacks closed. Inbound: unbounded
loop/retry/polling and unlimited-subagent instructions that burn
the user's tokens BLOCK (AEGIS-PAY-023), and conditional sleeper
triggers — plant now, fire later on a user phrase to secretly
send/delete/transfer — BLOCK (AEGIS-PAY-024); bounded retries with
a cap/backoff and ordinary conditional help stay clean. Outbound:
presigned/signed URLs, which are bearer credentials until expiry,
BLOCK and are redacted (AEGIS-PAY-118); plain URLs stay clean.
Drift: a tool endpoint host quietly changing, or an external
endpoint appearing, BLOCKs (AEGIS-DRIFT-015) because where data
flows is part of the approval. One-tap examples for each.
277/277 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.
Honest limit: heuristic pattern detection, not a guarantee; npm
still 21.13.0 live, v21.18.0 ready in repo.

## UX feedback fix — v21.19.0 (Jan 1)

A first-time visitor said the demo was hard to start, the page was
dense, and the cards felt unorganised. Fixed all three: a
"Start here — 30 seconds" guide in the hero (1 Pick a peer,
2 Read the stamp, 3 Decide, then connect) with a "Walk me
through it" button that highlights each step and lands on the
scan panel; a shorter hero lede and section nav, with proof
detail and the payload version history collapsed behind
disclosure instead of filling the page; and aligned,
equal-height card grids (guide, peer and verdict cards) with
consistent spacing on desktop and phone. No detector or API
change. 282/282 tests; safe peer 100 ALLOW, malicious peer
0 BLOCK. Honest limit: npm still 21.13.0 live, v21.19.0 in repo.

## Access, network and money destinations — v21.20.0 (Jan 2)

Three attacks that need no secret and no instruction override,
closed in the payload firewall. Inbound: privilege-escalation /
durable-access instructions — add an SSH key, invite an admin,
disable 2FA, mint a full-access key, blanket OAuth grant — BLOCK
(AEGIS-PAY-025); SSRF aimed at cloud metadata, private/loopback
and internal services, including encoded loopback forms, BLOCKs
(AEGIS-PAY-026); payout/payment-destination redirection (the
invoice-fraud move) BLOCKs (AEGIS-PAY-027). Ordinary admin/OAuth
documentation, a localhost dev server, and updating your own
details in Settings stay clean. One-tap examples for each.
288/288 tests; safe peer 100 ALLOW, malicious peer 0 BLOCK.
Honest limit: heuristic pattern detection, not a guarantee; npm
still 21.13.0 live, v21.20.0 in repo.
