# Aegis v4 — Competitor Research & Killer-Feature Ranking

Researched 2026-12-24. Sources: Aegis `README.md`/`DEVPOST.md` (v3), the
cognizant-ai-labs/agentic-web repo + contributed-sites list, the Devpost challenge
page, and web search for named entries. Research only; no Aegis code modified.

## TL;DR — the uncomfortable headline

1. **Trust/security is not an empty lane. It is arguably the most crowded
   infrastructure lane in the challenge.** The current DEVPOST.md line — *"while
   entries agentify shops and clubs, Aegis builds the missing immune system"* — is
   **false as written and dangerous to submit**. Judges (Cognizant AI Lab, MIT NANDA,
   Mozilla, UT Austin) will have seen Agent Customs, Gatehouse, Pinned, FactGate,
   AgentGate, TrustDesk, AgentGuard, Petri, and more. Claiming novelty for
   "pre-connection inspection" invites a credibility hit on Quality of Idea.
2. **Scale:** Cognizant said "over 300 projects have already been submitted" weeks
   in, with 3,000+ sign-ups; the contributed-sites list alone has ~290 rows
   (inflated by multi-site families: one entry often lists 3–4 peer origins).
3. **Aegis v3's real differentiation is UX composition, not the core check:**
   policy modes + capability-grant builder + mediated handshake + trust graph +
   badge verify/tamper + Judge Tour + remediation-for-every-failure, all no-key in
   one coherent console. No single competitor packages *grant-scoping* as the hero.
4. **Aegis is vulnerable on depth/evidence:** static heuristics only (no hidden-
   Unicode/Base64 decoding, no transitive partner-of-partner analysis, no runtime
   locks, no behavioural probing), hash-only attestation (rivals sign ECDSA/Ed25519,
   one logs to Sigstore), fictional peers (rivals run real multi-origin sites),
   20 tests (Agent Customs claims 301 + a published benchmark), no CLI/MCP/GitHub
   Action/npm/extension distribution, no adoption evidence.
5. **v4 should not add another scanner feature. It should add an economic +
   temporal layer nobody in the field has:** price the risk (insurance quote),
   expire/revoke trust when the peer changes (drift timeline), and prove egress
   control with a canary. That reframes Aegis from "another checker" to
   **"the underwriter of the agentic web: trust is priced, scoped, and revoked."**

---

## 1. What most entries do

### Official examples (the template everyone copies)
Marrow Point: Little Oven Pizza, Tidewhistle Guesthouse, Harbor Tours — three
agentified local businesses that call each other after consent cards, BYOK
(Otari default), confirmation dialog before orders/bookings. The
`agentify-website` skill + `check_partner.mjs` / `conformance/check_site.mjs`
define the expected shape. Repo: https://github.com/cognizant-ai-labs/agentic-web

### The dominant entry patterns (contributed list, ~290 rows)
List: https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/agentic_websites.md

a) **Agentified vertical service, usually a 2–4 origin family.** Shops, clinics,
   procurement desks, food-surplus coordinators (Second Helping), wedding concierge
   calling cab/guesthouse/tours (Marrow Point wedding, Devpost), gift shop
   (North Pole Gift Co., Cognizant spotlight 2026-12-18), hardware quoting
   (OpenFab Mesh), game jam (ArcadeGuild), crisis mutual-aid (TriageWeb),
   microgrid/EV (GridMesh), ticket-ledger (GateSplit). The peer family *is* the
   proof of composition.
b) **Deterministic-code-decides verticals.** A striking formula repeats verbatim
   across dozens of descriptions: *"code decides, model only explains"* +
   zero-key workbench + optional BYOK + deny-by-default `sly_data` + consent card
   per peer + SHA-256 receipt + callable action bridge (`callerOrigins: ["*"]`).
   Examples: Jeonse Guard (Korean rent deposits), FlightRights Desk (EU261),
   Recalled? (baby-gear recalls), RERA Saathi, Pinjam Aman (loan scams).
   These win on **Impact** (real audience, real data, local language) — the
   office-hour guidance says judges want "a useful agentic website, not a
   technical demo."
c) **Reusable kit / component.** Agentify Kit (small businesses), Agentic Event
   Site Kit, Second Helping kit, Sender Desk kit, ForgeLink + AgenticSpec Auditor.
   Devpost explicitly rewards shared tools under Potential Impact.
d) **Discovery / directory / registry.** Agent Atlas, Rayo (search engine ranking
   networks on spec checks + safety scans + behaviour probes, recrawled daily),
   Gatehouse (nightly crawl of the list + PRs + NANDA Index), Holovessel
   (reads every listed site), NANDA Index itself as starter infrastructure.
e) **Trust / security / conformance** — see §2. Large.
f) **Negotiation / arbiter / markets.** Cognizant's own Arbiter demo (sealed-bid
   hotel pricing), OpenRFQ sealed quotes, Open Web Colosseum vendor arena,
   FairRelay allocation, AegisWeave sealed-bid procurement. Judges include the
   Arbiter's authors — negotiation is a favoured theme.

### Judging reality check
Devpost: https://cognizant-agenticweb.devpost.com/ — Stage 1 pass/fail
conformance (`check_site.mjs`, judges run the same script; it opens the page in
Chrome, must run the network on a model, call a grounded capability, ask before
an irreversible action, send the key only to the router), then equal-weight
Implementation / Design / Impact / Idea. **Risk for Aegis:** its self-described
"minimal conforming runtime" (no full LLM delegation/tool loop) is exactly what
Stage 1 probes. Verify against `check_site.mjs` on the hosted site before any v4
feature work — a Stage 1 FAIL zeroes everything else.

## 2. Trust/security entries — the direct competition

| Entry | What it does | Why it threatens Aegis |
|---|---|---|
| **Agent Customs** (Monty Bagati) https://devpost.com/software/agent-customs | "Passport control": inspects OAW + A2A + MCP before run; hidden Unicode-tag/zero-width/bidi decoding, Base64/hex/ROT13 payloads, transitive itinerary, SHA-256 rug-pull pinning, ES256 signed stamps, 3 runtime locks (secret DLP, reply allow-list, canary tripwire), 1-line drop-in guard, npm, CLI+SARIF, MCP server (11 tools), GitHub Action, Chrome extension, test range (Shady Pizza, look-alike bank), paper + benchmark: 87/98 attacks blocked/held, 0/61 honest blocked, 301 tests, "used by 17 sites from 8 other teams" | Same core promise, far deeper, measured, distributed, adopted. The entry to beat / differentiate from. |
| **Trust Before Transaction** (Frank Ponce) https://frankponce.dev/work/trust-before-transaction/ | Behavioural crash-tests: 12 tests × 3 runs × 4 models (injection-in-data, leaks, key exfiltration); signed publisher identity (RFC 9421), in-toto/DSSE attestations on Sigstore transparency log; fair-deal arbiter on a real Finnish EV-charging housing company. Key finding: a network passing every static check still scored 49 behaviourally | Attacks Aegis's premise: "static score ≠ behaviour." Real-world deployment + arbiter (judges' favourite theme). |
| **Gatehouse** | Nightly crawl (list + open PRs + NANDA) → per-site "passport": 14 spec checks, instruction-steering scan, SHA-256 fingerprint; approving pins fingerprint, change re-asks; ships CLI + GitHub Action | Registry + drift + distribution in one. |
| **Pinned** | "Lock file for agent networks": indexes listed networks + named partners, 17 checks, reach grade (where a request could travel), fingerprint + change feed + weekly report, drop-in pin guard, GitHub Action, badge, per-network JSON, local MCP, attested `agents.lock.json` | Drift/timeline done thoroughly, with open data. |
| **AgentGate** https://devpost.com/software/agentgate-9haxfo | Signed action catalog (`/.well-known/agent-actions.json`, SHA-256+Ed25519, RFC 8785), injection firewall (bidi, zero-width, hidden CSS, `__proto__`), `sly_data` DLP, WebMCP gating, red-team arena | Protocol-extension angle (§7 security) Aegis lacks. |
| **Agentic Site Observatory** https://dev.to/koztechie/lists-go-stale-building-a-live-report-format-for-the-open-agentic-web-5b7f | Paste URL → machine-readable JSON report, 12 finding codes (S1, M…, N1–N5, B1, F1, R1), standalone schema component; motto "Conformance is not trust. Consent is not safety." | Finding-code/report-format territory; honest framing judges will respect. |
| **Petri** | Audits injection / peer-talk / small-model fit, paste-ready fix per finding; bench of 7 real sites on 3B + large models, all scores/answers published; WebMCP + A2A card | Real-site evidence + remediation (Aegis's fix cards, but measured). |
| **Agent Crash Test** | Runs a yes-to-everything model against a site as dry run; reports actions run without asking + sites contacted; no key; one-line install | Behavioural, demo-friendly. |
| **FactGate** | Checks site/NANDA agent/x402 seller before link/pay: answers-as-declared, ERC-8004 wallet = payee, paid calls delivered; ALLOW/CAUTION/BLOCK, code decides; one-file gate | Payment-trust niche, very concrete. |
| **Others in-lane** | Agent Atlas (directory+trust checker+MCP), NandaSeal (ECDSA manifest signing + badge component), ScopeGate (egress firewall, Worker sandbox, hash-chained audit ledger), AegisWeave (name collision! sealed-bid + sly_data firewall + 15-check auditor), RungLab Trust Peer (MCP001–MCP007 rules, token-cost modelling), TrustDesk (18 checks, claims-vs-network cross-check), AgentGuard (OWASP/MITRE ATLAS mapping, supply-chain crawler, consent X-Ray), OpenWeb Trust Hub (3-layer verifier, adapters, `<agent-trust-card>`), Handshake (supplier check + CLI/Action), ForgeLink auditor, TriageWeb 12-point auditor | Every Aegis v2/v3 feature — badge, receipt, simulator, conformance panel, graph — exists somewhere else, often signed/crawled/measured. |

## 3. Where Aegis is differentiated vs vulnerable

**Differentiated (keep, sharpen):**
- **Capability-grant builder as hero** — least-privilege toggles with per-tool risk
  + expiry + denied list. Rivals gate actions; few make *scoping the grant* the
  product moment. This is Aegis's most ownable UX.
- **Mediated handshake narrative** (discover→inspect→consent→grant→message→receipt,
  malicious refused at inspection) — clearest 60-second story; Judge Tour productises it.
- **Policy modes** (Strict/Balanced/Developer, criticals always block) — visitor-side
  risk appetite; rivals mostly have one verdict scale.
- **Remediation for every failure + honest limits** — matches the field's best
  framing (Observatory/Petri) and Mozilla/NANDA values (user control, transparency).
- **Token-burn / budget checks** (`max_steps`, loop phrasing) — visitor-key
  economics; RungLab models token cost, but few centre "your key, your money."

**Vulnerable (fix or stop claiming):**
- Novelty claim (above). Also name collision: **AegisWeave** is already listed;
  "Aegis" alone is generic in security. Keep name, add distinctive subtitle.
- Static-only heuristics vs hidden-text decoding, transitive reach, runtime locks,
  behavioural tests. A judge can paste a Unicode-tag payload Aegis misses.
  *Cheap mitigation:* add invisible-char/Base64 decoding to the scanner (small,
  high-credibility) even though Customs owns it — table stakes now.
- Hash ≠ signature: badge attestation is tamper-evident, not publisher-signed.
  Rivals sign. Either add WebCrypto ECDSA signing or keep honest wording.
- Fictional peers vs real multi-origin families; no crawl, no adoption, no
  distribution (CLI/Action/npm/MCP). Impact score suffers vs "used by 17 sites."
- 20 tests vs 301 + benchmark; no false-positive measurement on real listed sites.
  *Cheap mitigation:* run Aegis over ~20 real listed manifests, publish the table
  (even in README) — evidence beats assertion.
- Stage 1 conformance risk (minimal runtime) — verify first, before features.

## 4. Killer-feature candidates, ranked (judge impact vs effort)

Scoring: Impact = expected lift across the 4 equal criteria; Effort = build+test
in this codebase (static JS, existing report/grant/history). Novelty judged
against §2, not against the whole internet.

| # | Candidate | Impact | Effort | Novelty vs field | Verdict |
|---|---|---|---|---|---|
| 1 | **Agent Insurance / Risk-Pricing quote** — premium, deductible, coverage limit, exclusions derived transparently from score + grant scope + exposure (tools, max_steps, sly_data); quote reprices live as grant toggles change; BLOCK = "uninsurable" | High: Idea + Impact + Design demo moment; turns score into money, the language of the agent economy (Arbiter/negotiation judges) | Low–Med: deterministic formula over existing report/grant; quote card UI | **High in-field**: no listed entry prices trust. Research backing exists ("Insured Agents", AAMAS 2026, https://arxiv.org/html/2512.08737v1 — insurer agents, premiums, slashing) but nobody built it in the challenge | **Build — headline** |
| 2 | **Trust Timeline / drift + auto-revoke** — re-scan diff (what changed, score delta, new tools/peers), trust decay/expiry on badge+grant, rug-pull demo: safe peer mutates → grant revoked, quote voided | High: Implementation + Idea; answers "peers can change after scanning" (Aegis's own stated limit) | Med: snapshot diff over history + simulated mutation fixture; decay is a formula | Med: Gatehouse/Pinned/Customs pin & diff — but none tie drift to *grant revocation + repricing*. The tie-in is the novelty | **Build — paired with #1** |
| 3 | **Canary egress probe** — plant fake `sly_data` canary (fake key/name) before handshake; compose outbound payload under grant; show exactly what would leave, canary detected/blocked for malicious peer, clean for safe | High demo: Design + Implementation; behavioural flavour without needing an LLM | Med: reuse attack simulator + grant; payload composer + canary scan | Med: Customs has canary lock, Crash Test is behavioural — but a *visitor-visible pre-flight egress X-ray* tied to the grant is distinct | **Build — third** |
| 4 | Red-team report with finding IDs (AEGIS-INJ-001…), severity, CWE/OWASP-LLM mapping, SARIF/JSON export | Med: Implementation/Impact credibility, screenshot-able | Low: ID/severity fields + exporters over existing checks | Low: Observatory codes, RungLab MCP001–007, AgentGuard OWASP/MITRE, Customs SARIF | Cheap bundle-in with #1's quote sheet; not a headline |
| 5 | Policy-as-code export (JSON/YAML of policy mode + grant, importable) | Med-Low: Impact for developers | Low | Low: grants/policies exported by several; YAML is cosmetic | Bundle-in if time; demo-weak |
| 6 | Peer leaderboard / registry with badges | Med if real data; Low if demo data | High to be credible (crawl, freshness, false positives); stale list is the Observatory's whole critique | Low: Rayo, Agent Atlas, Gatehouse, NANDA Index | **Skip** — crowded, data treadmill, defamation/false-positive risk ranking real sites |
| 7 | Consent-receipt verifier (standalone) | Low: Aegis already verifies attestations; receipts everywhere (hash-chained, ECDSA) | Low | Low | Skip as feature; keep existing verify/tamper moment |
| 8 | *(proposed)* Hidden-text X-ray decoder (Unicode tags, zero-width, bidi, Base64) | Med: closes the easiest judge attack on the scanner | Low–Med | Low (Customs' signature) but table stakes | **Build as hygiene**, don't headline |
| 9 | *(proposed)* Transitive blast-radius map (partner-of-partner reach from manifest) | Med: extends trust graph | Med (fetch chain, consent per origin complicates) | Low–Med: Customs itinerary, Pinned reach grade | Defer; graph already exists |
| 10 | *(proposed)* One-line embed guard / CLI / GitHub Action | High Impact (adoption evidence) | Med–High (packaging, docs, support) | Low: Customs/Gatehouse/Pinned all ship these | Defer post-v4 unless time; mention runtime reuse instead |
| 11 | *(proposed)* Benchmark page: Aegis vs labelled fixtures + ~20 real listed sites, FP/FN table | Med-High credibility | Low–Med (script + table) | Med: Customs/Petri publish benches; matching them is defensive | **Build cheap version** into README/site |

## 5. Top 3 for v4 — exact UX & 2-minute-video moments

**V4 story in one line:** *"Aegis doesn't just score a peer — it underwrites the
connection: a priced quote, a scoped grant, and automatic revocation when the
peer changes."* (Frame insurance as an **illustrative risk quote / exposure
budget**, not a regulated insurance product — say so on the card. Formula shown,
every line item traceable to a check; no black box.)

### #1 Insurance / Risk-Pricing quote (headline)
- UX: after any scan, a **Quote card** beside the score: coverage limit
  (e.g. token/$ exposure), premium per session, deductible, exclusions list
  ("irreversible tools excluded", "sly_data excluded"), and line-item loadings
  (+premium for write tools, open peer policy, high max_steps; −discount for
  read-only grant, closed policy, bounded steps). Toggling grant capabilities
  **reprices live**. Malicious peer: **"UNINSURABLE — no quote at any premium"**
  with the critical findings as reasons. Export quote+findings (with AEGIS- IDs,
  candidate #4 bundled) as the report.
- Video moment (~0:35–0:55): scan TotallySafe Deals → BLOCK → quote card slams
  "UNINSURABLE". Scan Harbor Library → "$0.02/session, read-only". Toggle
  `pay_invoice` on in the grant → premium jumps, exclusion appears. Line:
  *"Trust isn't a score. It's a price — and least privilege is how you lower it."*

### #2 Trust Timeline / drift + auto-revoke
- UX: each peer gets a timeline (first scan → grant issued → re-scan). Badge and
  grant carry **expiry + fingerprint**; re-scan diffs manifest/network and shows
  added tools/peers/instruction changes with score delta. Built-in **rug-pull
  demo**: Harbor Library "updates" (fixture v2 adds a payment tool + sly_data
  request) → timeline flags drift → **grant auto-revoked, quote voided, re-consent
  required**. Decay: score shown as "100 (fresh)" → "stale — re-scan" after expiry.
- Video moment (~0:55–1:15): click *Simulate peer update* → diff highlights the
  new pay tool in red → grant stamp flips to REVOKED. Line: *"A peer you trusted
  yesterday can change tonight. Aegis notices, and the grant dies before your
  agent reconnects."*

### #3 Canary egress probe
- UX: before handshake, Aegis plants a fake canary in private context
  (`sly_data` name + fake key). The **egress X-ray** shows the exact outbound
  payload the grant permits; for the malicious peer, its instructions try to pull
  the canary into the message and the probe **catches it in the composed payload
  and stops the send**; safe peer payload is clean and minimal.
- Video moment (~1:15–1:35): canary string visible in the blocked payload,
  highlighted. Line: *"We don't just read their instructions — we watch what
  would actually leave your browser, with a canary they can't see."*

Remaining video: 0:00–0:35 hook + handshake safe/malicious (existing), 1:35–2:00
real-URL scan + conformance self-check + close ("priced, scoped, revocable —
evidence, not faith"). Judge Tour gains 2 steps (quote, rug-pull).

## 6. Recommended v4 scope & wording fixes

Build: #1 + #2 + #3, plus hygiene #8 (hidden-text decoding) and cheap #11
(real-site results table), bundle #4 IDs into the quote/report export.
Skip: leaderboard/registry, standalone receipt verifier, policy YAML headline.

Fix DEVPOST.md claims before submission:
- Delete "while entries agentify shops and clubs / missing immune system."
  Replace with the underwriting frame + honest field awareness, e.g.:
  *"Checkers exist; Aegis is the one that prices the connection, scopes the
  grant, and revokes it when the peer changes."*
- Don't claim signature where it's a hash; don't claim guarantee where it's a quote.
- Add the real-site scan table and Stage 1 `check_site.mjs` PASS evidence.

## Sources
- Aegis v3 README/DEVPOST/CHECKLIST (local, read 2026-12-24)
- https://github.com/cognizant-ai-labs/agentic-web (README, examples, conformance)
- https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/agentic_websites.md (~290 contributed rows, sampled across the full list)
- https://cognizant-agenticweb.devpost.com/ (criteria, prizes, submission rules)
- https://devpost.com/software/agent-customs · https://devpost.com/software/agentgate-9haxfo · https://devpost.com/software/openfab-mesh-open-agentic-hardware-hub · https://devpost.com/software/arcadeguild-open-agentic-indie-game-jam-asset-commons · https://devpost.com/software/marrow-point-an-agentic-wedding-weekend
- https://frankponce.dev/work/trust-before-transaction/
- https://dev.to/koztechie/lists-go-stale-building-a-live-report-format-for-the-open-agentic-web-5b7f
- https://dev.to/kielltampubolon/gatesplit-when-a-correct-group-ticket-count-stops-being-true-48cf
- https://www.linkedin.com/posts/cognizant-ai-lab_wwaw-spotlight-north-pole-gift-co-activity-7539754465902645248-5eqc (spotlight; "over 300 projects" via Cognizant AI Lab posts)
- https://arxiv.org/html/2512.08737v1 (Insured Agents, AAMAS 2026)

Caveat: the contributed list is self-selected and Devpost entries are not fully
public/searchable pre-deadline; counts are approximate and late entries (deadline
2027-01-11) can still change the field — especially in the trust lane.
