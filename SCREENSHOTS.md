# Aegis v14 — final screenshot list (Devpost gallery order)

Capture after v14 deploy: desktop 1440x900, phone 390x844. Hard-refresh first,
wait for animations (or emulate reduced motion). Never screenshot an empty
API-key field. Captions are paste-ready in DEVPOST.md (Gallery captions).

| # | Shot | How to get it |
|---|---|---|
| 1 | Hero + inspection gate | Load `/` — oversized headline, gate plate, CTA + 100 vs 0 certificates |
| 2 | BLOCK report | Run live demo -> TotallySafe report, findings visible |
| 3 | Story mode | Begin the story, scene 4-5 caption bar |
| 4 | Compare diff | After demo, comparison panel winner stamp |
| 5 | UNINSURABLE quote | Malicious scan -> grant/quote card |
| 6 | Timeline scrubber | Drift panel -> drag to v4 (BLOCK, REVOKED) |
| 7 | Policy builder | Malicious scan -> builder PASS/FAIL rules |
| 8 | API playground + key | Generate test key -> use -> run scan preset, scope PASS |
| 9 | Canary caught | Canary panel -> probe TotallySafe Deals |
| 10 | Phone hero | 390x844 load, certificates + CTA above fold |
| 11 | Deduction ledger | Malicious scan -> Why this score, tick two fixes, projection visible |
| 12 | Signed attestation | Sign report -> verify valid -> tamper demo invalid |
| 13 | Benchmark ledger | Benchmark panel stats + coverage heat matrix + caveats |
| 14 | Chapter opener + pull quote | Scroll to a chapter rule / pull quote, ink ticker in frame |

---
## Archive shot lists (v11 and earlier)

# Aegis v11 — screenshot shot list & captions

Capture at 1440×900 and 390×844 after deploying v8 (visual verification was not
possible in the build environment — Chrome startup is policy-blocked there).
Use `?demo=1` for report states; wait for feed animation (or emulate reduced motion).
Do not screenshot an empty API-key field.

| # | Shot | How to get it | Caption |
|---|---|---|---|
| 1 | Hero + verdict strip | Load `/` | "100 ALLOW vs 0 BLOCK in the printed inspection journal — check it first, no key needed." |
| 2 | BLOCK report (money shot) | `?demo=1`, scroll to report | "TotallySafe Deals: 0/100 BLOCK. AEGIS- finding IDs, quoted evidence, how-to-fix — including decoded hidden text." |
| 3 | UNINSURABLE quote | Malicious scan → grant panel quote card | "No quote at any premium. Critical findings are the reasons." |
| 4 | Live repricing | Safe scan → toggle a write/irreversible grant tool | "Least privilege is how you lower the premium: toggling capability reprices the quote live." |
| 5 | Compare 100 vs 0 | After demo, compare panel | "Same checks, same browser: one peer earns a scoped connection, the other is blocked at inspection." |
| 6 | Drift revocation | Trust timeline → Simulate peer update | "The peer changed overnight: diff shown, grant REVOKED, quote VOID, re-consent required." |
| 7 | Canary caught | Canary panel → Probe TotallySafe Deals | "Fake canary caught in the composed outbound payload. Send stopped; nothing left the browser." |
| 8 | Handshake blocked | Handshake with TotallySafe Deals | "Mediated composition: refused at inspection — no grant, no message, no key exposure." |
| 9 | Assistant + bridge | Ask aegis_guardian panel (sample queries visible) | "The real aegis network on your key; other sites can call its scan/quote reads through the bridge." |
| 10 | Mobile hero | 390×844 load | "Verdict strip and demo run cleanly on a phone." |

Devpost gallery order: 1, 2, 3, 4, 6, 7 (then 5, 9 if more slots).

| 11 | Real peer scan | Scan a real peer → consent → report | "Not just demos: live re-scan of a real contributed agentic website." |
| 12 | Policy-as-code | Safe scan → grant panel policy JSON/YAML | "The decision as enforceable policy another runtime can consume." |
| 13 | Leaderboard | Leaderboard panel after demo + a real scan | "Registry of scanned peers with badges, exportable as JSON." |
| 14 | Mobile verdict strip | 390×844 load | "100 vs 0 side by side above the CTAs, even on a phone." |

Capture steps: deploy v8 → hard-refresh → `?demo=1` → wait 2s → capture 1440×900;
then 390×844 for shots 10/14; real-peer shot needs network + consent click.

## v10 shots (add to gallery)
| # | Shot | How | Caption |
|---|---|---|---|
| 15 | Attack library | Simulator → Rug pull | "Nine named attacks, before/after verdict, catching check named." |
| 16 | Timeline scrubber v4 | Timeline → Load history → drag to v4 | "Drag a peer's history: 100 ALLOW to 24 BLOCK, grant REVOKED." |
| 17 | API playground + scope PASS | API panel → generate key → use → run scan preset | "Scoped API keys, enforced client-side, PASS line shown." |
| 18 | Shared report | Copy shareable link → open it | "Shareable inspection summary in the URL hash." |
| 19 | Print certificate | Print/PDF from badge panel | "The inspection certificate, printable." |
| 20 | Phone API | 390x844, #api-panel | "Playground and keys, phone-first." |
Gallery order v10: 1, 2, 16, 15, 3, 17, 7, 11.

## v11 shots (add to gallery)
| # | Shot | How | Caption |
|---|---|---|---|
| 21 | Story mode | Begin the story, scene 5 | "A stranger agent knocks — 60 seconds, real demo underneath." |
| 22 | Compare diff | Run live demo, scroll to comparison | "Winner stamp, exclusive tools, changed checks highlighted." |
| 23 | Policy builder | Scan malicious, open builder | "Your rules, tested live: PASS/FAIL per rule." |
| 24 | Evidence bundle | Badge panel -> evidence bundle, open file | "The whole case in one file." |
| 25 | Installed PWA offline | Install, airplane mode, run demo | "Offline demo: stamp first, connect second." |
Gallery order v11: 1, 21, 2, 22, 23, 16, 17, 7.

## v16 gallery (2026-12-25, Playwright Firefox, local build)
- `aegis-v16-gallery/01-desktop-hero.png` — verdict-first hero, Judge mode CTA above fold (1440×1000)
- `aegis-v16-gallery/02-phone-hero-390.png` — Judge mode CTA above fold at 390×844
- `aegis-v16-gallery/03-desktop-adopt.png` — adoption kit + impact ledger with live-computed default

- v17: MCP panel (desktop + 390px phone) in `aegis-v18-gallery/`.

| 13 | Newspaper mode | Toggle knob top corner -> hero + games page, desktop + 390px |

## v19 gallery (2026-12-25, Playwright Firefox, local build)
- `aegis-v19-gallery/01-desktop-top.png` / `01-phone-top.png` — fixed masthead + wrapped subnav
- `02-*-history.png` — scan history stamps/buttons no overlap
- `03/04-*-guesswho*.png` — Guess Who board + play, desktop + 390px

## v21.3 gallery (2026-12-26 Hour 4, Playwright Chromium, local build)
- `aegis-v21-gallery/01-desktop-hero.png` — hero, Games second in subnav, Judge CTA above fold (1440x900)
- `02-desktop-judge-step1.png` — Judge Mode proof 1 of 6 over the live verdict
- `03-desktop-compare.png` — peer comparison, winner stamp 100 vs 0
- `04-desktop-payload.png` — payload firewall panel (v21)
- `05-desktop-games.png` — Daily Aegis games page reached via the Games nav item
- `06-phone-hero-390.png` — phone hero, Judge CTA fully above fold, Games in top row + bottom bar
- `07-phone-judge-390.png` — phone Judge Mode, 100 ALLOW / 0 BLOCK certificates unclipped
- `08-phone-games-390.png` — phone games page
Devpost gallery order: 01, 07, 03, 04, 02, 05 (then 06, 08).
