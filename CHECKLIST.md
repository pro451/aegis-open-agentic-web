# Remaining steps checklist — Aegis v11 / Open Agentic Web Challenge

Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar).
v5 implemented locally 2026-12-24. **Nothing pushed/deployed/registered yet.**

## ⚠ Eligibility first
- [ ] Confirm entrant is **at least the age of majority where they reside** (challenge
      rules). Qatar is not in the excluded-country list, but the age rule still applies.
      If not eligible solo, consider an eligible team/organization entry — do not
      misrepresent age or residence.

## Done locally in v11 (story/diff/builder/bundle/PWA, verified)
- [x] 60-second story mode: 8 captioned scenes running the real demo,
      pause/back/skip, phone bottom sheet; distinct from Judge Tour.
- [x] Compare diff: changed findings highlighted, exclusive/shared tools,
      irreversible permissions, winner stamp (dead heat handled).
- [x] Policy builder: sliders/toggles -> valid aegis-policy/v1 JSON/YAML,
      live per-rule PASS/FAIL test against last scanned peer.
- [x] Evidence bundle: single HTML/JSON with report+policy+grant+badge+receipt.
- [x] PWA: manifest + icons + sw.js (network-first HTML, aegis-v11 cache,
      demo peers cached for offline; peer/LLM never cached).
- [x] Skeleton/empty states, shortcuts (?/s/d/p/Space), reduced-data mode.
- [x] 66 tests pass; zero emojis owned UI; cache-bust ?v=11.
- [ ] Real-browser pass incl. story on phone + install/offline check,
      screenshots (SCREENSHOTS.md v11 shots 21-25).

## Done locally in v10 (best-yet upgrade, verified)
- [x] v9.1 fixes: relative peer URLs resolve vs page (presets no longer 422),
      scope PASS/FAIL line, ?v=10 + no-cache meta, generatedBy 10.0.0,
      code fade-mask removed, /#api-panel deep-link scroll.
- [x] Real peers re-scanned live 2026-12-24: all 3 = 100 ALLOW, CORS *.
- [x] Attack library (9), timeline scrubber (100→92→66→24), share link,
      print certificate, focus/lazy-section a11y+perf pass.
- [x] 60 tests pass; zero emojis owned UI; cache-bust ?v=10.
- [ ] Real-browser pass + screenshots (SCREENSHOTS.md v10 shots 15-20).

## Done locally in v9 (API layer + phone optimization, verified)
- [x] SDK `sdk/aegis.js` 9.0.0: scan/analyze/grant/policy/badge/verify/quote/
      receipt/handshake + REST-shaped `Aegis.api()` dispatcher; JSDoc, error codes.
- [x] Widget `sdk/aegis-widget.js`: one-tag, shadow DOM, badge/button modes,
      `aegis:scan` event, editorial stamp, phone-sized tap targets.
- [x] API playground on index (presets incl. verify-fresh-attestation, editable
      JSON, status+timing, copy JS/curl) + live widget demo + snippet copy.
- [x] `api.html` reference + `openapi.json` (12 routes, client-side execution
      honestly marked) + manifest `api` block; bridge agent-call documented.
- [x] Examples: browser + Node gate-before-connect, policy enforcement + audit
      webhook. Downloadable from the playground section.
- [x] Phone checklist (360/390/540 by construction): compact masthead/dateline,
      clamp headline, certificates side-by-side readable, 52px full-width CTAs,
      sticky bottom bar (Inspect/API/Assistant, safe-area, desktop hidden),
      leaderboard/endpoint tables stack to ledger rows, compare keeps scroll+fade,
      playground stacks, code scrolls with fade, dialogs/tour bottom-sheet with
      safe-area + max-height + always-visible buttons, graph/feed wrap, 16px
      inputs, >=15px body, tap highlight, reduced mobile paint (contours off).
- [x] v8 QA fixes: tour step/end resets scrollLeft + sub-nav, vertical-only tour
      scroll, ring arc synced with number (0 = no arc), muted labels darkened,
      compass/contour opacity reduced, sub-nav scroll fade strengthened.
- [x] API key manager: generate live/test keys, shown once, hash-only storage,
      scopes/expiry/revoke/rotate/masked list/usage, SDK scope enforcement,
      test-key demo-only, token-bucket rate limit, BYOK distinction in UI/docs.
- [x] 53 tests pass (11 new v9); zero emojis in owned UI; cache-bust `?v=9`.
- [ ] Real-browser phone pass after deploy (360/390/540 + desktop), screenshots.

## Done locally in v8 (inspection-journal redesign, verified)
- [x] Light coastal theme (sand/sea-teal/sea-glass, coral only as evidence),
      frosted glass over animated sea-light mesh, wave divider, checks ticker,
      scroll-reveal + scrollspy, parallax verdict strip, shine/lift motion.
- [x] Peer pages + OG image restyled light; cache-busting `?v=7`.
- [x] 42 tests pass; zero emojis in owned UI; AA contrast pairs verified.
- [ ] Real-browser visual pass at 1440px + 390px after deploy (no screenshot
      tooling in build env), then capture per SCREENSHOTS.md.

## Done locally in v6.1 (visual-QA polish, verified)
- [x] 540px QA fixes: Judge Tour fits viewport, simulator renders SVG icons (no
      icon-name text), leaderboard responsive (score/verdict visible on mobile),
      trust-graph labels outside nodes + narrow layout, verdict eyebrow/header/
      peer-card wrapping, leaderboard dedupe by peer identity (demo vs scanned).
- [x] Cache-busting `?v=6.1` on styles.css/app.js/site.js.
- [x] 42 tests pass; zero emojis in owned UI.

## Done locally in v4 (verified)
- [x] Official runtime copied unchanged; trust lib moved to `trust/`; NOTICE attribution.
- [x] `build_network --check` OK (Aegis + Harbor Library); generated bridge/discovery.
- [x] `check_partner` OK for Aegis (local) and Harbor Library (own root).
- [x] Conformance file checks all PASS locally (S/M/L/N/F/R1). Page check blocked in
      build env (Chrome policy) — must run after deploy.
- [x] 36 tests pass; safe 100 ALLOW / malicious 0 BLOCK / self 100 preserved.
- [x] Insurance quote, drift+auto-revoke, canary probe, hidden-text decoding, finding IDs.
- [x] Design P0: hero verdict strip, OG/Twitter/theme/canonical + og-image, mobile
      overflow fix, compare relocation, busy states, no alert(), contrast, skip link.
- [x] No real partner added: adding one requires verifying it with `check_partner`
      against the live partner (network) first — do that deliberately, then wire
      tools/allowed_peers/link_labels/partner_rules and rebuild. Optional.

## Push + deploy (parent/user, in order)
- [ ] Review diff; commit v4; push to github.com/pro451/aegis-open-agentic-web.
- [ ] Wait for GitHub Pages deploy; confirm v4 hero at
      https://pro451.github.io/aegis-open-agentic-web/
- [ ] `curl -i …/agent-manifest.json` → `Access-Control-Allow-Origin: *`;
      bridge/agent-manifest.json 200 (was 404 in v3); peers subpaths 200.
- [ ] Run official checks against the live site:
      `check_partner.mjs https://pro451.github.io/aegis-open-agentic-web/aegis`
      `conformance/check_site.mjs https://pro451.github.io/aegis-open-agentic-web/`
      (needs Chrome; expect PASS, real-request skipped without a CONFORMANCE key).
- [ ] In a real browser: run demo, quote toggle, rug-pull, canary, tour; assistant
      with a low-limit key (sample queries, receipt decline + confirm); delete saved
      setup + close tab after. Mobile width check (390 + 320).
- [ ] Screenshots per SCREENSHOTS.md (1440×900 + 390×844).

## Devpost submission
- [ ] Register on Devpost for the Open Agentic Web Challenge (Join Hackathon).
- [ ] Create submission: title/tagline/description/FAQ from DEVPOST.md (v4).
- [ ] Add public site URL + network URL, screenshots (SCREENSHOTS.md order).
- [ ] Record <2-minute YouTube demo using the v4 script — entrant's own voice,
      no copyrighted music. Upload publicly, paste link.
- [ ] Submit before Jan 11, 2027 16:00 UTC; keep the hosted site up through judging.
- [ ] Optional: Otari credits + note any Otari problem for the submission form;
      list the site with the agentic-websites directory / NANDA registry.

## Done locally in v5 (verified)
- [x] Real peers verified live 2026-12-24 (3 sites, 100 ALLOW, CORS *); one-click
      re-scan with consent; negation-aware detector FP fix + regression tests.
- [x] Policy-as-code JSON/YAML + validator; leaderboard/registry export.
- [x] BYOK presets/test/forget; a11y (aria-live, focus trap, ? help);
      540px visual-audit fixes; SVG social assets, no PNG dependency.
- [x] 42 tests pass; build_network --check OK; JSON validated; local serve 200s.
- [ ] Parent: push v5, verify live, screenshots, Devpost, own-voice video.
