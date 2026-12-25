# Aegis v16 — submission checklist (human steps only)

Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar).
Everything buildable is built: 126/126 tests, sixteen checks, safe/self 100 ALLOW,
malicious 0 BLOCK, cache-bust `?v=16`, zero emojis in owned UI.
What remains needs a human, a real browser, or an account.

## 1. Eligibility (do first, blocks everything)
- [ ] Confirm the entrant is **at least the age of majority where they reside**
      (challenge rules; Qatar is not excluded, the age rule still applies).
      If not eligible solo, enter as an eligible team/organization — do not
      misrepresent age or residence.

## 2. Deploy + verify live
- [ ] Push v16 in the prepared small batches (hidden_files/push-batches-v16/),
      wait for GitHub Pages, hard-refresh
      https://pro451.github.io/aegis-open-agentic-web/ and confirm the
      verdict-first hero + Judge mode. Devpost already submitted 2026-12-25
      (editable to 2027-01-11); optionally refresh gallery screenshots from
      the v16 gallery pack.
- [ ] Phone pass (real device, 360–430px): hero above-fold, demo, story mode,
      tour dialog fit, explain ledger + fix simulator, sign/verify/tamper,
      benchmark ledger, API playground + generate/use a test key, bottom bar
      not covering content. Desktop pass at ~1440px.
- [ ] Confirm live: `agent-manifest.json` + `aegis.network.json` 200 with
      `Access-Control-Allow-Origin: *`; `api.html`, `openapi.json`, `404.html`
      (visit a bogus path), `robots.txt`, `sitemap.xml` all resolve.
- [ ] Run official checks against the live site (needs Chrome):
      `check_partner` on `…/aegis`, full `check_site` on the root.
      Expect PASS; real-request step skipped without a CONFORMANCE key.
- [ ] Optional: assistant with a low-limit BYOK key (sample queries, receipt
      decline + confirm), then delete saved setup and close the tab.
- [ ] PWA: install prompt + airplane-mode demo (service-worker cache
      `aegis-v16`; bump it on any further asset change). Note: PNG icons could not be
      pushed through the text connector in earlier versions — if install is
      degraded, upload `icon-192.png`/`icon-512.png` via GitHub web UI.

## 3. Screenshots (SCREENSHOTS.md, gallery order in DEVPOST.md)
- [ ] Capture the 10 gallery shots at 1440×900, phone hero at 390×844.
- [ ] No empty API-key field in any shot; wait for animations or use
      reduced-motion.

## 4. Video (<2 minutes, entrant's own voice — AI narration not allowed)
- [ ] Record the 90-second script in DEVPOST.md (shot list included).
- [ ] Upload to YouTube publicly; paste the link into DEVPOST.md Links and
      the Devpost form.

## 5. Devpost
- [ ] Register / Join Hackathon on Devpost.
- [ ] Create submission: paste title, tagline, Inspiration, What it does,
      How we built it, Challenges, Accomplishments, What we learned,
      What's next, Built with — all paste-ready in DEVPOST.md.
- [ ] Add live site URL, network URL, repo URL, video link, gallery in order.
- [ ] Submit before Jan 11, 2027 16:00 UTC; keep the site up through judging.
- [ ] Optional: claim Otari credits / note any Otari problem on the form;
      list the site with the agentic-websites directory / NANDA registry.

## Archive (done, for the record)
- v13: WebCrypto signed attestations (Ed25519/ECDSA, tamper demo), score
  deduction ledger + counterfactual fix simulator + repair plan, benchmark
  ledger (95-case corpus, coverage matrix, caveats), SDK sign/verifySigned/
  explain. 126 tests. Local only until the push above lands.
- v12: sixteen checks (+identity/lookalike, impersonation, retention, webhook,
  context-claim), 600-case seeded fuzz hardening, first-10-seconds hero,
  404/robots/sitemap/meta, paste-ready submission pack. 76 tests at v12
  (the live build); 101 after the 2026-12-25 training rounds; 108 at v13; 111 at v14; 114 at v14.1 (trust-graph label fix).
- v11: story mode, compare diff, policy builder, evidence bundle, offline PWA. 66 tests.
- v10: attack library, timeline scrubber, shareable reports, print certificate,
  real peers re-verified 2026-12-24 (all 100 ALLOW). 60 tests.
- v9: SDK, widget, playground, OpenAPI, scoped API keys, phone optimization. 53 tests.
- v8: printed maritime inspection journal redesign (glass/gradient/pills removed).
- v5–v7: real-peer proof, policy-as-code, leaderboard, BYOK hardening,
  negation-aware detector, design iterations rejected as too AI.
- v4: official runtime vendored unchanged, conformance checks, quote/drift/canary.
