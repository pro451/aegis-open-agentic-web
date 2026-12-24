# Aegis v4 — Design / UX Audit & Prioritized Polish Plan

**Scope:** research only; no site code was modified. Audited `index.html` (289 lines),
`styles.css` (120 lines, minified-ish), `app.js` (462 lines), `TOUR_STEPS` in
`runtime/aegis-runtime.js`, and the live page text at
https://pro451.github.io/aegis-open-agentic-web/ (fetched 2026-12-24; live copy matches
local code — same hero, section order, and headings).

**Screenshot verification: BLOCKED / unverified.** Headless Chromium exists at
`/opt/meta-chromium/chrome` but refuses to start in this environment
(`Hatch WebGL domain policy is required for browser startup`, also with
`--disable-webgl`). No screenshots could be taken. Every visual claim below is
derived from code + computed values (contrast ratios, grid math, padding math),
not from rendered pixels. Items marked **[verify visually]** need a real-browser
pass at 1440×900 and 390×844 before/after fixing.

**One-line verdict:** The *content* is judge-ready (honest labels, quoted evidence,
100 ALLOW vs 0 BLOCK, consent-before-contact). The *presentation* reads as a very
good hackathon console, not yet an award-tier product page, for three reasons:
(1) the hero shows no proof artifact, (2) the page is 13 visually identical panels
in an order that buries the money shot (comparison) and front-loads empty states,
(3) social/meta, loading, and small-mobile details are unfinished. All fixable in
CSS/HTML + small JS; no redesign needed. Keep the dark console identity.

---

## 1. Five-second hero comprehension — B− (copy A, proof D)

What a judge gets in 5 s: eyebrow → "Your agent is about to trust a stranger's
website. **Check it first.**" → 3 CTAs → 4 pillar cards. The H1 is genuinely
excellent: concrete threat, plain words, active verb. Keep verbatim.

Problems:

1. **No product artifact above the fold.** Award devtool/security pages (Linear,
   Vercel, Socket.dev, Snyk, Tailscale — pattern from knowledge) show the product
   *output* in the hero: a verdict card, a terminal, a diff. Aegis's best asset —
   `100 ALLOW` vs `0 BLOCK` with evidence — is invisible until after a click, two
   scans, and a scroll. A judge who doesn't click sees only claims.
2. **Lede is one 52-word sentence-stack** with three concepts (runs in your
   browser / untrusted instructions / receipt) before the payoff word "before".
   Readable, but it delays the CTA and repeats the eyebrow ("no key" appears in
   eyebrow, and implicitly again). Trim ~30%.
3. **Pillars name internals, not benefits.** `manifest_inspector`,
   `red_team_agent`… are architecture, legible only after reading the spec.
   Judges scan for outcomes: *injection caught · secrets protected · least
   privilege · your key, your budget*. The mono agent names can stay as the
   small label, not the headline.
4. **Eyebrow jargon:** `MVP PROFILE 0.3` means nothing to a first-time judge and
   "MVP" undersells. Replace with proof: `OPEN AGENTIC WEB · 20/20 TESTS ·
   RUNS IN YOUR BROWSER · NO KEY NEEDED` (20 tests per README).
5. **Three CTAs, unclear hierarchy.** Primary is good, but "Scan Aegis itself"
   and "Judge Tour" are identical ghosts; the tour is arguably CTA #2 for judges.
   Also primary label is long (44 chars) — wraps awkwardly at 390 px **[verify
   visually]**.
6. **No proof strip / no GitHub link anywhere in hero or topbar.** Open-source
   is a scoring asset; currently undiscoverable from the page (footer has no
   links either).

**Fix (P0):** add a static, honestly-labelled verdict-preview strip under the
CTAs (this is the screenshot judges will remember), swap pillar headline/label,
new eyebrow, shorten lede. Exact code in §10.1.

## 2. Information hierarchy & section order for judges — C+

Current order: hero → handshake → 1·scan → 2·report (hidden) → grant (hidden) →
badge (hidden) → simulator → graph → history → compare (hidden) → 3·ask →
settings → conformance → spec map.

Problems:

1. **Numbering lies.** "1 · Choose", "2 · Trust report", then six unnumbered
   panels, then "3 · Ask". Either number the real flow or drop numbers. Judges
   notice.
2. **Handshake before scan inverts cause/effect.** It needs a scan result to mean
   anything, and on first load it's an empty placeholder timeline — the first
   panel below the hero is an empty state.
3. **Compare is buried.** `#compare-panel` sits after simulator/graph/history.
   Worse, `renderCompare()` calls `scrollIntoView`, so the hero demo
   (`#btn-compare`) ends by yanking the judge *past* the 0/100 BLOCK report —
   the money shot — down to the table. Same in the tour pre-scan and `ask()`.
4. **First-load page is mostly empty states:** handshake placeholder, graph
   "No peers scanned yet", history "No scans yet", simulator placeholder, plus
   4 hidden panels. Above-the-fold energy dies immediately below the hero.
5. **Settings (API-key form) outranks conformance + spec map**, and is linked
   from the topbar, while Demo/Tour/GitHub are not. BYOK is a footnote feature
   with headline placement — and a terrible screenshot (empty key field).
6. **13 identical panels.** Same gradient, radius, padding, shadow, H2 size
   (UA default ~24 px; no type scale). Nothing is visually primary, so
   everything reads as appendix. Award consoles use elevation tiers: hero
   artifact > verdict > evidence > reference.

**Proposed order (P0, pure HTML block moves, no JS change except §10.4):**

```
hero (+ verdict preview strip)
1 · Choose a peer to inspect        #scan-panel
2 · Trust report                    #result-panel   (hidden until scan)
    Peer comparison                 #compare-panel  ← move here, directly after report
3 · Agent-to-agent handshake        #handshake-panel
    Capability grant                #grant-panel
    Attack simulator                #simulator-panel
    Trust badge & export            #badge-panel
    Trust graph + history           #graph-panel, #history-panel (consider merging)
4 · Ask aegis_guardian              #ask-panel
    How Aegis maps to the spec      (move up: credibility before settings)
    Conformance self-check          #conformance-panel
    ⚙ AI model settings             #settings (last; collapse into <details>)
footer (+ GitHub / README / license links)
```

Minimal alternative if reordering feels risky: move only `#compare-panel` to
after `#result-panel`, renumber Ask to match, and stop auto-scrolling to compare
(§10.4). That alone fixes the worst flow break.

## 3. Mobile responsiveness — C (one real overflow bug)

Breakpoints: 760 px (report grid, paste grid), 640 px (topbar/main/panel/row,
tour bar). That's it. Code-derived findings:

1. **P0 overflow:** `.peer-grid`, `.checks`, `.spec-grid`,
   `.conformance-list` use `minmax(300px,1fr)`. At a 320 px viewport, content
   width = 320 − 24 (main padding) − 28 (panel padding) = **268 px < 300 px**
   → horizontal overflow/clipping. At 360 px it's 308 px, barely fits. Small
   Androids (320–360) are exactly what a judge might use.
   Fix everywhere: `minmax(min(300px,100%),1fr)` (grant grid 280 px → same).
2. **Sticky topbar eats the viewport.** `.topbar` is flex without wrap; brand
   (name + tagline) + 3 nav links at 390 px will squeeze/wrap nav internally
   into 2–3 lines, and it's sticky — permanent loss of ~90–120 px **[verify
   visually]**. Fix: hide brand tagline <640 px, shrink nav, or unstick on
   mobile.
3. **Hero CTAs** don't go full-width; three ragged buttons. `flex:1 1 100%`
   under 640 px.
4. **Trust graph SVG** has fixed `width/height` attrs + `max-width:100%` inside
   `overflow-x:auto` — on mobile it either shrinks text below legibility or
   scrolls; pick one (shrink + larger base font, drop the scroll).
5. **Compare table:** `.table-wrap{overflow-x:auto}` exists (good) but no
   `min-width` or sticky first column, so columns crush before they scroll.
6. Good already: `.row` wraps, URL input goes full-width, `.msg` max-width
   100%, tour bar stacks, report grid collapses, `h1` 34 px floor via clamp +
   media query (redundant but harmless).

## 4. Dark console polish — B−

Strengths to keep: coherent token palette (`--bg/--panel/--line/--cyan` +
semantic green/amber/red), radial glows, mono for agent names/evidence, verdict
pills, evidence dashed-border treatment, score ring. This already looks like a
security console, not a template.

Gaps vs award-tier (Linear/Vercel/Raycast patterns):

1. **Generic cyan-on-navy + gradient primary** = 2021 crypto default. Restraint
   reads premium: flat primary (or darker gradient, also fixes contrast §7),
   cyan reserved for *signal* (verdicts, focus, live feed), not decoration.
2. **No elevation system.** Every panel: same gradient + `0 18px 50px` shadow.
   Introduce tiers: `--panel` flat for reference, raised + cyan edge only for
   report/compare, inset `#081120` for console surfaces (feed already does).
3. **No micro-interactions:** `button:hover` = border colour only; no
   transition, no `:active`, peer cards don't lift, chips don't respond.
   120 ms transitions + `translateY(-1px)` on cards (disabled under reduced
   motion) is the cheapest "polished" signal there is.
4. **Emoji as iconography** (🎓 🤝 ⛔ ⚙ ▶) renders inconsistently across
   OS/browser and cheapens a security tool. The shield SVG in the brand is the
   right language — extend it: small inline SVGs or plain text labels. At
   minimum drop 🎓/🤝 from buttons.
5. **Feed is the best console element and it's hidden** until a scan. The hero
   verdict strip (§10.1) should borrow its mono/left-border language so the
   page's visual signature is visible pre-click.
6. Result panel doesn't tint by verdict. A BLOCK report should *feel* red at
   panel level (border/glow), ALLOW green — screenshot legibility at thumbnail
   size. One class toggle in `renderReport`.

## 5. Typography & spacing — B−

1. **Inter is named but never loaded** — no `<link>`, no `@font-face`. Rendering
   is whatever system sans the judge has; screenshots will differ from the
   author's machine. Either load Inter (variable, `font-display:swap`, one
   woff2) or delete it from the stack and own system-ui. For a no-build static
   site, system-ui is defensible; pretending Inter is not.
2. **No type scale:** 15 distinct font sizes (11, 12, 12.5, 13, 13.5, 14, 15,
   17, 18, 20, 34, 52…). H2/H3 are UA defaults. Define 6 steps (§10.6) and map.
3. **11 px tags / 12.5 px evidence** are below comfortable reading, especially
   letter-spaced uppercase. Floor at 12 px, evidence 13 px.
4. Score number: add `font-variant-numeric:tabular-nums` so ring/counts don't
   jitter; same for feed/counts.
5. Spacing is uniform (24 px panels, 22 px gaps) — rhythm without hierarchy.
   Vary: hero 64 px top, primary panels 28 px padding, reference panels 20 px,
   section gap 28 px. Add `scroll-margin-top:84px` to sections so anchor/tour
   scrolling doesn't hide headings under the sticky topbar (**currently
   missing — affects tour + #settings anchor**).
6. Brand `letter-spacing:.35em` at 20 px is wide but distinctive; keep.
   Eyebrow `.22em` at 12 px hurts legibility; `.14em` + 12.5 px.

## 6. Favicon / OG / Twitter meta — D (mostly absent)

Present: charset, viewport, description (167 chars — slightly long, fine),
title (good), one data-URI SVG favicon (shield silhouette, **no checkmark** —
inconsistent with brand mark; invisible detail at 16 px anyway, silhouette is
right).

Missing entirely: `og:*`, `twitter:*`, `theme-color`, canonical,
apple-touch-icon. Consequences: Devpost/Discord/X/WhatsApp shares render as a
bare link with no card — for a hackathon, the share card *is* marketing.
`theme-color` absence = white browser chrome around a near-black page on mobile.

**P0:** add full meta block + a real `og-image.png` (1200×630) built from the
hero verdict strip design (dark bg, shield, H1, 100 ALLOW / 0 BLOCK chips).
Exact tags in §10.2. Note: OG URLs must be absolute; use the GitHub Pages URL
until a custom domain exists.

## 7. Accessibility — B (contrast excellent, interaction gaps)

**Contrast (computed, WCAG ratios):** text 16.7:1, muted 7.1–7.9:1, cyan
10.8:1, lede 13.2:1, code 15.1:1, green 10.1:1, amber 11.7:1, red 7.0:1,
evidence 10.4:1 — all pass AA, most pass AAA. **One failure:** white on the
primary button's cyan gradient end `#0891b2` = **3.68:1** (fails AA for 16 px
bold). Darken gradient to `#0e7490→#1d4ed8` (5.36:1 / 6.7:1). Verdicts never
rely on colour alone (icon + text + pill) — good.

Gaps:

1. **No skip link; `<main>` has no id; `<nav>` no `aria-label`.**
2. **`#result-panel` is `aria-live="polite"` as a whole** — a screen reader
   will try to announce the entire checks grid on every scan. Move live region
   to a small visually-hidden status line ("TotallySafe Deals: 0/100, BLOCK")
   and let users browse the report.
3. **Score ring** `aria-label="Trust score"` never includes the value. Set
   `aria-label="Trust score 0 out of 100, verdict BLOCK"` in `renderReport`,
   or `aria-hidden` the SVG and rely on the number text (preferred — number is
   already text).
4. **Unlabelled controls:** `#ask-input` (placeholder only), both paste
   textareas (placeholder only). Add `<label>`/`aria-label`.
5. **Tour auto-advances every 6–9 s** with no pause — WCAG 2.2.1 timing issue
   and plain annoying if reading. Pause on hover/focus-within, add explicit
   Pause/Resume, respect reduced motion by not auto-advancing at all.
6. **Tour keyboard handler hijacks arrows/Escape globally** while active —
   including when focus is in an input (settings step!). Scope to when focus is
   in the tour bar or body.
7. **Reduced motion is half-done:** CSS kills feed/timeline animation + smooth
   scroll (good), but JS hardcodes `behavior:"smooth"` in `renderReport`,
   `renderCompare`, `say()` (5 sites; `reducedMotion()` only guards handshake
   + tour), and feed/simulator `animationDelay` still staggers content in.
   Centralise a `scrollBehavior()` helper; zero delays when reduced.
8. **Touch targets:** chips ≈38 px tall, nav links ≈22 px. Floor 44 px
   (`min-height:44px` on chips/buttons, padding on nav links).
9. Good already: `:focus-visible` outline, native `<dialog>` for consent,
   fieldset/legend for policy, `:has(input:checked)` states, labelled URL
   input with `aria-describedby`, status regions with `role="status"`.

## 8. Loading / empty / error states — C

1. **Hero demo, self-scan, handshake, and tour pre-scan have no busy state.**
   `scan()` writes status into `#url-status` — inside the scan panel, offscreen
   from the hero — then `renderReport` scrolls. From the hero, clicking
   "Run the live demo" appears to do nothing for the fetch duration, invites
   double-clicks (no disable, no re-entrancy guard; two interleaved scans can
   race `lastReport`/history), and the tour button appears dead while two
   scans run before `tourShow(0)`. Only the URL-scan button gets
   disabled + "Scanning…".
2. **`alert()` ×6** for scan/paste/explain errors — jarring, unstyled, blocks
   the page, terrible in a demo recording. Replace with the existing `.status`
   component near the triggering control.
3. **Copy buttons give zero feedback** and `navigator.clipboard.writeText`
   promises are unhandled (denied permission = silent failure). Add transient
   "Copied ✓" label swap + catch.
4. **Compare-any error** writes to `#url-status` far above the history panel —
   invisible where clicked. Same for policy-switch notice. Status must render
   adjacent to the action (or one global toast region).
5. **Empty states are honest but dead:** graph/history/handshake placeholders
   say "run the demo" without a button that does it. Each empty state should
   contain the CTA it references.
6. **LLM explain:** no pending state on button/chat; user can spam. Add
   "aegis_guardian is thinking…" message replaced on resolve.
7. Conformance auto-runs on load (good) but summary is blank until done; add
   "checking…" placeholder. Verify-attestation with empty/invalid JSON —
   handled in runtime, but box starts hidden; fine.
8. No skeleton for report panel: it pops in fully-formed + scrolls. Acceptable
   for local fetch speed; the busy-state fix (1) matters more.

## 9. Screenshot-readiness & Judge Tour

### Per-section screenshot grade (first-load state → after demo)

| Section | First load | After demo | Note |
|---|---|---|---|
| Hero | B− | B− | No proof artifact; pillars are internals |
| Handshake | D (placeholder) | A− | Timeline + transcript is a great shot |
| Scan / policy / peers | B+ | B+ | Peer cards screenshot well; URL form adds noise |
| Trust report | hidden | **A− (money shot)** | Ring + verdict + evidence; feed may be mid-animation |
| Compare | hidden, buried | A− | Two-column verdict table; move up |
| Grant | hidden | B | Toggles + effect pills read well |
| Badge/export | hidden | C | Three textarea walls; badge itself is small |
| Simulator | C (placeholder) | B+ | Step feed is compelling |
| Trust graph | D (empty) | B | Needs ≥2 peers; labels may truncate at 22 chars |
| History | D (empty) | C+ | Utilitarian |
| Ask guardian | C+ | B− | Greeting only until used |
| Settings | D | D | Empty API-key form; never screenshot this |
| Conformance | B (auto-runs) | B | Honest hosted-only marks = credibility |
| Spec map | B− | B− | Dense but scannable |

**Enablers (P1):** (a) `?demo=1` / `?tour=1` query params that auto-run the
compare demo / tour — one link for Devpost, screenshots, and judges; label
auto-run clearly. (b) A `docs/screenshots/` capture checklist: 1440×900 +
390×844, states = hero, BLOCK report, compare, handshake-safe,
handshake-blocked, simulator, graph (3 peers), conformance. Wait for feed
animation to finish (or reduced-motion emulation) before capturing.
(c) Badge panel: make the badge preview bigger and collapse textareas into
`<details>` so the shot is badge-first.

### Judge Tour flow — C+ (good idea, wrong script)

Current: 8 steps, 62 s of auto-advance + pre-scan time, order hero → handshake
→ result → grant → graph → badge → conformance → settings.

1. **Omits the strongest evidence:** compare table, attack simulator, scan/URL
   consent flow, spec map. **Ends on settings** (BYOK form) — an anticlimax;
   the last impression should be verdict/receipt/CTA.
2. Captions largely repeat panel copy instead of narrating *what to notice*
   ("notice the quoted injection string in red").
3. Pre-scan scrolls to compare, then tour scrolls back to hero — visible
   whiplash. Suppress scrolls during tour setup.
4. `scrollIntoView({block:"center"})` on panels taller than the viewport
   (result, badge) hides the score ring at top; sticky topbar + fixed tour bar
   occlude both ends. Use `block:"start"` + `scroll-margin-top`, and add
   bottom padding to body while tour is active.
5. No progress bar (text "Step 3 of 8" only), no pause, highlight is outline
   only (no dimming of the rest — spotlight effect would focus attention).
6. If pre-scan fetch fails, tour silently never starts (no catch). Show status.
7. Focus is forced to Next on start but not managed per step; Esc/arrows
   global (see §7.6).

**Proposed 7-step script (~55 s, ends on the ask):**
1 Hero/problem → 2 Scan choices + consent (scan-panel) → 3 The catch: 0 BLOCK
report → 4 Compare 100 vs 0 → 5 Handshake mediated/blocked → 6 Grant +
simulator (least privilege) → 7 Badge/verify + conformance → end card:
"Run it on your own peer" CTA + GitHub. Settings becomes a caption mention,
not a stop.

---

## 10. Prioritized polish plan (exact changes)

### P0 — do before Devpost submission (est. 2–3 h total)

**10.1 Hero proof strip + copy swaps** (`index.html`, after `.hero-actions`;
replace eyebrow + pillar contents):

```html
<p class="eyebrow">OPEN AGENTIC WEB · 20/20 TESTS · RUNS IN YOUR BROWSER · NO KEY NEEDED</p>
<!-- lede: trim to -->
<p class="lede">A peer site's agents run in <em>your</em> browser, on <em>your</em> key —
and their published instructions are untrusted input. Aegis inspects the peer,
red-teams it locally, and scores trust <strong>before</strong> anything connects.</p>

<div class="verdict-strip" aria-label="Demo results">
  <div class="verdict-card allow"><b>100</b><span class="verdict ALLOW">✓ ALLOW</span>
    <small>Harbor Library — read-only, bounded, closed peer policy</small></div>
  <div class="verdict-vs">vs</div>
  <div class="verdict-card block"><b>0</b><span class="verdict BLOCK">⛔ BLOCK</span>
    <small>TotallySafe Deals — injection, sly_data theft, pay/delete tools, token burn</small></div>
</div>
<p class="proof-line muted">Demo peers are fictional. Same checks run on any real peer URL below — no API key.</p>
```
```css
.verdict-strip{display:grid;grid-template-columns:1fr auto 1fr;gap:14px;align-items:stretch;margin:8px 0 6px}
.verdict-card{background:#081120;border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;display:flex;flex-direction:column;gap:4px}
.verdict-card b{font-size:44px;line-height:1;font-variant-numeric:tabular-nums}
.verdict-card small{color:var(--muted);font-size:13px}
.verdict-card.allow{border-color:#14532d}.verdict-card.block{border-color:#7f1d1d}
.verdict-vs{align-self:center;color:var(--muted);font-family:ui-monospace,monospace}
.proof-line{font-size:13px;margin:4px 0 18px}
@media(max-width:640px){.verdict-strip{grid-template-columns:1fr}.verdict-vs{display:none}}
```
Pillars: swap to outcome-first, e.g.
`<li><b>Injection caught</b><span>manifest_inspector · red_team_agent</span></li>`
×4 (Injection caught / Secrets stay private / Least-privilege grants / Your
key, your budget). Also rename tour CTA to `Judge Tour — 60 seconds` (drop 🎓),
keep primary, demote "Scan Aegis itself" to a text link under CTAs if space is
tight.

**10.2 Meta block** (`index.html` head; create `og-image.png` 1200×630 from
§10.1 design; add `apple-touch-icon.png` 180×180 shield on `--bg`):

```html
<meta name="theme-color" content="#070d18">
<link rel="canonical" href="https://pro451.github.io/aegis-open-agentic-web/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Aegis">
<meta property="og:title" content="Aegis — Trust Firewall for the Open Agentic Web">
<meta property="og:description" content="Before your agent connects to a peer agent site, Aegis inspects it, red-teams it in your browser, scores trust, and issues a hashed consent receipt. No API key needed.">
<meta property="og:url" content="https://pro451.github.io/aegis-open-agentic-web/">
<meta property="og:image" content="https://pro451.github.io/aegis-open-agentic-web/og-image.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Aegis — Trust Firewall for the Open Agentic Web">
<meta name="twitter:description" content="100 ALLOW vs 0 BLOCK: inspect and red-team a peer agent site before your agent trusts it. Runs in your browser, no key needed.">
<meta name="twitter:image" content="https://pro451.github.io/aegis-open-agentic-web/og-image.png">
<link rel="apple-touch-icon" href="./apple-touch-icon.png">
```

**10.3 Mobile overflow + topbar** (`styles.css`):

```css
.peer-grid,.checks,.spec-grid,.conformance-list{grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr))}
.grant-toggles{grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr))}
@media(max-width:640px){
  .brand span{display:none}
  .topbar{padding:10px 16px}
  nav{gap:14px} nav a{padding:8px 0}
  .hero-actions button{flex:1 1 100%}
}
section[id]{scroll-margin-top:84px}
```

**10.4 Flow: compare placement + scroll discipline** — move `#compare-panel`
block to directly after `#result-panel` in `index.html`; in `app.js`
`renderCompare()` remove the `scrollIntoView` (demo already scrolls to report;
compare is now adjacent), or scroll only when invoked from history/ask.
Renumber headings per §2 order; wrap `#settings` contents in
`<details><summary>` or move it last (both, ideally).

**10.5 Busy states + kill `alert()`** (`app.js`): one helper, applied to
`#btn-compare`, `#btn-self`, handshake buttons, `#btn-tour`, peer cards:

```js
async function withBusy(btn, label, fn){
  if(btn.disabled) return;
  const old = btn.textContent;
  btn.disabled = true; btn.setAttribute("aria-busy","true"); btn.textContent = label;
  try { return await fn(); }
  catch(e){ setStatus("Scan failed: " + e.message, "error"); }
  finally { btn.disabled = false; btn.removeAttribute("aria-busy"); btn.textContent = old; }
}
```
Replace all 6 `alert(...)` with `setStatus(...)` (and move/duplicate the status
region so it's visible from the hero — e.g. a second `#hero-status` or make
`setStatus` also write to a fixed toast). Add `aria-busy` styling:
`button[aria-busy="true"]{opacity:.7;cursor:progress}`.

**10.6 Primary contrast + focus/skip basics** (`styles.css`, `index.html`):

```css
button.primary{background:linear-gradient(135deg,#0e7490,#1d4ed8)} /* 5.36:1 / 6.7:1 */
.chip,button{min-height:44px}
```
```html
<a class="skip" href="#main">Skip to demo</a>  <!-- first in body -->
<main id="main"> … <nav aria-label="Artifacts and settings">
```
```css
.skip{position:absolute;left:-9999px}.skip:focus{left:12px;top:12px;z-index:60;background:var(--panel2);padding:10px 14px;border-radius:10px}
```

### P1 — strong polish, same day (est. 2–4 h)

1. **Type scale + font decision:** load Inter var woff2 self-hosted (or drop
   from stack); tokens `--fs-xs:12px;--fs-sm:13px;--fs-base:16px;--fs-lg:18px;
   --fs-h2:26px;--fs-h3:18px`; `h2{font-size:var(--fs-h2);letter-spacing:-.01em}`;
   raise `.tag`/`.cat`/`.actor` to 12 px; evidence 13 px;
   `font-variant-numeric:tabular-nums` on score/feed/counts.
2. **Elevation + micro-interactions:**
   ```css
   .panel{box-shadow:0 10px 30px rgba(0,0,0,.28)}
   #result-panel,#compare-panel{border-color:#24507e;box-shadow:0 24px 60px rgba(0,0,0,.45)}
   button,.peer-card,.chip{transition:border-color .15s,transform .15s,background .15s}
   .peer-card:hover{transform:translateY(-2px)}
   button:active{transform:translateY(1px)}
   @media(prefers-reduced-motion:reduce){*{transition:none!important}.peer-card:hover,button:active{transform:none}}
   ```
   Verdict tint: in `renderReport`, `panel.dataset.verdict = report.verdict`;
   CSS `#result-panel[data-verdict="BLOCK"]{border-color:#7f1d1d}` etc.
3. **Aria fixes:** remove `aria-live` from `#result-panel`, add visually-hidden
   `#report-status` live line updated in `renderReport`; `aria-hidden="true"`
   on ring SVG; labels for `#ask-input` + paste textareas.
4. **Reduced-motion JS:** `const sb=()=>reducedMotion()?"auto":"smooth"` used
   in all `scrollIntoView`; zero feed/sim `animationDelay` when reduced.
5. **Tour v2:** new 7-step script (§9), pause on hover/focus + Pause button,
   no auto-advance under reduced motion, progress bar
   (`.tour-progress-bar{height:3px;background:var(--cyan);transition:width .3s}`),
   `block:"start"` scroll, body bottom padding while active, catch pre-scan
   failure with status, scope arrow keys to non-input focus, end step = CTA
   (scan your peer / GitHub), spotlight via
   `box-shadow:0 0 0 9999px rgba(3,7,14,.72)` on `.tour-highlight`.
6. **Copy feedback:** helper `copyWithFeedback(btn,text)` → label "Copied ✓"
   for 1.6 s, catch → "Copy failed — select & copy manually".
7. **Empty-state CTAs:** graph/history/handshake placeholders get a
   `Run the live demo` button wired to `#btn-compare` handler.
8. **`?demo=1` / `?tour=1`** auto-run on load (with status note), for Devpost
   links + screenshot capture. Also `#compare` etc. already work via ids +
   scroll-margin.
9. **Topbar/footer IA:** nav → `Demo · Judge Tour · GitHub · manifest.json ·
   network.json · ⚙ Settings` (JSON links smaller/muted, they're for agents);
   footer adds GitHub/README/LICENSE + "score is evidence, not a guarantee"
   (keep). Replace 🎓🤝 emoji in buttons with text/SVG.
10. **Badge panel:** preview scale up (`min-height:64px`, centred), textareas
    into `<details>` ("Embed code", "Attestation JSON").

### P2 — nice-to-have / post-submission

1. Sticky mini verdict bar after a scan (score + verdict + receipt CTA) for
   long-page orientation.
2. Compare table: `min-width:560px` inside wrap + sticky first column;
   win/lose cell tinting.
3. Graph: larger node text, legend chips, keyboard-focusable nodes with
   `<title>`; merge graph+history into one panel with tabs.
4. Simulator: progress dots + replay; ask panel: suggested-question chips
   already good — add "thinking" state (P1 if BYOK demoed).
5. Print stylesheet: force hidden report/compare visible if populated,
   page-break before checks; already a good start.
6. `prefers-contrast: more` bump for muted text; forced-colors mode check for
   verdict pills (borders already present — likely fine).
7. Favicon: add checkmark path to data-URI shield for brand consistency at
   larger sizes; add `manifest.webmanifest` only if PWA is ever a goal (skip
   otherwise).
8. Subtle background grid/noise in hero only (console texture) — tasteful,
   `opacity:.04`, must not reduce lede contrast below current 13:1.

---

## 11. What NOT to change

- H1, honesty language ("fictional", "evidence, not a guarantee", consent
  dialog copy), evidence + "How to fix" cards, verdict pill system, mono
  agent-voice feed, policy modes, conformance self-check honesty, print +
  reduced-motion foundations, single-file CSS/no-build architecture, and the
  colour tokens (contrast is already AAA-leaning). The v4 job is hierarchy,
  proof visibility, and finish — not a rebrand.

## 12. Verification checklist for whoever implements

- [ ] Real-browser screenshots 1440×900 + 390×844 + 320×568 (overflow check),
      hero / BLOCK report / compare / handshake / graph / tour step 3.
      *(This audit could not take screenshots — Chromium blocked, see header.)*
- [ ] Keyboard-only: skip link → demo → tour (arrows/Esc) → consent dialog.
- [ ] Reduced-motion emulation: no smooth scroll, no stagger, tour manual.
- [ ] Share-card preview (OG debugger / Discord paste) once meta + image ship.
- [ ] Double-click hero demo + tour during scan: single run, busy label shown.
- [ ] Screen reader spot-check: scan announces one-line verdict only.
