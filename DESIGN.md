# Aegis design system (v6)

Thesis: Aegis looks like a security instrument, not a startup landing page.
90–95% of pixels are achromatic. Color is evidence, not decoration: green
means allowed, amber means consent/warning, red means blocked — nothing else
gets saturated color. Healthy states stay gray; only problems shout
(Socket.dev discipline).

## References studied

Linear and Raycast (near-black canvas, hairline borders, white CTA, product
UI as hero), Vercel Geist (4px spacing, shadow-as-border, mono data labels),
Stripe (two-tone headline, light display weight), Socket.dev / Snyk /
VirusTotal (verdict first, evidence ledger, raw artifacts), Palantir
Blueprint (dense operational panels), Cloudflare Radar (one dominant
visualization, not a bento grid), Apple (translucent material only for
nav/dialogs, fast interruptible motion). Icon and token research: Lucide
(ISC), Radix Colors (MIT), shadcn/ui token architecture (MIT), Open Props
(MIT) — see THIRD_PARTY_NOTICES.md.

## Tokens

- Canvas: `--bg #08090a`, deep `#050607`; surfaces `#0e0f11 / #131518 /
  #191c20`, hover `#1e2228` (four elevation levels maximum).
- Text: `#f7f8f8 / #c9ced6 / #9ba1a8 / #7d8590`. Body text targets WCAG AA
  4.5:1; the faintest tier is for timestamps/fine print only.
- Borders: white at 7% default, 13% strong, 4% faint. Hairlines, not boxes.
- Accent: steel blue `#6ea8fe`, under ~2% of visible pixels — links, focus,
  selected state. Primary CTA is white on black, never colored, never a
  gradient.
- Semantic: allow `#3fb68b`, warn `#d9a13b`, block `#e5534b`, each with a
  bright variant for small text, a 10% tint background, and a 34% border.
  Verdicts always pair color with icon + text (never color alone).
- Radii by component size: 6 chips/keycaps, 8 buttons/rows, 12 panels,
  16 hero console/dialogs, 999 status pills only.
- Shadows: inset top highlight + restrained ambient. No colored glow, no
  shadow on every card. One elevated object per viewport.
- Spacing: 4px base; steps 4/8/12/16/24/32/48/64. Page max-width 1120px,
  gutters 24px desktop / 16px mobile.

## Typography

System sans stack (zero bytes, offline-safe, native on every platform) with
discipline doing the branding: display weight 540–560 (never 700+),
letter-spacing −0.035em at hero size, two-tone headline (white clause, gray
continuation, same size/weight), sentence case everywhere, uppercase only
for verdicts/table headers/metadata. Mono is for machine truth only: agent
IDs, hashes, finding IDs, scores, the live feed, keyboard shortcuts.
Tabular numerals wherever numbers change (score, counts, tables, quote).

## Icons

No emojis anywhere in Aegis-owned UI. One inline SVG sprite in `index.html`:
24px grid, 2px stroke, round caps/joins, `currentColor`, Lucide/Feather
style (see THIRD_PARTY_NOTICES.md). Icons are decorative (`aria-hidden`);
adjacent text carries meaning. Filled play is the single fill exception.
Attack-simulator scenarios reference icon IDs (`bug`, `eye-off`, `wallet`,
`refresh`) instead of emoji. The vendored official runtime (`runtime/`,
copied unchanged, Apache-2.0) may render its own glyphs; that is upstream
UI, documented honestly, not edited.

## Glass

Glass is used on exactly two surfaces: the sticky topbar/sub-nav and the
Judge Tour bar (`blur(16px) saturate(140%)` over a 72–92% opaque fill, so
contrast holds without backdrop-filter), plus dialog backdrops. Panels,
tables, evidence, code and inputs are solid. `prefers-reduced-transparency`
and print fall back to solid.

## Motion

Motion communicates state change; if nothing changed, nothing moves.
Hover 120ms, press 90ms (scale .99 max), feed/timeline entry 200–240ms,
dialogs via native `<dialog>`, score ring + count-up 700–800ms once per
scan, tour progress 300ms. Easing: `--ease-out cubic-bezier(.16,1,.3,1)`.
No bounce, no floating blobs, no fade-slide on every section, no pulsing
badges. `prefers-reduced-motion` disables animation and count-up in both
CSS and JS.

## Anti-AI-slop rules (enforced)

No purple/indigo gradients, no aurora blobs or glowing orbs, no gradient
headline text, no centered hero with floating cards, no eyebrow over every
heading, no identical icon-title-text card grids, no cards inside cards, no
uniform 16–24px radius, no glass on every surface, no emoji icons, no fake
LIVE badges, no hacker-terminal cosplay (the feed is a structured instrument
log), no neon glow on scores, no hype copy. Numbers appear only for real
workflow steps (01 Inspect, 02 Report, 03 Handshake, 04 Assistant).

## Layout

Left-aligned hero; the 100-vs-0 verdict console is the visual and sits in
the first viewport, side-by-side even at 360px. Sticky topbar (56px) plus a
scrollable section sub-nav; `scroll-margin-top` compensates both. Panels
are flat with hairlines; inside a panel, hierarchy comes from spacing and
type, not nested containers. Evidence is a ledger: status icon, claim,
explanation, finding ID, deduction. Mobile: compact header (artifact links
hidden), full-width hero CTAs, 44px+ touch targets, score ring absolutely
centered with the verdict pill below it (no overlap), tables scroll
horizontally inside their wrapper.

## Accessibility

AA contrast for body text, `:focus-visible` 2px accent ring everywhere,
skip link, aria-live verdict/status regions, icon buttons labelled by text,
consent dialog focus trap with focus return, keyboard tour (arrows/Esc)
and `?` shortcut help, reduced-motion and reduced-transparency support.
