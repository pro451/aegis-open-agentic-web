# Aegis v8 design — maritime inspection journal

User verdict on v7: "Still too ai." Correct: glass panels + gradient mesh +
pill buttons + centered hero + soft cards is the generic AI-SaaS uniform,
whatever palette it wears. V8 kills the uniform, not just the colours.

## Direction
A printed field guide / customs inspection certificate / nautical chart.
Swiss-editorial typography, newspaper masthead and dateline, ledger tables,
rubber stamps, marginalia, folio numbers, colophon and errata. The beach
survives as *content* — coordinates, compass rose, contour rings, harbour
metaphors — never as a gradient.

## Anti-AI rules (the tells we removed)
1. No glassmorphism / backdrop-blur panels.
2. No gradient mesh, aurora, glow, shimmer text, or floating blobs.
3. No pill buttons. Sharp 2px corners, stamped hard shadows, underlined links.
4. No centered hero. Left-aligned, asymmetric, marginalia column.
5. No soft drop shadows. Offset hard shadows or hairline rules.
6. No card-kit bento. Ruled sections, index ledgers, certificate forms.
7. No emoji. SVG icons + typographic marks only (vendored runtime excepted).
8. No purple/blue SaaS gradient anywhere; flat ink on paper.
9. Serif display (Georgia system stack, zero bytes) + grotesque sans + mono
   only for machine truth. Italic accent words, drop cap, folio lines.
10. Imperfection on purpose: rotated stamps, hand annotations, errata box,
    barcode receipt stub, "Inspection No. 001 · Vol. I".

## Palette
Paper `#f6f1e5`, sheet `#fdfaf2`, ink `#14262b`, sea-teal `#0d5c63`,
stamp-red `#b3311f` (block/evidence), ochre `#c98a12` (marker highlight),
allow green `#14663f`, warn `#9a6206`. Paper grain via SVG feTurbulence
data-URI at low opacity; contour rings faint top-right. Contrast: ink on
paper ~13:1, muted ~5:1, white on teal primary (runtime) >4.5:1.

## Motion (physical / print-like)
Stamp slam with rotation settle, rule-line drawing under the headline,
newswire ticker, page-settle scroll reveal (slight rotation), typewriter
feed entries, score count-up inside a dashed inspection seal, compass rose
slow rotation, underline sweeps, paper tilt on peer cards, hard-shadow
button press. No parallax, no magnetic CTA, no glow. All transform/opacity;
`prefers-reduced-motion` makes everything instant.

## Layout notes
Verdict strip = two inspection certificates with perforated edges and
rotated double-rule ALLOW / BLOCK stamps, side-by-side at 360px.
Leaderboard/compare = ledgers. Trust graph = nautical chart grid.
Assistant = printed annex; runtime `--ns-*` vars set to paper/ink/teal.
Peer pages share the journal style (safe = teal, hostile = stamp-red).
OG image is a printed front page with stamps, no gradients.

## Honest gaps
No screenshot tooling in the build environment; verified by construction
(class/ID/icon audits, tests, local server). Needs a real-browser pass at
1440px and 390px after deploy. Vendored official runtime is untouched and
may render its own glyphs/radii inside the assistant panel.

## v9 — API surfaces + phone

Playground, widget stamp and api.html reuse the journal system (paper, ink,
stamps, ledger tables, mono machine truth) — no new visual language. Phone
rules: 360–430px primary, thumb targets >=48px, sticky bottom action bar with
safe-area padding (mobile only), tables stack to ledger rows, code scrolls
sideways with a fade, dialogs/tour become bottom sheets, motion/paint cost
cut on small screens. Tour never shifts the page horizontally.

## v10 — proof surfaces
Attack library, timeline scrubber, share/print reuse journal stamps/ledgers;
scrubber is a ruled range with mono ticks, outcome lines are ledger rows.
Code blocks: solid border + ochre spine, no fade mask (read as clipping).
Focus ring is stamp-red 3px; below-fold panels use content-visibility.

## v11 — story, builder, bundle, PWA
Story captions are serif narration over the journal; scene list is a ruled
index, active scene marked with a stamp-red spine. Winner stamp reuses the
certificate stamp (double rule, slight rotation). Policy builder controls are
ruled ledger rows with PASS/FAIL marks in mono; sliders use stamp-red accent.
Skeleton is ruled paper lines, not shimmer. Reduced-data mode kills ticker,
contours and reveal motion. PWA theme/background stay paper `#f6f1e5`.

## v12 — first ten seconds + print polish
Hero order is headline, lede, choice line, one primary CTA (demo) with story/
tour secondary and scan-self demoted to an underlined text button, then the
certificates. On phones marginalia is hidden so CTA + certificates land above
the fold; desktop keeps the inspector's notebook. Stamp vertical alignment,
panel heading rhythm and footer spacing tightened. 404 is an inspection
certificate ("Inspection No. 404", finding AEGIS-HOST-404) in the same system.


## v14 — award editorial layer (user verdict on v13: "a little bland")
Same journal, turned up. Ink bands (dateline, subnav, ticker, colophon),
oversized serif chapters with numbered kickers and self-drawing rules,
pull quotes, a full-width inspection-gate plate (custom inline SVG: gate,
ship, scan beam, INSPECT stamp, compass sun), certificate scan beams,
benchmark heat ledger, signing-desk ink plate. Palette punched to flat
vermilion `#c22e1a` / teal `#075e63` / gold `#d99a16` on the same paper.
Motion stays physical: beam sweep, ship bob, stamp slam, rule draw —
all disabled under reduced motion; gate plate dropped under reduced data.
