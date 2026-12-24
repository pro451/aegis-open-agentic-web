# Aegis design system (v7 — light coastal)

User verdict on v6: "It looks too AI. Use light colors, make it beach and
not too beach, add animations like hell, filter and everything." V7 answers
that literally: a light, coastal, premium surface — warm sand, sea-teal ink,
sea-glass accents, frosted glass over a slow animated sea-light mesh — with
animation everywhere it can earn its place, and none of the cartoon-beach
or generic-AI tells.

## Anti-slop rules (what "beach, not too beach" means here)

- No palm trees, shells, sun clip-art, beach photography, or emojis. The
  coast is expressed only through light and colour temperature: sky blue,
  sea glass, warm sand, one sun-warm highlight.
- No purple/blue AI gradient, no glowing blobs, no gradient text except the
  single sea-shimmer headline line, no bento-card kit, no hover-lift on
  everything (lift is reserved for actionable cards and buttons).
- Colour is still evidence: coral appears only where risk/block lives,
  amber only for warn, sea green only for allow. The canvas itself is
  warm neutrals + teal ink.
- Glass is a material, not a theme: frosted panels (`backdrop-filter:
  blur(18px) saturate(160%)`) over the mesh, always with a solid-ish
  fallback under `prefers-reduced-transparency`.

## Palette (all text pairs verified ≥ 4.5:1)

| Token | Value | Role |
|---|---|---|
| `--bg` | `#faf7f0` | warm sand canvas |
| `--bg-deep` | `#f4eddc` | deeper sand wells |
| `--surface-1/2/3` | white 78% / `#fff` / `#fdfaf3` | frosted panels, cards |
| `--text-1` | `#0c2b33` | deep sea-teal ink (13.9:1 on sand) |
| `--text-2` | `#33545c` | secondary (7.7:1) |
| `--text-3` | `#476873` | muted (6.0:1 on white) |
| `--text-4` | `#5d7a84` | meta/mono (4.6:1 on white) |
| `--accent` | `#0b6e86` | links, primary (5.5:1 on sand; white on it 5.9:1) |
| `--accent-bright` | `#0891b2` | decorative sea, focus rings |
| `--sea-glass` / `--sky` / `--sand` / `--sun` | `#7fc8bc` / `#a8d8ea` / `#e9dcc3` / `#f2c879` | mesh + highlights, never body text |
| `--allow` | `#0f766e` | sea green verdict text |
| `--warn` | `#b45309` | amber verdict text |
| `--block` | `#c93325` | coral-red verdict text |

Borders are teal-tinted hairlines (`rgba(12,64,74,.08–.24)`); shadows are
teal-tinted, never neutral black. Radii 8/11/16/22 by component size.
Buttons are pills; the primary is a sea gradient that shifts on hover.

## Typography

System stack (zero bytes, offline demo). Display weight 600, −0.035em
tracking; two-tone hero with the second line in an animated sea gradient.
Mono only for machine truth: finding IDs, feed, hashes, eyebrows.
Tabular numerals for scores, quotes and tables.

## Animation inventory ("like hell", but purposeful)

Everything animates `transform` / `opacity` / `filter` only, and everything
stops under `prefers-reduced-motion`.

- **Sea-light mesh**: fixed sky/sea/sand radial mesh drifting on a 30s
  alternate loop behind the whole page; dot-grid overlay fading down.
- **Hero entrance**: staggered rise + de-blur for eyebrow → headline →
  lede → verdict strip → actions → proof → pillars.
- **Headline shimmer**: sea gradient slowly pans across "Check it first."
- **Verdict strip**: frosted glass, periodic shine sweep, parallax-lite
  3D tilt + magnetic primary CTA (fine pointers only, rAF-throttled).
- **Wave divider + checks ticker**: two SVG waves sliding opposite ways;
  a mono ticker of the checks, pausing on hover.
- **Scroll-reveal**: panels/pillars/spec cards rise with stagger via
  IntersectionObserver (JS-gated, 4s safety reveal, no-JS stays visible).
- **Scrollspy**: glass sub-nav highlights the current section.
- **Buttons**: shine sweep on hover, lift, icon nudge, primary gradient
  pan + saturate filter; busy state shimmers and a sea progress line runs
  under the topbar while scanning.
- **Cards**: peer/check/spec/policy/grant cards lift with tinted glow
  shadows and icon play; check cards cascade in when a report renders.
- **Report**: score ring sweeps (1.15s) with count-up and drop-shadow,
  verdict pill pops, feed lines slide in staggered, evidence/fix tinted.
- **Handshake/timeline/messages**: steps slide in, hover nudges, chat
  bubbles spring in; REVOKED/VOID stamp slams in rotated.
- **Trust graph**: nodes pop in, edges are dashed with flowing dashoffset.
- **Dialogs/tour**: spring entrance, backdrop blur+saturate, tour progress
  bar in animated sea gradient; tour highlight gets a sea halo.
- **Micro**: eyebrow live-dot ping, brand shield tilt on hover, badge
  hover tilt, table row wash, input focus ring bloom.

## Icons

Inline SVG sprite, Lucide-style 24px grid / 2px stroke (see
THIRD_PARTY_NOTICES.md). Zero emojis in Aegis-owned UI — audited. The
vendored official runtime (`runtime/`, copied unchanged, Apache-2.0) may
render its own glyphs inside the assistant panel; that is runtime-owned
and documented honestly rather than edited.

## Layout & mobile (v6.1 fixes preserved)

Verdict strip side-by-side at 360px, score ring centred with no overlap,
Judge Tour fits `calc(100vw - 32px)`, compact glass header with icon-only
nav on mobile, leaderboard keeps Score + Verdict on-screen, trust-graph
labels outside nodes, scroll-margin for sticky glass bars, touch targets
≥ 42px. Cache-busting `?v=7` on styles/app/site.

## Honest gaps

No screenshot tooling in the build environment: the redesign is verified
by construction (every class defined, every JS-queried ID present, tests
green), but it needs a real-browser pass at 1440px and 390px after deploy
before screenshots are captured for Devpost.
