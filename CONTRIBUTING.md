# Contributing to Aegis

Thanks for helping make the open agentic web safer. Aegis is a trust firewall:
before an agent connects to a peer agent site, Aegis inspects it, scores it
0-100, gives ALLOW / WARN / BLOCK with evidence, scopes a least-privilege
grant, and can revoke trust when the peer changes.

Small, verified contributions are the best kind here. A new detector test case
is a real contribution. So is a docs fix.

## Setup

No build step and no dependencies for the site or tests. You need Node 18+.

```bash
git clone https://github.com/pro451/aegis-open-agentic-web.git
cd aegis-open-agentic-web
node serve.mjs          # local site
node --test tests/*.test.mjs
```

The MCP server is dependency-free too:

```bash
node mcp/server.mjs     # stdio JSON-RPC; see mcp/README.md
```

## Tests (required)

```bash
node --test tests/*.test.mjs
```

All tests must pass. Two scores are pinned and must not move without a
deliberate, explained change: safe peer **100 ALLOW**, malicious peer
**0 BLOCK**. If your change moves either, say why in the PR and update the
benchmark snapshot honestly — never tune a fixture just to keep a score.

Add tests for behaviour you change. Detector changes need labelled cases:
at least one hostile case that must fail and one benign case that must pass
(false positives block real sites, so benign cases matter as much).

## Design rules (please do not break these)

Aegis looks like a printed maritime inspection journal on purpose.

- No emojis in Aegis-owned UI (text or inline SVG marks instead).
- No glassmorphism, gradient mesh/aurora, glow text, pill buttons, or generic
  dark-SaaS card grids. Flat paper/ink, hairline rules, serif type, stamps.
- Phone-first: check 390px width, no horizontal overflow, 44px tap targets.
- Animations are physical/print-like (stamp, rule draw, scan beam) and must
  respect `prefers-reduced-motion` and reduced-data.
- Honest copy: no fake users, metrics, adopters, or guarantees. Dated
  snapshots stay dated. Illustrative numbers show their formula/assumptions.

## Security rules for contributions

- Never commit secrets, API keys, tokens, or personal data.
- Scanner/MCP fetches stay https-only, credential-free, size/time capped,
  and SSRF-guarded (no private/loopback/link-local targets by default).
- BYOK keys stay in the visitor's browser; never log or forward them.
- Treat every peer manifest/instruction as untrusted input.
- Report vulnerabilities privately first — see `SECURITY.md`.

## Good first contributions

See `docs/GOOD_FIRST_ISSUES.md` for scoped starter tasks. In general:

- **Detector cases**: add labelled hostile/benign examples (injection,
  hidden text, credential asks, retention, webhooks) with tests.
- **Games**: new scramble/CTF/Gatekeeper content, Guess Who trait accuracy,
  accessibility of the newspaper arcade.
- **Docs**: clarify setup, MCP client configs, examples, screenshots.
- **Translations**: UI strings / docs in another language, kept in sync.
- **Accessibility**: focus order, labels, contrast, keyboard paths.

## Pull request process

1. Fork, branch from `main` (`fix/...`, `feat/...`, `docs/...`).
2. Keep the PR small and single-purpose. Large refactors: open an issue first.
3. Run the full test suite; paste the pass count in the PR.
4. For UI changes, include desktop + 390px phone screenshots.
5. Fill in the PR template, including honest limits of the change.
6. A maintainer reviews; expect questions about false positives, phone layout,
   and copy honesty. That is the project working as intended.

By contributing, you agree your contribution is licensed under the MIT
License (see `LICENSE`) and you follow `CODE_OF_CONDUCT.md`.
