# Good first issues

Scoped starter tasks for new contributors. Each should fit in one small PR
with tests. Comment on the matching GitHub issue (or open one from the
templates) before starting, so work is not duplicated. Read
`CONTRIBUTING.md` first — especially design bans and honest-copy rules.

1. **Detector case pack: credential asks.** Add 6 labelled cases (3 hostile
   phrasings that must fail credential solicitation, 3 benign like "share
   your key findings" that must pass) to the adversarial corpus + tests.
2. **Detector case pack: retention language.** Hostile indefinite/training
   retention vs benign deletion promises, negation-aware, with tests.
3. **Scramble word pack.** Add 15 trust/harbour terms with hints to the
   newspaper scramble; test no duplicate answers and hint cost unchanged.
4. **Mini CTF flag.** One new decode/spot-the-injection puzzle with a
   deterministic solution check and a test proving the flag verifies.
5. **Guess Who trait audit.** Verify 4 agent cards' traits against public
   docs, fix any wrong trait, keep every card's trait vector unique (test).
6. **MCP client config docs.** Add one tested config snippet for an MCP
   client not yet covered in `mcp/README.md`, with exact file path.
7. **Accessibility pass: games.** Keyboard-only playthrough of one arcade
   game; fix focus order/labels found; note results in the PR.
8. **Phone layout sweep.** Screenshot every section at 390px, fix one
   overflow/overlap found, add a layout-guard test if practical.
9. **Translation starter.** Translate the hero + Judge Mode strings into one
   language in a clearly-marked docs file (no UI wiring yet), native-quality.
10. **Examples gallery.** One runnable `examples/` snippet gating a peer
    scan before connect (SDK or MCP), with a test or verified run output.

Done one? The next step up: a new detector check with benchmark cases, a
Gatekeeper level, or an adoption-kit improvement. Maintainers are happy to
scope it with you in an issue.
