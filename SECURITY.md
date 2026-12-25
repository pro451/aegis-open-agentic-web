# Security Policy

Aegis inspects untrusted peer agent sites, so security reports are taken
seriously — including detector bypasses and false positives that block
legitimate sites.

## Reporting a vulnerability

Please do **not** open a public issue for an exploitable vulnerability.
Use GitHub's private vulnerability reporting for this repository if it is
enabled (Security tab → Report a vulnerability). If that is unavailable,
open a minimal public issue titled "Security contact request" with no
technical details, and a maintainer will arrange a private channel.

Include, privately: what you found, a minimal reproduction (fixture or
manifest excerpt, not real credentials), impact, and suggested fix if you
have one. Never include real API keys, tokens, or personal data.

## Scope

In scope: detector bypasses/false positives, scanner or MCP SSRF and
fetch-safety issues, XSS/injection in report/badge/widget rendering,
API-key handling, signed-attestation verification, consent-receipt or
grant logic flaws.

Out of scope: the fictional demo peers' intentional hostility, illustrative
risk-pricing numbers, self-asserted badges labelled as such, and issues
requiring a compromised browser/device.

## Expectations

- Acknowledge first, fix in the open once a patch is ready, credit the
  reporter unless they prefer anonymity.
- Aegis detection is heuristic: a score is evidence, not a guarantee.
  Reports that improve calibration (with labelled cases) are welcome as
  normal contributions — see `CONTRIBUTING.md`.
