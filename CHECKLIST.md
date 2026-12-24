# Remaining steps checklist — Aegis / Open Agentic Web Challenge

Deadline: **January 11, 2027, 16:00 UTC** (7:00 PM Qatar). Nothing below has been done yet.

## ⚠ Eligibility first
- [ ] Confirm entrant is **at least the age of majority where they reside** (challenge
      rules). Qatar is not in the excluded-country list, but the age rule still applies.
      If not eligible solo, consider an eligible team/organization entry — do not
      misrepresent age or residence.

## Host it publicly (required: public agentic website URL)
- [ ] Deploy this folder to a static host over HTTPS (Netlify, Vercel, GitHub Pages…).
- [ ] Verify CORS on public artifacts from another origin, e.g.
      `curl -i https://<host>/agent-manifest.json` → `Access-Control-Allow-Origin: *`
      (`_headers` covers Netlify, `vercel.json` covers Vercel; GitHub Pages sends
      `Access-Control-Allow-Origin: *` by default).
- [ ] Open the hosted site, run safe + malicious demo scans, scan Aegis itself,
      scan one real peer URL through the consent dialog, try all three policy modes,
      generate a trust badge, run one attack simulation, and export a report.
- [ ] Visual check on desktop + phone width (UI is responsive by construction;
      screenshot verification was not possible in the build environment).
- [ ] Confirm the network URL works as `<host>/aegis` (manifest at `<host>/agent-manifest.json`).

## Publish the code
- [ ] Create a public GitHub repo, push this folder (MIT `LICENSE` included).
- [ ] Put the live URL + repo URL into `DEVPOST.md` placeholders and the README if desired.
- [ ] Double-check no API keys/secrets are in the repo (none are hardcoded; BYOK is browser-only).

## Optional strengthening (only if time)
- [ ] Claim Mozilla Otari credits via the challenge/Builder Program and test the BYOK
      explanation path with a low-limit key; note any Otari problem for the submission
      form (required only if Otari is used: account email + one problem/improvement).
- [x] Policy modes, trust badge, attack simulator, history/compare, report export, remediation guidance (v2, 13 tests).
- [x] Handshake demo, capability-grant builder, trust graph, badge verification, conformance self-check, Judge Tour, print/reduced-motion polish (v3, 20 tests).
- [ ] On the hosted site: run both handshakes, toggle a critical grant capability, verify + tamper an attestation, run the Judge Tour and conformance self-check, and confirm the graph updates.
- [ ] Add a real-world peer scan screenshot once hosted.
- [ ] List the site with the agentic-websites directory / NANDA registry if desired.

## Devpost submission
- [ ] Register on Devpost for the Open Agentic Web Challenge (Join Hackathon).
- [ ] Create submission: title/tagline/description from `DEVPOST.md`.
- [ ] Add public site URL, screenshots (4 listed in `DEVPOST.md`).
- [ ] Record **<2 minute** YouTube demo using the script in `DEVPOST.md` —
      **entrant's own voice explaining, not AI-generated narration**, no copyrighted music.
- [ ] Upload video publicly to YouTube, paste link into submission.
- [ ] Submit **before Jan 11, 2027 16:00 UTC**; keep the hosted site up through judging.
