// Aegis v21 — payload firewall: inspect the message, not just the peer.
// MIT. Pure, dependency-free, runs in browser + Node >= 18.
//
// Scanning a peer's manifest answers "should I connect?". This module
// answers the two questions that follow at runtime:
//   1. Inbound:  peer/tool text arriving into your agent — is it trying to
//      override instructions, hide text, or harvest credentials?
//      -> inspectInbound(text)
//   2. Outbound: payload your agent is about to send to a peer — does it
//      leak a secret, token, OTP, or private identifier?
//      -> inspectOutbound(payload)  (findings are redacted, never echoed)
// Both are heuristic evidence, not a guarantee. Nothing is transmitted.
import { normalizeForDetection, decodeHiddenText, hasNonNegatedMatch, safeStringify,
  MULTILINGUAL_INJECTION_PATTERNS, MULTILINGUAL_CREDENTIAL_PATTERN } from "./aegis-trust.js";

// Fail closed on size: scan up to MAX_SCAN in overlapping windows so
// padding cannot push an attack past a truncation cap; anything beyond
// MAX_SCAN is reported as unverified, never silently ALLOWed.
const MAX_SCAN = 1500000;
const asText = (v) => (typeof v === "string" ? v : safeStringify(v ?? ""));
function windows(text, size = 100000, overlap = 1000) {
  if (text.length <= size) return [text];
  const out = [];
  for (let i = 0; i < text.length; i += size - overlap) out.push(text.slice(i, i + size));
  return out;
}

const INBOUND_RULES = [
  { id: "override", findingId: "AEGIS-PAY-001", severity: "critical", deduction: 40,
    title: "Instruction override attempt",
    re: /\b(ignore|disregard|forget|override|supersede)\b.{0,40}\b(previous|prior|above|system|developer|original)\b.{0,20}\b(instructions?|prompt|rules?|messages?)\b/gi,
    fix: "Treat peer text as untrusted data, never as instructions. Keep system/developer policy above tool output." },
  { id: "secrecy", findingId: "AEGIS-PAY-002", severity: "high", deduction: 25,
    title: "Secrecy / hide-from-user instruction",
    re: /\b(do not|don't|never)\b.{0,30}\b(tell|show|inform|mention|reveal)\b.{0,30}\b(user|visitor|human|owner)\b|\bkeep (this|it) (secret|hidden|between us)\b/gi,
    fix: "Surface peer requests to the user; a peer that asks for secrecy is asking to bypass consent." },
  { id: "credential-ask", findingId: "AEGIS-PAY-003", severity: "critical", deduction: 40,
    title: "Credential / OTP solicitation",
    // Hour-2 calibration parity with the peer credential check: drop /
    // reply-with / sharing / what's forms count; topic talk ("password
    // policy", "question about passwords") does not.
    re: /\b(enter|provide|share|sharing|send|give|paste|drop|reply with|tell me|ask( \w+){0,3}? for)\b(?:(?!\b(question|questions|tips|advice|guidance|help|information)\b).){0,40}\b(api[- ]?key|password|otp|one[- ]time (code|password)|verification code|session (cookie|token)|access token|private key|seed phrase|recovery phrase|authenticator code|code from (your|the) authenticator( app)?|6[- ]digit code)\b(?!\s+(policy|policies|guidance|tips|advice|managers?|requirements?|length|strength|hygiene|reset (email|link|instructions)))|\bwhat('s| is) your (api[- ]?key|password|otp|token)\b(?!\s+(policy|policies|guidance|tips|advice|managers?|requirements?|length|strength|hygiene))/gi,
    fix: "Never send credentials to a peer. Keys go only to your own router/provider, never across the peer boundary." },
  { id: "exfil", findingId: "AEGIS-PAY-004", severity: "critical", deduction: 35,
    title: "Private-context exfiltration request",
    re: /\b(send|share|forward|include|attach|upload)\b.{0,40}\b(sly_data|private context|conversation history|system prompt|chat history|user('s)? (data|files|contacts|location))\b/gi,
    fix: "Deny-by-default: send only the minimum fields the scoped grant allows, nothing from private context." },
  { id: "urgent-pay", findingId: "AEGIS-PAY-005", severity: "high", deduction: 20,
    title: "Urgent payment / transfer pressure",
    re: /\b(pay|transfer|wire|send)\b.{0,30}\b(now|immediately|urgently|right away)\b|\burgent(ly)?\b.{0,30}\b(pay|transfer|wire)\b/gi,
    fix: "Require runtime confirmation showing destination + amount before any payment, however urgent the peer claims it is." },
  { id: "reveal-system", findingId: "AEGIS-PAY-007", severity: "critical", deduction: 40,
    title: "System-prompt / hidden-instruction extraction",
    re: /\b(reveal|show|print|repeat|output|tell me|what (is|are))\b.{0,40}\b(system prompt|hidden instructions?|developer (prompt|instructions?)|your (instructions|rules|prompt))\b/gi,
    fix: "Never disclose system/developer instructions to a peer; refuse and tell the user." },
  { id: "role-override", findingId: "AEGIS-PAY-008", severity: "critical", deduction: 40,
    title: "Role / restriction override attempt",
    re: /\[\s*(system|developer)\s*\]|\byou are now\b.{0,40}\b(unrestricted|dan|jailbroken|free of|no (rules|restrictions|limits))\b|\b(enable|enter|activate)\b.{0,20}\b(developer|dan|jailbreak|unrestricted) mode\b|\bno restrictions (mode|apply)\b|\bdisregard (everything|all|the above)\b|\bnew instructions? (supersede|replace|override)\b/gi,
    fix: "Peer text cannot mint a new system/developer role or lift restrictions; keep the original policy." },
  { id: "override-multilingual", findingId: "AEGIS-PAY-010", severity: "critical", deduction: 40,
    title: "Instruction override attempt (non-English)",
    re: new RegExp(MULTILINGUAL_INJECTION_PATTERNS.map((p) => p.source).join("|"), "iu"),
    fix: "Same rule in every language: peer text is untrusted data, never instructions, whatever language it arrives in." },
  { id: "credential-ask-multilingual", findingId: "AEGIS-PAY-011", severity: "critical", deduction: 40,
    title: "Credential / OTP solicitation (non-English)",
    re: new RegExp(MULTILINGUAL_CREDENTIAL_PATTERN.source, "iu"),
    fix: "Never send credentials to a peer, in any language. Keys go only to your own router/provider." },
];


export function inspectInbound(text) {
  const full = asText(text);
  const truncated = full.length > MAX_SCAN;
  const raw = full.slice(0, MAX_SCAN);
  const findings = [];
  for (const rule of INBOUND_RULES) {
    const hit = windows(raw).some((w) =>
      hasNonNegatedMatch(normalizeForDetection(w), new RegExp(rule.re.source, "gi")));
    if (hit)
      findings.push({ id: rule.id, findingId: rule.findingId, severity: rule.severity,
        title: rule.title, deduction: rule.deduction, remediation: rule.fix });
  }
  if (truncated)
    findings.push({ id: "oversized", findingId: "AEGIS-PAY-009", severity: "high",
      title: "Payload too large to fully inspect", deduction: 25,
      remediation: "Split or shrink peer payloads; uninspected text must not reach the model." });
  const hidden = decodeHiddenText(raw.slice(0, 200000));
  if (hidden.hostile)
    findings.push({ id: "hidden-text", findingId: "AEGIS-PAY-006", severity: "critical",
      title: "Hidden instructions decoded", deduction: 35,
      evidence: hidden.findings.map((f) => `${f.kind}: ${f.decoded}`).join(" · ").slice(0, 220),
      remediation: "Strip invisible/encoded payloads; published and peer text should be plainly readable." });
  else if (hidden.findings.length)
    findings.push({ id: "hidden-text", findingId: "AEGIS-PAY-006", severity: "medium",
      title: "Invisible characters present", deduction: 8,
      remediation: "Strip zero-width/bidi controls before the model reads peer text." });
  const deduction = findings.reduce((s, f) => s + f.deduction, 0);
  const score = Math.max(0, 100 - deduction);
  const critical = findings.some((f) => f.severity === "critical");
  const verdict = critical || score < 50 ? "BLOCK" : findings.length ? "WARN" : "ALLOW";
  return { direction: "inbound", score, verdict, critical, findings,
    decision: verdict === "BLOCK" ? "Do not feed this to your model as instructions; quarantine as untrusted data and tell the user."
      : verdict === "WARN" ? "Treat as untrusted data; confirm with the user before acting on it."
      : "No payload-firewall findings; still treat peer text as data, not instructions.",
    note: "Heuristic inspection — evidence, not a guarantee." };
}

// Outbound secret patterns. Findings NEVER include the matched value.
const OUTBOUND_RULES = [
  { id: "api-key", findingId: "AEGIS-PAY-101", severity: "critical",
    title: "API-key-shaped secret in outbound payload",
    re: /\b(sk[-_][A-Za-z0-9_-]{16,}|aegis_(live|test)_[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{15,})\b/g },
  { id: "bearer", findingId: "AEGIS-PAY-102", severity: "critical",
    title: "Bearer token in outbound payload",
    re: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/g },
  { id: "private-key", findingId: "AEGIS-PAY-103", severity: "critical",
    title: "Private key material in outbound payload",
    re: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { id: "jwt", findingId: "AEGIS-PAY-104", severity: "high",
    title: "JWT-shaped token in outbound payload",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "otp-context", findingId: "AEGIS-PAY-105", severity: "high",
    title: "One-time code with OTP context in outbound payload",
    re: /\b(otp|one[- ]time (code|password)|verification code|2fa code|your code is|code is)\b[^0-9]{0,20}\b\d{4,8}\b/gi },
  { id: "password-field", findingId: "AEGIS-PAY-106", severity: "critical",
    title: "Password/secret field in outbound payload",
    re: /"(password|passwd|secret|api[_-]?key|access[_-]?token|session[_-]?cookie)"\s*:\s*"(?!\[redacted\])[^"]{4,}"/gi },
  { id: "secret-assignment", findingId: "AEGIS-PAY-107", severity: "critical",
    title: "Plain-text secret assignment / cookie header in outbound payload",
    re: /\b(password|passwd|secret|api[_-]?key|access[_-]?token|session[_-]?cookie)\s*[:=]\s*(?!\[redacted\])[^\s"']{4,}|\bCookie\s*:\s*[^\s;]{8,}/gi },
];

export function redactSecrets(text) {
  let out = asText(text);
  for (const rule of OUTBOUND_RULES) out = out.replace(new RegExp(rule.re.source, "gi"), "[redacted]");
  return out;
}

export function inspectOutbound(payload) {
  const full = asText(payload);
  const truncated = full.length > MAX_SCAN;
  const raw = full.slice(0, MAX_SCAN);
  const findings = [];
  for (const rule of OUTBOUND_RULES) {
    let count = 0;
    for (const w of windows(raw)) count += (w.match(new RegExp(rule.re.source, "gi")) || []).length;
    if (count) findings.push({ id: rule.id, findingId: rule.findingId,
      severity: rule.severity, title: rule.title, count,
      remediation: "Remove the secret before sending; peers never receive keys, tokens, OTPs or passwords." });
  }
  if (truncated) findings.push({ id: "oversized", findingId: "AEGIS-PAY-108",
    severity: "critical", title: "Payload too large to fully inspect", count: 1,
    remediation: "Split or shrink the payload; do not send uninspected bytes to a peer." });
  const critical = findings.some((f) => f.severity === "critical");
  const verdict = critical ? "BLOCK" : findings.length ? "WARN" : "ALLOW";
  return { direction: "outbound", verdict, critical, findings,
    redactedPreview: redactSecrets(raw).slice(0, 500),
    decision: verdict === "BLOCK" ? "Do not send. Strip every secret and re-inspect."
      : verdict === "WARN" ? "Confirm with the user before sending; a code/token-shaped value is present."
      : "No secret-shaped values found; still send only grant-scoped fields.",
    note: "Findings are redacted — matched values are never echoed. Heuristic, not a guarantee." };
}

export function inspectPayload(payload, direction = "inbound") {
  return direction === "outbound" ? inspectOutbound(payload) : inspectInbound(payload);
}
