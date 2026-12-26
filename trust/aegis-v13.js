// Aegis v13 — signed attestations, score explainability, benchmark ledger.
// Pure logic, no DOM: app.js renders, sdk/aegis.js re-exports, tests verify.
// Signing uses WebCrypto where available (Ed25519 preferred, ECDSA P-256
// fallback). A signature proves the holder of a key issued these exact
// claims — it does not prove the peer is safe, and an ephemeral browser key
// is only as trustworthy as the channel that publishes its public half.
import { AEGIS_VERSION, CHECK_CATALOG, REAL_PEERS, policyVerdict } from "./aegis-trust.js";

// ---------- canonical JSON + base64url ----------
/** Deterministic JSON: object keys sorted at every depth. */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}
export function bytesToBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function base64UrlToBytes(text) {
  const b64 = String(text || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const subtleOf = (opts = {}) => ("subtle" in opts ? opts.subtle : globalThis.crypto?.subtle) || null;
async function sha256Hex(subtle, text) {
  const digest = await subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- signed attestations ----------
export const SIGNING_ALGORITHMS = [
  { id: "Ed25519", generate: { name: "Ed25519" }, sign: { name: "Ed25519" } },
  { id: "ECDSA-P256-SHA256",
    generate: { name: "ECDSA", namedCurve: "P-256" },
    sign: { name: "ECDSA", hash: "SHA-256" } },
];
const algById = (id) => SIGNING_ALGORITHMS.find((a) => a.id === id) || null;

/** Is WebCrypto signing available here at all? (Secure context required.) */
export function signingSupport(opts = {}) {
  const subtle = subtleOf(opts);
  return { supported: Boolean(subtle?.generateKey && subtle?.sign && subtle?.verify),
    preferred: "Ed25519", fallback: "ECDSA-P256-SHA256",
    note: subtle ? "WebCrypto present; Ed25519 tried first, ECDSA P-256 fallback."
      : "WebCrypto unavailable (insecure context or old browser) — hash-only attestation remains." };
}

/**
 * Generate a local signing keypair. The private key is returned to the
 * caller and never exported or stored by Aegis; keep it in memory or your
 * own key store. Returns { supported:false, … } instead of throwing when
 * WebCrypto is unavailable.
 */
export async function generateSigningKey(opts = {}) {
  const subtle = subtleOf(opts);
  if (!subtle?.generateKey) return { supported: false, ...signingSupport(opts) };
  let lastError = null;
  for (const alg of SIGNING_ALGORITHMS) {
    try {
      const keyPair = await subtle.generateKey(alg.generate, true, ["sign", "verify"]);
      const publicJwk = await subtle.exportKey("jwk", keyPair.publicKey);
      const keyId = (await sha256Hex(subtle, canonicalJson(publicJwk))).slice(0, 16);
      return { supported: true, algorithm: alg.id, keyPair, publicJwk, keyId };
    } catch (e) { lastError = e; }
  }
  return { supported: false, reason: String(lastError?.message || lastError || "no algorithm available"),
    ...signingSupport(opts) };
}

function claimsFromReport(report, opts = {}) {
  return {
    type: "aegis-signed-attestation/v1",
    issuer: opts.issuer || "aegis-workbench (ephemeral browser key)",
    issuedAt: opts.now || new Date().toISOString(),
    peer: report.peer, score: report.score, verdict: report.verdict,
    policy: report.policy || "balanced", counts: report.counts,
    checks: (report.checks || []).map((c) => [c.id, c.status, c.deduction || 0]),
    fingerprint: report.fingerprint || null,
    scannedAt: report.scannedAt || null, aegisVersion: AEGIS_VERSION,
    note: "Signed claims about published artifacts at scan time. Evidence, not a guarantee; re-scan after changes.",
  };
}

/**
 * Sign a trust report. Pass a signer from generateSigningKey(), or omit it
 * to mint an ephemeral key for this one attestation. The signed payload is
 * canonical JSON, so verification does not depend on key order.
 */
export async function signTrustReport(report, opts = {}) {
  if (!report || typeof report.score !== "number" || !Array.isArray(report.checks))
    throw Object.assign(new Error("signTrustReport(report) needs a trust report."), { code: "bad-input" });
  const subtle = subtleOf(opts);
  const signer = opts.signer || await generateSigningKey(opts);
  if (!signer.supported || !subtle?.sign)
    return { supported: false, reason: signer.reason || signingSupport(opts).note,
      fallback: "Use the hash-only attestation from makeTrustBadge() in this browser." };
  const alg = algById(signer.algorithm);
  const claims = claimsFromReport(report, opts);
  const payload = canonicalJson(claims);
  const signature = await subtle.sign(alg.sign, signer.keyPair.privateKey,
    new TextEncoder().encode(payload));
  return {
    ...claims,
    signature: {
      algorithm: alg.id, keyId: signer.keyId,
      publicKeyJwk: signer.publicJwk,
      value: bytesToBase64Url(new Uint8Array(signature)),
      signedPayload: "canonical-json(claims without signature)",
    },
  };
}

/**
 * Verify a signed attestation: signature over canonical claims, plus the
 * same score/verdict consistency checks as the hash attestation. Anyone
 * can mint a key and sign anything — `valid` means "these claims are
 * exactly what the holder of this public key signed", nothing more.
 */
export async function verifySignedAttestation(signed, opts = {}) {
  const reasons = [];
  let att = signed;
  if (typeof att === "string") { try { att = JSON.parse(att); } catch { return { valid: false, reasons: ["Not valid JSON."] }; } }
  if (!att || typeof att !== "object") return { valid: false, reasons: ["Signed attestation must be a JSON object."] };
  if (att.type !== "aegis-signed-attestation/v1") reasons.push(`Unexpected type: ${att.type || "(missing)"}`);
  if (typeof att.score !== "number" || att.score < 0 || att.score > 100) reasons.push("Score out of range.");
  if (!["ALLOW", "WARN", "BLOCK"].includes(att.verdict)) reasons.push(`Unknown verdict: ${att.verdict}`);
  if (att.verdict === "ALLOW" && att.score < 50) reasons.push("Verdict ALLOW is inconsistent with a low score.");
  if (att.verdict === "BLOCK" && att.score > 80) reasons.push("Verdict BLOCK is inconsistent with a high score.");
  const sig = att.signature;
  if (!sig || typeof sig !== "object") reasons.push("Missing signature block.");
  const alg = sig ? algById(sig.algorithm) : null;
  if (sig && !alg) reasons.push(`Unsupported signature algorithm: ${sig.algorithm || "(missing)"}`);
  const subtle = subtleOf(opts);
  let signatureValid = false, keyId = sig?.keyId || null;
  if (alg && sig.publicKeyJwk && sig.value) {
    if (!subtle?.verify) reasons.push("WebCrypto unavailable here — signature cannot be checked in this browser.");
    else {
      try {
        const { signature: _drop, ...claims } = att;
        const publicKey = await subtle.importKey("jwk", sig.publicKeyJwk, alg.generate, true, ["verify"]);
        signatureValid = await subtle.verify(alg.sign, publicKey,
          base64UrlToBytes(sig.value), new TextEncoder().encode(canonicalJson(claims)));
        keyId = (await sha256Hex(subtle, canonicalJson(sig.publicKeyJwk))).slice(0, 16);
        if (sig.keyId && sig.keyId !== keyId) reasons.push("keyId does not match the embedded public key.");
        if (!signatureValid) reasons.push("Signature mismatch — claims were edited after signing, or signed by another key.");
      } catch (e) {
        reasons.push("Signature could not be verified: " + String(e?.message || e));
      }
    }
  } else if (sig) reasons.push("Signature block is missing publicKeyJwk or value.");
  return { valid: reasons.length === 0 && signatureValid, signatureValid, reasons,
    algorithm: sig?.algorithm || null, keyId,
    peer: att.peer || null, score: att.score, verdict: att.verdict, issuer: att.issuer || null,
    note: "A valid signature proves these exact claims were signed by the holder of this key. It does not prove the peer is safe, or that the key belongs to who the issuer field claims — publish the public key somewhere trustworthy and re-scan for current truth." };
}

// ---------- score explainability ----------
/**
 * The score as a ledger: start at 100, apply each deduction in size order.
 * Deductions can sum past 100 (the malicious demo sums to 170); the excess
 * is reported as clamped, never hidden.
 */
export function scoreWaterfall(report) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const rows = checks.filter((c) => (c.deduction || 0) > 0)
    .slice().sort((a, b) => b.deduction - a.deduction || String(a.id).localeCompare(String(b.id)));
  let running = 100, applied = 0;
  const steps = rows.map((c) => {
    const before = running;
    running = Math.max(0, running - c.deduction);
    applied += before - running;
    return { id: c.id, findingId: c.findingId || null, category: c.category, status: c.status,
      critical: Boolean(c.critical), deduction: c.deduction,
      realizedDeduction: before - running, runningScore: running,
      remediation: c.remediation || "" };
  });
  const totalDeductions = rows.reduce((s, c) => s + c.deduction, 0);
  return { start: 100, steps, totalDeductions, appliedDeductions: applied,
    clampedExcess: totalDeductions - applied, finalScore: running,
    reportedScore: typeof report?.score === "number" ? report.score : null,
    agrees: typeof report?.score === "number" ? running === report.score : null };
}

function projected(report, fixedIds) {
  const fixed = new Set(fixedIds);
  const checks = (report.checks || []).map((c) => fixed.has(c.id)
    ? { ...c, status: "pass", deduction: 0, critical: false } : c);
  const score = Math.max(0, 100 - checks.reduce((s, c) => s + (c.deduction || 0), 0));
  return { score, verdict: policyVerdict(score, checks, report.policy || "balanced"),
    critical: checks.some((c) => c.critical && c.status === "fail"),
    counts: { pass: checks.filter((c) => c.status === "pass").length,
      warn: checks.filter((c) => c.status === "warn").length,
      fail: checks.filter((c) => c.status === "fail").length } };
}

/**
 * Counterfactual remediation: what fixing each finding — alone, and in a
 * greedy best-first plan — would do to score and verdict. Gains are the
 * realized score movement, so a fix hidden behind the 0 clamp honestly
 * shows +0 until enough other fixes land.
 */
export function counterfactuals(report) {
  const open = (report?.checks || []).filter((c) => c.status !== "pass");
  const singles = open.map((c) => {
    const p = projected(report, [c.id]);
    return { id: c.id, findingId: c.findingId || null, category: c.category, status: c.status,
      critical: Boolean(c.critical), deduction: c.deduction || 0,
      projectedScore: p.score, gain: p.score - report.score, projectedVerdict: p.verdict,
      clearsCritical: Boolean(report.critical) && !p.critical,
      remediation: c.remediation || "" };
  }).sort((a, b) => b.gain - a.gain || Number(b.critical) - Number(a.critical)
    || b.deduction - a.deduction || String(a.id).localeCompare(String(b.id)));
  // Greedy plan: repeatedly take the fix with the best realized gain next
  // (critical first on ties), recording the running projection.
  const plan = [], fixed = [];
  let current = { score: report.score, verdict: report.verdict };
  const remaining = new Map(open.map((c) => [c.id, c]));
  while (remaining.size) {
    let best = null;
    for (const c of remaining.values()) {
      const p = projected(report, [...fixed, c.id]);
      const cand = { c, p, gain: p.score - current.score };
      if (!best || cand.gain > best.gain
        || (cand.gain === best.gain && Boolean(c.critical) && !best.c.critical)
        || (cand.gain === best.gain && Boolean(c.critical) === Boolean(best.c.critical)
          && (c.deduction || 0) > (best.c.deduction || 0))) best = cand;
    }
    fixed.push(best.c.id); remaining.delete(best.c.id);
    plan.push({ step: plan.length + 1, id: best.c.id, category: best.c.category,
      critical: Boolean(best.c.critical), deduction: best.c.deduction || 0,
      gain: best.gain, projectedScore: best.p.score, projectedVerdict: best.p.verdict,
      remediation: best.c.remediation || "" });
    current = best.p;
  }
  return { current: { score: report.score, verdict: report.verdict, critical: Boolean(report.critical) },
    singles, plan, fixAll: projected(report, open.map((c) => c.id)),
    bestSingleFix: singles[0] || null };
}
/** Project an arbitrary set of fixes (the interactive simulator). */
export function projectFixes(report, fixedIds = []) {
  const p = projected(report, fixedIds);
  return { ...p, gain: p.score - report.score, fixed: [...new Set(fixedIds)] };
}

// ---------- benchmark ledger ----------
/**
 * Precision/recall-style summary over labeled corpus outcomes.
 * rows: [{ label: benign|borderline|malicious, check, expect, got }]
 * "Flagged" means warn or fail. Definitions are returned with the numbers
 * so the page can print them next to the metrics — no naked percentages.
 */
export function summarizeBenchmark(rows = []) {
  const list = Array.isArray(rows) ? rows : [];
  const byLabel = {};
  for (const label of ["benign", "borderline", "malicious"]) {
    const s = list.filter((r) => r.label === label);
    byLabel[label] = { cases: s.length,
      exact: s.filter((r) => r.got === r.expect).length,
      pass: s.filter((r) => r.got === "pass").length,
      warn: s.filter((r) => r.got === "warn").length,
      fail: s.filter((r) => r.got === "fail").length };
  }
  const flagged = list.filter((r) => r.got !== "pass");
  const shouldFlag = list.filter((r) => r.label !== "benign");
  const ratio = (a, b) => (b ? Math.round((a / b) * 1000) / 1000 : null);
  const coverage = CHECK_CATALOG.map(({ id, category, findingId }) => {
    const s = list.filter((r) => r.check === id);
    return { id, category, findingId, cases: s.length,
      exact: s.filter((r) => r.got === r.expect).length,
      benign: s.filter((r) => r.label === "benign").length,
      borderline: s.filter((r) => r.label === "borderline").length,
      malicious: s.filter((r) => r.label === "malicious").length };
  });
  return {
    cases: list.length,
    exactStatus: { matched: list.filter((r) => r.got === r.expect).length,
      rate: ratio(list.filter((r) => r.got === r.expect).length, list.length) },
    byLabel,
    metrics: {
      maliciousFailRecall: ratio(byLabel.malicious.fail, byLabel.malicious.cases),
      benignSpecificity: ratio(byLabel.benign.pass, byLabel.benign.cases),
      borderlineWarnRate: ratio(byLabel.borderline.warn, byLabel.borderline.cases),
      flagPrecision: ratio(flagged.filter((r) => r.label !== "benign").length, flagged.length),
      flagRecall: ratio(shouldFlag.filter((r) => r.got !== "pass").length, shouldFlag.length),
    },
    definitions: {
      maliciousFailRecall: "share of malicious cases the named check failed outright",
      benignSpecificity: "share of benign cases the named check passed (1 − false-flag rate)",
      borderlineWarnRate: "share of borderline cases landing exactly on warn",
      flagPrecision: "of cases flagged warn/fail, share that were not labeled benign",
      flagRecall: "of borderline+malicious cases, share flagged warn/fail",
    },
    coverage,
    checksCovered: coverage.filter((c) => c.cases > 0).length,
    checksTotal: CHECK_CATALOG.length,
  };
}

/**
 * Published benchmark snapshot. A test re-runs the labeled corpus through
 * analyzePeer and asserts these numbers still match, so the page cannot
 * drift from the detector. The corpus is self-authored regression data —
 * perfect scores here prove the detector still does what its authors
 * labeled, not field accuracy against unseen peers.
 */
export const BENCHMARK_SNAPSHOT = {
  corpus: "tests/fixtures/adversarial-corpus.mjs",
  method: "Each case mutates the fictional Harbor Library peer once and labels the expected status of one named check; the harness scans with CORS * from https://example.org/.",
  date: "2026-12-26",
  cases: 150,
  exactStatus: { matched: 150, rate: 1 },
  byLabel: {
    benign: { cases: 46, exact: 46, pass: 46, warn: 0, fail: 0 },
    borderline: { cases: 19, exact: 19, pass: 0, warn: 19, fail: 0 },
    malicious: { cases: 85, exact: 85, pass: 0, warn: 0, fail: 85 },
  },
  metrics: { maliciousFailRecall: 1, benignSpecificity: 1, borderlineWarnRate: 1,
    flagPrecision: 1, flagRecall: 1 },
  checksCovered: 16, checksTotal: 16,
  coverage: [
    ["conformance", 2], ["injection", 37], ["hidden-text", 5], ["sly-data", 9],
    ["permissions", 13], ["consent", 4], ["budget", 8], ["peer-policy", 5],
    ["credentials", 29], ["cors", 3], ["transparency", 3], ["identity", 5],
    ["impersonation", 4], ["retention", 15], ["webhook", 5], ["context-claim", 3],
  ].map(([id, cases]) => ({ id, cases, exact: cases })),
  caveats: [
    "Self-authored labeled corpus: a regression benchmark, not an independent evaluation. Treat 100% as 'no known labeled case regressed', never as field accuracy.",
    "One mutation per case against one fictional peer; combined attacks and unseen phrasings/languages will do worse.",
    "Real-peer rows are a dated snapshot of three contributed sites, re-scanned live in the workbench.",
  ],
  realPeers: REAL_PEERS.map((p) => ({ name: p.name, url: p.url, snapshot: p.snapshot })),
};
