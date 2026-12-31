// Aegis SDK v11 — public, client-side API for the trust firewall.
// MIT. No API key, no server: every call runs in the caller's browser (or
// Node >= 18) against the peer's *published* manifest + network artifacts.
// Static hosting means there is no hosted REST endpoint to call — this SDK
// IS the API. See ../api.html and ../openapi.json for the full surface.
//
//   import { Aegis } from "https://pro451.github.io/aegis-open-agentic-web/sdk/aegis.js";
//   const report = await Aegis.scan("https://partner.example/agents/");
//   if (report.verdict === "BLOCK") refuseToConnect(report);
//
// Classic-script / UMD-ish use: <script type="module" src=".../sdk/aegis.js">
// also installs window.Aegis for non-module code on the same page.
import {
  AEGIS_VERSION, POLICIES, FINDING_IDS, analyzePeer, fetchPeer, normalizePeerUrl,
  buildCapabilityGrant, defaultGrantSelection, listCapabilities, buildPolicy,
  policyYaml, validatePolicy, makeTrustBadge, badgeSvg, verifyAttestation,
  quoteInsurance, consentReceipt, runHandshake, simulateAttack, ATTACK_SCENARIOS,
  runCanaryProbe, assessDrift, snapshotPeer, decodeHiddenText, REAL_PEERS,
  resolvePeerUrl, buildTrustTimeline, encodeReportShare, decodeReportShare, ATTACK_OUTCOMES, validateReport,
} from "../trust/aegis-trust.js";
export { validateReport } from "../trust/aegis-trust.js";
import { ApiKeyRegistry, parseApiKey, KEY_SCOPES, KEY_ERROR_CODES } from "./keys.js";
import { generateSigningKey, signTrustReport, verifySignedAttestation, signingSupport,
  scoreWaterfall, counterfactuals, projectFixes, BENCHMARK_SNAPSHOT } from "../trust/aegis-v13.js";
export { generateSigningKey, signTrustReport, verifySignedAttestation, signingSupport,
  scoreWaterfall, counterfactuals, projectFixes, BENCHMARK_SNAPSHOT } from "../trust/aegis-v13.js";
export { ApiKeyRegistry, parseApiKey, generateApiKey, hashApiKey, KEY_SCOPES, KEY_ERROR_CODES } from "./keys.js";
import { inspectInbound, inspectOutbound, inspectPayload, inspectToolDrift, redactSecrets } from "../trust/aegis-v21.js";
export { inspectInbound, inspectOutbound, inspectPayload, inspectToolDrift, redactSecrets } from "../trust/aegis-v21.js";

/** SDK surface version (the API contract), independent of the checker build. */
export const SDK_VERSION = "21.14.0";

/** Error codes every SDK method can throw, with an `error.code` string. */
export const ERROR_CODES = Object.freeze({
  "empty": "No peer URL was supplied.",
  "invalid-url": "The peer URL could not be parsed.",
  "bad-protocol": "Only http(s) peer URLs can be scanned.",
  "network-url": "A network JSON URL was pasted; pass the site folder or agent-manifest.json instead.",
  "insecure-origin": "Refusing to fetch a non-https peer origin (loopback/same-origin excepted).",
  "cors-or-network": "Peer unreachable, or it sends no CORS headers so browsers block the read.",
  "http": "Peer artifact returned a non-2xx HTTP status (see error.status).",
  "invalid-json": "Peer artifact is not valid JSON.",
  "too-large": "Peer artifact exceeds the size cap; Aegis refuses oversized artifacts.",
  "no-network": "Manifest has no networks[0].hocon network definition.",
  "bad-input": "Argument shape not recognised by this SDK method.",
  "unknown-endpoint": "Aegis.api() was given an endpoint that does not exist.",
  "scan-failed": "Scan failed for an unclassified reason (see error.message).",
});

function badInput(message) {
  return Object.assign(new Error(message), { code: "bad-input" });
}
function isReport(x) {
  return Boolean(x && typeof x === "object" && typeof x.score === "number"
    && ["ALLOW", "WARN", "BLOCK"].includes(x.verdict) && Array.isArray(x.checks));
}

/**
 * Create an Aegis client with bound defaults.
 * @param {object} [defaults]
 * @param {"strict"|"balanced"|"developer"} [defaults.policy="balanced"]
 * @param {Function} [defaults.fetchFn] fetch implementation (tests / Node).
 * @param {boolean} [defaults.requireHttps=true] refuse non-https peer origins.
 * @param {string} [defaults.apiKey] optional Aegis API key (aegis_live_/aegis_test_).
 *   When supplied it is verified against the local registry on every call:
 *   format, hash, revocation, expiry, per-method scope, rate limit, usage
 *   counting. Test keys may only scan demo/offline data. No key = open
 *   workbench mode (the trust checks themselves need no key). This is app
 *   identity/scoping, not server auth — see sdk/keys.js. Distinct from BYOK
 *   provider keys, which pay for the visitor's LLM and never reach Aegis.
 * @param {ApiKeyRegistry} [defaults.keyRegistry] registry to verify against.
 * @returns {object} client with scan/analyze/grant/policy/badge/verify/quote/api…
 */
export function createAegis(defaults = {}) {
  const base = { policy: "balanced", requireHttps: true, ...defaults };
  const registry = base.keyRegistry || (base.apiKey ? new ApiKeyRegistry() : null);
  const METHOD_SCOPES = { scan: "scan:read", analyze: "scan:read", payload: "scan:read",
    simulate: "scan:read", grant: "grant:write",
    policy: "policy:write", badge: "badge:write", verify: "badge:verify",
    quote: "quote:read", receipt: "receipt:write", handshake: "scan:read" };
  let lastKeyCheck = null;
  // Demo/offline target for test keys, decided from the parsed URL — never
  // substring matching, which "https://localhost.evil.example/" and
  // "https://evil.example/peers/safe-peer/" would both defeat. A relative
  // demo path, a loopback host, or a report/artifacts target (no fetch)
  // counts; any other absolute URL is a real peer.
  function isDemoTarget(target) {
    const url = typeof target === "string" ? target : target?.url;
    if (!url || typeof url !== "string") return true; // report / artifacts: offline
    let u;
    try { u = new URL(url, "http://127.0.0.1/"); } catch { return false; }
    if (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return true;
    const relative = !/^[a-z][a-z0-9+.-]*:/i.test(url.trim());
    return relative && /(^|\/)peers\/(safe|malicious)-peer(\/|$)/.test(u.pathname);
  }
  // Authorization is never caller-optional: there is no options flag that
  // skips it. Internal steps (the scan inside grant/policy/badge/…) call
  // the *Internal helpers below directly, after the outer method authorized
  // once — one scope check, one rate-limit token, one usage count per call,
  // and the test-key demo restriction applies to every method that would
  // fetch a peer URL, not just scan.
  async function authorize(method, target) {
    if (!base.apiKey) { lastKeyCheck = null; return null; }
    const scope = METHOD_SCOPES[method] || null;
    const res = await registry.verify(base.apiKey, { scope });
    lastKeyCheck = { prefix: parseApiKey(base.apiKey)?.prefix || "malformed",
      scope, ok: res.ok, code: res.code || null, at: new Date().toISOString() };
    if (!res.ok) throw Object.assign(new Error(res.message), { code: res.code });
    if (res.record.mode === "test" && !isDemoTarget(target)) {
      lastKeyCheck = { ...lastKeyCheck, ok: false, code: "AEGIS-KEY-006" };
      throw Object.assign(new Error(KEY_ERROR_CODES["AEGIS-KEY-006"]),
        { code: "AEGIS-KEY-006" });
    }
    return res.record;
  }

  /**
   * Analyze already-fetched artifacts. Synchronous, offline, deterministic.
   * @param {object} manifest parsed agent-manifest.json
   * @param {object} network parsed resolved network JSON (tools array)
   * @param {object} [options] { policy, origin, corsAllowOrigin }
   * @returns {object} trust report { score, verdict, counts, checks[], … }
   */
  function analyzeInternal(manifest, network, options = {}) {
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)
        || !network || typeof network !== "object" || Array.isArray(network))
      throw badInput("Aegis.analyze(manifest, network) needs two parsed JSON objects.");
    return analyzePeer(manifest, network, { policy: base.policy, ...options });
  }
  function analyze(manifest, network, options = {}) {
    // Key verification is async (SHA-256), so a synchronous analyze cannot
    // enforce a configured key's scope/expiry/rate limit. Refuse rather
    // than silently bypass: keyed callers use api("POST /v1/analyze", …),
    // which authorizes first. Unkeyed (open workbench) analyze is unchanged.
    if (base.apiKey) throw Object.assign(new Error(
      "This client has an API key, and synchronous analyze() cannot verify it. "
      + 'Use await client.api("POST /v1/analyze", { manifest, network }) so the key is checked.'),
      { code: "AEGIS-KEY-005" });
    return analyzeInternal(manifest, network, options);
  }

  /**
   * Scan a peer: fetch its public manifest + network (GET, no credentials,
   * size/time capped), then analyze. Also accepts { manifest, network } or
   * { url } so callers with artifacts in hand skip the fetch.
   * Consent note: fetching a third origin is a network contact — ask your
   * visitor first, naming the exact origin (spec consent-before-contact).
   * @param {string|{url:string}|{manifest:object,network:object}} target
   * @param {object} [options] { policy, fetchFn, requireHttps, timeoutMs, maxBytes }
   * @returns {Promise<object>} trust report (plus .source {baseUrl, manifestUrl, networkUrl, corsAllowOrigin} when fetched)
   */
  async function scan(target, options = {}) {
    await authorize("scan", target);
    return scanInternal(target, options);
  }
  async function scanInternal(target, options = {}) {
    const opts = { ...base, ...options };
    if (target && typeof target === "object" && target.manifest && target.network)
      return analyzeInternal(target.manifest, target.network, opts);
    const url = typeof target === "string" ? target : target?.url;
    if (!url) throw badInput("Aegis.scan(url) needs a peer URL string, { url }, or { manifest, network }.");
    const fetched = await fetchPeer(resolvePeerUrl(url, opts.baseUrl), opts.fetchFn || fetch, {
      requireHttps: opts.requireHttps, timeoutMs: opts.timeoutMs, maxBytes: opts.maxBytes,
      baseUrl: opts.baseUrl,
    });
    const report = analyzePeer(fetched.manifest, fetched.network, {
      policy: opts.policy, origin: fetched.origin, corsAllowOrigin: fetched.corsAllowOrigin,
    });
    report.source = { baseUrl: fetched.baseUrl, manifestUrl: fetched.manifestUrl,
      networkUrl: fetched.networkUrl, corsAllowOrigin: fetched.corsAllowOrigin };
    return report;
  }

  /** Resolve a report-or-target argument to a report. */
  async function toReport(target, options) {
    // The outer method already authorized (incl. test-key demo rule), so
    // the fetch inside grant/policy/badge/quote/receipt/handshake does not
    // re-authorize, double-count usage, or demand an extra scan:read scope.
    if (isReport(target)) {
      const v = validateReport(target);
      if (!v.valid) throw badInput("Refusing inconsistent report (re-scan the peer instead): " + v.reasons.join("; "));
      return target;
    }
    return scanInternal(target, options);
  }
  function grantInternal(report, options = {}) {
    const selected = options.selected ?? defaultGrantSelection(report);
    return buildCapabilityGrant(report, selected, options);
  }

  /**
   * Build a least-privilege capability grant from a report (or scan target).
   * A BLOCK verdict always yields status "denied" with nothing allowed.
   * @param {object|string} target report, URL, or artifacts
   * @param {object} [options] { selected?: string[], purpose, ttlMinutes, policy }
   */
  async function grant(target, options = {}) {
    await authorize("grant", target);
    const report = await toReport(target, options);
    return grantInternal(report, options);
  }

  /**
   * Export enforceable policy-as-code (JSON object + YAML rendering).
   * @returns {Promise<{policy:object, yaml:string, validation:object}>}
   */
  async function policy(target, options = {}) {
    await authorize("policy", target);
    const report = await toReport(target, options);
    const g = options.grant || grantInternal(report, options).grant;
    const pol = buildPolicy(report, g, options);
    return { policy: pol, yaml: policyYaml(pol), validation: validatePolicy(pol) };
  }

  /**
   * Issue a trust badge: embeddable SVG + HTML snippet + hashed attestation.
   * @returns {Promise<{svg:string, htmlSnippet:string, attestation:object}>}
   */
  async function badge(target, options = {}) {
    await authorize("badge", target);
    const report = await toReport(target, options);
    return makeTrustBadge(report, options);
  }

  /**
   * Verify a trust attestation (object or JSON string): hash integrity and
   * score/verdict consistency. Valid hash ≠ safe peer; re-scan for truth.
   */
  async function verify(attestation) {
    await authorize("verify", null);
    return verifyAttestation(attestation);
  }

  /**
   * Illustrative risk-pricing quote for a connection. BLOCK = UNINSURABLE.
   * @param {object|string} target report or scan target
   * @param {object} [options] { selected, grant, allowWrite, allowIrreversible, policy }
   */
  async function quote(target, options = {}) {
    await authorize("quote", target);
    const report = await toReport(target, options);
    let selected = options.selected || options.grant || null;
    if (!selected && (options.allowWrite || options.allowIrreversible)) {
      selected = listCapabilities(report)
        .filter((c) => c.effect === "read"
          || (options.allowWrite && c.effect === "write")
          || (options.allowIrreversible && c.effect === "irreversible"))
        .map((c) => c.name);
    }
    return quoteInsurance(report, selected, options);
  }

  /**
   * Sign a trust report with WebCrypto (Ed25519 preferred, ECDSA P-256
   * fallback). Pass options.signer from generateSigningKey() to reuse a
   * key, or omit it for an ephemeral one. Scope: badge:write.
   */
  async function sign(target, options = {}) {
    await authorize("badge", target);
    const report = await toReport(target, options);
    return signTrustReport(report, options);
  }
  /** Verify a signed attestation against its embedded public key. */
  async function verifySigned(attestation) {
    await authorize("verify", null);
    return verifySignedAttestation(attestation);
  }
  /** Score deduction ledger + counterfactual repair plan for a report. */
  function explain(report) {
    if (base.apiKey) throw Object.assign(new Error(
      "This client has an API key, and synchronous explain() cannot verify it. "
      + "Use an unkeyed client for offline explain, or scan via api() first."),
      { code: "AEGIS-KEY-005" });
    if (!isReport(report)) throw badInput("Aegis.explain(report) needs a trust report.");
    const v = validateReport(report);
    if (!v.valid) throw badInput("Refusing inconsistent report: " + v.reasons.join("; "));
    return { waterfall: scoreWaterfall(report), counterfactuals: counterfactuals(report) };
  }

  /** Hashed consent receipt recording a visitor decision. */
  async function receipt(target, decision = "blocked", options = {}) {
    await authorize("receipt", target);
    const report = await toReport(target, options);
    return consentReceipt(report, decision);
  }

  /** Mediated agent-to-agent handshake transcript under a scoped grant. */
  async function handshake(target, options = {}) {
    await authorize("handshake", target);
    const report = await toReport(target, options);
    const g = options.grant || grantInternal(report, options).grant;
    return runHandshake({ report, grant: g, caller: options.caller, message: options.message });
  }

  /**
   * REST-shaped dispatcher used by the API Playground and documented in
   * openapi.json. It executes locally — there is no server behind it.
   * @param {string} endpoint e.g. "POST /v1/scan"
   * @param {object} [payload] JSON body (see openapi.json schemas)
   * @returns {Promise<{status:number, endpoint:string, data:object, execution:string}>}
   */
  async function api(endpoint, payload = {}) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload))
      throw badInput("Aegis.api(endpoint, payload) needs a JSON object payload.");
    const parts = String(endpoint).trim().split(/\s+/).filter(Boolean);
    if (parts.length !== 2) throw Object.assign(
      new Error(`Endpoint must look like "POST /v1/scan", got "${endpoint}".`),
      { code: "unknown-endpoint" });
    const route = `${parts[0].toUpperCase()} ${parts[1]}`;
    // Payload is data, not client configuration: only documented request
    // fields reach the methods as options. fetchFn / keyRegistry / apiKey /
    // requireHttps and friends can only be set via createAegis() defaults,
    // so a pasted playground payload cannot downgrade or bypass checks.
    const OPTION_KEYS = ["policy", "selected", "purpose", "ttlMinutes", "allowWrite",
      "allowIrreversible", "decision", "caller", "message", "grant", "origin",
      "corsAllowOrigin", "baseUrl", "timeoutMs", "maxBytes", "siteUrl"];
    const opts = Object.fromEntries(OPTION_KEYS.filter((k) => k in payload)
      .map((k) => [k, payload[k]]));
    const routes = {
      "GET /v1/health": async () => ({ ok: true, service: "aegis", sdkVersion: SDK_VERSION,
        checkerVersion: AEGIS_VERSION, execution: "client-side (static hosting, no server)",
        policies: Object.keys(POLICIES), findingIds: FINDING_IDS }),
      "GET /v1/policies": async () => ({ policies: Object.values(POLICIES) }),
      "POST /v1/scan": async () => scan(payload.url ?? payload, opts),
      "POST /v1/analyze": async () => { await authorize("analyze", null); return analyzeInternal(payload.manifest, payload.network, opts); },
      "POST /v1/grant": async () => grant(payload.report ?? payload.url ?? payload, opts),
      "POST /v1/policy": async () => policy(payload.report ?? payload.url ?? payload, opts),
      "POST /v1/badge": async () => badge(payload.report ?? payload.url ?? payload, opts),
      "POST /v1/verify": async () => verify(payload.attestation ?? payload),
      "POST /v1/quote": async () => quote(payload.report ?? payload.url ?? payload, opts),
      "POST /v1/receipt": async () => receipt(payload.report ?? payload.url ?? payload, payload.decision, opts),
      "POST /v1/handshake": async () => handshake(payload.report ?? payload.url ?? payload, opts),
      "POST /v1/simulate": async () => { await authorize("simulate", null); return simulateAttack(payload.scenario); },
      "POST /v1/payload": async () => { await authorize("payload", null);
        const direction = payload.direction ?? "inbound";
        if (!["inbound", "outbound"].includes(direction))
          throw badInput('direction must be "inbound" or "outbound".');
        const text = payload.text ?? payload.payload;
        if (typeof text !== "string" && (!text || typeof text !== "object"))
          throw badInput("POST /v1/payload needs text (string) or payload (string/object).");
        return inspectPayload(text, direction); },
      "POST /v1/tool-drift": async () => { await authorize("payload", null);
        if (payload.baseline === undefined || payload.current === undefined)
          throw badInput("POST /v1/tool-drift needs baseline and current tool surfaces.");
        return inspectToolDrift(payload.baseline, payload.current); },
    };
    if (!routes[route])
      throw Object.assign(new Error(`Unknown endpoint "${route}". Known: ${Object.keys(routes).join(", ")}`),
        { code: "unknown-endpoint" });
    let data;
    try { data = await routes[route](); }
    catch (e) { if (lastKeyCheck) e.apiKey = lastKeyCheck; throw e; }
    return { status: 200, endpoint: route, data, ...(lastKeyCheck ? { apiKey: lastKeyCheck } : {}),
      execution: "client-side — executed in this browser/tab, no server was contacted for the computation" };
  }

  return {
    version: SDK_VERSION, checkerVersion: AEGIS_VERSION,
    policies: POLICIES, findingIds: FINDING_IDS, errorCodes: ERROR_CODES,
    realPeers: REAL_PEERS, attackScenarios: ATTACK_SCENARIOS,
    analyze, scan, grant, policy, badge, verify, quote, receipt, handshake, api,
    // Synchronous inspectors cannot verify a configured key (async hash):
    // keyed clients must use api("POST /v1/payload", …) which authorizes.
    inspectInbound: (t) => { if (base.apiKey) throw Object.assign(new Error(
      'Keyed client: use await client.api("POST /v1/payload", { text, direction }) so the key is checked.'),
      { code: "AEGIS-KEY-005" }); return inspectInbound(t); },
    inspectOutbound: (t) => { if (base.apiKey) throw Object.assign(new Error(
      'Keyed client: use await client.api("POST /v1/payload", { text, direction: "outbound" }) so the key is checked.'),
      { code: "AEGIS-KEY-005" }); return inspectOutbound(t); },
    inspectPayload: (t, d) => { if (base.apiKey) throw Object.assign(new Error(
      'Keyed client: use await client.api("POST /v1/payload", { text, direction }) so the key is checked.'),
      { code: "AEGIS-KEY-005" }); return inspectPayload(t, d); },
    inspectToolDrift: (b, c) => { if (base.apiKey) throw Object.assign(new Error(
      'Keyed client: use await client.api("POST /v1/tool-drift", { baseline, current }) so the key is checked.'),
      { code: "AEGIS-KEY-005" }); return inspectToolDrift(b, c); },
    redactSecrets,
    sign, verifySigned, explain, benchmark: BENCHMARK_SNAPSHOT,
    keyScopes: KEY_SCOPES, keyRegistry: registry,
    get lastKeyCheck() { return lastKeyCheck; },
    // Lower-level building blocks, re-exported for integrators:
    normalizePeerUrl, resolvePeerUrl, buildTrustTimeline,
    encodeReportShare, decodeReportShare, attackOutcomes: ATTACK_OUTCOMES,
    listCapabilities, defaultGrantSelection, badgeSvg,
    simulateAttack, runCanaryProbe, assessDrift, snapshotPeer, decodeHiddenText,
    validatePolicy, policyYaml,
  };
}

/** Default client (balanced policy, https-only peer fetches). */
export const Aegis = createAegis();
export default Aegis;

// UMD-ish global for classic scripts / inline handlers on the host page.
if (typeof globalThis !== "undefined" && !globalThis.Aegis) globalThis.Aegis = Aegis;
