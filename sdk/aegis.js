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
  resolvePeerUrl, buildTrustTimeline, encodeReportShare, decodeReportShare, ATTACK_OUTCOMES,
} from "../trust/aegis-trust.js";
import { ApiKeyRegistry, parseApiKey, KEY_SCOPES, KEY_ERROR_CODES } from "./keys.js";
export { ApiKeyRegistry, parseApiKey, generateApiKey, hashApiKey, KEY_SCOPES, KEY_ERROR_CODES } from "./keys.js";

/** SDK surface version (the API contract), independent of the checker build. */
export const SDK_VERSION = "12.0.0";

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
  const METHOD_SCOPES = { scan: "scan:read", analyze: "scan:read", grant: "grant:write",
    policy: "policy:write", badge: "badge:write", verify: "badge:verify",
    quote: "quote:read", receipt: "receipt:write", handshake: "scan:read" };
  let lastKeyCheck = null;
  async function authorize(method, target, options = {}) {
    if (!base.apiKey || options._internal) { lastKeyCheck = null; return null; }
    const scope = METHOD_SCOPES[method] || null;
    const res = await registry.verify(base.apiKey, { scope });
    lastKeyCheck = { prefix: parseApiKey(base.apiKey)?.prefix || "malformed",
      scope, ok: res.ok, code: res.code || null, at: new Date().toISOString() };
    if (!res.ok) throw Object.assign(new Error(res.message), { code: res.code });
    if (res.record.mode === "test" && (method === "scan" || method === "handshake")) {
      const url = typeof target === "string" ? target : target?.url || "";
      const demo = !url || /peers\/(safe|malicious)-peer/.test(url)
        || /localhost|127\.0\.0\.1/.test(url);
      if (!demo) throw Object.assign(new Error(KEY_ERROR_CODES["AEGIS-KEY-006"]),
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
  function analyze(manifest, network, options = {}) {
    if (!manifest || typeof manifest !== "object" || !network || typeof network !== "object")
      throw badInput("Aegis.analyze(manifest, network) needs two parsed JSON objects.");
    return analyzePeer(manifest, network, { policy: base.policy, ...options });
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
    await authorize("scan", target, options);
    const opts = { ...base, ...options };
    if (target && typeof target === "object" && target.manifest && target.network)
      return analyze(target.manifest, target.network, opts);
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
    return isReport(target) ? target : scan(target, options);
  }

  /**
   * Build a least-privilege capability grant from a report (or scan target).
   * A BLOCK verdict always yields status "denied" with nothing allowed.
   * @param {object|string} target report, URL, or artifacts
   * @param {object} [options] { selected?: string[], purpose, ttlMinutes, policy }
   */
  async function grant(target, options = {}) {
    await authorize("grant", target, options);
    const report = await toReport(target, options);
    const selected = options.selected ?? defaultGrantSelection(report);
    return buildCapabilityGrant(report, selected, options);
  }

  /**
   * Export enforceable policy-as-code (JSON object + YAML rendering).
   * @returns {Promise<{policy:object, yaml:string, validation:object}>}
   */
  async function policy(target, options = {}) {
    await authorize("policy", target, options);
    const report = await toReport(target, options);
    const g = options.grant || (await grant(report, { ...options, _internal: true })).grant;
    const pol = buildPolicy(report, g, options);
    return { policy: pol, yaml: policyYaml(pol), validation: validatePolicy(pol) };
  }

  /**
   * Issue a trust badge: embeddable SVG + HTML snippet + hashed attestation.
   * @returns {Promise<{svg:string, htmlSnippet:string, attestation:object}>}
   */
  async function badge(target, options = {}) {
    await authorize("badge", target, options);
    const report = await toReport(target, options);
    return makeTrustBadge(report, options);
  }

  /**
   * Verify a trust attestation (object or JSON string): hash integrity and
   * score/verdict consistency. Valid hash ≠ safe peer; re-scan for truth.
   */
  async function verify(attestation) {
    await authorize("verify", null, {});
    return verifyAttestation(attestation);
  }

  /**
   * Illustrative risk-pricing quote for a connection. BLOCK = UNINSURABLE.
   * @param {object|string} target report or scan target
   * @param {object} [options] { selected, grant, allowWrite, allowIrreversible, policy }
   */
  async function quote(target, options = {}) {
    await authorize("quote", target, options);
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

  /** Hashed consent receipt recording a visitor decision. */
  async function receipt(target, decision = "blocked", options = {}) {
    await authorize("receipt", target, options);
    const report = await toReport(target, options);
    return consentReceipt(report, decision);
  }

  /** Mediated agent-to-agent handshake transcript under a scoped grant. */
  async function handshake(target, options = {}) {
    await authorize("handshake", target, options);
    const report = await toReport(target, options);
    const g = options.grant || (await grant(report, { ...options, _internal: true })).grant;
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
    const [method, path] = String(endpoint).trim().split(/\s+/);
    const route = `${(method || "POST").toUpperCase()} ${path || method}`;
    const routes = {
      "GET /v1/health": async () => ({ ok: true, service: "aegis", sdkVersion: SDK_VERSION,
        checkerVersion: AEGIS_VERSION, execution: "client-side (static hosting, no server)",
        policies: Object.keys(POLICIES), findingIds: FINDING_IDS }),
      "GET /v1/policies": async () => ({ policies: Object.values(POLICIES) }),
      "POST /v1/scan": async () => scan(payload.url ?? payload, payload),
      "POST /v1/analyze": async () => { await authorize("analyze", null, payload); return analyze(payload.manifest, payload.network, payload); },
      "POST /v1/grant": async () => grant(payload.report ?? payload.url ?? payload, payload),
      "POST /v1/policy": async () => policy(payload.report ?? payload.url ?? payload, payload),
      "POST /v1/badge": async () => badge(payload.report ?? payload.url ?? payload, payload),
      "POST /v1/verify": async () => verify(payload.attestation ?? payload),
      "POST /v1/quote": async () => quote(payload.report ?? payload.url ?? payload, payload),
      "POST /v1/receipt": async () => receipt(payload.report ?? payload.url ?? payload, payload.decision, payload),
      "POST /v1/handshake": async () => handshake(payload.report ?? payload.url ?? payload, payload),
      "POST /v1/simulate": async () => simulateAttack(payload.scenario),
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
