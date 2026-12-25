// Aegis API keys — developer identity + scoping for the client-side SDK.
//
// Honest model: Aegis is statically hosted, so there is no server to mint or
// verify keys. Keys are generated locally with crypto.getRandomValues, shown
// once, and only their SHA-256 hash is stored (localStorage). They scope what
// the SDK / widget / playground will do on this device and identify your app
// in logs and receipts. They are NOT server authentication — anyone with the
// page source can bypass a client check. A production deployment would send
// the key to its own backend, which stores the same hash and verifies it
// server-side (reference snippet in api.html). Never confuse these with BYOK
// provider keys: a provider key pays for your LLM; an Aegis key names your
// app and its allowed scopes. Neither is ever sent to a peer site.

export const KEY_SCOPES = Object.freeze([
  "scan:read", "grant:write", "policy:write", "badge:write", "badge:verify",
  "quote:read", "receipt:write",
]);
export const KEY_ERROR_CODES = Object.freeze({
  "AEGIS-KEY-001": "Malformed Aegis API key (expected aegis_live_… or aegis_test_…).",
  "AEGIS-KEY-002": "Unknown Aegis API key (hash not in the local registry).",
  "AEGIS-KEY-003": "Aegis API key has been revoked.",
  "AEGIS-KEY-004": "Aegis API key has expired.",
  "AEGIS-KEY-005": "Aegis API key lacks the scope this method requires.",
  "AEGIS-KEY-006": "Test keys may only scan demo/offline data; use a live key for real peers.",
  "AEGIS-KEY-007": "Rate limit exceeded for this key (token bucket empty).",
});
const KEY_RE = /^aegis_(live|test)_([A-Za-z0-9_-]{32,})$/;

export function parseApiKey(key) {
  const m = KEY_RE.exec(String(key || "").trim());
  return m ? { mode: m[1], secret: m[2], prefix: String(key).trim().slice(0, 18) } : null;
}
export async function hashApiKey(key) {
  const bytes = new TextEncoder().encode(String(key).trim());
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randomSecret(bytes = 24) {
  const buf = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Generate a key + its storable record. The plaintext `key` is returned once;
 * persist only `record` (hash, never plaintext).
 */
export async function generateApiKey({ mode = "test", label = "Untitled key",
  scopes = ["scan:read"], expiresInDays = 90, now = new Date() } = {}) {
  if (!["live", "test"].includes(mode)) throw Object.assign(
    new Error(`mode must be "live" or "test"`), { code: "AEGIS-KEY-001" });
  if (!Array.isArray(scopes)) throw Object.assign(
    new Error(`scopes must be an array drawn from: ${KEY_SCOPES.join(", ")}`), { code: "AEGIS-KEY-005" });
  const cleanScopes = [...new Set(scopes)].filter((s) => KEY_SCOPES.includes(s));
  if (!cleanScopes.length) throw Object.assign(
    new Error(`At least one valid scope is required: ${KEY_SCOPES.join(", ")}`), { code: "AEGIS-KEY-005" });
  const nowMs = new Date(now).getTime();
  if (!Number.isFinite(nowMs)) throw Object.assign(
    new Error("now must be a valid date"), { code: "AEGIS-KEY-001" });
  if (expiresInDays != null && (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > 3650))
    throw Object.assign(new Error("expiresInDays must be a positive number of days (max 3650), or null for no expiry"),
      { code: "AEGIS-KEY-004" });
  const key = `aegis_${mode}_${randomSecret(24)}`; // 192 bits of entropy
  const createdAt = new Date(nowMs).toISOString();
  const record = {
    id: "key-" + (await hashApiKey(key)).slice(0, 12),
    prefix: key.slice(0, 18), hash: await hashApiKey(key), mode,
    label: String(label).slice(0, 60), scopes: cleanScopes, createdAt,
    expiresAt: expiresInDays == null ? null
      : new Date(nowMs + expiresInDays * 86400000).toISOString(),
    revokedAt: null, usage: { calls: 0, lastUsedAt: null },
  };
  return { key, record };
}

const memoryStorage = () => {
  let v = null;
  return { getItem: () => v, setItem: (_k, val) => { v = val; }, removeItem: () => { v = null; } };
};

/**
 * Local key registry. Storage adapter is localStorage-shaped; records hold
 * hashes only. Rate limiting is a per-key token bucket (client-side courtesy
 * limit + playground simulation, not a security boundary).
 */
export class ApiKeyRegistry {
  constructor({ storage, storageKey = "aegis-api-keys-v1",
    rateLimit = { capacity: 30, refillPerMinute: 30 } } = {}) {
    this.storage = storage || (typeof localStorage !== "undefined" ? localStorage : memoryStorage());
    this.storageKey = storageKey;
    // Sanitize: capacity 0 disables the courtesy limit; anything
    // non-finite/negative falls back to the default rather than NaN tokens.
    const cap = Number(rateLimit?.capacity), refill = Number(rateLimit?.refillPerMinute);
    this.rateLimit = { capacity: Number.isFinite(cap) && cap >= 0 ? cap : 30,
      refillPerMinute: Number.isFinite(refill) && refill >= 0 ? refill : 30 };
    this.buckets = new Map();
  }
  list() {
    // Storage is user-editable: never trust its shape. Non-array JSON and
    // malformed records are dropped instead of crashing verify/revoke.
    let v;
    try { v = JSON.parse(this.storage.getItem(this.storageKey) || "[]"); }
    catch { return []; }
    if (!Array.isArray(v)) return [];
    return v.filter((r) => r && typeof r === "object"
      && typeof r.id === "string" && typeof r.hash === "string"
      && Array.isArray(r.scopes)
      && (r.expiresAt == null || Number.isFinite(new Date(r.expiresAt).getTime())));
  }
  save(records) { this.storage.setItem(this.storageKey, JSON.stringify(records)); }
  async create(opts = {}) {
    const { key, record } = await generateApiKey(opts);
    this.save([...this.list(), record]);
    return { key, record }; // show `key` once, then forget it
  }
  revoke(idOrPrefix) {
    // Exact id wins. A prefix revokes only when it matches exactly one
    // record — prefixes are short display strings, and revoking every
    // record that shares one would nuke unrelated keys.
    const records = this.list();
    let found = records.find((r) => r.id === idOrPrefix) || null;
    if (!found) {
      const byPrefix = records.filter((r) => r.prefix === idOrPrefix);
      if (byPrefix.length === 1) found = byPrefix[0];
    }
    if (found) { found.revokedAt = new Date().toISOString(); this.save(records); }
    return found;
  }
  async rotate(idOrPrefix) {
    const records = this.list();
    let old = records.find((r) => r.id === idOrPrefix) || null;
    if (!old) { const byPrefix = records.filter((r) => r.prefix === idOrPrefix);
      if (byPrefix.length === 1) old = byPrefix[0]; }
    if (!old) return null;
    this.revoke(old.id);
    return this.create({ mode: old.mode, label: old.label, scopes: old.scopes,
      expiresInDays: old.expiresAt
        ? Math.max(1, Math.round((new Date(old.expiresAt) - Date.now()) / 86400000)) : null });
  }
  /** Token bucket: true if a token was consumed. */
  consumeToken(keyId, now = Date.now()) {
    const { capacity, refillPerMinute } = this.rateLimit;
    if (!capacity) return true;
    const b = this.buckets.get(keyId) || { tokens: capacity, at: now };
    const elapsedMs = Math.max(0, now - b.at); // clock going backwards mints nothing, drains nothing
    b.tokens = Math.min(capacity, b.tokens + (elapsedMs / 60000) * refillPerMinute);
    b.at = Math.max(b.at, now);
    if (b.tokens < 1) { this.buckets.set(keyId, b); return false; }
    b.tokens -= 1; this.buckets.set(keyId, b);
    return true;
  }
  /**
   * Verify a presented key for a scope. Increments usage on success.
   * @returns {Promise<{ok:boolean, record?:object, code?:string, message?:string}>}
   */
  async verify(key, { scope = null, now = new Date(), countUsage = true } = {}) {
    const fail = (code) => ({ ok: false, code, message: KEY_ERROR_CODES[code] });
    const parsed = parseApiKey(key);
    if (!parsed) return fail("AEGIS-KEY-001");
    const hash = await hashApiKey(key);
    const records = this.list();
    const record = records.find((r) => r.hash === hash);
    if (!record) return fail("AEGIS-KEY-002");
    if (record.revokedAt) return fail("AEGIS-KEY-003");
    if (record.expiresAt && new Date(record.expiresAt) <= new Date(now)) return fail("AEGIS-KEY-004");
    if (scope && !record.scopes.includes(scope)) return fail("AEGIS-KEY-005");
    if (!this.consumeToken(record.id, new Date(now).getTime())) return fail("AEGIS-KEY-007");
    if (countUsage) {
      record.usage = { calls: (record.usage?.calls || 0) + 1, lastUsedAt: new Date(now).toISOString() };
      this.save(records);
    }
    return { ok: true, record };
  }
}
export const defaultRegistry = () => new ApiKeyRegistry();
