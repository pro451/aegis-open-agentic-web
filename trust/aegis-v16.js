// Aegis v16 — judge mode plan, honest impact model, adoption kit, interop proof.
// Pure functions only: no DOM, no storage. Every number here is either the
// visitor's own input or a labelled assumption — never a measured claim.

export const AEGIS_LIVE_ORIGIN = "https://pro451.github.io/aegis-open-agentic-web";

/** One-click judge mode: proof in under a minute, in judging-criteria order. */
export const JUDGE_STEPS = [
  { id: "hero", target: "#verdict-strip", seconds: 8,
    title: "The verdict, first",
    caption: "Safe peer 100 ALLOW, hostile peer 0 BLOCK — computed in this browser, no key. The demo just ran for real underneath." },
  { id: "explain", target: "#explain-panel", seconds: 9,
    title: "Why this score",
    caption: "Every deduction is itemised and every fix can be simulated before a peer ships it. Evidence, not a vibe." },
  { id: "benchmark", target: "#benchmark-panel", seconds: 9,
    title: "Benchmark, with caveats",
    caption: "A labelled adversarial corpus, re-run by tests so the printed numbers cannot drift. Self-authored — and it says so." },
  { id: "adopt", target: "#adopt-panel", seconds: 10,
    title: "Adoption kit + impact ledger",
    caption: "Any peer site can paste in the badge, manifest block or SDK gate. Impact uses your inputs, printed assumptions, no invented users." },
  { id: "interop", target: "#adopt-panel", seconds: 8,
    title: "Interop, live",
    caption: "Aegis fetches its own published manifest and network the way another agent site would, and reports status and timing honestly." },
  { id: "conformance", target: "#conformance-panel", seconds: 8,
    title: "Self-check, honestly labelled",
    caption: "Published artifacts checked live in your browser. It is not the official checker — and the page says that too." },
];
export const JUDGE_TOTAL_SECONDS = JUDGE_STEPS.reduce((n, s) => n + s.seconds, 0);

const clamp = (v, lo, hi, fallback) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : fallback;
};

/**
 * Impact model. All inputs are the visitor's; detectionRate is an explicit
 * assumption slider, NOT a measured field accuracy. Returns annual figures
 * plus half/double hostile-rate sensitivity so one guess cannot pose as fact.
 */
export function impactModel(input = {}) {
  const peersPerDay = clamp(input.peersPerDay, 0, 1e7, 100);
  const hostilePct = clamp(input.hostilePct, 0, 100, 2);
  const lossPerIncident = clamp(input.lossPerIncident, 0, 1e9, 250);
  const tokenBurnPerHostile = clamp(input.tokenBurnPerHostile, 0, 1e9, 5);
  const detectionPct = clamp(input.detectionPct, 0, 100, 90);
  const run = (pct) => {
    const annualPeers = peersPerDay * 365;
    const hostile = annualPeers * (pct / 100);
    const blocked = hostile * (detectionPct / 100);
    const lossAvoided = blocked * lossPerIncident;
    const tokenSaved = blocked * tokenBurnPerHostile;
    return { annualPeers, hostile, blocked, lossAvoided, tokenSaved, total: lossAvoided + tokenSaved };
  };
  return {
    inputs: { peersPerDay, hostilePct, lossPerIncident, tokenBurnPerHostile, detectionPct },
    ...run(hostilePct),
    sensitivity: { half: run(hostilePct / 2), double: run(Math.min(100, hostilePct * 2)) },
    assumptions: [
      "Every input is yours — Aegis claims no users, traffic or incident data.",
      "Detection rate is an assumption you set, not measured field accuracy; the benchmark is a self-authored regression corpus.",
      "Loss per incident and token burn are your estimates; blocked peers are assumed to have caused that loss if connected.",
      "Illustrative arithmetic for sizing the problem, not a savings guarantee.",
    ],
  };
}

const escAttr = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/** Copy-paste adoption snippets for a peer site. Origin is validated. */
export function adoptionSnippets(origin = AEGIS_LIVE_ORIGIN) {
  let base;
  try {
    const u = new URL(origin);
    if (u.protocol !== "https:" && u.hostname !== "localhost") throw new Error("https only");
    base = (u.origin + u.pathname).replace(/\/$/, "");
  } catch { base = AEGIS_LIVE_ORIGIN; }
  const badge = `<a href="${escAttr(base)}/" rel="noopener">`
    + `<img alt="Trust-checked with Aegis — stamp first, connect second" `
    + `src="${escAttr(base)}/og-image.svg" width="240"></a>\n`
    + `<!-- Self-asserted until paired with a signed Aegis attestation. -->`;
  const manifest = JSON.stringify({
    trust: {
      inspector: "aegis",
      inspector_url: `${base}/`,
      policy: "closed",
      private_context: "deny-by-default",
      write_actions: "confirm-before-commit",
      max_steps: 12,
      attestation: "paste your signed Aegis attestation JSON here",
    },
  }, null, 2);
  const sdk = `<script type="module">\n`
    + `import { Aegis } from "${base}/sdk/aegis.js";\n`
    + `const report = await Aegis.scan("https://peer.example/");\n`
    + `if (report.verdict !== "ALLOW") throw new Error("Peer blocked: " + report.score);\n`
    + `</script>`;
  return { base, badge, manifest, sdk };
}

/**
 * Interop proof: fetch Aegis's own published artifacts exactly as another
 * agent site would. fetchFn/now injectable for tests. Never throws.
 */
export async function interopProof(fetchFn, base = "./", now = () => performance.now()) {
  const files = ["agent-manifest.json", "aegis.network.json", "agent-mcp.json"];
  const results = [];
  for (const file of files) {
    const started = now();
    try {
      const res = await fetchFn(base + file, { credentials: "omit" });
      const ms = Math.max(0, Math.round(now() - started));
      let keys = [];
      if (res && res.ok) {
        try { keys = Object.keys(await res.json()).slice(0, 8); } catch { keys = []; }
      }
      results.push({ file, ok: !!(res && res.ok), status: res ? res.status : 0, ms, keys });
    } catch (err) {
      results.push({ file, ok: false, status: 0, ms: Math.max(0, Math.round(now() - started)),
        keys: [], error: String(err && err.message || err).slice(0, 120) });
    }
  }
  return { ok: results.every((r) => r.ok), results,
    note: "Fetched live from this origin with no credentials, the way a peer agent site would. CORS on the hosted site is *; a local file copy may differ." };
}
