// Aegis embeddable trust widget — one script tag on any site.
//
//   <script type="module" src="https://pro451.github.io/aegis-open-agentic-web/sdk/aegis-widget.js"
//           data-aegis-peer="https://partner.example/agents/"
//           data-aegis-policy="balanced" data-aegis-mode="badge"></script>
//
// Or place it yourself:
//   <div data-aegis-peer="https://partner.example/agents/"></div>
//   <script type="module" src=".../sdk/aegis-widget.js"></script>
//
// Modes: "badge" (scan on load, show the stamp) | "button" (scan on click —
// recommended: fetching a third origin should follow a user gesture/consent).
// Rendering is shadow-DOM isolated; styling is the v8 editorial stamp, sized
// for phones first. The scan runs in the visitor's browser via the SDK;
// nothing is sent to Aegis (there is no Aegis server).
import { Aegis } from "./aegis.js";

export const WIDGET_VERSION = "21.18.0";

/**
 * Parse widget configuration from a dataset-like object (pure, testable).
 * @param {object} dataset element.dataset or plain object with aegis* keys
 * @returns {{peer:string|null, policy:string, mode:string, label:string, errors:string[]}}
 */
export function parseWidgetConfig(dataset = {}) {
  if (!dataset || typeof dataset !== "object") dataset = {};
  const errors = [];
  const peer = String(dataset.aegisPeer || "").trim() || null;
  if (!peer) errors.push("data-aegis-peer is required (peer site, folder or agent-manifest.json URL).");
  let policy = String(dataset.aegisPolicy || "balanced").toLowerCase();
  if (!["strict", "balanced", "developer"].includes(policy)) {
    errors.push(`Unknown data-aegis-policy "${policy}" — using balanced.`);
    policy = "balanced";
  }
  let mode = String(dataset.aegisMode || "button").toLowerCase();
  if (!["badge", "button"].includes(mode)) {
    errors.push(`Unknown data-aegis-mode "${mode}" — using button.`);
    mode = "button";
  }
  const label = String(dataset.aegisLabel || "Check trust with Aegis").slice(0, 80);
  return { peer, policy, mode, label, errors };
}

const esc = (s) => String(s ?? "").replace(/[<>&"']/g,
  (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" }[c]));

/**
 * Editorial stamp HTML for a finished scan (pure string builder, testable).
 * @param {object} report Aegis trust report
 * @param {object} [config] parseWidgetConfig output
 */
export function renderBadgeHtml(report, config = {}) {
  // Report fields are data, never markup: whitelist the verdict and coerce
  // the score to a number so a hostile/foreign report object cannot inject
  // HTML into the host page through this string builder.
  const verdict = ["ALLOW", "WARN", "BLOCK"].includes(report?.verdict) ? report.verdict : "WARN";
  const stamp = verdict === "BLOCK" ? "BLOCK · UNINSURABLE" : verdict;
  const rawScore = Number(report?.score);
  const score = Number.isFinite(rawScore) ? Math.min(100, Math.max(0, Math.round(rawScore))) : "–";
  const date = String(report?.scannedAt || "").slice(0, 10);
  return `<div class="aegis-stamp ${verdict.toLowerCase()}" role="status"
    aria-label="Aegis trust ${score}/100 ${esc(stamp)}">
    <div class="aegis-eyebrow">Aegis trust inspection</div>
    <div class="aegis-score">${score}<span>/100</span></div>
    <div class="aegis-verdict">${esc(stamp)}</div>
    <div class="aegis-meta">${esc(report?.peer?.brand || config.peer || "")}${date ? ` · ${esc(date)}` : ""}</div>
  </div>`;
}

const WIDGET_CSS = `
  :host{display:inline-block;font-family:Georgia,"Times New Roman",serif;color:#14262b}
  .aegis-stamp{position:relative;background:#fdfaf2;border:1.5px solid #14262b;padding:14px 18px 12px;
    min-width:190px;max-width:100%;box-shadow:4px 4px 0 rgba(20,38,43,.85)}
  .aegis-stamp::after{content:"";position:absolute;inset:4px;border:1px solid rgba(20,38,43,.35);pointer-events:none}
  .aegis-eyebrow{font:600 10px ui-monospace,Menlo,monospace;letter-spacing:.18em;text-transform:uppercase;color:#5c6b66}
  .aegis-score{font-size:44px;line-height:1.05;font-weight:700}
  .aegis-score span{font-size:16px;color:#5c6b66}
  .aegis-verdict{display:inline-block;margin-top:4px;padding:2px 10px;border:2.5px double currentColor;
    font:700 15px ui-monospace,Menlo,monospace;letter-spacing:.14em;transform:rotate(-2.5deg)}
  .allow .aegis-verdict{color:#14663f}.warn .aegis-verdict{color:#9a6206}.block .aegis-verdict{color:#b3311f}
  .aegis-meta{margin-top:8px;font:12px ui-monospace,Menlo,monospace;color:#33474d;overflow-wrap:anywhere}
  button{font:600 14px "Helvetica Neue",Arial,sans-serif;background:#14262b;color:#f6f1e5;border:1.5px solid #14262b;
    padding:12px 18px;min-height:48px;cursor:pointer;box-shadow:3px 3px 0 rgba(179,49,31,.85);
    -webkit-tap-highlight-color:transparent;touch-action:manipulation}
  button:active{transform:translate(2px,2px);box-shadow:1px 1px 0 rgba(179,49,31,.85)}
  button[disabled]{opacity:.65;cursor:wait}
  .aegis-error{background:#fdfaf2;border:1.5px solid #b3311f;color:#7c1d10;padding:12px 14px;
    font:13px ui-monospace,Menlo,monospace;max-width:340px;overflow-wrap:anywhere}
  @media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
`;

/**
 * Mount one widget into a host element.
 * @param {HTMLElement} host element carrying data-aegis-* attributes
 * @param {object} [deps] { aegis } injectable client for tests
 * @returns {Promise<object>} { config, report? , error? }
 */
export async function mountWidget(host, deps = {}) {
  const client = deps.aegis || Aegis;
  const config = parseWidgetConfig(host?.dataset || {});
  if (!host || typeof host.append !== "function" && !host.attachShadow)
    return { config, error: "mountWidget needs a host element." };
  // Re-mounting (autoMount called twice, SPA re-render) reuses the existing
  // shadow root instead of throwing NotSupportedError from attachShadow.
  const root = host.shadowRoot || (host.attachShadow ? host.attachShadow({ mode: "open" }) : host);
  root.replaceChildren?.();
  const style = document.createElement("style");
  style.textContent = WIDGET_CSS;
  const box = document.createElement("div");
  root.append(style, box);

  const showError = (message) => {
    box.innerHTML = `<div class="aegis-error" role="alert">Aegis widget: ${esc(message)}</div>`;
    return { config, error: message };
  };
  if (config.errors.length && !config.peer) return showError(config.errors.join(" "));

  const runScan = async () => {
    box.innerHTML = `<div class="aegis-stamp" role="status"><div class="aegis-eyebrow">Aegis trust inspection</div>
      <div class="aegis-meta">Inspecting published artifacts…</div></div>`;
    try {
      const report = await client.scan(config.peer, { policy: config.policy });
      box.innerHTML = renderBadgeHtml(report, config);
      host.dispatchEvent?.(new CustomEvent("aegis:scan", { detail: report, bubbles: true }));
      return { config, report };
    } catch (e) {
      return showError(`${e.message} (code: ${e.code || "scan-failed"})`);
    }
  };

  if (config.mode === "badge") return runScan();
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = config.label;
  btn.addEventListener("click", async () => { btn.disabled = true; await runScan(); });
  box.append(btn);
  return { config };
}

/** Auto-mount every [data-aegis-peer] element, plus the script tag itself. */
export function autoMount(doc = document) {
  const hosts = [...doc.querySelectorAll("[data-aegis-peer]")];
  const script = doc.currentScript;
  if (script?.dataset?.aegisPeer && !hosts.includes(script)) {
    const host = doc.createElement("span");
    Object.assign(host.dataset, script.dataset);
    script.after(host);
    hosts.push(host);
  }
  return Promise.all(hosts.map((h) => mountWidget(h)));
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", () => autoMount());
  else autoMount();
}
export default { mountWidget, autoMount, parseWidgetConfig, renderBadgeHtml, version: WIDGET_VERSION };
