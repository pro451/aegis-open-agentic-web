// Robinhood-style waitlist — LOCAL DEMO ONLY.
// No backend exists yet: email/position live in this browser (localStorage),
// the starting spot is simulated, and invites cannot be tracked across
// devices. A real waitlist needs a backend: verified email capture,
// dedupe, referral attribution, anti-abuse and a privacy policy.
export const WAITLIST = { demoStart: 1000, inviteBoost: 25, minSpot: 1,
  storageKey: "aegis-waitlist-demo-v1" };

export function inviteCode(email) {
  let h = 5381; const s = String(email || "").trim().toLowerCase();
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return "aegis-" + h.toString(36);
}
export function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || "").trim());
}
export function joinWaitlist(email, ref = "") {
  if (!validEmail(email)) return { ok: false, error: "Enter a valid email." };
  const code = inviteCode(email);
  return { ok: true, email: String(email).trim().toLowerCase(), code,
    ref: String(ref || "").slice(0, 40), invites: 0,
    spot: WAITLIST.demoStart, demo: true };
}
export function applyInvite(state) {
  const invites = (state.invites || 0) + 1;
  return { ...state, invites,
    spot: Math.max(WAITLIST.minSpot, WAITLIST.demoStart - invites * WAITLIST.inviteBoost) };
}
export function inviteLink(state, base) {
  return `${base}${base.includes("?") ? "&" : "?"}ref=${encodeURIComponent(state.code)}#waitlist`;
}

// --- browser wiring (skipped in Node tests) ---
if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const load = () => { try { return JSON.parse(localStorage.getItem(WAITLIST.storageKey)); } catch { return null; } };
  const save = (s) => { try { localStorage.setItem(WAITLIST.storageKey, JSON.stringify(s)); } catch {} };
  const render = (s) => {
    const box = $("waitlist-result"); if (!box) return;
    if (!s) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    $("waitlist-spot").textContent = "#" + s.spot.toLocaleString();
    $("waitlist-invites").textContent = String(s.invites || 0);
    $("waitlist-link").value = inviteLink(s, location.origin + location.pathname);
  };
  document.addEventListener("DOMContentLoaded", () => {
    let state = load(); render(state);
    const ref = new URLSearchParams(location.search).get("ref");
    if (ref && $("waitlist-ref-note")) $("waitlist-ref-note").textContent =
      `You arrived via invite ${ref.slice(0, 40)} — in the real waitlist that would move your inviter up.`;
    $("btn-waitlist-join")?.addEventListener("click", () => {
      const r = joinWaitlist($("waitlist-email").value, ref || "");
      const st = $("waitlist-status");
      if (!r.ok) { st.textContent = r.error; st.classList.remove("hidden"); return; }
      state = r; save(state); render(state);
      st.textContent = `You're in the demo line at #${state.spot.toLocaleString()}. Share your invite link — each friend who joins moves you up ${WAITLIST.inviteBoost} spots.`;
      st.classList.remove("hidden");
    });
    $("btn-waitlist-copy")?.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText($("waitlist-link").value);
        $("waitlist-status").textContent = "Invite link copied."; }
      catch { $("waitlist-link").select(); }
      $("waitlist-status").classList.remove("hidden");
    });
    $("btn-waitlist-simulate")?.addEventListener("click", () => {
      if (!state) return;
      state = applyInvite(state); save(state); render(state);
      $("waitlist-status").textContent =
        `Demo invite joined — you moved up to #${state.spot.toLocaleString()}.`;
      $("waitlist-status").classList.remove("hidden");
    });
  });
}
