// Aegis v19 — Guess Who: AI agents edition. Pure logic, no DOM/storage.
// The built-in opponent is a deterministic rule-based elimination engine
// (best-split question choice). It is NOT a trained AI model.
import { seededRng, shuffled } from "./aegis-v18.js";

// Traits are simplified for gameplay (family-level, late-2026 generalities),
// not a spec sheet. Text cards only; no logos.
export const GW_TRAITS = [
  ["open", "Are its weights open / downloadable?"],
  ["multimodal", "Can it see images (multimodal)?"],
  ["reasoning", "Is it known for step-by-step reasoning?"],
  ["coding", "Is it especially strong at coding?"],
  ["longContext", "Does it boast a very long context window?"],
  ["agentTools", "Is it marketed for agents / tool use?"],
  ["imageGen", "Can its family generate images?"],
  ["us", "Is its maker based in the USA?"],
  ["china", "Is its maker based in China?"],
  ["europe", "Is its maker based in Europe?"],
];
const T = (open, multimodal, reasoning, coding, longContext, agentTools, imageGen, region) => ({
  open, multimodal, reasoning, coding, longContext, agentTools, imageGen,
  us: region === "us", china: region === "china", europe: region === "europe", region,
});
export const GW_CARDS = [
  { id: "gemini", name: "Gemini", maker: "Google", traits: T(false, true, true, true, true, true, true, "us") },
  { id: "claude", name: "Claude", maker: "Anthropic", traits: T(false, true, true, true, true, true, false, "us") },
  { id: "grok", name: "Grok", maker: "xAI", traits: T(false, true, true, false, true, true, true, "us") },
  { id: "chatgpt", name: "ChatGPT", maker: "OpenAI", traits: T(false, true, true, true, false, true, true, "us") },
  { id: "llama", name: "Llama", maker: "Meta", traits: T(true, true, false, true, false, true, false, "us") },
  { id: "phi", name: "Phi", maker: "Microsoft", traits: T(true, true, true, true, false, false, false, "us") },
  { id: "gemma", name: "Gemma", maker: "Google", traits: T(true, true, false, true, false, false, false, "us") },
  { id: "command", name: "Command", maker: "Cohere", traits: T(false, false, false, false, true, true, false, "us") },
  { id: "mistral", name: "Mistral", maker: "Mistral AI", traits: T(true, true, true, true, false, true, false, "europe") },
  { id: "deepseek", name: "DeepSeek", maker: "DeepSeek", traits: T(true, false, true, true, false, true, false, "china") },
  { id: "qwen", name: "Qwen", maker: "Alibaba", traits: T(true, true, true, true, true, true, true, "china") },
  { id: "kimi", name: "Kimi", maker: "Moonshot AI", traits: T(true, true, true, true, true, true, false, "china") },
  { id: "glm", name: "GLM", maker: "Zhipu AI", traits: T(true, true, true, true, false, true, true, "china") },
  { id: "falcon", name: "Falcon", maker: "TII (UAE)", traits: T(true, false, false, true, false, false, false, "other") },
  { id: "nova", name: "Nova", maker: "Amazon", traits: T(false, true, false, true, true, true, true, "us") },
  { id: "muse", name: "Muse", maker: "Meta", traits: T(false, true, true, true, false, true, false, "us") },
];
export const gwCard = (id) => GW_CARDS.find((c) => c.id === id) || null;

export function gwBoard(seed = "aegis-guesswho") {
  return shuffled(GW_CARDS.map((c) => c.id), seededRng(`gw-${seed}`));
}
export function createGuessWho({ seed = "daily", secretId = null } = {}) {
  const board = gwBoard(seed);
  const rng = seededRng(`gw-secret-${seed}`);
  const secret = secretId && gwCard(secretId) ? secretId : board[Math.floor(rng() * board.length)];
  return { seed, board, secret, candidates: [...board], asked: [], questions: 0, guesses: 0, over: false, won: false };
}
// Player asks about opponent/friend secret. Returns answer + remaining.
export function gwAsk(state, trait) {
  if (state.over || !GW_TRAITS.some(([k]) => k === trait)) return null;
  if (state.asked.includes(trait)) return null;
  const answer = Boolean(gwCard(state.secret).traits[trait]);
  state.asked.push(trait); state.questions += 1;
  state.candidates = state.candidates.filter((id) => Boolean(gwCard(id).traits[trait]) === answer);
  return { trait, answer, remaining: state.candidates.length };
}
export function gwGuess(state, id) {
  if (state.over || !gwCard(id)) return null;
  state.guesses += 1;
  const correct = id === state.secret;
  if (correct) { state.over = true; state.won = true; }
  else state.candidates = state.candidates.filter((c) => c !== id);
  return { correct, over: state.over, remaining: state.candidates.length };
}
// Rule-based opponent: pick unasked trait whose yes/no split of its
// candidates is closest to half (max information), deterministic tie-break.
export function gwOpponentQuestion(candidates, asked = []) {
  let best = null;
  for (const [trait, label] of GW_TRAITS) {
    if (asked.includes(trait)) continue;
    const yes = candidates.filter((id) => gwCard(id).traits[trait]).length;
    const no = candidates.length - yes;
    if (!yes || !no) continue;
    const score = Math.min(yes, no);
    if (!best || score > best.score) best = { trait, label, yes, no, score };
  }
  return best;
}
export function gwOpponentTurn(opp, playerSecretId) {
  // opp: {candidates, asked}; answers from the player's secret card.
  if (opp.candidates.length === 1)
    return { type: "guess", id: opp.candidates[0], correct: opp.candidates[0] === playerSecretId };
  const q = gwOpponentQuestion(opp.candidates, opp.asked);
  if (!q) return { type: "guess", id: opp.candidates[0], correct: opp.candidates[0] === playerSecretId };
  const answer = Boolean(gwCard(playerSecretId).traits[q.trait]);
  opp.asked.push(q.trait);
  opp.candidates = opp.candidates.filter((id) => Boolean(gwCard(id).traits[q.trait]) === answer);
  return { type: "question", trait: q.trait, label: q.label, answer, remaining: opp.candidates.length };
}
// Shareable challenge code: encodes secret + seed (obfuscated, honor system —
// a determined friend could decode it; it is a game, not a vault).
const b64url = (s) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s) => atob(s.replace(/-/g, "+").replace(/_/g, "/"));
export function gwEncodeChallenge(secretId, seed) {
  if (!gwCard(secretId)) return null;
  const raw = `${secretId}|${seed}`;
  const xored = [...raw].map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ (0x5a + i % 7))).join("");
  return `GW1-${b64url(xored)}`;
}
export function gwDecodeChallenge(code) {
  try {
    const m = String(code || "").trim().match(/GW1-([A-Za-z0-9_-]+)/);
    if (!m) return null;
    const xored = unb64url(m[1]);
    const raw = [...xored].map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ (0x5a + i % 7))).join("");
    const [secretId, seed] = raw.split("|");
    if (!gwCard(secretId) || !seed) return null;
    return { secretId, seed };
  } catch { return null; }
}
export const gwScore = (state) =>
  state.won ? Math.max(10, 100 - state.questions * 10 - (state.guesses - 1) * 15) : 0;
