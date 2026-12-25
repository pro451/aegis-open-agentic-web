// Aegis v19 — Guess Who: AI agents edition UI.
// Modes: vs built-in rule-based opponent (not a trained model),
// pass-and-play with a friend on this device, async challenge link/code.
import { GW_CARDS, GW_TRAITS, gwCard, createGuessWho, gwAsk, gwGuess,
  gwOpponentTurn, gwEncodeChallenge, gwDecodeChallenge, gwScore } from "./trust/aegis-v19.js";

const $ = (s) => document.querySelector(s);
const boardEl = $("#gw-board"), logEl = $("#gw-log"), metaEl = $("#gw-meta"), qEl = $("#gw-questions");
if (boardEl) {
  let mode = "cpu";           // cpu | friends | challenge
  let game = null;            // player guessing state
  let opp = null;             // opponent guessing player's secret (cpu mode)
  let playerSecret = null;
  let phase = "pick";         // pick (your secret) | play | handoff | done
  let log = [];
  const say = (m) => { log.unshift(m); logEl.innerHTML = log.slice(0, 8).map((x) => `<li>${x}</li>`).join(""); };
  const traitTags = (c) => GW_TRAITS.filter(([k]) => c.traits[k])
    .map(([k]) => `<span class="gw-tag">${k}</span>`).join("");

  function render() {
    const eliminated = game ? new Set(game.board.filter((id) => !game.candidates.includes(id))) : new Set();
    const ids = game ? game.board : GW_CARDS.map((c) => c.id);
    boardEl.innerHTML = "";
    for (const id of ids) {
      const c = gwCard(id);
      const d = document.createElement("div");
      d.className = "gw-card" + (eliminated.has(id) ? " gw-out" : "") +
        (phase === "pick" && playerSecret === id ? " gw-picked" : "");
      d.innerHTML = `<b>${c.name}</b><small>${c.maker}</small><div class="gw-tags">${traitTags(c)}</div>`;
      const b = document.createElement("button");
      b.type = "button"; b.className = "ghost gw-act";
      if (phase === "pick") {
        b.textContent = playerSecret === id ? "Your secret" : "Pick as my secret";
        b.addEventListener("click", () => { playerSecret = id; render(); });
      } else if (phase === "play" && game && !game.over) {
        b.textContent = "Guess this one";
        b.disabled = eliminated.has(id);
        b.addEventListener("click", () => playerGuess(id));
      } else b.remove();
      if (b.parentNode !== d && phase !== "done" && phase !== "handoff") d.appendChild(b);
      boardEl.appendChild(d);
    }
    qEl.innerHTML = "";
    if (phase === "play" && game && !game.over) {
      for (const [trait, label] of GW_TRAITS) {
        const b = document.createElement("button");
        b.type = "button"; b.className = "chip gw-q"; b.textContent = label;
        b.disabled = game.asked.includes(trait);
        b.addEventListener("click", () => playerAsk(trait, label));
        qEl.appendChild(b);
      }
    }
    metaEl.textContent =
      phase === "pick" ? (mode === "friends"
        ? "Player 1: pick your secret agent, then hand the device over."
        : "Pick your secret agent. The gatekeeper opponent picks one too — first to guess wins.")
      : phase === "handoff" ? "Hand the device to your friend. Secret hidden — no peeking."
      : game ? `Questions ${game.questions} · guesses ${game.guesses} · ${game.candidates.length} candidates left` +
          (mode === "cpu" && opp ? ` · opponent has ${opp.candidates.length} candidates for yours` : "")
      : "";
    $("#gw-start").hidden = phase !== "pick";
    $("#gw-start").disabled = !playerSecret;
    $("#gw-handoff").hidden = phase !== "handoff";
  }
  function opponentMove() {
    if (mode !== "cpu" || !opp || game.over) return;
    const r = gwOpponentTurn(opp, playerSecret);
    if (r.type === "guess") {
      if (r.correct) { game.over = true; phase = "done";
        say(`Opponent guessed <b>${gwCard(r.id).name}</b> — that was your secret. Opponent wins this round.`); }
      else say(`Opponent guessed ${gwCard(r.id).name} — wrong. Your secret survives.`);
    } else say(`Opponent asks: “${r.label}” Answer: <b>${r.answer ? "Yes" : "No"}</b> (${r.remaining} candidates left for it).`);
  }
  function playerAsk(trait, label) {
    const r = gwAsk(game, trait); if (!r) return;
    say(`You asked: “${label}” Answer: <b>${r.answer ? "Yes" : "No"}</b> (${r.remaining} candidates left).`);
    if (r.remaining === 1) say("One candidate left — make the guess.");
    opponentMove(); render();
  }
  function playerGuess(id) {
    const r = gwGuess(game, id); if (!r) return;
    if (r.correct) { phase = "done";
      say(`Correct — it was <b>${gwCard(id).name}</b>. Score ${gwScore(game)} (${game.questions} questions, ${game.guesses} guesses).`); }
    else { say(`Not ${gwCard(id).name}. Eliminated.`); opponentMove(); }
    render();
  }
  function start(nextMode, challenge = null) {
    mode = nextMode; log = []; playerSecret = null; game = null; opp = null;
    if (challenge) {
      game = createGuessWho({ seed: challenge.seed, secretId: challenge.secretId });
      phase = "play";
      say("Challenge accepted. A friend hid an agent in this board — ask, eliminate, guess.");
    } else phase = "pick";
    document.querySelectorAll("[data-gw-mode]").forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.gwMode === mode)));
    render();
  }
  document.querySelectorAll("[data-gw-mode]").forEach((b) =>
    b.addEventListener("click", () => start(b.dataset.gwMode)));
  $("#gw-start").addEventListener("click", () => {
    if (!playerSecret) return;
    const seed = `${Date.now()}-${Math.random()}`;
    game = createGuessWho({ seed });
    if (mode === "cpu") {
      opp = { candidates: [...game.board], asked: [] };
      phase = "play";
      say(`Your secret is locked in. The rule-based opponent (deterministic elimination, not a trained model) hid one too. Ask first.`);
    } else { phase = "handoff"; game = createGuessWho({ seed, secretId: playerSecret }); }
    render();
  });
  $("#gw-handoff").addEventListener("click", () => {
    phase = "play"; say("Player 2: ask yes/no questions, eliminate cards, then guess."); render();
  });
  $("#gw-challenge-make").addEventListener("click", async () => {
    const secret = playerSecret || GW_CARDS[Math.floor(Math.random() * GW_CARDS.length)].id;
    const code = gwEncodeChallenge(secret, `c${Date.now().toString(36)}`);
    const link = `${location.origin}${location.pathname}#guesswho=${code}`;
    $("#gw-challenge-out").textContent = `Challenge link (secret: ${gwCard(secret).name} — do not share this line): ${link} · code ${code}`;
    try { await navigator.clipboard.writeText(link); say("Challenge link copied. Send it to a friend."); } catch {}
  });
  $("#gw-challenge-join").addEventListener("click", () => {
    const c = gwDecodeChallenge($("#gw-challenge-code").value);
    if (c) start("challenge", c); else say("That code does not decode. Check it and try again.");
  });
  const fromHash = gwDecodeChallenge(location.hash);
  if (fromHash) start("challenge", fromHash); else start("cpu");
}
