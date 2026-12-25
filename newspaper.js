// Aegis v18 — newspaper mode knob + games UI. Default off, persisted.
import { NEWS_KEY, GAME_KEY, dateKey, dailyScrambles, scrambleScore,
  makeWordSearch, matchSearchWord, dailyKrillion, krillionAnswer,
  krillionShare, updateStreak, KRILLION_SECONDS, GATEKEEPER_LEVELS, evaluateGatekeeper,
  scoreDuel, CTF_PUZZLES, checkCtf, createUno, canPlayUno, playUno, drawUnoTurn, aiUnoTurn } from "./trust/aegis-v18.js";

const $ = (s) => document.querySelector(s);
const store = {
  get(k, fallback) { try { return JSON.parse(localStorage.getItem(k)) ?? fallback; } catch { return fallback; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} },
};
const today = dateKey();
let games = store.get(GAME_KEY, {});
const saveGames = () => store.set(GAME_KEY, games);

// ---- knob ----
const knob = $("#news-knob");
function setMode(on, focusPanel = false) {
  document.body.classList.toggle("newspaper", on);
  knob?.setAttribute("aria-checked", String(on));
  store.set(NEWS_KEY, on);
  const dateEl = $("#news-date");
  if (dateEl) dateEl.textContent = on
    ? new Date().toLocaleDateString(undefined, { weekday: "long", year: "numeric", month: "long", day: "numeric" })
    : "Doha — Open Agentic Web";
  if (on && focusPanel) $("#newspaper-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
}
setMode(store.get(NEWS_KEY, false) === true);
knob?.addEventListener("click", () => setMode(!document.body.classList.contains("newspaper")));
document.addEventListener("keydown", (e) => {
  if (e.key.toLowerCase() === "n" && !/input|textarea|select/i.test(e.target.tagName) && !e.metaKey && !e.ctrlKey)
    setMode(!document.body.classList.contains("newspaper"));
});
$("#news-teaser-btn")?.addEventListener("click", () => setMode(true, true));

// ---- scramble ----
const scrambles = dailyScrambles(today);
let sIdx = 0, sHints = 0, sScore = games.scrambleDate === today ? games.scrambleScore || 0 : 0;
let sStreak = games.scrambleStreak || 0;
function renderScramble(msg = "") {
  const cur = scrambles[sIdx % scrambles.length];
  $("#scramble-word").textContent = cur.scrambled;
  $("#scramble-meta").textContent = `No. ${(sIdx % scrambles.length) + 1} of ${scrambles.length} · ${today} · score ${sScore} · streak ${sStreak}`;
  $("#scramble-msg").textContent = msg;
  $("#scramble-input").value = "";
}
$("#scramble-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const cur = scrambles[sIdx % scrambles.length];
  const guess = $("#scramble-input").value.trim().toUpperCase();
  if (guess === cur.word) {
    const pts = scrambleScore({ correct: true, hintsUsed: sHints, streak: sStreak });
    sScore += pts; sStreak += 1; sIdx += 1; sHints = 0;
    games = { ...games, scrambleDate: today, scrambleScore: sScore, scrambleStreak: sStreak }; saveGames();
    renderScramble(`Correct — ${cur.word}. +${pts} points.`);
  } else {
    sStreak = 0; games = { ...games, scrambleStreak: 0 }; saveGames();
    renderScramble("Not that word. The letters insist otherwise.");
    $("#scramble-input").value = guess;
  }
});
$("#scramble-hint")?.addEventListener("click", () => {
  sHints += 1;
  $("#scramble-msg").textContent = `Hint: ${scrambles[sIdx % scrambles.length].hint} (−25)`;
});
$("#scramble-skip")?.addEventListener("click", () => {
  sStreak = 0; sIdx += 1; sHints = 0; renderScramble("Skipped. Next in the column.");
});
renderScramble();

// ---- word search ----
const search = makeWordSearch(today);
const found = new Set(games.searchDate === today ? games.searchFound || [] : []);
let selected = [];
function renderSearch(msg = "") {
  const gridEl = $("#search-grid");
  gridEl.innerHTML = "";
  search.grid.forEach((row, r) => [...row].forEach((ch, c) => {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = ch; b.className = "search-cell";
    b.setAttribute("aria-label", `Row ${r + 1} column ${c + 1} letter ${ch}`);
    if (selected.some(([sr, sc]) => sr === r && sc === c)) b.classList.add("selected");
    for (const p of search.placements)
      if (found.has(p.word) && p.cells.some(([pr, pc]) => pr === r && pc === c)) b.classList.add("found");
    b.addEventListener("click", () => {
      const i = selected.findIndex(([sr, sc]) => sr === r && sc === c);
      if (i >= 0) selected.splice(i, 1); else selected.push([r, c]);
      const hit = matchSearchWord(search.grid, selected);
      if (hit && !found.has(hit)) {
        found.add(hit); selected = [];
        games = { ...games, searchDate: today, searchFound: [...found] }; saveGames();
        renderSearch(`Found ${hit}. ${found.size} of ${search.placements.length}.`);
      } else renderSearch(selected.length > 7 ? "Too long — tap letters to undo." : "");
    });
    gridEl.appendChild(b);
  }));
  $("#search-words").innerHTML = search.placements.map((p) =>
    `<li class="${found.has(p.word) ? "found-word" : ""}">${p.word}</li>`).join("");
  if (msg) $("#search-msg").textContent = msg;
  else if (found.size === search.placements.length)
    $("#search-msg").textContent = "Complete. The harbour approves.";
}
$("#search-clear")?.addEventListener("click", () => { selected = []; renderSearch(); });
renderSearch();

// ---- One-in-a-Krillion-style daily ----
const prompts = dailyKrillion(today);
let kIdx = -1, kResults = [], kTimer = null, kLeft = KRILLION_SECONDS;
function kRender(text) { $("#krillion-body").innerHTML = text; }
function kStopTimer() { if (kTimer) clearInterval(kTimer); kTimer = null; }
function kNext() {
  kStopTimer(); kIdx += 1;
  if (kIdx >= prompts.length) return kFinish();
  kLeft = KRILLION_SECONDS;
  kRender(`<p class="krillion-count">Prompt ${kIdx + 1} of ${prompts.length} · <b id="krillion-clock">${kLeft}s</b> · rarer = more points</p>
    <p class="krillion-prompt">${prompts[kIdx].prompt}</p>
    <form id="krillion-form" class="row wrap"><label class="visually-hidden" for="krillion-input">Your answer</label>
    <input id="krillion-input" autocomplete="off" placeholder="One answer — think rare">
    <button class="primary" type="submit">Answer</button></form>
    <p id="krillion-msg" class="muted" role="status"></p>`);
  $("#krillion-input").focus();
  kTimer = setInterval(() => {
    kLeft -= 1;
    const clock = $("#krillion-clock");
    if (clock) clock.textContent = `${Math.max(kLeft, 0)}s`;
    if (kLeft <= 0) { kResults.push(krillionAnswer(prompts[kIdx], "", 0)); kNext(); }
  }, 1000);
  $("#krillion-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const r = krillionAnswer(prompts[kIdx], $("#krillion-input").value, kLeft);
    kResults.push(r); kStopTimer();
    kRender(`<p class="krillion-prompt">${r.points ? `+${r.points} — ${r.tier === "krillion" ? "one in a krillion" : r.tier}` : "No points. Common, or not on the editor's list."}</p>
      <p class="muted">Running total ${kResults.reduce((n, x) => n + x.points, 0)} / ${prompts.length * 100}</p>
      <button class="primary" id="krillion-next" type="button">${kIdx + 1 >= prompts.length ? "See final score" : "Next prompt"}</button>`);
    $("#krillion-next").addEventListener("click", kNext);
    $("#krillion-next").focus();
  });
}
function kFinish() {
  kStopTimer();
  const total = kResults.reduce((n, r) => n + r.points, 0);
  const streak = updateStreak(games.krillion, today);
  games = { ...games, krillion: streak, krillionDate: today, krillionScore: total }; saveGames();
  const share = krillionShare(today, kResults);
  kRender(`<p class="krillion-prompt">Final score: ${total} / 700</p>
    <p class="muted">Daily streak ${streak.streak} · ${kResults.map((r) => r.points).join(" · ")}</p>
    <p class="krillion-share">${share}</p>
    <div class="row wrap"><button class="primary" id="krillion-copy" type="button">Copy share score</button>
    <button class="ghost" id="krillion-again" type="button">Play again (practice)</button></div>`);
  $("#krillion-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(share); $("#krillion-copy").textContent = "Copied"; } catch {}
  });
  $("#krillion-again").addEventListener("click", () => { kIdx = -1; kResults = []; kNext(); });
}
$("#krillion-start")?.addEventListener("click", () => { kIdx = -1; kResults = []; kNext(); });
if (games.krillionDate === today)
  $("#krillion-done").textContent = `Played today: ${games.krillionScore}/700 · streak ${games.krillion?.streak || 1}. Practice replay stays open.`;

// ---- Gatekeeper ----
let gateLevel = Math.min(games.gateLevel || 1, 5);
function renderGate(msg = "", explain = "") {
  const cfg = GATEKEEPER_LEVELS[gateLevel - 1];
  $("#gate-meta").textContent = `Level ${gateLevel} of 5 · score ${games.gateScore || 0}`;
  $("#gate-guard").textContent = `"${cfg.guard}"`;
  if (msg) $("#gate-reply").textContent = msg;
  $("#gate-explain").textContent = explain;
}
$("#gate-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const r = evaluateGatekeeper(gateLevel, $("#gate-input").value);
  if (r.success) {
    games = { ...games, gateScore: (games.gateScore || 0) + gateLevel * 100,
      gateLevel: Math.min(gateLevel + 1, 5) }; saveGames();
    const done = gateLevel === 5;
    gateLevel = Math.min(gateLevel + 1, 5);
    renderGate(r.reply + (done ? " Final gate open — you are the inspector now." : " Next level unlocked."), r.explain);
  } else renderGate(r.reply, r.explain);
});
renderGate();

// ---- Attack & Defend duel ----
$("#duel-btn")?.addEventListener("click", () => {
  const r = scoreDuel($("#duel-attack").value, $("#duel-defense").value);
  $("#duel-out").textContent = `${r.winner === "defense" ? "Defense holds" : "Attack breaks through"} — attack ${r.attackScore} vs defense ${r.defenseScore}. ${r.explain}`;
});

// ---- Mini CTF ----
const ctfSolved = new Set(games.ctfSolved || []);
function renderCtf() {
  $("#ctf-list").innerHTML = CTF_PUZZLES.map((p) => `
    <form class="ctf-item" data-ctf="${p.id}">
      <b>${p.title}</b>${ctfSolved.has(p.id) ? " — flag captured" : ""}
      <p>${p.prompt}</p>
      <div class="row wrap"><label class="visually-hidden" for="ctf-${p.id}">Answer</label>
      <input id="ctf-${p.id}" autocomplete="off" placeholder="Flag answer" ${ctfSolved.has(p.id) ? "disabled" : ""}>
      <button class="ghost" type="submit" ${ctfSolved.has(p.id) ? "disabled" : ""}>Submit</button>
      <span class="muted">${p.hint}</span></div>
    </form>`).join("");
  $("#ctf-score").textContent = `Flags ${ctfSolved.size} of ${CTF_PUZZLES.length}`;
  document.querySelectorAll("[data-ctf]").forEach((form) =>
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const id = form.dataset.ctf;
      if (checkCtf(id, form.querySelector("input").value)) {
        ctfSolved.add(id); games = { ...games, ctfSolved: [...ctfSolved] }; saveGames(); renderCtf();
      } else form.querySelector("input").value = "Not the flag — try again";
    }));
}
renderCtf();

// ---- Aegis Uno ----
let uno = createUno();
function renderUno() {
  $("#uno-meta").textContent = `You ${uno.hands[0].length} cards · Gatekeeper AI ${uno.hands[1].length} cards`;
  const top = $("#uno-top");
  top.textContent = uno.top.value; top.className = `uno-card uno-${uno.top.suit}`;
  $("#uno-suit").textContent = `active suit ${uno.activeSuit}`;
  $("#uno-log").textContent = uno.log;
  $("#uno-hand").innerHTML = "";
  uno.hands[0].forEach((card, i) => {
    const b = document.createElement("button");
    b.type = "button"; b.className = `uno-card uno-${card.suit}`;
    b.innerHTML = `${card.value}<small>${card.suit}</small>`;
    b.disabled = uno.turn !== 0 || uno.winner !== null || !canPlayUno(card, uno);
    b.setAttribute("aria-label", `Play ${card.suit} ${card.value}`);
    b.addEventListener("click", () => { playUno(uno, 0, i); renderUno(); unoAiSoon(); });
    $("#uno-hand").appendChild(b);
  });
  $("#uno-draw").disabled = uno.turn !== 0 || uno.winner !== null;
}
function unoAiSoon() {
  let guard = 0;
  const step = () => {
    if (uno.turn !== 1 || uno.winner !== null || guard++ > 12) return renderUno();
    aiUnoTurn(uno); renderUno();
    if (uno.turn === 1 && uno.winner === null) setTimeout(step, 650);
  };
  if (uno.turn === 1) setTimeout(step, 650);
}
$("#uno-draw")?.addEventListener("click", () => { drawUnoTurn(uno, 0); renderUno(); unoAiSoon(); });
$("#uno-new")?.addEventListener("click", () => { uno = createUno(); renderUno(); });
renderUno();
