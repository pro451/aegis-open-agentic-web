import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { GW_CARDS, GW_TRAITS, gwCard, createGuessWho, gwAsk, gwGuess,
  gwOpponentQuestion, gwOpponentTurn, gwEncodeChallenge, gwDecodeChallenge, gwScore }
  from "../trust/aegis-v19.js";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
const ui = readFileSync(new URL("../guesswho.js", import.meta.url), "utf8");

test("guess who: 16 named agent cards, unique trait vectors", () => {
  assert.equal(GW_CARDS.length, 16);
  for (const n of ["Gemini", "Muse", "Grok", "ChatGPT", "Llama", "Mistral", "DeepSeek", "Qwen"])
    assert.ok(GW_CARDS.some((c) => c.name === n), n);
  const vectors = GW_CARDS.map((c) => GW_TRAITS.map(([k]) => c.traits[k] ? 1 : 0).join(""));
  assert.equal(new Set(vectors).size, 16);
});

test("guess who: asking eliminates, secret always survives, guess wins", () => {
  for (const secret of GW_CARDS) {
    const g = createGuessWho({ seed: "t", secretId: secret.id });
    for (const [trait] of GW_TRAITS) { gwAsk(g, trait); assert.ok(g.candidates.includes(secret.id)); }
    assert.deepEqual(g.candidates, [secret.id]);
    assert.equal(gwGuess(g, secret.id).correct, true);
    assert.ok(gwScore(g) >= 10);
  }
  const g = createGuessWho({ seed: "t", secretId: "claude" });
  assert.equal(gwAsk(g, "open").answer, false);
  assert.equal(gwAsk(g, "open"), null); // no repeat questions
  assert.equal(gwGuess(g, "grok").correct, false);
  assert.ok(!g.candidates.includes("grok"));
});

test("guess who: rule-based opponent narrows to the secret deterministically", () => {
  for (const secret of GW_CARDS) {
    const opp = { candidates: GW_CARDS.map((c) => c.id), asked: [] };
    let r, turns = 0;
    do { r = gwOpponentTurn(opp, secret.id); turns++; } while (r.type === "question" && turns < 12);
    assert.equal(r.type, "guess"); assert.equal(r.id, secret.id); assert.equal(r.correct, true);
    assert.ok(turns <= 8, `${secret.id} took ${turns}`);
  }
  const q = gwOpponentQuestion(GW_CARDS.map((c) => c.id), []);
  assert.ok(q.yes > 0 && q.no > 0);
});

test("guess who: challenge code round-trips, junk rejected", () => {
  const code = gwEncodeChallenge("grok", "abc123");
  assert.match(code, /^GW1-/);
  assert.deepEqual(gwDecodeChallenge(code), { secretId: "grok", seed: "abc123" });
  assert.deepEqual(gwDecodeChallenge(`https://x.test/#guesswho=${code}`), { secretId: "grok", seed: "abc123" });
  assert.equal(gwDecodeChallenge("GW1-!!!"), null);
  assert.equal(gwDecodeChallenge("hello"), null);
  assert.equal(gwEncodeChallenge("nope", "s"), null);
});

test("guess who UI: modes, friends, challenge, honest opponent label", () => {
  assert.match(html, /Guess Who — AI agents edition/);
  assert.match(html, /data-gw-mode="friends"/);
  assert.match(html, /not a\s+trained AI model/);
  assert.match(ui, /gwOpponentTurn/); assert.match(ui, /gwEncodeChallenge/);
  assert.match(css, /\.gw-board\{display:grid/);
});

test("v19 layout guards: no nowrap topbar, subnav wraps, pillars areas, history grid", () => {
  assert.match(css, /\.topbar\{flex-wrap:wrap/);
  assert.match(css, /\.subnav\{flex-wrap:wrap;overflow-x:visible/);
  assert.match(css, /grid-template-areas:"idx title" "idx desc"/);
  assert.match(css, /\.history-item\{display:grid/);
  assert.match(css, /html,body\{overflow-x:clip\}/);
  assert.match(html, /preserveAspectRatio="xMidYMid meet"/);
  assert.doesNotMatch(html, /HARBOUR GATE No\. 1<\/text>\s*<text x="36"/);
});

test("v19: version markers", () => {
  assert.match(html, /styles\.css\?v=20/);
  assert.match(html, /guesswho\.js\?v=20/);
});
