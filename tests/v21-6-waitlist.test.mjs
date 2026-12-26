import test from "node:test";
import assert from "node:assert/strict";
import { joinWaitlist, applyInvite, inviteLink, WAITLIST } from "../trust/aegis-waitlist.js";
import { readFileSync } from "node:fs";

test("waitlist join validates email and assigns demo spot + code", () => {
  assert.equal(joinWaitlist("nope").ok, false);
  const s = joinWaitlist("Fan@Example.com", "aegis-xyz");
  assert.equal(s.ok, true); assert.equal(s.spot, WAITLIST.demoStart);
  assert.match(s.code, /^aegis-/); assert.equal(s.demo, true);
  assert.equal(joinWaitlist("fan@example.com").code, s.code);
});
test("each invite moves you up, never below #1", () => {
  let s = joinWaitlist("a@b.co");
  s = applyInvite(s); assert.equal(s.spot, WAITLIST.demoStart - WAITLIST.inviteBoost);
  for (let i = 0; i < 100; i++) s = applyInvite(s);
  assert.equal(s.spot, 1);
  assert.match(inviteLink(s, "https://x.test/"), /ref=aegis-/);
});
test("site copy is honest: local demo, backend needed", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /id="waitlist"/);
  assert.match(html, /local demo/i);
  assert.match(html, /backend/i);
  assert.match(html, /moves you up/i);
});
