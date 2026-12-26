// v21.5 optional local-model door: desktop+WebGPU only, >1GB warning,
// honest no-in-page-inference copy, BYOK/no-key fallback preserved.
import test from "node:test";
import assert from "node:assert/strict";
import { assessLocalModel, LOCAL_MODEL } from "../trust/aegis-local-model.js";
import { readFileSync } from "node:fs";

const desktop = { userAgent: "Mozilla/5.0 (X11; Linux x86_64) Chrome/140",
  screenWidth: 1440, hasWebGPU: true, deviceMemory: 8, saveData: false };

test("v21.5 eligible only on desktop with WebGPU", () => {
  assert.equal(assessLocalModel(desktop).eligible, true);
  assert.equal(assessLocalModel({ ...desktop, screenWidth: 390 }).eligible, false);
  assert.equal(assessLocalModel({ ...desktop,
    userAgent: "Mozilla/5.0 (Linux; Android 14) Mobile" }).eligible, false);
  assert.equal(assessLocalModel({ ...desktop, hasWebGPU: false }).eligible, false);
  assert.equal(assessLocalModel({ ...desktop, saveData: true }).eligible, false);
});

test("v21.5 warning states size, license truth and fallback", () => {
  const v = assessLocalModel(desktop);
  assert.ok(LOCAL_MODEL.downloadGB > 1);
  assert.match(v.warning, /2\.5 GB/);
  assert.match(v.warning, /does not run this model in the page/);
  assert.match(v.warning, /no key/);
  assert.equal(LOCAL_MODEL.id, "Hanshik/LFM3-Omni-2B");
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /btn-local-model/);
  assert.match(html, /LFM Open License v1\.0/);
  assert.match(html, /BYOK remains/);
});
