import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const read = (p) => readFile(new URL(p, import.meta.url), "utf8");

test("seo: JSON-LD, keywords, og png, sitemap lastmod, llms.txt", async () => {
  const [index, api, sitemap, llms] = await Promise.all([
    read("../index.html"), read("../api.html"), read("../sitemap.xml"), read("../llms.txt"),
  ]);
  for (const html of [index, api]) {
    const blocks = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)];
    assert.ok(blocks.length >= 1, "JSON-LD present");
    for (const [, body] of blocks) JSON.parse(body);
    assert.match(html, /name="keywords"[^>]+MCP/);
    assert.match(html, /og-image\.png/);
    assert.match(html, /rel="canonical"/);
  }
  assert.match(index, /SoftwareApplication/);
  assert.match(index, /FAQPage/);
  assert.match(sitemap, /<lastmod>2026-12-26<\/lastmod>/);
  assert.match(llms, /aegis-trust-firewall/);
});
