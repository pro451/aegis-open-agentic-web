// Graph label overlap regression: node labels face outward, edge labels are
// offset perpendicular and clear of node-label zones for any peer count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildTrustGraph, graphLabelPlacement } from "../trust/aegis-trust.js";
const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
const peer = (name, score, verdict) => ({ report: { peer: { name, brand: name }, score, verdict } });

test("top peer labels sit above the node, edge label clear of them", () => {
  const g = buildTrustGraph([peer("TotallySafe Deals", 0, "BLOCK"), peer("Harbor Library", 100, "ALLOW"), peer("Shutdown Clerk", 94, "ALLOW")]);
  const top = g.nodes[1], centre = g.nodes[0];
  assert.equal(top.labelSide, "above");
  assert.ok(top.labelSubY < top.y - top.r, "score line above node, not on the edge");
  const e = g.edges[0];
  // Edge label is offset off the vertical line and far below the node labels.
  assert.ok(Math.abs(e.labelX - top.x) >= 14, "perpendicular offset");
  assert.ok(e.labelY > top.labelSubY + 40, "no vertical overlap with score line");
  assert.ok(Math.hypot(e.labelX - centre.x, e.labelY - centre.y) > centre.r, "clear of centre node");
});

test("placement holds for 1..8 peers at desktop and phone sizes", () => {
  for (const size of [{}, { width: 560, height: 470 }]) {
    for (let n = 1; n <= 8; n++) {
      const hist = Array.from({ length: n }, (_, i) => peer(`Peer ${i}`, 50, "WARN"));
      const g = buildTrustGraph(hist, size);
      const centre = g.nodes[0];
      g.edges.forEach((e, i) => {
        const node = g.nodes[i + 1];
        // Edge label never inside either node circle or the peer label band.
        assert.ok(Math.hypot(e.labelX - node.x, e.labelY - node.y) > node.r + 8, `n=${n} edge label clear of peer`);
        assert.ok(Math.abs(e.labelY - node.labelNameY) > 14 || Math.abs(e.labelX - node.x) > 60, `n=${n} clear of name line`);
        assert.ok(Math.abs(e.labelY - node.labelSubY) > 14 || Math.abs(e.labelX - node.x) > 60, `n=${n} clear of score line`);
        assert.ok(e.labelX > 0 && e.labelX < g.width && e.labelY > 0 && e.labelY < g.height, `n=${n} inside viewBox`);
        assert.ok(node.labelNameY > 0 && node.labelSubY < g.height, `n=${n} node labels inside viewBox`);
      });
      assert.ok(centre);
    }
  }
  // Helper is pure geometry: vertical edge offsets sideways, anchor follows.
  const p = graphLabelPlacement({ x: 100, y: 100, r: 34 }, { x: 100, y: 20, r: 26 });
  assert.ok(p.edge.x > 100 && p.edge.anchor === "start" && p.node.side === "above");
});

test("edge labels render with paper halo, placement wired in app", () => {
  assert.match(read("styles.css"), /\.graph-edge-label\{[^}]*paint-order:stroke;stroke:var\(--paper2\)/);
  const app = read("app.js");
  assert.match(app, /e\.labelX/); assert.match(app, /n\.labelNameY/);
  assert.doesNotMatch(app, /\(a\.x \+ b\.x\) \/ 2/);
});
