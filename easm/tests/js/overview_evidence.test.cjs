"use strict";

// Run with node --test easm/tests/js/overview_evidence.test.cjs.
// Exercise the shipped Overview renderer with synthetic /posture data only.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = readFileSync(join(__dirname, "../../static/app.js"), "utf8");
const start = source.indexOf("  async overview(v) {");
const end = source.indexOf('\n  async "scan-history"(v) {', start);
assert.ok(start >= 0 && end > start, "Overview renderer was not found in app.js");
const renderer = new vm.Script(`({${source.slice(start, end).trimEnd()}}).overview`);

async function renderOverview(posture, routes) {
  const view = {};
  await renderer.runInNewContext({
    render: { _t: 1 },
    api: async path => {
      assert.equal(path, "/posture");
      return posture;
    },
    window: { AETHER_PREVIEW_ROUTES: routes }, viewStale: () => false,
    fmt: String, dshort: String, esc: String, ph: () => "",
    postureIllustration: "",
  })(view);
  return view.innerHTML;
}

const posture = {
  scope: { external: 6, external_unassigned: 1, unassigned: 2, unknown: 1 },
  services: { active: 10, passive: 2, unverified: 3 },
  vulns: { kev: 1 }, tls: { month: 2 }, high_risk: 1, changes_7d: 3,
  inventory_freshness: { window_days: 30, recent: 7, stale: 1, unknown: 2 },
};
const hrefs = html => new Set(Array.from(html.matchAll(/href="([^"]+)"/g), m => m[1]));

test("Overview shows exact evidence counts and matching filtered destinations", async () => {
  const html = await renderOverview(posture);
  assert.match(html, /15 service records, grouped by evidence type/);
  assert.match(html, /class="overview-meter" aria-hidden="true"/);
  const links = hrefs(html);
  for (const [basis, count] of Object.entries(posture.services)) {
    const link = `#ports?posture=1&evidence=${basis}`;
    assert.ok(links.has(link), `Missing ${basis} evidence filter`);
    const row = html.split(`href="${link}"`)[1].split("</li>")[0];
    assert.match(row, new RegExp(`<strong class="posture-number">${count}</strong>`));
    const segment = html.match(new RegExp(`class="overview-tone-${basis}" style="width:([\\d.]+)%"`));
    assert.ok(segment, `Missing ${basis} meter segment`);
    assert.ok(Math.abs(Number(segment[1]) - count / 15 * 100) < 0.0001);
  }
});

test("Overview distinguishes a zero evidence count from unavailable evidence", async () => {
  const zero = await renderOverview({ services: { active: 0, passive: 0, unverified: 0 } });
  const missing = await renderOverview({ services: { active: 0 } });
  assert.match(zero, /No service evidence records to chart/);
  assert.match(missing, /Service evidence breakdown unavailable/);
  assert.doesNotMatch(zero, /class="overview-meter"/);
  assert.doesNotMatch(missing, /class="overview-meter"/);
});

test("Overview freshness uses stored dates and is not a clickable status", async () => {
  const html = await renderOverview(posture);
  const freshness = html.match(/<section[^>]*aria-labelledby="posture-freshness"[^>]*>([\s\S]*?)<\/section>/)?.[1];
  assert.ok(freshness, "The observation-age panel is missing");
  assert.doesNotMatch(freshness, /<a\b/);
  assert.match(freshness, /not current reachability/);
  assert.match(freshness, /Recorded within 30 days<\/span><strong>7<\/strong>/);
  assert.match(freshness, /Last recorded over 30 days ago<\/span><strong>1<\/strong>/);
  assert.match(freshness, /No usable observation date<\/span><strong>2<\/strong>/);
});

test("Overview keeps existing drill-downs and respects read-only preview routes", async () => {
  const available = ["qips", "telecom", "vulns", "ports", "changes", "dashboards", "certificates"];
  const installed = hrefs(await renderOverview(posture));
  const preview = hrefs(await renderOverview(posture, available));
  for (const link of ["#qips", "#qips?scope=external", "#qips?scope=external&owner_basis=unassigned",
    "#qips?owner_basis=unassigned", "#qips?scope=unknown", "#vulns", "#vulns?kev=1&status=open&evidence=all",
    "#ports?risky=1", "#changes", "#certificates", "#telecom", "#dashboards"]) {
    assert.ok(installed.has(link) && preview.has(link), `Missing existing drill-down ${link}`);
  }
  for (const link of ["#scan-history", "#connectors"]) {
    assert.ok(installed.has(link), `Missing installed link ${link}`);
    assert.ok(!preview.has(link), `Unexpected link ${link} in the read-only preview`);
  }
});
