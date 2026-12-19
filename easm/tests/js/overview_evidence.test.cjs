"use strict";

// Run with node --test easm/tests/js/overview_evidence.test.cjs.
// Exercise the shipped Overview renderer with synthetic read-only report data.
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

async function renderOverview(posture, routes, dashboards = null, inventory = {}) {
  const view = { querySelectorAll(selector) {
    assert.equal(selector,'a[href="#qips"],a[href^="#qips?"]');
    return inventory.anchor ? [inventory.anchor] : [];
  }};
  await renderer.runInNewContext({
    render: { _t: 1 }, state: inventory.state || {},
    api: async path => {
      if (path === "/posture") return posture;
      assert.equal(path, "/dashboards");
      return typeof dashboards === "function" ? dashboards() : dashboards;
    },
    window: { AETHER_PREVIEW_ROUTES: routes }, viewStale: () => false,
    fmt: String, dshort: String, esc: String, ph: () => "",
    postureIllustration: "",
  })(view);
  return view.innerHTML;
}

const posture = {
  scope: { external: 6, external_unassigned: 1, unassigned: 2, unknown: 1 },
  open_ports: 10,
  services: { active: 10, passive: 2, unverified: 3 },
  vulns: { kev: 1 }, tls: { month: 2 }, high_risk: 1, changes_7d: 3,
  inventory_freshness: { window_days: 30, recent: 7, stale: 1, unknown: 2 },
};
const hrefs = html => new Set(Array.from(html.matchAll(/href="([^"]+)"/g), m => m[1]));

test("Overview puts linked inventory measures and operator queues before charts", async () => {
  const html = await renderOverview(posture);
  const indicators = html.indexOf('aria-label="Current inventory indicators"');
  const queues = html.indexOf('id="section-queues"');
  const charts = html.indexOf('id="section-risk"');
  assert.ok(indicators >= 0 && indicators < queues && queues < charts);
  assert.match(html, /Which findings need review, and which assets still need an owner\?/);
  assert.equal((html.match(/<h1>/g) || []).length, 1);
});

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

test("Overview distinguishes broader reports from filtered review queues", async () => {
  const report = { ...posture, tls: { expired: 1, month: 2 } };
  const html = await renderOverview(report);
  assert.match(html, /TLS expired or due within 30 days<br><a href="#certificates">Open certificate report<\/a><\/th><td>3<\/td>/);
  assert.match(html, /Changes in the past 7 days<br><a href="#changes">Open change history<\/a><\/th><td>3<\/td>/);
  const offline = await renderOverview(report, ["qips"]);
  assert.match(offline, /TLS expired or due within 30 days<\/th><td>3<\/td>/);
  assert.match(offline, /Changes in the past 7 days<\/th><td>3<\/td>/);
  assert.doesNotMatch(offline, /href="#(?:certificates|changes)"/);
});

test("Overview shows recorded first observations and keeps the two risk thresholds separate", async () => {
  const days = Array.from({ length: 30 }, (_, i) => `11/${i + 1}`);
  const html = await renderOverview(posture, undefined, {
    summary: { trend_network_services: { labels: days, values: days.map((_, i) => Math.floor(i / 4)) } },
    risky: {
      total: 4,
      trend: { labels: days, values: days.map((_, i) => Math.floor(i / 10)) },
      by_port: [{ port: 443, n: 1 }, { port: 8443, n: 3 }],
    },
  });
  const charts = Array.from(html.matchAll(/<svg class="surface-line"[^>]*>([\s\S]*?)<\/svg>/g), m => m[1]);
  assert.equal(charts.length, 2);
  for (const [i, total] of [2, 7].entries()) {
    assert.equal((charts[i].match(/<circle\b/g) || []).length, 30);
    assert.match(charts[i], /Nov 1: 0/);
    assert.match(charts[i], new RegExp(`Nov 30: ${total}`));
  }
  assert.match(html, /First recorded within 30 days · cumulative/);
  assert.match(html, /class="surface-bars">[\s\S]*?Port 8443[\s\S]*?Port 443/);
  assert.match(html, /risk score of 75 or higher/);
  assert.match(html, /href="#ports\?dashboard_filter=risky"><span[^>]*>Elevated-risk services<\/span><strong>4<\/strong>/);
  assert.match(html, /href="#ports\?risky=1">High-risk service records \(80\+\)<\/a><\/th><td>1<\/td>/);
});

test("Unavailable or malformed analytics do not hide stored triage data", async () => {
  for (const dashboards of [
    () => { throw new Error("Synthetic 503"); },
    null,
    {
      summary: { trend_network_services: { labels: ["11/1"], values: [0, 1] } },
      risky: {
        trend: { labels: ["11/1", "11/2"], values: [2, 1] },
        by_port: [{ port: "443", n: 3 }, null],
      },
    },
  ]) {
    const html = await renderOverview(posture, undefined, dashboards);
    const links = hrefs(html);
    assert.ok(links.has("#ports?risky=1"));
    assert.ok(links.has("#qips?scope=external&owner_basis=unassigned"));
    assert.match(html, /15 service records, grouped by evidence type/);
    assert.equal((html.match(/Dated observations unavailable\./g) || []).length, 2);
    assert.match(html, /Port breakdown unavailable\.|No usable port counts to chart\./);
    assert.doesNotMatch(html, /class="surface-line"|class="surface-bars"/);
  }
});

test("Overview exact-count disclosures agree with both charts without mixing their populations", async () => {
  const labels = ["12/30", "12/31", "1/1"];
  const data = await renderOverview(posture, undefined, {
    risky: { trend: { labels, values: [2,2,3] } },
    summary: { trend_network_services: { labels, values: [5,7,7] } },
  });
  const tables = [...data.matchAll(/<details class="surface-trend-details">([\s\S]*?)<\/details>/g)].map(m => m[1]);
  assert.equal(tables.length,2);
  for (const [i, [seriesName, expected]] of [
    ["elevated-risk services", [["Dec 30","2","2"],["Dec 31","0","2"],["Jan 1","1","3"]]],
    ["open services", [["Dec 30","5","5"],["Dec 31","2","7"],["Jan 1","0","7"]]],
  ].entries()) {
    const html = tables[i];
    assert.ok(html.includes("View exact counts") && html.includes(seriesName));
    assert.ok(html.includes('tabindex="0"') && html.includes('scope="col">Cumulative'));
    const rows = [...html.matchAll(/<tr><th scope="row">([^<]*)<\/th><td>([0-9]+)<\/td><td>([0-9]+)<\/td><\/tr>/g)].map(m=>m.slice(1));
    assert.deepEqual(rows,expected);
  }
  const zeroAndMissing = await renderOverview(posture, undefined, {
    risky: { trend: { labels, values: [0,0,0] } },
    summary: { trend_network_services: { labels, values: [2,1,2] } },
  });
  assert.equal((zeroAndMissing.match(/<details class="surface-trend-details">/g) || []).length,1);
  assert.ok(zeroAndMissing.includes("<tr><th scope=\"row\">Jan 1</th><td>0</td><td>0</td></tr>"));
  assert.ok(zeroAndMissing.includes("Dated observations unavailable."));
});

test("fresh Overview inventory drilldowns discard stale narrowing without changing saved preferences", async () => {
  const model = {qips:{q:"partner", page:3, colFilters:{3:["AS64500"]}, serverFilters:{asn:"AS64500"},
    size:25, sort:{i:0, dir:-1}, hidden:{Network:true}}};
  let click;
  const anchor = {addEventListener(type, fn) { assert.equal(type,"click"); click = fn; }};
  await renderOverview(posture, undefined, null, {state:model,anchor});
  assert.equal(model.qips.q,"partner"); // Rendering Overview (or returning with Back) does not clear Inventory.
  for (const event of [{button:1},{button:0,ctrlKey:true},{button:0,metaKey:true},{button:0,shiftKey:true},
                       {button:0,altKey:true},{button:0,defaultPrevented:true}]) {
    click(event);
    assert.equal(model.qips.q,"partner");
  }
  click({button:0});
  assert.deepEqual(JSON.parse(JSON.stringify(model.qips)),{
    q:"",page:1,colFilters:{},serverFilters:{},size:25,sort:{i:0,dir:-1},hidden:{Network:true},
  });
});
