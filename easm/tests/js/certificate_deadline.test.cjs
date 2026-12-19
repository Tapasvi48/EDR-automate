"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const test = require("node:test");

const dir = process.env.EASM_PREVIEW_DIR ? path.join(process.env.EASM_PREVIEW_DIR, "static") : path.join(__dirname, "../../static");
const app = fs.readFileSync(path.join(dir, "app.js"), "utf8");
const r7 = fs.readFileSync(path.join(dir, "r7views.js"), "utf8");
const section = (start, end) => {
  const from = app.indexOf(start), to = app.indexOf(end, from);
  assert.ok(from >= 0 && to > from, start);
  return app.slice(from, to);
};
const appScript = new vm.Script(section("const esc =", "const fmt =")
  + section("const jparse =", "const store =")
  + section("const _qreg =", "function slideOver(")
  + section("function openQRow(", "function openIdentityPanel(")
  + section("function openSubnetPanel(", "async function openServicePanel("));
const marker = "  Object.assign(VIEWS, {";
assert.ok(r7.includes(marker));
const viewScript = new vm.Script(r7.replace(marker, "  globalThis.fixtureWsRows = r7wsRows; globalThis.fixtureQueries = R7_SHIPPED;\n" + marker));

const instant = Date.parse("2026-01-01T00:00:00Z");
class FixedDate extends Date { static now() { return instant; } }
const record = (n, tls) => ({ ip: "192.0.2." + n, port: 443, tls: JSON.stringify(tls) });

function fixture(web, ports = [], routeQuery = {}) {
  const calls = [], html = [], qnames = [], drawers = [];
  const ctx = vm.createContext({
    Date: FixedDate, VIEWS: {}, document: { getElementById: () => null }, state: { routeQuery },
    ph: () => "", dform: value => value || "—", wfMenu: () => "", badge: s => "<b>" + s + "</b>",
    $: (selector, root) => root.querySelector(selector), fmt: n => String(n ?? 0), viewStale: () => false,
    async api(url, opts) {
      calls.push([url, opts]);
      switch (url) {
        case "/web?size=500": return { rows: web };
        case "/ports?state=open&size=500": return { rows: ports };
        default: throw new Error("Fixture has no handler for " + url);
      }
    },
    qpage(_view, key, title, type, _heads, _sort, rows, render) {
      qnames.push([key, title, type]);
      for (const row of rows().all) html.push(render(row));
    },
    slideOver(drawer) { drawers.push(drawer); },
  });
  ctx.window = ctx;
  if (process.env.EASM_PREVIEW_DIR) ctx.AETHER_PREVIEW_ROUTES = ["workspace", "certificates"];
  appScript.runInContext(ctx);
  viewScript.runInContext(ctx);
  function row(ip) {
    const markup = html.find(r => r.includes('title="' + ip + '-tcp-443"'));
    assert.ok(markup, "Missing row for " + ip);
    return markup;
  }
  function open(ip) {
    const attrs = row(ip).match(/data-qkind="([^"]+)" data-qrow="([^"]+)"/);
    assert.ok(attrs);
    ctx.openQRow({ dataset: { qkind: attrs[1], qrow: attrs[2] } });
    return drawers[drawers.length - 1].body;
  }
  async function runQuery(query) {
    const controls = new Map();
    const view = {
      querySelector: s => controls.get(s) || null,
      querySelectorAll: () => [],
      set innerHTML(markup) {
        for (const m of markup.matchAll(/id="(ws-[a-z]+)"/g)) controls.set("#" + m[1], {});
      },
    };
    await ctx.VIEWS.workspace(view);
    const run = controls.get("#ws-run");
    assert.equal(typeof run?.onclick, "function");
    assert.equal(controls.has("#ws-save"), !process.env.EASM_PREVIEW_DIR);
    controls.get("#ws-q").oninput({ target: { value: query } });
    await run.onclick();
    return controls.get("#ws-out").innerHTML;
  }
  return {
    calls, html, qnames, row, open, runQuery,
    render: () => ctx.VIEWS.certificates({}),
    workspaceRows: () => ctx.fixtureWsRows("certificate"),
    expiryPreset: () => ctx.fixtureQueries.find(q => q[0] === "Expired or expiring certificates")[2],
  };
}

test("stored certificate expiry overrides stale day counts in the report, its drawer and Workspace rows", async () => {
  const expires = "2025-12-31T23:59:59.999999Z", fixtureRows = [record(2, { expires, days_left: 120 })];
  const h = fixture(fixtureRows, [record(2, { expires: "2027-01-01T00:00:00Z" })]);
  await h.render();
  assert.deepEqual(h.qnames, [["qcerts", "All Certificates", "CERTIFICATE"]]);
  assert.deepEqual(h.calls, [["/web?size=500", undefined], ["/ports?state=open&size=500", undefined]]);
  assert.equal(h.html.length, 1, "Source priority and deduplication stay unchanged");
  const row = h.row("192.0.2.2"), drawer = h.open("192.0.2.2");
  assert.match(row, /class="[^"]*text-crit[^"]*" data-sv="-\d[^"]*">Expired<\/td>/);
  assert.match(row, /<b>High<\/b>/);
  assert.match(row, /<time datetime="2025-12-31T23:59:59.999999Z">2025-12-31 23:59:59.999999 UTC<\/time>/);
  assert.match(drawer, /recorded certificate expiry has passed/i);
  assert.match(drawer, /Confirm what is currently deployed/);
  assert.doesNotMatch(drawer, /browsers will reject|120/i);
  assert.equal(h.calls.length, 2, "Opening a stored row makes no request");
  const workspace = await h.workspaceRows();
  assert.equal(workspace.total, 1);
  assert.ok(workspace.rows[0].days_until_expiration < 0);
  assert.equal(workspace.rows[0].not_valid_after, expires);
});

const workspaceWeb = [
  record(1, { subject: "unknown.example", days_left: -2 }),
  record(2, { subject: "boundary.example", expires: "2026-01-31T05:30:00+05:30" }),
  record(3, { subject: "future.example", expires: "2026-01-31T00:00:00.000001Z", days_left: 30 }),
  record(4, { subject: "stale.example", expires: "2025-12-31T23:59:59.999999Z", days_left: 120 }),
  record(5, { subject: "malformed.example", expires: "2026-02-29T00:00:00Z", days_left: true }),
  record(6, { subject: "now.example", expires: "2026-01-01 00:00:00" }),
  record(7, { subject: "past.example", expires: "2025-12-30T23:00:00-01:00" }),
];
const workspaceNames = html => {
  assert.doesNotMatch(html, /Query failed/);
  return [...html.split("<tbody>")[1].split("</tbody>")[0].matchAll(/>([a-z]+\.example)<\/td>/g)].map(m => m[1]);
};
const workspaceCalls = [["/web?size=500", undefined], ["/ports?state=open&size=500", undefined]];

test("Workspace's installed certificate preset includes exact 30 days and expired rows, not unknown or just over", async () => {
  // A later duplicate with a different deadline remains subordinate to the original web row.
  const h = fixture(workspaceWeb, [record(4, { subject: "duplicate.example", expires: "2027-01-01" })]);
  const results = await h.runQuery(h.expiryPreset());
  assert.deepEqual(workspaceNames(results), ["past.example", "stale.example", "now.example", "boundary.example"]);
  assert.match(results, /4 of 7 :Certificate returned/);
  assert.match(results, /recorded UTC expiry, not a live check; unknown deadlines do not match numeric comparisons/);
  assert.match(results, /<time datetime="2026-01-31T00:00:00Z">2026-01-31 00:00:00 UTC<\/time>/);
  assert.match(results, /text-serious" title="30 days">30 days<\/span>/);
  assert.match(results, />Expired<\/span>/);
  assert.match(results, />Due now<\/span>/);
  assert.deepEqual(h.calls, workspaceCalls);
});

test("Workspace renders and sorts known deadlines distinctly from historical and missing values", async () => {
  const h = fixture(workspaceWeb);
  const html = await h.runQuery("MATCH (m:Certificate) RETURN m.subject_common_name, m.days_until_expiration ORDER BY m.days_until_expiration DESC");
  assert.deepEqual(workspaceNames(html), ["future.example", "boundary.example", "now.example", "stale.example", "past.example", "unknown.example", "malformed.example"]);
  const rows = html.split("<tbody>")[1].split("</tbody>")[0].split("</tr>");
  assert.match(rows[0], />Over 30 days<\/span>/);
  assert.doesNotMatch(rows[0], /text-serious|>30 days</);
  assert.match(rows[5], /Unknown \(recorded: -2 days\)/);
  assert.match(rows[6], />Unknown<\/span>/);
  assert.doesNotMatch(rows[5] + rows[6], /Expired|NaN|text-crit/);
  assert.deepEqual(h.calls, workspaceCalls);
});

test("Workspace certificate numeric comparisons preserve signed literals and never compare unknown values", async () => {
  const h = fixture(workspaceWeb);
  const query = clause => h.runQuery(`MATCH (m:Certificate) WHERE m.days_until_expiration ${clause} RETURN m.subject_common_name ORDER BY m.days_until_expiration ASC`);
  assert.deepEqual(workspaceNames(await query("= 0")), ["now.example"]);
  assert.deepEqual(workspaceNames(await query("!= 0")), ["past.example", "stale.example", "boundary.example", "future.example"]);
  assert.deepEqual(workspaceNames(await query("<= '-1'")), ["past.example"]);
  assert.match(await query(">= true"), /comparisons require a number of days/);
  assert.deepEqual(h.calls, Array.from({ length: 4 }, () => workspaceCalls).flat());
});

test("historical timestamp text filters remain compatible while Workspace shows verified UTC expiry", async () => {
  const h = fixture(workspaceWeb);
  const html = await h.runQuery("MATCH (m:Certificate) WHERE m.not_valid_after = '2026-01-31T05:30:00+05:30' RETURN m.subject_common_name, m.not_valid_after");
  assert.deepEqual(workspaceNames(html), ["boundary.example"]);
  assert.match(html, /title="Recorded value: 2026-01-31T05:30:00\+05:30"><time datetime="2026-01-31T00:00:00Z"/);
  assert.deepEqual(h.calls, workspaceCalls);
});

test("Workspace noncertificate numeric and text filters still use their existing criteria", async () => {
  const h = fixture([], [
    { ip: "192.0.2.1", port: 443, service: "secure-web" },
    { ip: "192.0.2.2", port: 80, service: "secure-web" },
    { ip: "192.0.2.3", port: 8443, service: "other" },
  ]);
  const html = await h.runQuery("MATCH (m:NetworkService) WHERE m.port >= 443 AND m.service STARTS WITH 'secure' RETURN m.ip, m.port");
  assert.match(html, /192\.0\.2\.1/);
  assert.doesNotMatch(html, /192\.0\.2\.[23]|Query failed|deadline comparisons/);
  assert.deepEqual(h.calls, [workspaceCalls[1]]);
});

test("the due-soon cutoff is inclusive and uses UTC prior to label rounding", async () => {
  const h = fixture([
    record(1, { expires: "2026-01-31T00:00:00.000001Z", days_left: 30 }),
    record(2, { expires: "2026-01-31 00:00:00", days_left: -10 }),
    record(3, { expires: "2026-01-01T05:30:00+05:30" }),
    record(4, { expires: "2026-01-01T00:00:00.000001Z" }),
    record(5, { expires: "bad", not_valid_after: "2026-02-02T22:00:00-02:00", days_left: -1 }),
  ]);
  await h.render();
  const row = i => h.row("192.0.2." + i), drawer = i => h.open("192.0.2." + i);
  assert.match(row(1), />Over 30 days<\/td>/);
  assert.doesNotMatch(row(1), /text-serious|<b>Medium<\/b>/);
  assert.match(drawer(1), />Over 30 days<\/span>/);
  assert.match(row(2), /text-serious" data-sv="30">30 days<\/td>/);
  assert.match(row(2), /2026-01-31T00:00:00Z/);
  assert.match(row(2), /<b>Medium<\/b>/);
  assert.match(drawer(2), /text-serious">30 days<\/span>/);
  assert.match(row(3), /data-sv="0">Due now<\/td>/);
  assert.match(drawer(3), /2026-01-01 00:00:00 UTC/);
  assert.match(row(4), />Under 1 day<\/td>/);
  assert.match(row(5), /2026-02-03T00:00:00Z/);
  assert.match(row(5), />33 days<\/td>/);
  assert.doesNotMatch(drawer(5), /expiry has passed/i);
  assert.deepEqual(h.html.map(r => Number(r.match(/title="192\.0\.2\.(\d+)-tcp-443"/)[1])), [3, 4, 2, 1, 5]);
});

test("missing or invalid expiry stays unknown and only finite numerical fallback is labeled historical", async () => {
  const h = fixture([
    record(1, { expires: "2026-02-29T00:00:00Z", days_left: -9 }),
    record(2, { expires: "2026-04-31T00:00:00Z" }),
    record(3, { expires: "2026-04-30T24:00:00Z", days_left: "5" }),
    record(4, { expires: "2026-01-07T00:00:00+25:00", days_left: true }),
    record(5, { days_left: 0, grade: "F" }),
    { ...record(6, {}), tls: '{"days_left":1e9999}' },
    record(7, { expires: '<img src=x onerror=alert(1)>' }),
  ]);
  await h.render();
  assert.match(h.row("192.0.2.1"), /Unknown \(recorded: -9 days\)/);
  assert.match(h.row("192.0.2.5"), /Unknown \(recorded: 0 days\)/);
  assert.match(h.open("192.0.2.1"), /Unknown \(recorded: -9 days\)/);
  for (const i of [2, 3, 4, 6, 7]) assert.match(h.row("192.0.2." + i), /data-sv="9000000000">Unknown<\/td>/);
  for (let i = 1; i <= 7; i++) {
    const ip = "192.0.2." + i;
    assert.doesNotMatch(h.row(ip), /<time |Expired|>NaN<|<b>(High|Medium)<\/b>|<img/i);
    assert.doesNotMatch(h.open(ip), /expiry has passed|<time |<img/i);
  }
});

test("existing domain IP filter applies before selecting deadline details", async () => {
  const h = fixture([record(1, { expires: "2025-01-01" }), record(2, { expires: "2026-01-05" })], [], {
    ips: "192.0.2.2", domain: "sample.example",
  });
  await h.render();
  assert.deepEqual(h.qnames, [["qcerts", "Certificates · sample.example", "CERTIFICATE"]]);
  assert.equal(h.html.length, 1);
  assert.match(h.open("192.0.2.2"), /2026-01-05 00:00:00 UTC/);
  assert.doesNotMatch(h.html[0], /Expired|192\.0\.2\.1/);
});
