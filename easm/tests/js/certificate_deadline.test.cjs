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
const viewScript = new vm.Script(r7.replace(marker, "  globalThis.fixtureWsRows = r7wsRows;\n" + marker));

const instant = Date.parse("2026-01-01T00:00:00Z");
class FixedDate extends Date { static now() { return instant; } }
const record = (n, tls) => ({ ip: "192.0.2." + n, port: 443, tls: JSON.stringify(tls) });

function fixture(web, ports = [], routeQuery = {}) {
  const calls = [], html = [], qnames = [], drawers = [];
  const ctx = vm.createContext({
    Date: FixedDate, VIEWS: {}, document: { getElementById: () => null }, state: { routeQuery },
    ph: () => "", dform: value => value || "—", wfMenu: () => "", badge: s => "<b>" + s + "</b>",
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
  return { calls, html, qnames, row, open, render: () => ctx.VIEWS.certificates({}), workspaceRows: () => ctx.fixtureWsRows("certificate") };
}

test("stored certificate expiry overrides stale day counts in the report and its drawer without changing Workspace rows", async () => {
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
  assert.equal(workspace.rows[0].days_until_expiration, 120);
  assert.equal(workspace.rows[0].not_valid_after, expires);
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
