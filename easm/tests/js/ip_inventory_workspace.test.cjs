"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const app = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const start = app.indexOf("  async qips(v) {"), end = app.indexOf("  async qservices(v) {", start);
assert.ok(start > 0 && end > start);
const renderer = new vm.Script(`({${app.slice(start, end)}}).qips`);
const escape = value => String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g,"&quot;");
async function exercise(query, stale = false) {
  const out = { filterBar: "", render: { _t: 1 } };
  const search = { setAttribute(key, value) { this[key] = value; }, closest(selector) {
    assert.equal(selector, "#q-wrap");
    return { parentElement: { insertAdjacentHTML(pos, html) { assert.equal(pos, "afterend"); out.filterBar = html; } } };
  } };
  const card = { classList: { add(name) { out.style = name; } }, querySelector(sel) { assert.equal(sel,"#q-q"); return search; } };
  const table = { closest(sel) { assert.equal(sel, ".card"); return card; }, setAttribute(key, val) { this[key] = val; } };
  const view = { querySelector(sel) { assert.equal(sel, "#qtqips"); return table; } };
  const model = { routeQuery: { ...query } };
  const env = { render: out.render, state: model, URLSearchParams, viewStale: () => false, esc: escape,
    ph: () => "", vtPill: () => "", osCell: () => "", wfMenu: () => "", tagsCell: () => "", attrSelect: () => "", cloudOf: () => "",
    api: async url => { out.url = new URL(url, "https://fixture.invalid"); return { rows: [], total: 0 }; },
    asIpPanel: ip => { out.panel = ip; },
    qpage: async (v, key, title, type, heads, sortCol, fetch, row, empty) => {
      assert.equal(key, "qips"); assert.equal(type, "IPADDRESS");
      out.heads = heads; out.filters = fetch.colParams; out.row = row; out.empty = empty;
      await fetch({page: 3, size: 25, q: "edge", sort: { i: 3, dir: -1 }, serverFilters: { tag: "edge|core" }});
      if (stale) out.render._t++;
    } };
  await renderer.runInNewContext(env)(view);
  return { ...out, search, table, model };
}
test("IP inventory displays shareable filters without changing server paging, query, or IP drawer", async () => {
  const x = await exercise({scope: "external", owner_basis: "scope", target:"seed<7>", domain:"alpha.example", new30:"1",ip:"2001:db8::1"});
  assert.equal(x.url.pathname, "/hosts");
  assert.deepEqual(Object.fromEntries(x.url.searchParams), {page:"3",size:"25",q:"edge",domain:"alpha.example",target:"seed<7>",scope:"external",owner_basis:"scope",new30:"1",tag:"edge|core",sort:"asn",dir:"desc"});
  assert.equal(x.panel,"2001:db8::1"); assert.equal(x.model.routeQuery.ip, undefined);
  assert.equal(x.heads.length, 13); assert.equal(x.filters["Tags"], "tag");
  assert.equal(x.style, "qips-workspace"); assert.equal(x.table["aria-label"], "IP address inventory");
  assert.equal(x.search["aria-label"],"Search IP address inventory");
  assert.match(x.filterBar,/Scope: external/); assert.match(x.filterBar,/Owner: inherited from scope/);
  assert.match(x.filterBar,/Seed: seed&lt;7&gt;/); assert.doesNotMatch(x.filterBar,/<7>/);
  assert.match(x.filterBar,/href="#qips"/); assert.match(x.filterBar,/last 30 days/);
});
test("Inventory row keeps 13 fields and controls, escapes owner name, and distinguishes unknown classifications", async () => {
  const x = await exercise({ scope: "bogus", owner_basis: "bogus" });
  assert.equal(x.filterBar, ""); assert.equal(x.url.searchParams.has("scope"), false);
  assert.equal(x.url.searchParams.has("owner_basis"), false);
  const row = x.row({ ip:"2001:db8::1",owner_basis:"scope",business_owner:"Ops <West>",scope:"external",global_address:false });
  assert.equal((row.match(/<td\b/g)||[]).length,14);
  assert.match(row,/data-qrow="2001:db8::1"/); assert.match(row,/data-qm-open/); assert.match(row,/>V6</);
  assert.match(row,/Ops &lt;West&gt;/); assert.match(row,/\(scope\)/); assert.match(row,/>False</);
  const other = x.row({ip:"192.0.2.1"});
  assert.match(other,/>V4</); assert.match(other,/qips-value"[^>]*>Unknown</);
  assert.match(other,/qips-scope">Unknown</); assert.match(other,/qips-owner">Unassigned</);
  assert.doesNotMatch(other,/\(scope\)/); assert.doesNotMatch(x.empty,/live|reachable/i);
});
test("A late inventory render cannot reopen an IP drawer after navigation", async () => {
  const old = await exercise({ip:"192.0.2.1",domain:"example.net"},true);
  assert.equal(old.style, undefined); assert.equal(old.panel, undefined); assert.equal(old.filterBar,"");
});
