"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const app = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const start = app.indexOf("  async qips(v) {"), end = app.indexOf("  async qservices(v) {", start);
assert.ok(start > 0 && end > start);
const renderer = new vm.Script(`({${app.slice(start, end)}}).qips`);
const csvStart = app.indexOf("function qsCsv("), csvEnd = app.indexOf("function qsDownload(", csvStart);
const { inventoryIpCsvValues, inventoryCsvCell, qsCsv } = vm.runInNewContext(app.slice(csvStart, csvEnd)
  + ";({inventoryIpCsvValues, inventoryCsvCell, qsCsv})", {
  cloudOf: org => org === "Example Cloud" ? "Cloud hint" : "",
  ATTRS: [["owned", "Owned"], ["third-party", "Third-party"]],
});
const escape = value => String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g,"&quot;");
const attributionChoices = vm.runInNewContext(app.slice(app.indexOf("const ATTRS = "), app.indexOf("const ATTR_COLOR")) + "; ATTRS");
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
  const env = { ATTRS: attributionChoices, render: out.render, state: model, URLSearchParams, viewStale: () => false, esc: escape, inventoryIpCsvValues,
    ph: () => "", vtPill: () => "", osCell: () => "", wfMenu: () => "", tagsCell: () => "", attrSelect: () => "", cloudOf: () => "",
    api: async url => { out.url = new URL(url, "https://fixture.invalid"); return { rows: [], total: 0 }; },
    asIpPanel: ip => { out.panel = ip; },
    qpage: async (v, key, title, type, heads, sortCol, fetch, row, empty) => {
      assert.equal(key, "qips"); assert.equal(type, "IPADDRESS");
      out.heads = heads; out.choices = fetch.filterChoices; out.filters = fetch.colParams; out.row = row; out.empty = empty; out.csv = fetch.csvValues;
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

test("Inventory CSV projects the recorded row rather than exporting UI controls or hints", async () => {
  const x = await exercise({});
  const row = Array.from(x.csv({ ip: "2001:db8::1", netname: "Example", asn: "AS64500", org: "Example Cloud", country: "IN",
    os_guess: "Linux", os_source: "banner", vt: { malicious: 1, suspicious: 2, harmless: 21, undetected: 17 },
    global_address: false, attribution: "third-party", tags: " voice,   core", scope: "internal",
    business_owner: 'Access, "West"', owner_basis: "scope" }));
  assert.equal(row.length, x.heads.length);
  assert.deepEqual(row,["2001:db8::1", "V6", "Example", "AS64500", "Example Cloud, IN", "Linux (inferred)",
    "3/41", "False", "Cloud hint", "Third-party", "voice, core", "Internal", 'Access, "West" (scope)']);
  assert.match(qsCsv([row.map(inventoryCsvCell)]), /Third-party,"voice, core",Internal,"Access, ""West"" \(scope\)"/);
  const sparse = x.csv({ ip:"192.0.2.42", netname:"—" });
  assert.equal(sparse[2], ""); assert.equal(sparse[7], "Unknown");
  assert.equal(sparse[9], "Unverified"); assert.equal(sparse[12], "Unassigned");
});

test("Inventory spreadsheet cells keep recorded text literal and CSV-safe", () => {
  assert.equal(inventoryCsvCell("  =label"), "'  =label");
  assert.equal(inventoryCsvCell("+tag"), "'+tag");
  assert.equal(inventoryCsvCell("\tlabel"), "'\tlabel");
  assert.equal(inventoryCsvCell("2001:db8::1"), "2001:db8::1");
  assert.equal(qsCsv([["two\rlines"]]), '"two\rlines"');
});

test("Attribution offers distinct API keys even for absent categories, independent of selector text", async () => {
  const x = await exercise({});
  assert.equal(x.filters.Attribution, "attribution");
  const choices = Array.from(x.choices.Attribution, pair => Array.from(pair));
  assert.deepEqual(choices, [["unverified","Unverified"], ["owned","Owned"], ["third-party","Third-party"], ["out-of-scope","Out of scope"]]);
  for (const [key] of choices) assert.match(x.row({ip:"192.0.2.22",attribution:key}),new RegExp('data-fv="' + key + '"'));
  assert.match(x.row({ip:"192.0.2.22"}),/data-fv="unverified"/);
  // Exercise the actual menu callbacks with a page that contains only an unverified row.
  const from = app.indexOf("  const openColFilter = "), to = app.indexOf("  const paintHead = ", from);
  const env = { fetch_: {filterChoices:x.choices, colParams:x.filters}, plainHeads:x.heads, allBuilt:[{fv:{9:"unverified"}}],
    st:{colFilters:{},page:2}, esc:escape, tableServerPaged:true, paintHead(){}, load(){}, checked:[], controls:{}, html:"" };
  env.qsMenu = (_anchor, html) => {
    env.html = html;
    return { querySelector:key => (env.controls[key] = {}), querySelectorAll:() => env.checked, remove(){} };
  };
  vm.runInNewContext(app.slice(from,to) + ";openColFilter({},9)", env);
  assert.equal((env.html.match(/data-cv value="/g)||[]).length,4);
  for (const [key,label] of choices) {
    assert.ok(env.html.includes('value="' + key + '"'));
    assert.ok(env.html.includes('>' + label + '</span>'));
  }
  env.checked=[{value:"owned"},{value:"out-of-scope"}]; env.controls["[data-cd]"].onclick();
  assert.deepEqual(Array.from(env.st.colFilters[9]), ["owned","out-of-scope"]);
  assert.equal(env.st.page,1);
  env.checked=[]; env.controls["[data-cd]"].onclick(); assert.equal(env.st.colFilters[9],undefined);
});
