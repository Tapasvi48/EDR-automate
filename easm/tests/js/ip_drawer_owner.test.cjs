"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");

const js = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
function section(start, end) {
  const i = js.indexOf(start), j = js.indexOf(end, i);
  assert.ok(i >= 0 && j > i);
  return js.slice(i, j);
}
const escapeLine = js.split("\n").find(line => line.startsWith("const esc ="));
assert.ok(escapeLine);
const script = new vm.Script(escapeLine + "\n"
  + section("function isPublicIp(", "function wfMenu(")
  + section("async function asIpPanel(", "/* ---------- generic slide-over drawer")
  + section("function openQRow(", "function openIdentityPanel(")
  + section("function inventoryIpCsvValues(", "function qsDownload("));
const route = new vm.Script(`({${section("  async qips(v) {", "  async qservices(v) {")}}).qips`);

function element() {
  return { isConnected: true, innerHTML: "", querySelectorAll: () => [], addEventListener() {},
    remove() { this.isConnected = false; } };
}

async function openDrawer(fields, inventoryRow) {
  const ip = fields.ip || "192.0.2.22";
  const host = { ip, ports: [], ...fields };
  const requests = [], errors = [];
  const elements = new Map();
  let inventoryHTML = "";
  const ctx = vm.createContext({
    document: { querySelectorAll: () => [], body: { append() {} } },
    el: element,
    $(selector) {
      if (!elements.has(selector)) elements.set(selector, element());
      return elements.get(selector);
    },
    ph: () => "", escClose() {}, dform: () => "", fmt: String, riskPill: () => "",
    state: { routeQuery: {} }, render: { _t: 1 }, URLSearchParams, _qreg: {},
    viewStale: () => false, ATTRS: [],
    observationAgeTime: value => { assert.equal(value, undefined); return null; }, // no age filter in this test
    vtPill: () => "", osCell: () => "", wfMenu: () => "", tagsCell: () => "", attrSelect: () => "", cloudOf: () => "",
    async qpage(_v, kind, _title, _type, _head, _order, fetchRows, renderRow) {
      assert.equal(kind, "qips");
      const result = await fetchRows({ page: 1, size: 25 });
      assert.equal(result.rows.length, 1);
      inventoryHTML = renderRow(result.rows[0]);
    },
    api(...args) {
      requests.push(args);
      if (args[0] === "/hosts?page=1&size=25" && inventoryRow) {
        return Promise.resolve({ rows: [{ ip, ...inventoryRow }], total: 1 });
      }
      assert.deepEqual(args, ["/host/" + encodeURIComponent(ip)]); // default GET
      return Promise.resolve(host);
    },
    toast: (...args) => errors.push(args),
  });
  script.runInContext(ctx);
  if (inventoryRow) {
    await route.runInContext(ctx)({ querySelector: () => null });
    const anchor = inventoryHTML.match(/<a [^>]*data-qrow="([^"]+)"[^>]*>/);
    assert.equal(anchor?.[1], ip);
    const qipGlobal = anchor[0].match(/data-qip-global="([^"]+)"/)?.[1];
    await ctx.openQRow({ dataset: { qrow: ip, qipGlobal } });
  } else {
    await ctx.asIpPanel(ip);
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(requests, [...(inventoryRow ? [["/hosts?page=1&size=25"]] : []), ["/host/" + encodeURIComponent(ip)]]);
  const body = elements.get("#asd-body").innerHTML;
  const field = property => {
    const label = property === "business owner" ? "(?:business owner|owner)"
      : property === "global address" ? "(?:global address|public)[?]" : property;
    const m = new RegExp(`data-prop="${label}">[\\s\\S]*?<span class="min-w-0 break-words">([^<]*)<`).exec(body);
    assert.ok(m, "Missing property " + property);
    return m[1];
  };
  return {field, inventoryHTML, body, csvClass: inventoryRow ? ctx.inventoryIpCsvValues({ ip, ...inventoryRow })[7] : undefined};
}

test("IP drawer keeps network organization and ASN holder separate from an unassigned business owner", async () => {
  for (const [fields, reportedOrganization] of [
    [{ owner: null, org: "Reported network organization", asn_holder: "Reported ASN holder" }, "Reported network organization"],
    [{ owner: "", asn_holder: "Reported ASN holder", seed: { owner: "   " } }, "Reported ASN holder"],
    [{ owner: "   ", whois: { rdap: { org: "Reported RDAP organization" } } }, "Reported RDAP organization"],
  ]) {
    const {field} = await openDrawer(fields);
    assert.equal(field("business owner"), "Unassigned");
    assert.equal(field("description"), reportedOrganization);
  }
});

test("IP drawer prefers recorded asset owner, then recorded scope owner; names are escaped", async () => {
  const direct = await openDrawer({ owner: '   Operations <East> & "Core"   ', seed: { owner: "Different scope owner" } });
  assert.equal(direct.field("business owner"), "Operations &lt;East&gt; &amp; &quot;Core&quot;");
  const inherited = await openDrawer({ owner: "   ", org: "Unrelated network organization", seed: { owner: "  Scope & Operations " } });
  assert.equal(inherited.field("business owner"), "Scope &amp; Operations");
  assert.equal(inherited.field("description"), "Unrelated network organization");
});

test("only missing or blank Inventory owner values fall back, not a recorded dash", async () => {
  const recorded = await openDrawer({ owner: "  —  ", seed: { owner: "Scope owner" } });
  assert.equal(recorded.field("business owner"), "—");
});

test("Inventory selection reuses its address classification without treating scope as reachability", async () => {
  for (const [ip, scope, classification, expected] of [
    ["203.0.113.45", "external", false, "False"],
    ["2001:db8::1", "external", false, "False"],
    // This case intentionally supplies a marked synthetic fixture, not a live IP classification.
    ["192.0.2.42", "internal", true, "True"],
    ["192.0.2.23", "external", null, "Unknown"],
    ["192.0.2.24", "external", "false", "Unknown"],
  ]) {
    const evaluated = await openDrawer({ ip, surface: scope }, { scope, global_address: classification });
    assert.equal(evaluated.field("global address"), expected, ip);
    assert.match(evaluated.inventoryHTML, new RegExp('qips-value"[^>]*>' + expected + '<'), ip);
    assert.equal(evaluated.csvClass, expected, ip);
    assert.match(evaluated.body, /data-prop="global address[?]"/);
    assert.match(evaluated.body, /not scope approval or a reachability test/);
    assert.doesNotMatch(evaluated.body, /data-prop="public[?]"/);
  }
});

test("direct IP details without the clicked Inventory row do not guess an address classification", async () => {
  const direct = await openDrawer({ ip: "203.0.113.46", surface: "external", seed: { surface: "external" } });
  assert.equal(direct.field("global address"), "Unknown");
});
