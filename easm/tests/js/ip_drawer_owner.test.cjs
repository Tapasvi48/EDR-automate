"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");

const js = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const start = js.indexOf("async function asIpPanel(");
const end = js.indexOf("/* ---------- generic slide-over drawer", start);
const escapeLine = js.split("\n").find(line => line.startsWith("const esc ="));
assert.ok(start >= 0 && end > start && escapeLine);
const script = new vm.Script(escapeLine + "\n" + js.slice(start, end));

function element() {
  return { isConnected: true, innerHTML: "", querySelectorAll: () => [], addEventListener() {},
    remove() { this.isConnected = false; } };
}

async function openDrawer(fields) {
  const ip = "192.0.2.22";
  const host = { ip, ports: [], ...fields };
  const requests = [], errors = [];
  const elements = new Map();
  const ctx = vm.createContext({
    document: { querySelectorAll: () => [], body: { append() {} } },
    el: element,
    $(selector) {
      if (!elements.has(selector)) elements.set(selector, element());
      return elements.get(selector);
    },
    ph: () => "", escClose() {}, dform: () => "", fmt: String, riskPill: () => "",
    isPublicIp: () => false,
    api(...args) {
      requests.push(args);
      assert.deepEqual(args, ["/host/" + ip]); // one stored read, with the default GET method
      return Promise.resolve(host);
    },
    toast: (...args) => errors.push(args),
  });
  script.runInContext(ctx);
  await ctx.asIpPanel(ip);
  assert.deepEqual(errors, []);
  assert.deepEqual(requests, [["/host/" + ip]]);
  const body = elements.get("#asd-body").innerHTML;
  return property => {
    const label = property === "business owner" ? "(?:business owner|owner)" : property;
    const m = new RegExp(`data-prop="${label}">[\\s\\S]*?<span class="min-w-0 break-words">([^<]*)</span>`).exec(body);
    assert.ok(m, "Missing property " + property);
    return m[1];
  };
}

test("IP drawer keeps network organization and ASN holder separate from an unassigned business owner", async () => {
  for (const [fields, reportedOrganization] of [
    [{ owner: null, org: "Reported network organization", asn_holder: "Reported ASN holder" }, "Reported network organization"],
    [{ owner: "", asn_holder: "Reported ASN holder", seed: { owner: "   " } }, "Reported ASN holder"],
    [{ owner: "   ", whois: { rdap: { org: "Reported RDAP organization" } } }, "Reported RDAP organization"],
  ]) {
    const field = await openDrawer(fields);
    assert.equal(field("business owner"), "Unassigned");
    assert.equal(field("description"), reportedOrganization);
  }
});

test("IP drawer prefers recorded asset owner, then recorded scope owner; names are escaped", async () => {
  const direct = await openDrawer({ owner: '   Operations <East> & "Core"   ', seed: { owner: "Different scope owner" } });
  assert.equal(direct("business owner"), "Operations &lt;East&gt; &amp; &quot;Core&quot;");
  const inherited = await openDrawer({ owner: "   ", org: "Unrelated network organization", seed: { owner: "  Scope & Operations " } });
  assert.equal(inherited("business owner"), "Scope &amp; Operations");
  assert.equal(inherited("description"), "Unrelated network organization");
});

test("only missing or blank Inventory owner values fall back, not a recorded dash", async () => {
  const recorded = await openDrawer({ owner: "  —  ", seed: { owner: "Scope owner" } });
  assert.equal(recorded("business owner"), "—");
});
