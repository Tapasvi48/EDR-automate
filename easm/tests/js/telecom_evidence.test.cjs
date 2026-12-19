"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

// Run the shipped Telecom route, then activate its current-page row control.
const source = readFileSync(join(__dirname,"../../static/app.js"),"utf8");
const method = source.slice(source.indexOf("  async telecom(v) {"),source.indexOf("\n  async scanners(v) {"));
const esc = str => String(str ?? "").replace(/[&<>"]/g,c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const sample = (n,more) => Object.assign({id:n,ip:"192.0.2.88",port:179,name:"Routing hint",
  plane:"Routing",basis:"observed",surface:"external",business_owner:"Core",owner_basis:"asset",
  evidence_age:"recent",service_last_seen:"2026-12-17T02:00:00+00:00",transport:"tcp"},more);
async function open(rows,routeQuery = {}) {
  const nodes = new Map(), requests = [], revisions = [], drawer = {}, buttons = new Map();
  const get = key => { if (!nodes.has(key)) nodes.set(key,{value:"",focus() {},scrollIntoView() {}}); return nodes.get(key); };
  const v = { querySelectorAll(sel) {
    if (sel !== "[data-telco-evidence]") return [];
    const ids = [...get("#telco-rows").innerHTML.matchAll(/data-telco-evidence="(\d+)"/g)].map(x => x[1]);
    return ids.map(k => {const b = { dataset:{telcoEvidence:k},focus(o) { this.focusOptions=o; } }; buttons.set(k,b); return b;});
  }};
  const input = { setAttribute(){},value:"" };
  const ctx = {
    render:{_t:1},state:{routeQuery},viewStale:() => false,
    window:{},URLSearchParams,history:{replaceState(...a){ revisions.push(a); }},
    api:async p => {requests.push(p);return {rows,totals:{exposures:rows.length},attestation_config:"ready"};},
    $:get,fmt:String,esc,ipLink:esc,dshort:String,postureIllustration:"",
    plural:(n,w)=>n+" "+w+(n===1?"":"s"),
    slideOver(o){drawer.options=o;return {panel:{querySelector:()=>input}};},
  };
  await vm.runInNewContext("({"+method+"}).telecom",ctx)(v);
  return { get,buttons,drawer,requests,revisions };
}
test("opening the exact row preserves the selected page and exposes only escaped, stored fields",async () => {
  const rows = Array.from({length:26},(_,i)=>sample(i+1));
  rows[25].business_owner = '<img src=x onerror="oops">';
  const {get,buttons,drawer,requests,revisions} = await open(rows,{queue:"external"});
  get("#telco-next").onclick();
  const formerly = get("#telco-rows").innerHTML, page = get("#telco-page").textContent;
  buttons.get("26").onclick();
  assert.equal(buttons.get("26").focusOptions.preventScroll,true);
  assert.equal(page,"Page 2 of 2");
  assert.equal(get("#telco-page").textContent,page);
  assert.equal(get("#telco-rows").innerHTML,formerly);
  assert.deepEqual(requests,["/telecom"]);
  assert.deepEqual(revisions,[]);
  assert.match(drawer.options.body,/<dt>Record ID<\/dt><dd>26<\/dd>/);
  assert.match(drawer.options.body,/<dt>Transport<\/dt><dd>tcp<\/dd>/);
  assert.match(drawer.options.body,/2026-12-17T02:00:00\+00:00/);
  assert.match(drawer.options.body,/&lt;img src=x onerror=&quot;oops&quot;&gt;/);
  assert.doesNotMatch(drawer.options.body,/<img|<form|<button/);
});
test("mismatch, ambiguous, and missing rows never borrow a linked transport or date, even in a stale payload",async () => {
  for (const basis of ["scope-mismatch","ambiguous","missing"]) {
    const {get,buttons,drawer} = await open([sample(57,{basis,transport:"othertransport",service_last_seen:"otherdate"})]);
    buttons.get("57").onclick();
    for (const text of [get("#telco-rows").innerHTML,drawer.options.body]) {
      assert.doesNotMatch(text,/othertransport|otherdate|Reachability observed/);
    }
    assert.doesNotMatch(drawer.options.body,/<dt>Transport<\/dt>|<dt>Service last seen<\/dt>|<dt>Evidence age<\/dt>/);
    if (basis === "scope-mismatch") assert.match(drawer.options.body,/does not confirm reachability here/);
  }
});
test("unusable evidence dates remain unknown and an unrecorded transport is not defaulted",async () => {
  const {buttons,drawer} = await open([sample(10,{basis:"closed",evidence_age:"unknown",service_last_seen:"2999-05-04T00:00:00Z",transport:null})]);
  buttons.get("10").onclick();
  assert.match(drawer.options.body,/Last recorded state: closed/);
  assert.match(drawer.options.body,/<dt>Transport<\/dt><dd>Not recorded/);
  assert.match(drawer.options.body,/No usable timestamp/);
  assert.doesNotMatch(drawer.options.body,/2999|>tcp</);
});

test("evidence drawer separates declared inventory context from the recorded service",async () => {
  const attestation = {role:"management",boundary:"private",review_by:"2027-01-31",asset_audience:"customer-premises"};
  const {buttons,drawer} = await open([
    sample(10,{attestation:{...attestation,status:"declared"}}),
    sample(11,{attestation:{...attestation,status:"expired"}}),
  ]);
  buttons.get("10").onclick();
  assert.match(drawer.options.body,/<h3>Scope &amp; ownership<\/h3><dl>.*<dt>Declared asset audience<\/dt><dd>Customer premises<\/dd>/);
  assert.match(drawer.options.body,/inventory context, not evidence about the service/i);
  buttons.get("11").onclick();
  assert.match(drawer.options.body,/<dt>Declared asset audience<\/dt><dd>Unknown · declaration overdue for review<\/dd>/);
  assert.doesNotMatch(drawer.options.body,/Customer premises/);
});
