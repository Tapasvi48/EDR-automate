"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");

const js = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const section = (start, end) => {
  const a = js.indexOf(start), b = js.indexOf(end, a);
  assert.ok(a >= 0 && b > a);
  return js.slice(a,b);
};
const script = new vm.Script(section("function openQRow(", "function openIdentityPanel(")
  + section("async function openServicePanel(", "/* ---------- router"));
const svc = (proto, extra = {}) => ({ip:"192.0.2.21", port:53, proto, ...extra});
const finding = (id,status,port) => ({id,status,port,name:"finding-" + id});
const esc = t => String(t ?? "").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
function fixture(api) {
  const drawers = [], requests = [], notifications = [], opened = [], hosts = [], reg = Object.create(null);
  const runtime = { _qreg:reg, api:(...args) => {requests.push(args); return api(...args);},
    toast:msg => notifications.push(msg), esc, dprop:(k,v) => k + "=" + v + ";",riskPill:n => "score:" + n,
    engChips:()=>"", dform:()=>"", badge:()=>"",srcCell:()=>"", openVuln:r => opened.push(r),asIpPanel:ip => hosts.push(ip),
    slideOver(options) {
      for (const old of drawers) old.panel.isConnected = false;
      const body = {innerHTML:options.body, textContent:""}, query = {value:""}, hostButton = {};
      const panel = {isConnected:true,querySelector:s => ({"[data-sbody]":body,"[data-sq]":query,"[data-service-host]":hostButton})[s],
        querySelectorAll:s => {
          assert.equal(s, "[data-service-vuln]");
          const items = [...body.innerHTML.matchAll(/data-service-vuln="(\d+)"/g)].map(m => ({dataset:{serviceVuln:m[1]}}));
          panel.findingButtons = items; return items;
        }};
      const d = {body,panel,query,hostButton,close:() => {panel.isConnected=false;}};
      drawers.push(d); return d;
    }};
  const ctx = vm.createContext(runtime);
  script.runInContext(ctx);
  return {drawers,requests,notifications,opened,hosts,open(record) {
    reg.selected = record;
    return ctx.openQRow({dataset:{qkind:"service",qrow:"selected"}});
  }};
}

test("selecting a service requires the original host, port and transport; never substitutes TCP or another record",async () => {
  const h = fixture(async () => ({ports:[svc("tcp")], vulns:[finding(3,"open",53)]}));
  await h.open(svc(null)); await h.open(undefined);
  assert.equal(h.requests.length,0); assert.equal(h.notifications.length,2);
  await h.open(svc("udp"));
  assert.deepEqual(h.requests,[["/host/192.0.2.21"]]);
  assert.match(h.drawers[0].body.textContent,/no longer listed/);
  assert.equal(h.drawers[0].panel.findingButtons,undefined);
  assert.doesNotMatch(h.drawers[0].body.innerHTML,/score:0|finding-3|State=open/);
});
test("same-port findings retain their port-only meaning, open status and drilldown; null facts are not green zero or open",async () => {
  const rows = [finding(1,"open",53),finding(2,"fixed",53),finding(3,null,53),finding(4,"open",5353)];
  const h = fixture(async () => ({ports:[svc("tcp",{service:"wrong-protocol",state:"open",risk:0}),svc("udp",{service:"edge <dns>",risk:null,state:null})],vulns:rows}));
  await h.open(svc("udp"));
  const {body,panel,hostButton} = h.drawers[0];
  assert.match(body.innerHTML,/edge &lt;dns&gt;/);
  assert.match(body.innerHTML,/Last recorded state=Not recorded;Risk=Not recorded/);
  assert.match(body.innerHTML,/Open findings on this host and port/);
  assert.match(body.innerHTML,/do not identify a transport/);
  assert.doesNotMatch(body.innerHTML,/wrong-protocol|score:0|finding-[234]/);
  assert.equal(panel.findingButtons.length,1);
  panel.findingButtons[0].onclick(); assert.equal(h.opened[0],rows[0]);
  hostButton.onclick(); assert.deepEqual(h.hosts,["192.0.2.21"]); assert.equal(panel.isConnected,false);
});
test("a late result cannot replace a newly selected service or reopen a closed drawer",async () => {
  const requests = [];
  const h = fixture(() => new Promise(resolve => requests.push(resolve)));
  const older = h.open(svc("tcp")), newer = h.open(svc("udp"));
  requests[1]({ports:[svc("udp",{service:"selected",state:"closed",risk:0})]}); await newer;
  requests[0]({ports:[svc("tcp",{service:"obsolete"})]}); await older;
  assert.match(h.drawers[1].body.innerHTML,/selected/); assert.match(h.drawers[1].body.innerHTML,/Last recorded state=closed;Risk=score:0/);
  assert.equal(h.drawers.length,2); assert.doesNotMatch(h.drawers[0].body.innerHTML,/obsolete/);
  const pending = h.open(svc("tcp")); h.drawers[2].close(); requests[2](null); await pending;
  assert.equal(h.drawers[2].body.textContent,"");
});
test("a failed host read is distinct from a successful read with a missing service",async () => {
  const h = fixture(async () => {throw new Error("offline");});
  await h.open(svc("udp")); assert.match(h.drawers[0].body.textContent,/Could not load/);
  assert.doesNotMatch(h.drawers[0].body.textContent,/no longer listed/);
});
