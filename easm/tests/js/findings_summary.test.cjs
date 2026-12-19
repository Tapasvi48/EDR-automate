"use strict";
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const assert = require("node:assert/strict");
const test = require("node:test");
const vm = require("node:vm");
const js = readFileSync(join(__dirname,"../../static/app.js"),"utf8");
const method = js.slice(js.indexOf("  async findings(v) {"),js.indexOf("\n  async targets(v) {"));
async function render(kev) {
  const data = {totals:{hosts:1,ports:0,web:0,vulns:1,kev:1},by_category:[{category:"Stored observations",n:1,high:1}],remediation:[],
    exposed_services:[],kev:[{name:"stored match",vuln_id:"FIXTURE-1",hosts:1,severity:"high",...kev}]};
  const view = {}, calls = []; let callback, copied;
  await vm.runInNewContext("({"+method+"}).findings", {
    api:async path=>{calls.push(path);return data;}, viewStale:()=>false, fmt:String,plural:(n,w)=>n+" "+w+(n===1?"":"s"),esc:String,ph:()=>"",badge:String,
    SEVC:{high:"red"},emptyRow:(_,message)=>message, $:()=>({addEventListener:(_,fn)=>{callback=fn;}}),
    navigator:{clipboard:{writeText:async text=>{copied=text;}}},toast:()=>{},
  })(view);
  await callback();
  assert.deepEqual(calls,["/findings"]);
  return {html:view.innerHTML,copied};
}
test("empty remediation and service lists do not certify absence of findings or public exposure",async()=>{
  const {html,copied}=await render({cvss:null,epss:null});
  assert.match(html,/1 high/);
  assert.match(html,/No critical or high findings meet this remediation list’s evidence criteria/);
  assert.match(html,/No open service records meet this risk threshold/);
  assert.match(html,/not evidence of exploitation on these hosts/);
  assert.doesNotMatch(html,/No critical or high findings\.|Nothing high-risk is exposed\.|attackers are using these now/);
  assert.match(copied,/1 host last recorded up, 0 service records marked open, 1 open finding \(1 KEV match\)/);
});
test("missing scores are not numerical zero and small recorded EPSS is not rounded to zero",async()=>{
  assert.match((await render({cvss:null,epss:null})).html,/CVSS not recorded · EPSS not recorded/);
  assert.match((await render({cvss:0,epss:0})).html,/CVSS 0 · EPSS 0%/);
  assert.match((await render({cvss:8.2,epss:.0001})).html,/CVSS 8.2 · EPSS &lt;1%/);
  assert.match((await render({cvss:8.2,epss:.712})).html,/CVSS 8.2 · EPSS 71%/);
});
