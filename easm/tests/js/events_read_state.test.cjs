"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

// Exercise the shipping Events entry point without a network or an installed scanner.
const app = readFileSync(join(__dirname, "../../static/app.js"), "utf8");
const start = app.indexOf("  async events(v) {");
const method = app.slice(start, app.indexOf("\n  /* ----------", start));
const helper = app.slice(app.indexOf("async function resolveStoredTablePage("), app.indexOf("async function qpage("));
const empty = () => ({ rows: [], total: 0, counts: {}, type_counts: [], source_counts: [] });
const good = () => ({ ...empty(), rows: [{ id: "C1", kind: "changed", detail: "recorded delta" }], total: 1,
  counts: { high: 1 }, type_counts: [{ event_type: "Changed", total: 1 }],
  source_counts: [{ source: "fixture", total: 1 }] });
const failed = status => Object.assign(new Error("raw service error must remain private"), { status });

async function events(active, passive, filter = {}) {
  const nodes = new Map(), requests = [], responses = { active, passive };
  const doc = { activeElement: null };
  const timers = new Map(); let tick = 0;
  const $ = selector => {
    if (!nodes.has(selector)) nodes.set(selector, {value:"", hidden:false, classList:{toggle(){}, remove(){}},
      addEventListener(){}, focus(){ doc.activeElement=this; }});
    return nodes.get(selector);
  };
  const sev = { dataset:{sev:"high"}, querySelector: () => $("#sev-count") };
  const v = { querySelectorAll: sel => sel === "[data-sev]" ? [sev] : [] };
  const ctx = { $, document:doc, location:{hash:"#events"}, setTimeout:fn=>{timers.set(++tick,fn);return tick;},
    clearTimeout:id=>timers.delete(id), state:{charts:{}, f_events:{q:"filter",source:"fixture",...filter}}, render:{_t:1},
    viewStale:()=>false, SEVC:{}, ph:()=>"",esc:String,fmt:String,engMeta:k=>[k],rel:()=>"",
    devStyle:()=>({cls:"",tag:"Changed"}),eventCve:()=>null,eventTitle:()=> "Saved change",
    eventLine:r=>r.detail, badge:()=>"", URLSearchParams, api: async(url,opts) => {
      assert.equal(opts, undefined); requests.push(url);
      const params = new URL(url, "https://test.invalid").searchParams;
      const response = responses[params.get("evidence")];
      const result = typeof response === "function" ? await response(params) : response;
      if (result instanceof Error) throw result;
      return result;
    }};
  await vm.runInNewContext(helper + "\n;({" + method + "}).events", ctx)(v);
  return { $, doc, responses, requests, timers, filter:ctx.state.f_events, refresh:ctx.state.evRefresh };
}

test("failed active read does not counterfeit zero or erase passive evidence; retry preserves filters", async () => {
  const { $,doc,responses,requests } = await events(failed(503), good());
  assert.equal($("#ev-active-n").textContent, "Count unavailable");
  assert.equal($("#ev-active-pager").innerHTML, "");
  assert.match($("#ev-active-list").innerHTML, /Could not load active events/);
  assert.doesNotMatch($("#ev-active-list").innerHTML, /raw service error|No active events/);
  assert.equal($("#sev-count").textContent, "—");
  assert.match($("#ev-passive-list").innerHTML, /Saved change/);
  assert.equal($("#ev-passive-n").textContent, "1 event");
  assert.match($("#ev-read-note").textContent, /combined counts are withheld/);
  assert.doesNotMatch($("#ev-source").innerHTML, /fixture \(1\)/);
  assert.doesNotMatch($("#ev-type").innerHTML, /Changed \(1\)/);
  assert.equal($("#ev-retry").hidden, false);
  responses.active = empty();
  $("#ev-retry").focus(); await $("#ev-retry").onclick();
  assert.equal($("#ev-read-state").hidden, true);
  assert.equal(doc.activeElement, $("#ev-q"));
  assert.equal($("#ev-active-n").textContent, "0 events");
  assert.equal($("#sev-count").textContent, "0");
  assert.match($("#ev-active-list").innerHTML, /No active events match/);
  assert.match($("#ev-source").innerHTML, /fixture \(1\)/);
  assert.equal(requests.length,4);
  for (const req of requests) {
    assert.match(req, /^\/events\?/);
    assert.match(req, /q=filter/);
    assert.match(req, /source=fixture/);
  }
});

test("denied passive read preserves real active counts and offers no retry", async () => {
  const { $ } = await events(good(), failed(403));
  assert.equal($("#ev-active-n").textContent, "1 event");
  assert.equal($("#sev-count").textContent, "1");
  assert.equal($("#ev-passive-n").textContent, "Count unavailable");
  assert.equal($("#ev-passive-pager").innerHTML, "");
  assert.match($("#ev-passive-list").innerHTML, /Access to passive events was denied/);
  assert.equal($("#ev-retry").hidden, true);
});

test("a total outage has no fabricated results or counts and keeps the selector value", async () => {
  const { $ } = await events(failed(0), failed(503));
  assert.match($("#ev-read-note").textContent, /Neither event list is available/);
  assert.equal($("#ev-retry").hidden, false);
  assert.match($("#ev-source").innerHTML, /value="fixture" selected/);
  assert.doesNotMatch($("#ev-source").innerHTML, /\(0\)/);
});

test("Clear cancels a pending search, resets both pages and sends only unfiltered reads", async () => {
  const { $,doc,requests,timers,filter } = await events(good(), good());
  Object.assign(filter,{sev:["medium"],type:"Changed",source:"fixture",status:"open",q:"old",page:3,ppage:2});
  const search = $("#ev-q"), clear = $("#ev-clear");
  search.value = "draft"; search.oninput();
  assert.equal(timers.size,1);
  clear.focus(); await clear.onclick();
  assert.equal(timers.size,0);
  assert.equal(search.value,"");
  assert.equal(doc.activeElement,search);
  assert.equal(filter.q,""); assert.equal(filter.sev.length,0);
  assert.deepEqual([filter.page,filter.ppage],[1,1]);
  assert.equal(requests.length,4);
  for (const req of requests.slice(-2)) {
    const params = new URL(req,"https://test.invalid").searchParams;
    assert.equal(params.get("page"),"1");
    for (const key of ["q","type","source","severity","status"]) assert.equal(params.has(key),false);
  }
});


test("shrinking active events reload the final valid filtered page independently of passive events", async () => {
  const active = params => params.get("page") === "1" ? good() : {...good(),rows:[]};
  const passive = {...good(),total:14,rows:Array.from({length:4},(_,i)=>({id:"P"+i,detail:"Stored claim "+i}))};
  const { $,requests,filter } = await events(active, passive, {page:2,ppage:2});
  assert.match($("#ev-active-list").innerHTML, /recorded delta/);
  assert.match($("#ev-active-pager").innerHTML, /1–1 of 1/);
  assert.match($("#ev-passive-pager").innerHTML, /11–14 of 14/);
  assert.deepEqual([filter.page,filter.ppage],[1,2]);
  const params = requests.map(url=>new URL(url,"https://test.invalid").searchParams);
  assert.deepEqual(params.map(x=>[x.get("evidence"),x.get("page")]),[["active","2"],["passive","2"],["active","1"]]);
  for (const req of params) {
    assert.equal(req.get("q"),"filter");
    assert.equal(req.get("source"),"fixture");
  }
});


test("zero active matches retain facets without another GET while passive corrects its own page", async () => {
  const active = {...good(),rows:[],total:0};
  const passive = params => params.get("page") === "2"
    ? {...good(),total:12,rows:[{id:"P11",detail:"Stored claim 11"},{id:"P12",detail:"Stored claim 12"}]}
    : {...good(),total:12,rows:[]};
  const { $, requests, filter } = await events(active,passive,{page:4,ppage:3,type:"Changed"});
  assert.equal($("#ev-active-n").textContent,"0 events");
  assert.match($("#ev-active-pager").innerHTML,/0–0 of 0/);
  assert.equal($("#sev-count").textContent,"1"); // Active severity facets may include other event types.
  assert.match($("#ev-passive-list").innerHTML,/Stored claim 12/);
  assert.match($("#ev-passive-pager").innerHTML,/11–12 of 12/);
  assert.deepEqual([filter.page,filter.ppage],[1,2]);
  assert.deepEqual(requests.map(url=>{
    const q = new URL(url,"https://test.invalid").searchParams;
    return [q.get("evidence"),q.get("page"),q.get("type")];
  }),[["active","4","Changed"],["passive","3","Changed"],["passive","2","Changed"]]);
});

test("a denied page correction is unavailable rather than empty and does not erase the other pane", async () => {
  const active = params => params.get("page") === "1" ? failed(403) : {...good(),rows:[]};
  const { $,filter } = await events(active,good(),{page:2,ppage:1});
  assert.equal($("#ev-active-n").textContent,"Count unavailable");
  assert.equal($("#ev-active-pager").innerHTML,"");
  assert.match($("#ev-active-list").innerHTML,/Access to active events was denied/);
  assert.equal($("#ev-passive-n").textContent,"1 event");
  assert.match($("#ev-passive-list").innerHTML,/recorded delta/);
  assert.equal($("#ev-retry").hidden,true);
  assert.deepEqual([filter.page,filter.ppage],[2,1]);
});

test("an in-flight page correction cannot publish after typing a newer search", async () => {
  const fresh = detail => ({...good(),rows:[{id:"fixture",detail}]});
  const { $,responses,requests,timers,filter,refresh } = await events({...fresh("Original page"),total:26},good(),{page:2});
  let release, started;
  const correctionStarted = new Promise(resolve => { started = resolve; });
  responses.active = params => {
    if (params.get("q") === "new-filter") return fresh("New search result");
    if (params.get("page") === "2") return {...good(),rows:[]};
    return new Promise(resolve => { release = resolve; started(); });
  };
  refresh();
  await correctionStarted;
  $("#ev-q").value = "new-filter"; $("#ev-q").oninput();
  release(fresh("Stale corrected result"));
  await new Promise(resolve => setImmediate(resolve));
  assert.match($("#ev-active-list").innerHTML,/Original page/);
  assert.doesNotMatch($("#ev-active-list").innerHTML,/Stale corrected result/);
  assert.equal(filter.page,2);
  assert.equal(timers.size,1);
  [...timers.values()][0]();
  await new Promise(resolve => setImmediate(resolve));
  assert.match($("#ev-active-list").innerHTML,/New search result/);
  assert.equal(filter.page,1);
  assert.equal(requests.length,7);
});
