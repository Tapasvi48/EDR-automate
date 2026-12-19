"use strict";

// Run with node --test easm/tests/js/telecom_handoff.test.cjs.
// Exercise the shipped Telecom renderer without a browser, network, or clipboard.
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const test = require("node:test");
const { join } = require("node:path");

const source = readFileSync(join(__dirname, "../../static/app.js"), "utf8");
const body = source.slice(source.indexOf("  async telecom(v) {"), source.indexOf("\n  async scanners(v) {")).trimEnd();
const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");

async function openView(rows, routeQuery = {}, config = "ready", renewal) {
  const els = new Map();
  const get = key => {
    if (!els.has(key)) els.set(key, { value: "", focusCalls:0, selectCalls:0, scrollCalls:0, select() { this.selectCalls++; }, focus() { this.focusCalls++; }, scrollIntoView() { this.scrollCalls++; } });
    return els.get(key);
  };
  const bodyStub = get("#telco-renewal-body");
  bodyStub.rows = Array.from(renewal?.rows || [],() => ({style:{},hidden:false}));
  class MutationObserver {
    constructor(callback) { this.callback = callback; }
    observe(el,options) { el.notifyHeaderChanges = this.callback; el.observerOptions = options; }
  }
  const modal = {};
  const copy = {};
  const clipboard = { attempts: [], denied: false };
  const links = [], requests = [];
  const context = {
    render: { _t: 1 }, state: { routeQuery }, viewStale: () => false,
    api: async (path, options) => {
      assert.equal(path, "/telecom");
      assert.equal(options?.method ?? "GET", "GET");
      requests.push(path);
      return { rows, totals: { exposures: rows.length }, attestation_config: config, declaration_renewals: renewal };
    },
    window: {}, navigator: { clipboard: { writeText: async text => {
      clipboard.attempts.push(text);
      if (clipboard.denied) throw new Error("Fixture clipboard denial");
    } } }, URLSearchParams, MutationObserver, history: { replaceState(_, __, url) { links.push(url); } },
    $: get, fmt: String, esc: String, ipLink: String, dshort: String,
    postureIllustration: "", plural,
    dialogShell(options) {
      modal.options = options;
      modal.form = { querySelector: () => copy };
      return { panel: {}, form: modal.form };
    },
  };
  const buttons = new Map();
  const rowHandoffs = new Map();
  const v = { querySelectorAll(selector) {
    if (selector === "[data-telco-handoff]") {
      rowHandoffs.clear();
      return [...get("#telco-rows").innerHTML.matchAll(/data-telco-handoff="([^"]+)"/g)].map(([,id]) => {
        const button = { dataset: { telcoHandoff: id } };
        rowHandoffs.set(id, button);
        return button;
      });
    }
    if (selector !== "[data-telco-filter]") return [];
    return [...this.innerHTML.matchAll(/data-telco-filter="([^"]+)"/g)].map(([,key]) => {
      if (!buttons.has(key)) buttons.set(key,{ dataset:{telcoFilter:key}, setAttribute(){} });
      return buttons.get(key);
    });
  }};
  await vm.runInNewContext("({" + body + "}).telecom", context)(v);
  return { get, modal, copy, clipboard, links, requests, view: v, buttons, rowHandoffs };
}

const make = (id, label, source, ip = "192.0.2.10") => ({
  id, business_owner: label, owner_basis: source, ip,
  basis: "observed", surface: "external", port: 179, name: "Example routing " + id,
});

test("groups workload by owner and provenance, retaining each observation", async () => {
  const { get, modal, copy } = await openView([
    make(1, "Core", "asset"), make(2, "Core", "asset"),
    make(3, "Core", "scope"), make(4, "Core", "scope", "192.0.2.20"),
    make(5, null, "unassigned"),
  ]);
  get("#telco-handoff").onclick();
  const draft = get("#telco-draft").value;
  assert.match(draft, /Owner not assigned: 1 observation, 1 distinct IP address/);
  assert.match(draft, /Core \(asset owner\): 2 observations, 1 distinct IP address/);
  assert.match(draft, /Core \(inherited from scope\): 2 observations, 2 distinct IP addresses/);
  assert.equal(draft.match(/Service hint: Example routing/g).length, 5);
  assert.match(draft, /groups are not recipients/);
  assert.match(modal.options.body, /Check which details each recipient should see/);
  assert.equal(copy.type, "button");
});

test("summarizes all filtered pages and preserves the 50-observation cap", async () => {
  const rows = Array.from({ length: 51 }, (_, i) => make(i + 1, i < 50 ? "Core" : "Other", "asset"));
  const { get, modal } = await openView(rows);
  assert.equal(get("#telco-handoff").disabled, true);
  get("#telco-handoff").onclick();
  assert.equal(modal.options, undefined);
  get("#telco-search").value = "Core";
  get("#telco-search").oninput();
  assert.equal(get("#telco-handoff").disabled, false);
  get("#telco-handoff").onclick();
  assert.match(get("#telco-draft").value, /Core \(asset owner\): 50 observations, 1 distinct IP address/);
  assert.equal(get("#telco-draft").value.match(/Service hint: Example routing/g).length, 50);
  assert.doesNotMatch(get("#telco-draft").value, /Other|routing 51/);
});

test("a row handoff copies only its own reportable evidence and never submits", async () => {
  const mismatch = {
    ...make(1, "Core", "scope"), basis: "scope-mismatch", transport: "udp",
    service_last_seen: "2026-12-19T10:12:13Z", evidence_age: "recent",
  };
  // Two separate observations on one IP must not leak into each other's handoff.
  const linked = {
    ...make(2, "Edge", "asset"), transport: "tcp",
    service_last_seen: "2026-12-19T11:12:13Z", evidence_age: "recent",
  };
  const { get, modal, copy, clipboard, rowHandoffs, links, requests } = await openView([mismatch, linked]);
  assert.deepEqual([...rowHandoffs.keys()], ["1", "2"]);
  rowHandoffs.get("1").onclick();
  const draft = get("#telco-draft").value;
  assert.match(draft, /1 observation · draft, not sent/);
  assert.match(draft, /Service hint: Example routing 1/);
  assert.match(draft, /Core \(inherited from scope\)/);
  assert.match(draft, /Evidence: Service evidence came from a different recorded scope; last seen: not recorded for this scope/);
  assert.doesNotMatch(draft, /routing 2|Edge|\/udp|2026-12-19T10:12:13Z/);
  assert.match(modal.options.body, /<textarea[^>]*readonly/);
  assert.equal(copy.type, "button");
  assert.deepEqual(clipboard.attempts, []); // Preparing must not even write to the clipboard.
  let prevented = false;
  modal.form.onsubmit({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.deepEqual(clipboard.attempts, []);
  await copy.onclick();
  const status = get("[data-copy-status]");
  assert.deepEqual(clipboard.attempts, [draft]);
  assert.equal(status.textContent, "Copied. Nothing was sent.");

  rowHandoffs.get("2").onclick();
  const newDraft = get("#telco-draft").value;
  assert.match(newDraft, /192\.0\.2\.10:179\/tcp/);
  assert.match(newDraft, /last seen: 2026-12-19T11:12:13Z/);
  assert.doesNotMatch(newDraft, /routing 1|Core/);
  assert.deepEqual(clipboard.attempts, [draft]);
  clipboard.denied = true;
  await copy.onclick();
  assert.deepEqual(clipboard.attempts, [draft, newDraft]);
  assert.equal(get("#telco-draft").selectCalls, 1);
  assert.equal(status.textContent, "Text selected. Copy it using your device.");
  assert.deepEqual(requests, ["/telecom"]);
  assert.deepEqual(links, []);
});

test("saved evidence-scope queue drafts only the mismatching observation", async () => {
  const mismatch = {
    ...make(1, "Core", "asset"),
    basis: "scope-mismatch", review_actions: ["review-evidence-scope"],
    review_reasons: ["reachability-unconfirmed", "evidence-scope-mismatch"],
  };
  const { get } = await openView([mismatch, make(2, "Edge", "scope")], { queue: "review-evidence-scope" });
  assert.equal(get("#telco-heading").textContent, "Evidence scope mismatches");
  assert.match(get("#telco-rows").innerHTML, /different recorded scope/);
  get("#telco-handoff").onclick();
  assert.match(get("#telco-draft").value, /Reconcile the observation and service evidence scopes/);
  assert.doesNotMatch(get("#telco-draft").value, /Example routing 2/);
});

test("owner cohort is exact, composes with queue, role, scope and search, and is never shared", async () => {
  const scoped = (id,label,origin,extra) => ({...make(id,label,origin),
    plane:"Routing",review_actions:["verify-evidence"],...extra});
  const rows = [
    scoped(1,"Core","asset"), scoped(2,"Core","scope"), scoped(3,"Core extended","asset"),
    scoped(4,"core","asset"), scoped(5,null,"unassigned"), scoped(6,"Core","asset",{surface:"internal"}),
    scoped(7,"Core","asset",{plane:"Signalling"}),scoped(8,"Core","asset",{review_actions:[]}),
    scoped(9,"Core","asset",{name:"Different service"}),
  ];
  const {get,view,links,requests} = await openView(rows,{queue:"verify-evidence",scope:"external",plane:"Routing",owner:"Core"});
  const filter = get("#telco-owner");
  assert.equal(filter.value,""); // Ignore owner query strings even if present in a hand-written link.
  const markup = view.innerHTML.split('id="telco-owner"')[1].split("</select>")[0];
  const options = new Map([...markup.matchAll(/<option value="(\d+)">([^<]+)<\/option>/g)].map(([,i,label])=>[label,i]));
  assert.equal(options.size,5);
  const select = label => { assert.ok(options.has(label)); filter.value=options.get(label); filter.onchange(); };
  get("#telco-search").value="Example routing";
  get("#telco-search").oninput();
  for (const [label,id] of [["Core (asset owner)",1],["Core (inherited from scope)",2],
    ["Core extended (asset owner)",3],["core (asset owner)",4],["Owner not assigned",5]]) {
    select(label);
    assert.equal(get("#telco-count").textContent,"1 matching observation");
    get("#telco-handoff").onclick();
    assert.deepEqual([...get("#telco-draft").value.matchAll(/Service hint: Example routing (\d+)/g)].map(x=>Number(x[1])),[id]);
  }
  assert.ok(links.every(url=>url === "#telecom?queue=verify-evidence&plane=Routing&scope=external"));
  get("#telco-clear").onclick();
  assert.equal(filter.value,""); assert.equal(get("#telco-search").value,"");
  assert.equal(get("#telco-count").textContent,"9 matching observations");
  assert.equal(links.at(-1),"#telecom");
  assert.deepEqual(requests,["/telecom"]);
});

test("handoff caps apply to the selected owner across pages, not just visible rows", async () => {
  const rows = Array.from({length:101},(_,i)=>make(i+1,"Operations",i<50 ? "asset" : "scope"));
  const {get,view,modal} = await openView(rows);
  const markup = view.innerHTML.split('id="telco-owner"')[1].split("</select>")[0];
  const options = new Map([...markup.matchAll(/<option value="(\d+)">([^<]+)<\/option>/g)].map(([,i,label])=>[label,i]));
  const pick = source => { get("#telco-owner").value=options.get("Operations ("+source+")"); get("#telco-owner").onchange(); };
  pick("inherited from scope");
  assert.equal(get("#telco-handoff").disabled,true);
  get("#telco-handoff").onclick(); assert.equal(modal.options,undefined);
  pick("asset owner"); get("#telco-next").onclick();
  assert.equal(get("#telco-page").textContent,"Page 2 of 2");
  assert.equal(get("#telco-handoff").disabled,false);
  get("#telco-handoff").onclick();
  const ids = [...get("#telco-draft").value.matchAll(/Service hint: Example routing (\d+)/g)].map(x=>Number(x[1]));
  assert.deepEqual(ids,Array.from({length:50},(_,i)=>i+1));
});

test("declared inventory audience is local, exact and composed with owner and scope", async () => {
  const row = (id,status,audience,more) => ({...make(id,"Operations","asset"), ...more,
    attestation: {status, asset_audience:audience, role:"core", boundary:"partner", review_by:"2027-01-31"}});
  const {get,view,links,requests} = await openView([
    row(1,"declared","operator-infrastructure"),
    row(2,"compare-boundary","customer-premises"),
    row(3,"declared","partner-managed"),
    row(4,"expired","partner-managed"),
    row(5,"future","customer-premises"),
    row(6,"undeclared",undefined,{asset_audience:"operator-infrastructure",asn:12345}),
    row(7,"declared","__proto__"),
    row(8,"declared",{toString:null,valueOf:null}),
    row(9,"declared","partner-managed",{business_owner:"Other"}),
    row(10,"declared","partner-managed",{surface:"internal"}),
  ],{scope:"external",audience:"partner-managed"});
  const audience = get("#telco-audience");
  assert.equal(audience.value,""); // Classification is never taken from the URL.
  const markup = view.innerHTML.split('id="telco-owner"')[1].split("</select>")[0];
  const option = markup.match(/<option value="(\d+)">Operations \(asset owner\)<\/option>/);
  assert.ok(option);
  get("#telco-owner").value=option[1]; get("#telco-owner").onchange();
  for (const [category,label,ids] of [
    ["operator-infrastructure","Operator infrastructure",[1]],
    ["customer-premises","Customer premises",[2]],
    ["partner-managed","Partner-managed",[3]],
    ["unknown","Unknown",[4,5,6,7,8]],
  ]) {
    audience.value=category; audience.onchange();
    assert.equal(get("#telco-count").textContent,plural(ids.length,"matching observation"));
    get("#telco-handoff").onclick();
    const draft = get("#telco-draft").value;
    assert.deepEqual([...draft.matchAll(/Service hint: Example routing (\d+)/g)].map(x=>Number(x[1])),ids);
    assert.match(draft,new RegExp("Declared asset audience: "+label));
    if (category === "unknown") {
      assert.match(draft,/Unknown · declaration overdue for review/);
      assert.match(draft,/Unknown · declaration not yet in effect/);
      assert.doesNotMatch(draft,/Partner-managed|Customer premises|Operator infrastructure|__proto__/);
    }
  }
  assert.ok(links.every(url=>url === "#telecom?scope=external"));
  get("#telco-clear").onclick();
  assert.equal(audience.value,"");
  assert.equal(get("#telco-count").textContent,"10 matching observations");
  assert.deepEqual(requests,["/telecom"]);
});

test("invalid or disabled declaration configuration cannot display a current classification", async () => {
  const rows = [{...make(1,"Core","asset"), attestation:{status:"declared",asset_audience:"partner-managed"}}];
  for (const config of ["invalid","disabled"]) {
    const {get} = await openView(rows,{},config);
    get("#telco-audience").value = "partner-managed";
    get("#telco-audience").onchange();
    assert.equal(get("#telco-count").textContent,"0 matching observations");
    get("#telco-audience").value = "unknown";
    get("#telco-audience").onchange();
    assert.equal(get("#telco-count").textContent,"1 matching observation");
    assert.doesNotMatch(get("#telco-rows").innerHTML,/Partner-managed/);
    if (config === "invalid") assert.match(get("#telco-rows").innerHTML,/Unknown · declaration configuration unavailable/);
  }
});

test("upcoming declarations count matching observations without changing overdue or boundary queues", async () => {
  const upcomingKey = "upcoming-declarations";
  const row = (id,status,dueSoon,extra) => ({...make(id,"Core","asset"),...extra,
    attestation:{status,renewal_due_soon:dueSoon,role:"core",boundary:"partner",review_by:"2027-01-31"}});
  const rows = [
    row(1,"declared",true), row(2,"declared",true), // Same IP, date and owner; these are two observations.
    row(3,"compare-boundary",true,{surface:"internal",review_actions:["review-boundary"],review_reasons:["declared-boundary-review"]}),
    row(4,"declared",false),
    row(5,"expired",true,{review_actions:["renew-declaration"],review_reasons:["owner-declaration-overdue"]}),
    row(6,"future",true), row(7,"declared",undefined,{review_actions:[upcomingKey]}),
    row(8,"declared","true"),
  ];
  const {get,view,buttons,links,requests} = await openView(rows,{queue:upcomingKey,scope:"external"});
  const card = view.innerHTML.match(/data-telco-filter="upcoming-declarations"[\s\S]*?<\/button>/)[0];
  assert.match(card,/aria-pressed="true"/);
  assert.match(card,/Owner declarations due soon/);
  assert.match(card,/telecom-queue-count">3<span/);
  assert.match(card,/observations, not distinct declarations/);
  assert.equal(get("#telco-heading").textContent,"Owner declarations due soon");
  assert.equal(get("#telco-count").textContent,"2 matching observations");
  assert.match(get("#telco-rows").innerHTML,/review by 2027-01-31 \(due soon\)/);
  const draftIds = () => {
    get("#telco-handoff").onclick();
    return [...get("#telco-draft").value.matchAll(/Service hint: Example routing (\d+)/g)].map(x=>Number(x[1]));
  };
  assert.deepEqual(draftIds(),[1,2]);
  assert.match(get("#telco-draft").value,/Upcoming renewal: Confirm the review date with the owner/);
  buttons.get("renew-declaration").onclick();
  assert.deepEqual(draftIds(),[5]);
  assert.doesNotMatch(get("#telco-draft").value,/Upcoming renewal|\(due soon\)/);
  get("#telco-scope").value=""; get("#telco-scope").onchange();
  buttons.get("review-boundary").onclick();
  assert.deepEqual(draftIds(),[3]);
  assert.match(get("#telco-draft").value,/Compare the owner-declared boundary/);
  buttons.get(upcomingKey).onclick();
  assert.deepEqual(draftIds(),[1,2,3]);
  assert.equal(links.at(-1),"#telecom?queue=upcoming-declarations");
  assert.deepEqual(requests,["/telecom"]);
});

test("a saved upcoming-declarations link withholds the count when configuration is unavailable", async () => {
  const row = {...make(1,"Core","asset"),attestation:{status:"declared",renewal_due_soon:true}};
  const {get,view} = await openView([row],{queue:"upcoming-declarations"},"invalid");
  assert.match(view.innerHTML,/data-telco-filter="upcoming-declarations"[\s\S]*?telecom-queue-count">0<span/);
  assert.equal(get("#telco-count").textContent,"Observation count unavailable");
  assert.match(get("#telco-rows").innerHTML,/Current declarations are unavailable, so review dates cannot be evaluated/);
  assert.equal(get("#telco-handoff").disabled,true);
});

test("jump and paging return the keyboard to the visible results, without changing route or filters", async () => {
  const all = Array.from({length:32},(_,i)=>make(i+1,"Desk","asset"));
  const {get,view,links,requests} = await openView(all,{scope:"external"});
  const count = get("#telco-count"), next = get("#telco-next"), prev = get("#telco-prev");
  assert.match(view.innerHTML,/id="telco-count"[^>]*tabindex="-1"/);
  assert.equal(count.textContent,"32 matching observations · Showing 1–25");
  assert.equal(count.focusCalls,0);
  get("#telco-jump").onclick();
  assert.equal(count.focusCalls,1);
  next.onclick();
  assert.equal(next.disabled,true);
  assert.equal(count.textContent,"32 matching observations · Showing 26–32");
  assert.equal(count.focusCalls,2);
  assert.match(get("#telco-rows").innerHTML,/data-telco-evidence="26"/);
  assert.doesNotMatch(get("#telco-rows").innerHTML,/data-telco-evidence="25"/);
  prev.onclick();
  assert.equal(prev.disabled,true);
  assert.equal(count.focusCalls,3);
  assert.equal(count.textContent,"32 matching observations · Showing 1–25");
  assert.deepEqual(links,[]);
  get("#telco-search").value="no such record"; get("#telco-search").oninput();
  assert.equal(count.textContent,"0 matching observations");
  assert.equal(count.focusCalls,3); // Typing or changing a filter must never pull focus away.
  get("#telco-jump").onclick();
  assert.equal(count.focusCalls,4);
  assert.equal(count.scrollCalls,4);
  assert.equal(get("#telco-search").value,"no such record");
  assert.deepEqual(links,["#telecom?scope=external"]);
  assert.deepEqual(requests,["/telecom"]);
});

test("unbound observations show why a declaration is unavailable without entering renewal or audience filters", async () => {
  const rows = [{...make(1,"Operations","asset"), attestation:{status:"unbound"}}];
  const {get,buttons} = await openView(rows,{},"ready");
  assert.match(get("#telco-rows").innerHTML,/Declaration not linked to this observation/);
  get("#telco-handoff").onclick();
  const draft = get("#telco-draft").value;
  assert.match(draft,/Declared asset audience: Unknown · observation not linked to declaration/);
  assert.doesNotMatch(draft,/review by |Upcoming renewal:|undefined/);
  buttons.get("upcoming-declarations").onclick();
  assert.equal(get("#telco-count").textContent,"0 matching observations");
});

test("inventory renewal calendar includes due assets that have no observation", async () => {
  const report = {status:"ready",as_of_utc:"2026-12-19T23:59:59.999999+00:00",window_days:30,count:2,rows:[
    {ip:"192.0.2.11",review_by:"2026-12-19",days_until_review:0,matching_observations:2},
    {ip:"192.0.2.33",review_by:"2027-01-18",days_until_review:30,matching_observations:0},
  ]};
  const rows = [1,2].map(n => ({...make(n,"Core","asset","192.0.2.11"),
    attestation:{status:"declared",role:"core",boundary:"private",review_by:"2026-12-19",renewal_due_soon:true}}));
  const {view,get,requests} = await openView(rows,{queue:"upcoming-declarations"},"ready",report);
  assert.match(view.innerHTML,/Review 2 asset declarations/);
  assert.match(view.innerHTML,/192\.0\.2\.11[\s\S]*?Due today<\/td>\s*<td class="p-2">2/);
  assert.match(view.innerHTML,/192\.0\.2\.33[\s\S]*?30 days<\/td>\s*<td class="p-2">0/);
  assert.doesNotMatch(get("#telco-rows").innerHTML,/192\.0\.2\.33/);
  assert.equal(get("#telco-count").textContent,"2 matching observations");
  assert.deepEqual(requests,["/telecom"]);
});

test("calendar distinguishes a verified empty result from missing, disabled and invalid reports", async () => {
  const views = await Promise.all([
    openView([],{}, "ready",{status:"ready",as_of_utc:"2026-12-19T00:00:00Z",window_days:30,count:0,rows:[]}),
    openView([],{}, "disabled",{status:"disabled",count:null,rows:[]}),
    openView([],{}, "invalid",{status:"invalid",count:null,rows:[]}),
    openView([],{}, "ready"),
    openView([],{}, "ready",{status:"ready",count:1,rows:[]}),
  ]);
  assert.match(views[0].view.innerHTML,/No current asset declarations are due/);
  assert.match(views[1].view.innerHTML,/calendar is not configured/);
  for (const item of views.slice(2)) {
    assert.match(item.view.innerHTML,/calendar is unavailable/);
    assert.doesNotMatch(item.view.innerHTML,/No current asset declarations are due/);
  }
});


test("contradictory or malformed calendars withhold the whole worklist but not observation review", async () => {
  const row = {ip:"2001:db8::2",review_by:"2028-02-29",days_until_review:1,matching_observations:0};
  const report = {status:"ready",as_of_utc:"2028-02-28T23:59:59.123456+00:00",window_days:30,count:1,rows:[row]};
  const recorded = [make(1,"Core","asset","192.0.2.2")];
  const good = await openView(recorded, {}, "ready",report);
  assert.match(good.view.innerHTML,/2001:db8::2/);
  assert.match(good.view.innerHTML,/2028-02-29/);
  for (const [config,patch] of [
    ["disabled",{}], ["invalid",{}], ["ready",{rows:[null]}], ["ready",{rows:[row,row],count:2}],
    ["ready",{rows:[{...row,matching_observations:null}]}], ["ready",{rows:[{...row,matching_observations:-1}]}],
    ["ready",{rows:[{...row,review_by:"2028-02-30"}]}], ["ready",{rows:[{...row,days_until_review:0}]}],
    ["ready",{rows:[{...row,review_by:"2028-03-31",days_until_review:32}]}],
    ["ready",{as_of_utc:"2028-02-30T23:00:00Z"}], ["ready",{as_of_utc:"2028-02-28"}], ["ready",{window_days:0}],
  ]) {
    const {view,get} = await openView(recorded,{},config,{...report,...patch});
    assert.match(view.innerHTML,/declaration calendar is unavailable/);
    assert.doesNotMatch(view.innerHTML,/2001:db8::2|No current asset declarations are due/);
    assert.equal(get("#telco-count").textContent,"1 matching observation");
    assert.match(get("#telco-rows").innerHTML,/192\.0\.2\.2/);
  }
});

test("calendar quick filters compose with each other and header facets, not the observation queue", async () => {
  const report = {status:"ready",as_of_utc:"2026-12-19T23:59:59Z",window_days:30,count:4,rows:[
    {ip:"192.0.2.1",review_by:"2026-12-19",days_until_review:0,matching_observations:2},
    {ip:"192.0.2.2",review_by:"2026-12-19",days_until_review:0,matching_observations:0},
    {ip:"192.0.2.3",review_by:"2026-12-22",days_until_review:3,matching_observations:0},
    {ip:"192.0.2.4",review_by:"2027-01-18",days_until_review:30,matching_observations:4}
  ]};
  const {get,view,requests,links} = await openView([make(1,"Core","asset")],{scope:"external"},"ready",report);
  const body=get("#telco-renewal-body"), count=get("#telco-renewal-count");
  const today=get("#telco-renewal-today"), unlinked=get("#telco-renewal-unlinked");
  assert.match(view.innerHTML,/id="telco-renewal-today" aria-controls="telco-renewal-body">Due today \(UTC\)/);
  assert.match(view.innerHTML,/id="telco-renewal-unlinked" aria-controls="telco-renewal-body">No matching observations/);
  assert.match(view.innerHTML,/id="telco-renewal-count" role="status"/);
  const ids=() => body.rows.flatMap((tr,i)=>tr.hidden || tr.style.display === "none" ? [] : [i+1]);
  assert.deepEqual(ids(),[1,2,3,4]); assert.equal(count.textContent,"4 of 4 declarations shown.");
  today.checked=true; today.onchange();
  assert.deepEqual(ids(),[1,2]);
  unlinked.checked=true; unlinked.onchange();
  assert.deepEqual(ids(),[2]); assert.equal(count.textContent,"1 of 4 declarations shown.");
  assert.deepEqual(Array.from(body.observerOptions.attributeFilter),["hidden"]);
  body.rows[1].hidden=true; body.notifyHeaderChanges();
  assert.deepEqual(ids(),[]); assert.equal(count.textContent,"0 of 4 declarations shown. No declarations match these filters.");
  today.checked=false; today.onchange();
  assert.deepEqual(ids(),[3]);
  body.rows[1].hidden=false; body.notifyHeaderChanges();
  assert.deepEqual(ids(),[2,3]); assert.equal(count.textContent,"2 of 4 declarations shown.");
  get("#telco-clear").onclick();
  assert.equal(unlinked.checked,true); assert.deepEqual(ids(),[2,3]);
  unlinked.checked=false; unlinked.onchange(); assert.deepEqual(ids(),[1,2,3,4]);
  assert.equal(get("#telco-count").textContent,"1 matching observation");
  assert.deepEqual(links,["#telecom"]); assert.deepEqual(requests,["/telecom"]);
  assert.equal(count.focusCalls,0);
});

test("filtered drafts identify same-IP observations by stored record ID and element hint", async () => {
  const row = (id, element) => ({...make(id,"Transport team","asset"),
    name:"Synthetic routing observation", plane:"Routing", element});
  const {get,requests} = await openView([
    row(351,"Fixture edge A\r\nDetail"), row(758,"Fixture edge B"), row(undefined," \u0000 "),
  ]);
  const search = get("#telco-search");
  const prepare = query => {
    search.value = query;
    search.oninput();
    assert.equal(get("#telco-count").textContent,"1 matching observation");
    get("#telco-handoff").onclick();
    return get("#telco-draft").value;
  };
  const a = prepare("Fixture edge A");
  assert.match(a,/^   Record ID: 351$/m);
  assert.match(a,/^   Element hint: Fixture edge A  Detail$/m);
  assert.doesNotMatch(a,/758|Fixture edge B/);
  const b = prepare("Fixture edge B");
  assert.match(b,/^   Record ID: 758$/m);
  assert.match(b,/^   Element hint: Fixture edge B$/m);
  assert.doesNotMatch(b,/351|Fixture edge A/);
  assert.notEqual(a,b);

  search.value = "";
  search.oninput();
  get("#telco-handoff").onclick();
  const all = get("#telco-draft").value;
  assert.match(all,/^3 observations · draft, not sent$/m);
  assert.equal([...all.matchAll(/^   Record ID:/gm)].length,2);
  assert.equal([...all.matchAll(/^   Element hint:/gm)].length,2);
  assert.deepEqual(requests,["/telecom"]);
});

test("search accepts displayed owner labels and respects the selected audience, owner and queue", async () => {
  const observation = (id, label, source, audience, actions = ["verify-evidence"]) => ({
    ...make(id, label, source, `192.0.2.${id}`),
    review_actions: actions,
    attestation:{status:"declared",role:"core",asset_audience:audience},
  });
  const {get,view,links,requests,clipboard} = await openView([
    observation(1,"Service desk","scope","operator-infrastructure"),
    observation(2,"Service desk","asset","customer-premises"),
    observation(3,null,"unassigned","operator-infrastructure"),
    observation(4,"Service desk","scope","operator-infrastructure",[]),
  ],{queue:"verify-evidence",scope:"external"});
  const rows = () => get("#telco-rows").innerHTML;
  const count = () => get("#telco-count").textContent;
  const byLabel = new Map([...view.innerHTML.split('id="telco-owner"')[1].split("</select>")[0]
    .matchAll(/<option value="(\d+)">([^<]+)<\/option>/g)].map(([,idx,label]) => [label,idx]));
  const select = (selector,value) => { const node = get(selector); node.value=value; node.onchange(); };
  const search = value => { const input = get("#telco-search"); input.value=value; input.oninput(); };
  const ids = () => [...rows().matchAll(/data-telco-handoff="(\d+)"/g)].map(([,i]) => Number(i));

  assert.deepEqual(ids(),[1,2,3]);
  assert.match(rows(),/Service desk \(inherited from scope\)/);
  assert.match(rows(),/Service desk \(asset owner\)/);
  assert.match(rows(),/Owner not assigned/);
  select("#telco-audience","operator-infrastructure");
  assert.deepEqual(ids(),[1,3]);
  assert.equal(count(),"2 matching observations");
  for (const [label,id] of [["Service desk (inherited from scope)",1],["Owner not assigned",3]]) {
    search(" " + label.toUpperCase() + " ");
    assert.deepEqual(ids(),[id]);
    assert.equal(count(),"1 matching observation");
    assert.equal(get("#telco-handoff").disabled,false);
    get("#telco-handoff").onclick();
    const draft = get("#telco-draft").value;
    assert.ok(draft.split("\n").includes(`   Owner: ${label}`));
    assert.deepEqual([...draft.matchAll(/^   Record ID: (\d+)$/gm)].map(([,i]) => Number(i)),[id]);
  }
  search("Service desk");
  assert.deepEqual(ids(),[1]);
  assert.ok(byLabel.has("Owner not assigned"));
  select("#telco-owner",byLabel.get("Owner not assigned"));
  assert.deepEqual(ids(),[]);
  assert.equal(get("#telco-handoff").disabled,true);
  search("Owner not assigned");
  assert.deepEqual(ids(),[3]);
  assert.deepEqual(clipboard.attempts,[]);
  assert.deepEqual(requests,["/telecom"]);
  assert.ok(links.length > 0 && links.every(url => url==="#telecom?queue=verify-evidence&scope=external"));
});
