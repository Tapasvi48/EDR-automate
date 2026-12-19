"use strict";

// No server, scanner, browser, or network. The installed shell's auth-start
// callback is intentionally not invoked; this checks registration and routing,
// not installed-page rendering. Also test the actual preview build locally via:
// EASM_PREVIEW_DIR=/path/to/preview/dist node --test easm/tests/js/route_coverage.test.cjs
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const staticDir = join(__dirname, "../../static");
const previewDir = process.env.EASM_PREVIEW_DIR;
const previewRoutes = [
  "overview", "modules-directory", "dashboards", "scan-history", "assets", "qips",
  "qservices", "telecom", "domains", "certificates", "screenshots", "technologies",
  "identities", "hosts", "ports", "web", "assetgraph", "vulns", "events",
  "findings", "changes", "alerts", "workspace",
];
const installedOnlyAtBaseline = [
  "dashboard", "artifacts", "policies", "attribution", "recon", "takeover", "savedqueries",
  "referencelists", "workflows", "importfeeds", "connectors", "scanners", "settings",
  "ai", "vector", "anomaly",
];
const installedOffDirectory = ["targets", "attacksurface", "map", "pentest", "nlquery", "surface"];
const adminRoutes = ["users", "sso", "audit"];

function runtime() {
  const listeners = new Map(), styles = [];
  const noop = () => {};
  const element = () => ({
    addEventListener: noop, append: noop, classList: { add: noop, remove: noop },
    setAttribute: noop, style: {}, dataset: {},
  });
  const location = { hash: "", href: "https://preview.example.invalid/", protocol: "https:" };
  const document = {
    body: element(),
    cookie: "",
    head: { append: noop, appendChild: node => styles.push(node.textContent) },
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: (name, listener, options) => {
      const group = listeners.get(name) || [];
      group.push({ listener, options });
      listeners.set(name, group);
    },
    createElement: () => ({ ...element(), content: { firstChild: element() } }),
  };
  class StubElement {
    constructor(selector) { this.selector = selector; }
    closest(selectors) { return selectors.split(",").includes(this.selector) ? this : null; }
  }
  const context = vm.createContext({
    document, location, Element: StubElement, HTMLSelectElement: class {}, URL, URLSearchParams, Request, Response,
    MutationObserver: class { observe() {} }, addEventListener: noop,
    history: { replaceState: (_state, _title, hash) => { location.hash = hash; } },
    // Catch a regression that tries to fall through to a backing server.
    fetch: () => { throw new Error("No external fetch is permitted in route coverage tests"); },
    authBoot: noop, setTimeout: noop,
  });
  context.window = context;
  const run = (source, filename = "test expression") => vm.runInContext(source, context, { filename, timeout: 1000 });
  const load = (dir, script) => run(readFileSync(join(dir, script), "utf8"), script);
  return { context, run, load, location, listeners, styles };
}

function loadInstalled() {
  const env = runtime();
  const index = readFileSync(join(staticDir, "index.html"), "utf8");
  const scripts = Array.from(index.matchAll(/<script\b[^>]*src="\/static\/([\w-]+\.js)"/g), m => m[1]);
  assert.ok(scripts.includes("app.js"));
  for (const script of scripts) {
    env.load(staticDir, script);
    if (script === "auth.js") env.run("authBoot = () => {}", "disable installed app startup");
  }
  return env;
}

function route(env, hash) {
  env.location.hash = hash;
  env.run("parseHash()");
  return [env.run("state.route"), env.location.hash];
}

function directory(env, readyOnly = false) {
  const filters = ["", "ready", "Inventory", "Risk"].map(key => ({
    dataset: { moduleFilter: key }, setAttribute() {},
  }));
  const search = { value: "", addEventListener() {} }, groups = {}, count = {};
  const view = {
    querySelector(sel) { return { "#module-search": search, "#module-groups": groups, "#module-count": count }[sel]; },
    querySelectorAll() { return filters; },
  };
  env.context.directoryView = view;
  env.run('VIEWS["modules-directory"](directoryView)');
  if (readyOnly) filters[1].onclick();
  const links = Array.from(groups.innerHTML.matchAll(/<a class="module-card" href="#([\w-]+)"/g), m => m[1]).sort();
  const appOnly = [...groups.innerHTML.matchAll(/>App only</g)].length;
  return { links, appOnly, count: count.textContent };
}

test("installed shell registers and routes every advertised EASM view", () => {
  const env = loadInstalled();
  const advertised = Array.from(env.run("NAV.filter(n => !n[5]).map(n => n[0])"));
  for (const id of [...new Set([...advertised, ...previewRoutes, ...installedOnlyAtBaseline, ...installedOffDirectory])]) {
    assert.equal(env.run(`typeof VIEWS[${JSON.stringify(id)}]`), "function", `Missing renderer: ${id}`);
    assert.deepEqual(route(env, "#" + id), [id, "#" + id]);
  }
  const installedDirectory = directory(env);
  for (const id of [...previewRoutes.filter(id => id !== "modules-directory"), ...installedOnlyAtBaseline]) {
    assert.ok(installedDirectory.links.includes(id), `Missing installed directory link: ${id}`);
  }
  assert.equal(installedDirectory.appOnly, 0);
  assert.deepEqual(route(env, "#remediation?status=open&kev=1"), ["vulns", "#vulns?status=open&kev=1"]);
  assert.equal(env.run("state.routeQuery.kev"), "1");
  for (const id of adminRoutes) assert.equal(env.run(`typeof VIEWS[${JSON.stringify(id)}]`), "undefined");
  env.run('AUTH.user = { role: "admin" }; addAdminPages()');
  for (const id of adminRoutes) {
    assert.equal(env.run(`typeof VIEWS[${JSON.stringify(id)}]`), "function", `Missing admin renderer: ${id}`);
    assert.deepEqual(route(env, "#" + id), [id, "#" + id]);
  }
});

test("read-only route contract lists every preview page and redirects installed-only hashes", () => {
  const env = loadInstalled();
  env.context.AETHER_PREVIEW_ROUTES = Object.freeze(previewRoutes);
  const expectedLinks = previewRoutes.filter(id => id !== "modules-directory").sort();
  assert.deepEqual(directory(env), { links: expectedLinks, appOnly: 16, count: "38 matching pages" });
  assert.deepEqual(directory(env, true), { links: expectedLinks, appOnly: 0, count: "22 matching pages" });
  for (const id of previewRoutes) assert.deepEqual(route(env, "#" + id), [id, "#" + id]);
  for (const id of [...installedOnlyAtBaseline, ...installedOffDirectory, ...adminRoutes, "unknown-route"]) {
    assert.deepEqual(route(env, "#" + id + "?ignored=1"), ["overview", "#overview"]);
    assert.equal(env.run("Object.keys(state.routeQuery).length"), 0);
  }
});

function fixtureButton(markup, firstAttrs) {
  const m = markup.match(new RegExp(`<button ${firstAttrs}(?=\\s|>)([^>]*)>([\\s\\S]*?)</button>`));
  assert.ok(m, `missing button with ${firstAttrs}`);
  const attrs = m[1];
  return {
    textContent: m[2].replace(/<[^>]+>/g, "").trim(), attrs,
    matches: sel => sel === "[data-read-only-control]" && /\bdata-read-only-control\b/.test(attrs),
    dataset: {}, closest: () => null, classList: { add() {} }, setAttribute() {},
  };
}

test("Assets viewers can filter recorded ports and column values, not scan", async () => {
  const env = loadInstalled(), nodes = new Map(), requests = [];
  const facet = { dataset: { afilter: "asn" } };
  let apply;
  const view = {
    dataset: { rt: "1" }, querySelectorAll: sel => sel === "[data-afilter]" ? [facet] : [],
    querySelector(selector) {
      if (!nodes.has(selector)) nodes.set(selector, {});
      return nodes.get(selector);
    },
    set innerHTML(markup) {
      nodes.clear();
      for (const id of ["as-newp", "as-scan"]) nodes.set("#" + id, fixtureButton(markup, `id="${id}"`));
    },
  };
  env.context.fixtureView = view;
  env.context.document.getElementById = id => id === "view" ? view : null;
  env.context.document.querySelectorAll = sel => sel.includes("#view button") ?
    [nodes.get("#as-newp"), nodes.get("#as-scan"), apply].filter(Boolean) : [];
  env.context.fixtureMenu = (_, markup) => {
    apply = fixtureButton(markup, 'type="button" data-cd');
    assert.match(markup, /data-cv value="AS64512"/);
    assert.match(markup, /data-cv value="AS64513"/);
    return {
      querySelector: sel => sel === "[data-cd]" ? apply : {},
      querySelectorAll: sel => sel === "[data-cv]:checked" ? [{ value: "AS64512" }] : [],
      remove() {},
    };
  };
  env.context.fetch = async (path, init) => {
    const rows = [{ ip: "192.0.2.1", asn: "AS64512" }, { ip: "192.0.2.2", asn: "AS64513" }];
    requests.push([path, init.method ?? "GET"]);
    return Response.json({ rows, total: rows.length });
  };
  env.run('AUTH.user = { role: "viewer" }; render._t = 1; state.route = "assets"; qsMenu = fixtureMenu');
  await env.run("VIEWS.assets(fixtureView)");
  for (const pressed of [false, true, false]) {
    env.run("applyRoleGuard()");
    const toggle = nodes.get("#as-newp");
    assert.ok(!toggle.disabled);
    assert.match(toggle.attrs, new RegExp(`aria-pressed="${pressed}"`));
    assert.equal(nodes.get("#as-scan").disabled, true);
    if (requests.length < 3) { toggle.onclick(); await new Promise(resolve => setImmediate(resolve)); }
  }
  assert.match(nodes.get("#as-body").innerHTML, /192\.0\.2\.2/);
  facet.onclick({ preventDefault() {}, stopPropagation() {} });
  env.run("applyRoleGuard()");
  assert.ok(!apply.disabled);
  apply.onclick();
  await new Promise(resolve => setImmediate(resolve));
  assert.match(nodes.get("#as-body").innerHTML, /192\.0\.2\.1/);
  assert.doesNotMatch(nodes.get("#as-body").innerHTML, /192\.0\.2\.2/);
  assert.deepEqual(requests, [
    ["/api/easm/hosts?size=500", "GET"],
    ["/api/easm/hosts?size=500&new_ports=1", "GET"],
    ["/api/easm/hosts?size=500", "GET"],
    ["/api/easm/hosts?size=500", "GET"],
  ]);
});

test("IP inventory viewer can reset local table settings without clearing link scope or sending a write", async () => {
  const env = loadInstalled(), requests = [];
  const node = () => {
    const children = new Map();
    return {
      isConnected: true, dataset: { rt: "1" }, classList: { add() {}, remove() {} },
      closest() { return null; }, setAttribute() {}, removeAttribute() {}, querySelectorAll: () => [],
      querySelector(sel) { if (!children.has(sel)) children.set(sel, node()); return children.get(sel); },
    };
  };
  const view = node(), bulk = node();
  let reset;
  env.context.fixtureView = view;
  env.context.document.getElementById = id => id === "view" ? view : null;
  env.context.document.querySelectorAll = sel => sel.includes(".qs-menu-pop button") && reset ? [reset] : [];
  env.context.document.createElement = () => ({ content: { firstChild: bulk } });
  env.context.fixtureMenu = (_, markup) => {
    reset = fixtureButton(markup, "data-breset");
    return { querySelector: sel => sel === "[data-breset]" ? reset : {}, remove() {} };
  };
  env.context.fetch = async (path, init) => {
    requests.push([path, init.method ?? "GET"]);
    return Response.json({ rows: [], total: 100 });
  };
  env.run(`AUTH.user = { role: "viewer" }; render._t = 1; state.route = "qips"; qsMenu = fixtureMenu;
    state.routeQuery = { scope: "external" };
    state.qips = { q: "core", page: 3, sort: { i: 3, dir: -1 }, hidden: { ASN: true }, colFilters: { 3: ["AS64512"] } };`);
  await env.run("VIEWS.qips(fixtureView)");
  const builder = view.querySelector("#q-builder");
  builder.onclick({ currentTarget: builder, stopPropagation() {} });
  env.run("applyRoleGuard()");
  assert.ok(!reset.disabled);
  reset.onclick();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(requests, [
    ["/api/easm/hosts?page=3&size=25&q=core&scope=external&asn=AS64512&sort=asn&dir=desc", "GET"],
    ["/api/easm/hosts?page=1&size=25&scope=external", "GET"],
  ]);
  assert.equal(view.querySelector("#q-q").value, "");
});

test("Saved inventory views apply as Viewer without local changes or API writes", async () => {
  const env = loadInstalled(), requests = [], writes = [], reads = [];
  const key = "aether.views.v2.1%3A2026.qips", legacy = "aether.views.qips", other = "aether.views.v2.2%3A2026.qips";
  const original = JSON.stringify([{ name: "Save core triage", q: "core", sort: { i: 3, dir: -1 },
    hidden: { ASN: true }, colFilters: { 3: ["AS64512"] } }]);
  const moved = JSON.stringify([{...JSON.parse(original)[0],name:"Other added",q:"other"},...JSON.parse(original)]);
  const storage = new Map([[key, original],[legacy,"legacy should never be read"],[other,"other should never be read"]]);
  env.context.localStorage = {
    getItem: k => { reads.push(k); return storage.get(k) ?? null; },
    setItem: (k, val) => { writes.push([k, val]); storage.set(k,val); },
  };
  const node = () => {
    const children = new Map();
    return {
      isConnected: true, dataset: { rt: "1" }, classList: { add() {}, remove() {}, toggle() {} },
      closest() { return null; }, setAttribute() {}, removeAttribute() {}, querySelectorAll: () => [],
      querySelector(sel) { if (!children.has(sel)) children.set(sel, node()); return children.get(sel); },
    };
  };
  const view = node(), bulk = node(), opener = view.querySelector("#q-save");
  Object.defineProperty(view,"innerHTML",{set(markup) {
    Object.assign(opener,fixtureButton(markup,'type="button" id="q-save"'));
  }});
  let preset, add, remove, menuMarkup;
  env.context.fixtureView = view;
  env.context.document.getElementById = id => id === "view" ? view : null;
  env.context.document.querySelectorAll = selector => selector.includes("#view button") ?
    [opener,preset,add,remove].filter(Boolean) : [];
  env.context.document.createElement = () => ({ content: { firstChild: bulk } });
  env.context.fixtureMenu = (_, markup) => {
    menuMarkup = markup;
    preset = markup.includes("data-svapply") ? fixtureButton(markup,'type="button" data-svapply="0"') : null;
    add = markup.includes("data-svnew") ? fixtureButton(markup,'type="button" data-svnew') : null;
    remove = markup.includes("data-svdel") ? fixtureButton(markup,'type="button" data-svdel="0"') : null;
    if (preset) preset.dataset.svapply = "0";
    if (remove) remove.dataset.svdel = "0";
    return {
      querySelector: sel => sel === "[data-svnew]" ? add : null,
      querySelectorAll: sel => (sel === "[data-svapply]" ? [preset] : sel === "[data-svdel]" ? [remove] : []).filter(Boolean),
      remove() {},
    };
  };
  let remoteRole = "admin", authReads = 0;
  env.context.fetch = async (path, init) => {
    if (path === "/api/easm/auth/me") {
      authReads++; assert.equal(init.cache,"no-store"); assert.equal(init.method ?? "GET","GET");
      return Response.json({via:"session",role:remoteRole,csrf:"dummy",preferences_subject:"1:2026"});
    }
    requests.push([path, init.method ?? "GET"]);
    return Response.json({ rows: [], total: 2 });
  };
  env.context.document.cookie = "easm_csrf=dummy";
  env.run(`AUTH.user = { role:"viewer",via:"session",csrf:"dummy",preferences_subject:"1:2026" };
    toast = () => {}; render._t = 1; state.route = "qips"; qsMenu = fixtureMenu;
    state.routeQuery = { scope:"external" };`);
  await env.run("VIEWS.qips(fixtureView)");
  env.run("applyRoleGuard()");
  assert.ok(!opener.disabled);
  const open = () => opener.onclick({ currentTarget: opener, stopPropagation() {} });
  open();
  env.run("applyRoleGuard()");
  assert.equal(preset.textContent,"Save core triage"); // the title must not trigger the generic write-verb guard
  assert.ok(!preset.disabled);
  assert.doesNotMatch(menuMarkup,/data-sv(?:new|del)/);
  storage.set(key,moved); // a second tab reorders after the displayed menu opened
  preset.onclick();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(view.querySelector("#q-q").value,"core");
  assert.deepEqual(requests,[
    ["/api/easm/hosts?page=1&size=25&scope=external","GET"],
    ["/api/easm/hosts?page=1&size=25&q=core&scope=external&asn=AS64512&sort=asn&dir=desc","GET"],
  ]);
  assert.deepEqual(writes,[]);
  assert.equal(storage.get(key),moved);
  assert.ok(reads.every(k => k === key));
  storage.set(key,original);

  env.run('AUTH.user.role = "admin"');
  open();
  assert.ok(add && remove);
  assert.match(remove.attrs,/aria-label="Delete saved view: Save core triage"/);
  storage.set(key,moved);
  await remove.onclick();
  assert.equal(storage.get(key),moved); // stale delete refreshed; it did not delete the new first item
  assert.equal(preset.textContent,"Other added");
  env.run('AUTH.user.role = "viewer"');
  await remove.onclick(); // stale Admin callback after a demotion
  assert.deepEqual(writes,[]);

  env.run('AUTH.user.role = "admin"');
  open();
  let done; env.context.delayedName = () => new Promise(resolve => { done = resolve; });
  env.run('askText = delayedName');
  const pending = add.onclick();
  env.context.document.cookie = "easm_csrf=switched";
  done("Do not save"); await pending;
  await remove.onclick();
  assert.deepEqual(writes,[]);
  open();
  assert.match(menuMarkup,/unavailable/);
  env.context.document.cookie = "easm_csrf=dummy";
  open();
  env.run('AUTH.user.preferences_subject = "2:2026"');
  await remove.onclick();
  assert.deepEqual(writes,[]);
  env.run('AUTH.user.preferences_subject = "1:2026"');
  storage.set(key,original);
  open(); remoteRole = "viewer"; // demoted on server but local role cache still says Admin
  await remove.onclick(); assert.deepEqual(writes,[]);
  remoteRole = "admin"; open(); await remove.onclick();
  assert.ok(authReads >= 3);
  assert.deepEqual(writes,[[key,"[]"]]);
  assert.match(menuMarkup,/No saved views yet/);
  for (const bad of ["{","{}", "[null]", '[{"name":"bad"}]']) {
    storage.set(key,bad); open();
    assert.match(menuMarkup,/could not be read/);
    assert.ok(!add && !preset && !remove);
    assert.equal(storage.get(key),bad);
  }
  const known = reads.length;
  for (const code of ['AUTH.user.via = "token"', 'AUTH.user = {role:"admin",via:"session",csrf:"dummy"}', 'AUTH.user.role = "unknown"', 'AUTH.lost = true']) {
    env.run(code); open(); assert.match(menuMarkup,/unavailable/);
    assert.ok(!add && !remove && !preset);
  }
  env.run('AUTH.lost = false; AUTH.user = {role:"viewer"}; window.AETHER_PREVIEW_ROUTES = ["qips"]');
  open();
  assert.equal(preset.textContent,"Sample default view");
  assert.ok(!add && !remove);
  assert.equal(reads.length,known);
  assert.ok(reads.every(k => k === key));
  assert.equal(storage.get(legacy),"legacy should never be read");
  assert.equal(storage.get(other),"other should never be read");
  assert.equal(requests.length,2);
});

test("workspace viewer can query recorded inventory but cannot save a query", async () => {
  const env = loadInstalled();
  const nodes = new Map();
  const view = {
    dataset: { rt: "1" },
    querySelector: selector => nodes.get(selector) || null,
    querySelectorAll: () => [],
    set innerHTML(value) {
      this.markup = value;
      nodes.clear();
      for (const id of ["out", "meta", "kind", "q", "run", "save", "builder", "types", "model"]) {
        const selector = "#ws-" + id, tag = value.match(new RegExp(`<[^>]+id="ws-${id}"[^>]*>`))?.[0];
        if (tag) nodes.set(selector, {
          matches: sel => sel === "[data-read-only-control]" && tag.includes("data-read-only-control"),
          closest: () => null, dataset: {}, classList: { add() {} }, setAttribute() {},
          textContent: id === "run" ? "Run query" : id === "save" ? "Save" : "",
        });
      }
    },
  };
  env.context.document.getElementById = id => id === "view" ? view : null;
  env.context.document.querySelectorAll = selector => selector.includes("#view button")
    ? [...nodes.entries()].filter(([id]) => ["#ws-run", "#ws-save"].includes(id)).map(([, node]) => node)
    : [];
  env.context.fixtureView = view;
  const requests = [];
  env.context.fetch = async (path, init) => {
    assert.equal(init.method ?? "GET", "GET");
    requests.push(path);
    const records = {
      "/api/easm/hosts?size=500": { total: 3, rows: [{ ip: "192.0.2.1", risk: 1 }, { ip: "192.0.2.2", risk: 5 }] },
      "/api/easm/vulns?status=open&size=2000": { rows: [] },
    };
    assert.ok(Object.hasOwn(records, path), `Unexpected query request: ${path}`);
    return Response.json(records[path]);
  };
  env.run('AUTH.user = { role: "viewer" }; render._t = 1; state.route = "workspace"');
  await env.run("VIEWS.workspace(fixtureView)");
  env.run("applyRoleGuard()");
  assert.equal(nodes.get("#ws-run").disabled, undefined);
  assert.equal(nodes.get("#ws-save").disabled, true);
  nodes.get("#ws-q").oninput({ target: { value: "MATCH (m:IpAddress) RETURN m.value ORDER BY m.risk DESC LIMIT 1" } });
  await nodes.get("#ws-run").onclick();
  assert.doesNotMatch(nodes.get("#ws-out").innerHTML, /Query failed/);
  assert.deepEqual(requests, ["/api/easm/hosts?size=500"]);
  assert.match(nodes.get("#ws-out").innerHTML, /192\.0\.2\.2/);
  assert.doesNotMatch(nodes.get("#ws-out").innerHTML, /192\.0\.2\.1|every property shown is measured/);
  assert.match(nodes.get("#ws-out").innerHTML, /recorded inventory and available evidence, not a live check/);
  assert.match(nodes.get("#ws-out").innerHTML, /filters apply to the 2 loaded records/);
  // Counts are calculated on the server for each inventory row, not reconstructed
  // from the first page of findings. Detailed fields require a complete response.
  let source = "partial", hostOk = true, count = 1;
  requests.length = 0;
  env.context.fetch = async (path, init) => {
    assert.equal(init.method ?? "GET", "GET");
    requests.push(path);
    if (path === "/api/easm/hosts?size=500") return hostOk ? Response.json({total: 2, rows: [
      {ip:"192.0.2.1", vulns:0}, {ip:"192.0.2.2", vulns:count},
    ]}) : new Response(null,{status:503});
    assert.equal(path, "/api/easm/vulns?status=open&size=2000");
    if (source === "down") return new Response(null,{status:503});
    return Response.json({total:source === "complete" ? 1 : 2001, rows:[{ip:"192.0.2.2",port:443,kev:1,cvss:9.1}]});
  };
  const runQuery = async q => {
    nodes.get("#ws-q").oninput({target:{value:q}});
    await nodes.get("#ws-run").onclick();
    return nodes.get("#ws-out").innerHTML;
  };
  const zero = await runQuery("MATCH (m:IpAddress) WHERE m.vuln_count = 0 RETURN m.value");
  assert.match(zero, /192\.0\.2\.1/); assert.doesNotMatch(zero, /192\.0\.2\.2/);
  assert.deepEqual(requests, ["/api/easm/hosts?size=500"]);
  count = null;
  assert.match(await runQuery("MATCH (m:IpAddress) WHERE m.vuln_count = 0 RETURN m.value"),/counts are unavailable/);
  count = 1;
  const detailed = "MATCH (m:IpAddress) WHERE m.kev = true RETURN m.value ORDER BY m.max_cvss DESC";
  for (const state of ["partial","down","complete"]) {
    source = state;
    const html = await runQuery(detailed);
    if (state === "complete") { assert.match(html,/192\.0\.2\.2/); assert.doesNotMatch(html,/192\.0\.2\.1/); }
    else { assert.match(html,/not evaluated/); assert.doesNotMatch(html,/No records match|192\.0\.2/); }
  }
  hostOk = false;
  assert.match(await runQuery("MATCH (m:IpAddress) RETURN m.value"),/Stored inventory is unavailable/);
  env.context.AETHER_PREVIEW_ROUTES = previewRoutes;
  await env.run("VIEWS.workspace(fixtureView)");
  assert.ok(nodes.has("#ws-run"));
  assert.equal(nodes.has("#ws-save"), false, "Save is not rendered and has no handler in the preview");
});

test("the built preview registers the read-only routes and guards writes", {
  skip: previewDir ? false : "Set EASM_PREVIEW_DIR to a generated preview dist directory",
}, async () => {
  const env = runtime();
  const previewStatic = join(previewDir, "static");
  env.load(previewStatic, "preview-data-v4.js");
  env.load(previewStatic, "preview-adapter-v4.js");
  assert.equal(env.context.AETHER_PREVIEW_DATA, undefined, "Snapshot should not remain on Window after startup");
  const [style] = env.listeners.get("DOMContentLoaded");
  style.listener();
  const [guard] = env.listeners.get("click");
  assert.equal(guard.options, true, "Write-control guard must run in capture phase");
  assert.match(env.styles[0], /\{display:none!important;pointer-events:none!important\}/);
  for (const selector of ["[data-seed-scan]", "[data-seed-del]", "#seed-add", "#ack-all", "#ws-save",
    "[data-vuln]", "[data-ev-save]", "[data-watch]", '[href="#settings"]', '[href="#dashboard"]']) {
    assert.ok(env.styles[0].split("{")[0].split(",").includes(selector), `Control not hidden: ${selector}`);
    const calls = [];
    guard.listener({
      target: new env.context.Element(selector), preventDefault: () => calls.push("prevent"),
      stopImmediatePropagation: () => calls.push("stop"),
    });
    assert.deepEqual(calls, ["prevent", "stop"], `Control not intercepted: ${selector}`);
  }

  env.load(previewStatic, "app.js");
  env.load(previewStatic, "r7views.js");
  const exposed = Array.from(env.context.AETHER_PREVIEW_ROUTES);
  const sampleRoutes = ["artifacts", "attribution", "savedqueries", "referencelists", "connectors", "policies", "scanners"];
  assert.deepEqual([...exposed].sort(), [...previewRoutes, ...sampleRoutes].sort(), "Unexpected preview route inventory");
  for (const id of exposed) {
    assert.equal(env.run(`typeof VIEWS[${JSON.stringify(id)}]`), "function", `Missing preview renderer: ${id}`);
    assert.deepEqual(route(env, "#" + id), [id, "#" + id]);
  }
  assert.deepEqual(directory(env, true).links, exposed.filter(id => id !== "modules-directory").sort());
  for (const id of [...installedOnlyAtBaseline, ...installedOffDirectory, ...adminRoutes].filter(id => !exposed.includes(id))) {
    assert.deepEqual(route(env, "#" + id), ["overview", "#overview"]);
  }
  const sampleHeadings = {
    artifacts: "Stored artifact metadata", attribution: "Stored attribution reviews",
    savedqueries: "Saved Queries", referencelists: "Reference Lists", connectors: "Connectors",
    policies: "Policy reviews", scanners: "Worker availability",
  };
  const fetch = env.context.fetch;
  const sampleCalls = [];
  env.context.fetch = (...args) => {
    sampleCalls.push(args[0]);
    throw new Error("Sample catalogs must not access any endpoint");
  };
  env.context.localStorage = {
    getItem: (...args) => { sampleCalls.push(["storage read", ...args]); },
    setItem: (...args) => { sampleCalls.push(["storage write", ...args]); },
  };
  for (const id of sampleRoutes) {
    const nodes = new Map();
    const view = { querySelector(name) {
      if (!nodes.has(name)) nodes.set(name, { value: "", addEventListener() {} });
      return nodes.get(name);
    } };
    env.context.sampleView = view;
    await env.run(`VIEWS[${JSON.stringify(id)}](sampleView)`);
    const markup = [view.innerHTML, ...Array.from(nodes.values(), node => node.innerHTML)].join(" ");
    assert.ok(markup.includes(sampleHeadings[id]), `Expected a sample projection, not the installed renderer: ${id}`);
    assert.match(markup, /read-only|sample|preview/i);
    assert.doesNotMatch(markup, /<form\b|<button\b|\bhref=["'](?:https?:|\/)/i);
    if (id === "artifacts") assert.doesNotMatch(markup, /<pre\b|<code\b|data-(?:download|raw|delete)/i);
  }
  assert.deepEqual(sampleCalls, [], "Sample catalogs must not access APIs or private browser storage");
  const me = await fetch("/api/easm/auth/me");
  assert.equal(me.status, 200);
  assert.equal((await me.json()).role, "viewer");
  const posture = await fetch("/api/easm/posture");
  assert.equal(posture.status, 200);
  assert.ok(Number.isInteger((await posture.json()).hosts_up));
  for (const [path, init] of [
    ["/api/easm/posture", { method: "POST" }], ["/api/easm/posture", { method: "PUT" }],
    ["/api/easm/posture", { method: "PATCH" }], ["/api/easm/posture", { method: "DELETE" }],
    ["/api/easm/settings"], ["/api/easm/unknown"], ["https://outside.example.invalid/api/easm/posture"],
  ]) assert.equal((await fetch(path, init)).status, 403, `Unexpected preview request allowed: ${path}`);
});
