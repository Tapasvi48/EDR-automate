"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const app = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const start = app.indexOf("function tableRequestGate("), end = app.indexOf("async function qpage(", start);
assert.ok(start > 0 && end > start);
const { resolveStoredTablePage: resolve, tableRequestGate: gate } = vm.runInNewContext(
  app.slice(start, end) + ";({resolveStoredTablePage, tableRequestGate})");
test("shrinking inventory refetches the last valid page with the same filters before returning rows", async () => {
  const pages = [], q = {page: 2, size: 25, q: "edge", serverFilters: {tag:"routed"}};
  const expected = Array.from({length:25}, (_, i) => ({ip: "192.0.2." + (i+1)}));
  const result = await resolve(async req => {
    pages.push(req.page);
    assert.equal(req.q, q.q); assert.deepEqual(req.serverFilters, q.serverFilters);
    return {total:25, rows:req.page === 2 ? [] : expected};
  }, q, () => true);
  assert.deepEqual(pages, [2,1]); assert.equal(result.rows, expected);
  assert.equal(result.page, 1); assert.equal(result.total, 25); assert.equal(q.page, 2);
});
test("an empty inventory is complete without a redundant first-page query", async () => {
  for (const page of [1, 2]) {
    const pages = [];
    const result = await resolve(async req => { pages.push(req.page); return {total:0, rows:[]}; },
      {page, size:25}, () => true);
    assert.deepEqual(pages, [page]); assert.equal(result.page, 1); assert.equal(result.total, 0); assert.equal(result.rows.length, 0);
  }
});
test("a superseded or unmounted corrected request never publishes its rows", async () => {
  for (const superseded of [true,false]) {
    let mounted = true, finish, correctionStarted;
    const started = new Promise(r => { correctionStarted=r; }), pending = new Promise(r => { finish=r; });
    const g = gate(() => mounted);
    const run = resolve(async ({page}) => {
      if (page === 2) return {total:25, rows:[]};
      correctionStarted(); return pending;
    }, {page:2,size:25}, g.begin());
    await started;
    if (superseded) g.begin(); else mounted = false;
    finish({total:25, rows:[{ip:"192.0.2.1"}]});
    assert.equal(await run,null);
  }
});
test("an inconsistent positive total on a valid but empty page cannot be exported as success", async () => {
  await assert.rejects(resolve(async () => ({total:2, rows:[]}), {page:1, size:25}, () => true), /Refresh/);
});
test("repeated corrections are bounded while inventory churns", async () => {
  const pages = [];
  await assert.rejects(resolve(async ({ page }) => {
    pages.push(page); return { total: (page - 1) * 25, rows: [] };
  }, { page: 20, size: 25 }, () => true), /keep changing/);
  assert.deepEqual(pages, [20, 19, 18, 17]);
});
