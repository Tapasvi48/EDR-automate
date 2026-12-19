"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../../static/app.js"), "utf8");
const section = (start, end) => {
  const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a); return source.slice(a, b);
};
const code = section("function qsCellText(node)", "function qsCells(") +
  section("function colCellVals(td)", "if (!window.__tableColumnFilterEvents)");

test("shared filters align semantic row headers with their measures and skip native query tables", () => {
  const f = vm.runInNewContext(code + "\n({tableFilterValues,applySharedTableFilters,installTableColumnFilters})");
  const cell = (tagName, value) => {
    const el = { nodeType:1,tagName,childNodes:[{nodeType:3,nodeValue:value}],getAttribute:()=>null,
      querySelector:()=>null,querySelectorAll:()=>[],cloneNode:()=>el };
    return el;
  };
  const rows = [["Known-exploited matches","1"],["High-risk service records (80+)","4"],["New changes","4"]]
    .map(([label,n])=>({cells:[cell("TH",label),cell("TD",n)],hidden:false}));
  const table = {querySelectorAll(selector) { assert.equal(selector,"tbody tr"); return rows; }};
  assert.deepEqual([...f.tableFilterValues(rows[0],0)], ["Known-exploited matches"]);
  assert.deepEqual([...f.tableFilterValues(rows[0],1)], ["1"]);
  f.applySharedTableFilters(table,{1:["4"]});
  assert.deepEqual(rows.map(row=>row.hidden), [true,false,false]);
  f.applySharedTableFilters(table,{0:["New changes"],1:["4"]});
  assert.deepEqual(rows.map(row=>row.hidden), [true,true,false]);
  f.applySharedTableFilters(table,{});
  assert.ok(rows.every(row=>!row.hidden));
  // Native IP and Services tables own their server-side filtering and pagination.
  f.installTableColumnFilters({querySelectorAll:()=>[{dataset:{nativeFilters:"1"}}]});
});
