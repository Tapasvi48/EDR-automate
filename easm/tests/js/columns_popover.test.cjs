"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const src = readFileSync(join(__dirname, "../../static/app.js"), "utf8");
function section(begin, end) {
  const a = src.indexOf(begin), b = src.indexOf(end, a + begin.length);
  assert.ok(a >= 0 && b > a); return src.slice(a, b);
}
const menuCode = section("function qsMenu(", "const qsNum =");
const colsCode = section("  const openCols = ", "  // The origin-wide legacy views");

function fixture({ top, bottom, naturalHeight }) {
  const focused = [], hiddenColumns = [], listeners = new Map();
  const context = { window: { innerHeight: 720, innerWidth: 1280 }, plainHeads: ["Address", "Owner"], st: { hidden: {} },
    esc: s => s, applyHide() { hiddenColumns.push(Object.keys(context.st.hidden)); },
    setTimeout: fn => fn(), escClose: (_, cb) => { context.escape = cb; } };
  const control = (name, attrs) => Object.assign({ focus(opts) { focused.push([name, opts?.preventScroll]); } }, attrs);
  const anchor = control("opener", { isConnected: true, contains: () => false,
    getBoundingClientRect: () => ({ top, bottom, left: 1194 }) });
  const checks = [control("Address", { dataset: { hc: "0" }, checked: true }), control("Owner", { dataset: { hc: "1" }, checked: true })];
  const reset = control("Show all");
  const pop = { style: {}, isConnected: true, contains: n => checks.includes(n) || n === reset,
    remove() { this.isConnected = false; }, offsetHeight: naturalHeight,
    querySelector: q => q === "[data-hc]" ? checks[0] : q === "[data-hreset]" ? reset : null,
    querySelectorAll: q => q === "[data-hc]" ? checks : [] };
  context.el = html => { pop.html = html; return pop; };
  context.document = { querySelectorAll: () => [], body: { appendChild() {} },
    addEventListener: (type, cb) => listeners.set(type, cb),
    removeEventListener: (type, cb) => { if (listeners.get(type) === cb) listeners.delete(type); } };
  vm.createContext(context);
  const open = vm.runInContext(menuCode + colsCode + "\nopenCols", context);
  open(anchor);
  return { context, focused, hiddenColumns, checks, reset, pop, listeners };
}

test("Columns limits late-growing content below the anchor and scrolls just the choices", () => {
  const { pop, focused } = fixture({ top: 320, bottom: 347, naturalHeight: 180 });
  assert.equal(pop.style.top, "353px");
  assert.equal(pop.style.maxHeight, "calc(100% - 361px)");  // bottom at 712 in a 720px viewport
  assert.equal(pop.style.bottom, "auto");
  assert.ok(Math.abs(parseInt(pop.style.left) - 1194) > 0 && parseInt(pop.style.left) + 270 <= 1272);
  assert.match(pop.html, /data-columns-list[^>]*overflow-y:auto[^>]*>.*<\/label><\/div>\s*<div[^>]*><button[^>]+data-hreset/s);
  assert.deepEqual(focused, [["Address", true]]);
});

test("Columns near the bottom opens above; toggle, reset and Escape preserve table state and focus", () => {
  const { context, checks, reset, pop, focused, hiddenColumns, listeners } = fixture({ top: 560, bottom: 587, naturalHeight: 493 });
  assert.equal(pop.style.top, "auto"); assert.equal(pop.style.bottom, "166px");
  assert.equal(pop.style.maxHeight, "calc(100% - 174px)");
  checks[1].checked = false;
  checks[1].onchange();
  assert.deepEqual(hiddenColumns, [["Owner"]]); assert.ok(pop.isConnected);
  context.escape();
  assert.equal(pop.isConnected, false); assert.equal(listeners.size, 0);
  assert.deepEqual(focused.at(-1), ["opener", true]); assert.equal(context.st.hidden.Owner, true);
  const second = fixture({ top: 560, bottom: 587, naturalHeight: 493 });
  second.checks[1].checked = false; second.checks[1].onchange(); second.reset.onclick();
  assert.deepEqual(second.hiddenColumns, [["Owner"], []]); assert.equal(second.pop.isConnected, false);
  assert.deepEqual(second.focused.at(-1), ["opener", true]);
});

test("Pointer clicks inside retain the panel, outside dismisses without moving focus", () => {
  const { checks, pop, listeners, focused } = fixture({ top: 320, bottom: 347, naturalHeight: 493 });
  listeners.get("mousedown")({ target: checks[1] }); assert.ok(pop.isConnected);
  listeners.get("mousedown")({ target: {} }); assert.equal(pop.isConnected, false);
  assert.equal(listeners.size, 0); assert.deepEqual(focused, [["Address", true]]);
});
