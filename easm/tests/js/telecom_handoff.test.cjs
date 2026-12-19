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

async function openView(rows, routeQuery = {}) {
  const els = new Map();
  const get = key => {
    if (!els.has(key)) els.set(key, { value: "", focus() {} });
    return els.get(key);
  };
  const modal = {};
  const copy = {};
  const context = {
    render: { _t: 1 }, state: { routeQuery }, viewStale: () => false,
    api: async path => {
      assert.equal(path, "/telecom");
      return { rows, totals: { exposures: rows.length } };
    },
    window: {}, URLSearchParams, history: { replaceState() {} },
    $: get, fmt: String, esc: String, ipLink: String, dshort: String,
    postureIllustration: "", plural,
    dialogShell(options) {
      modal.options = options;
      return { panel: {}, form: { querySelector: () => copy } };
    },
  };
  const v = { querySelectorAll: () => [] };
  await vm.runInNewContext("({" + body + "}).telecom", context)(v);
  return { get, modal, copy };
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
