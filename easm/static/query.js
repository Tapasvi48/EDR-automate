/* query.js — the Queries area: visual Query Builder (route "workspace"), Saved Queries with tracked daily trends
   (route "savedqueries"), the widget gallery + widget editor (route "widgets") and the "My dashboard" tab that
   dashboards.js hands to window.aetherMyDashboard. Loads after r7views.js / dashboards.js and replaces their
   workspace + savedqueries views.

   Data: /api/easm/query/* (easm/ui_query.py). A query is {entity, match, conditions[], related[]}; its text form
   (the Advanced editor) is the explorer's key:value language, e.g.
     type:hosts country:IN risk>=80 has:services(port:3389) */
(function () {
  "use strict";
  if (typeof VIEWS === "undefined") return;

  /* ---------------------------------------------------------------- shared */
  const Q = { schema: null };
  const ENT_TONE = { hosts: "bg-accent/10 text-accent", services: "bg-good/10 text-good", certificates: "bg-warn/10 text-warn",
    domains: "bg-info/10 text-info", web: "bg-serious/10 text-serious", findings: "bg-crit/10 text-crit" };
  const ENT_TILE = { hosts: "bg-accent/5 border-accent/25", services: "bg-good/5 border-good/25", certificates: "bg-warn/5 border-warn/25",
    domains: "bg-info/5 border-info/25", web: "bg-serious/5 border-serious/25", findings: "bg-crit/5 border-crit/25" };
  const PAL = ["#2f6bed", "#f28e4e", "#4fb3a9", "#e05252", "#57a6e8", "#7bc96f", "#b07cd8", "#d4a72c", "#8a94a6", "#e57fb0", "#5a67d8", "#3fa34d"];
  const SEVCOL = { critical: "#dc2626", high: "#ea580c", medium: "#d4a72c", low: "#2563eb", info: "#8a94a6" };
  const CHARTS = [["number", "Number", "number-square-one"], ["bar", "Bar", "chart-bar"], ["hbar", "Horizontal bar", "chart-bar-horizontal"],
    ["pie", "Pie", "chart-pie"], ["donut", "Doughnut", "chart-donut"], ["trend", "Trend", "chart-line-up"], ["table", "Table", "table"]];
  const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, x]) => x !== "" && x != null)).toString();
  const inputCls = "h-9 rounded-lg border border-border bg-surface px-2.5 text-[13px] text-fg outline-none focus:border-accent transition-colors";
  const plural2 = (n, one) => `${fmt(n)} ${n === 1 ? one : (one.endsWith("y") ? one.slice(0, -1) + "ies" : one + "s")}`;
  const nounOf = (ent, n) => { const e = entOf(ent); return e ? plural2(n, e.one) : fmt(n); };
  let uid = 0; const nid = (p) => `${p}-${++uid}`;

  async function schema() {
    if (!Q.schema) Q.schema = await api("/query/schema");
    return Q.schema;
  }
  const entOf = (k) => (Q.schema ? Q.schema.entities.find((e) => e.key === k) : null);
  const fieldOf = (ent, f) => { const e = entOf(ent); return e ? e.fields.find((x) => x.key === f) : null; };
  const opLabel = (op) => { const o = Q.schema && Q.schema.ops.find((x) => x.key === op); return o ? o.label : op; };
  const noValue = (op) => op === "not_empty" || op === "empty";
  const FIRST_FIELD = { hosts: "risk", services: "port", certificates: "days_left", domains: "name", web: "tech", findings: "severity" };
  const blankCond = (ent) => {
    const e = entOf(ent); const f = e.fields.find((x) => x.key === FIRST_FIELD[ent]) || e.fields[0];
    const op = { risk: "gte", days_left: "lte", tech: "contains", name: "contains" }[f.key] || f.ops[0];
    return { field: f.key, op, value: f.type === "enum" && f.options ? f.options[0] : "" };
  };
  const clone = (o) => JSON.parse(JSON.stringify(o));

  function sentence(ent, c) {
    const f = fieldOf(ent, c.field); const lab = f ? f.label : c.field;
    if (noValue(c.op)) return `<b class="font-medium text-fg">${esc(lab)}</b> ${esc(opLabel(c.op))}`;
    let v = c.value;
    if (f && f.type === "bool") v = (v === 1 || v === true || v === "true" || v === "1") ? "true" : "false";
    const shown = Array.isArray(v) ? v.join(", ") : String(v ?? "");
    const unit = c.op === "within_days" || c.op === "older_days" ? " days" : "";
    const q = f && (f.type === "num" || f.type === "bool" || unit) ? "" : '"';
    return `<b class="font-medium text-fg">${esc(lab)}</b> <span class="text-muted">${esc(opLabel(c.op))}</span> <span class="font-mono text-[12.5px] text-fg">${q}${esc(shown)}${q}</span>${unit}`;
  }
  /* "type:hosts country:IN" style text, lightly highlighted */
  const hiText = (t) => esc(t || "").replace(/(^|\s)(type|has|has_no)(:)/g, '$1<span class="text-accent">$2</span>$3').replace(/\b(OR|AND)\b/g, '<span class="text-serious font-semibold">$1</span>');

  function sparkSvg(points, w = 96, h = 26) {
    const d = (points || []).map((p) => p.n);
    if (d.length < 2) return `<svg width="${w}" height="${h}" class="text-border"><line x1="0" y1="${h - 2}" x2="${w}" y2="${h - 2}" stroke="currentColor" stroke-dasharray="3 3"/></svg>`;
    const mn = Math.min(...d), mx = Math.max(...d), span = mx - mn || 1;
    const xy = d.map((n, i) => [(i / (d.length - 1)) * (w - 2) + 1, h - 3 - ((n - mn) / span) * (h - 6)]);
    const line = xy.map((p) => p.map((x) => x.toFixed(1)).join(",")).join(" ");
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" class="text-accent" aria-hidden="true"><polygon points="1,${h} ${line} ${w - 1},${h}" fill="currentColor" opacity=".12"/><polyline points="${line}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>`;
  }

  /* cell renderer for result tables */
  function cell(col, v, row, ent) {
    if (v == null || v === "") return `<span class="text-muted">—</span>`;
    if (col.type === "ip") return ipLink(String(v));
    if (col.key === "severity") return badge(String(v));
    if (col.key === "risk") return riskPill(Number(v) || 0);
    if (col.type === "bool") return Number(v) ? `<span class="inline-flex items-center gap-1 text-[12px] text-good">${ph("check-circle", "text-[13px]")}Yes</span>` : `<span class="text-muted text-[12px]">No</span>`;
    if (col.type === "date") return `<span class="tnum whitespace-nowrap" title="${esc(v)}">${esc(dform(v))}</span>`;
    if (col.key === "days_left") return `<span class="tnum ${Number(v) < 0 ? "text-crit font-medium" : Number(v) <= 30 ? "text-warn font-medium" : ""}">${fmt(Number(v))}</span>`;
    if (col.key === "port") return `<span class="tnum font-mono text-[12.5px]">${esc(v)}</span>`;
    if (col.type === "num") return `<span class="tnum">${esc(typeof v === "number" ? (Number.isInteger(v) ? fmt(v) : v.toFixed(2)) : v)}</span>`;
    if (col.key === "tech" || col.key === "missing_headers") { const a = jparseArr(v); return a ? a.slice(0, 4).map((x) => chip(x)).join("") + (a.length > 4 ? `<span class="text-[11px] text-muted">+${a.length - 4}</span>` : "") : esc(v); }
    if (col.key === "url") return `<span class="font-mono text-[12px] break-all">${esc(v)}</span>`;
    if (ent === "domains" && col.key === "name") return `<span class="font-medium text-fg">${esc(v)}</span>`;
    return `<span class="${String(v).length > 60 ? "break-all" : ""}">${esc(v)}</span>`;
  }
  function jparseArr(v) { try { const a = JSON.parse(v); return Array.isArray(a) ? a : null; } catch (e) { return null; } }

  /* ---------------------------------------------------------------- charts */
  function destroyChart(id) { if (state.charts[id]) { try { state.charts[id].destroy(); } catch (e) { /* gone */ } delete state.charts[id]; } }
  const isDark = () => document.documentElement.classList.contains("dark");
  function tableHtml(cols, rows, ent) {
    return `<div class="overflow-auto h-full"><table data-native-filters="1" class="w-full text-[12.5px]"><thead><tr class="text-left text-muted border-b border-border">${cols.map((c) => `<th class="px-2 py-1.5 font-medium whitespace-nowrap">${esc(c.label)}</th>`).join("")}</tr></thead>
      <tbody>${rows.length ? rows.map((r) => `<tr class="border-b border-border/60 last:border-0">${cols.map((c) => `<td class="px-2 py-1.5 align-top">${cell(c, r[c.key], r, ent)}</td>`).join("")}</tr>`).join("") : `<tr><td colspan="${cols.length}" class="px-2 py-6 text-center text-muted">No matching records.</td></tr>`}</tbody></table></div>`;
  }
  /* paint chart data `d` (from /query/widget-data) into host `el`; returns nothing */
  function paintChart(host, d, opts = {}) {
    const h = opts.height || 220;
    if (d.error) { host.innerHTML = `<div class="h-full min-h-[120px] grid place-items-center text-[12.5px] text-crit text-center px-3">${esc(d.error)}</div>`; return; }
    if (d.chart === "number") {
      host.innerHTML = `<div class="h-full flex flex-col justify-center" style="min-height:${Math.min(h, 140)}px"><div class="text-[44px] leading-none font-semibold tnum tracking-tight text-fg">${fmt(d.total)}</div>
        <div class="text-[12.5px] text-muted mt-2">${esc(nounOf(d.entity, d.total).replace(/^[\d,.\s]+/, ""))} match</div></div>`;
      return;
    }
    if (d.chart === "table") { host.innerHTML = `<div style="height:${h}px">${tableHtml(d.columns || [], d.rows || [], d.entity)}</div>`; return; }
    const id = nid("qc");
    const items = (d.items || []).filter((x) => !(x.other && (d.chart === "bar" || d.chart === "hbar")));   // "Other" would dwarf every bar
    if (d.chart !== "trend" && !items.length) { host.innerHTML = `<div class="grid place-items-center text-[12.5px] text-muted" style="height:${h}px">No matching records.</div>`; return; }
    if (d.chart === "trend" && !(d.points || []).length) { host.innerHTML = `<div class="grid place-items-center text-[12.5px] text-muted" style="height:${h}px">No history yet.</div>`; return; }
    host.innerHTML = `<div class="relative" style="height:${h}px"><canvas id="${id}" role="img" aria-label="${esc(d.chart)} chart"></canvas></div>`;
    const colorFor = (it, i) => (d.group === "severity" && SEVCOL[String(it.value || "").toLowerCase()]) || (it.other ? "#b8bcc4" : PAL[i % PAL.length]);
    if (d.chart === "pie" || d.chart === "donut") {
      doughnut(id, items.map((x) => x.label), items.map((x) => x.n), items.map(colorFor), { cutout: d.chart === "pie" ? "0%" : "64%", legend: opts.legend !== false });
      return;
    }
    if (d.chart === "bar" || d.chart === "hbar") {
      const horiz = d.chart === "hbar";
      chart(id, "bar", { labels: items.map((x) => x.label), datasets: [{ label: d.entity_label, data: items.map((x) => x.n), backgroundColor: items.map(colorFor), borderRadius: 4, maxBarThickness: horiz ? 18 : 42 }] },
        { indexAxis: horiz ? "y" : "x", plugins: { legend: { display: false } },
          scales: { x: { ticks: { color: "#77828f", font: { size: 11 } }, grid: { display: horiz, color: isDark() ? "#2a313b" : "#eaeef4" }, border: { display: false } },
                    y: { ticks: { color: "#77828f", font: { size: 11 }, autoSkip: false }, grid: { display: !horiz, color: isDark() ? "#2a313b" : "#eaeef4" }, border: { display: false } } } });
      return;
    }
    const pts = d.points || [];
    chart(id, "line", { labels: pts.map((p) => dshort(p.day)), datasets: [{ label: d.entity_label, data: pts.map((p) => p.n), borderColor: "#2f6bed", backgroundColor: "rgba(47,107,237,.12)", fill: true, tension: .3, pointRadius: pts.length > 40 ? 0 : 2, borderWidth: 1.8 }] },
      { plugins: { legend: { display: false } }, scales: { x: { ticks: { color: "#77828f", font: { size: 11 }, maxTicksLimit: 8 }, grid: { display: false }, border: { display: false } }, y: { ticks: { color: "#77828f", font: { size: 11 } }, grid: { color: isDark() ? "#2a313b" : "#eaeef4" }, border: { display: false } } } });
  }

  /* ---------------------------------------------------------------- built-in widgets */
  function hygieneHtml(d) {
    const rows = d.rows || [];
    const th = (t, r) => `<th class="px-3 py-2 font-medium text-center whitespace-nowrap ${r ? "" : "text-left"}">${t}</th>`;
    return `<div class="overflow-auto border border-border rounded-lg"><table data-native-filters="1" class="w-full text-[12.5px]"><thead class="bg-surface2"><tr class="text-fg2 border-b border-border">
      ${th("Dataset")}${th("Source")}${th("Total records", 1)}${th("Unique records", 1)}${th("Duplicate records", 1)}${th("Duplicate %", 1)}${th("Active 30 days", 1)}${th("Active %", 1)}${th("Older than 30 days", 1)}</tr></thead>
      <tbody>${rows.length ? rows.map((r) => `<tr class="border-b border-border/70 last:border-0">
        <td class="px-3 py-1.5 font-medium text-fg whitespace-nowrap">${esc(r.dataset)}</td><td class="px-3 py-1.5 text-fg2">${esc(r.source || "—")}</td>
        <td class="px-3 py-1.5 text-center tnum">${fmt(r.total)}</td><td class="px-3 py-1.5 text-center tnum">${fmt(r.unique)}</td>
        <td class="px-3 py-1.5 text-center tnum ${r.duplicates ? "text-warn font-medium" : ""}">${fmt(r.duplicates)}</td><td class="px-3 py-1.5 text-center tnum">${r.duplicate_pct}%</td>
        <td class="px-3 py-1.5 text-center tnum">${fmt(r.active)}</td><td class="px-3 py-1.5 text-center tnum ${r.active_pct < 50 ? "text-warn" : ""}">${r.active_pct}%</td>
        <td class="px-3 py-1.5 text-center tnum ${r.older ? "text-fg" : "text-muted"}">${fmt(r.older)}</td></tr>`).join("") : `<tr><td colspan="9" class="px-3 py-8 text-center text-muted">No records yet — run a scan.</td></tr>`}</tbody></table></div>
      <div class="text-[11.5px] text-muted mt-2">System execution · updated ${esc(new Date(tsDate(d.generated_at)).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))} · unique = one address, address:port, URL, certificate serial, domain name or finding on a port</div>`;
  }
  function slaHtml(d, ids) {
    const sev = (d.by_severity || []).filter((b) => b.open);
    const pct = d.within_sla_pct;
    return `<div class="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div class="lg:col-span-3 flex flex-col"><div class="text-[12.5px] font-medium text-fg2 mb-1">Within SLA — open findings</div>
        <div class="relative" style="height:190px"><canvas id="${ids[0]}"></canvas>
          <div class="absolute inset-0 grid place-items-center pointer-events-none"><div class="text-center"><div class="text-[26px] font-semibold tnum leading-none ${pct >= 80 ? "text-good" : pct >= 50 ? "text-warn" : "text-crit"}">${pct}%</div><div class="text-[11px] text-muted mt-1">${fmt(d.open - d.overdue)} of ${fmt(d.open)}</div></div></div></div></div>
      <div class="lg:col-span-5 flex flex-col"><div class="text-[12.5px] font-medium text-fg2 mb-1">Compliant vs NOT compliant by severity</div><div class="relative" style="height:190px"><canvas id="${ids[1]}"></canvas></div></div>
      <div class="lg:col-span-4 flex flex-col min-w-0"><div class="text-[12.5px] font-medium text-fg2 mb-1">Top findings NOT compliant</div>
        ${(d.top_overdue || []).length ? `<div class="space-y-1.5 overflow-hidden">${d.top_overdue.slice(0, 7).map((t) => { const mx = d.top_overdue[0].n || 1; return `<a href="#vulns?q=${encodeURIComponent(t.vuln_id)}" class="block group"><div class="flex items-center justify-between gap-2 text-[12px]"><span class="font-mono truncate text-fg group-hover:text-accent" title="${esc(t.name)}">${esc(t.vuln_id)}</span><span class="tnum text-fg2">${fmt(t.n)}</span></div>
          <div class="h-1.5 rounded-full bg-surface2 mt-0.5"><div class="h-1.5 rounded-full bg-crit/80" style="width:${Math.max(4, Math.round(t.n / mx * 100))}%"></div></div></a>`; }).join("")}</div>` : `<div class="text-[12.5px] text-muted py-6">Every open finding is within its SLA.</div>`}</div></div>
      <div class="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-muted">${sev.map((b) => `<span><span class="capitalize">${esc(b.severity)}</span> ${b.sla_days ? `SLA ${fmt(b.sla_days)} d · <span class="tnum">${b.compliant_pct}%</span> compliant` : "no SLA"}</span>`).join("")}</div>`;
  }
  function slaAfter(d, ids) {
    doughnut(ids[0], ["Within SLA", "Past due"], [d.open - d.overdue, d.overdue], ["#3fa34d", "#e05252"], { cutout: "72%", legend: false });
    const sev = (d.by_severity || []).filter((b) => b.open);
    chart(ids[1], "bar", { labels: sev.map((b) => b.severity[0].toUpperCase() + b.severity.slice(1)),
      datasets: [{ label: "Compliant", data: sev.map((b) => b.compliant), backgroundColor: "#4fb3a9", borderRadius: 4, maxBarThickness: 30 },
                 { label: "NOT compliant", data: sev.map((b) => b.overdue), backgroundColor: "#e05252", borderRadius: 4, maxBarThickness: 30 }] },
      { plugins: { legend: { position: "bottom", labels: { boxWidth: 8, boxHeight: 8, usePointStyle: true, pointStyle: "circle", font: { size: 11 } } } } });
  }
  async function paintBuiltin(host, which, height) {
    host.innerHTML = `<div class="skel" style="height:${height || 200}px"></div>`;
    try {
      const d = await api(`/query/builtin/${which}`);
      if (!host.isConnected) return;
      if (which === "hygiene") { host.innerHTML = `<div style="max-height:${(height || 260) + 40}px" class="overflow-auto">${hygieneHtml(d)}</div>`; return; }
      const ids = [nid("sla"), nid("sla")];
      host.innerHTML = slaHtml(d, ids); slaAfter(d, ids);
    } catch (e) { host.innerHTML = `<div class="text-[12.5px] text-crit py-6 text-center">${esc(e.message)}</div>`; }
  }

  /* ---------------------------------------------------------------- query builder (route "workspace") */
  const WS_KEY = "aether.qb.v1";
  function newQuery(ent) { return { entity: ent, match: "all", conditions: [], related: [] }; }

  async function workspaceView(v) {
    await schema();
    if (viewStale(v)) return;
    const rq = state.routeQuery || {};
    const st = state.qb = state.qb || store.get(WS_KEY, null) || { query: null, name: "", savedId: null, advanced: false, text: "", cols: null, sort: null, dir: null, page: 1 };
    if (rq.saved) { try { const s = (await api("/query/saved?trends=0")).rows.find((x) => String(x.id) === String(rq.saved)); if (s && s.query) Object.assign(st, { query: s.query, name: s.name, savedId: s.id, advanced: false, cols: null, sort: null, page: 1 }); } catch (e) { /* stays */ } }
    if (rq.text) Object.assign(st, { advanced: true, text: rq.text, query: null, savedId: null, name: "" });
    if (rq.type && entOf(rq.type)) { Object.assign(st, { query: newQuery(rq.type), name: "", savedId: null, advanced: false, cols: null, sort: null, page: 1 }); st.query.conditions.push(Object.assign(blankCond(rq.type), { _edit: 1 })); }
    if (viewStale(v)) return;
    const persist = () => store.set(WS_KEY, { query: st.query, name: st.name, savedId: st.savedId, advanced: st.advanced, text: st.text, cols: st.cols, sort: st.sort, dir: st.dir, page: 1 });

    v.innerHTML = `<div class="anim space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative flex items-stretch rounded-lg border border-border bg-surface overflow-visible" id="qb-sqwrap">
          <button id="qb-sq" type="button" class="h-9 pl-3 pr-2.5 inline-flex items-center gap-1.5 text-[13px] font-medium text-fg hover:bg-surface2 rounded-l-lg" aria-haspopup="dialog">Saved Queries ${ph("caret-down", "text-[12px] text-muted")}</button>
          <button id="qb-bm" type="button" title="Save this query" class="h-9 w-9 grid place-items-center border-l border-border text-muted hover:text-accent hover:bg-surface2 rounded-r-lg">${ph(st.savedId ? "bookmark-simple-fill" : "bookmark-simple", "text-[15px]")}</button>
          <div id="qb-sqpop" class="hidden absolute left-0 top-[calc(100%+6px)] z-40 w-[min(520px,92vw)] card shadow-xl overflow-hidden"></div></div>
        <label class="relative flex-1 min-w-[200px] max-w-[460px]"><span class="absolute left-3 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span>
          <input id="qb-find" class="${inputCls} w-full pl-8" placeholder="Search types or saved queries" autocomplete="off"/>
          <div id="qb-findpop" class="hidden absolute left-0 right-0 top-[calc(100%+6px)] z-40 card shadow-xl max-h-[340px] overflow-auto"></div></label>
        <div class="ml-auto flex items-center gap-2">
          <a href="#widgets" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("squares-four", "text-[14px]")}<span class="hidden sm:inline">Widgets</span></a>
          <button id="qb-clear" class="btn btn-ghost h-9 px-3">Clear workspace</button>
          <button id="qb-new" class="btn btn-accent h-9 px-3 inline-flex items-center gap-1.5">${ph("plus", "text-[14px]")}Query</button></div></div>
      <div id="qb-main"></div></div>`;
    const main = $("#qb-main", v);

    /* ------- type picker (nothing on the workspace yet) */
    async function picker() {
      main.innerHTML = `<div class="card p-4 sm:p-5"><div class="text-[15px] font-semibold text-fg">Start a query</div><div class="text-[12.5px] text-muted mt-0.5">Pick the record type to query. Conditions, related records and columns come next.</div>
        <div id="qb-tiles" class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 mt-4">${Q.schema.entities.map(() => `<div class="skel h-[120px]"></div>`).join("")}</div>
        <div class="mt-5 text-[12.5px] font-medium text-fg2">Examples</div>
        <div class="mt-2 grid md:grid-cols-2 gap-2">${EXAMPLES.map((x, i) => `<button data-ex="${i}" class="text-left rounded-lg border border-border px-3 py-2.5 hover:border-accent hover:bg-accent/5 transition-colors">
          <div class="text-[13px] font-medium text-fg">${esc(x[0])}</div><div class="font-mono text-[11.5px] text-muted mt-0.5 break-all">${hiText(x[1])}</div></button>`).join("")}</div></div>`;
      main.querySelectorAll("[data-ex]").forEach((b) => b.onclick = async () => {
        try { const r = await api("/query/run?" + qs({ text: EXAMPLES[+b.dataset.ex][1], size: 0 })); Object.assign(st, { query: r.query, name: EXAMPLES[+b.dataset.ex][0], savedId: null, advanced: false, cols: null, sort: null, page: 1 }); persist(); draw(); }
        catch (e) { toast(e.message, true); }
      });
      try {
        const c = await api("/query/counts");
        if (viewStale(v) || !$("#qb-tiles", v)) return;
        $("#qb-tiles", v).innerHTML = c.entities.map((e) => `<button data-pick="${e.key}" class="text-left rounded-xl border ${ENT_TILE[e.key] || "border-border"} p-3.5 min-h-[120px] flex flex-col justify-between hover:shadow-md transition-shadow">
          <span class="grid place-items-center size-8 rounded-lg ${ENT_TONE[e.key] || ""}">${ph(e.icon, "text-[17px]")}</span>
          <span><span class="block text-[26px] font-semibold tnum leading-none text-fg">${fmt(e.n)}</span><span class="block text-[12.5px] text-fg2 mt-1">${esc(e.label)}</span></span></button>`).join("");
        $("#qb-tiles", v).querySelectorAll("[data-pick]").forEach((b) => b.onclick = () => { Object.assign(st, { query: newQuery(b.dataset.pick), name: "", savedId: null, advanced: false, cols: null, sort: null, page: 1 }); st.query.conditions.push(Object.assign(blankCond(b.dataset.pick), { _edit: 1 })); persist(); draw(); });
      } catch (e) { /* tiles stay as skeletons */ }
    }

    /* ------- the builder */
    let runTimer = null, lastRes = null;
    function draw() {
      if (!st.query && !st.advanced) { picker(); return; }
      const q = st.query || newQuery("hosts");
      const e = entOf(q.entity);
      main.innerHTML = `<div class="card overflow-hidden">
        <div class="px-3 sm:px-4 py-2.5 border-b border-border flex flex-wrap items-center gap-2">
          <button id="qb-back" title="Back to the type picker" class="size-8 grid place-items-center rounded-md text-muted hover:bg-surface2 hover:text-fg">${ph("arrow-left", "text-[16px]")}</button>
          <span class="size-1.5 rounded-full ${st.savedId ? "bg-good" : "bg-warn"}" title="${st.savedId ? "Saved" : "Not saved"}"></span>
          <input id="qb-name" value="${esc(st.name || "")}" placeholder="Untitled query" class="min-w-0 flex-1 sm:flex-none sm:w-[340px] h-8 bg-transparent text-[15px] font-semibold text-fg outline-none border-b border-transparent focus:border-accent"/>
          <button id="qb-adv" class="btn h-8 px-2.5 inline-flex items-center gap-1.5 border ${st.advanced ? "bg-fg text-surface border-fg" : "btn-ghost"}" aria-pressed="${st.advanced}">${ph("code", "text-[14px]")}Advanced query</button>
          <div class="ml-auto flex items-center gap-2">
            <span id="qb-count" class="text-[12.5px] text-muted tnum" aria-live="polite"></span>
            <button id="qb-save" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph("floppy-disk", "text-[14px]")}${st.savedId ? "Save" : "Save as"}</button>
            <button id="qb-widget" class="btn btn-ghost h-8 px-3 hidden md:inline-flex items-center gap-1.5" title="Chart this query">${ph("chart-pie-slice", "text-[14px]")}Widget</button>
            <button id="qb-run" title="Run (Ctrl+Enter)" class="size-8 grid place-items-center rounded-md btn-accent">${ph("play-fill", "text-[14px]")}</button></div></div>
        <div class="grid lg:grid-cols-12">
          <div id="qb-left" class="lg:col-span-7 xl:col-span-8 p-3 sm:p-4 min-w-0 lg:border-r border-border bg-bg/40"></div>
          <div id="qb-right" class="lg:col-span-5 xl:col-span-4 p-3 sm:p-4 border-t lg:border-t-0 border-border min-w-0"></div></div>
        <div id="qb-res" class="border-t border-border"></div></div>`;
      $("#qb-back", v).onclick = () => { st.query = null; st.advanced = false; st.savedId = null; st.name = ""; persist(); draw(); };
      $("#qb-name", v).oninput = (ev) => { st.name = ev.target.value; persist(); };
      $("#qb-adv", v).onclick = toggleAdvanced;
      $("#qb-run", v).onclick = () => runNow();
      $("#qb-save", v).onclick = saveDialog;
      $("#qb-widget", v).onclick = () => { if (!st.query) return; openEditor({ title: st.name || `${e ? e.label : "Records"} by …`, chart: "bar", source: st.savedId ? { saved: st.savedId } : { query: cleanQuery(st.query) } }); };
      if (st.advanced) drawAdvanced(); else drawVisual();
      drawRight();
      schedule(0);
    }

    const valid = (c) => noValue(c.op) || (Array.isArray(c.value) ? c.value.length : String(c.value ?? "").trim() !== "");
    function cleanQuery(q) {   // drop conditions still missing a value, so the live count runs while one is being typed
      const s = (g) => ({ match: g.match, conditions: g.conditions.map((c) => c.conditions ? s(c) : (valid(c) ? { field: c.field, op: c.op, value: c.value } : null)).filter((c) => c && (!c.conditions || c.conditions.length)) });
      return Object.assign({ entity: q.entity }, s(q), { related: (q.related || []).map((r) => Object.assign({ mode: r.mode, entity: r.entity }, s(r))) });
    }

    /* the visual side: a node card per record type, condition rows with an ALL / ANY bracket (p-030 / p-031) */
    function groupHtml(ent, g, path, depth) {
      const rows = g.conditions.map((c, i) => {
        const p = path.concat(i);
        if (c.conditions) return `<div class="rounded-lg border border-dashed border-borderStrong/70 bg-surface p-2">${groupHtml(ent, c, p, depth + 1)}
          <div class="flex justify-end"><button data-act="delgrp" data-path="${p.join(".")}" class="text-[11.5px] text-muted hover:text-crit">Remove group</button></div></div>`;
        if (c._edit) return condEditor(ent, c, p);
        return `<div class="group flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-surface2 cursor-pointer" data-act="edit" data-path="${p.join(".")}" tabindex="0" role="button" aria-label="Edit condition">
          <span class="grid place-items-center size-6 rounded-full bg-surface2 border border-border text-muted shrink-0">${ph("funnel-simple", "text-[12px]")}</span>
          <span class="text-[13px] text-fg2 min-w-0 break-words">${sentence(ent, c)}</span>
          <button data-act="del" data-path="${p.join(".")}" class="ml-auto opacity-0 group-hover:opacity-100 focus:opacity-100 size-6 grid place-items-center rounded text-muted hover:text-crit" aria-label="Remove condition">${ph("x", "text-[13px]")}</button></div>`;
      }).join("");
      const many = g.conditions.length > 1;
      const bracket = many ? `<button data-act="match" data-path="${path.join(".")}" title="Click to switch between ALL and ANY" class="shrink-0 w-6 self-stretch flex flex-col items-center py-1 text-[10px] font-bold tracking-[.2em] text-fg2 hover:text-accent">
          <span class="w-3 h-2.5 ml-1.5 border-l-2 border-t-2 border-current"></span><span class="flex-1 flex flex-col items-center justify-center leading-[1.15] gap-0.5">${(g.match === "any" ? "ANY" : "ALL").split("").map((ch) => `<span>${ch}</span>`).join("")}</span><span class="w-3 h-2.5 ml-1.5 border-l-2 border-b-2 border-current"></span></button>` : "";
      return `<div class="flex gap-1.5">${bracket}<div class="flex-1 min-w-0 space-y-1">${rows || `<div class="text-[12.5px] text-muted px-2 py-1.5">No conditions — every ${esc((entOf(ent) || {}).one || "record")} matches.</div>`}
        <div class="flex items-center gap-3 px-1 pt-1"><button data-act="addc" data-path="${path.join(".")}" class="text-[12.5px] font-medium text-accent hover:underline inline-flex items-center gap-1">${ph("plus", "text-[12px]")}Condition</button>
        ${depth < 2 ? `<button data-act="addg" data-path="${path.join(".")}" class="text-[12.5px] font-medium text-fg2 hover:text-accent inline-flex items-center gap-1">${ph("brackets-round", "text-[12px]")}Group</button>` : ""}</div></div></div>`;
    }
    function condEditor(ent, c, p) {
      const e = entOf(ent); const f = fieldOf(ent, c.field) || e.fields[0];
      const lid = nid("dl");
      const val = Array.isArray(c.value) ? c.value.join(", ") : (c.value ?? "");
      let valInput;
      if (noValue(c.op)) valInput = "";
      else if (f.type === "bool") valInput = `<select data-cv class="${inputCls}"><option value="true" ${String(val) !== "false" && String(val) !== "0" ? "selected" : ""}>true</option><option value="false" ${String(val) === "false" || String(val) === "0" ? "selected" : ""}>false</option></select>`;
      else if (f.type === "enum" && c.op !== "in") valInput = `<select data-cv class="${inputCls}">${(f.options || []).map((o) => `<option ${String(val).toLowerCase() === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`;
      else valInput = `<input data-cv value="${esc(val)}" list="${lid}" placeholder="${c.op === "in" ? "a, b, c" : (c.op.endsWith("_days") ? "days" : f.type === "num" ? "number" : "value")}" class="${inputCls} flex-1 min-w-[120px]" ${f.type === "num" || c.op.endsWith("_days") ? 'inputmode="decimal"' : ""}/><datalist id="${lid}"></datalist>`;
      return `<div class="rounded-lg border border-accent/40 bg-surface p-2 flex flex-wrap items-center gap-1.5" data-editor="${p.join(".")}">
        <select data-cf class="${inputCls} max-w-[190px]" aria-label="Property">${e.fields.map((x) => `<option value="${x.key}" ${x.key === f.key ? "selected" : ""}>${esc(x.label)}</option>`).join("")}</select>
        <select data-co class="${inputCls} max-w-[170px]" aria-label="Operator">${f.ops.map((o) => `<option value="${o}" ${o === c.op ? "selected" : ""}>${esc(opLabel(o))}</option>`).join("")}</select>
        ${valInput}
        <button data-act="ok" data-path="${p.join(".")}" class="btn btn-accent h-9 px-3">Done</button>
        <button data-act="del" data-path="${p.join(".")}" class="size-9 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-surface2" aria-label="Remove condition">${ph("trash", "text-[14px]")}</button></div>`;
    }
    function nodeCard(ent, g, path, letter, isRel) {
      const e = entOf(ent);
      return `<div class="rounded-xl border border-border bg-surface shadow-sm">
        <div class="flex items-center gap-2 px-3 py-2 border-b border-border">
          <span class="grid place-items-center size-7 rounded-full ${ENT_TONE[ent] || ""}">${ph(e.icon, "text-[15px]")}</span>
          <span class="text-[13.5px] font-semibold text-fg"><span class="text-muted font-normal">${letter}:</span>${esc(e.label)}</span>
          ${isRel ? "" : `<select data-act="entity" class="ml-2 h-7 rounded-md border border-border bg-surface px-1.5 text-[12px] text-fg2" aria-label="Record type">${Q.schema.entities.map((x) => `<option value="${x.key}" ${x.key === ent ? "selected" : ""}>${esc(x.label)}</option>`).join("")}</select>`}
          ${isRel ? `<button data-act="delrel" data-path="${path.join(".")}" class="ml-auto size-7 grid place-items-center rounded text-muted hover:text-crit hover:bg-surface2" aria-label="Remove related step">${ph("trash", "text-[14px]")}</button>` : ""}</div>
        <div class="p-2">${groupHtml(ent, g, path, 0)}</div></div>`;
    }
    function drawVisual() {
      const q = st.query; const left = $("#qb-left", v);
      const letters = "abcdefgh";
      left.innerHTML = `<div class="max-w-[760px]">${nodeCard(q.entity, q, ["m"], "a", false)}
        ${q.related.map((r, i) => `<div class="flex items-center gap-2 pl-6 py-1.5"><span class="w-px h-6 bg-borderStrong"></span>
            <select data-act="mode" data-i="${i}" class="h-7 rounded-md border border-border bg-surface px-1.5 text-[11.5px] font-semibold tracking-wide text-fg2" aria-label="Relationship">
              <option value="has" ${r.mode === "has" ? "selected" : ""}>THAT HAS</option><option value="has_no" ${r.mode === "has_no" ? "selected" : ""}>THAT HAS NO</option></select>
            <span class="text-[11.5px] text-muted">${PORT_LEVEL.includes(q.entity) && PORT_LEVEL.includes(r.entity) ? "on the same address and port" : q.entity === "domains" ? "at one of its addresses" : r.entity === "domains" ? "pointing at this address" : "on the same address"}</span></div>
          ${nodeCard(r.entity, r, ["r", i], letters[i + 1], true)}`).join("")}
        <div class="relative mt-3"><button id="qb-addrel" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("tree-structure", "text-[14px]")}Related records</button>
          <div id="qb-relpop" class="hidden absolute left-0 top-[calc(100%+6px)] z-30 card shadow-xl p-1.5 w-[260px]">${Q.schema.entities.filter((x) => x.key !== q.entity).map((x) => `<button data-rel="${x.key}" class="w-full text-left flex items-center gap-2 px-2.5 py-2 rounded-md hover:bg-surface2 text-[13px]"><span class="grid place-items-center size-6 rounded-full ${ENT_TONE[x.key]}">${ph(x.icon, "text-[13px]")}</span>that has ${esc(x.label.toLowerCase())}</button>`).join("")}</div></div></div>`;
      const pop = $("#qb-relpop", v);
      $("#qb-addrel", v).onclick = (ev) => { ev.stopPropagation(); pop.classList.toggle("hidden"); };
      pop.querySelectorAll("[data-rel]").forEach((b) => b.onclick = () => { const ent = b.dataset.rel; q.related.push({ mode: "has", entity: ent, match: "all", conditions: [Object.assign(blankCond(ent), { _edit: 1 })] }); persist(); drawVisual(); schedule(); });
      wireEditors(left);
    }
    function groupAt(path) {
      // path: ["m", i, j...] or ["r", k, i, j...]
      const q = st.query; let g, rest;
      if (path[0] === "r") { g = q.related[+path[1]]; rest = path.slice(2); } else { g = q; rest = path.slice(1); }
      for (const i of rest) g = g.conditions[+i];
      return g;
    }
    const entAt = (path) => (path[0] === "r" ? st.query.related[+path[1]].entity : st.query.entity);
    const parentOf = (path) => groupAt(path.slice(0, -1));
    function wireEditors(left) {
      left.onclick = (ev) => {
        const b = ev.target.closest("[data-act]"); if (!b || !left.contains(b)) return;
        const act = b.dataset.act; if (act === "entity" || act === "mode") return;
        const path = (b.dataset.path || "").split(".").filter((x) => x !== "");
        ev.stopPropagation();
        if (act === "edit") { const c = groupAt(path); c._edit = 1; drawVisual(); focusEditor(path); return; }
        if (act === "del") { const pg = parentOf(path); pg.conditions.splice(+path[path.length - 1], 1); persist(); drawVisual(); schedule(); return; }
        if (act === "delgrp") { const pg = parentOf(path); pg.conditions.splice(+path[path.length - 1], 1); persist(); drawVisual(); schedule(); return; }
        if (act === "delrel") { st.query.related.splice(+path[1], 1); persist(); drawVisual(); schedule(); return; }
        if (act === "match") { const g = groupAt(path); g.match = g.match === "any" ? "all" : "any"; persist(); drawVisual(); schedule(); return; }
        if (act === "addc") { const g = groupAt(path); closeEdits(); g.conditions.push(Object.assign(blankCond(entAt(path)), { _edit: 1 })); drawVisual(); focusEditor(path.concat(g.conditions.length - 1)); return; }
        if (act === "addg") { const g = groupAt(path); closeEdits(); g.conditions.push({ match: "any", conditions: [Object.assign(blankCond(entAt(path)), { _edit: 1 })] }); drawVisual(); return; }
        if (act === "ok") { commit(path); return; }
      };
      left.onkeydown = (ev) => {
        if (ev.key === "Enter" && ev.target.closest("[data-editor]")) { ev.preventDefault(); commit(ev.target.closest("[data-editor]").dataset.editor.split(".")); }
        else if (ev.key === "Enter" && ev.target.matches("[data-act=edit]")) ev.target.click();
      };
      left.onchange = (ev) => {
        const t = ev.target;
        if (t.matches("[data-act=entity]")) { const ent = t.value; Object.assign(st, { query: newQuery(ent), cols: null, sort: null, page: 1 }); st.query.conditions.push(Object.assign(blankCond(ent), { _edit: 1 })); persist(); draw(); return; }
        if (t.matches("[data-act=mode]")) { st.query.related[+t.dataset.i].mode = t.value; persist(); schedule(); return; }
        const ed = t.closest("[data-editor]"); if (!ed) return;
        const path = ed.dataset.editor.split("."); const c = groupAt(path); const ent = entAt(path);
        if (t.matches("[data-cf]")) { const f = fieldOf(ent, t.value); c.field = f.key; c.op = f.ops.includes(c.op) ? c.op : f.ops[0]; c.value = f.type === "bool" ? "true" : (f.type === "enum" && f.options ? f.options[0] : ""); drawVisual(); focusEditor(path); }
        else if (t.matches("[data-co]")) { const keepVal = c.value; c.op = t.value; if (c.op === "in" && !Array.isArray(keepVal)) c.value = keepVal; drawVisual(); focusEditor(path); }
        else if (t.matches("[data-cv]")) { c.value = t.value; persist(); schedule(); }
      };
      left.oninput = (ev) => {
        const t = ev.target; if (!t.matches("[data-cv]")) return;
        const ed = t.closest("[data-editor]"); const path = ed.dataset.editor.split("."); const c = groupAt(path);
        c.value = t.value; schedule(450); suggest(t, entAt(path), c.field);
      };
    }
    function closeEdits() {
      const walk = (g) => g.conditions.forEach((c) => { if (c.conditions) walk(c); else if (c._edit && valid(c)) delete c._edit; });
      walk(st.query); st.query.related.forEach(walk);
    }
    function commit(path) {
      const c = groupAt(path); const ed = $(`[data-editor="${path.join(".")}"]`, v);
      const inp = ed && ed.querySelector("[data-cv]"); if (inp) c.value = inp.value;
      const f = fieldOf(entAt(path), c.field);
      if (c.op === "in" && typeof c.value === "string") c.value = c.value.split(",").map((x) => x.trim()).filter(Boolean);
      if (!valid(c)) { toast(`${f ? f.label : "This property"} needs a value`, true); inp && inp.focus(); return; }
      delete c._edit; persist(); drawVisual(); schedule(0);
    }
    function focusEditor(path) { setTimeout(() => { const ed = $(`[data-editor="${path.join(".")}"]`, v); const i = ed && (ed.querySelector("[data-cv]") || ed.querySelector("[data-cf]")); if (i) i.focus(); }, 0); }
    const sugCache = {};
    async function suggest(inp, ent, field) {
      const dl = inp.list; if (!dl) return;
      const key = `${ent}|${field}|${inp.value.slice(0, 20)}`;
      try {
        const r = sugCache[key] || (sugCache[key] = await api("/query/values?" + qs({ entity: ent, field, q: inp.value.slice(0, 40) })));
        dl.innerHTML = r.values.map((x) => `<option value="${esc(x.value)}">${x.n != null ? esc(fmt(x.n)) : ""}</option>`).join("");
      } catch (e) { /* no suggestions */ }
    }

    /* the Advanced side: the same query as text (p-027) */
    function drawAdvanced() {
      const left = $("#qb-left", v);
      left.innerHTML = `<div class="rounded-xl overflow-hidden border border-[#2a2f38]" style="background:#12151b">
          <div class="px-3 py-2 flex items-center gap-2 border-b border-[#2a2f38] text-[12px]" style="color:#9aa4b2">${ph("code", "text-[14px]")}Advanced query · key:value<span class="ml-auto">Ctrl+Enter runs</span></div>
          <textarea id="qb-text" spellcheck="false" rows="5" class="w-full p-3.5 outline-none bg-transparent resize-y" style="color:#e8edf5;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:13px;line-height:1.65;min-height:120px">${esc(st.text || (lastRes && lastRes.text) || "")}</textarea>
          <div id="qb-texterr" class="hidden px-3.5 pb-3 text-[12.5px]" style="color:#ff8a8a"></div></div>
        <details open class="mt-3 text-[12.5px] text-fg2"><summary class="cursor-pointer text-muted hover:text-fg">Syntax</summary>
          <div class="mt-2 grid sm:grid-cols-2 gap-x-6 gap-y-1 font-mono text-[11.5px]">
            ${[["type:hosts", "record type (hosts, services, certificates, domains, web, findings)"], ["country:IN", "is"], ["product~nginx", "contains"], ["hostname^vpn", "starts with"], ["risk>=80", "greater / less than (> >= < <=)"], ["port:[22,3389]", "any of"], ["tags:*  /  -tags:*", "has a value / is empty"], ["last_seen<7d", "within the last 7 days"], ["-service:http", "is not"], ["(a OR b)", "either — group with brackets"], ["has:services(port:3389)", "a related record (has_no: for none)"]].map(([a, b]) => `<div><span class="text-fg">${esc(a)}</span> <span class="font-sans text-muted">${esc(b)}</span></div>`).join("")}</div></details>`;
      const ta = $("#qb-text", v);
      ta.oninput = () => { st.text = ta.value; persist(); schedule(700); };
      ta.onkeydown = (ev) => { if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); runNow(); } };
    }
    async function toggleAdvanced() {
      if (!st.advanced) {
        st.text = st.query ? (lastRes && lastRes.text) || "" : st.text;
        if (st.query) { try { st.text = (await api("/query/run?" + qs({ q: JSON.stringify(cleanQuery(st.query)), size: 0 }))).text; } catch (e) { /* keep */ } }
        st.advanced = true; persist(); draw(); return;
      }
      try {
        const r = await api("/query/run?" + qs({ text: $("#qb-text", v).value, size: 0 }));
        Object.assign(st, { query: r.query, advanced: false, text: r.text }); persist(); draw();
      } catch (e) { const er = $("#qb-texterr", v); if (er) { er.textContent = e.message; er.classList.remove("hidden"); } }
    }

    /* the right side: columns ("Return") and order */
    function drawRight() {
      const right = $("#qb-right", v);
      const ent = st.query ? st.query.entity : (lastRes && lastRes.entity) || "hosts";
      const e = entOf(ent); if (!e) { right.innerHTML = ""; return; }
      const cols = (st.cols && st.cols.filter((c) => e.fields.some((f) => f.key === c))) || e.columns;
      right.innerHTML = `<div class="flex items-center justify-between"><div class="text-[13px] font-semibold text-fg">Return</div><span class="text-[11.5px] text-muted">${fmt(cols.length)} columns</span></div>
        <div class="mt-2 space-y-1" id="qb-cols">${cols.map((c, i) => { const f = e.fields.find((x) => x.key === c); return `<div class="flex items-center gap-2 rounded-lg border border-border bg-surface px-2 py-1.5 text-[12.5px]">
          <span class="grid place-items-center size-5 rounded-full ${ENT_TONE[ent]}">${ph(e.icon, "text-[11px]")}</span><span class="text-fg min-w-0 truncate">${esc(f ? f.label : c)} <span class="text-muted font-mono text-[11px]">(a.${esc(c)})</span></span>
          <span class="ml-auto flex items-center gap-0.5"><button data-cup="${i}" ${i ? "" : "disabled"} class="size-6 grid place-items-center rounded text-muted hover:text-fg disabled:opacity-30" aria-label="Move up">${ph("arrow-up", "text-[12px]")}</button>
          <button data-cdel="${i}" class="size-6 grid place-items-center rounded text-muted hover:text-crit" aria-label="Remove column">${ph("x", "text-[12px]")}</button></span></div>`; }).join("")}</div>
        <select id="qb-addcol" class="${inputCls} w-full mt-2"><option value="">+ Add a column…</option>${e.fields.filter((f) => !cols.includes(f.key)).map((f) => `<option value="${f.key}">${esc(f.label)}</option>`).join("")}</select>
        <div class="text-[13px] font-semibold text-fg mt-4">Order by</div>
        <div class="flex gap-2 mt-2"><select id="qb-sort" class="${inputCls} flex-1 min-w-0">${e.fields.map((f) => `<option value="${f.key}" ${(st.sort || "") === f.key ? "selected" : ""}>${esc(f.label)}</option>`).join("")}<option value="" ${st.sort ? "" : "selected"}>Default order</option></select>
          <select id="qb-dir" class="${inputCls}"><option value="desc" ${st.dir !== "asc" ? "selected" : ""}>Descending</option><option value="asc" ${st.dir === "asc" ? "selected" : ""}>Ascending</option></select></div>`;
      const setCols = (arr) => { st.cols = arr; persist(); drawRight(); schedule(0); };
      right.querySelectorAll("[data-cdel]").forEach((b) => b.onclick = () => { const a = cols.slice(); a.splice(+b.dataset.cdel, 1); if (a.length) setCols(a); });
      right.querySelectorAll("[data-cup]").forEach((b) => b.onclick = () => { const a = cols.slice(); const i = +b.dataset.cup; [a[i - 1], a[i]] = [a[i], a[i - 1]]; setCols(a); });
      $("#qb-addcol", v).onchange = (ev) => { if (ev.target.value) setCols(cols.concat(ev.target.value)); };
      $("#qb-sort", v).onchange = (ev) => { st.sort = ev.target.value || null; st.page = 1; persist(); schedule(0); };
      $("#qb-dir", v).onchange = (ev) => { st.dir = ev.target.value; st.page = 1; persist(); schedule(0); };
    }

    /* live count + results */
    function schedule(ms = 300) { clearTimeout(runTimer); runTimer = setTimeout(runNow, ms); }
    async function runNow() {
      clearTimeout(runTimer);
      const res = $("#qb-res", v), cnt = $("#qb-count", v); if (!res) return;
      const p = { size: 25, page: st.page || 1, sort: st.sort || "", dir: st.sort ? (st.dir || "desc") : "", columns: (st.cols || []).join(",") };
      if (st.advanced) p.text = ($("#qb-text", v) || {}).value || st.text || ""; else p.q = JSON.stringify(cleanQuery(st.query));
      if (cnt) cnt.innerHTML = `${ph("circle-notch", "text-[13px] animate-spin")}`;
      let r;
      try { r = await api("/query/run?" + qs(p)); }
      catch (e) {
        if (viewStale(v)) return;
        if (cnt) cnt.textContent = "";
        const er = $("#qb-texterr", v); if (er && st.advanced) { er.textContent = e.message; er.classList.remove("hidden"); }
        res.innerHTML = `<div class="px-5 py-8 text-center text-[13px] text-crit">${esc(e.message)}</div>`; return;
      }
      if (viewStale(v)) return;
      lastRes = r;
      const er = $("#qb-texterr", v); if (er) er.classList.add("hidden");
      if (st.advanced && (!st.query || st.query.entity !== r.entity)) { st.query = r.query; drawRight(); }
      if (st.advanced) st.query = r.query;
      cnt.innerHTML = `<b class="text-fg font-semibold">${fmt(r.total)}</b> ${esc(nounOf(r.entity, r.total).replace(/^[\d,.\s]+/, ""))} · ${r.ms} ms`;
      const pages = Math.max(1, Math.ceil(r.total / r.size));
      res.innerHTML = `<div class="px-3 sm:px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-border">
          <span class="text-[13px] text-fg font-medium">${fmt(r.total)} ${esc(nounOf(r.entity, r.total).replace(/^[\d,.\s]+/, ""))}</span>
          <code class="hidden md:block text-[11.5px] text-muted font-mono truncate max-w-[60%]" title="${esc(r.text)}">${hiText(r.text)}</code>
          <span class="ml-auto text-[12px] text-muted tnum">${r.total ? `${fmt((r.page - 1) * r.size + 1)}–${fmt(Math.min(r.total, r.page * r.size))} of ${fmt(r.total)}` : ""}</span>
          <button data-pg="-1" ${r.page <= 1 ? "disabled" : ""} class="size-7 grid place-items-center rounded-md border border-border text-fg2 disabled:opacity-40" aria-label="Previous page">${ph("caret-left", "text-[13px]")}</button>
          <button data-pg="1" ${r.page >= pages ? "disabled" : ""} class="size-7 grid place-items-center rounded-md border border-border text-fg2 disabled:opacity-40" aria-label="Next page">${ph("caret-right", "text-[13px]")}</button></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px] min-w-[640px]"><thead><tr class="text-left border-b border-border">${r.columns.map((c) => `<th class="px-3 py-2 first:pl-4 text-[12px] font-semibold text-fg2 whitespace-nowrap"><button data-sort="${c.key}" class="inline-flex items-center gap-1 hover:text-accent">${esc(c.label)}${r.sort === c.key ? ph(r.dir === "desc" ? "arrow-down" : "arrow-up", "text-[11px] text-accent") : ""}</button></th>`).join("")}</tr></thead>
          <tbody>${r.rows.length ? r.rows.map((row) => `<tr class="border-b border-border/70 hover:bg-surface2/60">${r.columns.map((c) => `<td class="px-3 py-2 first:pl-4 align-top">${cell(c, row[c.key], row, r.entity)}</td>`).join("")}</tr>`).join("")
            : `<tr><td colspan="${r.columns.length}" class="px-4 py-12 text-center text-[13px] text-muted">No ${esc((entOf(r.entity) || {}).label || "records").toLowerCase()} match this query.</td></tr>`}</tbody></table></div>`;
      res.querySelectorAll("[data-pg]").forEach((b) => b.onclick = () => { st.page = Math.max(1, (st.page || 1) + +b.dataset.pg); runNow(); });
      res.querySelectorAll("[data-sort]").forEach((b) => b.onclick = () => { if (st.sort === b.dataset.sort) st.dir = st.dir === "desc" ? "asc" : "desc"; else { st.sort = b.dataset.sort; st.dir = "desc"; } st.page = 1; persist(); drawRight(); runNow(); });
    }

    /* save / update */
    async function saveDialog() {
      const body = () => (st.advanced ? { text: ($("#qb-text", v) || {}).value || st.text } : { query: cleanQuery(st.query) });
      if (st.savedId) {
        try { await api(`/query/saved/${st.savedId}`, { method: "PUT", body: Object.assign({ name: st.name || "Untitled query" }, body()) }); toast(`Saved “${st.name || "Untitled query"}”`); Q.saved = null; }
        catch (e) { toast(e.message, true); }
        return;
      }
      const d = dialogShell({ title: "Save query", verb: "Save query", icon: "bookmark-simple",
        body: `<label class="block"><span class="text-[12px] text-fg2">Name</span><input data-n value="${esc(st.name || "")}" class="${inputCls} w-full mt-1.5 h-10" placeholder="e.g. RDP exposed on high-risk hosts" required/></label>
          <label class="block"><span class="text-[12px] text-fg2">Description (optional)</span><input data-d class="${inputCls} w-full mt-1.5 h-10"/></label>
          <label class="flex items-start gap-2.5 text-[13px] text-fg2 cursor-pointer"><input data-t type="checkbox" class="mt-0.5 accent-[#2f6bed]"/><span><span class="text-fg font-medium">Track this query</span><span class="block text-[12px] text-muted">Keep its count once a day and chart the trend under Saved Queries → Tracked.</span></span></label>` });
      setTimeout(() => d.form.querySelector("[data-n]").focus(), 0);
      d.form.onsubmit = async (ev) => {
        ev.preventDefault();
        const name = d.form.querySelector("[data-n]").value.trim(); const err = d.form.querySelector("[data-err]");
        if (!name) { err.textContent = "Give the query a name."; err.classList.remove("hidden"); return; }
        try {
          const r = await api("/query/saved", { method: "POST", body: Object.assign({ name, description: d.form.querySelector("[data-d]").value, tracked: d.form.querySelector("[data-t]").checked }, body()) });
          Object.assign(st, { name: r.name, savedId: r.id }); persist(); d.close(); Q.saved = null; toast(`Saved “${r.name}” to Saved Queries`); draw();
        } catch (e) { err.textContent = e.message; err.classList.remove("hidden"); }
      };
    }

    /* the Saved Queries dropdown (p-128) and the type / query search */
    const pop = $("#qb-sqpop", v);
    async function openSaved() {
      pop.classList.remove("hidden");
      pop.innerHTML = `<div class="flex items-center justify-between px-4 py-3 border-b border-border"><div class="text-[15px] font-semibold text-fg">Saved Queries</div>
          <button data-x class="size-7 grid place-items-center rounded-md text-muted hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
        <label class="flex items-center gap-2 px-4 py-2 border-b border-border">${ph("magnifying-glass", "text-[14px] text-muted")}<input data-f class="flex-1 h-8 bg-transparent outline-none text-[13px]" placeholder="Find query"/></label>
        <div data-list class="max-h-[420px] overflow-auto">${Array.from({ length: 3 }, () => `<div class="px-4 py-3"><div class="skel h-12"></div></div>`).join("")}</div>
        <div class="px-4 py-2 border-t border-border text-right"><a href="#savedqueries" class="text-[12.5px] font-medium text-accent hover:underline">Manage saved queries →</a></div>`;
      pop.querySelector("[data-x]").onclick = () => pop.classList.add("hidden");
      let rows = [];
      try { rows = (await api("/query/saved?trends=0")).rows; } catch (e) { pop.querySelector("[data-list]").innerHTML = `<div class="px-4 py-6 text-[13px] text-crit">${esc(e.message)}</div>`; return; }
      const paint = () => {
        const f = pop.querySelector("[data-f]").value.trim().toLowerCase();
        const list = rows.filter((r) => !f || (r.name + " " + r.text).toLowerCase().includes(f));
        pop.querySelector("[data-list]").innerHTML = list.length ? list.map((r) => `<div class="group flex items-start gap-3 px-4 py-3 border-b border-border/70 last:border-0 hover:bg-surface2/70">
            <button data-open="${r.id}" class="flex-1 min-w-0 text-left"><div class="text-[14px] font-semibold text-fg group-hover:text-accent">${esc(r.name)}</div>
              <div class="flex items-start gap-1.5 mt-1 text-[12px] text-fg2"><span class="text-muted mt-px">${ph(r.tracked ? "bell-ringing-fill" : "bell", "text-[13px]")}</span><span class="font-mono break-all">${hiText(r.text.replace(/^type:\w+\s*/, ""))}</span></div>
              <div class="text-[12.5px] font-medium text-fg mt-1.5 pl-5">${r.error ? `<span class="text-crit">${esc(r.error)}</span>` : esc(nounOf(r.entity, r.count || 0))}</div></button>
            <button data-track="${r.id}" title="${r.tracked ? "Stop tracking" : "Track daily count"}" class="size-7 grid place-items-center rounded-md ${r.tracked ? "text-accent" : "text-muted"} hover:bg-surface">${ph(r.tracked ? "chart-line-up" : "chart-line", "text-[15px]")}</button>
            <button data-wid="${r.id}" title="Add a widget" class="size-7 grid place-items-center rounded-md text-muted hover:text-accent hover:bg-surface">${ph("squares-four", "text-[15px]")}</button></div>`).join("")
          : `<div class="px-4 py-8 text-center text-[13px] text-muted">${rows.length ? "No saved query matches." : "No saved queries yet — build one and press Save as."}</div>`;
        pop.querySelectorAll("[data-open]").forEach((b) => b.onclick = () => { const r = rows.find((x) => String(x.id) === b.dataset.open); if (!r || !r.query) return; Object.assign(st, { query: r.query, name: r.name, savedId: r.id, advanced: false, cols: null, sort: null, page: 1 }); persist(); pop.classList.add("hidden"); draw(); });
        pop.querySelectorAll("[data-track]").forEach((b) => b.onclick = async () => { const r = rows.find((x) => String(x.id) === b.dataset.track); try { await api(`/query/saved/${r.id}`, { method: "PUT", body: { tracked: !r.tracked } }); r.tracked = !r.tracked; toast(r.tracked ? `Tracking “${r.name}” — its count is recorded once a day` : `Stopped tracking “${r.name}”`); paint(); } catch (e) { toast(e.message, true); } });
        pop.querySelectorAll("[data-wid]").forEach((b) => b.onclick = () => { const r = rows.find((x) => String(x.id) === b.dataset.wid); pop.classList.add("hidden"); openEditor({ title: r.name, chart: "number", source: { saved: r.id } }); });
      };
      pop.querySelector("[data-f]").oninput = paint;
      paint(); pop.querySelector("[data-f]").focus();
    }
    $("#qb-sq", v).onclick = (ev) => { ev.stopPropagation(); if (pop.classList.contains("hidden")) openSaved(); else pop.classList.add("hidden"); };
    $("#qb-bm", v).onclick = () => { if (st.query || st.advanced) saveDialog(); else openSaved(); };
    const fpop = $("#qb-findpop", v);
    let savedCache = null;
    $("#qb-find", v).oninput = async (ev) => {
      const f = ev.target.value.trim().toLowerCase();
      if (!f) { fpop.classList.add("hidden"); return; }
      if (!savedCache) { try { savedCache = (await api("/query/saved?trends=0")).rows; } catch (e) { savedCache = []; } }
      const types = Q.schema.entities.filter((x) => x.label.toLowerCase().includes(f) || x.key.includes(f));
      const sq = savedCache.filter((x) => x.name.toLowerCase().includes(f)).slice(0, 8);
      fpop.innerHTML = (types.length ? `<div class="px-3 pt-2 pb-1 text-[11px] uppercase tracking-wide text-muted">Types</div>${types.map((x) => `<button data-ft="${x.key}" class="w-full text-left flex items-center gap-2 px-3 py-2 hover:bg-surface2 text-[13px]"><span class="grid place-items-center size-6 rounded-full ${ENT_TONE[x.key]}">${ph(x.icon, "text-[12px]")}</span>${esc(x.label)}</button>`).join("")}` : "")
        + (sq.length ? `<div class="px-3 pt-2 pb-1 text-[11px] uppercase tracking-wide text-muted">Saved queries</div>${sq.map((x) => `<button data-fs="${x.id}" class="w-full text-left px-3 py-2 hover:bg-surface2"><div class="text-[13px] text-fg">${esc(x.name)}</div><div class="text-[11.5px] text-muted font-mono truncate">${esc(x.text)}</div></button>`).join("")}` : "")
        || `<div class="px-3 py-4 text-[12.5px] text-muted">Nothing matches “${esc(f)}”.</div>`;
      fpop.classList.remove("hidden");
      fpop.querySelectorAll("[data-ft]").forEach((b) => b.onclick = () => { const ent = b.dataset.ft; Object.assign(st, { query: newQuery(ent), name: "", savedId: null, advanced: false, cols: null, sort: null, page: 1 }); st.query.conditions.push(Object.assign(blankCond(ent), { _edit: 1 })); fpop.classList.add("hidden"); ev.target.value = ""; persist(); draw(); });
      fpop.querySelectorAll("[data-fs]").forEach((b) => b.onclick = () => { const r = savedCache.find((x) => String(x.id) === b.dataset.fs); Object.assign(st, { query: r.query, name: r.name, savedId: r.id, advanced: false, cols: null, sort: null, page: 1 }); fpop.classList.add("hidden"); ev.target.value = ""; persist(); draw(); });
    };
    v.addEventListener("click", (ev) => {
      if (!ev.target.closest("#qb-sqwrap")) pop.classList.add("hidden");
      if (!ev.target.closest("#qb-find") && !ev.target.closest("#qb-findpop")) fpop.classList.add("hidden");
      const rp = $("#qb-relpop", v); if (rp && !ev.target.closest("#qb-addrel")) rp.classList.add("hidden");
    });
    v.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); runNow(); } });
    $("#qb-clear", v).onclick = () => { Object.assign(st, { query: null, name: "", savedId: null, advanced: false, text: "", cols: null, sort: null, page: 1 }); persist(); draw(); };
    $("#qb-new", v).onclick = $("#qb-clear", v).onclick;
    draw();
    if (rq.menu === "saved") openSaved();   // deep link: #workspace?menu=saved opens the Saved Queries menu
  }
  const PORT_LEVEL = ["services", "certificates", "web", "findings"];
  const EXAMPLES = [
    ["RDP open on high-risk hosts", "type:hosts risk>=80 has:services(port:3389)"],
    ["Critical findings known to be exploited", "type:findings severity:critical kev:true status:open"],
    ["Certificates expiring within 30 days", "type:certificates days_left<=30 days_left>=0"],
    ["Web entities running PHP with a high finding", "type:web tech~php has:findings(severity:[critical,high] status:open)"],
    ["Hosts first seen in the last 7 days", "type:hosts first_seen<7d"],
    ["Services with no product identified", "type:services -product:* (port:[21,22,23,3389,5900] OR risk>=80)"],
  ];

  /* ---------------------------------------------------------------- saved queries page (route "savedqueries") */
  async function savedView(v) {
    await schema();
    const rq = state.routeQuery || {};
    const tab = rq.tab === "tracked" ? "tracked" : "all";
    v.innerHTML = `<div class="anim space-y-3">
      <div class="flex flex-wrap items-end gap-3 border-b border-border">
        <nav class="flex" role="tablist">${[["all", "Saved queries", "bookmark-simple"], ["tracked", "Tracked queries", "chart-line-up"]].map(([k, l, i]) => `<a role="tab" aria-selected="${k === tab}" href="#savedqueries${k === "all" ? "" : "?tab=" + k}" class="r7tab ${k === tab ? "on" : ""} inline-flex items-center gap-1.5 !text-[14px] !mr-7">${ph(i, "text-[15px]")}${l}</a>`).join("")}</nav>
        <div class="ml-auto pb-2 flex items-center gap-2"><a href="#widgets" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("squares-four", "text-[14px]")}Widgets</a>
          <a href="#workspace" id="sq-new" class="btn btn-accent h-9 px-3 inline-flex items-center gap-1.5">${ph("plus", "text-[14px]")}Query</a></div></div>
      <div id="sq-body"><div class="card p-4 space-y-3">${Array.from({ length: 4 }, () => `<div class="skel h-12"></div>`).join("")}</div></div></div>`;
    $("#sq-new", v).onclick = () => { state.qb = { query: null, name: "", savedId: null, advanced: false, text: "", cols: null, page: 1 }; store.set(WS_KEY, state.qb); };
    let d;
    try { d = await api("/query/saved"); } catch (e) { if (!viewStale(v)) $("#sq-body", v).innerHTML = `<div class="card p-8 text-center text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (viewStale(v)) return;
    const body = $("#sq-body", v);
    const open = (r) => { state.qb = { query: r.query, name: r.name, savedId: r.id, advanced: false, text: "", cols: null, sort: null, page: 1 }; store.set(WS_KEY, state.qb); location.hash = "workspace"; };
    const act = async (r, what) => {
      if (what === "open") return open(r);
      if (what === "track") { try { await api(`/query/saved/${r.id}`, { method: "PUT", body: { tracked: !r.tracked } }); toast(r.tracked ? `Stopped tracking “${r.name}”` : `Tracking “${r.name}”`); render(); } catch (e) { toast(e.message, true); } return; }
      if (what === "widget") return openEditor({ title: r.name, chart: "number", source: { saved: r.id } });
      if (what === "rename") { const n = await askText({ title: "Rename saved query", label: "Name", value: r.name, verb: "Rename" }); if (!n) return; try { await api(`/query/saved/${r.id}`, { method: "PUT", body: { name: n } }); render(); } catch (e) { toast(e.message, true); } return; }
      if (what === "delete") { if (!(await askConfirm({ title: `Delete “${r.name}”?`, body: "The query, its tracked history and any widget built on it are removed.", verb: "Delete", danger: true }))) return; try { await api(`/query/saved/${r.id}`, { method: "DELETE" }); toast("Saved query deleted"); render(); } catch (e) { toast(e.message, true); } }
    };
    if (tab === "tracked") {
      const tr = d.rows.filter((r) => r.tracked);
      body.innerHTML = tr.length ? `<div class="card divide-y divide-border">${tr.map((r, i) => `<div class="p-4 sm:p-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-center">
          <div class="md:col-span-3 min-w-0"><button data-a="open" data-id="${r.id}" class="text-left text-[15px] font-semibold text-fg hover:text-accent">${esc(r.name)}</button>
            <div class="text-[11.5px] text-muted font-mono mt-0.5 break-all">${hiText(r.text)}</div>
            <div class="flex items-end gap-3 mt-2"><div class="text-[34px] font-semibold tnum leading-none text-accent">${fmt(r.count || 0)}</div>${trendDelta(r.trend)}</div>
            <div class="flex items-center gap-1 mt-2"><button data-a="widget" data-id="${r.id}" class="btn btn-ghost h-7 px-2 text-[12px] inline-flex items-center gap-1">${ph("squares-four", "text-[12px]")}Widget</button>
              <button data-a="track" data-id="${r.id}" class="size-7 grid place-items-center rounded-md text-muted hover:text-crit hover:bg-surface2" title="Stop tracking" aria-label="Stop tracking">${ph("trash", "text-[14px]")}</button></div></div>
          <div class="md:col-span-9 relative" style="height:150px">${(r.trend || []).length > 1 ? `<canvas id="sqt-${i}"></canvas>` : `<div class="h-full grid place-items-center text-[12.5px] text-muted border border-dashed border-border rounded-lg">Tracking started ${esc(dform((r.trend[0] || {}).day || r.updated_at))} — the chart fills in as a count is recorded each day.</div>`}</div></div>`).join("")}</div>`
        : `<div class="card p-10 text-center"><div class="mx-auto grid place-items-center size-11 rounded-xl bg-surface2 border border-border text-muted">${ph("chart-line-up", "text-[20px]")}</div>
            <div class="text-[14px] font-medium text-fg mt-3">No tracked queries yet</div><div class="text-[12.5px] text-muted mt-1 max-w-[52ch] mx-auto">Track a saved query to keep its count once a day — the console records it when this page or the Saved Queries menu loads.</div></div>`;
      tr.forEach((r, i) => { const pts = r.trend || []; if (pts.length < 2) return;
        chart(`sqt-${i}`, "line", { labels: pts.map((p) => dshort(p.day)), datasets: [{ data: pts.map((p) => p.n), borderColor: "#2f6bed", backgroundColor: "rgba(47,107,237,.14)", fill: true, tension: .25, pointRadius: 0, borderWidth: 1.6 }] },
          { plugins: { legend: { display: false } }, scales: { x: { ticks: { color: "#77828f", font: { size: 11 }, maxTicksLimit: 10 }, grid: { display: false }, border: { display: false } }, y: { beginAtZero: true, ticks: { color: "#77828f", font: { size: 11 }, maxTicksLimit: 4 }, grid: { color: isDark() ? "#2a313b" : "#eaeef4" }, border: { display: false } } } }); });
    } else {
      body.innerHTML = `<div class="card overflow-hidden"><div class="px-4 py-3 flex flex-wrap items-center gap-3 border-b border-border">
          <div class="text-[15px] font-semibold text-fg">${fmt(d.total)} saved ${d.total === 1 ? "query" : "queries"}</div>
          <label class="relative ml-auto w-full sm:w-[300px]"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[13px]")}</span><input id="sq-f" class="${inputCls} w-full pl-8" placeholder="Find query"/></label></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px] md:min-w-[760px]"><thead><tr class="text-left border-b border-border text-[12px] text-fg2">
          <th class="px-4 py-2 font-semibold">Name</th><th class="hidden md:table-cell px-3 py-2 font-semibold">Type</th><th class="hidden md:table-cell px-3 py-2 font-semibold text-right">Matches</th><th class="hidden md:table-cell px-3 py-2 font-semibold">Trend (90 days)</th><th class="hidden lg:table-cell px-3 py-2 font-semibold">Created by</th><th class="hidden lg:table-cell px-3 py-2 font-semibold">Updated</th><th class="px-3 py-2"></th></tr></thead>
          <tbody id="sq-rows"></tbody></table></div></div>`;
      const paint = () => {
        const f = ($("#sq-f", v).value || "").trim().toLowerCase();
        const rows = d.rows.filter((r) => !f || (r.name + " " + r.text + " " + r.description).toLowerCase().includes(f));
        $("#sq-rows", v).innerHTML = rows.length ? rows.map((r) => { const e = entOf(r.entity) || {}; return `<tr class="border-b border-border/70 hover:bg-surface2/60 align-top">
            <td class="px-4 py-2.5 max-w-[460px]"><button data-a="open" data-id="${r.id}" class="text-left font-semibold text-fg hover:text-accent">${esc(r.name)}</button>
              ${r.description ? `<div class="text-[12px] text-muted">${esc(r.description)}</div>` : ""}<div class="text-[11.5px] text-fg2 font-mono mt-0.5 break-all">${hiText(r.text)}</div>
              <div class="md:hidden mt-1 flex items-center gap-2 text-[12px] text-fg2"><span class="font-medium text-fg tnum">${r.error ? "error" : esc(nounOf(r.entity, r.count || 0))}</span>${r.tracked ? sparkSvg(r.trend, 72, 20) + trendDelta(r.trend) : ""}</div></td>
            <td class="hidden md:table-cell px-3 py-2.5 whitespace-nowrap"><span class="inline-flex items-center gap-1.5"><span class="grid place-items-center size-5 rounded-full ${ENT_TONE[r.entity] || ""}">${ph(e.icon || "circle", "text-[11px]")}</span>${esc(e.label || r.entity)}</span></td>
            <td class="hidden md:table-cell px-3 py-2.5 text-right tnum font-medium">${r.error ? `<span class="text-crit text-[12px]" title="${esc(r.error)}">error</span>` : fmt(r.count)}</td>
            <td class="hidden md:table-cell px-3 py-2.5">${r.tracked ? `<span class="inline-flex items-center gap-2">${sparkSvg(r.trend)}${trendDelta(r.trend)}</span>` : `<button data-a="track" data-id="${r.id}" class="text-[12px] text-accent hover:underline inline-flex items-center gap-1">${ph("chart-line-up", "text-[12px]")}Track</button>`}</td>
            <td class="hidden lg:table-cell px-3 py-2.5 text-fg2 whitespace-nowrap">${esc(r.created_by || "—")}</td>
            <td class="hidden lg:table-cell px-3 py-2.5 text-fg2 whitespace-nowrap tnum">${esc(rel(r.updated_at))}</td>
            <td class="px-3 py-2.5 text-right whitespace-nowrap"><div class="relative inline-block"><button data-menu="${r.id}" class="size-7 grid place-items-center rounded-md text-muted hover:bg-surface2" aria-label="Actions">${ph("dots-three-vertical", "text-[16px]")}</button>
              <div data-pop="${r.id}" class="hidden absolute right-0 top-8 z-30 card shadow-xl py-1 w-[190px] text-left">${[["open", "Open in builder", "play"], ["widget", "Add a widget", "squares-four"], ["track", r.tracked ? "Stop tracking" : "Track daily count", "chart-line-up"], ["rename", "Rename", "pencil-simple"], ["delete", "Delete", "trash"]].map(([a, l, i]) => `<button data-a="${a}" data-id="${r.id}" class="w-full flex items-center gap-2 px-3 py-1.5 text-[13px] hover:bg-surface2 ${a === "delete" ? "text-crit" : "text-fg"}">${ph(i, "text-[14px]")}${l}</button>`).join("")}</div></div></td></tr>`; }).join("")
          : `<tr><td colspan="7" class="px-4 py-14 text-center"><div class="text-[13.5px] text-fg2">${d.rows.length ? "No saved query matches." : "No saved queries yet."}</div><a href="#workspace" class="text-[12.5px] text-accent font-medium hover:underline">Build one in the Query Builder →</a></td></tr>`;
      };
      $("#sq-f", v).oninput = paint; paint();
    }
    body.addEventListener("click", (ev) => {
      const m = ev.target.closest("[data-menu]");
      body.querySelectorAll("[data-pop]").forEach((p) => { if (!m || p.dataset.pop !== m.dataset.menu) p.classList.add("hidden"); });
      if (m) { ev.stopPropagation(); body.querySelector(`[data-pop="${m.dataset.menu}"]`).classList.toggle("hidden"); return; }
      const b = ev.target.closest("[data-a]"); if (!b) return;
      const r = d.rows.find((x) => String(x.id) === b.dataset.id); if (r) act(r, b.dataset.a);
    });
  }
  function trendDelta(pts) {
    if (!pts || pts.length < 2) return "";
    const a = pts[0].n, b = pts[pts.length - 1].n, dlt = b - a;
    if (!dlt) return `<span class="text-[11.5px] text-muted">steady</span>`;
    return `<span class="inline-flex items-center gap-0.5 text-[11.5px] font-medium ${dlt > 0 ? "text-warn" : "text-good"}">${ph(dlt > 0 ? "arrow-up-right" : "arrow-down-right", "text-[11px]")}${fmt(Math.abs(dlt))}</span>`;
  }

  /* ---------------------------------------------------------------- widget editor (p-036) */
  async function openEditor(init) {
    await schema();
    const w = Object.assign({ id: null, title: "New widget", chart: "bar", group_by: null, width: 1, source: { text: "type:findings status:open" } }, init || {});
    let saved = [];
    try { saved = (await api("/query/saved?trends=0")).rows; } catch (e) { /* none */ }
    const prevFocus = document.activeElement;
    const back = el(`<div class="easm-drawer fixed inset-0 z-[96]" style="background:rgba(23,24,28,.42)"></div>`);
    const panel = el(`<div role="dialog" aria-modal="true" aria-label="Widget editor" class="easm-drawer fixed z-[97] inset-2 sm:inset-auto sm:top-1/2 sm:left-1/2 sm:-translate-x-1/2 sm:-translate-y-1/2 sm:w-[min(1120px,96vw)] sm:h-[min(680px,92vh)] card p-0 overflow-hidden shadow-2xl flex flex-col">
      <div class="flex-1 min-h-0 grid md:grid-cols-12 overflow-auto md:overflow-hidden">
        <div class="md:col-span-5 p-5 overflow-auto border-b md:border-b-0 md:border-r border-border flex flex-col">
          <input data-title value="${esc(w.title)}" class="focus-visible:!outline-none text-[20px] font-semibold text-fg bg-transparent outline-none border-b border-dashed border-borderStrong focus:border-accent pb-1" aria-label="Widget title"/>
          <div class="mt-4 border-b border-border flex text-[13.5px]"><span class="r7tab on !mr-6">Data</span></div>
          <div class="mt-4 space-y-4 flex-1">
            <div><div class="text-[12.5px] font-medium text-fg2">Source</div>
              <div class="mt-1.5 inline-flex rounded-lg border border-border p-0.5 bg-surface2 text-[12.5px]">
                <button data-srcmode="saved" class="px-3 h-8 rounded-md">Saved query</button><button data-srcmode="text" class="px-3 h-8 rounded-md">Filter</button></div>
              <div data-src-saved class="mt-2"><select data-saved class="${inputCls} w-full">${saved.length ? saved.map((s) => `<option value="${s.id}">${esc(s.name)} — ${esc(nounOf(s.entity, s.count || 0))}</option>`).join("") : `<option value="">No saved queries yet</option>`}</select></div>
              <div data-src-text class="mt-2"><textarea data-text rows="3" spellcheck="false" class="w-full rounded-lg border border-border bg-surface p-2.5 font-mono text-[12.5px] text-fg outline-none focus:border-accent" placeholder="type:findings severity:critical"></textarea>
                <div class="text-[11.5px] text-muted mt-1">The Advanced query language — e.g. <span class="font-mono">type:hosts country:IN has:services(port:3389)</span></div></div>
              <div data-src-err class="hidden mt-1 text-[12px] text-crit"></div></div>
            <div data-grp><div class="text-[12.5px] font-medium text-fg2">Group by (dimension)</div><select data-group class="${inputCls} w-full mt-1.5"></select></div>
            <div><div class="text-[12.5px] font-medium text-fg2">Width on My dashboard</div>
              <div class="mt-1.5 inline-flex rounded-lg border border-border p-0.5 bg-surface2 text-[12.5px]">${[1, 2, 3].map((n) => `<button data-width="${n}" class="px-3 h-8 rounded-md">${["One third", "Two thirds", "Full width"][n - 1]}</button>`).join("")}</div></div></div>
          <div class="flex items-center gap-2 pt-4"><button data-save class="btn btn-accent h-10 px-5">${w.id ? "Save widget" : "Add to My dashboard"}</button><button data-cancel class="btn btn-ghost h-10 px-4">Cancel</button>
            <span data-msg class="text-[12px] text-muted ml-1"></span></div></div>
        <div class="md:col-span-7 p-5 bg-bg/50 flex flex-col min-h-[420px]">
          <div class="flex items-start gap-2"><div class="grid grid-cols-4 lg:grid-cols-7 gap-1.5 flex-1">${CHARTS.map(([k, l, i]) => `<button data-chart="${k}" class="rounded-lg border border-border bg-surface px-1 py-2 flex flex-col items-center gap-1 text-[11.5px] text-fg2 hover:border-borderStrong" aria-pressed="false">${ph(i, "text-[20px]")}${l}</button>`).join("")}</div>
            <button data-x class="size-8 grid place-items-center rounded-md text-muted hover:bg-surface2 shrink-0" aria-label="Close">${ph("x", "text-[17px]")}</button></div>
          <div class="card p-4 mt-4 flex-1 flex flex-col min-h-[300px]"><div data-ptitle class="text-[15px] font-semibold text-fg"></div><div data-psub class="text-[11.5px] text-muted font-mono truncate mt-0.5"></div>
            <div data-preview class="flex-1 mt-3 min-h-[240px]"></div></div></div></div></div>`);
    document.body.append(back, panel);
    const $p = (s) => panel.querySelector(s);
    let mode = w.source.saved ? "saved" : "text";
    if (w.source.saved) $p("[data-saved]").value = String(w.source.saved);
    if (w.source.text) $p("[data-text]").value = w.source.text;
    if (w.source.query) { api("/query/run?" + qs({ q: JSON.stringify(w.source.query), size: 0 })).then((r) => { $p("[data-text]").value = r.text; preview(); }).catch(() => {}); }
    const close = () => { back.remove(); panel.remove(); if (prevFocus && prevFocus.isConnected) prevFocus.focus(); };
    escClose(panel, close); back.onclick = close; $p("[data-x]").onclick = close; $p("[data-cancel]").onclick = close;
    const paintToggles = () => {
      panel.querySelectorAll("[data-srcmode]").forEach((b) => { const on = b.dataset.srcmode === mode; b.className = `px-3 h-8 rounded-md ${on ? "bg-surface shadow-sm text-fg font-medium" : "text-fg2"}`; });
      $p("[data-src-saved]").classList.toggle("hidden", mode !== "saved"); $p("[data-src-text]").classList.toggle("hidden", mode !== "text");
      panel.querySelectorAll("[data-width]").forEach((b) => { const on = +b.dataset.width === w.width; b.className = `px-3 h-8 rounded-md ${on ? "bg-surface shadow-sm text-fg font-medium" : "text-fg2"}`; });
      panel.querySelectorAll("[data-chart]").forEach((b) => { const on = b.dataset.chart === w.chart; b.setAttribute("aria-pressed", on); b.classList.toggle("!border-accent", on); b.classList.toggle("!text-accent", on); b.classList.toggle("bg-accent/5", on); });
      $p("[data-grp]").classList.toggle("hidden", !["bar", "hbar", "pie", "donut"].includes(w.chart));
    };
    const src = () => (mode === "saved" ? { saved: $p("[data-saved]").value } : { text: $p("[data-text]").value.trim() || "type:hosts" });
    let lastEnt = null, ptimer = null, seq = 0;
    async function preview() {
      const my = ++seq;
      const host = $p("[data-preview]");
      $p("[data-ptitle]").textContent = $p("[data-title]").value || "Untitled widget";
      const s = src();
      if (mode === "saved" && !s.saved) { host.innerHTML = `<div class="h-full grid place-items-center text-[12.5px] text-muted">Save a query first, or switch to Filter.</div>`; return; }
      let d;
      try { d = await api("/query/widget-data?" + qs(Object.assign({}, s, { chart: w.chart, group: w.group_by || "" }))); }
      catch (e) { if (my !== seq) return; $p("[data-src-err]").textContent = e.message; $p("[data-src-err]").classList.remove("hidden"); host.innerHTML = ""; return; }
      if (my !== seq || !panel.isConnected) return;
      $p("[data-src-err]").classList.add("hidden");
      $p("[data-psub]").textContent = `${d.text} · ${nounOf(d.entity, d.total)}`;
      if (d.entity !== lastEnt) {
        lastEnt = d.entity; const e = entOf(d.entity);
        $p("[data-group]").innerHTML = e.fields.filter((f) => f.type !== "ip" && !["url", "name", "title", "serial", "hostname", "vuln_id"].includes(f.key) || ["vuln_id"].includes(f.key)).map((f) => `<option value="${f.key}">${esc(f.label)}</option>`).join("");
        if (!w.group_by || !e.fields.some((f) => f.key === w.group_by)) w.group_by = d.group || DEFAULT_GROUP[d.entity] || e.fields[0].key;
        $p("[data-group]").value = w.group_by;
        if (d.group !== w.group_by && ["bar", "hbar", "pie", "donut"].includes(w.chart)) { preview(); return; }
      }
      paintChart(host, d, { height: 300 });
    }
    const later = (ms) => { clearTimeout(ptimer); ptimer = setTimeout(preview, ms); };
    panel.querySelectorAll("[data-srcmode]").forEach((b) => b.onclick = () => { mode = b.dataset.srcmode; paintToggles(); later(0); });
    panel.querySelectorAll("[data-width]").forEach((b) => b.onclick = () => { w.width = +b.dataset.width; paintToggles(); });
    panel.querySelectorAll("[data-chart]").forEach((b) => b.onclick = () => { w.chart = b.dataset.chart; paintToggles(); later(0); });
    $p("[data-saved]").onchange = () => { lastEnt = null; later(0); };
    $p("[data-text]").oninput = () => { lastEnt = null; later(600); };
    $p("[data-group]").onchange = (ev) => { w.group_by = ev.target.value; later(0); };
    $p("[data-title]").oninput = () => { $p("[data-ptitle]").textContent = $p("[data-title]").value || "Untitled widget"; };
    $p("[data-save]").onclick = async () => {
      const s = src();
      const body = { title: $p("[data-title]").value.trim() || "Untitled widget", chart: w.chart, group_by: ["bar", "hbar", "pie", "donut"].includes(w.chart) ? w.group_by : "", width: w.width };
      if (s.saved) body.saved_id = +s.saved; else body.text = s.text;
      try {
        await api(w.id ? `/query/widgets/${w.id}` : "/query/widgets", { method: w.id ? "PUT" : "POST", body });
        close(); toast(w.id ? "Widget saved" : `“${body.title}” added to My dashboard`);
        if (typeof init.onSaved === "function") init.onSaved(); else if (!w.id) location.hash = "dashboards?tab=mine";
      } catch (e) { $p("[data-msg]").textContent = e.message; $p("[data-msg]").className = "text-[12px] text-crit ml-1"; }
    };
    paintToggles(); preview();
    setTimeout(() => $p("[data-title]").focus(), 0);
  }
  const DEFAULT_GROUP = { hosts: "country", services: "service", certificates: "issuer", domains: "source", web: "server", findings: "severity" };

  /* ---------------------------------------------------------------- widget gallery (route "widgets", p-028 / p-035) */
  const GALLERY = [
    { title: "Open findings by severity", chart: "donut", text: "type:findings status:open", group: "severity", tags: "findings" },
    { title: "Critical findings, known exploited", chart: "number", text: "type:findings severity:critical kev:true status:open", tags: "findings" },
    { title: "Hosts by country", chart: "bar", text: "type:hosts", group: "country", tags: "hosts" },
    { title: "Exposed services by port", chart: "hbar", text: "type:services", group: "port", tags: "services" },
    { title: "Certificates expiring ≤ 30 days", chart: "number", text: "type:certificates days_left<=30 days_left>=0", tags: "certificates" },
    { title: "Certificate issuers", chart: "pie", text: "type:certificates", group: "issuer", tags: "certificates" },
    { title: "High-risk hosts over time", chart: "trend", text: "type:hosts risk>=80", tags: "hosts" },
    { title: "Web servers", chart: "hbar", text: "type:web", group: "server", tags: "web" },
    { title: "Domains by source", chart: "donut", text: "type:domains", group: "source", tags: "domains" },
    { title: "Riskiest services", chart: "table", text: "type:services risk>=80", tags: "services" },
    { title: "Data hygiene summary", chart: "builtin", builtin: "hygiene", tags: "hygiene", wide: true },
    { title: "SLA compliance", chart: "builtin", builtin: "sla", tags: "sla", wide: true },
  ];
  async function widgetsView(v) {
    await schema();
    const rq = state.routeQuery || {};
    const ctype = rq.chart || "";
    v.innerHTML = `<div class="anim space-y-4">
      <div class="flex flex-wrap items-center gap-2">
        <label class="relative w-full sm:w-[340px]"><span class="absolute left-3 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="wg-f" class="${inputCls} w-full pl-8" placeholder="Search widgets"/></label>
        <select id="wg-chart" class="${inputCls}" aria-label="Chart type"><option value="">Chart type: all</option>${CHARTS.map(([k, l]) => `<option value="${k}" ${k === ctype ? "selected" : ""}>${l}</option>`).join("")}<option value="builtin" ${ctype === "builtin" ? "selected" : ""}>Built-in reports</option></select>
        <select id="wg-src" class="${inputCls}" aria-label="Widget source"><option value="">Source: all</option><option value="gallery">Gallery</option><option value="saved">Saved queries</option></select>
        <div class="ml-auto flex items-center gap-2"><a href="#dashboards?tab=mine" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("layout", "text-[14px]")}My dashboard</a>
          <button id="wg-new" class="btn btn-accent h-9 px-3 inline-flex items-center gap-1.5">${ph("plus", "text-[14px]")}Create a widget</button></div></div>
      <div id="wg-grid" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4"></div></div>`;
    let saved = [];
    try { saved = (await api("/query/saved?trends=0")).rows; } catch (e) { /* none */ }
    if (viewStale(v)) return;
    const cards = GALLERY.map((g) => Object.assign({ kind: "gallery" }, g)).concat(saved.filter((s) => s.query).map((s) => ({ kind: "saved", title: s.name, chart: "number", saved: s.id, tags: s.entity + " saved", text: s.text })));
    const paint = () => {
      const f = $("#wg-f", v).value.trim().toLowerCase(), ch = $("#wg-chart", v).value, sr = $("#wg-src", v).value;
      const list = cards.filter((c) => (!f || (c.title + " " + (c.text || "") + " " + c.tags).toLowerCase().includes(f)) && (!ch || c.chart === ch) && (!sr || c.kind === sr));
      const grid = $("#wg-grid", v);
      grid.innerHTML = `<button id="wg-create" class="rounded-xl border-2 border-dashed border-border min-h-[110px] md:min-h-[260px] grid place-items-center hover:border-accent hover:bg-accent/5 transition-colors">
          <span class="btn btn-accent h-10 px-4 inline-flex items-center gap-2 pointer-events-none">${ph("plus", "text-[15px]")}Create a widget</span></button>`
        + list.map((c, i) => `<section class="card p-4 flex flex-col min-w-0 ${c.wide ? "md:col-span-2 xl:col-span-3" : ""}" data-card="${i}">
          <div class="flex items-start gap-2"><div class="min-w-0 flex-1"><h3 class="text-[14px] font-semibold text-fg leading-tight">${esc(c.title)}</h3>
            <div class="text-[11.5px] text-muted mt-0.5 truncate">${c.builtin ? "Built-in report" : `Query: <span class="font-mono">${esc(c.text || "")}</span>`}</div></div>
            ${c.builtin ? "" : `<button data-edit="${i}" class="size-8 grid place-items-center rounded-md text-muted hover:bg-surface2 hover:text-fg" title="Open in the widget editor" aria-label="Edit">${ph("pencil-simple", "text-[15px]")}</button>`}
            <button data-add="${i}" class="size-8 grid place-items-center rounded-md border border-border text-fg2 hover:border-accent hover:text-accent" title="Add to My dashboard" aria-label="Add to My dashboard">${ph("plus", "text-[15px]")}</button></div>
          <div data-body class="mt-3 flex-1 min-h-[200px]"><div class="skel h-[200px]"></div></div></section>`).join("");
      $("#wg-create", v).onclick = () => openEditor({});
      grid.querySelectorAll("[data-card]").forEach(async (sec) => {
        const c = list[+sec.dataset.card]; const host = sec.querySelector("[data-body]");
        if (c.builtin) { paintBuiltin(host, c.builtin, 260); return; }
        try { const d = await api("/query/widget-data?" + qs(c.saved ? { saved: c.saved, chart: c.chart } : { text: c.text, chart: c.chart, group: c.group || "" })); if (host.isConnected) paintChart(host, d, { height: 200 }); }
        catch (e) { host.innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
      });
      grid.querySelectorAll("[data-edit]").forEach((b) => b.onclick = () => { const c = list[+b.dataset.edit]; openEditor({ title: c.title, chart: c.chart, group_by: c.group, source: c.saved ? { saved: c.saved } : { text: c.text } }); });
      grid.querySelectorAll("[data-add]").forEach((b) => b.onclick = async () => {
        const c = list[+b.dataset.add];
        const body = c.builtin ? { title: c.title, chart: "table", builtin: c.builtin, width: 3 } : Object.assign({ title: c.title, chart: c.chart, group_by: c.group || "", width: c.chart === "table" || c.chart === "trend" ? 2 : 1 }, c.saved ? { saved_id: c.saved } : { text: c.text });
        try { await api("/query/widgets", { method: "POST", body }); toast(`“${c.title}” added to My dashboard`); b.innerHTML = ph("check", "text-[15px]"); b.classList.add("!text-good", "!border-good"); }
        catch (e) { toast(e.message, true); }
      });
    };
    ["#wg-f", "#wg-chart", "#wg-src"].forEach((s) => { $(s, v).oninput = paint; $(s, v).onchange = paint; });
    $("#wg-new", v).onclick = () => openEditor({});
    paint();
    // deep link: #widgets?new=1&text=…&chart=…&group=… opens the editor on that filter
    if (rq.new) openEditor({ title: rq.title || "New widget", chart: rq.chart || "bar", group_by: rq.group || null, source: rq.saved ? { saved: rq.saved } : { text: rq.text || "type:findings status:open" } });
  }

  /* ---------------------------------------------------------------- My dashboard (Dashboards → My dashboard tab) */
  async function myDashboard(host) {
    await schema();
    host.innerHTML = `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">${[1, 1, 1, 2, 1].map((n) => `<div class="card h-[280px] skel ${n === 2 ? "xl:col-span-2" : ""}"></div>`).join("")}</div>`;
    let rows;
    try { rows = (await api("/query/widgets")).rows; } catch (e) { host.innerHTML = `<div class="card p-8 text-center text-[13px] text-crit">${esc(e.message)}</div>`; return; }
    if (!host.isConnected) return;
    const reload = () => myDashboard(host);
    const span = (n) => (n >= 3 ? "md:col-span-2 xl:col-span-3" : n === 2 ? "md:col-span-2 xl:col-span-2" : "");
    host.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-3"><div class="text-[13px] text-muted">${rows.length ? `${fmt(rows.length)} widget${rows.length === 1 ? "" : "s"} · built from saved queries and filters` : ""}</div>
        <div class="ml-auto flex gap-2"><a href="#widgets" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("squares-four", "text-[13px]")}Widget gallery</a>
          <button data-new class="btn btn-accent h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("plus", "text-[13px]")}Widget</button></div></div>
      ${rows.length ? `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">${rows.map((w, i) => `<section class="card p-4 flex flex-col min-w-0 ${span(w.width)}" data-w="${w.id}">
          <div class="flex items-start gap-2"><div class="min-w-0 flex-1"><h3 class="text-[14px] font-semibold text-fg leading-tight truncate" title="${esc(w.title)}">${esc(w.title)}</h3><div data-sub class="text-[11.5px] text-muted mt-0.5 truncate font-mono"></div></div>
            <div class="flex items-center gap-0.5 shrink-0">
              <button data-mv="-1" data-id="${w.id}" ${i ? "" : "disabled"} class="size-7 grid place-items-center rounded text-muted hover:bg-surface2 disabled:opacity-30" aria-label="Move earlier">${ph("arrow-left", "text-[13px]")}</button>
              <button data-mv="1" data-id="${w.id}" ${i < rows.length - 1 ? "" : "disabled"} class="size-7 grid place-items-center rounded text-muted hover:bg-surface2 disabled:opacity-30" aria-label="Move later">${ph("arrow-right", "text-[13px]")}</button>
              ${w.builtin ? "" : `<button data-ed="${w.id}" class="size-7 grid place-items-center rounded text-muted hover:bg-surface2 hover:text-fg" aria-label="Edit widget">${ph("pencil-simple", "text-[14px]")}</button>`}
              <button data-del="${w.id}" class="size-7 grid place-items-center rounded text-muted hover:bg-surface2 hover:text-crit" aria-label="Remove widget">${ph("trash", "text-[14px]")}</button></div></div>
          <div data-body class="mt-3 flex-1 min-h-[200px]"><div class="skel h-[200px]"></div></div></section>`).join("")}</div>`
        : `<div class="card p-10 text-center"><div class="mx-auto grid place-items-center size-11 rounded-xl bg-surface2 border border-border text-muted">${ph("layout", "text-[20px]")}</div>
            <div class="text-[14px] font-medium text-fg mt-3">Your dashboard is empty</div><div class="text-[12.5px] text-muted mt-1">Add widgets from the gallery, or chart any saved query.</div>
            <a href="#widgets" class="btn btn-accent h-9 px-4 inline-flex items-center gap-1.5 mt-4">${ph("squares-four", "text-[14px]")}Open the widget gallery</a></div>`}`;
    host.querySelector("[data-new]").onclick = () => openEditor({ onSaved: reload });
    host.querySelectorAll("[data-w]").forEach(async (sec) => {
      const w = rows.find((x) => String(x.id) === sec.dataset.w); const b = sec.querySelector("[data-body]");
      if (w.builtin) { sec.querySelector("[data-sub]").textContent = "Built-in report"; paintBuiltin(b, w.builtin, 240); return; }
      try { const d = await api(`/query/widgets/${w.id}/data`); if (!b.isConnected) return; const sb = sec.querySelector("[data-sub]"); sb.textContent = d.text ? `${d.text}` : ""; sb.title = d.text || ""; w._text = d.text; paintChart(b, d, { height: 220 }); }
      catch (e) { b.innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
    });
    host.querySelectorAll("[data-mv]").forEach((b) => b.onclick = async () => {
      const ids = rows.map((x) => x.id); const i = ids.indexOf(+b.dataset.id); const j = i + +b.dataset.mv; if (j < 0 || j >= ids.length) return;
      [ids[i], ids[j]] = [ids[j], ids[i]];
      try { await api("/query/widgets/order", { method: "POST", body: { ids } }); reload(); } catch (e) { toast(e.message, true); }
    });
    host.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
      const w = rows.find((x) => String(x.id) === b.dataset.del);
      if (!(await askConfirm({ title: `Remove “${w.title}”?`, body: "The widget leaves My dashboard. Its saved query stays.", verb: "Remove", danger: true }))) return;
      try { await api(`/query/widgets/${w.id}`, { method: "DELETE" }); reload(); } catch (e) { toast(e.message, true); }
    });
    host.querySelectorAll("[data-ed]").forEach((b) => b.onclick = () => {
      const w = rows.find((x) => String(x.id) === b.dataset.ed);
      openEditor({ id: w.id, title: w.title, chart: w.chart, group_by: w.group_by, width: w.width, source: w.saved_id ? { saved: w.saved_id } : { text: w._text || "" }, onSaved: reload });
    });
  }

  VIEWS.workspace = workspaceView;
  VIEWS.savedqueries = savedView;
  VIEWS.widgets = widgetsView;
  window.aetherMyDashboard = myDashboard;
  window.aetherWidgetEditor = openEditor;
  try { if (["workspace", "savedqueries", "widgets"].includes(state.route) && document.getElementById("view")) render(); } catch (e) { /* first paint only */ }
})();
