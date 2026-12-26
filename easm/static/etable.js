/* etable.js — one table standard for the console, on the vendored Tabulator 6.7.1 (static/vendor/tabulator).

   window.easmTable(el, opts) -> api

   WHAT YOU GET: header filter on every data column (value list with counts + type-to-search + multi-select, "contains"
   text, number min/max, date from/to), click-to-sort headers, pagination with page sizes and "x–y of N", a column
   picker, per-table localStorage (hidden columns, widths, page size, sort), resizable columns, sticky header, active
   filters as removable chips with "Clear all", global search, CSV export of every filtered row, single-line cells with
   ellipsis + tooltip, row click, checkbox selection kept across pages, loading and empty states, light/dark styling
   from the app's CSS variables (compact ~36 px rows).

   OPTIONS (all optional except columns and data/url):
     key          "assets"                 localStorage key (etable.<key>) — one per table
     mode         "local" | "remote"       local: you pass every row in `data`; remote: the server pages/sorts/filters
     data         [...]                    rows for local mode (api.setData(rows) replaces them)
     url          "/api/easm/x" | () => s  remote endpoint (GET; gets page,size,sort,dir,q + filter params; answers
                                           {rows,total}); values=<col>&vsearch=&vlimit= answers {values:[{value,n,label?}],
                                           total_values,truncated}; format=csv answers a CSV download
     params       () => ({...})            extra params sent with every remote request (scope, page-level toggles)
     fetch        async (params) => ({rows,total})       replaces the built-in remote GET
     fetchValues  async (col, vsearch, params) => ({values,total_values,truncated})
     exportCsv    (params) => void         replaces the built-in remote CSV download
     columns      [{ field, title,         field = row key (and the server column name unless `param` is given)
                     param,                server column name for f_/q_/min_/max_/from_/to_/values= and sort=
                     filter,               "values" (default) | "text" | "number" | "date" | false
                     filterParam,          values filter sent as <filterParam>=a|b (an endpoint's existing param) instead
                                           of f_<param>=a|b; `defaultFilter: [...]` = the value when "cleared"
                     valuesList,           [{value,label}] fixed choices (no server lookup); valuesFn(search) => Promise same;
                                           labels {value: label} names the values (server counts kept)
                     sortable,             default true; sortParam = server sort key (default param)
                     render(row),          cell HTML (escape yourself!); default: escaped value
                     value(row),           raw value for local filter/sort/CSV (default row[field]); values(row) => [..]
                                           for multi-valued cells (tags)
                     tooltip(row),         tooltip text (default: the cell's text)
                     csv(row),             CSV text (default value(row))
                     width, minWidth, widthGrow, hidden, frozen, align, headerTitle, cssClass,
                     noChip }]              noChip: the page shows this filter as its own chip (a facet pill)
     selectable   { id: (row) => key, onChange(ids, rows), initial: [ids] }   a checkbox column; selection survives paging
     rowClick     (row, event) => void     ignored when the click lands on a button / link / input / select
     search       true                     show the global search box (local: matches searchText(row); remote: q=)
     searchText   (row) => string          local search haystack (default: every column's text)
     searchPlaceholder, exportButton(true), exportName("export"), title (shown left of the toolbar), empty
                  (string or (state) => string), pageSizes([25,50,100,250]), pageSize(25), maxHeight("calc(100vh - 250px)"),
                  initial ({q,page,size,sort:{field,dir},filters}) — e.g. easmTable.fromParams(routeQuery, columns),
                  onChange(state, params) — after every reload (write the URL here), onRender(tableEl) — after rows paint,
                  onLoad(response) — the raw remote answer (counts, facets...), extraChips(() => [{label, clear}]),
                  persistFilters(false), toolbarEl (render the toolbar into another element)

   API: reload(), setData(rows), getState(), params() (filters+sort+q as request/URL params), setFilter(field, f|null),
        getFilter(field), clearFilters(), setSearch(q), setPage(n), selected(), clearSelection(), exportCsv(),
        rows() (current page rows), table (the Tabulator instance), destroy()
   Filter objects: {values:[..]} | {text:"x"} | {min, max} | {from:"YYYY-MM-DD", to:"YYYY-MM-DD"}. The value "__empty__"
   matches empty / NULL cells.

   ---------------------------------------------------------------------------------------------------------------
   GUIDE — migrating a table

   A) Client-side (the endpoint returns the whole list, a few hundred rows at most):
        const rows = (await api("/identities")).rows;
        const t = easmTable($("#host", v), {
          key: "identities", data: rows, search: true, exportName: "identities",
          columns: [
            { field: "name", title: "Name", filter: "text", render: (r) => `<a href="#" data-x="${esc(r.name)}">${esc(r.name)}</a>` },
            { field: "type", title: "Type" },                                  // value list with counts
            { field: "tags", title: "Tags", values: (r) => (r.tags || "").split(",").filter(Boolean) },
            { field: "risk", title: "Risk", filter: "number" },
            { field: "last_seen", title: "Last seen", filter: "date", render: (r) => rel(r.last_seen) },
          ],
          rowClick: (r) => openIdentityPanel(r),
        });
      Sorting, filtering, paging and CSV all run in the browser. Call t.setData(newRows) after a refresh.

   B) Remote (the server pages; anything that can exceed ~2,000 rows):
      Server: describe the columns once with easm/table_query.py and let it add the generic params to your Where:
        COLS = {"ip": tq.Col("h.ip", sort="h.ip_num"), "risk": tq.Col("h.risk", kind="number"),
                "last_seen": tq.Col("h.last_seen", kind="date")}
        tq.apply(w, COLS, p)                       # f_/q_/min_/max_/from_/to_ filters as named Where clauses
        if p.get("values"): return tq.values(COLS, p, "FROM hosts h", w, key="h.ip")
        order = tq.order_by(COLS, p) or default_order
      Client:
        const t = easmTable($("#host", v), {
          key: "hosts", mode: "remote", url: "/api/easm/explore/hosts", params: () => ({ facets: 0 }),
          initial: easmTable.fromParams(state.routeQuery, COLUMNS), onChange: (s, p) => EX.setUrl("hosts", p),
          columns: COLUMNS, rowClick: (r) => openHost(r.ip), selectable: { id: (r) => r.ip } });
      The table sends page, size, sort, dir, q and one param per active filter; the value list asks values=<col>.
   --------------------------------------------------------------------------------------------------------------- */
(function () {
  "use strict";
  const PAGE_SIZES = [25, 50, 100, 250];
  const EMPTY = "__empty__";
  const H = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const N = (n) => (n == null ? "0" : Number(n).toLocaleString());
  const plainOf = (html) => { const d = document.createElement("div"); d.innerHTML = String(html == null ? "" : html); return (d.textContent || "").replace(/\s+/g, " ").trim(); };
  const isEmptyVal = (x) => x == null || x === "" || (Array.isArray(x) && !x.length);
  const ICON = {
    funnel: '<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path fill="currentColor" d="M2 3.2c0-.4.3-.7.7-.7h10.6c.4 0 .7.3.7.7 0 .2-.1.4-.2.5L10 8v4.3c0 .3-.2.5-.4.6l-2.3 1c-.4.2-.9-.1-.9-.6V8L2.2 3.7c-.1-.1-.2-.3-.2-.5z"/></svg>',
    up: '<svg viewBox="0 0 16 16" width="10" height="10" aria-hidden="true"><path fill="currentColor" d="M8 4l5 6H3z"/></svg>',
    down: '<svg viewBox="0 0 16 16" width="10" height="10" aria-hidden="true"><path fill="currentColor" d="M8 12L3 6h10z"/></svg>',
    both: '<svg viewBox="0 0 16 16" width="10" height="10" aria-hidden="true"><path fill="currentColor" opacity=".55" d="M8 2l4 4.5H4zM8 14l-4-4.5h8z"/></svg>',
    x: '<svg viewBox="0 0 16 16" width="10" height="10" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" d="M4 4l8 8M12 4l-8 8"/></svg>',
    cols: '<svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="1.5" d="M2.5 3h11v10h-11zM6.2 3v10M9.8 3v10"/></svg>',
    dl: '<svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M8 2.5v7.5M4.8 7l3.2 3.2L11.2 7M3 13.5h10"/></svg>',
    search: '<svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M10.5 10.5L14 14"/></svg>',
  };

  /* ------------------------------------------------------------------ styling (app CSS variables, light + dark) */
  function injectCss() {
    if (document.getElementById("etable-css")) return;
    const s = document.createElement("style");
    s.id = "etable-css";
    s.textContent = `
.et-wrap{position:relative;font-size:13px;color:rgb(var(--c-fg))}
.et-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px;padding:8px 12px;border-bottom:1px solid rgb(var(--c-border))}
.et-title{font-size:14px;font-weight:600;margin-right:4px}
.et-search{position:relative;display:inline-flex;align-items:center}
.et-search svg{position:absolute;left:9px;color:rgb(var(--c-muted));pointer-events:none}
.et-search input{height:30px;width:min(320px,70vw);border:1px solid rgb(var(--c-border));border-radius:8px;background:rgb(var(--c-surface));color:rgb(var(--c-fg));padding:0 10px 0 28px;font-size:12.5px;outline:none}
.et-search input:focus{border-color:rgb(var(--c-borderStrong))}
.et-chips{display:flex;flex-wrap:wrap;align-items:center;gap:5px;min-width:0}
.et-chip{display:inline-flex;align-items:center;gap:6px;height:24px;max-width:340px;padding:0 6px 0 9px;border-radius:999px;border:1px solid rgb(var(--c-accent)/.3);background:rgb(var(--c-accent)/.08);color:rgb(var(--c-accent));font-size:12px;cursor:pointer}
.et-chip span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.et-chip:hover{background:rgb(var(--c-accent)/.15)}
.et-clear{height:24px;padding:0 6px;font-size:12px;color:rgb(var(--c-muted));background:none;border:0;cursor:pointer}
.et-clear:hover{color:rgb(var(--c-fg))}
.et-right{margin-left:auto;display:flex;align-items:center;gap:6px}
.et-count{font-size:12px;color:rgb(var(--c-muted));white-space:nowrap;font-variant-numeric:tabular-nums}
.et-btn{display:inline-flex;align-items:center;gap:5px;height:28px;padding:0 9px;border-radius:7px;border:1px solid rgb(var(--c-border));background:rgb(var(--c-surface));color:rgb(var(--c-fg2));font-size:12.5px;cursor:pointer;white-space:nowrap}
.et-btn:hover:not(:disabled){border-color:rgb(var(--c-borderStrong));color:rgb(var(--c-fg))}
.et-btn:disabled{opacity:.4;cursor:default}
.et-btn.primary{background:rgb(var(--c-accent-solid));border-color:rgb(var(--c-accent-solid));color:#fff}
.et-grid{position:relative}
.et-loading{position:absolute;inset:0;display:none;align-items:flex-start;justify-content:center;padding-top:60px;background:rgb(var(--c-surface)/.55);z-index:12;font-size:12.5px;color:rgb(var(--c-muted))}
.et-wrap.is-loading .et-loading{display:flex}
.et-foot{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:8px 12px;border-top:1px solid rgb(var(--c-border));font-size:12.5px;color:rgb(var(--c-muted))}
.et-foot select,.et-pop select{height:28px;border:1px solid rgb(var(--c-border));border-radius:7px;background:rgb(var(--c-surface));color:rgb(var(--c-fg));font-size:12px;padding:0 4px}
.et-pg{display:flex;align-items:center;gap:6px}
.et-empty{padding:34px 16px;text-align:center;color:rgb(var(--c-muted));font-size:13px;white-space:normal}
/* Tabulator re-skin */
.et-wrap .tabulator{border:0;background:transparent;font-size:13px;color:rgb(var(--c-fg))}
.et-wrap .tabulator .tabulator-header{font-size:12px;background:rgb(var(--c-thead));border-bottom:1px solid rgb(var(--c-border));color:rgb(var(--c-fg2));font-weight:500}
.et-wrap .tabulator .tabulator-header .tabulator-col{background:rgb(var(--c-thead));border-right:0}
.et-wrap .tabulator .tabulator-header .tabulator-col .tabulator-col-content{padding:7px 8px}
.et-wrap .tabulator .tabulator-header .tabulator-col:hover{background:rgb(var(--c-surface2))}
.et-wrap .tabulator .tabulator-tableholder{background:rgb(var(--c-surface))}
.et-wrap .tabulator .tabulator-tableholder .tabulator-table{background:rgb(var(--c-surface));color:rgb(var(--c-fg))}
.et-wrap .tabulator-row{background:rgb(var(--c-surface));border-bottom:1px solid rgb(var(--c-border)/.7);min-height:36px}
.et-wrap .tabulator-row.tabulator-row-even{background:rgb(var(--c-surface))}
.et-wrap .tabulator-row.tabulator-selectable:hover,.et-wrap .tabulator-row:hover{background:rgb(var(--c-row-hover))}
.et-wrap.et-click .tabulator-row{cursor:pointer}
.et-wrap .tabulator-row.et-sel{background:rgb(var(--c-accent)/.07)}
.et-wrap .tabulator-row .tabulator-cell{padding:6px 8px;border-right:0;line-height:20px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:middle}
.et-wrap .tabulator-row .tabulator-cell.tabulator-frozen{background:inherit}
.et-wrap .tabulator .tabulator-frozen.tabulator-frozen-left{border-right:1px solid rgb(var(--c-border)/.6)}
.et-wrap .tabulator .tabulator-col-resize-handle:hover{background:rgb(var(--c-accent)/.25)}
.et-wrap .tabulator .tabulator-placeholder{background:rgb(var(--c-surface))}
.et-wrap .tabulator .tabulator-placeholder .tabulator-placeholder-contents{color:rgb(var(--c-muted));font-size:13px;font-weight:400;padding:0}
.et-cell{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
/* one line per cell, whatever the content's own classes say (the console's text-wrap:pretty would re-enable wrapping) */
.et-wrap .tabulator-cell,.et-wrap .tabulator-cell *{white-space:nowrap!important;text-wrap:nowrap!important}
.et-wrap .tabulator-cell .line-clamp-1,.et-wrap .tabulator-cell .line-clamp-2{display:inline!important;-webkit-line-clamp:unset!important}
.et-h{display:flex;align-items:center;gap:3px;min-width:0;white-space:nowrap;user-select:none}
.et-ht{overflow:hidden;text-overflow:ellipsis}
.et-sort{display:inline-flex;color:rgb(var(--c-muted));opacity:0;transition:opacity .12s}
.tabulator-col:hover .et-sort{opacity:.8}
.et-h.sorted .et-sort{opacity:1;color:rgb(var(--c-accent))}
.et-fbtn{display:inline-grid;place-items:center;width:20px;height:20px;margin-left:auto;flex:none;border-radius:5px;border:0;background:none;color:rgb(var(--c-muted));opacity:.55;cursor:pointer}
.tabulator-col:hover .et-fbtn{opacity:1}
.et-fbtn:hover{background:rgb(var(--c-surface2));color:rgb(var(--c-fg))}
.et-h.filtered .et-fbtn{opacity:1;color:rgb(var(--c-accent));background:rgb(var(--c-accent)/.12)}
.et-ck{width:15px;height:15px;accent-color:rgb(var(--c-accent-solid));cursor:pointer;vertical-align:middle}
/* popovers */
.et-pop{position:fixed;z-index:96;width:290px;max-width:calc(100vw - 16px);background:rgb(var(--c-surface));color:rgb(var(--c-fg));border:1px solid rgb(var(--c-border));border-radius:10px;box-shadow:0 12px 32px -8px rgba(16,24,40,.28);padding:6px;font-size:13px}
.et-pop-h{display:flex;align-items:center;justify-content:space-between;padding:4px 6px 6px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:rgb(var(--c-muted))}
.et-pop input[type=text],.et-pop input[type=search],.et-pop input[type=number],.et-pop input[type=date]{height:30px;width:100%;border:1px solid rgb(var(--c-border));border-radius:7px;background:rgb(var(--c-surface));color:rgb(var(--c-fg));padding:0 8px;font-size:12.5px;outline:none}
.et-pop input:focus{border-color:rgb(var(--c-borderStrong))}
.et-vlist{max-height:260px;overflow-y:auto;margin-top:4px}
.et-vrow{position:relative;display:flex;align-items:center;gap:8px;padding:5px 6px;border-radius:6px;cursor:pointer}
.et-vrow:hover{background:rgb(var(--c-surface2))}
.et-vrow .et-vbar{position:absolute;left:6px;bottom:1px;height:2px;border-radius:2px;background:rgb(var(--c-accent)/.25)}
.et-vrow .et-vl{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.et-vrow .et-vn{font-size:11.5px;color:rgb(var(--c-muted));font-variant-numeric:tabular-nums}
.et-vnote{padding:6px;font-size:11.5px;color:rgb(var(--c-muted))}
.et-pop-f{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-top:6px;padding-top:6px;border-top:1px solid rgb(var(--c-border))}
.et-links{display:flex;gap:10px;padding:2px 6px;font-size:11.5px}
.et-links button{background:none;border:0;padding:0;color:rgb(var(--c-accent));cursor:pointer}
.et-links button.m{color:rgb(var(--c-muted))}
.et-grid2{display:grid;grid-template-columns:1fr 1fr;gap:6px;padding:0 4px}
.et-lbl{font-size:11px;color:rgb(var(--c-muted));margin:0 0 3px}
.et-crow{display:flex;align-items:center;gap:8px;padding:5px 6px;border-radius:6px;cursor:pointer}
.et-crow:hover{background:rgb(var(--c-surface2))}
`;
    document.head.appendChild(s);
  }

  /* ------------------------------------------------------------------ storage */
  const store = {
    get(k) { try { return JSON.parse(localStorage.getItem("etable." + k) || "null") || {}; } catch (e) { return {}; } },
    set(k, v) { try { localStorage.setItem("etable." + k, JSON.stringify(v)); } catch (e) { /* private mode / quota */ } },
  };

  /* ------------------------------------------------------------------ params <-> filter state */
  const pname = (c) => c.param || c.field;
  function filterToParams(c, f, out) {
    if (!f) return;
    const p = pname(c);
    if (f.values && f.values.length) out[c.filterParam || "f_" + p] = f.values.join("|");
    if (f.text) out["q_" + p] = f.text;
    if (f.min != null && f.min !== "") out["min_" + p] = f.min;
    if (f.max != null && f.max !== "") out["max_" + p] = f.max;
    if (f.from) out["from_" + p] = f.from;
    if (f.to) out["to_" + p] = f.to;
  }
  function fromParams(q, columns) {
    q = q || {};
    const filters = {};
    (columns || []).forEach((c) => {
      if (!c || !c.field || c.filter === false) return;
      const p = pname(c), f = {};
      const vk = c.filterParam || "f_" + p;
      if (q[vk] != null && q[vk] !== "") f.values = String(q[vk]).split("|").map((x) => x.trim()).filter(Boolean);
      if (q["q_" + p]) f.text = String(q["q_" + p]);
      if (q["min_" + p] != null && q["min_" + p] !== "") f.min = q["min_" + p];
      if (q["max_" + p] != null && q["max_" + p] !== "") f.max = q["max_" + p];
      if (q["from_" + p]) f.from = String(q["from_" + p]);
      if (q["to_" + p]) f.to = String(q["to_" + p]);
      if (Object.keys(f).length) filters[c.field] = f;
    });
    const out = { filters };
    if (q.q) out.q = String(q.q);
    if (+q.page > 1) out.page = +q.page;
    if (PAGE_SIZES.includes(+q.size) || [200, 500].includes(+q.size)) out.size = +q.size;
    if (q.sort) {
      const c = (columns || []).find((x) => x && (x.sortParam || pname(x)) === q.sort);
      if (c) out.sort = { field: c.field, dir: q.dir === "asc" ? "asc" : "desc" };
    }
    return out;
  }
  const filterActive = (f) => !!f && ((f.values && f.values.length) || f.text || (f.min != null && f.min !== "") || (f.max != null && f.max !== "") || f.from || f.to);
  const sameVals = (a, b) => JSON.stringify([...(a || [])].sort()) === JSON.stringify([...(b || [])].sort());

  /* ------------------------------------------------------------------ popover */
  let openPop = null;
  function closePop() { if (openPop) { openPop.remove(); openPop = null; } }
  function popover(anchor, html, width) {
    closePop();
    const pop = document.createElement("div");
    pop.className = "et-pop";
    if (width) pop.style.width = width + "px";
    pop.innerHTML = html;
    document.body.appendChild(pop);
    const place = () => {
      const r = anchor.getBoundingClientRect(), h = pop.offsetHeight, w = pop.offsetWidth;
      const below = r.bottom + 4 + h <= window.innerHeight - 8;
      pop.style.top = Math.max(8, below ? r.bottom + 4 : r.top - h - 4) + "px";
      pop.style.left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + "px";
      if (r.left + w < window.innerWidth - 8 && r.right - w < 8) pop.style.left = Math.max(8, r.left) + "px";
    };
    place();
    pop._place = place;
    const off = (e) => { if (!pop.contains(e.target) && !anchor.contains(e.target)) { done(); } };
    const key = (e) => { if (e.key === "Escape") { e.stopPropagation(); done(); if (anchor.focus) anchor.focus(); } };
    const done = () => { pop.remove(); document.removeEventListener("mousedown", off, true); document.removeEventListener("keydown", key, true); if (openPop === pop) openPop = null; };
    setTimeout(() => { document.addEventListener("mousedown", off, true); document.addEventListener("keydown", key, true); }, 0);
    pop._close = done;
    openPop = pop;
    return pop;
  }

  /* ------------------------------------------------------------------ the table */
  function easmTable(el, opts) {
    if (typeof el === "string") el = document.querySelector(el);
    if (!el) throw new Error("easmTable: no element");
    if (!window.Tabulator) throw new Error("easmTable: Tabulator is not loaded (/static/vendor/tabulator/tabulator.min.js)");
    injectCss();
    const o = Object.assign({ mode: opts && (opts.url || opts.fetch) ? "remote" : "local", search: true, exportButton: true, exportName: "export",
      pageSizes: PAGE_SIZES, pageSize: 25, maxHeight: "calc(100vh - 250px)", empty: "No rows to show." }, opts || {});
    const remote = o.mode === "remote";
    const cols = (o.columns || []).filter(Boolean).map((c) => Object.assign({ sortable: true, filter: "values" }, c));
    const colBy = Object.fromEntries(cols.map((c) => [c.field, c]));
    const saved = o.key ? store.get(o.key) : {};
    const init = o.initial || {};
    const st = {
      q: init.q || "", page: init.page || 1,
      size: init.size || (o.pageSizes.includes(saved.size) ? saved.size : o.pageSize),
      sort: init.sort || (saved.sort && colBy[saved.sort.field] ? saved.sort : (o.sort || null)),
      filters: {}, hidden: Object.assign({}, saved.hidden || {}), widths: Object.assign({}, saved.widths || {}),
    };
    cols.forEach((c) => { if (c.defaultFilter) st.filters[c.field] = { values: [...c.defaultFilter] }; if (c.hidden && !(c.field in st.hidden)) st.hidden[c.field] = true; });
    Object.assign(st.filters, (o.persistFilters && saved.filters) || {}, init.filters || {});
    const persist = () => { if (o.key) store.set(o.key, { size: st.size, sort: st.sort, hidden: st.hidden, widths: st.widths, filters: o.persistFilters ? st.filters : undefined }); };
    let all = Array.isArray(o.data) ? o.data.slice() : [];       // local rows
    let pageRows = [], total = 0, seq = 0, lastResp = null, destroyed = false;
    const selected = new Map((((o.selectable || {}).initial) || []).map((id) => [String(id), null]));
    const valCache = {};                                          // field -> {value: label} for chip labels

    /* ---- DOM */
    el.innerHTML = "";
    const wrap = document.createElement("div");
    wrap.className = "et-wrap" + (o.rowClick ? " et-click" : "");
    wrap.innerHTML = `<div class="et-bar">${o.title ? `<span class="et-title">${o.title}</span>` : ""}
        ${o.search ? `<label class="et-search">${ICON.search}<input type="search" data-et-q placeholder="${H(o.searchPlaceholder || "Search…")}" value="${H(st.q)}" autocomplete="off" aria-label="Search this table"/></label>` : ""}
        <div class="et-chips" data-et-chips></div>
        <div class="et-right"><span class="et-count" data-et-count></span>
          <button type="button" class="et-btn" data-et-cols title="Show / hide columns">${ICON.cols}Columns</button>
          ${o.exportButton ? `<button type="button" class="et-btn" data-et-csv title="Download every row that matches the filters">${ICON.dl}Export CSV</button>` : ""}</div></div>
      <div class="et-grid"><div data-et-tab></div><div class="et-loading"><span>Loading…</span></div></div>
      <div class="et-foot" data-et-foot></div>`;
    el.appendChild(wrap);
    const bar = wrap.querySelector(".et-bar");
    if (o.toolbarEl) { o.toolbarEl.appendChild(bar); bar.classList.add("et-wrap"); bar.style.borderBottom = "0"; bar.style.padding = "0"; }
    const $q = bar.querySelector("[data-et-q]"), $chips = bar.querySelector("[data-et-chips]"), $count = bar.querySelector("[data-et-count]");
    const $foot = wrap.querySelector("[data-et-foot]");
    // this table's own elements only: a table nested in another's row (a detail panel) keeps its heads and checkboxes
    const own = (sel) => [...wrap.querySelectorAll(sel)].filter((x) => x.closest(".et-wrap") === wrap);
    const placeholder = document.createElement("div");
    placeholder.className = "et-empty";

    /* ---- cell helpers */
    const rawOf = (c, r) => (c.value ? c.value(r) : r[c.field]);
    const valsOf = (c, r) => {
      if (c.values) { const v = c.values(r); return (v && v.length ? v : [EMPTY]).map((x) => (x == null || x === "" ? EMPTY : String(x))); }
      const v = rawOf(c, r); return [v == null || v === "" ? EMPTY : String(v)];
    };
    const textOf = (c, r) => { if (c.tooltip) return String(c.tooltip(r) || ""); if (c.render) return plainOf(c.render(r)); const v = rawOf(c, r); return v == null ? "" : String(v); };
    const csvOf = (c, r) => { if (c.csv) return c.csv(r); const v = rawOf(c, r); if (v != null && typeof v !== "object") return v; return textOf(c, r); };
    const labelOf = (c, v) => { if (v === EMPTY) return "(empty)"; if (c.labels && c.labels[v] != null) return c.labels[v]; const fix = (c.valuesList || []).find((x) => String(x.value) === String(v)); if (fix) return fix.label || String(v); return (valCache[c.field] || {})[v] || String(v); };

    /* ---- Tabulator columns */
    const selId = o.selectable ? (o.selectable.id || ((r) => r.id)) : null;
    const headHtml = (c) => `<span class="et-h" data-et-h="${H(c.field)}"><span class="et-ht" title="${H(c.headerTitle || c.title)}">${c.titleHtml || H(c.title)}</span>${c.sortable ? `<span class="et-sort">${ICON.both}</span>` : ""}${c.filter ? `<button type="button" class="et-fbtn" data-et-f="${H(c.field)}" title="Filter ${H(c.title)}" aria-label="Filter ${H(c.title)}">${ICON.funnel}</button>` : ""}</span>`;
    const tcols = [];
    if (selId) {
      tcols.push({ field: "__sel", title: "", width: 40, minWidth: 40, resizable: false, headerSort: false, frozen: true, hozAlign: "center", headerHozAlign: "center",
        titleFormatter: () => '<input type="checkbox" class="et-ck" data-et-all aria-label="Select all rows on this page"/>',
        formatter: (cell) => { const r = cell.getRow().getData(); return `<input type="checkbox" class="et-ck" data-et-ck="${H(selId(r))}" ${selected.has(String(selId(r))) ? "checked" : ""} aria-label="Select row"/>`; } });
    }
    cols.forEach((c) => {
      const w = st.widths[c.field] || c.width;
      tcols.push({
        field: c.field, title: c.title, visible: !st.hidden[c.field], frozen: !!c.frozen, headerSort: false, resizable: c.resizable !== false,
        width: w, widthGrow: c.widthGrow, minWidth: Math.max(c.minWidth || 0, Math.ceil(String(c.title || "").length * 6.9 + (c.filter ? 22 : 0) + (c.sortable ? 12 : 0) + 18)), hozAlign: c.align || "left", cssClass: c.cssClass || "",
        titleFormatter: () => headHtml(c),
        formatter: (cell) => {
          const r = cell.getRow().getData();
          const html = c.render ? c.render(r) : H(rawOf(c, r) == null || rawOf(c, r) === "" ? "—" : rawOf(c, r));
          const tip = textOf(c, r);
          cell.getElement().title = tip && tip !== "—" ? tip : "";
          return html == null ? "" : String(html);
        },
      });
    });
    const tab = new window.Tabulator(wrap.querySelector("[data-et-tab]"), {
      data: [], columns: tcols, layout: o.layout || "fitColumns", maxHeight: o.maxHeight, renderVertical: "basic",
      placeholder, index: "__etid", columnDefaults: { headerSort: false, tooltip: false, headerTooltip: false },
    });
    let built = false;
    const ready = new Promise((res) => tab.on("tableBuilt", () => { built = true; res(); }));

    /* ---- header painting (sort caret, filter state) */
    const paintHeads = () => {
      own("[data-et-h]").forEach((h) => {
        const c = colBy[h.dataset.etH]; if (!c) return;
        const sorted = st.sort && st.sort.field === c.field;
        h.classList.toggle("sorted", !!sorted);
        const s = h.querySelector(".et-sort"); if (s) s.innerHTML = sorted ? (st.sort.dir === "asc" ? ICON.up : ICON.down) : ICON.both;
        const f = st.filters[c.field];
        h.classList.toggle("filtered", filterActive(f) && !(c.defaultFilter && f.values && sameVals(f.values, c.defaultFilter) && !f.text));
      });
      const all_ = own("[data-et-all]")[0];
      if (all_) { const ids = pageRows.map((r) => String(selId(r))); const n = ids.filter((i) => selected.has(i)).length; all_.checked = !!ids.length && n === ids.length; all_.indeterminate = n > 0 && n < ids.length; }
    };

    /* ---- local engine */
    const localMatch = (r, skip) => {
      if (st.q && !skip.q) { const hay = (o.searchText ? o.searchText(r) : cols.map((c) => textOf(c, r)).join(" ")).toLowerCase(); if (!hay.includes(st.q.toLowerCase())) return false; }
      for (const c of cols) {
        if (c.field === skip.field) continue;
        const f = st.filters[c.field]; if (!filterActive(f)) continue;
        if (f.values && f.values.length) { const vs = valsOf(c, r); if (!vs.some((x) => f.values.includes(x))) return false; }
        const raw = rawOf(c, r);
        if (f.text && !textOf(c, r).toLowerCase().includes(String(f.text).toLowerCase()) && !String(raw == null ? "" : raw).toLowerCase().includes(String(f.text).toLowerCase())) return false;
        if ((f.min != null && f.min !== "") || (f.max != null && f.max !== "")) {
          const n = parseFloat(raw); if (isNaN(n)) return false;
          if (f.min !== "" && f.min != null && n < +f.min) return false;
          if (f.max !== "" && f.max != null && n > +f.max) return false;
        }
        if (f.from || f.to) { const d = String(raw || "").slice(0, 10); if (!d) return false; if (f.from && d < f.from) return false; if (f.to && d > f.to) return false; }
      }
      return true;
    };
    const cmp = (a, b) => {
      const na = typeof a === "number" ? a : (a != null && a !== "" && /^-?\d+(\.\d+)?$/.test(String(a)) ? +a : NaN);
      const nb = typeof b === "number" ? b : (b != null && b !== "" && /^-?\d+(\.\d+)?$/.test(String(b)) ? +b : NaN);
      if (!isNaN(na) && !isNaN(nb)) return na - nb;
      if (a == null || a === "") return (b == null || b === "") ? 0 : 1;
      if (b == null || b === "") return -1;
      return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
    };
    const localRows = () => {
      let rows = all.filter((r) => localMatch(r, {}));
      if (st.sort && colBy[st.sort.field]) {
        const c = colBy[st.sort.field], d = st.sort.dir === "asc" ? 1 : -1;
        const sv = (r) => (c.sortValue ? c.sortValue(r) : rawOf(c, r));
        rows = rows.map((r, i) => [r, i]).sort((x, y) => cmp(sv(x[0]), sv(y[0])) * d || x[1] - y[1]).map((x) => x[0]);
      }
      return rows;
    };

    /* ---- params */
    const params = () => {
      const p = {};
      if (st.q) p.q = st.q;
      cols.forEach((c) => {
        const f = st.filters[c.field];
        if (!filterActive(f) || c.noChip) return;
        if (c.defaultFilter && f.values && sameVals(f.values, c.defaultFilter) && !f.text) return;   // the default is implied
        filterToParams(c, f, p);
      });
      if (st.sort && colBy[st.sort.field]) { const c = colBy[st.sort.field]; p.sort = c.sortParam || pname(c); p.dir = st.sort.dir; }
      return p;
    };
    const reqParams = (extra) => Object.assign({}, typeof o.params === "function" ? o.params() : o.params || {}, params(), extra || {});
    const qs = (obj) => { const u = new URLSearchParams(); Object.entries(obj).forEach(([k, v]) => { if (v == null || v === "" || v === false) return; u.set(k, Array.isArray(v) ? v.join("|") : String(v)); }); return u.toString(); };
    const baseUrl = () => (typeof o.url === "function" ? o.url() : o.url);
    const getJson = async (obj) => {
      const u = baseUrl(), sep = u.includes("?") ? "&" : "?";
      const r = await fetch(u + sep + qs(obj), { credentials: "same-origin", headers: typeof authHeaders === "function" ? authHeaders() : {} });
      if (r.status === 401 && typeof onAuthLost === "function") onAuthLost();
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
      return r.json();
    };

    /* ---- render */
    const emptyMsg = () => { const any = st.q || cols.some((c) => filterActive(st.filters[c.field]) && !(c.defaultFilter && sameVals(st.filters[c.field].values, c.defaultFilter))); return any ? "No rows match these filters." : (typeof o.empty === "function" ? o.empty(st) : o.empty); };
    const paintFoot = () => {
      const pages = Math.max(1, Math.ceil(total / st.size)), from = total ? (st.page - 1) * st.size + 1 : 0, to = Math.min(total, st.page * st.size);
      const sizes = [...new Set([...o.pageSizes, st.size])].sort((a, b) => a - b);
      $foot.innerHTML = `<span class="et-range" data-et-range>${N(from)}–${N(to)} of ${N(total)}</span>
        <div class="et-pg"><label style="display:inline-flex;align-items:center;gap:6px">Rows <select data-et-size aria-label="Rows per page">${sizes.map((n) => `<option ${n === st.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
          <button type="button" class="et-btn" data-et-first ${st.page <= 1 ? "disabled" : ""} aria-label="First page">«</button>
          <button type="button" class="et-btn" data-et-prev ${st.page <= 1 ? "disabled" : ""}>Previous</button>
          <span style="font-variant-numeric:tabular-nums">Page ${N(st.page)} of ${N(pages)}</span>
          <button type="button" class="et-btn" data-et-next ${st.page >= pages ? "disabled" : ""}>Next</button>
          <button type="button" class="et-btn" data-et-last ${st.page >= pages ? "disabled" : ""} aria-label="Last page">»</button></div>`;
      $foot.querySelector("[data-et-size]").onchange = (e) => { st.size = +e.target.value; st.page = 1; persist(); load(); };
      $foot.querySelector("[data-et-first]").onclick = () => api.setPage(1);
      $foot.querySelector("[data-et-prev]").onclick = () => api.setPage(st.page - 1);
      $foot.querySelector("[data-et-next]").onclick = () => api.setPage(st.page + 1);
      $foot.querySelector("[data-et-last]").onclick = () => api.setPage(pages);
      $count.textContent = total ? `${N(total)} ${total === 1 ? "row" : "rows"}` : "";
    };
    const chipLabel = (c, f) => {
      const parts = [];
      if (f.values && f.values.length) parts.push(f.values.slice(0, 3).map((v) => labelOf(c, v)).join(", ") + (f.values.length > 3 ? ` +${f.values.length - 3}` : ""));
      if (f.text) parts.push(`contains “${f.text}”`);
      if (f.min != null && f.min !== "" && f.max != null && f.max !== "") parts.push(`${f.min}–${f.max}`);
      else if (f.min != null && f.min !== "") parts.push(`≥ ${f.min}`);
      else if (f.max != null && f.max !== "") parts.push(`≤ ${f.max}`);
      if (f.from || f.to) parts.push(`${f.from || "…"} → ${f.to || "…"}`);
      return `${c.title}: ${parts.join(" · ")}`;
    };
    const paintChips = () => {
      const chips = [];
      if (st.q && !o.search) chips.push({ label: `Search: ${st.q}`, clear: () => { st.q = ""; } });
      cols.forEach((c) => {
        const f = st.filters[c.field];
        if (!filterActive(f) || c.noChip) return;
        if (c.defaultFilter && f.values && sameVals(f.values, c.defaultFilter) && !f.text) return;
        chips.push({ label: chipLabel(c, f), clear: () => { if (c.defaultFilter) st.filters[c.field] = { values: [...c.defaultFilter] }; else delete st.filters[c.field]; } });
      });
      const extra = typeof o.extraChips === "function" ? (o.extraChips() || []) : [];
      const listed = [...chips, ...extra];
      $chips.innerHTML = listed.map((ch, i) => `<button type="button" class="et-chip" data-et-chip="${i}" title="Remove this filter"><span>${H(ch.label)}</span>${ICON.x}</button>`).join("")
        + (listed.length ? `<button type="button" class="et-clear" data-et-clearall>Clear all</button>` : "");
      $chips.querySelectorAll("[data-et-chip]").forEach((b) => b.onclick = () => { listed[+b.dataset.etChip].clear(); st.page = 1; load(); });
      const ca = $chips.querySelector("[data-et-clearall]");
      if (ca) ca.onclick = () => { if (typeof o.onClearAll === "function") o.onClearAll(); api.clearFilters(); };
    };
    const show = async (rows) => {
      await ready;
      if (destroyed) return;
      pageRows = rows;
      rows.forEach((r, i) => { r.__etid = i + 1; });
      placeholder.textContent = emptyMsg();
      await tab.replaceData(rows);
      own(".tabulator-row").forEach((rEl) => { const ck = rEl.querySelector("[data-et-ck]"); rEl.classList.toggle("et-sel", !!(ck && ck.checked)); });
      paintHeads(); paintFoot(); paintChips();
      if (o.onRender) o.onRender(wrap);
    };
    const load = async () => {
      const my = ++seq;
      closePop();
      wrap.classList.add("is-loading");
      try {
        if (remote) {
          const p = reqParams({ page: st.page, size: st.size });
          const d = o.fetch ? await o.fetch(p) : await getJson(p);
          if (my !== seq || destroyed) return;
          lastResp = d;
          total = d.total || 0;
          const pages = Math.max(1, Math.ceil(total / st.size));
          if (st.page > pages && total) { st.page = pages; return load(); }
          if (o.onLoad) o.onLoad(d);
          await show(d.rows || []);
        } else {
          const rows = localRows();
          total = rows.length;
          const pages = Math.max(1, Math.ceil(total / st.size));
          st.page = Math.min(Math.max(1, st.page), pages);
          await show(rows.slice((st.page - 1) * st.size, st.page * st.size));
        }
        if (o.onChange) o.onChange(api.getState(), params());
      } catch (e) {
        if (my !== seq || destroyed) return;
        await ready;
        placeholder.textContent = `Could not load: ${e.message || e}`;
        pageRows = []; total = 0;
        await tab.replaceData([]);
        paintFoot(); paintChips();
      } finally { if (my === seq) wrap.classList.remove("is-loading"); }
    };

    /* ---- value list for a column (counts over every other active filter) */
    const fetchValues = async (c, search) => {
      if (c.valuesList) { const s = (search || "").toLowerCase(); return { values: c.valuesList.filter((x) => !s || String(x.label || x.value).toLowerCase().includes(s)), total_values: c.valuesList.length }; }
      if (c.valuesFn) return c.valuesFn(search);
      if (remote) {
        const p = reqParams({ values: pname(c), vsearch: search || "", vlimit: 200 });
        // the column's own filter does not narrow its own value list
        const own = {}; filterToParams(c, st.filters[c.field] || {}, own); Object.keys(own).forEach((k) => delete p[k]);
        delete p.sort; delete p.dir;
        return o.fetchValues ? o.fetchValues(pname(c), search || "", p) : getJson(p);
      }
      const counts = new Map();
      all.forEach((r) => { if (!localMatch(r, { field: c.field })) return; new Set(valsOf(c, r)).forEach((v) => counts.set(v, (counts.get(v) || 0) + 1)); });
      const s = (search || "").toLowerCase();
      const list = [...counts.entries()].map(([value, n]) => ({ value, n })).filter((e) => !s || labelOf(c, e.value).toLowerCase().includes(s))
        .sort((a, b) => b.n - a.n || cmp(a.value, b.value));
      return { values: list.slice(0, 500), total_values: list.length, truncated: list.length > 500 };
    };

    const openFilter = (anchor, c) => {
      const f = st.filters[c.field] || {};
      const foot = `<div class="et-pop-f"><button type="button" class="et-btn" data-et-fx>Clear</button><button type="button" class="et-btn primary" data-et-fok>Apply</button></div>`;
      const head = `<div class="et-pop-h"><span>${H(c.title)}</span>${c.filter === "values" ? `<span style="text-transform:none;font-weight:400">count in the current result</span>` : ""}</div>`;
      const set = (nf) => { if (nf && filterActive(nf)) st.filters[c.field] = nf; else if (c.defaultFilter) st.filters[c.field] = { values: [...c.defaultFilter] }; else delete st.filters[c.field]; st.page = 1; pop._close(); load(); };
      let pop;
      if (c.filter === "text") {
        pop = popover(anchor, `${head}<div style="padding:0 4px"><div class="et-lbl">Contains</div><input type="text" data-et-t value="${H(f.text || "")}" placeholder="text"/></div>${foot}`);
        const t = pop.querySelector("[data-et-t]"); setTimeout(() => t.focus(), 0);
        t.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); set({ text: t.value.trim() }); } };
        pop.querySelector("[data-et-fok]").onclick = () => set({ text: t.value.trim() });
      } else if (c.filter === "number" || c.filter === "date") {
        const ty = c.filter === "number" ? "number" : "date";
        const a = c.filter === "number" ? ["min", "max", "Min", "Max"] : ["from", "to", "From", "To"];
        pop = popover(anchor, `${head}<div class="et-grid2"><div><div class="et-lbl">${a[2]}</div><input type="${ty}" data-et-a value="${H(f[a[0]] != null ? f[a[0]] : "")}"/></div><div><div class="et-lbl">${a[3]}</div><input type="${ty}" data-et-b value="${H(f[a[1]] != null ? f[a[1]] : "")}"/></div></div>${foot}`);
        const A = pop.querySelector("[data-et-a]"), B = pop.querySelector("[data-et-b]"); setTimeout(() => A.focus(), 0);
        const read = () => ({ [a[0]]: A.value.trim(), [a[1]]: B.value.trim() });
        [A, B].forEach((x) => { x.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); set(read()); } }; });
        pop.querySelector("[data-et-fok]").onclick = () => set(read());
      } else {
        const picked = new Set(f.values || []);
        pop = popover(anchor, `${head}<div style="padding:0 4px"><input type="search" data-et-vs placeholder="Find a value" autocomplete="off"/></div>
          <div class="et-links"><button type="button" data-et-va>Select shown</button><button type="button" class="m" data-et-vn>Clear selection</button></div>
          <div class="et-vlist" data-et-vl><div class="et-vnote">Loading values…</div></div>${foot}`, 300);
        const list = pop.querySelector("[data-et-vl]"), vs = pop.querySelector("[data-et-vs]");
        let shown = [], vseq = 0;
        const paint = (d) => {
          const vals = (d.values || []).map((e) => ({ value: String(e.value == null || e.value === "" ? EMPTY : e.value), label: e.label, n: e.n }));
          vals.forEach((e) => { if (e.label) (valCache[c.field] = valCache[c.field] || {})[e.value] = e.label; });
          [...picked].forEach((v) => { if (!vals.some((e) => e.value === v)) vals.unshift({ value: v, n: null }); });   // keep picked values visible
          shown = vals;
          const max = Math.max(1, ...vals.map((e) => e.n || 0));
          list.innerHTML = vals.length ? vals.map((e) => `<label class="et-vrow">${e.n != null ? `<span class="et-vbar" style="width:${Math.round((e.n / max) * 90)}%"></span>` : ""}<input type="checkbox" class="et-ck" value="${H(e.value)}" ${picked.has(e.value) ? "checked" : ""}/><span class="et-vl" title="${H(labelOf(c, e.value))}">${H(labelOf(c, e.value))}</span>${e.n != null ? `<span class="et-vn">${N(e.n)}</span>` : ""}</label>`).join("")
            + (d.truncated ? `<div class="et-vnote">Showing ${N(vals.length)} of ${N(d.total_values)} values — type to narrow.</div>` : "")
            : `<div class="et-vnote">No values${vs.value ? " match" : " in this result"}.</div>`;
          list.querySelectorAll("input").forEach((x) => { x.onchange = () => { x.checked ? picked.add(x.value) : picked.delete(x.value); }; });
          if (pop._place) pop._place();
        };
        const fetchNow = async () => { const my = ++vseq; try { const d = await fetchValues(c, vs.value.trim()); if (my === vseq && pop.isConnected) paint(d); } catch (e) { if (my === vseq) list.innerHTML = `<div class="et-vnote">Could not load values: ${H(e.message || e)}</div>`; } };
        let tm; vs.oninput = () => { clearTimeout(tm); tm = setTimeout(fetchNow, remote && !c.valuesList ? 220 : 0); };
        vs.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); set({ values: [...picked] }); } };
        setTimeout(() => vs.focus(), 0);
        pop.querySelector("[data-et-va]").onclick = () => { shown.forEach((e) => picked.add(e.value)); list.querySelectorAll("input").forEach((x) => { x.checked = true; }); };
        pop.querySelector("[data-et-vn]").onclick = () => { picked.clear(); list.querySelectorAll("input").forEach((x) => { x.checked = false; }); };
        pop.querySelector("[data-et-fok]").onclick = () => set({ values: [...picked] });
        fetchNow();
      }
      pop.querySelector("[data-et-fx]").onclick = () => set(null);
    };

    const openCols = (anchor) => {
      const pop = popover(anchor, `<div class="et-pop-h"><span>Columns</span></div><div class="et-vlist" style="max-height:340px">${cols.map((c) => `<label class="et-crow"><input type="checkbox" class="et-ck" data-et-col="${H(c.field)}" ${st.hidden[c.field] ? "" : "checked"}/><span class="et-vl">${H(c.title || c.field)}</span></label>`).join("")}</div>
        <div class="et-pop-f"><button type="button" class="et-btn" data-et-reset>Reset widths</button><button type="button" class="et-btn" data-et-showall>Show all</button></div>`, 240);
      pop.querySelectorAll("[data-et-col]").forEach((cb) => cb.onchange = () => {
        const f = cb.dataset.etCol, col = tab.getColumn(f);
        if (cb.checked) { delete st.hidden[f]; if (col) col.show(); } else { if (cols.filter((c) => !st.hidden[c.field]).length <= 1) { cb.checked = true; return; } st.hidden[f] = true; if (col) col.hide(); }
        persist();
      });
      pop.querySelector("[data-et-showall]").onclick = () => { st.hidden = {}; cols.forEach((c) => { const col = tab.getColumn(c.field); if (col) col.show(); }); persist(); pop._close(); };
      pop.querySelector("[data-et-reset]").onclick = () => { st.widths = {}; persist(); cols.forEach((c) => { const col = tab.getColumn(c.field); if (col && c.width) col.setWidth(c.width); }); tab.redraw(true); pop._close(); };
    };

    /* ---- events */
    tab.on("headerClick", (e, column) => {
      if (e.target.closest(".tabulator-col-resize-handle")) return;
      const field = column.getField();
      if (field === "__sel") return;
      const c = colBy[field]; if (!c) return;
      const fb = e.target.closest("[data-et-f]");
      if (fb) { e.stopPropagation(); openFilter(fb, c); return; }
      if (!c.sortable) return;
      const first = c.sortFirst || (c.filter === "number" || c.filter === "date" ? "desc" : "asc");
      if (!st.sort || st.sort.field !== field) st.sort = { field, dir: first };
      else if (st.sort.dir === first) st.sort = { field, dir: first === "asc" ? "desc" : "asc" };
      else st.sort = null;   // third click: back to the table's default order
      st.page = 1; persist(); load();
    });
    tab.on("columnResized", (column) => { st.widths[column.getField()] = Math.round(column.getWidth()); persist(); });
    tab.on("rowClick", (e, row) => {
      if (!o.rowClick) return;
      if (e.target.closest("button,a,input,select,textarea,label,[data-qm-open],[data-qmpop],.tabulator-cell[tabulator-field=\"__sel\"]")) return;
      if (window.getSelection && String(window.getSelection()).length > 2) return;   // the reader is selecting text
      o.rowClick(row.getData(), e);
    });
    wrap.addEventListener("change", (e) => {
      if (!selId || e.target.closest(".et-wrap") !== wrap) return;   // no checkbox column, or a nested table's own
      const ck = e.target.closest("[data-et-ck]");
      if (ck) {
        const id = ck.dataset.etCk, r = pageRows.find((x) => String(selId(x)) === id);
        if (ck.checked) selected.set(id, r); else selected.delete(id);
        const rEl = ck.closest(".tabulator-row"); if (rEl) rEl.classList.toggle("et-sel", ck.checked);
        paintHeads(); if (o.selectable && o.selectable.onChange) o.selectable.onChange([...selected.keys()], [...selected.values()]);
        return;
      }
      const a = e.target.closest("[data-et-all]");
      if (a) {
        pageRows.forEach((r) => { const id = String(selId(r)); if (a.checked) selected.set(id, r); else selected.delete(id); });
        own("[data-et-ck]").forEach((x) => { x.checked = a.checked; const rEl = x.closest(".tabulator-row"); if (rEl) rEl.classList.toggle("et-sel", a.checked); });
        if (o.selectable && o.selectable.onChange) o.selectable.onChange([...selected.keys()], [...selected.values()]);
      }
    });
    if ($q) { let tm; $q.oninput = () => { clearTimeout(tm); tm = setTimeout(() => { st.q = $q.value.trim(); st.page = 1; load(); }, 260); };
      $q.onkeydown = (e) => { if (e.key === "Enter") { clearTimeout(tm); st.q = $q.value.trim(); st.page = 1; load(); } }; }
    bar.querySelector("[data-et-cols]").onclick = (e) => { e.stopPropagation(); openCols(e.currentTarget); };
    const csvBtn = bar.querySelector("[data-et-csv]"); if (csvBtn) csvBtn.onclick = () => api.exportCsv();

    /* ---- CSV */
    const csvCell = (x) => { x = x == null ? "" : String(x); return /[",\n\r]/.test(x) || /^[=+\-@]/.test(x) ? '"' + (/^[=+\-@]/.test(x) ? "'" : "") + x.replace(/"/g, '""') + '"' : x; };
    const download = (name, text) => { const blob = new Blob(["\ufeff" + text], { type: "text/csv;charset=utf-8" }); const u = URL.createObjectURL(blob), a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 1500); };
    const toCsv = (rows) => { const vis = cols.filter((c) => !st.hidden[c.field] && c.csv !== false); return [vis.map((c) => csvCell(c.title)).join(","), ...rows.map((r) => vis.map((c) => csvCell(csvOf(c, r))).join(","))].join("\n"); };
    const stamp = () => { const d = new Date(), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`; };

    /* ---- api */
    const api = {
      table: tab,
      reload: () => load(),
      setData: (rows) => { all = Array.isArray(rows) ? rows.slice() : []; return load(); },
      getState: () => JSON.parse(JSON.stringify({ q: st.q, page: st.page, size: st.size, sort: st.sort, filters: st.filters, hidden: st.hidden })),
      params: () => params(),
      response: () => lastResp,
      setFilter: (field, f, noLoad) => { if (f && filterActive(f)) st.filters[field] = f; else if (colBy[field] && colBy[field].defaultFilter) st.filters[field] = { values: [...colBy[field].defaultFilter] }; else delete st.filters[field]; st.page = 1; if (!noLoad) return load(); },
      getFilter: (field) => (st.filters[field] ? JSON.parse(JSON.stringify(st.filters[field])) : null),
      clearFilters: (noLoad) => { st.filters = {}; cols.forEach((c) => { if (c.defaultFilter) st.filters[c.field] = { values: [...c.defaultFilter] }; }); st.q = ""; if ($q) $q.value = ""; st.page = 1; if (!noLoad) return load(); },
      setSearch: (q, noLoad) => { st.q = String(q || "").trim(); if ($q) $q.value = st.q; st.page = 1; if (!noLoad) return load(); },
      setSort: (field, dir) => { st.sort = field ? { field, dir: dir === "asc" ? "asc" : "desc" } : null; st.page = 1; persist(); return load(); },
      setPage: (n) => { const pages = Math.max(1, Math.ceil(total / st.size)); st.page = Math.min(Math.max(1, +n || 1), pages); return load(); },
      selected: () => [...selected.keys()],
      selectedRows: () => [...selected.values()],
      clearSelection: () => { selected.clear(); own("[data-et-ck]").forEach((x) => { x.checked = false; }); own(".et-sel").forEach((x) => x.classList.remove("et-sel")); paintHeads(); if (o.selectable && o.selectable.onChange) o.selectable.onChange([], []); },
      rows: () => pageRows.slice(),
      total: () => total,
      exportCsv: () => {
        if (remote) {
          const p = reqParams({ format: "csv" });
          if (o.exportCsv) return o.exportCsv(p);
          const u = baseUrl(); const a = document.createElement("a"); a.href = u + (u.includes("?") ? "&" : "?") + qs(p); a.download = ""; document.body.appendChild(a); a.click(); a.remove(); return;
        }
        download(`${o.exportName}-${stamp()}.csv`, toCsv(localRows()));
      },
      destroy: () => { destroyed = true; closePop(); try { tab.destroy(); } catch (e) { /* already gone */ } el.innerHTML = ""; },
    };
    el.__easmTable = api;
    load();
    return api;
  }
  easmTable.fromParams = fromParams;
  easmTable.toParams = (columns, filters) => { const out = {}; (columns || []).forEach((c) => filterToParams(c, (filters || {})[c.field], out)); return out; };
  easmTable.EMPTY = EMPTY;
  easmTable.plain = plainOf;
  window.easmTable = easmTable;
})();
