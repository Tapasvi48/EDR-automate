/* tables.js — the one inventory-table design every list page uses (loads after app.js, r7views.js, certweb.js and
   explorer.js; it replaces the shared `qpage` helper, so every page that draws its table with qpage gets it).

   Layout (one card):
     toolbar   ≡ views menu · view name ▾ ........ Today 1:37 PM ↻ | open in Workspace · create widget · export ·
               fullscreen · Save View
     filters   funnel · removable filter pills · + Filter ........................ search
     table     sticky header; each filterable column has a funnel that opens a value list (search + checkboxes,
               counts from the server where there are facets; the Sources column also offers "Coverage gap by
               source": assets NOT seen by the selected engines); column manager at the right end; dense 36 px rows
               with a checkbox (bulk bar) and a ⋮ actions menu; clicking a row opens its side panel
     footer    1 – 25 of 1,230 · Filtered from 1,500 items .......... Rows · [page] of N pages  |< < > >|

   A server-paged fetch function (EX.qfetch in explorer.js) brings `fetch_.filters` — the field list, the values
   with counts, the active pills — so the pills, + Filter and the column funnels drive the server's filters. A
   client-side list (fetch_.client) filters, sorts and pages in the browser as before. Saved views are kept per
   table in localStorage (aether.views.<key>). */
(function () {
  "use strict";
  const AQ = (window.AQ = window.AQ || {});
  const HL_KEY = "aether.hlNew";
  AQ.hlNew = () => store.get(HL_KEY, "week");          // "" (off) | day | week | month
  AQ.setHlNew = (v) => store.set(HL_KEY, v || "");
  AQ.hlDays = () => ({ day: 1, week: 7, month: 30 })[AQ.hlNew()] || 0;
  AQ.isNew = (r) => {
    const days = AQ.hlDays(); if (!days || !r) return false;
    if (days === 7 && typeof r.is_new === "boolean") return r.is_new;
    const fs = r.first_seen || r.first || r.created_at; if (!fs) return false;
    const t = (typeof tsDate === "function" ? tsDate(fs) : new Date(fs)).getTime();
    return !isNaN(t) && Date.now() - t <= days * 864e5;
  };

  /* ------------------------------------------------------------------ styles (token colours: light + dark) */
  if (!document.getElementById("aq-style")) {
    const s = document.createElement("style");
    s.id = "aq-style";
    s.textContent = `
      .aq-card { background: rgb(var(--c-surface)); border: 1px solid rgb(var(--c-border)); border-radius: 10px; box-shadow: var(--shadow-card, 0 1px 2px rgba(16,24,40,.05)); display: flex; flex-direction: column; min-width: 0; }
      .aq-ico { width: 30px; height: 30px; display: inline-grid; place-items: center; border-radius: 6px; color: rgb(var(--c-fg2)); transition: background .12s, color .12s; flex-shrink: 0; }
      .aq-ico:hover { background: rgb(var(--c-surface2)); color: rgb(var(--c-fg)); }
      .aq-ico[aria-pressed="true"] { color: rgb(var(--c-accent)); background: rgb(var(--c-accent) / .1); }
      .aq-sep { width: 1px; height: 18px; background: rgb(var(--c-border)); margin: 0 4px; flex-shrink: 0; }
      .aq-pill { display: inline-flex; align-items: center; gap: 6px; height: 26px; padding: 0 4px 0 10px; border-radius: 999px; font-size: 12px; background: rgb(var(--c-surface2)); border: 1px solid rgb(var(--c-border)); color: rgb(var(--c-fg)); max-width: min(420px, 100%); min-width: 0; }
      .aq-pill:hover { border-color: rgb(var(--c-borderStrong)); }
      .aq-pill .k { color: rgb(var(--c-muted)); white-space: nowrap; }
      .aq-pill .v { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500; min-width: 0; }
      .aq-pill .not { color: rgb(var(--c-crit)); font-weight: 600; }
      .aq-pill button.x { width: 18px; height: 18px; display: grid; place-items: center; border-radius: 999px; color: rgb(var(--c-muted)); }
      .aq-pill button.x:hover { background: rgb(var(--c-border)); color: rgb(var(--c-fg)); }
      .aq-add { display: inline-flex; align-items: center; gap: 4px; height: 26px; padding: 0 10px; border-radius: 6px; font-size: 12.5px; font-weight: 500; color: rgb(var(--c-fg2)); border: 1px solid rgb(var(--c-border)); background: rgb(var(--c-surface)); }
      .aq-add:hover { border-color: rgb(var(--c-borderStrong)); color: rgb(var(--c-fg)); }
      .aq-scroll { overflow: auto; position: relative; max-height: calc(100vh - 250px); min-height: 220px; }
      .aq-full { position: fixed; inset: 0; z-index: 80; padding: 12px; background: rgb(var(--c-bg)); }
      .aq-full .aq-card { height: 100%; }
      .aq-full .aq-scroll { max-height: none; flex: 1 1 auto; }
      table.aqt { border-collapse: separate; border-spacing: 0; width: 100%; font-size: 13px; }
      table.aqt thead th { position: sticky; top: 0; z-index: 3; background: rgb(var(--c-thead, var(--c-surface2))); color: rgb(var(--c-fg2)); font-weight: 600; font-size: 12.5px;
        height: 38px; padding: 0 8px; border-bottom: 1px solid rgb(var(--c-border)); text-align: left; white-space: nowrap; letter-spacing: 0; }
      /* app.js's column-resize CSS sets "#view table th { position: relative }" (an id selector), which beat the sticky
         rule above, so the header scrolled away with the rows; the same id weight keeps it pinned */
      #view table.aqt thead th, #app table.aqt thead th { position: sticky; }
      table.aqt thead th + th { box-shadow: inset 1px 0 0 rgb(var(--c-border) / .7); }
      table.aqt thead th.aq-chk, table.aqt thead th.aq-chk + th { box-shadow: none; }
      table.aqt thead th:first-child { padding-left: 14px; }
      table.aqt thead th.aq-colmgr { position: sticky; right: 0; z-index: 4; width: 44px; text-align: center; box-shadow: inset 1px 0 0 rgb(var(--c-border)); }
      table.aqt tbody td { padding: 0 8px !important; height: 36px; border-bottom: 1px solid rgb(var(--c-border) / .75); vertical-align: middle !important; color: rgb(var(--c-fg)); }
      table.aqt tbody td:first-child { padding-left: 14px !important; }
      table.aqt tbody td > div, table.aqt tbody td > a, table.aqt tbody td > span { vertical-align: middle; }
      table.aqt tbody td .text-\\[11\\.5px\\], table.aqt tbody td .text-\\[10\\.5px\\] { line-height: 1.25; }
      table.aqt tbody td:last-child { position: sticky; right: 0; background: inherit; text-align: center; padding-right: 8px !important; box-shadow: inset 1px 0 0 rgb(var(--c-border) / .7); width: 44px; }
      table.aqt tbody td, table.aqt tbody td * { white-space: nowrap; text-wrap: nowrap; }
      table.aqt tbody tr { background: rgb(var(--c-surface)); cursor: pointer; }
      table.aqt tbody tr:hover { background: rgb(var(--c-row-hover, var(--c-surface2))); }
      table.aqt tbody tr.aq-sel { background: color-mix(in srgb, rgb(var(--c-accent)) 8%, rgb(var(--c-surface))); }
      table.aqt tbody tr.aq-new td:first-child { box-shadow: inset 3px 0 0 rgb(var(--c-accent)); }
      table.aqt tbody tr.aq-new { background: color-mix(in srgb, rgb(var(--c-accent)) 5%, rgb(var(--c-surface))); }
      table.aqt tbody tr.aq-new:hover { background: color-mix(in srgb, rgb(var(--c-accent)) 10%, rgb(var(--c-surface))); }
      table.aqt [data-qm-open] { border-color: transparent !important; background: transparent !important; box-shadow: none !important; color: rgb(var(--c-muted)); }
      table.aqt [data-qm-open]:hover { background: rgb(var(--c-border) / .6) !important; color: rgb(var(--c-fg)); }
      table.aqt tbody tr.aq-empty, table.aqt tbody tr.aq-empty:hover { background: rgb(var(--c-surface)); cursor: default; }
      table.aqt tbody tr.aq-empty td { height: auto; }
      .aq-th { display: inline-flex; align-items: center; gap: 4px; }
      .aq-th .srt { color: rgb(var(--c-muted)); opacity: 0; transition: opacity .12s; }
      .aq-th:hover .srt { opacity: .7; } .aq-th .srt.on { opacity: 1; color: rgb(var(--c-accent)); }
      /* the column funnel — one look on every table: a quiet outline funnel that shows on hover, a filled accent
         funnel while the column is filtered (its pill sits above the table); never a box, border or underline */
      .aq-fbtn { width: 20px; height: 20px; display: inline-grid; place-items: center; flex-shrink: 0; vertical-align: middle; border: 0; border-radius: 5px; background: transparent; color: rgb(var(--c-muted)); text-decoration: none; opacity: 0; transition: opacity .12s, background-color .12s, color .12s; }
      .aq-fbtn i, .aq-fbtn .ph, .aq-fbtn .ph-fill { text-decoration: none; line-height: 1; }
      th:hover .aq-fbtn, .aq-fbtn:focus-visible { opacity: 1; } .aq-fbtn:hover { background: rgb(var(--c-fg) / .07); color: rgb(var(--c-fg)); }
      .aq-fbtn.on { opacity: 1; color: rgb(var(--c-accent)); } .aq-fbtn.on:hover { background: rgb(var(--c-accent) / .1); color: rgb(var(--c-accent)); }
      @media (hover: none) { .aq-fbtn { opacity: .6; } }
      .aq-foot { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 0 14px; min-height: 48px; border-top: 1px solid rgb(var(--c-border)); font-size: 12.5px; color: rgb(var(--c-fg2)); }
      .aq-pg { width: 30px; height: 30px; display: inline-grid; place-items: center; border-radius: 6px; color: rgb(var(--c-fg2)); }
      .aq-pg:hover:not(:disabled) { background: rgb(var(--c-surface2)); color: rgb(var(--c-fg)); } .aq-pg:disabled { opacity: .3; cursor: default; }
      .aq-pin { width: 54px; height: 30px; border-radius: 6px; border: 1px solid rgb(var(--c-border)); background: rgb(var(--c-surface)); padding: 0 8px; font-size: 12.5px; color: rgb(var(--c-fg)); outline: none; }
      .aq-pin:focus { border-color: rgb(var(--c-accent)); }
      .aq-search { height: 28px; width: 230px; border-radius: 6px; border: 1px solid rgb(var(--c-border)); background: rgb(var(--c-surface)); padding: 0 26px 0 28px; font-size: 12.5px; color: rgb(var(--c-fg)); outline: none; }
      .aq-search:focus { border-color: rgb(var(--c-borderStrong)); }
      .aq-pop { position: fixed; z-index: 96; width: 320px; background: rgb(var(--c-surface)); border: 1px solid rgb(var(--c-border)); border-radius: 10px; box-shadow: 0 12px 32px -8px rgba(16,24,40,.28); font-size: 13px; color: rgb(var(--c-fg)); }
      .aq-pop .row { display: flex; align-items: center; gap: 10px; padding: 6px 10px; border-radius: 6px; cursor: pointer; }
      .aq-pop .row:hover { background: rgb(var(--c-surface2)); }
      /* the share of a value in a filter list: a small meter beside its count (it used to be a 2 px bar under every
         row, which read as an underline) */
      .aq-meter { width: 30px; height: 4px; border-radius: 999px; background: rgb(var(--c-border) / .8); overflow: hidden; flex-shrink: 0; display: inline-block; }
      .aq-meter > i { display: block; height: 100%; border-radius: 999px; background: rgb(var(--c-accent) / .55); }
      .aq-cnt { min-width: 28px; text-align: right; font-size: 11.5px; color: rgb(var(--c-muted)); font-variant-numeric: tabular-nums; flex-shrink: 0; }
      .aq-only { opacity: 0; font-size: 11px; font-weight: 600; color: rgb(var(--c-accent)); padding: 0 4px; border-radius: 4px; }
      .aq-pop .row:hover .aq-only, .aq-only:focus-visible { opacity: 1; } .aq-only:hover { background: rgb(var(--c-accent) / .1); }
      .aq-fbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-width: 0; }
      .aq-qchip { display: inline-flex; align-items: center; gap: 5px; height: 26px; padding: 0 8px 0 9px; border-radius: 6px; font-size: 12.5px; font-weight: 500; color: rgb(var(--c-fg2)); border: 1px solid rgb(var(--c-border)); background: rgb(var(--c-surface)); white-space: nowrap; }
      .aq-qchip:hover { border-color: rgb(var(--c-borderStrong)); color: rgb(var(--c-fg)); }
      .aq-qchip.on { border-color: rgb(var(--c-accent) / .45); background: rgb(var(--c-accent) / .07); color: rgb(var(--c-accent)); }
      .aq-qchip .cnt { min-width: 16px; height: 16px; padding: 0 4px; border-radius: 999px; background: rgb(var(--c-accent)); color: #fff; font-size: 10.5px; font-weight: 600; display: inline-grid; place-items: center; }
      .aq-more { width: 560px; max-width: calc(100vw - 16px); }
      .aq-more .sec { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: rgb(var(--c-muted)); padding: 8px 10px 4px; }
      .aq-more .fld { display: flex; align-items: center; gap: 8px; width: 100%; text-align: left; padding: 6px 10px; border-radius: 6px; font-size: 12.5px; color: rgb(var(--c-fg)); }
      .aq-more .fld:hover { background: rgb(var(--c-surface2)); }
      .aq-more .fld .sum { margin-left: auto; max-width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: rgb(var(--c-accent)); font-size: 11.5px; font-weight: 500; }
      .aq-sw { width: 28px; height: 16px; border-radius: 999px; background: rgb(var(--c-border)); position: relative; flex-shrink: 0; margin-left: auto; transition: background .12s; }
      .aq-sw::after { content: ""; position: absolute; top: 2px; left: 2px; width: 12px; height: 12px; border-radius: 999px; background: #fff; transition: left .12s; box-shadow: 0 1px 2px rgba(0,0,0,.2); }
      .aq-sw.on { background: rgb(var(--c-accent)); } .aq-sw.on::after { left: 14px; }
      .aq-tog { display: inline-flex; padding: 2px; border-radius: 999px; background: rgb(var(--c-surface2)); border: 1px solid rgb(var(--c-border)); }
      .aq-tog button { height: 24px; padding: 0 10px; border-radius: 999px; font-size: 11.5px; font-weight: 600; color: rgb(var(--c-fg2)); display: inline-flex; align-items: center; gap: 4px; }
      .aq-tog button.on { background: rgb(var(--c-accent-solid, var(--c-accent))); color: #fff; }
      .aq-tabs { display: flex; gap: 4px; border-bottom: 1px solid rgb(var(--c-border)); overflow-x: auto; }
      .aq-tab { padding: 8px 14px 10px; font-size: 14px; color: rgb(var(--c-fg2)); border-bottom: 2px solid transparent; white-space: nowrap; margin-bottom: -1px; }
      .aq-tab b { color: rgb(var(--c-fg)); font-weight: 600; margin-right: 4px; }
      .aq-tab:hover { color: rgb(var(--c-fg)); }
      .aq-tab.on { color: rgb(var(--c-accent)); border-bottom-color: rgb(var(--c-accent)); }
      .aq-tab.on b { color: rgb(var(--c-accent)); }
      .aq-tab .nw { font-size: 11px; font-weight: 600; color: rgb(var(--c-accent)); margin-left: 6px; }
      .aq-chip { display: inline-flex; align-items: center; height: 20px; padding: 0 6px; border-radius: 4px; font-size: 11.5px; background: rgb(var(--c-surface2)); border: 1px solid rgb(var(--c-border)); color: rgb(var(--c-fg2)); white-space: nowrap; }
      .aq-chip-src { min-width: 0; max-width: 104px; overflow: hidden; text-overflow: ellipsis; display: inline-block; line-height: 18px; }
      .aq-chip-n { flex-shrink: 0; font-weight: 600; color: rgb(var(--c-fg2)); background: rgb(var(--c-surface)); }
      .aq-dot { width: 7px; height: 7px; border-radius: 999px; background: rgb(var(--c-accent)); display: inline-block; flex-shrink: 0; }
      @media (max-width: 640px) {
        .aq-scroll { max-height: none; }
        .aq-search { width: 100%; }
        .aq-hide-sm { display: none !important; }
        .aq-foot { flex-wrap: wrap; padding: 8px 12px; row-gap: 6px; }
        table.aqt { font-size: 12.5px; }
      }`;
    document.head.appendChild(s);
  }

  /* ------------------------------------------------------------------ value-list popover (column funnel, + Filter)
     o = { title, values: [{value, label, n}], selected: [..], single, gap: false|{not}, onApply(vals, not), onReset() } */
  AQ.valuePop = (anchor, o) => {
    /* o = { title, values: [{value, label, n}] | load(search) -> Promise<{values, distinct, truncated}>, selected: [..],
             single, mono, gap: false|{not}, contains: "text" | undefined, onContains(text), onApply(vals, not), onReset() }
       A value list (every distinct value of the column, with counts, from the server when `load` is given), a search
       box that narrows it (on the server for big lists), a checkbox per value (several = any of them), "Only" for a
       single value, and "Contains <text>" for a free text match. */
    document.querySelectorAll(".aq-pop, .qs-menu-pop").forEach((m) => m.remove());
    const sel = new Set((o.selected || []).map(String));
    let not = !!(o.gap && o.gap.not);
    let vals = [...(o.values || [])], meta = null, loading = !!o.load, lseq = 0;
    const canContains = typeof o.onContains === "function";
    const lab = (e) => (String(e.value) === "__empty__" ? "(blank)" : String(e.label != null && e.label !== "" ? e.label : e.value));
    const pop = el(`<div class="aq-pop" role="dialog" aria-label="${esc(o.title)}">
      <div class="flex items-center gap-2 px-3 pt-3 pb-2">
        <div class="text-[13.5px] font-semibold flex-1 truncate">${o.gap ? `<span data-gt>${not ? "Coverage gap by source" : esc(o.title)}</span>` : esc(o.title)}</div>
        ${o.gap ? `<div class="aq-tog" role="group" aria-label="Match mode"><button type="button" data-gm="not" class="${not ? "on" : ""}" title="Coverage gap: show assets NOT seen by the selected sources" aria-label="Coverage gap">${ph("prohibit", "text-[13px]")}</button><button type="button" data-gm="in" class="${not ? "" : "on"}" title="Show assets seen by any of the selected sources" aria-label="Seen by">${ph("faders-horizontal", "text-[13px]")}</button></div>` : ""}
        <button type="button" data-px class="aq-ico" style="width:26px;height:26px" aria-label="Close">${ph("x", "text-[14px]")}</button></div>
      <div class="px-3 pb-2"><div class="relative">${ph("magnifying-glass", "text-[13px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-pq placeholder="${canContains ? "Search values or type text to match" : "Search values"}" class="aq-search" style="width:100%" autocomplete="off" value="${esc(o.contains || "")}"/></div></div>
      ${o.gap ? `<div data-gn class="px-3 pb-1.5 text-[12px] text-fg2">${not ? "Show assets <b>NOT</b> covered by the selected sources." : "Show assets seen by any of the selected sources."}</div>` : ""}
      ${o.top ? `<div data-ptop class="px-1.5 pb-1 border-b border-border mb-1">${o.top}</div>` : ""}
      ${canContains ? `<div data-pcon class="px-1.5"></div>` : ""}
      <div data-pl class="max-h-[300px] overflow-y-auto px-1.5 pb-1"></div>
      <div data-pnote class="px-3 pb-1.5 text-[11.5px] text-muted empty:hidden"></div>
      <div class="flex items-center justify-between gap-2 border-t border-border px-3 py-2">
        <button type="button" data-pr class="text-[12.5px] font-medium text-fg2 hover:text-fg">Reset</button>
        <span class="flex items-center gap-2"><span data-pc class="text-[11.5px] text-muted tnum"></span><button type="button" data-pa class="btn btn-accent h-8 px-3.5 text-[12.5px]">Apply</button></span></div></div>`);
    document.body.appendChild(pop);
    const list = pop.querySelector("[data-pl]"), note = pop.querySelector("[data-pnote]"), con = pop.querySelector("[data-pcon]");
    const q = pop.querySelector("[data-pq]");
    const paint = () => {
      const flt = q.value.trim().toLowerCase();
      const shown = (o.load ? vals : vals.filter((e) => !flt || lab(e).toLowerCase().includes(flt) || String(e.value).toLowerCase().includes(flt)));
      // a picked value the current list does not hold (another search, or past the limit) stays visible and ticked
      const extra = [...sel].filter((x) => !shown.some((e) => String(e.value) === x)).map((x) => ({ value: x, n: null }));
      const rows = [...extra, ...shown];
      const max = Math.max(1, ...rows.map((e) => +e.n || 0));
      if (con) {
        const t = q.value.trim();
        con.innerHTML = (t ? `<button type="button" data-pcq class="row w-full text-left ${o.contains && o.contains === t ? "bg-accent/[.07]" : ""}"><span class="grid place-items-center size-4 text-accent">${ph("text-aa", "text-[14px]")}</span><span class="flex-1 min-w-0 truncate">Contains <b class="font-semibold">“${esc(t)}”</b></span><span class="text-[11px] text-muted whitespace-nowrap">text match</span></button>` : "")
          + (o.contains && o.contains !== t ? `<div class="row text-[12px] text-fg2"><span class="text-accent">${ph("text-aa", "text-[14px]")}</span><span class="flex-1 truncate">Active: contains “${esc(o.contains)}”</span><button type="button" data-pcx class="text-muted hover:text-crit" aria-label="Remove the text match">${ph("x", "text-[12px]")}</button></div>` : "");
        const b = con.querySelector("[data-pcq]"); if (b) b.onclick = () => { close(); o.onContains(q.value.trim()); };
        const x = con.querySelector("[data-pcx]"); if (x) x.onclick = () => { close(); o.onContains(""); };
      }
      list.innerHTML = loading && !rows.length ? `<div class="px-3 py-4 text-[12.5px] text-muted animate-pulse">Loading values…</div>`
        : rows.map((e) => { const on = sel.has(String(e.value));
        return `<label class="row relative"><input type="${o.single ? "radio" : "checkbox"}" name="aqv" value="${esc(e.value)}" ${on ? "checked" : ""} class="size-4 accent-[#2f6bed] shrink-0"/>
          ${o.gap && on && not ? `<span class="text-crit -ml-1">${ph("x-square", "text-[14px]")}</span>` : ""}
          <span class="flex-1 min-w-0 truncate ${o.mono ? "font-mono text-[12px]" : ""} ${String(e.value) === "__empty__" ? "text-muted italic" : ""}" title="${esc(lab(e))}">${esc(lab(e))}</span>
          ${o.single ? "" : `<button type="button" data-only="${esc(e.value)}" class="aq-only" title="Show only this value">Only</button>`}
          ${e.n != null ? `<span class="aq-meter" aria-hidden="true"><i style="width:${Math.max(4, Math.round((+e.n || 0) / max * 100))}%"></i></span><span class="aq-cnt">${fmt(e.n)}</span>` : ""}</label>`; }).join("")
        || `<div class="px-3 py-4 text-[12.5px] text-muted">No values${flt ? " match" : " in this result"}.${flt && canContains ? " Use the text match above." : ""}</div>`;
      note.textContent = meta && meta.truncated ? `Showing ${fmt(vals.length)} of ${fmt(meta.distinct)} values — type to narrow.` : (meta && meta.distinct > 8 ? `${fmt(meta.distinct)} values` : "");
      pop.querySelector("[data-pc]").textContent = sel.size ? `${fmt(sel.size)} selected` : "";
    };
    const fetchVals = async () => {
      if (!o.load) return;
      const my = ++lseq; loading = true; paint();
      try { const d = await o.load(q.value.trim()); if (my !== lseq || !pop.isConnected) return; vals = (d && d.values) || []; meta = d || null; }
      catch (e) { if (my === lseq) { vals = []; meta = null; note.textContent = e.message; } }
      loading = false; if (my === lseq && pop.isConnected) { paint(); place(); }
    };
    const place = () => { const r = anchor.getBoundingClientRect(), h = pop.offsetHeight, w = pop.offsetWidth;
      const below = r.bottom + 6 + h <= window.innerHeight - 8;
      pop.style.top = Math.max(8, below ? r.bottom + 6 : r.top - h - 6) + "px";
      pop.style.left = Math.max(8, Math.min(r.left - 8, window.innerWidth - w - 8)) + "px"; };
    // a contains filter opens on its text; the value list then starts unfiltered so every value stays reachable
    const startText = q.value; if (o.load && startText) q.value = "";
    paint(); place(); fetchVals().then(() => { if (startText && !q.value) { q.value = startText; paint(); } });
    const close = () => { pop.remove(); document.removeEventListener("mousedown", off, true); document.removeEventListener("keydown", esc_, true); };
    const off = (e) => { if (!pop.contains(e.target) && !anchor.contains(e.target)) close(); };
    const esc_ = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); if (anchor.isConnected) anchor.focus(); } };
    setTimeout(() => { document.addEventListener("mousedown", off, true); document.addEventListener("keydown", esc_, true); }, 0);
    setTimeout(() => { q.focus(); q.select(); }, 0);
    let tq; q.oninput = () => { paint(); if (o.load) { clearTimeout(tq); tq = setTimeout(fetchVals, 220); } };
    list.addEventListener("change", (e) => { const t = e.target; if (!t || t.name !== "aqv") return; if (o.single) sel.clear(); t.checked ? sel.add(t.value) : sel.delete(t.value); paint(); });
    list.addEventListener("click", (e) => { const b = e.target.closest("[data-only]"); if (!b) return; e.preventDefault(); e.stopPropagation(); close(); o.onApply([b.dataset.only], not); });
    pop.querySelectorAll("[data-gm]").forEach((b) => b.onclick = () => { not = b.dataset.gm === "not"; pop.querySelectorAll("[data-gm]").forEach((x) => x.classList.toggle("on", x === b));
      pop.querySelector("[data-gt]").textContent = not ? "Coverage gap by source" : o.title; pop.querySelector("[data-gn]").innerHTML = not ? "Show assets <b>NOT</b> covered by the selected sources." : "Show assets seen by any of the selected sources."; paint(); });
    if (o.wireTop) o.wireTop(pop, close);
    pop.querySelector("[data-px]").onclick = close;
    pop.querySelector("[data-pr]").onclick = () => { close(); o.onReset ? o.onReset() : o.onApply([], false); };
    pop.querySelector("[data-pa]").onclick = () => { close(); o.onApply([...sel], not); };
    q.onkeydown = (e) => { if (e.key !== "Enter") return; e.preventDefault();
      // Enter applies the ticked values; with nothing ticked it applies the typed text as a "contains" match
      if (!sel.size && canContains && q.value.trim()) { close(); o.onContains(q.value.trim()); } else pop.querySelector("[data-pa]").click(); };
    return pop;
  };

  /* Column funnels for a table whose filter object (qpage's fetch_.filters) has its own keys: wraps it so every
     column key "col:<name>" keeps a cf_<name> / cq_<name> filter of ui_filters.py, lists its values from the server
     (o.path?values=<name>) and shows as a pill; every other key goes to the wrapped object unchanged.
     o = { path, heads: {header: column}, base() -> the page's own parameters, apply() -> reload } ; returns the wrapper,
     whose params() are the column parameters to send with every fetch. */
  AQ.columnFilters = (inner, o) => {
    const G = {}, pre = "col:";
    // a deep link / reload brings the column filters back from the address (cf_<col>, cq_<col>)
    Object.entries(state.routeQuery || {}).forEach(([k, x]) => { if (/^c[fq]_/.test(k) && x) G[k] = String(x); });
    const isC = (k) => String(k).startsWith(pre), cn = (k) => String(k).slice(pre.length);
    const label = (c) => Object.keys(o.heads).find((h) => o.heads[h] === c) || c;
    const setG = (p, val) => { if (val) G[p] = val; else delete G[p]; o.apply(); };
    const show = (x) => (x === "__empty__" ? "(blank)" : x);
    const out = Object.assign({}, inner, {
      field: (k) => (isC(k) ? { label: label(cn(k)) } : inner.field(k)),
      values: (k) => (isC(k) ? [] : inner.values(k)),
      loadable: (k) => isC(k),
      containsOk: (k) => isC(k),
      load: (k, search) => EX.colValues(o.path, cn(k), { ...o.base(), ...G }, search),
      get: (k) => (isC(k) ? (G["cf_" + cn(k)] ? G["cf_" + cn(k)].split("|") : []) : inner.get(k)),
      set: (k, vals, opt) => (isC(k) ? setG("cf_" + cn(k), (vals || []).join("|")) : inner.set(k, vals, opt)),
      getContains: (k) => (isC(k) ? G["cq_" + cn(k)] || "" : ""),
      setContains: (k, t) => setG("cq_" + cn(k), t),
      colOn: (k) => (isC(k) ? !!(G["cf_" + cn(k)] || G["cq_" + cn(k)]) : inner.get(k).length > 0),
      clearKey: (k) => { if (isC(k)) { delete G["cf_" + cn(k)]; delete G["cq_" + cn(k)]; o.apply(); } else inner.set(k, []); },
      chips: () => [...inner.chips(), ...Object.entries(G).filter(([, x]) => x).map(([p, x]) => { const c = p.slice(3), vals = x.split("|");
        return { key: pre + c, k: label(c) + (p.startsWith("cq_") ? " contains" : ""), v: p.startsWith("cq_") ? `“${x}”` : vals.slice(0, 2).map(show).join(", ") + (vals.length > 2 ? ` +${vals.length - 2}` : ""),
          clear: () => { delete G[p]; o.apply(); } }; })],
      clearAll: () => { Object.keys(G).forEach((k) => delete G[k]); inner.clearAll(); },
      qs: () => [inner.qs(), new URLSearchParams(G).toString()].filter(Boolean).join("&"),
      apply: (qs, view) => { Object.keys(G).forEach((k) => delete G[k]); new URLSearchParams(qs || "").forEach((x, k) => { if (/^c[fq]_/.test(k)) G[k] = x; }); inner.apply(qs, view); },
      params: () => ({ ...G }),
    });
    return out;
  };

  /* engine chips for a Sources cell: two chips and "+N more" (the full list in the tooltip) */
  AQ.tokens = (src) => [...new Set(String(src || "").split(/[+,]/).map((x) => x.trim().toLowerCase().replace(/-(udp|tcp)$/, "")).filter(Boolean))];
  AQ.srcCell = (list) => { const lab = (t) => (window.EX && EX.srcLabel ? EX.srcLabel(t) : t); const a = (list || []).map(lab); if (!a.length) return `<span class="text-muted">—</span>`;
    // the first engine as a chip and a "+N" count for the rest: two chips were cut mid-word ("Masscan Nm") in the
    // narrower Sources columns of IP Addresses and Network Services; every engine is in the tooltip
    return `<span data-ovf="keep" class="inline-flex items-center gap-1 max-w-full min-w-0" title="${esc(a.join(", "))}"><span class="aq-chip aq-chip-src">${esc(a[0])}</span>${a.length > 1 ? `<span class="aq-chip aq-chip-n" aria-label="and ${a.length - 1} more: ${esc(a.slice(1).join(", "))}">+${a.length - 1}</span>` : ""}</span>`; };

  /* a small menu of buttons (views menu, + Filter field list, row actions) */
  AQ.menu = (anchor, html, width) => { const pop = qsMenu(anchor, html); if (width) pop.style.width = width + "px"; return pop; };

  const stamp = () => { const d = new Date(); return "Today " + d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); };
  const BUILTIN = {
    qips: [["All IP Addresses", ""], ["Watched", "watched=1"], ["Critical exposure", "critical=1"], ["New in the last 30 days", "new30=1"], ["Flagged by VirusTotal", "vt=flagged"], ["Coverage gap: no InternetDB", "source=internetdb&source_mode=not"]],
    qsvc: [["All Network Services", ""], ["Risky services (risk ≥ 80)", "risky=1"], ["New since the baseline", "new=1"], ["Web services", "web=1"], ["Passive only (unverified)", "evidence=passive"], ["UDP services", "proto=udp"]],
    ashosts: [["All Hosts", ""], ["Watched", "watched=1"], ["Critical exposure", "critical=1"], ["New ports in the last 7 days", "new_ports=1"], ["First seen in the last 7 days", "new7=1"], ["Coverage gap: no InternetDB", "source=internetdb&source_mode=not"]],
  };

  /* ------------------------------------------------------------------ the table page */
  async function qpage(v, key, title, wfType, heads, sortCol, fetch_, rowHtml, emptyMsg) {
    if (viewStale(v)) return;   // the caller awaited data; a newer route may already own #view
    const plainHeads = heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
    const st = state[key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {}, colFilters: {} }, state[key] || {});
    if (!st.hidden) st.hidden = {};
    if (!st.colFilters) st.colFilters = {};
    if (![25, 50, 100, 200].includes(+st.size)) st.size = 25;
    document.querySelectorAll("#qs-bulk").forEach((b) => b.remove());
    const F = fetch_.filters || null;            // server filter API (EX.qfetch)
    const route = fetch_.route || state.route;
    const tid = "qt" + key;
    let seq = 0, allBuilt = [], tableServerPaged = false, lastTotalAll = null, viewName = st.viewName || fetch_.viewName || title;
    if (!st.colContains) st.colContains = {};
    // the server column behind a header: a column key of the values API (colKeys) or the table's own parameter (colParams)
    const colKey = (i) => (fetch_.colKeys || {})[plainHeads[i]] || (fetch_.colParams || {})[plainHeads[i]] || null;
    const canFilter = (i) => (F || !fetch_.client) ? !!colKey(i) : true;   // a server table filters only the columns it maps
    const colFiltered = (i) => { const k = colKey(i); if (F && k) return F.colOn ? F.colOn(k) : F.get(k).length > 0;
      return !!((st.colFilters[i] && st.colFilters[i].length) || st.colContains[i]); };
    const srvParam = (i) => (fetch_.colParams || {})[plainHeads[i]] || "cf_" + colKey(i);   // the IN parameter of a non-explorer server table
    /* a table without a server filter object (Certificates, Domains, Identities) keeps its column filters in the
       address too (cf_<column>=a|b, cq_<column>=text), like the explorer tables: a reload, a shared link and Back /
       Forward land on the same slice (they used to live only in memory and vanished on reload) */
    const urlCol = (i) => colKey(i) || "c" + i;
    const ownsUrl = !F && route === state.route && !!v.closest("#view") && !v.closest(".easm-drawer,.evdrawer,[role=dialog]");
    if (ownsUrl) {
      const rq = state.routeQuery || {};
      st.colFilters = {}; st.colContains = {};
      plainHeads.forEach((_, i) => { const a = rq["cf_" + urlCol(i)], b = rq["cq_" + urlCol(i)];
        if (a) st.colFilters[i] = String(a).split("|").filter(Boolean); if (b) st.colContains[i] = String(b); });
    }
    const syncUrl = () => {
      if (!ownsUrl || state.route !== route) return;
      const [r, qs0] = location.hash.slice(1).split("?"); if (r !== route) return;
      const u = new URLSearchParams(qs0 || "");
      [...new Set(u.keys())].filter((k) => /^c[fq]_/.test(k)).forEach((k) => u.delete(k));
      Object.entries(st.colFilters || {}).forEach(([i, vals]) => { if (vals && vals.length) u.set("cf_" + urlCol(+i), vals.join("|")); });
      Object.entries(st.colContains || {}).forEach(([i, t]) => { if (t) u.set("cq_" + urlCol(+i), t); });
      const q = u.toString(), h = "#" + route + (q ? "?" + q : "");
      if (h !== location.hash) { history.pushState(null, "", h); state.routeQuery = Object.fromEntries(u); }
    };
    const qh = (label, i) => { const active = st.sort && st.sort.i === i;
      return `<th data-sort="${i}" class="qth select-none cursor-pointer" title="Sort by ${esc(plainHeads[i])}"><span class="aq-th">${label}<span class="srt ${active ? "on" : ""}">${ph(active ? (st.sort.dir > 0 ? "arrow-up" : "arrow-down") : "arrow-up", "text-[12px]")}</span>${canFilter(i) ? `<button type="button" data-qfilter="${i}" class="aq-fbtn ${colFiltered(i) ? "on" : ""}" title="Filter ${esc(plainHeads[i])}" aria-label="Filter ${esc(plainHeads[i])}">${ph(colFiltered(i) ? "funnel-fill" : "funnel", "text-[13px]")}</button>` : ""}</span></th>`; };
    const headRow = () => `<tr><th class="aq-chk" style="width:36px"><input id="q-all" type="checkbox" class="size-4 accent-[#2f6bed] align-middle" aria-label="Select all rows on this page"/></th>${heads.map(qh).join("")}<th class="aq-colmgr"><button id="q-cols" type="button" class="aq-ico" style="width:26px;height:26px" title="Manage columns" aria-label="Manage columns">${ph("columns", "text-[15px]")}</button></th></tr>`;
    const ico = (id, icon, label, extra) => `<button id="${id}" type="button" class="aq-ico ${extra || ""}" title="${label}" aria-label="${label}">${ph(icon, "text-[16px]")}</button>`;
    v.innerHTML = `<div class="anim" data-aq-wrap><div class="aq-card">
      <div class="flex items-center gap-1.5 px-2.5 sm:px-3 h-12 border-b border-border">
        ${ico("q-builder", "list", "Views")}
        <button id="q-vname" type="button" class="inline-flex items-center gap-1.5 h-8 px-2 rounded-md hover:bg-surface2 min-w-0" title="Switch view"><span class="text-[14.5px] font-semibold text-fg truncate max-w-[42vw] sm:max-w-[360px]" data-vname>${esc(viewName)}</span>${ph("caret-down", "text-[12px] text-muted")}</button>
        <span id="q-chip" class="hidden"></span>
        <span class="ml-auto flex items-center gap-0.5 shrink-0">
          <span class="text-[12.5px] text-fg2 tnum whitespace-nowrap mr-1 aq-hide-sm" data-stamp>${stamp()}</span>
          ${ico("q-ref", "arrow-clockwise", "Refresh")}
          <span class="aq-sep aq-hide-sm"></span>
          ${ico("q-ws", "arrow-square-out", "Open in Workspace", "aq-hide-sm")}
          ${ico("q-widget", "chart-bar-horizontal", "Create widget", "aq-hide-sm")}
          ${ico("q-export", "download-simple", "Export CSV")}
          ${ico("q-full", "arrows-out-simple", "Full screen", "aq-hide-sm")}
          <button id="q-save" type="button" class="ml-1.5 h-8 px-3 rounded-md border border-border bg-surface text-[12.5px] font-semibold text-fg hover:border-borderStrong whitespace-nowrap">Save View</button></span></div>
      <div class="flex flex-wrap items-center gap-1.5 px-2.5 sm:px-3 py-2 border-b border-border min-h-[44px]">
        <span class="text-muted grid place-items-center size-6 shrink-0" title="Filters">${ph("funnel-simple", "text-[15px]")}</span>
        ${F && F.quick ? `<span data-quick class="contents"></span><button id="q-addf" type="button" class="aq-add" title="Every filter, grouped by section">${ph("sliders-horizontal", "text-[13px]")}More filters</button><span class="aq-sep aq-hide-sm" data-pillsep></span>` : ""}
        <span data-pills class="contents"></span>
        ${F && F.quick ? "" : `<button id="q-addf" type="button" class="aq-add">${ph("plus", "text-[12px]")}Filter</button>`}
        <span class="ml-auto flex items-center gap-2 max-sm:w-full max-sm:mt-1">
          <span id="q-count" class="text-[12px] text-muted tnum whitespace-nowrap aq-hide-sm"></span>
          <span id="q-wrap" class="relative max-sm:flex-1">${ph("magnifying-glass", "text-[13px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}
            <input id="q-q" value="${esc(st.q)}" placeholder="${esc(fetch_.searchPh || `Search ${({ IPADDRESS: "IP addresses", NETWORKSERVICE: "services", CERTIFICATE: "certificates", DOMAIN: "domains", IDENTITY: "identities", ASSET: "assets" })[wfType] || String(wfType || "").toLowerCase()}…`)}" class="aq-search" autocomplete="off"/>
            <button id="q-clear" type="button" class="${st.q ? "" : "hidden"} absolute right-1.5 top-1/2 -translate-y-1/2 text-muted hover:text-fg grid place-items-center size-5" title="Clear search">${ph("x", "text-[12px]")}</button></span></span></div>
      <style id="${tid}-hide"></style>
      <div class="aq-scroll" data-aq-scroll><table id="${tid}" data-native-filters="1" class="aqt min-w-[980px]"><thead>${headRow()}</thead>
        <tbody id="q-body"><tr class="aq-empty"><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-muted text-[13px]"><span class="animate-pulse">Loading…</span></td></tr></tbody></table></div>
      <div id="q-foot" class="aq-foot"></div></div></div>`;
    const wrap = v.querySelector("[data-aq-wrap]");
    const bulk = el(`<div id="qs-bulk" class="fixed bottom-6 left-1/2 -translate-x-1/2 z-[60] aq-card flex-row px-3 py-2 items-center gap-2 text-[13px]" style="display:none;flex-direction:row;box-shadow:0 12px 30px -6px rgba(16,24,40,.28)">
      <span class="tnum font-semibold text-fg px-1" data-bsel>0 selected</span><span class="aq-sep"></span>
      <button data-bexp class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph("download-simple", "text-[14px]")}Export</button>
      <button data-bwf class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph("flow-arrow", "text-[14px]")}Run workflow ${ph("caret-down", "text-[11px]")}</button>
      ${(fetch_.bulkExtra || []).map((x, i) => `<button data-bx="${i}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph(x.icon || "play", "text-[14px]")}${esc(x.label)}</button>`).join("")}
      <button data-bclear class="btn btn-ghost h-8 px-2.5 text-muted">Clear</button></div>`);
    document.body.append(bulk);
    const visIdx = () => heads.map((_, i) => i).filter((i) => !st.hidden[plainHeads[i]]);
    const applyHide = () => { const s = $("#" + tid + "-hide", v); if (s) s.textContent = heads.map((_, i) => st.hidden[plainHeads[i]] ? `#${tid} th:nth-child(${i + 2}),#${tid} td:nth-child(${i + 2}){display:none!important}` : "").join(""); };
    const selBuilt = () => { const ids = new Set([...v.querySelectorAll("#q-body input[data-rid]:checked")].map((c) => c.dataset.rid)); return allBuilt.filter((b) => ids.has(b.rid)); };
    const syncBulk = () => { const n = selBuilt().length; v.querySelectorAll("#q-body tr").forEach((tr) => { const c = tr.querySelector("input[data-rid]"); tr.classList.toggle("aq-sel", !!(c && c.checked)); });
      bulk.style.display = n ? "flex" : "none"; if (n) bulk.querySelector("[data-bsel]").textContent = `${fmt(n)} selected`; };
    const exportCsv = (rows) => { const idx = visIdx(); const out = [idx.map((i) => plainHeads[i]), ...rows.map((b) => idx.map((i) => b.cells[i] || ""))]; qsDownload(title.replace(/\s+/g, "_") + ".csv", qsCsv(out)); toast(`Exported ${rows.length} row${rows.length === 1 ? "" : "s"} to CSV`); };
    const cellText = (b, i) => (b.cells[i] == null ? "" : String(b.cells[i])).replace(/\s+/g, " ").trim();
    const cv = (x) => String(x == null ? "" : x).replace(/\s+/g, " ").replace(/^[\s·]+|[\s·]+$/g, "");   // a cell's value without the block separators
    const fvals = (b, i) => qsVals(b.fv && b.fv[i] != null ? b.fv[i] : cellText(b, i)).map(cv).filter(Boolean);
    const reload = () => { st.page = 1; load(); };
    fetch_.reload = () => load();

    /* ---------- pills */
    const pills = () => {
      const out = [];
      if (F) F.chips().forEach((c) => out.push(c));
      else {
        const show = (x) => (x === "__empty__" ? "(blank)" : x);
        Object.entries(st.colFilters).forEach(([i, vals]) => { if (vals && vals.length) out.push({ k: plainHeads[+i], v: vals.slice(0, 2).map(show).join(", ") + (vals.length > 2 ? ` +${vals.length - 2}` : ""), clear: () => { delete st.colFilters[i]; paintHead(); reload(); }, open: (a) => openColFilter(a, +i) }); });
        Object.entries(st.colContains).forEach(([i, t]) => { if (t) out.push({ k: plainHeads[+i] + " contains", v: `“${t}”`, clear: () => { delete st.colContains[i]; paintHead(); reload(); }, open: (a) => openColFilter(a, +i) }); });
      }
      if (st.q) out.push({ k: "Search", v: `“${st.q}”`, clear: () => clearQ() });
      return out;
    };
    const paintPills = () => {
      const host = v.querySelector("[data-pills]"); if (!host) return;
      const ps = pills();
      host.innerHTML = ps.map((c, i) => `<span class="aq-pill" title="${esc(`${c.k}: ${c.not ? "NOT " : ""}${c.v}`)}"><button type="button" data-pe="${i}" class="inline-flex items-center gap-1.5 min-w-0"><span class="k">${esc(c.k)}</span>${c.not ? `<span class="not">NOT</span>` : ""}<span class="v">${esc(c.v)}</span></button><button type="button" class="x" data-px="${i}" aria-label="Remove filter ${esc(c.k)}">${ph("x-circle", "text-[14px]")}</button></span>`).join("")
        + (ps.length > 1 ? `<button type="button" data-pclear class="text-[12px] text-muted hover:text-fg px-1">Clear all</button>` : "");
      host.querySelectorAll("[data-px]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); ps[+b.dataset.px].clear(); });
      host.querySelectorAll("[data-pe]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const c = ps[+b.dataset.pe]; if (c.open) c.open(b); else if (c.key && F) openField(b, c.key); });
      const ca = host.querySelector("[data-pclear]"); if (ca) ca.onclick = () => clearAll();
    };
    const clearAll = () => { st.q = ""; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); st.colFilters = {}; st.colContains = {}; if (F) F.clearAll(); else { paintHead(); reload(); } };

    /* ---------- column / field filters */
    const openField = (anchor, k, label) => {
      const d = F.field(k) || { label: label || k };
      if (d.toggle) { F.set(k, F.get(k).length ? [] : [d.toggle]); return; }    // a yes/no filter flips in place
      const load = F.load && F.loadable && F.loadable(k) ? (s) => F.load(k, s) : null;
      const cOk = !!(F.setContains && F.containsOk && F.containsOk(k));
      AQ.valuePop(anchor, { title: label || d.label, values: load ? null : F.values(k), load, selected: F.get(k), single: d.single, mono: d.mono, gap: d.gap ? { not: F.isNot(k) } : false,
        contains: cOk ? F.getContains(k) : undefined, onContains: cOk ? (t) => F.setContains(k, t) : null,
        onApply: (vals, not) => F.set(k, vals, { not }), onReset: () => (F.clearKey ? F.clearKey(k) : F.set(k, [], { not: false })) });
    };
    const openColFilter = (anchor, i) => {
      const k = colKey(i);
      if (F) { if (k) openField(anchor, k, plainHeads[i]); else toast(`${plainHeads[i]} cannot be filtered on this table — use the search box.`, true); return; }
      let values = null, load = null;
      if (!fetch_.client && fetch_.colValues && k) load = (s) => fetch_.colValues(k, s, st, srvParam(i));   // every value on the server
      else {
        const counts = {};
        allBuilt.forEach((b) => new Set(fvals(b, i)).forEach((x) => { counts[x] = (counts[x] || 0) + 1; }));
        values = Object.keys(counts).sort((a, c) => String(a).localeCompare(String(c), undefined, { numeric: true, sensitivity: "base" })).map((x) => ({ value: x, n: counts[x] }));
      }
      AQ.valuePop(anchor, { title: plainHeads[i], values, load, selected: st.colFilters[i] || [], contains: st.colContains[i] || "",
        onContains: (t) => { if (t) st.colContains[i] = t; else delete st.colContains[i]; paintHead(); reload(); },
        onApply: (vals) => { if (!vals.length) delete st.colFilters[i]; else st.colFilters[i] = vals; paintHead(); reload(); },
        onReset: () => { delete st.colFilters[i]; delete st.colContains[i]; paintHead(); reload(); } });
    };
    /* "More filters": every filter of the table in one popover, grouped by section (exposure, network, asset, …) */
    const openMore = (anchor) => {
      const groups = F.groups();
      const sum = (f) => { if (f.toggle) return ""; const vals = F.get(f.key), c = F.getContains ? F.getContains(f.key) : "";
        return vals.length ? (vals.length === 1 ? (F.label ? F.label(f.key, vals[0]) : vals[0]) : `${vals.length} selected`) : c ? `contains “${c}”` : ""; };
      const html = `<div class="aq-more"><div class="flex items-center gap-2 px-2.5 pt-1 pb-1.5"><span class="text-[13.5px] font-semibold flex-1">Filters</span><input data-mq placeholder="Find a filter" class="aq-search" style="width:180px;padding-left:10px"/></div>
        <div class="grid sm:grid-cols-2 gap-x-2 max-h-[min(460px,70vh)] overflow-y-auto pb-1">${groups.map((g) => `<div data-mg><div class="sec">${esc(g.title)}</div>${g.fields.map((f) =>
          `<button type="button" data-mf="${esc(f.key)}" data-ml="${esc(f.label.toLowerCase())}" class="fld"><span class="text-muted">${ph(f.icon || "funnel-simple", "text-[14px]")}</span><span class="truncate">${esc(f.label)}</span>${f.toggle ? `<span class="aq-sw ${f.on ? "on" : ""}"></span>` : `<span class="sum">${esc(sum(f))}</span>${ph("caret-right", "text-[11px] text-muted " + (sum(f) ? "" : "ml-auto"))}`}</button>`).join("")}</div>`).join("")}</div>
        ${pills().length ? `<div class="border-t border-border mt-1 pt-1.5 px-2.5 pb-0.5 flex items-center justify-between"><span class="text-[12px] text-muted">${fmt(pills().length)} active</span><button type="button" data-mclear class="text-[12.5px] font-medium text-accent hover:underline">Clear all filters</button></div>` : ""}</div>`;
      const pop = AQ.menu(anchor, html, Math.min(576, window.innerWidth - 16));
      const mq = pop.querySelector("[data-mq]"); setTimeout(() => mq.focus(), 0);
      mq.oninput = () => { const t = mq.value.trim().toLowerCase(); pop.querySelectorAll("[data-mf]").forEach((b) => { b.style.display = !t || b.dataset.ml.includes(t) ? "" : "none"; });
        pop.querySelectorAll("[data-mg]").forEach((g) => { g.style.display = [...g.querySelectorAll("[data-mf]")].some((b) => b.style.display !== "none") ? "" : "none"; }); };
      pop.querySelectorAll("[data-mf]").forEach((b) => b.onclick = () => { const k = b.dataset.mf; const f = groups.flatMap((g) => g.fields).find((x) => x.key === k); pop.remove(); openField(anchor, k, f && f.label); });
      const mc = pop.querySelector("[data-mclear]"); if (mc) mc.onclick = () => { pop.remove(); clearAll(); };
    };
    const paintQuick = () => {
      const host = v.querySelector("[data-quick]"); if (!host || !F || !F.quick) return;
      const ks = F.quick();
      host.innerHTML = ks.map((k) => { const d = F.field(k) || { label: k }, n = F.get(k).length + (F.getContains && F.getContains(k) ? 1 : 0);
        return `<button type="button" data-qk="${esc(k)}" class="aq-qchip ${n ? "on" : ""}">${esc(d.label)}${d.toggle ? "" : n ? `<span class="cnt tnum">${n}</span>` : ph("caret-down", "text-[11px] opacity-70")}</button>`; }).join("");
      host.querySelectorAll("[data-qk]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); openField(b, b.dataset.qk); });
      const sep = v.querySelector("[data-pillsep]"); if (sep) sep.style.display = (F.chips().length || st.q) ? "" : "none";
    };
    const openAddFilter = (anchor) => {
      if (F && F.groups) return openMore(anchor);
      const fields = F ? F.fields() : heads.map((_, i) => ({ key: "c" + i, label: plainHeads[i], i })).filter((f) => canFilter(f.i));
      const pop = AQ.menu(anchor, `<div class="px-2 pt-1 pb-1.5"><input data-af placeholder="Find a field" class="aq-search" style="width:100%;padding-left:10px"/></div><div data-afl class="max-h-[320px] overflow-y-auto">${fields.map((f, n) => `<button type="button" data-afn="${n}" class="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-surface2 flex items-center gap-2"><span class="text-muted">${ph(f.icon || "funnel-simple", "text-[13px]")}</span><span class="flex-1 truncate">${esc(f.label)}</span>${f.on ? `<span class="aq-dot"></span>` : ""}</button>`).join("")}</div>`, 260);
      const fq = pop.querySelector("[data-af]"); setTimeout(() => fq.focus(), 0);
      fq.oninput = () => { const t = fq.value.trim().toLowerCase(); pop.querySelectorAll("[data-afn]").forEach((b) => { b.style.display = !t || fields[+b.dataset.afn].label.toLowerCase().includes(t) ? "" : "none"; }); };
      pop.querySelectorAll("[data-afn]").forEach((b) => b.onclick = () => { const f = fields[+b.dataset.afn]; pop.remove(); if (F) openField(anchor, f.key, f.label); else openColFilter(anchor, f.i); });
    };

    /* ---------- column manager */
    const openCols = (anchor) => {
      const html = `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold flex items-center justify-between">Columns<span class="normal-case tracking-normal font-normal">${visIdx().length} of ${heads.length} shown</span></div><div class="max-h-[340px] overflow-y-auto">` + heads.map((h, i) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded-md hover:bg-surface2 cursor-pointer"><input type="checkbox" data-hc="${i}" ${st.hidden[plainHeads[i]] ? "" : "checked"} class="size-4 accent-[#2f6bed]"/><span class="truncate">${esc(plainHeads[i])}</span></label>`).join("") + `</div><div class="mt-1 border-t border-border pt-1"><button data-hreset class="w-full text-left px-2 py-1.5 rounded-md hover:bg-surface2 text-accent">Show all columns</button></div>`;
      const pop = AQ.menu(anchor, html, 250);
      const r = anchor.getBoundingClientRect(); pop.style.left = Math.max(8, r.right - 250) + "px";
      pop.querySelectorAll("[data-hc]").forEach((cb) => cb.onchange = () => { const i = +cb.dataset.hc; if (cb.checked) delete st.hidden[plainHeads[i]]; else st.hidden[plainHeads[i]] = true; applyHide(); });
      pop.querySelector("[data-hreset]").onclick = () => { st.hidden = {}; applyHide(); pop.remove(); };
    };

    /* ---------- views */
    const vk = "aether.views." + key; const getSv = () => store.get(vk, []);
    const builtins = (fetch_.views || BUILTIN[key] || [[title, ""]]);
    const curQs = () => (F ? F.qs() : "");
    const setName = (n) => { viewName = n; st.viewName = n; const x = v.querySelector("[data-vname]"); if (x) x.textContent = n; };
    const applySaved = (s) => {
      setName(s.name);
      if (F && s.qs != null) { st.q = s.q || ""; st.sort = s.sort || null; st.hidden = s.hidden || {}; $("#q-q", v).value = st.q; $("#q-clear", v).classList.toggle("hidden", !st.q); applyHide(); F.apply(s.qs, s); return; }
      st.q = s.q || ""; st.sort = s.sort || null; st.hidden = s.hidden || {}; st.colFilters = s.colFilters || {}; st.colContains = s.colContains || {}; st.page = 1;
      $("#q-q", v).value = st.q; $("#q-clear", v).classList.toggle("hidden", !st.q); paintHead(); applyHide(); load();
    };
    const saveAs = async (existing) => {
      const name = existing ? existing.name : await askText({ title: "Save this view", label: "View name", placeholder: "e.g. Public hosts in AWS", verb: "Save view", icon: "bookmark-simple", hint: "Keeps the filters, search, sort and the columns you show." });
      if (!name) return;
      const l = getSv().filter((s) => s.name !== name);
      l.unshift({ name, q: st.q, sort: st.sort, hidden: st.hidden, colFilters: st.colFilters, colContains: st.colContains, qs: F ? curQs() : null });
      store.set(vk, l.slice(0, 30)); setName(name); toast(existing ? `View “${name}” updated` : `View “${name}” saved`);
    };
    const openViews = (anchor) => {
      const saved = getSv();
      const item = (attr, label, on, extra) => `<div class="flex items-center gap-1 rounded-md hover:bg-surface2 ${on ? "bg-accent/[.07]" : ""}"><button type="button" ${attr} class="flex-1 text-left px-2.5 py-1.5 truncate ${on ? "text-accent font-semibold" : ""}">${esc(label)}</button>${extra || ""}</div>`;
      const html = `<div class="px-2.5 pt-1.5 pb-1 text-[11px] uppercase tracking-wide text-muted font-semibold">Views</div>
        ${builtins.map((b, i) => item(`data-vb="${i}"`, b[0], viewName === b[0])).join("")}
        <div class="px-2.5 pt-2.5 pb-1 text-[11px] uppercase tracking-wide text-muted font-semibold border-t border-border mt-1">Saved views</div>
        ${saved.length ? saved.map((s, i) => item(`data-vs="${i}"`, s.name, viewName === s.name, `<button type="button" data-vd="${i}" class="size-7 grid place-items-center text-muted hover:text-crit rounded-md" aria-label="Delete view ${esc(s.name)}">${ph("trash", "text-[13px]")}</button>`)).join("") : `<div class="px-2.5 py-1.5 text-[12px] text-muted">No saved views yet.</div>`}
        <div class="border-t border-border mt-1 pt-1">
          <button type="button" data-vnew class="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-surface2 flex items-center gap-2 text-accent">${ph("plus", "text-[13px]")}Save current view as…</button>
          <button type="button" data-vcols class="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-surface2 flex items-center gap-2">${ph("columns", "text-[13px]")}Manage columns</button>
          <button type="button" data-vreset class="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-surface2 flex items-center gap-2">${ph("arrow-counter-clockwise", "text-[13px]")}Reset view</button></div>`;
      const pop = AQ.menu(anchor, html, 290);
      pop.querySelectorAll("[data-vb]").forEach((b) => b.onclick = () => { pop.remove(); const [n, qs] = builtins[+b.dataset.vb]; if (F) { setName(n); st.q = ""; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); F.apply(qs || "", { name: n, q: "", sort: null }); } else { setName(n); st.q = ""; st.colFilters = {}; st.colContains = {}; st.sort = null; paintHead(); reload(); } });
      pop.querySelectorAll("[data-vs]").forEach((b) => b.onclick = () => { pop.remove(); applySaved(getSv()[+b.dataset.vs]); });
      pop.querySelectorAll("[data-vd]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const l = getSv(); const gone = l.splice(+b.dataset.vd, 1)[0]; store.set(vk, l); pop.remove(); if (gone && gone.name === viewName) setName(builtins[0][0]); toast("View deleted"); });
      pop.querySelector("[data-vnew]").onclick = () => { pop.remove(); saveAs(); };
      pop.querySelector("[data-vcols]").onclick = () => { pop.remove(); openCols($("#q-cols", v)); };
      pop.querySelector("[data-vreset]").onclick = () => { pop.remove(); st.hidden = {}; st.sort = null; applyHide(); setName(builtins[0][0]); clearAll(); };
    };

    /* ---------- header */
    const paintHead = () => {
      v.querySelector("thead").innerHTML = headRow();
      $("#q-all", v).onchange = (e) => { v.querySelectorAll("#q-body input[data-rid]").forEach((c) => { c.checked = e.target.checked; }); syncBulk(); };
      v.querySelectorAll("[data-sort]").forEach((th) => th.onclick = (e) => { if (e.target.closest("[data-qfilter]")) return; const i = +th.dataset.sort; st.sort = (st.sort && st.sort.i === i) ? { i, dir: -st.sort.dir } : { i, dir: 1 }; paintHead(); applyHide(); load(); });
      v.querySelectorAll("[data-qfilter]").forEach((b) => b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openColFilter(b, +b.dataset.qfilter); });
      $("#q-cols", v).onclick = (e) => { e.stopPropagation(); openCols(e.currentTarget); };
    };
    const updateChip = () => paintPills();
    const clearQ = () => { st.q = ""; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); st.page = 1; paintPills(); load(); };

    /* ---------- rows */
    const wireRows = () => {
      v.querySelectorAll("[data-qrow]").forEach((a) => a.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openQRow(a); });
      v.querySelectorAll("[data-qm-open]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); toggleQmPop(v, b); });
      v.querySelectorAll("[data-qmpop] [data-qm]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const pop = b.closest("[data-qmpop]"); pop.classList.add("hidden"); const who = pop.dataset.qmpop || ""; if (b.dataset.qm === "__fullhost") { if (who) openHost(who); else toast("No asset selected.", true); } else runWorkflow(b.dataset.qm, who); });
      v.querySelectorAll("#q-body input[data-rid]").forEach((c) => { c.onclick = (e) => e.stopPropagation(); c.onchange = syncBulk; });
      // a click anywhere on a row opens its side panel (the row's own link decides which one)
      v.querySelectorAll("#q-body tr:not(.aq-empty)").forEach((tr) => tr.onclick = (e) => {
        if (e.target.closest("a,button,input,select,label,textarea,[data-qmpop]")) return;
        if (window.getSelection && String(window.getSelection())) return;
        const a = tr.querySelector("[data-qrow]");
        if (a) openQRow(a); else if (tr.dataset.host && typeof openHost === "function") openHost(tr.dataset.host);
      });
    };
    const load = async () => {
      const bodyEl = $("#q-body", v); if (!bodyEl || !v.isConnected) return;   // a search typed just before leaving the page
      syncUrl();
      const my = ++seq;
      if (allBuilt.length) bodyEl.style.opacity = ".55";
      else bodyEl.innerHTML = Array.from({ length: 10 }).map(() => `<tr class="aq-empty">${Array.from({ length: heads.length + 2 }).map((_, i) => `<td><span class="inline-block h-2.5 ${i === 1 ? "w-28" : i ? "w-14" : "w-3.5"} rounded bg-surface2 animate-pulse"></span></td>`).join("")}</tr>`).join("");
      let built, dispTotal, serverPaged, d0 = {};
      const mk = (r) => { const html = rowHtml(r); const km = /data-qrow="([^"]*)"/.exec(html); const qm = /data-qkind="([^"]*)"/.exec(html); return { html, cells: qsCells(html), fv: qsFilterVals(html), svals: qsSortVals(html), key: km ? km[1] : "", kind: qm ? qm[1] : "ip", rid: "x" + (++seq), isNew: !!fetch_.hlNew && AQ.isNew(r) }; };
      try {
        if (fetch_.client) { let all = ((await fetch_(st)) || {}).all || []; lastTotalAll = all.length; const t = (st.q || "").trim().toLowerCase(); if (t) all = all.filter((r) => String(r._s || "").toLowerCase().includes(t)); built = all.map(mk); serverPaged = false; }
        else {
          st.serverFilters = Object.fromEntries(Object.entries(st.colFilters || {}).filter(([ci, vals]) => vals && vals.length && colKey(+ci))
            .map(([ci, vals]) => [srvParam(+ci), vals.join("|")]));
          Object.entries(st.colContains || {}).forEach(([ci, t]) => { if (t && colKey(+ci)) st.serverFilters["cq_" + colKey(+ci)] = t; });
          d0 = await fetch_(st); built = (d0.rows || []).map(mk); dispTotal = d0.total != null ? d0.total : built.length; serverPaged = true; lastTotalAll = d0.total_all != null ? d0.total_all : null; }
      } catch (e) { if (bodyEl.isConnected && my === seq) { bodyEl.style.opacity = ""; bodyEl.innerHTML = `<tr class="aq-empty"><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-crit text-[13px]">${esc(e.message)}</td></tr>`; } return; }
      if (!bodyEl.isConnected || bodyEl.closest("#view") !== v.closest("#view")) return;   // navigation replaced the view
      if (my !== seq && serverPaged) { /* a newer load is in flight; keep painting only the newest */ }
      bodyEl.style.opacity = "";
      const cf = Object.entries(st.colFilters || {}).filter(([, vals]) => vals && vals.length);
      if (cf.length && !serverPaged) built = built.filter((b) => cf.every(([i, vals]) => fvals(b, +i).some((x) => vals.includes(x))));
      const cc = Object.entries(st.colContains || {}).filter(([, t]) => t);
      if (cc.length && !serverPaged) built = built.filter((b) => cc.every(([i, t]) => cellText(b, +i).toLowerCase().includes(String(t).toLowerCase())));
      // a server-paged table sorts on the server where it can; a column the server cannot sort sorts this page
      if (st.sort && (!serverPaged || !(fetch_.serverSorts && fetch_.serverSorts[st.sort.i]))) { const { i, dir } = st.sort; const sv = (b) => { const x = (b.svals && b.svals[i] != null) ? b.svals[i] : b.cells[i]; return x == null ? "" : x; }; built.sort((a, b) => qsCmp(sv(a), sv(b)) * dir); }
      if (!serverPaged) allBuilt = built;
      tableServerPaged = serverPaged; dispTotal = serverPaged ? dispTotal : built.length;
      const size = st.size, pages = Math.max(1, Math.ceil(dispTotal / size)); st.page = Math.min(Math.max(1, st.page), pages);
      const view = serverPaged ? built : built.slice((st.page - 1) * size, st.page * size);
      if (serverPaged) allBuilt = built;
      bodyEl.innerHTML = view.length ? view.map((b) => b.html.replace(/^\s*<tr([^>]*)>/, (m, attrs) => {
          const cls = /class="/.test(attrs) ? attrs.replace(/class="/, `class="${b.isNew ? "aq-new " : ""}`) : `${attrs} class="${b.isNew ? "aq-new" : ""}"`;
          return `<tr${cls}><td class="w-9"><input type="checkbox" data-rid="${b.rid}" class="size-4 accent-[#2f6bed] align-middle" aria-label="Select row"/></td>`; })).join("")
        : emptyRow(heads.length + 2, (st.q || pills().length) ? "Nothing matches these filters." : emptyMsg, (st.q || pills().length) ? null : ["Run a scan", "#dashboard"]).replace(/<tr/, `<tr class="aq-empty"`);
      const from = dispTotal ? (st.page - 1) * size + 1 : 0, to = Math.min(dispTotal, st.page * size);
      const filteredFrom = lastTotalAll != null && lastTotalAll !== dispTotal ? `<span class="text-muted">Filtered from <b class="font-medium text-fg2 tnum">${fmt(lastTotalAll)}</b> items</span>` : "";
      $("#q-foot", v).innerHTML = `<span class="flex items-center gap-3 min-w-0"><span class="tnum whitespace-nowrap"><b class="font-medium text-fg">${fmt(from)} – ${fmt(to)}</b> of <b class="font-medium text-fg">${fmt(dispTotal)}</b></span>${filteredFrom ? `<span class="aq-hide-sm whitespace-nowrap">${filteredFrom}</span>` : ""}<span class="text-muted aq-hide-sm" title="Counts cover every matching row on the server, not only this page">${ph("info", "text-[14px]")}</span></span>
        <span class="flex items-center gap-1">
          <label class="aq-hide-sm inline-flex items-center gap-1.5 mr-3 text-muted">Rows<select data-exsize class="h-[30px] rounded-md border border-border bg-surface px-1.5 text-[12.5px] text-fg">${[25, 50, 100, 200].map((n) => `<option ${n === st.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
          <input data-pgin class="aq-pin tnum" value="${st.page}" inputmode="numeric" aria-label="Page number"/><span class="tnum text-muted mx-1.5 whitespace-nowrap">of ${fmt(pages)} page${pages === 1 ? "" : "s"}</span>
          <button data-pgto="1" class="aq-pg" ${st.page <= 1 ? "disabled" : ""} aria-label="First page">${ph("caret-line-left", "text-[15px]")}</button>
          <button data-pgto="${st.page - 1}" class="aq-pg" ${st.page <= 1 ? "disabled" : ""} aria-label="Previous page">${ph("caret-left", "text-[15px]")}</button>
          <button data-pgto="${st.page + 1}" class="aq-pg" ${st.page >= pages ? "disabled" : ""} aria-label="Next page">${ph("caret-right", "text-[15px]")}</button>
          <button data-pgto="${pages}" class="aq-pg" ${st.page >= pages ? "disabled" : ""} aria-label="Last page">${ph("caret-line-right", "text-[15px]")}</button></span>`;
      const foot = $("#q-foot", v);
      foot.querySelectorAll("[data-pgto]").forEach((b) => b.onclick = () => { st.page = Math.min(pages, Math.max(1, +b.dataset.pgto)); load(); v.querySelector("[data-aq-scroll]").scrollTop = 0; });
      const pin = foot.querySelector("[data-pgin]"); pin.onkeydown = (e) => { if (e.key === "Enter") { const n = parseInt(pin.value, 10); if (n >= 1) { st.page = Math.min(pages, n); load(); } } };
      pin.onblur = () => { pin.value = st.page; };
      foot.querySelector("[data-exsize]").onchange = (e) => { st.size = +e.target.value; st.page = 1; if (fetch_.onSize) fetch_.onSize(st.size); load(); };
      $("#q-count", v).textContent = "";
      const sEl = v.querySelector("[data-stamp]"); if (sEl) sEl.textContent = stamp();
      if (F) paintHead();
      wireRows(); applyHide(); syncBulk(); paintPills(); paintQuick();
      if (fetch_.afterRender) fetch_.afterRender();
    };
    paintHead(); paintPills(); paintQuick();
    $("#q-ref", v).onclick = () => { if (fetch_.refresh) fetch_.refresh(); load(); };
    $("#q-clear", v).onclick = clearQ;
    /* Export CSV = every matching row, never just the page on screen: a server-paged table without a CSV endpoint of
       its own (Certificates, Web exposure) is walked page by page (it used to export the 25 rows shown) */
    const exportAll = async () => {
      if (fetch_.csv) return fetch_.csv(st);
      if (!tableServerPaged) return exportCsv(allBuilt);
      toast("Preparing the export…");
      try {
        const out = []; let total = Infinity;
        for (let pg = 1; out.length < total && pg <= 1000; pg++) {
          const d = await fetch_({ ...st, page: pg, size: 200 }); const rows = (d && d.rows) || [];
          total = d && d.total != null ? +d.total : out.length + rows.length;
          rows.forEach((r) => { const html = rowHtml(r); out.push({ cells: qsCells(html) }); });
          if (!rows.length || (d && d.page != null && +d.page < pg)) break;
        }
        exportCsv(out);
      } catch (e) { toast(`Export failed: ${e.message}`, true); }
    };
    $("#q-export", v).onclick = exportAll;
    $("#q-save", v).onclick = () => { const cur = getSv().find((s) => s.name === viewName); saveAs(cur || null); };
    $("#q-builder", v).onclick = (e) => { e.stopPropagation(); openViews(e.currentTarget); };
    $("#q-vname", v).onclick = (e) => { e.stopPropagation(); openViews(e.currentTarget); };
    $("#q-addf", v).onclick = (e) => { e.stopPropagation(); openAddFilter(e.currentTarget); };
    $("#q-ws", v).onclick = () => { location.hash = `#workspace?${new URLSearchParams({ type: wfType || "", from: route || "", q: st.q || "", filters: curQs() }).toString()}`; };
    $("#q-widget", v).onclick = () => { location.hash = `#workspace?${new URLSearchParams({ type: wfType || "", from: route || "", q: st.q || "", filters: curQs(), widget: "1", name: viewName }).toString()}`; toast("Pick a chart for this view in the Workspace"); };
    $("#q-full", v).onclick = (e) => { const on = !wrap.classList.contains("aq-full"); wrap.classList.toggle("aq-full", on); e.currentTarget.setAttribute("aria-pressed", on); e.currentTarget.innerHTML = ph(on ? "arrows-in-simple" : "arrows-out-simple", "text-[16px]");
      if (on) escClose(wrap, () => { wrap.classList.remove("aq-full"); const b = $("#q-full", v); if (b) { b.setAttribute("aria-pressed", false); b.innerHTML = ph("arrows-out-simple", "text-[16px]"); } }); };
    bulk.querySelector("[data-bexp]").onclick = () => exportCsv(selBuilt());
    bulk.querySelectorAll("[data-bx]").forEach((b) => b.onclick = () => fetch_.bulkExtra[+b.dataset.bx].run(selBuilt().map((x) => x.key)));
    bulk.querySelector("[data-bclear]").onclick = () => { v.querySelectorAll("#q-body input[data-rid]").forEach((c) => { c.checked = false; }); const all = $("#q-all", v); if (all) all.checked = false; syncBulk(); };
    const scanSelectedNow = () => scanIpsNow(selBuilt().map((b) => b.key));
    bulk.querySelector("[data-bwf]").onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const target = (selBuilt()[0] || {}).key || ""; const pop = qsMenu(anchor, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join("")); pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => { pop.remove(); if (b.dataset.bw === "Scan now") scanSelectedNow(); else if (b.dataset.bw === "Set owner & LOB") setOwnerLobFor(selBuilt().map((x) => x.key)); else runWorkflow(b.dataset.bw, target); }); };
    let tm; $("#q-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { st.q = e.target.value.trim(); st.page = 1; $("#q-clear", v).classList.toggle("hidden", !st.q); paintPills(); load(); }, 260); };
    $("#q-q", v).onkeydown = (e) => { if (e.key === "Escape" && e.target.value) { e.stopPropagation(); clearQ(); } };
    // remove the floating bulk bar when the page changes
    const mo = new MutationObserver(() => { if (!wrap.isConnected) { bulk.remove(); mo.disconnect(); } });
    mo.observe(document.getElementById("view") || document.body, { childList: true });
    await load();
  }
  window.qpage = qpage;
  AQ.qpage = qpage;
  // a deep link that rendered before this file loaded drew the old table: draw it again
  try { if (document.getElementById("view") && ["assets", "qips", "qservices", "certificates", "domains", "identities"].includes(state.route) && !document.querySelector("#view .aqt") && typeof render === "function") render(); } catch (e) { /* first paint only */ }
})();
