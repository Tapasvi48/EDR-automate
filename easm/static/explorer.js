/* explorer.js — fast filtering for the inventory views (loads after app.js and r7views.js).
   Every list here filters, sorts, pages and exports on the server (/api/easm/explore/*), so a 1,500-host surface is
   never cut to the first 500 rows or to the page on screen. Filters live in the URL (#route?k=v): links can be shared
   and the browser's back / forward buttons step through them. "/" focuses the page's search box.
   Shared pieces: EX.facetBar (filter pills with counts), EX.setUrl, EX.download (server CSV), EX.qfetch (binds a
   qpage table to an explore endpoint). The Assets tab is drawn here (exAssets); IP Addresses, Network Services,
   Vulnerabilities and Technologies keep their views in app.js and call into EX. */
(function () {
  const EX = (window.EX = {});
  const MULTI = ["port", "service", "product", "severity", "asn", "country", "target", "cert", "proto", "os", "netname", "attribution", "tag"];
  const SEARCH_HELP = "IP, CIDR, hostname, port, service, product or CVE — e.g. 198.18.4.0/22 3389, svc:redis, CVE-2024-6387";

  /* ---------------------------------------------------------------- URL state */
  EX.qs = (obj) => {
    const u = new URLSearchParams();
    Object.entries(obj || {}).forEach(([k, v]) => {
      if (v == null || v === "" || v === false || (Array.isArray(v) && !v.length)) return;
      u.set(k, Array.isArray(v) ? v.join("|") : v === true ? "1" : String(v));
    });
    return u.toString();
  };
  // replaceState while typing, pushState for a deliberate filter change — back / forward then walk the filters
  EX.setUrl = (route, obj, push) => {
    const q = EX.qs(obj), h = "#" + route + (q ? "?" + q : "");
    if (location.hash === h || (location.hash === "" && h === "#" + route)) return;
    history[push ? "pushState" : "replaceState"](null, "", h);
    state.routeQuery = Object.fromEntries(new URLSearchParams(q));
  };
  EX.list = (v) => String(v || "").split("|").map((x) => x.trim()).filter(Boolean);

  /* ---------------------------------------------------------------- CSV from the server (every matching row) */
  EX.download = async (path, label) => {
    toast(`Preparing ${label || "the export"}…`);
    try {
      const r = await fetch("/api/easm" + path, { credentials: "same-origin" });
      if (r.status === 401 && typeof onAuthLost === "function") onAuthLost();
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
      const blob = await r.blob();
      const m = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "");
      const url = URL.createObjectURL(blob), a = document.createElement("a");
      a.href = url; a.download = m ? m[1] : "export.csv"; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (e) { toast(`Export failed: ${e.message}`, true); }
  };

  /* ---------------------------------------------------------------- facets */
  const cap = (s) => String(s || "").replace(/^./, (c) => c.toUpperCase());
  const SEVTONE = { critical: "text-crit", high: "text-serious", medium: "text-warn", low: "text-info", info: "text-fg2" };
  EX.FACETS = {
    port: { label: "Port", icon: "plugs-connected", fmt: (e) => `${e.value}${typeof SVCNAME !== "undefined" && SVCNAME[e.value] ? ` · ${SVCNAME[e.value]}` : ""}`, mono: true },
    service: { label: "Service", icon: "plug" },
    product: { label: "Product", icon: "package" },
    severity: { label: "Severity", icon: "warning", fmt: (e) => cap(e.value), chips: true },
    asn: { label: "ASN", icon: "tree-structure", fmt: (e) => e.label ? `${e.value} · ${e.label}` : e.value },
    country: { label: "Country", icon: "globe-hemisphere-west" },
    target: { label: "Seed", icon: "crosshair", fmt: (e) => e.label || `Seed ${e.value}` },
    kev: { label: "Known exploited", icon: "warning-octagon", toggle: "1" },
    web: { label: "Web", icon: "globe", single: true },
    cert: { label: "Certificate", icon: "certificate", fmt: (e) => e.label || e.value },
    proto: { label: "Protocol", icon: "arrows-left-right", fmt: (e) => String(e.value).toUpperCase() },
    category: { label: "Tag", icon: "tag" },
    os: { label: "OS", icon: "desktop" }, netname: { label: "Network", icon: "network" },
    attribution: { label: "Attribution", icon: "git-fork", fmt: (e) => cap(e.value) }, tag: { label: "Tag", icon: "tag" },
  };
  const fmtVal = (key, e) => { const d = EX.FACETS[key] || {}; return d.fmt ? d.fmt(e) : String(e.value); };

  /* One bar of filter pills. o = { keys, facets, get(key) -> [values], set(key, values), total, totalAll, noun, extra }
     Pills open a checklist with counts; severity draws as coloured chips; KEV is a toggle; the active filters show
     underneath as removable chips with a Clear all. */
  EX.facetBar = (host, o) => {
    if (!host) return;
    const F = o.facets || {};
    const pill = (key) => {
      const d = EX.FACETS[key] || { label: key }, sel = o.get(key), list = F[key] || [];
      if (d.toggle) {
        const on = sel.includes(d.toggle), n = (list[0] || {}).n;
        return `<button type="button" data-exft="${key}" aria-pressed="${on}" class="h-8 px-3 rounded-full border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${on ? "border-crit/40 bg-crit/10 text-crit" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${ph(d.icon, "text-[13px]")}${d.label}${n != null ? `<span class="tnum ${on ? "" : "text-muted"}">${fmt(n)}</span>` : ""}</button>`;
      }
      if (d.chips) {
        return `<span class="inline-flex flex-wrap max-w-full items-center gap-1 rounded-[16px] border border-border bg-surface pl-2.5 pr-1 min-h-8 py-0.5"><span class="text-[12px] text-muted mr-0.5">${d.label}</span>${list.map((e) => { const on = sel.includes(e.value);
          return `<button type="button" data-exfc="${key}" data-v="${esc(e.value)}" aria-pressed="${on}" class="h-6 px-2 rounded-full text-[12px] inline-flex items-center gap-1 transition-colors ${on ? "bg-accent/12 text-accent ring-1 ring-accent/40" : "hover:bg-surface2"}"><span class="${on ? "" : SEVTONE[e.value] || "text-fg2"} font-medium">${esc(fmtVal(key, e))}</span><span class="tnum text-muted">${fmt(e.n)}</span></button>`; }).join("") || `<span class="text-[12px] text-muted px-1.5">none</span>`}</span>`;
      }
      const n = sel.length;
      return `<button type="button" data-exfm="${key}" class="h-8 pl-3 pr-2 rounded-full border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${n ? "border-accent/40 bg-accent/[.07] text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${ph(d.icon || "funnel-simple", "text-[13px]")}${d.label}${n ? `<span class="grid place-items-center min-w-[18px] h-[18px] px-1 rounded-full bg-accent text-white text-[10.5px] font-semibold tnum">${n}</span>` : `<span class="text-muted tnum text-[11.5px]">${list.length ? fmt(list.length) : ""}</span>`}${ph("caret-down", "text-[11px] opacity-70")}</button>`;
    };
    const chips = [];
    o.keys.forEach((key) => o.get(key).forEach((val) => {
      const e = (F[key] || []).find((x) => String(x.value) === String(val)) || { value: val };
      const d = EX.FACETS[key] || { label: key };
      chips.push({ key, val, label: d.toggle ? d.label : `${d.label}: ${fmtVal(key, e)}`, n: e.n });
    }));
    (o.extraChips || []).forEach((c) => chips.push(c));
    const shown = o.total != null ? `<span class="text-[12.5px] text-muted whitespace-nowrap" data-ex-count>Showing <b class="text-fg tnum font-semibold">${fmt(o.total)}</b>${o.totalAll != null && o.totalAll !== o.total ? ` of <span class="tnum">${fmt(o.totalAll)}</span>` : ""} ${esc(o.noun || "rows")}${o.took != null ? `<span class="ml-1.5 text-[11px] text-muted/80 tnum" title="Server time">${o.took < 1 ? "<1" : Math.round(o.took)} ms</span>` : ""}</span>` : "";
    // on a phone the pills fold behind one Filters button; the count line and the active chips stay visible
    const open = host.dataset.exopen === "1", nOn = chips.length;
    host.innerHTML = `<div class="flex items-center gap-2 sm:hidden"><button type="button" data-exfopen class="h-8 px-3 rounded-full border text-[12.5px] inline-flex items-center gap-1.5 ${nOn ? "border-accent/40 bg-accent/[.07] text-accent" : "border-border bg-surface text-fg2"}">${ph("funnel-simple", "text-[13px]")}Filters${nOn ? ` · ${nOn}` : ""}${ph(open ? "caret-up" : "caret-down", "text-[11px]")}</button><span class="ml-auto">${shown}</span></div>
      <div class="${open ? "flex" : "hidden"} sm:flex flex-wrap items-center gap-1.5 max-sm:mt-2">${o.keys.map(pill).join("")}${o.after || ""}<span class="ml-auto pl-2 hidden sm:inline">${shown}</span></div>
      ${chips.length ? `<div class="flex flex-wrap items-center gap-1.5 mt-2">${chips.map((c, i) => `<button type="button" data-exfx="${i}" class="inline-flex items-center gap-1.5 h-7 pl-2.5 pr-2 rounded-full border border-accent/30 bg-accent/[.07] text-[12px] text-accent hover:bg-accent/15 transition-colors" title="Remove this filter">${esc(c.label)}${c.n != null ? `<span class="tnum opacity-70">${fmt(c.n)}</span>` : ""}${ph("x", "text-[11px]")}</button>`).join("")}<button type="button" data-exfclear class="h-7 px-2 text-[12px] text-muted hover:text-fg">Clear all</button></div>` : ""}`;
    const fo = host.querySelector("[data-exfopen]"); if (fo) fo.onclick = () => { host.dataset.exopen = open ? "0" : "1"; EX.facetBar(host, o); };
    host.querySelectorAll("[data-exft]").forEach((b) => b.onclick = () => { const k = b.dataset.exft, t = EX.FACETS[k].toggle; o.set(k, o.get(k).includes(t) ? [] : [t]); });
    host.querySelectorAll("[data-exfc]").forEach((b) => b.onclick = () => { const k = b.dataset.exfc, val = b.dataset.v, cur = o.get(k); o.set(k, cur.includes(val) ? cur.filter((x) => x !== val) : [...cur, val]); });
    host.querySelectorAll("[data-exfm]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); openMenu(b, b.dataset.exfm, o); });
    host.querySelectorAll("[data-exfx]").forEach((b) => b.onclick = () => { const c = chips[+b.dataset.exfx]; if (c.clear) c.clear(); else o.set(c.key, o.get(c.key).filter((x) => x !== c.val)); });
    const ca = host.querySelector("[data-exfclear]"); if (ca) ca.onclick = () => (o.clearAll ? o.clearAll() : o.keys.forEach((k) => o.get(k).length && o.set(k, [], true)));
  };

  function openMenu(anchor, key, o) {
    const d = EX.FACETS[key] || { label: key }, sel = new Set(o.get(key));
    const list = [...(o.facets[key] || [])];
    sel.forEach((v) => { if (!list.some((e) => String(e.value) === v)) list.push({ value: v, n: 0 }); });   // a picked value the slice no longer has
    const max = Math.max(1, ...list.map((e) => e.n || 0));
    const rows = (flt) => list.filter((e) => !flt || fmtVal(key, e).toLowerCase().includes(flt)).map((e) => `<label class="relative flex items-center gap-2.5 px-2 py-1.5 rounded-md hover:bg-surface2 cursor-pointer">
        <span class="absolute left-0 bottom-0.5 h-[2px] rounded-full bg-accent/25" style="width:${Math.round(((e.n || 0) / max) * 100)}%"></span>
        <input type="${d.single ? "radio" : "checkbox"}" name="exf-${key}" value="${esc(e.value)}" ${sel.has(String(e.value)) ? "checked" : ""} class="size-4 accent-[#2b4bf2] shrink-0"/>
        <span class="truncate flex-1 ${d.mono ? "font-mono text-[12px]" : ""}" title="${esc(fmtVal(key, e))}">${esc(fmtVal(key, e))}</span><span class="tnum text-[12px] text-muted">${fmt(e.n || 0)}</span></label>`).join("")
      || `<div class="px-2 py-3 text-[12px] text-muted">No values in this result.</div>`;
    const pop = qsMenu(anchor, `<div class="px-2 pt-1.5 pb-1 flex items-center justify-between"><span class="text-[11px] font-semibold uppercase tracking-wide text-muted">${esc(d.label)}</span><span class="text-[11px] text-muted">count in the current result</span></div>
      ${list.length > 8 ? `<div class="px-1.5 pb-1"><input data-exfq placeholder="Find a value" class="h-8 w-full rounded-md border border-border px-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></div>` : ""}
      <div data-exfl class="max-h-72 overflow-y-auto px-0.5">${rows("")}</div>
      <div class="flex items-center justify-between gap-2 border-t border-border mt-1 px-1.5 pt-2 pb-0.5"><button type="button" data-exfn class="h-8 px-2.5 rounded-md text-[12.5px] text-muted hover:text-fg hover:bg-surface2">Clear</button><button type="button" data-exfok class="h-8 px-3.5 rounded-md bg-accent text-white text-[12.5px] font-medium hover:bg-accent/90">Apply</button></div>`);
    pop.style.width = "300px";
    const fq = pop.querySelector("[data-exfq]");
    const picked = () => [...pop.querySelectorAll("input[name]:checked")].map((x) => x.value);
    if (fq) { setTimeout(() => fq.focus(), 0); fq.oninput = () => { const keep = new Set(picked()); pop.querySelector("[data-exfl]").innerHTML = rows(fq.value.trim().toLowerCase()); pop.querySelectorAll("input[name]").forEach((x) => { x.checked = keep.has(x.value) || sel.has(x.value) && !pop.dataset.touched; }); }; }
    pop.addEventListener("change", () => { pop.dataset.touched = "1"; });
    pop.querySelector("[data-exfok]").onclick = () => { const v = picked(); pop.remove(); o.set(key, v); };
    pop.querySelector("[data-exfn]").onclick = () => { pop.remove(); o.set(key, []); };
    pop.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); pop.querySelector("[data-exfok]").click(); } });
  }

  /* ---------------------------------------------------------------- "/" focuses the page's search box */
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target, tag = (t && t.tagName) || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (t && t.isContentEditable)) return;
    const box = document.querySelector("#view [data-ex-search]") || [...document.querySelectorAll("#view input[type=search], #view input[placeholder]")].find((x) => x.offsetParent && /search|filter/i.test(x.placeholder || ""));
    if (!box) return;
    e.preventDefault(); box.focus(); box.select && box.select();
  });
  EX.searchHint = `<kbd class="hidden sm:inline-grid place-items-center absolute right-2.5 top-1/2 -translate-y-1/2 h-5 min-w-[20px] px-1 rounded border border-border bg-surface2 text-[11px] text-muted font-mono pointer-events-none" title="Press / to search">/</kbd>`;
  EX.SEARCH_HELP = SEARCH_HELP;

  /* ---------------------------------------------------------------- qpage binding (IP Addresses, Network Services)
     o = { v, route, key, path, heads, colParams {head: param}, sortMap {colIndex: sortKey}, facets [keys],
           colFacets {param: facetKey}, extraFacets "os,netname", scope [param names passed through], noun }
     Lays out a facet bar above the qpage table and returns the fetch function qpage expects, extended with
     .colValues (column filter choices from the server facets) and .csv (export every matching row). */
  EX.qfetch = (o) => {
    const rq = state.routeQuery || {};
    const plain = o.heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
    const colOf = Object.fromEntries(Object.entries(o.colParams).map(([h, prm]) => [prm, plain.indexOf(h)]));
    let st = (state[o.key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {}, colFilters: {} }, state[o.key] || {}));
    // the URL is the source of truth for every filter: a shared link or a back step lands on exactly that slice
    st.q = rq.q || ""; st.page = Math.max(1, +rq.page || 1); st.size = [25, 50, 100, 200, 250].includes(+rq.size) ? +rq.size : (st.size || 25);
    st.colFilters = {}; st.ex = {}; st.tableParams = {};
    Object.entries(colOf).forEach(([prm, i]) => { if (rq[prm] && i >= 0) st.colFilters[i] = EX.list(rq[prm]); });
    o.facets.forEach((k) => { if (!(k in colOf) && rq[k]) st.ex[k] = EX.list(rq[k]); });
    if (rq.sort) { const i = Object.entries(o.sortMap).find(([, s]) => s === rq.sort); st.sort = i ? { i: +i[0], dir: rq.dir === "desc" ? -1 : 1 } : null; } else st.sort = null;
    const scope = Object.fromEntries((o.scope || []).filter((k) => rq[k]).map((k) => [k, rq[k]]));
    o.v.innerHTML = `<div class="space-y-3 anim"><div data-exbar class="card px-4 py-3"></div><div data-extable></div></div>`;
    const bar = o.v.querySelector("[data-exbar]"), table = o.v.querySelector("[data-extable]");
    let facets = {}, lastSig = null, last = null;
    const tApi = () => { const h = table.querySelector("#q-table"); return h && h.__easmTable; };
    const get = (k) => (k in colOf ? st.colFilters[colOf[k]] || [] : st.ex[k] || []);
    const legacyParams = () => {
      const f = { ...scope, q: st.q };
      Object.entries(colOf).forEach(([prm, i]) => { if ((st.colFilters[i] || []).length) f[prm] = st.colFilters[i]; });
      Object.entries(st.ex || {}).forEach(([k, vals]) => { if (vals && vals.length) f[k] = vals; });
      return f;
    };
    // legacy filters + the table's own column filters and sort (f_/q_/min_/max_/from_/to_, sort=<col>)
    const filterParams = () => {
      const f = { ...legacyParams(), ...(st.tableParams || {}) };
      if (!f.sort && st.sort && o.sortMap[st.sort.i]) { f.sort = o.sortMap[st.sort.i]; f.dir = st.sort.dir < 0 ? "desc" : "asc"; }
      return f;
    };
    const reload = () => { const r = table.querySelector("#q-ref"); if (r) r.click(); };
    const set = (k, vals) => {
      if (k in colOf) { if (vals.length) st.colFilters[colOf[k]] = vals; else delete st.colFilters[colOf[k]]; }
      else st.ex[k] = vals;
      st.page = 1; pushNext = true; reload();
    };
    let pushNext = false;
    const paint = (d) => EX.facetBar(bar, { keys: o.facets, facets, get, set, total: d.total, totalAll: d.total_all, noun: o.noun, took: d.took_ms,
      extraChips: Object.keys(scope).map((k) => ({ label: `${k === "target" ? "Seed" : cap(k)}: ${scope[k]}`, clear: () => { delete scope[k]; st.page = 1; pushNext = true; reload(); } })),
      clearAll: () => { st.colFilters = {}; st.ex = {}; Object.keys(scope).forEach((k) => delete scope[k]); st.q = ""; const t = tApi(); if (t) t.clearFilters(true); st.page = 1; pushNext = true; reload(); } });
    const fetch_ = async (s) => {
      st = s;   // qpage keeps its own copy of state[key]: read the filters from the object it passes in
      const f = filterParams(), sig = EX.qs({ ...f, sort: "", dir: "" });
      const want = sig !== lastSig || !last;
      const qp = EX.qs({ ...f, page: s.page, size: s.size, facets: want ? [...o.facets, ...(o.extraFacets || [])].join(",") : "0" });
      const d = await api(`${o.path}?${qp}`);
      if (want) { facets = d.facets || {}; lastSig = sig; }
      last = d;
      EX.setUrl(o.route, { ...f, page: s.page > 1 ? s.page : "", size: s.size !== 25 ? s.size : "" }, pushNext); pushNext = false;
      if (!viewStale(o.v)) paint(d);
      return d;
    };
    fetch_.colParams = o.colParams;
    fetch_.cols = o.cols || {};
    fetch_.sortMap = o.sortMap;
    fetch_.urlState = true;
    fetch_.facetKeys = o.facets;   // their chips already show in the facet bar
    // a column's value list: counts over the page's scope, facet pills and every other column filter
    fetch_.values = (col, vsearch, p) => { const lp = legacyParams(); delete lp.q; return api(`${o.path}?${EX.qs({ ...lp, ...p, facets: "0" })}`); };
    fetch_.colValues = (head) => { const prm = o.colParams[head]; const k = (o.colFacets || {})[prm] || prm; return (facets[k] || []).map((e) => String(e.value)); };
    fetch_.csv = () => EX.download(`${o.path}?${EX.qs({ ...filterParams(), format: "csv" })}`, `${fmt((last && last.total) || 0)} ${o.noun}`);
    fetch_.afterRender = (root) => {
      const qq = (root || table).querySelector("[data-et-q]") || table.querySelector("[data-et-q]");
      if (qq && !qq.hasAttribute("data-ex-search")) { qq.setAttribute("data-ex-search", ""); qq.placeholder = "Search IP, CIDR, hostname, port, service, CVE…"; qq.title = SEARCH_HELP; }
    };
    fetch_.host = table;
    return fetch_;
  };

  /* ---------------------------------------------------------------- Assets tab */
  const ASSET_FACETS = ["severity", "kev", "port", "service", "asn", "country", "target", "web", "cert"];
  // facet pills that are also a table column: one filter, shown both as the pill and as the column's header filter
  const ASSET_FACET_COL = { asn: "asn", port: "ports" };

  async function exAssets(v) {
    const rq = state.routeQuery || {};
    const prev = state.exAssets || {};
    const S = (state.exAssets = {
      q: rq.q || "",
      watched: rq.watched === "1", critical: rq.critical === "1", new_ports: rq.new_ports === "1",
      f: Object.fromEntries(ASSET_FACETS.map((k) => [k, EX.list(rq[k])])),
      scope: Object.fromEntries(["cidr", "domain", "ips"].filter((k) => rq[k]).map((k) => [k, rq[k]])),
      selected: prev.selected || [],
    });
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex gap-1 border-b border-[#e4e6eb]"><button data-asset-tab="assets" class="r7tab on shrink-0">Assets</button><button data-asset-tab="seeds" class="r7tab shrink-0">Seeds</button></div>
      <div class="flex flex-wrap items-end justify-between gap-3">
        <div><div class="text-[22px] font-semibold tracking-tight">Assets</div>
          <div class="text-[12px] text-muted uppercase tracking-wide mt-0.5"><span id="as-total" class="tnum">—</span> assets in the unified model</div></div>
        <div class="flex flex-wrap items-center gap-2">
          <button id="as-csv" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]" title="Download every asset that matches the current filters">${ph("download-simple", "text-[14px]")}Export CSV</button>
          <button id="as-scan" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]">${ph("play", "text-[13px]")}Scan surface</button>
          <button id="as-nessus" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed"></button>
          <button id="as-wf" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed">${ph("flow-arrow", "text-[14px]")}Run workflow ${ph("caret-down", "text-[11px]")}</button></div></div>
      <div class="card px-4 py-3 space-y-3">
        <div class="flex flex-wrap items-center gap-2">
          <div class="relative flex-1 min-w-[240px] max-w-[520px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="as-q" data-ex-search type="search" value="${esc(S.q)}" placeholder="Search IP, CIDR, hostname, port, service, CVE…" title="${esc(SEARCH_HELP)}" autocomplete="off" class="h-9 w-full rounded-xl border border-border bg-surface pl-9 pr-9 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/>${EX.searchHint}</div>
          <button id="as-watch" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${S.watched ? "bg-[#fff4d6] border-[#e6c15a] text-[#7a5a00]" : "border-border text-fg2 hover:border-borderStrong"}">${ph(S.watched ? "star-fill" : "star", "text-[13px]")}Watchlist</button>
          <button id="as-crit" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${S.critical ? "bg-crit/10 border-crit/40 text-crit" : "border-border text-fg2 hover:border-borderStrong"}">${ph("warning-octagon", "text-[13px]")}Critical only</button>
          <button id="as-newp" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${S.new_ports ? "bg-accent/10 border-accent/40 text-accent" : "border-border text-fg2 hover:border-borderStrong"}">${ph("clock-counter-clockwise", "text-[13px]")}New ports · 7d</button>
          <span id="as-tokens" class="flex flex-wrap items-center gap-1"></span></div>
        <div id="as-facets"></div></div>
      <div class="card overflow-hidden"><div id="as-table"></div></div></div>`;
    let facets = {}, lastSig = null, data = { rows: [], total: 0 }, pushNext = false, t = null, booted = false;
    const portNums = (r) => [...new Set((r.ports || []).map((p) => +p.port).filter((n) => Number.isFinite(n)))].sort((a, b) => a - b);
    const boolPill = (on) => `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium ${on ? "bg-good/12 text-good" : "bg-surface2 text-fg2"}">${ph(on ? "check-circle" : "prohibit", "text-[13px]")}${on ? "True" : "False"}</span>`;
    const nessusPill = (s) => { const val = typeof s === "object" && s ? s.status : s; const cfg = { pending: ["Pending", "bg-warn/12 text-warn"], running: ["Running", "bg-accent/12 text-accent"], ok: ["Complete", "bg-good/12 text-good"], imported: ["Imported", "bg-good/12 text-good"], error: ["Failed", "bg-crit/12 text-crit"], not_configured: ["Not configured", "bg-surface2 text-muted"] }[String(val || "unknown").toLowerCase()] || [cap(val || "Unknown"), "bg-surface2 text-muted"];
      return `<span title="${esc(typeof s === "object" && s ? s.message || "" : "")}" class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium ${cfg[1]}">${cfg[0]}</span>`; };
    const orgOf = (r) => r.org || (r.asset || {}).lobs || "—";
    const sub = (txt) => (txt ? `<span class="text-[11.5px] text-muted ml-1.5">${esc(txt)}</span>` : "");
    // the table's columns; `param` names the server column (easm/ui_explorer.py host_cols), sortParam the older sort keys
    const COLUMNS = [
      { field: "ip", title: "Asset", filter: "text", sortParam: "ip", minWidth: 230, value: (r) => r.ip, tooltip: (r) => [r.ip, r.hostname || (r.asset || {}).name].filter(Boolean).join(" · "),
        render: (r) => { const s_ = r.hostname || (r.asset || {}).name || ""; return `<span class="inline-flex items-center gap-1.5 min-w-0 max-w-full"><button data-watch="${esc(r.ip)}" class="shrink-0 ${r.watched ? "text-[#d29a00]" : "text-muted hover:text-[#d29a00]"} transition-colors" title="${r.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${r.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(r.watched ? "star-fill" : "star", "text-[15px]")}</button><span class="truncate">${ipLink(r.ip)}${sub(s_)}</span></span>`; } },
      { field: "type", title: "Type", filter: false, sortable: false, width: 100, value: () => "IP address", render: () => `<span class="text-fg2">IP address</span>` },
      { field: "ipver", title: "IP version", width: 110, value: (r) => (String(r.ip).includes(":") ? "IPv6" : "IPv4"), render: (r) => `<span class="text-fg2">${String(r.ip).includes(":") ? "IPv6" : "IPv4"}</span>` },
      { field: "netname", title: "Network", sortParam: "netname", value: (r) => r.netname, render: (r) => `<span class="text-fg2">${esc(r.netname || "—")}</span>` },
      { field: "asn", title: "ASN", filterParam: "asn", noChip: true, sortParam: "asn", width: 110, value: (r) => r.asn, tooltip: (r) => [r.asn, r.asn_holder].filter(Boolean).join(" · "), render: (r) => `<span class="text-fg2 font-mono">${esc(r.asn || "—")}</span>` },
      { field: "public", title: "Public?", width: 104, value: (r) => (isPublicIp(r.ip) ? "True" : "False"), render: (r) => boolPill(isPublicIp(r.ip)) },
      { field: "cloud", title: "Cloud provider", value: (r) => cloudOf(orgOf(r)), render: (r) => `<span class="text-fg2">${esc(cloudOf(orgOf(r)) || "—")}</span>` },
      { field: "org", title: "Owner / Org", sortParam: "org", minWidth: 170, value: (r) => r.org || r.asn_holder, tooltip: (r) => [orgOf(r), r.country, r.seed, (r.asset || {}).lobs].filter(Boolean).join(" · "),
        render: (r) => { const meta = [r.country, r.seed].filter(Boolean).join(" · "); return `<span class="text-fg2">${esc(orgOf(r))}</span>${sub(meta)}`; } },
      { field: "os", title: "Operating System", sortParam: "os", minWidth: 150, value: (r) => r.os_guess, render: (r) => `<span class="text-fg2">${osCell({ ...r, os: (r.asset || {}).os })}</span>` },
      { field: "ports", title: "Open ports", filterParam: "port", noChip: true, sortParam: "ports", minWidth: 150, sortFirst: "desc", value: (r) => portNums(r).length || r.open_ports || 0, tooltip: (r) => portNums(r).join(", "),
        csv: (r) => portNums(r).join(" "), render: (r) => { const all = portNums(r), show = all.slice(0, 6).join(", ") + (all.length > 6 ? ` +${all.length - 6}` : ""); return `<span class="tnum text-fg">${fmt(all.length || r.open_ports || 0)}</span>${show ? `<span class="text-[11.5px] text-muted font-mono ml-1.5">${esc(show)}</span>` : ""}`; } },
      { field: "nessus", title: "Nessus scan", filter: false, sortable: false, width: 120, value: (r) => (r.nessus_status && r.nessus_status.status) || r.nessus_status || "", render: (r) => nessusPill(r.nessus_status) },
      { field: "findings", title: "Findings", filter: "number", sortParam: "findings", minWidth: 120, value: (r) => r.vulns || 0,
        render: (r) => `<span class="tnum ${r.vulns ? "text-crit font-medium" : "text-muted"}">${fmt(r.vulns || 0)}</span>${r.vulns_critical ? `<span class="text-[11px] text-crit font-medium"> · ${fmt(r.vulns_critical)} crit</span>` : ""}${r.vulns_high ? `<span class="text-[11px] text-serious"> · ${fmt(r.vulns_high)} high</span>` : ""}${r.kev ? ` ${kev()}` : ""}` },
      { field: "risk", title: "Risk", filter: "number", sortParam: "risk", width: 100, value: (r) => r.risk || 0, render: (r) => `${riskPill(r.risk || 0)}${r.critical_ports ? `<span class="text-[10.5px] text-crit ml-1">${plural(r.critical_ports, "critical port")}</span>` : ""}` },
      { field: "last_seen", title: "Last seen", filter: "date", sortParam: "last_seen", minWidth: 130, value: (r) => r.last_seen,
        render: (r) => `<span class="text-fg2 tnum">${dshort(r.last_seen)}</span>${r.new_ports_7d ? `<span class="text-[10.5px] text-accent ml-1">${plural(r.new_ports_7d, "new port")}</span>` : ""}` },
    ];
    // page-level filters (search, toggles, scope chips, facet pills that are not columns) travel beside the table's own
    const pageParams = () => { const o = { ...S.scope, q: S.q, watched: S.watched, critical: S.critical, new_ports: S.new_ports };
      ASSET_FACETS.forEach((k) => { if (!ASSET_FACET_COL[k] && S.f[k].length) o[k] = S.f[k]; }); return o; };
    const allParams = () => ({ ...pageParams(), ...(t ? t.params() : {}) });
    const syncFacetCols = () => { if (!t) return; Object.entries(ASSET_FACET_COL).forEach(([k, col]) => { const f = t.getFilter(col); S.f[k] = (f && f.values) || []; }); };
    const updateSel = () => {
      const n = S.selected.length, nb = $("#as-nessus", v), wf = $("#as-wf", v);
      if (nb) { nb.disabled = !n; nb.innerHTML = `${ph("shield-check", "text-[14px]")}Nessus for selected${n ? ` (${n})` : ""}`; }
      if (wf) wf.disabled = !n;
    };
    const paintFacets = () => EX.facetBar($("#as-facets", v), {
      keys: ASSET_FACETS, facets, get: (k) => S.f[k] || [],
      set: (k, vals) => { pushNext = true; if (ASSET_FACET_COL[k]) t.setFilter(ASSET_FACET_COL[k], vals.length ? { values: vals } : null); else { S.f[k] = vals; t.setPage(1); } },
      total: data.total, totalAll: data.total_all, noun: "hosts", took: data.took_ms,
      extraChips: Object.keys(S.scope).map((k) => ({ label: `${k === "cidr" ? "Range" : k === "ips" ? "Addresses" : "Domain"}: ${S.scope[k].length > 40 ? S.scope[k].slice(0, 40) + "…" : S.scope[k]}`, clear: () => { delete S.scope[k]; pushNext = true; t.setPage(1); } })),
      clearAll: () => { ASSET_FACETS.forEach((k) => { S.f[k] = []; }); S.scope = {}; S.q = ""; $("#as-q", v).value = ""; S.watched = S.critical = S.new_ports = false; pushNext = true; t.clearFilters(true); EX.setUrl("assets", allParams(), true); exAssets(v); },
    });
    const paintTokens = (toks) => { $("#as-tokens", v).innerHTML = (toks || []).filter((x) => x.kind !== "text").map((x) => `<span class="inline-flex items-center h-6 px-2 rounded-md bg-surface2 border border-border text-[11.5px] text-fg2" title="How the search reads this term">${esc({ ip: "IP", ipprefix: "IP prefix", cidr: "Range", port: "Port", service: "Service", product: "Product", cve: "CVE", asn: "ASN", country: "Country", host: "Host", tech: "Tech", seed: "Seed" }[x.kind] || x.kind)}<span class="ml-1 font-mono text-fg">${esc(x.value)}</span></span>`).join(""); };
    const any = () => !!(S.q || S.watched || S.critical || S.new_ports || Object.keys(S.scope).length || ASSET_FACETS.some((k) => S.f[k].length));
    t = easmTable($("#as-table", v), {
      key: "assets", mode: "remote", columns: COLUMNS, search: false, exportButton: false, exportName: "assets",
      initial: easmTable.fromParams(rq, COLUMNS), maxHeight: "calc(100vh - 230px)",
      empty: () => (any() ? "No assets match these filters." : "No assets yet — run a scan to populate the unified model."),
      selectable: { id: (r) => r.ip, initial: S.selected, onChange: (ids) => { S.selected = ids; updateSel(); } },
      rowClick: (r) => { if (typeof openHost === "function") openHost(r.ip); },
      fetch: async (p) => {
        const pp = { ...pageParams(), ...p };
        const sig = EX.qs({ ...pp, sort: "", dir: "", page: "", size: "" }), want = sig !== lastSig;
        const d = await api(`/explore/hosts?${EX.qs({ ...pp, facets: want ? ASSET_FACETS.join(",") : "0" })}`);
        if (viewStale(v)) return { rows: [], total: 0 };
        data = d; if (want) { facets = d.facets || {}; lastSig = sig; }
        return d;
      },
      fetchValues: (col, vsearch, p) => api(`/explore/hosts?${EX.qs({ ...pageParams(), ...p, facets: "0" })}`),
      exportCsv: () => EX.download(`/explore/hosts?${EX.qs({ ...allParams(), format: "csv" })}`, `${fmt(data.total || 0)} assets`),
      onChange: (st_) => {
        syncFacetCols();
        $("#as-total", v).textContent = fmt(data.total_all ?? data.total);
        EX.setUrl("assets", { ...allParams(), page: st_.page > 1 ? st_.page : "", size: st_.size !== 25 ? st_.size : "" }, booted && pushNext); pushNext = false; booted = true;
        paintTokens(data.query); paintFacets();
      },
      onRender: (root) => root.querySelectorAll("[data-watch]").forEach((b) => b.onclick = async (e) => {
        e.preventDefault(); e.stopPropagation(); b.disabled = true;
        const on = !((t.rows().find((r) => r.ip === b.dataset.watch) || {}).watched);
        try { await api(`/hosts/${encodeURIComponent(b.dataset.watch)}/watch`, { method: "PUT", body: { watched: on } }); toast(on ? "Added to watchlist" : "Removed from watchlist"); lastSig = null; t.reload(); }
        catch (err) { toast(err.message, true); b.disabled = false; }
      }),
    });
    // the facet pills that are columns start from the URL's legacy names (asn=, port=) through the column filters
    v.querySelectorAll("[data-asset-tab]").forEach((b) => b.onclick = () => { if (b.dataset.assetTab !== "seeds") return; state.r7asTab = "seeds"; location.hash = "#assets?tab=seeds"; });
    let tm; $("#as-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); t.setPage(1); }, 250); };
    $("#as-q", v).onkeydown = (e) => { if (e.key === "Enter") { clearTimeout(tm); S.q = e.target.value.trim(); pushNext = true; t.setPage(1); } if (e.key === "Escape" && e.target.value) { e.stopPropagation(); e.target.value = ""; S.q = ""; t.setPage(1); } };
    const toggle = (k) => () => { S[k] = !S[k]; EX.setUrl("assets", allParams(), true); exAssets(v); };
    $("#as-watch", v).onclick = toggle("watched"); $("#as-crit", v).onclick = toggle("critical"); $("#as-newp", v).onclick = toggle("new_ports");
    $("#as-csv", v).onclick = () => t.exportCsv();
    $("#as-scan", v).onclick = async () => { try { const r = await api("/scan", { method: "POST", body: { mode: "full" } }); toast(r.ok ? "Surface scan started" : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); } catch (e) { toast(e.message, true); } };
    $("#as-wf", v).onclick = (e) => {
      e.stopPropagation();
      if (!S.selected.length) { toast("Select one or more assets first", true); return; }
      const ips = [...S.selected];
      const pop = qsMenu(e.currentTarget, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow · ${ips.length} selected</div>` + WF_ITEMS.map((x) => `<button data-bw="${esc(x)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(x)}</button>`).join(""));
      pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => {
        pop.remove();
        if (b.dataset.bw === "Scan now") scanIpsNow(ips);
        else if (b.dataset.bw === "Set owner & LOB") setOwnerLobFor(ips);
        else if (ips.length !== 1) toast("Tag applies to one asset at a time — select just one", true);
        else runWorkflow("Tag Object", ips[0]);
      });
    };
    $("#as-nessus", v).onclick = async () => {
      if (!S.selected.length) { toast("Select one or more assets first", true); return; }
      try { const r = await api("/scan", { method: "POST", body: { mode: "nessus", ips: S.selected } }); toast(r.ok ? `Nessus scan started for ${S.selected.length} selected assets` : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); }
      catch (e) { toast(e.message, true); }
    };
    updateSel();
  }
  window.exAssets = exAssets;

  /* the Assets route: the Seeds tab stays in r7views.js, the asset list is drawn here */
  if (typeof VIEWS !== "undefined" && VIEWS.assets) {
    const seedsView = VIEWS.assets;
    VIEWS.assets = (v) => {
      // a filtered link (a seed's "View", a facet, a search) always lands on the asset list, even from the Seeds tab
      const rq = state.routeQuery || {};
      if (state.r7asTab === "seeds" && Object.keys(rq).some((k) => k !== "tab")) state.r7asTab = "assets";
      if (rq.tab === "seeds") state.r7asTab = "seeds";
      return state.r7asTab === "seeds" ? seedsView(v) : exAssets(v);
    };
  }
  try {   // a deep link that rendered before this file loaded painted the old view: draw it again
    const vw = document.getElementById("view");
    if (vw && state.route === "assets" && state.r7asTab !== "seeds") render();
  } catch (e) { /* first paint only */ }
})();
