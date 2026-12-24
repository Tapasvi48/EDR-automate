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
    st.q = rq.q || ""; st.page = Math.max(1, +rq.page || 1); st.size = [25, 50, 100, 200].includes(+rq.size) ? +rq.size : (st.size || 25);
    st.colFilters = {}; st.ex = {};
    Object.entries(colOf).forEach(([prm, i]) => { if (rq[prm] && i >= 0) st.colFilters[i] = EX.list(rq[prm]); });
    o.facets.forEach((k) => { if (!(k in colOf) && rq[k]) st.ex[k] = EX.list(rq[k]); });
    if (rq.sort) { const i = Object.entries(o.sortMap).find(([, s]) => s === rq.sort); st.sort = i ? { i: +i[0], dir: rq.dir === "desc" ? -1 : 1 } : null; } else st.sort = null;
    const scope = Object.fromEntries((o.scope || []).filter((k) => rq[k]).map((k) => [k, rq[k]]));
    o.v.innerHTML = `<div class="space-y-3 anim"><div data-exbar class="card px-4 py-3"></div><div data-extable></div></div>`;
    const bar = o.v.querySelector("[data-exbar]"), table = o.v.querySelector("[data-extable]");
    let facets = {}, lastSig = null, last = null;
    const get = (k) => (k in colOf ? st.colFilters[colOf[k]] || [] : st.ex[k] || []);
    const filterParams = () => {
      const f = { ...scope, q: st.q };
      Object.entries(colOf).forEach(([prm, i]) => { if ((st.colFilters[i] || []).length) f[prm] = st.colFilters[i]; });
      Object.entries(st.ex || {}).forEach(([k, vals]) => { if (vals && vals.length) f[k] = vals; });
      if (st.sort && o.sortMap[st.sort.i]) { f.sort = o.sortMap[st.sort.i]; f.dir = st.sort.dir < 0 ? "desc" : "asc"; }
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
      clearAll: () => { st.colFilters = {}; st.ex = {}; Object.keys(scope).forEach((k) => delete scope[k]); st.q = ""; const qq = table.querySelector("#q-q"); if (qq) qq.value = ""; st.page = 1; pushNext = true; reload(); } });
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
    fetch_.colValues = (head) => { const prm = o.colParams[head]; const k = (o.colFacets || {})[prm] || prm; return (facets[k] || []).map((e) => String(e.value)); };
    fetch_.csv = () => EX.download(`${o.path}?${EX.qs({ ...filterParams(), format: "csv" })}`, `${fmt((last && last.total) || 0)} ${o.noun}`);
    fetch_.afterRender = () => {
      const qq = table.querySelector("#q-q");
      if (qq) { qq.setAttribute("data-ex-search", ""); qq.placeholder = "Search IP, CIDR, hostname, port, service, CVE…"; qq.title = SEARCH_HELP; qq.style.width = "min(360px, 72vw)"; }
      // a page-size choice next to the pager, kept in the URL
      const foot = table.querySelector("#q-foot");
      if (foot && !foot.querySelector("[data-exsize]")) {
        foot.insertAdjacentHTML("beforeend", `<label class="ml-3 inline-flex items-center gap-1.5 text-[12px]">Rows<select data-exsize class="h-7 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100, 200].map((n) => `<option ${n === st.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>`);
        foot.querySelector("[data-exsize]").onchange = (e) => { st.size = +e.target.value; st.page = 1; reload(); };
      }
    };
    fetch_.host = table;
    return fetch_;
  };

  /* ---------------------------------------------------------------- Assets tab */
  const ASSET_FACETS = ["severity", "kev", "port", "service", "asn", "country", "target", "web", "cert"];
  const ASSET_SORTS = { ip: "ip", network: "netname", asn: "asn", owner: "org", os: "os", ports: "ports", findings: "findings", risk: "risk", last: "last_seen" };

  async function exAssets(v) {
    const rq = state.routeQuery || {};
    const prev = state.exAssets || {};
    const S = (state.exAssets = {
      q: rq.q || "", page: Math.max(1, +rq.page || 1), size: [25, 50, 100, 200].includes(+rq.size) ? +rq.size : prev.size || 25,
      sort: rq.sort || "", dir: rq.dir === "asc" ? "asc" : rq.sort ? "desc" : "",
      watched: rq.watched === "1", critical: rq.critical === "1", new_ports: rq.new_ports === "1",
      f: Object.fromEntries(ASSET_FACETS.map((k) => [k, EX.list(rq[k])])),
      scope: Object.fromEntries(["cidr", "domain", "ips"].filter((k) => rq[k]).map((k) => [k, rq[k]])),
      selected: prev.selected || [],
    });
    const nd = (s) => `<span class="inline-flex items-center gap-1">${s}</span>`;
    const sortTh = (key, label, cls) => { const on = S.sort === ASSET_SORTS[key];
      return `<th class="${cls} py-3 font-semibold whitespace-nowrap">${ASSET_SORTS[key] ? `<button type="button" data-exsort="${key}" class="group inline-flex items-center gap-1 hover:text-fg" title="Sort by ${esc(label)}">${label}<span class="${on ? "text-accent" : "text-muted opacity-0 group-hover:opacity-70"}">${ph(on ? (S.dir === "asc" ? "caret-up" : "caret-down") : "arrows-down-up", "text-[12px]")}</span></button>` : nd(label)}</th>`; };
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
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" class="text-[13px] w-full min-w-[1440px]">
        <thead><tr class="border-b border-border text-left text-fg2">
          <th class="pl-5 pr-2 py-3 w-9"><input id="as-select-page" type="checkbox" aria-label="Select page assets"/></th>
          ${sortTh("ip", "Asset", "pl-3 pr-2")}${sortTh("type", "Type", "px-2")}${sortTh("ipver", "IP version", "px-2")}${sortTh("network", "Network", "px-2")}
          ${sortTh("asn", "ASN", "px-2")}${sortTh("public", "Public?", "px-2")}${sortTh("cloud", "Cloud provider", "px-2")}${sortTh("owner", "Owner / Org", "px-2")}
          ${sortTh("os", "Operating System", "px-2")}${sortTh("ports", "Open ports", "px-2")}${sortTh("nessus", "Nessus scan", "px-2")}${sortTh("findings", "Findings", "px-2")}
          ${sortTh("risk", "Risk", "px-2")}${sortTh("last", "Last seen", "pl-2 pr-5")}</tr></thead>
        <tbody id="as-body"></tbody></table></div>
        <div id="as-pager" class="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    const COLS = 15;
    const body = $("#as-body", v);
    let facets = {}, lastSig = null, data = { rows: [], total: 0 }, seq = 0, pushNext = false;
    const params = () => ({ ...S.scope, q: S.q, watched: S.watched, critical: S.critical, new_ports: S.new_ports, ...S.f, sort: S.sort, dir: S.sort ? S.dir : "" });
    const urlState = () => ({ ...params(), page: S.page > 1 ? S.page : "", size: S.size !== 25 ? S.size : "" });

    const skel = () => { body.innerHTML = Array.from({ length: 8 }).map(() => `<tr class="border-b border-border/50 last:border-0">${Array.from({ length: COLS }).map((_, i) => `<td class="${i ? "px-2" : "pl-5 pr-2"} py-3.5"><span class="inline-block h-3 ${i === 1 ? "w-32" : i ? "w-14" : "w-4"} rounded bg-surface2 animate-pulse"></span></td>`).join("")}</tr>`).join(""); };
    const portNums = (r) => [...new Set((r.ports || []).map((p) => +p.port).filter((n) => Number.isFinite(n)))].sort((a, b) => a - b);
    const boolPill = (on) => `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium ${on ? "bg-good/12 text-good" : "bg-surface2 text-fg2"}">${ph(on ? "check-circle" : "prohibit", "text-[13px]")}${on ? "True" : "False"}</span>`;
    const nessusPill = (s) => { const val = typeof s === "object" && s ? s.status : s; const cfg = { pending: ["Pending", "bg-warn/12 text-warn"], running: ["Running", "bg-accent/12 text-accent"], ok: ["Complete", "bg-good/12 text-good"], imported: ["Imported", "bg-good/12 text-good"], error: ["Failed", "bg-crit/12 text-crit"], not_configured: ["Not configured", "bg-surface2 text-muted"] }[String(val || "unknown").toLowerCase()] || [cap(val || "Unknown"), "bg-surface2 text-muted"];
      return `<span title="${esc(typeof s === "object" && s ? s.message || "" : "")}" class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium ${cfg[1]}">${cfg[0]}</span>`; };
    const rowTr = (r) => {
      const ip = r.ip || "", a = r.asset || {}, sub = r.hostname || a.name || "";
      const portAll = portNums(r), portShow = portAll.slice(0, 6).join(", ") + (portAll.length > 6 ? ` +${portAll.length - 6}` : "");
      const org = r.org || a.lobs || "—", meta = [r.country, r.seed, a.lobs].filter(Boolean).join(" · ");
      return `<tr data-host="${esc(ip)}" class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer align-top">
        <td class="pl-5 pr-2 py-3.5"><input data-select-ip="${esc(ip)}" type="checkbox" ${S.selected.includes(ip) ? "checked" : ""} aria-label="Select ${esc(ip)}"/></td>
        <td class="pl-3 pr-2 py-3.5"><div class="flex items-start gap-1.5"><button data-watch="${esc(ip)}" class="shrink-0 mt-0.5 ${r.watched ? "text-[#d29a00]" : "text-muted hover:text-[#d29a00]"} transition-colors" title="${r.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${r.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(r.watched ? "star-fill" : "star", "text-[15px]")}</button><div class="min-w-[170px]">${ipLink(ip)}${sub ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(sub)}">${esc(sub)}</div>` : ""}</div></div></td>
        <td class="px-2 py-3.5 text-fg2">IP address</td>
        <td class="px-2 py-3.5 text-fg2">${ip.includes(":") ? "IPv6" : "IPv4"}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc(r.netname || "")}">${esc(r.netname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5">${boolPill(isPublicIp(ip))}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[140px]">${esc(cloudOf(org) || "—")}</span></td>
        <td class="px-2 py-3.5"><div class="text-fg2 truncate max-w-[220px]" title="${esc(org)}">${esc(org)}</div>${meta ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(meta)}">${esc(meta)}</div>` : ""}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[190px]">${osCell({ ...r, os: a.os })}</span></td>
        <td class="px-2 py-3.5"><span class="tnum text-fg">${fmt(portAll.length || r.open_ports || 0)}</span>${portShow ? `<div class="text-[11.5px] text-muted font-mono" style="white-space:nowrap" title="${esc(portAll.join(", "))}">${esc(portShow)}</div>` : ""}</td>
        <td class="px-2 py-3.5">${nessusPill(r.nessus_status)}</td>
        <td class="px-2 py-3.5"><span class="tnum ${r.vulns ? "text-crit font-medium" : "text-muted"}">${fmt(r.vulns || 0)}</span>${r.vulns_critical ? `<span class="text-[11px] text-crit font-medium"> · ${fmt(r.vulns_critical)} critical</span>` : ""}${r.vulns_high ? `<span class="text-[11px] text-serious"> · ${fmt(r.vulns_high)} high</span>` : ""}${r.kev ? `<div class="mt-0.5">${kev()}</div>` : ""}</td>
        <td class="px-2 py-3.5">${riskPill(r.risk || 0)}${r.critical_ports ? `<div class="text-[10.5px] text-crit mt-0.5">${plural(r.critical_ports, "critical port")}</div>` : ""}</td>
        <td class="pl-2 pr-5 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.last_seen)}${r.new_ports_7d ? `<div class="text-[10.5px] text-accent mt-0.5">${plural(r.new_ports_7d, "new port")} · 7d</div>` : ""}${r.last_change_at ? `<div class="text-[10.5px] text-muted mt-0.5">changed ${rel(r.last_change_at)}</div>` : ""}</td></tr>`;
    };
    const updateSel = () => {
      const n = S.selected.length, nb = $("#as-nessus", v), wf = $("#as-wf", v);
      if (nb) { nb.disabled = !n; nb.innerHTML = `${ph("shield-check", "text-[14px]")}Nessus for selected${n ? ` (${n})` : ""}`; }
      if (wf) wf.disabled = !n;
    };
    const paintFacets = () => EX.facetBar($("#as-facets", v), {
      keys: ASSET_FACETS, facets, get: (k) => S.f[k] || [], set: (k, vals) => { S.f[k] = vals; S.page = 1; pushNext = true; load(); },
      total: data.total, totalAll: data.total_all, noun: "hosts", took: data.took_ms,
      extraChips: Object.keys(S.scope).map((k) => ({ label: `${k === "cidr" ? "Range" : k === "ips" ? "Addresses" : "Domain"}: ${S.scope[k].length > 40 ? S.scope[k].slice(0, 40) + "…" : S.scope[k]}`, clear: () => { delete S.scope[k]; S.page = 1; pushNext = true; load(); } })),
      clearAll: () => { ASSET_FACETS.forEach((k) => { S.f[k] = []; }); S.scope = {}; S.q = ""; $("#as-q", v).value = ""; S.watched = S.critical = S.new_ports = false; S.page = 1; pushNext = true; exAssetsRepaint(); },
    });
    const exAssetsRepaint = () => { EX.setUrl("assets", urlState(), true); exAssets(v); };
    const paintTokens = (toks) => { $("#as-tokens", v).innerHTML = (toks || []).filter((t) => t.kind !== "text").map((t) => `<span class="inline-flex items-center h-6 px-2 rounded-md bg-surface2 border border-border text-[11.5px] text-fg2" title="How the search reads this term">${esc({ ip: "IP", ipprefix: "IP prefix", cidr: "Range", port: "Port", service: "Service", product: "Product", cve: "CVE", asn: "ASN", country: "Country", host: "Host", tech: "Tech", seed: "Seed" }[t.kind] || t.kind)}<span class="ml-1 font-mono text-fg">${esc(t.value)}</span></span>`).join(""); };
    const draw = () => {
      const rows = data.rows || [], total = data.total || 0, pages = Math.max(1, Math.ceil(total / S.size));
      const from = total ? (S.page - 1) * S.size + 1 : 0, to = Math.min(total, S.page * S.size);
      $("#as-total", v).textContent = fmt(data.total_all ?? total);
      const any = !!(S.q || S.watched || S.critical || S.new_ports || Object.keys(S.scope).length || ASSET_FACETS.some((k) => S.f[k].length));
      body.innerHTML = rows.length ? rows.map(rowTr).join("") : emptyRow(COLS, any ? "No assets match these filters." : "No assets yet — run a scan to populate the unified model.", any ? null : ["Run a scan", "#dashboard"]);
      $("#as-pager", v).innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(total)}${total !== data.total_all ? ` <span class="text-muted">(filtered from ${fmt(data.total_all)})</span>` : ""}</span>
        <div class="flex items-center gap-2"><label class="inline-flex items-center gap-1.5 text-[12px] mr-2">Rows<select id="as-size" class="h-8 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100, 200].map((n) => `<option ${n === S.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
          <button id="as-prev" ${S.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${fmt(S.page)} of ${fmt(pages)}</span><button id="as-next" ${to >= total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#as-prev", v).onclick = () => { S.page--; pushNext = true; load(); };
      $("#as-next", v).onclick = () => { S.page++; pushNext = true; load(); };
      $("#as-size", v).onchange = (e) => { S.size = +e.target.value; S.page = 1; load(); };
      body.querySelectorAll("tr[data-host]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("button,a,input,select,label")) return; if (typeof openAssetPanel === "function") { e.stopPropagation(); openAssetPanel(tr.dataset.host); } else if (typeof openHost === "function") openHost(tr.dataset.host); });
      body.querySelectorAll("[data-select-ip]").forEach((cb) => { cb.onclick = (e) => e.stopPropagation(); cb.onchange = (e) => { const ip = e.target.dataset.selectIp; S.selected = e.target.checked ? [...new Set([...S.selected, ip])] : S.selected.filter((x) => x !== ip); updateSel(); syncPageBox(); }; });
      body.querySelectorAll("[data-watch]").forEach((b) => b.onclick = async (e) => {
        e.preventDefault(); e.stopPropagation(); b.disabled = true;
        const on = !(rows.find((r) => r.ip === b.dataset.watch) || {}).watched;
        try { await api(`/hosts/${encodeURIComponent(b.dataset.watch)}/watch`, { method: "PUT", body: { watched: on } }); toast(on ? "Added to watchlist" : "Removed from watchlist"); lastSig = null; load(); }
        catch (err) { toast(err.message, true); b.disabled = false; }
      });
      syncPageBox(); updateSel();
    };
    const syncPageBox = () => { const pb = $("#as-select-page", v), ips = (data.rows || []).map((r) => r.ip); if (pb) { pb.checked = ips.length > 0 && ips.every((ip) => S.selected.includes(ip)); pb.indeterminate = !pb.checked && ips.some((ip) => S.selected.includes(ip)); } };
    const load = async () => {
      const my = ++seq, p = params(), sig = EX.qs({ ...p, sort: "", dir: "" });
      const want = sig !== lastSig;
      if (!data.rows.length) skel(); else body.style.opacity = ".55";
      let d;
      try { d = await api(`/explore/hosts?${EX.qs({ ...p, page: S.page, size: S.size, facets: want ? ASSET_FACETS.join(",") : "0" })}`); }
      catch (e) { if (my === seq && !viewStale(v)) body.innerHTML = emptyRow(COLS, e.message || "Could not load assets."); return; }
      if (my !== seq || viewStale(v)) return;   // a newer search, or the reader navigated away mid-fetch
      body.style.opacity = "";
      data = d; if (want) { facets = d.facets || {}; lastSig = sig; }
      const pages = Math.max(1, Math.ceil((d.total || 0) / S.size)); if (S.page > pages) { S.page = pages; return load(); }
      EX.setUrl("assets", urlState(), pushNext); pushNext = false;
      paintTokens(d.query); paintFacets(); draw();
    };

    v.querySelectorAll("[data-asset-tab]").forEach((b) => b.onclick = () => { if (b.dataset.assetTab !== "seeds") return; state.r7asTab = "seeds"; location.hash = "#assets?tab=seeds"; });
    v.querySelectorAll("[data-exsort]").forEach((b) => b.onclick = () => { const s = ASSET_SORTS[b.dataset.exsort]; if (S.sort === s) S.dir = S.dir === "asc" ? "desc" : "asc"; else { S.sort = s; S.dir = ["ip", "netname", "asn", "org", "os"].includes(s) ? "asc" : "desc"; } S.page = 1; pushNext = true;
      v.querySelectorAll("[data-exsort]").forEach((x) => { const on = ASSET_SORTS[x.dataset.exsort] === S.sort; const g = x.querySelector("span"); g.className = on ? "text-accent" : "text-muted opacity-0 group-hover:opacity-70"; g.innerHTML = ph(on ? (S.dir === "asc" ? "caret-up" : "caret-down") : "arrows-down-up", "text-[12px]"); }); load(); });
    let tm; $("#as-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); S.page = 1; load(); }, 250); };
    $("#as-q", v).onkeydown = (e) => { if (e.key === "Enter") { clearTimeout(tm); S.q = e.target.value.trim(); S.page = 1; pushNext = true; load(); } if (e.key === "Escape" && e.target.value) { e.stopPropagation(); e.target.value = ""; S.q = ""; S.page = 1; load(); } };
    const toggle = (k) => () => { S[k] = !S[k]; S.page = 1; exAssetsRepaint(); };
    $("#as-watch", v).onclick = toggle("watched"); $("#as-crit", v).onclick = toggle("critical"); $("#as-newp", v).onclick = toggle("new_ports");
    $("#as-select-page", v).onchange = (e) => { const ips = (data.rows || []).map((r) => r.ip); S.selected = e.target.checked ? [...new Set([...S.selected, ...ips])] : S.selected.filter((ip) => !ips.includes(ip)); draw(); };
    $("#as-csv", v).onclick = () => EX.download(`/explore/hosts?${EX.qs({ ...params(), format: "csv" })}`, `${fmt(data.total || 0)} assets`);
    $("#as-scan", v).onclick = async () => { try { const r = await api("/scan", { method: "POST", body: { mode: "full" } }); toast(r.ok ? "Surface scan started" : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); } catch (e) { toast(e.message, true); } };
    $("#as-wf", v).onclick = (e) => {
      e.stopPropagation();
      if (!S.selected.length) { toast("Select one or more assets first", true); return; }
      const ips = [...S.selected];
      const pop = qsMenu(e.currentTarget, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow · ${ips.length} selected</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join(""));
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
    await load();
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
