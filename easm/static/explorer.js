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
    if (state.route !== route) return;   // a late answer for a page the reader already left must not rewrite the address
    // the page's Active / Passive / All choice (active.js) stays in the address next to the filters
    if (window.FMODE && FMODE.ROUTES.has(route)) obj = Object.assign({}, obj, FMODE.link(route));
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
      // the page's Active / Passive / All choice rides along as it does on every api() read (active.js), so the
      // Findings counts in the file are the ones the table shows (the download used to fall back to active)
      const r = await fetch("/api/easm" + (typeof fmodePath === "function" ? fmodePath(path) : path), { credentials: "same-origin" });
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
    source: { label: "Sources", icon: "stack", gap: true, fmt: (e) => EX.srcLabel(e.value) },
  };
  // engine tokens as people know them (the table shows these; the filter still sends the token)
  const SRC = { masscan: "Masscan", nmap: "Nmap", "nmap-vulners": "Nmap vulners", internetdb: "InternetDB", curl: "curl", whatweb: "WhatWeb", openssl: "OpenSSL",
    sslscan: "SSLScan", zap: "ZAP", nuclei: "Nuclei", httpx: "httpx", tlsx: "tlsx", nikto: "Nikto", nessus: "Nessus", shodan: "Shodan", censys: "Censys", crtsh: "crt.sh",
    findomain: "Findomain", subfinder: "subfinder", assetfinder: "assetfinder", dns: "DNS", seed: "Seed", virustotal: "VirusTotal", bbot: "BBOT", testssl: "testssl", qualys: "Qualys", import: "Import" };
  EX.srcLabel = (t) => SRC[String(t || "").toLowerCase()] || String(t || "");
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
        <input type="${d.single ? "radio" : "checkbox"}" name="exf-${key}" value="${esc(e.value)}" ${sel.has(String(e.value)) ? "checked" : ""} class="size-4 accent-[#2b4bf2] shrink-0"/>
        <span class="truncate flex-1 ${d.mono ? "font-mono text-[12px]" : ""}" title="${esc(fmtVal(key, e))}">${esc(fmtVal(key, e))}</span><span class="aq-meter" aria-hidden="true"><i style="width:${Math.max(4, Math.round(((e.n || 0) / max) * 100))}%"></i></span><span class="aq-cnt">${fmt(e.n || 0)}</span></label>`).join("")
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

  /* ---------------------------------------------------------------- column filters (ui_filters.py)
     Every column of an explorer list has a server column key; ?values=<col> lists its distinct values with counts.
     COLS[list][col] is the parameter that filters on one of its values: the list's own filter where it has one
     (port, service, asn, …: deep links and saved views keep working), cf_<col> otherwise; cq_<col> is "contains". */
  const OWN = { hosts: ["port", "service", "asn", "country", "attribution", "target", "tag", "source"],
    services: ["asn", "port", "proto", "service", "product", "country", "target", "source"],
    findings: ["port", "category", "asn", "country", "target", "source"], inventory: ["target", "source"] };
  const COLKEYS = { hosts: ["ip", "hostname", "version", "port", "service", "asn", "org", "country", "os", "netname", "findings", "risk", "first_seen", "last_seen", "attribution", "target", "tag", "source"],
    services: ["ip", "asn", "port", "proto", "hostname", "service", "product", "version", "response", "risk", "state", "country", "target", "first_seen", "last_seen", "source"],
    findings: ["severity", "cve", "name", "ip", "hostname", "asset", "port", "category", "status", "exploit", "cvss", "asn", "country", "target", "first_seen", "last_seen", "source"],
    inventory: ["name", "kind", "sub", "ip", "risk", "findings", "first_seen", "last_seen", "target", "source"] };
  EX.COLS = Object.fromEntries(Object.entries(COLKEYS).map(([l, ks]) => [l, Object.fromEntries(ks.map((k) => [k, OWN[l].includes(k) ? k : "cf_" + k]))]));
  EX.LIST_OF = { "/explore/hosts": "hosts", "/explore/services": "services", "/explore/findings": "findings", "/explore/inventory": "inventory" };
  // one column's distinct values from the server, for the value-list popover ("" = blank cells, sent as __empty__)
  EX.colValues = async (path, col, params, search, limit) => {
    const d = await api(`${path}?${EX.qs({ ...params, page: "", size: "", facets: "", sort: "", dir: "", values: col, vsearch: search || "", vlimit: limit || 300 })}`);
    const vals = (d.values || []).map((e) => ({ value: e.value === "" ? "__empty__" : String(e.value), label: e.value === "" ? "(blank)" : e.label, n: e.n }));
    return { values: vals, distinct: d.distinct, truncated: d.truncated, param: d.param };
  };
  const GROUPS = [["Exposure", ["severity", "kev", "critical", "risky", "risk", "findings", "cert", "web", "vt", "exploit", "cvss"]],
    ["Network", ["ip", "version", "port", "service", "product", "proto", "response", "hostname", "asn", "country", "netname", "org", "state"]],
    ["Asset", ["name", "kind", "sub", "target", "os", "attribution", "tag", "watched", "category", "status", "cve", "asset"]],
    ["Coverage", ["source", "evidence"]], ["Lifecycle", ["new7", "new30", "new_ports", "new", "first_seen", "last_seen"]]];
  const GROUP_OF = Object.fromEntries(GROUPS.flatMap(([g, ks]) => ks.map((k) => [k, g])));
  const TOGGLES = { kev: "1", critical: "1", watched: "1", new7: "1", new30: "1", new_ports: "1", risky: "1", new: "1" };
  const STATIC = { vt: [{ value: "flagged", label: "Flagged" }, { value: "unchecked", label: "Not checked yet" }],
    evidence: [{ value: "active", label: "Active (confirmed by a scan)" }, { value: "passive", label: "Passive only" }, { value: "unverified", label: "Unverified" }] };
  const COLICON = { ip: "map-pin", hostname: "globe-simple", version: "hash", org: "buildings", findings: "bug", risk: "gauge", first_seen: "calendar-plus", last_seen: "calendar-check",
    name: "cube", kind: "shapes", sub: "text-align-left", response: "terminal-window", state: "pulse", watched: "star", critical: "fire", risky: "fire", new7: "sparkle", new30: "sparkle", new_ports: "sparkle", new: "sparkle", evidence: "seal-check", vt: "shield-warning" };

  /* ---------------------------------------------------------------- qpage binding (IP Addresses, Network Services)
     o = { v, route, key, path, heads, colParams {head: param}, sortMap {colIndex: sortKey}, facets [keys],
           colFacets {param: facetKey}, extraFacets "os,netname", scope [param names passed through], noun }
     Lays out a facet bar above the qpage table and returns the fetch function qpage expects, extended with
     .colValues (column filter choices from the server facets) and .csv (export every matching row). */
  EX.qfetch = (o) => {
    /* Binds a qpage table (tables.js) to an /explore endpoint. Every filter lives in the URL (#route?k=v), so a shared
       link or a back step lands on exactly that slice. Returns the fetch function qpage calls, carrying
       `.filters` — the field list, the values with counts, the active pills, set / clear / apply — which qpage turns
       into the filter pills, + Filter and the column funnels.
       o = { v, route, key, path, heads, colParams {head: param}, sortMap {colIndex: sortKey}, facets [keys],
             extraFacets [keys], scope [param names passed through as filters], fixed {param: value}, noun, views } */
    const rq = state.routeQuery || {};
    const plain = o.heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
    const st = (state[o.key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {}, colFilters: {} }, state[o.key] || {}));
    st.q = rq.q || ""; st.page = Math.max(1, +rq.page || 1); st.size = [25, 50, 100, 200].includes(+rq.size) ? +rq.size : (st.size || 25);
    st.colFilters = {};
    if (rq.sort) { const i = Object.entries(o.sortMap || {}).find(([, s]) => s === rq.sort); st.sort = i ? { i: +i[0], dir: rq.dir === "desc" ? -1 : 1 } : null; } else st.sort = null;
    const keys = [...new Set([...(o.facets || []), ...(o.extraFacets || []), ...Object.values(o.colParams || {}), ...(o.scope || []), "source"])];
    const NOTURL = new Set(["q", "page", "size", "sort", "dir", "tab", "source_mode", ...Object.keys(o.fixed || {})]);
    // the Active / Passive / All switch (active.js) is not a filter pill: vuln_evidence always, evidence where it names
    // the finding kind (every list but services, whose `evidence` filters the ports by engine)
    NOTURL.add("vuln_evidence"); if ((o.list || EX.LIST_OF[o.path]) !== "services") NOTURL.add("evidence");
    let flt = {};
    const readUrl = (obj) => { flt = {}; Object.entries(obj || {}).forEach(([k, val]) => { if (!NOTURL.has(k) && val !== "" && val != null) flt[k] = EX.list(val); }); flt.source_mode = obj && obj.source_mode === "not" ? ["not"] : []; };
    readUrl(rq);
    o.v.innerHTML = `<div data-extable></div>`;
    const table = o.v.querySelector("[data-extable]");
    let facets = {}, lastSig = null, last = null, pushNext = false;
    const params = (s) => {
      const f = { ...(o.fixed || {}), q: s.q };
      Object.entries(flt).forEach(([k, vals]) => { if (vals && vals.length) f[k] = vals; });
      if (s.sort && (o.sortMap || {})[s.sort.i]) { f.sort = o.sortMap[s.sort.i]; f.dir = s.sort.dir < 0 ? "desc" : "asc"; }
      return f;
    };
    const reload = () => { const s = state[o.key]; s.page = 1; pushNext = true; if (fetch_.reload) fetch_.reload(); };
    const LIST = o.list || EX.LIST_OF[o.path] || "";
    const COLS = EX.COLS[LIST] || {};
    const colLabel = {}; Object.entries(o.colKeys || {}).forEach(([h, c]) => { colLabel[c] = h; });
    const isCol = (k) => k in COLS;
    const pk = (k) => (isCol(k) ? COLS[k] : k);           // the URL / API parameter of a filter key
    const LABEL = { watched: "Watched", critical: "Critical exposure", new30: "New in 30 days", new7: "New in 7 days", vt: "VirusTotal", ips: "Addresses", domain: "Domain",
      cidr: "Range", state: "State", risky: "Risky (≥ 80)", new: "New since baseline", evidence: "Evidence", ip: "IP", new_ports: "New ports (7 days)", type: "Type",
      hostname: "Hostname", version: "IP version", org: "Owner", findings: "Findings", risk: "Risk", first_seen: "First seen", last_seen: "Last seen", name: "Name", kind: "Type",
      sub: "Details", response: "Response", cloud: "Network owner", verified: "Active scan", exploit: "Exploit", cvss: "CVSS", cve: "CVE", asset: "Asset", status: "Status" };
    const VAL = { verified: (x) => (x === "1" ? "verified" : "not verified"), cloud: (x) => (x === "1" ? "cloud / hosting" : "on-premises"), new30: () => "last 30 days", new7: () => "last 7 days", risky: () => "≥ 80", new: () => "yes", watched: () => "yes", critical: () => "yes", new_ports: () => "last 7 days", vt: (x) => x === "flagged" ? "flagged" : x };
    const fdef = (k) => Object.assign({ label: LABEL[k] || cap(k), icon: COLICON[k] || "funnel-simple" }, EX.FACETS[k] || {}, colLabel[k] ? { label: colLabel[k] } : {}, TOGGLES[k] && !(EX.FACETS[k] || {}).toggle ? { toggle: TOGGLES[k] } : {});
    const fmtV = (k, x) => { if (x === "__empty__") return "(blank)"; const e = (facets[k] || []).find((y) => String(y.value) === String(x)) || (STATIC[k] || []).find((y) => y.value === x) || { value: x };
      if (k === "target" && !e.label && vlabels[x]) return vlabels[x];
      return VAL[k] ? VAL[k](x) : (e.label && !EX.FACETS[k] ? e.label : fmtVal(k, e)); };
    const vlabels = {};    // labels the values API gave (seed names), for the pills
    const keyOfParam = (p) => { if (p.startsWith("cq_")) return p.slice(3); const c = Object.keys(COLS).find((k) => COLS[k] === p); return c || p; };
    // every filter the table offers: its facets, every column it maps, and the yes / no filters of its scope
    const allKeys = () => [...new Set([...(o.facets || []), ...(o.extraFacets || []), ...Object.values(o.colKeys || {}), ...Object.values(o.colParams || {}).map(keyOfParam),
      ...(o.scope || []).filter((k) => TOGGLES[k] || STATIC[k])])];
    const on = (k) => (flt[pk(k)] || []).length > 0 || (isCol(k) && (flt["cq_" + k] || []).length > 0);
    const filters = {
      fields: () => allKeys().map((k) => { const d = fdef(k); return { key: k, label: d.label, icon: d.icon, on: on(k), toggle: d.toggle, group: GROUP_OF[k] || "More" }; }),
      groups: () => { const fs = filters.fields(); const order = [...GROUPS.map(([g]) => g), "More"];
        return order.map((g) => ({ title: g, fields: fs.filter((f) => f.group === g) })).filter((g) => g.fields.length); },
      quick: () => (o.quick || (o.facets || []).filter((k) => !TOGGLES[k]).slice(0, 4)).filter((k) => allKeys().includes(k)),
      field: (k) => { const d = fdef(k); return { label: d.label, single: !!d.single || !!d.toggle || (STATIC[k] && k !== "evidence") ? true : false, mono: !!d.mono, gap: !!d.gap, toggle: d.toggle || null }; },
      values: (k) => (facets[k] || STATIC[k] || []).map((e) => ({ value: String(e.value), label: e.label && STATIC[k] ? e.label : fmtVal(k, e), n: e.n })),
      label: (k, x) => fmtV(k, x),
      loadable: (k) => isCol(k),
      containsOk: (k) => isCol(k),
      load: async (k, search) => { const d = await EX.colValues(o.path, k, params(state[o.key]), search);
        d.values.forEach((e) => { if (e.label) vlabels[e.value] = e.label; if (EX.FACETS[k] && EX.FACETS[k].fmt && !e.label) e.label = fmtVal(k, e); }); return d; },
      get: (k) => flt[pk(k)] || [],
      getContains: (k) => (flt["cq_" + k] || [])[0] || "",
      setContains: (k, t) => { flt["cq_" + k] = t ? [t] : []; reload(); },
      colOn: (k) => on(k),
      clearKey: (k) => { flt[pk(k)] = []; flt["cq_" + k] = []; if (k === "source") flt.source_mode = []; reload(); },
      isNot: (k) => k === "source" && (flt.source_mode || [])[0] === "not",
      set: (k, vals, opt) => { flt[pk(k)] = vals || []; if (k === "source") flt.source_mode = vals && vals.length && opt && opt.not ? ["not"] : []; reload(); },
      chips: () => Object.entries(flt).filter(([k, vals]) => k !== "source_mode" && vals && vals.length).map(([p, vals]) => {
        const k = keyOfParam(p), d = fdef(k);
        if (p.startsWith("cq_")) return { key: k, k: `${d.label} contains`, v: `“${vals[0]}”`, clear: () => { flt[p] = []; reload(); } };
        const txt = vals.map((x) => fmtV(k, x));
        return { key: k, k: d.label, v: d.toggle ? "yes" : txt.slice(0, 2).join(", ") + (txt.length > 2 ? ` +${txt.length - 2}` : ""), not: filters.isNot(k),
          clear: () => { flt[p] = []; if (k === "source") flt.source_mode = []; reload(); } };
      }),
      clearAll: () => { flt = {}; reload(); },
      qs: () => EX.qs(Object.fromEntries(Object.entries(flt).filter(([, x]) => x && x.length))),
      apply: (qs, view) => { readUrl(Object.fromEntries(new URLSearchParams(qs || ""))); const s = state[o.key]; if (view && "q" in view) s.q = view.q || ""; if (view && "sort" in view) s.sort = view.sort || null; reload(); },
    };
    const fetch_ = async (s) => {
      const f = params(s), sig = EX.qs({ ...f, sort: "", dir: "" });
      const want = sig !== lastSig || !last;
      const fk = [...new Set([...(o.facets || []), ...(o.extraFacets || [])])];
      const qp = EX.qs({ ...f, page: s.page, size: s.size, facets: want && fk.length ? fk.join(",") : "0" });
      const d = await api(`${o.path}?${qp}`);
      if (want) { facets = Object.assign({}, facets, d.facets || {}); if (d.facets) lastSig = sig; }
      last = d;
      const u = { ...f, page: s.page > 1 ? s.page : "", size: s.size !== 25 ? s.size : "" };
      Object.keys(o.fixed || {}).forEach((k) => delete u[k]);
      if ((flt.source_mode || [])[0] === "not") u.source_mode = "not";
      if (o.urlExtra) Object.assign(u, o.urlExtra());
      // a page change is a step of its own too: Back from page 2 returns to page 1 (it used to leave the list)
      const pageMoved = (+((state.routeQuery || {}).page) || 1) !== s.page;
      EX.setUrl(o.route, u, pushNext || pageMoved); pushNext = false;
      if (o.onData) o.onData(d);
      return d;
    };
    fetch_.route = o.route;
    fetch_.serverSorts = o.sortMap || {};
    fetch_.colParams = o.colParams;
    fetch_.colKeys = o.colKeys;
    fetch_.filters = filters;
    fetch_.views = o.views;
    fetch_.colValues = (head) => { const prm = (o.colParams || {})[head]; return (facets[prm] || []).map((e) => String(e.value)); };
    fetch_.csv = () => EX.download(`${o.path}?${EX.qs({ ...params(state[o.key]), format: "csv" })}`, `${fmt((last && last.total) || 0)} ${o.noun}`);
    fetch_.refresh = () => { lastSig = null; };
    fetch_.onSize = () => { pushNext = true; };
    fetch_.afterRender = () => {
      const qq = table.querySelector("#q-q");
      if (qq) { qq.setAttribute("data-ex-search", ""); qq.placeholder = o.searchPh || "Search IP, CIDR, hostname, port, service, CVE…"; qq.title = SEARCH_HELP; }
      if (o.afterRender) o.afterRender(table);
    };
    fetch_.host = table;
    return fetch_;
  };

  /* ---------------------------------------------------------------- Assets tab */
  const ASSET_FACETS = ["severity", "kev", "port", "service", "asn", "country", "target", "web", "cert"];
  const ASSET_SORTS = { ip: "ip", network: "netname", asn: "asn", owner: "org", os: "os", ports: "ports", findings: "findings", risk: "risk", last: "last_seen" };

  async function exAssets(v) {
    /* Asset inventory: a Censys-style asset-type tab strip ("3,736 Assets · 1,500 Hosts · 1,105 Web Entities · 682
       Domains · 449 Certificates") over the one table design (tables.js). The Hosts tab is the host list over
       /explore/hosts (sources, ports, owner, findings, risk, Nessus); the other tabs list /explore/inventory rows of
       that type (Assets = every type). "Highlighting items that are new within the last week" tints new rows. */
    if (!window.AQ || !AQ.qpage) return;   // tables.js (the table design) has not loaded yet; it draws this page when it does
    const rq = state.routeQuery || {};
    const HOSTKEYS = ["cidr", "domain", "ips", "watched", "critical", "new_ports", "new30", "vt", "severity", "kev", "port", "service", "asn", "country", "web", "cert", "os", "netname", "attribution", "tag"];
    const TABS = [["all", "Assets"], ["hosts", "Hosts"], ["web", "Web Entities"], ["domain", "Domains"], ["cert", "Certificates"]];
    let tab = rq.tab && TABS.some(([k]) => k === rq.tab) ? rq.tab : (state.asTab && !Object.keys(rq).length ? state.asTab : (HOSTKEYS.some((k) => rq[k]) ? "hosts" : "all"));
    state.asTab = tab;
    const HL = [["", "off"], ["day", "day"], ["week", "week"], ["month", "month"]];
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex flex-wrap items-center justify-end gap-x-4 gap-y-2 -mt-1">
        <button id="as-hl" type="button" class="inline-flex items-center gap-2 text-[13px] text-fg2 hover:text-fg">${ph("calendar-dots", "text-[18px] text-muted")}<span class="max-sm:hidden">Highlighting items that are new within the last</span><span class="sm:hidden">New within the last</span><span class="font-semibold text-accent inline-flex items-center gap-0.5" data-hlv></span></button>
        <a href="#assets?tab=seeds" id="as-seeds" class="inline-flex items-center gap-1.5 text-[13px] text-fg2 hover:text-accent">${ph("plant", "text-[15px]")}Discovery seeds</a>
        <button id="as-scan" type="button" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("play", "text-[12px]")}Scan surface</button></div>
      <div class="aq-tabs" role="tablist" id="as-tabs"></div>
      <div id="as-body"></div></div>`;
    const tabsEl = $("#as-tabs", v), body = $("#as-body", v);
    let counts = null;
    const paintHl = () => { const cur = AQ.hlNew(); $("[data-hlv]", v).innerHTML = `${cur || "off"}${ph("caret-down", "text-[11px]")}`; };
    const paintTabs = () => {
      const c = counts || {}, n = (k) => (c.tabs || {})[k === "hosts" ? "host" : k], nw = (k) => (c.tabs_new || {})[k === "hosts" ? "host" : k];
      tabsEl.innerHTML = TABS.map(([k, l]) => `<button type="button" role="tab" aria-selected="${k === tab}" data-astab="${k}" class="aq-tab ${k === tab ? "on" : ""}"><b class="tnum">${n(k) == null ? "—" : fmt(n(k))}</b>${l}${AQ.hlDays() === 7 && nw(k) ? `<span class="nw tnum" title="First seen in the last 7 days">+${fmt(nw(k))} new</span>` : ""}</button>`).join("");
      tabsEl.querySelectorAll("[data-astab]").forEach((b) => b.onclick = () => { if (b.dataset.astab === tab) return; state.asTab = b.dataset.astab; location.hash = `#assets?tab=${b.dataset.astab}`; });
    };
    paintHl(); paintTabs();
    api("/explore/inventory?size=1").then((d) => { counts = d; if (!viewStale(v)) paintTabs(); }).catch(() => { });
    $("#as-hl", v).onclick = (e) => {
      e.stopPropagation();
      const pop = AQ.menu(e.currentTarget, `<div class="px-2.5 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Highlight new items</div>${HL.map(([k, l]) => `<button type="button" data-hl="${k}" class="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-surface2 flex items-center gap-2 ${AQ.hlNew() === k ? "text-accent font-semibold" : ""}">${ph(AQ.hlNew() === k ? "check" : "dot-outline", "text-[13px]")}${k ? `First seen within the last ${l}` : "Don't highlight"}</button>`).join("")}`, 270);
      pop.querySelectorAll("[data-hl]").forEach((b) => b.onclick = () => { pop.remove(); AQ.setHlNew(b.dataset.hl); render(); });
    };
    $("#as-scan", v).onclick = async () => { try { const r = await api("/scan", { method: "POST", body: { mode: "full" } }); toast(r.ok ? "Surface scan started" : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); } catch (e) { toast(e.message, true); } };

    const srcCell = AQ.srcCell;
    const newDot = (r) => AQ.isNew(r) ? `<span class="aq-dot mr-1.5" title="First seen ${esc(dform(r.first_seen))}"></span>` : "";
    const ROWEND = (type, ip, noHost) => `<td class="relative"><button data-qm-open class="aq-ico" style="width:28px;height:28px" aria-label="Actions">${ph("dots-three-vertical", "text-[16px]")}</button>${wfMenu(type, ip, noHost)}</td>`;
    const keepTab = () => ({ tab });

    if (tab === "hosts") {
      const HEADS = ["Name", "Sources", "Hostname", "Open Ports", "ASN", "Owner / Organization", "Operating System", "Findings", "Risk", "Nessus Scan", "First Seen", "Last Seen"];
      const f = EX.qfetch({ v: body, route: "assets", key: "ashosts", path: "/explore/hosts", heads: HEADS, noun: "hosts",
        colKeys: { "Name": "ip", "Sources": "source", "Hostname": "hostname", "Open Ports": "port", "ASN": "asn", "Owner / Organization": "org", "Operating System": "os",
          "Findings": "findings", "Risk": "risk", "First Seen": "first_seen", "Last Seen": "last_seen" },
        quick: ["severity", "port", "service", "target"],
        sortMap: { 0: "ip", 2: "hostname", 3: "ports", 4: "asn", 5: "org", 6: "os", 7: "findings", 8: "risk", 10: "first_seen", 11: "last_seen" },
        facets: ASSET_FACETS, extraFacets: [],
        scope: ["cidr", "domain", "ips", "watched", "critical", "new_ports", "new30", "new7", "vt"], urlExtra: keepTab,
        afterRender: (host) => host.querySelectorAll("[data-watch]").forEach((b) => b.onclick = async (e) => {
          e.preventDefault(); e.stopPropagation(); b.disabled = true; const on = b.dataset.on !== "1";
          try { await api(`/hosts/${encodeURIComponent(b.dataset.watch)}/watch`, { method: "PUT", body: { watched: on } }); toast(on ? "Added to watchlist" : "Removed from watchlist"); f.refresh(); f.reload(); }
          catch (err) { toast(err.message, true); b.disabled = false; }
        }) });
      f.viewName = "All Hosts"; f.hlNew = true;
      f.bulkExtra = [{ label: "Nessus scan", icon: "shield-check", run: async (ips) => {
        try { const r = await api("/scan", { method: "POST", body: { mode: "nessus", ips } }); toast(r.ok ? `Nessus scan started for ${plural(ips.length, "asset")}` : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); } catch (e) { toast(e.message, true); } } }];
      const nessusPill = (s) => { const val = typeof s === "object" && s ? s.status : s; const cfg = { pending: ["Pending", "bg-warn/12 text-warn"], running: ["Running", "bg-accent/12 text-accent"], ok: ["Complete", "bg-good/12 text-good"], imported: ["Imported", "bg-good/12 text-good"], error: ["Failed", "bg-crit/12 text-crit"], not_configured: ["Not configured", "bg-surface2 text-muted"] }[String(val || "unknown").toLowerCase()] || [cap(val || "Unknown"), "bg-surface2 text-muted"];
        return `<span title="${esc(typeof s === "object" && s ? s.message || "" : "")}" class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium ${cfg[1]}">${cfg[0]}</span>`; };
      await qpage(f.host, "ashosts", "All Hosts", "IPADDRESS", HEADS, "Name", f, (r) => {
        const ip = r.ip || "", a = r.asset || {};
        const ports = [...new Set((r.ports || []).map((p) => +p.port).filter((n) => Number.isFinite(n)))].sort((x, y) => x - y);
        const org = r.org || r.asn_holder || a.lobs || "—";
        return `<tr data-host="${esc(ip)}">
          <td><span class="inline-flex items-center gap-1.5">${newDot(r)}<button type="button" data-watch="${esc(ip)}" data-on="${r.watched ? 1 : 0}" class="${r.watched ? "text-[#d29a00]" : "text-muted/60 hover:text-[#d29a00]"}" title="${r.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${r.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(r.watched ? "star-fill" : "star", "text-[14px]")}</button><a href="#" data-qrow="${esc(ip)}" class="text-fg hover:text-accent font-medium tnum">${esc(ip)}</a></span></td>
          <td>${srcCell(r.sources)}</td>
          <td><span class="block truncate max-w-[220px] text-fg2" title="${esc(r.hostname || "")}">${esc(r.hostname || "—")}</span></td>
          <td><span class="tnum">${fmt(ports.length || r.open_ports || 0)}</span>${ports.length ? `<span class="ml-1.5 text-[11.5px] text-muted font-mono" title="${esc(ports.join(", "))}">${esc(ports.slice(0, 4).join(", ") + (ports.length > 4 ? ` +${ports.length - 4}` : ""))}</span>` : ""}</td>
          <td class="font-mono text-[12px] text-fg2">${esc(r.asn || "—")}</td>
          <td><span class="block truncate max-w-[220px] text-fg2" title="${esc(org)}">${esc(org)}${r.country ? `<span class="text-muted"> · ${esc(r.country)}</span>` : ""}</span></td>
          <td><span class="block truncate max-w-[190px] text-fg2">${osCell({ ...r, os: a.os })}</span></td>
          <td>${r.kev ? kev() : ""}<span class="tnum ${r.vulns ? "text-crit font-medium" : "text-muted"}">${fmt(r.vulns || 0)}</span>${r.vulns_critical ? `<span class="text-[11.5px] text-crit"> · ${fmt(r.vulns_critical)} crit</span>` : ""}</td>
          <td>${riskPill(r.risk || 0)}</td>
          <td>${nessusPill(r.nessus_status)}</td>
          <td class="text-fg2 tnum">${dform(r.first_seen)}</td>
          <td class="text-fg2 tnum">${dform(r.last_seen)}</td>
          ${ROWEND("IPADDRESS", ip)}</tr>`;
      }, "No assets yet — run a scan to populate the inventory.");
      return;
    }

    const HEADS = ["Asset", "Type", "Sources", "Details", "IP Address", "Risk", "Findings", "First Seen", "Last Seen"];
    const KIND = { host: ["Host", "desktop-tower"], web: ["Web entity", "globe"], domain: ["Domain", "globe-hemisphere-west"], cert: ["Certificate", "certificate"] };
    const f = EX.qfetch({ v: body, route: "assets", key: "asinv-" + tab, path: "/explore/inventory", heads: HEADS, noun: "assets",
      colKeys: { "Asset": "name", "Type": "kind", "Sources": "source", "Details": "sub", "IP Address": "ip", "Risk": "risk", "Findings": "findings", "First Seen": "first_seen", "Last Seen": "last_seen" },
      quick: ["kind", "source", "target"].filter((k) => tab === "all" || k !== "kind"),
      sortMap: { 0: "name", 1: "kind", 4: "ip", 5: "risk", 7: "first_seen", 8: "last_seen" },
      facets: [], extraFacets: [], scope: ["new7", "target"], fixed: tab === "all" ? {} : { type: tab }, urlExtra: keepTab,
      searchPh: "Search name, address, title…",
      views: [[`All ${TABS.find(([k]) => k === tab)[1]}`, ""], ["First seen in the last 7 days", "new7=1"], ["Coverage gap: not seen by Nmap", "source=nmap&source_mode=not"], ["Passive only: InternetDB", "source=internetdb"]],
      onData: (d) => { if (d.tabs) { counts = { tabs: d.tabs, tabs_new: d.tabs_new }; if (!viewStale(v)) paintTabs(); } } });
    f.viewName = `All ${TABS.find(([k]) => k === tab)[1]}`; f.hlNew = true;
    await qpage(f.host, "asinv-" + tab, f.viewName, tab === "cert" ? "CERTIFICATE" : tab === "domain" ? "DOMAIN" : "ASSET", HEADS, "Asset", f, (r) => {
      const [kl, ki] = KIND[r.kind] || [r.kind, "cube"];
      let link;
      if (r.kind === "host") link = `data-qrow="${esc(r.ip)}"`;
      else if (r.kind === "web") link = `data-qkind="service" data-qrow="${esc(qreg("service", r.id, { ip: r.ip, port: r.port, proto: "tcp" }))}"`;
      else if (r.kind === "domain") link = `data-qkind="domain" data-qrow="${esc(qreg("domain", r.name, { name: r.name, type: "Domain", ip: r.ip || "", ipsFull: r.ip || "", first: r.first_seen, last: r.last_seen, active: !!r.ip }))}"`;
      else link = `data-qrow="${esc(r.ip)}"`;
      const sub = r.kind === "cert" ? String(r.sub || "").replace(/^CN=/, "") : r.sub;
      return `<tr>
        <td><span class="inline-flex items-center min-w-0">${newDot(r)}<a href="#" ${link} class="text-accent hover:underline font-medium truncate max-w-[320px]" title="${esc(r.name)}">${esc(r.name)}</a></span></td>
        <td><span class="inline-flex items-center gap-1.5 text-fg2">${ph(ki, "text-[14px] text-muted")}${kl}</span></td>
        <td>${srcCell(r.sources)}</td>
        <td><span class="block truncate max-w-[300px] text-fg2" title="${esc(sub || "")}">${esc(sub || "—")}</span></td>
        <td class="tnum text-fg2">${r.ip ? esc(r.ip) + (r.port ? `<span class="text-muted">:${esc(r.port)}</span>` : "") : "—"}</td>
        <td>${r.kind === "domain" ? `<span class="text-muted">—</span>` : riskPill(r.risk || 0)}</td>
        <td><span class="tnum ${r.findings ? "text-crit font-medium" : "text-muted"}">${fmt(r.findings || 0)}</span></td>
        <td class="text-fg2 tnum">${dform(r.first_seen)}</td>
        <td class="text-fg2 tnum">${dform(r.last_seen)}</td>
        ${ROWEND(r.kind === "cert" ? "CERTIFICATE" : r.kind === "domain" ? "DOMAIN" : r.kind === "web" ? "NETWORKSERVICE" : "IPADDRESS", r.ip || r.name, !r.ip)}</tr>`;
    }, "No assets of this type yet — run a scan to populate the inventory.");
  }
  window.exAssets = exAssets;

  /* the Assets route: the asset list is drawn here; the old Seeds tab is the Discovery Seeds page (#seeds) */
  if (typeof VIEWS !== "undefined") {
    VIEWS.assets = (v) => {
      const rq = state.routeQuery || {};
      if (rq.tab === "seeds") { location.replace("#seeds"); return; }
      return exAssets(v);
    };
  }
  try {   // a deep link that rendered before this file loaded painted the old view: draw it again
    const vw = document.getElementById("view");
    if (vw && state.route === "assets") render();
  } catch (e) { /* first paint only */ }
})();
