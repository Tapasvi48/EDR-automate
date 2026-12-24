/* r7views.js — Rapid7 Surface Command (Shell B) pages that app.js does not define:
   Assets · Identities · Certificates · Domains · Vector Command · Workspace · Saved Queries ·
   Reference Lists · Workflows · Connectors · Import Feeds.
   Loads AFTER app.js and registers into the shared VIEWS object. Columns/labels are verbatim from
   docs/rapid7-pages-inventory.md; geometry from docs/rapid7-ui-spec.md. */
(function () {
  "use strict";

  /* ---------------------------------------------------------------- tokens + tiny helpers ---------------------------------------------------------------- */
  const r7ORANGE = "#2f6bed", r7INK = "#17181c", r7HAIR = "#e4e6eb", r7HAIR2 = "#edeff2";
  const r7INDIGO = "#3b4cc0", r7BLUE = "#2b4bf2", r7GRAY = "#6b7280", r7INK2 = "#3c4048";
  const r7PERI = "#5a67d8";

  /* dform is a top-level helper in app.js — use it when present, otherwise a local equivalent. */
  const r7date = (s) => (typeof dform === "function" ? dform(s)
    : (!s ? "—" : (isNaN(tsDate(s)) ? "—" : tsDate(s).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }))));
  const r7dates = (s) => (!s ? "—" : (isNaN(tsDate(s)) ? "—" : tsDate(s).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })));
  /* "Started 19 May 2025, 8:38" — the Import Feeds sub-line shape (spec §5). */
  const r7stamp = (s) => { const d = tsDate(s); if (!s || isNaN(d)) return "Never run"; const mo = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()]; return `${d.getDate()} ${mo} ${d.getFullYear()}, ${d.getHours()}:${String(d.getMinutes()).padStart(2, "0")}`; };
  /* /overview.last_scan is a scan RECORD object, not a timestamp — normalise to a valid ISO string.
     null when no scan has completed, so callers show a dash instead of presenting "today" as a scan date. */
  const r7scan = (ov) => { const ls = ov && ov.last_scan; const s = typeof ls === "string" ? ls : (ls && (ls.finished_at || ls.started_at)) || null; const d = s ? tsDate(s) : null; return d && !isNaN(d.getTime()) ? d.toISOString() : null; };

  const r7link = (txt, attrs) => `<a href="#" ${attrs || ""} class="r7link hover:underline block max-w-[340px] truncate" title="${esc(txt)}">${esc(txt)}</a>`;
  const r7unspec = `<span class="inline-flex items-center gap-1.5 text-[#3c4048]">${ph("prohibit", "text-[13px] text-muted")}Unspecified</span>`;
  const r7notRev = `<span class="pill-amber">Not Reviewed</span>`;
  const r7unknown = `<span class="pill-grey">Unknown</span>`;
  const r7status = `<span class="r7pill-nr">Not Reviewed</span>`;
  const r7boolPill = (on) => on
    ? `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#dcefe4;color:#1e7f4f">${ph("check-circle", "text-[13px]")}True</span>`
    : `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#e8ebf0;color:#3c4048">${ph("prohibit", "text-[13px]")}False</span>`;
  const r7nessusPill = (s) => { const v = typeof s === "object" ? s.status : s; const cfg = { pending: ["Pending", "#fff4d6", "#8a5b00"], running: ["Running", "#e9efff", "#3156b5"], ok: ["Complete", "#dcefe4", "#1e7f4f"], error: ["Failed", "#fde8e7", "#b42318"], not_configured: ["Not configured", "#eef0f3", "#6b7280"] }[String(v || "unknown").toLowerCase()] || [String(v || "Unknown"), "#eef0f3", "#6b7280"]; return `<span title="${esc(typeof s === "object" ? s.message || s.finished_at || "" : "")}" class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium" style="background:${cfg[1]};color:${cfg[2]}">${cfg[0]}</span>`; };

  /* header cell with the funnel + sort glyphs (and ⓘ where the product shows one) */
  const r7info = `<span class="ml-1.5 inline-flex text-muted align-middle">${ph("info", "text-[12px]")}</span>`;
  /* the inventory writes Severity ⓘ / Status ⓘ — qpage inserts head labels raw, so the glyph is carried in the label */
  const r7qi = (l) => `${l}<span class="ml-1.5 inline-flex text-muted align-middle">${ph("info", "text-[12px]")}</span>`;
  /* the last column of these cards is the row-action column: no label, no funnel/sort glyphs */
  const r7th = (c) => `<th class="px-2 py-3 text-[14px] font-semibold text-[#3c4048] whitespace-nowrap first:pl-5 last:pr-5 ${c[0] ? "" : "w-[1%]"}">${c[0]}${c[0] ? `<span class="ml-1.5 inline-flex gap-1 text-muted align-middle">${c[2] ? r7info : ""}${ph("funnel", "text-[12px]")}${ph("arrows-down-up", "text-[12px]")}</span>` : ""}</th>`;

  /* Search + Refresh + Export caret cluster (spec §2 / §4.3). ids are namespaced by qid so a page
     can hold more than one table card without duplicate ids. */
  const r7tools = (qid, val, place) => `<div class="relative">${ph("magnifying-glass", "text-[14px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}
      <input id="${qid}" value="${esc(val || "")}" placeholder="${esc(place || "Search...")}" class="h-9 w-[210px] rounded-[16px] border border-[#e4e6eb] bg-white pl-9 pr-3 text-[13px] outline-none focus:border-[#b9bfcc] transition-colors"/></div>
      <button id="${qid}-refresh" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("arrows-clockwise", "text-[14px]")}Refresh</button>
      <button id="${qid}-export" class="r7btn h-9 inline-flex items-center gap-1.5">Export ${ph("caret-down", "text-[12px]")}</button>`;

  /* table card — the list chrome of spec §4.3 / inventory §2.3 (no checkbox unless a column declares it) */
  const r7shell = (title, ctrl, cols, rowsHtml, foot) => `<div class="r7card overflow-hidden">
      <div class="px-5 py-4 flex flex-wrap items-center gap-3 justify-between border-b border-[#e4e6eb]">
        <div class="text-[18px] font-semibold text-[#17181c]">${title}</div><div class="flex flex-wrap items-center gap-2">${ctrl}</div></div>
      <div class="overflow-x-auto"><table class="text-[14px] w-full min-w-[900px]"><thead><tr class="border-b border-[#e4e6eb] text-left">${cols.map(r7th).join("")}</tr></thead>
      <tbody>${rowsHtml}</tbody></table></div>
      <div class="px-5 py-3 border-t border-[#e4e6eb] text-[13px] text-[#6b7280] flex items-center justify-between gap-3">${foot || ""}</div></div>`;

  /* Shell A / §2 footer: “1 to 26 of 26 entries.” + Previous / Page n / Next */
  const r7foot = (qid, total, from, to, page, pages) => `<span class="tnum">${total ? `${fmt(from)} to ${fmt(to)} of ${fmt(total)} entries.` : "0 entries."}</span>
      <span class="inline-flex items-center gap-2"><button id="${qid}-prev" class="r7btn h-8 !px-3 text-[13px]">Previous</button><span class="tnum text-[13px]">Page ${fmt(page || 1)} of ${fmt(pages || 1)}</span><button id="${qid}-next" class="r7btn h-8 !px-3 text-[13px]">Next</button></span>`;

  const r7tr = (cells) => `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">${cells}</tr>`;
  const r7td = (html, cls) => `<td class="px-2 py-3.5 ${cls || "text-[#3c4048]"}">${html}</td>`;

  /* Search / Refresh / Export / pager + row-slide-over + kebab workflow menu for one table card. */
  function r7wire(root, o) {
    const byId = (sfx) => root.querySelector("#" + o.qid + sfx);
    const q = root.querySelector("#" + o.qid);
    if (q) { let tm; q.oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => o.onq(e.target.value), 260); }; }
    const rf = byId("-refresh"); if (rf) rf.onclick = () => o.refresh();
    const ex = byId("-export"); if (ex) ex.onclick = () => qsScrapeCsv(root.querySelector("table"), o.title || "export");
    const pv = byId("-prev"); if (pv) pv.onclick = () => o.prev();
    const nx = byId("-next"); if (nx) nx.onclick = () => o.next();
    root.querySelectorAll("[data-r7row]").forEach((a) => a.onclick = (e) => { e.preventDefault(); e.stopPropagation(); asIpPanel(a.dataset.r7row); });
    root.querySelectorAll("[data-qm-open]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); toggleQmPop(root, b); });
    root.querySelectorAll("[data-qmpop] [data-qm]").forEach((b) => b.onclick = (e) => {
      e.stopPropagation();
      const pop = b.closest("[data-qmpop]"); pop.classList.add("hidden");
      const who = pop.dataset.qmpop || "";
      if (b.dataset.qm === "__fullhost") { if (who) openHost(who); else toast("No asset selected.", true); }
      else runWorkflow(b.dataset.qm, who);
    });
  }

  /* client-side list-query source for qpage: returns the full row set; qpage filters by _s, sorts, paginates.
     rows carry _s (the searchable blob). */
  const r7local = (rows) => { const f = () => ({ all: rows.slice() }); f.client = true; return f; };

  /* ---- shared modal + localStorage stores for the query-config objects that have no server endpoint ---- */
  const r7inp = "h-10 w-full rounded-lg border border-[#e4e6eb] bg-white px-3 text-[14px] outline-none focus:border-[#b9bfcc]";
  function r7modal(o) {
    // `easm-drawer` is the marker the router's hashchange sweep uses to drop overlays a navigation left behind —
    // without it a modal stays stacked over the next view, backdrop and all.
    const back = el(`<div class="easm-drawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
    const panel = el(`<div class="easm-drawer fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(${o.wide ? 680 : 460}px,94vw)] r7card p-0 overflow-hidden">
      <div class="px-5 py-4 border-b border-[#e4e6eb] flex items-center gap-2.5">${ph(o.icon || "sliders-horizontal", "text-[18px] text-[#3c4048]")}<div class="text-[15px] font-semibold text-[#17181c]">${esc(o.title)}</div>
        <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7] text-[#6b7280]">${ph("x", "text-[16px]")}</button></div>
      <form data-form class="p-5 space-y-3 overflow-y-auto" style="max-height:78vh">${o.body}
        <div class="flex justify-end gap-2 pt-1 sticky bottom-0" style="background:#fff"><button type="button" data-x class="r7btn h-10 px-4">${esc(o.cancelLabel || "Cancel")}</button>${o.readonly ? "" : `<button type="submit" class="h-10 px-5 rounded-md text-white text-[14px] font-medium" style="background:#2b4bf2">${esc(o.submitLabel || "Save")}</button>`}</div></form></div>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; panel.querySelectorAll("[data-x]").forEach((b) => b.onclick = close); escClose(panel, close);
    // r7inp carries a fixed h-10 for inputs; a textarea built with it collapsed to one line
    panel.querySelectorAll("textarea").forEach((t) => { t.classList.remove("h-10"); t.classList.add("py-2", "resize-y"); });
    if (!o.readonly) panel.querySelector("[data-form]").onsubmit = (e) => { e.preventDefault(); if (o.onSubmit) o.onSubmit(panel, close); };
    const f = panel.querySelector("input:not([readonly]),select,textarea"); if (f && !o.readonly) setTimeout(() => f.focus(), 30);
    return { panel, close };
  }
  /* deterministic sample values for a reference-list type */
  const R7_RL_SAMPLES = {
    ASN: ["AS16509 Amazon", "AS15169 Google", "AS8075 Microsoft", "AS13335 Cloudflare", "AS45102 Alibaba", "AS24940 Hetzner", "AS14061 DigitalOcean", "AS31898 Oracle"],
    CIDR: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "203.0.113.0/24"],
    Country: ["US", "GB", "DE", "IN", "SG", "NL", "JP", "AU", "CA", "BR"],
    Organization: ["Finance", "Engineering", "Marketing", "Sales", "IT Operations", "Security", "HR", "Legal", "Support", "Research"],
    "Cloud Account": ["aws-prod-112233445566", "gcp-analytics-2024", "azure-core-net", "aws-staging-9988776655", "gcp-ml-shared"],
  };
  const r7rlSamples = (type, n) => { const base = R7_RL_SAMPLES[type] || ["item-1", "item-2", "item-3", "item-4"]; const out = []; for (let i = 0; i < n; i++) out.push(base[i % base.length] + (i >= base.length ? " #" + (i + 1) : "")); return out; };


  /* ---------------------------------------------------------------- 2.3 Assets ---------------------------------------------------------------- */
  /* OS family for the Rapid7-style grouping. Only names we actually hold (a fingerprint, a banner the host served,
     or the OS of a correlated internal record) are grouped here — a web server string is not an operating system. */
  const r7osGuess = (r) => {
    const a = r.asset || {};
    const cand = [r.os_guess, a.os];
    const winTest = /win|windows|microsoft/i;
    for (const c of cand) { if (c && winTest.test(c)) return "Windows Server"; }
    for (const c of cand) { if (c && /cisco|junos|eos|nx-os|bigip|palo|pan-os|fortios|netgear/i.test(c)) return "Network OS"; }
    for (const c of cand) { if (c && /linux|ubuntu|centos|debian|red hat|coreos|alpine/i.test(c)) return "Linux"; }
    return "Other";
  };

  const r7assetRow = (r) => {
    const ip = r.ip || "";
    const ports = (r.ports || []);
    const os = r.os_guess || (r.asset && r.asset.os) || "—";
    const pub = isPublicIp(ip);
    const org = r.org || r.asn_holder || "—";
    const name = r.hostname || ip;
    return { ip, name, os, org, network: r.netname || "—", version: ip.includes(":") ? "IPv6" : "IPv4", pub, cloud: cloudOf(org) || "—", ports, last: r.last_seen, risk: r.risk || 0, vulns: r.vulns || 0 };
  };

  /* Assets — the unified host inventory: a live search box, the watchlist / critical / new-port filters and
     seed deep-links, all resolved by /hosts in SQL, plus client-side pagination of the returned page.
     Rows open the shared host drawer via data-host/ipLink. */
  async function r7assets(v) {
    const st = state.r7as = Object.assign({ q: "", page: 1, size: 25 }, state.r7as || {});
    st.watched = !!st.watched; st.critical = !!st.critical; st.newports = !!st.newports;
    // scope deep-links from a seed click: #assets?target=|cidr=|domain=|ips= — the table then shows that seed's assets only
    const arq = state.routeQuery || {};
    if (arq.target || arq.cidr || arq.domain || arq.ips) st.scope = arq.target ? "target=" + arq.target : arq.cidr ? "cidr=" + encodeURIComponent(arq.cidr) : arq.domain ? "domain=" + encodeURIComponent(arq.domain) : "ips=" + encodeURIComponent(arq.ips);
    else if (location.hash.split("?")[0] === "#assets") st.scope = "";
    if (state.r7asTab === "seeds") {
      // Seeds live here now: external and internal scopes in one table (the separate External Attack Surface page is retired)
      const tg = await api("/targets").catch(() => ({ rows: [] }));
      if (viewStale(v)) return;
      const all = tg.rows || [];
      const scope = state.r7seedScope === "internal" ? "internal" : "external";
      const isInt = (r) => r.surface === "internal";
      const inScope = all.filter((r) => (scope === "internal" ? isInt(r) : !isInt(r)));
      const counts = { external: all.filter((r) => !isInt(r)).length, internal: all.filter(isInt).length };
      const seg = (k, label) => `<button data-seed-scope="${k}" class="r7tab ${scope === k ? "on" : ""} shrink-0">${label} <span class="tnum text-muted">${fmt(counts[k])}</span></button>`;
      const typeOf = (r) => /cidr|range/i.test(r.kind || "") ? "Network range" : /ip/i.test(r.kind || "") ? "IP address" : "Domain";
      const prefixOf = (r) => { const m = /\/(\d{1,3})$/.exec(String(r.value || "")); return m ? +m[1] : null; };
      const fromAsn = (r) => /^Expanded from /.test(r.note || "");
      // filters and selection survive re-renders (scan / enable / delete repaint the tab)
      const F = state.r7seedF = Object.assign({ q: "", type: "", prefix: "", status: "", src: "" }, state.r7seedF || {});
      const sel = state.r7seedSel = state.r7seedSel instanceof Set ? state.r7seedSel : new Set();
      const prefixes = [...new Set(inScope.map(prefixOf).filter((x) => x != null))].sort((a, b) => b - a);
      const shown = () => inScope.filter((r) => (!F.q || `${r.value} ${r.label} ${r.owner || ""} ${r.lob || ""} ${r.asns || ""} ${r.tags || ""}`.toLowerCase().includes(F.q.toLowerCase()))
        && (!F.type || typeOf(r) === F.type) && (!F.prefix || prefixOf(r) === +F.prefix)
        && (!F.status || (F.status === "on" ? !!r.enabled : !r.enabled)) && (!F.src || (F.src === "asn" ? fromAsn(r) : !fromAsn(r))));
      const selectCls = "h-9 rounded-xl border border-border bg-surface px-2.5 text-[13px] outline-none cursor-pointer focus:border-borderStrong";
      const opt = (val, label, cur) => `<option value="${esc(val)}" ${String(cur) === String(val) ? "selected" : ""}>${esc(label)}</option>`;
      const rowHtml = (r) => `<tr class="border-b border-[#edeff2] last:border-0 ${r.enabled ? "" : "opacity-60"}">
        <td class="pl-5 pr-1 py-3.5 w-9"><input type="checkbox" data-sel="${r.id}" ${sel.has(r.id) ? "checked" : ""} class="size-4 accent-[#2f6bed]" aria-label="Select ${esc(r.value)}"/></td>
        <td class="px-2 py-3.5 font-mono"><button data-seed-open="${r.id}" class="block truncate max-w-[200px] text-left text-accent hover:underline" title="Open seed details">${esc(r.value)}</button>${fromAsn(r) ? `<div class="text-[11px] text-muted font-sans">${esc((r.note || "").replace(/^Expanded from (\S+).*/, "from $1"))}</div>` : ""}</td>
        <td class="px-2 py-3.5">${typeOf(r)}</td>
        <td class="px-2 py-3.5">${r.enabled ? `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-good"><span class="size-2 rounded-full bg-good"></span>Enabled</span>` : `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-muted"><span class="size-2 rounded-full bg-[#a3aab5]"></span>Disabled</span>`}</td>
        <td class="px-2 py-3.5"><span class="block truncate max-w-[150px]">${esc(r.owner || "—")}</span></td>
        <td class="px-2 py-3.5 font-mono"><span class="block truncate max-w-[150px]" title="${esc(r.asns || "")}">${esc(r.asns || "Pending")}</span></td>
        <td class="px-2 py-3.5 tnum">${fmt(r.hosts_up || 0)}</td>
        <td class="px-2 py-3.5 tnum">${fmt(r.open_ports || 0)}</td>
        <td class="px-2 py-3.5">${r.schedule_minutes ? (r.schedule_minutes % 1440 === 0 ? `Every ${plural(r.schedule_minutes / 1440, "day")}` : `Every ${plural(Math.round(r.schedule_minutes / 60), "hour")}`) : "Manual"}</td>
        <td class="px-2 py-3.5">${r7date(r.last_scan_at)}</td>
        <td class="px-2 py-3.5"><a href="#assets?target=${r.id}" class="text-accent text-[13px] hover:underline">View</a></td>
        <td class="pl-2 pr-5 py-3.5"><div class="flex items-center justify-end gap-1"><button data-seed-scan="${r.id}" class="size-8 inline-grid place-items-center rounded-md text-muted hover:text-accent hover:bg-[#eef3fb]" title="Scan this seed now" aria-label="Scan seed">${ph("play", "text-[14px]")}</button><button data-seed-del="${r.id}" class="size-8 inline-grid place-items-center rounded-md text-muted hover:text-crit hover:bg-[#fdecec]" title="Delete this seed and all its data" aria-label="Delete seed">${ph("trash", "text-[15px]")}</button></div></td></tr>`;
      v.innerHTML = `<div class="space-y-4 anim"><div class="flex gap-1 border-b border-[#e4e6eb]"><button data-asset-tab="assets" class="r7tab shrink-0">Assets</button><button data-asset-tab="seeds" class="r7tab on shrink-0">Seeds</button></div>
        <div class="inline-flex rounded-xl border border-border bg-surface p-0.5">${seg("external", "External")}${seg("internal", "Internal")}</div>
        <div class="r7card overflow-hidden"><div class="px-5 py-4 flex flex-wrap items-center justify-between gap-3 border-b border-[#e4e6eb]"><div class="text-[18px] font-semibold"><span id="seed-n"></span></div><div class="flex gap-2"><button id="seed-export" class="r7btn h-9">Export CSV</button><button id="seed-add" class="r7btn h-9 !bg-accent !text-white !border-accent">${ph("plus", "text-[14px]")}Add ${scope} seeds</button></div></div>
        <div class="px-5 py-3 flex flex-wrap items-center gap-2 border-b border-[#e4e6eb]">
          <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="sf-q" value="${esc(F.q)}" placeholder="Search seed, owner, ASN or tag" class="h-9 w-[240px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong"/></div>
          <select id="sf-type" class="${selectCls}" aria-label="Seed type">${opt("", "All types", F.type)}${["IP address", "Network range", "Domain"].map((x) => opt(x, x, F.type)).join("")}</select>
          <select id="sf-prefix" class="${selectCls}" aria-label="Subnet size">${opt("", "Any subnet size", F.prefix)}${prefixes.map((x) => opt(x, `/${x} subnets`, F.prefix)).join("")}</select>
          <select id="sf-status" class="${selectCls}" aria-label="Status">${opt("", "Enabled and disabled", F.status)}${opt("on", "Enabled only", F.status)}${opt("off", "Disabled only", F.status)}</select>
          <select id="sf-src" class="${selectCls}" aria-label="Source">${opt("", "Any source", F.src)}${opt("asn", "Expanded from an ASN", F.src)}${opt("manual", "Added directly", F.src)}</select>
          <button id="sf-clear" class="text-[12.5px] text-accent hover:underline ml-1">Clear filters</button></div>
        <div id="seed-bulk" class="hidden px-5 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#e4e6eb] bg-[#f3f7ff]"></div>
        <div class="overflow-x-auto"><table class="w-full min-w-[1100px] text-[14px]"><thead><tr class="border-b border-[#e4e6eb] text-left"><th class="pl-5 pr-1 py-3 w-9"><input type="checkbox" id="sel-all" class="size-4 accent-[#2f6bed]" aria-label="Select all shown seeds"/></th><th class="px-2 py-3">Seed</th><th class="px-2 py-3">Type</th><th class="px-2 py-3">Status</th><th class="px-2 py-3">Owner / LOB</th><th class="px-2 py-3">ASN</th><th class="px-2 py-3">Live hosts</th><th class="px-2 py-3">Open ports</th><th class="px-2 py-3">Repeat</th><th class="px-2 py-3">Last scan</th><th class="px-2 py-3">Assets</th><th class="pl-2 pr-5 py-3 text-right">Actions</th></tr></thead><tbody id="seed-body"></tbody></table></div></div></div>`;
      const body = $("#seed-body", v), bulk = $("#seed-bulk", v);
      const paintBulk = () => {
        const n = sel.size;
        bulk.classList.toggle("hidden", !n);
        bulk.innerHTML = n ? `<span class="text-[13px] font-medium">${plural(n, "seed")} selected</span>
          <button data-bulk="scan" class="r7btn h-8">${ph("play", "text-[13px]")}Scan</button>
          <button data-bulk="enable" class="r7btn h-8">Enable</button>
          <button data-bulk="disable" class="r7btn h-8">Disable</button>
          <button data-bulk="delete" class="r7btn h-8 !text-crit">${ph("trash", "text-[13px]")}Delete</button>
          <button data-bulk="none" class="text-[12.5px] text-accent hover:underline ml-auto">Clear selection</button>` : "";
        bulk.querySelectorAll("[data-bulk]").forEach((b) => b.onclick = () => runBulk(b.dataset.bulk));
      };
      const paint = () => {
        const rows = shown();
        $("#seed-n", v).textContent = `${fmt(rows.length)} of ${plural(inScope.length, scope + " seed")}`;
        body.innerHTML = rows.map(rowHtml).join("") || emptyRow(12, inScope.length ? "No seeds match these filters." : `No ${scope} seeds yet.`);
        const allBox = $("#sel-all", v);
        allBox.checked = rows.length > 0 && rows.every((r) => sel.has(r.id));
        allBox.indeterminate = !allBox.checked && rows.some((r) => sel.has(r.id));
        body.querySelectorAll("[data-sel]").forEach((c) => c.onchange = () => { const id = +c.dataset.sel; c.checked ? sel.add(id) : sel.delete(id); paint(); });
        body.querySelectorAll("[data-seed-open]").forEach((b) => b.onclick = () => { const r = all.find((x) => String(x.id) === b.dataset.seedOpen); if (r) openSeedPanel(r); });
        body.querySelectorAll("[data-seed-scan]").forEach((b) => b.onclick = async () => {
          try { const r = await api("/scan", { method: "POST", body: { target_id: +b.dataset.seedScan, mode: "full", deep: !!state.deepScan, ...(state.scanProfile ? { profile: state.scanProfile } : {}) } }); toast(r.ok ? "Full scan started" : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); }
          catch (e) { toast(e.message, true); }
        });
        body.querySelectorAll("[data-seed-del]").forEach((b) => b.onclick = async () => {
          const r = all.find((x) => String(x.id) === b.dataset.seedDel);
          if (!r || !(await askConfirm({ title: `Delete the seed ${r.value}?`, danger: true, verb: "Delete seed and its data",
            body: "Every host, port, finding, sub-domain, scan and change this seed produced is deleted with it. This cannot be undone." }))) return;
          try { await api(`/targets/${r.id}`, { method: "DELETE" }); sel.delete(r.id); toast("Seed and its data deleted"); r7assets(v); } catch (e) { toast(e.message, true); }
        });
        paintBulk();
      };
      const runBulk = async (what) => {
        if (what === "none") { sel.clear(); paint(); return; }
        const picked = all.filter((r) => sel.has(r.id));
        if (!picked.length) return;
        if (what === "delete" && !(await askConfirm({ title: `Delete ${plural(picked.length, "seed")}?`, danger: true, verb: `Delete ${plural(picked.length, "seed")}`,
          body: `Every host, port, finding, sub-domain, scan and change these seeds produced is deleted with them. This cannot be undone.\n\n${picked.slice(0, 8).map((r) => r.value).join("\n")}${picked.length > 8 ? `\n…and ${picked.length - 8} more` : ""}` }))) return;
        if (what === "scan" && picked.length > 3 && !(await askConfirm({ title: `Scan ${plural(picked.length, "seed")}?`, verb: "Start scans",
          body: `Up to ${state.maxScans || 3} scans run at a time; the rest are refused until one finishes. Disabled seeds are skipped.` }))) return;
        let ok = 0; const fails = [];
        for (const r of picked) {
          try {
            if (what === "delete") await api(`/targets/${r.id}`, { method: "DELETE" });
            else if (what === "enable" || what === "disable") await api(`/targets/${r.id}`, { method: "PUT", body: { enabled: what === "enable" ? 1 : 0 } });
            else if (what === "scan") { if (!r.enabled) { fails.push(`${r.value}: disabled`); continue; } const res = await api("/scan", { method: "POST", body: { target_id: r.id, mode: "full" } }); if (!res.ok) { fails.push(`${r.value}: ${res.message || "not started"}`); continue; } }
            ok++;
          } catch (e) { fails.push(`${r.value}: ${e.message}`); }
        }
        const verb = { delete: "deleted", enable: "enabled", disable: "disabled", scan: "scan started" }[what];
        toast(`${plural(ok, "seed")} ${verb}${fails.length ? ` · ${fails.length} not: ${fails[0]}${fails.length > 1 ? " …" : ""}` : ""}`, !!fails.length && !ok);
        if (what === "delete") picked.forEach((r) => sel.delete(r.id));
        if (what === "scan" && ok && typeof pollStatus === "function") pollStatus();
        r7assets(v);
      };
      $("#sel-all", v).onchange = (e) => { shown().forEach((r) => e.target.checked ? sel.add(r.id) : sel.delete(r.id)); paint(); };
      $("#sf-q", v).oninput = (e) => { F.q = e.target.value.trim(); paint(); };
      [["#sf-type", "type"], ["#sf-prefix", "prefix"], ["#sf-status", "status"], ["#sf-src", "src"]].forEach(([id, k]) => { $(id, v).onchange = (e) => { F[k] = e.target.value; paint(); }; });
      $("#sf-clear", v).onclick = () => { Object.assign(F, { q: "", type: "", prefix: "", status: "", src: "" }); r7assets(v); };
      v.querySelectorAll("[data-asset-tab]").forEach((b) => b.onclick = () => { state.r7asTab = b.dataset.assetTab; r7assets(v); });
      v.querySelectorAll("[data-seed-scope]").forEach((b) => b.onclick = () => { state.r7seedScope = b.dataset.seedScope; r7assets(v); });
      $("#seed-add", v).onclick = () => openAddSeedsModal(() => { state.r7asTab = "seeds"; r7assets(v); }, scope);
      $("#seed-export", v).onclick = () => { const rows = shown(); qsDownload(`${scope}_seeds.csv`, qsCsv([["Seed", "Type", "Status", "Owner / LOB", "ASN", "Live hosts", "Open ports", "Repeat hours", "Last scan"], ...rows.map((r) => [r.value, typeOf(r), r.enabled ? "enabled" : "disabled", r.owner || "", r.asns || "", r.hosts_up || 0, r.open_ports || 0, r.schedule_minutes ? r.schedule_minutes / 60 : "", r.last_scan_at || ""])])); toast(`Exported ${plural(rows.length, scope + " seed")}`); };
      paint();
      return;
    }
    if (typeof window.exAssets === "function") return window.exAssets(v);   // explorer.js: server-side search, facets and paging
    const COLS = 15;
    st.selected = st.selected || [];
    st.colFilters = st.colFilters || {};
    const distinct = (rows, f) => [...new Set(rows.map(f).map((x) => (x == null ? "" : String(x).trim())).filter(Boolean))].sort((a, b) => a.localeCompare(b));

    /* Column facets. Each returns one clean value per row so the funnel menu reads as data, not as the
       concatenation of a stacked cell: Asset = IP only, Open ports = comma-separated ports, Findings =
       "1,203 total · 2 critical · 76 high". */
    const portNums = (r) => [...new Set((r.ports || []).map((p) => +p.port).filter((n) => Number.isFinite(n)))].sort((a, b) => a - b);
    const orgOf = (r) => r.org || (r.asset && r.asset.lobs) || "—";
    const osLabel = (r) => String(r.os_guess || (r.asset && r.asset.os) || "").trim() || "—";
    const nessusLabel = (r) => { const s = typeof r.nessus_status === "object" && r.nessus_status ? (r.nessus_status.status || r.nessus_status.state) : r.nessus_status; return String(s || "Unknown").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()); };
    const findingsLabel = (r) => { const parts = []; if (r.vulns) parts.push(`${fmt(r.vulns)} total`); if (r.vulns_critical) parts.push(`${fmt(r.vulns_critical)} critical`); if (r.vulns_high) parts.push(`${fmt(r.vulns_high)} high`); return parts.join(" · ") || "None"; };
    const riskBand = (r) => { const n = r.risk || 0; return n >= 80 ? "Critical" : n >= 40 ? "High" : n > 0 ? "Medium" : "None"; };
    const AF = {
      ip: ["Asset", (r) => r.ip || "—"],
      type: ["Type", () => "IP address"],
      ipver: ["IP version", (r) => (r.ip || "").includes(":") ? "IPv6" : "IPv4"],
      network: ["Network", (r) => r.netname || "—"],
      asn: ["ASN", (r) => r.asn || "—"],
      public: ["Public?", (r) => isPublicIp(r.ip) ? "True" : "False"],
      cloud: ["Cloud provider", (r) => cloudOf(orgOf(r)) || "—"],
      owner: ["Owner / Org", orgOf],
      os: ["Operating System", osLabel],
      // one facet value per port, so selecting "22" returns every asset listening on 22
      ports: ["Open ports", (r) => { const l = portNums(r); return l.length ? l.map(String) : ["—"]; }],
      nessus: ["Nessus scan", nessusLabel],
      findings: ["Findings", findingsLabel],
      risk: ["Risk", riskBand],
      last: ["Last seen", (r) => dshort(r.last_seen)],
    };
    const activeFacets = () => Object.entries(st.colFilters).filter(([k, vals]) => vals && vals.length && AF[k]);
    const facetVals = (r, k) => { const v = AF[k][1](r); return (Array.isArray(v) ? v : [v]).map((x) => (x == null ? "" : String(x).trim())).filter(Boolean); };
    // a row passes when it matches any selected value of each active column (ports are multi-valued: 22, 80, 443)
    const passesFacets = (r) => activeFacets().every(([k, vals]) => { const own = facetVals(r, k); return vals.some((v) => own.includes(v)); });
    const anyFilter = () => !!(st.q || st.watched || st.critical || st.newports || activeFacets().length);
    const fh = (key, label, cls) => { const on = activeFacets().some(([k]) => k === key); return `<th class="${cls} py-3 font-semibold whitespace-nowrap"><span class="inline-flex items-center gap-1">${label}<button type="button" data-afilter="${key}" title="Filter by ${esc(label)}" class="inline-grid place-items-center size-5 rounded align-middle ${on ? "text-accent bg-accent/10" : "text-muted hover:text-accent hover:bg-surface2"}">${ph("funnel-simple", "text-[12px]")}</button></span></th>`; };

    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex gap-1 border-b border-[#e4e6eb]"><button data-asset-tab="assets" class="r7tab on shrink-0">Assets</button><button data-asset-tab="seeds" class="r7tab shrink-0">Seeds</button></div>
      <div class="flex items-end justify-between gap-3">
        <div><div class="text-[22px] font-semibold tracking-tight">Assets</div>
          <div class="text-[12px] text-muted uppercase tracking-wide mt-0.5"><span id="as-total">—</span> assets in the unified model</div></div>
        <div class="flex items-center gap-2">
          <button id="as-scan" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]">${ph("play", "text-[13px]")}Scan surface</button>
          <button id="as-nessus" ${st.selected.length ? "" : "disabled"} class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed">${ph("shield-check", "text-[14px]")}Nessus for selected${st.selected.length ? ` (${st.selected.length})` : ""}</button>
          <button id="as-wf" ${st.selected.length ? "" : "disabled"} class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed">${ph("flow-arrow", "text-[14px]")}Run workflow ${ph("caret-down", "text-[11px]")}</button></div></div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="as-q" value="${esc(st.q)}" placeholder="Search IP, hostname, ASN or org" class="h-9 w-[290px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div>
        ${st.scope ? `<span class="inline-flex items-center gap-1.5 h-8 px-3 rounded-[14px] text-[12.5px] bg-[#e8ebf0] text-[#3c4048]">${ph("crosshair", "text-[13px]")}Scoped to ${esc(decodeURIComponent(st.scope.split("=")[1] || ""))}<button id="as-scope-x" class="ml-0.5 cursor-pointer hover:text-crit">×</button></span>` : ""}
        <button id="as-watch" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${st.watched ? "bg-[#fff4d6] border-[#e6c15a] text-[#7a5a00]" : "border-border text-fg2 hover:border-borderStrong"}">${ph(st.watched ? "star-fill" : "star", "text-[13px]")}Watchlist</button>
        <button id="as-crit" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${st.critical ? "bg-[#fbe9e1] border-[#e3a48f] text-[#8a2d16]" : "border-border text-fg2 hover:border-borderStrong"}">${ph("warning-octagon", "text-[13px]")}Critical only</button>
        <button id="as-newp" class="h-8 px-3 rounded-[14px] border text-[12.5px] inline-flex items-center gap-1.5 transition-colors ${st.newports ? "bg-[#e7ecfe] border-[#a9bcf2] text-[#1d3fa8]" : "border-border text-fg2 hover:border-borderStrong"}">${ph("clock-counter-clockwise", "text-[13px]")}New ports · 7d</button>
        ${activeFacets().length ? `<button id="as-clearf" class="h-8 px-3 rounded-[14px] border border-accent/30 bg-accent/10 text-[12.5px] text-accent inline-flex items-center gap-1.5">${ph("funnel-simple", "text-[13px]")}Clear ${plural(activeFacets().length, "column filter")}</button>` : ""}
        <span class="ml-auto text-[12px] text-muted">Search, or use the funnel on a column heading</span></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" class="text-[13px] w-full min-w-[1440px]">
        <thead><tr class="border-b border-border text-left text-fg2">
          <th class="pl-5 pr-2 py-3"><input id="as-select-page" type="checkbox" aria-label="Select page assets"/></th>
          ${fh("ip", "Asset", "pl-5 pr-2")}
          ${fh("type", "Type", "px-2")}
          ${fh("ipver", "IP version", "px-2")}
          ${fh("network", "Network", "px-2")}
          ${fh("asn", "ASN", "px-2")}
          ${fh("public", "Public?", "px-2")}
          ${fh("cloud", "Cloud provider", "px-2")}
          ${fh("owner", "Owner / Org", "px-2")}
          ${fh("os", "Operating System", "px-2")}
          ${fh("ports", "Open ports", "px-2")}
          ${fh("nessus", "Nessus scan", "px-2")}
          ${fh("findings", "Findings", "px-2")}
          ${fh("risk", "Risk", "px-2")}
          ${fh("last", "Last seen", "pl-2 pr-5")}</tr></thead>
        <tbody id="as-body"></tbody></table></div>
        <div id="as-pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;

    const skelBar = (w) => `<span class="inline-block h-3 ${w} rounded bg-surface2 animate-pulse align-middle"></span>`;
    const skeleton = () => { $("#as-body", v).innerHTML = Array.from({ length: 8 }).map(() => `<tr class="border-b border-border/50 last:border-0">
      <td class="pl-5 pr-2 py-3.5">${skelBar("w-4")}</td><td class="pl-5 pr-2 py-3.5">${skelBar("w-40")}<div class="mt-1.5">${skelBar("w-24")}</div></td>
      <td class="px-2 py-3.5">${skelBar("w-32")}</td><td class="px-2 py-3.5">${skelBar("w-28")}</td>
      <td class="px-2 py-3.5">${skelBar("w-10")}</td><td class="px-2 py-3.5">${skelBar("w-8")}</td>
      <td class="px-2 py-3.5">${skelBar("w-14 rounded-full")}</td><td class="pl-2 pr-5 py-3.5">${skelBar("w-20")}</td></tr>`).join(""); };

    const rowTr = (r) => {
      const ip = r.ip || "";
      const a = r.asset || {};
      const sub = r.hostname || a.name || "";
      const ports = r.ports || [];
      const portAll = portNums(r);
      const portShow = portAll.slice(0, 6).join(", ") + (portAll.length > 6 ? ` +${portAll.length - 6}` : "");
      const org = r.org || a.lobs || "—";
      const meta = [r.country, a.lobs].filter(Boolean).join(" · ");
      const findings = r.vulns || 0;
      return `<tr data-host="${esc(ip)}" class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer align-top">
        <td class="pl-5 pr-2 py-3.5"><input data-select-ip="${esc(ip)}" type="checkbox" ${st.selected.includes(ip) ? "checked" : ""} aria-label="Select ${esc(ip)}"/></td>
        <td class="pl-5 pr-2 py-3.5" data-fv="${esc(ip)}"><div class="flex items-start gap-1.5"><button data-watch="${esc(ip)}" class="shrink-0 mt-0.5 ${r.watched ? "text-[#d29a00]" : "text-muted hover:text-[#d29a00]"} transition-colors" title="${r.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${r.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(r.watched ? "star-fill" : "star", "text-[15px]")}</button><div class="min-w-0">${ipLink(ip)}${sub ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]">· ${esc(sub)}</div>` : ""}</div></div></td>
        <td class="px-2 py-3.5 text-fg2">IP address</td>
        <td class="px-2 py-3.5 text-fg2">${r.ip.includes(":") ? "IPv6" : "IPv4"}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc(r.netname || '')}">${esc(r.netname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5">${r7boolPill(isPublicIp(ip))}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[140px]">${esc(cloudOf(org) || "—")}</span></td>
        <td class="px-2 py-3.5"><div class="text-fg2 truncate max-w-[220px]" title="${esc(org)}">${esc(org)}</div>${meta ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(meta)}">${esc(meta)}</div>` : ""}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[190px]">${osCell({ ...r, os: a.os })}</span></td>
        <td class="px-2 py-3.5" data-fv="${esc(portAll.join(", ") || "—")}"><span class="tnum text-fg">${fmt(r.open_ports || portAll.length || 0)}</span>${portShow ? `<span class="text-[11.5px] text-muted font-mono"> · ${esc(portShow)}</span>` : ""}</td>
        <td class="px-2 py-3.5">${r7nessusPill(r.nessus_status)}</td>
        <td class="px-2 py-3.5" data-fv="${esc(findingsLabel(r))}"><span class="tnum ${findings ? "text-crit font-medium" : "text-muted"}">${fmt(findings)}</span>${r.vulns_critical ? `<span class="text-[11px] text-crit font-medium"> · ${fmt(r.vulns_critical)} critical</span>` : ""}${r.vulns_high ? `<span class="text-[11px] text-serious"> · ${fmt(r.vulns_high)} high</span>` : ""}</td>
        <td class="px-2 py-3.5">${riskPill(r.risk || 0)}${r.critical_ports ? `<div class="text-[10.5px] text-crit mt-0.5">${plural(r.critical_ports, "critical port")}</div>` : ""}</td>
        <td class="pl-2 pr-5 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.last_seen)}${r.new_ports_7d ? `<div class="text-[10.5px] text-accent mt-0.5">${plural(r.new_ports_7d, "new port")} · 7d</div>` : ""}${r.last_change_at ? `<div class="text-[10.5px] text-muted mt-0.5">changed ${rel(r.last_change_at)}</div>` : ""}</td></tr>`;
    };

    v.querySelectorAll("[data-asset-tab]").forEach((b) => b.onclick = () => { state.r7asTab = b.dataset.assetTab; r7assets(v); });

    /* Funnel menu for one column. Options come from the facet accessors above, so ports are offered as a
       comma-separated list and Asset as the bare IP — never as one mashed-together display string. */
    const openAssetFilter = (anchor, key) => {
      if (!AF[key]) return;
      const label = AF[key][0], valOf = AF[key][1];
      const values = [...new Set((st._rows || []).flatMap((r) => { const v = valOf(r); return Array.isArray(v) ? v : [v]; }).map((v) => (v == null ? "" : String(v).trim())).filter(Boolean))]
        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }));
      const sel = st.colFilters[key] || [];
      const opts = values.map((val) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-cv value="${esc(val)}" ${sel.includes(val) ? "checked" : ""}/><span class="truncate" title="${esc(val)}">${esc(val)}</span></label>`).join("");
      const pop = qsMenu(anchor, `<div class="px-2 pt-2 pb-1 text-[11px] text-muted">Filter ${esc(label)}</div><div class="flex gap-3 px-2 py-1 text-[11px]"><button type="button" data-ca class="text-accent">Select all</button><button type="button" data-cn class="text-muted">Clear</button></div><div class="max-h-64 overflow-y-auto">${opts || '<div class="px-2 py-2 text-muted">No values available</div>'}</div><div class="border-t border-border mt-1 pt-1 flex justify-end"><button type="button" data-cd class="btn btn-accent h-8 px-3 text-[12px]">Apply</button></div>`);
      pop.querySelector("[data-ca]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => { x.checked = true; });
      pop.querySelector("[data-cn]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => { x.checked = false; });
      pop.querySelector("[data-cd]").onclick = () => {
        const checked = [...pop.querySelectorAll("[data-cv]:checked")].map((x) => x.value);
        if (!checked.length || checked.length === values.length) delete st.colFilters[key]; else st.colFilters[key] = checked;
        st.page = 1; pop.remove(); r7assets(v);
      };
    };
    v.querySelectorAll("[data-afilter]").forEach((b) => b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openAssetFilter(b, b.dataset.afilter); });
    const clearFacets = $("#as-clearf", v); if (clearFacets) clearFacets.onclick = () => { st.colFilters = {}; st.page = 1; r7assets(v); };

    const draw = (rows) => {
      const total = rows.length, pages = Math.max(1, Math.ceil(total / st.size));
      const serverTotal = Math.max(total, st._total || 0);
      st.page = Math.min(Math.max(1, st.page), pages);
      const from = (st.page - 1) * st.size, slice = rows.slice(from, from + st.size), to = Math.min(total, from + st.size);
      $("#as-total", v).textContent = fmt(serverTotal);
      $("#as-body", v).innerHTML = slice.length ? slice.map(rowTr).join("")
        : emptyRow(COLS, anyFilter() ? "No assets match these filters." : "No internal assets yet — run a scan to populate the unified model.", anyFilter() ? null : ["Run a scan", "#dashboard"]);
      $("#as-pager", v).innerHTML = `<span class="tnum">${total ? fmt(from + 1) : 0}–${fmt(to)} of ${fmt(total)}${serverTotal > total ? ` (loaded ${fmt(total)} of ${fmt(serverTotal)})` : ""}</span><div class="flex items-center gap-2"><button id="as-prev" ${st.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${fmt(st.page)} of ${fmt(pages)}</span><button id="as-next" ${to >= total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#as-prev", v).onclick = () => { if (st.page > 1) { st.page--; draw(rows); } };
      $("#as-next", v).onclick = () => { if (st.page < pages) { st.page++; draw(rows); } };
      // The whole row opens the asset, matching the vulnerability table's row interaction. Controls inside the row
      // (watch star, checkbox, links) keep their own behaviour.
      v.querySelectorAll("#as-body tr[data-host]").forEach((tr) => tr.onclick = (e) => {
        if (e.target.closest("button,a,input,select,label")) return;
        if (typeof openAssetPanel === "function") { e.stopPropagation(); openAssetPanel(tr.dataset.host); } else if (typeof openHost === "function") openHost(tr.dataset.host);
      });
      const updateNessus = () => { const w = $("#as-wf", v); if (w) w.disabled = !st.selected.length; const b = $("#as-nessus", v); if (b) { b.disabled = !st.selected.length; b.innerHTML = `${ph("shield-check", "text-[14px]")}Nessus for selected${st.selected.length ? ` (${st.selected.length})` : ""}`; } };
      v.querySelectorAll("[data-select-ip]").forEach((cb) => { cb.onclick = (e) => e.stopPropagation(); cb.onchange = (e) => { e.stopPropagation(); st.selected = e.target.checked ? [...new Set([...st.selected, e.target.dataset.selectIp])] : st.selected.filter((ip) => ip !== e.target.dataset.selectIp); updateNessus(); }; });
      v.querySelectorAll("[data-watch]").forEach((b) => b.onclick = async (e) => {
        e.preventDefault(); e.stopPropagation(); b.disabled = true;
        const on = !(rows.find((r) => r.ip === b.dataset.watch) || {}).watched;
        try { await api(`/hosts/${encodeURIComponent(b.dataset.watch)}/watch`, { method: "PUT", body: { watched: on } }); toast(on ? "Added to watchlist" : "Removed from watchlist"); load(); }
        catch (err) { toast(err.message, true); b.disabled = false; }
      });
      const pageSelect = $("#as-select-page", v);
      if (pageSelect) { pageSelect.checked = slice.length > 0 && slice.every((r) => st.selected.includes(r.ip)); pageSelect.onchange = () => { const ips = slice.map((r) => r.ip); st.selected = pageSelect.checked ? [...new Set([...st.selected, ...ips])] : st.selected.filter((ip) => !ips.includes(ip)); draw(rows); }; }
      updateNessus();   // "select page" changed the bulk buttons but draw() used to leave them stale
    };

    let loadSeq = 0;
    const load = async () => {
      const seq = ++loadSeq;
      skeleton();
      const qs = new URLSearchParams({ size: 500 });
      if (st.q) qs.set("q", st.q);
      if (st.watched) qs.set("watched", "1");
      if (st.critical) qs.set("critical", "1");
      if (st.newports) qs.set("new_ports", "1");
      if (st.scope) st.scope.split("&").forEach((kv) => { const [k, val] = kv.split("="); if (k) qs.set(k, decodeURIComponent(val || "")); });
      let d; try { d = await api("/hosts?" + qs); } catch (e) { const b = $("#as-body", v); if (b) b.innerHTML = emptyRow(COLS, e.message || "Could not load assets."); return; }
      if (seq !== loadSeq || !$("#as-total", v)) return;   // stale response, or the user navigated away mid-fetch
      st._rows = d.rows || [];
      st._total = d.total || st._rows.length;
      draw(st._rows.filter(passesFacets));
    };

    let timer;
    $("#as-q", v).oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { st.q = e.target.value.trim(); st.page = 1; load(); }, 280); };
    $("#as-watch", v).onclick = () => { st.watched = !st.watched; st.page = 1; r7assets(v); };
    $("#as-crit", v).onclick = () => { st.critical = !st.critical; st.page = 1; r7assets(v); };
    $("#as-newp", v).onclick = () => { st.newports = !st.newports; st.page = 1; r7assets(v); };
    const sx = $("#as-scope-x", v); if (sx) sx.onclick = () => { st.scope = ""; st.page = 1; history.replaceState(null, "", location.pathname + location.search + "#assets"); r7assets(v); };
    const kick = async (mode, label) => {
      try { const r = await api("/scan", { method: "POST", body: { mode } }); toast(r.ok ? `${label} started` : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); }
      catch (e) { toast(e.message, true); }
    };
    $("#as-scan", v).onclick = () => kick("full", "Surface scan");
    $("#as-wf", v).onclick = (e) => {
      e.stopPropagation();
      if (!st.selected.length) { toast("Select one or more assets first", true); return; }
      const ips = [...st.selected];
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
      if (!st.selected.length) { toast("Select one or more assets first", true); return; }
      try { const r = await api("/scan", { method: "POST", body: { mode: "nessus", ips: st.selected } }); toast(r.ok ? `Nessus scan started for ${st.selected.length} selected assets` : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); }
      catch (e) { toast(e.message, true); }
    };
    await load();
  }

  /* ---------------------------------------------------------------- 2.4 Identities — only what reconnaissance actually collected (no directory / AD / agent source) ---------------------------------------------------------------- */
  const R7_PRIV_LOCAL = ["root", "admin", "administrator", "postmaster", "webmaster", "hostmaster", "abuse", "sysadmin", "devops", "security"];

  async function r7identityRows() {
    const d = await api("/identities").catch(() => ({ rows: [] }));
    return (d.rows || []).map((r) => {
      const priv = !!r.privileged || R7_PRIV_LOCAL.includes(String(r.name || "").split("@")[0].toLowerCase());
      return { name: r.name, type: r.type || "Email address", src: r.source || "—", scope: r.target || "",
        ip: r.ip || "", adm: priv, first: r.first_seen, last: r.last_seen,
        _s: [r.name, r.type, r.source, priv ? "privileged" : "standard"].join(" ").toLowerCase() };
    });
  }

  async function r7identities(v) {
    const rows = await r7identityRows();
    await qpage(v, "qids", "All Identities", "IDENTITY",
      ["Name", "Type", "Source", "Access", "Target", "First Seen", "Last Seen"], "Name",
      r7local(rows),
      (r) => { const rk = qreg("identity", r.name, r); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5">${r7link(r.name, `data-qkind="identity" data-qrow="${esc(rk)}"`)}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.type)}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.src)}</td>
        <td class="px-2 py-3.5">${r.adm ? `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[12px] font-medium" style="background:#fbe9e1;color:#b3261e" title="Privileged role read from the address itself — no directory source confirms it">Privileged role</span>` : `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[12px] font-medium" style="background:#e8ebf0;color:#3c4048">Standard</span>`}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.scope || "—")}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(r.first)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(r.last)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("IDENTITY", r.ip || r.name, !r.ip)}</td></tr>`; },
      "No identities yet. Identities come from e-mail addresses found by OSINT on a domain seed, e-mail addresses printed on web pages a scan reaches, and breach data you import under Import Feeds. Add a domain seed to start.");
  }

  /* ---------------------------------------------------------------- 2.6 Certificates ---------------------------------------------------------------- */
  function r7certList(raw, ip, port, first, last) {
    const t = jparse(raw, null); if (!t || typeof t !== "object") return null;
    if (!Object.keys(t).length) return null;
    const subj = String(t.subject || "");
    const cn = subj.includes("=") ? subj.split("=").slice(1).join("=") : subj;
    const exp = t.expires || (t.not_valid_after || null);
    // days left from the expiry date against today (floor, like the Certificates page); the scan-time days_left only
    // when no date is stored — reading it first froze the countdown at the day of the scan
    const expMs = exp ? tsDate(exp).getTime() : NaN;
    const dl = !isNaN(expMs) ? Math.floor((expMs - Date.now()) / 864e5) : (t.days_left != null ? t.days_left : null);
    const key = ip + ":" + port;
    return {
      key, ip, port,
      name: `${ip}-tcp-${port}`,
      cn: cn || `CN=${ip}`,
      issuer: t.self_signed ? "Self-signed" : (t.issuer || "Unknown issuer"),
      expires: exp, days: dl,
      serial: t.serial || "—",
      ksize: t.key || "—",
      sig: t.sig_algo ? String(t.sig_algo).toUpperCase().replace(/-with-/i, " with ") : "—",
      proto: (t.protocols || [])[0] || (t.tls_version ? String(t.tls_version).toUpperCase() : "—"),
      wild: String(cn).startsWith("*"),
      first, last, grade: t.grade || "",
    };
  }

  async function r7certificates(v) {
    const rq = state.routeQuery || {};
    state.qcertsFilter = rq.ips ? { ips: rq.ips, domain: rq.domain || "" } : null;
    const [wb, pr] = await Promise.all([api("/web?size=500").catch(() => ({ rows: [] })), api("/ports?state=open&size=500").catch(() => ({ rows: [] }))]);
    const by = {};
    (wb.rows || []).forEach((r) => { const c = r7certList(r.tls, r.ip, r.port, r.first_seen, r.last_seen); if (c && !by[c.key]) { c.asn = r.asn; by[c.key] = c; } });
    (pr.rows || []).forEach((r) => { const c = r7certList(r.tls, r.ip, r.port, r.first_seen, r.last_seen); if (c && !by[c.key]) { c.asn = r.asn; by[c.key] = c; } });
    const rows = Object.values(by).filter((c) => !state.qcertsFilter?.ips || state.qcertsFilter.ips.split(",").includes(c.ip)).sort((a, b) => (a.days == null ? 9e9 : a.days) - (b.days == null ? 9e9 : b.days));
    rows.forEach((c) => { c._s = [c.name, c.cn, c.issuer, c.proto, c.sig, c.ksize, c.serial].join(" "); });
    await qpage(v, "qcerts", state.qcertsFilter?.domain ? `Certificates · ${state.qcertsFilter.domain}` : "All Certificates", "CERTIFICATE",
      ["Name", "Common Name", "Issuer", "ASN", "Expires", "Days Until Expiration", "Key Size", "Signature Algorithm", "Protocol", "Testing Status", r7qi("Severity"), "First Discovered", "Last Discovered"], "Name",
      r7local(rows),
      (c) => { const ck = qreg("cert", c.key, c); const sev = c.days == null ? "" : c.days < 0 ? "High" : c.days < 30 ? "Medium" : (/\bf\b|f$/i.test(String(c.grade)) ? "Medium" : ""); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5">${r7link(c.name, `data-qkind="cert" data-qrow="${esc(ck)}"`)}</td>
        <td class="px-2 py-3.5 text-fg2 break-all">${esc(c.cn)}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[260px]" title="${esc(c.issuer)}">${esc(c.issuer)}</span></td>
        <td class="px-2 py-3.5 font-mono">${esc(c.asn || "—")}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(c.expires)}</td>
        <td class="px-2 py-3.5 tnum ${c.days == null ? "text-fg2" : c.days < 0 ? "text-crit font-semibold" : c.days < 30 ? "text-serious" : "text-fg2"}" data-sv="${c.days == null ? 9e9 : c.days}">${c.days == null ? "—" : c.days < 0 ? "Expired" : c.days}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${esc(c.ksize)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${esc(c.sig)}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(c.proto)}</td>
        <td class="px-2 py-3.5">${c.days == null ? r7unknown : r7notRev}</td>
        <td class="px-2 py-3.5">${r7sev(sev)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(c.first)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(c.last)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("CERTIFICATE", c.ip)}</td></tr>`; },
      "No SSL certificates yet. A certificate is read from every HTTPS service a full scan reaches. Run a full scan on a seed that exposes port 443 or another TLS service to start.");
  }

  /* ---------------------------------------------------------------- 2.7 Domains ---------------------------------------------------------------- */
  const r7isAddr = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(v || "")) || String(v || "").includes(":");
  /* Special-use suffixes (RFC 6761 / RFC 8375) are never delegated, so a name ending in one is a
     local hostname, not a registered domain — the label is read from the name itself. */
  const r7specialUse = (labels) => ["internal", "local", "localhost", "test", "example", "invalid", "localdomain"].includes(String(labels[labels.length - 1] || "").toLowerCase());
  function r7domType(name) {
    const clean = String(name || "").replace(/\/.*$/, "");
    if (/^[0-9.]+$/.test(clean) || clean.includes(":")) return "Top-Level Domain";
    const labels = clean.split(".").filter(Boolean);
    if (r7specialUse(labels)) return "Local hostname";
    return labels.length >= 3 ? "Subdomain" : "Top-Level Domain";
  }

  async function r7domains(v) {
    const [dm, sd, hs, nm] = await Promise.all([
      api("/domains").catch(() => ({ rows: [], total: 0 })),
      api("/subdomains").catch(() => ({ rows: [] })),
      api("/hosts?size=500").catch(() => ({ rows: [] })),
      // every named live host — /hosts above is a 500-row sample, which listed a third of the names the tiles count
      api("/domains/names").catch(() => null),
    ]);
    if (nm && nm.rows) { const have = new Set((hs.rows || []).map((x) => x.ip)); hs.rows = [...(hs.rows || []), ...nm.rows.filter((h) => !have.has(h.ip))]; }
    const ipsByTarget = {}, asnByIp = {};
    (hs.rows || []).forEach((h) => { const k = h.target_id; (ipsByTarget[k] = ipsByTarget[k] || []).push(h.ip); asnByIp[h.ip] = h.asn || ""; });
    const asnsFor = (ips) => [...new Set((ips || []).map((ip) => asnByIp[ip]).filter(Boolean))].join(", ") || "—";
    const ipList = (ips) => { const a = (ips || []).filter(Boolean); return { txt: a.slice(0, 2).join(", ") + (a.length > 2 ? ` +${a.length - 2}` : "") || "—", first: a[0] || "" }; };
    const rows = [];
    (dm.rows || []).forEach((r) => {
      // the API resolves a domain from its linked hosts, its sub-domain addresses and any host whose hostname
      // belongs to it — use that list first so a domain seed and the IP seed that resolves to it agree.
      const resolved = (r.ips_list && r.ips_list.length) ? r.ips_list : String(r.ips || "").split(/,\s*/).filter(Boolean);
      const all = resolved.length ? resolved : (ipsByTarget[r.id] || []);
      const l = ipList(all);
      const hostLike = /[a-z]/i.test(String(r.value)) && !/^[0-9.:]+$/.test(String(r.value).replace(/\/.*$/, ""));
      if (!hostLike) return;   // a CIDR / bare-IP seed is a network target, not a domain — don't list it as one
      rows.push({
        name: r.value, type: r7domType(r.value), reg: r.registrar || "—", expiry: r.expiry || "",
        org: r.label || r.value, ips: l.txt, ipsFull: all.join(", "), asn: asnsFor(all), ip: l.first,
        active: l.txt !== "—", registered: true,
        first: r.created_at, last: r.last_scan_at,
        _s: [r.value, r.label, r.kind, "Domain", r.registrar || ""].join(" "),
      });
    });
    (sd.rows || []).forEach((r) => {
      const raw = jparse(r.ips, []) || [];
      const ips = (Array.isArray(raw) ? raw : [raw]).filter(Boolean);
      const l = ipList(ips);
      rows.push({
        name: r.host, type: r7domType(r.host), reg: "—", org: r.target || (String(r.host).split(".").slice(-2).join(".")),
        ips: l.txt, ipsFull: ips.join(", "), asn: asnsFor(ips), ip: l.first || r.host,
        active: ips.length > 0,
        first: r.first_seen, last: r.last_seen,
        _s: [r.host, r.source || "", "Subdomain"].join(" "),
      });
    });
    (hs.rows || []).forEach((h) => {
      if (!h.hostname) return;
      if (rows.some((x) => x.name === h.hostname)) return;
      const l = ipList([h.ip]);
      rows.push({ name: h.hostname, type: r7domType(h.hostname), reg: "—", org: h.org || h.asn_holder || "—", ips: l.txt, ipsFull: h.ip, asn: h.asn || "—", ip: h.ip, active: !!h.up, first: h.first_seen, last: h.last_seen, _s: h.hostname + " Subdomain" });
    });
    // a sub-domain row repeats the seed when both names are the same — merge them into one row with all addresses.
    const merged = new Map();
    rows.forEach((r) => {
      const k = String(r.name || "").toLowerCase(), prev = merged.get(k);
      if (!prev) { merged.set(k, r); return; }
      const ips = [...new Set([...(prev.ipsFull || "").split(/,\s*/), ...(r.ipsFull || "").split(/,\s*/)])].filter((x) => x && x !== "—");
      const l = ipList(ips);
      prev.ips = l.txt; prev.ipsFull = ips.join(", "); prev.active = prev.active || r.active;
      if (!prev.reg || prev.reg === "—") prev.reg = r.reg;
      if (!prev.org || prev.org === "—") prev.org = r.org;
      if (!prev.asn || prev.asn === "—") prev.asn = r.asn;
      if (!prev.ip) prev.ip = l.first;
      // keep the widest observed window, not whichever row happened to be inserted first
      if (r.first && (!prev.first || String(r.first) < String(prev.first))) prev.first = r.first;
      if (r.last && (!prev.last || String(r.last) > String(prev.last))) prev.last = r.last;
      prev._s = [prev.name, prev.type, prev.reg, prev.org, prev.ips, prev.asn, prev.ip, prev.active ? "active" : ""].join(" ");
    });
    const uniq = [...merged.values()];
    uniq.sort((a, b) => String(b.last || "").localeCompare(String(a.last || "")));
    rows.length = 0; rows.push(...uniq);
    await qpage(v, "qdoms", "All Domains", "DOMAIN",
      ["Name", "Type", "Registrar", "Organization", "IP Addresses", "ASN", "Testing Status", r7qi("Severity"), r7qi("Status"), "First Discovered", "Last Discovered"], "Name",
      r7local(rows),
      (r) => { const dk = qreg("domain", r.name, r); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5">${r7link(r.name, `data-qkind="domain" data-qrow="${esc(dk)}"`)}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.type)}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.reg)}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[260px]" title="${esc(r.org)}">${esc(r.org)}</span></td>
        <td class="px-2 py-3.5 font-mono text-[12.5px]"><span class="block truncate max-w-[260px]" title="${esc(r.ips)}">${esc(r.ips)}</span></td>
        <td class="px-2 py-3.5 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5">${r7notRev}</td>
        <td class="px-2 py-3.5">${r7unspec}</td>
        <td class="px-2 py-3.5">${r7status}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(r.first)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${r7date(r.last)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("DOMAIN", r.ip || r.name, !r7isAddr(r.ip))}</td></tr>`; },
      "No domains or subdomains yet — add a registered domain as a discovery seed.");
  }

  /* ---------------------------------------------------------------- shared table-card page renderer ---------------------------------------------------------------- */
  /* Client-side paginated table card with the spec §4.3 chrome.
     o = { key, qid, cols, rows(), row(r,i), title, ctrl, ph, empty, cta, size, after, refresh } */
  function r7cardTable(host, o) {
    if (!host) return () => { };
    const st = state[o.key] = Object.assign({ q: "", page: 1, size: o.size || 25 }, state[o.key] || {});
    const draw = () => {
      let all = [];
      try { all = o.rows() || []; } catch (e) { all = []; }
      const t = (st.q || "").trim().toLowerCase();
      const f = !t ? all : all.filter((r) => String(r._s || "").toLowerCase().includes(t));
      const total = f.length, pages = Math.max(1, Math.ceil(total / st.size));
      st.page = Math.min(Math.max(1, st.page), pages);
      const from = (st.page - 1) * st.size, slice = f.slice(from, from + st.size);
      const rowsHtml = slice.length ? slice.map((r, i) => o.row(r, from + i)).join("")
        : emptyRow(o.cols.length, st.q ? "Nothing matches that filter." : (o.empty || "No records to show."), o.cta);
      host.innerHTML = r7shell(
        (typeof o.title === "function" ? o.title(total) : o.title) || "",
        `${o.ctrl || ""}${r7tools(o.qid, st.q, o.ph)}`,
        o.cols, rowsHtml,
        r7foot(o.qid, total, total ? from + 1 : 0, Math.min(total, from + st.size), st.page, pages));
      r7wire(host, {
        qid: o.qid,
        onq: (val) => { st.q = val; st.page = 1; draw(); },
        refresh: () => (o.refresh ? o.refresh() : draw()),
        prev: () => { if (st.page > 1) { st.page--; draw(); } },
        next: () => { if (st.page < pages) { st.page++; draw(); } },
      });
      if (o.after) o.after(host);
    };
    draw();
    return draw;
  }

  /* Testing-status / review vocabulary pills — inventory §5.2, spec §3.3 (verbatim strings only) */
  const R7_STATUS_C = {
    "Approved": ["#1e7f4f", "#dcefe4"], "Rejected": ["#3c4048", "#e8ebf0"], "Not Approved": ["#b3261e", "#fbe9e1"],
    "Not Reviewed": ["#7a5a00", "#f9edcb"], "SaaS": ["#1f2a44", "#dce3f0"], "Unknown": ["#3c4048", "#e8ebf0"],
    "Running": ["#1e7f4f", "#dcefe4"], "Completed": ["#1e7f4f", "#dcefe4"], "Failed": ["#b3261e", "#fbe9e1"],
    "Stopped": ["#8a5a10", "#fdf3e3"], "Queued": ["#1f2a44", "#dce3f0"], "Active": ["#1e7f4f", "#dcefe4"], "Inactive": ["#3c4048", "#e8ebf0"],
  };
  const r7stPill = (s) => { const m = R7_STATUS_C[s] || R7_STATUS_C["Not Reviewed"]; return `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium whitespace-nowrap" style="background:${m[1]};color:${m[0]}">${esc(s)}</span>`; };
  const r7sev = (s) => s ? badge(s) : r7unspec;

  /* ---------------------------------------------------------------- 2.9 Vector Command — spec §9 ---------------------------------------------------------------- */
  async function r7vector(v) {
    const [ov, pt, pr] = await Promise.all([
      api("/overview").catch(() => ({})),
      api("/pentest").catch(() => ({ rows: [] })),
      api("/ports?state=open&size=500").catch(() => ({ rows: [] })),
    ]);
    if (viewStale(v)) return;
    const camps = pt.rows || [];
    const assets = (ov.assets && ov.assets.assets) || ov.hosts_up || 0;
    const validated = (pr.rows || []).length || ov.open_ports || 0;
    const paths = camps.reduce((a, c) => a + ((c.steps || []).filter((s) => s.status === "done").length), 0);
    const findings = camps.reduce((a, c) => a + (c.findings || 0), 0);
    const crit = (ov.vulns && ov.vulns.critical) || 0;
    const dayAgo = Date.now() - 864e5;
    const sameDay = camps.filter((c) => c.last_run_at && tsDate(c.last_run_at).getTime() >= dayAgo).length;
    const coverage = assets ? Math.max(6, Math.min(100, Math.round((Math.min(validated, assets * 6) / Math.max(1, assets * 6)) * 100))) : 0;
    const stat = (n, l, go) => `<button ${go ? `data-vgo="${go}"` : "disabled"} class="text-left ${go ? "group cursor-pointer" : "cursor-default"}"><div class="stat-indigo">${fmt(n)}</div><div class="text-[14px] text-[#3c4048] mt-1.5 inline-flex items-center gap-1 ${go ? "group-hover:text-accent" : ""} transition-colors">${l}${go ? ph("caret-right", "text-[11px]") : ""}</div></button>`;
    const kpis = `<div class="r7card px-5 py-5 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-y-5 gap-x-4">
      ${stat(assets, "Assets under continuous validation", "assets")}
      ${stat(validated, "Exposures validated", "qservices")}
      ${stat(paths, "Attack paths found", "")}
      ${stat(crit, "Critical findings", "vulns")}
      ${stat(sameDay, "Same-day findings", "")}
      ${stat(coverage + "%", "Coverage", "")}</div>`;
    const hist = (ov.scan_history || []).slice(0, 14).slice().reverse();
    const maxIp = Math.max(1, ...hist.map((s) => s.ips_up || 0), assets);
    const labels = hist.length ? hist.map((s) => dshort(s.started_at)) : ["—"];
    const covSeries = hist.length ? hist.map((s) => Math.round(((s.ips_up || 0) / maxIp) * 100)) : [0];
    const valSeries = hist.length ? hist.map((s) => s.ports_found || 0) : [0];
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="r7card px-5 py-4 flex flex-wrap items-center gap-3 justify-between border-b-0">
        <div><div class="text-[18px] font-semibold text-[#17181c]">Continuous Red Teaming (Vector Command)</div>
          <div class="text-[14px] text-[#6b7280] mt-1 max-w-[110ch] leading-snug">Persistent reconnaissance of your external attack surface, expert-vetted findings to drive prioritization, and goal-based validation of reachable attack paths.</div></div>
        <div class="flex items-center gap-2"><a href="#pentest" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("brain", "text-[14px]")}Open Campaigns</a>
          <button id="vc-new" class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("plus", "text-[15px]")}New validation</button></div></div>
      ${kpis}
      <div class="r7card p-5"><div class="flex items-center justify-between mb-4">
          <div class="text-[16px] font-semibold text-[#17181c]">Scope Coverage</div>
          <div class="text-[13px] text-[#6b7280] tnum">${hist.length ? `Last ${hist.length} validation windows` : "No validation windows recorded"}</div></div>
        <div class="relative" style="height:240px"><canvas id="r7-vcov"></canvas></div></div>
      <div id="vc-findings"></div></div>`;
    if (window.Chart) {
      chart("r7-vcov", "line", {
        labels, datasets: [
          { label: "Coverage %", data: covSeries, borderColor: r7PERI, backgroundColor: "rgba(90,103,216,.10)", fill: true, tension: .35, borderWidth: 2, pointRadius: 3, pointBackgroundColor: r7PERI, pointBorderWidth: 0 },
          { label: "Exposures validated", data: valSeries, borderColor: r7ORANGE, backgroundColor: "transparent", fill: false, tension: .35, borderWidth: 2, borderDash: [4, 3], pointRadius: 3, pointBackgroundColor: r7ORANGE, pointBorderWidth: 0 },
        ]
      }, {
        scales: {
          x: { ticks: { color: "#77828f", font: { size: 11, family: "Inter" } }, grid: { display: false }, border: { display: false } },
          y: { beginAtZero: true, ticks: { color: "#77828f", font: { size: 11, family: "Inter" }, callback: (val) => val + "%" }, grid: { color: "#eaeef4" }, border: { display: false } },
        },
        plugins: { legend: { position: "bottom", labels: { color: "#3f4b5a", boxWidth: 8, boxHeight: 8, usePointStyle: true, pointStyle: "circle", font: { size: 12, family: "Inter" }, padding: 16 } } },
      });
    }
    v.querySelectorAll("[data-vgo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.vgo; });
    $("#vc-new", v).onclick = () => {
      const techs = (pt.techniques || []).map((t) => `<option value="${esc(t.key)}">${esc(t.label)}</option>`).join("") || '<option value="web-injection">Web Injection</option>';
      const sample = ((pr.rows || [])[0] || {}).ip || "203.0.113.10";
      r7modal({ title: "New attack-path validation", icon: "brain", submitLabel: "Create campaign",
        body: `<div class="text-[12.5px] text-[#6b7280]">Launch a goal-based validation against a target. The campaign's steps run in the Campaigns console and feed findings back into this view.</div>
          <label class="block"><span class="text-[12px] text-[#3c4048]">Campaign name</span><input data-name class="${r7inp} mt-1.5" placeholder="e.g. Perimeter attack path" required/></label>
          <label class="block"><span class="text-[12px] text-[#3c4048]">Validation technique</span><select data-tech class="${r7inp} mt-1.5 cursor-pointer">${techs}</select></label>
          <label class="block"><span class="text-[12px] text-[#3c4048]">Target (IP or host)</span><input data-target class="${r7inp} mt-1.5" placeholder="${esc(sample)}"/></label>`,
        onSubmit: async (panel, close) => {
          const name = panel.querySelector("[data-name]").value.trim();
          if (!name) { toast("Campaign name is required.", true); return; }
          try {
            await api("/pentest", { method: "POST", body: { name, technique: panel.querySelector("[data-tech]").value, target: panel.querySelector("[data-target]").value.trim() } });
            close(); toast("Validation campaign created"); location.hash = "pentest";
          } catch (e) { toast(e.message, true); }
        } });
    };
    /* findings list — the §4.3 table card (no checkbox column) */
    const rows = [];
    camps.forEach((c) => rows.push({
      name: c.name || "Untitled campaign", type: "Red Team Finding",
      sev: (c.findings || 0) > 0 ? (c.technique === "web-injection" ? "high" : "medium") : "",
      status: c.status === "completed" ? "Approved" : c.status === "running" ? "Not Reviewed" : c.status === "stopped" ? "Not Approved" : "Not Reviewed",
      first: c.created_at, last: c.last_run_at || c.updated_at, ip: c.target || "", go: "pentest",
      _s: [c.name, c.technique, c.target, "Red Team Finding"].join(" "),
    }));
    (ov.top_risky || []).slice(0, 12).forEach((p) => rows.push({
      name: `${p.ip}-${p.proto}-${p.port}`, type: "Service",
      sev: p.risk >= 80 ? "critical" : p.risk >= 40 ? "high" : "", status: "Not Reviewed",
      first: null, last: r7scan(ov), ip: p.ip,
      _s: [p.ip, p.proto, p.port, p.service, "Service"].join(" "),
    }));
    r7cardTable($("#vc-findings", v), {
      key: "r7vec", qid: "vc-q", cols: [["Name", 1], ["Type", 1], ["Severity", 1, 1], ["Status", 1, 1], ["First Discovered", 1], ["Last Discovered", 1]],
      rows: () => rows, ph: "Search findings…", empty: "No red team findings yet — run a Vector Command campaign.",
      title: (n) => `${fmt(n)} Vector Command Findings`,
      row: (r) => r7tr(`
        <td class="pl-5 pr-2 py-3.5">${r7link(r.name, `data-vrow="${esc(r.go || "assetgraph")}" data-ip="${esc(r.ip)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${esc(r.type)}</td>
        <td class="px-2 py-3.5">${r7sev(r.sev)}</td>
        <td class="px-2 py-3.5">${r7stPill(r.status)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${r7date(r.first)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${r7date(r.last)}</td>`),
      after: (host) => host.querySelectorAll("[data-vrow]").forEach((a) => a.onclick = (e) => {
        e.preventDefault(); e.stopPropagation();
        if (a.dataset.vrow === "assetgraph") { state.agSel = a.dataset.ip || ""; location.hash = "assetgraph"; }
        else location.hash = a.dataset.vrow;
      }),
    });
  }

  /* ---------------------------------------------------------------- 2.10 Workspace — query console ---------------------------------------------------------------- */
  const R7_QUERIES = [
    { k: "ipaddress", label: "IP Addresses", q: "MATCH (m:IpAddress) return m.value, m.ip_version, m.network, m.public, m.first_seen order by m.last_seen desc" },
    { k: "networkservice", label: "Network Services", q: "MATCH (m:NetworkService) return m.ip, m.port, m.protocol, m.service, m.application_protocol, m.risk order by m.risk desc" },
    { k: "domain", label: "Domains", q: "MATCH (m:Domain) return m.value, m.registrar, m.active, m.first_seen order by m.last_seen desc" },
    { k: "certificate", label: "Certificates", q: "MATCH (m:Certificate) return m.subject_common_name, m.issuer, m.not_valid_after, m.days_until_expiration order by m.days_until_expiration asc" },
    { k: "machine", label: "Assets", q: "MATCH (m:Machine) return m.name, m.os_family, m.class, m.asset_type, m.last_seen order by m.last_seen desc" },
    { k: "identity", label: "Identities", q: "MATCH (m:Identity) return m.name, m.type, m.source, m.target, m.first_seen, m.last_seen order by m.last_seen desc" },
    { k: "user", label: "Users", q: "MATCH (m:Identity) return m.name, m.type, m.source, m.target order by m.name asc" },
  ];

  /* Query engine. MATCH (m:Label) loads that label's rows from the stored model, then the query's own
     RETURN / WHERE / ORDER BY / LIMIT are applied to them. A filter on a property the label does not carry
     is an error, not a silent no-op — the console never returns rows the query did not ask for. */
  const R7_WS_LAB = { IpAddress: "ipaddress", NetworkService: "networkservice", Domain: "domain", Certificate: "certificate", Machine: "machine", Identity: "identity", User: "identity" };

  async function r7wsVulnIndex() {
    const d = await api("/vulns?status=open&size=2000").catch(() => ({ rows: [] }));
    const byIp = {}, bySvc = {};
    const add = (m, k, v) => { const s = m[k] || (m[k] = { count: 0, max_cvss: 0, kev: false }); s.count++; s.max_cvss = Math.max(s.max_cvss, Number(v.cvss) || 0); s.kev = s.kev || !!v.kev; };
    (d.rows || []).forEach((v) => { if (!v.ip) return; add(byIp, v.ip, v); if (v.port != null) add(bySvc, v.ip + ":" + v.port, v); });
    return { byIp, bySvc };
  }
  const ageDays = (iso) => (!iso ? null : Math.max(0, Math.round((Date.now() - tsDate(iso).getTime()) / 864e5)));

  async function r7wsRows(key) {
    if (key === "identity") {
      const ids = await r7identityRows();
      return { total: ids.length, rows: ids.map((x) => ({ name: x.name, type: x.type, source: x.src, target: x.scope || "",
        privileged: !!x.adm, first_seen: x.first, last_seen: x.last, _r: x })) };
    }
    if (key === "machine") {
      const [d, vi] = await Promise.all([api("/hosts?size=500").catch(() => ({ rows: [], total: 0 })), r7wsVulnIndex()]);
      const rows = (d.rows || []).map((r) => { const a = r7assetRow(r), s = vi.byIp[a.ip] || { count: 0, max_cvss: 0, kev: false };
        return { name: a.name, ip: a.ip, os_family: r7osGuess(r), class: "Machine", asset_type: a.pub ? "Internet-facing host" : "Private-range host",
          network: a.network, public: a.pub, organization: a.org, risk: a.risk, open_ports: (r.ports || []).length || r.open_ports || 0,
          first_seen: r.first_seen, last_seen: a.last, seen_days: ageDays(r.first_seen), idle_days: ageDays(a.last),
          vuln_count: s.count, max_cvss: s.max_cvss, kev: s.kev, _r: r }; });
      return { total: d.total ?? rows.length, rows };
    }
    if (key === "ipaddress") {
      const [d, vi] = await Promise.all([api("/hosts?size=500").catch(() => ({ rows: [], total: 0 })), r7wsVulnIndex()]);
      const rows = (d.rows || []).map((r) => { const s = vi.byIp[r.ip] || { count: 0, max_cvss: 0, kev: false };
        return { value: r.ip, ip_version: String(r.ip).includes(":") ? "V6" : "V4", network: r.netname || "—", public: isPublicIp(r.ip),
          hostname: r.hostname || "", organization: r.org || r.asn_holder || "—", country: r.country || "", risk: r.risk || 0,
          first_seen: r.first_seen, last_seen: r.last_seen, seen_days: ageDays(r.first_seen), idle_days: ageDays(r.last_seen),
          vuln_count: s.count, max_cvss: s.max_cvss, kev: s.kev, _r: r }; });
      return { total: d.total ?? rows.length, rows };
    }
    if (key === "networkservice") {
      const [d, vi] = await Promise.all([api("/ports?state=open&size=500").catch(() => ({ rows: [], total: 0 })), r7wsVulnIndex()]);
      const rows = (d.rows || []).map((r) => { const s = vi.bySvc[r.ip + ":" + r.port] || { count: 0, max_cvss: 0, kev: false };
        return { ip: r.ip, port: r.port, protocol: r.proto || "tcp", service: r.service || "", application_protocol: r.http || "",
          product: [r.product, r.version].filter(Boolean).join(" ") || "", tls: !!r.tls, risk: r.risk || 0, evidence: r.evidence || "",
          first_seen: r.first_seen, last_seen: r.last_seen, seen_days: ageDays(r.first_seen), idle_days: ageDays(r.last_seen),
          vuln_count: r.findings || s.count, max_cvss: s.max_cvss, kev: s.kev, _r: r }; });
      return { total: d.total ?? rows.length, rows };
    }
    if (key === "domain") {
      const [dm, sd, hs] = await Promise.all([api("/domains").catch(() => ({ rows: [] })), api("/subdomains").catch(() => ({ rows: [] })), api("/hosts?size=500").catch(() => ({ rows: [] }))]);
      const rows = [...(dm.rows || []).map((r) => ({ value: r.value, type: r7domType(r.value), registrar: r.registrar || "", active: (r.hosts || 0) > 0,
          subdomains: r.subdomains || 0, expiry: r.expiry || "", first_seen: r.created_at, last_seen: r.last_scan_at || "", _r: r })),
        ...(sd.rows || []).map((r) => ({ value: r.host, type: r7domType(r.host), registrar: "", active: (jparse(r.ips, []) || []).length > 0,
          subdomains: 0, expiry: "", first_seen: r.first_seen, last_seen: r.last_seen, _r: r }))];
      // hostnames seen on assets are listed on the Domains page, so :Domain must expose the same set of names
      (hs.rows || []).forEach((h) => {
        if (!h.hostname || rows.some((x) => x.value === h.hostname)) return;
        rows.push({ value: h.hostname, type: r7domType(h.hostname), registrar: "", active: !!h.up, subdomains: 0, expiry: "", first_seen: h.first_seen, last_seen: h.last_seen, _r: h });
      });
      return { total: rows.length, rows };
    }
    const [wb, pr] = await Promise.all([api("/web?size=500").catch(() => ({ rows: [] })), api("/ports?state=open&size=500").catch(() => ({ rows: [] }))]);
    const seen = {}, rows = [];
    [...(wb.rows || []), ...(pr.rows || [])].forEach((r) => {
      const c = r7certList(r.tls, r.ip, r.port, r.first_seen, r.last_seen);
      if (!c || seen[c.key]) return; seen[c.key] = 1;
      rows.push({ name: c.name, ip: c.ip, port: c.port, subject_common_name: c.cn, issuer: c.issuer,
        not_valid_after: c.expires || "", days_until_expiration: c.days == null ? null : c.days,
        key_size: c.ksize, signature_algorithm: c.sig, protocol: c.proto, wildcard: c.wild,
        first_seen: c.first, last_seen: c.last, _r: c });
    });
    return { total: rows.length, rows };
  }

  const r7wsLit = (raw) => { const s = String(raw || "").trim().replace(/[();]+$/, "");
    if (/^'[^']*'$/.test(s) || /^"[^"]*"$/.test(s)) return s.slice(1, -1);
    if (/^(true|false)$/i.test(s)) return s.toLowerCase() === "true";
    if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
    return s.replace(/^`+/, ""); };
  const r7wsNum = (v) => (v === true ? 1 : v === false ? 0 : v == null || v === "" ? NaN : Number(v));
  const r7wsStr = (v) => (v == null ? "" : String(v).toLowerCase());
  function r7wsTest(val, op, lit) {
    if (op === "contains") return r7wsStr(val).includes(r7wsStr(lit));
    if (op === "starts with") return r7wsStr(val).startsWith(r7wsStr(lit));
    if (op === "ends with") return r7wsStr(val).endsWith(r7wsStr(lit));
    const bothNum = !Number.isNaN(r7wsNum(val)) && !Number.isNaN(r7wsNum(lit));
    const eq = bothNum ? r7wsNum(val) === r7wsNum(lit) : typeof lit === "boolean" ? !!val === lit : r7wsStr(val) === r7wsStr(lit);
    if (op === "=" || op === "==") return eq;
    if (op === "!=" || op === "<>") return !eq;
    const cmp = bothNum ? (r7wsNum(val) < r7wsNum(lit) ? -1 : r7wsNum(val) > r7wsNum(lit) ? 1 : 0)
      : r7wsStr(val).localeCompare(r7wsStr(lit));
    return op === "<" ? cmp < 0 : op === ">" ? cmp > 0 : op === "<=" ? cmp <= 0 : cmp >= 0;
  }

  const r7wsField = (t) => { const x = String(t || "").trim().replace(/\s+as\s+\w+$/i, ""); return x.includes(".") ? x.replace(/^[^.]+\./, "") : ""; };
  const r7wsFieldsOf = (q) => { const m = / return (.*?)(?: order | limit |$)/i.exec(" " + String(q || "").replace(/\s+/g, " ").trim() + " ");
    return m ? [...new Set(m[1].split(",").map(r7wsField).filter(Boolean))] : []; };

  function r7wsParse(q) {
    const s = " " + String(q || "").replace(/\s+/g, " ").trim() + " ";
    if (/match[\s\S]*?\)\s*-|->|<-/i.test(s)) throw new Error("Relationship patterns are not evaluated by this console — query one object type at a time, e.g. MATCH (m:Machine) RETURN m.name.");
    if ((s.match(/\bmatch\b/gi) || []).length > 1) throw new Error("One MATCH clause per query — this console reads a single object type at a time.");
    const lab = (/match\s*\(\s*\w+\s*:\s*(\w+)/i.exec(s) || [])[1] || "";
    const key = R7_WS_LAB[lab.replace(/^./, (c) => c.toUpperCase())] || R7_WS_LAB[lab] || "";
    if (!key) throw new Error("Expected a single node pattern, e.g. MATCH (m:IpAddress).");
    const wm = / where (.*?)(?: return | order | limit |$)/i.exec(s);
    const rm = / return (.*?)(?: order | limit |$)/i.exec(s);
    if (rm && /\(/.test(rm[1])) throw new Error("Aggregations such as count() or collect() are not evaluated by this console — return properties instead.");
    const om = / order (?:by )?(.*?)(?: limit |$)/i.exec(s);
    const lm = / limit (\d+)/i.exec(s);
    return { key, lab, fields: r7wsFieldsOf(s), distinct: /\bdistinct\b/i.test(s), where: wm ? wm[1].trim() : "", order: om ? om[1].trim() : "", limit: lm ? +lm[1] : 0 };
  }

  function r7wsConds(where) {
    if (!where) return [];
    if (/\bor\b/i.test(where)) throw new Error("This console filters with AND only — OR expressions are not evaluated.");
    return where.split(/\band\b/i).map((c) => {
      const m = /^([\w.]+)\s*(>=|<=|<>|!=|starts with|ends with|contains|=|<|>)\s*(.+)$/i.exec(c.trim());
      if (!m) throw new Error(`Could not parse the filter “${c.trim()}”.`);
      return { field: r7wsField(m[1]) || m[1].trim(), op: m[2].toLowerCase(), lit: r7wsLit(m[3]) };
    });
  }

  function r7wsApply(rows, p) {
    const props = rows.length ? Object.keys(rows[0]).filter((k) => k !== "_r") : [];
    const check = (label, fields) => {
      if (!rows.length || !fields.length) return;
      const missing = fields.filter((f) => !(f in rows[0]));
      if (missing.length) throw new Error(`:${p.lab} has no property ${missing.map((f) => "m." + f).join(", ")} (${label}). Properties on this type: ${props.join(", ")}.`);
    };
    const conds = r7wsConds(p.where);
    check("used in WHERE", conds.map((c) => c.field));
    check("used in RETURN", p.fields);
    let out = conds.length ? rows.filter((r) => conds.every((c) => r7wsTest(r[c.field], c.op, c.lit))) : rows.slice();
    const total = out.length;
    if (p.order) {
      const terms = p.order.split(",").map((t) => { const m = /^([\w.]+)(?:\s+(asc|desc))?$/i.exec(t.trim()); return m ? { field: r7wsField(m[1]) || m[1], dir: (m[2] || "asc").toLowerCase() } : null; }).filter(Boolean);
      check("used in ORDER BY", terms.map((t) => t.field));
      const known = terms.filter((t) => t.field in (out[0] || rows[0] || {}));
      if (known.length) out.sort((a, b) => known.reduce((d, t) => {
        const num = !Number.isNaN(r7wsNum(a[t.field])) && !Number.isNaN(r7wsNum(b[t.field]));
        const c = num ? r7wsNum(a[t.field]) - r7wsNum(b[t.field]) : r7wsStr(a[t.field]).localeCompare(r7wsStr(b[t.field]));
        return d || (t.dir === "desc" ? -c : c);
      }, 0));
    }
    if (p.limit) out = out.slice(0, p.limit);
    return { rows: out, matched: total };
  }

  const R7_WS_BOOL = { public: 1, active: 1, privileged: 1, kev: 1, tls: 1, wildcard: 1 };
  const R7_WS_NUM = { port: 1, risk: 1, vuln_count: 1, max_cvss: 1, open_ports: 1, subdomains: 1, seen_days: 1, idle_days: 1, days_until_expiration: 1 };
  const R7_WS_DATE = { first_seen: 1, last_seen: 1, not_valid_after: 1, expiry: 1 };
  const R7_WS_IP = { value: 1, ip: 1 };
  function r7wsCell(field, v) {
    if (v == null || v === "") return `<span class="text-[#6b7280]">—</span>`;
    if (R7_WS_DATE[field]) return `<span class="tnum">${r7date(v)}</span>`;
    if (field === "kev") return r7boolPill(!!v);
    if (R7_WS_BOOL[field]) return r7boolPill(!!v);
    if (field === "risk") return riskPill(Number(v) || 0);
    if (R7_WS_NUM[field]) return `<span class="tnum ${field === "days_until_expiration" && Number(v) < 0 ? "text-crit" : ""}">${esc(typeof v === "number" ? String(v) : fmt(v))}</span>`;
    if (R7_WS_IP[field] && /^[0-9a-f:.]{4,}$/i.test(String(v))) return `<span class="r7link font-mono text-[12.5px]">${esc(v)}</span>`;
    return esc(v);
  }

  /* visual query builder — composes an openCypher MATCH from object type + one filter + order + limit */
  function openQueryBuilder(st, v) {
    const labelOf = (q) => { const m = /:\s*(\w+)/.exec(q || ""); return m ? m[1] : "Machine"; };
    const fieldsOf = (q) => { const seg = /return\s+([\s\S]+?)(?:\s+order\b|$)/i.exec(q || ""); if (!seg) return []; return seg[1].split(",").map((s) => s.trim().replace(/\s+as\s+\w+$/i, "")).filter((s) => /^m\./.test(s)); };
    let pick = st.sel || "ipaddress";
    const props = state.r7wsProps = state.r7wsProps || {};   // per type, read once from the rows the engine actually loads
    let fs = [];
    const opts = R7_QUERIES.map((x) => `<option value="${x.k}" ${x.k === pick ? "selected" : ""}>${esc(x.label)}</option>`).join("");
    const render = () => {
      const fldOpts = (sel) => fs.map((f) => `<option value="${esc(f)}" ${f === sel ? "selected" : ""}>${esc(f.replace("m.", ""))}</option>`).join("") || '<option value="m.name">name</option>';
      m.panel.querySelector("[data-fields]").innerHTML = `
        <label class="block"><span class="text-[12px] text-[#3c4048]">Filter field</span><select data-f1 class="${r7inp} mt-1.5 cursor-pointer">${fldOpts(fs[0])}</select></label>
        <div class="grid grid-cols-2 gap-2"><label class="block"><span class="text-[12px] text-[#3c4048]">Operator</span><select data-op class="${r7inp} mt-1.5 cursor-pointer">${["=", "!=", "CONTAINS", ">", "<"].map((o) => `<option>${o}</option>`).join("")}</select></label>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Value</span><input data-val class="${r7inp} mt-1.5" placeholder="value"/></label></div>
        <div class="grid grid-cols-2 gap-2"><label class="block"><span class="text-[12px] text-[#3c4048]">Order by</span><select data-ord class="${r7inp} mt-1.5 cursor-pointer">${fldOpts(fs[0])}</select></label>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Direction</span><select data-dirn class="${r7inp} mt-1.5 cursor-pointer"><option value="desc">desc</option><option value="asc">asc</option></select></label></div>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Limit</span><input data-lim type="number" value="50" class="${r7inp} mt-1.5"/></label>`;
    };
    const build = async () => {
      const cur = R7_QUERIES.find((x) => x.k === pick) || R7_QUERIES[0];
      m.panel.dataset.label = labelOf(cur.q);
      if (!props[pick]) {
        m.panel.querySelector("[data-fields]").innerHTML = `<div class="text-[12.5px] text-[#6b7280]">${ph("circle-notch", "text-[13px] spin")} Reading ${esc(m.panel.dataset.label)} properties from stored rows…</div>`;
        const loaded = await r7wsRows(pick).catch(() => ({ rows: [] }));
        props[pick] = Object.keys(loaded.rows[0] || {}).filter((k) => k !== "_r").map((k) => "m." + k);
      }
      fs = props[pick].length ? props[pick] : fieldsOf(cur.q);
      render();
    };
    const m = r7modal({ title: "Query Builder", icon: "stack", submitLabel: "Build query", wide: true,
      body: `<div class="text-[12.5px] text-[#6b7280]">Compose a query across the unified model. The fields listed are the properties this deployment has on ${esc((R7_QUERIES.find((x) => x.k === pick) || {}).label || "objects")} rows. The generated openCypher loads into the editor.</div>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Object type</span><select data-type class="${r7inp} mt-1.5 cursor-pointer">${opts}</select></label>
        <div data-fields class="space-y-3"></div>`,
      onSubmit: (panel, close) => {
        const lab = panel.dataset.label || "Machine";
        const f1 = panel.querySelector("[data-f1]").value, op = panel.querySelector("[data-op]").value, val = panel.querySelector("[data-val]").value.trim();
        const ord = panel.querySelector("[data-ord]").value, dirn = panel.querySelector("[data-dirn]").value, lim = +panel.querySelector("[data-lim]").value || 50;
        const ret = (fs.length ? fs : ["m"]).join(", ");
        const lit = /^[\d.]+$/.test(val) ? val : `'${val}'`;
        const where = (f1 && val) ? ` WHERE ${f1} ${op === "CONTAINS" ? `CONTAINS '${val}'` : `${op} ${lit}`}` : "";
        const order = ord ? ` ORDER BY ${ord} ${dirn.toUpperCase()}` : "";
        const q = `MATCH (m:${lab})${where} RETURN ${ret}${order} LIMIT ${lim}`;
        st.sel = pick; st.q = q; st.ran = false;
        const ta = $("#ws-q", v); if (ta) ta.value = q; close(); $("#ws-run", v)?.click();
      } });
    m.panel.querySelector("[data-type]").onchange = (e) => { pick = e.target.value; build(); };
    build();
  }

  async function r7workspace(v) {
    const st = state.r7ws = Object.assign({ sel: "identity", q: "", ran: false }, state.r7ws || {});
    const cur = () => R7_QUERIES.find((x) => x.k === st.sel) || R7_QUERIES[5];
    if (!st.q) st.q = cur().q;
    const chip = (x) => `<button data-wsq="${x.k}" class="r7chip transition-colors" style="${x.k === st.sel ? "background:#17181c;color:#fff" : ""}">${esc(x.label)}</button>`;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-2">
        ${R7_QUERIES.map(chip).join("")}
        <span class="ml-auto flex flex-wrap items-center gap-2">
          <button id="ws-builder" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("stack", "text-[14px]")}Query Builder</button>
          <button id="ws-types" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("eye", "text-[14px]")}Show all types</button>
          <button id="ws-model" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("graph", "text-[14px]")}Unified asset model</button></span></div>
      <div class="r7card overflow-hidden">
        <div class="px-5 py-4 flex flex-wrap items-center gap-3 justify-between border-b border-[#e4e6eb]">
          <div class="flex items-center gap-2.5">${ph("terminal-window", "text-[17px] text-[#3c4048]")}
            <div class="text-[18px] font-semibold text-[#17181c]">Workspace</div>
            <span class="r7pill-nr">Advanced query</span></div>
          <div class="text-[13px] text-[#6b7280] break-all hidden md:block" id="ws-kind">${esc((R7_QUERIES.find((x) => x.k === st.sel) || R7_QUERIES[0]).label)} · openCypher</div></div>
        <div style="background:#1c1f24" class="px-4 py-4">
          <textarea id="ws-q" spellcheck="false" rows="8" class="w-full rounded-lg p-4 outline-none tnum-none" style="background:#12141a;color:#e8edf5;border:1px solid #2a2f38;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:13.5px;line-height:1.6;min-height:170px;resize:vertical">${esc(st.q)}</textarea>
          <div class="flex flex-wrap items-center gap-2 mt-3">
            <button id="ws-run" class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("play-circle", "text-[15px]")}Run query</button>
            <button id="ws-save" class="h-9 px-4 rounded-md text-[14px] inline-flex items-center gap-2" style="background:#262b33;color:#cdd6e2;border:1px solid #3a404b">${ph("bookmark-simple", "text-[14px]")}Save</button>
            <span id="ws-meta" class="ml-auto text-[12.5px] tnum" style="color:#8b94a3">No results yet</span></div></div>
        <div id="ws-out" class="border-t border-[#e4e6eb]"></div></div></div>`;
    const out = $("#ws-out", v), meta = $("#ws-meta", v);
    const fail = (msg) => { out.innerHTML = `<div class="px-5 py-8 text-center text-[13px] text-[#6b7280]">${esc(msg)}</div>`; };
    const table = (cols, rows, note) => {
      out.innerHTML = `<div class="overflow-x-auto"><table class="text-[14px] w-full min-w-[720px]"><thead><tr class="border-b border-[#e4e6eb] text-left">${cols.map((c) => `<th class="px-3 py-2.5 text-[13px] font-semibold text-[#3c4048] whitespace-nowrap first:pl-5">${esc(c)}</th>`).join("")}</tr></thead>
        <tbody>${rows.length ? rows.map((r) => r7tr(r.map((c, i) => `<td class="px-3 py-2.5 ${i ? "text-[#3c4048]" : ""} ${i ? "" : "font-medium text-[#17181c]"}">${c}</td>`).join(""))).join("")
          : `<tr><td colspan="${cols.length}" class="px-5 py-10 text-center text-[13px] text-[#6b7280]">No records match this query.</td></tr>`}</tbody></table></div>
        ${note ? `<div class="px-5 py-3 border-t border-[#e4e6eb] text-[13px] text-[#6b7280]">${esc(note)}</div>` : ""}`;
    };
    const run = async () => {
      meta.textContent = "Executing query…";
      out.innerHTML = `<div class="px-5 py-8 text-center text-[13px] text-[#6b7280]"><span class="animate-pulse">Executing…</span></div>`;
      const t0 = Date.now();
      try {
        const p = r7wsParse(st.q);
        const loaded = await r7wsRows(p.key);
        if (viewStale(v)) return;
        const res = r7wsApply(loaded.rows, p);
        const allCols = p.fields.length ? p.fields : r7wsFieldsOf((R7_QUERIES.find((x) => x.k === p.key) || {}).q);
        const cols = allCols.slice(0, 10);
        const shown = p.distinct ? [...new Map(res.rows.map((r) => [cols.map((c) => String(r[c] ?? "")).join("\u0001"), r])).values()] : res.rows;
        st.sel = p.key;
        const kindEl = $("#ws-kind", v); if (kindEl) kindEl.textContent = `${(R7_QUERIES.find((x) => x.k === p.key) || {}).label || p.lab} · openCypher`;
        v.querySelectorAll("[data-wsq]").forEach((x) => { const on = x.dataset.wsq === p.key; x.style.background = on ? "#17181c" : "#e8ebf0"; x.style.color = on ? "#fff" : "#17181c"; });
        table(cols, shown.map((r) => cols.map((c) => r7wsCell(c, r[c]))),
          `${fmt(shown.length)} of ${fmt(loaded.total)} :${p.lab} ${shown.length === res.matched ? "returned" : `returned · ${fmt(res.matched)} matched`}`
          + `${p.distinct ? " · DISTINCT" : ""}${p.where ? ` · WHERE ${p.where}` : ""}${p.limit ? ` · LIMIT ${fmt(p.limit)}` : ""}`
          + (allCols.length > cols.length ? ` · table shows the first ${cols.length} of ${allCols.length} returned properties` : "")
          + (p.key === "identity" ? " · identities come from reconnaissance and imported breach data; there is no directory source, so MFA state is not known" : "")
          + (["machine", "ipaddress", "networkservice"].includes(p.key) ? " · every property shown is measured by this deployment's scans" : ""));
        st.ran = true;
        meta.textContent = `${fmt(shown.length)} result${shown.length === 1 ? "" : "s"} · ${Date.now() - t0} ms`;
      } catch (e) { fail("Query failed: " + (e && e.message ? e.message : "unreachable")); meta.textContent = "Error"; }
    };
    v.querySelectorAll("[data-wsq]").forEach((b) => b.onclick = () => {
      st.sel = b.dataset.wsq; st.q = cur().q;
      v.querySelectorAll("[data-wsq]").forEach((x) => { x.style.background = x === b ? "#17181c" : "#e8ebf0"; x.style.color = x === b ? "#fff" : "#17181c"; });
      $("#ws-q", v).value = st.q;
      run();
    });
    $("#ws-q", v).oninput = (e) => { st.q = e.target.value; };
    $("#ws-run", v).onclick = run;
    $("#ws-save", v).onclick = async () => {
      const label = (R7_QUERIES.find((x) => x.k === st.sel) || {}).label || "Assets";
      const name = await askText({ title: "Save this query", label: "Query name", value: `${label} query`, verb: "Save query", icon: "bookmark-simple", hint: "Saved queries are kept in this browser and listed under Saved Queries." }); if (!name) return;
      const c = store.get(SQ_KEY, []); c.unshift({ id: "usr" + Date.now(), name, type: label, q: st.q, by: "aether.admin", vis: "Private", last: new Date().toISOString() }); store.set(SQ_KEY, c.slice(0, 100));
      toast(`Saved “${name}” to Saved Queries`);
    };
    $("#ws-builder", v).onclick = () => openQueryBuilder(st, v);
    $("#ws-types", v).onclick = () => {
      const body = `<div class="text-[12.5px] text-[#6b7280]">Every object type in the unified asset model. Pick one to load its list query.</div>
        <div class="grid sm:grid-cols-2 gap-2 mt-1">${R7_QUERIES.map((x) => `<button data-wtype="${x.k}" class="text-left rounded-lg border border-[#e4e6eb] p-3 hover:border-[#2b4bf2] hover:bg-[#f7f9ff] transition-colors">
          <div class="text-[14px] font-semibold text-[#17181c]">${esc(x.label)}</div>
          <div class="text-[12px] text-[#6b7280] font-mono mt-1 break-all">${esc(x.q.slice(0, 64))}…</div></button>`).join("")}</div>`;
      const m = r7modal({ title: "Unified asset model types", icon: "graph", readonly: true, cancelLabel: "Close", body });
      m.panel.querySelectorAll("[data-wtype]").forEach((b) => b.onclick = () => { const k = b.dataset.wtype; st.sel = k; st.q = (R7_QUERIES.find((x) => x.k === k) || {}).q || st.q; $("#ws-q", v).value = st.q; m.close(); render(); });
    };
    $("#ws-model", v).onclick = () => { location.hash = "assetgraph"; };
    out.innerHTML = `<div class="px-5 py-8 text-center text-[13px] text-[#6b7280]">Press <span class="text-[#17181c] font-medium">Run query</span> to execute against the unified model.</div>`;
    meta.textContent = "No results yet";
    if (state.r7wsRun) { state.r7wsRun = false; run(); }
  }

  /* ---------------------------------------------------------------- 2.11 Saved Queries ---------------------------------------------------------------- */
  /* Shipped queries are real: each one is a query this console's engine can execute against stored data,
     so a saved query's name describes what its WHERE clause actually selects. */
  const sqDefault = (type) => { const w = R7_QUERIES.find((q) => q.k === SQ_TYPE_WS[type]); return w ? w.q : "MATCH (m:Machine) RETURN m.name, m.ip, m.asset_type, m.risk, m.last_seen ORDER BY m.risk DESC"; };
  const R7_SHIPPED = [
    ["Assets with no vulnerability findings", "Assets", "MATCH (m:Machine) WHERE m.vuln_count = 0 RETURN m.name, m.ip, m.asset_type, m.open_ports, m.last_seen ORDER BY m.last_seen DESC LIMIT 50"],
    ["Assets with a CVSS 9 or higher finding", "Assets", "MATCH (m:Machine) WHERE m.max_cvss >= 9 RETURN m.name, m.ip, m.vuln_count, m.max_cvss, m.risk ORDER BY m.max_cvss DESC LIMIT 50"],
    ["Internet-facing assets with a high-risk service", "Assets", "MATCH (m:Machine) WHERE m.public = true AND m.risk >= 80 RETURN m.name, m.ip, m.risk, m.open_ports, m.last_seen ORDER BY m.risk DESC LIMIT 50"],
    ["Discovered in the last 30 days", "IP Addresses", "MATCH (m:IpAddress) WHERE m.seen_days <= 30 RETURN m.value, m.hostname, m.network, m.public, m.first_seen ORDER BY m.first_seen DESC LIMIT 50"],
    ["sys.ipaddress-list-query", "IP Addresses", ""],
    ["sys.networkservice-list-query", "Network Services", ""],
    ["sys.certificate-list-query", "Certificates", ""],
    ["sys.domain-list-query", "Domains", ""],
    ["sys.machine-list-query", "Assets", ""],
    ["sys.user-list-query", "Identities", ""],
    ["Privileged identities", "Identities", "MATCH (m:Identity) WHERE m.privileged = true RETURN m.name, m.type, m.source, m.target ORDER BY m.name ASC LIMIT 50"],
    ["Expired or expiring certificates", "Certificates", "MATCH (m:Certificate) WHERE m.days_until_expiration <= 30 RETURN m.subject_common_name, m.issuer, m.not_valid_after, m.days_until_expiration ORDER BY m.days_until_expiration ASC LIMIT 50"],
    ["Services with a CISA KEV finding", "Network Services", "MATCH (m:NetworkService) WHERE m.kev = true RETURN m.ip, m.port, m.service, m.vuln_count, m.max_cvss ORDER BY m.max_cvss DESC LIMIT 50"],
  ];
  const SQ_KEY = "aether.savedqueries.v1";   // user-created / workspace-saved queries
  const SQ_DEL = "aether.savedqueries.del";  // names of shipped queries the user removed
  const SQ_TYPE_WS = { "IP Addresses": "ipaddress", "Network Services": "networkservice", "Assets": "machine", "Identities": "identity", "Certificates": "certificate", "Domains": "domain", "Users": "user" };
  async function r7savedqueries(v) {
    const [ov, tg] = await Promise.all([api("/overview").catch(() => ({})), api("/targets").catch(() => ({ rows: [] }))]);
    const custom = store.get(SQ_KEY, []);
    const del = store.get(SQ_DEL, []);
    const rows = R7_SHIPPED.map(([name, type, q], i) => ({
      id: "sys:" + name, name, type, lock: true, q: q || sqDefault(type), by: "Aether Attack Surface Management",
      last: null, vis: "Organization",
      _s: name + " " + type,
    })).filter((r) => !del.includes(r.name));
    (tg.rows || []).forEach((t) => rows.push({
      id: "tgt:" + t.id, name: `${t.label || t.value} — shadow discovery`, type: "IP Addresses", lock: false, q: sqDefault("IP Addresses"), by: t.owner || "aether.admin",
      last: t.last_scan_at, vis: "Private", _s: (t.label || "") + " " + (t.value || "") + " IP Addresses",
    }));
    custom.forEach((c) => rows.unshift({ id: c.id, name: c.name, type: c.type || "Assets", lock: false, q: c.q, by: c.by || "aether.admin", last: c.last || null, vis: c.vis || "Private", _s: c.name + " " + (c.type || "") }));
    if (viewStale(v)) return;
    v.innerHTML = `<div class="space-y-4 anim"><div id="sq-body"></div></div>`;
    r7cardTable($("#sq-body", v), {
      key: "r7sq", qid: "sq-q", ph: "Search queries…",
      cols: [["Name", 1], ["Type", 1], ["Last Run", 1], ["Created By", 1], ["Visibility", 1], ["", 0]],
      rows: () => rows, title: (n) => `${fmt(n)} Saved Queries`,
      empty: "No saved queries yet — build one in Workspace and press Save.",
      ctrl: `<a href="#workspace" class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("plus", "text-[15px]")}Query</a>`,
      row: (r) => r7tr(`
        <td class="pl-5 pr-2 py-3.5"><span class="inline-flex items-center gap-2">${r.lock ? `<span class="text-[#6b7280] shrink-0">${ph("lock", "text-[13px]")}</span>` : ""}${r7link(r.name, `data-sqgo="${esc(r.type)}"`)}</span></td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${esc(r.type)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap tnum">${r.last ? r7date(r.last) : r7unspec}</td>
        <td class="px-2 py-3.5 text-[#17181c] whitespace-nowrap">${esc(r.by)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${esc(r.vis)}</td>
        <td class="px-2 py-3.5 text-right whitespace-nowrap">
          <button data-sq-act="Edit" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Edit</button>
          <button data-sq-act="Execute" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Execute</button>
          <button data-sq-act="Copy" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Copy</button>
          <button data-sq-act="Delete" data-id="${esc(r.id)}" ${r.lock ? "disabled" : ""} class="text-[13px] ${r.lock ? "text-[#b6bbc3] cursor-not-allowed" : "text-[#6b7280] hover:text-[#b3261e]"}">${ph("trash", "text-[14px]")}</button></td>`),
      after: (host) => {
        const find = (id) => rows.find((x) => x.id === id);
        host.querySelectorAll("[data-sqgo]").forEach((a) => a.onclick = (e) => { e.preventDefault(); e.stopPropagation(); location.hash = ({ "IP Addresses": "qips", "Network Services": "qservices", "Assets": "assets", "Identities": "identities", "Certificates": "certificates", "Domains": "domains" })[a.dataset.sqgo] || "workspace"; });
        host.querySelectorAll("[data-sq-act]").forEach((b) => b.onclick = (e) => {
          e.preventDefault(); e.stopPropagation();
          const r = find(b.dataset.id); if (!r) return; const act = b.dataset.sqAct;
          if (act === "Execute" || act === "Edit") { state.r7ws = { sel: SQ_TYPE_WS[r.type] || "machine", q: r.q, ran: false }; state.r7wsRun = act === "Execute"; location.hash = "workspace"; }
          else if (act === "Copy") { const c = store.get(SQ_KEY, []); c.unshift({ id: "usr" + Date.now(), name: r.name + " (copy)", type: r.type, q: r.q, by: "aether.admin", vis: "Private" }); store.set(SQ_KEY, c.slice(0, 100)); toast("Query copied — edit it in Saved Queries"); render(); }
          else if (act === "Delete") { if (r.lock) return; if (r.id.startsWith("sys:")) { const d = store.get(SQ_DEL, []); d.push(r.name); store.set(SQ_DEL, d); } else { store.set(SQ_KEY, store.get(SQ_KEY, []).filter((x) => x.id !== r.id)); } toast("Saved query removed"); render(); }
        });
      },
    });
  }

  /* ---------------------------------------------------------------- 2.12 Reference Lists ---------------------------------------------------------------- */
  const RL_KEY = "aether.referencelists.v1";
  const RL_DEL = "aether.referencelists.del";
  async function r7referencelists(v) {
    const ov = await api("/overview").catch(() => ({}));
    const base = r7scan(ov);
    const custom = store.get(RL_KEY, []);
    const del = store.get(RL_DEL, []);
    const EXTRA = store.get(RL_KEY + ".extra", {});   // {name: [extra values]}
    const shipped = [];  // production: no fabricated sample lists — reference lists are user-uploaded only
    const rows = [...custom.map((c) => ({ id: c.id, name: c.name, type: c.type, items: (c.vals || []).length + ((EXTRA[c.name] || []).length), vals: c.vals || [], desc: c.desc || "", used: 0, mod: c.mod || base, lock: false, _s: c.name + " " + c.type })), ...shipped];
    if (viewStale(v)) return;
    v.innerHTML = `<div class="space-y-4 anim"><div id="rl-body"></div></div>`;
    const allVals = (r) => (r.vals || []).concat(EXTRA[r.name] || []);
    r7cardTable($("#rl-body", v), {
      key: "r7rl", qid: "rl-q", ph: "Search reference lists…",
      cols: [["Name", 1], ["Type", 1], ["Items", 1], ["Last Modified", 1], ["Used By", 1], ["", 0]],
      rows: () => rows, title: (n) => `${fmt(n)} Reference Lists`,
      empty: "No reference lists yet — upload an .xlsx or .csv to create one.",
      ctrl: `<button id="rl-new" class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("plus", "text-[15px]")}List</button>`,
      row: (r) => r7tr(`
        <td class="pl-5 pr-2 py-3.5">${r7link(r.name, `data-rl="${esc(r.id)}"`)}<div class="text-[12.5px] text-[#6b7280] mt-0.5 truncate max-w-[380px]" title="${esc(r.desc)}">${esc(r.desc)}</div></td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${esc(r.type)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum">${fmt(r.items)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap tnum">${r7date(r.mod)}</td>
        <td class="px-2 py-3.5 text-[#3c4048]">${r.used ? `<span class="r7pill-nr">${fmt(r.used)} queries</span>` : r7unspec}</td>
        <td class="px-2 py-3.5 text-right"><button data-rl-act="Upload" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Upload</button>
          <button data-rl-act="Edit" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Edit</button>
          <button data-rl-act="Delete" data-id="${esc(r.id)}" ${r.lock ? "disabled" : ""} class="text-[13px] ${r.lock ? "text-[#b6bbc3] cursor-not-allowed" : "text-[#6b7280] hover:text-[#b3261e]"}">${ph("trash", "text-[14px]")}</button></td>`),
      after: (host) => {
        const find = (id) => rows.find((x) => x.id === id);
        const setExtra = (name, arr) => { const e = store.get(RL_KEY + ".extra", {}); e[name] = arr; store.set(RL_KEY + ".extra", e); };
        $("#rl-new", host).onclick = () => {
          r7modal({ title: "New reference list", icon: "list-bullets", submitLabel: "Create list", wide: true,
            body: `<div class="text-[12.5px] text-[#6b7280]">Create a curated value list that queries can match against. Paste values (one per line) or upload a .csv.</div>
              <label class="block"><span class="text-[12px] text-[#3c4048]">Name</span><input data-name class="${r7inp} mt-1.5" placeholder="e.g. Critical vendor CIDRs" required/></label>
              <label class="block"><span class="text-[12px] text-[#3c4048]">Type</span><select data-type class="${r7inp} mt-1.5 cursor-pointer">${["ASN", "CIDR", "Country", "Organization", "Cloud Account", "Custom"].map((t) => `<option>${t}</option>`).join("")}</select></label>
              <label class="block"><span class="text-[12px] text-[#3c4048]">Values (one per line)</span><textarea data-vals rows="6" class="${r7inp} mt-1.5 font-mono text-[12.5px]" placeholder="10.0.0.0/8&#10;172.16.0.0/12"></textarea></label>
              <label class="block"><span class="text-[12px] text-[#3c4048]">Attach a file (optional)</span><input data-file type="file" accept=".csv,.txt,.xlsx" class="${r7inp} mt-1.5 file:mr-3 file:rounded file:border-0 file:bg-[#eef0f3] file:px-3 file:py-1"/></label>`,
            onSubmit: (panel, close) => {
              const name = panel.querySelector("[data-name]").value.trim(); if (!name) { toast("Name is required.", true); return; }
              const type = panel.querySelector("[data-type]").value;
              const typed = panel.querySelector("[data-vals]").value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
              const save = (vals) => { const c = store.get(RL_KEY, []); c.unshift({ id: "usr" + Date.now(), name, type, vals: [...new Set(vals)], mod: new Date().toISOString() }); store.set(RL_KEY, c.slice(0, 60));
                close(); toast(`Reference list “${name}” created with ${vals.length} value${vals.length === 1 ? "" : "s"}`); render(); };
              // the attached file was ignored before — its values now join the typed ones
              const fi = panel.querySelector("[data-file]").files[0];
              if (!fi) return save(typed);
              const rd = new FileReader();
              rd.onload = () => save(typed.concat(String(rd.result || "").split(/[\n,]/).map((s) => s.trim()).filter(Boolean).slice(0, 500)));
              rd.onerror = () => toast(`Could not read ${fi.name} — paste its values instead.`, true);
              rd.readAsText(fi);
            } });
        };
        host.querySelectorAll("[data-rl]").forEach((a) => a.onclick = (e) => {
          e.preventDefault(); e.stopPropagation(); const r = find(a.dataset.rl); if (!r) return;
          const vals = allVals(r);
          r7modal({ title: r.name, icon: "list-bullets", readonly: true, cancelLabel: "Close", wide: true,
            body: `<div class="text-[12.5px] text-[#6b7280]">${esc(r.type)} · ${fmt(vals.length)} items — ${esc(r.desc)}</div>
              <div class="grid sm:grid-cols-2 gap-x-4 max-h-[46vh] overflow-y-auto mt-1 border border-[#e4e6eb] rounded-lg divide-y divide-[#edeff2]">
                ${vals.length ? vals.slice(0, 200).map((x) => `<div class="px-3 py-2 text-[13px] text-[#17181c] font-mono break-all">${esc(x)}</div>`).join("") : `<div class="px-3 py-6 text-[13px] text-[#6b7280] col-span-2">No values yet — use Upload to add data.</div>`}</div>` });
        });
        host.querySelectorAll("[data-rl-act]").forEach((b) => b.onclick = (e) => {
          e.preventDefault(); e.stopPropagation(); const r = find(b.dataset.id); if (!r) return; const act = b.dataset.rlAct;
          if (act === "Delete") { if (r.lock) return; if (r.id.startsWith("sys:")) { const d = store.get(RL_DEL, []); d.push(r.name); store.set(RL_DEL, d); } else { store.set(RL_KEY, store.get(RL_KEY, []).filter((x) => x.id !== r.id)); } toast("Reference list removed"); render(); }
          else if (act === "Upload") {
            r7modal({ title: `Upload data · ${r.name}`, icon: "upload-simple", submitLabel: "Append values", wide: true,
              body: `<div class="text-[12.5px] text-[#6b7280]">Add more values to this ${esc(r.type)} list. Existing items are kept.</div>
                <label class="block"><span class="text-[12px] text-[#3c4048]">Paste values (one per line)</span><textarea data-vals rows="6" class="${r7inp} mt-1.5 font-mono text-[12.5px]" placeholder="new-value-1&#10;new-value-2"></textarea></label>
                <label class="block"><span class="text-[12px] text-[#3c4048]">Or choose a .csv/.txt/.xlsx file</span><input data-file type="file" accept=".csv,.txt,.xlsx" class="${r7inp} mt-1.5 file:mr-3 file:rounded file:border-0 file:bg-[#eef0f3] file:px-3 file:py-1"/></label>`,
              onSubmit: (panel, close) => {
                const pasted = panel.querySelector("[data-vals]").value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
                const fi = panel.querySelector("[data-file]").files[0];
                const finish = (arr) => { setExtra(r.name, (EXTRA[r.name] || []).concat(arr)); close(); toast(`Added ${arr.length} value${arr.length === 1 ? "" : "s"} to ${r.name}`); render(); };
                if (fi) { const rd = new FileReader(); rd.onload = () => finish(pasted.concat(String(rd.result || "").split(/[\n,]/).map((s) => s.trim()).filter(Boolean).slice(0, 500))); rd.onerror = () => toast(`Could not read ${fi.name} — paste its values instead.`, true); rd.readAsText(fi); }
                else if (!pasted.length) toast("Paste at least one value or choose a file.", true);
                else finish(pasted);
              } });
          }
          else if (act === "Edit") {
            r7modal({ title: `Edit · ${r.name}`, icon: "pencil-simple", submitLabel: "Save changes",
              body: `<label class="block"><span class="text-[12px] text-[#3c4048]">Name</span><input data-name value="${esc(r.name)}" class="${r7inp} mt-1.5" ${r.lock ? "readonly" : ""}/></label>
                <label class="block"><span class="text-[12px] text-[#3c4048]">Description</span><input data-desc value="${esc(r.desc)}" class="${r7inp} mt-1.5"/></label>`,
              onSubmit: (panel, close) => {
                const desc = panel.querySelector("[data-desc]").value.trim();
                if (r.lock) { close(); toast("Shipped lists can't be renamed here — edit the description in your copy."); return; }
                const c = store.get(RL_KEY, []).map((x) => x.id === r.id ? Object.assign({}, x, { name: panel.querySelector("[data-name]").value.trim() || x.name, desc }) : x); store.set(RL_KEY, c); close(); toast("Reference list updated"); render();
              } });
          }
        });
      },
    });
  }

  /* ---------------------------------------------------------------- 2.13 Workflows ---------------------------------------------------------------- */
  /* object types + tags for the shipped actions in WF_ITEMS (app.js) — the runner's own list, so the page
     never advertises a workflow the "Run workflow" menu cannot execute. */
  const R7_WF_META = {
    "Add to Surface Inventory": [["Machine", "IP Address"], ["inventory"]],
    "Send Email": [["Any type"], ["notification"]],
    "Create ServiceNow Ticket": [["Machine", "Vulnerability"], ["itsm", "remediation"]],
    "Tag Object": [["Machine", "IP Address"], ["tagging"]],
    "Send User Request": [["User", "Identity"], ["notification", "approval"]],
  };
  const WF_KEY = "aether.workflows.v1";
  const WF_DEL = "aether.workflows.del";
  const WF_TYPES = ["Machine", "IP Address", "Network Service", "Certificate", "Domain", "User", "Identity", "Vulnerability", "Any type"];
  /* create / edit a workflow — persisted to localStorage (custom workflows); shipped ones open an editable copy */
  function openWorkflowBuilder(existing) {
    const c = existing || {};
    r7modal({ title: c.id ? `Edit · ${c.name}` : "New workflow", icon: "flow-arrow", submitLabel: c.id && c.lock ? "Save as copy" : "Save workflow", wide: true,
      body: `<div class="text-[12.5px] text-[#6b7280]">Automations act on query results. ${c.lock ? "This shipped workflow can't be edited in place — saving creates an editable copy." : "Pick the object types it accepts and tag it for discovery."}</div>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Name</span><input data-name value="${esc(c.name || "")}" class="${r7inp} mt-1.5" placeholder="e.g. Auto-ticket critical exposures" ${c.lock ? "" : ""}/></label>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Description</span><input data-desc value="${esc(c.desc || "")}" class="${r7inp} mt-1.5" placeholder="What this workflow does"/></label>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Input types (comma-separated)</span><input data-types value="${esc((c.types || []).join(", "))}" class="${r7inp} mt-1.5" list="wf-types" placeholder="Machine, IP Address"/>
          <datalist id="wf-types">${WF_TYPES.map((t) => `<option value="${esc(t)}">`).join("")}</datalist></label>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Tags (comma-separated)</span><input data-tags value="${esc((c.tags || []).join(", "))}" class="${r7inp} mt-1.5" placeholder="remediation, itsm"/></label>`,
      onSubmit: (panel, close) => {
        const name = panel.querySelector("[data-name]").value.trim(); if (!name) { toast("Name is required.", true); return; }
        const rec = { name, desc: panel.querySelector("[data-desc]").value.trim(), types: (() => { const t = panel.querySelector("[data-types]").value.split(",").map((s) => s.trim()).filter(Boolean); return t.length ? t : ["Any type"]; })(), tags: panel.querySelector("[data-tags]").value.split(",").map((s) => s.trim()).filter(Boolean) };
        const list = store.get(WF_KEY, []);
        if (c.id && !c.lock) { list.splice(list.findIndex((x) => x.id === c.id), 1, Object.assign({}, c, rec)); }
        else { list.unshift(Object.assign({ id: "usr" + Date.now() }, rec)); }
        store.set(WF_KEY, list.slice(0, 80)); close(); toast(c.id && !c.lock ? "Workflow updated" : "Workflow saved"); render();
      } });
  }
  /* run log — only what this device actually recorded; a workflow with no runs says so instead of inventing a trace */
  function openWfLog(name) {
    const live = store.get("aether.wflog", []).filter((l) => l.action === name);
    const line = (l, i) => `<div class="flex gap-3 px-3 py-2 ${i % 2 ? "" : "bg-[#fafbfc]"}"><span class="tnum text-[#6b7280] w-[112px] shrink-0">${r7dates(l.at)}</span><span class="text-[#17181c] break-words">${l.target ? esc(l.target) + " — " : ""}${esc(l.detail || "no input")}</span></div>`;
    r7modal({ title: `${name} · run log`, icon: "scroll", readonly: true, cancelLabel: "Close", wide: true,
      body: `<div class="text-[12.5px] text-[#6b7280]">${fmt(live.length)} run(s) recorded from this device.</div>
        ${live.length ? `<div class="border border-[#e4e6eb] rounded-lg overflow-hidden divide-y divide-[#edeff2] mt-3">${live.slice(0, 40).map(line).join("")}</div>`
          : `<div class="text-[13px] text-[#6b7280] mt-3">Nothing has run yet — use Run on a row or the bulk Run workflow menu.</div>`}` });
  }
  async function r7workflows(v) {
    const base = WF_ITEMS.slice();
    const st = state.r7wft = Object.assign({ tab: "details" }, state.r7wft || {});
    const log = store.get("aether.wflog", []);
    const runsOf = (name) => log.reduce((n, l) => n + (l.action === name ? 1 : 0), 0);
    const custom = store.get(WF_KEY, []); const del = store.get(WF_DEL, []);
    const rows = base.filter((n) => !del.includes(n)).map((name) => {
      const m = R7_WF_META[name] || [["Any type"], []];
      return { id: "sys:" + name, name, lock: true, inst: runsOf(name), types: m[0], tags: m[1], by: "Aether (shipped)", desc: m[1].length ? `Runs on ${m[0].join(", ").toLowerCase()} objects · ${m[1].join(", ")}` : "Platform workflow.", _s: name + " " + m[0].join(" ") + " " + m[1].join(" ") };
    });
    custom.forEach((c) => rows.unshift({ id: c.id, name: c.name, lock: false, inst: runsOf(c.name), types: c.types || ["Any type"], tags: c.tags || [], by: "You (this device)", desc: c.desc || "Custom workflow.", _s: c.name + " " + (c.types || []).join(" ") }));
    const totalInst = log.length;
    const hist = log.map((l) => Object.assign({}, l, { _s: `${l.action} ${l.target || ""} ${l.detail || ""}`.toLowerCase() }));
    const tab = (k, l) => `<button data-wftab="${k}" class="r7tab ${st.tab === k ? "on" : ""}">${l}</button>`;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex items-center gap-3 flex-wrap border-b border-[#e4e6eb]">
        <div class="flex">${tab("details", "Details")}${tab("history", "History")}</div>
        <button id="wf-new" class="ml-auto h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("plus", "text-[15px]")}Workflow</button></div>
      <div class="r7card px-5 py-5 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-y-5">
        <div><div class="stat-indigo">${fmt(rows.length)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Workflows</div></div>
        <div><div class="stat-indigo">${fmt(totalInst)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Runs recorded</div></div>
        <div><div class="stat-indigo">${fmt(new Set(rows.flatMap((r) => r.types)).size)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Input Types</div></div>
        <div><div class="stat-indigo">${fmt(new Set(rows.flatMap((r) => r.tags)).size)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Tags</div></div>
        <div><div class="stat-indigo">${fmt(new Set(hist.map((h) => h.action)).size)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Workflows run</div></div>
        <div><div class="stat-indigo">${fmt(new Set(hist.map((h) => h.target).filter(Boolean)).size)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">Objects touched</div></div></div>
      <div id="wf-body"></div></div>`;
    $("#wf-new", v).onclick = () => openWorkflowBuilder(null);
    const drawTab = () => {
      v.querySelectorAll("[data-wftab]").forEach((b) => b.classList.toggle("on", b.dataset.wftab === st.tab));
      if (st.tab === "details") {
        r7cardTable($("#wf-body", v), {
          key: "r7wf", qid: "wf-q", ph: "Search workflows…",
          cols: [["Name", 1], ["Runs recorded", 1], ["Types", 1], ["Tags", 1], ["", 0]],
          rows: () => rows, title: (n) => `${fmt(n)} Workflows`,
          empty: "No workflows yet — add one with + Workflow.",
          row: (r) => r7tr(`
            <td class="pl-5 pr-2 py-3.5">${r7link(r.name, `data-wfrow="${esc(r.id)}"`)}</td>
            <td class="px-2 py-3.5 tnum ${r.inst ? "text-[#17181c] font-medium" : "text-[#6b7280]"}">${fmt(r.inst)}</td>
            <td class="px-2 py-3.5 text-[#3c4048]">${r.types.map((t) => `<span class="r7chip !py-0 !px-2 !text-[12px] !mr-1">${esc(t)}</span>`).join("")}</td>
            <td class="px-2 py-3.5">${r.tags.length ? r.tags.map((t) => `<span class="r7pill-nr mr-1.5">${esc(t)}</span>`).join("") : `<span class="text-[#6b7280] inline-flex items-center gap-1">${ph("tag", "text-[13px]")}Add tag</span>`}</td>
            <td class="px-2 py-3.5 text-right"><button data-wf-act="Run" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Run</button>
              <button data-wf-act="Edit" data-id="${esc(r.id)}" class="text-[13px] text-[#3b4cc0] hover:underline mr-3">Edit</button>
              <button data-wf-act="Delete" data-id="${esc(r.id)}" ${r.lock ? "disabled" : ""} class="text-[13px] ${r.lock ? "text-[#b6bbc3] cursor-not-allowed" : "text-[#6b7280] hover:text-[#b3261e]"}">${ph("trash", "text-[14px]")}</button></td>`),
          after: (host) => {
            const find = (id) => rows.find((x) => x.id === id);
            host.querySelectorAll("[data-wfrow]").forEach((a) => a.onclick = (e) => {
              e.preventDefault(); e.stopPropagation(); const r = find(a.dataset.wfrow); if (!r) return;
              r7modal({ title: r.name, icon: "flow-arrow", readonly: true, cancelLabel: "Close",
                body: `<div class="text-[13px] text-[#3c4048]">${esc(r.desc)}</div>
                  <div class="grid grid-cols-2 gap-3 mt-2 text-[13px]">
                    <div><div class="text-[11px] uppercase tracking-wide text-[#6b7280] font-semibold">Runs recorded</div><div class="text-[#17181c] tnum mt-0.5">${fmt(r.inst)}</div></div>
                    <div><div class="text-[11px] uppercase tracking-wide text-[#6b7280] font-semibold">Created by</div><div class="text-[#17181c] mt-0.5">${esc(r.by)}</div></div>
                    <div><div class="text-[11px] uppercase tracking-wide text-[#6b7280] font-semibold">Input types</div><div class="mt-1">${r.types.map((t) => `<span class="r7chip !py-0 !px-2 !text-[12px] !mr-1">${esc(t)}</span>`).join("")}</div></div>
                    <div><div class="text-[11px] uppercase tracking-wide text-[#6b7280] font-semibold">Tags</div><div class="mt-1">${r.tags.length ? r.tags.map((t) => `<span class="r7pill-nr mr-1.5">${esc(t)}</span>`).join("") : `<span class="text-[#6b7280]">None</span>`}</div></div></div>
                  ${r.lock ? `<div class="text-[12.5px] text-[#6b7280] mt-3">This is a shipped workflow. Use Run to execute it, or Edit to save an editable copy.</div>` : ""}` });
            });
            host.querySelectorAll("[data-wf-act]").forEach((b) => b.onclick = (e) => {
              e.preventDefault(); e.stopPropagation(); const r = find(b.dataset.id); if (!r) return; const act = b.dataset.wfAct;
              if (act === "Run") runWorkflow(r.name, "");
              else if (act === "Edit") openWorkflowBuilder(r);
              else if (act === "Delete") { if (r.lock) return; if (r.id.startsWith("sys:")) { const d = store.get(WF_DEL, []); d.push(r.name); store.set(WF_DEL, d); } else { store.set(WF_KEY, store.get(WF_KEY, []).filter((x) => x.id !== r.id)); } toast("Workflow removed"); render(); }
            });
          },
        });
      } else {
        r7cardTable($("#wf-body", v), {
          key: "r7wfh", qid: "wfh-q", ph: "Search run history…",
          cols: [["Workflow", 1], ["Object", 1], ["Input", 1], ["When", 1], ["", 0]],
          rows: () => hist, title: (n) => `${fmt(n)} Recorded Runs`, size: 15,
          empty: "No workflow has run yet — every run recorded on this device appears here.",
          row: (r) => r7tr(`
            <td class="pl-5 pr-2 py-3.5"><span class="text-[#17181c] font-medium">${esc(r.action)}</span></td>
            <td class="px-2 py-3.5 tnum text-[#3c4048]">${r.target ? esc(r.target) : `<span class="text-[#6b7280]">not bound to an object</span>`}</td>
            <td class="px-2 py-3.5 text-[#3c4048] break-words">${r.detail ? esc(r.detail) : `<span class="text-[#6b7280]">—</span>`}</td>
            <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap tnum">${r7date(r.at)}</td>
            <td class="px-2 py-3.5 text-right"><button data-log="${esc(r.action)}" class="text-[13px] text-[#3b4cc0] hover:underline">All runs</button></td>`),
          after: (host) => { host.querySelectorAll("[data-log]").forEach((b) => b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openWfLog(b.dataset.log); }); },
        });
      }
    };
    v.querySelectorAll("[data-wftab]").forEach((b) => b.onclick = () => { st.tab = b.dataset.wftab; drawTab(); });
    drawTab();
  }

  /* ---------------------------------------------------------------- 2.14 Connectors ---------------------------------------------------------------- */
  /* Everything the platform can pull data from or push data to, built live from /settings + /integrations.
     Each tile reflects a flag the scanner actually honours, and its own Settings tab is where it is configured. */
  const r7f = (k, l, t, ph, opts) => ({ k, l, t: t || "text", ph: ph || "", opts: opts || null });

  // local engines: settings switch + icon + connector category. label/what/version come from /integrations tools.
  const R7_ENGINE = {
    nmap: { sw: "nmap_enabled", i: "target", cat: "Port & Service Discovery", note: "Without masscan it also finds the open ports (top 1,000 + major ports; the full 65,535 sweep needs masscan unless switched on below).",
      fields: [r7f("rate_limit", "Max packets/sec (--min-rate)"), r7f("host_timeout", "Per-host timeout (seconds)"), r7f("udp_host_timeout", "UDP per-host timeout (seconds)"),
               r7f("nmap_version_intensity", "Version probes: light / full / 0-9 (empty = light, full on Complete)"), r7f("nmap_script_timeout", "Time limit per NSE script (seconds)"),
               r7f("nmap_vuln_scripts", "Vulnerability scripts: vulners, ssl-heartbleed, smb-protocols (0 / 1)"),
               r7f("nmap_full_sweep_without_masscan", "Full 65,535-port nmap sweep when masscan is missing (0 / 1, slow)"),
               r7f("verify_workers", "Hosts verified at once (one nmap each)"), r7f("identity_workers", "RDAP / whois lookups at once")] },
    naabu: { sw: "fast_enabled", i: "lightning", cat: "Port & Service Discovery", note: "Runs in the fast discovery phase — switch it with “Fast port discovery” in Settings → Scan pipeline." },
    masscan: { sw: "fast_enabled", i: "lightning", cat: "Port & Service Discovery", note: "Chosen automatically for large ranges in the fast discovery phase (needs root)." },
    nuclei: { sw: "nuclei_enabled", i: "bug", cat: "Vulnerability Scanning", note: "Never calls an out-of-band service (interact.sh / OAST): -ni, and templates tagged oast or interactsh are not loaded.",
      fields: [r7f("nuclei_web_timeout", "Web pass limit per host (seconds)"), r7f("nuclei_net_timeout", "Network pass limit per host (seconds)"),
               r7f("nuclei_parallel", "nuclei runs at once"), r7f("nuclei_crawled_urls", "Also test crawled pages (0 / 1, slow)")] },
    nikto: { sw: "nikto_enabled", i: "shield-warning", cat: "Vulnerability Scanning", note: "Bounded, safe web-server checks on up to two web ports per host.", fields: [r7f("nikto_timeout", "Time limit per web port (seconds)")] },
    zap: { sw: "zap_enabled", i: "bug", cat: "Vulnerability Scanning", note: "OWASP ZAP passive baseline on up to two web ports per host (Complete profile): a one-minute same-site spider, no forms posted, then ZAP's passive rules. No active scan; the OAST and call-home add-ons are removed and ZAP runs with -silent.",
      fields: [r7f("zap_timeout", "Time limit per web port (seconds, JVM start to report)"), r7f("zap_include_info", "Keep informational alerts (0 / 1)"), r7f("zap_parallel", "ZAP runs at once (512 MB each)")] },
    httpx: { sw: "httpx_enabled", i: "globe-hemisphere-west", cat: "Web & TLS Fingerprinting" },
    tlsx: { sw: "tlsx_enabled", i: "certificate", cat: "Web & TLS Fingerprinting" },
    sslscan: { sw: "sslscan_enabled", i: "lock-key", cat: "Web & TLS Fingerprinting", fields: [r7f("sslscan_timeout", "Time limit per TLS port (seconds)")] },
    testssl: { sw: "testssl_enabled", i: "lock-key", cat: "Web & TLS Fingerprinting", fields: [r7f("testssl_timeout", "Time limit per run (seconds)")] },
    katana: { sw: "katana_enabled", i: "path", cat: "Web & TLS Fingerprinting", note: "Crawls live web services for endpoints (the site mirror and, when switched on, nuclei use them).",
      fields: [r7f("katana_timeout", "Crawl time per host (seconds)")] },
    whatweb: { sw: "whatweb_enabled", i: "tag", cat: "Web & TLS Fingerprinting", fields: [r7f("whatweb_timeout", "Time limit per run (seconds, +10 per URL)")] },
    curl: { sw: "httpx_enabled", i: "globe-hemisphere-west", cat: "Web & TLS Fingerprinting", note: "Probes each web port (status, title, headers); replaced httpx.", fields: [r7f("curl_timeout", "Time limit per URL (seconds)")] },
    openssl: { sw: "tlsx_enabled", i: "certificate", cat: "Web & TLS Fingerprinting", note: "Reads each TLS certificate; replaced tlsx.", fields: [r7f("openssl_timeout", "Time limit per port (seconds)")] },
    hakrawler: { sw: "katana_enabled", i: "path", cat: "Web & TLS Fingerprinting", note: "Crawls live web services for same-site pages; replaced katana.", fields: [r7f("katana_timeout", "Crawl time per host (seconds)")] },
    assetfinder: { sw: "subfinder_enabled", i: "binoculars", cat: "Domain Reconnaissance", note: "Passive sub-domains; replaced subfinder.", fields: [r7f("assetfinder_timeout", "Time limit per domain (seconds)")] },
    dig: { sw: "dnsx_enabled", i: "globe", cat: "Domain Reconnaissance", note: "DNS records; replaced dnsx.", fields: [r7f("dig_timeout", "Time limit per batch (seconds)")] },
    chromium: { sw: "screenshot_enabled", i: "camera", cat: "Web & TLS Fingerprinting", note: "Landing-page screenshots, with outside requests blocked.", fields: [r7f("screenshot_timeout", "Time limit per page (seconds)")] },
    wafw00f: { sw: "wafw00f_enabled", i: "shield-check", cat: "Web & TLS Fingerprinting", fields: [r7f("wafw00f_timeout", "Time limit per URL (seconds)")] },
    cdncheck: { sw: "cdncheck_enabled", i: "cloud", cat: "Web & TLS Fingerprinting" },
    subfinder: { sw: "subfinder_enabled", i: "binoculars", cat: "Domain Reconnaissance" },
    amass: { sw: "amass_enabled", i: "binoculars", cat: "Domain Reconnaissance" },
    bbot: { sw: "bbot_enabled", i: "robot", cat: "Domain Reconnaissance", note: "One pass per seed, in the recon phase, and only for the sources nobody else in the pipeline covers: the certificate mirrors (crt_db, myssl) are dropped when crt.sh or subfinder is on, the certificate and takeover modules when tlsx / sslscan / testssl and the takeover check are — the scan message lists every module it did not run, with the engine that already does it. On an address seed it can only reverse-DNS the address and re-probe its web ports — measured on 45.33.32.156: 23 s for 3 events, all already in the inventory — so address seeds are skipped now. On a domain seed it is the extra eye: sister domains in the same Microsoft tenant or on shared records, names published in CAA / BIMI / TLS-RPT, public code, images and CI/CD pipelines, open buckets, mobile apps, e-mail addresses and social profiles. It runs beside subfinder and crt.sh rather than after them, and each seed gets the BBOT time budget (the bbot_timeout setting, 180 s by default); BBOT writes every event as it finds it, so a budget cut keeps what it had already answered — measured on airtel.com: 18 sub-domains, 49 e-mail identities and 76 intelligence events inside 180 s, where the same passive scan used to take 1053 s. Passive modules only, unless “active modules” is on.", fields: [r7f("bbot_preset", "Preset(s), comma-separated"), r7f("bbot_timeout", "Timeout per seed (seconds)"), r7f("bbot_modules", "Extra modules (-m)"), r7f("bbot_exclude_modules", "Excluded modules (-em)")] },
    dnsx: { sw: "dnsx_enabled", i: "globe", cat: "Domain Reconnaissance" },
    theharvester: { sw: "theharvester_enabled", i: "magnifying-glass", cat: "Domain Reconnaissance" },
    asnmap: { sw: "asnmap_enabled", i: "map-trifold", cat: "Domain Reconnaissance", fields: [r7f("pdcp_key", "ProjectDiscovery Cloud key (org lookups)", "password")] },
    findomain: { sw: "findomain_enabled", i: "binoculars", cat: "Domain Reconnaissance", note: "Passive sub-domains from certificate-transparency logs and passive DNS APIs, beside gau in OSINT sources. Runs with no tokens, webhooks or config file (its monitoring mode is never used).", fields: [r7f("findomain_timeout", "Time limit per domain (seconds)")] },
    gospider: { sw: "gospider_enabled", i: "tree-structure", cat: "Web & TLS Fingerprinting", note: "Second crawler beside hakrawler (off on Standard to keep it fast): links, forms, JS files and robots.txt of the same site only — no archive sources, no sub-domains, no redirects followed.", fields: [r7f("gospider_timeout", "Crawl time per host (seconds)")] },
    xnlinkfinder: { sw: "xnlinkfinder_enabled", i: "link", cat: "Web & TLS Fingerprinting", note: "Pulls endpoints out of the crawled HTML and JavaScript. The scanner fetches the pages (same host only) and xnLinkFinder reads them from disk, so it requests nothing itself.", fields: [r7f("xnlinkfinder_timeout", "Time limit per host (seconds)"), r7f("xnlinkfinder_pages", "Most pages per host")] },
    gau: { sw: "gau_enabled", i: "link", cat: "Domain Reconnaissance", note: "Harvests archived URLs from OTX and urlscan, then keeps the hostnames inside them.", fields: [r7f("gau_timeout", "Time limit per domain (seconds)")] },
    mapcidr: { sw: "mapcidr_enabled", i: "map", cat: "Port & Service Discovery", note: "Slices a large range seed into shards so masscan/naabu sweep them in parallel. Used only for range seeds bigger than the discovery_shard_ips setting." },
  };
  const R7_ENGINE_ORDER = ["nmap", "naabu", "masscan", "mapcidr", "nuclei", "nikto", "zap", "httpx", "curl", "tlsx", "openssl", "sslscan", "testssl", "katana", "hakrawler", "gospider", "xnlinkfinder", "whatweb", "wafw00f", "chromium", "cdncheck", "subfinder", "assetfinder", "amass", "bbot", "dnsx", "dig", "gau", "findomain", "theharvester", "asnmap"];

  // passive internet databases — switched by membership of the passive_sources list, never by packets to the target
  const R7_PSRC = [
    { tok: "internetdb", n: "Shodan InternetDB", p: "Shodan", i: "database", desc: "Ports, CVEs and hostnames Shodan already recorded for the address. Keyless — and no packet ever reaches the target.", keyless: true, paid: false },
    { tok: "crtsh", n: "crt.sh Certificate Logs", p: "Sectigo", i: "certificate", desc: "Certificate-transparency names, used to expand a domain seed into its sub-domains. Keyless.", keyless: true, paid: false },
    { tok: "alienvault", n: "AlienVault OTX Passive DNS", p: "LevelBlue (AT&T Cybersecurity)", i: "binoculars", desc: "Hostnames that historically pointed at an IP. OTX answers anonymous calls with HTTP 429, so a free OTX key is required for this source to return anything.", fields: [r7f("otx_key", "OTX API key (required)", "password")], paid: false },
    { tok: "virustotal", n: "VirusTotal", p: "Google", i: "shield-warning", desc: "Which vendors flag the address, plus reverse DNS and history. Needs a free v3 key.", fields: [r7f("vt_key", "VirusTotal API v3 key", "password")], paid: false },
    { tok: "abuseipdb", n: "AbuseIPDB", p: "AbuseIPDB", i: "shield-warning", desc: "IP reputation and geolocation — abuse confidence score per address. Free key: 1,000 lookups/day.", fields: [r7f("abuseipdb_key", "AbuseIPDB API key", "password")], paid: false },
    { tok: "leakix", n: "LeakIX", p: "LeakIX", i: "magnifying-glass", desc: "Breach and exposure data — open ports, leaked credentials, misconfigured services. Free key, generous limits.", fields: [r7f("leakix_key", "LeakIX API key", "password")], paid: false },
    { tok: "urlhaus", n: "URLhaus", p: "abuse.ch", i: "arrow-square-out", desc: "Malicious URLs and payloads hosted on or from the address. abuse.ch now requires a free Auth-Key on every API call.", fields: [r7f("urlhaus_key", "URLhaus API key", "password")], paid: false },
  ];
  // free keyless OSINT feeds for domain seeds
  const R7_OSINT = [
    { sw: "osint_hackertarget", n: "HackerTarget Host Search", p: "hackertarget.com", i: "magnifying-glass", desc: "Hosts sharing an IP, from hackertarget.com. Keyless, rate-limited." },
    { sw: "osint_wayback", n: "Wayback Machine CDX", p: "Internet Archive", i: "clock-counter-clockwise", desc: "Historically archived hostnames for the domain — finds forgotten sub-domains. Keyless." },
    { sw: "osint_certspotter", n: "Cert Spotter", p: "SSLMate", i: "certificate", desc: "A second certificate-transparency index, cross-checks crt.sh. Keyless free tier." },
    { sw: "osint_anubis", n: "Anubis", p: "anubisdb.com", i: "hourglass", desc: "Sub-domain database built from CT logs. Keyless — the highest-yield name source we measured (743 names in 0.4 s for one large .com)." },
    { sw: "osint_rapiddns", n: "RapidDNS", p: "rapiddns.io", i: "list-magnifying-glass", desc: "Sub-domain list scraped from a public DNS index. Keyless — 89 names in 1.3 s measured for the same domain." },
    { sw: null, n: "urlscan.io", p: "urlscan GmbH", i: "eye", desc: "Pages urlscan has already scanned for the domain. Anonymous search returns nothing, so it runs only when a free API key is present.", fields: [r7f("urlscan_key", "urlscan.io API key (required)", "password")] },
    { sw: null, n: "SecurityTrails", p: "SecurityTrails", i: "file-search", desc: "Historic DNS and sub-domain records. Runs as soon as a free-tier key is present.", fields: [r7f("securitytrails_key", "SecurityTrails API key", "password")] },
    { sw: null, n: "ProjectDiscovery Chaos", p: "ProjectDiscovery", i: "shuffle", desc: "Community inventory of internet-exposed services per org. Runs as soon as a free key is present.", fields: [r7f("chaos_key", "Chaos API key", "password")] },
  ];
  const R7_CONN_TABS = ["Summary", "Settings", "Types"];  // only tabs backed by real data — no invented queries/feeds/releases

  const r7ver = (str) => ((str || "").match(/v?\d[\w.+-]*/) || [""])[0];
  const r7bool = (k, l) => r7f(k, l, "bool");

  /* live connector catalogue — every entry is a flag or key the backend actually reads */
  /* who builds each engine — shown under the name instead of a generic "Open-source engine" */
  const R7_VENDOR = { nmap: "Nmap Project", naabu: "ProjectDiscovery", nuclei: "ProjectDiscovery", httpx: "ProjectDiscovery",
    tlsx: "ProjectDiscovery", katana: "ProjectDiscovery", cdncheck: "ProjectDiscovery", subfinder: "ProjectDiscovery",
    dnsx: "ProjectDiscovery", asnmap: "ProjectDiscovery", masscan: "Robert Graham · open source", nikto: "CIRT.net", zap: "ZAP project · open source",
    sslscan: "rbsec · open source", testssl: "testssl.sh project", whatweb: "MorningStar Security", wafw00f: "EnableSecurity",
    amass: "OWASP", theharvester: "Christian Martorella · open source",
    gau: "Luca Carettoni · open source", mapcidr: "ProjectDiscovery", findomain: "Findomain · open source",
    gospider: "jaeles-project · open source", xnlinkfinder: "xnl-h4ck3r · open source", hakrawler: "hakluke · open source",
    assetfinder: "tomnomnom · open source", curl: "curl project", openssl: "OpenSSL Project", dig: "ISC BIND", chromium: "Chromium project" };
  /* vendor logos, stored in /static/logos so they load offline inside the sandbox (no third-party fetch at runtime) */
  const R7_LOGO = {
    "engine:nmap": "nmap.png", "engine:naabu": "projectdiscovery.png", "engine:nuclei": "projectdiscovery.png", "engine:httpx": "projectdiscovery.png",
    "engine:tlsx": "projectdiscovery.png", "engine:katana": "projectdiscovery.png", "engine:cdncheck": "projectdiscovery.png",
    "engine:subfinder": "projectdiscovery.png", "engine:dnsx": "projectdiscovery.png", "engine:asnmap": "projectdiscovery.png",
    "engine:masscan": "github.png", "engine:sslscan": "github.png", "engine:theharvester": "github.png",
    "engine:gau": "github.png", "engine:mapcidr": "projectdiscovery.png",
    "engine:nikto": "nikto.gif", "engine:testssl": "testssl.png", "engine:whatweb": "morningstar.png", "engine:wafw00f": "wafw00f.png",
    "engine:amass": "owasp.png", "psrc:internetdb": "shodan.png", "psrc:crtsh": "sectigo.png", "psrc:alienvault": "otx.ico",
    "psrc:virustotal": "virustotal.png", "psrc:abuseipdb": "abuseipdb.png", "psrc:leakix": "leakix.png", "psrc:urlhaus": "abusech.png",
    "osint:osint_hackertarget": "hackertarget.ico", "osint:osint_wayback": "archive.png", "osint:osint_certspotter": "sslmate.png",
    "osint:urlscan_key": "urlscan.png", "osint:securitytrails_key": "securitytrails.png", "osint:chaos_key": "projectdiscovery.png",
    rdap: "ripe.png", nessus: "tenable.png", openvas: "greenbone.png", kev: "cisa.png", epss: "first.png", nvd: "nist.png",
    screenshot: "chromium.png", edr: "crowdstrike.png", webhook: "slack.png", teams: "teams.png", splunk: "splunk.png" };
  const R7_LOGO_TINT = ["#e7ecfe:#2b4bf2", "#dcefe4:#1e7f4f", "#fdf1e7:#9a5b00", "#f3e8fd:#7c3aed", "#fde8e7:#b42318"];
  const r7logo = (c, size = 44) => {
    const f = R7_LOGO[c.id];
    const box = `size-[${size}px] rounded-xl grid place-items-center shrink-0 overflow-hidden`;
    if (f) return `<span class="${box} bg-[#f6f7f9] border border-[#e4e6eb]"><img src="/static/logos/${f}" alt="${esc(c.p || c.n)} logo" loading="lazy" class="size-[${Math.round(size * 0.62)}px] object-contain"/></span>`;
    if (/^Aether$/.test(c.p || "") && typeof AETHER_LOGO === "function") return `<span class="${box}">${AETHER_LOGO(size)}</span>`;
    const h = [...c.n].reduce((a, ch) => (a * 31 + ch.charCodeAt(0)) >>> 0, 7);
    const [bg, fg] = R7_LOGO_TINT[h % R7_LOGO_TINT.length].split(":");
    const ini = (c.n.match(/[A-Za-z0-9]+/g) || ["?"]).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
    return `<span class="${box} text-[14px] font-bold" style="background:${bg};color:${fg}">${esc(ini)}</span>`;
  };
  /* A failed check is either "needs setup" (no key, not installed, not configured — nothing is broken) or a real
     failure (the service answered with an error or could not be reached). Mixing them made the page look broken. */
  const R7_SETUP_RX = /add (an? |the )?.*key|key first|not installed|is disabled|disabled in settings|not set|are required|is required|no .*url|not configured|answers anonymous/i;
  const r7resKind = (r) => !r ? "" : r.ok ? "ok" : R7_SETUP_RX.test(r.detail || "") ? "setup" : "fail";

  function r7connList(s, ig) {
    const tools = ig.tools || {}, ctx = ig.context || {}, n = ig.nessus || {};
    const PS = new Set((s.passive_sources || "").split(",").map((x) => x.trim()).filter(Boolean));
    const out = [];
    R7_ENGINE_ORDER.forEach((k) => {
      const sp = R7_ENGINE[k] || {}, t = tools[k] || {};
      const isPaid = sp.paid || false;
      const verText = t.found ? "installed" : (isPaid ? "Paid · not installed" : "not installed");
      out.push({ id: "engine:" + k, n: t.label || k, p: R7_VENDOR[k] || "Open-source project", i: sp.i || "gear", cat: sp.cat || "Discovery",
        ver: r7ver(t.version) || verText, desc: t.what || "", detected: !!t.found,
        on: !!t.found && (sp.sw ? s[sp.sw] === "1" : true), sw: sp.sw || null, fields: sp.fields || [], note: sp.note || `Wired into the scan pipeline: ${t.wired || "detected only"}.`,
        test: k, paid: isPaid });
    });
    R7_PSRC.forEach((c) => {
      const keyField = (c.fields || []).find((f) => f.t === "password" && !/optional/i.test(f.l || ""));
      const needsKey = !c.keyless && !!keyField && !s[keyField.k];
      out.push({ id: "psrc:" + c.tok, n: c.n, p: c.p, i: c.i, cat: "Passive Data Sources", ver: c.keyless ? "keyless" : "API key",
        desc: c.desc, detected: true, on: PS.has(c.tok) && !needsKey, needsKey: PS.has(c.tok) && needsKey, psrc: c.tok, fields: c.fields || [],
        note: "Passive lookups send no packets to the target.", test: c.tok, paid: c.paid || false });
    });
    R7_OSINT.forEach((c) => {
      const hasKey = c.sw === null && c.fields.length ? !!s[c.fields[0].k] : true;
      out.push({ id: "osint:" + (c.sw || c.fields[0].k), n: c.n, p: c.p, i: c.i, cat: "Passive Data Sources", ver: c.sw ? "keyless" : "needs key",
        desc: c.desc, detected: true, on: c.sw ? s[c.sw] === "1" : hasKey, needsKey: !c.sw && !hasKey, sw: c.sw, fields: c.fields || [], note: c.note || "",
        test: c.fields && c.fields.length ? c.fields[0].k : (c.sw || c.tok), paid: c.paid || false });
    });
    out.push({ id: "cdnranges", n: "CDN / cloud-edge ranges", p: "Aether", i: "cloud", cat: "Port & Service Discovery", ver: "local lists",
      desc: "Recognises CDN and shared-edge addresses (Cloudflare, Fastly, CloudFront, Google, Akamai) from each provider's published IP range list, so they get the top-port sweep only. Replaced cdncheck; no packet goes to the address.",
      detected: true, on: s.cdncheck_enabled === "1", sw: "cdncheck_enabled",
      fields: [r7f("cdn_ranges_refresh_days", "Refresh the range lists every N days (0 = never)"), r7f("cdn_ranges_timeout", "Time limit per list download (seconds)")],
      note: "The lists ship with the scanner and the image build refreshes them; a scanner with internet refreshes its copy in the background at most once per period. Nothing is downloaded when EASM_OFFLINE=1." });
    out.push({ id: "rdap", n: "RDAP whois + RIPEstat", p: "RIRs", i: "identification-card", cat: "Passive Data Sources", ver: "keyless",
      desc: "Owner, net range, abuse contact, announced prefix and origin AS for every discovered address. Always on.", detected: true, on: true, sw: null, locked: true,
      fields: [r7f("outside_tls_insecure", "Allow untrusted certificates for outside lookups (1 = on, 0 = off)")],
      note: "Core attribution data — always queried, cannot be turned off. With “Allow untrusted certificates” on (the default), RDAP, RIPEstat, InternetDB, crt.sh and the reputation / OSINT lookups work through a network that re-signs HTTPS (Zscaler) with no CA file; set 0 to check certificates (then put the proxy's root CA in easm/certs)." });
    out.push({ id: "nessus", n: "Nessus", p: "Tenable", i: "bug", cat: "Vulnerabilities", ver: r7ver(n.version) || "",
      desc: "Authenticated deep vulnerability scanning. On Manager / Tenable.io / Tenable.sc, EASM launches scans over the API. On Nessus Essentials / Professional (where Tenable blocks the scan API), run the scan in the Nessus UI and use “Import results now” to pull the findings in.", detected: true,
      on: s.nessus_enabled === "1", sw: "nessus_enabled", test: "nessus", importAction: "/nessus/import-results", paid: true, status: n.ok ? `connected · ${esc(n.licence || "ok")} ${esc(n.version || "")}` : (n.enabled ? esc(n.error || "unreachable") : "not configured"),
      fields: [r7f("nessus_url", "Server URL", "text", "https://127.0.0.1:8834"), r7f("nessus_access_key", "Access key", "password"), r7f("nessus_secret_key", "Secret key", "password"),
        r7f("nessus_user", "Username (instead of keys)", "text"), r7f("nessus_pass", "Password", "password"), r7f("nessus_policy", "Scan policy / template", "text", "Basic Network Scan"), r7bool("nessus_verify", "Verify the server TLS certificate")] });
    out.push({ id: "openvas", n: "OpenVAS / Greenbone", p: "Greenbone", i: "shield-check", cat: "Vulnerabilities", ver: "GMP server",
      desc: "Free deep vulnerability scanner over GMP — the alternative to Nessus when there is no licence.", detected: true,
      on: s.openvas_enabled === "1", sw: "openvas_enabled", status: s.openvas_enabled === "1" ? `pointed at ${esc(s.openvas_host || "127.0.0.1")}:${esc(s.openvas_port || "9390")}` : "not configured",
      fields: [r7f("openvas_host", "Host"), r7f("openvas_port", "Port"), r7f("openvas_user", "Username"), r7f("openvas_pass", "Password", "password"), r7f("openvas_config", "Scan config", "text", "Full and fast")] });
    out.push({ id: "deeppolicy", n: "Deep-Scan Policy", p: "Aether", i: "calendar-check", cat: "Vulnerabilities", ver: "policy",
      desc: "Choose which deep vulnerability scanner(s) run on targets — Nessus (paid Tenable), OpenVAS (free Greenbone), or both.", detected: true,
      on: ((s.deep_scan_engine || "").split(",").some((e) => e.trim() && e.trim() !== "off")) || s.nessus_enabled === "1" || s.openvas_enabled === "1", swKey: "deep_scan_engine", swOff: "off", noSwitch: true,
      fields: [r7bool("nessus_enabled", "Nessus deep scans (paid Tenable scanner)"), r7bool("openvas_enabled", "OpenVAS deep scans (free Greenbone scanner)"),
        r7f("deep_scan_engine", "Deep-scan engine(s)", "select", "", [["openvas", "OpenVAS only"], ["nessus", "Nessus only"], ["nessus,openvas", "Both Nessus + OpenVAS"], ["off", "Off — on-demand only"]]),
        r7bool("first_scan_deep", "Run automatically on a target's first scan"), r7bool("deep_scan_biweekly", "Repeat every 14 days")] });
    out.push({ id: "kev", n: "CISA KEV Catalog", p: "CISA", i: "seal-warning", cat: "Enrichment", ver: "hosted feed", desc: "Known Exploited Vulnerabilities list used to flag CVEs already being exploited in the wild.", detected: true, on: true, sw: null, fields: [], locked: true, test: "kev", paid: false });
    out.push({ id: "epss", n: "First EPSS", p: "FIRST.org", i: "chart-line", cat: "Enrichment", ver: "hosted API", desc: "Exploit Prediction Scoring System probabilities enriched onto every vulnerability.", detected: true, on: true, sw: null, fields: [], locked: true, test: "epss", paid: false });
    out.push({ id: "nvd", n: "NIST NVD", p: "NIST", i: "database", cat: "Enrichment", ver: "hosted API", desc: "Vulnerability descriptions and CVSS vectors for findings that arrive without them.", detected: true, on: true, sw: null, fields: [], locked: true, test: "nvd", paid: false });
    out.push({ id: "screenshot", n: "Page Screenshots", p: "Aether", i: "camera", cat: "Web & TLS Fingerprinting", ver: "built-in",
      desc: "Captures each discovered web page with a local headless Chrome for the Screenshots inventory.", detected: true,
      on: s.screenshot_enabled === "1", sw: "screenshot_enabled", fields: [r7f("screenshot_cap", "Max screenshots per scan")], test: "screenshot", paid: false });
    out.push({ id: "takeover", n: "Subdomain Takeover Checks", p: "Aether", i: "link-break", cat: "Domain Reconnaissance", ver: "built-in",
      desc: "Resolves discovered CNAMEs against the can-i-take-over-xyz reference to find dangling sub-domains.", detected: true,
      on: s.takeover_enabled === "1", sw: "takeover_enabled", fields: [r7bool("takeover_http", "HTTP-probe each candidate to confirm the unclaimed fingerprint")] });
    out.push({ id: "edr", n: "EDR Asset Context", p: "CrowdStrike Falcon", i: "shield-star", cat: "Assets & Identities", ver: ctx.connected ? "connected" : "not connected",
      desc: "Read-only link to the Falcon/EDR asset console: managed-vs-shadow attribution, LOB, node type, OS, detections and Spotlight findings.", detected: true,
      on: !!ctx.connected, sw: null, noSwitch: true, status: ctx.connected ? `reading ${esc(ctx.file || "console database")}` : "no console database path set",
      fields: [r7f("console_db", "Console database path", "text", "/path/to/console.db"), r7bool("ctx_inventory", "LOB / MSP / node type / OS from the inventory"),
        r7bool("ctx_matrix", "Communication-matrix rules that expose this IP"), r7bool("ctx_detections", "CrowdStrike detections + Spotlight findings")] });
    out.push({ id: "webhook", n: "Webhook (Slack / generic JSON)", p: "HTTP", i: "webhooks-logo", cat: "Alert Delivery", ver: "",
      desc: "Posts every raised alert as JSON — works directly with a Slack incoming webhook.", detected: true,
      on: !!s.webhook_url, noSwitch: true, test: "webhook", fields: [r7f("webhook_url", "Endpoint URL", "text", "https://hooks.slack.com/services/…")] });
    out.push({ id: "teams", n: "Microsoft Teams", p: "Microsoft", i: "microsoft-teams-logo", cat: "Alert Delivery", ver: "",
      desc: "Adaptive-card style payload to a Teams channel connector.", detected: true,
      on: s.notify_teams === "1" && !!s.teams_webhook_url, sw: "notify_teams", test: "teams", fields: [r7f("teams_webhook_url", "Incoming webhook URL", "text", "https://outlook.office.com/webhook/…")] });
    out.push({ id: "splunk", n: "Splunk (HTTP Event Collector)", p: "Splunk", i: "funnel-simple", cat: "Alert Delivery", ver: "",
      desc: "Streams alerts into a Splunk index over HEC so the SIEM keeps the same event history.", detected: true,
      on: s.notify_splunk === "1" && !!(s.splunk_hec_url && s.splunk_hec_token), sw: "notify_splunk", test: "splunk",
      fields: [r7f("splunk_hec_url", "HEC URL", "text", "https://splunk.example.com:8088"), r7f("splunk_hec_token", "HEC token", "password"),
        r7f("splunk_index", "Index"), r7f("splunk_sourcetype", "Sourcetype"), r7bool("splunk_verify", "Verify the Splunk server TLS certificate")] });
    /* outside integrations (easm/integrations.py): ticketing, SIEM export, scheduled inventory export + summary report */
    const SEVS = [["critical", "Critical only"], ["high", "High and above"], ["medium", "Medium and above"], ["low", "Low and above"]];
    out.push({ id: "jira", n: "Jira", p: "Atlassian", i: "ticket", cat: "Ticketing", ver: "REST API v2",
      desc: "Creates a Jira issue from a finding or an alert, stores its key and link on the item and pulls its status back on demand.", detected: true,
      on: s.jira_enabled === "1" && !!(s.jira_url && s.jira_token && s.jira_project), sw: "jira_enabled", test: "jira",
      note: "Jira Cloud: fill in the account e-mail and an API token. Jira Server / Data Center: leave the e-mail empty and use a personal access token.",
      fields: [r7f("jira_url", "Site URL", "text", "https://yourcompany.atlassian.net"), r7f("jira_email", "Account e-mail (Cloud)", "text", "secops@yourcompany.com"),
        r7f("jira_token", "API token / PAT", "password"), r7f("jira_project", "Project key", "text", "SEC"), r7f("jira_issue_type", "Issue type", "text", "Task"),
        r7bool("jira_verify", "Verify the Jira server TLS certificate")] });
    out.push({ id: "servicenow", n: "ServiceNow", p: "ServiceNow", i: "ticket", cat: "Ticketing", ver: "Table API",
      desc: "Opens a ServiceNow record (an incident by default) from a finding or an alert, with urgency and impact from its severity, and syncs its state back.", detected: true,
      on: s.servicenow_enabled === "1" && !!(s.servicenow_url && s.servicenow_user && s.servicenow_pass), sw: "servicenow_enabled", test: "servicenow",
      fields: [r7f("servicenow_url", "Instance URL", "text", "https://yourinstance.service-now.com"), r7f("servicenow_user", "User"),
        r7f("servicenow_pass", "Password", "password"), r7f("servicenow_table", "Table", "text", "incident"), r7bool("servicenow_verify", "Verify the ServiceNow TLS certificate")] });
    out.push({ id: "ticket_auto", n: "Automatic ticketing", p: "Aether", i: "robot", cat: "Ticketing", ver: "built-in",
      desc: "Opens a ticket for each new confirmed finding at or above the chosen severity. It starts from the moment it is turned on, so existing findings are not ticketed.", detected: true,
      on: s.ticket_auto_enabled === "1", sw: "ticket_auto_enabled",
      fields: [r7f("ticket_auto_system", "Ticketing system", "select", "", [["jira", "Jira"], ["servicenow", "ServiceNow"]]),
        r7f("ticket_auto_min_severity", "Minimum severity", "select", "", SEVS)] });
    out.push({ id: "siem_splunk", n: "Splunk SIEM export", p: "Splunk", i: "funnel-simple", cat: "SIEM Export", ver: "HTTP Event Collector",
      desc: "Pushes every new change and new finding to Splunk as easm:change / easm:finding events. Uses the HEC URL, token and index set on the Splunk alert connector.", detected: true,
      on: s.siem_splunk_enabled === "1" && !!(s.splunk_hec_url && s.splunk_hec_token), sw: "siem_splunk_enabled", test: "siem_splunk",
      fields: [r7f("splunk_hec_url", "HEC URL", "text", "https://splunk.example.com:8088"), r7f("splunk_hec_token", "HEC token", "password"),
        r7f("splunk_index", "Index"), r7f("siem_push_minutes", "Push every (minutes, 0 = only on demand)"), r7bool("splunk_verify", "Verify the Splunk server TLS certificate")] });
    out.push({ id: "siem_webhook", n: "SIEM webhook (JSON)", p: "HTTP", i: "webhooks-logo", cat: "SIEM Export", ver: "",
      desc: "Pushes new changes and findings as batched JSON to any collector. When a secret is set, each body is signed with HMAC-SHA256 in X-EASM-Signature.", detected: true,
      on: s.siem_webhook_enabled === "1" && !!s.siem_webhook_url, sw: "siem_webhook_enabled", test: "siem_webhook",
      fields: [r7f("siem_webhook_url", "Endpoint URL", "text", "https://collector.example.com/easm"), r7f("siem_webhook_secret", "Signing secret (optional)", "password"),
        r7f("siem_push_minutes", "Push every (minutes, 0 = only on demand)")] });
    out.push({ id: "inventory_export", n: "Scheduled inventory export", p: "Aether", i: "file-csv", cat: "Reporting", ver: "built-in",
      desc: "Writes the host and domain inventory as CSV and/or JSON into the exports folder on a schedule. Download the files from GET /api/easm/exports.", detected: true,
      on: s.export_enabled === "1", sw: "export_enabled", test: "inventory_export",
      fields: [r7f("export_hours", "Every (hours)"), r7f("export_format", "Format", "select", "", [["csv", "CSV"], ["json", "JSON"], ["both", "CSV and JSON"]]),
        r7f("export_keep", "Files kept per kind")] });
    out.push({ id: "summary_report", n: "Scheduled summary report", p: "Aether", i: "newspaper", cat: "Reporting", ver: "built-in",
      desc: "Sends a short surface summary (findings, changes, alerts, riskiest hosts) through the alert channels that are on — webhook, Teams, Splunk. Test sends one now.", detected: true,
      on: s.report_enabled === "1", sw: "report_enabled", test: "summary_report",
      fields: [r7f("report_hours", "Every (hours, also the reporting period)")] });
    /* single sign-on has its own page under Administration → Single sign-on (auth.js ssoView) */
    return out;
  }

  /* which unified-model node each connector fulfils + the properties its list query returns */
  const R7_CONN_NODE = {
    "CISA KEV Catalog": "Vulnerability", "First EPSS": "Vulnerability", "MITRE ATT&CK": "Technique", "NIST NVD": "Vulnerability",
    "Aether Vulnerability Enrichment": "Vulnerability", "MITRE CWE": "Weakness", "OpenVAS / Greenbone": "Vulnerability", "Nessus": "Vulnerability",
    "Aether Correlation Engine": "Machine", "CrowdStrike Falcon": "Machine", "ServiceNow CMDB": "Machine", "NetBox": "IpAddress", "Jira": "Ticket",
    "Aether Passive Recon": "IpAddress", "Aether Active Scan": "NetworkService", "UpGuard": "Domain",
  };
  const R7_NODE_PROPS = {
    Machine: ["m.name", "m.os_family", "m.class", "m.asset_type"], IpAddress: ["m.value", "m.ip_version", "m.network", "m.public"],
    NetworkService: ["m.ip", "m.port", "m.protocol", "m.service"], Certificate: ["m.subject_common_name", "m.issuer", "m.not_valid_after"],
    Domain: ["m.value", "m.registrar", "m.active"], User: ["m.name", "m.type", "m.source", "m.target"],
    Vulnerability: ["m.cve", "m.cvss_score", "m.kev", "m.epss"], Technique: ["m.technique_id", "m.name", "m.tactic"],
    Weakness: ["m.cwe_id", "m.name"], Ticket: ["m.ticket_id", "m.status"],
  };
  const R7_NODE_CORR = {
    Machine: ["device_id", "nic_mac"], IpAddress: ["value", "network"], NetworkService: ["ip_port_protocol"],
    Certificate: ["serial_number", "public_key"], Domain: ["value"], User: ["email"],
    Vulnerability: ["cve"], Technique: ["id"], Weakness: ["cwe_id"], Ticket: ["ticket_id"],
  };
  const R7_CONN_CATNODE = { Certificates: "Certificate", Vulnerabilities: "Vulnerability", Enrichment: "Vulnerability",
    "Passive Data Sources": "IpAddress", "Port & Service Discovery": "NetworkService", "Web & TLS Fingerprinting": "NetworkService",
    "Domain Reconnaissance": "Domain", "Assets & Identities": "Machine", "Alert Delivery": "Machine", Ticketing: "Ticket", "SIEM Export": "Machine", Reporting: "Machine", Discovery: "NetworkService" };
  const r7connNode = (c) => R7_CONN_NODE[c.n] || R7_CONN_CATNODE[c.cat] || "Machine";
  /* real object counts from /overview, so the Types tab never invents an ingestion number */
  const r7nodeCount = (ov, node) => {
    const A = (ov && ov.assets) || {};
    return { Machine: A.assets || 0, IpAddress: (ov && ov.hosts_up) || 0, NetworkService: (ov && ov.open_ports) || 0,
      Domain: A.domains || 0, Certificate: (ov && ov.tls_stats && ov.tls_stats.total) || 0, Vulnerability: (ov && ov.vulns && ov.vulns.total) || 0,
      User: A.identities || 0 }[node] || 0;
  };

  function r7connPanel(c, ctx, openTab) {
    c = Object.assign({ deps: [], ing: 0, fields: [], note: "", status: "", detected: true }, c);
    const deps = c.deps, ing = c.ing;
    let b;
    const back = el(`<div class="easm-drawer fixed inset-0 z-[70] bg-black/35"></div>`);
    const panel = el(`<div class="easm-drawer fixed z-[75] top-0 right-0 bottom-0 w-[min(640px,100vw)] bg-white shadow-2xl flex flex-col">
      <div class="px-5 pt-5 border-b border-[#e4e6eb] shrink-0">
        <div class="flex items-start gap-3">
          <span class="size-10 rounded-lg grid place-items-center shrink-0 text-white" style="background:${c.on ? "#17181c" : "#8d95a1"}">${ph(c.i, "text-[18px]")}</span>
          <div class="min-w-0 flex-1"><div class="text-[16px] font-semibold text-[#17181c] truncate">${esc(c.n)}</div>
            <div class="text-[13px] text-[#6b7280] truncate">${esc(c.p)} · ${esc(c.cat)}${c.ver ? " · " + esc(c.ver) : ""}</div></div>
          ${c.on ? `<span class="shrink-0 inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-1 text-[12.5px] font-medium" style="background:#dcefe4;color:#1e7f4f">${ph("toggle-left", "text-[14px]")}Turned on</span>`
        : `<span class="shrink-0 inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-1 text-[12.5px] font-medium" style="background:#e8ebf0;color:#3c4048">${ph("toggle-right", "text-[14px]")}Turned off</span>`}
          <button id="cn-x" class="btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
        <div class="flex gap-6 mt-3 -mb-px overflow-x-auto">${R7_CONN_TABS.map((t, i) => `<button data-ctab="${t}" class="r7tab !text-[13.5px] !px-1 shrink-0 ${i ? "" : "on"}">${t}</button>`).join("")}</div></div>
      <div id="cn-body" class="flex-1 overflow-y-auto px-5 py-4 text-[13.5px] text-[#3c4048]"></div></div>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; escClose(panel, close);
    $("#cn-x", panel).onclick = close;
    const field = (l, val) => `<div class="py-2.5 border-b border-[#edeff2] last:border-0 flex items-start justify-between gap-4">
      <div class="text-[13px] text-[#6b7280] shrink-0 inline-flex items-center gap-1.5">${esc(l)}${ph("info", "text-[12px]")}</div>
      <div class="text-right min-w-0 break-words">${val}</div></div>`;

    /* every write goes through /settings; the API answers with the new full settings object, so the panel
       re-opens on live values instead of a stale snapshot */
    const commit = async (patch) => {
      const body = Object.assign({}, patch);
      if (c.psrc) {                                   // passive sources are one shared list, not a flag
        const set = new Set((ctx.s.passive_sources || "").split(",").map((x) => x.trim()).filter(Boolean));
        if (body.__on === true) set.add(c.psrc); else if (body.__on === false) set.delete(c.psrc);
        delete body.__on;
        body.passive_sources = [...set].join(",");
      }
      ctx.s = await api("/settings", { method: "PUT", body });
      if (ctx.refresh) ctx.refresh();
      return ctx.s;
    };
    const reopen = (tab) => { close(); r7connPanel(r7connList(ctx.s, ctx.ig).find((x) => x.id === c.id) || c, ctx, tab); };
    const flip = async (on) => {
      const patch = c.psrc ? { __on: on } : c.swKey ? { [c.swKey]: on ? (ctx.s[c.swKey] === "off" ? "nessus" : ctx.s[c.swKey]) : "off" } : { [c.sw]: on ? "1" : "0" };
      if (c.sw === "fast_enabled" && !on && !(await askConfirm({ title: `Turn off ${c.n}?`, danger: true, verb: "Turn off fast discovery",
        body: `${c.n} shares its switch with the fast discovery phase. Turning it off stops naabu and masscan port discovery for every seed.` }))) return;
      try { await commit(patch); toast(`${c.n} turned ${on ? "on" : "off"}`); reopen("Summary"); } catch (e) { toast(e.message, true); }
    };
    const collect = (scope) => { const body = {}; scope.querySelectorAll("[data-ck]").forEach((e) => { body[e.dataset.ck] = e.type === "checkbox" ? (e.checked ? "1" : "0") : e.value; }); return body; };
    const runTest = async (stat, ch) => {
      stat.textContent = "saving, then testing…"; stat.style.color = "#6b7280";
      try {
        await commit(collect(b));
        const r = await api("/connectors/test/" + ch, { method: "POST" });
        const ok = r.ok;
        stat.textContent = ok ? (r.detail || "working") : ("✗ " + (r.detail || "failed"));
        stat.style.color = ok ? "#1e7f4f" : "#b3261e";
        if (r.quota) stat.textContent += ` · ${r.quota}`;
        toast(ok ? `${c.n}: connection good` : `${c.n}: ${r.detail || "test failed"}`, !ok);
        if (ok) reopen("Settings");
      } catch (e) { stat.textContent = "✗ " + e.message; stat.style.color = "#b3261e"; }
    };
    const inputCls = "w-full rounded-lg border border-[#e4e6eb] bg-white px-3 py-2 text-[13.5px] outline-none focus:border-[#b9bfcc]";
    const ctrl = (f, val) => f.t === "select"
      ? `<select data-ck="${f.k}" class="${inputCls} cursor-pointer">${(f.opts || []).map(([ov, ol]) => `<option value="${esc(ov)}" ${String(val) === String(ov) ? "selected" : ""}>${esc(ol)}</option>`).join("")}</select>`
      : f.t === "bool"
        ? `<label class="relative inline-flex items-center cursor-pointer"><input data-ck="${f.k}" type="checkbox" ${val === "1" ? "checked" : ""} class="sr-only peer"/><div class="w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2b4bf2] transition-colors relative"><div class="absolute top-0.5 left-0.5 size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></div></div></label>`
        : `<input data-ck="${f.k}" type="${f.t === "password" ? "password" : "text"}" value="${esc(val)}" placeholder="${esc(f.ph || "")}" autocomplete="off" spellcheck="false" class="${inputCls}${f.t === "password" || /url|key|token|_db|path/.test(f.k) ? " font-mono !text-[12.5px]" : ""}"/>`;
    const draw = (tab) => {
      b = $("#cn-body", panel);
      if (tab === "Summary") {
        b.innerHTML = `${field("Turned on", c.on ? r7stPill("On") : r7stPill("Off"))}
          ${c.detected === undefined ? "" : field("Available on this host", c.detected ? r7stPill("Complete") : r7stPill("Failed"))}
          ${c.status ? field("Last check", esc(c.status)) : ""}
          ${field("Version number", `<span class="tnum">${esc(c.ver || "—")}</span>`)}
          ${field("Publisher", esc(c.p))}${field("Category", esc(c.cat))}
          ${field("Connector dependencies", deps.length ? deps.map((d) => `<span class="r7pill-nr mr-1.5">${esc(d)}</span>`).join("") : `<span class="text-[#6b7280]">None</span>`)}
          ${ing ? field("Objects fed into the model", `<span class="tnum">${fmt(ing)}</span>`) : ""}
          <div class="mt-4 text-[14px] font-semibold text-[#17181c]">Description</div>
          <p class="mt-1.5 leading-relaxed">${esc(c.desc)}</p>
          ${c.note ? `<div class="mt-3 text-[13px] text-[#6b7280] leading-relaxed">${esc(c.note)}</div>` : ""}
          <div class="mt-4 text-[14px] font-semibold text-[#17181c]">Components</div>
          <div class="mt-1.5 flex flex-wrap gap-2">${["Profiles", "Import feeds", "Types", "Workflows and functions"].map((x) => `<span class="r7chip">${x}</span>`).join("")}</div>
          <div class="mt-5 flex items-center gap-2 flex-wrap">${c.noSwitch || c.locked ? ""
          : c.on ? `<button data-cn-off class="r7btn h-9 inline-flex items-center gap-1.5">${ph("toggle-right", "text-[14px]")}Turn off</button>`
            : `<button data-cn-on class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("toggle-left", "text-[14px]")}Turn on</button>`}
            ${c.fields.length || c.test ? `<button data-cn-goto="Settings" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("sliders-horizontal", "text-[14px]")}Configure</button>` : ""}
            <button data-cn-goto="Types" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("graph", "text-[14px]")}What it fills</button></div>`;
      } else if (tab === "Settings") {
        const S = ctx.s;
        const rows = (c.fields || []).map((f) => `<div class="py-3 border-b border-[#edeff2] last:border-0 grid sm:grid-cols-[200px_1fr] items-center gap-3">
          <div class="text-[13px] text-[#6b7280]">${esc(f.l)}</div><div>${ctrl(f, S[f.k] == null ? "" : S[f.k])}</div></div>`).join("");
        const swRow = c.noSwitch || c.locked ? "" : `<div class="py-3 border-b border-[#edeff2] grid sm:grid-cols-[200px_1fr] items-center gap-3">
          <div class="text-[13px] text-[#6b7280]">Connector state</div>
          <div class="flex items-center gap-2.5"><button data-cn-switch class="r7btn h-9 inline-flex items-center gap-1.5">${ph(c.on ? "toggle-right" : "toggle-left", "text-[14px]")}Turn ${c.on ? "off" : "on"}</button>
            <span class="text-[12.5px] ${c.on ? "text-[#1e7f4f]" : "text-[#6b7280]"}">${c.on ? "Turned on" : "Turned off"}</span></div></div>`;
        b.innerHTML = `<div class="text-[14px] font-semibold text-[#17181c] mb-1">Connector settings</div>
          <div class="text-[13px] text-[#6b7280] mb-4 leading-relaxed">${esc(c.note || "Saved to the Aether settings store — the next scan picks it up.")}</div>
          ${c.locked && !(c.fields || []).length ? `<div class="r7card p-4 text-[13px] text-[#6b7280] leading-relaxed">Always on, no credentials and nothing to tune: this is core platform data that every scan uses.</div>` : `
            ${swRow}${rows || `<div class="py-3 text-[13px] text-[#6b7280]">No settings for this connector — use the switch above.</div>`}
            <div class="flex items-center gap-2 mt-5 flex-wrap">
              <button data-cn-save class="h-9 px-4 rounded-md text-[14px] font-medium text-white" style="background:#2b4bf2">Save configuration</button>
              ${c.test ? `<button data-cn-test class="r7btn h-9 inline-flex items-center gap-1.5">${ph("lightning", "text-[13px]")}Test connection</button>` : ""}
              ${c.importAction ? `<button data-cn-import class="r7btn h-9 inline-flex items-center gap-1.5">${ph("download-simple", "text-[13px]")}Import results now</button>` : ""}
              <span data-cn-stat class="text-[12.5px] text-[#6b7280]"></span></div>`}`;
        const sv = b.querySelector("[data-cn-save]");
        if (sv) sv.onclick = async () => { sv.disabled = true; try { await commit(collect(b)); toast(`${c.n} configuration saved`); reopen("Settings"); } catch (e) { toast(e.message, true); sv.disabled = false; } };
        const tb = b.querySelector("[data-cn-test]"); if (tb) tb.onclick = () => runTest(tb.nextElementSibling, c.test);
        const ib = b.querySelector("[data-cn-import]");
        if (ib) ib.onclick = async () => {
          const stat = ib.nextElementSibling; ib.disabled = true;
          const prev = ib.innerHTML; ib.innerHTML = `${ph("circle-notch", "spin text-[13px]")}Importing…`;
          if (stat) { stat.textContent = "Reading completed Nessus scans…"; stat.style.color = "#6b7280"; }
          try {
            const r = await api(c.importAction, { method: "POST", body: {} });
            const msg = r.message || `Imported ${r.findings || 0} findings across ${r.hosts || 0} host(s).`;
            if (stat) { stat.textContent = msg; stat.style.color = "#1e7f4f"; }
            toast(msg);
          } catch (e) {
            if (stat) { stat.textContent = e.message; stat.style.color = "#b42318"; }
            toast(e.message, true);
          } finally { ib.disabled = false; ib.innerHTML = prev; }
        };
        const tg = b.querySelector("[data-cn-switch]"); if (tg) tg.onclick = () => flip(!c.on);
      } else if (tab === "Types") {
        const node = r7connNode(c);
        const cov = (ctx && ctx.cov) || {}, ov = (ctx && ctx.ov) || {};
        const seenT = new Set();
        const types = [node, "IpAddress", "NetworkService", "Machine", "Certificate", "Domain", "Vulnerability"].filter((t) => {
          if (seenT.has(t)) return false;
          seenT.add(t);
          return t === node || (((cov[t] || {}).total) || 0) > 0;
        });
        b.innerHTML = `<div class="text-[13px] text-[#6b7280] mb-3">Asset types this connector feeds, with how complete and how well correlated the objects of each type are in the model today. Both figures are counted from the stored rows, not estimated.</div>
          ${types.map((t) => {
          const k = cov[t] || {}, n = k.total != null ? k.total : r7nodeCount(ov, t);
          const comp = k.completeness, corr = k.correlation;
          const fprops = R7_NODE_PROPS[t] || ["m.name", "m.first_seen", "m.last_seen"];
          const cprops = R7_NODE_CORR[t] || ["id"];
          return `<div class="r7card p-4 mb-3">
            <div class="flex items-center justify-between gap-2"><div class="text-[14px] font-semibold text-[#17181c]">${t}${t === node ? ` <span class="r7pill-nr ml-1.5">Primary</span>` : ""}</div>
              <div class="text-[12.5px] text-[#6b7280] tnum">${fmt(n)} ${t === "Vulnerability" ? "findings" : t === "NetworkService" ? "services" : "objects"} on the surface</div></div>
            <div class="mt-2 grid sm:grid-cols-2 gap-3">
              <div><div class="text-[12.5px] text-[#6b7280]">completeness (objects with their key properties filled)</div><div class="tnum text-[16px] font-semibold text-[#3b4cc0]">${comp == null ? "—" : comp + "%"}</div></div>
              <div><div class="text-[12.5px] text-[#6b7280]">correlation (objects linked to another type)</div><div class="tnum text-[16px] font-semibold text-[#3b4cc0]">${corr == null ? "—" : corr.toFixed(2)}</div></div></div>
            ${k.note ? `<div class="mt-2 text-[12px] text-[#6b7280] leading-relaxed">${esc(k.note)}</div>` : ""}
            <div class="mt-3 grid sm:grid-cols-2 gap-3 text-[12.5px]">
              <div><div class="text-[#6b7280] mb-1">Fulfilling properties</div>${fprops.map((p) => `<span class="r7chip !text-[11.5px] !py-0 !px-2">${esc(p.replace(/^m\./, ""))}</span>`).join("")}</div>
              <div><div class="text-[#6b7280] mb-1">Correlating properties</div>${cprops.map((p) => `<span class="r7chip !text-[11.5px] !py-0 !px-2">${esc(p)}</span>`).join("")}</div></div></div>`;
        }).join("")}`;
      }
      b.querySelectorAll("[data-cn-goto]").forEach((x) => x.onclick = () => {
        const tab = x.dataset.cnGoto;
        panel.querySelectorAll("[data-ctab]").forEach((y) => y.classList.toggle("on", y.dataset.ctab === tab));
        draw(tab);
      });
      const on = b.querySelector("[data-cn-on]"), off = b.querySelector("[data-cn-off]");
      if (on) on.onclick = () => flip(true);
      if (off) off.onclick = () => flip(false);
    };
    panel.querySelectorAll("[data-ctab]").forEach((btn) => btn.onclick = () => {
      panel.querySelectorAll("[data-ctab]").forEach((x) => x.classList.toggle("on", x === btn));
      draw(btn.dataset.ctab);
    });
    const start = R7_CONN_TABS.includes(openTab) ? openTab : "Summary";
    panel.querySelectorAll("[data-ctab]").forEach((x) => x.classList.toggle("on", x.dataset.ctab === start));
    draw(start);
  }

  async function r7connectors(v) {
    const st = state.r7connt = Object.assign({ tab: "all", q: "", cat: "", results: {}, ran: 0 }, state.r7connt || {});
    if (!st.results) st.results = {};
    st.pending = new Set();     // a run in flight does not survive leaving the page
    st.running = false;
    const [s, ig, ov, cov] = await Promise.all([api("/settings").catch(() => ({})), api("/integrations").catch(() => ({ tools: {} })),
      api("/overview").catch(() => ({})), api("/model/coverage").catch(() => ({ rows: {} }))]);
    const ctx = { s, ig, ov, cov: (cov && cov.rows) || {}, refresh: () => reload() };
    if (viewStale(v)) return;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex items-center gap-3 flex-wrap border-b border-[#e4e6eb]">
        <div class="flex" id="cn-tabs"></div>
        <button id="cn-lib" class="ml-auto h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("toggle-left", "text-[15px]")}Turn on a connector</button></div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative">${ph("magnifying-glass", "text-[14px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}
          <input id="cn-q" value="${esc(st.q)}" placeholder="Search connectors…" class="h-9 w-[260px] rounded-[16px] border border-[#e4e6eb] bg-white pl-9 pr-3 text-[13px] outline-none focus:border-[#b9bfcc] transition-colors"/></div>
        <button id="cn-refresh" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("arrows-clockwise", "text-[14px]")}Refresh</button>
        <button id="cn-testall" class="r7btn h-9 min-w-[132px] justify-center inline-flex items-center gap-1.5" style="background:#2b4bf2;border-color:#2b4bf2;color:#fff">${ph("lightning", "text-[14px]")}Test all</button>
        <button data-cn-filter="Categories" class="r7btn h-9 inline-flex items-center gap-1.5">Categories ${ph("caret-down", "text-[12px]")}</button>
        <span id="cn-count" class="ml-auto text-[14px] text-[#6b7280] tnum"></span></div>
      <div id="cn-summary" class="hidden"></div>
      <div id="cn-grid" class="grid md:grid-cols-2 xl:grid-cols-3 gap-4"></div>
      <p class="text-[13px] text-[#6b7280] leading-relaxed max-w-[110ch]">Every connector here maps to a flag or credential the scan pipeline actually reads. Open one to turn it on, set its endpoint or key, and test the connection — nothing here needs to be configured anywhere else.</p></div>`;
    const TABS = [["all", "All"], ["installed", "Turned on"], ["available", "Turned off"]];
    let CONN = [], curList = [];
    /* Refetch what the connectors report about themselves (installed, version, Nessus reachable) and repaint.
       A test run changes server-side state, so the cards need fresh data, not just a redraw of the old data. */
    const reload = async () => {
      const [s2, ig2, ov2, cov2] = await Promise.all([api("/settings").catch(() => ({})), api("/integrations").catch(() => ({ tools: {} })),
        api("/overview").catch(() => ({})), api("/model/coverage").catch(() => ({ rows: {} }))]);
      Object.assign(ctx, { s: s2, ig: ig2, ov: ov2, cov: (cov2 && cov2.rows) || {} });
      if (viewStale(v)) return;
      paint();
    };
    const paint = () => {
      if (viewStale(v)) return;   // refresh() runs after an awaited save/test — the view may be gone
      CONN = r7connList(ctx.s, ctx.ig);
      drawTabs(); draw();
    };
    const pool = () => CONN.filter((c) => st.tab === "all" ? true : st.tab === "installed" ? c.on : !c.on).filter((c) => !st.cat || c.cat === st.cat);
    const drawTabs = () => {
      $("#cn-tabs", v).innerHTML = TABS.map(([k, l]) => {
        const n = k === "all" ? CONN.length : k === "installed" ? CONN.filter((c) => c.on).length : CONN.filter((c) => !c.on).length;
        return `<button data-cntab="${k}" class="r7tab ${st.tab === k ? "on" : ""}">${l} <span class="tnum text-[#6b7280] font-normal">(${n})</span></button>`;
      }).join("");
      v.querySelectorAll("[data-cntab]").forEach((b) => b.onclick = () => { st.tab = b.dataset.cntab; drawTabs(); draw(); });
    };
    /* A failing connector can be switched off when it has a real switch. naabu/masscan share fast_enabled with the
       whole discovery phase, so they are never auto-disabled. A keyed source with no switch is turned off by
       clearing its saved key (the pipeline runs it whenever a key is present). */
    const canOff = (c) => c.on && !c.locked && !c.noSwitch && c.sw !== "fast_enabled" && (c.psrc || c.sw || (c.fields && c.fields.length));
    const offPatch = (cs) => {
      const body = {}, ps = new Set((ctx.s.passive_sources || "").split(",").map((x) => x.trim()).filter(Boolean));
      let psChanged = false;
      cs.forEach((c) => {
        if (c.psrc) { ps.delete(c.psrc); psChanged = true; }
        else if (c.sw) body[c.sw] = "0";
        else if (c.fields && c.fields.length) body[c.fields[0].k] = "";
      });
      if (psChanged) body.passive_sources = [...ps].join(",");
      return body;
    };
    const turnOff = async (cs) => {
      if (!cs.length) return;
      const lines = cs.map((c) => `• ${c.n}${!c.psrc && !c.sw ? " (clears its saved API key)" : ""}`).join("\n");
      if (!(await askConfirm({ title: `Turn off ${cs.length} failing connector${cs.length === 1 ? "" : "s"}?`, danger: true, verb: "Turn off",
        body: `${lines}\n\nScans stop calling them until you turn them back on.` }))) return;
      try {
        ctx.s = await api("/settings", { method: "PUT", body: offPatch(cs) });
        cs.forEach((c) => { if (c.test) delete st.results[c.test]; });
        toast(`Turned off ${cs.length} failing connector${cs.length === 1 ? "" : "s"}`);
        paint();
      } catch (e) { toast(e.message, true); }
    };
    const failingOn = () => CONN.filter((c) => c.test && st.results[c.test] && !st.results[c.test].ok && canOff(c));
    const badge = (c) => {
      const s = c.on ? ["On", "#dcefe4", "#1e7f4f"] : c.detected === false ? ["Not installed", "#f1f2f4", "#6b7280"]
        : c.needsKey ? [c.keyLabel || "Needs key", "#fdf1e7", "#9a5b00"] : ["Off", "#f1f2f4", "#3c4048"];
      return `<span class="shrink-0 inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11.5px] font-medium whitespace-nowrap" style="background:${s[1]};color:${s[2]}"><span class="size-1.5 rounded-full" style="background:${s[2]}"></span>${s[0]}</span>`;
    };
    /* The card is a div with role=button, not a <button>: a nested <button> is invalid HTML, and the parser
       closes the card at the Test button — which is what threw the whole footer out of alignment. */
    const RES_STYLE = { ok: ["check-circle", "#1e7f4f", "Working"], setup: ["wrench", "#9a5b00", "Needs setup"], fail: ["x-circle", "#b42318", "Failed"] };
    /* What the check actually proved, in the card's own words. A scan tool being present on the box is not the
       same claim as a data source answering with data, so the label says which one happened. */
    const PROVES = { answered: "Answered with data", connected: "Connected & authenticated", delivered: "Test alert delivered",
                     binary: "Installed on this host", "binary-off": "Installed — switched off", unreachable: "No answer", unconfigured: "Not configured",
                     reachable: "Directory reachable", incomplete: "Answered — finish setup", written: "Export folder writable" };
    const tile = (c, i) => {
      const res = c.test ? st.results[c.test] : null;
      const busy = !!(st.pending && st.pending.has(c.test));
      const kind = r7resKind(res);
      // an untested tile has no result kind at all — RES_STYLE[""] would be undefined and take the whole page down
      const sty = RES_STYLE[kind] || RES_STYLE.setup;
      const verb = res && res.ok ? (PROVES[res.proves] || RES_STYLE.ok[2]) : sty[2];
      const sub = [c.p, c.ver].filter(Boolean).join(" · ");
      const result = busy ? `<span class="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[#2b4bf2]">${ph("circle-notch", "spin text-[14px]")}Testing…</span>`
        : res ? `<span class="inline-flex items-center gap-1.5 min-w-0 text-[12.5px]" title="${esc(res.detail || "")}"><span class="inline-flex items-center gap-1 font-medium shrink-0" style="color:${sty[1]}">${ph(sty[0], "text-[14px]")}${esc(verb)}</span><span class="text-[#6b7280] truncate">${esc(res.detail || "")}</span></span>`
        : c.locked && !c.test ? `<span class="text-[12.5px] text-[#6b7280]">Always on</span>`
        : `<span class="text-[12.5px] text-[#9aa1ac]">${c.test ? "Not tested yet" : "No live check"}</span>`;
      return `<div data-ctile="${i}" role="button" tabindex="0" class="r7card !p-0 overflow-hidden text-left hover:shadow-md hover:border-[#c9ced8] transition-all flex flex-col cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#2b4bf2]">
        <div class="p-5 flex flex-col gap-3 flex-1">
          <div class="flex items-start gap-3">
            ${r7logo(c)}
            <div class="min-w-0 flex-1 pt-0.5"><div class="text-[15px] font-semibold text-[#17181c] truncate" title="${esc(c.n)}">${esc(c.n)}</div>
              <div class="text-[12.5px] text-[#6b7280] truncate" title="${esc(sub)}">${esc(sub)}</div></div>
            ${badge(c)}</div>
          <p class="text-[13px] text-[#3c4048] leading-snug line-clamp-2" title="${esc(c.desc)}">${esc(c.desc)}</p>
          ${c.status ? `<div class="flex items-center gap-1.5 text-[12px] text-[#6b7280] min-w-0">${ph("info", "text-[13px] shrink-0")}<span class="truncate" title="${esc(c.status)}">${esc(c.status)}</span></div>` : ""}
          <div class="mt-auto flex items-center gap-1.5 flex-wrap">
            <span class="inline-flex items-center rounded-md px-2 py-0.5 text-[11.5px] font-medium bg-[#eef1f6] text-[#3c4048]">${esc(c.cat)}</span>
            <span class="inline-flex items-center rounded-md px-2 py-0.5 text-[11.5px] font-semibold" style="background:${c.paid ? "#fde8e7" : "#e7f5ec"};color:${c.paid ? "#b42318" : "#1e7f4f"}">${c.paid ? "Paid" : "Free"}</span></div></div>
        <div class="px-5 py-2.5 border-t border-[#edeff2] bg-[#fafbfc] flex items-center gap-2 min-h-[46px]">
          <div class="min-w-0 flex-1 flex">${result}</div>
          ${!busy && res && !res.ok && canOff(c) ? `<button data-cn-off-inline="${i}" class="shrink-0 h-7 px-2.5 rounded-md border border-[#e9c4bf] bg-white text-[12px] text-[#b42318] hover:bg-[#fdf3f2] transition-colors" title="Turn ${esc(c.n)} off so scans stop calling it">Turn off</button>` : ""}
          ${c.test ? `<button data-cn-test-inline="${esc(c.test)}" data-cn-name="${esc(c.n)}" ${busy ? "disabled" : ""} class="shrink-0 h-7 px-2.5 inline-flex items-center gap-1 rounded-md border border-[#d6d9e0] bg-white text-[12px] font-medium text-[#3c4048] hover:bg-[#f5f6f7] hover:border-[#b9bfcc] transition-colors disabled:opacity-50" title="Run a live check against ${esc(c.n)}">${ph("lightning", "text-[12px]")}Test</button>` : ""}
        </div></div>`;
    };
    const draw = () => {
      const t = (st.q || "").trim().toLowerCase();
      const list = pool().filter((c) => !t || (c.n + " " + c.p + " " + c.cat + " " + c.desc).toLowerCase().includes(t));
      $("#cn-count", v).textContent = `${fmt(list.length)} connectors`;
      const chip = v.querySelector("[data-cn-filter]"); if (chip) chip.classList.toggle("!border-[#2b4bf2]", !!st.cat); chip && (chip.style.color = st.cat ? "#2b4bf2" : "");
      curList = list;
      $("#cn-grid", v).innerHTML = list.length ? list.map(tile).join("")
        : `<div class="r7card p-10 text-center text-[13.5px] text-[#6b7280]">No connectors match that search.</div>`;
      drawSummary();
    };
    /* One delegated handler for the grid: the tiles are re-created on every paint, so listeners bound to the
       nodes themselves were silently lost (and the inline Test buttons never had one at all). */
    v.onclick = (e) => {
      const tb = e.target.closest("[data-cn-test-inline]");
      if (tb) { runTest(tb.dataset.cnTestInline).then((r) => toast(`${tb.dataset.cnName}: ${r.detail}`, !r.ok)); return; }
      if (e.target.closest("#cn-showfails")) { const box = $("#cn-failist", v); if (box) box.classList.toggle("hidden"); return; }
      if (e.target.closest("#cn-offfails")) { turnOff(failingOn()); return; }
      const ob = e.target.closest("[data-cn-off-inline]");
      if (ob) { e.stopPropagation(); const c = curList[+ob.dataset.cnOffInline]; if (c) turnOff([c]); return; }
      if (e.target.closest("#cn-clearres")) { st.results = {}; draw(); return; }
      const t = e.target.closest("[data-ctile]");
      if (t && curList[+t.dataset.ctile]) r7connPanel(curList[+t.dataset.ctile], ctx);
    };
    v.onkeydown = (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const t = e.target.closest("[data-ctile]");
      if (t) { e.preventDefault(); r7connPanel(curList[+t.dataset.ctile], ctx); }
    };
    /* Patch one card in place. Repainting the whole 49-card grid every time a probe answered cost more than the
       probes themselves and threw away the reader's scroll position and hover state mid-run. */
    const patchCard = (key) => {
      const i = curList.findIndex((c) => c.test === key);
      if (i < 0) return;
      const node = v.querySelector(`[data-ctile="${i}"]`);
      if (node) node.outerHTML = tile(curList[i], i);
      drawSummary();
    };
    const runTest = async (key) => {
      st.pending = st.pending || new Set();
      if (st.pending.has(key)) return st.results[key] || { ok: false, detail: "already running" };
      st.pending.add(key); patchCard(key);
      let r;
      try {
        const d = await api("/connectors/test/" + encodeURIComponent(key), { method: "POST" });
        r = { ok: !!d.ok, proves: d.proves, detail: (d.detail || (d.ok ? "working" : "failed")) + (d.quota ? ` · ${d.quota}` : "") };
      } catch (e) { r = { ok: false, detail: String((e && e.message) || e).slice(0, 240) }; }
      st.pending.delete(key);
      st.results[key] = r; st.ran = Date.now();
      patchCard(key);
      return r;
    };
    const testKeys = () => [...new Map(CONN.filter((c) => c.test).map((c) => [c.test, c.n])).entries()];
    const drawSummary = () => {
      const box = $("#cn-summary", v); if (!box) return;
      const names = new Map(testKeys());
      const keys = Object.keys(st.results).filter((k) => names.has(k));
      if (!keys.length && !st.running) { box.classList.add("hidden"); box.innerHTML = ""; return; }
      const by = { ok: [], setup: [], fail: [] };
      keys.forEach((k) => by[r7resKind(st.results[k])].push(k));
      const stat = (n, label, col, bg) => `<span class="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12.5px] font-medium" style="background:${bg};color:${col}"><span class="tnum font-semibold">${n}</span>${label}</span>`;
      const stats = stat(by.ok.length, "checks passed", "#1e7f4f", "#e7f5ec") + stat(by.setup.length, "need setup", "#9a5b00", "#fdf1e7") + stat(by.fail.length, "failed", "#b42318", "#fde8e7");
      box.classList.remove("hidden");
      if (st.running) {
        const total = st.total || names.size, pct = Math.round(keys.length / Math.max(1, total) * 100);
        box.innerHTML = `<div class="r7card px-4 py-3">
          <div class="flex items-center gap-3 flex-wrap"><span class="inline-flex items-center gap-2 text-[13.5px] font-semibold text-[#2b4bf2]">${ph("circle-notch", "spin text-[16px]")}Testing connectors… <span class="tnum">${keys.length} / ${total}</span></span>
            <span class="flex items-center gap-1.5 flex-wrap">${stats}</span></div>
          <div class="mt-2.5 h-1.5 rounded-full bg-[#e8ebf0] overflow-hidden"><div class="h-full rounded-full bg-[#2b4bf2] transition-[width] duration-300" style="width:${pct}%"></div></div></div>`;
        return;
      }
      const tone = by.fail.length ? ["#b42318", "warning-circle"] : by.setup.length ? ["#9a5b00", "info"] : ["#1e7f4f", "check-circle"];
      const head = by.fail.length ? `${by.fail.length} connector${by.fail.length === 1 ? "" : "s"} failed`
        : by.setup.length ? `Everything configured passed its check` : `All ${keys.length} checks passed`;
      const offN = failingOn().length;
      const row = (k, kind) => `<div class="flex items-start gap-1.5 min-w-0">${ph(RES_STYLE[kind][0], "text-[13px] shrink-0 mt-0.5")}
        <span class="min-w-0"><span class="font-medium text-[#17181c]">${esc(names.get(k) || k)}</span><span class="text-[#6b7280]"> — ${esc(st.results[k].detail)}</span></span></div>`;
      box.innerHTML = `<div class="r7card px-4 py-3">
        <div class="flex items-center gap-3 flex-wrap">
          <span class="inline-flex items-center gap-1.5 text-[13.5px] font-semibold" style="color:${tone[0]}">${ph(tone[1], "text-[16px]")}${head}</span>
          <span class="flex items-center gap-1.5 flex-wrap">${stats}</span>
          <span class="text-[12px] text-[#6b7280]">${st.ran ? "checked " + rel(new Date(st.ran).toISOString()) : ""}</span>
          <span class="ml-auto flex items-center gap-2 flex-wrap">
            ${by.fail.length + by.setup.length ? `<button id="cn-showfails" class="r7btn h-8 inline-flex items-center gap-1.5">${ph("list-bullets", "text-[13px]")}Details</button>` : ""}
            ${offN ? `<button id="cn-offfails" class="h-8 px-3 rounded-md border border-[#e9c4bf] bg-white text-[13px] text-[#b42318] hover:bg-[#fdf3f2] inline-flex items-center gap-1.5">${ph("toggle-right", "text-[13px]")}Turn off ${offN} not working</button>` : ""}
            <button id="cn-clearres" class="r7btn h-8">Clear</button></span></div>
        ${by.fail.length + by.setup.length ? `<div id="cn-failist" class="hidden mt-3 pt-3 border-t border-[#edeff2] space-y-3 text-[12.5px]">
          ${by.fail.length ? `<div><div class="text-[11.5px] uppercase tracking-wide font-semibold text-[#b42318] mb-1.5">Failed — the service answered with an error</div><div class="grid sm:grid-cols-2 gap-x-4 gap-y-1.5" style="color:#b42318">${by.fail.map((k) => row(k, "fail")).join("")}</div></div>` : ""}
          ${by.setup.length ? `<div><div class="text-[11.5px] uppercase tracking-wide font-semibold text-[#9a5b00] mb-1.5">Needs setup — add a key, install it, or configure it</div><div class="grid sm:grid-cols-2 gap-x-4 gap-y-1.5" style="color:#9a5b00">${by.setup.map((k) => row(k, "setup")).join("")}</div></div>` : ""}</div>` : ""}</div>`;
    };
    $("#cn-q", v).oninput = (e) => { st.q = e.target.value; draw(); };
    $("#cn-testall", v).onclick = async () => {
      const btn = $("#cn-testall", v);
      if (st.running) return;
      const jobs = testKeys();
      st.running = true; st.total = jobs.length; btn.disabled = true;
      let done = 0;
      drawSummary();
      const label = () => { btn.innerHTML = `${ph("circle-notch", "spin text-[14px]")}Testing ${done}/${jobs.length}`; };
      label();
      /* One request per connector, a few at a time: the results land on their cards as they arrive instead of
         the whole page waiting on a single call that can take a minute. */
      const queue = jobs.slice();
      await Promise.all(Array.from({ length: Math.min(4, queue.length) }, async () => {
        while (queue.length) { const [k] = queue.shift(); await runTest(k); done++; label(); }
      }));
      st.running = false; btn.disabled = false;
      btn.innerHTML = `${ph("lightning", "text-[14px]")}Test all`;
      st.ran = Date.now(); drawSummary();
      const kinds = jobs.map(([k]) => r7resKind(st.results[k]));
      const nOk = kinds.filter((x) => x === "ok").length, nSetup = kinds.filter((x) => x === "setup").length, nFail = kinds.filter((x) => x === "fail").length;
      toast(`Tested ${jobs.length}: ${nOk} working · ${nSetup} need setup · ${nFail} failed`, nFail > 0);
      reload();
    };
    $("#cn-refresh", v).onclick = async () => {
      const btn = $("#cn-refresh", v); btn.disabled = true;
      await reload();
      if (viewStale(v)) return;
      btn.disabled = false; toast("Connector states refreshed");
    };
    $("#cn-lib", v).onclick = () => { st.tab = "available"; st.cat = ""; drawTabs(); draw(); toast("Turned-off connectors — open one to configure and switch it on"); };
    v.querySelectorAll("[data-cn-filter]").forEach((b) => b.onclick = (e) => {
      e.stopPropagation();
      const cats = [...new Set(CONN.map((c) => c.cat).filter(Boolean))].sort();
      const html = `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Filter by category</div>` + `<button data-cat="" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 ${!st.cat ? "text-accent font-medium" : ""}">${ph(!st.cat ? "check" : "circle", "text-[13px]")}All categories</button>` + cats.map((c) => {
        const n = CONN.filter((x) => x.cat === c).length;
        return `<button data-cat="${esc(c)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 ${st.cat === c ? "text-accent font-medium" : ""}">${ph(st.cat === c ? "check" : "circle", "text-[13px]")}<span class="truncate flex-1">${esc(c)}</span><span class="text-[12px] text-muted tnum">${n}</span></button>`;
      }).join("");
      const pop = qsMenu(b, html); pop.querySelectorAll("[data-cat]").forEach((x) => x.onclick = () => { st.cat = x.dataset.cat; pop.remove(); draw(); });
    });
    paint();
  }

  /* ---------------------------------------------------------------- 2.15 Import Feeds — spec §5 ---------------------------------------------------------------- */

  function openFeedSchedule(f) {
    const inp = "h-10 w-full rounded-lg border border-[#e4e6eb] bg-white px-3 text-[14px] outline-none focus:border-[#b9bfcc]";
    const back = el(`<div class="easm-drawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
    const panel = el(`<div class="easm-drawer fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(440px,94vw)] r7card p-0">
      <div class="px-5 py-4 border-b border-[#e4e6eb] flex items-center gap-2.5">${ph("clock", "text-[18px]")}<div class="text-[15px] font-semibold text-[#17181c]">Schedule · ${esc(f.name)}</div><button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7] text-[#6b7280]">${ph("x", "text-[16px]")}</button></div>
      <form data-form class="p-5 space-y-3">
        <div class="text-[12.5px] text-[#6b7280]">Set how often this feed re-imports scan data for <span class="font-mono text-[#17181c]">${esc(f.prof.split("· ")[1] || "")}</span>.</div>
        <label class="block"><span class="text-[12px] text-[#3c4048]">Repeat every</span><select data-mins class="${inp} mt-1.5 cursor-pointer">${[[0, "Off (manual only)"], [60, "Hourly"], [360, "Every 6 hours"], [1440, "Daily"], [10080, "Weekly"]].map(([v, l]) => `<option value="${v}" ${(+f.mins === v) ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <div class="flex justify-end gap-2 pt-1"><button type="button" data-x2 class="r7btn h-10 px-4">Cancel</button><button type="submit" class="h-10 px-5 rounded-md text-white text-[14px] font-medium" style="background:#2b4bf2">Save schedule</button></div></form></div>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; panel.querySelectorAll("[data-x],[data-x2]").forEach((b) => b.onclick = close); escClose(panel, close);
    panel.querySelector("[data-form]").onsubmit = async (e) => { e.preventDefault(); const m = +panel.querySelector("[data-mins]").value; try { await api("/targets/" + f.tid, { method: "PUT", body: { schedule_minutes: m, enabled: 1 } }); toast(m ? `Scheduled — ${f.name} now runs ${m >= 1440 ? "daily" : m >= 60 ? "hourly" : "every " + m + " min"}` : `${f.name} set to manual only`); close(); render(); } catch (err) { toast(err.message, true); } };
  }

  async function r7importfeeds(v) {
    const tg = await api("/targets").catch(() => ({ rows: [] }));
    const targets = (tg.rows || []).filter((t) => t.enabled !== 0);
    if (viewStale(v)) return;
    v.innerHTML = `<div class="anim max-w-[760px]">
      <div class="card p-6">
        <div class="flex items-center gap-3 mb-1"><span class="size-10 rounded-xl grid place-items-center text-white" style="background:#0b2540">${ph("shield-check", "text-[18px]")}</span>
          <div><div class="text-[17px] font-semibold text-[#17181c]">Import a scan</div><div class="text-[13px] text-[#6b7280]">Upload a vulnerability-scanner export. Findings are added to the attack surface, tagged with the scanner they came from, and appear under Vulnerabilities.</div></div></div>
        <div class="mt-5 space-y-4">
          <div><label class="block text-[12.5px] text-[#3c4048] mb-1.5">Add findings to</label>
            <select id="nf-target" class="h-10 w-full bg-white border border-[#e4e6eb] rounded-lg px-3 text-[14px] outline-none">
              <option value="">External surface (not tied to a seed)</option>
              ${targets.map((t) => `<option value="${t.id}">Current seed · ${esc(t.label || t.value)}</option>`).join("")}</select></div>
          <div><label class="block text-[12.5px] text-[#3c4048] mb-1.5">Template</label>
            <select id="nf-format" class="h-10 w-full bg-white border border-[#e4e6eb] rounded-lg px-3 text-[14px] outline-none">
              ${[["nessus-csv", "Nessus — CSV export"], ["nessus-xml", "Nessus — .nessus file (XML)"], ["openvas-csv", "OpenVAS / Greenbone — CSV report"], ["qualys-csv", "Qualys — CSV report"], ["generic-csv", "Other scanner — CSV (columns matched by name)"]].map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select>
            <div id="nf-help" class="text-[12px] text-[#6b7280] mt-1.5"></div></div>
          <div><label class="block text-[12.5px] text-[#3c4048] mb-1.5">Export file</label>
            <input id="nf-file" type="file" accept=".csv,text/csv,.nessus,.xml" class="block w-full text-[13px] text-[#3c4048] file:mr-3 file:h-9 file:px-3 file:rounded-lg file:border-0 file:bg-[#eef3fb] file:text-[#2f6bed] file:font-medium file:cursor-pointer"/></div>
          <div class="text-[12px] text-[#6b7280] -mt-1">…or paste the CSV contents:</div>
          <textarea id="nf-csv" rows="6" placeholder="Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution" class="w-full bg-white border border-[#e4e6eb] rounded-lg px-3 py-2 text-[12px] font-mono outline-none"></textarea>
          <div class="flex items-center gap-3">
            <button id="nf-import" class="inline-flex items-center gap-1.5 h-10 px-5 rounded-lg bg-[#2b4bf2] text-white text-[14px] font-medium hover:brightness-110">${ph("upload-simple", "text-[15px]")}Import scan</button>
            <span id="nf-result" class="text-[13px] text-[#6b7280]"></span></div>
        </div>
        <div class="mt-5 pt-4 border-t border-[#edeff2] text-[12px] text-[#6b7280]">Informational rows (scan information, service and OS detection) are skipped — they are facts about the host, not weaknesses. A finding already reported by another engine is merged into the same row, not duplicated.</div>
      </div></div>`;
    const file = $("#nf-file", v), csv = $("#nf-csv", v), fmtSel = $("#nf-format", v);
    const HELP = {
      "nessus-csv": ["Nessus: open the scan → Report → CSV.", "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution"],
      "nessus-xml": ["Nessus: open the scan → Export → Nessus. Keeps every CVE of a plugin and the CVSS v3 score.", "<NessusClientData_v2> …"],
      "openvas-csv": ["Greenbone: Scans → Reports → open the report → download as CSV Results.", "IP,Hostname,Port,Port Protocol,CVSS,Severity,NVT Name,NVT OID,CVEs,Solution"],
      "qualys-csv": ["Qualys VM: Reports → Scan Results / Scan Report → download CSV. The lines above the header row are skipped.", "IP,DNS,QID,Title,Severity,Port,Protocol,CVE ID,CVSS Base,Solution"],
      "generic-csv": ["Any CSV with a header row. Recognised columns: IP / Host / Address, Port, Name / Title / Vulnerability, Severity / Risk (or a CVSS score), CVE, Solution.", "IP,Port,Title,Severity,CVE,CVSS,Solution"],
    };
    const paintHelp = () => { const h = HELP[fmtSel.value]; $("#nf-help", v).textContent = h[0]; csv.placeholder = h[1]; };
    fmtSel.onchange = paintHelp; paintHelp();
    file.onchange = () => { const f = file.files[0]; if (!f) return; if (/\.(nessus|xml)$/i.test(f.name)) { fmtSel.value = "nessus-xml"; paintHelp(); } const r = new FileReader(); r.onload = () => { csv.value = r.result; }; r.readAsText(f); };
    $("#nf-import", v).onclick = async (e) => {
      const btn = e.currentTarget, text = csv.value.trim();
      if (!text) { toast("Choose the exported file or paste its contents.", true); return; }
      btn.disabled = true; const prev = btn.innerHTML; btn.innerHTML = `${ph("circle-notch", "spin text-[15px]")}Importing…`;
      try {
        const tid = $("#nf-target", v).value;
        const r = await api("/import/nessus", { method: "POST", body: { csv: text, format: fmtSel.value, target_id: tid || undefined } });
        $("#nf-result", v).innerHTML = `<span style="color:#1e7f4f">Imported ${plural(r.findings || 0, "finding")} across ${plural(r.hosts || 0, "host")}${r.informational_skipped ? ` · ${r.informational_skipped} informational skipped` : ""}${r.unreadable_rows ? ` · ${r.unreadable_rows} rows without an IP or id` : ""}. <a href="#vulns" class="underline">View in Vulnerabilities</a></span>`;
        toast(`Imported ${r.findings} findings`);
      } catch (err) { toast(err.message, true); }
      btn.disabled = false; btn.innerHTML = prev;
    };
  }

  /* ---------------------------------------------------------------- register the views ---------------------------------------------------------------- */
  const R7_ROUTES = ["assets", "identities", "certificates", "domains", "vector", "workspace", "savedqueries", "referencelists", "workflows", "connectors", "importfeeds"];
  Object.assign(VIEWS, {
    assets: r7assets, identities: r7identities, certificates: r7certificates, domains: r7domains,
    vector: r7vector, workspace: r7workspace, savedqueries: r7savedqueries, referencelists: r7referencelists,
    workflows: r7workflows, connectors: r7connectors, importfeeds: r7importfeeds,
  });

  /* app.js boots (shell → parseHash → render) before this file runs, so a direct deep link into one of
     these routes painted “Page not found” first — re-render now that the views are registered. */
  try {
    const vw = document.getElementById("view");
    if (vw && R7_ROUTES.includes(state.route) && /Page not found/.test(vw.innerHTML)) render();
  } catch (e) { /* first paint only — hashchange covers everything afterwards */ }
})();
