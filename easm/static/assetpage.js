/* assetpage.js — the full asset page for one IP (loads after app.js).
   Route: #host?ip=<addr>&tab=<overview|services|vulns|certs|web|history|related|commands>. Tabs are deep-linkable and
   switch without a reload (the URL is replaced in place, the data stays cached for the address).
   Layout follows the asset pages of the large EASM consoles: a header with identity, risk and ownership, a sticky tab
   bar with counts, then one view per tab. Data: GET /host/{ip} (identity, ports, findings, web rows with evidence) and
   GET /host/{ip}/detail (certificates, related hosts, logbook, commands — easm/ui_assetpage.py).
   Every `data-host` link and the drawer's "Open full page" land here (openHost is re-pointed at this route below). */
(function () {
  const TABS = [
    ["overview", "Overview", "squares-four"], ["services", "Services", "plugs-connected"], ["vulns", "Vulnerabilities", "warning"],
    ["certs", "Certificates", "certificate"], ["web", "Web", "globe-hemisphere-west"], ["history", "History", "clock-counter-clockwise"],
    ["related", "Related", "graph"], ["commands", "Commands", "terminal-window"],
  ];
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const SEV_TXT = { critical: "text-crit", high: "text-serious", medium: "text-warn", low: "text-info", info: "text-muted" };
  const SEV_BG = { critical: "bg-crit", high: "bg-serious", medium: "bg-warn", low: "bg-info", info: "bg-muted" };
  const ST_LABEL = { open: "Open", "in-progress": "In progress", accepted: "Risk accepted", fixed: "Fixed" };
  const cache = { ip: "", h: null, d: null, at: 0 };
  const ui = { svcAll: false, svcQ: "", vSev: "", vStatus: "open", vSel: new Set(), histF: "", cmdQ: "" };
  const enc = encodeURIComponent;
  const hostHref = (ip, tab) => `#host?ip=${enc(ip)}${tab && tab !== "overview" ? "&tab=" + tab : ""}`;

  /* ------------------------------------------------------------------ small pieces */
  const card = (title, body, opts = {}) => `<section class="card overflow-hidden ${opts.cls || ""}">
      <div class="px-4 py-3 border-b border-border flex items-center gap-2 min-w-0">${opts.icon ? ph(opts.icon, "text-[15px] text-accent shrink-0") : ""}
        <h3 class="text-[13px] font-semibold truncate">${title}</h3>${opts.count != null ? `<span class="text-[12px] text-muted tnum">${opts.count}</span>` : ""}
        ${opts.right ? `<div class="ml-auto shrink-0 flex items-center gap-2">${opts.right}</div>` : ""}</div>
      ${body}</section>`;
  const more = (tab, label) => `<button data-ap-tab="${tab}" class="text-accent text-[12px] font-medium hover:underline whitespace-nowrap">${esc(label)}</button>`;
  const emptyRow = (txt, icon = "check-circle") => `<div class="px-4 py-8 text-center text-[12.5px] text-muted flex flex-col items-center gap-2">${ph(icon, "text-[22px] text-muted")}<span>${esc(txt)}</span></div>`;
  const sevPill = (s) => `<span class="inline-flex items-center gap-1.5 text-[11.5px] font-medium capitalize ${SEV_TXT[s] || "text-muted"}"><span class="size-2 rounded-full ${SEV_BG[s] || "bg-muted"}"></span>${esc(s || "info")}</span>`;
  const riskWord = (r) => (r >= 80 ? ["Critical", "text-crit", "rgb(var(--c-crit))"] : r >= 60 ? ["High", "text-serious", "rgb(var(--c-serious))"] : r >= 40 ? ["Medium", "text-warn", "rgb(var(--c-warn))"] : ["Low", "text-good", "rgb(var(--c-good))"]);
  const ring = (r, size = 64) => {
    const [w, cls, col] = riskWord(r || 0), rad = size / 2 - 5, c = 2 * Math.PI * rad, off = c * (1 - Math.max(0, Math.min(100, r || 0)) / 100);
    return `<div class="relative shrink-0" style="width:${size}px;height:${size}px" title="Risk score ${r || 0} of 100 · ${w}">
      <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" class="-rotate-90"><circle cx="${size / 2}" cy="${size / 2}" r="${rad}" fill="none" stroke="rgb(var(--c-border))" stroke-width="6"/>
      <circle cx="${size / 2}" cy="${size / 2}" r="${rad}" fill="none" stroke="${col}" stroke-width="6" stroke-linecap="round" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"/></svg>
      <div class="absolute inset-0 grid place-items-center"><span class="text-[${size >= 60 ? 19 : 15}px] font-bold tnum leading-none ${cls}">${r || 0}</span></div></div>`;
  };
  const daysTxt = (d) => (d == null ? "unknown" : d < 0 ? `expired ${-d}d ago` : d === 0 ? "expires today" : `${d}d left`);
  const daysCls = (d) => (d == null ? "text-muted" : d < 0 ? "text-crit" : d < 7 ? "text-crit" : d < 30 ? "text-warn" : "text-good");
  const fact = (label, val, title, cls = "") => `<div class="min-w-0 ${cls}"><div class="text-[11px] text-muted mb-0.5">${esc(label)}</div><div class="text-[12.5px] text-fg truncate" ${title ? `title="${esc(title)}"` : ""}>${val}</div></div>`;
  const kvRow = (label, val, src) => `<div class="flex items-start gap-3 px-4 py-2 text-[12.5px] border-b border-border/50 last:border-0">
      <span class="w-[118px] shrink-0 text-muted">${esc(label)}</span><span class="min-w-0 flex-1 break-words text-fg">${val}</span>${src ? `<span class="shrink-0 text-[11px] text-muted max-w-[140px] truncate" title="${esc(src)}">${esc(src)}</span>` : ""}</div>`;
  const nb = (...v) => v.find((x) => x != null && String(x).trim() && x !== "—");
  const shorten = (s, n) => (String(s || "").length > n ? String(s).slice(0, n - 1) + "…" : String(s || ""));
  const dt = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleString(undefined, { month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const hhmm = (iso) => { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }); };
  const dayKey = (iso) => { const d = new Date(iso); return isNaN(d) ? "Unknown date" : d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric", year: "numeric" }); };
  const svcName = (p) => p.service || (typeof SVCNAME !== "undefined" && SVCNAME[p.port]) || "unknown";
  const evOf = (r) => r.evidence || (typeof engClass === "function" ? engClass(r.source) : "unverified");

  /* ------------------------------------------------------------------ top risks: one ranked list across findings,
     risky services, certificates and web headers, so the overview answers "what do I fix first on this host" */
  function topRisks(h, d) {
    const out = [];
    (h.vulns || []).filter((v) => v.status === "open").forEach((v) => out.push({
      rank: (SEV_RANK[v.severity] || 1) * 10 + (v.kev ? 6 : 0) + (v.epss >= 0.5 ? 3 : 0), sev: v.severity,
      title: /^CVE-/i.test(v.vuln_id || "") ? `${v.vuln_id.toUpperCase()} · ${v.name || ""}` : (v.name || v.vuln_id),
      sub: `Finding${v.port ? " on :" + v.port : ""}${v.kev ? " · known exploited" : ""}${v.cvss ? " · CVSS " + v.cvss : ""}`, vuln: v.id, kev: v.kev }));
    (h.ports || []).filter((p) => p.state === "open" && (p.risk || 0) >= 60).forEach((p) => out.push({
      rank: p.risk >= 80 ? 38 : 28, sev: p.risk >= 80 ? "high" : "medium",
      title: `${svcName(p).toUpperCase()} exposed on ${p.port}/${p.proto || "tcp"}`,
      sub: `Service risk ${p.risk}${p.product ? " · " + [p.product, p.version].filter(Boolean).join(" ") : ""}`, tab: "services" }));
    (d.certificates || []).forEach((c) => {
      if (c.days != null && c.days < 30) out.push({ rank: c.days < 0 ? 36 : c.days < 7 ? 34 : 24, sev: c.days < 7 ? "high" : "medium", title: `Certificate ${c.days < 0 ? "expired" : "expiring"} on :${c.port}`, sub: `${c.cn} · ${daysTxt(c.days)}`, tab: "certs" });
      if (c.self_signed) out.push({ rank: 22, sev: "medium", title: `Self-signed certificate on :${c.port}`, sub: c.cn, tab: "certs" });
      if (c.weak) out.push({ rank: 23, sev: "medium", title: `Legacy TLS protocol on :${c.port}`, sub: (c.weak_protocols || []).join(", "), tab: "certs" });
    });
    (h.web || []).forEach((w) => { const mh = jparse(w.missing_headers, []) || []; if (mh.length >= 3) out.push({ rank: 12, sev: "low", title: `${mh.length} security headers missing on :${w.port}`, sub: mh.slice(0, 4).join(", ") + (mh.length > 4 ? "…" : ""), tab: "web" }); });
    return out.sort((a, b) => b.rank - a.rank);
  }

  /* ------------------------------------------------------------------ header */
  function header(h, d) {
    const names = d.hostnames || [];
    const seed = h.seed || {};
    const os = h.os_guess ? `${esc(h.os_guess)}` : (h.asset && h.asset.os) ? esc(h.asset.os) : `<span class="text-muted">Not identified</span>`;
    const osTip = h.os_guess ? (OS_HOW[h.os_source] || "Reported by a scan") : (h.asset && h.asset.os) ? "From the correlated inventory record" : "";
    const org = nb(h.org, h.asn_holder) || "—";
    const tags = h.tags || [];
    return `<div class="card p-0 overflow-hidden">
      <div class="px-5 pt-4 pb-4 flex flex-wrap items-start gap-4">
        <span class="size-11 rounded-xl hidden sm:grid place-items-center bg-accent/10 text-accent shrink-0">${ph("hard-drives", "text-[22px]")}</span>
        <div class="min-w-0 flex-1 basis-[260px]">
          <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <h1 class="font-mono text-[20px] sm:text-[22px] font-bold tracking-tight leading-tight ${h.ip.includes(":") ? "break-all" : "whitespace-nowrap"}">${esc(h.ip)}</h1>
            <button data-ap="watch" class="btn btn-ghost size-8 grid place-items-center ${h.watched ? "text-warn" : "text-muted"}" aria-pressed="${h.watched ? "true" : "false"}" title="${h.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(h.watched ? "star-fill" : "star", "text-[15px]")}</button>
            <span class="inline-flex items-center gap-1 rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-[11px] text-fg2">${h.ip.includes(":") ? "IPv6" : "IPv4"}</span>
            ${typeof isPublicIp === "function" ? `<span class="inline-flex items-center gap-1 rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-[11px] text-fg2">${isPublicIp(h.ip) ? "Public" : "Private / reserved"}</span>` : ""}
            <span class="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 text-[11px] ${h.up ? "bg-good/10 text-good" : "bg-surface2 text-muted"}"><span class="size-1.5 rounded-full ${h.up ? "bg-good" : "bg-muted"}"></span>${h.up ? "Live" : "Not answering"}</span>
          </div>
          <div class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12.5px] text-fg2 min-w-0">
            ${names.length ? names.slice(0, 3).map((n) => `<span class="font-mono truncate max-w-[260px]" title="${esc(n.name)} · ${esc(n.source)}">${esc(n.name)}</span>`).join('<span class="text-muted">·</span>') : `<span class="text-muted">No hostname recorded</span>`}
            ${names.length > 3 ? `<span class="text-muted" title="${esc(names.slice(3).map((n) => n.name).join(", "))}">+${names.length - 3} more</span>` : ""}
          </div>
        </div>
        <div class="flex items-center gap-3 shrink-0">
          ${ring(h.risk || 0, 62)}
          <div class="leading-tight"><div class="text-[11px] text-muted">Risk score</div><div class="text-[14px] font-semibold ${riskWord(h.risk || 0)[1]}">${riskWord(h.risk || 0)[0]}</div>
            <div class="text-[11px] text-muted tnum mt-0.5">${fmt(d.counts.vulns_open)} open finding${d.counts.vulns_open === 1 ? "" : "s"}</div></div>
        </div>
        <div class="w-full lg:w-auto flex flex-wrap items-center gap-2 lg:ml-2">
          <div class="relative">
            <button data-ap="scanmenu" class="btn btn-accent h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("crosshair", "text-[14px]")}Scan${ph("caret-down", "text-[11px]")}</button>
            <div data-ap-pop="scan" class="hidden absolute right-0 top-9 z-30 w-[250px] card p-1.5 text-[12.5px]">
              ${[["full", "Scan this asset", "crosshair", "Full discovery + service scan of this address"], ["nessus", "Deep scan · Nessus", "shield-check", "Authenticated scan through a connected Nessus"], ["openvas", "Deep scan · OpenVAS", "shield-check", "Authenticated scan through Greenbone OpenVAS"]]
                .map(([m, l, i, t]) => `<button data-ap-scan="${m}" class="w-full text-left px-2.5 py-2 rounded-lg hover:bg-surface2 flex items-start gap-2">${ph(i, "text-[15px] text-muted mt-px")}<span><span class="block font-medium">${l}</span><span class="block text-[11px] text-muted">${t}</span></span></button>`).join("")}
            </div></div>
          <button data-ap="tag" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("tag", "text-[14px]")}Tag</button>
          <button data-ap="owner" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("user", "text-[14px]")}Owner</button>
          <button data-ap="copy" class="btn btn-ghost size-8 grid place-items-center" title="Copy link to this page" aria-label="Copy link">${ph("link-simple", "text-[14px]")}</button>
        </div>
      </div>
      <div class="px-5 py-3 border-t border-border bg-surface2/40 grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-x-5 gap-y-3">
        ${fact("Seed", seed.value ? `<a href="${h.target_id ? "#qips?target=" + enc(h.target_id) : "#assets"}" class="hover:text-accent" title="${esc(seed.label || "")}">${esc(seed.label || seed.value)}</a> <span class="text-muted font-mono text-[11px]">${esc(seed.label ? seed.value : "")}</span>` : "—", seed.value)}
        ${fact("ASN", h.asn ? `<a href="#qips?asn=${enc(h.asn)}" class="font-mono hover:text-accent">${esc(h.asn)}</a>` : "—")}
        ${fact("Organization", esc(org), org)}
        ${fact("Country", esc(nb(h.country) || "—"), "", "hidden sm:block")}
        ${fact("Operating system", os, osTip, "hidden sm:block")}
        ${fact("First seen", esc(dform(h.first_seen)), dt(h.first_seen), "hidden sm:block")}
        ${fact("Last seen", esc(rel(h.last_seen)), dt(h.last_seen))}
        ${fact("Owner · LOB", esc([nb(h.owner), nb(h.lob)].filter(Boolean).join(" · ") || "Unassigned"))}
      </div>
      <div class="px-5 py-2.5 border-t border-border flex flex-wrap items-center gap-1.5 text-[12px]">
        <span class="text-muted mr-1">Tags</span>${tags.length ? tags.map((t) => `<span class="r7pill-nr">${esc(t)}</span>`).join("") : `<span class="text-muted">None</span>`}
        <span class="ml-auto text-[11.5px] text-muted">Attribution <span class="text-fg2 capitalize">${esc(h.attribution || "unverified")}</span>${h.identity_at ? ` · identity checked ${esc(rel(h.identity_at))}` : ""}</span>
      </div></div>`;
  }

  function tabBar(d, tab) {
    const c = d.counts, rel_ = (d.related.certificate || []).length + ["subnet", "asn", "seed"].filter((k) => (d.related[k] || {}).count).length;
    const n = { services: c.services, vulns: c.vulns_open, certs: c.certificates, web: c.web, history: c.history, related: rel_, commands: c.commands };
    return `<div class="sticky top-0 z-20 -mx-1 px-1 bg-bg/95 backdrop-blur"><div class="flex items-center gap-5 overflow-x-auto border-b border-border" role="tablist">
      ${TABS.map(([k, l, i]) => `<a href="${hostHref(cache.ip, k)}" data-ap-tab="${k}" role="tab" aria-selected="${k === tab}" class="asset-tab inline-flex items-center gap-1.5 ${k === tab ? "active" : ""}">${ph(i, "text-[14px]")}${l}${n[k] != null ? `<span class="tnum text-[11px] rounded-full px-1.5 ${k === "vulns" && n[k] ? "bg-crit/10 text-crit" : "bg-surface2 text-muted"}">${fmt(n[k])}</span>` : ""}</a>`).join("")}
    </div></div>`;
  }

  /* ------------------------------------------------------------------ tabs */
  function tabOverview(h, d) {
    const risks = topRisks(h, d);
    const open = (h.ports || []).filter((p) => p.state === "open");
    const c = d.counts, bs = c.by_severity || {};
    const totalSev = ["critical", "high", "medium", "low"].reduce((a, s) => a + (bs[s] || 0), 0);
    const sw = (h.whois && h.whois.rdap) || {}, rt = (h.whois && h.whois.routing) || {};
    const hist = (d.history || []).filter((e) => !e.future).slice(0, 6);
    const relRow = (icon, label, n, sub, href) => `<a href="${href}" class="flex items-center gap-3 px-4 py-2.5 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
        <span class="size-7 rounded-lg grid place-items-center bg-surface2 text-fg2 shrink-0">${ph(icon, "text-[14px]")}</span>
        <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium">${esc(label)}</span><span class="block text-[11px] text-muted truncate">${sub}</span></span>
        <span class="text-[15px] font-semibold tnum ${n ? "" : "text-muted"}">${fmt(n)}</span></a>`;
    const certShared = (d.related.certificate || []).reduce((a, g) => a + g.count, 0);
    return `<div class="grid xl:grid-cols-3 gap-4 anim">
      <div class="xl:col-span-2 space-y-4 min-w-0">
        ${card("Top risks", risks.length ? `<div>${risks.slice(0, 7).map((r) => `<button ${r.vuln ? `data-ap-vuln="${r.vuln}"` : `data-ap-tab="${r.tab}"`} class="w-full text-left flex items-center gap-3 px-4 py-2.5 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
              <span class="w-[78px] shrink-0">${sevPill(r.sev)}</span>
              <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium truncate">${r.kev ? kev() : ""}${esc(r.title)}</span><span class="block text-[11.5px] text-muted truncate">${esc(r.sub || "")}</span></span>
              ${ph("caret-right", "text-[13px] text-muted shrink-0")}</button>`).join("")}</div>` : emptyRow("Nothing stands out on this address: no open findings, risky services or certificate problems."),
          { icon: "fire", count: risks.length || null, right: c.vulns_open ? more("vulns", `All ${c.vulns_open} findings`) : "" })}
        ${card("Open ports", open.length ? `<div class="p-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">${open.slice(0, 16).map((p) => { const t = jparse(p.tls, null); return `<button data-ap-tab="services" class="text-left rounded-lg border border-border bg-surface px-3 py-2 hover:border-borderStrong transition-colors border-l-[3px] ${p.risk >= 80 ? "border-l-crit" : p.risk >= 40 ? "border-l-warn" : "border-l-good"}">
              <div class="flex items-center gap-1.5"><span class="font-mono text-[13px] font-semibold">${p.port}</span><span class="text-[11px] text-muted">/${esc(p.proto || "tcp")}</span>${t ? `<span class="ml-auto text-muted" title="TLS">${ph("lock-simple", "text-[12px]")}</span>` : ""}</div>
              <div class="text-[11.5px] text-fg2 truncate mt-0.5">${esc(svcName(p))}${p.product ? ` · ${esc(p.product)}` : ""}</div></button>`; }).join("")}</div>
            ${open.length > 16 ? `<div class="px-4 pb-3 text-[12px] text-muted">${open.length - 16} more on the Services tab.</div>` : ""}` : emptyRow("No open ports recorded on this address.", "plugs"),
          { icon: "plugs-connected", count: open.length, right: more("services", "All services") })}
        ${card("Recent activity", hist.length ? `<div>${hist.map((e) => histRow(e, true)).join("")}</div>` : emptyRow("No activity recorded yet.", "clock"),
          { icon: "clock-counter-clockwise", right: more("history", "Full history") })}
      </div>
      <div class="space-y-4 min-w-0">
        ${card("Open findings", `<div class="p-4">
            <div class="flex items-end gap-3"><span class="text-[30px] font-bold tnum leading-none ${c.vulns_open ? "text-crit" : "text-good"}">${fmt(c.vulns_open)}</span><span class="text-[12px] text-muted pb-1">open · ${fmt(c.vulns - c.vulns_open)} closed or accepted${c.kev ? ` · <span class="text-crit font-medium">${c.kev} KEV</span>` : ""}</span></div>
            <div class="mt-3 h-2 rounded-full bg-surface2 overflow-hidden flex">${totalSev ? ["critical", "high", "medium", "low"].map((s) => bs[s] ? `<span class="${SEV_BG[s]} h-full" style="width:${(bs[s] / totalSev) * 100}%" title="${bs[s]} ${s}"></span>` : "").join("") : ""}</div>
            <div class="mt-3 grid grid-cols-4 gap-2">${["critical", "high", "medium", "low"].map((s) => `<button data-ap-sev="${s}" class="text-left rounded-lg border border-border px-2.5 py-1.5 hover:border-borderStrong"><div class="text-[10.5px] text-muted capitalize">${s}</div><div class="text-[16px] font-semibold tnum ${bs[s] ? SEV_TXT[s] : "text-muted"}">${bs[s] || 0}</div></button>`).join("")}</div></div>`,
          { icon: "warning", right: more("vulns", "Triage") })}
        ${card("Key facts", `<div>
            ${kvRow("Network", esc(nb(h.netname, sw.name) || "—"), "RDAP")}
            ${kvRow("Prefix", `<span class="font-mono">${esc(nb(sw.cidr, rt.prefix) || "—")}</span>`, rt.prefix ? "BGP" : "")}
            ${kvRow("ASN", h.asn ? `<span class="font-mono">${esc(h.asn)}</span> ${esc(h.asn_holder || "")}` : "—", "BGP")}
            ${kvRow("Registrant", esc(nb(sw.org, h.org) || "—"), "RDAP")}
            ${kvRow("Hostnames", (d.hostnames || []).length ? d.hostnames.slice(0, 5).map((n) => `<span class="block font-mono truncate" title="${esc(n.source)}">${esc(n.name)}</span>`).join("") : "—")}
            ${kvRow("Services", `${fmt(c.services)} open${h.port_counts && (h.port_counts.claimed || h.port_counts.unverified) ? ` · <span class="text-muted">${fmt((h.port_counts.claimed || 0) + (h.port_counts.unverified || 0))} unconfirmed</span>` : ""}`)}
            ${kvRow("Web · TLS", `${fmt(c.web)} web · ${fmt(c.certificates)} certificate${c.certificates === 1 ? "" : "s"}`)}
            ${kvRow("Engines", (h.scan_sources || []).length ? esc(h.scan_sources.join(", ")) : "—")}
            ${kvRow("Nessus", `<span class="capitalize">${esc(String(h.nessus_status || "unknown").replaceAll("_", " "))}</span>`)}
          </div>`, { icon: "identification-card" })}
        ${card("Related assets", `<div>
            ${relRow("certificate", "Share a certificate", certShared, certShared ? `${(d.related.certificate || []).length} certificate${(d.related.certificate || []).length === 1 ? "" : "s"} also served elsewhere` : "No certificate reused on other hosts", hostHref(h.ip, "related"))}
            ${relRow("tree-structure", "Same /24 network", d.related.subnet.count, esc(d.related.subnet.cidr || "—"), hostHref(h.ip, "related"))}
            ${relRow("buildings", "Same ASN", d.related.asn.count, esc([d.related.asn.asn, d.related.asn.holder].filter(Boolean).join(" · ") || "—"), hostHref(h.ip, "related"))}
            ${relRow("plant", "Same seed", d.related.seed.count, esc(d.related.seed.label || d.related.seed.value || "—"), hostHref(h.ip, "related"))}
          </div>`, { icon: "graph" })}
      </div></div>`;
  }

  // services and findings tables are the shared console table (static/etable.js), mounted after the tab's HTML lands
  const svcRows = (h) => (h.ports || []).slice().filter((p) => ui.svcAll || p.state === "open")
    .sort((a, b) => (a.state === "open" ? 0 : 1) - (b.state === "open" ? 0 : 1) || (b.risk || 0) - (a.risk || 0) || a.port - b.port);
  function tabServices(h) {
    const all = h.ports || [];
    const nOther = all.filter((p) => p.state !== "open").length;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-3">
        <label class="inline-flex items-center gap-2 text-[12.5px] text-fg2"><input type="checkbox" data-ap-chk="svcAll" ${ui.svcAll ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>Include closed, claimed and unverified <span class="text-muted tnum">(${nOther})</span></label>
        <span class="ml-auto text-[12px] text-muted tnum">${svcRows(h).length} of ${all.length}</span></div>
      <div class="card overflow-hidden"><div data-ap-tbl="services"></div></div></div>`;
  }
  function mountServices(el_, h, d) {
    const certByPort = Object.fromEntries((d.certificates || []).map((c) => [c.port, c]));
    const tlsCell = (p) => { const c = certByPort[p.port]; const t = jparse(p.tls, null);
      if (!c && !t) return `<span class="text-muted">—</span>`;
      return `<button data-ap-tab="certs" class="inline-flex items-center gap-1.5 hover:text-accent">${gradePill((c && c.grade) || (t && t.grade) || "")}<span class="text-[11.5px] ${daysCls(c && c.days)}">${c ? esc(daysTxt(c.days)) : "TLS"}</span></button>`; };
    easmTable(el_, { key: "assetpage.services", data: svcRows(h), exportName: `services-${h.ip}`, searchPlaceholder: "Filter port, service, product…", maxHeight: "calc(100vh - 300px)",
      empty: "No open services recorded.",
      columns: [
        { field: "port", title: "Port", filter: "number", width: 110, render: (p) => `<span class="font-mono font-semibold">${p.port}</span><span class="text-muted">/${esc(p.proto || "tcp")}</span>${p.baselined ? "" : ` <span class="text-[10px] font-semibold text-warn ml-1">NEW</span>`}` },
        { field: "state", title: "State", width: 110, render: (p) => portStatePill(p.state) },
        { field: "service", title: "Service", width: 140, value: svcName, render: (p) => `<span class="font-medium">${esc(svcName(p))}</span>` },
        { field: "product", title: "Product", filter: "text", widthGrow: 2, minWidth: 180, value: (p) => [p.product, p.version].filter(Boolean).join(" "),
          render: (p) => `<span class="text-fg2">${esc([p.product, p.version].filter(Boolean).join(" ") || "—")}${p.extrainfo ? ` <span class="text-muted">${esc(p.extrainfo)}</span>` : ""}</span>`,
          tooltip: (p) => [p.product, p.version, p.extrainfo].filter(Boolean).join(" ") },
        { field: "tls", title: "TLS", width: 140, value: (p) => { const c = certByPort[p.port], t = jparse(p.tls, null); return (c && c.grade) || (t && t.grade) || ""; }, render: tlsCell },
        { field: "risk", title: "Risk", filter: "number", width: 100, render: (p) => riskPill(p.risk || 0) },
        { field: "evidence", title: "Evidence", width: 130, value: evOf, render: (p) => evPill(p) },
        { field: "first_seen", title: "First seen", filter: "date", width: 120, render: (p) => `<span class="text-muted" title="${esc(dt(p.first_seen))}">${esc(dform(p.first_seen))}</span>` },
        { field: "last_seen", title: "Last seen", filter: "date", width: 110, render: (p) => `<span class="text-muted" title="${esc(dt(p.last_seen))}">${esc(rel(p.last_seen))}</span>` },
      ] });
  }

  const vulnRows = (h) => (h.vulns || []).filter((v) => (!ui.vStatus || v.status === ui.vStatus) && (!ui.vSev || v.severity === ui.vSev))
    .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || (b.kev || 0) - (a.kev || 0) || (b.cvss || 0) - (a.cvss || 0));
  function mountVulns(el_, h, v) {
    const stSel = (x) => `<select data-ap-st="${x.id}" aria-label="Status of ${esc(x.vuln_id || x.name)}" class="h-7 rounded-md border border-border bg-surface text-[12px] px-1.5 outline-none focus:border-accent ${x.status === "open" ? "text-crit" : x.status === "fixed" ? "text-good" : "text-fg2"}">${Object.entries(ST_LABEL).map(([k, l]) => `<option value="${k}" ${x.status === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
    const paintBulk = () => { const b = v.querySelector("[data-ap-bulk]"); if (!b) return; b.classList.toggle("hidden", !ui.vSel.size); const n = b.querySelector("[data-ap-bulkn]"); if (n) n.textContent = `${ui.vSel.size} selected`; };
    easmTable(el_, { key: "assetpage.vulns", data: vulnRows(h), exportName: `findings-${h.ip}`, maxHeight: "calc(100vh - 320px)",
      empty: ui.vStatus === "open" && !ui.vSev ? "No open findings on this address." : "No findings match these filters.",
      selectable: { id: (x) => x.id, initial: [...ui.vSel], onChange: (ids) => { ui.vSel = new Set(ids.map(Number)); paintBulk(); } },
      rowClick: (x) => openVuln(x),
      columns: [
        { field: "severity", title: "Severity", width: 105, sortValue: (x) => SEV_RANK[x.severity] || 0, render: (x) => sevPill(x.severity) },
        { field: "name", title: "Finding", filter: "text", widthGrow: 3, minWidth: 260, value: (x) => x.name || x.vuln_id,
          render: (x) => { const cve = /^CVE-/i.test(x.vuln_id || ""); return `${x.kev ? kev() : ""}<span class="font-medium">${esc(x.name || x.vuln_id)}</span> <span class="text-[11.5px] text-muted font-mono">${esc(cve ? x.vuln_id.toUpperCase() : shorten(x.vuln_id, 40))}</span>`; },
          tooltip: (x) => `${x.name || ""} — ${x.vuln_id || ""}` },
        { field: "vuln_id", title: "Identifier", filter: "text", width: 150, hidden: true },
        { field: "cvss", title: "CVSS", filter: "number", width: 92, align: "right", render: (x) => x.cvss ? `<span class="tnum">${esc(String(x.cvss))}</span>` : '<span class="text-muted">—</span>' },
        { field: "port", title: "Port", width: 80, render: (x) => x.port ? `<span class="font-mono">:${x.port}</span>` : `<span class="text-muted">—</span>` },
        { field: "exploit", title: "Exploitability", width: 136, value: (x) => x.kev ? "Known exploited" : x.epss >= 0.5 ? "EPSS ≥ 50%" : x.epss >= 0.1 ? "EPSS ≥ 10%" : x.epss ? "EPSS < 10%" : "No data",
          sortValue: (x) => (x.kev ? 2 : 0) + (x.epss || 0),
          render: (x) => x.kev ? `<span class="text-crit font-medium">Known exploited</span>` : x.epss ? `<span class="${x.epss >= 0.5 ? "text-crit" : x.epss >= 0.1 ? "text-warn" : "text-muted"}">EPSS ${(x.epss * 100).toFixed(1)}%</span>` : `<span class="text-muted">—</span>` },
        { field: "evidence", title: "Evidence", width: 112, value: evOf, render: (x) => evPill(x) },
        { field: "first_seen", title: "First seen", filter: "date", width: 112, render: (x) => `<span class="text-muted" title="${esc(dt(x.first_seen))}">${esc(dform(x.first_seen))}</span>` },
        { field: "last_seen", title: "Last seen", filter: "date", width: 104, render: (x) => `<span class="text-muted" title="${esc(dt(x.last_seen))}">${esc(rel(x.last_seen))}</span>` },
        { field: "status", title: "Status", width: 132, labels: ST_LABEL, render: stSel, csv: (x) => ST_LABEL[x.status] || x.status },
      ] });
  }
  function mountTables(v) {
    const { h, d } = cache; if (!h) return;
    const sv = v.querySelector('[data-ap-tbl="services"]'); if (sv) mountServices(sv, h, d);
    const vt = v.querySelector('[data-ap-tbl="vulns"]'); if (vt) mountVulns(vt, h, v);
  }
  function tabVulns(h) {
    const all = h.vulns || [];
    const stN = (s) => all.filter((v) => (s ? v.status === s : true)).length;
    const list = vulnRows(h);
    [...ui.vSel].forEach((id) => { if (!list.some((v) => v.id === id)) ui.vSel.delete(id); });
    const sevN = (s) => all.filter((v) => v.severity === s && (!ui.vStatus || v.status === ui.vStatus)).length;
    const seg = (k, l, n) => `<button data-ap-vst="${k}" class="h-7 px-3 rounded-md text-[12px] font-medium inline-flex items-center gap-1.5 ${ui.vStatus === k ? "bg-surface text-fg shadow-sm border border-border" : "text-fg2 hover:text-fg"}">${l}<span class="tnum text-[11px] text-muted">${n}</span></button>`;
    const sevBtn = (s) => `<button data-ap-sev="${s}" class="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-full border text-[12px] ${ui.vSev === s ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}"><span class="size-2 rounded-full ${SEV_BG[s]}"></span><span class="capitalize">${s}</span><span class="tnum text-[11px] opacity-70">${sevN(s)}</span></button>`;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-3">
        <div class="inline-flex items-center gap-0.5 rounded-lg bg-surface2 p-0.5">${seg("open", "Open", stN("open"))}${seg("in-progress", "In progress", stN("in-progress"))}${seg("accepted", "Accepted", stN("accepted"))}${seg("fixed", "Fixed", stN("fixed"))}${seg("", "All", stN(""))}</div>
        <div class="flex flex-wrap items-center gap-1.5">${["critical", "high", "medium", "low", "info"].map(sevBtn).join("")}</div>
      </div>
      <div data-ap-bulk class="${ui.vSel.size ? "" : "hidden"} card px-4 py-2 flex flex-wrap items-center gap-2 border-accent/40 bg-accent/5">
        <span data-ap-bulkn class="text-[12.5px] font-medium tnum">${ui.vSel.size} selected</span><span class="text-[12px] text-muted">Set status:</span>
        ${Object.entries(ST_LABEL).map(([k, l]) => `<button data-ap-bulkst="${k}" class="btn btn-ghost h-7 px-2.5 text-[12px]">${l}</button>`).join("")}
        <input data-ap-remark placeholder="Remark (optional)" maxlength="500" class="h-7 flex-1 min-w-[160px] rounded-md border border-border bg-surface px-2 text-[12px] outline-none focus:border-accent"/>
        <button data-ap-bulkclear class="text-[12px] text-muted hover:text-fg">Clear</button></div>
      <div class="card overflow-hidden"><div data-ap-tbl="vulns"></div></div>
      <div class="text-[11.5px] text-muted px-1">Risk accepted findings are never closed or reopened by a scan. Click a row for the full finding, evidence and remediation.</div></div>`;
  }

  function tabCerts(h, d) {
    const certs = d.certificates || [];
    if (!certs.length) return `<div class="card anim">${emptyRow("No TLS certificate was read on this address.", "certificate")}</div>`;
    const shared = Object.fromEntries((d.related.certificate || []).map((g) => [g.serial, g]));
    return `<div class="grid lg:grid-cols-2 gap-4 anim">${certs.map((c) => { const g = shared[c.serial];
      return `<section class="card overflow-hidden">
        <div class="px-4 py-3 border-b border-border flex items-start gap-3">
          <span class="size-9 rounded-lg grid place-items-center shrink-0 ${c.days != null && c.days < 7 ? "bg-crit/10 text-crit" : c.self_signed ? "bg-warn/10 text-warn" : "bg-accent/10 text-accent"}">${ph("certificate", "text-[18px]")}</span>
          <div class="min-w-0 flex-1"><div class="font-mono text-[13.5px] font-semibold truncate" title="${esc(c.cn)}">${esc(c.cn)}</div>
            <div class="text-[11.5px] text-muted mt-0.5">Port <span class="font-mono">${c.port}/${esc(c.transport || "tcp")}</span> · ${esc(c.service || "")} · ${c.source === "web" ? "read by the web probe" : "read by the TLS scan"}</div></div>
          <div class="text-right shrink-0">${gradePill(c.grade || "")}<div class="text-[12px] font-medium mt-1 ${daysCls(c.days)}">${esc(daysTxt(c.days))}</div></div></div>
        <div class="grid grid-cols-2 gap-x-4 gap-y-2.5 px-4 py-3 text-[12px]">
          ${fact("Issuer", esc(c.issuer), c.issuer)}${fact("Expires", esc(dform(c.expires)), dt(c.expires))}
          ${fact("Serial", `<a href="#certificates?serial=${enc(c.serial)}" class="font-mono hover:text-accent">${esc(shorten(c.serial, 26))}</a>`, c.serial)}${fact("Key · signature", esc(`${c.ksize} · ${c.sig}`))}
          ${fact("Protocols", (c.protocols || []).length ? c.protocols.map((p) => `<span class="${(c.weak_protocols || []).includes(p) ? "text-crit font-medium" : ""}">${esc(p)}</span>`).join(", ") : "—")}
          ${fact("Seen", `${esc(dform(c.first_seen))} → ${esc(rel(c.last_seen))}`)}
        </div>
        <div class="px-4 pb-3 flex flex-wrap items-center gap-1.5">
          ${c.self_signed ? `<span class="inline-flex rounded-full bg-warn/10 text-warn px-2 py-0.5 text-[11px] font-medium">Self-signed</span>` : ""}
          ${c.wild ? `<span class="inline-flex rounded-full bg-info/10 text-info px-2 py-0.5 text-[11px] font-medium">Wildcard</span>` : ""}
          ${c.weak ? `<span class="inline-flex rounded-full bg-crit/10 text-crit px-2 py-0.5 text-[11px] font-medium">Legacy protocol</span>` : ""}
          ${(c.sans || []).slice(0, 6).map((s) => chip(s, "font-mono")).join("")}${(c.sans || []).length > 6 ? `<span class="text-[11px] text-muted">+${c.sans.length - 6} names</span>` : ""}
          ${g ? `<button data-ap-tab="related" class="ml-auto inline-flex items-center gap-1 text-[12px] font-medium text-accent hover:underline">${ph("share-network", "text-[13px]")}Also on ${g.count} other host${g.count === 1 ? "" : "s"}</button>` : `<span class="ml-auto text-[11.5px] text-muted">Not seen on other hosts</span>`}
        </div></section>`; }).join("")}</div>`;
  }

  function tabWeb(h) {
    const web = h.web || [];
    if (!web.length) return `<div class="card anim">${emptyRow("No web service fingerprinted on this address. A full scan probes HTTP(S) on the open ports.", "globe-hemisphere-west")}</div>`;
    return `<div class="space-y-4 anim">${web.map((w) => { const mh = jparse(w.missing_headers, []) || []; const tech = jparse(w.tech, []) || []; const url = `${w.scheme || "http"}://${h.ip}:${w.port}`;
      const hdrs = jparse(w.headers, {}) || {};
      const present = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"].filter((k) => Object.keys(hdrs).some((x) => x.toLowerCase() === k));
      return `<section class="card p-4 flex flex-col md:flex-row gap-4">
        <div class="md:w-[260px] shrink-0">${w.screenshot ? shotThumb(h.ip, w, true) : `<div class="aspect-[16/10] rounded-lg border border-dashed border-border bg-surface2 grid place-items-center text-muted text-[11.5px] text-center px-3"><span>${ph("image", "text-[22px] block mx-auto mb-1")}No screenshot yet</span></div>`}</div>
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2"><a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="font-mono text-[13.5px] font-semibold hover:text-accent break-all">${esc(url)}</a>
            <span class="inline-flex rounded-md px-1.5 py-0.5 text-[11px] font-semibold tnum ${!w.status ? "bg-surface2 text-muted" : w.status < 300 ? "bg-good/10 text-good" : w.status < 400 ? "bg-info/10 text-info" : "bg-warn/10 text-warn"}">${w.status || "—"}</span>
            ${w.tls_grade ? gradePill(w.tls_grade) : ""}${w.login_form ? `<span class="inline-flex items-center gap-1 rounded-full bg-warn/10 text-warn px-2 py-0.5 text-[11px] font-medium">${ph("lock-key", "text-[12px]")}Login form</span>` : ""}</div>
          <div class="text-[13px] mt-1 ${w.title ? "text-fg" : "text-muted"}">${esc(w.title || "No page title")}</div>
          <div class="grid sm:grid-cols-3 gap-x-4 gap-y-2 mt-3">
            ${fact("Server", esc(w.server || "—"), w.server)}${fact("WAF · CDN", esc([w.waf, w.cdn && w.cdn !== w.waf ? w.cdn : ""].filter(Boolean).join(" · ") || "None detected"))}${fact("Seen", `${esc(dform(w.first_seen))} → ${esc(rel(w.last_seen))}`)}</div>
          ${tech.length ? `<div class="mt-3"><div class="text-[11px] text-muted mb-1">Technologies</div><div class="flex flex-wrap gap-1.5">${tech.slice(0, 16).map((x) => techChip(typeof x === "string" ? x : (x && x.name) || "")).join("")}</div></div>` : ""}
          <div class="mt-3"><div class="text-[11px] text-muted mb-1">Security headers</div><div class="flex flex-wrap gap-1.5">
            ${mh.map((x) => `<span class="inline-flex items-center gap-1 rounded-md bg-crit/8 border border-crit/25 text-crit px-1.5 py-0.5 text-[11px]">${ph("x", "text-[11px]")}${esc(x)}</span>`).join("")}
            ${present.map((x) => `<span class="inline-flex items-center gap-1 rounded-md bg-good/8 border border-good/25 text-good px-1.5 py-0.5 text-[11px]">${ph("check", "text-[11px]")}${esc(x)}</span>`).join("")}
            ${!mh.length && !present.length ? `<span class="text-[12px] text-muted">Not recorded</span>` : ""}</div></div>
          <div class="mt-3 flex flex-wrap items-center gap-3 text-[12px]">${evPill(w)}${w.snapshot_path ? `<a href="/api/easm/web/snapshot?ip=${enc(h.ip)}&port=${w.port}" target="_blank" rel="noopener" class="text-accent hover:underline inline-flex items-center gap-1">${ph("file-code", "text-[13px]")}HTML snapshot</a>` : ""}
            ${w.favicon_hash != null ? `<span class="text-muted font-mono" title="Favicon hash">favicon ${esc(String(w.favicon_hash))}</span>` : ""}</div>
        </div></section>`; }).join("")}</div>`;
  }

  /* ------------------------------------------------------------------ history (logbook) */
  const HKIND = {
    new_host: ["Discovered", "bg-accent/12 text-accent", "radar"], new_port: ["Port opened", "bg-warn/12 text-warn", "plug"], port_open: ["Port opened", "bg-warn/12 text-warn", "plug"],
    port_closed: ["Port closed", "bg-surface2 text-fg2", "plugs"], closed_port: ["Port closed", "bg-surface2 text-fg2", "plugs"],
    new_vuln: ["New finding", "bg-crit/12 text-crit", "warning"], vuln: ["New finding", "bg-crit/12 text-crit", "warning"], vuln_reopened: ["Finding back", "bg-crit/12 text-crit", "warning"],
    vuln_fixed: ["Fixed", "bg-good/12 text-good", "check-circle"], cert_change: ["Certificate changed", "bg-info/12 text-info", "certificate"],
    cert_expiring: ["Certificate expiry", "bg-serious/12 text-serious", "hourglass-medium"], web_new: ["Web service", "bg-info/12 text-info", "globe"],
    service_change: ["Service changed", "bg-info/12 text-info", "arrows-clockwise"], host_down: ["Offline", "bg-surface2 text-fg2", "cloud-slash"], host_back_up: ["Online", "bg-info/12 text-info", "cloud-check"],
    scan: ["Scanned", "bg-surface2 text-fg2", "crosshair"],
  };
  const HFILTER = [["", "All"], ["change", "Change feed"], ["ports", "Ports"], ["findings", "Findings"], ["certs", "Certificates"], ["scans", "Scans"]];
  const hMatch = (e, f) => !f || (f === "change" ? e.source === "change" : f === "ports" ? /port|host/.test(e.kind) : f === "findings" ? /vuln/.test(e.kind) : f === "certs" ? /cert/.test(e.kind) : f === "scans" ? e.kind === "scan" : true);
  function histRow(e, compact) {
    const k = HKIND[e.kind] || [String(e.kind || "change").replace(/_/g, " "), "bg-surface2 text-fg2", "dot"];
    const act = e.source === "change" && e.id ? `data-ap-event="C${e.id}"` : e.vuln ? `data-ap-vuln="${e.vuln}"` : e.kind === "scan" ? `data-ap-go="#artifacts?scan=${e.scan_id}&host=${enc(cache.ip)}"` : e.port ? `data-ap-tab="${/cert/.test(e.kind) ? "certs" : e.kind === "web_new" ? "web" : "services"}"` : "";
    const showPort = e.port && !String(e.detail || "").includes(String(e.port));
    return `<button ${act} class="w-full text-left flex flex-wrap sm:flex-nowrap items-start gap-x-3 gap-y-1 px-4 py-2.5 ${compact ? "border-b border-border/50 last:border-0" : ""} hover:bg-surface2/60 transition-colors ${act ? "" : "cursor-default"}">
      <span class="text-[11.5px] text-muted tnum w-[64px] shrink-0 pt-0.5 whitespace-nowrap">${compact ? esc(dshort(e.at)) : esc(hhmm(e.at))}</span>
      <span class="shrink-0 sm:w-[132px]"><span class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] font-semibold leading-none mt-0.5 ${k[1]}">${ph(k[2], "text-[11px]")}${esc(k[0])}</span></span>
      <span class="min-w-0 flex-1 basis-full sm:basis-auto order-last sm:order-none text-[12.5px]"><span class="${compact ? "block truncate" : "break-words"}">${showPort ? `<span class="font-mono text-fg2">:${e.port}</span> ` : ""}${esc(e.detail || "")}</span>
        ${compact ? "" : `<span class="block text-[11px] text-muted mt-0.5">${e.source === "change" ? `Change feed${e.scan_id ? " · scan #" + e.scan_id : ""}${e.acknowledged ? " · acknowledged" : ""}` : e.source === "scan" ? esc(e.tool || "scan") : "From the stored record"}</span>`}</span>
      ${e.severity ? `<span class="shrink-0 mt-0.5 ml-auto sm:ml-0">${sevPill(e.severity)}</span>` : ""}</button>`;
  }
  function tabHistory(h, d) {
    const evs = (d.history || []).filter((e) => hMatch(e, ui.histF));
    const upcoming = evs.filter((e) => e.future).sort((a, b) => String(a.at).localeCompare(String(b.at)));
    const past = evs.filter((e) => !e.future);
    const days = []; past.forEach((e) => { const k = dayKey(e.at); const last = days[days.length - 1]; if (last && last.k === k) last.e.push(e); else days.push({ k, e: [e] }); });
    const cnt = (f) => (d.history || []).filter((e) => hMatch(e, f)).length;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-1.5">${HFILTER.map(([k, l]) => `<button data-ap-hf="${k}" class="h-7 px-3 rounded-full border text-[12px] inline-flex items-center gap-1.5 ${ui.histF === k ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${l}<span class="tnum text-[11px] opacity-70">${cnt(k)}</span></button>`).join("")}
        <span class="ml-auto text-[11.5px] text-muted">Change feed entries plus what the stored rows prove (first seen, last seen, expiry, scans).</span></div>
      ${upcoming.length ? card("Upcoming", `<div>${upcoming.map((e) => histRow(e, true)).join("")}</div>`, { icon: "calendar-dots", count: upcoming.length }) : ""}
      ${days.length ? `<div class="card overflow-hidden">${days.map((g) => `<div class="border-b border-border last:border-0">
          <div class="px-4 py-2 bg-surface2/60 text-[11.5px] font-semibold text-fg2 flex items-center gap-2">${ph("calendar-blank", "text-[13px] text-muted")}${esc(g.k)}<span class="text-muted font-normal tnum">${g.e.length} event${g.e.length === 1 ? "" : "s"}</span></div>
          <div>${g.e.map((e) => histRow(e, false)).join("")}</div></div>`).join("")}</div>`
        : `<div class="card">${emptyRow("Nothing recorded for this filter.", "clock")}</div>`}</div>`;
  }

  /* ------------------------------------------------------------------ related */
  function hostList(hosts, extra) {
    return hosts.length ? `<div>${hosts.map((x) => `<a href="${hostHref(x.ip)}" class="flex items-center gap-3 px-4 py-2 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
        <span class="font-mono text-[12.5px] w-[118px] shrink-0">${esc(x.ip)}</span>
        <span class="min-w-0 flex-1 text-[12px] text-muted truncate">${esc(x.hostname || "")}${extra ? extra(x) : ""}</span>
        ${x.open_ports != null ? `<span class="text-[11.5px] text-muted tnum shrink-0">${x.open_ports} port${x.open_ports === 1 ? "" : "s"}</span>` : ""}
        <span class="shrink-0">${riskPill(x.risk || 0)}</span></a>`).join("")}</div>` : emptyRow("No other host here.", "circle-dashed");
  }
  function tabRelated(h, d) {
    const r = d.related;
    const sub = (n, shown, href, label) => n > shown ? `<a href="${href}" class="text-accent text-[12px] font-medium hover:underline whitespace-nowrap">${esc(label)} ${fmt(n)}</a>` : (n ? `<a href="${href}" class="text-accent text-[12px] font-medium hover:underline">Open list</a>` : "");
    const certBlock = (r.certificate || []).length ? (r.certificate || []).map((g) => `<div class="border-b border-border last:border-0">
        <div class="px-4 py-2 bg-surface2/50 flex flex-wrap items-center gap-2 text-[12px]">${ph("certificate", "text-[13px] text-accent")}<span class="font-mono font-medium">${esc(g.cn || "")}</span><span class="text-muted">${esc(g.issuer || "")}</span>
          <a href="#certificates?serial=${enc(g.serial)}" class="ml-auto font-mono text-[11px] text-muted hover:text-accent" title="Serial ${esc(g.serial)}">serial ${esc(shorten(g.serial, 18))}</a><span class="tnum text-[11.5px] font-semibold">${g.count} host${g.count === 1 ? "" : "s"}</span></div>
        ${hostList(g.hosts, (x) => x.ports && x.ports.length ? ` <span class="font-mono">:${x.ports.join(", :")}</span>` : "")}</div>`).join("")
      : emptyRow("No certificate on this address is served by any other host.", "certificate");
    return `<div class="grid lg:grid-cols-2 gap-4 anim">
      ${card("Share a certificate", certBlock, { icon: "share-network", count: (r.certificate || []).reduce((a, g) => a + g.count, 0), right: `<span class="text-[11.5px] text-muted">same serial number</span>` })}
      ${card(`Same /24 network <span class="font-mono text-muted font-normal">${esc(r.subnet.cidr || "")}</span>`, hostList(r.subnet.hosts), { icon: "tree-structure", count: r.subnet.count, right: r.subnet.cidr ? sub(r.subnet.count, r.subnet.hosts.length, `#qips?cidr=${enc(r.subnet.cidr)}`, "View all") : "" })}
      ${card(`Same ASN <span class="font-mono text-muted font-normal">${esc(r.asn.asn || "")}</span>`, hostList(r.asn.hosts), { icon: "buildings", count: r.asn.count, right: r.asn.asn ? sub(r.asn.count, r.asn.hosts.length, `#qips?asn=${enc(r.asn.asn)}`, "View all") : "" })}
      ${card(`Same seed <span class="text-muted font-normal">${esc(r.seed.label || r.seed.value || "")}</span>`, hostList(r.seed.hosts), { icon: "plant", count: r.seed.count, right: r.seed.id ? sub(r.seed.count, r.seed.hosts.length, `#qips?target=${enc(r.seed.id)}`, "View all") : "" })}
    </div>`;
  }

  /* ------------------------------------------------------------------ commands */
  function tabCommands(h, d) {
    const cm = d.commands || { rows: [], total: 0, scans: [] };
    const q = ui.cmdQ.trim().toLowerCase();
    const rows = cm.rows.filter((r) => !q || [r.tool, r.command, r.phase].join(" ").toLowerCase().includes(q));
    const scans = Object.fromEntries((d.scans || []).map((s) => [s.id, s]));
    const groups = []; rows.forEach((r) => { const last = groups[groups.length - 1]; if (last && last.sid === r.scan_id) last.r.push(r); else groups.push({ sid: r.scan_id, r: [r] }); });
    const exitPill = (r) => r.timed_out ? `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium bg-warn/10 text-warn">timed out</span>` : r.cancelled ? `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium bg-surface2 text-muted">cancelled</span>`
      : `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium tnum ${r.exit_code === 0 ? "bg-good/10 text-good" : "bg-crit/10 text-crit"}">exit ${r.exit_code ?? "?"}</span>`;
    const dur = (ms) => (ms == null ? "" : ms < 1000 ? ms + " ms" : ms < 60000 ? (ms / 1000).toFixed(1) + " s" : Math.round(ms / 60000) + " min");
    if (!cm.total) return `<div class="card anim">${emptyRow("No recorded command targeted this address. Commands are kept when Settings → Scan artifacts is on.", "terminal-window")}</div>`;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-3">
        <div class="relative w-full sm:w-[320px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-ap-in="cmdQ" value="${esc(ui.cmdQ)}" placeholder="Filter tool, command, stage…" class="h-8 w-full pl-8 pr-3 rounded-lg border border-border bg-surface text-[12.5px] outline-none focus:border-accent"/></div>
        <span class="text-[12px] text-muted">${fmt(cm.total)} command${cm.total === 1 ? "" : "s"} ran against this address or a range that holds it${cm.total > cm.rows.length ? ` · newest ${fmt(cm.rows.length)} shown` : ""}</span>
        <a href="#artifacts" class="ml-auto text-accent text-[12px] font-medium hover:underline">Scan Artifacts</a></div>
      ${groups.map((g) => { const s = scans[g.sid] || {}; return `<section class="card overflow-hidden">
        <div class="px-4 py-2.5 border-b border-border flex flex-wrap items-center gap-2 text-[12.5px]">${ph("crosshair", "text-[14px] text-accent")}
          <span class="font-semibold">${g.sid != null ? `Scan #${esc(String(g.sid))}` : "Without a scan"}</span>${s.kind ? `<span class="text-muted capitalize">${esc(s.kind)}</span>` : ""}${s.status ? `<span class="text-muted">· ${esc(s.status)}</span>` : ""}
          <span class="text-muted">· ${esc(dt(s.started_at || (g.r[0] || {}).created_at))}</span><span class="text-muted tnum">· ${g.r.length} command${g.r.length === 1 ? "" : "s"}</span>
          ${g.sid != null ? `<a href="#artifacts?scan=${enc(g.sid)}&host=${enc(h.ip)}" class="ml-auto text-accent text-[12px] font-medium hover:underline inline-flex items-center gap-1">Open in Scan Artifacts${ph("arrow-square-out", "text-[12px]")}</a>` : ""}</div>
        <div>${g.r.map((r) => `<a href="${g.sid != null ? `#artifacts?scan=${enc(g.sid)}${r.scope === "host" ? `&host=${enc(h.ip)}&tool=${enc(r.tool || "")}` : ""}` : "#artifacts"}" class="flex items-start gap-3 px-4 py-2.5 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
            <span class="shrink-0 mt-0.5">${typeof engIcon === "function" ? engIcon(r.tool || "", "16px") : ph("terminal", "text-[15px]")}</span>
            <span class="min-w-0 flex-1"><span class="flex items-center gap-2 text-[12px]"><span class="font-semibold">${esc(r.tool || "command")}</span><span class="rounded px-1.5 py-px text-[10.5px] ${r.scope === "host" ? "bg-accent/10 text-accent" : "bg-surface2 text-muted"}" title="${r.scope === "host" ? "Ran against this address" : "Ran against " + esc(r.ip)}">${r.scope === "host" ? "this host" : esc(r.ip)}</span><span class="text-muted truncate">${esc(r.phase || "")}</span></span>
              <code class="block mt-1 font-mono text-[11.5px] text-fg2 bg-surface2 rounded-md px-2 py-1 break-all whitespace-pre-wrap">${esc(r.command || "")}</code></span>
            <span class="shrink-0 text-right"><span class="block">${exitPill(r)}</span><span class="block text-[11px] text-muted tnum mt-1">${esc(dur(r.duration_ms))}</span><span class="block text-[11px] text-muted mt-0.5">${esc(hhmm(r.created_at))}</span></span></a>`).join("")}</div></section>`; }).join("")
        || `<div class="card">${emptyRow("No command matches this filter.", "terminal-window")}</div>`}</div>`;
  }

  /* ------------------------------------------------------------------ the view */
  async function load(ip, force) {
    if (!force && cache.ip === ip && cache.h && Date.now() - cache.at < 30000) return;
    const [h, d] = await Promise.all([api("/host/" + enc(ip)), api("/host/" + enc(ip) + "/detail")]);
    if (cache.ip !== ip) { ui.vSel.clear(); ui.svcQ = ""; ui.cmdQ = ""; ui.histF = ""; ui.vSev = ""; ui.vStatus = "open"; ui.svcAll = false; }
    Object.assign(cache, { ip, h, d, at: Date.now() });
  }

  function emptyState(v, msg) {
    v.innerHTML = `<div class="card p-8 max-w-xl mx-auto mt-4 text-center anim">
      <span class="grid place-items-center size-11 rounded-2xl bg-accent/10 text-accent mx-auto mb-3">${ph("hard-drives", "text-[22px]")}</span>
      <div class="text-[15px] font-semibold">${esc(msg || "Open an asset")}</div>
      <p class="text-[12.5px] text-muted mt-1">Type an IP address that the scans have seen.</p>
      <form data-ap-go-form class="mt-4 flex gap-2 max-w-sm mx-auto"><input name="ip" placeholder="198.18.0.10" class="h-9 flex-1 rounded-lg border border-border bg-surface px-3 text-[13px] font-mono outline-none focus:border-accent"/><button class="btn btn-accent h-9 px-4">Open</button></form>
      <a href="#qips" class="inline-block mt-3 text-accent text-[12.5px] font-medium hover:underline">Browse IP addresses</a></div>`;
    const f = v.querySelector("[data-ap-go-form]"); if (f) f.onsubmit = (e) => { e.preventDefault(); const x = f.ip.value.trim(); if (x) location.hash = hostHref(x); };
  }

  async function hostView(v) {
    const q = state.routeQuery || {};
    const ip = String(q.ip || "").trim();
    if (!ip) return emptyState(v);
    try { await load(ip, q.refresh === "1"); }
    catch (e) { if (viewStale(v)) return; return emptyState(v, /unknown host|404|not found/i.test(e.message) ? `${ip} is not in the inventory` : e.message); }
    if (viewStale(v)) return;
    paint(v);
  }

  // finding counts follow the cached rows, which a status change here or in the finding drawer edits in place
  function recount() {
    const { h, d } = cache; if (!h || !d) return;
    const open = (h.vulns || []).filter((x) => x.status === "open");
    Object.assign(d.counts, { vulns: (h.vulns || []).length, vulns_open: open.length, kev: open.filter((x) => x.kev).length,
      by_severity: Object.fromEntries(Object.keys(SEV_RANK).map((s) => [s, open.filter((x) => x.severity === s).length])) });
  }
  function paint(v) {
    recount();
    const { h, d } = cache;
    const tab = TABS.some((t) => t[0] === (state.routeQuery || {}).tab) ? state.routeQuery.tab : "overview";
    v.innerHTML = `<div class="space-y-4 assetpage-v" data-ap-root>
      <nav class="flex items-center gap-1.5 text-[12.5px] text-muted" aria-label="Breadcrumb"><a href="#qips" class="hover:text-accent">IP Addresses</a>${ph("caret-right", "text-[11px]")}<span class="font-mono text-fg">${esc(h.ip)}</span>
        <button data-ap="refresh" class="ml-auto inline-flex items-center gap-1 hover:text-accent" title="Reload this asset">${ph("arrows-clockwise", "text-[13px]")}Refresh</button></nav>
      ${header(h, d)}
      ${tabBar(d, tab)}
      <div data-ap-body>${body(tab)}</div></div>`;
    wire(v);
    mountTables(v);
    // on a narrow screen the tab strip scrolls: bring the open tab into view
    const strip = v.querySelector("[role=tablist]"), on = strip && strip.querySelector(".asset-tab.active");
    if (strip && on && strip.scrollWidth > strip.clientWidth) strip.scrollLeft = Math.max(0, on.offsetLeft - 24);
  }
  function body(tab) {
    const { h, d } = cache;
    return ({ overview: tabOverview, services: tabServices, vulns: tabVulns, certs: tabCerts, web: tabWeb, history: tabHistory, related: tabRelated, commands: tabCommands }[tab] || tabOverview)(h, d);
  }
  function setTab(v, tab) {
    state.routeQuery = { ...(state.routeQuery || {}), tab };
    if (tab === "overview") delete state.routeQuery.tab;
    history.replaceState(null, "", hostHref(cache.ip, tab));
    const root = v.querySelector("[data-ap-root]"); if (!root) return;
    root.querySelectorAll("[role=tab]").forEach((a) => { const on = a.dataset.apTab === tab; a.classList.toggle("active", on); a.setAttribute("aria-selected", on); });
    repaintBody(v);
    const bar = root.querySelector("[role=tablist]"); if (bar && bar.getBoundingClientRect().top < 0) bar.scrollIntoView({ block: "start" });
  }
  function repaintBody(v) {
    const b = v.querySelector("[data-ap-body]"); if (!b) return;
    const tab = (state.routeQuery || {}).tab || "overview";
    b.innerHTML = body(tab);
    mountTables(v);
  }

  function wire(v) {
    const { h } = cache;
    // one delegated handler per render (render() clears #view's handlers on every route change)
    v.onclick = async (e) => {
      const t = e.target;
      const tabA = t.closest("[data-ap-tab]");
      if (tabA) { e.preventDefault(); setTab(v, tabA.dataset.apTab); return; }
      const go = t.closest("[data-ap-go]"); if (go) { location.hash = go.dataset.apGo; return; }
      const vb = t.closest("[data-ap-vuln]"); if (vb) { const x = (h.vulns || []).find((y) => String(y.id) === vb.dataset.apVuln); if (x) openVuln(x); return; }
      const ev = t.closest("[data-ap-event]"); if (ev) { openEvent(ev.dataset.apEvent); return; }
      const sev = t.closest("[data-ap-sev]"); if (sev) { ui.vSev = ui.vSev === sev.dataset.apSev ? "" : sev.dataset.apSev; if ((state.routeQuery || {}).tab !== "vulns") { ui.vStatus = "open"; setTab(v, "vulns"); } else repaintBody(v); return; }
      const vst = t.closest("[data-ap-vst]"); if (vst) { ui.vStatus = vst.dataset.apVst; repaintBody(v); return; }
      const hf = t.closest("[data-ap-hf]"); if (hf) { ui.histF = hf.dataset.apHf; repaintBody(v); return; }
      if (t.closest("[data-ap-bulkclear]")) { ui.vSel.clear(); repaintBody(v); return; }
      const bst = t.closest("[data-ap-bulkst]"); if (bst) { await bulkStatus(v, bst.dataset.apBulkst); return; }
      if (t.matches("[data-ap-sel],[data-ap-selall],[data-ap-st]") || t.closest("select,[data-ap-stcell],.ui-sel-btn")) return;   // handled by onchange
      const row = t.closest("[data-ap-vrow]"); if (row) { const x = (h.vulns || []).find((y) => String(y.id) === row.dataset.apVrow); if (x) openVuln(x); return; }
      const sc = t.closest("[data-ap-scan]"); if (sc) { closePops(v); await kick(sc.dataset.apScan); return; }
      const a = t.closest("[data-ap]"); if (!a) { if (!t.closest("[data-ap-pop]")) closePops(v); return; }
      const act = a.dataset.ap;
      if (act === "scanmenu") { e.stopPropagation(); v.querySelector('[data-ap-pop="scan"]').classList.toggle("hidden"); return; }
      closePops(v);
      if (act === "watch") return toggleWatch(v, a);
      if (act === "tag") return runWorkflow("Tag Object", h.ip);
      if (act === "owner") return runWorkflow("Set owner & LOB", h.ip);
      if (act === "refresh") { cache.at = 0; return render(); }
      if (act === "copy") { try { await navigator.clipboard.writeText(location.href); toast("Link copied"); } catch { toast("Copy this address from the browser bar: " + location.href); } }
    };
    v.onchange = async (e) => {
      const t = e.target;
      if (t.matches("[data-ap-chk]")) { ui[t.dataset.apChk] = t.checked; repaintBody(v); return; }
      if (t.matches("[data-ap-sel]")) { const id = +t.dataset.apSel; t.checked ? ui.vSel.add(id) : ui.vSel.delete(id); repaintBody(v); return; }
      if (t.matches("[data-ap-selall]")) { const ids = [...v.querySelectorAll("[data-ap-sel]")].map((x) => +x.dataset.apSel); ids.forEach((id) => (t.checked ? ui.vSel.add(id) : ui.vSel.delete(id))); repaintBody(v); return; }
      if (t.matches("[data-ap-st]")) { await setStatus(v, [+t.dataset.apSt], t.value, ""); return; }
    };
    v.oninput = (e) => {
      const t = e.target; if (!t.matches("[data-ap-in]")) return;
      ui[t.dataset.apIn] = t.value;
      clearTimeout(wire._tm); wire._tm = setTimeout(() => { const pos = t.selectionStart; repaintBody(v); const n = v.querySelector(`[data-ap-in="${t.dataset.apIn}"]`); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch { /* not a text input */ } } }, 160);
    };
  }
  const closePops = (v) => v.querySelectorAll("[data-ap-pop]").forEach((p) => p.classList.add("hidden"));

  async function setStatus(v, ids, status, remark) {
    try {
      for (const id of ids) await api(`/vulns/${id}`, { method: "PUT", body: { status, ...(remark ? { remark } : {}) } });
      (cache.h.vulns || []).forEach((x) => { if (ids.includes(x.id)) x.status = status; });
      toast(ids.length > 1 ? `${ids.length} findings set to ${ST_LABEL[status].toLowerCase()}` : `Finding set to ${ST_LABEL[status].toLowerCase()}`);
      ui.vSel.clear();
      paint(v);
    } catch (e) { toast(e.message, true); paint(v); }
  }
  async function bulkStatus(v, status) {
    const ids = [...ui.vSel]; if (!ids.length) return;
    const remark = (v.querySelector("[data-ap-remark]") || {}).value || "";
    await setStatus(v, ids, status, remark.trim());
  }
  async function toggleWatch(v, b) {
    b.disabled = true;
    try { const r = await api(`/hosts/${enc(cache.ip)}/watch`, { method: "PUT", body: { watched: !cache.h.watched } }); cache.h.watched = r.watched ? 1 : 0; toast(cache.h.watched ? "Added to watchlist" : "Removed from watchlist"); paint(v); }
    catch (e) { toast(e.message, true); b.disabled = false; }
  }
  async function kick(mode) {
    const label = { full: "Full scan", nessus: "Nessus deep scan", openvas: "OpenVAS deep scan" }[mode] || "Scan";
    try {
      const r = await api("/scan", { method: "POST", body: { mode, ips: [cache.ip] } });
      if (r.ok) { toast(`${label} started for ${cache.ip}`); setTimeout(() => { location.hash = "#dashboard"; }, 200); }
      else toast(r.message || "Scan not started", true);
    } catch (e) { toast(e.message, true); }
  }

  /* ------------------------------------------------------------------ registration */
  VIEWS.host = hostView;
  if (typeof NAV_PARENT === "object") NAV_PARENT.host = "qips";   // the rail keeps IP Addresses lit on an asset page
  if (typeof FOLDED === "object") FOLDED.host = ["Asset details", "Services, findings, certificates, history and related assets of one address."];
  // Every asset link (data-host, command palette, drawers, event / finding drawers) now opens the routed page. The
  // previous full-screen overlay stays reachable as openHostOverlay for anything that still wants it.
  if (typeof openHost === "function") {
    window.openHostOverlay = openHost;
    // eslint-disable-next-line no-global-assign
    openHost = function (ip, tab) {
      document.querySelectorAll(".easm-drawer,.evdrawer,.assetpage").forEach((e) => e.remove());
      const next = hostHref(ip, tab);
      if (location.hash === next) { cache.at = 0; render(); } else location.hash = next;
    };
  }
  window.APAGE = { href: hostHref, open: (ip, tab) => openHost(ip, tab) };
})();
