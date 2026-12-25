/* exposure.js — the Exposure dashboard (loads after app.js; the Overview is the landing page).
   One question per block: how exposed are we right now, and what did the last scan change?
   Backend: GET /api/easm/exposure[?target_id=N] (easm/ui_exposure.py), one aggregated call.
   Every number links to the page that lists those rows, with the filters that page reads from its URL:
     #qips?target=N · #qservices?port=N · #vulns?severity=a|b · #vulns?kev=1 (no status = open + in progress, as counted) ·
     #vulns?cve_id=CVE-… · #certificates (sorted by days left) · #changes · #assets?target=N · data-host (host drawer). */
(function () {
  const SEVS = [
    ["critical", "Critical", "bg-crit", "text-crit"],
    ["high", "High", "bg-serious", "text-serious"],
    ["medium", "Medium", "bg-warn", "text-warn"],
    ["low", "Low", "bg-info", "text-info"],
    ["info", "Info", "bg-muted", "text-muted"],
  ];
  const CERTS = [
    ["expired", "Expired", "bg-crit", "text-crit"],
    ["d7", "< 7 days", "bg-serious", "text-serious"],
    ["d30", "7–30 days", "bg-warn", "text-warn"],
    ["d90", "30–90 days", "bg-info", "text-info"],
    ["later", "90+ days", "bg-good", "text-good"],
    ["unknown", "No expiry date", "bg-muted", "text-muted"],
  ];
  const n0 = (x) => Number(x) || 0;
  /* links carry the page's filters: the seed (target=N, read by every list these numbers open) and, on finding lists,
     the Active / Passive / All choice the numbers were counted with (evidence=), so a list opens on the same total
     even when that list remembers another choice */
  let LQ = { tid: "", kind: "active" };
  const withQ = (href, finding) => {
    const extra = [];
    if (LQ.tid && !/[?&]target=/.test(href)) extra.push("target=" + LQ.tid);
    if (finding) extra.push((/^#qservices/.test(href) ? "vuln_evidence=" : "evidence=") + LQ.kind);
    return extra.length ? href + (href.includes("?") ? "&" : "?") + extra.join("&") : href;
  };
  const sevLink = (s, t) => withQ(`#vulns?severity=${encodeURIComponent(s)}${t ? "&target=" + t : ""}`, true);   // no status: the list's default is open + in progress, as counted here
  const vulnLink = (q, t) => withQ(`#vulns${q ? "?" + q : ""}${t ? (q ? "&" : "?") + "target=" + t : ""}`, true);

  /* a number that opens the page listing those rows */
  const num = (value, href, cls = "") => href
    ? `<a href="${href}" class="tnum hover:text-accent hover:underline decoration-1 underline-offset-4 ${cls}">${fmt(value)}</a>`
    : `<span class="tnum ${cls}">${fmt(value)}</span>`;

  /* +/- change from the last scan, coloured by whether more is worse */
  function delta(d, label) {
    d = n0(d);
    if (!d) return `<span class="text-[11.5px] text-muted">no change ${label || ""}</span>`;
    const up = d > 0;
    return `<span class="inline-flex items-center gap-0.5 text-[11.5px] font-medium tnum ${up ? "text-crit" : "text-good"}" title="Change in the last scan">${ph(up ? "arrow-up-right" : "arrow-down-right", "text-[12px]")}${up ? "+" : "−"}${fmt(Math.abs(d))} ${label || ""}</span>`;
  }

  function tile({ label, value, href, icon, tone, sub, d, dlabel, cls = "", tip = "" }) {
    return `<div class="card card-hover p-4 flex flex-col gap-2 min-w-0 ${cls}">
      <div class="flex items-center justify-between gap-2"><span class="text-[12.5px] text-muted font-medium truncate" title="${esc(tip || label)}">${label}</span><span class="${tone || "text-muted"} shrink-0">${ph(icon, "text-[17px]")}</span></div>
      <div class="flex items-end justify-between gap-2"><span class="text-[26px] sm:text-[28px] leading-none font-semibold tracking-tight ${tone && tone !== "text-muted" ? tone : "text-fg"}">${num(value, href)}</span>${d !== undefined ? `<span class="shrink-0 pb-0.5">${delta(d, dlabel)}</span>` : ""}</div>
      <div class="text-[11.5px] text-muted leading-snug min-h-[16px]">${sub || ""}</div></div>`;
  }

  /* one stacked bar + its legend; segments and legend entries link when `href` gives one */
  function stackBar(parts, total, href) {
    const shown = parts.filter((p) => p.n > 0);
    const bar = total ? shown.map((p) => `<a ${href(p) ? `href="${href(p)}"` : ""} class="${p.bg} h-full first:rounded-l-full last:rounded-r-full hover:brightness-110 transition" style="width:${Math.max(1.5, (p.n / total) * 100).toFixed(2)}%" title="${esc(p.label)}: ${fmt(p.n)}"></a>`).join("")
      : `<span class="h-full w-full bg-surface2 rounded-full"></span>`;
    const legend = parts.map((p) => `<a ${href(p) && p.n ? `href="${href(p)}"` : ""} class="flex items-center gap-2 rounded-lg px-2 py-1.5 -mx-2 ${p.n && href(p) ? "hover:bg-surface2" : ""} transition-colors min-w-0">
        <span class="size-2.5 rounded-sm ${p.bg} shrink-0"></span><span class="text-[12.5px] text-fg2 truncate">${esc(p.label)}</span>
        <span class="ml-auto text-[13px] font-semibold tnum ${p.n ? p.text : "text-muted"}">${fmt(p.n)}</span></a>`).join("");
    return `<div class="flex h-3 w-full gap-[2px] rounded-full overflow-hidden bg-surface2">${bar}</div>
      <div class="grid grid-cols-2 sm:grid-cols-3 gap-x-5 mt-3">${legend}</div>`;
  }

  const card = (title, icon, body, right = "", cls = "") => `<section class="card p-4 sm:p-5 min-w-0 ${cls}">
    <div class="flex items-center gap-2 mb-3.5"><span class="text-accent">${ph(icon, "text-[16px]")}</span><h2 class="text-[14px] font-semibold flex-1 min-w-0 truncate">${title}</h2>${right}</div>${body}</section>`;
  const more = (href, txt) => `<a href="${href}" class="text-[12px] font-medium text-accent hover:underline whitespace-nowrap inline-flex items-center gap-1">${esc(txt)}${ph("arrow-right", "text-[12px]")}</a>`;

  const STATUS = { ok: ["Finished", "bg-good/12 text-good"], done: ["Finished", "bg-good/12 text-good"], running: ["Running", "bg-accent/12 text-accent"],
    queued: ["Queued", "bg-surface2 text-fg2"], error: ["Failed", "bg-crit/12 text-crit"], failed: ["Failed", "bg-crit/12 text-crit"],
    cancelled: ["Cancelled", "bg-surface2 text-fg2"], stopped: ["Stopped", "bg-surface2 text-fg2"] };
  const statusPill = (s) => { const m = STATUS[String(s || "").toLowerCase()] || [s || "—", "bg-surface2 text-fg2"]; return `<span class="inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium leading-none ${m[1]}">${esc(m[0])}</span>`; };

  function emptyState(v) {
    v.innerHTML = `<div class="card p-8 sm:p-12 text-center anim max-w-2xl mx-auto mt-2">
      <span class="grid place-items-center size-14 rounded-2xl bg-accent/10 text-accent mx-auto mb-4">${ph("gauge", "text-[28px]")}</span>
      <div class="text-[18px] font-semibold">Nothing measured yet</div>
      <p class="text-[13.5px] text-muted mt-2 max-w-[52ch] mx-auto">This page shows how exposed your external surface is — live hosts, open ports, findings and certificates — and what changed with each scan. Add the ranges or domains you own as seeds, then run a scan.</p>
      <div class="flex flex-wrap justify-center gap-2 mt-6">
        <button id="ex-add" class="btn btn-accent h-10 px-4 inline-flex items-center gap-2">${ph("plus", "text-[14px]")}Add seeds</button>
        <a href="#dashboard" class="btn btn-ghost h-10 px-4 inline-flex items-center gap-2">${ph("broadcast", "text-[14px]")}Open Scan Console</a></div>
      <div class="grid sm:grid-cols-3 gap-3 mt-8 text-left">
        ${[["crosshair", "1. Add seeds", "IP ranges, single addresses or domains you are allowed to scan."], ["broadcast", "2. Scan", "Ports, services, web, certificates and known vulnerabilities."], ["git-diff", "3. Watch changes", "Every later scan is compared with the one before."]]
          .map(([i, t, d]) => `<div class="rounded-xl bg-surface2 p-3.5"><div class="flex items-center gap-2 text-[13px] font-medium">${ph(i, "text-[15px] text-accent")}${t}</div><div class="text-[12px] text-muted mt-1">${d}</div></div>`).join("")}</div></div>`;
    const b = v.querySelector("#ex-add");
    if (b) b.onclick = () => { if (typeof openAddSeedsModal === "function") openAddSeedsModal(() => render()); else location.hash = "#assets"; };
  }

  async function exposureView(v) {
    const rq = state.routeQuery || {};
    const tid = /^\d+$/.test(String(rq.target || "")) ? rq.target : "";
    let d;
    try { d = await api("/exposure" + (tid ? `?target_id=${tid}` : "")); }
    catch (e) {
      if (tid && /seed/i.test(e.message || "")) { location.replace("#exposure"); return; }
      throw e;
    }
    if (viewStale(v)) return;
    if (d.empty) return emptyState(v);

    const T = d.totals, F = d.findings, C = d.certs, S = d.since, seedSel = d.seeds.find((s) => String(s.id) === String(tid));
    LQ = { tid: seedSel ? String(seedSel.id) : "", kind: ["active", "passive", "all"].includes(F.kind) ? F.kind : "active" };
    const ch = n0(F.critical) + n0(F.high);
    const certSoon = n0(C.expired) + n0(C.d7) + n0(C.d30);
    const scope = seedSel ? `<span class="text-fg2 font-medium">${esc(seedSel.label || seedSel.value)}</span>` : "all seeds";
    const ls = d.last_scan;

    // ---- toolbar: seed selector + what "last scan" means here
    const opts = [`<option value="">All seeds (${fmt(d.seeds.length)})</option>`]
      .concat(d.seeds.map((s) => `<option value="${s.id}" ${String(s.id) === String(tid) ? "selected" : ""}>${esc(s.label || s.value)}${s.label ? ` · ${esc(s.value)}` : ""}</option>`)).join("");
    const toolbar = `<div class="card px-4 py-3 flex flex-wrap items-center gap-x-4 gap-y-2.5">
      <label class="flex items-center gap-2 min-w-0 w-full sm:w-auto"><span class="text-[12.5px] text-muted shrink-0">${ph("crosshair", "text-[14px] align-[-2px] mr-1")}Seed</span>
        <select id="ex-seed" class="h-9 min-w-0 flex-1 sm:flex-none sm:w-[300px] bg-surface border border-border rounded-lg px-2.5 text-[13px] text-fg focus:border-accent focus:outline-none">${opts}</select></label>
      <div class="text-[12.5px] text-muted min-w-0 flex-1">${ls
        ? `Last scan <a href="#scans?id=${n0(ls.id)}" class="text-fg2 font-medium hover:text-accent" title="Open the scan record">#${n0(ls.id)}</a>${ls.target_label && !seedSel ? ` (${esc(ls.target_label)})` : ""} ${statusPill(ls.status)} finished <span class="text-fg2" title="${esc(ls.finished_at || "")}">${rel(ls.finished_at)}</span>`
        : "No scan has finished yet"}${d.scans_running ? ` · <a href="#dashboard" class="inline-flex items-center gap-1 text-accent font-medium">${ph("circle-notch", "spin text-[12px]")}${plural(d.scans_running, "scan")} running</a>` : ""}</div>
      <button id="ex-refresh" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5 shrink-0" title="Reload these figures">${ph("arrows-clockwise", "text-[14px]")}<span class="hidden sm:inline">Refresh</span></button></div>`;

    // ---- KPI tiles
    const tiles = `<div class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">
      ${tile({ label: "Live hosts", value: T.hosts, href: withQ("#qips"), icon: "wifi-high", sub: `${fmt(F.hosts)} with open findings`, d: n0(S.new_hosts) - n0(S.hosts_down) })}
      ${tile({ label: "Open ports", value: T.open_ports, href: withQ("#qservices"), icon: "plugs-connected", sub: `${plural(T.services, "service")} · ${fmt(T.risky_ports)} risky`, d: n0(S.new_ports) - n0(S.closed_ports) })}
      ${tile({ label: "Critical + high findings", value: ch, href: sevLink("critical|high"), icon: "warning", tone: ch ? "text-crit" : "text-muted", sub: `<a href="${sevLink("critical")}" class="hover:text-crit">${fmt(F.critical)} critical</a> · <a href="${sevLink("high")}" class="hover:text-serious">${fmt(F.high)} high</a>`, d: S.new_findings, dlabel: "new" })}
      ${tile({ label: "Known exploited", tip: "Known exploited vulnerabilities (CISA KEV)", value: F.kev, href: vulnLink("kev=1"), icon: "skull", tone: F.kev ? "text-crit" : "text-muted", sub: F.kev ? "CISA KEV · fix these first" : "none open" })}
      ${tile({ label: "Certificates < 30 days", value: certSoon, href: withQ("#certificates?bucket=expired|d7|d30"), icon: "certificate", tone: certSoon ? "text-serious" : "text-muted", sub: `${fmt(C.expired)} already expired · ${fmt(C.total)} in use`, cls: "col-span-2 sm:col-span-1" })}
    </div>`;

    // ---- severity + certificate bars
    const sevParts = SEVS.map(([k, label, bg, text]) => ({ k, label, bg, text, n: n0(F[k]) }));
    const sevCard = card("Open findings by severity", "warning-diamond",
      `<div class="flex items-baseline gap-2 mb-3"><span class="text-[24px] font-semibold leading-none">${num(F.total, vulnLink(""))}</span><span class="text-[12.5px] text-muted">${F.total_all != null && F.kind !== "all" ? `${F.kind === "passive" ? "passive" : "active"} of ${fmt(F.total_all)} total · ` : ""}open on ${plural(F.hosts, "host")}${F.kev ? ` · <a href="${vulnLink("kev=1")}" class="text-crit font-medium hover:underline">${fmt(F.kev)} KEV</a>` : ""}</span></div>`
      + stackBar(sevParts, F.total, (p) => sevLink(p.k)), more(vulnLink(""), "All findings"));
    const certParts = CERTS.map(([k, label, bg, text]) => ({ k, label, bg, text, n: n0(C[k]) }));
    const certCard = card("Certificate expiry", "certificate",
      `<div class="flex items-baseline gap-2 mb-3"><span class="text-[24px] font-semibold leading-none">${num(C.total, withQ("#certificates"))}</span><span class="text-[12.5px] text-muted">TLS services · days left counted from today</span></div>`
      + stackBar(certParts, C.total, (p) => withQ("#certificates?bucket=" + encodeURIComponent(p.k))), more(withQ("#certificates"), "Certificates"));

    // ---- since last scan
    const ST = [
      ["new_hosts", "New hosts", "plus-circle", "text-accent"], ["hosts_down", "Hosts offline", "minus-circle", "text-fg2"],
      ["new_ports", "New open ports", "door-open", "text-warn"], ["closed_ports", "Ports closed", "door", "text-good"],
      ["new_findings", "New findings", "warning", "text-crit"], ["fixed_findings", "Findings fixed", "check-circle", "text-good"],
      ["cert_changes", "Certificate changes", "certificate", "text-serious"], ["service_changes", "Service changes", "swap", "text-info"],
    ];
    // each tile opens exactly the changes it counts (the scans it summed and its change kinds); it opened every change
    const chHref = (kinds) => { const q = []; if (seedSel) q.push("target=" + n0(seedSel.id)); if ((S.scan_ids || []).length) q.push("scan=" + S.scan_ids.map(n0).join("|")); if (kinds && kinds.length) q.push("kind=" + kinds.map((x) => String(x).replace(/[^a-z_]/g, "")).join("|")); return "#changes" + (q.length ? "?" + q.join("&") : ""); };
    const stats = ST.map(([k, label, icon, tone]) => { const n = n0(S[k]); return `<a href="${chHref((S.kinds || {})[k])}" class="rounded-xl border border-border px-3 py-2.5 flex items-center gap-2.5 hover:border-borderStrong hover:bg-surface2/60 transition-colors min-w-0">
        <span class="${n ? tone : "text-muted"}">${ph(icon, "text-[18px]")}</span>
        <span class="min-w-0"><span class="block text-[18px] font-semibold leading-tight tnum ${n ? "text-fg" : "text-muted"}">${n ? "+" : ""}${fmt(n)}</span><span class="block text-[11.5px] text-muted truncate">${label}</span></span></a>`; }).join("");
    const recent = (S.recent || []).map((r) => { const m = devStyle(r.kind === "cert_change" ? "cert_expiring" : r.kind); return `<li class="flex flex-wrap sm:flex-nowrap items-center gap-x-2.5 gap-y-0.5 py-2 border-b border-border/50 last:border-0 min-w-0">
        <span class="inline-block rounded-md px-1.5 py-0.5 text-[11px] font-medium leading-tight shrink-0 ${m.cls}">${esc(m.tag)}</span>
        <span class="shrink-0">${r.ip ? ipLink(r.ip, r.port ? `<span class="font-mono text-[11.5px] text-muted">:${n0(r.port)}</span>` : "") : ""}</span>
        <span class="text-[12px] text-muted truncate min-w-0 basis-full sm:basis-auto sm:flex-1 order-last sm:order-none" title="${esc(r.detail || "")}">${esc(r.detail || "")}</span>
        <span class="shrink-0 ml-auto sm:ml-0">${badge(r.severity || "info")}</span></li>`; }).join("");
    const sinceSub = ls ? `Found by ${seedSel ? "this seed's" : "each seed's"} latest finished scan${S.previous_finished_at ? `, compared with the scan before it (${esc(dshort(S.previous_finished_at))})` : ""}.` : "";
    const sinceCard = card(`Since the last scan <span class="ml-1 text-[12px] font-normal text-muted">${plural(S.total, "change")}</span>`, "git-diff",
      `<p class="text-[12px] text-muted -mt-2 mb-3">${sinceSub}</p>
       <div class="grid grid-cols-2 sm:grid-cols-4 2xl:grid-cols-8 gap-2">${stats}</div>
       ${recent ? `<div class="mt-4"><div class="text-[12px] font-medium text-fg2 mb-1">Most important changes</div><ul class="grid lg:grid-cols-2 lg:gap-x-6">${recent}</ul></div>`
                : `<div class="mt-4 rounded-xl bg-surface2 px-4 py-5 text-center text-[12.5px] text-muted">${ls ? "The last scan found nothing new — the surface matches the scan before it." : "Changes appear after the first scan finishes."}</div>`}`,
      more(chHref(), "All changes"));

    // ---- top exposed services
    const riskTone = (r) => r >= 80 ? "text-crit" : r >= 60 ? "text-serious" : r >= 40 ? "text-warn" : "text-muted";
    const svcRows = d.services.map((s) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/60">
        <td class="pl-4 pr-2 py-2.5"><a href="${withQ(`#qservices?port=${n0(s.port)}`)}" class="font-mono text-[12.5px] font-medium text-fg hover:text-accent">${n0(s.port)}<span class="text-muted">/${esc(s.proto || "tcp")}</span></a></td>
        <td class="px-2 py-2.5 text-[12.5px] text-fg2"><span class="inline-flex items-center gap-1.5">${n0(s.risk) >= 80 ? `<span class="size-1.5 rounded-full bg-crit"></span>` : n0(s.risk) >= 60 ? `<span class="size-1.5 rounded-full bg-serious"></span>` : `<span class="size-1.5 rounded-full bg-border"></span>`}${esc(s.service)}</span></td>
        <td class="px-2 py-2.5 text-right"><a href="${withQ(`#qservices?port=${n0(s.port)}`)}" class="text-[12.5px] font-semibold tnum hover:text-accent">${fmt(s.n)}</a></td>
        <td class="px-2 py-2.5 text-right text-[12.5px] tnum text-fg2 hidden sm:table-cell">${fmt(s.hosts)}</td>
        <td class="pl-2 pr-4 py-2.5 text-right text-[12.5px] font-semibold tnum ${riskTone(n0(s.risk))}">${n0(s.risk)}</td></tr>`).join("");
    const svcCard = `<section class="card min-w-0 overflow-hidden">
      <div class="flex items-center gap-2 px-4 sm:px-5 pt-4 pb-3"><span class="text-accent">${ph("plugs-connected", "text-[16px]")}</span><h2 class="text-[14px] font-semibold flex-1">Top exposed services</h2>${more(withQ("#qservices"), "Network Services")}</div>
      <div class="overflow-x-auto"><table class="w-full" data-native-filters="1"><thead><tr class="border-y border-border">
        <th class="pl-4 pr-2 py-2">Port</th><th class="px-2 py-2">Service</th><th class="px-2 py-2 text-right">Open</th><th class="px-2 py-2 text-right hidden sm:table-cell">Hosts</th><th class="pl-2 pr-4 py-2 text-right">Risk</th></tr></thead>
        <tbody>${svcRows || emptyRow(5, "No open ports.")}</tbody></table></div>
      <div class="px-4 sm:px-5 py-2.5 text-[11.5px] text-muted border-t border-border">Risky services first (risk ≥ 80, then ≥ 60), then the most widespread.</div></section>`;

    // ---- riskiest hosts
    const worst = (w) => {
      if (!w) return `<span class="text-[12px] text-muted">No open findings</span>`;
      const label = w.name || w.vuln_id || "Finding";
      const isCve = /^CVE-\d{4}-\d+$/i.test(w.vuln_id || "");
      return `<span class="flex items-center gap-1.5 min-w-0 max-w-full"><span class="shrink-0 inline-flex items-center gap-1">${badge(w.severity || "info")}${w.kev ? kev() : ""}</span>${isCve
        ? `<a href="${vulnLink("cve_id=" + encodeURIComponent(String(w.vuln_id).toUpperCase()))}" class="text-[12.5px] text-fg2 hover:text-accent truncate min-w-0" title="${esc(label)}">${esc(label)}</a>`
        : `<span class="text-[12.5px] text-fg2 truncate min-w-0" title="${esc(label)}">${esc(label)}</span>`}</span>`;
    };
    const hostRows = d.risky_hosts.map((h) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/60">
        <td class="pl-4 pr-2 py-2.5"><div class="leading-tight">${ipLink(h.ip)}</div>${h.hostname ? `<div class="text-[11px] text-muted truncate max-w-[200px] whitespace-nowrap">${esc(h.hostname)}</div>` : ""}<div class="sm:hidden mt-1">${worst(h.worst)}</div></td>
        <td class="px-2 py-2.5">${riskPill(n0(h.risk))}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] tnum text-fg2">${fmt(h.open_ports)}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] tnum ${h.findings ? "text-fg" : "text-muted"} hidden sm:table-cell">${fmt(h.findings)}</td>
        <td class="pl-2 pr-4 py-2.5 hidden sm:table-cell" style="max-width:0;width:46%">${worst(h.worst)}</td></tr>`).join("");
    const hostCard = `<section class="card min-w-0 overflow-hidden">
      <div class="flex items-center gap-2 px-4 sm:px-5 pt-4 pb-3"><span class="text-accent">${ph("fire", "text-[16px]")}</span><h2 class="text-[14px] font-semibold flex-1">Riskiest hosts</h2>${more(tid ? withQ("#qips") : "#hosts?risky=1", tid ? "This seed's IPs" : "All risky hosts")}</div>
      <div class="overflow-x-auto"><table class="w-full" data-native-filters="1"><thead><tr class="border-y border-border">
        <th class="pl-4 pr-2 py-2">Host</th><th class="px-2 py-2">Risk</th><th class="px-2 py-2 text-right">Ports</th><th class="px-2 py-2 text-right hidden sm:table-cell">Findings</th><th class="pl-2 pr-4 py-2 hidden sm:table-cell">Worst open finding</th></tr></thead>
        <tbody>${hostRows || emptyRow(5, "No live hosts.")}</tbody></table></div></section>`;

    // ---- per seed
    const lastScan = (s) => s.last_scan ? `${statusPill(s.last_scan.status)} <span class="text-[12px] text-muted ml-1 whitespace-nowrap" title="${esc(s.last_scan.finished_at || s.last_scan.started_at || "")}">${rel(s.last_scan.finished_at || s.last_scan.started_at)}</span>` : `<span class="text-[12px] text-muted">Never scanned</span>`;
    const seedRows = d.seeds.map((s) => { const on = String(s.id) === String(tid); return `<tr class="border-b border-border/50 last:border-0 ${on ? "bg-accent/5" : "hover:bg-surface2/60"}">
        <td class="pl-4 pr-2 py-2.5"><a href="#exposure?target=${s.id}" class="block text-[12.5px] font-medium ${on ? "text-accent" : "text-fg hover:text-accent"} truncate max-w-[220px]" title="Show this seed's exposure">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate whitespace-nowrap max-w-[220px]">${esc(s.value)}</span><span class="sm:hidden block mt-1 whitespace-nowrap">${lastScan(s)}</span></td>
        <td class="px-2 py-2.5 text-right text-[12.5px] font-semibold">${num(s.hosts, `#qips?target=${s.id}`)}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] text-fg2 hidden sm:table-cell">${num(s.ports, s.ports ? `#qservices?target=${s.id}` : "")}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] font-semibold ${s.critical ? "text-crit" : "text-muted"}">${num(s.critical, s.critical ? sevLink("critical", s.id) : "")}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] font-semibold ${s.high ? "text-serious" : "text-muted"}">${num(s.high, s.high ? sevLink("high", s.id) : "")}</td>
        <td class="px-2 py-2.5 text-right text-[12.5px] ${s.kev ? "text-crit" : "text-muted"} hidden md:table-cell">${num(s.kev, s.kev ? vulnLink("kev=1", s.id) : "")}</td>
        <td class="px-2 py-2.5 whitespace-nowrap hidden sm:table-cell">${lastScan(s)}</td>
        <td class="pl-2 pr-4 py-2.5 text-right hidden md:table-cell"><a href="#assets?target=${s.id}" class="inline-flex items-center h-7 px-2.5 rounded-lg border border-border text-[12px] text-fg2 hover:border-borderStrong transition-colors">Assets</a></td></tr>`; }).join("");
    const seedCard = `<section class="card min-w-0 overflow-hidden">
      <div class="flex items-center gap-2 px-4 sm:px-5 pt-4 pb-3"><span class="text-accent">${ph("crosshair", "text-[16px]")}</span><h2 class="text-[14px] font-semibold flex-1">By seed</h2>${tid ? `<a href="#exposure" class="text-[12px] font-medium text-accent hover:underline">Show all seeds</a>` : ""}</div>
      <div class="overflow-x-auto"><table class="w-full" data-native-filters="1"><thead><tr class="border-y border-border">
        <th class="pl-4 pr-2 py-2">Seed</th><th class="px-2 py-2 text-right">Live hosts</th><th class="px-2 py-2 text-right hidden sm:table-cell">Open ports</th><th class="px-2 py-2 text-right">Critical</th><th class="px-2 py-2 text-right">High</th><th class="px-2 py-2 text-right hidden md:table-cell">KEV</th><th class="px-2 py-2 hidden sm:table-cell">Last scan</th><th class="pl-2 pr-4 py-2 hidden md:table-cell"></th></tr></thead>
        <tbody>${seedRows || emptyRow(8, "No seeds yet.", ["Add seeds", "#seeds"])}</tbody></table></div>
      <div class="px-4 sm:px-5 py-2.5 text-[11.5px] text-muted border-t border-border">Hosts belong to the seed whose scan found them. Click a seed to see its exposure.</div></section>`;

    v.innerHTML = `<div class="space-y-4 anim">
      ${toolbar}
      ${tid ? `<div class="text-[12.5px] text-muted -mt-1">Showing ${scope}. Every number opens its list filtered to this seed.</div>` : ""}
      ${tiles}
      <div class="grid lg:grid-cols-2 gap-4">${sevCard}${certCard}</div>
      ${sinceCard}
      <div class="grid xl:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)] gap-4 items-start">${svcCard}${hostCard}</div>
      ${seedCard}
      <div class="text-[11.5px] text-muted text-right">Updated ${rel(d.generated_at)}</div>
    </div>`;

    const sel = v.querySelector("#ex-seed");
    if (sel) sel.onchange = () => { location.hash = sel.value ? `#exposure?target=${sel.value}` : "#exposure"; };
    const rf = v.querySelector("#ex-refresh");
    if (rf) rf.onclick = () => render();
  }

  VIEWS.exposure = exposureView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("exposure");
})();
