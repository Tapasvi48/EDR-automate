/* overview.js — the Overview (landing page), Rapid7 Surface Command layout: "Your Attack Surface" hero with the
   on-premises / cloud split, a since-last-scan line, evidence strip, trend across the last scans, Priority Actions,
   Attack surface insights (top observations by severity), per-seed breakdown, External / Internal Attack Surface tiles.
   Two API calls: /overview (shared with the shell's status poll, cached on the server) and /overview/insights
   (easm/ui_overview.py). Every number is a link to the list page filtered to exactly the rows it counts. */
(function () {
  const ORANGE = "#F04E23";
  const SEV = {
    critical: ["Critical", "text-crit", "bg-crit"], high: ["High", "text-serious", "bg-serious"],
    medium: ["Medium", "text-warn", "bg-warn"], low: ["Low", "text-info", "bg-info"], info: ["Info", "text-muted", "bg-borderStrong"],
  };
  const n0 = (x) => Number(x) || 0;
  const icon = (i, cls) => `<span style="color:${ORANGE}">${ph(i, cls || "text-[22px]")}</span>`;
  const qsv = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v).replace(/%7C/gi, "|")}`).join("&");
  const href = (route, o) => { const q = qsv(o || {}); return `#${route}${q ? "?" + q : ""}`; };

  /* ---------------------------------------------------------------- small pieces */
  const statLink = (n, label, short, go, cap) => `<a href="${go}" class="ov-stat text-center sm:text-right group shrink-0 min-w-0">
      <div class="text-[22px] sm:text-[26px] leading-none font-semibold tnum text-fg">${fmt(n)}</div>
      <div class="text-[12.5px] sm:text-[14px] text-fg2 mt-1.5 inline-flex items-center group-hover:text-accent transition-colors whitespace-nowrap"><span class="sm:hidden">${short}</span><span class="hidden sm:inline">${label}</span><span class="ml-1">›</span></div>
      ${cap ? `<div class="hidden sm:block text-[11.5px] text-muted mt-0.5">${cap}</div>` : ""}</a>`;
  const prioCard = (i, num, label, desc, go) => `<a href="${go}" class="r7card block p-6 hover:shadow-md transition-shadow">
      <div class="flex items-center gap-2.5 flex-wrap">${icon(i)}<span class="text-[28px] leading-none font-bold tnum text-fg">${fmt(num)}</span><span class="text-[15px] text-fg2">${label}</span></div>
      <div class="text-[14px] text-fg2 mt-3 leading-snug">${desc}</div></a>`;
  const extCard = (i, num, label, desc, go, tone) => `<a href="${go}" class="r7card block p-6 hover:shadow-md transition-shadow">
      <div class="flex items-center gap-2.5 flex-wrap">${icon(i)}<span class="text-[26px] leading-none font-bold tnum ${tone || "text-fg"}">${typeof num === "number" ? fmt(num) : num}</span><span class="text-[15px] text-fg2">${label}</span></div>
      <div class="text-[14px] text-fg2 mt-3 leading-snug">${desc}</div></a>`;
  const secHead = (title, go, btn, sub) => `<div class="flex flex-wrap items-end justify-between gap-2 mt-7"><div><div class="text-[20px] font-semibold text-fg">${title}</div>${sub ? `<div class="text-[12.5px] text-muted mt-0.5">${sub}</div>` : ""}</div>${go ? `<a href="${go}" class="r7btn">${btn}</a>` : ""}</div>`;

  /* inline SVG sparkline: one dot per scan, each dot opens that scan's run details */
  function spark(points, key, toneCls) {
    const vals = points.map((p) => n0(p[key]));
    if (vals.length < 2) return `<div class="h-[46px] grid place-items-center text-[11.5px] text-muted">Needs two finished scans</div>`;
    const W = 340, H = 46, pad = 5;
    const lo = Math.min(...vals), hi = Math.max(...vals), span = hi - lo || 1;
    const xy = vals.map((v, i) => [pad + (i * (W - 2 * pad)) / (vals.length - 1), hi === lo ? H / 2 : H - pad - ((v - lo) / span) * (H - 2 * pad)]);
    const line = xy.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
    const area = `${pad},${H} ${line} ${W - pad},${H}`;
    const dots = xy.map(([x, y], i) => { const p = points[i];
      const tip = `Scan #${p.id}${p.target_label ? " · " + p.target_label : ""} · ${dshort_(p.finished_at)}\n${fmt(vals[i])} at the end of this scan${p.scope ? "\nScope " + p.scope : ""}`;
      return `<a href="#scanrun?scan=${n0(p.id)}" aria-label="Scan ${n0(p.id)}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${i === xy.length - 1 ? 3.6 : 2.6}" fill="currentColor" class="ov-dot"><title>${esc(tip)}</title></circle></a>`; }).join("");
    return `<svg viewBox="0 0 ${W} ${H}" class="w-full h-[46px] ${toneCls}" role="img" aria-label="Trend over ${vals.length} scans">
      <polygon points="${area}" fill="currentColor" opacity=".09"/><polyline points="${line}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>${dots}</svg>`;
  }
  const dshort_ = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const delta = (now, first, badUp) => {
    const d = n0(now) - n0(first);
    if (!d) return `<span class="text-[11.5px] text-muted">no change</span>`;
    const up = d > 0, tone = badUp == null ? "text-fg2" : (up === badUp ? "text-crit" : "text-good");
    return `<span class="inline-flex items-center gap-0.5 text-[11.5px] font-medium tnum ${tone}">${ph(up ? "trend-up" : "trend-down", "text-[12px]")}${up ? "+" : "−"}${fmt(Math.abs(d))}</span>`;
  };

  /* ---------------------------------------------------------------- sections */
  function hero(ov, inv, since) {
    const tot = Math.max(1, inv.hosts || 1);
    const pctOn = inv.hosts ? Math.max(3, Math.min(97, Math.round((inv.on_prem / tot) * 100))) : 50;
    return `<div class="r7card relative overflow-hidden">
      <div class="absolute inset-0 pointer-events-none" style="background:linear-gradient(105deg,#ffffff 0%,#fdf1ea 55%,rgba(245,198,165,.3) 100%)"></div>
      <div class="relative p-6 ov-hero">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-5 sm:mb-6">
          <h2 class="flex items-center gap-2.5 text-[18px] sm:text-[20px] font-normal text-fg">${icon("hexagon")}Your Attack Surface</h2>
          <div class="flex items-center gap-3.5 flex-wrap">
            <button id="ov-info" type="button" class="inline-flex items-center gap-1.5 text-[13px] text-fg2 hover:text-fg" aria-label="Understanding your data">${ph("info", "text-[14px]")}<span class="hidden sm:inline">Understanding your data</span></button>
            <a href="#qips" class="h-8 px-3 inline-flex items-center rounded text-[12px] text-white" style="background:#3d4451">Query<span class="hidden sm:inline">&nbsp;your Attack Surface</span></a></div></div>
        <div class="flex flex-wrap items-end justify-between gap-x-10 gap-y-6">
          <div class="min-w-0 w-full md:w-auto md:min-w-[300px] flex-1 max-w-[680px]">
            <div class="flex items-end justify-between text-[24px] sm:text-[30px] font-bold tnum text-fg">
              <a href="#qips" class="inline-flex items-center gap-2 hover:text-accent" title="Live hosts outside the cloud providers' address space">${ph("building", "text-[18px] font-normal text-fg2")}${fmt(inv.on_prem)}</a>
              <span class="inline-flex items-center gap-2" title="Live hosts whose network owner is a cloud or hosting provider">${ph("cloud", "text-[18px] font-normal text-fg2")}${fmt(inv.cloud)}</span></div>
            <div class="mt-3 h-[8px] sm:h-[10px] rounded-full overflow-hidden flex gap-[2px]" style="background:#ece7e1">
              <div class="h-full rounded-l-full" style="width:${pctOn}%;background:#f04e23"></div>
              <div class="h-full rounded-r-full" style="width:${100 - pctOn}%;background:#8c3a1b"></div></div>
            <div class="mt-2 flex justify-between text-[13px] text-fg2"><span>On-Premises Assets</span><span>Cloud Assets</span></div></div>
          <div class="ov-stats grid grid-cols-3 gap-x-3 sm:gap-x-8 gap-y-4 w-full sm:w-auto">
            ${statLink(inv.hosts, "Total Assets", "Assets", "#qips", "measured by scans")}
            ${statLink(inv.identities, "Total Identities", "Identities", "#identities", "claimed, not verified")}
            ${statLink(inv.privileged_identities, "Privileged Identities", "Privileged", "#identities", "admin-style mailboxes")}
          </div></div>
        ${sinceLine(since)}</div></div>`;
  }

  function sinceLine(s) {
    if (!s || !s.last_scan) return `<div class="mt-6 pt-4 border-t border-border/70 text-[12.5px] text-muted flex items-center gap-2">${ph("clock-counter-clockwise", "text-[14px]")}No scan has finished yet — <a href="#dashboard" class="text-accent font-medium hover:underline">run one from the Scan Console</a></div>`;
    const ids = (s.scan_ids || []).join("|"), G = s.groups || {};
    const item = (key, sign, label, tone) => { const g = G[key] || { n: 0, kinds: [] };
      return `<a href="${href("changes", { scan: ids, kind: g.kinds.join("|") })}" class="inline-flex items-baseline gap-1 hover:underline ${g.n ? tone : "text-muted"}"><span class="font-semibold tnum">${g.n ? sign : ""}${fmt(g.n)}</span><span class="${g.n ? "text-fg2" : ""}">${label}</span></a>`; };
    const ls = s.last_scan;
    const extra = [["hosts_down", "", "hosts offline", "text-fg"], ["fixed_findings", "", "fixed", "text-good"], ["cert_changes", "", "certificate changes", "text-serious"], ["service_changes", "", "service changes", "text-info"]]
      .filter(([k]) => n0((G[k] || {}).n)).map((a) => item(...a));
    return `<div class="mt-6 pt-4 border-t border-border/70 flex flex-wrap items-center gap-x-5 gap-y-2 text-[12.5px]">
      <span class="inline-flex items-center gap-1.5 text-fg font-medium">${ph("clock-counter-clockwise", "text-[14px] text-fg2")}Since last scan</span>
      <a href="#scanrun?scan=${n0(ls.id)}" class="text-muted hover:text-accent" title="${esc(ls.scope || "")}">#${n0(ls.id)}${ls.target_label ? " · " + esc(ls.target_label) : ""} · ${ls.finished_at ? rel(ls.finished_at) : "—"}</a>
      ${item("new_hosts", "+", "hosts", "text-accent")}
      ${item("new_ports", "+", "ports", "text-warn")}
      ${item("closed_ports", "−", "ports closed", "text-fg")}
      ${item("new_findings", "+", "findings", "text-crit")}
      ${extra.join("")}
      <a href="${href("changes", { scan: ids })}" class="sm:ml-auto inline-flex items-center gap-1 text-accent font-medium hover:underline">All ${fmt(s.total)} changes${ph("arrow-right", "text-[12px]")}</a></div>`;
  }

  function sourceStrip(ov) {
    const ev = ov.evidence || {}, P = ev.ports || {}, V = ev.vulns || {}, H = ev.hosts || {};
    const num = (n, unit) => `<span class="font-semibold tnum">${fmt(n0(n))}</span> <span class="text-fg2">${unit}</span>`;
    const un = n0(P.unverified);
    return `<div class="r7card px-5 py-3 flex flex-wrap items-center gap-x-7 gap-y-2 text-[12.5px] text-fg2">
      <span class="eyebrow">Source</span>
      <a href="${href("qservices", { evidence: "active" })}" class="inline-flex flex-wrap items-center gap-1.5 text-good hover:underline" title="Services an engine we ran (nmap, curl, openssl…) measured">${ph("check-circle", "text-[14px]")} Active · measured by our scans · ${num(P.active, "services")}</a>
      <a href="${href("vulns", { evidence: "active" })}" class="inline-flex items-center gap-1.5 text-good hover:underline" title="Open findings an active engine measured">${num(V.active, "findings")}</a>
      <a href="${href("qservices", { evidence: "passive" })}" class="inline-flex flex-wrap items-center gap-1.5 text-info hover:underline" title="Services only a third-party database claims">${ph("binoculars", "text-[14px]")} Passive · claimed, not confirmed · ${num(P.passive, "services")} · ${num(V.passive, "findings")}</a>
      ${un ? `<a href="${href("qservices", { evidence: "unverified" })}" class="inline-flex items-center gap-1.5 text-warn hover:underline" title="Open ports with no engine recorded: a bare discovery SYN-ACK, or rows written before engines were tracked. Re-scan to confirm them.">${ph("question", "text-[14px]")} No engine recorded · ${num(un, "services")}</a>` : ""}
      <span class="lg:ml-auto text-muted inline-flex items-center gap-1.5">${ph("hard-drives", "text-[13px]")}${plural(n0(H.active), "host")} proved live · ${plural(n0(H.passive), "host")} known only from databases${n0(H.unverified) ? ` · ${plural(n0(H.unverified), "host")} unconfirmed` : ""}</span></div>`;
  }

  function trendStrip(T) {
    const pts = (T && T.points) || [], now = (T && T.now) || {};
    const first = pts[0] || {};
    const cell = (key, label, go, tone, badUp, ic) => `<div class="min-w-0 px-5 py-3 sm:py-4 flex sm:block items-center gap-4">
      <div class="shrink-0 w-[132px] sm:w-auto"><div class="flex items-center justify-between gap-2"><span class="text-[12.5px] text-fg2 inline-flex items-center gap-1.5">${ph(ic, "text-[14px] text-muted")}${label}</span><span class="hidden sm:inline">${pts.length > 1 ? delta(now[key], first[key], badUp) : ""}</span></div>
      <a href="${go}" class="inline-block sm:block text-[22px] sm:text-[24px] leading-tight font-semibold tnum text-fg hover:text-accent mt-1">${fmt(n0(now[key]))}</a><span class="sm:hidden ml-2">${pts.length > 1 ? delta(now[key], first[key], badUp) : ""}</span></div>
      <div class="flex-1 min-w-0 sm:mt-1.5">${spark(pts, key, tone)}</div></div>`;
    const span = pts.length > 1 ? `${dshort_(pts[0].finished_at)} → ${dshort_(pts[pts.length - 1].finished_at)}` : "";
    return `<div class="r7card overflow-hidden">
      <div class="px-5 pt-3.5 flex flex-wrap items-center gap-x-3 gap-y-1"><span class="eyebrow">Trend · last ${plural(pts.length, "scan")}</span>
        <span class="text-[11.5px] text-muted">${span ? esc(span) : ""}<span class="hidden md:inline">${span ? " · " : ""}surface at the end of each scan, rebuilt from first / last seen · dots open the run</span></span>
        <a href="#dashboard" class="ml-auto text-[12px] text-accent font-medium hover:underline">Scan Console</a></div>
      <div class="grid sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-border/70">
        ${cell("hosts", "Live hosts", "#qips", "text-accent", null, "hard-drives")}
        ${cell("ports", "Open ports", "#qservices", "text-info", null, "plugs-connected")}
        ${cell("findings", "Open findings", href("vulns", { evidence: "all" }), "text-crit", true, "warning")}</div></div>`;
  }

  function insightsPanel(list) {
    const groups = ["critical", "high", "medium", "low", "info"].map((s) => [s, list.filter((r) => r.severity === s)]).filter(([, r]) => r.length);
    const counts = groups.map(([s, r]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full ${SEV[s][2]}"></span><span class="tnum font-medium text-fg">${r.length}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></span>`).join("");
    const row = (r) => { const S = SEV[r.severity] || SEV.info;
      return `<a href="${esc(r.href)}" class="ov-ins group flex items-center gap-3 px-5 py-2.5 hover:bg-surface2/60 transition-colors">
        <span class="w-1 self-stretch rounded-full ${S[2]} shrink-0"></span>
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium text-fg group-hover:text-accent truncate">${esc(r.title)}</span><span class="block text-[11.5px] text-muted truncate">${esc(r.detail)}</span></span>
        <span class="text-right shrink-0"><span class="block text-[14px] font-semibold tnum text-fg">${plural(r.assets, "host")}</span><span class="block text-[11.5px] text-muted tnum">${plural(r.count, r.noun)}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; };
    const body = groups.length ? groups.map(([s, rows]) => `<div class="px-5 pt-3 pb-1 flex items-center gap-2"><span class="eyebrow ${SEV[s][1]}" style="color:inherit">${SEV[s][0]}</span><span class="h-px flex-1 bg-border/70"></span></div>${rows.map(row).join("")}`).join("")
      : `<div class="px-5 py-10 text-center text-[13px] text-muted">${ph("seal-check", "text-[22px] text-good block mx-auto mb-2")}No observations — nothing known-exploited, expired or risky is exposed right now.</div>`;
    return `<div class="r7card overflow-hidden xl:col-span-2 flex flex-col">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <div class="flex items-center gap-2">${icon("lightbulb", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">Top observations</span></div>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">${counts}</div>
        <a href="#exposure" class="ml-auto text-[12px] text-accent font-medium hover:underline">Exposure</a></div>
      <div class="pb-2 flex-1">${body}</div></div>`;
  }

  function seedsPanel(seeds) {
    const rows = (seeds || []).filter((s) => s.enabled || s.hosts).slice(0, 8);
    const tr = (s) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
      <td class="pl-5 pr-2 py-2.5"><a href="${href("assets", { target: s.id })}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate max-w-[150px]" title="${esc(s.label || s.value)}">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate max-w-[150px]">${esc(s.value)}</span></td>
      <td class="px-2 py-2.5 text-right"><a href="${href("qips", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.hosts)}</a></td>
      <td class="px-2 py-2.5 text-right"><a href="${href("qservices", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.services)}</a></td>
      <td class="pl-2 pr-5 py-2.5 text-right whitespace-nowrap"><a href="${href("vulns", { target: s.id, evidence: "all" })}" class="block tnum text-[12.5px] font-medium text-fg hover:text-accent">${fmt(s.findings)}</a>
        ${s.critical ? `<a href="${href("vulns", { target: s.id, severity: "critical", evidence: "all" })}" class="mt-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-crit/10 text-crit hover:bg-crit/20" title="Critical findings">${fmt(s.critical)} C</a>` : ""}
        ${s.kev ? `<a href="${href("vulns", { target: s.id, kev: 1, evidence: "all" })}" class="ml-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-serious/10 text-serious hover:bg-serious/20" title="Known-exploited (KEV)">${fmt(s.kev)} KEV</a>` : ""}</td></tr>`;
    return `<div class="r7card overflow-hidden flex flex-col">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex items-center gap-2">${icon("crosshair", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">By seed</span>
        <a href="#attacksurface?tab=seeds" class="ml-auto text-[12px] text-accent font-medium hover:underline">Seeds</a></div>
      ${rows.length ? `<div class="overflow-x-auto"><table class="w-full text-[12.5px]" data-native-filters="1" data-colkey="ov-seeds"><thead><tr class="text-left text-muted border-b border-border/70"><th class="pl-5 pr-2 py-2 font-medium">Seed</th><th class="px-2 py-2 font-medium text-right">Hosts</th><th class="px-2 py-2 font-medium text-right">Services</th><th class="pl-2 pr-5 py-2 font-medium text-right">Findings</th></tr></thead>
        <tbody>${rows.map(tr).join("")}</tbody></table></div>`
        : `<div class="px-5 py-10 text-center text-[13px] text-muted">No seeds yet. <a href="#attacksurface?tab=seeds" class="text-accent font-medium hover:underline">Add one</a></div>`}</div>`;
  }

  function portsPanel(rows, total) {
    const list = (rows || []).slice(0, 8), max = Math.max(1, ...list.map((r) => n0(r.n)));
    return `<div class="r7card overflow-hidden">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex items-center gap-2">${icon("plugs-connected", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">Top exposed ports</span>
        <a href="#qservices" class="ml-auto text-[12px] text-accent font-medium hover:underline">All ${fmt(total)}</a></div>
      <div class="py-2">${list.length ? list.map((r) => `<a href="${href("qservices", { port: r.port })}" class="flex items-center gap-3 px-5 py-1.5 hover:bg-surface2/60 group">
        <span class="w-[140px] shrink-0 truncate whitespace-nowrap text-[12.5px]"><span class="font-mono font-medium text-fg group-hover:text-accent">${n0(r.port)}</span> <span class="text-muted">${esc(r.service || (typeof SVCNAME !== "undefined" && SVCNAME[r.port]) || "")}</span></span>
        <span class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full bg-accent/70" style="width:${Math.max(3, Math.round(n0(r.n) / max * 100))}%"></span></span>
        <span class="w-12 text-right tnum text-[12.5px] text-fg2">${fmt(r.n)}</span></a>`).join("")
        : `<div class="px-5 py-8 text-center text-[13px] text-muted">No open ports yet.</div>`}</div></div>`;
  }

  function edrTile(EDR) {
    if (!EDR.configured) return extCard("shield-check", "—", "EDR coverage", "Connect the console inventory on the Connectors page", "#connectors", "text-muted");
    const pct = EDR.total ? Math.round((EDR.protected || 0) / EDR.total * 100) : 0;
    const tone = pct >= 80 ? "text-good" : pct >= 50 ? "text-warn" : "text-crit";
    return extCard("shield-check", `${pct}%`, "EDR coverage", `${fmt(EDR.protected)} of ${fmt(EDR.total)} live assets protected${EDR.missing ? ` · ${fmt(EDR.missing)} without an agent` : ""}`, "#assets", tone);
  }

  function internalSurface(I) {
    const any = n0(I.targets) || n0(I.hosts) || n0(I.open_ports) || n0(I.vulns);
    if (!any) return `<div class="r7card px-6 py-4 flex flex-wrap items-center gap-3 text-[13px] text-fg2">${icon("buildings", "text-[20px]")}
        <span>No internal seeds yet — internal ranges scanned from a remote scanner show up here, kept apart from the internet-facing surface.</span>
        <a href="#attacksurface?tab=seeds" class="r7btn sm:ml-auto">Add an internal seed</a></div>`;
    return `<div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-6">
      ${extCard("crosshair", n0(I.targets), "Seeds", "Active scopes feeding this surface", "#attacksurface?tab=seeds")}
      ${extCard("hard-drives", n0(I.hosts), "Live hosts", "Reachable assets on this surface", "#assets")}
      ${extCard("plugs-connected", n0(I.open_ports), "Open ports", "Listening services discovered", "#qservices")}
      ${extCard("warning", n0(I.vulns), "Open findings", "Unresolved vulnerabilities", href("vulns", { evidence: "all" }))}</div>`;
  }

  /* ---------------------------------------------------------------- view */
  async function overviewView(v) {
    const [ov, ins] = await Promise.all([api("/overview"), api("/overview/insights").catch(() => null)]);
    if (viewStale(v)) return;
    const X = ins || { insights: [], trend: { points: [], now: {} }, since: null, inventory: {}, seeds: [], certs: {} };
    const inv = Object.assign({ hosts: ov.hosts_up || 0, on_prem: ov.hosts_up || 0, cloud: 0, services: ov.open_ports || 0, web: ov.web || 0,
      certificates: (ov.tls_stats || {}).total || 0, domains: 0, subdomains: 0, identities: 0, privileged_identities: 0 }, X.inventory || {});
    const C = X.certs || {};
    const SF = ov.surfaces || { external: {}, internal: {} };
    const EDR = ov.edr || { configured: false };
    const kev = n0((ov.vulns || {}).kev);
    v.innerHTML = `<div class="space-y-4 anim ov-page">
      ${hero(ov, inv, X.since)}
      ${sourceStrip(ov)}
      ${trendStrip(X.trend)}
      ${secHead("Priority Actions", "#dashboards", "View Dashboards")}
      <div class="grid md:grid-cols-2 xl:grid-cols-4 gap-6">
        ${prioCard("shield-warning", kev, "Known-exploited vulnerabilities", "CISA KEV findings open on your surface — remediate these first", href("vulns", { kev: 1, evidence: "all" }))}
        ${prioCard("plugs-connected", n0(ov.risky_ports), "High-risk services exposed", "Open services with a risk score of 80 or more — review and restrict", href("qservices", { risky: 1 }))}
        ${prioCard("certificate", n0(C.expired), "Certificates expired", `TLS certificates past their expiry date${n0(C.soon) ? ` · <span class="text-fg">${fmt(C.soon)}</span> more expire within 30 days` : ""} — renew them`, href("certificates", { bucket: "expired" }))}
        ${prioCard("git-diff", n0(ov.changes_7d), "Changes / deviations (7d)", "Ports, hosts and findings that moved in the last 7 days — review the deltas", href("changes", { days: 7 }))}
      </div>
      ${secHead("Attack surface insights", "", "", "Top observations by severity — each opens the list filtered to exactly what it counts")}
      <div class="grid xl:grid-cols-3 gap-6 items-start">${insightsPanel(X.insights || [])}<div class="space-y-6 min-w-0">${seedsPanel(X.seeds)}${portsPanel(ov.port_dist, ov.open_ports)}</div></div>
      ${secHead("External Attack Surface", "#attacksurface", "View All")}
      <div class="grid sm:grid-cols-2 lg:grid-cols-3 gap-6">
        ${extCard("globe-hemisphere-west", n0(inv.domains) + n0(inv.subdomains), "Domains", `${plural(n0(inv.domains), "seed domain")} · ${plural(n0(inv.subdomains), "sub-domain")} found by recon`, "#domains")}
        ${extCard("wifi-high", n0(inv.hosts), "IP Addresses", "Externally accessible hosts proved live", "#qips")}
        ${extCard("plugs-connected", n0(inv.services), "Services", "Running services exposed on external hosts", "#qservices")}
        ${extCard("browsers", n0(inv.web), "Web applications", "HTTP(S) services fingerprinted by our scans", "#webexposure")}
        ${extCard("certificate", n0(inv.certificates), "Certificates", "TLS certificates on external hosts", "#certificates")}
        ${edrTile(EDR)}
      </div>
      ${secHead("Internal Attack Surface", "#assets", "View All")}
      ${internalSurface(SF.internal || {})}
      <div class="flex flex-wrap items-center justify-between gap-3 pt-6 mt-4 border-t border-border">
        <div class="flex items-center gap-3 text-[14px] text-fg2">Need assistance?<a href="#settings" class="r7btn !rounded-[14px]">Open platform settings</a></div>
        <span class="text-[11.5px] text-muted">${X.generated_at ? "Updated " + rel(X.generated_at) : ""}</span></div></div>`;
    const info = v.querySelector("#ov-info");
    if (info) info.onclick = () => toast("How these numbers are counted", false, "Total assets are hosts an active scan proved live. Identities are e-mail addresses found by reconnaissance or imported breach data — claimed, not verified. Active counts were measured by our own engines; passive counts are what third-party databases report; 'no engine recorded' rows need a re-scan to be confirmed. The trend rebuilds the surface at the end of each scan from first / last seen dates.");
  }

  VIEWS.overview = overviewView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("overview");
})();
