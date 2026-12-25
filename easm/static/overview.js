/* overview.js — the Overview (landing page, route `overview`), laid out like an attack-surface command home:
   page title "Attack Surface"; an Emergent threats banner when known-exploited findings appeared since the last scan;
   the "Your Attack Surface" hero (on-premises / cloud split, Total Assets, Total Identities, Admin Identities, since the
   last scan); Top actions (KEV findings, high-risk services, expired certificates); "Your Security Program" ring gauges; the Coverage grid (every scan-tool category with
   its n/m ready ring and a status chip per tool); External Attack Surface tiles; then the insights below (top
   observations, by seed, top ports, trend, evidence source).
   Three API calls: /overview (shared with the shell's status poll, cached on the server), /overview/insights
   (easm/ui_overview.py) and /overview/home (easm/ui_home.py). Every number links to the list filtered to exactly the
   rows it counts. Token colour classes only, so light and dark themes both work. */
(function () {
  const SEV = {
    critical: ["Critical", "text-crit", "bg-crit"], high: ["High", "text-serious", "bg-serious"],
    medium: ["Medium", "text-warn", "bg-warn"], low: ["Low", "text-info", "bg-info"], info: ["Info", "text-muted", "bg-borderStrong"],
  };
  const n0 = (x) => Number(x) || 0;
  const icon = (i, cls) => `<span class="text-accent inline-flex">${ph(i, cls || "text-[22px]")}</span>`;
  const qsv = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v).replace(/%7C/gi, "|")}`).join("&");
  const href = (route, o) => { const q = qsv(o || {}); return `#${route}${q ? "?" + q : ""}`; };
  // findings links open the list in this page's Active / Passive / All mode (active.js), so it holds the rows counted
  const FM = () => (window.FMODE ? FMODE.get("overview") : "all");
  const safeHref = (h) => (/^#[a-z]/.test(String(h || "")) ? esc(h) : "#overview");

  /* ---------------------------------------------------------------- small pieces */
  const statLink = (n, label, short, go, cap) => `<a href="${go}" class="ov-stat text-left sm:text-right group shrink-0 min-w-0">
      <div class="text-[22px] sm:text-[28px] leading-none font-semibold tnum text-fg">${fmt(n)}</div>
      <div class="text-[12.5px] sm:text-[14px] text-fg2 mt-1.5 inline-flex items-center group-hover:text-accent transition-colors whitespace-nowrap"><span class="sm:hidden">${short}</span><span class="hidden sm:inline">${label}</span><span class="ml-1">›</span></div>
      ${cap ? `<div class="hidden sm:block text-[11.5px] text-muted mt-0.5">${cap}</div>` : ""}</a>`;
  // every tile has the same grid: icon | number + label (the label wraps beside the number, never under it) | description
  // under the label column, so neighbouring tiles line up whatever the label length (the KEV tile used to wrap its label
  // onto a line of its own and push its description out of line with the other two)
  const actionCard = (i, num, label, desc, go, tone) => `<a href="${go}" class="r7card h-full grid grid-cols-[22px_minmax(0,1fr)] gap-x-3 p-5 sm:p-6 hover:shadow-md hover:border-borderStrong transition group">
      <span class="pt-1">${icon(i)}</span>
      <span class="flex flex-wrap items-start gap-x-2.5 min-w-0"><span class="text-[28px] leading-[30px] font-bold tnum shrink-0 ${tone || "text-fg"}">${typeof num === "number" ? fmt(num) : num}</span><span class="text-[14px] leading-[18px] text-muted pt-[7px] basis-[6.5rem] grow min-w-0 group-hover:text-fg2">${label}</span></span>
      <span class="col-start-2 text-[13.5px] text-fg2 mt-2.5 leading-snug">${desc}</span></a>`;
  const secHead = (title, go, btn, sub, id) => `<div class="flex flex-wrap items-end justify-between gap-2 pt-5"${id ? ` id="${id}"` : ""}><div><h2 class="text-[19px] font-semibold text-fg">${title}</h2>${sub ? `<div class="text-[12.5px] text-muted mt-0.5">${sub}</div>` : ""}</div>${go ? `<a href="${go}" class="r7btn">${btn}</a>` : ""}</div>`;

  /* ring gauge: pct 0-100 (null = no data), drawn with currentColor so the token class sets the colour */
  function ring(pct, size, stroke, tone, inner, sizeCls) {
    const r = (size - stroke) / 2, c = 2 * Math.PI * r, v = pct == null ? 0 : Math.max(0, Math.min(100, pct));
    return `<span class="relative inline-grid place-items-center shrink-0 ${sizeCls || ""}" ${sizeCls ? "" : `style="width:${size}px;height:${size}px"`}>
      <svg viewBox="0 0 ${size} ${size}" ${sizeCls ? `class="w-full h-full -rotate-90"` : `width="${size}" height="${size}" class="-rotate-90"`} aria-hidden="true">
        <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="currentColor" stroke-width="${stroke}" class="text-surface2"/>
        ${v ? `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="currentColor" stroke-width="${stroke}" stroke-linecap="round" class="${tone}" stroke-dasharray="${(c * v / 100).toFixed(2)} ${c.toFixed(2)}"/>` : ""}</svg>
      <span class="absolute inset-0 grid place-items-center text-center">${inner || ""}</span></span>`;
  }
  const pctTone = (p) => (p == null ? "text-muted" : p >= 80 ? "text-good" : p >= 50 ? "text-warn" : "text-crit");

  /* inline SVG sparkline: one dot per scan, each dot opens that scan's run details */
  function spark(points, key, toneCls) {
    const vals = points.map((p) => n0(p[key]));
    if (vals.length < 2) return `<div class="h-[40px] grid place-items-center text-[11.5px] text-muted">Needs two finished scans</div>`;
    const W = 340, H = 40, pad = 5;
    const lo = Math.min(...vals), hi = Math.max(...vals), span = hi - lo || 1;
    const xy = vals.map((v, i) => [pad + (i * (W - 2 * pad)) / (vals.length - 1), hi === lo ? H / 2 : H - pad - ((v - lo) / span) * (H - 2 * pad)]);
    const line = xy.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
    const area = `${pad},${H} ${line} ${W - pad},${H}`;
    const dots = xy.map(([x, y], i) => { const p = points[i];
      const tip = `Scan #${p.id}${p.target_label ? " · " + p.target_label : ""} · ${dshort_(p.finished_at)}\n${fmt(vals[i])} at the end of this scan${p.scope ? "\nScope " + p.scope : ""}`;
      return `<a href="#scanrun?scan=${n0(p.id)}" aria-label="Scan ${n0(p.id)}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${i === xy.length - 1 ? 3.6 : 2.6}" fill="currentColor" class="ov-dot"><title>${esc(tip)}</title></circle></a>`; }).join("");
    return `<svg viewBox="0 0 ${W} ${H}" class="w-full h-[40px] ${toneCls}" role="img" aria-label="Trend over ${vals.length} scans">
      <polygon points="${area}" fill="currentColor" opacity=".09"/><polyline points="${line}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>${dots}</svg>`;
  }
  const dshort_ = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const delta = (now, first, badUp) => {
    const d = n0(now) - n0(first);
    if (!d) return `<span class="text-[11.5px] text-muted">no change</span>`;
    const up = d > 0, tone = badUp == null ? "text-fg2" : (up === badUp ? "text-crit" : "text-good");
    return `<span class="inline-flex items-center gap-0.5 text-[11.5px] font-medium tnum ${tone}">${ph(up ? "trend-up" : "trend-down", "text-[12px]")}${up ? "+" : "−"}${fmt(Math.abs(d))}</span>`;
  };

  /* ---------------------------------------------------------------- emergent threats (open KEV since the last scan) */
  function emergentBanner(E) {
    if (!E || !n0(E.n)) return "";
    const open = !!state.ovEmergentOpen;
    const rows = (E.items || []).map((r) => { const S = SEV[r.severity] || SEV.high;
      return `<a href="${safeHref(r.href)}" class="group flex items-center gap-3 px-5 py-2.5 border-t border-crit/15 hover:bg-crit/5">
        <span class="inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold ${S[1]} bg-surface2 shrink-0 w-[58px] justify-center">${S[0]}</span>
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium text-fg group-hover:text-accent truncate">${esc(r.name || r.vuln_id)}</span>
          <span class="block text-[11.5px] text-muted font-mono truncate">${esc(r.vuln_id)}${r.epss ? ` · EPSS ${Math.round(n0(r.epss) * 100)}%` : ""} · first seen ${r.first_seen ? esc(rel(r.first_seen)) : "—"}</span></span>
        <span class="text-right shrink-0 tnum"><span class="block text-[12.5px] font-semibold text-fg">${plural(n0(r.hosts), "host")}</span><span class="block text-[11px] text-muted">${plural(n0(r.n), "finding")}</span></span>${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; }).join("");
    return `<div class="r7card overflow-hidden !border-crit/50" id="ov-emergent">
      <button type="button" id="ov-em-toggle" aria-expanded="${open}" class="w-full flex items-center gap-3 px-5 py-3.5 text-left hover:bg-crit/5">
        ${ph("warning", "text-[20px] text-crit")}<span class="text-[15px] font-semibold text-fg">Emergent threat${n0(E.n) === 1 ? "" : "s"}</span>
        <span class="inline-grid place-items-center min-w-[22px] h-[22px] px-1.5 rounded-full bg-crit text-white text-[11.5px] font-bold tnum">${fmt(E.n)}</span>
        <span class="hidden md:inline text-[12.5px] text-fg2 truncate">Known-exploited (CISA KEV) vulnerabilities first seen since the last scan · ${plural(n0(E.findings), "finding")} on ${plural(n0(E.hosts), "host")}</span>
        <span class="ml-auto">${ph(open ? "caret-up" : "caret-down", "text-[16px] text-fg2")}</span></button>
      <div id="ov-em-body" class="${open ? "" : "hidden"}">${rows}
        <div class="px-5 py-2.5 border-t border-crit/15 flex items-center justify-between gap-3 text-[12px]"><span class="text-muted">${E.since ? "Since " + esc(dshort_(E.since)) : ""}</span>
          <a href="${safeHref(E.href)}" class="text-accent font-medium hover:underline inline-flex items-center gap-1">Review all ${fmt(E.findings)} findings${ph("arrow-right", "text-[12px]")}</a></div></div></div>`;
  }

  /* ---------------------------------------------------------------- hero: Your Attack Surface */
  function hero(inv, since) {
    const tot = Math.max(1, inv.hosts || 1);
    // a side with no hosts gets no bar at all (it used to keep a 3 % sliver, so "0 cloud assets" still drew cloud);
    // with no hosts at all the bar stays empty grey instead of a made-up 50 / 50 split
    const pctOn = !inv.hosts ? -1 : !n0(inv.cloud) ? 100 : !n0(inv.on_prem) ? 0 : Math.max(3, Math.min(97, Math.round((inv.on_prem / tot) * 100)));
    return `<div class="r7card relative overflow-hidden">
      <div class="absolute inset-0 pointer-events-none bg-gradient-to-br from-surface via-surface to-accent/[.09]"></div>
      <div class="absolute -right-24 -bottom-28 size-[320px] rounded-full bg-accent/[.07] blur-3xl pointer-events-none"></div>
      <div class="relative p-5 sm:p-6 ov-hero">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-5 sm:mb-6">
          <h2 class="flex items-center gap-2.5 text-[18px] sm:text-[20px] font-normal text-fg">${icon("hexagon")}Your Attack Surface</h2>
          <div class="flex items-center gap-3.5 flex-wrap">
            <button id="ov-info" type="button" class="inline-flex items-center gap-1.5 text-[13px] text-fg2 hover:text-fg" aria-label="Understanding your data">${ph("info", "text-[14px]")}<span class="hidden sm:inline">Understanding your data</span></button>
            <a href="#workspace" class="h-8 px-3 inline-flex items-center rounded-md text-[12.5px] font-medium bg-fg text-surface hover:opacity-90 dark:bg-elevated dark:text-fg dark:border dark:border-borderStrong">Query<span class="hidden sm:inline">&nbsp;your Attack Surface</span></a></div></div>
        <div class="flex flex-wrap items-end justify-between gap-x-10 gap-y-6">
          <div class="min-w-0 w-full md:w-auto md:min-w-[300px] flex-1 max-w-[680px]">
            <div class="flex items-end justify-between text-[24px] sm:text-[30px] font-bold tnum text-fg">
              <a href="#qips?cloud=0" class="inline-flex items-center gap-2 hover:text-accent" title="Live hosts whose network owner is not a cloud or hosting provider">${ph("buildings", "text-[19px] font-normal text-fg2")}${fmt(inv.on_prem)}</a>
              <a href="#qips?cloud=1" class="inline-flex items-center gap-2 hover:text-accent" title="Live hosts whose network owner is a cloud or hosting provider">${ph("cloud", "text-[19px] font-normal text-fg2")}${fmt(inv.cloud)}</a></div>
            <div class="mt-3 h-[9px] sm:h-[10px] rounded-full overflow-hidden flex gap-[2px] bg-surface2">
              ${pctOn > 0 ? `<div class="h-full ${pctOn === 100 ? "rounded-full" : "rounded-l-full"} bg-accent" style="width:${pctOn}%"></div>` : ""}
              ${pctOn >= 0 && pctOn < 100 ? `<div class="h-full ${pctOn ? "rounded-r-full" : "rounded-full"} bg-accent2/60" style="width:${100 - pctOn}%"></div>` : ""}</div>
            <div class="mt-2 flex justify-between text-[13px] text-fg2"><span>On-Premises Assets</span><span>Cloud Assets</span></div></div>
          <div class="ov-stats grid grid-cols-3 gap-x-3 sm:gap-x-9 gap-y-4 w-full sm:w-auto">
            ${statLink(inv.hosts, "Total Assets", "Assets", "#qips", "proved live by scans")}
            ${statLink(inv.identities, "Total Identities", "Identities", "#identities", "claimed, not verified")}
            ${statLink(inv.privileged_identities, "Admin Identities", "Admin", "#identities", "admin-style mailboxes")}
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

  /* ---------------------------------------------------------------- Your Security Program: counts + three rings */
  function programCard(P, inv) {
    if (!P) return "";
    const cnt = (n, label, short, go) => `<a href="${go}" class="group flex items-baseline gap-2 min-w-0"><span class="text-[20px] sm:text-[24px] font-semibold tnum text-fg leading-tight">${fmt(n0(n))}</span><span class="text-[13px] sm:text-[13.5px] text-fg2 group-hover:text-accent whitespace-nowrap truncate"><span class="sm:hidden">${short}</span><span class="hidden sm:inline">${label}</span> ›</span></a>`;
    const gauge = (g, ic, subs) => {
      const p = g.pct, tone = pctTone(p);
      return `<div class="min-w-0 flex flex-col items-center text-center">
        <a href="${safeHref(g.href)}" class="text-[11.5px] sm:text-[13.5px] font-medium text-fg hover:text-accent leading-snug min-h-[48px] sm:min-h-[36px] flex items-start justify-center">${esc(g.title)} ›</a>
        <a href="${safeHref(g.href)}" class="mt-2 block hover:opacity-90" title="${esc(g.detail)}" aria-label="${esc(g.title)}: ${p == null ? "no data" : p + "%"}">
          ${ring(p, 116, 11, tone, `<span>${ph(ic, "text-[15px] sm:text-[18px] text-fg2 block mx-auto")}<span class="block text-[17px] sm:text-[22px] font-bold tnum text-fg leading-tight">${p == null ? "—" : p + "%"}</span></span>`, "size-[86px] sm:size-[116px]")}</a>
        <div class="mt-2 text-[11.5px] text-muted tnum leading-snug">${p == null ? "No data yet" : `${fmt(g.n)} of ${fmt(g.of)}`}</div>
        <div class="mt-0.5 text-[11.5px] leading-snug flex flex-wrap justify-center gap-x-2">${subs}</div></div>`;
    };
    const H = P.hosts_verified, C = P.certs_valid, F = P.findings_triaged;
    const sub = (n, label, go, tone) => n0(n) ? `<a href="${safeHref(go)}" class="${tone} hover:underline tnum">${fmt(n)} ${label}</a>` : "";
    return `<div class="r7card relative overflow-hidden">
      <div class="absolute inset-0 pointer-events-none bg-gradient-to-r from-accent/[.05] via-surface to-surface"></div>
      <div class="relative p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-[minmax(250px,1fr)_3fr] gap-6 lg:gap-8 items-center">
        <div><a href="#assets" class="inline-flex items-center gap-2.5 text-[17px] text-fg hover:text-accent">${icon("hexagon", "text-[20px]")}Attack Surface ›</a>
          <div class="mt-4 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-1 gap-x-4 sm:gap-x-6 gap-y-3 lg:pl-8">
            ${cnt(inv.hosts, "Live hosts", "Hosts", "#qips")}
            ${cnt(inv.services, "Services", "Services", "#qservices")}
            ${cnt(inv.dns_names != null ? inv.dns_names : inv.subdomains, "External Discoveries", "Discoveries", "#domains")}
            ${cnt(inv.cloud, "Cloud Assets", "Cloud", "#qips?cloud=1")}</div></div>
        <div class="grid grid-cols-3 gap-1.5 sm:gap-6">
          ${gauge(H, "hard-drives", sub(H.rest, "not verified", H.rest_href, "text-warn"))}
          ${gauge(C, "certificate", sub(C.expired, "expired", C.expired_href, "text-crit") + sub(C.self_signed, "self-signed", C.self_href, "text-warn"))}
          ${gauge(F, "clipboard-text", sub(F.untriaged, "untriaged", F.rest_href, "text-warn"))}</div></div></div>`;
  }

  /* ---------------------------------------------------------------- Coverage grid */
  const CHIP = {
    ready: ["check-circle", "bg-good/10 text-good"], fallback: ["arrow-bend-down-right", "bg-info/10 text-info"],
    not_set_up: ["circle-dashed", "bg-surface2 text-muted"], off: ["minus-circle", "bg-surface2 text-fg2"],
    needs_key: ["key", "bg-warn/10 text-warn"], error: ["x-circle", "bg-crit/10 text-crit"], offline: ["wifi-slash", "bg-warn/10 text-warn"],
  };
  const chip = (it) => { const c = CHIP[it.status] || CHIP.not_set_up;
    return `<span class="inline-flex items-center gap-1 h-[22px] w-[92px] shrink-0 rounded-full px-2 text-[11px] font-medium ${c[1]}">${ph(c[0], "text-[12px] shrink-0")}<span class="truncate">${esc(it.chip)}</span></span>`; };
  const SHOW = 4;
  /* one line under each tile: what to do next (or that everything is ready) */
  function hint(cat) {
    const items = cat.items || [];
    if (!items.length) return "";
    if (cat.ready === cat.total) return `<div class="mt-3 pt-2.5 border-t border-border/60 text-[11.5px] text-good flex items-start gap-1.5 leading-snug">${ph("check-circle", "text-[13px] shrink-0 mt-px")}<span class="min-h-[2.75em]">All ready</span></div>`;
    const first = items.find((i) => i.status !== "ready" && i.status !== "fallback");
    const tip = first && first.note ? (first.note.toLowerCase().startsWith(String(first.key).toLowerCase()) ? first.note : `${first.label}: ${first.note}`) : `${plural(cat.total - cat.ready, "tool")} not ready`;
    return `<div class="mt-3 pt-2.5 border-t border-border/60 text-[11.5px] text-muted flex items-start gap-1.5 leading-snug" title="${esc(tip)}">${ph("info", "text-[13px] shrink-0 mt-px")}<span class="line-clamp-2 min-h-[2.75em]">${esc(tip)}</span></div>`;
  }
  function covTile(cat) {
    const p = cat.total ? Math.round(cat.ready / cat.total * 100) : null;
    const tone = !cat.total ? "text-muted" : cat.ready === cat.total ? "text-good" : cat.ready ? "text-accent" : "text-crit";
    const items = cat.items || [];
    const row = (it) => { const conf = it.status !== "not_set_up";
      return `<a href="${safeHref(it.href)}" data-cq="${esc(it.key)}" class="ov-cov group flex items-center gap-2.5 py-[5px]" title="${esc(it.note || it.chip)}">
        ${chip(it)}<span class="min-w-0 flex-1 truncate text-[13px] ${it.status === "ready" || it.status === "fallback" ? "text-fg" : "text-fg2"} group-hover:text-accent">${esc(it.label)}</span>
        <span class="size-6 grid place-items-center rounded-md border border-border text-fg2 group-hover:border-borderStrong group-hover:text-fg shrink-0">${ph(conf ? "gear-six" : "plus", "text-[12px]")}</span></a>`; };
    const more = items.length - SHOW;
    return `<div class="r7card p-4 sm:p-5 hidden md:flex flex-col">
      <a href="${safeHref(cat.href)}" class="group flex items-center gap-3">
        ${ring(p, 40, 4.5, tone, `<span class="text-[10.5px] font-semibold tnum text-fg">${cat.ready}/${cat.total}</span>`)}
        <span class="min-w-0 flex-1"><span class="flex items-center gap-1.5 text-[14.5px] font-medium text-fg group-hover:text-accent">${ph(cat.icon, "text-[15px] text-accent")}${esc(cat.title)}</span>
          <span class="block text-[11.5px] text-muted truncate">${esc(cat.desc)}</span></span>
        ${ph("caret-right", "text-[15px] text-muted group-hover:text-accent shrink-0")}</a>
      <div class="mt-3 flex-1">${items.slice(0, SHOW).map(row).join("")}</div>
      ${more > 0 ? `<a href="${safeHref(cat.href)}" class="mt-1 text-[12px] text-accent font-medium hover:underline">+${more} more · ${fmt(items.slice(SHOW).filter((i) => i.status === "ready" || i.status === "fallback").length)} ready</a>` : ""}
      ${hint(cat)}</div>`;
  }
  function covSummary(C) {
    const cats = C.categories || [];
    const none = cats.filter((c) => !c.ready);
    const p = C.total ? Math.round(C.ready / C.total * 100) : null;
    const mini = (c) => { const q = c.total ? Math.round(c.ready / c.total * 100) : 0;
      return `<a href="${safeHref(c.href)}" class="group grid grid-cols-[minmax(0,124px)_minmax(18px,1fr)_30px] items-center gap-2 py-[3px] min-w-0" title="${esc(c.title)}: ${c.ready} of ${c.total} ready"><span class="truncate text-[12.5px] ${c.ready ? "text-fg" : "text-fg2"} group-hover:text-accent">${esc(c.title)}</span>
        <span class="h-1.5 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full ${c.ready === c.total ? "bg-good" : c.ready ? "bg-accent" : "bg-crit/60"}" style="width:${Math.max(c.ready ? 4 : 0, q)}%"></span></span>
        <span class="text-right text-[11.5px] tnum text-muted">${c.ready}/${c.total}</span></a>`; };
    return `<div class="r7card min-w-0 p-4 sm:p-5 md:col-span-2 flex flex-col sm:flex-row sm:items-center gap-5">
      <div class="flex items-center gap-4 sm:w-[236px] shrink-0">
        ${ring(p, 84, 8, p === 100 ? "text-good" : "text-accent", `<span class="text-[19px] font-bold tnum text-fg">${n0(C.ready)}/${n0(C.total)}</span>`)}
        <div class="min-w-0 text-[12px] text-fg2 leading-snug"><div class="text-[14px] font-medium text-fg mb-1">Recommended coverage</div>
          ${none.length ? `Get at least one tool ready in every category. Nothing is ready yet for <span class="font-medium text-fg">${plural(none.length, "category", "categories")}</span>.`
            : `Every category has at least one tool ready.`}
          <div class="mt-1 text-muted tnum">${fmt(n0(C.tools_ready))} of ${fmt(n0(C.tools_total))} tools and sources ready</div></div></div>
      <div class="flex-1 min-w-0 grid min-[1380px]:grid-cols-2 gap-x-6 sm:border-l sm:border-border/70 sm:pl-5">${cats.map(mini).join("")}</div></div>`;
  }

  /* ---------------------------------------------------------------- insights below the fold */
  function insightsPanel(list) {
    const groups = ["critical", "high", "medium", "low", "info"].map((s) => [s, list.filter((r) => r.severity === s)]).filter(([, r]) => r.length);
    const counts = groups.map(([s, r]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full ${SEV[s][2]}"></span><span class="tnum font-medium text-fg">${r.length}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></span>`).join("");
    const row = (r) => { const S = SEV[r.severity] || SEV.info;
      return `<a href="${safeHref(r.href)}" class="ov-ins group flex items-center gap-3 px-5 py-2 hover:bg-surface2/60 transition-colors">
        <span class="w-1 self-stretch rounded-full ${S[2]} shrink-0"></span>
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium text-fg group-hover:text-accent truncate">${esc(r.title)}</span><span class="block text-[11.5px] text-muted truncate">${esc(r.detail)}</span></span>
        <span class="text-right shrink-0"><span class="block text-[13.5px] font-semibold tnum text-fg">${plural(r.assets, "host")}</span><span class="block text-[11.5px] text-muted tnum">${plural(r.count, r.noun)}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; };
    const body = groups.length ? groups.map(([s, rows]) => `<div class="px-5 pt-2.5 pb-0.5 flex items-center gap-2"><span class="eyebrow ${SEV[s][1]}" style="color:inherit">${SEV[s][0]}</span><span class="h-px flex-1 bg-border/70"></span></div>${rows.map(row).join("")}`).join("")
      : `<div class="px-5 py-10 text-center text-[13px] text-muted">${ph("seal-check", "text-[22px] text-good block mx-auto mb-2")}No observations — nothing known-exploited, expired or risky is exposed right now.</div>`;
    return `<div class="r7card overflow-hidden flex flex-col">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <div class="flex items-center gap-2">${icon("lightbulb", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">Top observations</span></div>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">${counts}</div>
        <a href="#exposure" class="ml-auto text-[12px] text-accent font-medium hover:underline">Exposure</a></div>
      <div class="pb-2 flex-1">${body}</div></div>`;
  }

  function seedsPanel(seeds) {
    const rows = (seeds || []).filter((s) => s.enabled || s.hosts).slice(0, 6);
    const tr = (s) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
      <td class="pl-5 pr-2 py-2 min-w-0"><a href="${href("assets", { target: s.id })}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate" title="${esc(s.label || s.value)}">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate" title="${esc(s.value)}">${esc(s.value)}</span></td>
      <td class="px-2 py-2 text-right align-top"><a href="${href("qips", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.hosts)}</a></td>
      <td class="px-2 py-2 text-right align-top"><a href="${href("qservices", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.services)}</a></td>
      <td class="pl-2 pr-5 py-2 text-right whitespace-nowrap align-top"><a href="${href("vulns", { target: s.id, evidence: FM() })}" class="block tnum text-[12.5px] font-medium text-fg hover:text-accent">${fmt(s.findings)}</a>
        ${s.critical ? `<a href="${href("vulns", { target: s.id, severity: "critical", evidence: FM() })}" class="mt-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-crit/10 text-crit hover:bg-crit/20" title="Critical findings">${fmt(s.critical)} C</a>` : ""}
        ${s.kev ? `<a href="${href("vulns", { target: s.id, kev: 1, evidence: FM() })}" class="ml-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-serious/10 text-serious hover:bg-serious/20" title="Known-exploited (KEV)">${fmt(s.kev)} KEV</a>` : ""}</td></tr>`;
    return `<div class="r7card overflow-hidden flex flex-col">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex items-center gap-2">${icon("crosshair", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">By seed</span>
        <a href="#seeds" class="ml-auto text-[12px] text-accent font-medium hover:underline">Seeds</a></div>
      ${rows.length ? `<div class="overflow-x-auto"><table class="w-full text-[12.5px]" style="table-layout:fixed" data-native-filters="1" data-colkey="ov-seeds" data-ovf="off"><colgroup><col><col class="w-[52px]"><col class="w-[66px]"><col class="w-[118px]"></colgroup><thead><tr class="text-left text-muted border-b border-border/70"><th class="pl-5 pr-2 py-2 font-medium">Seed</th><th class="px-2 py-2 font-medium text-right">Hosts</th><th class="px-2 py-2 font-medium text-right">Services</th><th class="pl-2 pr-5 py-2 font-medium text-right">Findings</th></tr></thead>
        <tbody>${rows.map(tr).join("")}</tbody></table></div>`
        : `<div class="px-5 py-10 text-center text-[13px] text-muted">No seeds yet. <a href="#seeds" class="text-accent font-medium hover:underline">Add one</a></div>`}</div>`;
  }

  function portsPanel(rows, total) {
    const list = (rows || []).slice(0, 6), max = Math.max(1, ...list.map((r) => n0(r.n)));
    return `<div class="r7card overflow-hidden">
      <div class="px-5 pt-4 pb-3 border-b border-border/70 flex items-center gap-2">${icon("plugs-connected", "text-[18px]")}<span class="text-[15px] font-semibold text-fg">Top exposed ports</span>
        <a href="#qservices" class="ml-auto text-[12px] text-accent font-medium hover:underline">All ${fmt(total)}</a></div>
      <div class="py-2">${list.length ? list.map((r) => `<a href="${href("qservices", { port: r.port })}" class="flex items-center gap-3 px-5 py-1.5 hover:bg-surface2/60 group">
        <span class="w-[130px] shrink-0 truncate whitespace-nowrap text-[12.5px]"><span class="font-mono font-medium text-fg group-hover:text-accent">${n0(r.port)}</span> <span class="text-muted">${esc(r.service || (typeof SVCNAME !== "undefined" && SVCNAME[r.port]) || "")}</span></span>
        <span class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full bg-accent/70" style="width:${Math.max(3, Math.round(n0(r.n) / max * 100))}%"></span></span>
        <span class="w-12 text-right tnum text-[12.5px] text-fg2">${fmt(r.n)}</span></a>`).join("")
        : `<div class="px-5 py-8 text-center text-[13px] text-muted">No open ports yet.</div>`}</div></div>`;
  }

  /* the sparkline's scale under it: first and last scan date, and the lowest / highest value drawn */
  const dday = (iso) => { const d = iso ? new Date(iso) : null; return d && !isNaN(d) ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "—"; };
  function axis(points, key) {
    if (points.length < 2) return "";
    const vals = points.map((p) => n0(p[key])), lo = Math.min(...vals), hi = Math.max(...vals);
    return `<div class="mt-1 flex items-center justify-between gap-2 text-[10.5px] text-muted tnum"><span>${esc(dday(points[0].finished_at))}</span>
      <span title="Lowest and highest value over these scans">${lo === hi ? "flat at " + fmt(lo) : `range ${fmt(lo)} – ${fmt(hi)}`}</span><span>${esc(dday(points[points.length - 1].finished_at))}</span></div>`;
  }

  /* trend (last scans) and the evidence source, one card */
  function trendCard(T, ov) {
    const pts = (T && T.points) || [], now = (T && T.now) || {};
    const first = pts[0] || {};
    const cell = (key, label, go, tone, badUp, ic) => `<div class="min-w-0 px-5 py-3 flex sm:block items-center gap-4">
      <div class="shrink-0 w-[132px] sm:w-auto"><div class="flex items-center justify-between gap-2"><span class="text-[12.5px] text-fg2 inline-flex items-center gap-1.5">${ph(ic, "text-[14px] text-muted")}${label}</span><span class="hidden sm:inline">${pts.length > 1 ? delta(now[key], first[key], badUp) : ""}</span></div>
      <a href="${go}" class="inline-block sm:block text-[22px] leading-tight font-semibold tnum text-fg hover:text-accent mt-1">${fmt(n0(now[key]))}</a><span class="sm:hidden ml-2">${pts.length > 1 ? delta(now[key], first[key], badUp) : ""}</span></div>
      <div class="flex-1 min-w-0 sm:mt-1">${spark(pts, key, tone)}${axis(pts, key)}</div></div>`;
    const span = pts.length > 1 ? `${dshort_(pts[0].finished_at)} → ${dshort_(pts[pts.length - 1].finished_at)}` : "";
    const ev = ov.evidence || {}, P = ev.ports || {}, V = ev.vulns || {}, H = ev.hosts || {};
    const num = (n, unit) => `<span class="font-semibold tnum">${fmt(n0(n))}</span> <span class="text-fg2">${unit}</span>`;
    const un = n0(P.unverified);
    return `<div class="r7card overflow-hidden">
      <div class="px-5 pt-3.5 flex flex-wrap items-center gap-x-3 gap-y-1"><span class="eyebrow">Trend · last ${plural(pts.length, "scan")}</span>
        <span class="text-[11.5px] text-muted">${span ? esc(span) : ""}<span class="hidden md:inline">${span ? " · " : ""}surface at the end of each scan · dots open the run</span></span>
        <a href="#dashboard" class="ml-auto text-[12px] text-accent font-medium hover:underline">Scan Console</a></div>
      <div class="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-border/70">
        ${cell("hosts", "Live hosts", "#qips", "text-accent", null, "hard-drives")}
        ${cell("ports", "Open ports", "#qservices", "text-info", null, "plugs-connected")}
        ${cell("findings", "Open findings", href("vulns", { evidence: FM() }), "text-crit", true, "warning")}</div>
      <div class="px-5 py-2.5 border-t border-border/70 bg-surface2/40 flex flex-wrap items-center gap-x-6 gap-y-1.5 text-[12px] text-fg2">
        <span class="eyebrow">Source</span>
        <a href="${href("qservices", { evidence: "active" })}" class="inline-flex flex-wrap items-center gap-1.5 text-good hover:underline" title="Services an engine we ran (nmap, curl, openssl…) measured">${ph("check-circle", "text-[14px]")} Active · ${num(P.active, "services")} · ${num(V.active, "findings")}</a>
        <a href="${href("qservices", { evidence: "passive" })}" class="inline-flex flex-wrap items-center gap-1.5 text-info hover:underline" title="Services only a third-party database claims">${ph("binoculars", "text-[14px]")} Passive · ${num(P.passive, "services")} · ${num(V.passive, "findings")}</a>
        ${un ? `<a href="${href("qservices", { evidence: "unverified" })}" class="inline-flex items-center gap-1.5 text-warn hover:underline" title="Open ports with no engine recorded: a bare discovery SYN-ACK, or rows written before engines were tracked. Re-scan to confirm them.">${ph("question", "text-[14px]")} No engine recorded · ${num(un, "services")}</a>` : ""}
        <span class="lg:ml-auto text-muted inline-flex items-center gap-1.5">${ph("hard-drives", "text-[13px]")}${plural(n0(H.active), "host")} proved live · ${plural(n0(H.passive), "host")} only in databases${n0(H.unverified) ? ` · ${plural(n0(H.unverified), "host")} unconfirmed` : ""}</span></div></div>`;
  }

  function internalStrip(I) {
    const any = n0(I.targets) || n0(I.hosts) || n0(I.open_ports) || n0(I.vulns);
    if (!any) return `<div class="r7card px-5 py-3.5 flex flex-col sm:flex-row sm:items-center gap-3 text-[13px] text-fg2"><span class="flex items-start gap-3 min-w-0 flex-1">${icon("buildings", "text-[19px]")}
        <span class="min-w-0"><span class="font-medium text-fg">Internal Attack Surface</span> · no internal seeds yet — ranges scanned from a remote scanner show up here, kept apart from the internet-facing surface.</span></span>
        <a href="#seeds" class="r7btn self-start sm:self-center shrink-0 whitespace-nowrap">Add an internal seed</a></div>`;
    const c = (n, label, go) => `<a href="${go}" class="group inline-flex items-baseline gap-1.5"><span class="text-[18px] font-semibold tnum text-fg">${fmt(n0(n))}</span><span class="text-[12.5px] text-fg2 group-hover:text-accent">${label} ›</span></a>`;
    return `<div class="r7card px-5 py-3.5 flex flex-wrap items-center gap-x-8 gap-y-2">
      <span class="inline-flex items-center gap-2 text-[14px] font-medium text-fg">${icon("buildings", "text-[19px]")}Internal Attack Surface</span>
      ${c(I.targets, "Seeds", "#seeds")}${c(I.hosts, "Live hosts", "#assets")}${c(I.open_ports, "Open ports", "#qservices")}${c(I.vulns, "Open findings", href("vulns", { evidence: FM() }))}</div>`;
  }

  /* ---------------------------------------------------------------- view */
  /* the page's own outline while its three calls load, so nothing jumps when the numbers arrive */
  const skel = (h, cls) => `<div class="skel ${cls || ""}" style="height:${h}px"></div>`;
  const ovSkeleton = () => `<div class="space-y-4 ov-page" aria-busy="true" aria-label="Loading the overview">
      ${skel(236, "rounded-[10px]")}
      <div class="pt-5 flex items-end justify-between">${skel(24, "w-40 rounded-md")}${skel(32, "w-36 rounded-md")}</div>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-4 sm:gap-5">${skel(150, "rounded-[10px]").repeat(3)}</div>
      <div class="pt-5">${skel(24, "w-56 rounded-md")}</div>${skel(256, "rounded-[10px]")}
      <div class="pt-5">${skel(24, "w-32 rounded-md")}</div>
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 sm:gap-5">${skel(190, "rounded-[10px] md:col-span-2")}${skel(190, "rounded-[10px]")}</div></div>`;

  async function overviewView(v) {
    v.innerHTML = ovSkeleton();
    const [ov, ins, home] = await Promise.all([api("/overview"), api("/overview/insights").catch(() => null), api("/overview/home").catch(() => null)]);
    if (viewStale(v)) return;
    const X = ins || { insights: [], trend: { points: [], now: {} }, since: null, inventory: {}, seeds: [], certs: {} };
    const HM = home || { coverage: { categories: [] }, program: null, emergent: null };
    const inv = Object.assign({ hosts: ov.hosts_up || 0, on_prem: ov.hosts_up || 0, cloud: 0, services: ov.open_ports || 0, web: ov.web || 0,
      certificates: (ov.tls_stats || {}).total || 0, domains: 0, subdomains: 0, identities: 0, privileged_identities: 0 }, X.inventory || {});
    const C = X.certs || {};
    const SF = ov.surfaces || { external: {}, internal: {} };
    const EDR = ov.edr || { configured: false };
    const kev = n0((ov.vulns || {}).kev);
    const edrCard = EDR.configured ? actionCard("desktop", n0(EDR.missing), "Assets without an endpoint agent", `Install an endpoint agent on these assets to complete coverage · ${fmt(n0(EDR.protected))} of ${fmt(n0(EDR.total))} protected`, "#assets") : "";
    const cov = HM.coverage || { categories: [] };
    const pt = document.getElementById("page-title"), ps = document.getElementById("page-sub");
    if (pt) pt.textContent = "Attack Surface";
    if (ps) ps.textContent = "What is exposed, what to fix first and which tools feed the picture.";
    v.innerHTML = `<div class="space-y-4 anim ov-page">
      ${emergentBanner(HM.emergent)}
      ${hero(inv, X.since)}
      ${secHead("Top actions", "#dashboards", "View Dashboards")}
      <div class="grid grid-cols-1 md:grid-cols-3 ${edrCard ? "xl:grid-cols-4" : ""} gap-4 sm:gap-5">
        ${actionCard("shield-warning", kev, "Known-exploited vulnerabilities", `Remediate the CISA KEV findings on your surface first${ov.vulns && ov.vulns.total_all != null && ov.evidence_kind !== "all" && n0(ov.vulns.total) !== n0(ov.vulns.total_all) ? ` · ${ov.evidence_kind === "passive" ? "passive" : "active"} evidence only, ${fmt(ov.vulns.total)} of ${fmt(ov.vulns.total_all)} open findings` : ""}`, href("vulns", { kev: 1, evidence: FM() }), kev ? "text-crit" : "text-fg")}
        ${actionCard("plugs-connected", n0(ov.risky_ports), "High-risk services exposed", "Restrict remote desktop, databases and cleartext logins scoring 80 or more", href("qservices", { risky: 1 }))}
        ${actionCard("certificate", n0(C.expired), "Certificates expired", `Renew TLS certificates past their expiry date${n0(C.soon) ? ` · ${fmt(C.soon)} more expire within 30 days` : ""}`, href("certificates", { bucket: "expired" }))}
        ${edrCard}
      </div>
      ${HM.program ? secHead("Your Security Program", "#exposure", "View Exposure", "How much of the surface is measured, trusted and handled") + programCard(HM.program, inv) : ""}
      ${cov.categories.length ? secHead("Coverage", "#connectors", "Set Up Connectors", `${fmt(n0(cov.tools_ready))} of ${fmt(n0(cov.tools_total))} tools and sources ready across ${plural(n0(cov.total), "category", "categories")}`, "ov-coverage") +
        `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 sm:gap-5">${covSummary(cov)}${cov.categories.map(covTile).join("")}</div>` : ""}
      ${secHead("External Attack Surface", "#assets", "View All")}
      <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 sm:gap-5">
        ${actionCard("globe-hemisphere-west", inv.dns_names != null ? n0(inv.dns_names) : n0(inv.domains) + n0(inv.subdomains), "Domains", `Externally accessible domains and sub-domains${n0(inv.domains) ? ` · ${plural(n0(inv.domains), "seed")}` : ""}`, "#domains")}
        ${actionCard("wifi-high", n0(inv.hosts), "IP Addresses", "Externally accessible hosts proved live", "#qips")}
        ${actionCard("certificate", n0(inv.certificates), "Certificates", "SSL / TLS certificates on external hosts", "#certificates")}
        ${actionCard("plugs-connected", n0(inv.services), "Services", "Running services exposed on external hosts", "#qservices")}
      </div>
      ${secHead("Attack surface insights", "", "", "Top observations by severity — each opens the list filtered to exactly what it counts")}
      <div class="grid grid-cols-1 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)] gap-4 sm:gap-5 items-start">${insightsPanel(X.insights || [])}<div class="space-y-4 sm:space-y-5 min-w-0">${seedsPanel(X.seeds)}${portsPanel(ov.port_dist, ov.open_ports)}</div></div>
      ${trendCard(X.trend, ov)}
      ${internalStrip(SF.internal || {})}
      <div class="flex flex-wrap items-center justify-between gap-3 pt-5 mt-2 border-t border-border">
        <div class="flex items-center gap-3 text-[13.5px] text-fg2">Need assistance?<a href="#settings" class="r7btn">Open platform settings</a></div>
        <span class="text-[11.5px] text-muted">${X.generated_at ? "Updated " + rel(X.generated_at) : ""}</span></div></div>`;
    const info = v.querySelector("#ov-info");
    if (info) info.onclick = () => toast("How these numbers are counted", false, "Total assets are hosts an active scan proved live. Identities are e-mail addresses found by reconnaissance or imported breach data — claimed, not verified. Active counts were measured by our own engines; passive counts are what third-party databases report; 'no engine recorded' rows need a re-scan to be confirmed. Coverage shows the same tool states as Scan Policies. The trend rebuilds the surface at the end of each scan from first / last seen dates.");
    const tg = v.querySelector("#ov-em-toggle");
    if (tg) tg.onclick = () => { state.ovEmergentOpen = !state.ovEmergentOpen; const b = v.querySelector("#ov-em-body"); if (b) b.classList.toggle("hidden", !state.ovEmergentOpen);
      tg.setAttribute("aria-expanded", String(!!state.ovEmergentOpen)); const c = tg.querySelector("span.ml-auto"); if (c) c.innerHTML = ph(state.ovEmergentOpen ? "caret-up" : "caret-down", "text-[16px] text-fg2"); };
    // a tool row opens Connectors already searched for that tool
    v.querySelectorAll("a.ov-cov[data-cq]").forEach((a) => a.addEventListener("click", () => {
      if (a.getAttribute("href") === "#connectors") state.r7connt = Object.assign({}, state.r7connt || {}, { q: a.dataset.cq, tab: "all", cat: "" });
    }));
  }

  VIEWS.overview = overviewView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("overview");
})();
