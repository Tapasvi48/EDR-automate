/* dashboards.js — Dashboards page (route "dashboards"): External Attack Surface Insights as tabbed widget grids
   (Summary, Vulnerabilities, Risky services, Applications, Certificates & domains, Changes). Loads after app.js and
   replaces VIEWS.dashboards.

   Data: GET /api/easm/dashboards/tabs/<tab>?target=&asn=&country= (easm/ui_dashboards.py). Every widget is counted with
   the same filter as the list its "View all" link opens, and the seed / ASN / country scope picked here travels into
   every link (IP Addresses, Network Services, Vulnerabilities, Certificates and Web exposure all honour it).
   Charts are Chart.js through the app's chart() helper, so theme.js recolours them for the dark theme. */
(function () {
  "use strict";
  if (typeof VIEWS === "undefined") return;

  const TABS = [
    ["summary", "Summary", "squares-four"],
    ["vulns", "Vulnerabilities", "warning"],
    ["risky", "Risky services", "plugs-connected"],
    ["apps", "Applications", "browsers"],
    ["certs", "Certificates & domains", "certificate"],
    ["changes", "Changes", "git-diff"],
    ["mine", "My dashboard", "user-square"],   // widgets from the Queries area (static/query.js)
  ];
  const SEVS = ["critical", "high", "medium", "low", "info"];
  const SEVL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  const SEVT = { critical: "bg-crit", high: "bg-serious", medium: "bg-warn", low: "bg-info", info: "bg-borderStrong" };
  const BLUE = "#2f6bed", PERI = "#5a67d8";
  const PAL = [PERI, "#f28e4e", "#4fb3a9", "#e05252", "#57a6e8", "#7bc96f", "#b07cd8", "#d4a72c", "#8a94a6", "#e57fb0"];
  const FAMC = { hosts_new: "#2f6bed", hosts_down: "#8a94a6", ports_new: "#4fb3a9", ports_closed: "#b8bcc4", services_changed: "#b07cd8",
    findings_new: "#e05252", findings_fixed: "#3fa34d", certs: "#d4a72c", other: "#57a6e8" };
  const RISKC = { critical: "#dc2626", high: "#ea580c", medium: "#d4a72c", low: "#8a94a6" };
  // routes whose lists take the seed / ASN / country scope
  const SCOPED = new Set(["qips", "qservices", "vulns", "certificates", "webexposure", "assets"]);

  // widget tables keep each cell on one line (the console-wide table style lets long cells break anywhere)
  if (!document.getElementById("dw-css")) {
    const st = document.createElement("style"); st.id = "dw-css";
    st.textContent = "#view table.dw-table td,#view table.dw-table th{overflow-wrap:normal;word-break:normal}#view table.dw-table th::after{display:none}";
    document.head.appendChild(st);
  }
  const pct = (n, t) => (t ? Math.round((n / t) * 1000) / 10 : 0);
  const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, x]) => x !== "" && x != null && x !== false)).toString();
  let SCOPE = {};
  const link = (route, params) => {
    const all = Object.assign({}, params || {}, SCOPED.has(route) ? SCOPE : {});
    // the findings widgets count the dashboard's Active / Passive / All mode (active.js); the list they open shows the same rows
    if (route === "vulns" && all.evidence == null) all.evidence = window.FMODE ? FMODE.get() : "all";
    const q = qs(all);
    return "#" + route + (q ? "?" + q : "");
  };

  /* ---------------------------------------------------------------- building blocks */
  const empty = (msg, icon) => `<div class="h-full min-h-[120px] flex flex-col items-center justify-center gap-2 text-center px-4 py-6">
      <span class="grid place-items-center size-9 rounded-xl bg-surface2 border border-border text-muted">${ph(icon || "chart-bar", "text-[17px]")}</span>
      <div class="text-[12.5px] text-muted max-w-[34ch]">${esc(msg)}</div></div>`;
  const viewAll = (href, label) => href ? `<a href="${href}" class="shrink-0 inline-flex items-center gap-1 text-[12px] font-medium text-accent hover:underline whitespace-nowrap">${esc(label || "View all")}${ph("arrow-right", "text-[11px]")}</a>` : "";
  /* one widget: title + optional subtitle, "View all" top-right, body; span = Tailwind column classes */
  const W = (o) => `<section class="card p-4 min-w-0 flex flex-col ${o.span || "xl:col-span-4"}" ${o.id ? `data-w="${o.id}"` : ""}>
      <div class="flex items-start justify-between gap-3 mb-3"><div class="min-w-0"><h3 class="text-[14px] font-semibold text-fg leading-tight">${o.title}</h3>${o.sub ? `<div class="text-[11.5px] text-muted mt-0.5 truncate" title="${esc(plainText(o.sub))}">${o.sub}</div>` : ""}</div>${viewAll(o.href, o.hrefLabel)}</div>
      <div class="flex-1 min-h-0">${o.isEmpty ? empty(o.emptyMsg || "Nothing to show for this scope yet.", o.emptyIcon) : o.body}</div></section>`;
  const canvas = (id, h) => `<div class="relative" style="height:${h || 220}px"><canvas id="${id}" role="img" aria-label="chart"></canvas></div>`;
  /* KPI tile (Rapid7-style coloured number tile) */
  // the tile is a flex column (.tile): the label sits on top (two lines at most), the number and its one-line note at the
  // bottom, so every number in a row lines up whatever the label length (a "block" class used to switch the flex off,
  // and a two-line label pushed its number below its neighbours'); the note's full text is the tooltip
  const plainText = (h) => String(h == null ? "" : h).replace(/<[^>]*>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const KPI = (cls, label, value, href, sub, title) => `<${href ? `a href="${href}"` : "div"} title="${esc(title || (plainText(label) + (sub ? " · " + plainText(sub) : "")))}" class="tile ${cls} !min-h-[116px] !p-4 group relative hover:shadow-md transition-shadow min-w-0">
      <div class="flex items-start justify-between gap-2"><div class="t-lbl font-medium leading-snug line-clamp-2" style="font-size:13px;opacity:1">${label}</div>
        ${href ? `<span class="shrink-0 opacity-0 group-hover:opacity-80 transition-opacity">${ph("arrow-up-right", "text-[13px]")}</span>` : ""}</div>
      <div class="pt-2"><div class="t-num leading-none truncate" style="font-size:30px">${typeof value === "number" ? fmt(value) : esc(value == null ? "—" : String(value))}</div>
        <div class="text-[11.5px] mt-1.5 truncate min-h-[1.4em]" style="opacity:.85">${sub || ""}</div></div></${href ? "a" : "div"}>`;
  const kpiRow = (tiles) => `<div class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">${tiles.join("")}</div>`;
  /* clickable horizontal bar list: [{label, n, href, color, right, title}] */
  const bars = (items, total, opt = {}) => {
    const max = Math.max(1, ...items.map((x) => x.n || 0));
    return `<div class="space-y-0.5">${items.map((x) => {
      const w = Math.max(x.n ? 2 : 0, Math.round(((x.n || 0) / (opt.ofTotal && total ? total : max)) * 100));
      const inner = `<div class="flex items-center justify-between gap-3 text-[12.5px]"><span class="truncate text-fg2 group-hover:text-fg" title="${esc(x.title || x.plain || "")}">${x.label}</span>
          <span class="tnum text-fg shrink-0 font-medium">${fmt(x.n)}${x.right ? ` <span class="text-muted font-normal">${x.right}</span>` : ""}</span></div>
        <div class="mt-1 h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full ${x.color || "bg-accent"}" style="width:${w}%"></div></div>`;
      return x.href ? `<a href="${x.href}" class="block group rounded-lg px-2 py-1.5 -mx-2 hover:bg-surface2 transition-colors">${inner}</a>` : `<div class="group px-2 py-1.5 -mx-2">${inner}</div>`;
    }).join("")}</div>`;
  };
  const th = (t, cls) => `<th class="py-2 px-2 first:pl-0 last:pr-0 text-[11px] font-semibold uppercase tracking-wide text-muted whitespace-nowrap ${cls || "text-left"}">${t}</th>`;
  // on a phone a wide widget table scrolls inside its card instead of cutting every address to "198.1…"
  const table = (heads, rows) => `<div class="overflow-x-auto -mx-1 px-1"><table data-native-filters="1" class="dw-table w-full text-[12.5px] ${heads.length >= 5 ? "max-sm:min-w-[600px]" : ""}"><thead><tr class="border-b border-border">${heads.join("")}</tr></thead>
      <tbody class="divide-y divide-border/70">${rows.join("")}</tbody></table></div>`;
  const td = (h, cls) => `<td class="py-2 px-2 first:pl-0 last:pr-0 ${cls || ""}">${h}</td>`;
  const sevDot = (s) => `<span class="inline-block size-2 rounded-full ${SEVT[s] || "bg-borderStrong"}"></span>`;
  const sevPill = (s) => (typeof badge === "function" ? badge(s) : esc(s));
  const kevTag = () => (typeof kev === "function" ? kev() : "KEV");
  const hostA = (ip, extra) => `<a href="#" data-host="${esc(ip)}" class="font-mono text-[12px] text-fg hover:text-accent">${esc(ip)}</a>${extra || ""}`;
  const legend = (items) => `<div class="flex flex-wrap gap-x-3 gap-y-1 mt-2 text-[11.5px] text-fg2">${items.map(([c, l, href]) => `${href ? `<a href="${href}" class="inline-flex items-center gap-1.5 hover:text-fg">` : `<span class="inline-flex items-center gap-1.5">`}<span class="size-2 rounded-full shrink-0" style="background:${c}"></span>${l}${href ? "</a>" : "</span>"}`).join("")}</div>`;

  /* charts */
  const go = (href) => { if (href) location.hash = href.replace(/^#/, ""); };
  const donut = (id, labels, data, colors, hrefs, unit) => {
    const total = data.reduce((a, b) => a + (b || 0), 0);
    chart(id, "doughnut", { labels, datasets: [{ data, backgroundColor: colors, borderWidth: 0, hoverOffset: 4 }] }, {
      cutout: "64%", onClick: (e, els) => { if (els.length && hrefs) go(hrefs[els[0].index]); },
      onHover: (e, els) => { if (e.native && e.native.target) e.native.target.style.cursor = els.length && hrefs && hrefs[els[0].index] ? "pointer" : "default"; },
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (x) => ` ${x.label}: ${fmt(x.raw)}${unit ? " " + unit : ""} (${total ? Math.round((x.raw / total) * 100) : 0}%)` } } } });
  };
  const donutBlock = (id, items, total, centerLabel) => `<div class="flex items-center gap-3.5 min-w-0">
      <div class="relative shrink-0" style="width:124px;height:124px"><canvas id="${id}" role="img" aria-label="${esc(centerLabel)}"></canvas>
        <div class="absolute inset-0 grid place-items-center pointer-events-none text-center"><div><div class="text-[20px] font-semibold tnum leading-none">${fmt(total)}</div><div class="text-[10.5px] text-muted mt-1">${esc(centerLabel)}</div></div></div></div>
      <div class="flex-1 min-w-0 space-y-0.5">${items.map((x) => `<a ${x.href ? `href="${x.href}"` : ""} title="${esc(plainText(x.label))}: ${fmt(x.n)} (${pct(x.n, total)}%)" class="flex items-center gap-2 text-[12.5px] rounded-md px-1.5 py-1 ${x.href ? "hover:bg-surface2" : ""}"><span class="size-2.5 rounded-full shrink-0" style="background:${x.color}"></span><span class="min-w-0 flex-1"><span class="block truncate text-fg2">${x.label}</span>${x.note ? `<span class="block truncate text-[10.5px] leading-tight">${x.note}</span>` : ""}</span><span class="tnum font-medium text-fg shrink-0">${fmt(x.n)}</span><span class="tnum text-[11px] text-muted w-[38px] text-right shrink-0">${pct(x.n, total)}%</span></a>`).join("")}</div></div>`;
  const stacked = (id, labels, sets, hrefFn, opt = {}) => chart(id, "bar", { labels, datasets: sets.map((s) => ({ label: s.label, data: s.data, backgroundColor: s.color, borderRadius: 3, maxBarThickness: opt.thick || 28, stack: opt.unstacked ? undefined : "s" })) }, {
    onClick: (e, els) => { if (els.length && hrefFn) go(hrefFn(els[0].index, els[0].datasetIndex)); },
    plugins: { legend: { display: false }, tooltip: { mode: "index", intersect: false } },
    scales: { x: { stacked: !opt.unstacked, grid: { display: false }, border: { display: false }, ticks: { color: "#77828f", font: { size: 11, family: "Inter" }, maxRotation: 0, autoSkip: true, autoSkipPadding: 10 } },
      y: { stacked: !opt.unstacked, beginAtZero: true, grid: { color: "#eaeef4" }, border: { display: false }, ticks: { color: "#77828f", precision: 0, font: { size: 11, family: "Inter" } } } } });
  const line = (id, t, color) => chart(id, "line", { labels: (t && t.labels) || [], datasets: [{ data: (t && t.values) || [], borderColor: color || PERI, backgroundColor: (color || PERI) + "22", fill: true, pointRadius: 0, pointHoverRadius: 4, borderWidth: 2, tension: 0.25 }] }, {
    plugins: { legend: { display: false }, tooltip: { mode: "index", intersect: false } },
    scales: { x: { grid: { display: false }, border: { display: false }, ticks: { color: "#77828f", font: { size: 11, family: "Inter" }, maxRotation: 0, autoSkip: true, maxTicksLimit: 7 } },
      y: { beginAtZero: true, grid: { color: "#eaeef4" }, border: { display: false }, ticks: { color: "#77828f", precision: 0, font: { size: 11, family: "Inter" } } } } });

  /* ---------------------------------------------------------------- tabs */
  const T = {};

  /* Active / Passive / All (active.js): what the findings numbers count, and the active / total split */
  // the response's evidence_kind is the choice counted (easm/vulnview.py); the active / all totals come with every tab
  const fmModes = (d) => d.totals || (window.FMODE && (FMODE.split(d.kpis, "open_findings") || FMODE.split(d.kpis, "open"))) || null;
  const fmLabel = (d) => ({ active: "Active findings", passive: "Passive findings" })[d.evidence_kind] || "Open findings";
  // the other side of the split, only when it differs (with no passive rows "661 active · 661 total" said nothing)
  const fmSplit = (d) => { const m = fmModes(d); if (!m || +m.all === +(d.evidence_kind === "passive" ? m.passive : m.active)) return "";
    return d.evidence_kind !== "all" ? ` · ${fmt(m.all)} total` : ` · ${fmt(m.active)} active`; };
  const fmSub = (d) => ({ active: "Measured by our own engines", passive: "Third-party claims, not measured by us" })[d.evidence_kind] || "Every open finding, all engines";
  // what a findings tile counts, in two words (the Critical / High tiles said "every engine" under Active)
  const fmWord = (d) => ({ active: "active evidence", passive: "passive evidence" })[d.evidence_kind] || "every engine";

  T.summary = (d) => {
    const K = d.kpis || {};
    const html = kpiRow([
      KPI("tile-slate", "External IPs", K.external_ips, link("qips"), `+${fmt(K.new_ips_30d)} new in 30 days`),
      KPI("tile-slate", "Network services", K.services, link("qservices"), `${fmt(K.risky_services)} risky (risk ≥ 80)`),
      KPI("tile-slate", "Web services", K.web_services, link("webexposure"), "HTTP and HTTPS"),
      KPI("tile-slate", "Certificates", K.certificates, link("certificates"), `${fmt(K.certs_expiring)} expired / ≤ 30 d`),
      KPI("tile-r7blue", "Host names", K.hostnames, "#dashboards?" + qs(Object.assign({ tab: "certs" }, SCOPE)), `in ${plural(K.domains || 0, "registered domain")}`),
      KPI("tile-r7dark", fmLabel(d), K.open_findings, link("vulns"), `${fmt(K.critical_high)} critical or high${fmSplit(d)}`, `${fmLabel(d)}: ${fmt(K.critical_high)} critical or high, ${fmt(K.kev)} known exploited (KEV)`),
    ]);
    const types = d.assets_by_type || [];
    const typeHref = { ips: link("qips"), services: link("qservices"), web: link("webexposure"), certs: link("certificates"), hostnames: "#dashboards?" + qs(Object.assign({ tab: "certs" }, SCOPE)), domains: "#dashboards?" + qs(Object.assign({ tab: "certs" }, SCOPE)) };
    const risk = d.services_by_risk || [], riskTotal = risk.reduce((a, b) => a + b.n, 0);
    const RL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
    const RB = { critical: "risk ≥ 90", high: "risk 80–89", medium: "risk 40–79", low: "risk < 40" };
    // a band opens a list only where one holds exactly its services: the risky list (risk ≥ 80) for the one band that
    // makes up all of it. Medium and low used to open every service sorted by risk (3,935 rows behind "1,164").
    const rk = Object.fromEntries(risk.map((r) => [r.key, r.n || 0]));
    const riskHref = (k) => (k === "critical" || k === "high") && rk[k] === (rk.critical || 0) + (rk.high || 0) ? link("qservices", { risky: 1 }) : "";
    const sev = d.findings_by_severity || [], sevTotal = sev.reduce((a, b) => a + b.n, 0);
    const fw = d.findings_weekly || { labels: [], series: {} };
    const fwTotal = SEVS.reduce((a, s) => a + (fw.series[s] || []).reduce((x, y) => x + y, 0), 0);
    const seeds = d.assets_by_seed || [], asns = d.assets_by_asn || [], ccs = d.assets_by_country || [];
    const hostsTot = (d.kpis || {}).external_ips || 0;
    const tr = d.services_trend || { values: [] };
    const top = d.top_hosts || [];
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Assets by type", sub: "Everything the surface exposes", span: "xl:col-span-4", isEmpty: !types.some((t) => t.n),
        body: bars(types.map((t) => ({ label: esc(t.label), n: t.n, href: typeHref[t.key], color: "bg-accent" }))) })}
      ${W({ title: "Network services by risk", sub: "Open services by risk score band", href: link("qservices", { risky: 1 }), hrefLabel: "Risky services", span: "xl:col-span-4", isEmpty: !riskTotal,
        body: donutBlock("dw-risk", risk.map((r) => ({ label: RL[r.key], note: `<span class="text-muted">${RB[r.key]}</span>`, n: r.n, color: RISKC[r.key], href: riskHref(r.key) })), riskTotal, "services") })}
      ${W({ title: "Open findings by severity", sub: fmSub(d), href: link("vulns"), span: "md:col-span-2 xl:col-span-4", isEmpty: !sevTotal, emptyIcon: "shield-check", emptyMsg: "No open findings in this scope.",
        body: donutBlock("dw-sev", sev.map((s) => ({ label: SEVL[s.key], n: s.n, color: SEVC[s.key], href: link("vulns", { severity: s.key }) })), sevTotal, "open") })}
      ${W({ title: "New findings per week", sub: "By severity, when first seen (last 12 weeks)", href: link("vulns", { status: "all", sort: "first_seen", dir: "desc" }), span: "md:col-span-2 xl:col-span-8", isEmpty: !fwTotal, emptyMsg: "No findings were first seen in the last 12 weeks.",
        body: canvas("dw-fweek", 282) + legend(SEVS.map((s) => [SEVC[s], SEVL[s], link("vulns", { severity: s, status: "all" })])) })}
      ${W({ title: "Assets by seed", sub: "Live IP addresses per seed", href: link("assets", { tab: "seeds" }), hrefLabel: "Seeds", span: "xl:col-span-4", isEmpty: !seeds.length, emptyIcon: "crosshair", emptyMsg: "No seeds yet — add a domain, IP range or ASN.",
        body: bars(seeds.slice(0, 8).map((s, i) => ({ label: esc(s.label || "No seed"), n: s.n, href: s.id != null ? link("qips", { target: s.id }) : "", color: "bg-accent", right: `${pct(s.n, hostsTot)}%` }))) })}
      ${W({ title: "Assets by ASN", sub: "Autonomous systems announcing your addresses", span: "xl:col-span-4", isEmpty: !asns.length, emptyIcon: "tree-structure", emptyMsg: "No ASN data yet — run an identity scan.",
        body: bars(asns.slice(0, 8).map((a) => ({ label: `<span class="font-mono">${esc(a.asn)}</span> <span class="text-muted">${esc(a.holder || "")}</span>`, plain: `${a.asn} ${a.holder || ""}`, n: a.n, href: link("qips", { asn: a.asn }), color: "bg-info" }))) + (d.no_asn ? `<div class="text-[11.5px] text-muted mt-2">${fmt(d.no_asn)} addresses have no ASN yet</div>` : "") })}
      ${W({ title: "Assets by country", sub: "Where the addresses are registered", span: "xl:col-span-4", isEmpty: !ccs.length, emptyIcon: "globe-hemisphere-west", emptyMsg: "No country data yet.",
        body: bars(ccs.slice(0, 8).map((c) => ({ label: esc(c.country), n: c.n, href: link("qips", { country: c.country }), color: "bg-good", right: `${pct(c.n, hostsTot)}%` }))) })}
      ${W({ title: "Network services trend", sub: "Open services by first-seen date (30 days)", href: link("qservices", { sort: "first_seen", dir: "desc" }), span: "md:col-span-2 xl:col-span-4", isEmpty: !(tr.values || []).some((x) => x),
        body: canvas("dw-strend", 210) })}
      ${W({ title: "Riskiest hosts", sub: "Highest host risk, then critical findings", href: link("qips", { sort: "risk", dir: "desc" }), span: "md:col-span-2 xl:col-span-12", isEmpty: !top.length, emptyIcon: "monitor",
        body: table([th("Address"), th("Host name"), th("ASN"), th("Country"), th("Open ports", "text-right"), th("Open findings", "text-right"), th("Critical", "text-right"), th("Risk", "text-right")],
          top.map((h) => `<tr class="hover:bg-surface2/60">${td(hostA(h.ip))}${td(`<span class="block truncate max-w-[260px] text-fg2" title="${esc(h.hostname || "")}">${esc(h.hostname || "—")}</span>`)}${td(`<span class="font-mono text-fg2">${esc(h.asn || "—")}</span>`)}${td(esc(h.country || "—"), "text-fg2")}${td(fmt(h.ports), "text-right tnum")}${td(fmt(h.findings), "text-right tnum")}${td(h.critical ? `<span class="text-crit font-semibold">${fmt(h.critical)}</span>` : "0", "text-right tnum")}${td(riskPill(h.risk || 0), "text-right")}</tr>`)) })}
    </div>`;
  };
  T.summary.after = (d) => {
    const risk = d.services_by_risk || [];
    const rk = Object.fromEntries(risk.map((r) => [r.key, r.n || 0]));
    const RH = (k) => (k === "critical" || k === "high") && rk[k] === (rk.critical || 0) + (rk.high || 0) ? link("qservices", { risky: 1 }) : "";
    donut("dw-risk", risk.map((r) => r.key), risk.map((r) => r.n), risk.map((r) => RISKC[r.key]), risk.map((r) => RH(r.key)), "services");
    const sev = d.findings_by_severity || [];
    donut("dw-sev", sev.map((s) => SEVL[s.key]), sev.map((s) => s.n), sev.map((s) => SEVC[s.key]), sev.map((s) => link("vulns", { severity: s.key })), "findings");
    const fw = d.findings_weekly || { labels: [], series: {} };
    stacked("dw-fweek", fw.labels, SEVS.map((s) => ({ label: SEVL[s], data: fw.series[s] || [], color: SEVC[s] })), (i, ds) => link("vulns", { severity: SEVS[ds], status: "all", sort: "first_seen", dir: "desc" }));
    line("dw-strend", d.services_trend, PERI);
  };

  T.vulns = (d) => {
    const K = d.kpis || {};
    const html = kpiRow([
      KPI("tile-r7blue", fmLabel(d), K.open, link("vulns"), `on ${plural(K.hosts || 0, "host")} · ${fmt(K.cves)} CVEs${fmSplit(d)}`),
      KPI("tile-salmon", "Critical", K.critical, link("vulns", { severity: "critical" }), `open · ${fmWord(d)}`),
      KPI("tile-salmon", "High", K.high, link("vulns", { severity: "high" }), `open · ${fmWord(d)}`),
      KPI("tile-r7dark", "Known exploited (KEV)", K.kev, link("vulns", { exploit: "kev" }), "CISA KEV catalogue"),
      KPI("tile-r7blue", "Likely exploited", K.likely, link("vulns", { exploit: "likely" }), "EPSS ≥ 50%, not in KEV"),
      KPI("tile-slate", "Mean age of open findings", K.mean_age_days == null ? "—" : `${fmt(K.mean_age_days)} d`, link("vulns", { sort: "first_seen", dir: "asc" }), "days since first seen"),
    ]);
    const sev = d.by_severity || [], sevTotal = sev.reduce((a, b) => a + b.n, 0);
    const ex = d.exploitability || [], exTotal = ex.reduce((a, b) => a + b.n, 0);
    const exHref = { kev: link("vulns", { exploit: "kev" }), e50: link("vulns", { exploit: "likely" }) };
    const exColor = { kev: "bg-crit", e50: "bg-serious", e10: "bg-warn", e1: "bg-info", e0: "bg-good", none: "bg-borderStrong" };
    const src = d.by_source || [], srcTotal = src.reduce((a, b) => a + b.n, 0);
    const cves = d.top_cves || [], checks = d.top_checks || [], oldest = d.oldest || [], hosts = d.top_hosts || [];
    const age = d.age || [], ageTotal = age.reduce((a, b) => a + b.n, 0);
    const wk = d.weekly || { labels: [], opened: [], fixed: [] };
    const epss = (x) => x == null ? "—" : `${(x * 100).toFixed(x >= 0.1 ? 0 : 1)}%`;
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Open findings by severity", sub: `${fmt(sevTotal)} open · KEV share per severity`, href: link("vulns"), span: "xl:col-span-4", isEmpty: !sevTotal, emptyIcon: "shield-check", emptyMsg: "No open findings in this scope.",
        body: donutBlock("dw-vsev", sev.map((s) => ({ label: SEVL[s.key], note: s.kev ? `<span class="text-crit">${fmt(s.kev)} KEV</span>` : "", n: s.n, color: SEVC[s.key], href: link("vulns", { severity: s.key }) })), sevTotal, "open") })}
      ${W({ title: "Exploitability", sub: "KEV first, then EPSS probability bands", href: link("vulns", { sort: "epss", dir: "desc" }), span: "xl:col-span-4", isEmpty: !exTotal,
        body: bars(ex.map((e) => ({ label: esc(e.label), n: e.n, href: exHref[e.key] || "", color: exColor[e.key], right: `${pct(e.n, exTotal)}%` }))) })}
      ${W({ title: "Findings by source", sub: "Engine that reported the finding", href: link("vulns"), span: "md:col-span-2 xl:col-span-4", isEmpty: !src.length, emptyIcon: "plug",
        body: bars(src.slice(0, 8).map((s, i) => ({ label: esc(s.source), n: s.n, href: link("vulns", { source: s.source }), color: "bg-accent", right: `${pct(s.n, srcTotal)}%` }))) + (src.length ? `<div class="text-[11px] text-muted mt-2">A finding confirmed by two engines counts under both.</div>` : "") })}
      ${W({ title: "Top CVEs by affected assets", sub: "Open CVEs ranked by hosts affected", href: link("vulns", { cve: "only" }), span: "md:col-span-2 xl:col-span-8", isEmpty: !cves.length, emptyIcon: "bug", emptyMsg: "No open CVEs in this scope.",
        body: table([th("CVE"), th("Name"), th("Severity"), th("CVSS", "text-right"), th("EPSS", "text-right"), th("Hosts", "text-right")],
          cves.map((c) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("vulns", { cve_id: c.id })}" class="font-mono text-[12px] text-accent hover:underline whitespace-nowrap">${esc(c.id)}</a>`)}${td(`<span class="flex items-center gap-1 min-w-0">${c.kev ? kevTag() : ""}<span class="truncate max-w-[300px] text-fg2" title="${esc(c.name || "")}">${esc(c.name || "—")}</span></span>`)}${td(sevPill(c.severity))}${td(c.cvss != null ? (+c.cvss).toFixed(1) : "—", "text-right tnum")}${td(epss(c.epss), "text-right tnum text-fg2")}${td(`<span class="font-semibold">${fmt(c.hosts)}</span>`, "text-right tnum")}</tr>`)) })}
      ${W({ title: "Open findings by age", sub: "Days since first seen, by severity", href: link("vulns", { sort: "first_seen", dir: "asc" }), hrefLabel: "Oldest first", span: "xl:col-span-4", isEmpty: !ageTotal,
        body: canvas("dw-age", 220) + legend(SEVS.map((s) => [SEVC[s], SEVL[s]])) })}
      ${W({ title: "Oldest open critical & high findings", sub: "Longest exposure first", href: link("vulns", { severity: "critical|high", sort: "first_seen", dir: "asc" }), span: "md:col-span-2 xl:col-span-7", isEmpty: !oldest.length, emptyIcon: "shield-check", emptyMsg: "No open critical or high findings.",
        body: table([th("Finding"), th("Asset"), th("Severity"), th("First seen"), th("Age", "text-right")],
          oldest.map((o) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("vulns", { open: o.id, cve_id: /^CVE-/i.test(o.vuln_id) ? o.vuln_id : "" })}" class="block truncate max-w-[300px] text-fg hover:text-accent" title="${esc(o.name || o.vuln_id)}"><span class="font-mono text-[11.5px] text-muted mr-1">${esc(o.vuln_id)}</span>${esc(o.name || "")}</a>`)}${td(hostA(o.ip, o.port ? `<span class="text-muted text-[12px]">:${o.port}</span>` : ""), "whitespace-nowrap")}${td(sevPill(o.severity))}${td(dshort(o.first_seen), "text-fg2 whitespace-nowrap")}${td(`<span class="font-semibold ${o.age_days > 90 ? "text-crit" : o.age_days > 30 ? "text-serious" : ""}">${fmt(o.age_days)} d</span>`, "text-right tnum")}</tr>`)) })}
      ${W({ title: "Opened vs fixed per week", sub: "First seen vs last seen before the fix (12 weeks)", href: link("vulns", { status: "fixed" }), hrefLabel: "Fixed findings", span: "md:col-span-2 xl:col-span-5", isEmpty: !(wk.opened || []).some((x) => x) && !(wk.fixed || []).some((x) => x),
        body: canvas("dw-wk", 220) + legend([["#e05252", "Opened"], ["#3fa34d", "Fixed", link("vulns", { status: "fixed" })]]) })}
      ${W({ title: "Most-affected hosts", sub: "Open critical and high findings per host", href: link("qips", { severity: "critical|high" }), span: "xl:col-span-6", isEmpty: !hosts.length, emptyIcon: "monitor",
        body: table([th("Address"), th("Host name"), th("Critical", "text-right"), th("High", "text-right"), th("KEV", "text-right"), th("Open", "text-right")],
          hosts.map((h) => `<tr class="hover:bg-surface2/60">${td(hostA(h.ip))}${td(`<span class="block truncate max-w-[200px] text-fg2">${esc(h.hostname || "—")}</span>`)}${td(h.critical ? `<span class="text-crit font-semibold">${fmt(h.critical)}</span>` : "0", "text-right tnum")}${td(fmt(h.high), "text-right tnum")}${td(fmt(h.kev), "text-right tnum")}${td(fmt(h.n), "text-right tnum font-medium")}</tr>`)) })}
      ${W({ title: "Top non-CVE checks", sub: "Misconfigurations and exposures, worst first", href: link("vulns", { cve: "none" }), span: "xl:col-span-6", isEmpty: !checks.length, emptyIcon: "list-checks", emptyMsg: "No open non-CVE checks.",
        body: table([th("Check"), th("Severity"), th("Hosts", "text-right")],
          checks.map((c) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("vulns", { q: c.id, cve: "none" })}" class="block truncate max-w-[360px] text-fg hover:text-accent" title="${esc(c.name || c.id)}"><span class="font-mono text-[11.5px] text-muted mr-1">${esc(c.id)}</span>${esc(c.name || "")}</a>`)}${td(sevPill(c.severity))}${td(`<span class="font-semibold">${fmt(c.hosts)}</span>`, "text-right tnum")}</tr>`)) })}
    </div>`;
  };
  T.vulns.after = (d) => {
    const sev = d.by_severity || [];
    donut("dw-vsev", sev.map((s) => SEVL[s.key]), sev.map((s) => s.n), sev.map((s) => SEVC[s.key]), sev.map((s) => link("vulns", { severity: s.key })), "findings");
    const age = d.age || [];
    stacked("dw-age", age.map((a) => a.label), SEVS.map((s) => ({ label: SEVL[s], data: age.map((a) => (a.by_sev || {})[s] || 0), color: SEVC[s] })),
      (i, ds) => link("vulns", { severity: SEVS[ds], sort: "first_seen", dir: "asc" }), { thick: 40 });
    const wk = d.weekly || { labels: [], opened: [], fixed: [] };
    stacked("dw-wk", wk.labels, [{ label: "Opened", data: wk.opened, color: "#e05252" }, { label: "Fixed", data: wk.fixed, color: "#3fa34d" }], (i, ds) => ds === 1 ? link("vulns", { status: "fixed" }) : link("vulns", { status: "all", sort: "first_seen", dir: "desc" }), { unstacked: true, thick: 14 });
  };

  T.risky = (d) => {
    const K = d.kpis || {};
    const g = Object.fromEntries((d.groups || []).map((x) => [x.key, x]));
    const portsOf = (k) => ((g[k] || {}).ports || []).join("|");
    const html = kpiRow([
      KPI("tile-salmon", `Risky services (risk ≥ ${K.risk_min || 80})`, K.risky, link("qservices", { risky: 1 }), `on ${plural(K.risky_hosts || 0, "host")}`),
      KPI("tile-r7dark", "Non-SSH risky services", K.non_ssh, K.non_ssh === K.risky ? link("qservices", { risky: 1 }) : "", "not on port 22"),
      KPI("tile-salmon", "Remote desktop exposed", (g.rdp || {}).n || 0, link("qservices", { port: portsOf("rdp") }), "RDP on 3389"),
      KPI("tile-r7dark", "Databases & caches exposed", ((g.db || {}).n || 0) + ((g.redis || {}).n || 0) + ((g.elastic || {}).n || 0), link("qservices", { port: [portsOf("db"), portsOf("redis"), portsOf("elastic")].filter(Boolean).join("|") }), "SQL, NoSQL, caches, search"),
      KPI("tile-salmon", "Cleartext admin protocols", ((g.telnet || {}).n || 0) + ((g.ftp || {}).n || 0), link("qservices", { port: [portsOf("telnet"), portsOf("ftp")].join("|") }), "Telnet and FTP / TFTP"),
      KPI("tile-slate", "Services on non-standard ports", K.unusual, (d.unusual || []).length === 1 ? link("qservices", { port: d.unusual[0].port, service: d.unusual[0].service }) : "", `${fmt(K.distinct_ports)} distinct open ports`),
    ]);
    const groups = (d.groups || []).filter((x) => x.n).sort((a, b) => b.n - a.n);
    const quiet = (d.groups || []).filter((x) => !x.n);
    const gmax = Math.max(1, ...groups.map((x) => x.n));
    const rbp = d.risky_by_port || [], rTotal = rbp.reduce((a, b) => a + b.n, 0);
    const tp = d.top_ports || [], un = d.unusual || [], uc = d.uncommon_ports || [], asn = d.risky_by_asn || [], th_ = d.top_hosts || [];
    const svcName = (p, s) => (typeof SVCNAME !== "undefined" && SVCNAME[p]) || s || "";
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Exposed services that should not face the internet", sub: "Remote access, file sharing, databases, management planes", href: link("qservices", { port: (d.groups || []).flatMap((x) => x.ports).join("|") }), span: "md:col-span-2 xl:col-span-8", isEmpty: !groups.length, emptyIcon: "shield-check", emptyMsg: "None of the watched risky services is open in this scope.",
        body: table([th("Category"), th("Ports"), th("Services", "text-right"), th("Hosts", "text-right"), th("", "w-[28%]")],
          groups.map((x) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("qservices", { port: x.ports.join("|") })}" class="font-medium text-fg hover:text-accent">${esc(x.label)}</a>`)}${td(`<span class="flex flex-wrap gap-1">${x.by_port.slice(0, 5).map((p) => `<a href="${link("qservices", { port: p.port })}" class="font-mono text-[11px] rounded border border-border bg-surface2 px-1.5 py-0.5 text-fg2 hover:text-accent" title="${fmt(p.n)} services">${p.port}</a>`).join("")}</span>`)}${td(`<span class="font-semibold">${fmt(x.n)}</span>`, "text-right tnum")}${td(fmt(x.hosts), "text-right tnum text-fg2")}${td(`<div class="h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full ${["ssh"].includes(x.key) ? "bg-info" : "bg-crit"}" style="width:${Math.max(2, Math.round(x.n / gmax * 100))}%"></div></div>`)}</tr>`))
          + (quiet.length ? `<div class="text-[11.5px] text-muted mt-2.5">Not seen: ${quiet.map((x) => esc(x.label)).join(" · ")}</div>` : "") })}
      <div class="xl:col-span-4 flex flex-col gap-4 min-w-0">
        ${W({ title: "Risky services by port", sub: `Services with risk ≥ ${K.risk_min || 80}`, href: link("qservices", { risky: 1 }), span: "", isEmpty: !rTotal, emptyIcon: "shield-check", emptyMsg: "No risky services in this scope.",
        body: donutBlock("dw-rport", rbp.map((p, i) => ({ label: `<span class="font-mono">${p.port}</span> <span class="text-muted">${esc(svcName(p.port, p.service))}</span>`, n: p.n, color: PAL[i % PAL.length], href: link("qservices", { port: p.port, risky: 1 }) })), rTotal, "risky") })}
        ${W({ title: "Risky services by ASN", sub: "Which networks carry the risky services", span: "", isEmpty: !asn.length, emptyIcon: "tree-structure",
        body: bars(asn.map((a) => ({ label: `<span class="font-mono">${esc(a.asn)}</span> <span class="text-muted">${esc(a.holder || "")}</span>`, plain: `${a.asn} ${a.holder || ""}`, n: a.n, href: link("qservices", { asn: a.asn, risky: 1 }), color: "bg-crit" }))) })}
      </div>
      ${W({ title: "Top open ports", sub: "Every open service", href: link("qservices"), span: "xl:col-span-4", isEmpty: !tp.length, emptyIcon: "plugs-connected",
        body: bars(tp.slice(0, 10).map((p) => ({ label: `<span class="font-mono">${p.port}/${esc(p.proto || "tcp")}</span> <span class="text-muted">${esc(svcName(p.port, p.service))}</span>`, plain: `${p.port} ${p.service || ""}`, n: p.n, href: link("qservices", { port: p.port }), color: (p.risk || 0) >= 80 ? "bg-crit" : (p.risk || 0) >= 40 ? "bg-warn" : "bg-accent" }))) })}
      <div class="xl:col-span-4 flex flex-col gap-4 min-w-0">
        ${W({ title: "Services on non-standard ports", sub: "A known service where it is not expected", span: "", isEmpty: !un.length, emptyIcon: "check-circle", emptyMsg: "Every recognised service listens on its usual port.",
        body: table([th("Service"), th("Port"), th("Usual"), th("Services", "text-right")],
          un.slice(0, 8).map((u) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("qservices", { port: u.port, service: u.service })}" class="text-fg hover:text-accent">${esc(u.service)}</a>`)}${td(`<span class="font-mono">${u.port}</span>`)}${td(`<span class="font-mono text-muted text-[11.5px]">${esc((u.expected || []).slice(0, 3).join(", "))}</span>`)}${td(fmt(u.n), "text-right tnum font-medium")}</tr>`)) })}
        ${W({ title: "Uncommon open ports", sub: "Ports outside the well-known set", span: "", isEmpty: !uc.length, emptyIcon: "check-circle", emptyMsg: "No open ports outside the well-known set.",
        body: bars(uc.slice(0, 10).map((p) => ({ label: `<span class="font-mono">${p.port}</span> <span class="text-muted">${esc(p.service || "unknown")}</span>`, n: p.n, href: link("qservices", { port: p.port }), color: "bg-warn", right: `${fmt(p.hosts)} hosts` }))) })}
      </div>
      ${W({ title: "Hosts with the most risky services", sub: "Risky ports per host", href: link("qservices", { risky: 1, sort: "ip" }), span: "xl:col-span-4", isEmpty: !th_.length, emptyIcon: "monitor",
        body: table([th("Address"), th("Risky ports"), th("#", "text-right")],
          th_.map((h) => `<tr class="hover:bg-surface2/60">${td(hostA(h.ip) + (h.hostname ? `<div class="text-[11px] text-muted truncate max-w-[180px]">${esc(h.hostname)}</div>` : ""))}${td(`<span class="flex flex-wrap gap-1">${(h.ports || []).map((p) => `<span class="font-mono text-[11px] rounded bg-crit/10 text-crit px-1.5 py-0.5">${p}</span>`).join("")}</span>`)}${td(fmt(h.n), "text-right tnum font-semibold")}</tr>`)) })}
      ${W({ title: "Risky services trend", sub: "Risky services by first-seen date (30 days)", href: link("qservices", { risky: 1, sort: "first_seen", dir: "desc" }), span: "md:col-span-2 xl:col-span-12", isEmpty: !((d.trend || {}).values || []).some((x) => x),
        body: canvas("dw-rtrend", 180) })}
    </div>`;
  };
  T.risky.after = (d) => {
    const rbp = d.risky_by_port || [];
    donut("dw-rport", rbp.map((p) => String(p.port)), rbp.map((p) => p.n), rbp.map((p, i) => PAL[i % PAL.length]), rbp.map((p) => link("qservices", { port: p.port, risky: 1 })), "services");
    line("dw-rtrend", d.trend, "#e05252");
  };

  T.apps = (d) => {
    const K = d.kpis || {};
    const wx = (o) => link("webexposure", o);
    const html = kpiRow([
      KPI("tile-r7blue", "Web services", K.web, wx(), `on ${plural(K.hosts || 0, "host")}`),
      KPI("tile-slate", "HTTPS", K.web ? `${pct(K.https, K.web)}%` : "—", wx({ scheme: "https" }), `${fmt(K.https)} of ${fmt(K.web)}`),
      KPI("tile-salmon", "Login & admin panels", K.panels, wx({ panel: 1 }), "sign-in or console pages"),
      KPI("tile-salmon", "Cleartext HTTP", K.cleartext, wx({ cleartext: 1 }), "2xx answers on http://"),
      KPI("tile-r7dark", "Missing CSP", K.missing_csp, wx({ header: "content-security-policy" }), "Content-Security-Policy"),
      KPI("tile-r7dark", "TLS grade F", K.grade_f, wx({ grade: "F" }), "expired, self-signed, broken"),
    ]);
    const techs = d.technologies || [], soft = d.software || [], srv = d.servers || [], panels = d.panels || [];
    const hdr = d.missing_headers || [], grades = d.tls_grades || [], st = d.status_classes || [], prov = d.providers || [];
    const tmax = Math.max(1, ...techs.map((t) => t.n));
    const vchips = (vs, hrefFn) => vs.length ? `<span class="flex flex-wrap gap-1">${vs.map((x) => `<a ${hrefFn ? `href="${hrefFn(x)}"` : ""} class="inline-flex items-center gap-1 rounded border border-border bg-surface2 px-1.5 py-0.5 text-[11px] text-fg2 ${hrefFn ? "hover:text-accent" : ""}"><span class="font-mono">${esc(x.v)}</span><span class="text-muted tnum">${fmt(x.n)}</span></a>`).join("")}</span>` : `<span class="text-[11.5px] text-muted">no version</span>`;
    const GC = { A: "bg-good", B: "bg-info", C: "bg-warn", D: "bg-serious", E: "bg-serious", F: "bg-crit", T: "bg-crit" };
    const stTotal = st.reduce((a, b) => a + b.n, 0);
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Web technologies & versions", sub: "Fingerprinted frameworks, CMS and libraries", href: "#technologies", hrefLabel: "Technologies", span: "md:col-span-2 xl:col-span-8", isEmpty: !techs.length, emptyIcon: "stack", emptyMsg: "No technologies fingerprinted yet — run an active scan.",
        body: table([th("Technology"), th("Versions seen"), th("Services", "text-right"), th("", "w-[22%]")],
          techs.map((t) => `<tr class="hover:bg-surface2/60">${td(`<a href="${wx({ tech: t.name })}" class="font-medium text-fg hover:text-accent inline-flex items-center gap-1.5">${typeof brandIcon === "function" ? brandIcon(t.name, 14) : ""}${esc(t.name)}</a>`)}${td(vchips(t.versions || []))}${td(fmt(t.n), "text-right tnum font-medium")}${td(`<div class="h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent" style="width:${Math.max(2, Math.round(t.n / tmax * 100))}%"></div></div>`)}</tr>`)) })}
      <div class="xl:col-span-4 flex flex-col gap-4 min-w-0">
        ${W({ title: "Server headers", sub: "HTTP Server banner product", href: wx(), span: "", isEmpty: !srv.length, emptyIcon: "hard-drives", emptyMsg: "No Server headers captured yet.",
        body: bars(srv.map((s) => ({ label: esc(s.name), n: s.n, href: wx({ server: s.name }), color: "bg-accent", right: `${pct(s.n, K.web)}%` }))) })}
        ${W({ title: "Hosting networks", sub: "Web services per ASN", span: "", isEmpty: !prov.length, emptyIcon: "tree-structure",
        body: bars(prov.map((p) => ({ label: `<span class="font-mono">${esc(p.asn)}</span> <span class="text-muted">${esc(p.holder || "")}</span>`, plain: `${p.asn} ${p.holder || ""}`, n: p.n, href: link("webexposure", { asn: p.asn }), color: "bg-info" }))) })}
      </div>
      ${W({ title: "Software versions on every service", sub: "Product and version from service detection — spot outdated builds", href: link("qservices"), span: "md:col-span-2 xl:col-span-8", isEmpty: !soft.length, emptyIcon: "package", emptyMsg: "No product versions detected yet.",
        body: table([th("Product"), th("Versions"), th("Web", "text-right"), th("Services", "text-right")],
          soft.map((s) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("qservices", { product: s.product })}" class="font-medium text-fg hover:text-accent">${esc(s.product)}</a>`)}${td(vchips(s.versions || [], (x) => link("qservices", { product: s.product, q: x.v })))}${td(s.web ? fmt(s.web) : `<span class="text-muted">—</span>`, "text-right tnum text-fg2")}${td(fmt(s.n), "text-right tnum font-medium")}</tr>`)) })}
      <div class="xl:col-span-4 flex flex-col gap-4 min-w-0">
        ${W({ title: "Login & admin panels", sub: "Page titles of sign-in pages and consoles", href: wx({ panel: 1 }), span: "", isEmpty: !panels.length, emptyIcon: "sign-in", emptyMsg: "No login or admin pages found.",
        body: bars(panels.map((p) => ({ label: esc(p.title), plain: p.title, n: p.n, href: wx({ title: p.title }), color: "bg-crit", right: `${fmt(p.hosts)} hosts` }))) })}
        ${W({ title: "Missing security headers", sub: "Share of web services without the header", href: wx(), span: "", isEmpty: !hdr.length, emptyIcon: "shield-check", emptyMsg: "No missing headers recorded.",
        body: bars(hdr.map((h) => ({ label: esc(h.header), n: h.n, href: wx(h.key === "strict-transport-security" ? { header: h.key, scheme: "https" } : { header: h.key }), color: "bg-warn", right: `of ${fmt(h.of)}` }))) })}
        ${W({ title: "TLS grades", sub: "HTTPS services by grade", href: wx({ scheme: "https" }), span: "", isEmpty: !grades.length, emptyIcon: "lock-simple", emptyMsg: "No HTTPS services graded yet.",
        body: bars(grades.map((g) => ({ label: `Grade ${esc(g.grade)}`, n: g.n, href: wx({ grade: g.grade }), color: GC[g.grade] || "bg-borderStrong" }))) })}
        ${W({ title: "HTTP status", sub: "Response classes", href: wx(), span: "", isEmpty: !stTotal, emptyIcon: "globe",
        body: bars(st.map((s) => ({ label: esc(s.key === "none" ? "No answer" : s.key.toUpperCase()), n: s.n, href: s.key === "none" ? wx({ status: "none" }) : wx({ status: s.key }), color: { "2xx": "bg-good", "3xx": "bg-info", "4xx": "bg-warn", "5xx": "bg-crit" }[s.key] || "bg-borderStrong", right: `${pct(s.n, stTotal)}%` }))) })}
      </div>
    </div>`;
  };

  T.certs = (d) => {
    const K = d.kpis || {};
    const cl = (o) => link("certificates", o);
    const html = kpiRow([
      KPI("tile-r7blue", "Certificates", K.certs, cl(), K.intercepted ? `${fmt(K.intercepted)} re-signed by a proxy left out` : "on open TLS ports"),
      KPI("tile-r7dark", "Expired", K.expired, cl({ bucket: "expired" }), "past their expiry date"),
      KPI("tile-salmon", "Expiring ≤ 30 days", K.expiring_30, cl({ bucket: "soon" }), "renew before they lapse"),
      KPI("tile-salmon", "Self-signed", K.self_signed, cl({ self_signed: 1 }), "not trusted by browsers"),
      KPI("tile-slate", "Weak protocol", K.weak, cl({ weak: 1 }), "TLS 1.0 / 1.1 or SSL"),
      KPI("tile-slate", "Host names", K.hostnames, "#domains", `in ${plural(K.domains || 0, "registered domain")}`),
    ]);
    const b = d.buckets || [], bTotal = b.reduce((a, x) => a + x.n, 0);
    const BC = { expired: "bg-crit", d7: "bg-serious", d30: "bg-warn", d90: "bg-info", later: "bg-good", unknown: "bg-borderStrong" };
    const iss = d.issuers || [], issTotal = iss.reduce((a, x) => a + x.n, 0);
    const gr = d.grades || [], soon = d.soonest || [], sh = d.shared || [], doms = d.domains || [], pr = d.protocols || [], ks = d.key_sizes || [];
    const GC = { A: "bg-good", B: "bg-info", C: "bg-warn", F: "bg-crit" };
    const days = (x) => x < 0 ? `<span class="text-crit font-semibold">expired ${fmt(-x)} d ago</span>` : `<span class="${x <= 7 ? "text-serious font-semibold" : x <= 30 ? "text-warn font-semibold" : "text-fg2"}">${fmt(x)} d</span>`;
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Expiry timeline", sub: "Certificates by days until expiry", href: cl(), span: "xl:col-span-4", isEmpty: !bTotal, emptyIcon: "certificate", emptyMsg: "No certificates read yet — run a scan with TLS checks.",
        body: `<div class="flex h-3 w-full rounded-full overflow-hidden bg-surface2 gap-px mb-3">${b.filter((x) => x.n).map((x) => `<a href="${cl({ bucket: x.key })}" class="${BC[x.key] || "bg-borderStrong"}" style="width:${pct(x.n, bTotal)}%" title="${esc(x.label)}: ${fmt(x.n)}"></a>`).join("")}</div>`
          + bars(b.map((x) => ({ label: esc(x.label), n: x.n, href: cl({ bucket: x.key }), color: BC[x.key], right: `${pct(x.n, bTotal)}%` }))) })}
      ${W({ title: "Issuers", sub: `${fmt(d.issuer_total || 0)} certificate authorities`, href: cl(), span: "xl:col-span-4", isEmpty: !issTotal, emptyIcon: "seal-check",
        body: donutBlock("dw-iss", iss.slice(0, 7).map((x, i) => ({ label: esc(x.name), n: x.n, color: x.name === "Self-signed" ? "#e05252" : PAL[i % PAL.length], href: cl({ issuer: x.name }) })), issTotal, "certificates") })}
      ${W({ title: "TLS grades", sub: "Grade of the TLS configuration", href: cl(), span: "md:col-span-2 xl:col-span-4", isEmpty: !gr.length, emptyIcon: "lock-simple",
        body: bars(gr.map((g) => ({ label: g.grade === "—" ? "Not graded" : `Grade ${esc(g.grade)}`, n: g.n, href: g.grade === "—" ? "" : cl({ grade: g.grade }), color: GC[g.grade] || "bg-borderStrong" })))
          + (pr.length ? `<div class="mt-3 pt-3 border-t border-border"><div class="text-[11.5px] text-muted mb-1.5">Protocols offered · key sizes</div><div class="flex flex-wrap gap-1.5">${pr.map((p) => `<a href="${/1\.[01]|ssl/i.test(p.key) ? cl({ weak: 1 }) : cl()}" class="inline-flex items-center gap-1 rounded-md border border-border px-1.5 py-0.5 text-[11.5px] ${/1\.[01]|ssl/i.test(p.key) ? "text-crit border-crit/30 bg-crit/5" : "text-fg2"}">${esc(p.key)} <b class="tnum">${fmt(p.n)}</b></a>`).join("")}${ks.map((k) => `<span class="inline-flex items-center gap-1 rounded-md border border-border px-1.5 py-0.5 text-[11.5px] text-fg2">${esc(k.key)} <b class="tnum">${fmt(k.n)}</b></span>`).join("")}</div></div>` : "") })}
      ${W({ title: "Expiring next", sub: "Valid certificates closest to expiry (expired ones are counted above)", href: cl({ bucket: "soon" }), span: "md:col-span-2 xl:col-span-7", isEmpty: !soon.length, emptyIcon: "calendar-check", emptyMsg: "No valid certificate with a known expiry date.",
        body: table([th("Common name"), th("Endpoint"), th("Issuer"), th("Expires", "text-right")],
          soon.map((c) => `<tr class="hover:bg-surface2/60">${td(`<a href="${cl({ q: c.key })}" class="block truncate max-w-[240px] text-fg hover:text-accent" title="${esc(c.cn)}">${esc(c.cn)}</a>`)}${td(hostA(c.ip, `<span class="text-muted text-[12px]">:${c.port}</span>`), "whitespace-nowrap")}${td(`<span class="block truncate max-w-[200px] ${c.self_signed ? "text-crit" : "text-fg2"}">${esc(c.issuer)}</span>`)}${td(days(c.days), "text-right tnum whitespace-nowrap")}</tr>`)) })}
      ${W({ title: "Certificates shared across endpoints", sub: "Same issuer and serial on several addresses", href: cl({ shared: 1 }), span: "md:col-span-2 xl:col-span-5", isEmpty: !sh.length, emptyIcon: "copy", emptyMsg: "No certificate is reused across endpoints.",
        body: table([th("Common name"), th("Issuer"), th("Endpoints", "text-right")],
          sh.map((s) => `<tr class="hover:bg-surface2/60">${td(`<a href="${cl({ serial: s.serial })}" class="block truncate max-w-[220px] text-fg hover:text-accent font-mono text-[12px]" title="serial ${esc(s.serial)}">${esc(s.cn)}</a>`)}${td(`<span class="block truncate max-w-[180px] text-fg2">${esc(s.issuer)}</span>`)}${td(`<span class="font-semibold">${fmt(s.n)}</span> <span class="text-muted">on ${fmt(s.hosts)} hosts</span>`, "text-right tnum whitespace-nowrap")}</tr>`)) })}
      ${W({ title: "Domains", sub: "Registered domains from seeds, host names, sub-domains and certificate names", href: "#domains", span: "md:col-span-2 xl:col-span-12", isEmpty: !doms.length, emptyIcon: "globe-hemisphere-west", emptyMsg: "No domain names yet — add a domain seed or run a scan that reads host names.",
        body: table([th("Domain"), th("Names", "text-right"), th("Addresses with a host name here", "text-right"), th("On certificates", "text-right"), th("Discovered sub-domains", "text-right"), th("Seed", "text-right")],
          doms.map((x) => `<tr class="hover:bg-surface2/60">${td(`<a href="${link("qips", { domain: x.domain })}" class="font-medium text-fg hover:text-accent">${esc(x.domain)}</a>`)}${td(fmt(x.names), "text-right tnum font-medium")}${td(`<a href="${link("qips", { domain: x.domain })}" class="hover:text-accent">${fmt(x.hosts)}</a>`, "text-right tnum")}${td(fmt(x.cert_names), "text-right tnum text-fg2")}${td(fmt(x.subdomains), "text-right tnum text-fg2")}${td(x.seed ? `<span class="text-good">${ph("check-circle", "text-[14px]")}</span>` : `<span class="text-muted">—</span>`, "text-right")}</tr>`))
          + (d.domain_total > doms.length ? `<div class="text-[11.5px] text-muted mt-2">Showing ${fmt(doms.length)} of ${fmt(d.domain_total)} domains.</div>` : "") })}
    </div>`;
  };
  T.certs.after = (d) => {
    const iss = (d.issuers || []).slice(0, 7);
    donut("dw-iss", iss.map((x) => x.name), iss.map((x) => x.n), iss.map((x, i) => x.name === "Self-signed" ? "#e05252" : PAL[i % PAL.length]), iss.map((x) => link("certificates", { issuer: x.name })), "certificates");
  };

  const FAMS = (d) => (d.families || []);
  T.changes = (d) => {
    const K = d.kpis || {};
    const fl = Object.fromEntries(FAMS(d).map((f) => [f.key, f.label]));
    // each tile opens the change log filtered to its own kinds (they used to open #events, #qips?new30 or
    // #qservices?new: lists of 403, 385 or 3,935 rows behind tiles of 6, 21 or 35)
    const famKinds = Object.fromEntries(FAMS(d).map((f) => [f.key, f.kinds || []]));
    const ch = (fam) => (famKinds[fam] || []).length ? "#changes?" + qs(Object.assign({ kind: famKinds[fam].join("|") }, SCOPE.target && !SCOPE.asn && !SCOPE.country ? { target: SCOPE.target } : {})) : "";
    const html = kpiRow([
      KPI("tile-r7blue", "New hosts", K.hosts_new, ch("hosts_new"), "first seen or back online"),
      KPI("tile-slate", "Hosts gone", K.hosts_down, ch("hosts_down"), "stopped answering"),
      KPI("tile-r7blue", "New ports", K.ports_new, ch("ports_new"), "opened on a known host"),
      KPI("tile-slate", "Closed ports", K.ports_closed, ch("ports_closed"), "no longer answering"),
      KPI("tile-salmon", "New findings", K.findings_new, ch("findings_new"), `${fmt(K.findings_fixed)} fixed`),
      KPI("tile-r7dark", "Certificate changes", K.certs, ch("certs"), `${fmt(K.open)} of ${fmt(K.total)} changes open`),
    ]);
    const scans = d.scans || [], recent = d.recent || [], hosts = d.top_hosts || [], L = d.latest;
    const daily = d.daily || { labels: [], series: {} };
    const dTotal = Object.values(daily.series || {}).reduce((a, s) => a + s.reduce((x, y) => x + y, 0), 0);
    const usedFams = FAMS(d).filter((f) => scans.some((s) => (s.changes || {})[f.key]) || (daily.series[f.key] || []).some((x) => x));
    const fbadge = (k) => `<span class="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 text-[11px] font-medium bg-surface2 text-fg2 whitespace-nowrap"><span class="size-2 rounded-full" style="background:${FAMC[k] || "#8a94a6"}"></span>${esc(fl[k] || k)}</span>`;
    const dur = (s) => s == null ? "—" : s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} m` : s >= 60 ? `${Math.round(s / 60)} min` : `${s} s`;
    return html + `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">
      ${W({ title: "Changes per scan", sub: "What each scan found different from the one before", href: "#dashboard", hrefLabel: "Scan Console", span: "md:col-span-2 xl:col-span-8", isEmpty: !scans.some((s) => s.total_changes), emptyIcon: "git-diff", emptyMsg: "No scan has recorded a change yet — changes appear from the second scan of a seed.",
        body: canvas("dw-cscan", 240) + legend(usedFams.map((f) => [FAMC[f.key], esc(f.label)])) })}
      ${W({ title: L ? `Latest finished scan · #${L.scan}` : "Latest finished scan", sub: L ? `${dshort(L.started_at)} · ${fmt(L.total)} changes` : "", href: L ? `#scanrun?scan=${L.scan}` : "", hrefLabel: "Run details", span: "xl:col-span-4", isEmpty: !L, emptyIcon: "broadcast", emptyMsg: "No scan has finished yet.",
        body: L ? `<div class="space-y-1">${FAMS(d).map((f) => `<div class="flex items-center justify-between gap-3 text-[12.5px] px-1 py-1 rounded-md"><span class="inline-flex items-center gap-2 text-fg2"><span class="size-2 rounded-full" style="background:${FAMC[f.key]}"></span>${esc(f.label)}</span><span class="tnum font-medium ${(L.changes || {})[f.key] ? "text-fg" : "text-muted"}">${fmt((L.changes || {})[f.key] || 0)}</span></div>`).join("")}</div>
          <div class="mt-3 pt-3 border-t border-border text-[11.5px] text-muted">Started ${esc(rel(L.started_at))} · finished ${esc(rel(L.finished_at))}</div>` : "" })}
      ${W({ title: "Changes per day", sub: "Last 30 days, by kind", href: "#events", span: "md:col-span-2 xl:col-span-8", isEmpty: !dTotal, emptyIcon: "calendar-blank", emptyMsg: "No changes in the last 30 days.",
        body: canvas("dw-cday", 220) })}
      ${W({ title: "Most-changed hosts", sub: "Changes in the last 30 days", span: "xl:col-span-4", isEmpty: !hosts.length, emptyIcon: "monitor",
        body: bars(hosts.map((h) => ({ label: `<span class="font-mono">${esc(h.ip)}</span>${h.hostname ? ` <span class="text-muted">${esc(h.hostname)}</span>` : ""}`, plain: h.ip, n: h.n, href: link("qips", { q: h.ip }), color: "bg-accent" }))) })}
      ${W({ title: "Scan history", sub: "Recent scans with what they found", href: "#dashboard", hrefLabel: "Scan Console", span: "md:col-span-2 xl:col-span-12", isEmpty: !scans.length, emptyIcon: "broadcast", emptyMsg: "No scans yet.",
        body: table([th("Scan"), th("Seed"), th("Started"), th("Duration"), th("Status"), th("Hosts up", "text-right"), th("Ports", "text-right"), th("Findings", "text-right"), th("Changes", "text-right")],
          scans.slice().reverse().map((s) => `<tr class="hover:bg-surface2/60">${td(`<a href="#scanrun?scan=${s.id}" class="font-medium text-accent hover:underline">#${s.id}</a> <span class="text-muted text-[11.5px]">${esc(s.kind || "")}${s.profile ? " · " + esc(s.profile) : ""}</span>`, "whitespace-nowrap")}${td(esc(s.seed || "All seeds"), "text-fg2")}${td(`<span title="${esc(s.started_at || "")}">${dshort(s.started_at)} · ${esc(rel(s.started_at))}</span>`, "text-fg2 whitespace-nowrap")}${td(dur(s.duration_s), "text-fg2 whitespace-nowrap")}${td(`<span class="inline-flex items-center gap-1 text-[12px] ${s.status === "ok" ? "text-good" : s.status === "error" ? "text-crit" : "text-fg2"}">${ph(s.status === "ok" ? "check-circle" : s.status === "error" ? "x-circle" : "circle-notch", "text-[13px]")}${esc(s.status === "ok" ? "Finished" : s.status === "error" ? "Failed" : s.status || "—")}</span>`)}${td(fmt(s.ips_up), "text-right tnum")}${td(fmt(s.ports_found), "text-right tnum")}${td(fmt(s.vulns_found), "text-right tnum")}${td(`<span class="font-semibold">${fmt(s.total_changes)}</span>`, "text-right tnum")}</tr>`)) })}
      ${W({ title: "Logbook", sub: "Most recent changes across the surface", href: "#events", hrefLabel: "All events", span: "md:col-span-2 xl:col-span-12", isEmpty: !recent.length, emptyIcon: "notebook", emptyMsg: "No changes recorded yet.",
        body: table([th("When"), th("Change"), th("Asset"), th("Detail"), th("Severity"), th("Scan", "text-right")],
          recent.map((c) => `<tr class="hover:bg-surface2/60 ${c.acknowledged ? "opacity-60" : ""}">${td(`<span title="${esc(c.at || "")}">${esc(rel(c.at))}</span>`, "text-fg2 whitespace-nowrap")}${td(fbadge(c.family))}${td(c.ip ? hostA(c.ip, c.port ? `<span class="text-muted text-[12px]">:${c.port}</span>` : "") : "—", "whitespace-nowrap")}${td(`<span class="block truncate max-w-[420px] text-fg2" title="${esc(c.detail || "")}">${esc(c.detail || c.kind || "")}</span>`)}${td(sevPill(c.severity || "info"))}${td(c.scan_id ? `<a href="#scanrun?scan=${c.scan_id}" class="text-accent hover:underline">#${c.scan_id}</a>` : "—", "text-right")}</tr>`)) })}
    </div>`;
  };
  T.changes.after = (d) => {
    const scans = (d.scans || []);
    const fams = FAMS(d).filter((f) => scans.some((s) => (s.changes || {})[f.key]));
    stacked("dw-cscan", scans.map((s) => `#${s.id} · ${dshort(s.started_at)}`), fams.map((f) => ({ label: f.label, data: scans.map((s) => (s.changes || {})[f.key] || 0), color: FAMC[f.key] })),
      (i) => `#scanrun?scan=${scans[i].id}`, { thick: 46 });
    const daily = d.daily || { labels: [], series: {} };
    const dfams = FAMS(d).filter((f) => (daily.series[f.key] || []).some((x) => x));
    stacked("dw-cday", daily.labels, dfams.map((f) => ({ label: f.label, data: daily.series[f.key], color: FAMC[f.key] })), () => "#events", { thick: 18 });
  };

  /* ---------------------------------------------------------------- page */
  const skeletonGrid = () => `<div class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">${Array.from({ length: 6 }, () => `<div class="card h-[112px] animate-pulse bg-surface2/60"></div>`).join("")}</div>
    <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-4 mt-4">${[4, 4, 4, 8, 4].map((n) => `<div class="card h-[260px] animate-pulse bg-surface2/60 xl:col-span-${n}"></div>`).join("")}</div>`;

  function scopeBar(o) {
    const opt = (list, val, fmtL) => list.map((x) => `<option value="${esc(String(x.value != null ? x.value : x.id))}" ${String(x.value != null ? x.value : x.id) === String(val || "") ? "selected" : ""}>${esc(fmtL(x))}</option>`).join("");
    const chipOn = Object.keys(SCOPE).length;
    return `<div class="flex flex-wrap items-center gap-2">
      <span class="text-[12px] text-muted inline-flex items-center gap-1">${ph("funnel-simple", "text-[13px]")}Scope</span>
      <select data-dscope="target" aria-label="Seed" class="h-8 rounded-[10px] border border-border bg-surface px-2.5 text-[12.5px] max-w-[200px]"><option value="">All seeds</option>${opt(o.seeds || [], SCOPE.target, (x) => `${x.label} (${fmt(x.n)})`)}</select>
      <select data-dscope="asn" aria-label="ASN" class="h-8 rounded-[10px] border border-border bg-surface px-2.5 text-[12.5px] max-w-[240px]"><option value="">All ASNs</option>${opt(o.asns || [], SCOPE.asn, (x) => `${x.value}${x.label ? " · " + x.label : ""} (${fmt(x.n)})`)}</select>
      <select data-dscope="country" aria-label="Country" class="h-8 rounded-[10px] border border-border bg-surface px-2.5 text-[12.5px] max-w-[160px]"><option value="">All countries</option>${opt(o.countries || [], SCOPE.country, (x) => `${x.value} (${fmt(x.n)})`)}</select>
      ${chipOn ? `<button type="button" data-dscope-clear class="h-8 px-2 text-[12px] text-accent font-medium hover:underline">Clear scope</button>` : ""}</div>`;
  }

  async function dashboardsView(v) {
    const rq = state.routeQuery || {};
    const tab = TABS.some((t) => t[0] === rq.tab) ? rq.tab : (state.dashTab && TABS.some((t) => t[0] === state.dashTab) ? state.dashTab : "summary");
    state.dashTab = tab;
    SCOPE = Object.fromEntries(["target", "asn", "country"].filter((k) => rq[k]).map((k) => [k, rq[k]]));
    const sub = $("#page-sub"); if (sub) sub.textContent = "";
    const hashFor = (t, scope) => "#dashboards?" + qs(Object.assign({ tab: t }, scope));
    v.innerHTML = `<div class="anim">
      <div class="flex flex-wrap items-end justify-between gap-3">
        <div class="min-w-0"><h2 class="text-[22px] font-semibold leading-[1.2] tracking-[-0.02em] text-fg">External Attack Surface Insights</h2>
          <p class="hidden sm:block text-[13px] text-muted mt-1 max-w-[100ch]">Live widgets over every seed, address, service, finding and certificate. Each number opens the list behind it, with the same scope.</p></div>
        <div class="flex items-center gap-2 text-[12px] text-muted"><span id="dw-meta"></span>
          <button type="button" id="dw-refresh" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("arrows-clockwise", "text-[13px]")}Refresh</button></div></div>
      <div class="mt-3 border-b border-border overflow-x-auto"><nav class="flex min-w-max" role="tablist" aria-label="Dashboard tabs">${TABS.map(([k, l, ic]) => `<a role="tab" aria-selected="${k === tab}" href="${hashFor(k, SCOPE)}" class="r7tab ${k === tab ? "on" : ""} inline-flex items-center gap-1.5 !text-[14px] !mr-7">${ph(ic, "text-[15px]")}${l}</a>`).join("")}</nav></div>
      <div id="dw-scope" class="mt-3 min-h-[32px]"></div>
      <div id="dw-body" class="mt-3">${skeletonGrid()}</div></div>`;
    if (tab === "mine") { $("#dw-scope", v).remove(); if (window.aetherMyDashboard) window.aetherMyDashboard($("#dw-body", v)); return; }
    let d;
    try { d = await api(`/dashboards/tabs/${tab}?${qs(SCOPE)}`); }
    catch (e) { if (!viewStale(v)) $("#dw-body", v).innerHTML = `<div class="card p-8 text-center text-[13px] text-crit">${esc(e.message || "The dashboard could not load.")}</div>`; return; }
    if (viewStale(v)) return;
    window.__seedLabels = Object.fromEntries(((d.options || {}).seeds || []).map((s) => [String(s.id), s.label]));
    $("#dw-scope", v).innerHTML = scopeBar(d.options || {});
    const ls = d.last_scan;
    $("#dw-meta", v).innerHTML = `Updated ${esc(rel(d.generated_at))}${ls ? ` · last scan <a href="#scanrun?scan=${ls.id}" class="text-accent hover:underline">#${ls.id}</a> ${esc(rel(ls.started_at))}` : ""}`;
    $("#dw-body", v).innerHTML = T[tab](d);
    try { if (T[tab].after) T[tab].after(d); } catch (e) { /* a chart must never take the page down */ console.warn("dashboard chart", e); }
    v.querySelectorAll("[data-dscope]").forEach((s) => s.onchange = () => {
      const next = Object.assign({}, SCOPE); if (s.value) next[s.dataset.dscope] = s.value; else delete next[s.dataset.dscope];
      location.hash = hashFor(tab, next).slice(1);
    });
    const clr = v.querySelector("[data-dscope-clear]"); if (clr) clr.onclick = () => { location.hash = hashFor(tab, {}).slice(1); };
    $("#dw-refresh", v).onclick = () => render();
  }

  VIEWS.dashboards = dashboardsView;
  try { if (state.route === "dashboards" && document.getElementById("view")) render(); } catch (e) { /* first paint only */ }
})();
