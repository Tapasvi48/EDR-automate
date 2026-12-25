/* risks.js — Risk → Risks (loads after app.js and explorer.js).

   Findings and exposures grouped by risk type instead of one row per host: one row per CVE / check id, plus exposure
   risks the console derives from its inventory (risky services on open ports, certificate and TLS problems, web
   headers and panels, dangling sub-domains). Backend: GET /api/easm/risks and GET /api/easm/risks/{key}/assets
   (easm/ui_risks.py). Every filter lives in the URL (#risks?severity=critical|high&category=service&open=svc:rdp…),
   rows expand in place to their affected assets, and finding-based risks can be triaged in bulk by an admin through the
   existing POST /api/easm/vulns/bulk. */
(function () {
  "use strict";

  const SEVS = [
    ["critical", "Critical", "bg-crit", "text-crit"],
    ["high", "High", "bg-serious", "text-serious"],
    ["medium", "Medium", "bg-warn", "text-warn"],
    ["low", "Low", "bg-info", "text-info"],
    ["info", "Info", "bg-muted", "text-muted"],
  ];
  const SEVL = Object.fromEntries(SEVS.map((s) => [s[0], s]));
  const CAT_ICON = { vulnerability: "bug", misconfiguration: "wrench", service: "plugs-connected", certificate: "certificate",
    tls: "lock-simple-open", web: "globe", dns: "link-break" };
  const STATUSES = [["open", "Open"], ["in-progress", "In progress"], ["accepted", "Accepted"], ["fixed", "Fixed"], ["all", "All"]];
  const KINDS = [["", "All"], ["finding", "Findings"], ["exposure", "Exposures"]];
  const ASTAT = [["open", "Open"], ["accepted", "Accepted"], ["fixed", "Fixed"], ["all", "All"]];
  const STATUS_PILL = { open: ["Open", "bg-crit/10 text-crit"], in_progress: ["In progress", "bg-info/10 text-info"],
    accepted: ["Accepted", "bg-surface2 text-fg2"], fixed: ["Fixed", "bg-good/10 text-good"] };
  const LIST_KEYS = ["severity", "category"];
  const FLAG_KEYS = ["kev", "new", "overdue"];
  const n0 = (x) => Number(x) || 0;
  const pct = (n, t) => (t ? Math.round((n / t) * 1000) / 10 : 0);
  const isAdmin = () => typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
  const qs = (o) => (window.EX ? EX.qs(o) : new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && !(Array.isArray(v) && !v.length)).map(([k, v]) => [k, Array.isArray(v) ? v.join("|") : v])).toString());
  const list = (v) => String(v || "").split("|").map((x) => x.trim()).filter(Boolean);
  const epssTxt = (e) => (e == null || e === "" ? "—" : `${Math.round(Number(e) * 1000) / 10}%`);

  /* where each risk type is listed in full elsewhere in the console */
  function deepLink(r) {
    const k = r.key;
    if (r.kind === "finding") {
      const vid = r.vuln_id || "";
      return [/^CVE-\d{4}-\d+$/i.test(vid) ? `#vulns?cve_id=${encodeURIComponent(vid)}` : `#vulns?q=${encodeURIComponent(vid)}`, "Open in Vulnerabilities", "warning"];
    }
    if (k.startsWith("svc:")) return [`#qservices?port=${encodeURIComponent((r.ports || []).join("|"))}`, "Open in Network Services", "plugs-connected"];
    const certs = { "cert:expired": "bucket=expired", "cert:expiring": "bucket=d7|d30", "cert:self_signed": "self_signed=1", "tls:weak_protocol": "weak=1", "tls:grade_f": "grade=F" };
    if (k.startsWith("cert:") || k.startsWith("tls:")) return [`#certificates${certs[k] ? "?" + certs[k] : ""}`, "Open in Certificates", "certificate"];
    if (k.startsWith("web:")) {
      const web = { "web:panel": "panel=1", "web:cleartext_login": "panel=1&scheme=http", "web:cleartext": "cleartext=1" };
      const q = k.startsWith("web:hdr:") ? `header=${encodeURIComponent(k.slice(8))}` : web[k];
      return [`#webexposure${q ? "?" + q : ""}`, "Open in Web exposure", "globe"];
    }
    if (k.startsWith("dns:")) return ["#takeover", "Open in Takeover Risk", "link-break"];
    return null;
  }

  const sevDot = (s) => `<span class="inline-block size-2 rounded-full shrink-0 ${(SEVL[s] || SEVL.info)[2]}"></span>`;
  const tag = (txt, cls, title) => `<span class="inline-flex items-center rounded px-1.5 py-px text-[10.5px] font-semibold uppercase tracking-wide leading-[1.35] ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(txt)}</span>`;

  function kpi({ icon, tone, label, value, sub, attrs, on, cls = "" }) {
    return `<button type="button" ${attrs || ""} aria-pressed="${!!on}" class="${cls} card text-left px-4 py-3.5 min-w-0 w-full transition-colors hover:border-borderStrong ${on ? "ring-2 ring-accent/40 border-accent/50" : ""} ${attrs ? "" : "cursor-default"}">
        <div class="flex items-center gap-2 text-[12px] text-muted"><span class="${tone}">${ph(icon, "text-[15px]")}</span><span class="truncate">${esc(label)}</span></div>
        <div class="mt-1.5 text-[24px] leading-none font-semibold tnum ${tone === "text-muted" ? "text-fg" : tone}">${fmt(value)}</div>
        <div class="text-[11.5px] text-muted mt-1.5 truncate">${sub || "&nbsp;"}</div></button>`;
  }

  async function risksView(v) {
    const rq = state.routeQuery || {};
    const F = {
      q: rq.q || "", status: STATUSES.some((s) => s[0] === rq.status) ? rq.status : "open", kind: ["finding", "exposure"].includes(rq.kind) ? rq.kind : "",
      target: /^\d+$/.test(rq.target || "") ? rq.target : "", severity: list(rq.severity), category: list(rq.category),
      sort: rq.sort || "", dir: rq.dir === "asc" ? "asc" : rq.dir === "desc" ? "desc" : "",
      kev: rq.kev === "1", new: rq.new === "1", overdue: rq.overdue === "1",
    };
    const open = new Set(list(rq.open));
    const AS = {};          // per expanded risk: asset list state
    let D = null, seq = 0, timer = null;

    const params = () => ({ q: F.q, status: F.status === "open" ? "" : F.status, kind: F.kind, target: F.target, severity: F.severity,
      category: F.category, sort: F.sort, dir: F.sort ? F.dir : "", kev: F.kev, new: F.new, overdue: F.overdue });
    const syncUrl = (push) => {
      const o = { ...params(), open: [...open] };
      if (window.EX) EX.setUrl("risks", o, push);
      else history.replaceState(null, "", "#risks" + (qs(o) ? "?" + qs(o) : ""));
    };

    v.innerHTML = `<div class="space-y-4 anim">
      <div id="rk-kpis" class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">${Array.from({ length: 5 }, () => `<div class="skel h-[92px]"></div>`).join("")}</div>
      <div id="rk-sum" class="grid grid-cols-1 lg:grid-cols-5 gap-3"><div class="skel h-[150px] lg:col-span-3"></div><div class="skel h-[150px] lg:col-span-2"></div></div>
      <div class="card px-3 py-2.5"><div class="flex flex-wrap items-center gap-2">
        <div class="relative flex-1 min-w-[200px] max-w-[380px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="rk-q" value="${esc(F.q)}" placeholder="Search risks, CVE ids, ports" aria-label="Search risks" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-borderStrong"/></div>
        <div id="rk-status" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5 overflow-x-auto max-w-full" role="group" aria-label="Status"></div>
        <div id="rk-kind" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Kind"></div>
        <select id="rk-target" aria-label="Seed" class="h-9 rounded-lg border border-border bg-surface px-2.5 text-[13px] text-fg2 outline-none focus:border-borderStrong max-w-[200px]"><option value="">All seeds</option></select>
        <span class="ml-auto inline-flex items-center gap-2">
          <span id="rk-took" class="hidden sm:inline text-[11.5px] text-muted tnum"></span>
          <button id="rk-csv" type="button" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]" title="Download every risk that matches the filters">${ph("download-simple", "text-[14px]")}Export CSV</button></span></div></div>
      <div id="rk-chips" class="flex flex-wrap items-center gap-1.5 empty:hidden"></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="w-full table-fixed !min-w-0 text-[13px]" id="rk-table">
        <thead id="rk-head"></thead><tbody id="rk-body"><tr><td class="p-4"><div class="skel h-64"></div></td></tr></tbody></table></div>
        <div id="rk-foot" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;

    /* ---------------------------------------------------------------- filters bar */
    const seg = (id, items, cur, attr) => { $(id, v).innerHTML = items.map(([k, l]) => `<button type="button" ${attr}="${esc(k)}" aria-pressed="${cur === k}" class="h-full px-3 rounded-md text-[12.5px] whitespace-nowrap transition-colors ${cur === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${esc(l)}</button>`).join(""); };
    const paintBar = () => { seg("#rk-status", STATUSES, F.status, "data-rks"); seg("#rk-kind", KINDS, F.kind, "data-rkk"); };
    paintBar();

    const catLabel = (k) => ((D && D.categories) || []).find((c) => c.key === k)?.label || k;
    const paintChips = () => {
      const chips = [];
      F.severity.forEach((s) => chips.push([`Severity: ${(SEVL[s] || [s, s])[1]}`, `severity:${s}`]));
      F.category.forEach((c) => chips.push([`Category: ${catLabel(c)}`, `category:${c}`]));
      if (F.status !== "open") chips.push([`Status: ${STATUSES.find((s) => s[0] === F.status)[1]}`, "status"]);
      if (F.kind) chips.push([F.kind === "finding" ? "Findings only" : "Exposures only", "kind"]);
      if (F.target) chips.push([`Seed: ${((D && D.targets) || []).find((t) => String(t.id) === F.target)?.label || F.target}`, "target"]);
      if (F.kev) chips.push(["Known exploited (KEV)", "kev"]);
      if (F.new) chips.push(["New since last scan", "new"]);
      if (F.overdue) chips.push(["Past SLA", "overdue"]);
      if (F.q) chips.push([`“${F.q}”`, "q"]);
      $("#rk-chips", v).innerHTML = chips.length ? chips.map(([l, k]) => `<span class="inline-flex items-center gap-1 rounded-full bg-accent/10 text-accent px-2.5 py-1 text-[12px] font-medium">${esc(l)}<button type="button" data-rkx="${esc(k)}" class="hover:opacity-70 grid place-items-center" aria-label="Remove filter ${esc(l)}">${ph("x", "text-[11px]")}</button></span>`).join("")
        + `<button type="button" data-rkx="*" class="text-[12px] text-muted hover:text-fg px-1.5">Clear all</button>` : "";
    };

    /* ---------------------------------------------------------------- summary */
    const paintSummary = () => {
      const S = D.summary, since = D.since;
      $("#rk-kpis", v).innerHTML = [
        kpi({ icon: "shield-warning", tone: "text-accent", label: F.status === "open" ? "Open risk types" : "Risk types", value: S.risks, sub: `${fmt(S.findings)} from findings · ${fmt(S.exposures)} exposures` }),
        kpi({ icon: "monitor", tone: "text-fg2", label: "Assets at risk", value: S.assets, sub: "hosts and sub-domains" }),
        kpi({ icon: "sparkle", tone: "text-serious", label: "New since last scan", value: S.new, sub: since ? `${plural(S.new_risks, "risk type")} · since ${dform(since)}` : "no finished scan yet", attrs: `data-rkf="new"`, on: F.new }),
        kpi({ icon: "warning-octagon", tone: "text-crit", label: "Known exploited", value: S.kev, sub: "on the CISA KEV list", attrs: `data-rkf="kev"`, on: F.kev }),
        kpi({ icon: "timer", tone: "text-warn", label: "Past SLA", value: S.overdue, sub: "open past the severity SLA", attrs: `data-rkf="overdue"`, on: F.overdue, cls: "col-span-2 sm:col-span-1" }),
      ].join("");
      const sev = S.severity || {}, totR = SEVS.reduce((a, s) => a + n0((sev[s[0]] || {}).risks), 0);
      const bar = SEVS.filter((s) => n0((sev[s[0]] || {}).risks)).map((s) => `<button type="button" data-rksev="${s[0]}" title="${esc(s[1])}: ${fmt(sev[s[0]].risks)} risk types" class="h-full ${s[2]} transition-opacity ${F.severity.length && !F.severity.includes(s[0]) ? "opacity-30" : "hover:opacity-80"}" style="width:${pct(sev[s[0]].risks, totR)}%"></button>`).join("");
      const sevRows = SEVS.map((s) => { const x = sev[s[0]] || {}, on = F.severity.includes(s[0]);
        return `<button type="button" data-rksev="${s[0]}" aria-pressed="${on}" class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors min-w-0 ${on ? "bg-accent/10" : "hover:bg-surface2"}">
          <span class="size-2.5 rounded-full shrink-0 ${s[2]}"></span><span class="min-w-0"><span class="block text-[12px] text-fg2">${s[1]}</span>
          <span class="block text-[18px] font-semibold leading-tight tnum ${s[3]}">${fmt(x.risks || 0)}</span><span class="block text-[11px] text-muted truncate">${fmt(n0(x.affected))} assets</span></span></button>`; }).join("");
      // the few risks to fix first: known exploited, then severity, then reach (what the default sort already does)
      const top = (D.rows || []).filter((r) => r.open + r.in_progress > 0).slice().sort((a, b) => (b.kev - a.kev) || (SEVS.findIndex((s) => s[0] === a.severity) - SEVS.findIndex((s) => s[0] === b.severity)) || (b.affected - a.affected)).slice(0, 3);
      const cats = (D.categories || []).map((c) => ({ ...c, ...(S.category || {})[c.key] }));
      const cMax = Math.max(1, ...cats.map((c) => n0(c.risks)));
      const catRows = cats.map((c) => { const on = F.category.includes(c.key), zero = !n0(c.risks);
        return `<button type="button" data-rkcat="${esc(c.key)}" aria-pressed="${on}" ${zero && !on ? "disabled" : ""} class="w-full text-left rounded-lg px-2 py-1 transition-colors ${on ? "bg-accent/10" : zero ? "opacity-45 cursor-default" : "hover:bg-surface2"}">
          <div class="flex items-center justify-between gap-3 text-[12.5px]"><span class="inline-flex items-center gap-1.5 text-fg2 truncate">${ph(CAT_ICON[c.key] || "circle", "text-[13px] text-muted")}${esc(c.label)}</span>
          <span class="tnum text-fg shrink-0">${fmt(c.risks || 0)} <span class="text-muted">· ${fmt(c.affected || 0)} assets</span></span></div>
          <div class="mt-0.5 h-1 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent/70" style="width:${Math.max(c.risks ? 3 : 0, pct(c.risks, cMax))}%"></div></div></button>`; }).join("");
      $("#rk-sum", v).innerHTML = `<section class="card p-4 lg:col-span-3 min-w-0"><div class="flex items-baseline justify-between gap-2 mb-3"><h3 class="text-[13.5px] font-semibold text-fg">Risk types by severity</h3><span class="text-[11.5px] text-muted">click to filter</span></div>
          <div class="flex h-2.5 rounded-full overflow-hidden bg-surface2 mb-3" role="img" aria-label="Severity distribution">${bar}</div>
          <div class="grid grid-cols-3 sm:grid-cols-5 gap-1">${sevRows}</div>
          ${top.length ? `<div class="mt-3 pt-3 border-t border-border"><div class="text-[11px] font-semibold uppercase tracking-wide text-muted mb-1.5">Fix first</div>
            <div class="space-y-0.5">${top.map((r) => `<button type="button" data-rkopen="${esc(r.key)}" class="w-full flex items-center gap-2.5 rounded-lg px-2 py-1.5 text-left hover:bg-surface2 transition-colors min-w-0">
              ${sevDot(r.severity)}<span class="truncate text-[12.5px] text-fg flex-1 min-w-0">${esc(r.name)}</span>${r.kev ? tag("KEV", "bg-crit/12 text-crit") : ""}
              <span class="text-[12px] text-muted tnum shrink-0 whitespace-nowrap">${plural(r.affected, "asset")}</span>${ph("caret-right", "text-[12px] text-muted shrink-0")}</button>`).join("")}</div></div>` : ""}</section>
        <section class="card p-4 lg:col-span-2 min-w-0"><div class="flex items-baseline justify-between gap-2 mb-2"><h3 class="text-[13.5px] font-semibold text-fg">By category</h3><span class="text-[11.5px] text-muted">risk types · assets</span></div>
          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-x-4">${catRows}</div></section>`;
      const sel = $("#rk-target", v);
      if (sel.options.length <= 1) sel.insertAdjacentHTML("beforeend", (D.targets || []).map((t) => `<option value="${t.id}">${esc(t.label || t.value || "Seed " + t.id)}</option>`).join(""));
      sel.value = F.target;
      $("#rk-took", v).textContent = `${plural(D.total, "risk type")}`;
      $("#rk-took", v).title = D.took_ms != null ? `Built in ${D.took_ms} ms` : "";
    };

    /* ---------------------------------------------------------------- table */
    // fixed layout: the Risk column takes what is left, so an expanded row never pushes the table wider than the card
    const COLS = [
      ["", "", "w-[34px] pl-3 pr-0"], ["severity", "Severity", "pl-1 pr-2 w-[92px] hidden sm:table-cell"], ["name", "Risk", "px-2"],
      ["category", "Category", "px-2 w-[124px] hidden lg:table-cell"], ["affected", "Affected", "px-2 w-[78px] text-right"],
      ["open", "Open", "px-2 w-[70px] text-right hidden md:table-cell"], ["accepted", "Accepted", "px-2 w-[80px] text-right hidden xl:table-cell"],
      ["fixed", "Fixed", "px-2 w-[62px] text-right hidden xl:table-cell"], ["epss", "EPSS", "px-2 w-[70px] text-right hidden lg:table-cell"],
      ["first_seen", "First seen", "px-2 w-[110px] hidden 2xl:table-cell"], ["last_seen", "Last seen", "px-2 w-[96px] hidden md:table-cell"],
      ["sla", "SLA", "pl-2 pr-4 w-[104px] hidden lg:table-cell"],
    ];
    // a colspan wider than the columns on screen would add phantom columns to the fixed layout (hidden ones count)
    const visCols = () => { const ths = v.querySelectorAll("#rk-head th"); const n = [...ths].filter((th) => getComputedStyle(th).display !== "none").length; return n || COLS.length; };
    const fixSpans = () => { if (viewStale(v)) return window.removeEventListener("resize", fixSpans); const n = visCols(); v.querySelectorAll("[data-rkexp] > td, #rk-body > tr > td[colspan]").forEach((td) => { td.colSpan = n; }); };
    window.addEventListener("resize", fixSpans);
    const curSort = () => (D && D.sort) || "severity";
    const paintHead = () => {
      const s = curSort(), d = (D && D.dir) || "desc";
      $("#rk-head", v).innerHTML = `<tr class="border-b border-border bg-surface2/50 text-left">${COLS.map(([k, l, cls]) => `<th scope="col" class="${cls} py-2.5 font-medium text-[12px] text-fg2 whitespace-nowrap">${k ? `<button type="button" data-rksort="${k}" class="inline-flex items-center gap-1 hover:text-fg ${s === k ? "text-fg" : ""}">${l}${s === k ? ph(d === "asc" ? "caret-up" : "caret-down", "text-[11px]") : ""}</button>` : `<span class="sr-only">Expand</span>`}</th>`).join("")}</tr>`;
    };
    const slaCell = (r) => {
      if (!r.sla_due) return `<span class="text-muted">—</span>`;
      const days = Math.round((new Date(r.sla_due) - Date.now()) / 86400000);
      return r.overdue ? `<span class="inline-flex items-center gap-1 text-crit font-medium" title="Due ${esc(dform(r.sla_due))} (${r.sla_days}-day SLA for ${r.severity})">${ph("timer", "text-[13px]")}${fmt(-days)} d over</span>`
        : `<span class="text-fg2" title="${r.sla_days}-day SLA for ${esc(r.severity)}">${fmt(days)} d left</span>`;
    };
    const row = (r) => {
      const ex = open.has(r.key);
      const sub = [];
      if (r.kind === "finding" && r.vuln_id && r.vuln_id !== r.name) sub.push(clip(r.vuln_id, { mono: true, cls: "text-[11.5px] text-muted" }));
      if (r.kind === "exposure" && (r.ports || []).length) sub.push(`<span class="font-mono text-[11.5px] text-muted">${esc(r.ports.slice(0, 6).join(", "))}${r.ports.length > 6 ? "…" : ""}</span>`);
      if (r.kind === "exposure") sub.push(`<span class="text-[11.5px] text-muted">derived from ${esc(r.source === "service" ? "open ports" : r.source === "certificate" ? "certificates" : r.source === "web" ? "web services" : "DNS records")}</span>`);
      const tags = [r.kev ? tag("KEV", "bg-crit/12 text-crit", "On the CISA Known Exploited Vulnerabilities list") : "",
        r.new ? tag(`+${fmt(r.new)} new`, "bg-serious/12 text-serious", "First seen in the latest scan") : ""].join(" ");
      // derived exposures have no triage state, and certificate / web checks keep no history of what was fixed
      const noAcc = r.kind === "exposure" && r.source !== "dns", noFix = r.source === "certificate" || r.source === "web";
      const na = `<span class="text-muted" title="Not tracked for this kind of risk">—</span>`;
      const num = (n, cls = "") => n ? `<span class="tnum ${cls}">${fmt(n)}</span>` : `<span class="text-muted tnum">0</span>`;
      return `<tr data-rkrow="${esc(r.key)}" aria-expanded="${ex}" tabindex="0" class="rk-row cursor-pointer border-b border-border/60 transition-colors ${ex ? "bg-accent/5" : "hover:bg-surface2/50"}">
        <td class="pl-3 pr-0 py-3 text-muted">${ph(ex ? "caret-down" : "caret-right", "text-[13px]")}</td>
        <td class="pl-1 pr-2 py-3 hidden sm:table-cell">${badge(r.severity)}</td>
        <td class="px-2 py-3 min-w-0 whitespace-normal" data-fv="${esc(r.name)}"><div class="flex items-center gap-1.5 flex-wrap min-w-0"><span class="sm:hidden">${badge(r.severity)}</span>${clip(r.name, { lines: 2, cls: "font-medium text-fg min-w-0" })}${tags}</div>
          <div class="flex items-center gap-2 mt-0.5 flex-wrap min-w-0">${sub.join(`<span class="text-muted" aria-hidden="true">·</span>`)}</div></td>
        <td class="px-2 py-3 hidden lg:table-cell"><span class="inline-flex items-center gap-1.5 text-fg2 whitespace-nowrap max-w-full min-w-0">${ph(CAT_ICON[r.category] || "circle", "text-[14px] text-muted shrink-0")}<span class="truncate" title="${esc(r.category_label)}">${esc(r.category_label)}</span></span></td>
        <td class="px-2 py-3 text-right" data-fv="${esc(fmt(r.affected))}"><span class="tnum font-semibold text-fg">${fmt(r.affected)}</span>${r.endpoints > r.affected ? `<div class="text-[11px] text-muted tnum whitespace-nowrap">${fmt(r.endpoints)} items</div>` : ""}</td>
        <td class="px-2 py-3 text-right hidden md:table-cell" data-fv="${esc(fmt(r.open + r.in_progress))}">${num(r.open + r.in_progress, "text-fg")}${r.in_progress ? `<div class="text-[11px] text-info tnum whitespace-nowrap">${fmt(r.in_progress)} in progress</div>` : ""}</td>
        <td class="px-2 py-3 text-right hidden xl:table-cell">${noAcc ? na : num(r.accepted, "text-fg2")}</td>
        <td class="px-2 py-3 text-right hidden xl:table-cell">${noFix ? na : num(r.fixed, "text-good")}</td>
        <td class="px-2 py-3 text-right hidden lg:table-cell tnum ${n0(r.epss) >= 0.5 ? "text-serious font-medium" : "text-fg2"}">${epssTxt(r.epss)}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap hidden 2xl:table-cell">${dform(r.first_seen)}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap hidden md:table-cell">${rel(r.last_seen)}</td>
        <td class="pl-2 pr-5 py-3 whitespace-nowrap hidden lg:table-cell">${slaCell(r)}</td></tr>
        ${ex ? `<tr data-rkexp="${esc(r.key)}" class="border-b border-border bg-surface2/30"><td colspan="${visCols()}" class="p-0 whitespace-normal"><div data-rkpanel="${esc(r.key)}" class="px-4 sm:px-5 py-4">${panelHtml(r)}</div></td></tr>` : ""}`;
    };
    const paintTable = () => {
      paintHead();
      const rows = D.rows || [];
      const filtered = F.q || F.severity.length || F.category.length || F.kind || F.target || F.kev || F.new || F.overdue || F.status !== "open";
      $("#rk-body", v).innerHTML = rows.length ? rows.map(row).join("")
        : emptyRow(visCols(), filtered ? "No risk matches these filters." : "No open risks — every finding and exposure is fixed or accepted.", filtered ? ["Clear filters", "#risks"] : null);
      $("#rk-foot", v).innerHTML = `<span>${plural(D.total, "risk type")}${D.total ? ` · ${plural(D.summary.assets, "asset")} affected` : ""}</span><span class="hidden sm:inline">Exposures are derived from the inventory on every load; triage them where they live (linked in each row).</span>`;
      open.forEach((k) => { if (rows.some((r) => r.key === k)) loadAssets(k); });
    };

    /* ---------------------------------------------------------------- expanded risk */
    function panelHtml(r) {
      const link = deepLink(r);
      const meta = [
        ["Severity", `<span class="inline-flex items-center gap-1.5">${sevDot(r.severity)}${esc((SEVL[r.severity] || SEVL.info)[1])}</span>`],
        r.cvss != null ? ["CVSS", `<span class="tnum">${esc(Number(r.cvss).toFixed(1))}</span>`] : null,
        r.kind === "finding" ? ["EPSS", `<span class="tnum">${epssTxt(r.epss)}</span>`] : null,
        r.kind === "finding" ? ["Known exploited", r.kev ? `<span class="text-crit font-medium">Yes (KEV)</span>` : "No"] : null,
        ["First seen", esc(dform(r.first_seen))], ["Last seen", esc(rel(r.last_seen))],
        r.sla_due ? ["SLA", `${slaCell(r)} <span class="text-muted">· ${r.sla_days}-day target</span>`] : null,
        r.owner ? ["Owner", esc(r.owner)] : null,
      ].filter(Boolean);
      return `<div class="grid grid-cols-1 lg:grid-cols-[minmax(0,340px)_minmax(0,1fr)] gap-4">
        <div class="space-y-3 min-w-0">
          ${r.description ? `<div><div class="text-[11px] font-semibold uppercase tracking-wide text-muted mb-1">Why it matters</div><p class="text-[12.5px] text-fg2 leading-relaxed">${esc(r.description)}</p></div>` : ""}
          <div><div class="text-[11px] font-semibold uppercase tracking-wide text-muted mb-1 flex items-center gap-1.5">Remediation${r.remediation_generic ? `<span class="normal-case tracking-normal font-normal text-muted">(general guidance)</span>` : ""}</div>
            <div class="rounded-lg border border-border bg-surface px-3 py-2.5 text-[12.5px] text-fg leading-relaxed flex gap-2">${ph("wrench", "text-[14px] text-accent mt-0.5 shrink-0")}<span>${esc(r.remediation || "No remediation text from the engines.")}</span></div></div>
          <dl class="grid grid-cols-2 gap-x-3 gap-y-2 text-[12.5px]">${meta.map(([k, val]) => `<div class="min-w-0"><dt class="text-[11px] text-muted">${k}</dt><dd class="text-fg truncate">${val}</dd></div>`).join("")}</dl>
          <div class="flex flex-wrap gap-2 pt-1">${link ? `<a href="${link[0]}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(link[2], "text-[14px]")}${esc(link[1])}${ph("arrow-right", "text-[12px]")}</a>` : ""}
            <button type="button" data-rkacsv="${esc(r.key)}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("download-simple", "text-[14px]")}Assets CSV</button></div>
        </div>
        <div class="min-w-0" data-rkassets="${esc(r.key)}"><div class="skel h-48"></div></div></div>`;
    }

    const aState = (key) => (AS[key] = AS[key] || { status: F.status === "fixed" ? "fixed" : F.status === "accepted" ? "accepted" : F.status === "all" ? "all" : "open", q: "", page: 1, size: 10, sel: new Set(), seq: 0 });
    const riskOf = (key) => (D.rows || []).find((r) => r.key === key);

    async function loadAssets(key) {
      const box = v.querySelector(`[data-rkassets="${CSS.escape(key)}"]`);
      if (!box) return;
      const st = aState(key), my = ++st.seq;
      const r = riskOf(key);
      let d;
      try { d = await api(`/risks/${encodeURIComponent(key)}/assets?${qs({ status: st.status, q: st.q, page: st.page, size: st.size, target: F.target })}`); }
      catch (e) { if (box.isConnected) box.innerHTML = `<div class="text-[12.5px] text-crit py-6">Could not load the affected assets: ${esc(e.message)}</div>`; return; }
      if (my !== st.seq || !box.isConnected || viewStale(v)) return;
      st.total = d.total;
      const triage = r && r.triage && isAdmin();
      const isDns = key.startsWith("dns:");
      const aCols = [triage ? `<th class="pl-3 pr-1 py-2 w-[30px]"><input type="checkbox" data-rkall aria-label="Select all on this page" class="size-4 accent-[#2b4bf2]"/></th>` : "",
        `<th class="${triage ? "px-2" : "pl-3 pr-2"} py-2">Asset</th>`, isDns ? "" : `<th class="px-2 py-2 w-[60px]">Port</th>`,
        `<th class="px-2 py-2 hidden sm:table-cell">Seed</th>`, `<th class="px-2 py-2 hidden sm:table-cell">Detail</th>`, `<th class="px-2 py-2 w-[96px]">Status</th>`,
        `<th class="pl-2 pr-3 py-2 w-[100px] hidden md:table-cell">First seen</th>`].join("");
      const aRow = (a) => {
        const sp = STATUS_PILL[a.status] || STATUS_PILL.open;
        const asset = a.ip ? `${ipLink(a.ip)}${a.hostname ? `<div class="text-[11px] text-muted truncate max-w-[220px]">${esc(a.hostname)}</div>` : ""}` : `<span class="font-mono text-[12.5px] text-fg">${esc(a.asset)}</span>`;
        return `<tr class="border-t border-border/60 hover:bg-surface2/40">
          ${triage ? `<td class="pl-3 pr-1 py-2"><input type="checkbox" data-rkpick="${a.id}" ${st.sel.has(a.id) ? "checked" : ""} aria-label="Select ${esc(a.asset)}" class="size-4 accent-[#2b4bf2]"/></td>` : ""}
          <td class="${triage ? "px-2" : "pl-3 pr-2"} py-2 align-top">${asset}</td>
          ${isDns ? "" : `<td class="px-2 py-2 font-mono text-[12px] text-fg2 align-top">${esc(a.port == null ? "—" : a.port)}</td>`}
          <td class="px-2 py-2 text-fg2 align-top hidden sm:table-cell whitespace-nowrap">${esc(a.target || "—")}</td>
          <td class="px-2 py-2 text-fg2 align-top hidden sm:table-cell"><span class="block truncate max-w-[420px]" title="${esc(a.detail || "")}">${a.url ? `<a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer" class="text-accent hover:underline">${esc(a.detail || a.url)}</a>` : esc(a.detail || "—")}</span>${a.new ? `<span class="text-[11px] text-serious">new</span>` : ""}</td>
          <td class="px-2 py-2 align-top"><span class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${sp[1]}">${sp[0]}</span></td>
          <td class="pl-2 pr-3 py-2 text-fg2 whitespace-nowrap align-top hidden md:table-cell">${dform(a.first_seen)}</td></tr>`;
      };
      const pages = Math.max(1, Math.ceil(d.total / d.size));
      const statusTabs = (r && r.kind === "finding") || isDns ? ASTAT : ASTAT.filter((s) => s[0] !== "accepted");
      box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-2">
          <div class="text-[13px] font-semibold text-fg mr-1">Affected assets <span class="text-muted font-normal tnum">${fmt(d.total)}</span></div>
          <div class="inline-flex h-8 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Asset status">${statusTabs.map(([k, l]) => `<button type="button" data-rkas="${k}" aria-pressed="${st.status === k}" class="h-full px-2.5 rounded-md text-[12px] whitespace-nowrap ${st.status === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${l}</button>`).join("")}</div>
          <div class="relative ml-auto w-full sm:w-[220px]">${ph("magnifying-glass", "text-[13px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-rkaq value="${esc(st.q)}" placeholder="Filter assets" aria-label="Filter affected assets" class="h-8 w-full rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] text-fg outline-none focus:border-borderStrong"/></div></div>
        ${triage ? `<div data-rkbulk class="${st.sel.size ? "flex" : "hidden"} flex-wrap items-center gap-2 rounded-lg border border-accent/30 bg-accent/5 px-3 py-2 mb-2 text-[12.5px]">
          <span class="font-medium text-fg" data-rkseln>${plural(st.sel.size, "finding")} selected</span>
          ${d.total > st.sel.size ? `<button type="button" data-rkselall class="text-accent hover:underline">Select all ${fmt(d.total)}</button>` : ""}
          <span class="text-muted ml-1">Set to:</span>
          <button type="button" data-rkbulkset="in-progress" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">In progress</button>
          <button type="button" data-rkbulkset="accepted" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">Accept risk</button>
          <button type="button" data-rkbulkset="fixed" class="h-7 px-2.5 rounded-md border border-good/30 bg-good/10 text-good hover:bg-good/20">Fixed</button>
          <button type="button" data-rkbulkset="open" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">Reopen</button>
          <button type="button" data-rkselclear class="ml-auto text-muted hover:text-fg">Clear</button></div>` : ""}
        <div class="rounded-lg border border-border bg-surface overflow-x-auto"><table data-native-filters="1" class="w-full text-[12.5px] sm:min-w-[520px]"><thead><tr class="text-left text-[11.5px] text-muted font-medium">${aCols}</tr></thead>
          <tbody>${d.rows.length ? d.rows.map(aRow).join("") : `<tr><td colspan="7" class="px-3 py-8 text-center text-muted">No ${st.status === "all" ? "" : (ASTAT.find((s) => s[0] === st.status) || ["", ""])[1].toLowerCase() + " "}assets${st.q ? " match the filter" : ""}.</td></tr>`}</tbody></table></div>
        ${pages > 1 ? `<div class="flex items-center justify-end gap-2 mt-2 text-[12px] text-muted"><span class="tnum">Page ${d.page} of ${pages}</span>
          <button type="button" data-rkapg="${d.page - 1}" ${d.page <= 1 ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-40" aria-label="Previous page">${ph("caret-left", "text-[12px]")}</button>
          <button type="button" data-rkapg="${d.page + 1}" ${d.page >= pages ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-40" aria-label="Next page">${ph("caret-right", "text-[12px]")}</button></div>` : ""}
        ${r && r.kind === "finding" && !isAdmin() ? `<div class="text-[11.5px] text-muted mt-2">Triage is for admins; you can view every affected asset.</div>` : ""}
        ${r && r.kind === "exposure" && !isDns ? `<div class="text-[11.5px] text-muted mt-2">Derived from the inventory: it clears when the next scan no longer sees it.</div>` : ""}`;
    }

    async function bulk(key, status) {
      const st = aState(key), r = riskOf(key);
      if (!st.sel.size) return;
      const label = { "in-progress": "In progress", accepted: "Accepted (risk accepted)", fixed: "Fixed", open: "Open" }[status];
      if (!(await askConfirm({ title: `Set ${plural(st.sel.size, "finding")} to ${label}?`, icon: "check-square", verb: "Update",
        body: `${r ? r.name : key} — on ${plural(st.sel.size, "affected endpoint")}. Accepted findings are never closed or reopened by a scan.` }))) return;
      try {
        const res = await api("/vulns/bulk", { method: "POST", body: { ids: [...st.sel], status } });
        toast(`${plural(res.updated || 0, "finding")} set to ${label.toLowerCase()}`);
        st.sel.clear();
        await load(false);
      } catch (e) { toast(`Could not update the findings: ${e.message}`, true); }
    }

    /* ---------------------------------------------------------------- load */
    async function load(push) {
      const my = ++seq;
      let d;
      try { d = await api(`/risks?${qs(params())}`); }
      catch (e) { if (!viewStale(v) && $("#rk-body", v)) $("#rk-body", v).innerHTML = emptyRow(COLS.length, `Could not load risks: ${e.message}`); return; }
      if (my !== seq || viewStale(v)) return;
      D = d;
      syncUrl(push);
      paintBar(); paintChips(); paintSummary(); paintTable();
    }
    const refresh = (push = true) => load(push);

    /* ---------------------------------------------------------------- events */
    $("#rk-q", v).addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { F.q = e.target.value.trim(); refresh(false); }, 250); });
    $("#rk-target", v).onchange = (e) => { F.target = e.target.value; Object.keys(AS).forEach((k) => delete AS[k]); refresh(); };
    $("#rk-csv", v).onclick = () => EX.download(`/risks?${qs({ ...params(), format: "csv" })}`, `${fmt((D && D.total) || 0)} risk types`);
    v.addEventListener("click", (e) => {
      const t = e.target.closest("button, a, input, tr[data-rkrow]");
      if (!t || !v.contains(t)) return;
      const ds = t.dataset;
      if (ds.rks) { F.status = ds.rks; return refresh(); }
      if (ds.rkk != null) { F.kind = ds.rkk; return refresh(); }
      if (ds.rkf) { F[ds.rkf] = !F[ds.rkf]; return refresh(); }
      if (ds.rksev) { const i = F.severity.indexOf(ds.rksev); i < 0 ? F.severity.push(ds.rksev) : F.severity.splice(i, 1); return refresh(); }
      if (ds.rkcat) { const i = F.category.indexOf(ds.rkcat); i < 0 ? F.category.push(ds.rkcat) : F.category.splice(i, 1); return refresh(); }
      if (ds.rksort) { const s = curSort(); if (s === ds.rksort) F.dir = (D.dir === "asc" ? "desc" : "asc"); else { F.dir = ["name", "category", "sla"].includes(ds.rksort) ? "asc" : "desc"; } F.sort = ds.rksort; return refresh(); }
      if (ds.rkx) {
        const k = ds.rkx;
        if (k === "*") { Object.assign(F, { q: "", status: "open", kind: "", target: "", severity: [], category: [], kev: false, new: false, overdue: false }); $("#rk-q", v).value = ""; }
        else if (k.startsWith("severity:")) F.severity = F.severity.filter((x) => x !== k.slice(9));
        else if (k.startsWith("category:")) F.category = F.category.filter((x) => x !== k.slice(9));
        else if (k === "status") F.status = "open";
        else if (k === "q") { F.q = ""; $("#rk-q", v).value = ""; }
        else if (FLAG_KEYS.includes(k)) F[k] = false;
        else F[k] = "";
        return refresh();
      }
      if (ds.rkopen) {
        const key = ds.rkopen;
        if (!open.has(key)) toggle(key);
        const tr = v.querySelector(`tr[data-rkrow="${CSS.escape(key)}"]`);
        if (tr) tr.scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
      if (ds.rkacsv) { e.stopPropagation(); const st = aState(ds.rkacsv); return EX.download(`/risks/${encodeURIComponent(ds.rkacsv)}/assets?${qs({ status: st.status, q: st.q, target: F.target, format: "csv" })}`, "the affected assets"); }
      const panel = t.closest("[data-rkpanel]");
      if (panel) {
        const key = panel.dataset.rkpanel, st = aState(key);
        if (ds.rkas) { st.status = ds.rkas; st.page = 1; st.sel.clear(); return loadAssets(key); }
        if (ds.rkapg) { st.page = +ds.rkapg; return loadAssets(key); }
        if (ds.rkpick != null) { t.checked ? st.sel.add(+ds.rkpick) : st.sel.delete(+ds.rkpick); return paintSel(panel, st); }
        if (ds.rkall != null) { panel.querySelectorAll("[data-rkpick]").forEach((c) => { c.checked = t.checked; t.checked ? st.sel.add(+c.dataset.rkpick) : st.sel.delete(+c.dataset.rkpick); }); return paintSel(panel, st); }
        if (ds.rkselclear != null) { st.sel.clear(); return loadAssets(key); }
        if (ds.rkselall != null) {
          return api(`/risks/${encodeURIComponent(key)}/assets?${qs({ status: st.status, q: st.q, target: F.target, ids: 1 })}`)
            .then((x) => { (x.ids || []).forEach((i) => st.sel.add(i)); loadAssets(key); }).catch((er) => toast(er.message, true));
        }
        if (ds.rkbulkset) return bulk(key, ds.rkbulkset);
        return;
      }
      const tr = t.closest("tr[data-rkrow]");
      if (tr && t === tr) toggle(tr.dataset.rkrow);
    });
    v.addEventListener("keydown", (e) => { const tr = e.target.closest && e.target.closest("tr[data-rkrow]"); if (tr && e.target === tr && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggle(tr.dataset.rkrow); } });
    v.addEventListener("input", (e) => {
      const inp = e.target.closest("[data-rkaq]"); if (!inp) return;
      const key = inp.closest("[data-rkpanel]").dataset.rkpanel, st = aState(key);
      clearTimeout(st.timer); st.timer = setTimeout(() => { st.q = inp.value.trim(); st.page = 1; loadAssets(key).then(() => { const n = v.querySelector(`[data-rkpanel="${CSS.escape(key)}"] [data-rkaq]`); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }); }, 250);
    });
    function paintSel(panel, st) {
      const b = panel.querySelector("[data-rkbulk]"); if (!b) return;
      b.classList.toggle("hidden", !st.sel.size); b.classList.toggle("flex", !!st.sel.size);
      const n = b.querySelector("[data-rkseln]"); if (n) n.textContent = `${plural(st.sel.size, "finding")} selected`;
    }
    function toggle(key) {
      open.has(key) ? open.delete(key) : open.add(key);
      syncUrl(false);
      const r = riskOf(key); if (!r) return;
      const tr = v.querySelector(`tr[data-rkrow="${CSS.escape(key)}"]`);
      const next = tr && tr.nextElementSibling && tr.nextElementSibling.matches("[data-rkexp]") ? tr.nextElementSibling : null;
      if (next) next.remove();
      if (tr) tr.outerHTML = row(r);
      if (open.has(key)) loadAssets(key);
    }

    await load(false);
  }

  VIEWS.risks = risksView;
  if (!NAV.some((n) => n[0] === "risks")) {
    const at = NAV.findIndex((n) => n[0] === "vulns");
    NAV.splice(at < 0 ? NAV.length : at, 0,
      ["risks", "Risks", "Risk", "shield-warning", "Findings and exposures grouped by risk type — how many assets each one touches, what is new and what to fix first."]);
  }
})();
