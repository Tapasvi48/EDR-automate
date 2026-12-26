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

  const CATL = { vulnerability: "Vulnerability", misconfiguration: "Misconfiguration", service: "Exposed service", certificate: "Certificate", tls: "Weak TLS", web: "Web", dns: "DNS" };
  const SEV_LIST = SEVS.map((s) => ({ value: s[0], label: s[1] }));

  async function risksView(v) {
    const rq = state.routeQuery || {};
    // the page's own toggles; severity / category / search and every column filter live in the table (and the URL)
    const F = {
      status: STATUSES.some((s) => s[0] === rq.status) ? rq.status : "open", kind: ["finding", "exposure"].includes(rq.kind) ? rq.kind : "",
      target: /^\d+$/.test(rq.target || "") ? rq.target : "", kev: rq.kev === "1", new: rq.new === "1", overdue: rq.overdue === "1",
    };
    const open = new Set(list(rq.open));
    const AS = {};          // per expanded risk: asset list state
    let D = null, t = null, pushNext = false;

    const pageParams = () => ({ status: F.status === "open" ? "" : F.status, kind: F.kind, target: F.target, kev: F.kev ? 1 : "", new: F.new ? 1 : "", overdue: F.overdue ? 1 : "" });
    const syncUrl = (push) => {
      const st = t ? t.getState() : { page: 1, size: 25 };
      const o = { ...pageParams(), ...(t ? t.params() : {}), page: st.page > 1 ? st.page : "", size: st.size !== 25 ? st.size : "", open: [...open] };
      if (window.EX) EX.setUrl("risks", o, push);
      else history.replaceState(null, "", "#risks" + (qs(o) ? "?" + qs(o) : ""));
    };

    v.innerHTML = `<div class="space-y-4 anim">
      <div id="rk-kpis" class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">${Array.from({ length: 5 }, () => `<div class="skel h-[92px]"></div>`).join("")}</div>
      <div id="rk-sum" class="grid grid-cols-1 lg:grid-cols-5 gap-3"><div class="skel h-[150px] lg:col-span-3"></div><div class="skel h-[150px] lg:col-span-2"></div></div>
      <div class="card px-3 py-2.5"><div class="flex flex-wrap items-center gap-2">
        <div id="rk-status" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5 overflow-x-auto max-w-full" role="group" aria-label="Status"></div>
        <div id="rk-kind" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Kind"></div>
        <select id="rk-target" aria-label="Seed" class="h-9 rounded-lg border border-border bg-surface px-2.5 text-[13px] text-fg2 outline-none focus:border-borderStrong max-w-[200px]"><option value="">All seeds</option></select>
        <span class="ml-auto inline-flex items-center gap-2"><span id="rk-took" class="hidden sm:inline text-[11.5px] text-muted tnum"></span></span></div></div>
      <div class="card overflow-hidden"><div id="rk-table"></div>
        <div id="rk-foot" class="flex items-center justify-between gap-3 px-5 py-2.5 border-t border-border text-[12px] text-muted"></div></div></div>`;

    /* ---------------------------------------------------------------- filters bar */
    const seg = (id, items, cur, attr) => { $(id, v).innerHTML = items.map(([k, l]) => `<button type="button" ${attr}="${esc(k)}" aria-pressed="${cur === k}" class="h-full px-3 rounded-md text-[12.5px] whitespace-nowrap transition-colors ${cur === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${esc(l)}</button>`).join(""); };
    const paintBar = () => { seg("#rk-status", STATUSES, F.status, "data-rks"); seg("#rk-kind", KINDS, F.kind, "data-rkk"); };
    paintBar();
    const sevF = () => ((t && t.getFilter("severity")) || {}).values || [];
    const catF = () => ((t && t.getFilter("category")) || {}).values || [];
    const pageChips = () => {
      const chips = [];
      if (F.status !== "open") chips.push({ label: `Status: ${STATUSES.find((s) => s[0] === F.status)[1]}`, clear: () => { F.status = "open"; paintBar(); } });
      if (F.kind) chips.push({ label: F.kind === "finding" ? "Findings only" : "Exposures only", clear: () => { F.kind = ""; paintBar(); } });
      if (F.target) chips.push({ label: `Seed: ${((D && D.targets) || []).find((x) => String(x.id) === F.target)?.label || F.target}`, clear: () => { F.target = ""; $("#rk-target", v).value = ""; } });
      if (F.kev) chips.push({ label: "Known exploited (KEV)", clear: () => { F.kev = false; } });
      if (F.new) chips.push({ label: "New since last scan", clear: () => { F.new = false; } });
      if (F.overdue) chips.push({ label: "Past SLA", clear: () => { F.overdue = false; } });
      return chips;
    };

    /* ---------------------------------------------------------------- summary */
    const paintSummary = () => {
      const S = D.summary, since = D.since;
      const sevOn = sevF(), catOn = catF();
      $("#rk-kpis", v).innerHTML = [
        kpi({ icon: "shield-warning", tone: "text-accent", label: F.status === "open" ? "Open risk types" : "Risk types", value: S.risks, sub: `${fmt(S.findings)} from findings · ${fmt(S.exposures)} exposures` }),
        kpi({ icon: "monitor", tone: "text-fg2", label: "Assets at risk", value: S.assets, sub: "hosts and sub-domains" }),
        kpi({ icon: "sparkle", tone: "text-serious", label: "New since last scan", value: S.new, sub: since ? `${plural(S.new_risks, "risk type")} · since ${dform(since)}` : "no finished scan yet", attrs: `data-rkf="new"`, on: F.new }),
        kpi({ icon: "warning-octagon", tone: "text-crit", label: "Known exploited", value: S.kev, sub: "on the CISA KEV list", attrs: `data-rkf="kev"`, on: F.kev }),
        kpi({ icon: "timer", tone: "text-warn", label: "Past SLA", value: S.overdue, sub: "open past the severity SLA", attrs: `data-rkf="overdue"`, on: F.overdue, cls: "col-span-2 sm:col-span-1" }),
      ].join("");
      const sev = S.severity || {}, totR = SEVS.reduce((a, s) => a + n0((sev[s[0]] || {}).risks), 0);
      const bar = SEVS.filter((s) => n0((sev[s[0]] || {}).risks)).map((s) => `<button type="button" data-rksev="${s[0]}" title="${esc(s[1])}: ${fmt(sev[s[0]].risks)} risk types" class="h-full ${s[2]} transition-opacity ${sevOn.length && !sevOn.includes(s[0]) ? "opacity-30" : "hover:opacity-80"}" style="width:${pct(sev[s[0]].risks, totR)}%"></button>`).join("");
      const sevRows = SEVS.map((s) => { const x = sev[s[0]] || {}, on = sevOn.includes(s[0]);
        return `<button type="button" data-rksev="${s[0]}" aria-pressed="${on}" class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors min-w-0 ${on ? "bg-accent/10" : "hover:bg-surface2"}">
          <span class="size-2.5 rounded-full shrink-0 ${s[2]}"></span><span class="min-w-0"><span class="block text-[12px] text-fg2">${s[1]}</span>
          <span class="block text-[18px] font-semibold leading-tight tnum ${s[3]}">${fmt(x.risks || 0)}</span><span class="block text-[11px] text-muted truncate">${fmt(n0(x.affected))} assets</span></span></button>`; }).join("");
      // the few risks to fix first: known exploited, then severity, then reach (what the default sort already does)
      const top = (D.rows || []).filter((r) => r.open + r.in_progress > 0).slice().sort((a, b) => (b.kev - a.kev) || (SEVS.findIndex((s) => s[0] === a.severity) - SEVS.findIndex((s) => s[0] === b.severity)) || (b.affected - a.affected)).slice(0, 3);
      const cats = (D.categories || []).map((c) => ({ ...c, ...(S.category || {})[c.key] }));
      const cMax = Math.max(1, ...cats.map((c) => n0(c.risks)));
      const catRows = cats.map((c) => { const on = catOn.includes(c.key), zero = !n0(c.risks);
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
      if (sel.options.length <= 1) sel.insertAdjacentHTML("beforeend", (D.targets || []).map((x) => `<option value="${x.id}">${esc(x.label || x.value || "Seed " + x.id)}</option>`).join(""));
      sel.value = F.target;
      $("#rk-took", v).textContent = `${plural(D.total, "risk type")}`;
      $("#rk-took", v).title = D.took_ms != null ? `Built in ${D.took_ms} ms` : "";
      $("#rk-foot", v).innerHTML = `<span>${plural(D.total, "risk type")}${D.total ? ` · ${plural(S.assets, "asset")} affected` : ""}</span><span class="hidden sm:inline">Exposures are derived from the inventory on every load; triage them where they live (linked in each row).</span>`;
    };

    /* ---------------------------------------------------------------- table */
    const slaCell = (r) => {
      if (!r.sla_due) return `<span class="text-muted">—</span>`;
      const days = Math.round((new Date(r.sla_due) - Date.now()) / 86400000);
      return r.overdue ? `<span class="inline-flex items-center gap-1 text-crit font-medium" title="Due ${esc(dform(r.sla_due))} (${r.sla_days}-day SLA for ${r.severity})">${ph("timer", "text-[13px]")}${fmt(-days)} d over</span>`
        : `<span class="text-fg2" title="${r.sla_days}-day SLA for ${esc(r.severity)}">${fmt(days)} d left</span>`;
    };
    // derived exposures have no triage state, and certificate / web checks keep no history of what was fixed
    const noAcc = (r) => r.kind === "exposure" && r.source !== "dns", noFix = (r) => r.source === "certificate" || r.source === "web";
    const na = `<span class="text-muted" title="Not tracked for this kind of risk">—</span>`;
    const num = (n, cls = "") => (n ? `<span class="tnum ${cls}">${fmt(n)}</span>` : `<span class="text-muted tnum">0</span>`);
    const COLUMNS = [
      { field: "_x", title: "Expand", titleHtml: `<span class="sr-only">Expand</span>`, filter: false, sortable: false, width: 36, minWidth: 36, resizable: false, csv: false,
        render: (r) => `<span data-rkrow="${esc(r.key)}" class="text-muted">${ph(open.has(r.key) ? "caret-down" : "caret-right", "text-[13px]")}</span>`, tooltip: () => "Show the affected assets" },
      { field: "severity", title: "Severity", filterParam: "severity", valuesList: SEV_LIST, labels: Object.fromEntries(SEV_LIST.map((x) => [x.value, x.label])), width: 100, sortFirst: "desc", render: (r) => badge(r.severity) },
      { field: "name", title: "Risk", filter: "text", minWidth: 180, widthGrow: 3, tooltip: (r) => [r.name, r.vuln_id && r.vuln_id !== r.name ? r.vuln_id : "", (r.ports || []).length ? "ports " + r.ports.join(", ") : ""].filter(Boolean).join(" · "),
        render: (r) => `<span class="font-medium text-fg">${esc(r.name)}</span>${r.kev ? " " + tag("KEV", "bg-crit/12 text-crit", "On the CISA Known Exploited Vulnerabilities list") : ""}${r.new ? " " + tag(`+${fmt(r.new)} new`, "bg-serious/12 text-serious", "First seen in the latest scan") : ""}${r.kind === "finding" && r.vuln_id && r.vuln_id !== r.name ? ` <span class="font-mono text-[11.5px] text-muted">${esc(r.vuln_id)}</span>` : r.kind === "exposure" && (r.ports || []).length ? ` <span class="font-mono text-[11.5px] text-muted">${esc(r.ports.slice(0, 6).join(", "))}${r.ports.length > 6 ? "…" : ""}</span>` : ""}`,
        csv: (r) => r.name },
      { field: "category", title: "Category", filterParam: "category", labels: CATL, minWidth: 120, render: (r) => `<span class="text-fg2">${ph(CAT_ICON[r.category] || "circle", "text-[14px] text-muted align-[-2px] mr-1.5")}${esc(r.category_label)}</span>`, tooltip: (r) => r.category_label, csv: (r) => r.category_label },
      { field: "kind", title: "Kind", hidden: true, labels: { finding: "Finding", exposure: "Exposure" }, render: (r) => (r.kind === "finding" ? "Finding" : `Exposure <span class="text-muted">· from ${esc(r.source === "service" ? "open ports" : r.source === "certificate" ? "certificates" : r.source === "web" ? "web services" : "DNS records")}</span>`) },
      { field: "vuln_id", title: "Finding id", hidden: true, filter: "text", render: (r) => (r.vuln_id ? `<span class="font-mono text-[12px]">${esc(r.vuln_id)}</span>` : `<span class="text-muted">—</span>`) },
      { field: "port", title: "Ports", hidden: true, sortable: false, render: (r) => ((r.ports || []).length ? `<span class="font-mono text-[12px]">${esc(r.ports.join(", "))}</span>` : `<span class="text-muted">—</span>`), csv: (r) => (r.ports || []).join(" ") },
      { field: "affected", title: "Affected", filter: "number", width: 94, align: "right", sortFirst: "desc", tooltip: (r) => `${plural(r.affected, "asset")}${r.endpoints > r.affected ? ` · ${fmt(r.endpoints)} items` : ""}`,
        render: (r) => `<span class="tnum font-semibold text-fg">${fmt(r.affected)}</span>${r.endpoints > r.affected ? ` <span class="text-[11px] text-muted tnum">· ${fmt(r.endpoints)}</span>` : ""}` },
      { field: "endpoints", title: "Items", filter: "number", hidden: true, align: "right", render: (r) => num(r.endpoints) },
      { field: "open", title: "Open", filter: "number", width: 90, align: "right", value: (r) => r.open + r.in_progress, tooltip: (r) => `${fmt(r.open + r.in_progress)} open${r.in_progress ? ` · ${fmt(r.in_progress)} in progress` : ""}`,
        render: (r) => `${num(r.open + r.in_progress, "text-fg")}${r.in_progress ? ` <span class="text-[11px] text-info tnum">· ${fmt(r.in_progress)} ip</span>` : ""}` },
      { field: "accepted", title: "Accepted", filter: "number", width: 94, align: "right", hidden: true, render: (r) => (noAcc(r) ? na : num(r.accepted, "text-fg2")) },
      { field: "fixed", title: "Fixed", filter: "number", width: 76, align: "right", render: (r) => (noFix(r) ? na : num(r.fixed, "text-good")) },
      { field: "new", title: "New", filter: "number", hidden: true, align: "right", render: (r) => num(r.new, "text-serious") },
      { field: "kev", title: "KEV", hidden: true, labels: { yes: "Known exploited", no: "Not on KEV" }, value: (r) => (r.kev ? "yes" : "no"), render: (r) => (r.kev ? tag("KEV", "bg-crit/12 text-crit") : `<span class="text-muted">—</span>`) },
      { field: "epss", title: "EPSS", filter: "number", headerTitle: "EPSS, percent (0–100)", width: 90, align: "right", value: (r) => (r.epss == null ? "" : Math.round(Number(r.epss) * 1000) / 10), render: (r) => `<span class="tnum ${n0(r.epss) >= 0.5 ? "text-serious font-medium" : "text-fg2"}">${epssTxt(r.epss)}</span>` },
      { field: "cvss", title: "CVSS", filter: "number", hidden: true, align: "right", render: (r) => (r.cvss == null ? `<span class="text-muted">—</span>` : `<span class="tnum">${esc(Number(r.cvss).toFixed(1))}</span>`) },
      { field: "first_seen", title: "First seen", filter: "date", hidden: true, render: (r) => esc(dform(r.first_seen)) },
      { field: "last_seen", title: "Last seen", filter: "date", width: 100, render: (r) => esc(rel(r.last_seen)), tooltip: (r) => dform(r.last_seen) },
      { field: "sla", title: "SLA", filter: "date", headerTitle: "SLA due date", width: 116, render: slaCell, value: (r) => r.sla_due || "", tooltip: (r) => (r.sla_due ? `Due ${dform(r.sla_due)}` : "") },
      { field: "owner", title: "Owner", hidden: true, render: (r) => (r.owner ? esc(r.owner) : `<span class="text-muted">—</span>`) },
    ];

    /* ---------------------------------------------------------------- expanded risk (a panel inside its table row) */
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
      return `<div class="grid grid-cols-1 xl:grid-cols-[minmax(0,320px)_minmax(0,1fr)] gap-4">
        <div class="space-y-3 min-w-0">
          ${r.description ? `<div><div class="text-[11px] font-semibold uppercase tracking-wide text-muted mb-1">Why it matters</div><p class="text-[12.5px] text-fg2 leading-relaxed">${esc(r.description)}</p></div>` : ""}
          <div><div class="text-[11px] font-semibold uppercase tracking-wide text-muted mb-1 flex items-center gap-1.5">Remediation${r.remediation_generic ? `<span class="normal-case tracking-normal font-normal text-muted">(general guidance)</span>` : ""}</div>
            <div class="rounded-lg border border-border bg-surface px-3 py-2.5 text-[12.5px] text-fg leading-relaxed flex gap-2">${ph("wrench", "text-[14px] text-accent mt-0.5 shrink-0")}<span>${esc(r.remediation || "No remediation text from the engines.")}</span></div></div>
          <dl class="grid grid-cols-2 gap-x-3 gap-y-2 text-[12.5px]">${meta.map(([k, val]) => `<div class="min-w-0"><dt class="text-[11px] text-muted">${k}</dt><dd class="text-fg truncate">${val}</dd></div>`).join("")}</dl>
          <div class="flex flex-wrap gap-2 pt-1">${link ? `<a href="${link[0]}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(link[2], "text-[14px]")}${esc(link[1])}${ph("arrow-right", "text-[12px]")}</a>` : ""}</div>
        </div>
        <div class="min-w-0" data-rkassets="${esc(r.key)}"></div></div>`;
    }

    const aState = (key) => (AS[key] = AS[key] || { status: F.status === "fixed" ? "fixed" : F.status === "accepted" ? "accepted" : F.status === "all" ? "all" : "open", sel: new Set(), init: null, t: null });
    const riskOf = (key) => (t ? t.rows() : []).find((r) => r.key === key) || ((D && D.rows) || []).find((r) => r.key === key);

    function mountAssets(key, box) {
      const st = aState(key), r = riskOf(key);
      const triage = !!(r && r.triage && isAdmin());
      const isDns = key.startsWith("dns:");
      const statusTabs = (r && r.kind === "finding") || isDns ? ASTAT : ASTAT.filter((s) => s[0] !== "accepted");
      box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-2">
          <div class="text-[13px] font-semibold text-fg mr-1">Affected assets <span data-rkan class="text-muted font-normal tnum"></span></div>
          <div class="inline-flex h-8 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Asset status">${statusTabs.map(([k, l]) => `<button type="button" data-rkas="${k}" aria-pressed="${st.status === k}" class="h-full px-2.5 rounded-md text-[12px] whitespace-nowrap ${st.status === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${l}</button>`).join("")}</div></div>
        ${triage ? `<div data-rkbulk class="hidden flex-wrap items-center gap-2 rounded-lg border border-accent/30 bg-accent/5 px-3 py-2 mb-2 text-[12.5px]">
          <span class="font-medium text-fg" data-rkseln></span>
          <button type="button" data-rkselall class="text-accent hover:underline"></button>
          <span class="text-muted ml-1">Set to:</span>
          <button type="button" data-rkbulkset="in-progress" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">In progress</button>
          <button type="button" data-rkbulkset="accepted" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">Accept risk</button>
          <button type="button" data-rkbulkset="fixed" class="h-7 px-2.5 rounded-md border border-good/30 bg-good/10 text-good hover:bg-good/20">Fixed</button>
          <button type="button" data-rkbulkset="open" class="h-7 px-2.5 rounded-md border border-border bg-surface text-fg2 hover:border-borderStrong">Reopen</button>
          <button type="button" data-rkselclear class="ml-auto text-muted hover:text-fg">Clear</button></div>` : ""}
        <div data-rkat class="rounded-lg border border-border bg-surface overflow-hidden"></div>
        ${r && r.kind === "finding" && !isAdmin() ? `<div class="text-[11.5px] text-muted mt-2">Triage is for admins; you can view every affected asset.</div>` : ""}
        ${r && r.kind === "exposure" && !isDns ? `<div class="text-[11.5px] text-muted mt-2">Derived from the inventory: it clears when the next scan no longer sees it.</div>` : ""}`;
      const paintSel = () => {
        const b = box.querySelector("[data-rkbulk]"); if (!b) return;
        b.classList.toggle("hidden", !st.sel.size); b.classList.toggle("flex", !!st.sel.size);
        b.querySelector("[data-rkseln]").textContent = `${plural(st.sel.size, "finding")} selected`;
        const all = b.querySelector("[data-rkselall]"), tot = st.t ? st.t.total() : 0;
        all.textContent = `Select all ${fmt(tot)}`; all.classList.toggle("hidden", tot <= st.sel.size);
      };
      const STL = { open: "Open", in_progress: "In progress", accepted: "Accepted", fixed: "Fixed" };
      const cols = [
        { field: "asset", title: "Asset", filter: "text", minWidth: 150, widthGrow: 1.4, tooltip: (a) => [a.asset, a.hostname].filter(Boolean).join(" · "),
          render: (a) => (a.ip ? `${ipLink(a.ip)}${a.hostname ? ` <span class="text-[11px] text-muted">${esc(a.hostname)}</span>` : ""}` : `<span class="font-mono text-[12.5px] text-fg">${esc(a.asset)}</span>`), csv: (a) => a.asset },
        isDns ? null : { field: "port", title: "Port", width: 84, render: (a) => `<span class="font-mono text-[12px] text-fg2">${esc(a.port == null ? "—" : a.port)}</span>` },
        { field: "target", title: "Seed", minWidth: 100, render: (a) => esc(a.target || "—") },
        { field: "detail", title: "Detail", filter: "text", minWidth: 140, widthGrow: 2, tooltip: (a) => a.detail || "",
          render: (a) => `${a.url ? `<a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer" class="text-accent hover:underline">${esc(a.detail || a.url)}</a>` : esc(a.detail || "—")}${a.new ? ` <span class="text-[11px] text-serious">new</span>` : ""}` },
        { field: "status", title: "Status", width: 104, labels: STL, render: (a) => { const sp = STATUS_PILL[a.status] || STATUS_PILL.open; return `<span class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium ${sp[1]}">${sp[0]}</span>`; } },
        { field: "first_seen", title: "First seen", filter: "date", width: 116, render: (a) => esc(dform(a.first_seen)) },
        { field: "last_seen", title: "Last seen", filter: "date", hidden: true, render: (a) => esc(dform(a.last_seen)) },
        { field: "hostname", title: "Host name", hidden: true, render: (a) => esc(a.hostname || "—") },
        { field: "asn", title: "ASN", hidden: true, render: (a) => esc(a.asn || "—") },
        { field: "new", title: "New", hidden: true, labels: { yes: "New in the latest scan", no: "Seen before" }, value: (a) => (a.new ? "yes" : "no"), render: (a) => (a.new ? "new" : "—") },
      ];
      const url = `/api/easm/risks/${encodeURIComponent(key)}/assets`;
      const make = () => {
        if (st.t) st.t.destroy();
        st.t = easmTable(box.querySelector("[data-rkat]"), {
          key: "riskassets", mode: "remote", url, columns: cols, params: () => ({ status: st.status, target: F.target }),
          initial: st.init || undefined, pageSizes: [10, 25, 50, 100], pageSize: 10, maxHeight: "440px",
          searchPlaceholder: "Filter assets", exportName: "risk_assets",
          exportCsv: (p) => EX.download(`/risks/${encodeURIComponent(key)}/assets?${qs(p)}`, "the affected assets"),
          empty: () => `No ${st.status === "all" ? "" : (ASTAT.find((s) => s[0] === st.status) || ["", ""])[1].toLowerCase() + " "}affected assets.`,
          selectable: triage ? { id: (a) => a.id, initial: [...st.sel], onChange: (ids) => { st.sel = new Set(ids.map(Number)); paintSel(); } } : undefined,
          onLoad: (d) => { const n = box.querySelector("[data-rkan]"); if (n) n.textContent = fmt(d.total || 0); },
          onChange: (s) => { st.init = { q: s.q, page: s.page, size: s.size, sort: s.sort, filters: s.filters }; paintSel(); },
        });
      };
      make();
      box.addEventListener("click", (e) => {
        const b = e.target.closest("button"); if (!b) return;
        const ds = b.dataset;
        if (ds.rkas) { st.status = ds.rkas; st.sel.clear(); if (st.init) st.init.page = 1; box.querySelectorAll("[data-rkas]").forEach((x) => { const on = x.dataset.rkas === st.status; x.setAttribute("aria-pressed", on); x.className = `h-full px-2.5 rounded-md text-[12px] whitespace-nowrap ${on ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}`; }); make(); paintSel(); return; }
        if (ds.rkselclear != null) { st.sel.clear(); make(); paintSel(); return; }
        if (ds.rkselall != null) {
          api(`/risks/${encodeURIComponent(key)}/assets?${qs({ ...st.t.params(), status: st.status, target: F.target, ids: 1 })}`)
            .then((x) => { (x.ids || []).forEach((i) => st.sel.add(i)); make(); paintSel(); }).catch((er) => toast(er.message, true));
          return;
        }
        if (ds.rkbulkset) bulk(key, ds.rkbulkset);
      });
      paintSel();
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
        t.reload();
      } catch (e) { toast(`Could not update the findings: ${e.message}`, true); }
    }

    // an open risk's panel sits right after its Tabulator row (the basic renderer draws each page's rows once, so it
    // stays until the next page / filter; it is no Tabulator row, so clicks inside it never toggle the risk)
    const ownRows = (root) => [...root.querySelectorAll(".tabulator-row")].filter((x) => x.closest(".et-wrap") === root);
    const keyOf = (rowEl) => rowEl.querySelector("[data-rkrow]")?.dataset.rkrow;
    const fitPanels = () => {
      if (viewStale(v)) return window.removeEventListener("resize", fitPanels);
      const holder = v.querySelector("#rk-table .tabulator-tableholder");
      v.querySelectorAll("#rk-table .rk-panel").forEach((p) => { p.style.width = (holder ? holder.clientWidth : p.parentElement.clientWidth) + "px"; });
    };
    window.addEventListener("resize", fitPanels);
    const dropPanel = (k) => { if (AS[k] && AS[k].t) { try { AS[k].t.destroy(); } catch (e) { /* gone with its rows */ } AS[k].t = null; } };
    const paintPanels = (root) => {
      Object.keys(AS).forEach((k) => { if (AS[k].t && !document.body.contains(AS[k].t.table.element)) dropPanel(k); });
      ownRows(root).forEach((rowEl) => {
        const k = keyOf(rowEl);
        if (!k || !open.has(k)) return;
        const nx = rowEl.nextElementSibling;
        if (nx && nx.dataset && nx.dataset.rkpanel === k) return;
        const r = riskOf(k); if (!r) return;
        const div = document.createElement("div");
        div.className = "rk-panel px-4 sm:px-5 py-4 border-b border-border bg-surface2/40";
        div.style.cssText = "white-space:normal;position:sticky;left:0;box-sizing:border-box";
        div.dataset.rkpanel = k;
        div.innerHTML = panelHtml(r);
        rowEl.after(div);
        rowEl.classList.add("rk-open");
        dropPanel(k);
        mountAssets(k, div.querySelector("[data-rkassets]"));
      });
      fitPanels();
    };
    function toggle(key) {
      open.has(key) ? open.delete(key) : open.add(key);
      syncUrl(false);
      const root = v.querySelector("#rk-table .et-wrap");
      const rowEl = root && ownRows(root).find((x) => keyOf(x) === key);
      if (!rowEl) return;
      const caret = rowEl.querySelector("[data-rkrow]");
      if (caret) caret.innerHTML = ph(open.has(key) ? "caret-down" : "caret-right", "text-[13px]");
      if (open.has(key)) paintPanels(root);
      else { const nx = rowEl.nextElementSibling; if (nx && nx.dataset && nx.dataset.rkpanel === key) nx.remove(); rowEl.classList.remove("rk-open"); dropPanel(key); }
    }

    const initial = easmTable.fromParams(rq, COLUMNS);
    if (!initial.sort && !rq.sort) initial.sort = null;   // the server's order: KEV, severity, reach
    t = easmTable($("#rk-table", v), {
      key: "risks", mode: "remote", url: "/api/easm/risks", params: pageParams, columns: COLUMNS, initial,
      search: true, searchPlaceholder: "Search risks, CVE ids, ports", exportName: "risks", maxHeight: "calc(100vh - 150px)",
      exportCsv: (p) => EX.download(`/risks?${qs(p)}`, `${fmt((D && D.total) || 0)} risk types`),
      empty: "No open risks — every finding and exposure is fixed or accepted.",
      extraChips: pageChips, onClearAll: () => { Object.assign(F, { status: "open", kind: "", target: "", kev: false, new: false, overdue: false }); $("#rk-target", v).value = ""; paintBar(); },
      rowClick: (r) => toggle(r.key),
      onLoad: (d) => { D = d; if (!viewStale(v)) paintSummary(); },
      onRender: (root) => paintPanels(root),
      onChange: () => { syncUrl(pushNext); pushNext = false; },
    });
    const reload = () => { pushNext = true; t.setPage(1); };

    /* ---------------------------------------------------------------- events */
    $("#rk-target", v).onchange = (e) => { F.target = e.target.value; Object.keys(AS).forEach((k) => delete AS[k]); reload(); };
    v.addEventListener("click", (e) => {
      const b = e.target.closest("button, a");
      if (!b || !v.contains(b) || b.closest("[data-rkpanel]")) return;
      const ds = b.dataset;
      if (ds.rks) { F.status = ds.rks; paintBar(); return reload(); }
      if (ds.rkk != null && b.closest("#rk-kind")) { F.kind = ds.rkk; paintBar(); return reload(); }
      if (ds.rkf) { F[ds.rkf] = !F[ds.rkf]; return reload(); }
      if (ds.rksev) { const cur = sevF(), i = cur.indexOf(ds.rksev); const nx = i < 0 ? [...cur, ds.rksev] : cur.filter((x) => x !== ds.rksev); pushNext = true; return t.setFilter("severity", nx.length ? { values: nx } : null); }
      if (ds.rkcat) { const cur = catF(), i = cur.indexOf(ds.rkcat); const nx = i < 0 ? [...cur, ds.rkcat] : cur.filter((x) => x !== ds.rkcat); pushNext = true; return t.setFilter("category", nx.length ? { values: nx } : null); }
      if (ds.rkopen) {
        const key = ds.rkopen;
        const onPage = t.rows().some((r) => r.key === key);
        if (!onPage) { const r = riskOf(key); open.add(key); if (r) t.setSearch(r.vuln_id || r.name); return; }
        if (!open.has(key)) toggle(key);
        const rowEl = [...v.querySelectorAll("#rk-table [data-rkrow]")].find((x) => x.dataset.rkrow === key);
        if (rowEl) rowEl.closest(".tabulator-row").scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  VIEWS.risks = risksView;
  if (!NAV.some((n) => n[0] === "risks")) {
    const at = NAV.findIndex((n) => n[0] === "vulns");
    NAV.splice(at < 0 ? NAV.length : at, 0,
      ["risks", "Risks", "Risk", "shield-warning", "Findings and exposures grouped by risk type — how many assets each one touches, what is new and what to fix first."]);
  }
})();
