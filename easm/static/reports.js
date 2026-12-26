/* reports.js — Reports & operations page (loads after app.js).
   Change digest, executive summary, filtered exports, certificate expiry, finding SLA workflow, bulk seed import and the
   scan budget. Backend: easm/opsapi.py (/reports/*, /workflow/*, /seeds/import, /seeds/budget). */
(function () {
  const TABS = [["digest", "Change digest", "git-diff"], ["exec", "Executive summary", "presentation-chart"],
    ["exports", "Exports", "download-simple"], ["certs", "Certificates", "certificate"], ["sla", "Findings & SLA", "timer"],
    ["seeds", "Seeds & budget", "list-plus"]];
  const inp = "bg-white border border-border rounded-lg px-2.5 h-8 text-[12.5px] focus:border-[#2f6bed] focus:outline-none";
  const SEV = { critical: "#b3261e", high: "#d1702a", medium: "#c99a1e", low: "#2f6fb0", info: "#5a6273", unknown: "#5a6273" };
  const sevPill = (s) => `<span class="inline-flex rounded px-1.5 py-px text-[11px] font-semibold text-white" style="background:${SEV[(s || "unknown").toLowerCase()] || SEV.unknown}">${esc(s || "unknown")}</span>`;
  const tile = (label, value, tone = "") => `<div class="rounded-lg bg-surface2 px-4 py-3 min-w-[130px]"><div class="text-[11.5px] text-muted">${esc(label)}</div><div class="text-[17px] font-semibold tnum ${tone}">${esc(value)}</div></div>`;
  const table = (cols, rows, empty) => rows.length ? `<div class="overflow-x-auto"><table class="w-full text-[12.5px]"><thead><tr class="text-left text-muted border-b border-border">${cols.map((c) => `<th class="px-2 py-2 font-medium">${esc(c[0])}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr class="border-b border-border/40">${cols.map((c) => `<td class="px-2 py-1.5 align-top">${c[1](r)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : `<div class="text-[12.5px] text-muted py-4">${esc(empty || "Nothing to show.")}</div>`;
  /* data lists are the shared console table (static/etable.js); `table` above stays for the small fixed summaries */
  const etab = (host, o) => host ? easmTable(host, Object.assign({ search: false, maxHeight: "460px", pageSize: 25 }, o)) : null;
  const assetCol = { field: "asset", title: "Asset", filter: "text", width: 190, value: (r) => `${r.ip}:${r.port}`, sortValue: (r) => `${r.ip}`, render: (r) => `<a href="#" data-host="${esc(r.ip)}" class="font-mono hover:text-accent">${esc(r.ip)}:${esc(r.port)}</a>` };
  const qs = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
  const link = (path, label, icon) => `<a class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]" href="/api/easm${path}" target="_blank" rel="noopener">${ph(icon || "download-simple", "text-[13px]")}${esc(label)}</a>`;
  let seeds = [];

  async function view(v) {
    const tab = (state.routeQuery && state.routeQuery.tab) || "digest";
    try { seeds = (await api("/targets")).rows || []; } catch (_e) { seeds = []; }
    v.innerHTML = `<div class="space-y-4 anim max-w-[1200px]">
      <div class="flex flex-wrap gap-1.5">${TABS.map(([id, label, icon]) => `<a href="#reports?tab=${id}" class="btn ${id === tab ? "btn-accent" : "btn-ghost"} h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(icon, "text-[13px]")}${esc(label)}</a>`).join("")}</div>
      <div id="rp-body"></div></div>`;
    const body = $("#rp-body", v);
    body.innerHTML = `<div class="card p-6 text-muted text-[13px]">Loading…</div>`;
    try { await ({ digest, exec, exports, certs, sla, seeds: seedsTab }[tab] || digest)(body); }
    catch (e) { body.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; }
  }
  const seedSelect = (id, sel) => `<select id="${id}" class="${inp}"><option value="">All seeds</option>${seeds.map((t) => `<option value="${t.id}" ${String(sel) === String(t.id) ? "selected" : ""}>${esc(t.label || t.value)}</option>`).join("")}</select>`;

  async function digest(b, opts = { period: "daily", seed: "" }) {
    const d = await api("/reports/digest?" + qs({ period: opts.period, seed: opts.seed, limit: 2000 }));   // the tables page the rows (200 cut lists short)
    const st = await api("/reports/status").catch(() => ({}));
    const sm = d.summary, q = qs({ period: opts.period, seed: opts.seed });
    b.innerHTML = `<section class="card p-5 space-y-4">
      <div class="flex flex-wrap items-center gap-2">
        <select id="dg-period" class="${inp}">${[["daily", "Last 24 hours"], ["weekly", "Last 7 days"], ["last-scan", "Since the latest scan"]].map(([k, l]) => `<option value="${k}" ${k === opts.period ? "selected" : ""}>${l}</option>`).join("")}</select>
        ${seedSelect("dg-seed", opts.seed)}
        <span class="flex-1"></span>
        ${link(`/reports/digest?${q}&format=html`, "Open HTML", "file-html")}${link(`/reports/digest?${q}&format=csv`, "CSV")}
        <button id="dg-send" class="btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("paper-plane-tilt", "text-[13px]")}Send now</button>
      </div>
      <div class="text-[12px] text-muted">${esc(d.window)} · ${st.digest ? (st.digest.enabled ? `sent every ${st.digest.every_hours} h through ${esc((st.digest.channels || []).join(", ") || "no configured channel")}` : "scheduled sending is off (Settings: digest_enabled)") : ""}</div>
      <div class="flex flex-wrap gap-2.5">
        ${tile("New hosts", fmt(sm.new_hosts))}${tile("Hosts offline", fmt(sm.hosts_down))}${tile("New open ports", fmt(sm.new_ports))}${tile("Closed ports", fmt(sm.closed_ports))}
        ${tile("New findings", fmt(sm.new_findings))}${tile("Fixed", fmt(sm.fixed_findings), "text-good")}${tile("New KEV", fmt(sm.new_kev), sm.new_kev ? "text-crit" : "")}
        ${tile(`Certs ≤ ${d.cert_days} d`, fmt(sm.certs_expiring + sm.certs_expired), sm.certs_expired ? "text-crit" : "")}
      </div>
      <div><div class="text-[13px] font-semibold mb-1">New findings</div><div data-rt="nf" class="rounded-lg border border-border overflow-hidden"></div></div>
      <div><div class="text-[13px] font-semibold mb-1">New open ports</div><div data-rt="np" class="rounded-lg border border-border overflow-hidden"></div></div>
      <div><div class="text-[13px] font-semibold mb-1">Certificates</div><div data-rt="ct" class="rounded-lg border border-border overflow-hidden"></div></div>
    </section>`;
    etab($('[data-rt="nf"]', b), { key: "reports.digest.findings", data: d.new_findings || [], exportName: "new-findings", empty: "No new finding in this window.",
      columns: [
        { field: "severity", title: "Severity", width: 120, sortValue: (f) => ({ critical: 5, high: 4, medium: 3, low: 2 })[(f.severity || "").toLowerCase()] || 1, render: (f) => sevPill(f.severity) + (f.kev ? ` <span class="text-[11px] font-semibold text-[#7a1f9c]">KEV</span>` : "") },
        assetCol,
        { field: "vuln_id", title: "Finding", filter: "text", width: 170, render: (f) => `<span class="font-mono text-[12px]">${esc(f.vuln_id)}</span>` },
        { field: "name", title: "Name", filter: "text", widthGrow: 3, minWidth: 220 },
        { field: "evidence", title: "Evidence", width: 120 },
      ] });
    etab($('[data-rt="np"]', b), { key: "reports.digest.ports", data: d.new_ports || [], exportName: "new-open-ports", empty: "No newly open port.",
      columns: [assetCol, { field: "service", title: "Service", width: 150 },
        { field: "product", title: "Product", filter: "text", widthGrow: 2, minWidth: 180, value: (p) => [p.product, p.version].filter(Boolean).join(" ") },
        { field: "risk", title: "Risk", filter: "number", width: 90, align: "right" }] });
    etab($('[data-rt="ct"]', b), { key: "reports.digest.certs", data: d.certificates || [], exportName: "certificates", empty: "No certificate expires in this window.",
      columns: [assetCol, { field: "subject", title: "Subject", filter: "text", widthGrow: 2, minWidth: 200 },
        { field: "expires", title: "Expires", filter: "date", width: 120, render: (c) => esc((c.expires || "").slice(0, 10)) },
        { field: "days_left", title: "Days left", filter: "number", width: 100, align: "right", render: (c) => `<span class="${c.days_left < 0 ? "text-crit font-semibold" : ""}">${esc(c.days_left)}</span>` }] });
    const again = () => digest(b, { period: $("#dg-period", b).value, seed: $("#dg-seed", b).value });
    $("#dg-period", b).onchange = again; $("#dg-seed", b).onchange = again;
    $("#dg-send", b).onclick = async () => {
      try { const r = await api("/reports/digest/send", { method: "POST", body: { period: opts.period, seed: opts.seed || null } }); toast(r.detail, !r.ok); }
      catch (e) { toast(e.message, true); }
    };
  }

  async function exec(b) {
    b.innerHTML = `<section class="card p-5 space-y-3">
      <div class="text-[13px] text-muted">A one-page summary for management: risk grade, what needs action first, riskiest assets, exposed services, SLA and certificates. Prints cleanly; no outside assets.</div>
      <div class="flex flex-wrap items-center gap-2">${seedSelect("ex-seed", "")}
        <select id="ex-days" class="${inp}">${[7, 30, 90].map((n) => `<option value="${n}" ${n === 30 ? "selected" : ""}>changes over ${n} days</option>`).join("")}</select>
        <span id="ex-links" class="flex gap-2"></span></div></section>`;
    const upd = () => { const q = qs({ seed: $("#ex-seed", b).value, days: $("#ex-days", b).value }); $("#ex-links", b).innerHTML = link(`/reports/executive?${q}`, "Open", "arrow-square-out") + link(`/reports/executive?${q}&download=1`, "Download HTML"); };
    $("#ex-seed", b).onchange = upd; $("#ex-days", b).onchange = upd; upd();
  }

  async function exports(b) {
    b.innerHTML = `<section class="card p-5 space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <select id="xp-kind" class="${inp}">${["findings", "hosts", "ports", "certificates"].map((k) => `<option>${k}</option>`).join("")}</select>
        ${seedSelect("xp-seed", "")}
        <input id="xp-sev" class="${inp} w-[190px]" placeholder="severity: critical|high"/>
        <input id="xp-status" class="${inp} w-[190px]" placeholder="status (findings / certificates)"/>
        <label class="text-[12.5px] inline-flex items-center gap-1"><input id="xp-kev" type="checkbox"/>KEV only</label>
        <input id="xp-days" class="${inp} w-[130px]" placeholder="first seen ≤ N days"/>
        <input id="xp-q" class="${inp} w-[160px]" placeholder="IP / host contains"/>
        <span id="xp-links" class="flex gap-2"></span></div>
      <div class="text-[11.5px] text-muted">Findings status: open, in-progress, accepted_risk, false_positive, fixed or all (default open|in-progress). Certificates status: expired, expiring, soon, ok. Cells that a spreadsheet would run as a formula are prefixed with '.</div></section>`;
    const upd = () => {
      const kind = $("#xp-kind", b).value;
      const q = qs({ seed: $("#xp-seed", b).value, severity: $("#xp-sev", b).value.trim(), status: $("#xp-status", b).value.trim(), kev: $("#xp-kev", b).checked ? 1 : "", since_days: $("#xp-days", b).value.trim(), q: $("#xp-q", b).value.trim() });
      $("#xp-links", b).innerHTML = link(`/reports/export/${kind}?fmt=csv&${q}`, "CSV") + link(`/reports/export/${kind}?fmt=json&${q}`, "JSON");
    };
    b.querySelectorAll("input,select").forEach((x) => { x.oninput = upd; x.onchange = upd; }); upd();
  }

  async function certs(b, status = "expired|expiring") {
    const d = await api("/reports/certificates?" + qs({ status, size: 1 }));   // counts; the table pages the rows
    const c = d.counts;
    b.innerHTML = `<section class="card p-5 space-y-4">
      <div class="flex flex-wrap gap-2.5">${tile("Expired", fmt(c.expired), c.expired ? "text-crit" : "")}${tile(`Expiring ≤ ${d.alert_days} d`, fmt(c.expiring))}${tile("Within 90 d", fmt(c.soon))}${tile("Healthy", fmt(c.ok), "text-good")}</div>
      <div class="flex flex-wrap items-center gap-2"><select id="ct-st" class="${inp}">${[["expired|expiring", "Expired or expiring"], ["soon", "Within 90 days"], ["", "All"]].map(([k, l]) => `<option value="${k}" ${k === status ? "selected" : ""}>${l}</option>`).join("")}</select>
        <span class="flex-1"></span>${link(`/reports/export/certificates?fmt=csv&${qs({ status })}`, "CSV")}
        <button id="ct-check" class="btn btn-ghost h-8 px-3 text-[12.5px]">Check and alert now</button></div>
      <div data-rt="certs" class="rounded-lg border border-border overflow-hidden"></div>
    </section>`;
    etab($('[data-rt="certs"]', b), { key: "reports.certs", mode: "remote", url: "/api/easm/reports/certificates", params: () => ({ status }), exportButton: false, search: true,
      searchPlaceholder: "IP, host, subject or issuer", maxHeight: "calc(100vh - 340px)", empty: "No certificate matches.",
      columns: [assetCol, { field: "hostname", title: "Host", filter: "text", width: 200 },
        { field: "subject", title: "Subject", filter: "text", widthGrow: 2, minWidth: 200 }, { field: "issuer", title: "Issuer", widthGrow: 2, minWidth: 180 },
        { field: "expires", title: "Expires", filter: "date", width: 115, render: (r) => esc((r.expires || "").slice(0, 10)) },
        { field: "days_left", title: "Days left", filter: "number", width: 100, align: "right", render: (r) => `<span class="${r.days_left < 0 ? "text-crit font-semibold" : ""}">${esc(r.days_left ?? "—")}</span>` },
        { field: "status", title: "Status", width: 110 }, { field: "grade", title: "Grade", width: 90 }] });
    $("#ct-st", b).onchange = () => certs(b, $("#ct-st", b).value);
    $("#ct-check", b).onclick = async () => { try { const r = await api("/reports/certificates/check", { method: "POST", body: {} }); toast(r.raised ? `${plural(r.raised, "alert")} raised` : (r.detail || "No new certificate to alert on")); } catch (e) { toast(e.message, true); } };
  }

  async function sla(b, f = { status: "open|in-progress", overdue: "", assignee: "" }) {
    const s = await api("/workflow/sla");
    const STS = ["open", "in-progress", "accepted_risk", "false_positive", "fixed"];
    b.innerHTML = `<section class="card p-5 space-y-4">
      <div class="flex flex-wrap gap-2.5">${tile("Open", fmt(s.open))}${tile("Overdue", fmt(s.overdue), s.overdue ? "text-crit" : "")}${tile("Within SLA", s.within_sla_pct + "%")}${tile("Accepted risk", fmt(s.statuses.accepted_risk))}${tile("False positive", fmt(s.statuses.false_positive))}</div>
      ${table([["Severity", (r) => sevPill(r.severity)], ["SLA days", (r) => esc(r.sla_days || "none")], ["Open", (r) => fmt(r.open)], ["Overdue", (r) => `<span class="${r.overdue ? "text-crit font-semibold" : ""}">${fmt(r.overdue)}</span>`], ["Due in 7 d", (r) => fmt(r.due_7d)], ["Oldest (days)", (r) => fmt(r.oldest_days)]], s.by_severity.filter((r) => r.open))}
      <div class="flex flex-wrap items-center gap-2">
        <select id="sl-st" class="${inp}">${["open|in-progress", ...STS, "all"].map((k) => `<option ${k === f.status ? "selected" : ""}>${k}</option>`).join("")}</select>
        <label class="text-[12.5px] inline-flex items-center gap-1"><input id="sl-over" type="checkbox" ${f.overdue ? "checked" : ""}/>Overdue only</label>
        <input id="sl-as" class="${inp} w-[160px]" placeholder="assignee (- = none)" value="${esc(f.assignee)}"/>
        <span class="text-[12px] text-muted" data-sl-n></span></div>
      <div data-rt="sla" class="rounded-lg border border-border overflow-hidden"></div>
    </section>`;
    const again = () => sla(b, { status: $("#sl-st", b).value, overdue: $("#sl-over", b).checked ? "1" : "", assignee: $("#sl-as", b).value.trim() });
    $("#sl-st", b).onchange = again; $("#sl-over", b).onchange = again; $("#sl-as", b).onchange = again;
    const put = async (id, body) => { try { await api("/workflow/findings/" + id, { method: "PUT", body }); toast("Saved"); } catch (e) { toast(e.message, true); } };
    etab($('[data-rt="sla"]', b), { key: "reports.sla", mode: "remote", url: "/api/easm/workflow/findings", params: () => f, exportButton: false, search: true,
      searchPlaceholder: "IP, finding or name", maxHeight: "calc(100vh - 360px)", empty: "No finding matches.",
      onLoad: (d) => { const n = $("[data-sl-n]", b); if (n) n.textContent = plural(d.total, "finding"); },
      onRender: (root) => {
        root.querySelectorAll("[data-st]").forEach((x) => { x.onchange = () => put(x.dataset.st, { status: x.value }); });
        root.querySelectorAll("[data-as]").forEach((x) => { x.onchange = () => put(x.dataset.as, { assignee: x.value.trim() }); });
      },
      columns: [
        { field: "severity", title: "Severity", width: 110, render: (r) => sevPill(r.severity) },
        assetCol,
        { field: "vuln_id", title: "Finding", filter: "text", width: 170, render: (r) => `<span class="font-mono text-[12px]">${esc(r.vuln_id)}</span>` },
        { field: "name", title: "Name", filter: "text", widthGrow: 2, minWidth: 180, hidden: true },
        { field: "workflow_status", title: "Status", width: 160, render: (r) => `<select data-st="${r.id}" class="${inp}">${STS.map((k) => `<option ${k === r.workflow_status ? "selected" : ""}>${k}</option>`).join("")}</select>` },
        { field: "assignee", title: "Assignee", width: 150, render: (r) => `<input data-as="${r.id}" class="${inp} w-[120px]" value="${esc(r.assignee)}"/>` },
        { field: "due_at", title: "Due", filter: "date", width: 115, render: (r) => `<span class="${r.overdue ? "text-crit font-semibold" : ""}">${esc((r.due_at || "").slice(0, 10) || "—")}</span>` },
        { field: "days_open", title: "Age (d)", filter: "number", width: 95, align: "right" },
      ] });
  }

  async function seedsTab(b) {
    const bu = await api("/seeds/budget?hours=24");
    b.innerHTML = `<section class="card p-5 space-y-3">
      <div class="text-[14px] font-semibold">Scan budget</div>
      <div class="flex flex-wrap gap-2.5">${tile("Due now", `${fmt(bu.due_now.seeds)} seeds · ${fmt(bu.due_now.addresses)} IPs`, bu.due_now.seeds ? "text-warn" : "")}${tile("Due in 24 h", `${fmt(bu.due_in_window.seeds)} seeds · ${fmt(bu.due_in_window.addresses)} IPs`)}${tile("Never scanned", fmt(bu.never_scanned))}${tile("Estimated time", bu.estimated_hours == null ? "no finished scan yet" : `${bu.estimated_hours} h at ${bu.parallel_scans} parallel`, bu.fits_in_window === false ? "text-crit" : "")}</div>
      ${bu.scheduler_on ? "" : `<div class="text-[12.5px] text-[#9a6200]">The background scheduler is off (Settings: auto_scan_minutes), so due seeds wait for a manual scan.</div>`}
      ${table([["Day", (d) => esc(d.date)], ["Seeds", (d) => fmt(d.seeds)], ["Addresses", (d) => fmt(d.addresses)]], bu.per_day)}
    </section>
    <section class="card p-5 space-y-3">
      <div class="text-[14px] font-semibold">Import seeds</div>
      <div class="text-[12px] text-muted">IPs, CIDRs, a-b ranges and domains: one per line or comma separated, or CSV with a <span class="font-mono">value</span> column (optional label, owner, tags, lob, schedule_minutes, note). Duplicates and addresses an existing seed already covers are skipped. Nothing is scanned by the import; new seeds are due at once and the scheduler runs them as capacity allows.</div>
      <textarea id="si-text" rows="8" class="w-full bg-white border border-border rounded-lg p-2.5 font-mono text-[12.5px]" placeholder="203.0.113.0/24&#10;198.51.100.7&#10;edge.example.com"></textarea>
      <div class="flex flex-wrap items-center gap-2"><input id="si-file" type="file" accept=".txt,.csv" class="text-[12px]"/>
        <input id="si-owner" class="${inp} w-[140px]" placeholder="owner"/><input id="si-tags" class="${inp} w-[140px]" placeholder="tags"/><input id="si-lob" class="${inp} w-[140px]" placeholder="line of business"/>
        <select id="si-sched" class="${inp}">${[[1440, "every day"], [10080, "every week"], [0, "no schedule"]].map(([m, l]) => `<option value="${m}" ${m === 10080 ? "selected" : ""}>${l}</option>`).join("")}</select>
        <label class="text-[12.5px] inline-flex items-center gap-1"><input id="si-ov" type="checkbox"/>add ranges that contain seeds</label>
        <span class="flex-1"></span><button id="si-check" class="btn btn-ghost h-8 px-3 text-[12.5px]">Check</button><button id="si-go" class="btn btn-accent h-8 px-3 text-[12.5px]">Import</button></div>
      <div id="si-out"></div></section>`;
    $("#si-file", b).onchange = async (e) => { const f = e.target.files[0]; if (f) $("#si-text", b).value = await f.text(); };
    const run = async (dry) => {
      const body = { text: $("#si-text", b).value, dry_run: dry, owner: $("#si-owner", b).value, tags: $("#si-tags", b).value, lob: $("#si-lob", b).value, schedule_minutes: Number($("#si-sched", b).value), confirm_overlap: $("#si-ov", b).checked };
      try {
        const r = await api("/seeds/import", { method: "POST", body });
        const counts = Object.entries(r.counts).map(([k, n]) => `${fmt(n)} ${k.replace("_", " ")}`).join(" · ");
        $("#si-out", b).innerHTML = `<div class="text-[12.5px] font-medium mb-2">${dry ? "Check" : "Imported"}: ${esc(counts)} · ${fmt(r.addresses)} addresses</div>` +
          `<div data-rt="imp" class="rounded-lg border border-border overflow-hidden"></div>`;
        etab($('[data-rt="imp"]', b), { key: "reports.import", data: r.rows.filter((x) => x.status !== (dry ? "would_add" : "added")), exportName: "seed-import", search: true,
          empty: "Every entry is new and valid.",
          columns: [{ field: "line", title: "Line", filter: "number", width: 80, align: "right" },
            { field: "input", title: "Entry", filter: "text", widthGrow: 2, minWidth: 180, render: (x) => `<span class="font-mono">${esc(x.input)}</span>` },
            { field: "value", title: "Seed", filter: "text", widthGrow: 2, minWidth: 160, render: (x) => `<span class="font-mono">${esc(x.value)}</span>` },
            { field: "status", title: "Result", width: 150, render: (x) => esc(String(x.status || "").replace("_", " ")) },
            { field: "reason", title: "Why", filter: "text", widthGrow: 3, minWidth: 200 }] });
        if (!dry && r.added) toast(`${plural(r.added, "seed")} added`);
      } catch (e) { toast(e.message, true); }
    };
    $("#si-check", b).onclick = () => run(true);
    $("#si-go", b).onclick = () => run(false);
  }

  Object.assign(VIEWS, { reports: view });
})();
