/* ops.js — Scan Records, Activity Logbook, Rules & alerts and Domain security (loads after app.js and r7views.js).

   #scans                      completed scan history (seed, profile, result, issues by severity, coverage)
   #scans?id=N[&tab=…]         one scan: summary boxes, profile / duration / targets / checks / settings, a dashed
                               warning when coverage was incomplete, tabs Issues · Targets · Scanned URLs · Evidence,
                               and the screenshot viewer (&shots=1 opens it)
   #logbook                    every observation change, filter tree by type, expandable diffs; Changes card
   #logbook?domain=x           one domain's activity, discovery path and overview
   #rules[?rule=key]           alert rules, routing and notification channels; one rule's evaluation history
   #domains?tab=security       SPF / DMARC / MX / CAA / DNSSEC checks from the recorded DNS records

   Backend: easm/ui_ops.py (read-only). Switches go through PUT /api/easm/settings, tests through POST /notify/test. */
(function () {
  "use strict";

  const SEVS = [["critical", "Critical", "bg-crit/10", "text-crit"], ["high", "High", "bg-serious/10", "text-serious"],
    ["medium", "Medium", "bg-warn/10", "text-warn"], ["low", "Low", "bg-info/10", "text-info"], ["info", "Info", "bg-surface2", "text-muted"]];
  const SEVL = Object.fromEntries(SEVS.map((s) => [s[0], s]));
  const Q = () => state.routeQuery || {};
  const n0 = (x) => Number(x) || 0;
  const isAdmin = () => typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
  const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && v !== false)).toString();
  const go = (route, o) => { const s = qs(o || {}); location.hash = `#${route}${s ? "?" + s : ""}`; };
  const dfull = (iso) => { if (!iso) return "—"; const d = tsDate(iso); return isNaN(d) ? "—" : d.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const sevPill = (s) => { const m = SEVL[s] || SEVL.info; return `<span class="inline-flex items-center rounded-md px-1.5 py-0.5 text-[11px] font-semibold ${m[2]} ${m[3]}">${m[1]}</span>`; };
  const pill = (txt, cls, icon) => `<span class="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${cls}">${icon ? ph(icon, "text-[12px]") : ""}${esc(txt)}</span>`;
  const seg = (items, cur, attr) => `<div class="flex items-center gap-1 flex-wrap">${items.map(([k, l, n]) => `<button type="button" data-${attr}="${esc(k)}" class="h-8 px-3 rounded-lg text-[12.5px] font-medium transition-colors ${cur === k ? "bg-accent/10 text-accent" : "text-fg2 hover:bg-surface2"}">${esc(l)}${n != null ? `<span class="ml-1.5 tnum ${cur === k ? "text-accent/70" : "text-muted"}">${fmt(n)}</span>` : ""}</button>`).join("")}</div>`;
  const tabs = (items, cur, attr) => `<div class="flex items-end gap-6 border-b border-border overflow-x-auto">${items.map(([k, l, n, extra]) => `<button type="button" data-${attr}="${esc(k)}" class="relative pb-2.5 pt-1 text-[13.5px] whitespace-nowrap transition-colors ${cur === k ? "text-accent font-semibold" : "text-fg2 hover:text-fg"}">${esc(l)}${n != null ? ` <span class="tnum text-[12px] ${cur === k ? "text-accent/70" : "text-muted"}">${fmt(n)}</span>` : ""}${extra || ""}${cur === k ? `<span class="absolute left-0 right-0 -bottom-px h-[3px] rounded-t bg-accent"></span>` : ""}</button>`).join("")}</div>`;
  const inp = "h-9 rounded-lg border border-border bg-surface px-3 text-[12.5px] text-fg outline-none focus:border-borderStrong";
  const sel = (id, opts, cur, cls = "") => `<select id="${id}" class="${inp} pr-8 ${cls}">${opts.map(([k, l]) => `<option value="${esc(k)}" ${String(cur || "") === String(k) ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
  const empty = (msg, icon = "tray") => `<div class="py-14 text-center text-[13px] text-muted flex flex-col items-center gap-2">${ph(icon, "text-[26px] text-muted/70")}<span>${esc(msg)}</span></div>`;
  const pager = (total, offset, limit, attr) => total <= limit ? "" : `<div class="flex items-center justify-between px-4 py-3 border-t border-border text-[12px] text-muted">
      <span class="tnum">${fmt(offset + 1)}–${fmt(Math.min(total, offset + limit))} of ${fmt(total)}</span>
      <span class="flex gap-1.5"><button data-${attr}="${Math.max(0, offset - limit)}" ${offset ? "" : "disabled"} class="btn btn-ghost h-8 px-2.5 disabled:opacity-40">${ph("caret-left", "text-[13px]")}</button>
      <button data-${attr}="${offset + limit}" ${offset + limit < total ? "" : "disabled"} class="btn btn-ghost h-8 px-2.5 disabled:opacity-40">${ph("caret-right", "text-[13px]")}</button></span></div>`;
  const loading = () => `<div class="py-12 grid place-items-center text-muted">${ph("circle-notch", "spin text-[22px]")}</div>`;
  // a search typed just before leaving the page is dropped: it used to fire on the next page (Scan Records pulled the
  // reader back to the list, Logbook / Domain security rewrote the new page's address)
  const debounce = (fn, ms = 280) => { let t; return (...a) => { clearTimeout(t); const r = state.route, src = a[0] && a[0].target;
    t = setTimeout(() => { if (state.route !== r || (src && src.isConnected === false)) return; fn(...a); }, ms); }; };
  const copyText = async (t) => { try { await navigator.clipboard.writeText(t); toast("Copied"); } catch { toast("Copy is not allowed here", true); } };
  const download = (name, text) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };

  // ================================================================== Scan Records
  const RESULT = {
    passed: ["Passed", "text-good", "check-circle-fill"], issues: ["Issues found", "text-crit", "warning-fill"],
    running: ["Running", "text-accent", "circle-notch"], failed: ["Failed", "text-crit", "x-circle-fill"], cancelled: ["Cancelled", "text-muted", "prohibit"],
  };
  const TRIG = { manual: "Manual scan", schedule: "Scheduled scan", "seed-added": "New seed scan", "daily-delta": "Daily delta scan", "weekly-full": "Weekly full scan", api: "API scan", remote: "Remote scan" };
  const scanTitle = (r) => TRIG[r.trigger] || (r.trigger ? r.trigger.replace(/[-_]/g, " ").replace(/^./, (c) => c.toUpperCase()) + " scan" : "Scan");
  const resultCell = (r) => { const m = RESULT[r.result] || RESULT.passed;
    return `<span class="inline-flex items-center gap-1.5 text-[12.5px] font-semibold ${m[1]}">${ph(m[2], "text-[15px] " + (r.result === "running" ? "spin" : ""))}${m[0]}</span>`; };
  const sevChips = (r) => {
    if (r.result === "running") return `<span class="text-[12px] text-muted">In progress</span>`;
    if (!r.issues) return `<span class="text-[12px] text-muted">No issues</span>`;
    if (r.breakdown_partial && !SEVS.some(([k]) => r.severity[k])) return `<span class="text-[12px] text-fg2 tnum">${plural(r.issues, "issue")}</span><span class="block text-[11px] text-muted" title="The split by severity is kept for each seed's latest scan only; this is an earlier scan">severity split not kept for older scans</span>`;
    return `<span class="inline-flex flex-wrap gap-1">${SEVS.slice(0, 4).map(([k, l, bg, tx]) => `<span title="${l}" class="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-semibold tnum ${r.severity[k] ? bg + " " + tx : "bg-surface2 text-muted/70"}">${l[0]} ${fmt(r.severity[k])}</span>`).join("")}</span>`;
  };

  async function scansView(v) {
    const q = Q();
    if (q.id) return scanDetail(v, q.id);
    const f = { status: q.status || "completed", q: q.q || "", profile: q.profile || "", result: q.result || "", from: q.from || "", to: q.to || "", offset: n0(q.offset) };
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card overflow-hidden">
        <div class="px-4 pt-3 border-b border-border flex flex-wrap items-start gap-2"><div id="sr-tabs" class="min-w-0"></div>
          <a href="#dashboard" class="ml-auto mb-3 btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("broadcast", "text-[13px]")}Scan console</a></div>
        <div class="px-4 py-3 flex flex-wrap items-center gap-2 border-b border-border">
          <label class="relative"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span>
            <input id="sr-q" value="${esc(f.q)}" placeholder="Search seed, scope or #id" class="${inp} pl-8 w-[240px]"/></label>
          <span id="sr-prof"></span>
          ${sel("sr-res", [["", "Any result"], ["issues", "Issues found"], ["passed", "Passed"], ["incomplete", "Incomplete coverage"]], f.result)}
          <label class="inline-flex items-center gap-1.5 text-[12px] text-muted">From<input id="sr-from" type="date" value="${esc(f.from)}" class="${inp} w-[150px]"/></label>
          <label class="inline-flex items-center gap-1.5 text-[12px] text-muted">To<input id="sr-to" type="date" value="${esc(f.to)}" class="${inp} w-[150px]"/></label>
          <button id="sr-clear" class="size-9 grid place-items-center rounded-lg border border-border text-muted hover:text-fg hover:border-borderStrong" title="Clear filters">${ph("x", "text-[14px]")}</button>
        </div>
        <div id="sr-body">${loading()}</div></div></div>`;
    const set = (o) => go("scans", { ...f, offset: 0, ...o, status: (o.status ?? f.status) === "completed" ? "" : (o.status ?? f.status) });
    let d;
    try { d = await api(`/ops/scans?${qs({ status: f.status, q: f.q, profile: f.profile, result: f.result, from: f.from, to: f.to, offset: f.offset, limit: 25 })}`); }
    catch (e) { $("#sr-body", v).innerHTML = `<div class="p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (viewStale(v)) return;
    $("#sr-tabs", v).innerHTML = seg([["completed", "Completed", d.counts.completed], ["running", "Running", d.counts.running], ["failed", "Failed or cancelled", d.counts.failed], ["all", "All", d.counts.all]], f.status, "srt").replace('class="flex', 'class="pb-3 flex');
    $("#sr-prof", v).innerHTML = sel("sr-pf", [["", "Any profile"], ...(d.profiles || []).map((p) => [p.key, p.label])], f.profile);
    const rows = d.rows || [];
    $("#sr-body", v).innerHTML = rows.length ? `<div class="overflow-x-auto"><table class="w-full min-w-[980px] text-[12.5px]">
      <thead><tr class="text-left text-muted border-b border-border"><th class="pl-5 pr-2 py-2.5 font-medium">Scan</th><th class="px-2 py-2.5 font-medium">Issues</th>
        <th class="px-2 py-2.5 font-medium">Targets scanned</th><th class="px-2 py-2.5 font-medium">Duration</th><th class="px-2 py-2.5 font-medium text-right">Result</th><th class="pl-2 pr-5 py-2.5 w-12"></th></tr></thead>
      <tbody>${rows.map((r) => `<tr data-sr-open="${r.id}" class="border-b border-border/60 last:border-0 hover:bg-surface2/50 cursor-pointer align-top">
        <td class="pl-5 pr-2 py-3.5"><div class="flex items-center gap-2"><span class="text-[13.5px] font-semibold text-fg">${esc(scanTitle(r))}</span><span class="text-[11.5px] text-muted tnum">#${r.id}</span></div>
          <div class="mt-1.5 flex flex-wrap items-center gap-1.5"><span class="inline-flex items-center gap-1 rounded-md bg-surface2 px-2 py-0.5 text-[11.5px] font-medium text-fg2">${ph("timer", "text-[12px]")}${esc(r.profile_label)}</span>
            <span class="text-[12px] text-fg2 truncate max-w-[280px]" title="${esc(r.scope)}">${esc(r.seed)}</span>${r.seed !== r.scope ? `<span class="font-mono text-[11px] text-muted">${esc(r.scope)}</span>` : ""}</div></td>
        <td class="px-2 py-3.5">${sevChips(r)}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="tnum">${fmt(r.answered)} of ${fmt(r.addresses)}</span><span class="block text-[11px] text-muted">addresses answered</span></td>
        <td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${fmtDur(r.duration_s)}</td>
        <td class="px-2 py-3.5 text-right whitespace-nowrap">${resultCell(r)}${r.message && (r.result === "failed" || r.result === "cancelled") ? `<span class="block mt-0.5 text-[11px] text-muted truncate max-w-[240px] ml-auto" title="${esc(r.message)}">${esc(r.message)}</span>` : ""}${r.incomplete && !(r.message && (r.result === "failed" || r.result === "cancelled")) ? `<span class="block mt-0.5 text-[11px] text-warn">${ph("warning", "text-[11px]")} Incomplete coverage</span>` : ""}<span class="block text-[11.5px] text-muted mt-0.5" title="${esc(dfull(r.started_at))}">${esc(dfull(r.finished_at || r.started_at))}</span></td>
        <td class="pl-2 pr-5 py-3.5 text-right"><span class="size-8 inline-grid place-items-center rounded-full border border-border text-accent">${ph("dots-three", "text-[16px]")}</span></td></tr>`).join("")}</tbody></table></div>${pager(d.total, f.offset, 25, "srp")}`
      : empty(f.status === "failed" ? "No failed or cancelled scans." : f.status === "running" ? "Nothing is running right now." : "No scans match these filters.", "clock-counter-clockwise");
    v.querySelectorAll("[data-srt]").forEach((b) => b.onclick = () => set({ status: b.dataset.srt }));
    v.querySelectorAll("[data-srp]").forEach((b) => b.onclick = () => go("scans", { ...f, status: f.status === "completed" ? "" : f.status, offset: b.dataset.srp }));
    v.querySelectorAll("[data-sr-open]").forEach((tr) => tr.onclick = () => go("scans", { id: tr.dataset.srOpen }));
    const qi = $("#sr-q", v); qi.oninput = debounce(() => set({ q: qi.value.trim() }), 450);
    $("#sr-pf", v).onchange = (e) => set({ profile: e.target.value });
    $("#sr-res", v).onchange = (e) => set({ result: e.target.value });
    $("#sr-from", v).onchange = (e) => set({ from: e.target.value });
    $("#sr-to", v).onchange = (e) => set({ to: e.target.value });
    $("#sr-clear", v).onclick = () => go("scans", f.status === "completed" ? {} : { status: f.status });
  }

  /* ---------------- one scan */
  const SCAN_TABS = [["issues", "Issues"], ["targets", "Targets"], ["urls", "Scanned URLs"], ["evidence", "Evidence"]];

  async function scanDetail(v, sid) {
    const q = Q(), tab = SCAN_TABS.some(([k]) => k === q.tab) ? q.tab : "issues";
    v.innerHTML = loading();
    let d;
    try { d = await api(`/ops/scans/${encodeURIComponent(sid)}`); }
    catch (e) { v.innerHTML = `<div class="card p-8 text-center"><div class="text-[15px] font-semibold">Scan #${esc(sid)} not found</div><p class="text-[12.5px] text-muted mt-1">${esc(e.message)}</p><a href="#scans" class="btn btn-ghost inline-flex h-9 px-3 items-center mt-4">Back to scan records</a></div>`; return; }
    if (viewStale(v)) return;
    const seed = d.target_id ? `seed=${d.target_id}` : "";
    const reports = [
      ["Executive summary", "HTML · one page for owners", `/api/easm/reports/executive?${seed}&download=1`, "presentation-chart"],
      ["What changed in this scan", "CSV · change digest", `/api/easm/reports/digest?period=last-scan&format=csv&download=1&${seed}`, "git-diff"],
      ["Findings", "CSV · every open finding", `/api/easm/reports/export/findings?fmt=csv&${seed}`, "warning"],
      ["Change digest", "HTML · readable report", `/api/easm/reports/digest?period=last-scan&format=html&download=1&${seed}`, "file-html"],
    ];
    const done = d.bucket !== "running";
    const box = (label, n, k) => { const m = SEVL[k]; return `<div class="rounded-lg ${m[2]} px-3.5 py-2.5 min-w-0"><div class="text-[12px] font-medium text-fg2">${label}</div><div class="text-[20px] font-semibold tnum ${n ? m[3] : "text-muted"}">${d.breakdown_partial && !SEVS.some(([x]) => d.severity[x]) ? "—" : fmt(n)}</div></div>`; };
    const fact = (label, value, sub) => `<div class="min-w-0"><div class="text-[12px] font-semibold text-fg">${label}</div><div class="text-[15px] text-fg mt-1 tnum">${value}</div>${sub ? `<div class="text-[12px] text-muted mt-1 leading-relaxed line-clamp-3" title="${esc(String(sub).replace(/<[^>]+>/g, ""))}">${sub}</div>` : ""}</div>`;
    // a failed / cancelled scan says why under its headline; the coverage box keeps the other reasons
    const cov = (d.coverage || []).filter((c) => !(c.kind === "status" && d.message && (d.result === "failed" || d.result === "cancelled")));
    v.innerHTML = `<div class="space-y-5 anim">
      <div class="card p-5 sm:p-6">
        <div class="flex flex-wrap items-start gap-3">
          <div class="min-w-0 flex-1">
            <h1 class="text-[24px] font-semibold text-fg leading-tight">${esc(scanTitle(d))} <span class="text-muted font-normal text-[17px] tnum">#${d.id}</span></h1>
            <div class="flex items-center gap-1.5 text-[12.5px] mt-1.5"><a href="#scans" class="text-fg2 underline underline-offset-2 hover:text-accent">Scan records</a>${ph("caret-right", "text-[11px] text-muted")}<span class="text-fg">Scan detail</span></div>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2.5 text-[12.5px]">
              ${d.result === "failed" || d.result === "cancelled" ? `<span class="inline-flex items-center gap-1.5 font-semibold ${d.result === "failed" ? "text-crit" : "text-fg2"}">${ph(d.result === "failed" ? "x-circle-fill" : "prohibit", "text-[15px]")}Scan ${d.result === "failed" ? "failed" : "cancelled"}${d.issues ? ` · ${plural(d.issues, "issue")} recorded before it stopped` : ""}</span>`
                : !done ? `<span class="inline-flex items-center gap-1.5 font-semibold text-accent">${ph("circle-notch", "spin text-[15px]")}Running${d.issues ? ` · ${plural(d.issues, "issue")} so far` : ""}</span>`
                : d.issues ? `<span class="inline-flex items-center gap-1.5 font-semibold text-fg">${ph("warning-fill", "text-crit text-[15px]")}${fmt(d.issues)} issue${d.issues === 1 ? "" : "s"} found</span>` : `<span class="inline-flex items-center gap-1.5 font-semibold text-fg">${ph("check-circle-fill", "text-good text-[15px]")}No issues found</span>`}
              <span class="text-fg2">${done ? `${d.result === "failed" ? "Stopped" : d.result === "cancelled" ? "Cancelled" : "Completed"} ${esc(dfull(d.finished_at || d.started_at))}` : `Running since ${esc(dfull(d.started_at))}`}</span>
              <span class="inline-flex items-center gap-1 text-muted min-w-0">${ph("crosshair", "text-[13px]")}<span class="text-fg2">${esc(d.seed)}</span>${d.scope && d.scope !== d.seed ? ` <span class="font-mono text-[11.5px] truncate">${esc(d.scope)}</span>` : ""}</span></div>
            ${(d.result === "failed" || d.result === "cancelled") && d.message ? `<div class="mt-2 text-[12.5px] ${d.result === "failed" ? "text-crit" : "text-fg2"}">${esc(d.message)}</div>` : ""}
          </div>
          <div class="flex flex-wrap items-center gap-2 relative w-full sm:w-auto">
            ${d.screenshots ? `<button id="sd-shots" class="btn btn-ghost h-10 px-3.5 inline-flex items-center gap-1.5">${ph("images", "text-[15px]")}Screenshots <span class="tnum text-muted">${fmt(d.screenshots)}</span></button>` : ""}
            <a href="#artifacts?scan=${d.id}" class="btn btn-ghost h-10 px-3.5 inline-flex items-center gap-1.5">${ph("scroll", "text-[15px]")}Commands</a>
            <button id="sd-rep" class="btn btn-accent h-10 px-4 inline-flex items-center gap-2">${ph("download-simple", "text-[15px]")}Download report${ph("caret-down", "text-[12px]")}</button>
            <div id="sd-rep-menu" class="hidden absolute right-0 top-full mt-2 z-30 w-[290px] max-w-[92vw] card p-1.5 shadow-xl">${reports.map(([t, s, href, ic]) => `<a href="${href}" class="flex items-start gap-2.5 rounded-lg px-3 py-2 hover:bg-surface2" download>${ph(ic, "text-[16px] text-accent mt-0.5")}<span><span class="block text-[12.5px] font-medium text-fg">${esc(t)}</span><span class="block text-[11.5px] text-muted">${esc(s)}${d.target_id ? "" : " · all seeds"}</span></span></a>`).join("")}</div>
          </div>
        </div>
        ${cov.length && done ? `<div class="mt-4 rounded-xl border-2 border-dashed border-warn/60 bg-warn/5 px-4 py-3">
          <div class="flex items-start gap-2.5">${ph("warning", "text-warn text-[18px] mt-px")}<div class="min-w-0"><div class="text-[13px] font-semibold text-fg">This scan may not have provided full coverage</div>
            <ul class="mt-1 space-y-0.5 text-[12.5px] text-fg2">${cov.slice(0, 6).map((c) => `<li class="flex items-start gap-1.5"><span class="size-1 rounded-full bg-warn shrink-0 mt-[8px]"></span><span>${esc(c.text)}${c.kind === "hosts_down" ? ` <button data-sd-go="targets:down" class="text-accent hover:underline">Show hosts</button>` : c.kind === "engine" ? ` <button data-sd-go="targets:failed" class="text-accent hover:underline">Show addresses</button>` : c.kind === "timeout" ? ` <button data-sd-go="evidence:timeout:${esc(c.tool)}" class="text-accent hover:underline">Show commands</button>` : c.kind === "error" ? ` <button data-sd-go="evidence:error:${esc(c.tool)}" class="text-accent hover:underline">Show commands</button>` : ""}</span></li>`).join("")}${cov.length > 6 ? `<li class="text-muted">and ${cov.length - 6} more</li>` : ""}</ul></div></div></div>` : ""}
        <div class="mt-5 flex flex-wrap lg:flex-nowrap items-stretch gap-3">
          <div class="pr-4 lg:border-r border-border shrink-0"><div class="text-[13px] font-semibold text-fg">Issues</div><div class="text-[26px] font-semibold tnum text-fg leading-tight mt-0.5">${fmt(d.issues)}</div></div>
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5 flex-1 min-w-[260px]">${box("Critical", d.severity.critical, "critical")}${box("High", d.severity.high, "high")}${box("Medium", d.severity.medium, "medium")}${box("Low", d.severity.low, "low")}</div>
          <div class="lg:pl-4 lg:border-l border-border flex flex-col justify-center gap-1.5 text-[12.5px] text-fg2 shrink-0">
            <span class="inline-flex items-center gap-1.5">${ph("info", "text-[14px] text-muted")}<b class="tnum">${fmt(d.severity.info)}</b> informational</span>
            <span class="inline-flex items-center gap-1.5">${ph("check-square", "text-[14px] text-muted")}<b class="tnum">${fmt(d.closed_since)}</b> closed since</span></div>
        </div>
        <div class="mt-6 grid grid-cols-2 lg:grid-cols-5 gap-5">
          ${fact("Profile", esc(d.profile_label), esc(d.profile_note))}
          ${fact("Duration", fmtDur(d.duration_s), `Scan started ${esc(dfull(d.started_at))}`)}
          ${fact("Targets scanned", `${fmt(d.answered)} of ${fmt(d.addresses)}`, `addresses answered · ${fmt(d.hosts_scanned)} hosts recorded`)}
          ${fact("Checks run", fmt(d.commands), `commands by ${fmt((d.tools || []).length)} tools${d.timed_out ? ` · ${fmt(d.timed_out)} timed out` : ""}`)}
          ${fact("Scan settings", esc((d.settings.kind || "full").replace(/^./, (c) => c.toUpperCase()) + " scan"), [d.settings.trigger && `Started ${esc((TRIG[d.settings.trigger] || d.settings.trigger).replace(/ scan$/, "").toLowerCase())}`, d.settings.engines && `Discovery: ${esc(d.settings.engines)}`, d.settings.policy && `Policy: ${esc(d.settings.policy)}`].filter(Boolean).join(" · "))}
        </div>
      </div>
      <div class="card">
        <div class="px-5 pt-3" id="sd-tabs">${tabs([["issues", "Issues", d.issues], ["targets", "Targets", d.hosts_scanned], ["urls", "Scanned URLs", d.web_services], ["evidence", "Evidence", d.commands]], tab, "sdt")}</div>
        <div id="sd-body" class="p-4 sm:p-5">${loading()}</div>
      </div></div>`;
    const menu = $("#sd-rep-menu", v);
    $("#sd-rep", v).onclick = (e) => { e.stopPropagation(); menu.classList.toggle("hidden"); };
    v.addEventListener("click", (e) => { if (!e.target.closest("#sd-rep-menu,#sd-rep")) menu.classList.add("hidden"); });
    const setTab = (t, extra) => { const o = { id: d.id, tab: t === "issues" ? "" : t, ...(extra || {}) }; history.replaceState(null, "", "#scans?" + qs(o)); state.routeQuery = Object.fromEntries(new URLSearchParams(qs(o))); paintTab(); };
    v.querySelectorAll("[data-sdt]").forEach((b) => b.onclick = () => setTab(b.dataset.sdt));
    v.querySelectorAll("[data-sd-go]").forEach((b) => b.onclick = () => { const [t, a, tool] = b.dataset.sdGo.split(":"); setTab(t, t === "targets" ? { state: a } : { only: a, tool }); });
    if ($("#sd-shots", v)) $("#sd-shots", v).onclick = () => openShots(d.id, 0);
    const body = $("#sd-body", v);
    const paintTab = () => {
      const t = Q().tab || "issues";
      $("#sd-tabs", v).innerHTML = tabs([["issues", "Issues", d.issues], ["targets", "Targets", d.hosts_scanned], ["urls", "Scanned URLs", d.web_services], ["evidence", "Evidence", d.commands]], t, "sdt");
      v.querySelectorAll("[data-sdt]").forEach((b) => b.onclick = () => setTab(b.dataset.sdt));
      body.innerHTML = loading();
      ({ issues: issuesTab, targets: targetsTab, urls: urlsTab, evidence: evidenceTab })[t](body, d);
    };
    paintTab();
    if (Q().shots === "1" && d.screenshots) openShots(d.id, n0(Q().shot));
  }

  /* Issues: grouped list on the left, the selected occurrence with its scanner output on the right (p-139) */
  async function issuesTab(box, d) {
    const st = { q: Q().q || "", severity: Q().severity || "", ip: Q().ip || "", offset: 0, open: new Set(), sel: null };
    box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-4">
        <label class="relative"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="si-q" value="${esc(st.q)}" placeholder="Search issue or CVE" class="${inp} pl-8 w-[220px]"/></label>
        ${sel("si-sev", [["", "Any severity"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["info", "Info"], ["critical|high", "Critical + High"]], st.severity)}
        <input id="si-ip" value="${esc(st.ip)}" placeholder="Target address" class="${inp} w-[170px] font-mono"/>
        <button id="si-clear" class="size-9 grid place-items-center rounded-lg border border-border text-muted hover:text-fg" title="Clear filters">${ph("x", "text-[14px]")}</button>
        <span id="si-count" class="ml-auto text-[12px] text-muted"></span></div>
      <div class="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] rounded-xl border border-border overflow-hidden min-h-[260px]">
        <div id="si-list" class="p-3 space-y-2 lg:border-r border-border bg-bg/40 max-h-[720px] overflow-y-auto"></div>
        <div id="si-det" class="p-5 max-h-[720px] overflow-y-auto"></div></div>`;
    const det = $("#si-det", box);
    const blank = () => { det.innerHTML = `<div class="h-full min-h-[360px] grid place-items-center text-center"><div>${ph("cursor-click", "text-[34px] text-muted/60")}<div class="text-[13.5px] text-muted mt-2">Select an issue to see details</div></div></div>`; };
    blank();
    const load = async () => {
      const list = $("#si-list", box);
      list.innerHTML = loading();
      let r;
      try { r = await api(`/ops/scans/${d.id}/issues?${qs({ q: st.q, severity: st.severity, ip: st.ip, offset: st.offset, limit: 40 })}`); }
      catch (e) { list.innerHTML = `<div class="p-4 text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (!box.isConnected) return;
      $("#si-count", box).textContent = `${fmt(r.total)} issue type${r.total === 1 ? "" : "s"}`;
      list.innerHTML = r.rows.length ? r.rows.map((g, i) => `<div class="rounded-xl border border-border bg-surface overflow-hidden">
          <button data-si-g="${i}" class="w-full flex items-start gap-2.5 px-3.5 py-3 text-left hover:bg-surface2/60">
            <span class="mt-0.5 text-accent">${ph(st.open.has(g.vuln_id) ? "caret-down-fill" : "caret-right-fill", "text-[12px]")}</span>
            <span class="min-w-0 flex-1"><span class="block text-[13px] font-semibold text-fg truncate">${esc(g.name)}</span>
              <span class="block text-[11.5px] text-muted mt-0.5 truncate"><span class="font-mono">${esc(g.vuln_id)}</span> · ${fmt(g.count)} target${g.count === 1 ? "" : "s"}${g.kev ? " · known exploited" : ""}</span></span>${sevPill(g.severity)}</button>
          ${st.open.has(g.vuln_id) ? `<div class="border-t border-border">${g.occurrences.map((o) => `<button data-si-o="${o.id}" class="w-full flex items-start gap-3 px-4 py-2.5 text-left border-b border-border/60 last:border-0 ${st.sel === o.id ? "bg-accent/10" : "hover:bg-surface2/60"}">
              <span class="min-w-0 flex-1"><span class="block font-mono text-[12.5px] text-fg">${esc(o.ip)}${o.port ? ":" + o.port : ""}</span><span class="block text-[11.5px] text-muted truncate">${esc(o.hostname || "")}${o.hostname ? " · " : ""}${esc(o.source || "")}</span></span>
              <span class="text-[11.5px] text-muted whitespace-nowrap">First seen ${esc(dshort(o.first_seen))}</span></button>`).join("")}${g.count > g.occurrences.length ? `<div class="px-4 py-2 text-[11.5px] text-muted">and ${fmt(g.count - g.occurrences.length)} more — filter by target address to narrow</div>` : ""}</div>` : ""}</div>`).join("") + pager(r.total, st.offset, 40, "sip")
        : empty(st.q || st.severity || st.ip ? "No issues match these filters." : "This scan found no open issues.", "seal-check");
      list.querySelectorAll("[data-si-g]").forEach((b) => b.onclick = () => { const g = r.rows[+b.dataset.siG]; st.open.has(g.vuln_id) ? st.open.delete(g.vuln_id) : st.open.add(g.vuln_id); load(); });
      list.querySelectorAll("[data-si-o]").forEach((b) => b.onclick = () => { st.sel = +b.dataset.siO; list.querySelectorAll("[data-si-o]").forEach((x) => { const on = +x.dataset.siO === st.sel; x.classList.toggle("bg-accent/10", on); }); showIssue(st.sel); });
      list.querySelectorAll("[data-sip]").forEach((b) => b.onclick = () => { st.offset = +b.dataset.sip; load(); });
      $("#si-det", box).classList.toggle("hidden", !r.rows.length && !st.q && !st.severity && !st.ip);
      list.parentElement.classList.toggle("lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]", !!(r.rows.length || st.q || st.severity || st.ip));
      list.classList.toggle("lg:border-r", !!(r.rows.length || st.q || st.severity || st.ip));
      if (!st.open.size && r.rows[0]) { st.open.add(r.rows[0].vuln_id); const o = r.rows[0].occurrences[0]; if (o && !st.sel) { st.sel = o.id; showIssue(o.id); } load(); }
    };
    const showIssue = async (id) => {
      det.innerHTML = loading();
      let r;
      try { r = await api(`/ops/scans/${d.id}/issue?id=${id}`); } catch (e) { det.innerHTML = `<div class="text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      const f = r.finding, ev = r.evidence;
      const kv = (k, val) => val == null || val === "" ? "" : `<div><div class="text-[12px] font-semibold text-fg">${k}</div><div class="text-[13px] text-fg2 mt-0.5">${val}</div></div>`;
      det.innerHTML = `<div class="flex items-start gap-3"><div class="min-w-0 flex-1"><div class="text-[16px] font-semibold text-fg">${esc(f.name || f.vuln_id)}</div>
          <div class="text-[12px] text-muted mt-0.5"><span class="font-mono">${esc(f.vuln_id)}</span> · ${esc(f.ip)}${f.port ? ":" + f.port : ""}</div></div>${sevPill(String(f.severity || "info").toLowerCase())}</div>
        <div class="mt-4 text-[13px] font-semibold text-fg">${ev && ev.exact === false ? "Latest command on this address" : "Scanner output"}</div>
        ${ev && ev.exact === false ? `<div class="mt-1 text-[12px] text-muted">The output of ${esc(f.source || "the reporting tool")} was not kept for this finding; this is the last command the scan ran on ${esc(f.ip)}.</div>` : ""}
        ${ev ? `<pre class="mt-2 rounded-lg bg-surface2 border border-border p-3 text-[11.5px] leading-relaxed font-mono text-fg2 whitespace-pre-wrap break-all max-h-[260px] overflow-auto">${esc(ev.output || "(the command printed nothing)")}</pre>
          <div class="flex flex-wrap items-center gap-3 mt-2 text-[12px]"><span class="text-muted min-w-0 truncate">Check: <span class="font-mono text-fg2" title="${esc(ev.command)}">${esc(ev.tool)}</span> · exit ${ev.timed_out ? "timed out" : esc(ev.exit_code ?? "—")} · ${fmtDur((ev.duration_ms || 0) / 1000)}</span>
            <span class="ml-auto flex gap-3"><button id="si-copy" class="text-accent hover:underline inline-flex items-center gap-1">${ph("copy", "text-[13px]")}Copy</button><button id="si-dl" class="text-accent hover:underline inline-flex items-center gap-1">${ph("download-simple", "text-[13px]")}Download .txt file</button></span></div>
          <div class="mt-1.5 font-mono text-[11px] text-muted break-all">$ ${esc(ev.command || "")}</div>`
        : `<div class="mt-2 rounded-lg border border-dashed border-border p-4 text-[12.5px] text-muted">No command output was kept for this address in this scan (output capture is limited by the artifact settings).</div>`}
        <div class="mt-5 text-[13px] font-semibold text-fg">Occurrence</div>
        <div class="mt-2 grid sm:grid-cols-2 gap-4">
          ${kv("Target", `<a href="#" data-host="${esc(f.ip)}" class="font-mono text-accent hover:underline">${esc(f.ip)}</a>${f.hostname ? ` <span class="text-muted">${esc(f.hostname)}</span>` : ""}`)}
          ${kv("Port", f.port ? esc(f.port) : "—")}${kv("Reported by", esc(f.source || "—"))}${kv("CVSS", f.cvss != null ? esc(f.cvss) : "")}
          ${kv("First seen", esc(dfull(f.first_seen)))}${kv("Last scanned", esc(dfull(f.last_seen)))}
          ${kv("Exploit likelihood (EPSS)", f.epss ? `${Math.round(f.epss * 1000) / 10}%` : "")}${kv("Known exploited", f.kev ? `<span class="text-crit font-medium">Yes (CISA KEV)</span>` : "No")}</div>
        ${f.info ? `<div class="mt-4"><div class="text-[12px] font-semibold text-fg">Details</div><div class="text-[12.5px] text-fg2 mt-1 whitespace-pre-wrap break-words">${esc(String(f.info).slice(0, 1500))}</div></div>` : ""}
        ${f.remediation ? `<div class="mt-4 rounded-lg bg-accent/5 border border-accent/20 p-3"><div class="text-[12px] font-semibold text-fg">${ph("wrench", "text-[13px] text-accent")} Remediation</div><div class="text-[12.5px] text-fg2 mt-1">${esc(f.remediation)}</div></div>` : ""}`;
      if (ev) {
        $("#si-copy", det).onclick = () => copyText(ev.output || "");
        $("#si-dl", det).onclick = () => download(`scan-${d.id}-${f.ip}-${ev.tool}.txt`, `$ ${ev.command}\n\n${ev.output || ""}`);
      }
    };
    const qi = $("#si-q", box), ii = $("#si-ip", box);
    qi.oninput = debounce(() => { st.q = qi.value.trim(); st.offset = 0; st.open.clear(); load(); });
    ii.oninput = debounce(() => { st.ip = ii.value.trim(); st.offset = 0; st.open.clear(); load(); });
    $("#si-sev", box).onchange = (e) => { st.severity = e.target.value; st.offset = 0; st.open.clear(); load(); };
    $("#si-clear", box).onclick = () => { st.q = st.ip = st.severity = ""; qi.value = ii.value = ""; $("#si-sev", box).value = ""; st.offset = 0; st.open.clear(); load(); };
    load();
  }

  async function targetsTab(box, d) {
    const st = { q: "", state: Q().state || "", offset: 0 };
    const load = async () => {
      let r;
      try { r = await api(`/ops/scans/${d.id}/targets?${qs({ q: st.q, state: st.state, offset: st.offset, limit: 50 })}`); }
      catch (e) { box.innerHTML = `<div class="text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (!box.isConnected) return;
      const focus = document.activeElement && document.activeElement.id === "st-q";
      box.innerHTML = `${r.seeds.length ? `<div class="mb-5"><div class="text-[13px] font-semibold text-fg mb-2">Seeds in this scan</div><div class="grid sm:grid-cols-2 xl:grid-cols-3 gap-3">${r.seeds.map((s) => `<a href="#assets?target=${s.id}" class="rounded-xl border border-border p-3.5 hover:border-borderStrong block">
            <div class="flex items-center gap-2"><span class="text-[13px] font-semibold text-fg truncate">${esc(s.label || s.value)}</span>${s.failures ? pill(`${s.failures} failed`, "bg-warn/10 text-warn", "warning") : pill("Covered", "bg-good/10 text-good", "check")}</div>
            <div class="font-mono text-[11.5px] text-muted mt-0.5">${esc(s.value)}</div>
            <div class="flex gap-4 mt-2.5 text-[12px] text-fg2"><span><b class="tnum">${fmt(s.up)}</b> live</span><span><b class="tnum">${fmt(s.ports)}</b> ports</span><span><b class="tnum">${fmt(s.findings)}</b> findings</span></div></a>`).join("")}</div></div>` : ""}
        <div class="flex flex-wrap items-center gap-2 mb-3">${seg([["", "All hosts"], ["down", "Did not answer", r.down], ["failed", "Engine failures", r.failed]], st.state, "sts")}
          <label class="relative ml-auto"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="st-q" value="${esc(st.q)}" placeholder="Address or host name" class="${inp} pl-8 w-[230px]"/></label></div>
        <div class="rounded-xl border border-border overflow-hidden"><div class="overflow-x-auto"><table class="w-full min-w-[760px] text-[12.5px]"><thead><tr class="text-left text-muted border-b border-border bg-surface2/50">
          <th class="pl-4 pr-2 py-2 font-medium">Target</th><th class="px-2 py-2 font-medium">Seed</th><th class="px-2 py-2 font-medium">Open ports</th><th class="px-2 py-2 font-medium">Findings</th><th class="px-2 py-2 font-medium">Risk</th><th class="pl-2 pr-4 py-2 font-medium">Coverage</th></tr></thead>
          <tbody>${r.rows.length ? r.rows.map((h) => `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/40">
            <td class="pl-4 pr-2 py-2.5">${ipLink(h.ip)}<span class="block text-[11.5px] text-muted truncate max-w-[260px]">${esc(h.hostname || "")}</span></td>
            <td class="px-2 py-2.5 text-fg2">${esc(h.seed || "—")}</td><td class="px-2 py-2.5 tnum">${fmt(h.open_ports)}</td>
            <td class="px-2 py-2.5 tnum">${h.findings ? `${fmt(h.findings)}${h.critical ? ` <span class="text-crit text-[11.5px]">· ${h.critical} critical</span>` : h.high ? ` <span class="text-serious text-[11.5px]">· ${h.high} high</span>` : ""}` : `<span class="text-muted">0</span>`}</td>
            <td class="px-2 py-2.5">${riskPill(h.risk || 0)}</td>
            <td class="pl-2 pr-4 py-2.5">${h.not_answered ? pill("Did not answer", "bg-warn/10 text-warn", "plugs") : ""}${(h.failures || []).map((f) => `<span title="${esc(f.error || "")}" class="ml-1">${pill(f.engine + " failed", "bg-crit/10 text-crit")}</span>`).join("")}${!h.not_answered && !(h.failures || []).length ? pill("Scanned", "bg-good/10 text-good", "check") : ""}</td></tr>`).join("")
            : `<tr><td colspan="6">${empty(st.state ? "No hosts in this group." : "No hosts recorded for this scan.")}</td></tr>`}</tbody></table></div>${pager(r.total, st.offset, 50, "stp")}</div>`;
      box.querySelectorAll("[data-sts]").forEach((b) => b.onclick = () => { st.state = b.dataset.sts; st.offset = 0; load(); });
      box.querySelectorAll("[data-stp]").forEach((b) => b.onclick = () => { st.offset = +b.dataset.stp; load(); });
      const qi = $("#st-q", box); qi.oninput = debounce(() => { st.q = qi.value.trim(); st.offset = 0; load(); });
      if (focus) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
    };
    load();
  }

  async function urlsTab(box, d) {
    const st = { q: "", offset: 0 };
    let shots = null;
    const load = async () => {
      let r;
      try { r = await api(`/ops/scans/${d.id}/urls?${qs({ q: st.q, offset: st.offset, limit: 50 })}`); }
      catch (e) { box.innerHTML = `<div class="text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (!box.isConnected) return;
      const focus = document.activeElement && document.activeElement.id === "su-q";
      const stc = (s) => !s ? "text-muted" : s < 300 ? "text-good" : s < 400 ? "text-info" : s < 500 ? "text-warn" : "text-crit";
      box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-3"><label class="relative"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="su-q" value="${esc(st.q)}" placeholder="Search URL, title or server" class="${inp} pl-8 w-[260px]"/></label>
          <span class="text-[12px] text-muted">${fmt(r.total)} web service${r.total === 1 ? "" : "s"} fingerprinted</span>
          ${d.screenshots ? `<button id="su-shots" class="ml-auto btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("images", "text-[14px]")}View screenshots</button>` : ""}</div>
        <div class="rounded-xl border border-border overflow-hidden"><div class="overflow-x-auto"><table class="w-full min-w-[880px] text-[12.5px]"><thead><tr class="text-left text-muted border-b border-border bg-surface2/50">
          <th class="pl-4 pr-2 py-2 font-medium">URL</th><th class="px-2 py-2 font-medium">Status</th><th class="px-2 py-2 font-medium">Title</th><th class="px-2 py-2 font-medium">Server</th><th class="px-2 py-2 font-medium">TLS</th><th class="px-2 py-2 font-medium">Missing headers</th><th class="pl-2 pr-4 py-2 font-medium text-right">Screenshot</th></tr></thead>
          <tbody>${r.rows.length ? r.rows.map((w) => `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/40">
            <td class="pl-4 pr-2 py-2.5"><span class="font-mono text-[12px] text-fg break-all">${esc(w.url)}</span>${w.hostname ? `<span class="block text-[11.5px] text-muted">${esc(w.hostname)}</span>` : ""}</td>
            <td class="px-2 py-2.5 tnum font-medium ${stc(w.status)}">${esc(w.status || "—")}</td><td class="px-2 py-2.5 text-fg2 truncate max-w-[200px]" title="${esc(w.title || "")}">${esc(w.title || "—")}</td>
            <td class="px-2 py-2.5 text-fg2">${esc(w.server || "—")}</td><td class="px-2 py-2.5">${w.scheme === "https" ? gradePill(w.tls_grade) : `<span class="text-muted text-[12px]">plain HTTP</span>`}</td>
            <td class="px-2 py-2.5 tnum ${w.missing_headers ? "text-warn" : "text-muted"}">${fmt(w.missing_headers)}</td>
            <td class="pl-2 pr-4 py-2.5 text-right">${w.screenshot ? `<button data-su-shot="${esc(w.screenshot)}" class="inline-block rounded-md overflow-hidden border border-border hover:border-accent"><img src="/shots/${encodeURIComponent(w.screenshot)}" alt="" loading="lazy" class="w-20 h-12 object-cover object-top"/></button>` : `<span class="text-muted text-[12px]">—</span>`}</td></tr>`).join("")
            : `<tr><td colspan="7">${empty(st.q ? "No URLs match." : "This scan fingerprinted no web services.", "globe")}</td></tr>`}</tbody></table></div>${pager(r.total, st.offset, 50, "sup")}</div>`;
      box.querySelectorAll("[data-sup]").forEach((b) => b.onclick = () => { st.offset = +b.dataset.sup; load(); });
      const qi = $("#su-q", box); qi.oninput = debounce(() => { st.q = qi.value.trim(); st.offset = 0; load(); });
      if (focus) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
      if ($("#su-shots", box)) $("#su-shots", box).onclick = () => openShots(d.id, 0);
      box.querySelectorAll("[data-su-shot]").forEach((b) => b.onclick = async () => {
        shots = shots || (await api(`/ops/scans/${d.id}/shots`).catch(() => ({ rows: [] }))).rows;
        openShots(d.id, Math.max(0, shots.findIndex((s) => s.file === b.dataset.suShot)), shots);
      });
    };
    load();
  }

  async function evidenceTab(box, d) {
    const st = { q: "", tool: Q().tool || "", only: Q().only || "", offset: 0, open: new Set() };
    const load = async () => {
      let r;
      try { r = await api(`/ops/scans/${d.id}/evidence?${qs({ q: st.q, tool: st.tool, only: st.only, offset: st.offset, limit: 40 })}`); }
      catch (e) { box.innerHTML = `<div class="text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (!box.isConnected) return;
      const focus = document.activeElement && document.activeElement.id === "se-q";
      box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-3">
          ${sel("se-tool", [["", "All tools"], ...(r.tools || []).map((t) => [t.tool, `${t.tool} (${fmt(t.n)})`])], st.tool)}
          ${seg([["", "All commands"], ["timeout", "Timed out", d.timed_out], ["error", "Exited with an error", d.errors]], st.only, "seo")}
          <label class="relative ml-auto"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="se-q" value="${esc(st.q)}" placeholder="Address, command or stage" class="${inp} pl-8 w-[240px]"/></label></div>
        <div class="rounded-xl border border-border divide-y divide-border/70 overflow-hidden">${r.rows.length ? r.rows.map((a) => {
          const bad = a.timed_out ? ["Timed out", "bg-warn/10 text-warn"] : a.exit_code != null && a.exit_code !== 0 ? [`Exit ${a.exit_code}`, "bg-crit/10 text-crit"] : ["Exit 0", "bg-good/10 text-good"];
          return `<div><button data-se="${a.id}" class="w-full flex items-center gap-3 px-4 py-2.5 text-left hover:bg-surface2/50">
              <span class="text-accent">${ph(st.open.has(a.id) ? "caret-down-fill" : "caret-right-fill", "text-[11px]")}</span>
              <span class="w-[86px] shrink-0"><span class="inline-flex rounded-md bg-surface2 px-1.5 py-0.5 text-[11.5px] font-semibold text-fg2">${esc(a.tool)}</span></span>
              <span class="font-mono text-[12px] text-fg w-[118px] shrink-0 truncate">${esc(a.ip || "—")}</span>
              <span class="font-mono text-[11.5px] text-muted truncate flex-1 min-w-0" title="${esc(a.command)}">${esc(a.command)}</span>
              ${pill(bad[0], bad[1])}<span class="text-[11.5px] text-muted tnum w-[64px] text-right shrink-0">${fmtDur((a.duration_ms || 0) / 1000)}</span>
              <span class="hidden md:inline text-[11.5px] text-muted w-[92px] text-right shrink-0">${esc(rel(a.created_at))}</span></button>
            ${st.open.has(a.id) ? `<div class="px-4 pb-3"><div class="text-[11.5px] text-muted mb-1.5">${esc(a.phase || "")} · ${fmt(a.size || 0)} characters kept${a.truncated ? " (cut at the artifact size limit)" : ""}</div>
              <pre class="rounded-lg bg-surface2 border border-border p-3 text-[11.5px] leading-relaxed font-mono text-fg2 whitespace-pre-wrap break-all max-h-[300px] overflow-auto">${esc(a.tail || "(no output)")}</pre>
              <div class="flex gap-3 mt-2 text-[12px]"><button data-se-full="${a.id}" class="text-accent hover:underline">Download whole output</button><button data-se-copy="${a.id}" class="text-accent hover:underline">Copy command</button></div></div>` : ""}</div>`; }).join("")
          : empty("No commands match these filters.", "scroll")}${pager(r.total, st.offset, 40, "sep")}</div>`;
      box.querySelectorAll("[data-se]").forEach((b) => b.onclick = () => { const id = +b.dataset.se; st.open.has(id) ? st.open.delete(id) : st.open.add(id); load(); });
      box.querySelectorAll("[data-seo]").forEach((b) => b.onclick = () => { st.only = b.dataset.seo; st.offset = 0; load(); });
      box.querySelectorAll("[data-sep]").forEach((b) => b.onclick = () => { st.offset = +b.dataset.sep; load(); });
      box.querySelectorAll("[data-se-copy]").forEach((b) => b.onclick = () => copyText((r.rows.find((x) => x.id === +b.dataset.seCopy) || {}).command || ""));
      box.querySelectorAll("[data-se-full]").forEach((b) => b.onclick = async () => { try { const a = await api(`/ops/scans/${d.id}/evidence/${b.dataset.seFull}`); download(`scan-${d.id}-${a.tool}-${a.id}.txt`, `$ ${a.command}\n\n${a.output || ""}`); } catch (e) { toast(e.message, true); } });
      $("#se-tool", box).onchange = (e) => { st.tool = e.target.value; st.offset = 0; load(); };
      const qi = $("#se-q", box); qi.oninput = debounce(() => { st.q = qi.value.trim(); st.offset = 0; load(); });
      if (focus) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
    };
    load();
  }

  /* screenshot viewer modal (p-141): port/proto/service, capture time, host, picture, previous / next */
  async function openShots(sid, start, rows) {
    rows = rows || (await api(`/ops/scans/${sid}/shots`).catch(() => ({ rows: [] }))).rows;
    if (!rows.length) { toast("This scan took no screenshots"); return; }
    let i = Math.min(Math.max(0, start || 0), rows.length - 1);
    const prev = document.activeElement;
    const back = el(`<div class="easm-drawer fixed inset-0 z-[96]" style="background:rgba(15,18,24,.55)"></div>`);
    const panel = el(`<div role="dialog" aria-modal="true" aria-label="Screenshot viewer" class="easm-drawer fixed z-[97] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(980px,96vw)] max-h-[94vh] overflow-y-auto card p-0 shadow-2xl"></div>`);
    const paint = () => {
      const s = rows[i];
      let host = s.ip; try { host = new URL(s.url).hostname; } catch { /* keep the address */ }
      panel.innerHTML = `<div class="px-5 sm:px-6 pt-4 pb-4 border-b border-border">
        <div class="flex items-start gap-3"><span class="size-9 shrink-0 grid place-items-center rounded-lg bg-accent/10 text-accent">${ph("image", "text-[17px]")}</span>
          <div class="min-w-0 flex-1"><div class="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5"><span class="text-[16px] font-semibold text-fg break-all">${esc(host)}</span><span class="font-mono text-[12.5px] text-fg2">${esc(s.label)}</span></div>
            <div class="text-[12px] text-muted mt-0.5 break-all"><span class="font-mono">${esc(s.url)}</span>${s.title ? ` · ${esc(s.title)}` : ""} · captured ${esc(dfull(s.captured))}</div></div>
          <button data-x class="size-9 shrink-0 grid place-items-center rounded-lg border border-border text-fg2 hover:text-accent hover:border-accent" aria-label="Close">${ph("x", "text-[16px]")}</button></div></div>
        <div class="px-5 sm:px-6 py-4 bg-bg/40"><a href="/shots/${encodeURIComponent(s.file)}" target="_blank" rel="noopener" title="Open the full-size picture" class="block rounded-lg overflow-hidden border border-border bg-surface2"><img src="/shots/${encodeURIComponent(s.file)}" alt="Screenshot of ${esc(s.url)}" class="mx-auto max-w-full max-h-[62vh] object-contain object-top"/></a></div>
        <div class="px-5 sm:px-6 py-3 border-t border-border flex flex-wrap items-center gap-2">
          <button data-prev ${i ? "" : "disabled"} class="btn btn-ghost h-9 px-3 text-[12.5px] inline-flex items-center gap-1.5 disabled:opacity-40 outline-none focus-visible:ring-2 focus-visible:ring-accent/40">${ph("arrow-left", "text-[14px]")}Previous</button>
          <button data-next ${i < rows.length - 1 ? "" : "disabled"} class="btn btn-ghost h-9 px-3 text-[12.5px] inline-flex items-center gap-1.5 disabled:opacity-40 outline-none focus-visible:ring-2 focus-visible:ring-accent/40">Next${ph("arrow-right", "text-[14px]")}</button>
          <span class="text-[12px] text-muted tnum ml-1">${i + 1} of ${rows.length} · use the arrow keys</span>
          <button data-host="${esc(s.ip)}" class="ml-auto btn btn-ghost h-9 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("desktop-tower", "text-[14px]")}Open asset</button></div>`;
      panel.querySelector("[data-x]").onclick = close;
      panel.querySelector("[data-prev]").onclick = () => { if (i) { i--; paint(); } };
      panel.querySelector("[data-next]").onclick = () => { if (i < rows.length - 1) { i++; paint(); } };
      panel.querySelector("[data-host]").addEventListener("click", () => close());
    };
    const onKey = (e) => { if (e.key === "ArrowLeft" && i) { i--; paint(); } if (e.key === "ArrowRight" && i < rows.length - 1) { i++; paint(); } };
    const close = () => { back.remove(); panel.remove(); window.removeEventListener("keydown", onKey); if (prev && prev.isConnected) prev.focus(); };
    document.body.append(back, panel);
    back.onclick = close; escClose(panel, close); window.addEventListener("keydown", onKey);
    paint();
    panel.querySelector("[data-next]")?.focus();
  }


  // ================================================================== Activity Logbook
  const ACT = { added: ["Added", "border-accent", "text-accent"], removed: ["Removed", "border-muted", "text-muted"], changed: ["Changed", "border-warn", "text-warn"] };
  const TYPE_ICON = { general: "info", certificate: "certificate", vulnerability: "bug", host_cert: "link-simple", host: "desktop-tower", host_risk: "warning-diamond", port: "plugs-connected", protocol: "globe", software: "package", domain: "globe-hemisphere-west" };

  async function logbookView(v) {
    const q = Q();
    if (q.domain) return domainView(v, q.domain);
    const f = { types: q.types || "", actions: q.actions || "", q: q.q || "", ip: q.ip || "", target: /^\d+$/.test(q.target || "") ? q.target : "" };
    // #logbook?target=N — one seed's activity; the pill names the seed
    const seedLbl = f.target ? await api("/targets/" + f.target).then((t) => t.label || t.value || "Seed #" + f.target).catch(() => "Seed #" + f.target) : "";
    if (typeof viewStale === "function" && viewStale(v)) return;
    const open = new Set((q.open || "").split(",").filter(Boolean));
    let offset = 0, rows = [], total = 0, types = [];
    const exp = new Set();
    v.innerHTML = `<div class="space-y-3 anim">
      <div id="lb-active" class="flex flex-wrap items-center gap-2 min-h-[32px]"></div>
      <div class="grid xl:grid-cols-[300px_minmax(0,1fr)] gap-4 items-start">
        <div class="space-y-4 min-w-0">
          <div class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex items-center gap-2 text-[13.5px] font-semibold text-fg">${ph("funnel-simple", "text-[16px]")}Filter
            <button id="lb-reset" class="ml-auto text-[12px] font-normal text-accent hover:underline hidden">Clear</button></div><div id="lb-tree"></div></div>
          <div id="lb-card"></div></div>
        <div class="card min-w-0">
          <div class="px-5 py-3 border-b border-border flex flex-wrap items-center gap-2">
            <span class="text-[13.5px] font-semibold text-fg">Activity</span><span id="lb-total" class="text-[12px] text-muted"></span>
            <label class="relative ml-auto"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span>
              <input id="lb-q" value="${esc(f.q)}" placeholder="Address, name, CVE or text" class="${inp} pl-8 w-[260px]"/></label></div>
          <div id="lb-list" class="px-3 sm:px-5 py-3">${loading()}</div></div></div></div>`;
    const url = () => { const o = { types: f.types, actions: f.actions, q: f.q, ip: f.ip, target: f.target }; history.replaceState(null, "", "#logbook" + (qs(o) ? "?" + qs(o) : "")); state.routeQuery = Object.fromEntries(new URLSearchParams(qs(o))); };
    const sel = () => new Set(f.types.split(",").filter(Boolean));
    const acts = () => new Set(f.actions.split(",").filter(Boolean));
    const paintActive = () => {
      const chips = [];
      if (f.types) chips.push(["types", `Included log types: <b>${f.types.split(",").map((t) => esc((types.find((x) => x.key === t) || {}).label || t)).join(", ")}</b>`]);
      if (f.actions) chips.push(["actions", `Change types: <b>${f.actions.split(",").map((a) => esc((ACT[a] || [a])[0])).join(", ")}</b>`]);
      if (f.target) chips.push(["target", `Seed: <b>${esc(seedLbl)}</b>`]);
      if (f.ip) chips.push(["ip", `Asset: <b class="font-mono">${esc(f.ip)}</b>`]);
      if (f.q) chips.push(["q", `Text: <b>${esc(f.q)}</b>`]);
      $("#lb-active", v).innerHTML = chips.length ? chips.map(([k, h]) => `<span class="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1 text-[12px] text-fg2">${h}<button data-lb-x="${k}" class="text-muted hover:text-crit" aria-label="Remove filter">${ph("x", "text-[12px]")}</button></span>`).join("")
        : `<span class="text-[13px] text-muted">No active filters</span>`;
      v.querySelectorAll("[data-lb-x]").forEach((b) => b.onclick = () => { f[b.dataset.lbX] = ""; if (b.dataset.lbX === "q") $("#lb-q", v).value = ""; reload(); });
      $("#lb-reset", v).classList.toggle("hidden", !chips.length);
    };
    const paintTree = () => {
      const S = sel(), A = acts();
      $("#lb-tree", v).innerHTML = types.map((t) => {
        const on = open.has(t.key), inc = S.has(t.key), dim = S.size && !inc;
        return `<div class="border-b border-border/60 last:border-0">
          <button data-lb-t="${t.key}" class="w-full flex items-center gap-2.5 px-4 py-2.5 text-left hover:bg-surface2/60 ${dim ? "opacity-55" : ""}">
            <span class="text-muted">${ph(on ? "caret-down" : "caret-right", "text-[12px]")}</span>
            <span class="text-muted">${ph(TYPE_ICON[t.key] || "dot", "text-[15px]")}</span>
            <span class="text-[13px] ${inc ? "font-semibold text-accent" : "text-fg"} flex-1">${esc(t.label)}</span>
            <span class="text-[11.5px] tnum text-muted">${fmt(t.total)}</span></button>
          ${on ? `<div class="px-4 pb-3 pl-11 space-y-2">
            <button data-lb-only="${t.key}" class="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[12px] font-medium ${S.size === 1 && inc ? "bg-surface2 text-fg2" : "bg-accent text-white hover:bg-accent/90"}">${S.size === 1 && inc ? "Show all log types" : "Exclude other log types"}</button>
            <button data-lb-inc="${t.key}" class="ml-1 text-[12px] text-accent hover:underline">${inc ? "Remove from filter" : "Add to filter"}</button>
            <div class="text-[11.5px] font-medium text-fg2 pt-1">${esc(t.label)} change types</div>
            ${["added", "removed", "changed"].filter((a) => t[a]).map((a) => `<label class="flex items-center gap-2 text-[12.5px] text-fg2 cursor-pointer"><input type="checkbox" data-lb-act="${a}" ${!A.size || A.has(a) ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>${ACT[a][0]} <span class="ml-auto tnum text-muted text-[11.5px]">${fmt(t[a])}</span></label>`).join("") || `<div class="text-[12px] text-muted">Nothing recorded yet.</div>`}</div>` : ""}</div>`; }).join("");
      v.querySelectorAll("[data-lb-t]").forEach((b) => b.onclick = () => { const k = b.dataset.lbT; open.has(k) ? open.delete(k) : open.add(k); paintTree(); });
      v.querySelectorAll("[data-lb-only]").forEach((b) => b.onclick = () => { const k = b.dataset.lbOnly; f.types = (S.size === 1 && S.has(k)) ? "" : k; reload(); });
      v.querySelectorAll("[data-lb-inc]").forEach((b) => b.onclick = () => { const k = b.dataset.lbInc, s2 = sel(); s2.has(k) ? s2.delete(k) : s2.add(k); f.types = [...s2].join(","); reload(); });
      v.querySelectorAll("[data-lb-act]").forEach((c) => c.onchange = () => {
        const all = ["added", "removed", "changed"], cur = acts().size ? acts() : new Set(all);
        c.checked ? cur.add(c.dataset.lbAct) : cur.delete(c.dataset.lbAct);
        f.actions = cur.size === all.length || !cur.size ? "" : all.filter((a) => cur.has(a)).join(","); reload(); });
    };
    const evRow = (e) => {
      const a = ACT[e.act] || ACT.changed, isOpen = exp.has(e.id);
      const links = [e.link.host && `<a href="#" data-host="${esc(e.link.host)}" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center">View host</a>`,
        e.link.cert && `<a href="#certificates?q=${encodeURIComponent(e.subject)}" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center">View certificate</a>`,
        e.link.domain && `<a href="#logbook?domain=${encodeURIComponent(e.link.domain)}" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center">View domain activity</a>`,
        e.link.scan && `<a href="#scans?id=${encodeURIComponent(e.link.scan)}" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center">View scan</a>`,
        e.subject && !e.link.scan && `<button data-lb-ip="${esc(e.subject)}" class="btn btn-ghost h-8 px-3 text-[12px]">Only this asset</button>`].filter(Boolean).join("");
      return `<div class="relative pl-7">
        <span class="absolute left-[5px] top-[13px] size-[11px] rounded-full border-2 ${a[1]} bg-surface z-[1]"></span>
        <button data-lb-e="${esc(e.id)}" class="w-full flex items-center gap-3 py-2 text-left group">
          <span class="flex-1 min-w-0 text-[13px] text-fg truncate group-hover:text-accent">${esc(e.text)}</span>
          <span class="hidden sm:inline-flex shrink-0 rounded px-1.5 py-px text-[10.5px] font-medium bg-surface2 text-muted">${esc(e.type)}</span>
          <span class="shrink-0 text-[12px] text-muted tnum whitespace-nowrap">${esc(dfull(e.at))}</span>
          <span class="shrink-0 text-muted">${ph(isOpen ? "caret-up" : "caret-down", "text-[13px]")}</span></button>
        ${isOpen ? `<div class="mb-3 mt-0.5 rounded-xl border border-border overflow-hidden shadow-sm">
          <table class="w-full text-[12.5px]"><thead><tr class="bg-surface2/70 text-muted text-left"><th class="px-3 py-2 w-[110px] font-medium"></th><th class="px-3 py-2 w-[190px] font-medium">Date</th><th class="px-3 py-2 font-medium">${esc(e.type)}</th></tr></thead>
          <tbody><tr class="border-t border-border"><td class="px-3 py-2.5 text-fg2">New value</td><td class="px-3 py-2.5 text-fg2 tnum">${esc(dfull(e.at))}</td>
            <td class="px-3 py-2"><span class="inline-block rounded-md px-2 py-1 ${e.diff.new ? "bg-good/15 text-fg" : "bg-crit/10 text-crit"} break-all">${esc(e.diff.new || "--")}</span></td></tr>
            <tr class="border-t border-border"><td class="px-3 py-2.5 text-fg2">Old value</td><td class="px-3 py-2.5 text-fg2 tnum">${e.diff.old ? esc(dfull(e.at)) : "—"}</td>
            <td class="px-3 py-2"><span class="inline-block rounded-md px-2 py-1 ${e.diff.old ? "bg-surface2 text-fg2" : "bg-crit/10 text-crit"} break-all">${esc(e.diff.old || "--")}</span></td></tr></tbody></table>
          ${links ? `<div class="flex flex-wrap gap-2 px-3 py-2.5 border-t border-border bg-surface">${links}</div>` : ""}</div>` : ""}</div>`;
    };
    const paintList = () => {
      const list = $("#lb-list", v);
      $("#lb-total", v).textContent = `${fmt(total)} event${total === 1 ? "" : "s"}`;
      list.innerHTML = rows.length ? `<div class="relative"><span class="absolute left-[10px] top-2 bottom-2 w-px bg-border"></span>${rows.map(evRow).join("")}</div>
        ${rows.length < total ? `<div class="pt-2 pb-1 text-center"><button id="lb-more" class="btn btn-ghost h-9 px-4">Load more <span class="text-muted tnum">· ${fmt(total - rows.length)} left</span></button></div>` : ""}`
        : empty("Nothing recorded for these filters.", "notebook");
      list.querySelectorAll("[data-lb-e]").forEach((b) => b.onclick = () => { const id = b.dataset.lbE; exp.has(id) ? exp.delete(id) : exp.add(id); paintList(); });
      list.querySelectorAll("[data-lb-ip]").forEach((b) => b.onclick = () => { f.ip = b.dataset.lbIp; reload(); });
      const more = $("#lb-more", list); if (more) more.onclick = async () => { more.disabled = true; offset += 50; const d = await api(`/ops/logbook?${qs({ ...f, offset, limit: 50 })}`).catch(() => null); if (d) { rows = rows.concat(d.rows); total = d.total; } paintList(); };
    };
    const reload = async () => {
      if (viewStale(v)) return;
      url(); offset = 0; exp.clear();
      $("#lb-list", v).innerHTML = loading();
      let d;
      try { d = await api(`/ops/logbook?${qs({ ...f, limit: 50 })}`); }
      catch (e) { $("#lb-list", v).innerHTML = `<div class="p-4 text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (viewStale(v)) return;
      rows = d.rows; total = d.total; types = d.types;
      if (rows[0] && !exp.size && !f.q) exp.add(rows[0].id);
      paintActive(); paintTree(); paintList();
    };
    $("#lb-reset", v).onclick = () => { f.types = f.actions = f.q = f.ip = f.target = ""; $("#lb-q", v).value = ""; reload(); };
    const qi = $("#lb-q", v); qi.oninput = debounce(() => { f.q = qi.value.trim(); reload(); }, 400);
    reload();
    changesCard($("#lb-card", v));
  }

  /* Changes overview card (p-136): Latest 50 · Techs · IPs · Ports */
  async function changesCard(box) {
    if (!box) return;
    let d;
    try { d = await api("/ops/changes-card?days=7"); } catch { box.innerHTML = ""; return; }
    if (!box.isConnected) return;
    let tab = "latest";
    const T = [["latest", "Latest 50", null], ["techs", "Techs", d.techs.length], ["ips", "IPs", d.ips.length], ["ports", "Ports", d.ports.length]];
    const paint = () => {
      const list = d[tab] || [];
      box.innerHTML = `<div class="card overflow-hidden"><div class="px-4 pt-3.5 flex items-center gap-1.5"><span class="text-[15px] font-semibold text-fg">Changes</span><span class="text-muted" title="What changed most recently; Techs, IPs and Ports cover the last ${d.days} days">${ph("info", "text-[15px]")}</span></div>
        <div class="px-4 mt-2 flex gap-3.5 border-b border-border overflow-x-auto">${T.map(([k, l, n]) => `<button data-cc="${k}" ${n === 0 ? "disabled" : ""} class="relative pb-2 pt-1 text-[12.5px] font-medium whitespace-nowrap ${tab === k ? "text-fg" : n === 0 ? "text-muted/60" : "text-fg2 hover:text-fg"}">${l}${n != null ? ` (${n})` : ""}${tab === k ? `<span class="absolute left-0 right-0 -bottom-px h-[3px] rounded-t bg-accent"></span>` : ""}</button>`).join("")}</div>
        <div class="max-h-[420px] overflow-y-auto">${list.length ? list.map((x) => `<a href="${x.port && tab !== "latest" ? `#qservices?port=${x.port}` : x.ip ? "#" : "#technologies"}" ${x.ip ? `data-host="${esc(x.ip)}"` : ""} class="flex items-start gap-3 px-4 py-2.5 border-b border-border/60 last:border-0 hover:bg-surface2/50">
            <span class="min-w-0 flex-1"><span class="block text-[13.5px] text-fg truncate ${x.badge === "IP" ? "font-mono text-[12.5px]" : ""}">${esc(x.title)}</span><span class="block text-[12px] text-muted truncate">${esc(x.sub)}</span></span>
            <span class="text-right shrink-0"><span class="inline-flex rounded-md bg-surface2 px-2 py-0.5 text-[11px] font-semibold text-fg2">${esc(x.badge)}</span><span class="block text-[11.5px] text-muted mt-1">${esc(rel(x.at))}</span></span></a>`).join("")
          : empty(`Nothing new in the last ${d.days} days.`)}</div></div>`;
      box.querySelectorAll("[data-cc]").forEach((b) => b.onclick = () => { tab = b.dataset.cc; paint(); });
    };
    paint();
  }

  /* one domain (p-125 / p-126): recent activity, discovery path with the association reason, overview */
  async function domainView(v, domain) {
    v.innerHTML = loading();
    let d;
    try { d = await api(`/ops/domain-activity?domain=${encodeURIComponent(domain)}`); }
    catch (e) { v.innerHTML = `<div class="card p-8 text-center"><div class="text-[15px] font-semibold">${esc(domain)}</div><p class="text-[12.5px] text-muted mt-1">${esc(e.message)}</p><a href="#logbook" class="btn btn-ghost inline-flex h-9 px-3 items-center mt-4">Back to the logbook</a></div>`; return; }
    if (viewStale(v)) return;
    const o = d.overview;
    const ov = (k, val) => `<div class="py-3 border-b border-border/60 last:border-0"><div class="text-[12px] text-muted">${k}</div><div class="text-[13.5px] font-semibold text-fg mt-1 break-words">${val || `<span class="font-normal text-muted">Not recorded</span>`}</div></div>`;
    const recent = (d.events || []).slice(0, 40);
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-3">
        <div class="min-w-0"><div class="flex items-center gap-2.5"><h1 class="text-[24px] font-semibold text-fg break-all">${esc(d.domain)}</h1>${d.seed ? pill("Seed", "bg-accent/10 text-accent", "plant") : pill("Discovered", "bg-surface2 text-fg2", "binoculars")}</div>
          <div class="flex items-center gap-1.5 text-[12.5px] mt-1"><a href="#logbook" class="text-fg2 underline underline-offset-2 hover:text-accent">Logbook</a>${ph("caret-right", "text-[11px] text-muted")}<span class="text-fg">Domain activity</span></div></div>
        <div class="ml-auto flex flex-wrap gap-2">
          <a href="#domains?tab=security&q=${encodeURIComponent(d.domain)}" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("shield-check", "text-[14px]")}Domain security</a>
          <a href="#logbook?${qs({ q: d.domain })}" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5">Go to logbook${ph("arrow-right", "text-[14px]")}</a></div></div>
      <div class="grid xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)_300px] gap-4 items-start">
        <div class="card min-w-0"><div class="px-5 py-3.5 border-b border-border flex items-center"><span class="text-[14px] font-semibold text-fg">Recent domain activity</span><span class="ml-auto text-[11.5px] text-muted">${fmt((d.events || []).length)} event${(d.events || []).length === 1 ? "" : "s"}</span></div>
          <div class="px-4 py-3 max-h-[560px] overflow-y-auto">${recent.length ? `<div class="relative"><span class="absolute left-[10px] top-2 bottom-2 w-px bg-border"></span>${recent.map((e) => `<div class="relative pl-7 py-2"><span class="absolute left-[5px] top-[13px] size-[11px] rounded-full border-2 ${(ACT[e.act] || ACT.changed)[1]} bg-surface"></span>
              <div class="flex items-start gap-3"><span class="flex-1 min-w-0 text-[13px] text-fg break-words">${esc(e.text)}</span><span class="text-[11.5px] text-muted whitespace-nowrap tnum">${esc(dfull(e.at))}</span></div>
              ${e.diff.new ? `<div class="text-[11.5px] text-muted mt-0.5 break-all">${esc(e.diff.new)}</div>` : ""}</div>`).join("")}</div>` : empty("No activity recorded for this domain yet.", "notebook")}</div></div>
        <div class="card min-w-0 overflow-hidden"><div class="grid sm:grid-cols-2">
          <div class="sm:border-r border-border"><div class="px-5 py-3.5 border-b border-border text-[14px] font-semibold text-fg">Discovery path</div>
            <div class="p-4">${(d.discovery.path || []).map((n, i, a) => `<div class="flex items-start gap-3"><div class="flex flex-col items-center"><span class="size-9 rounded-full grid place-items-center ${i === 0 ? "bg-accent/10 text-accent" : "bg-surface2 text-fg2"}">${ph(n.kind === "CIDR" ? "tree-structure" : i === 0 ? "map-pin" : "globe", "text-[16px]")}</span>${i < a.length - 1 ? `<span class="w-px h-8 border-l-2 border-dotted border-border my-1"></span>` : ""}</div>
                <div class="min-w-0 pt-1"><div class="text-[13px] font-semibold text-fg break-all">${esc(n.name)}</div><div class="text-[11.5px] text-muted">${esc(n.kind)}</div>${n.tag ? `<span class="inline-flex mt-1 rounded border border-border px-1.5 py-px text-[11px] text-fg2">${esc(n.tag)}</span>` : ""}</div></div>`).join("") || `<div class="text-[12.5px] text-muted">No path recorded.</div>`}</div></div>
          <div><div class="px-5 py-3.5 border-b border-border text-[14px] font-semibold text-fg">Domain details</div>
            <div class="p-4 space-y-4"><div><div class="text-[11px] font-semibold tracking-wider text-muted uppercase">Association reason</div>
              <div class="mt-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2.5 text-[12.5px] text-fg leading-relaxed">${esc(d.discovery.reason || "No reason recorded.")}</div></div>
              <div><div class="text-[11px] font-semibold tracking-wider text-muted uppercase">Discovery stats</div>
                <div class="mt-2 flex items-start gap-2.5">${ph("calendar-blank", "text-[18px] text-muted")}<div><div class="text-[12.5px] text-fg">Added date</div><div class="text-[12px] text-muted">${esc(dform(d.discovery.added))}</div></div></div>
                <div class="mt-2 flex items-start gap-2.5">${ph("tree-structure", "text-[18px] text-muted")}<div><div class="text-[12.5px] text-fg">Sub-domains</div><div class="text-[12px] text-muted tnum">${fmt(d.subdomains)}</div></div></div></div></div></div></div>
          ${(d.records || []).length ? `<div class="border-t border-border"><div class="px-5 py-3 text-[13px] font-semibold text-fg">DNS records</div><div class="overflow-x-auto"><table class="w-full text-[12px]"><tbody>${d.records.map((r) => `<tr class="border-t border-border/60"><td class="pl-5 pr-2 py-2 font-semibold text-fg2 w-[70px]">${esc(r.type)}</td><td class="px-2 py-2 font-mono text-fg break-all">${esc(r.value)}</td><td class="pl-2 pr-5 py-2 text-muted whitespace-nowrap text-right">since ${esc(dshort(r.first_seen))}</td></tr>`).join("")}</tbody></table></div></div>` : ""}</div>
        <div class="card px-5 py-2"><div class="py-2.5 text-[14px] font-semibold text-fg border-b border-border">Overview</div>
          ${ov("Seed", d.seed ? esc(d.seed.label || d.seed.value) : "")}${ov("Registrar", esc(o.registrar))}${ov("Expiration date", o.expiry ? esc(dfull(o.expiry)) : "")}
          ${ov("Name servers", (o.name_servers || []).map((x) => `<div class="font-mono text-[12.5px]">${esc(x)}</div>`).join(""))}
          ${ov("Mail servers", (o.mail_servers || []).map((x) => `<div class="font-mono text-[12.5px]">${esc(x)}</div>`).join(""))}
          ${ov("Addresses", (d.addresses || []).map((x) => `<a href="#" data-host="${esc(x)}" class="block font-mono text-[12.5px] text-accent hover:underline">${esc(x)}</a>`).join(""))}
          ${ov("First seen", o.first_seen ? esc(dfull(o.first_seen)) : "")}</div></div></div>`;
  }

  VIEWS.logbook = logbookView;


  // ================================================================== Rules & alerts
  const EVAL = { done: ["Done", "text-good", "check-circle"], alerting: ["Alerting", "text-crit", "bell-ringing"], off: ["Off", "text-muted", "minus-circle"],
    not_configured: ["Not configured", "text-warn", "plug"], failed: ["Failed", "text-crit", "x-circle"], never: ["Not run yet", "text-muted", "clock"] };
  const evalPill = (k) => { const m = EVAL[k] || EVAL.never; return `<span class="inline-flex items-center gap-1 rounded-full border border-border bg-surface px-2 py-0.5 text-[11.5px] font-medium ${m[1]}">${ph(m[2], "text-[12px]")}${m[0]}</span>`; };
  const RULE_ICON = { "Deviation alert": "bell-ringing", "Deviation event": "bell-simple", "Threshold alert": "hourglass-medium", Notification: "paper-plane-tilt" };
  const sw = (on, attrs, dis) => `<button type="button" role="switch" aria-checked="${on}" ${attrs} ${dis ? "disabled" : ""} class="relative inline-flex h-[22px] w-[40px] shrink-0 items-center rounded-full transition-colors ${on ? "bg-accent" : "bg-borderStrong/60"} ${dis ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}"><span class="inline-block size-[16px] rounded-full bg-white shadow transition-transform ${on ? "translate-x-[21px]" : "translate-x-[3px]"}"></span></button>`;
  const thShort = (t) => t.choices ? `${t.value} and above` : /_days$/.test(t.key) ? `${t.value} days` : /_hours$/.test(t.key) ? `every ${t.value} h` : /_minutes$/.test(t.key) ? `every ${t.value} min` : String(t.value);
  const putSetting = async (key, value) => api("/settings", { method: "PUT", body: { [key]: value } });
  const cssRgb = (name, a = 1) => { const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim(); return v ? `rgb(${v.split(/\s+/).join(",")}${a < 1 ? "," + a : ""})`.replace("rgb(", a < 1 ? "rgba(" : "rgb(") : "#2f6bed"; };

  async function rulesView(v) {
    const q = Q();
    if (q.rule) return ruleDetail(v, q.rule);
    const f = { tab: q.tab || "all", q: q.q || "", severity: q.severity || "", evaluation: q.evaluation || "", tag: q.tag || "" };
    v.innerHTML = loading();
    let d, ch;
    try { [d, ch] = await Promise.all([api("/ops/rules"), api("/ops/channels")]); }
    catch (e) { v.innerHTML = viewError(e); return; }
    if (viewStale(v)) return;
    const admin = isAdmin();
    const filt = () => d.rows.filter((r) => (f.tab !== "alerting" || r.evaluation === "alerting") && (!f.severity || r.severity === f.severity)
      && (!f.evaluation || r.evaluation === f.evaluation) && (!f.tag || r.tags.includes(f.tag))
      && (!f.q || (r.name + " " + r.description + " " + r.tags.join(" ")).toLowerCase().includes(f.q.toLowerCase())));
    v.innerHTML = `<div class="space-y-5 anim">
      <div class="card overflow-hidden">
        <div class="px-4 pt-4 pb-3 flex flex-wrap items-center gap-2">
          <div class="inline-flex rounded-lg bg-surface2 p-0.5" id="ru-tabs"></div>
          <span class="ml-auto text-[12px] text-muted">${admin ? "Switches save straight to Settings." : "Read-only: an admin can switch rules on and off."}</span></div>
        <div class="px-4 pb-3 flex flex-wrap items-center gap-2">
          <label class="relative"><span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">${ph("magnifying-glass", "text-[14px]")}</span><input id="ru-q" value="${esc(f.q)}" placeholder="Search rules" class="${inp} pl-8 w-[220px]"/></label>
          ${sel("ru-sev", [["", "All severities"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["info", "Info"]], f.severity)}
          ${sel("ru-ev", [["", "All evaluations"], ...Object.entries(EVAL).map(([k, m]) => [k, m[0]])], f.evaluation)}
          ${sel("ru-tag", [["", "All tags"], ...d.tags.map((t) => [t, t])], f.tag)}
          <button id="ru-clear" class="text-[12.5px] text-fg2 hover:text-accent inline-flex items-center gap-1 px-2">${ph("x", "text-[12px]")}Clear filters</button></div>
        <div class="overflow-x-auto border-t border-border"><table class="w-full min-w-[1000px] text-[12.5px]"><thead><tr class="text-left text-muted border-b border-border bg-surface2/40">
          <th class="pl-5 pr-2 py-2.5 font-medium">Name</th><th class="px-2 py-2.5 font-medium">Severity</th><th class="px-2 py-2.5 font-medium text-right">Findings</th><th class="px-3 py-2.5 font-medium">Enabled</th>
          <th class="px-2 py-2.5 font-medium">Evaluation</th><th class="px-2 py-2.5 font-medium">Last evaluated</th><th class="px-2 py-2.5 font-medium">Condition</th><th class="pl-2 pr-5 py-2.5 font-medium">Tags</th></tr></thead><tbody id="ru-rows"></tbody></table></div>
        <div id="ru-foot" class="px-5 py-2.5 border-t border-border text-[12px] text-muted"></div></div>
      <div id="ru-chan"></div></div>`;
    const paint = () => {
      // the filters stay in the address, so opening a rule and coming Back (or a reload) keeps them
      if (state.route === "rules" && v.isConnected) { const o = { tab: f.tab === "all" ? "" : f.tab, q: f.q, severity: f.severity, evaluation: f.evaluation, tag: f.tag };
        const h = "#rules" + (qs(o) ? "?" + qs(o) : ""); if (h !== location.hash) { history.replaceState(null, "", h); state.routeQuery = Object.fromEntries(new URLSearchParams(qs(o))); } }
      const rows = filt();
      $("#ru-tabs", v).innerHTML = [["all", "All rules", d.total], ["alerting", "Alerting", d.alerting]].map(([k, l, n]) => `<button data-rut="${k}" class="h-8 px-3 rounded-md text-[12.5px] font-medium ${f.tab === k ? "bg-surface shadow-sm text-fg" : "text-fg2 hover:text-fg"}">${l} <span class="text-muted tnum ml-1">${n}</span></button>`).join("");
      $("#ru-rows", v).innerHTML = rows.length ? rows.map((r) => `<tr data-ru-open="${r.key}" class="border-b border-border/60 last:border-0 hover:bg-surface2/40 cursor-pointer">
          <td class="pl-5 pr-2 py-2.5"><div class="flex items-center gap-2.5"><span class="size-7 rounded-md grid place-items-center ${r.raises_alerts ? "bg-crit/10 text-crit" : "bg-accent/10 text-accent"}">${ph(RULE_ICON[r.category] || "bell", "text-[14px]")}</span>
            <span class="min-w-0"><span class="block text-[13px] font-medium text-fg truncate max-w-[270px]">${esc(r.name)}</span><span class="block text-[11.5px] text-muted">${esc(r.category)}</span></span></div></td>
          <td class="px-2 py-2.5">${sevPill(r.severity)}</td>
          <td class="px-2 py-2.5 text-right tnum ${r.findings ? "text-fg" : "text-muted"}">${fmt(r.findings)}</td>
          <td class="px-3 py-2.5">${sw(r.enabled, `data-ru-sw="${r.switch}" data-on="${r.enabled ? 1 : 0}" aria-label="${esc(r.name)}"`, !admin)}</td>
          <td class="px-2 py-2.5">${evalPill(r.evaluation)}</td>
          <td class="px-2 py-2.5 text-fg2 whitespace-nowrap" title="${esc(dfull(r.last_evaluated))}">${r.last_evaluated ? esc(rel(r.last_evaluated)) : "—"}</td>
          <td class="px-2 py-2.5 text-fg2 whitespace-nowrap" title="${r.threshold ? esc(r.threshold.label + ": " + r.threshold.value) : "Any match"}">${r.threshold ? `<b class="text-fg font-medium">${esc(thShort(r.threshold))}</b>` : `<span class="text-muted">Any match</span>`}</td>
          <td class="pl-2 pr-5 py-2.5"><span class="flex gap-1">${r.tags.map((t) => `<span class="inline-flex rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-[11px] font-medium text-fg2">${esc(t)}</span>`).join("")}</span></td></tr>`).join("")
        : `<tr><td colspan="8">${empty("No rules match these filters.", "bell-slash")}</td></tr>`;
      $("#ru-foot", v).textContent = `${rows.length} of ${d.total} rules · findings count alerts or events of the last 30 days`;
      v.querySelectorAll("[data-rut]").forEach((b) => b.onclick = () => { f.tab = b.dataset.rut; paint(); });
      v.querySelectorAll("[data-ru-open]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("[data-ru-sw]")) return; go("rules", { rule: tr.dataset.ruOpen }); });
      v.querySelectorAll("[data-ru-sw]").forEach((b) => b.onclick = async (e) => {
        e.stopPropagation(); if (b.disabled) return;
        const on = b.dataset.on !== "1";
        try { await putSetting(b.dataset.ruSw, on ? "1" : "0"); toast(`${on ? "Switched on" : "Switched off"}`); d = await api("/ops/rules"); paint(); paintChannels(); }
        catch (err) { toast(err.message, true); } });
    };
    const paintChannels = async () => { try { ch = await api("/ops/channels"); } catch { /* keep the last answer */ } channelsCard($("#ru-chan", v), ch, admin, async () => { d = await api("/ops/rules"); paint(); paintChannels(); }); };
    const qi = $("#ru-q", v); qi.oninput = debounce(() => { f.q = qi.value.trim(); paint(); }, 200);
    $("#ru-sev", v).onchange = (e) => { f.severity = e.target.value; paint(); };
    $("#ru-ev", v).onchange = (e) => { f.evaluation = e.target.value; paint(); };
    $("#ru-tag", v).onchange = (e) => { f.tag = e.target.value; paint(); };
    $("#ru-clear", v).onclick = () => { f.q = f.severity = f.evaluation = f.tag = ""; f.tab = "all"; qi.value = ""; ["ru-sev", "ru-ev", "ru-tag"].forEach((id) => { $("#" + id, v).value = ""; }); paint(); };
    paint();
    channelsCard($("#ru-chan", v), ch, admin, async () => { d = await api("/ops/rules"); paint(); paintChannels(); });
  }

  /* notification channel settings (p-056): channel cards with switch + test, then the routing matrix */
  function channelsCard(box, ch, admin, refresh) {
    if (!box || !ch) return;
    const ST = { ready: ["Ready", "bg-good/10 text-good", "check-circle"], off: ["Switched off", "bg-surface2 text-muted", "minus-circle"], not_configured: ["Not configured", "bg-warn/10 text-warn", "plug"] };
    const cell = (c) => c === "on" ? `<span class="inline-grid place-items-center size-[18px] rounded bg-accent text-white" title="Sent">${ph("check", "text-[12px]")}</span>`
      : c === "none" ? `<span class="text-muted/60 text-[11px]">n/a</span>`
      : `<span class="inline-block size-[18px] rounded border border-border bg-surface" title="${c === "rule_off" ? "The rule is off" : c === "off" ? "The channel is switched off" : "The channel is not configured"}"></span>`;
    box.innerHTML = `<div class="card overflow-hidden">
      <div class="px-5 py-3.5 border-b border-border flex flex-wrap items-center gap-2"><span class="text-[14px] font-semibold text-fg">Notification channels</span>
        <span class="text-[12px] text-muted">Every alert goes to every ready channel. Addresses and tokens are set on the Connectors page.</span>
        <a href="#connectors" class="ml-auto btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("plug", "text-[13px]")}Connectors</a></div>
      <div class="grid md:grid-cols-3 gap-3 p-4">${ch.channels.map((c) => { const m = ST[c.state] || ST.not_configured; return `<div class="rounded-xl border border-border p-3.5">
          <div class="flex items-center gap-2"><span class="text-[13px] font-semibold text-fg">${esc(c.name)}</span>
            ${c.switch ? `<span class="ml-auto">${sw(!!c.switch_on, `data-ch-sw="${c.switch}" data-on="${c.switch_on ? 1 : 0}" aria-label="${esc(c.name)}"`, !admin)}</span>` : ""}</div>
          <div class="mt-2">${pill(m[0], m[1], m[2])}</div>
          <div class="mt-2.5 text-[12px] text-fg2"><span class="tnum">${fmt(c.sent)}</span> sent · <span class="tnum ${c.failed ? "text-crit" : ""}">${fmt(c.failed)}</span> failed <span class="text-muted">(30 days)</span></div>
          <div class="mt-1 text-[11.5px] text-muted truncate" title="${esc((c.last && c.last.detail) || "")}">${c.last && c.last.status !== "not_configured" && c.last.status !== "off" ? `Last delivery: ${esc(c.last.status)} · ${esc(rel(c.last.updated_at))}` : "No delivery yet"}</div>
          ${admin && c.state === "ready" ? `<button data-ch-test="${c.key}" class="mt-2.5 btn btn-ghost h-8 px-3 text-[12px]">Send test alert</button>` : ""}</div>`; }).join("")}</div>
      <div class="px-4 pb-4"><div class="rounded-xl border border-border overflow-x-auto"><table class="w-full min-w-[640px] text-[12.5px]">
        <thead><tr class="text-left text-fg border-b border-border"><th class="px-4 py-2.5 font-semibold">Notification</th>${ch.columns.map((c) => `<th class="px-3 py-2.5 font-semibold text-center w-[110px]">${esc(c.name)}</th>`).join("")}</tr></thead>
        <tbody>${ch.matrix.map((g) => `<tr class="bg-surface2/60 border-b border-border"><td colspan="${ch.columns.length + 1}" class="px-4 py-2 font-semibold text-fg">${esc(g.group)}</td></tr>
          ${g.rows.map((r) => `<tr class="border-b border-border/60 last:border-0"><td class="px-4 py-2.5"><a href="#rules?rule=${r.key}" class="text-fg2 hover:text-accent">${esc(r.name)}</a></td>${ch.columns.map((c) => `<td class="px-3 py-2.5 text-center">${cell(r.cells[c.key])}</td>`).join("")}</tr>`).join("")}`).join("")}</tbody></table></div>
        <div class="mt-3 flex flex-wrap gap-2">${ch.destinations.map((x) => { const m = ST[x.state] || ST.not_configured; return `<span class="inline-flex items-center gap-2 rounded-lg border border-border px-2.5 py-1.5 text-[12px]"><span class="text-muted">${esc(x.kind)}</span><span class="font-medium text-fg">${esc(x.name)}</span>${pill(m[0], m[1])}</span>`; }).join("")}</div></div></div>`;
    box.querySelectorAll("[data-ch-sw]").forEach((b) => b.onclick = async () => { if (b.disabled) return; try { await putSetting(b.dataset.chSw, b.dataset.on === "1" ? "0" : "1"); toast("Saved"); refresh(); } catch (e) { toast(e.message, true); } });
    box.querySelectorAll("[data-ch-test]").forEach((b) => b.onclick = async () => { b.disabled = true; try { const r = await api("/notify/test", { method: "POST", body: { channel: b.dataset.chTest } }); toast(r.ok ? "Test alert sent" : (r.detail || "The test failed"), !r.ok); } catch (e) { toast(e.message, true); } b.disabled = false; });
  }

  async function ruleDetail(v, key) {
    v.innerHTML = loading();
    let r;
    try { r = await api(`/ops/rules/${encodeURIComponent(key)}?days=14`); }
    catch (e) { v.innerHTML = `<div class="card p-8 text-center"><div class="text-[15px] font-semibold">Rule not found</div><a href="#rules" class="btn btn-ghost inline-flex h-9 px-3 items-center mt-4">Back to rules</a></div>`; return; }
    if (viewStale(v)) return;
    const admin = isAdmin();
    let tab = Q().tab === "alerts" ? "alerts" : "history";
    const prop = (k, val) => `<div><div class="text-[11.5px] text-muted">${k}</div><div class="text-[13px] text-fg mt-0.5">${val}</div></div>`;
    const th = r.threshold;
    const thInput = !th ? "" : th.choices ? `<select id="rd-th" ${admin ? "" : "disabled"} class="${inp} h-8">${th.choices.map((c) => `<option ${c === th.value ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>`
      : `<input id="rd-th" type="number" min="0" value="${esc(th.value)}" ${admin ? "" : "disabled"} class="${inp} h-8 w-[100px]"/>`;
    const okN = r.evaluations.filter((x) => x.ok).length;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-2 text-[12.5px]"><a href="#rules" class="inline-flex items-center gap-1.5 rounded-md bg-surface2 px-2.5 py-1 text-fg2 hover:text-accent">${ph("arrow-left", "text-[12px]")}Back to rules</a>
        <span class="text-muted">Rules</span>${ph("caret-right", "text-[11px] text-muted")}<span class="font-medium text-fg">${esc(r.name)}</span></div>
      <div class="card p-5">
        <div class="flex flex-wrap items-center gap-2"><h1 class="text-[17px] font-semibold text-fg">${esc(r.name)}</h1>
          <span class="ml-auto flex flex-wrap items-center gap-2">${sevPill(r.severity)}${evalPill(r.evaluation)}
            ${sw(r.enabled, `id="rd-sw" data-on="${r.enabled ? 1 : 0}" aria-label="Enabled"`, !admin)}</span></div>
        <p class="text-[13px] text-fg2 mt-2 max-w-[110ch]">${esc(r.description)}</p>
        <div class="mt-4 rounded-xl border border-border p-4 grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          ${prop("Last evaluated", r.last_evaluated ? esc(dfull(r.last_evaluated)) : "Not yet")}
          ${prop("Evaluation frequency", esc(r.frequency))}
          ${prop("Alert first triggered", r.first_triggered ? esc(dfull(r.first_triggered)) : "—")}
          ${prop("Category", esc(r.category))}
          ${prop("Condition", th ? `<span class="inline-flex items-center gap-2">${esc(th.label)} ${thInput}${admin ? `<button id="rd-th-save" class="btn btn-ghost h-8 px-2.5 text-[12px]">Save</button>` : ""}</span>` : "Any match")}
          ${prop("Alert last triggered", r.last_triggered ? esc(dfull(r.last_triggered)) : "—")}
          ${prop("Actions", `<span class="flex flex-wrap gap-1.5">${r.actions.map((a) => `<span class="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[12px]">${ph("bell", "text-[12px] text-crit")}${esc(a)}</span>`).join("") || "None"}</span>`)}
          ${prop("Tags", `<span class="flex flex-wrap gap-1.5">${r.tags.map((t) => `<span class="inline-flex rounded-md bg-surface2 border border-border px-1.5 py-0.5 text-[11.5px] font-medium text-fg2">${esc(t)}</span>`).join("")}</span>`)}
          ${prop("Findings (30 days)", `<b class="tnum">${fmt(r.findings)}</b>${r.open ? ` · <span class="text-crit">${fmt(r.open)} open</span> · <a href="#alerts" class="text-accent hover:underline">Open alerts</a>` : ""}`)}</div></div>
      <div class="card p-5">
        <div class="inline-flex rounded-lg bg-surface2 p-0.5">${[["history", "Evaluation history"], ["alerts", "Recent alerts"]].map(([k, l]) => `<button data-rdt="${k}" class="h-8 px-3 rounded-md text-[12.5px] font-medium ${tab === k ? "bg-surface shadow-sm text-fg" : "text-fg2 hover:text-fg"}">${l}</button>`).join("")}</div>
        <div id="rd-body" class="mt-4"></div></div></div>`;
    let chart = null;
    const body = $("#rd-body", v);
    const paintBody = () => {
      v.querySelectorAll("[data-rdt]").forEach((b) => { const on = b.dataset.rdt === tab; b.className = `h-8 px-3 rounded-md text-[12.5px] font-medium ${on ? "bg-surface shadow-sm text-fg" : "text-fg2 hover:text-fg"}`; });
      if (chart) { chart.destroy(); chart = null; }
      if (tab === "alerts") {
        body.innerHTML = r.recent.length ? `<div class="rounded-xl border border-border divide-y divide-border/70">${r.recent.map((a) => `<div class="flex flex-wrap items-center gap-3 px-4 py-2.5">
            ${sevPill(String(a.severity || "info").toLowerCase())}<span class="flex-1 min-w-[200px] text-[13px] text-fg">${esc(a.title)}</span>
            ${(a.delivery || []).filter((x) => x.status !== "not_configured").map((x) => pill(`${x.channel}: ${x.status}`, x.status === "sent" ? "bg-good/10 text-good" : x.status === "failed" ? "bg-crit/10 text-crit" : "bg-surface2 text-muted")).join("")}
            ${pill(a.status, a.status === "open" ? "bg-crit/10 text-crit" : "bg-surface2 text-fg2")}<span class="text-[12px] text-muted whitespace-nowrap">${esc(dfull(a.at))}</span></div>`).join("")}</div>`
          : empty(r.raises_alerts ? "No alerts raised by this rule yet." : "This rule sends notifications or tickets; it raises no alerts of its own.", "bell-slash");
        return;
      }
      body.innerHTML = `<div class="flex flex-wrap items-center gap-2">
          <span class="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[12px] font-medium text-fg2">${ph("calendar-dots", "text-[12px]")}Scheduled</span>
          <span class="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[12px] font-medium text-good">${ph("check-circle", "text-[12px]")}Succeeded ${fmt(okN)}</span>
          <span class="text-[12.5px] text-muted">${fmt(r.evaluations.length)} total results · ${r.raises_alerts ? "alerts" : "matches"} per day, last ${r.daily.length} days</span></div>
        <div class="relative h-[220px] mt-3"><canvas id="rd-chart"></canvas></div>
        <div class="mt-5 text-[13.5px] font-semibold text-fg">Evaluation breakdown</div>
        <div class="mt-3 space-y-2">${r.steps.map((s2, i) => `<div class="flex items-start gap-3"><span class="size-6 rounded-full bg-good text-white grid place-items-center text-[11.5px] font-semibold shrink-0">${i + 1}</span><div><div class="text-[13px] font-medium text-fg">${esc(s2.title)}</div><div class="text-[12.5px] text-fg2">${esc(s2.detail)}</div></div></div>`).join("")}</div>
        <div class="mt-5 rounded-xl border border-border divide-y divide-border/70">${r.evaluations.length ? r.evaluations.map((e) => `<div class="flex flex-wrap items-center gap-3 px-4 py-2.5 text-[12.5px]">
            <span class="font-medium text-fg">${e.scan_id ? `<a href="#scans?id=${e.scan_id}" class="hover:text-accent">Scan #${e.scan_id}</a>` : "Run"}</span>${e.scope ? `<span class="text-muted truncate max-w-[220px]">${esc(e.scope)}</span>` : ""}
            <span class="text-fg2 flex-1 min-w-[160px] truncate" title="${esc(e.detail)}">${e.scan_id ? `${fmt(e.matched)} matching change${e.matched === 1 ? "" : "s"} · ${fmt(e.alerted)} alert${e.alerted === 1 ? "" : "s"} raised` : esc(e.detail)}</span>
            ${e.duration_s != null ? `<span class="text-muted tnum">${fmtDur(e.duration_s)}</span>` : ""}
            ${e.ok ? `<span class="inline-flex items-center gap-1 rounded-full border border-border px-2 py-0.5 text-[11.5px] text-good">${ph("check-circle", "text-[12px]")}Succeeded</span>` : `<span class="inline-flex items-center gap-1 rounded-full border border-border px-2 py-0.5 text-[11.5px] text-crit">${ph("x-circle", "text-[12px]")}Not evaluated</span>`}
            <span class="text-muted whitespace-nowrap">${esc(dfull(e.at))}</span></div>`).join("") : empty("No evaluation recorded yet.", "clock")}</div>`;
      if (typeof Chart !== "undefined") {
        const last = r.daily.length - 1;
        chart = new Chart($("#rd-chart", body), { type: "bar",
          data: { labels: r.daily.map((x) => new Date(x.day + "T00:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" })),
            datasets: [{ data: r.daily.map((x) => x.n), backgroundColor: r.daily.map((_, i) => i === last ? cssRgb("--c-accent") : cssRgb("--c-accent", 0.35)), borderRadius: 3, maxBarThickness: 64 }] },
          options: { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
            scales: { x: { grid: { display: false }, ticks: { color: cssRgb("--c-muted"), font: { size: 11 } } },
              y: { beginAtZero: true, ticks: { precision: 0, color: cssRgb("--c-muted"), font: { size: 11 } }, grid: { color: cssRgb("--c-border", 0.7) } } } } });
      }
    };
    v.querySelectorAll("[data-rdt]").forEach((b) => b.onclick = () => { tab = b.dataset.rdt; paintBody(); });
    paintBody();
    const swb = $("#rd-sw", v);
    swb.onclick = async () => { if (swb.disabled) return; try { await putSetting(r.switch, swb.dataset.on === "1" ? "0" : "1"); toast("Saved"); ruleDetail(v, key); } catch (e) { toast(e.message, true); } };
    const save = $("#rd-th-save", v);
    if (save) save.onclick = async () => { try { await putSetting(th.key, $("#rd-th", v).value); toast("Saved"); ruleDetail(v, key); } catch (e) { toast(e.message, true); } };
  }

  VIEWS.rules = rulesView;


  // ================================================================== Domain security (a tab on Domains)
  const DS_CHECKS = [["SPF"], ["DMARC"], ["MX"], ["CAA"], ["DNSSEC"]];
  const DS_ST = { fail: ["Fail", "text-crit"], warn: ["Warning", "text-warn"], pass: ["Pass", "text-good"], unknown: ["Not checked", "text-muted"] };

  async function domainSecurity(v) {
    const q = Q();
    const f = { q: q.q || "", check: q.check || "", status: q.status || "findings", severity: q.severity || "" };
    let d, openId = q.open || "";
    const url = () => { const o = { tab: "security", q: f.q, check: f.check, status: f.status === "findings" ? "" : f.status, severity: f.severity }; history.replaceState(null, "", "#domains?" + qs(o)); state.routeQuery = Object.fromEntries(new URLSearchParams(qs(o))); };
    v.innerHTML = `<div class="grid lg:grid-cols-[260px_minmax(0,1fr)] gap-4 items-start anim">
      <div class="space-y-3"><div id="ds-big"></div><div id="ds-quick" class="card overflow-hidden"></div></div>
      <div class="space-y-3 min-w-0">
        <div class="card px-3 py-2 flex items-center gap-2"><span class="text-muted pl-1">${ph("magnifying-glass", "text-[16px]")}</span>
          <input id="ds-q" value="${esc(f.q)}" placeholder="Search for domains…" class="flex-1 h-9 bg-transparent outline-none text-[13px] text-fg"/></div>
        <div class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex flex-wrap items-center gap-2" id="ds-head"></div><div id="ds-body">${loading()}</div></div>
        <div id="ds-note" class="text-[11.5px] text-muted px-1"></div></div></div>`;
    const load = async () => {
      if (!v.isConnected) return;   // a debounced search after leaving the page must not rewrite the new page's address
      url();
      try { d = await api(`/ops/domain-security?${qs({ q: f.q, check: f.check, status: f.status, severity: f.severity, limit: 200 })}`); }
      catch (e) { $("#ds-body", v).innerHTML = `<div class="p-4 text-crit text-[12.5px]">${esc(e.message)}</div>`; return; }
      if (!v.isConnected) return;
      const sm = d.summary;
      $("#ds-big", v).innerHTML = `<div class="card p-5 text-center bg-accent/5 border-accent/20"><div class="text-[34px] font-semibold tnum text-fg leading-none">${fmt(sm.findings)}</div><div class="text-[13px] text-fg2 mt-2">Total findings</div><div class="text-[11.5px] text-muted mt-1">${fmt(sm.checks)} checks on ${fmt(sm.names)} names in ${fmt(sm.domains.length)} domain${sm.domains.length === 1 ? "" : "s"}</div></div>`;
      const qrow = (attr, val, label, n, on) => `<button data-${attr}="${esc(val)}" class="w-full flex items-center justify-between px-4 py-1.5 text-[12.5px] ${on ? "bg-accent/10 text-accent font-medium" : "text-fg2 hover:bg-surface2/60"}"><span>${esc(label)}</span><span class="tnum">${fmt(n)}</span></button>`;
      $("#ds-quick", v).innerHTML = `<div class="px-4 pt-3.5 pb-1 text-[12px] font-semibold tracking-wider text-fg uppercase">Quick filters</div>
        <div class="px-4 pt-2 pb-1 text-[11.5px] font-semibold text-muted uppercase tracking-wide">Finding type</div>
        ${DS_CHECKS.map(([k]) => { const c = sm.by_check[k] || {}; return qrow("dsc", k, k, (c.fail || 0) + (c.warn || 0), f.check === k); }).join("")}
        <div class="px-4 pt-3 pb-1 text-[11.5px] font-semibold text-muted uppercase tracking-wide border-t border-border mt-2">Result</div>
        ${[["findings", "Findings", sm.findings], ["fail", "Fail", sm.by_status.fail], ["warn", "Warning", sm.by_status.warn], ["pass", "Pass", sm.by_status.pass], ["unknown", "Not checked", sm.by_status.unknown], ["", "Every check", sm.checks]].map(([k, l, n]) => qrow("dss", k, l, n, f.status === k)).join("")}
        <div class="px-4 pt-3 pb-1 text-[11.5px] font-semibold text-muted uppercase tracking-wide border-t border-border mt-2">Severity</div>
        ${["high", "medium", "low"].map((k) => qrow("dsv", k, k[0].toUpperCase() + k.slice(1), sm.by_severity[k] || 0, f.severity === k)).join("")}<div class="h-2"></div>`;
      $("#ds-head", v).innerHTML = `<span class="text-[13.5px] font-semibold text-fg">Domain security</span><span class="text-[12px] text-muted">SPF, DMARC, MX, CAA and DNSSEC from the DNS records the scans stored</span>
        <span class="ml-auto text-[12px] text-muted tnum">${d.total ? `1 – ${fmt(Math.min(d.total, 200))} of ${fmt(d.total)}` : "0"}</span>`;
      $("#ds-body", v).innerHTML = d.rows.length ? `<div class="overflow-x-auto"><table class="w-full min-w-[820px] text-[12.5px]"><thead><tr class="text-left text-[11.5px] uppercase tracking-wide text-muted border-b border-border bg-surface2/50">
          <th class="pl-4 pr-2 py-2.5 font-medium">Finding type</th><th class="px-2 py-2.5 font-medium">Detection</th><th class="px-2 py-2.5 font-medium">Identifier</th><th class="px-2 py-2.5 font-medium">Severity</th>
          <th class="px-2 py-2.5 font-medium">First detected</th><th class="px-2 py-2.5 font-medium">Last detected</th><th class="pl-2 pr-4 py-2.5 font-medium">Domain</th></tr></thead>
        <tbody>${d.rows.map((r, i) => `<tr data-ds="${i}" class="border-b border-border/60 last:border-0 hover:bg-surface2/40 cursor-pointer align-top">
          <td class="pl-4 pr-2 py-3 font-semibold text-fg">${esc(r.check)}</td>
          <td class="px-2 py-3"><span class="block text-accent hover:underline max-w-[260px] truncate">${esc(r.title)}</span><span class="block text-[11.5px] font-medium ${(DS_ST[r.status] || DS_ST.unknown)[1]}">${(DS_ST[r.status] || DS_ST.unknown)[0]}</span></td>
          <td class="px-2 py-3 font-mono text-[11.5px] text-fg2 max-w-[170px] truncate" title="${esc(r.identifier)}">${esc(r.identifier)}</td>
          <td class="px-2 py-3">${r.severity && r.status !== "unknown" ? sevPill(r.severity) : `<span class="text-muted">—</span>`}</td>
          <td class="px-2 py-3 text-fg2 whitespace-nowrap" title="${esc(dfull(r.first_seen))}">${esc(dform(r.first_seen))}</td><td class="px-2 py-3 text-fg2 whitespace-nowrap" title="${esc(dfull(r.last_seen))}">${esc(dform(r.last_seen))}</td>
          <td class="pl-2 pr-4 py-3"><a href="#logbook?domain=${encodeURIComponent(r.name)}" class="text-fg hover:text-accent">${esc(r.name)}</a>${r.apex ? "" : `<span class="block text-[11px] text-muted">under ${esc(r.domain)}</span>`}</td></tr>`).join("")}</tbody></table></div>`
        : empty(sm.domains.length ? "No detections match these filters." : "No domain seeds yet — add a registered domain as a discovery seed.", "shield-check");
      $("#ds-note", v).textContent = `Judged only from stored records (no live lookups). Record types the scans stored: ${(d.collected_types || []).join(", ") || "none"}. A check whose records the scan does not collect shows as “Not checked”.`;
      v.querySelectorAll("[data-dsc]").forEach((b) => b.onclick = () => { f.check = f.check === b.dataset.dsc ? "" : b.dataset.dsc; load(); });
      v.querySelectorAll("[data-dss]").forEach((b) => b.onclick = () => { f.status = b.dataset.dss; load(); });
      v.querySelectorAll("[data-dsv]").forEach((b) => b.onclick = () => { f.severity = f.severity === b.dataset.dsv ? "" : b.dataset.dsv; load(); });
      v.querySelectorAll("[data-ds]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("a")) return; openDetection(d.rows[+tr.dataset.ds]); });
      if (openId) { const r = d.rows.find((x) => x.id === openId) || d.rows[0]; openId = ""; if (r) openDetection(r); }
    };
    const qi = $("#ds-q", v); qi.oninput = debounce(() => { f.q = qi.value.trim(); load(); }, 350);
    load();
  }

  /* detection summary (p-146): title, domain / identifier / severity, description, result with the recorded DNS evidence */
  function openDetection(r) {
    const prev = document.activeElement;
    const st = DS_ST[r.status] || DS_ST.unknown;
    const back = el(`<div class="easm-drawer fixed inset-0 z-[96]" style="background:rgba(15,18,24,.5)"></div>`);
    const panel = el(`<div role="dialog" aria-modal="true" aria-label="Detection summary" class="easm-drawer fixed z-[97] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(880px,96vw)] max-h-[92vh] overflow-y-auto card p-0 shadow-2xl">
      <div class="px-6 pt-5 pb-3 text-[22px] font-semibold text-fg">Detection summary</div>
      <div class="px-6 space-y-4 pb-5">
        <div class="rounded-xl border border-border flex overflow-hidden"><div class="w-[88px] shrink-0 grid place-items-center bg-surface2 ${st[1]}">${ph(r.status === "pass" ? "shield-check" : r.status === "unknown" ? "shield" : "shield-warning", "text-[40px]")}</div>
          <div class="p-4 min-w-0"><div class="text-[19px] font-semibold text-fg">${esc(r.title)}</div>
            <div class="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]"><span class="text-muted">Domain:</span><span class="text-fg">${esc(r.name)}</span><span class="text-border">|</span>
              <span class="text-muted">Identifier:</span><span class="font-mono text-fg">${esc(r.identifier)}</span><span class="text-border">|</span><span class="text-muted">Check:</span><span class="text-fg">${esc(r.check)}</span><span class="text-border">|</span>
              <span class="text-muted">Result:</span><span class="font-semibold ${st[1]}">${st[0]}</span>${r.severity && r.status !== "unknown" ? `<span class="ml-1">${sevPill(r.severity)}</span>` : ""}</div></div></div>
        <div class="rounded-xl border border-border p-5"><div class="text-[16px] font-medium text-fg">Detection description</div>
          <div class="text-[12.5px] text-accent mt-3">Description</div><div class="text-[14px] text-fg mt-0.5 leading-relaxed">${esc(r.description)}</div>
          ${r.recommendation ? `<div class="text-[12.5px] text-accent mt-3">Recommendation</div><div class="text-[14px] text-fg mt-0.5">${esc(r.recommendation)}</div>` : ""}</div>
        <div class="rounded-xl border border-border p-5"><div class="text-[16px] font-medium text-fg">Detection result</div>
          <div class="text-[12.5px] text-accent mt-3">Result</div>
          <div class="mt-1 space-y-1">${(r.result || []).length ? r.result.map((x) => `<div class="font-mono text-[13px] text-fg break-all">${esc(x)}</div>`).join("") : `<div class="text-[13px] text-muted">No record published${r.status === "unknown" ? " or recorded" : ""}</div>`}</div>
          <div class="text-[12.5px] text-accent mt-3">DNS source</div><div class="text-[14px] text-fg mt-0.5">Recorded by the scan's DNS step (dig / dnsx)${r.last_seen ? ` · last seen ${esc(dfull(r.last_seen))}` : ""}</div>
          ${(r.evidence || []).length ? `<div class="mt-3 rounded-lg border border-border overflow-x-auto"><table class="w-full text-[12px]"><thead><tr class="text-left text-muted bg-surface2/60"><th class="px-3 py-1.5 font-medium">Name</th><th class="px-3 py-1.5 font-medium">Type</th><th class="px-3 py-1.5 font-medium">Value</th><th class="px-3 py-1.5 font-medium">First seen</th></tr></thead>
            <tbody>${r.evidence.map((x) => `<tr class="border-t border-border/60"><td class="px-3 py-1.5 font-mono">${esc(x.host)}</td><td class="px-3 py-1.5">${esc(x.type)}</td><td class="px-3 py-1.5 font-mono break-all">${esc(x.value)}</td><td class="px-3 py-1.5 text-muted whitespace-nowrap">${esc(dshort(x.first_seen))}</td></tr>`).join("")}</tbody></table></div>` : ""}</div></div>
      <div class="px-6 py-4 border-t border-border flex items-center gap-2"><button data-x class="btn btn-accent h-10 px-6">Close</button>
        <a href="#logbook?domain=${encodeURIComponent(r.name)}" class="btn btn-ghost h-10 px-4 inline-flex items-center gap-1.5">${ph("notebook", "text-[14px]")}Domain activity</a></div></div>`);
    const close = () => { back.remove(); panel.remove(); if (prev && prev.isConnected) prev.focus(); };
    document.body.append(back, panel);
    back.onclick = close; escClose(panel, close);
    panel.querySelector("[data-x]").onclick = close;
    panel.querySelector("a").addEventListener("click", close);
    panel.querySelector("[data-x]").focus();
  }

  /* Domains gets a "Domain security" tab. The Domains view is registered by r7views.js (and may be replaced by a later
     file), so the tab bar wraps whatever view is assigned: VIEWS.domains reads back this wrapper, a later assignment
     replaces the inner view only. */
  (function wrapDomains() {
    let inner = VIEWS.domains;
    const wrapped = async (v) => {
      const sec = Q().tab === "security";
      v.innerHTML = `<div class="mb-4">${tabs([["list", "Domains"], ["security", "Domain security"]], sec ? "security" : "list", "dmt")}</div><div id="dm-inner"></div>`;
      v.querySelectorAll("[data-dmt]").forEach((b) => b.onclick = () => go("domains", b.dataset.dmt === "security" ? { tab: "security" } : {}));
      const box = $("#dm-inner", v);
      if (sec) return domainSecurity(box);
      if (typeof inner === "function") return inner(box);
      box.innerHTML = empty("The domains list is not available.");
    };
    try {
      Object.defineProperty(VIEWS, "domains", { configurable: true, enumerable: true, get: () => wrapped, set: (fn) => { if (fn !== wrapped) inner = fn; } });
    } catch { VIEWS.domains = wrapped; }
  })();

  VIEWS.scans = scansView;
  window.OPS = { openShots };
})();
