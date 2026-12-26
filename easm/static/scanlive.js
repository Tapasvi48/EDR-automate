/* scanlive.js — where a scan spends its time (loads after app.js).
   Run details (route #scanrun?scan=<id>): a stage timeline (one bar per stage on the run's clock), the tools that cost
   the most, every host with its tool time / slowest command / failures (searchable, sortable, paged), the slowest
   commands and the latest failures. While the run is still going it refreshes itself every 3 s and stops when the
   run ends or the reader leaves the page.
   Scan Console: a live stage-timing card per running scan, under the live job panels (window.scanliveDash, called by
   the console's own repaint).
   Backend: GET /api/easm/scan/{sid}/timeline (easm/ui_scanlive.py). */
(function () {
  const REFRESH_MS = 3000;

  /* ---------- small helpers ---------- */
  const dur = (s) => {
    if (s == null || !isFinite(s)) return "—";
    if (s < 1) return `${Math.round(s * 1000)} ms`;
    if (s < 10) return `${s.toFixed(1)} s`;
    return fmtDur(Math.round(s));
  };
  const ms = (x) => dur((x || 0) / 1000);
  const clock = (epoch) => { if (epoch == null) return "—"; const d = new Date(epoch * 1000); return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); };
  const stageMeta = (d, k) => (d.stage_order || []).find((s) => s.stage === k) || { stage: k, label: k, icon: "terminal-window" };
  const STATUS = {
    ok: ["Completed", "text-good bg-good/10", "check-circle"], running: ["Running", "text-accent bg-accent/10", "circle-notch"],
    error: ["Failed", "text-crit bg-crit/10", "warning-octagon"], cancelled: ["Cancelled", "text-muted bg-surface2", "prohibit"],
  };
  const statusPill = (st, msg) => { const m = STATUS[st] || [st || "unknown", "text-muted bg-surface2", "question"];
    return `<span class="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11.5px] font-medium ${m[1]}" ${msg ? `title="${esc(msg)}"` : ""}>${ph(m[2], (st === "running" ? "spin " : "") + "text-[12px]")}${esc(m[0])}</span>`; };
  const cmdPill = (r) => r.cancelled ? `<span class="rounded px-1.5 py-px text-[10.5px] font-medium bg-surface2 text-muted">cancelled</span>`
    : r.timed_out ? `<span class="rounded px-1.5 py-px text-[10.5px] font-medium bg-warn/10 text-warn">timed out</span>`
    : (r.exit_code != null && r.exit_code !== 0) ? `<span class="rounded px-1.5 py-px text-[10.5px] font-medium bg-crit/10 text-crit">exit ${esc(r.exit_code)}</span>`
    : `<span class="rounded px-1.5 py-px text-[10.5px] font-medium bg-good/10 text-good">ok</span>`;
  const toolIcon = (t, size) => (typeof engIcon === "function" ? engIcon(t, size || "14px") : ph("terminal-window", "text-[14px] text-muted"));
  const tile = (label, value, sub, tone) => `<div class="rounded-xl border border-border bg-surface px-4 py-3 min-w-0">
      <div class="text-[11.5px] text-muted">${label}</div><div class="text-[19px] font-semibold tnum leading-tight mt-0.5 ${tone || "text-fg"}">${value}</div>
      ${sub ? `<div class="text-[11px] text-muted truncate mt-0.5">${sub}</div>` : ""}</div>`;

  /* ---------- the stage timeline: one bar per stage on the run's clock ---------- */
  function gantt(d, opts = {}) {
    const st = (d.stages || []).filter((s) => s.t0 != null);
    const live = (d.live && d.live.phases) || [];
    if (!st.length && !live.length) return `<div class="px-4 py-8 text-center text-[12.5px] text-muted">No command with a recorded time yet${d.overall && d.overall.status === "running" ? " — the first stages are starting" : ""}.</div>`;
    const o = d.overall || {};
    const t0 = Math.min(...st.map((s) => s.t0), ...live.map((p) => p.start), o.started || Infinity);
    const running = o.status === "running";
    let t1 = Math.max(...st.map((s) => s.t1), ...live.map((p) => p.end), o.finished || 0, running ? d.now : 0);
    // a running scan with an estimate: leave room on the right for the time it still needs
    const eta = running && d.live && d.live.eta_s ? d.live.eta_s : 0;
    const axisEnd = Math.max(t1, running ? d.now + eta : t1);
    const wall = Math.max(1, axisEnd - t0);
    const pct = (x) => Math.max(0, Math.min(100, (100 * (x - t0)) / wall));
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => `<span class="absolute top-0 text-[10.5px] text-muted tnum whitespace-nowrap" style="left:${f * 100}%;transform:translateX(${f === 1 ? "-100%" : f ? "-50%" : "0"})">${(f ? "+" + dur(f * wall) : "0").replace(/ /g, "\u00a0")}</span>`).join("");
    const liveBy = Object.fromEntries(live.map((p) => [p.stage, p]));
    const keys = [...new Set([...st.map((s) => s.stage), ...live.map((p) => p.stage)])];
    const byKey = Object.fromEntries(st.map((s) => [s.stage, s]));
    keys.sort((a, b) => ((byKey[a] || liveBy[a]).t0 ?? (byKey[a] || liveBy[a]).start) - ((byKey[b] || liveBy[b]).t0 ?? (byKey[b] || liveBy[b]).start));
    const lab = opts.compact ? "grid-cols-[130px_minmax(0,1fr)_64px]" : "grid-cols-[170px_minmax(0,1fr)_92px_100px_96px]";
    const rows = keys.map((k) => {
      const s = byKey[k], lp = liveBy[k], m = stageMeta(d, k);
      const a = Math.min(s ? s.t0 : Infinity, lp ? lp.start : Infinity), b = Math.max(s ? s.t1 : 0, lp ? lp.end : 0);
      // with no live phase log (remote scanner, restarted console) a stage whose last command ended moments ago is still going
      const open = !!(lp && lp.open) || (running && !live.length && !!s && d.now - s.t1 < 90);
      const l = pct(a), w = Math.max(0.6, pct(b) - l);
      const tos = s ? s.timeouts || 0 : 0, errs = s ? Math.max(0, (s.errors || 0) - tos) : 0;   // errors counts time-outs too
      const tone = errs ? "bg-crit/80" : tos ? "bg-warn/80" : "bg-accent";
      const tip = `${m.label}: ${clock(a)} → ${open ? "running" : clock(b)} · wall ${dur(b - a)}${s ? ` · ${plural(s.n, "command")} · ${dur(s.tool_s)} tool time${s.parallel ? ` · ~${s.parallel}× parallel` : ""}${errs ? ` · ${errs} failed` : ""}${tos ? ` · ${tos} timed out` : ""}` : ""}`;
      const bar = `<div class="relative h-6 rounded-md bg-surface2/70">
          <div class="absolute top-1 bottom-1 rounded ${tone} ${open ? "animate-pulse" : ""}" style="left:${l}%;width:${w}%" title="${esc(tip)}"></div>
          ${w > 9 ? `<span class="absolute top-0 h-6 flex items-center text-[10.5px] font-medium text-white tnum pointer-events-none" style="left:calc(${l}% + 6px)">${dur(b - a)}</span>`
                  : `<span class="absolute top-0 h-6 flex items-center text-[10.5px] text-muted tnum pointer-events-none" style="left:calc(${Math.min(l + w, 88)}% + 6px)">${dur(b - a)}</span>`}</div>`;
      const name = `<div class="flex items-center gap-1.5 min-w-0 text-[12px] font-medium text-fg2">${ph(m.icon, "text-[14px] text-accent shrink-0")}<span class="truncate">${esc(m.label)}</span>${open ? ph("circle-notch", "spin text-[11px] text-accent shrink-0") : ""}</div>`;
      if (opts.compact) return `<div class="grid ${lab} gap-3 items-center py-1">${name}${bar}<div class="text-[11.5px] tnum text-right text-fg2">${s ? plural(s.n, "cmd") : "—"}</div></div>`;
      return `<div class="grid ${lab} gap-3 items-center py-1.5 border-t border-border/50">${name}${bar}
        <div class="text-[11.5px] tnum text-right text-fg2" title="Commands in this stage">${s ? fmt(s.n) : "—"}</div>
        <div class="text-[11.5px] tnum text-right text-fg2" title="Summed tool time (commands overlap)">${s ? dur(s.tool_s) : "—"}${s && s.parallel ? `<span class="text-muted"> · ${s.parallel}×</span>` : ""}</div>
        <div class="text-[11.5px] tnum text-right">${errs ? `<span class="text-crit">${errs} failed</span>` : ""}${errs && tos ? " · " : ""}${tos ? `<span class="text-warn">${tos} t/o</span>` : ""}${!errs && !tos ? `<span class="text-good">clean</span>` : ""}</div></div>`;
    }).join("");
    const nowLine = running ? `<div class="absolute top-0 bottom-0 w-px bg-accent/70" style="left:${pct(d.now)}%"><span class="absolute -top-0.5 -translate-x-1/2 text-[10px] font-medium text-accent bg-surface px-1 rounded">now</span></div>` : "";
    const etaZone = running && eta ? `<div class="absolute top-0 bottom-0 bg-accent/5 border-l border-dashed border-accent/40" style="left:${pct(d.now)}%;right:0" title="Estimated time left: ${esc(dur(eta))}"></div>` : "";
    const head = opts.compact ? "" : `<div class="grid ${lab} gap-3 text-[11px] text-muted pb-1"><div>Stage <span class="tnum">· from ${esc(clock(t0))}</span></div><div class="relative h-4">${ticks}</div><div class="text-right">Commands</div><div class="text-right">Tool time</div><div class="text-right">Problems</div></div>`;
    return `${head}<div class="relative">${rows}
      <div class="pointer-events-none absolute inset-y-0" style="left:${opts.compact ? "142px" : "182px"};right:${opts.compact ? "76px" : "324px"}">${etaZone}${nowLine}</div></div>
      ${opts.compact ? "" : `<div class="mt-2 flex flex-wrap gap-3 text-[11px] text-muted">${[["bg-accent", "stage ran clean"], ["bg-warn/80", "a command hit its time limit"], ["bg-crit/80", "a command failed"]].map(([c, l]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm ${c}"></span>${l}</span>`).join("")}${running ? `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm bg-accent/10 border border-dashed border-accent/40"></span>estimated time left</span>` : ""}<span class="ml-auto">Bars span the first start to the last end of a stage's commands; stages overlap because the pipeline runs them side by side.</span></div>`}`;
  }

  /* ---------- tables (static/etable.js): per tool (the whole list, filtered here) and per host (paged by the server) ---------- */
  const bad = (r) => Math.max(0, (r.errors || 0) - (r.timeouts || 0));   // errors counts time-outs too
  const problemCell = (n, tone) => n > 0 ? `<span class="tnum ${tone} font-medium">${fmt(n)}</span>` : `<span class="text-muted">—</span>`;
  function toolColumns(cur) {
    const total = () => ((cur.d || {}).tools || []).reduce((a, r) => a + (r.total_ms || 0), 0) || 1;
    const d = new Proxy({}, { get: (_t, k) => (cur.d || {})[k] });   // always the latest response
    return [
      { field: "tool", title: "Tool", width: 170, render: (r) => `<a href="#artifacts?scan=${d.scan_id}&tool=${encodeURIComponent(r.tool)}" class="inline-flex items-center gap-2 font-medium text-fg hover:text-accent">${toolIcon(r.tool)}${esc(r.tool)}</a>` },
      { field: "stages", title: "Stage", widthGrow: 2, minWidth: 160, values: (r) => (r.stages || []).map((k) => stageMeta(d, k).label), sortValue: (r) => (r.stages || []).map((k) => stageMeta(d, k).label).join(", "),
        render: (r) => `<span class="text-[11.5px] text-fg2">${(r.stages || []).map((k) => esc(stageMeta(d, k).label)).join(", ")}</span>`, csv: (r) => (r.stages || []).map((k) => stageMeta(d, k).label).join(", ") },
      { field: "n", title: "Runs", filter: "number", width: 100, align: "right", render: (r) => `<span class="tnum">${fmt(r.n)}</span>` },
      { field: "total_s", title: "Share of tool time", filter: "number", headerTitle: "Summed tool time in seconds (filter in seconds)", widthGrow: 2, minWidth: 230, value: (r) => Math.round((r.total_ms || 0) / 100) / 10,
        render: (r) => { const share = (100 * (r.total_ms || 0)) / total(); return `<div class="flex items-center gap-2"><div class="h-1.5 w-28 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent" style="width:${Math.max(1, share)}%"></div></div><span class="tnum text-[11.5px] text-fg2">${dur((r.total_ms || 0) / 1000)}</span><span class="tnum text-[11px] text-muted">${share.toFixed(0)}%</span></div>`; } },
      { field: "avg_s", title: "Avg", filter: "number", width: 100, align: "right", value: (r) => Math.round((r.avg_ms || 0) / 100) / 10, render: (r) => `<span class="tnum text-fg2">${ms(r.avg_ms)}</span>` },
      { field: "max_s", title: "Max", filter: "number", width: 100, align: "right", value: (r) => Math.round((r.max_ms || 0) / 100) / 10, render: (r) => `<span class="tnum text-fg2">${ms(r.max_ms)}</span>` },
      { field: "failed", title: "Failed", filter: "number", width: 100, align: "right", value: bad, render: (r) => problemCell(bad(r), "text-crit") },
      { field: "timeouts", title: "Timed out", filter: "number", width: 110, align: "right", value: (r) => r.timeouts || 0, render: (r) => problemCell(r.timeouts || 0, "text-warn") },
    ];
  }
  // field names are the server's column names (easm/ui_scanlive.py host_cols); durations filter in seconds
  function hostColumns(st) {
    return [
      { field: "ip", title: "Host", filter: "text", width: 230, tooltip: (r) => [r.ip, r.hostname].filter(Boolean).join(" — "),
        render: (r) => `<a href="#" data-host="${esc(r.ip)}" class="font-mono text-[12px] text-fg hover:text-accent">${esc(r.ip)}</a>${r.hostname ? ` <span class="text-[11px] text-muted">${esc(r.hostname)}</span>` : ""}` },
      { field: "commands", title: "Commands", filter: "number", width: 140, align: "right", value: (r) => r.n,
        render: (r) => `<a href="#artifacts?scan=${st.sid}&host=${encodeURIComponent(r.ip)}" class="tnum hover:text-accent hover:underline" title="Open this host's commands">${fmt(r.n)}</a> <span class="text-[11px] text-muted">· ${plural(r.n_tools, "tool")}</span>` },
      { field: "time", title: "Tool time", filter: "number", headerTitle: "Summed tool time (filter in seconds)", width: 170, align: "right", value: (r) => Math.round((r.tool_ms || 0) / 100) / 10,
        render: (r) => `<div class="inline-flex items-center gap-2"><div class="h-1.5 w-16 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent/80" style="width:${Math.max(2, (100 * (r.tool_ms || 0)) / Math.max(1, st.maxT || 1))}%"></div></div><span class="tnum text-fg2 w-14 text-right">${ms(r.tool_ms)}</span></div>` },
      { field: "slowest_tool", title: "Slowest tool", width: 150, render: (r) => `<span class="inline-flex items-center gap-1.5">${toolIcon(r.slowest_tool, "13px")}${esc(r.slowest_tool || "—")}</span>` },
      { field: "max", title: "Slowest command", filter: "number", headerTitle: "Longest single command (filter in seconds)", width: 175, align: "right", value: (r) => Math.round((r.max_ms || 0) / 100) / 10, render: (r) => `<span class="tnum text-fg2">${ms(r.max_ms)}</span>` },
      { field: "span", title: "First → last", filter: "number", headerTitle: "Seconds from the host's first to its last command", width: 140, align: "right", value: (r) => r.span_s,
        tooltip: (r) => `${clock(r.t0)} → ${clock(r.t1)}`, render: (r) => `<span class="tnum text-fg2">${dur(r.span_s)}</span>` },
      { field: "failed", title: "Failed", filter: "number", width: 100, align: "right", value: bad, render: (r) => problemCell(bad(r), "text-crit") },
      { field: "timeouts", title: "Timed out", filter: "number", width: 110, align: "right", value: (r) => r.timeouts || 0, render: (r) => problemCell(r.timeouts || 0, "text-warn") },
    ];
  }

  function cmdList(d, rows, empty) {
    if (!rows || !rows.length) return `<div class="px-4 py-6 text-[12.5px] text-muted">${empty}</div>`;
    const top = Math.max(1, ...rows.map((r) => r.duration_ms || 0));
    return `<div class="divide-y divide-border/50">${rows.map((r) => `<a href="#artifacts?scan=${d.scan_id}${r.ip && !String(r.ip).includes("/") ? `&host=${encodeURIComponent(r.ip)}` : ""}&tool=${encodeURIComponent(r.tool || "")}" class="block px-4 py-2 hover:bg-surface2/50" title="Open in Scan Artifacts">
        <div class="flex items-center gap-2 text-[12px]">${toolIcon(r.tool, "13px")}<span class="font-medium">${esc(r.tool)}</span><span class="font-mono text-[11.5px] text-muted truncate">${esc(r.ip || "")}</span>
          <span class="text-[11px] text-muted">${esc(stageMeta(d, r.stage).label)}</span><span class="ml-auto shrink-0">${cmdPill(r)}</span><span class="tnum text-[12px] text-fg2 w-16 text-right shrink-0">${ms(r.duration_ms)}</span></div>
        <div class="mt-1 flex items-center gap-2"><div class="h-1 flex-1 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full ${r.timed_out ? "bg-warn" : (r.exit_code != null && r.exit_code !== 0) ? "bg-crit" : "bg-accent/70"}" style="width:${Math.max(1, (100 * (r.duration_ms || 0)) / top)}%"></div></div></div>
        <div class="mt-1 font-mono text-[11px] text-muted break-all line-clamp-1">${esc(r.command || "")}</div></a>`).join("")}</div>`;
  }

  /* ---------- the run header: status, clock, progress ---------- */
  function header(d) {
    const o = d.overall || {}, run = d.run || {}, L = d.live;
    const running = o.status === "running";
    const pct = L && L.overall != null ? Math.round(L.overall * 100) : null;
    const etaTxt = L && L.eta_s != null ? `~${dur(L.eta_s)} left` : running ? "estimating…" : "";
    const basis = L && L.eta_basis === "previous run" ? `from the previous run of this seed (${dur(L.typical_s)})` : L && L.eta_basis ? "from the scan's own progress" : "";
    return `<div class="flex flex-wrap items-start gap-3">
        <span class="size-10 rounded-xl grid place-items-center bg-accent/10 text-accent shrink-0">${ph(running ? "crosshair" : "timer", "text-[20px]")}</span>
        <div class="min-w-0 flex-1"><div class="flex flex-wrap items-center gap-2"><h2 class="text-[16px] font-semibold">Run #${d.scan_id}</h2>${statusPill(o.status, run.message)}
            <span class="font-mono text-[12px] text-fg2">${esc(run.scope || "")}</span>${run.kind ? `<span class="text-[11.5px] text-muted capitalize">· ${esc(run.kind)}${run.trigger ? " · " + esc(run.trigger) : ""}</span>` : ""}</div>
          <div class="text-[12px] text-muted mt-0.5">Started ${esc(o.started_at ? tsDate(o.started_at).toLocaleString() : "—")}${o.finished_at ? ` · finished ${esc(tsDate(o.finished_at).toLocaleString())}` : running ? " · still running" : ""}${run.message && o.status !== "ok" ? ` · <span class="text-fg2">${esc(run.message)}</span>` : ""}</div></div>
        <div class="flex items-center gap-2 shrink-0">
          <a href="#artifacts?scan=${d.scan_id}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("scroll", "text-[13px]")}Commands</a>
          <a href="#dashboard" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("arrow-left", "text-[13px]")}Scan Console</a></div></div>
      ${running ? `<div class="mt-4"><div class="flex items-center gap-3"><div class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><div class="h-full bg-accent rounded-full transition-[width] duration-700" style="width:${Math.max(3, pct || 3)}%"></div></div>
          <span class="text-[12px] tnum text-fg2 w-10 text-right">${pct != null ? pct + "%" : ""}</span><span class="text-[12px] font-medium text-accent tnum whitespace-nowrap">${esc(etaTxt)}</span></div>
          <div class="text-[11.5px] text-muted mt-1">${L && L.phase ? `Now: <span class="text-fg2">${esc(L.phase)}</span>` : L && !L.job ? "No live job on this console (a remote scanner's run, or the console restarted) — timings come from the commands recorded so far." : ""}${L && L.done != null && L.total ? ` · ${fmt(L.done)} / ${fmt(L.total)} in this step` : ""}${basis ? ` · estimate ${esc(basis)}` : ""}</div></div>` : ""}
      <div class="mt-4 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-2.5">
        ${tile(running ? "Elapsed" : "Wall clock", dur(o.elapsed_s), o.started_at ? clock(o.started) + (o.finished ? " → " + clock(o.finished) : "") : "")}
        ${tile("Commands", fmt(o.commands), plural(o.tools || 0, "tool"))}
        ${tile("Tool time", dur(o.tool_s), o.parallel ? `~${o.parallel}× in parallel` : "")}
        ${tile("Hosts touched", fmt(o.hosts), run.ips_up ? `${fmt(run.ips_up)} up in this run` : "")}
        ${tile("Failed", fmt(Math.max(0, (o.errors || 0) - (o.timeouts || 0))), o.errors - o.timeouts > 0 ? "non-zero exit or error" : "every command exited cleanly", o.errors - o.timeouts > 0 ? "text-crit" : "text-good")}
        ${tile("Timed out", fmt(o.timeouts), o.timeouts ? "kept what they found so far" : "none hit a time limit", o.timeouts ? "text-warn" : "text-good")}</div>`;
  }

  /* ---------- Run details view ---------- */
  async function runView(v) {
    const st = { sid: +(state.routeQuery.scan || 0) || null, timer: null, busy: false, maxT: 1 };
    let runs = [];
    try { runs = ((await api("/scan/status")).runs || []); } catch (e) { runs = []; }
    if (viewStale(v)) return;
    if (!st.sid) st.sid = (runs.find((r) => r.status === "running") || runs[0] || {}).id || null;
    if (!st.sid) { v.innerHTML = `<div class="card p-10 text-center text-[13px] text-muted anim">No scan has run yet. Start one from the <a href="#dashboard" class="text-accent hover:underline">Scan Console</a>.</div>`; return; }
    if (!runs.some((r) => r.id === st.sid)) runs.unshift({ id: st.sid, scope: "", status: "" });
    v.innerHTML = `<div class="space-y-4 anim">
      <section class="card p-5" id="sl-head"><div class="h-24 animate-pulse bg-surface2/60 rounded-xl"></div></section>
      <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex flex-wrap items-center gap-2">
          <span class="text-[13.5px] font-semibold inline-flex items-center gap-2">${ph("chart-bar-horizontal", "text-[15px] text-accent")}Stage timeline</span>
          <span id="sl-live" class="hidden inline-flex items-center gap-1.5 h-6 px-2 rounded-full bg-accent/10 text-[11.5px] font-medium text-accent"><span class="size-1.5 rounded-full bg-accent animate-pulse"></span>Live · every 3 s</span>
          <label class="ml-auto relative inline-flex items-center">${ph("clock-counter-clockwise", "absolute left-2.5 text-[14px] text-muted pointer-events-none")}
            <select id="sl-run" class="h-8 rounded-lg border border-border bg-surface pl-8 pr-2 text-[12.5px] max-w-[360px]" aria-label="Scan run">${runs.map((r) => `<option value="${r.id}" ${r.id === st.sid ? "selected" : ""}>Run #${r.id}${r.scope ? " · " + esc(r.scope) : ""}${r.status ? " · " + esc(r.status === "ok" ? "completed" : r.status) : ""}${r.started_at ? " · " + esc(rel(r.started_at)) : ""}</option>`).join("")}</select></label></div>
        <div id="sl-gantt" class="px-4 py-3 overflow-x-auto"><div class="min-w-[760px]"></div></div></section>
      <div class="grid xl:grid-cols-2 gap-4">
        <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("gauge", "text-[15px] text-accent")}Slowest commands</div><div id="sl-slow"></div></section>
        <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("warning-circle", "text-[15px] text-crit")}Latest failures and time-outs</div><div id="sl-fail"></div></section></div>
      <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("wrench", "text-[15px] text-accent")}Per tool<span class="ml-auto text-[11.5px] font-normal text-muted">Click a tool for its commands</span></div><div id="sl-tools"></div></section>
      <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex flex-wrap items-center gap-2">
          <span class="text-[13.5px] font-semibold inline-flex items-center gap-2">${ph("hard-drives", "text-[15px] text-accent")}Per host</span><span id="sl-hcount" class="text-[12px] text-muted"></span></div>
        <div id="sl-hosts"></div></section>
      <p class="flex items-start gap-1.5 text-[11.5px] text-muted leading-relaxed">${ph("info", "text-[13px] mt-px shrink-0")}<span>Built from the commands this run recorded (Scan Artifacts). A command's stage comes from its tool and flags. Tool time adds up every command, so it exceeds the wall clock when commands ran side by side. Passive API look-ups are not commands and are not timed here.</span></p></div>`;

    let toolsT = null, toolsSig = "", hostsT = null;
    const cur = { d: null };   // the run the tool table shows (its links and shares read it)
    const paint = (d) => {
      $("#sl-head", v).innerHTML = header(d);
      $("#sl-gantt > div", v).innerHTML = gantt(d);
      $("#sl-slow", v).innerHTML = cmdList(d, d.slowest, "No commands recorded.");
      $("#sl-fail", v).innerHTML = cmdList(d, d.failures, "No command failed or timed out in this run.");
      $("#sl-hcount", v).textContent = `${fmt(d.overall ? d.overall.hosts : d.hosts_total)} host${(d.overall ? d.overall.hosts : d.hosts_total) === 1 ? "" : "s"} in this run`;
      $("#sl-live", v).classList.toggle("hidden", !(d.overall && d.overall.status === "running"));
      // the tool list repaints only when it changed (a live run refreshes every 3 s), never under an open filter menu
      const sig = JSON.stringify([d.scan_id, d.tools || []]);
      if (!toolsT) { cur.d = d; toolsT = easmTable($("#sl-tools", v), { key: "scanlive.tools", data: d.tools || [], columns: toolColumns(cur), exportName: "run-tools", searchPlaceholder: "Search tools…", empty: "No commands recorded.", maxHeight: "420px" }); }
      else if (sig !== toolsSig && !document.querySelector(".et-pop")) { cur.d = d; toolsT.setData(d.tools || []); }
      else return;
      toolsSig = sig;
    };
    // one request per refresh: the host table's page comes with everything else the page shows
    const fetchRun = async (p) => {
      st.busy = true;
      try {
        const d = await api(`/scan/${st.sid}/timeline?${new URLSearchParams(Object.entries(p).filter(([, x]) => x != null && x !== ""))}`);
        if (viewStale(v)) { stop(); return { rows: [], total: 0 }; }
        st.maxT = Math.max(1, ...(d.hosts || []).map((r) => r.tool_ms || 0));
        paint(d);
        const live = d.overall && d.overall.status === "running";
        if (live && !st.timer) st.timer = setInterval(tick, REFRESH_MS);
        if (!live) stop();
        return { rows: d.hosts || [], total: d.hosts_total || 0 };
      } catch (e) { if (!viewStale(v)) $("#sl-head", v).innerHTML = `<div class="text-crit text-[13px]">${esc(e.message)}</div>`; stop(); throw e; }
      finally { st.busy = false; }
    };
    const stop = () => { if (st.timer) { clearInterval(st.timer); st.timer = null; } };
    // the refresh stops on its own once the reader is elsewhere: a stale view never fetches again
    const tick = () => { if (state.route !== "scanrun" || viewStale(v) || document.hidden) { if (state.route !== "scanrun" || viewStale(v)) stop(); return; } if (!st.busy && hostsT && !document.querySelector(".et-pop")) hostsT.reload(); };   // an open filter menu waits for the next tick
    hostsT = easmTable($("#sl-hosts", v), {
      key: "scanlive.hosts", mode: "remote", url: () => `/api/easm/scan/${st.sid}/timeline`, fetch: fetchRun, columns: hostColumns(st),
      exportButton: false, searchPlaceholder: "Filter by address or name", empty: "No per-host commands recorded.", maxHeight: "620px",
    });
    $("#sl-run", v).onchange = (e) => { history.replaceState(null, "", `#scanrun?scan=${e.target.value}`); state.routeQuery = { scan: e.target.value }; stop(); st.sid = +e.target.value; hostsT.setPage(1); };
    window.addEventListener("hashchange", stop, { once: true });
  }

  /* ---------- Scan Console: live stage timing for every running scan ---------- */
  const dash = { at: 0, busy: false, data: {} };
  function scanliveDash(v, s) {
    const host = v && v.querySelector("#dash-scan");
    if (!host) return;
    const ids = [...new Set([...(s.jobs || []).filter((j) => j.running && j.scan_id > 0).map((j) => j.scan_id),
      ...(s.runs || []).filter((r) => String(r.status || "").toLowerCase() === "running").map((r) => r.id)])].slice(0, 3);
    let box = v.querySelector("#sl-dash");
    if (!ids.length) { if (box) box.remove(); return; }
    if (!box) { box = el(`<div id="sl-dash" class="space-y-4 mb-4"></div>`); host.after(box); }
    const draw = () => {
      box.innerHTML = ids.map((id) => {
        const d = dash.data[id];
        if (!d) return `<section class="card p-5"><div class="h-16 animate-pulse bg-surface2/60 rounded-xl"></div></section>`;
        const o = d.overall || {}, L = d.live || {}, pct = L.overall != null ? Math.round(L.overall * 100) : null;
        const topHosts = (d.hosts || []).slice(0, 5);
        return `<section class="card p-5 border-l-2 border-l-accent">
          <div class="flex flex-wrap items-center gap-2 mb-3"><span class="text-[13.5px] font-semibold inline-flex items-center gap-2">${ph("chart-bar-horizontal", "text-[16px] text-accent")}Stage timing · Run #${d.scan_id}</span>
            <span class="font-mono text-[12px] text-fg2">${esc((d.run || {}).scope || "")}</span>
            <span class="inline-flex items-center gap-1.5 h-6 px-2 rounded-full bg-accent/10 text-[11.5px] font-medium text-accent"><span class="size-1.5 rounded-full bg-accent animate-pulse"></span>Live</span>
            <span class="ml-auto text-[12px] text-fg2">Elapsed <b class="tnum text-fg">${dur(o.elapsed_s)}</b>${L.eta_s != null ? ` · <b class="tnum text-accent">~${dur(L.eta_s)}</b> left${pct != null ? ` <span class="text-muted">(${pct}%)</span>` : ""}` : ""} · ${plural(o.commands || 0, "command")}${o.errors ? ` · <span class="text-crit">${o.errors} failed</span>` : ""}</span>
            <a href="#scanrun?scan=${d.scan_id}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">Run details${ph("arrow-right", "text-[12px]")}</a></div>
          <div class="grid lg:grid-cols-[minmax(0,1fr)_320px] gap-5">
            <div class="min-w-0 overflow-x-auto"><div class="min-w-[520px]">${gantt(d, { compact: true })}</div></div>
            <div><div class="eyebrow mb-1.5">Hosts taking longest</div>
              <div class="rounded-xl border border-border bg-bg/40 py-1">${topHosts.length ? topHosts.map((h) => `<a href="#" data-host="${esc(h.ip)}" class="flex items-center gap-2 px-3 py-1.5 hover:bg-surface2 rounded-lg text-[12px]"><span class="font-mono text-fg2 w-28 truncate">${esc(h.ip)}</span><span class="text-muted truncate flex-1">${esc(h.slowest_tool || "")} ${ms(h.max_ms)}</span><span class="tnum text-fg">${ms(h.tool_ms)}</span>${h.timeouts ? `<span class="text-warn" title="timed out">${ph("hourglass-high", "text-[12px]")}</span>` : ""}</a>`).join("") : `<div class="px-3 py-4 text-[12px] text-muted">No per-host commands yet.</div>`}</div></div></div></section>`;
      }).join("");
    };
    draw();
    if (dash.busy || Date.now() - dash.at < REFRESH_MS - 700) return;
    dash.busy = true; dash.at = Date.now();
    Promise.all(ids.map((id) => api(`/scan/${id}/timeline?limit=5`).then((d) => { dash.data[id] = d; }).catch(() => {})))
      .then(() => { if (state.route === "dashboard" && box.isConnected) draw(); })
      .finally(() => { dash.busy = false; });
  }

  Object.assign(NAV_PARENT, { scanrun: "dashboard" });
  Object.assign(FOLDED, { scanrun: ["Run details", "Where a scan spent its time — per stage, per tool and per host, with live timings while it runs."] });
  Object.assign(VIEWS, { scanrun: runView });
  window.scanliveDash = scanliveDash;
})();
