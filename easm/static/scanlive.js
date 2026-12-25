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
    if (!st.length && !live.length) return `<div class="px-4 py-8 text-center text-[12.5px] text-muted">${d.overall && d.overall.status === "running" ? "No command with a recorded time yet — the first stages are starting" : "No command of this run has a recorded time"}.</div>`;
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
      const bar = `<div class="relative h-6 rounded-md bg-surface2/70 overflow-hidden">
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

  /* ---------- tables ---------- */
  function toolsTable(d) {
    const rows = d.tools || [];
    if (!rows.length) return `<div class="px-4 py-6 text-[12.5px] text-muted">No commands recorded.</div>`;
    const total = rows.reduce((a, r) => a + (r.total_ms || 0), 0) || 1;
    return `<table data-native-filters="1" class="w-full text-[12.5px]"><thead><tr class="text-left text-[11.5px] text-muted border-b border-border">
        <th class="pl-4 pr-2 py-2 font-medium">Tool</th><th class="px-2 py-2 font-medium">Stage</th><th class="px-2 py-2 font-medium text-right">Runs</th>
        <th class="px-2 py-2 font-medium">Share of tool time</th><th class="px-2 py-2 font-medium text-right">Avg</th><th class="px-2 py-2 font-medium text-right">Max</th>
        <th class="pl-2 pr-4 py-2 font-medium text-right">Problems</th></tr></thead><tbody>
      ${rows.map((r) => { const share = (100 * (r.total_ms || 0)) / total;
        return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/50">
          <td class="pl-4 pr-2 py-2"><a href="#artifacts?scan=${d.scan_id}&tool=${encodeURIComponent(r.tool)}" class="inline-flex items-center gap-2 font-medium text-fg hover:text-accent">${toolIcon(r.tool)}${esc(r.tool)}</a></td>
          <td class="px-2 py-2 text-[11.5px] text-fg2">${(r.stages || []).map((k) => esc(stageMeta(d, k).label)).join(", ")}</td>
          <td class="px-2 py-2 tnum text-right">${fmt(r.n)}</td>
          <td class="px-2 py-2"><div class="flex items-center gap-2"><div class="h-1.5 w-28 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent" style="width:${Math.max(1, share)}%"></div></div><span class="tnum text-[11.5px] text-fg2">${dur((r.total_ms || 0) / 1000)}</span><span class="tnum text-[11px] text-muted">${share.toFixed(0)}%</span></div></td>
          <td class="px-2 py-2 tnum text-right text-fg2">${ms(r.avg_ms)}</td>
          <td class="px-2 py-2 tnum text-right text-fg2">${ms(r.max_ms)}</td>
          <td class="pl-2 pr-4 py-2 tnum text-right whitespace-nowrap">${r.errors - r.timeouts > 0 ? `<span class="text-crit">${r.errors - r.timeouts} failed</span>` : ""}${r.errors - r.timeouts > 0 && r.timeouts ? " · " : ""}${r.timeouts ? `<span class="text-warn">${r.timeouts} timed out</span>` : ""}${!r.errors ? `<span class="text-muted">—</span>` : ""}</td></tr>`; }).join("")}</tbody></table>`;
  }

  const HOST_COLS = [["ip", "Host", "text-left pl-4"], ["commands", "Commands", "text-right"], ["time", "Tool time", "text-right"], ["max", "Slowest command", "text-left"],
    ["span", "First → last", "text-right"], ["errors", "Failed", "text-right"], ["timeouts", "Timed out", "text-right pr-4"]];
  function hostsTable(d, st) {
    const rows = d.hosts || [];
    const head = `<thead><tr class="text-[11.5px] text-muted border-b border-border">${HOST_COLS.map(([k, l, cls]) => `<th class="px-2 py-2 font-medium ${cls}"><button type="button" data-sl-sort="${k}" class="inline-flex items-center gap-1 hover:text-fg ${st.sort === k ? "text-fg" : ""}">${l}${st.sort === k ? ph(k === "ip" ? "caret-up" : "caret-down", "text-[10px]") : ""}</button></th>`).join("")}</tr></thead>`;
    if (!rows.length) return `<table data-native-filters="1" class="w-full text-[12.5px]">${head}<tbody><tr><td colspan="7" class="px-4 py-8 text-center text-muted">${st.q ? "No host matches this search." : "No per-host commands recorded."}</td></tr></tbody></table>`;
    const maxT = Math.max(1, ...rows.map((r) => r.tool_ms || 0));
    return `<table data-native-filters="1" class="w-full text-[12.5px]">${head}<tbody>${rows.map((r) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/50">
        <td class="pl-4 pr-2 py-2"><a href="#" data-host="${esc(r.ip)}" class="font-mono text-[12px] text-fg hover:text-accent">${esc(r.ip)}</a>${r.hostname ? `<span class="block text-[11px] text-muted truncate max-w-[220px]">${esc(r.hostname)}</span>` : ""}</td>
        <td class="px-2 py-2 tnum text-right"><a href="#artifacts?scan=${d.scan_id}&host=${encodeURIComponent(r.ip)}" class="hover:text-accent hover:underline" title="Open this host's commands">${fmt(r.n)}</a> <span class="text-[11px] text-muted">· ${plural(r.n_tools, "tool")}</span></td>
        <td class="px-2 py-2 text-right"><div class="inline-flex items-center gap-2"><div class="h-1.5 w-16 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent/80" style="width:${Math.max(2, (100 * (r.tool_ms || 0)) / maxT)}%"></div></div><span class="tnum text-fg2 w-14 text-right">${ms(r.tool_ms)}</span></div></td>
        <td class="px-2 py-2 text-fg2"><span class="inline-flex items-center gap-1.5">${toolIcon(r.slowest_tool, "13px")}${esc(r.slowest_tool || "—")}<span class="tnum text-muted">${ms(r.max_ms)}</span></span></td>
        <td class="px-2 py-2 tnum text-right text-fg2" title="${esc(clock(r.t0) + " → " + clock(r.t1))}">${dur(r.span_s)}</td>
        <td class="px-2 py-2 tnum text-right ${r.errors - r.timeouts > 0 ? "text-crit font-medium" : "text-muted"}">${r.errors - r.timeouts > 0 ? r.errors - r.timeouts : "—"}</td>
        <td class="px-2 pr-4 py-2 tnum text-right ${r.timeouts ? "text-warn font-medium" : "text-muted"}">${r.timeouts || "—"}</td></tr>`).join("")}</tbody></table>`;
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
          <div class="text-[12px] text-muted mt-0.5">Started ${esc(o.started_at ? tsDate(o.started_at).toLocaleString() : "—")}${o.finished_at ? ` · ${o.status === "error" ? "stopped" : o.status === "cancelled" ? "cancelled" : "finished"} ${esc(tsDate(o.finished_at).toLocaleString())}` : running ? " · still running" : ""}</div></div>
        <div class="flex items-center gap-2 shrink-0">
          <a href="#artifacts?scan=${d.scan_id}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("scroll", "text-[13px]")}Commands</a>
          <a href="#scans?id=${d.scan_id}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]" title="Issues, targets and evidence of this run">${ph("clock-counter-clockwise", "text-[13px]")}Scan record</a>
          <a href="#dashboard" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("arrow-left", "text-[13px]")}Scan Console</a></div></div>
      ${o.status === "error" || o.status === "cancelled" ? `<div class="mt-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-[12.5px] ${o.status === "error" ? "border-crit/30 bg-crit/5 text-crit" : "border-border bg-surface2 text-fg2"}">${ph(o.status === "error" ? "warning-octagon" : "prohibit", "text-[15px] mt-px shrink-0")}<span><b class="font-semibold">${o.status === "error" ? "This run did not finish" : "This run was cancelled"}</b>${run.message ? ` — ${esc(run.message)}` : ""}. <span class="text-fg2">The timings below cover the commands it ran before it stopped${run.ips_up ? `; ${plural(run.ips_up, "live host")} were kept` : ""}.</span></span></div>` : ""}
      ${running ? `<div class="mt-4"><div class="flex items-center gap-3"><div class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><div class="h-full bg-accent rounded-full transition-[width] duration-700" style="width:${Math.max(3, pct || 3)}%"></div></div>
          <span class="text-[12px] tnum text-fg2 w-10 text-right">${pct != null ? pct + "%" : ""}</span><span class="text-[12px] font-medium text-accent tnum whitespace-nowrap">${esc(etaTxt)}</span></div>
          <div class="text-[11.5px] text-muted mt-1">${L && L.phase ? `Now: <span class="text-fg2">${esc(L.phase)}</span>` : L && !L.job ? "No live job on this console (a remote scanner's run, or the console restarted) — timings come from the commands recorded so far." : ""}${L && L.done != null && L.total ? ` · ${fmt(L.done)} / ${fmt(L.total)} in this step` : ""}${basis ? ` · estimate ${esc(basis)}` : ""}</div></div>` : ""}
      <div class="mt-4 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-2.5">
        ${tile(running ? "Elapsed" : "Wall clock", dur(o.elapsed_s), o.started_at ? clock(o.started) + (o.finished ? " → " + clock(o.finished) : "") : "")}
        ${tile("Commands", fmt(o.commands), plural(o.tools || 0, "tool"))}
        ${tile("Tool time", dur(o.tool_s), o.parallel ? `~${o.parallel}× in parallel` : "")}
        ${tile("Hosts touched", fmt(o.hosts), run.ips_up ? `${fmt(run.ips_up)} up in this run` : "")}
        ${tile("Failed commands", fmt(Math.max(0, (o.errors || 0) - (o.timeouts || 0))), o.errors - o.timeouts > 0 ? "non-zero exit or error" : o.commands ? "every command exited cleanly" : "no commands recorded", o.errors - o.timeouts > 0 ? "text-crit" : o.commands ? "text-good" : "text-muted")}
        ${tile("Timed-out commands", fmt(o.timeouts), o.timeouts ? "kept what they found so far" : o.commands ? "none hit a time limit" : "no commands recorded", o.timeouts ? "text-warn" : o.commands ? "text-good" : "text-muted")}</div>`;
  }

  /* ---------- Run details view ---------- */
  async function runView(v) {
    const st = { sid: +(state.routeQuery.scan || 0) || null, q: "", sort: "time", offset: 0, limit: 25, timer: null, busy: false };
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
      <section id="sl-none" class="hidden card p-8 text-center"><span class="grid place-items-center size-11 rounded-xl bg-surface2 text-muted mx-auto">${ph("scroll", "text-[22px]")}</span>
        <div class="text-[14px] font-semibold mt-3">This run recorded no commands</div>
        <p class="text-[12.5px] text-muted mt-1 max-w-[56ch] mx-auto">Timings come from the commands a run records in Scan Artifacts. This run kept none (passive look-ups only, artifact capture turned off, or a scanner that did not send them), so there is nothing to time. Its findings and hosts are in its scan record.</p></section>
      <div id="sl-detail" class="space-y-4"><div class="grid xl:grid-cols-2 gap-4">
        <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("gauge", "text-[15px] text-accent")}Slowest commands</div><div id="sl-slow"></div></section>
        <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("warning-circle", "text-[15px] text-crit")}Latest failures and time-outs</div><div id="sl-fail"></div></section></div>
      <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border text-[13.5px] font-semibold inline-flex items-center gap-2 w-full">${ph("wrench", "text-[15px] text-accent")}Per tool<span class="ml-auto text-[11.5px] font-normal text-muted">Click a tool for its commands</span></div><div id="sl-tools" class="overflow-x-auto"></div></section>
      <section class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex flex-wrap items-center gap-2">
          <span class="text-[13.5px] font-semibold inline-flex items-center gap-2">${ph("hard-drives", "text-[15px] text-accent")}Per host</span><span id="sl-hcount" class="text-[12px] text-muted"></span>
          <label class="ml-auto relative">${ph("magnifying-glass", "absolute left-2.5 top-1/2 -translate-y-1/2 text-[14px] text-muted pointer-events-none")}<input id="sl-q" placeholder="Filter by address or name" class="h-8 w-[220px] rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></label>
          <select id="sl-sort" class="h-8 rounded-lg border border-border bg-surface px-2 text-[12.5px]" aria-label="Sort hosts">${[["time", "Most tool time"], ["max", "Slowest command"], ["commands", "Most commands"], ["errors", "Most failures"], ["timeouts", "Most time-outs"], ["span", "Longest first → last"], ["ip", "Address"]].map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></div>
        <div id="sl-hosts" class="overflow-x-auto"></div>
        <div id="sl-pager" class="px-4 py-2.5 border-t border-border/60 flex items-center gap-2 text-[12px] text-muted"></div></section></div>
      <p class="flex items-start gap-1.5 text-[11.5px] text-muted leading-relaxed">${ph("info", "text-[13px] mt-px shrink-0")}<span>Built from the commands this run recorded (Scan Artifacts). A command's stage comes from its tool and flags. Tool time adds up every command, so it exceeds the wall clock when commands ran side by side. Passive API look-ups are not commands and are not timed here.</span></p></div>`;

    const paint = (d) => {
      $("#sl-head", v).innerHTML = header(d);
      $("#sl-gantt > div", v).innerHTML = gantt(d);
      $("#sl-slow", v).innerHTML = cmdList(d, d.slowest, "No commands recorded.");
      $("#sl-fail", v).innerHTML = cmdList(d, d.failures, "No command failed or timed out in this run.");
      $("#sl-tools", v).innerHTML = toolsTable(d);
      $("#sl-hosts", v).innerHTML = hostsTable(d, st);
      $("#sl-hcount", v).textContent = `${fmt(d.hosts_total)} host${d.hosts_total === 1 ? "" : "s"}${st.q ? " match" : ""}`;
      const a = st.offset + 1, b = Math.min(d.hosts_total, st.offset + (d.hosts || []).length);
      $("#sl-pager", v).innerHTML = d.hosts_total ? `<span class="tnum">${fmt(a)}–${fmt(b)} of ${fmt(d.hosts_total)}</span>
        <button type="button" data-sl-page="-1" class="btn btn-ghost h-7 px-2 ml-auto ${st.offset ? "" : "opacity-40 pointer-events-none"}">${ph("caret-left", "text-[12px]")}Previous</button>
        <button type="button" data-sl-page="1" class="btn btn-ghost h-7 px-2 ${b < d.hosts_total ? "" : "opacity-40 pointer-events-none"}">Next${ph("caret-right", "text-[12px]")}</button>` : "";
      $("#sl-live", v).classList.toggle("hidden", !(d.overall && d.overall.status === "running"));
      const none = !(d.overall && (d.overall.commands || d.overall.status === "running")) && !st.q;
      $("#sl-none", v).classList.toggle("hidden", !none); $("#sl-detail", v).classList.toggle("hidden", none);
      v.querySelectorAll("[data-sl-sort]").forEach((b2) => b2.onclick = () => { st.sort = b2.dataset.slSort; st.offset = 0; $("#sl-sort", v).value = st.sort; load(); });
      v.querySelectorAll("[data-sl-page]").forEach((b2) => b2.onclick = () => { st.offset = Math.max(0, st.offset + (+b2.dataset.slPage) * st.limit); load(); });
    };
    const load = async () => {
      if (st.busy) return; st.busy = true;
      try {
        const p = new URLSearchParams({ sort: st.sort, limit: st.limit, offset: st.offset }); if (st.q) p.set("q", st.q);
        const d = await api(`/scan/${st.sid}/timeline?${p}`);
        if (viewStale(v)) { stop(); return; }
        paint(d);
        const live = d.overall && d.overall.status === "running";
        if (live && !st.timer) st.timer = setInterval(tick, REFRESH_MS);
        if (!live) stop();
      } catch (e) { if (!viewStale(v)) $("#sl-head", v).innerHTML = `<div class="text-crit text-[13px]">${esc(e.message)}</div>`; stop(); }
      finally { st.busy = false; }
    };
    const stop = () => { if (st.timer) { clearInterval(st.timer); st.timer = null; } };
    // the refresh stops on its own once the reader is elsewhere: a stale view never fetches again
    const tick = () => { if (state.route !== "scanrun" || viewStale(v) || document.hidden) { if (state.route !== "scanrun" || viewStale(v)) stop(); return; } load(); };
    $("#sl-run", v).onchange = (e) => { history.replaceState(null, "", `#scanrun?scan=${e.target.value}`); state.routeQuery = { scan: e.target.value }; stop(); st.sid = +e.target.value; st.offset = 0; load(); };
    let qt; $("#sl-q", v).oninput = (e) => { clearTimeout(qt); qt = setTimeout(() => { st.q = e.target.value.trim(); st.offset = 0; load(); }, 200); };
    $("#sl-sort", v).onchange = (e) => { st.sort = e.target.value; st.offset = 0; load(); };
    window.addEventListener("hashchange", stop, { once: true });
    await load();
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
