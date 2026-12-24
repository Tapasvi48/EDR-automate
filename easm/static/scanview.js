/* Scan progress — one page for one run, live while it runs and kept afterwards:
   where every host is in the pipeline (discovery → nmap → web & TLS → CVE match), counts, elapsed and ETA, where the
   time went (phases and tools), what failed and why, and the scan's notes in plain words.
   Route: #scan?job=<job id> (a live job) or #scan?scan=<scan id> (any run). With neither, the newest running scan
   opens, else a picker of recent runs. Data: GET /api/easm/scan/progress (read-only). */
(function () {
  const STAGES = [
    ["passive", "Passive look-ups", "binoculars", "Internet databases and recon about the address — no packets to the host."],
    ["discovery", "Port discovery", "magnifying-glass", "Which ports answer (masscan, or nmap when masscan is not there)."],
    ["nmap", "Service scan", "plugs-connected", "nmap identifies the service and version on each open port and runs its safe scripts."],
    ["web", "Web & TLS", "globe-hemisphere-west", "Web title, technology, headers, certificate and TLS checks, crawl and templates."],
    ["cve", "CVE match", "bug", "Service versions matched against known vulnerabilities."],
    ["done", "Done", "check-circle", "Nothing left to run for this host in this scan."],
  ];
  const STAGE = Object.fromEntries(STAGES.map((s) => [s[0], s]));
  const stageName = (k) => (STAGE[k] || [k, k === "other" ? "Other" : k])[1];

  /* each scan note, said plainly: [pattern, tone, what it means for the reader] */
  const NOTE_HELP = [
    [/accepted the connection but sent nothing|TLS intercepted by|intercept/i, "warn", "A proxy on the scanning machine (for example Zscaler) answered for these web ports, so the web and TLS results there describe the proxy, not your host. Scan from a machine without the proxy for true results."],
    [/passive sources that failed|blocked by the network|certificate/i, "warn", "Some internet look-ups (whois / RDAP, routing, Shodan InternetDB) did not answer. “Blocked by the network” means a firewall or proxy refused the connection; a certificate error means a TLS-inspecting proxy sits in the path — add its root certificate in easm/certs and restart the scanner."],
    [/without certificate checks/i, "info", "Outside look-ups ran without certificate checks because the setting outside_tls_insecure is on."],
    [/Nmap is unavailable|nmap .*disabled/i, "crit", "nmap could not run, so no service or version was checked. Install nmap on the scanner or turn it on under Connectors."],
    [/masscan is not installed/i, "info", "Port discovery used nmap instead of masscan. Results are the same; large ranges take longer."],
    [/full 65,535-port sweep skipped/i, "info", "The all-ports sweep was skipped for the reason given, and nmap checked the most common ports instead."],
    [/CDN-fronted/i, "info", "Addresses behind a CDN answer on every port, so only the top ports were checked there."],
    [/large range/i, "info", "Large ranges skip the passive look-ups and go straight to port discovery."],
    [/excluded|out-of-scope/i, "info", "Addresses on the exclusion list, or marked out of scope, were not touched by any active tool."],
    [/unchanged since the last deep pass/i, "info", "Hosts with nothing new since the last deep pass skipped the slow engines (crawl, templates) this time — their earlier results stay."],
    [/nuclei gave up|nuclei timed out/i, "warn", "The template scanner stopped on some targets that did not respond in time. Findings already open there stay open until a later scan measures them again."],
    [/CVE match by version incomplete/i, "warn", "The vulnerability databases could not be reached (offline or blocked), so some service versions were not matched to CVEs. Re-run when the network allows it."],
    [/nmap verification incomplete/i, "warn", "nmap did not finish on some hosts, so their ports were left as they were rather than marked closed."],
    [/udp scan/i, "warn", "The UDP pass did not complete everywhere."],
    [/no answer on/i, "info", "Some web or TLS checks got no answer from the host — usually a filtered or slow port."],
    [/web\/TLS \d|page screenshots/i, "warn", "A web or TLS check failed on this host; the reason is given."],
    [/Deep scan/i, "info", "The deep vulnerability scan (Nessus / OpenVAS) — whether it ran and why."],
    [/discovery failed/i, "crit", "Port discovery failed, so this run may have missed open ports. Check Scan Artifacts for the command and its error."],
    [/artifacts capped/i, "info", "This scan recorded more commands than the artifact limit; the rest ran but are not stored."],
    [/sub-domains|DNS records|identities|takeover|snapshot|mirrored|imported findings/i, "good", ""],
  ];
  const noteHelp = (txt) => NOTE_HELP.find(([re]) => re.test(txt)) || [null, "info", ""];
  const TONE = { crit: ["text-crit", "bg-crit/[.06]", "border-crit/25", "warning-octagon"], warn: ["text-warn", "bg-warn/[.06]", "border-warn/25", "warning"],
    info: ["text-info", "bg-info/[.05]", "border-info/20", "info"], good: ["text-good", "bg-good/[.05]", "border-good/20", "check-circle"] };

  const msDur = (ms) => (ms == null ? "—" : ms < 1000 ? `${ms} ms` : fmtDur(ms / 1000));
  const statusPill = (d) => {
    const st = d.running ? "running" : String((d.scan || {}).status || "").toLowerCase();
    const m = { running: ["Running", "#2f6bed", "#e7ecfe", "circle-notch"], ok: ["Completed", "#1e7f4f", "#dcefe4", "check-circle"],
      error: ["Failed", "#b3261e", "#fbe9e1", "warning-octagon"], cancelled: ["Cancelled", "#6b7280", "#eef0f3", "prohibit"] }[st] || ["Finished", "#6b7280", "#eef0f3", "flag"];
    return `<span class="inline-flex items-center gap-1.5 rounded-[5px] px-2 py-0.5 text-[12px] font-medium" style="color:${m[1]};background:${m[2]}">${ph(m[3], (st === "running" ? "spin " : "") + "text-[12px]")}${m[0]}</span>`;
  };
  const stagePill = (k) => {
    const cls = k === "done" ? "bg-good/10 text-good" : k === "web" ? "bg-accent/10 text-accent" : k === "nmap" ? "bg-[#ede9fe] text-[#6d28d9]" : k === "cve" ? "bg-serious/10 text-serious" : "bg-surface2 text-fg2";
    return `<span class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11.5px] font-medium ${cls}">${ph((STAGE[k] || [])[2] || "circle", "text-[11px]")}${esc(stageName(k))}</span>`;
  };
  // the phase text carries live counters ("active scan · nmap 3/10 hosts · …"): group the timeline by its first part
  const phaseKey = (p) => String(p || "").split(" · ")[0].replace(/\d[\d,/]*\s*(host|service|address|page)\S*/gi, "").trim() || "working";

  async function scanView(v) {
    // #view is reused by every render: this page's own render token tells its timers when a newer page took over
    const tok = v.dataset.rt;
    const gone = () => viewStale(v) || v.dataset.rt !== tok || !document.getElementById("sp-root");
    const q = state.routeQuery || {};
    let jobId = q.job ? +q.job : null, scanId = q.scan ? +q.scan : null;
    if (!jobId && !scanId) {
      // no run named: the newest running scan, else a picker of recent runs
      const s = await api("/scan/status").catch(() => null);
      if (viewStale(v)) return;
      const live = ((s && s.jobs) || []).filter((j) => j.running);
      if (live.length === 1 || (live.length && !live.some((j) => j.scan_id))) { jobId = live[0].job_id; history.replaceState(null, "", `#scan?job=${jobId}`); }
      else return paintPicker(v, live, (s && s.runs) || []);
    }
    v.innerHTML = `<div class="space-y-4 anim" id="sp-root">
      <div class="flex items-center gap-2 text-[12.5px]"><a href="#dashboard" class="inline-flex items-center gap-1 text-muted hover:text-accent">${ph("arrow-left", "text-[13px]")}Scan Console</a><span class="text-border">/</span><span class="text-fg2">Scan progress</span></div>
      <div id="sp-head"></div><div id="sp-stages"></div><div id="sp-notes"></div>
      <div class="grid xl:grid-cols-5 gap-4"><div class="xl:col-span-3 space-y-4"><div id="sp-hosts"></div></div><div class="xl:col-span-2 space-y-4"><div id="sp-phases"></div><div id="sp-tools"></div></div></div>
      <div id="sp-fails"></div></div>`;
    const F = { stage: "", q: "", page: 0 };
    let d = null, timer = null, inflight = false;
    const load = async () => {
      if (inflight) return; inflight = true;
      try {
        const qs = jobId ? `job_id=${jobId}` : `scan_id=${scanId}`;
        const got = await api(`/scan/progress?${qs}`);
        if (gone()) return stop();
        d = got;
        if (!scanId && d.scan && d.scan.id) scanId = d.scan.id;
        paint();
        if (!d.running) stop();
      } catch (e) {
        if (gone()) return stop();
        const head = $("#sp-head", v);
        if (head && !d) head.innerHTML = errorCard(e.message);
        else if (head) toastOnce(e.message);
      } finally { inflight = false; }
    };
    const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
    let _lastErr = "";
    const toastOnce = (m) => { if (m !== _lastErr) { _lastErr = m; toast(`Live update paused: ${m}`, true); } };
    const errorCard = (m) => `<div class="card p-8 text-center"><span class="grid place-items-center size-11 rounded-2xl bg-crit/10 text-crit mx-auto mb-3">${ph("warning-octagon", "text-[22px]")}</span>
      <div class="text-[15px] font-semibold">This scan could not be shown</div><p class="text-[13px] text-muted mt-1.5">${esc(m)}</p>
      <a href="#scan" class="btn btn-ghost inline-flex items-center gap-2 h-9 px-4 mt-4">${ph("list", "text-[14px]")}Pick another scan</a></div>`;

    const paint = () => {
      const job = d.job || {}, run = d.scan || {};
      const title = job.target || run.scope || (scanId ? `Scan #${scanId}` : `Job ${jobId}`);
      const started = job.started_at || run.started_at;
      const elapsed = job.elapsed != null ? job.elapsed : started ? Math.round(((run.finished_at ? new Date(run.finished_at) : new Date()) - new Date(started)) / 1000) : null;
      const pct = d.running ? Math.max(1, Math.round((job.overall || 0) * 100)) : 100;
      const hostsUp = d.running ? ((job.live || {}).hosts ?? d.hosts_total) : (run.ips_up ?? d.hosts_total);
      const ports = d.running ? job.found_ports : run.ports_found, vulns = d.running ? job.found_vulns : run.vulns_found;
      const kpi = (label, val, sub, tone) => `<div class="rounded-xl border border-border bg-bg/40 px-4 py-3"><div class="text-[11.5px] text-muted">${label}</div><div class="text-[22px] font-semibold tnum mt-0.5 ${tone || ""}">${val}</div>${sub ? `<div class="text-[11px] text-muted mt-0.5">${sub}</div>` : ""}</div>`;
      $("#sp-head", v).innerHTML = `<div class="card p-5 ${d.running ? "border-l-2 border-l-accent" : ""}">
        <div class="flex flex-wrap items-start gap-3">
          <div class="min-w-0"><div class="flex items-center gap-2.5 flex-wrap"><span class="text-[17px] font-semibold truncate max-w-[520px]" title="${esc(title)}">${esc(title)}</span>${statusPill(d)}
            ${job.node ? `<span class="text-[12px] text-muted">on ${esc(job.node)}</span>` : ""}</div>
            <div class="text-[12.5px] text-muted mt-1">${run.id ? `Scan #${run.id} · ` : ""}${esc(job.mode || run.kind || "full")}${run.profile ? ` · policy ${esc(run.profile)}` : ""}${started ? ` · started ${rel(started)}` : ""}</div></div>
          <div class="ml-auto flex items-center gap-2 flex-wrap">
            <a href="#artifacts?${run.id ? "scan=" + run.id : "job=" + jobId}" class="btn btn-ghost inline-flex items-center gap-1.5 h-8 px-3">${ph("scroll", "text-[13px]")}Commands (${fmt(d.commands)})</a>
            ${d.running && jobId ? `<button id="sp-cancel" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-crit/30 text-crit text-[12.5px] font-medium hover:bg-crit/10 transition-colors">${ph("x-circle", "text-[13px]")}Cancel scan</button>` : ""}</div></div>
        <div class="flex items-center gap-3 mt-4"><div class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><div class="h-full ${d.running ? "bg-accent" : run.status === "error" ? "bg-crit" : "bg-good"} rounded-full transition-[width] duration-700" style="width:${pct}%"></div></div>
          <span class="text-[12.5px] tnum text-fg2 w-12 text-right">${pct}%</span></div>
        <div class="flex flex-wrap items-center gap-x-5 gap-y-1 mt-2 text-[12.5px]">
          <span class="text-fg2">${d.running ? `Now: <b class="text-fg font-medium">${esc(job.phase || "working")}</b>` : esc(((d.notes || [])[0] || {}).text || "Finished")}</span>
          <span class="ml-auto text-fg2">Elapsed <b class="tnum text-fg">${fmtDur(elapsed)}</b></span>
          ${d.running ? `<span class="text-fg2">Time left <b class="tnum text-accent">${job.eta == null ? "estimating…" : "about " + fmtDur(job.eta)}</b></span>` : run.finished_at ? `<span class="text-fg2">Finished <b class="text-fg">${rel(run.finished_at)}</b></span>` : ""}</div>
        <div class="grid grid-cols-2 md:grid-cols-5 gap-3 mt-4">
          ${kpi("Live hosts", fmt(hostsUp || 0), d.hosts_total ? `${fmt(d.hosts_total)} with activity` : "")}
          ${kpi("Open ports", fmt(ports || 0))}
          ${kpi("Findings", fmt(vulns || 0), "", vulns ? "text-warn" : "")}
          ${kpi("Commands run", fmt(d.commands || 0), d.tools.length ? `${d.tools.length} tool${d.tools.length === 1 ? "" : "s"}` : "")}
          ${kpi("Failed commands", fmt(d.failed_total || 0), d.failed_total ? "reasons below" : "none", d.failed_total ? "text-crit" : "text-good")}</div></div>`;
      const cb = $("#sp-cancel", v);
      if (cb) cb.onclick = async () => {
        if (!(await askConfirm({ title: "Cancel this scan?", icon: "x-circle", danger: true, verb: "Cancel scan", body: "Running tools are stopped at their next safe point. What was found so far is kept." }))) return;
        cb.disabled = true; try { const r = await api(`/scan/${jobId}/cancel`, { method: "POST" }); toast(r.message || "Cancellation requested"); load(); } catch (e) { toast(e.message, true); cb.disabled = false; } };

      // where the hosts are: one tile per stage, click to filter the host table
      const bs = d.by_stage || {};
      const shown = STAGES.filter(([k]) => k !== "passive" || bs.passive);
      $("#sp-stages", v).innerHTML = `<div class="card p-4"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-semibold">Where each host is</span><span class="text-[11.5px] text-muted">${d.running ? "The stage of each host's latest command · updates every 3 s" : "Every host finished this scan"}</span></div>
        <div class="grid grid-cols-2 md:grid-cols-${shown.length} gap-2">${shown.map(([k, l, ic, tip], i) => `<button data-stf="${k}" title="${esc(tip)}" class="relative text-left rounded-xl border px-3.5 py-2.5 transition-colors ${F.stage === k ? "border-accent/50 bg-accent/[.06]" : "border-border bg-bg/40 hover:border-borderStrong"}">
          <div class="flex items-center gap-1.5 text-[11.5px] text-muted">${ph(ic, "text-[13px]")}${l}</div><div class="text-[22px] font-semibold tnum mt-0.5 ${bs[k] ? (k === "done" ? "text-good" : "text-fg") : "text-muted/60"}">${fmt(bs[k] || 0)}</div>
          ${i < shown.length - 1 ? `<span class="hidden md:block absolute -right-[9px] top-1/2 -translate-y-1/2 z-10 text-borderStrong">${ph("caret-right", "text-[14px]")}</span>` : ""}</button>`).join("")}</div></div>`;
      $("#sp-stages", v).querySelectorAll("[data-stf]").forEach((b) => b.onclick = () => { F.stage = F.stage === b.dataset.stf ? "" : b.dataset.stf; F.page = 0; paint(); });

      // the notes, in plain words — the result line is in the header already
      const notes = (d.notes || []).filter((n) => n.level !== "result");
      const fails = d.engine_failures || [];
      $("#sp-notes", v).innerHTML = notes.length || fails.length ? `<div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-1">${ph("note", "text-[16px] text-accent")}What to know about this scan</div>
        <div class="text-[11.5px] text-muted mb-3">What the scanner had to skip, what it could not reach and why — read these before trusting an empty result.</div>
        <div class="space-y-2">${notes.map((n) => { const [, tone0, help] = noteHelp(n.text); const tone = n.level === "degraded" ? "crit" : tone0; const T = TONE[tone] || TONE.info;
          return `<div class="rounded-xl border ${T[2]} ${T[1]} px-3.5 py-2.5 flex items-start gap-2.5"><span class="${T[0]} mt-0.5 shrink-0">${ph(T[3], "text-[15px]")}</span>
            <div class="min-w-0"><div class="text-[13px] ${n.level === "degraded" ? "font-medium text-fg" : "text-fg"} break-words">${n.level === "degraded" ? "Incomplete: " : ""}${esc(n.text)}</div>${help ? `<div class="text-[12px] text-fg2 mt-0.5 leading-snug">${esc(help)}</div>` : ""}</div></div>`; }).join("")}
          ${fails.length ? `<div class="rounded-xl border ${TONE.warn[2]} ${TONE.warn[1]} px-3.5 py-2.5"><div class="flex items-center gap-2 text-[13px] font-medium">${ph("plugs", "text-[15px] text-warn")}${plural(fails.length, "look-up")} that failed for single hosts</div>
            <div class="mt-1.5 grid md:grid-cols-2 gap-x-6 gap-y-1 text-[12px]">${fails.slice(0, 12).map((f) => `<div class="flex items-start gap-2 min-w-0"><span class="font-mono text-fg2 shrink-0">${esc(f.ip)}</span><span class="text-muted shrink-0">${esc(f.engine)}</span><span class="text-fg2 truncate" title="${esc(f.error || "")}">${esc(plainError(f.error))}</span></div>`).join("")}</div>
            ${fails.length > 12 ? `<div class="text-[11.5px] text-muted mt-1">and ${fmt(fails.length - 12)} more</div>` : ""}</div>` : ""}</div></div>` : "";

      paintHosts();
      paintPhases(job);
      paintTools();
      paintFails();
    };

    const paintHosts = () => {
      const all = d.hosts || [];
      const ql = F.q.trim().toLowerCase();
      const list = all.filter((h) => (!F.stage || h.stage === F.stage) && (!ql || h.ip.includes(ql) || (h.last_tool || "").toLowerCase().includes(ql)));
      const PG = 100, pages = Math.max(1, Math.ceil(list.length / PG)); if (F.page >= pages) F.page = pages - 1;
      const slice = list.slice(F.page * PG, F.page * PG + PG);
      const order = ["passive", "discovery", "nmap", "web", "cve"];
      const steps = (h) => order.filter((k) => k !== "passive" || h.stages.includes("passive")).map((k) => {
        const seen = h.stages.includes(k) || h.stage === "done" && k !== "cve" && k !== "passive", cur = h.stage === k;
        return `<span title="${esc(stageName(k))}${cur ? " · now" : seen ? " · done" : ""}" class="inline-block size-2 rounded-full ${cur ? "bg-accent pulse-dot" : seen ? "bg-good" : "bg-border"}"></span>`; }).join("");
      const box = $("#sp-hosts", v);
      const hadFocus = document.activeElement && document.activeElement.id === "sp-q";
      box.innerHTML = `<div class="card overflow-hidden"><div class="px-4 py-3 border-b border-border flex flex-wrap items-center gap-2">
          <span class="text-[13.5px] font-semibold">Hosts <span class="text-muted font-normal tnum">· ${fmt(list.length)}${list.length !== d.hosts_total ? ` of ${fmt(d.hosts_total)}` : ""}</span></span>
          ${F.stage ? `<button id="sp-stclear" class="inline-flex items-center gap-1 h-7 pl-2.5 pr-2 rounded-full border border-accent/30 bg-accent/[.07] text-[12px] text-accent">${esc(stageName(F.stage))}${ph("x", "text-[11px]")}</button>` : ""}
          <div class="relative ml-auto">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="sp-q" value="${esc(F.q)}" placeholder="Filter by IP or tool" class="h-8 w-52 rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></div></div>
        <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[720px]"><thead><tr class="border-b border-border"><th class="pl-4 pr-2 py-2.5">Host</th><th class="px-2 py-2.5">Stage now</th><th class="px-2 py-2.5">Pipeline</th><th class="px-2 py-2.5 text-right">Ports</th><th class="px-2 py-2.5 text-right">Findings</th><th class="px-2 py-2.5">Last tool</th><th class="px-2 py-2.5 text-right">Tool time</th><th class="pl-2 pr-4 py-2.5 text-right">Failed</th></tr></thead>
          <tbody>${slice.map((h) => `<tr class="border-b border-border/50 last:border-0">
            <td class="pl-4 pr-2 py-2">${ipLink(h.ip)}</td><td class="px-2 py-2">${stagePill(h.stage)}</td>
            <td class="px-2 py-2"><span class="inline-flex items-center gap-1">${steps(h)}</span></td>
            <td class="px-2 py-2 text-right tnum">${h.ports ? fmt(h.ports) : '<span class="text-muted">0</span>'}</td>
            <td class="px-2 py-2 text-right tnum">${h.vulns ? `<a href="#vulns?asset=${encodeURIComponent(h.ip)}" class="text-warn font-medium hover:underline">${fmt(h.vulns)}</a>${h.cve_matches ? `<span class="text-[11px] text-muted"> · ${fmt(h.cve_matches)} CVE</span>` : ""}` : '<span class="text-muted">0</span>'}</td>
            <td class="px-2 py-2 text-fg2">${esc(h.last_tool || "—")}${h.last_at ? `<span class="text-[11px] text-muted"> · ${rel(h.last_at)}</span>` : ""}</td>
            <td class="px-2 py-2 text-right tnum text-fg2">${h.ms ? msDur(h.ms) : "—"}</td>
            <td class="pl-2 pr-4 py-2 text-right tnum">${h.failed ? `<span class="text-crit font-medium">${h.failed}</span>` : '<span class="text-muted">0</span>'}</td></tr>`).join("")
            || emptyRow(8, d.hosts_total ? "No host matches this filter." : d.running ? "No host has been reached yet — port discovery reports hosts as they answer." : "This scan recorded no host activity.")}</tbody></table></div>
        ${pages > 1 ? `<div class="flex items-center justify-between px-4 py-2.5 border-t border-border text-[12px] text-muted"><span class="tnum">${fmt(F.page * PG + 1)}–${fmt(Math.min(list.length, F.page * PG + PG))} of ${fmt(list.length)}</span><div class="flex gap-2"><button id="sp-prev" ${F.page ? "" : "disabled"} class="btn btn-ghost h-7 px-2.5 disabled:opacity-40">Previous</button><button id="sp-next" ${F.page < pages - 1 ? "" : "disabled"} class="btn btn-ghost h-7 px-2.5 disabled:opacity-40">Next</button></div></div>` : ""}</div>`;
      const qi = $("#sp-q", box);
      let t; qi.oninput = () => { clearTimeout(t); t = setTimeout(() => { F.q = qi.value; F.page = 0; paintHosts(); }, 200); };
      if (hadFocus) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
      const sc = $("#sp-stclear", box); if (sc) sc.onclick = () => { F.stage = ""; paint(); };
      const pv = $("#sp-prev", box), nx = $("#sp-next", box);
      if (pv) pv.onclick = () => { F.page--; paintHosts(); }; if (nx) nx.onclick = () => { F.page++; paintHosts(); };
    };

    const paintPhases = (job) => {
      const log = (job && job.phase_log) || [];
      const box = $("#sp-phases", v);
      if (!log.length) { box.innerHTML = ""; return; }
      const now = Date.now() / 1000, agg = [];
      log.forEach((e) => { const k = phaseKey(e.phase), dur = Math.max(0, (e.end || now) - e.start); const hit = agg.find((a) => a.k === k); if (hit) { hit.s += dur; hit.live = !e.end; } else agg.push({ k, s: dur, live: !e.end }); });
      const max = Math.max(1, ...agg.map((a) => a.s));
      box.innerHTML = `<div class="card p-4"><div class="text-[13.5px] font-semibold mb-0.5">Where the time went</div><div class="text-[11.5px] text-muted mb-3">Time in each phase of this run${d.running ? ", the current one still counting" : ""}.</div>
        <div class="space-y-2">${agg.map((a) => `<div><div class="flex items-center justify-between text-[12px]"><span class="truncate ${a.live && d.running ? "text-accent font-medium" : "text-fg2"}">${a.live && d.running ? ph("circle-notch", "spin text-[11px] mr-1") : ""}${esc(a.k)}</span><span class="tnum text-muted shrink-0 ml-2">${fmtDur(a.s)}</span></div>
          <div class="h-1.5 rounded-full bg-surface2 mt-1 overflow-hidden"><div class="h-full rounded-full ${a.live && d.running ? "bg-accent" : "bg-[#9db5f4]"}" style="width:${Math.max(2, Math.round((a.s / max) * 100))}%"></div></div></div>`).join("")}</div></div>`;
    };

    const paintTools = () => {
      const tools = d.tools || [], box = $("#sp-tools", v);
      if (!tools.length) { box.innerHTML = `<div class="card p-4"><div class="text-[13.5px] font-semibold">Tools</div><div class="text-[12.5px] text-muted mt-2">${d.running ? "No command has finished yet." : "No commands were recorded for this run (Settings → Scan artifacts may be off)."}</div></div>`; return; }
      const max = Math.max(1, ...tools.map((t) => t.total_ms));
      box.innerHTML = `<div class="card overflow-hidden"><div class="px-4 pt-3.5 pb-2"><div class="text-[13.5px] font-semibold">Time per tool</div><div class="text-[11.5px] text-muted">Total command time (tools run in parallel, so this adds up to more than the elapsed time).</div></div>
        <table class="text-[12px]"><thead><tr class="border-y border-border"><th class="pl-4 pr-2 py-2">Tool</th><th class="px-2 py-2 text-right">Runs</th><th class="px-2 py-2">Total</th><th class="px-2 py-2 text-right">Avg</th><th class="px-2 py-2 text-right">Slowest</th><th class="pl-2 pr-4 py-2 text-right">Failed</th></tr></thead>
        <tbody>${tools.map((t) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-4 pr-2 py-2"><a href="#artifacts?${scanId ? "scan=" + scanId : "job=" + jobId}" class="font-medium hover:text-accent">${esc(t.tool)}</a><div class="text-[10.5px] text-muted">${esc((t.stages || [t.stage]).map(stageName).join(", "))}${t.hosts ? ` · ${plural(t.hosts, "host")}` : ""}</div></td>
          <td class="px-2 py-2 text-right tnum">${fmt(t.runs)}</td>
          <td class="px-2 py-2 w-[34%]"><div class="flex items-center gap-2"><div class="flex-1 h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full bg-accent/70 rounded-full" style="width:${Math.max(2, Math.round((t.total_ms / max) * 100))}%"></div></div><span class="tnum text-fg2 w-14 text-right">${msDur(t.total_ms)}</span></div></td>
          <td class="px-2 py-2 text-right tnum text-fg2">${msDur(t.avg_ms)}</td><td class="px-2 py-2 text-right tnum text-fg2">${msDur(t.max_ms)}</td>
          <td class="pl-2 pr-4 py-2 text-right tnum">${t.failed ? `<span class="text-crit font-medium" title="${t.timed_out ? t.timed_out + " ran past the time limit" : ""}">${t.failed}${t.timed_out ? ` <span class="text-[10.5px] font-normal">(${t.timed_out} timed out)</span>` : ""}</span>` : '<span class="text-muted">0</span>'}</td></tr>`).join("")}</tbody></table></div>`;
    };

    const paintFails = () => {
      const f = d.failed_commands || [], box = $("#sp-fails", v);
      if (!f.length) { box.innerHTML = ""; return; }
      const open = new Set([...box.querySelectorAll("details[open]")].map((x) => x.dataset.fid));
      box.innerHTML = `<div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center gap-2">${ph("warning-octagon", "text-[16px] text-crit")}<span class="text-[13.5px] font-semibold">Commands that failed</span><span class="text-[12px] text-muted tnum">· ${fmt(d.failed_total)}${d.failed_total > f.length ? `, latest ${f.length} shown` : ""}</span>
          <a href="#artifacts?${scanId ? "scan=" + scanId : "job=" + jobId}" class="ml-auto text-[12px] text-accent font-medium hover:underline">Open in Scan Artifacts</a></div>
        <div class="divide-y divide-border/50">${f.slice().reverse().map((x) => `<details data-fid="${x.id}" ${open.has(String(x.id)) ? "open" : ""} class="group px-5 py-2.5"><summary class="flex items-center gap-3 cursor-pointer list-none text-[12.5px]">
            <span class="font-medium w-28 shrink-0 truncate">${esc(x.tool)}</span><span class="font-mono text-fg2 w-32 shrink-0 truncate">${esc(x.ip || "—")}</span>
            <span class="text-crit flex-1 min-w-0 truncate">${esc(x.reason)}</span><span class="text-muted tnum shrink-0">${msDur(x.duration_ms)}</span>${ph("caret-down", "text-[12px] text-muted group-open:rotate-180 transition-transform")}</summary>
            <pre class="mt-2 max-h-48 overflow-auto rounded-lg bg-[#0f172a] text-[#e2e8f0] text-[11.5px] leading-relaxed p-3 whitespace-pre-wrap break-all">${esc(x.tail || "(no output)")}</pre></details>`).join("")}</div></div>`;
    };

    await load();
    if (d && d.running && !gone()) timer = setInterval(() => { if (gone()) return stop(); load(); }, 3000);
  }

  function paintPicker(v, live, runs) {
    const st = (r) => String(r.status || "").toLowerCase();
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card p-5"><div class="text-[14px] font-semibold">Pick a scan to follow</div><div class="text-[12.5px] text-muted mt-1">${live.length ? `${plural(live.length, "scan")} running now.` : "No scan is running right now — open a past run to see where its time went and what it could not reach."}</div></div>
      ${live.length ? `<div class="card divide-y divide-border/50">${live.map((j) => `<a href="#scan?job=${j.job_id}" class="flex items-center gap-3 px-5 py-3 hover:bg-surface2/50"><span class="text-accent">${ph("circle-notch", "spin text-[16px]")}</span><span class="font-medium text-[13px] truncate">${esc(j.target || "Scan")}</span><span class="text-[12px] text-muted truncate">${esc(j.phase || "")}</span><span class="ml-auto tnum text-[12px] text-fg2">${Math.round((j.overall || 0) * 100)}%</span></a>`).join("")}</div>` : ""}
      <div class="card overflow-hidden"><div class="px-5 py-3 border-b border-border text-[13.5px] font-semibold">Recent runs</div>
        <table class="text-[12.5px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-2.5">Scope</th><th class="px-2 py-2.5">Started</th><th class="px-2 py-2.5">Status</th><th class="pl-2 pr-5 py-2.5">Results</th></tr></thead>
        <tbody>${runs.map((r) => `<tr class="border-b border-border/50 last:border-0 cursor-pointer" onclick="location.hash='#scan?scan=${+r.id}'"><td class="pl-5 pr-2 py-2.5"><a href="#scan?scan=${+r.id}" class="font-mono text-[12px] hover:text-accent">${esc(r.scope || "—")}</a></td><td class="px-2 py-2.5 text-muted">${r.started_at ? rel(r.started_at) : "—"}</td>
          <td class="px-2 py-2.5 ${st(r) === "error" ? "text-crit" : st(r) === "ok" ? "text-good" : "text-fg2"}">${esc(st(r) === "ok" ? "Completed" : st(r) === "error" ? "Failed" : st(r) || "—")}</td>
          <td class="pl-2 pr-5 py-2.5 text-muted tnum">${fmt(r.ips_up || 0)} up · ${plural(r.ports_found || 0, "port")} · ${plural(r.vulns_found || 0, "finding")}</td></tr>`).join("") || emptyRow(4, "No scans have run yet.", ["Go to Scan Console", "#dashboard"])}</tbody></table></div></div>`;
  }

  Object.assign(VIEWS, { scan: scanView });
  FOLDED.scan = ["Scan progress", "One run, live: where each host is, where the time goes, and what the scanner could not reach."];
  NAV_PARENT.scan = "dashboard";
  ic.scan = "radar";
  try {
    const vw = document.getElementById("view");
    if (vw && state.route === "scan" && /Page not found/.test(vw.innerHTML)) render();
  } catch (e) { /* first paint only */ }
})();
