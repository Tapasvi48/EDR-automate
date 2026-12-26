/* aifcviews.js — the Aether AI/ML layer and FireCompass-style surface views that app.js / r7views.js do not define:
   AI Center · NL Query · Anomaly · Surface Inventory (rich per-target tabs).
   Loads AFTER app.js and r7views.js, consumes /api/easm/ai/* (see easm/ml.py) and the surface endpoints,
   and registers into the shared VIEWS object. Design tokens match the Rapid7 Shell-B palette in r7views.js. */
(function () {
  "use strict";

  const ORANGE = "#f04e23", RUST = "#8c3a1b", INK = "#17181c", INK2 = "#3c4048", GRAY = "#6b7280";
  const HAIR = "#e4e6eb", HAIR2 = "#edeff2", INDIGO = "#3b4cc0", BLUE = "#2b4bf2";
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const LEV_C = { Critical: ["#b3261e", "#fbe9e1"], High: ["#ea580c", "#fdece0"], Moderate: ["#c77700", "#fdf3e3"], Low: ["#1e7f4f", "#dcefe4"] };

  const aiHref = (h) => String(h || "").replace(/^#/, "");
  const scoreColor = (s) => (s >= 80 ? "#b3261e" : s >= 55 ? "#ea580c" : s >= 30 ? "#c77700" : "#1e7f4f");

  /* a small FireCompass-style tab strip: buttons that swap a panel without a page reload */
  function fcTabs(host, tabs, active, onpick) {
    host.innerHTML = tabs.map(([k, l, n]) => `<button data-fct="${k}" class="fc-tab ${k === active ? "active" : ""}">${l}${n != null ? ` <span class="fc-tabn">${fmt(n)}</span>` : ""}</button>`).join("");
    host.querySelectorAll("[data-fct]").forEach((b) => b.onclick = () => onpick(b.dataset.fct));
  }

  /* a data table inside a panel, on the shared console table (static/etable.js): column filters, sort, paging,
     column picker and CSV over the whole list. `columns` are easmTable columns; the rows are the whole list. */
  function fcGrid(host, key, columns, rows, emptyMsg, extra) {
    if (!host) return null;
    host.innerHTML = "";
    return easmTable(host, Object.assign({ key, data: rows || [], columns, exportName: key.replace(/\W+/g, "-"),
      empty: emptyMsg || "Nothing recorded for this tab yet.", maxHeight: "calc(100vh - 300px)" }, extra || {}));
  }
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const sevCol = (field, get) => ({ field, title: "Severity", width: 120, value: (r) => String(get(r) || "info").toLowerCase(), sortValue: (r) => SEV_RANK[String(get(r) || "info").toLowerCase()] || 0,
    labels: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" }, render: (r) => badge(get(r) || "info") });

  /* ---------------------------------------------------------------- AI Center — summary + priorities + insights + anomaly ---------------------------------------------------------------- */
  async function aiCenter(v) {
    const [sum, pr, ins, an] = await Promise.all([
      api("/ai/summary").catch(() => ({})),
      api("/ai/priorities?limit=12").catch(() => ({ rows: [] })),
      api("/ai/insights").catch(() => ({ rows: [] })),
      api("/ai/anomaly").catch(() => ({ anomalies: [], burst_days: [], severity_mix: {} })),
    ]);
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const score = sum.score || 0, col = scoreColor(score), lvl = sum.risk_level || "Low";
    const mix = an.severity_mix || {};
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="r7card relative overflow-hidden">
        <div class="absolute inset-0 pointer-events-none" style="background:linear-gradient(105deg,#ffffff 0%,#fdf1ea 55%,rgba(245,198,165,.28) 100%)"></div>
        <div class="relative p-6 flex flex-wrap items-center gap-6">
          <div class="relative shrink-0 grid place-items-center" style="width:128px;height:128px">
            <canvas id="ai-gauge" style="width:128px;height:128px"></canvas>
            <div class="absolute inset-0 grid place-items-center text-center pointer-events-none">
              <div><div class="text-[30px] leading-none font-bold tnum" style="color:${col}">${score}</div>
              <div class="text-[11px] mt-1" style="color:${GRAY}">risk score</div></div></div></div>
          <div class="min-w-[280px] flex-1">
            <div class="flex items-center gap-2.5 flex-wrap"><span style="color:${ORANGE}">${ph("brain", "text-[22px]")}</span>
              <span class="text-[20px] font-semibold" style="color:${INK}">AI Risk Assessment</span>
              <span class="inline-flex items-center gap-1.5 rounded-[6px] px-2.5 py-1 text-[12.5px] font-semibold" style="background:${(LEV_C[lvl] || LEV_C.Low)[1]};color:${(LEV_C[lvl] || LEV_C.Low)[0]}">${ph("sparkle", "text-[13px]")}Aether ML engine</span></div>
            <div class="text-[14px] mt-2.5 leading-relaxed max-w-[720px]" style="color:${INK2}">${esc(sum.headline || "Run a scan to give the assessment engine evidence to reason over.")}</div>
            <div class="flex items-center gap-6 mt-4 text-[13px]" style="color:${INK2}">
              <span class="inline-flex items-center gap-1.5">${ph("shield-check", "text-[15px] text-muted")}<b class="tnum">${fmt(sum.open_vulns || 0)}</b> open findings</span>
              <span class="inline-flex items-center gap-1.5">${ph("warning-octagon", "text-[15px] text-crit")}<b class="tnum">${fmt(sum.kev_count || 0)}</b> known-exploited</span>
              <span class="inline-flex items-center gap-1.5">${ph("broadcast", "text-[15px] text-muted")}<b class="tnum">${fmt(sum.exposed_assets || 0)}</b> exposed assets</span>
              <span class="inline-flex items-center gap-1.5 ${sum.trending_up ? "text-crit" : "text-good"}">${ph(sum.trending_up ? "trend-up" : "trend-down", "text-[15px]")}${sum.trending_up ? "Trending up" : "Stable / improving"}</span></div></div></div></div>

      <div class="grid lg:grid-cols-[minmax(0,1fr)_360px] gap-4 items-start">
        <div class="r7card overflow-hidden">
          <div class="px-5 py-4 flex items-center gap-2.5" style="border-bottom:1px solid ${HAIR}">
            <span style="color:${ORANGE}">${ph("list-checks", "text-[18px]")}</span>
            <span class="text-[15px] font-semibold" style="color:${INK}">Prioritised remediation queue</span>
            <span class="ai-badge ml-auto">${ph("sparkle", "text-[12px]")}Exploitability-weighted</span></div>
          ${(pr.rows || []).length ? `<div id="ai-queue"></div>`            : `<div class="px-5 py-16 flex flex-col items-center justify-center text-center gap-3.5">
              <div class="grid place-items-center w-14 h-14 rounded-2xl" style="background:#fdf1ea;color:${ORANGE}">${ph("sparkle", "text-[26px]")}</div>
              <div><div class="text-[14px] font-semibold" style="color:${INK}">No scored assets yet</div>
                <div class="text-[12.5px] mt-1 max-w-[320px]" style="color:${GRAY}">Run a scan and the ML engine will rank what to fix first.</div></div>
              <button data-aiscan class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("magnifying-glass", "text-[14px]")}Go to scan console</button></div>`}</div>

        <div class="space-y-4">
          <div class="r7card p-5"><div class="text-[15px] font-semibold mb-3 flex items-center gap-2" style="color:${INK}">${ph("sparkle", "text-[16px]" )}AI insights</div>
            <div class="space-y-2.5">${(ins.rows || []).map((it) => `<button data-aiins="${esc(aiHref(it.href))}" class="w-full text-left rounded-xl border p-3 hover:shadow-sm transition-shadow" style="border-color:${HAIR}">
              <div class="flex items-center gap-2 flex-wrap">${badge(it.severity || "info")}<span class="text-[13.5px] font-medium" style="color:${INK}">${esc(it.title)}</span>${it.metric ? `<span class="ml-auto text-[12px] tnum font-semibold" style="color:${ORANGE}">${fmt(it.metric)}</span>` : ""}</div>
              <div class="text-[12px] mt-1.5 leading-snug" style="color:${INK2}">${esc(it.body)}</div></button>`).join("")
              || `<div class="flex items-center gap-2 text-[12.5px] py-3" style="color:${GRAY}">${ph("sparkle", "text-[15px]")}No insights yet — findings will surface here.</div>`}</div></div>
          <div class="r7card p-5"><div class="text-[15px] font-semibold mb-1 flex items-center gap-2" style="color:${INK}">${ph("chart-line", "text-[16px]")}Anomaly signal</div>
            <div class="text-[12px] mb-3" style="color:${GRAY}">${(an.burst_days || []).length ? "Detected change-rate burst days over " + (an.window_days || 14) + " days." : "Change severity mix over the last " + (an.window_days || 14) + " days (no burst day crossed the outlier bar)."}</div>
            <div class="relative" style="height:150px"><canvas id="ai-anom"></canvas></div>
            ${(an.anomalies || []).length ? `<div class="mt-3 space-y-1.5">${an.anomalies.map((a) => `<div class="flex items-center gap-2 text-[12.5px]" style="color:${INK2}">${ph("warning-circle", "text-[14px] text-crit")}<span class="font-mono">${esc(a.ip)}</span><span>${fmt(a.count)} changes</span><span class="ml-auto text-[11px] tnum" style="color:${ORANGE}">z=${a.z}</span></div>`).join("")}</div>`
              : `<div class="mt-3 text-[12.5px]" style="color:${GRAY}">No statistically significant bursts — surface is quiet.</div>`}</div>
        </div></div></div>`;

    doughnut("ai-gauge", ["Risk", "Headroom"], [score, Math.max(0, 100 - score)], [col, HAIR], { legend: false, cutout: "74%" });
    const bw = SEV_ORDER.filter((s) => mix[s]);
    const burst = an.burst_days || [];
    if (burst.length) chart("ai-anom", "line", { labels: burst.map((b) => b.day), datasets: [{ label: "changes", data: burst.map((b) => b.count), borderColor: ORANGE, backgroundColor: ORANGE + "22", fill: true, tension: .3, pointRadius: 3 }] }, { plugins: { legend: { display: false } } });
    else chart("ai-anom", "bar", { labels: bw.map((s) => s[0].toUpperCase() + s.slice(1)), datasets: [{ data: bw.map((s) => mix[s]), backgroundColor: bw.map((s) => SEVC[s]), borderRadius: 4 }] }, { plugins: { legend: { display: false } } });
    if ((pr.rows || []).length) fcGrid($("#ai-queue", v), "ai.queue", [
      { field: "ip", title: "Asset", filter: "text", widthGrow: 2, minWidth: 200, tooltip: (r) => [r.ip, r.hostname || r.org].filter(Boolean).join(" — "),
        render: (r) => `<button data-aihost="${esc(r.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(r.ip)}</button> <span class="text-[11.5px]" style="color:${GRAY}">${esc(r.hostname || r.org || "")}</span>` },
      { field: "score", title: "AI score", filter: "number", width: 140, render: (r) => { const sc = r.score || 0, c2 = scoreColor(sc);
        return `<div class="flex items-center gap-2"><span class="text-[15px] font-semibold tnum" style="color:${c2}">${sc}</span><span class="h-1.5 w-16 rounded-full overflow-hidden" style="background:${HAIR}"><span class="block h-full rounded-full" style="width:${sc}%;background:${c2}"></span></span></div>`; } },
      { field: "drivers", title: "Why it ranks", widthGrow: 3, minWidth: 240, sortable: false, values: (r) => r.drivers || [], csv: (r) => (r.drivers || []).join("; "),
        tooltip: (r) => (r.drivers || []).join(" · "), render: (r) => `<div class="flex gap-1">${(r.drivers || []).map((d) => chip(d)).join("")}</div>` },
      Object.assign(sevCol("max_severity", (r) => r.max_severity), { title: "Exposure", width: 190,
        render: (r) => `<div class="flex items-center gap-1.5">${badge(r.max_severity || "info")}${r.kev ? kev() : ""}${r.risky_ports ? `<span class="flow-pill">${r.risky_ports} risky svc</span>` : ""}${r.open_ports ? `<span class="text-[11.5px]" style="color:${GRAY}">${r.open_ports} open</span>` : ""}</div>` }),
      { field: "kev", title: "Known exploited", width: 140, hidden: true, value: (r) => (r.kev ? "yes" : "no"), labels: { yes: "Yes", no: "No" } },
      { field: "open_ports", title: "Open ports", filter: "number", width: 120, hidden: true },
      { field: "risky_ports", title: "Risky services", filter: "number", width: 130, hidden: true },
    ], pr.rows, "No scored assets yet.", { onRender: (root) => root.querySelectorAll("[data-aihost]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); asIpPanel(b.dataset.aihost); }),
      rowClick: (r) => asIpPanel(r.ip), maxHeight: "560px" });
    v.querySelectorAll("[data-aiscan]").forEach((b) => b.onclick = () => { location.hash = "dashboard"; });
    v.querySelectorAll("[data-aiins]").forEach((b) => b.onclick = () => { const r = aiHref(b.dataset.aiins); if (VIEWS[r] || r) location.hash = r; });
  }

  /* ---------------------------------------------------------------- NL Query — natural-language → structured filter ---------------------------------------------------------------- */
  async function nlquery(v) {
    const q = state.nlr || "";
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="r7card p-6">
        <div class="flex items-center gap-2.5 mb-1"><span style="color:${ORANGE}">${ph("chat-centered-text", "text-[20px]")}</span><span class="text-[18px] font-semibold" style="color:${INK}">Ask about your attack surface</span></div>
        <div class="text-[13px] mb-4" style="color:${GRAY}">Plain language turns into a structured query — try “critical KEV vulnerabilities”, “exposed redis”, “risky database ports”, or “certificates expiring”.</div>
        <div class="relative">${ph("sparkle", "text-[16px] absolute left-3.5 top-1/2 -translate-y-1/2")}
          <input id="nli" value="${esc(q)}" placeholder="e.g. show me critical known-exploited findings on public hosts" class="h-12 w-full rounded-xl pl-11 pr-24 text-[14px] outline-none" style="border:1.5px solid ${HAIR};color:${INK};background:#fff"/>
          <button id="nlg" class="absolute right-2 top-1/2 -translate-y-1/2 h-8 px-4 rounded-lg text-[13px] font-medium text-white" style="background:${ORANGE}">Analyse</button></div>
        <div id="nlchips" class="flex flex-wrap gap-1.5 mt-3"></div></div>
      <div id="nlout" class="r7card overflow-hidden hidden"></div></div>`;
    const run = async () => {
      const val = $("#nli", v).value.trim(); state.nlr = val;
      if (!val) { $("#nlout", v).classList.add("hidden"); return; }
      $("#nlout", v).classList.remove("hidden");
      $("#nlout", v).innerHTML = `<div class="px-5 py-10 text-center text-[13px]" style="color:${GRAY}"><span class="inline-flex items-center gap-2">${ph("circle-notch", "text-[16px] spin")}Interpreting your question…</span></div>`;
      let d; try { d = await api("/ai/query?q=" + encodeURIComponent(val)); } catch (e) { $("#nlout", v).innerHTML = `<div class="px-5 py-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
      const f = d.filters || {}, chips = [];
      if (f.severities && f.severities.length) chips.push(...f.severities.map((s) => ["severity: " + s, s]));
      if (f.kev) chips.push(["known-exploited", "kev"]);
      if (f.exposed) chips.push(["exposed service", "exp"]);
      if (f.risky) chips.push(["risky port", "risky"]);
      if (f.admin) chips.push(["admin interface", "admin"]);
      if (f.expiring) chips.push(["expiring certificate", "tls"]);
      if (f.no_endpoint) chips.push(["no endpoint agent", "noepp"]);
      if (f.category) chips.push([f.category, "cat"]);
      if (f.ports && f.ports.length) chips.push(...f.ports.map((p) => ["port " + p, "p"]));
      if (f.term) chips.push(["“" + f.term + "”", "term"]);
      $("#nlchips", v).innerHTML = `<span class="text-[12px] mr-1" style="color:${GRAY}">Parsed as:</span>` + (chips.length ? chips.map(([l]) => `<span class="fchip">${esc(l)}</span>`).join("") : `<span class="text-[12px]" style="color:${GRAY}">no structured filters recognised — free-text search only.</span>`);
      const rows = d.rows || [];
      $("#nlout", v).innerHTML = `<div class="px-5 py-4 flex items-center gap-2.5" style="border-bottom:1px solid ${HAIR}">
          <span class="text-[14px] font-semibold" style="color:${INK}">${fmt(d.count || rows.length)} finding${(d.count || rows.length) === 1 ? "" : "s"}</span>
          <span class="ai-badge ml-auto">${ph("sparkle", "text-[12px]")}matched to your question</span></div>`
        + `<div id="nl-table"></div>`;
      fcGrid($("#nl-table", v), "nl.results", [
        sevCol("severity", (r) => r.severity),
        { field: "name", title: "Finding", filter: "text", widthGrow: 3, minWidth: 260, tooltip: (r) => [r.name, r.vuln_id].filter(Boolean).join(" — "),
          render: (r) => `<div class="flex items-center gap-1.5">${r.kev ? kev() : ""}<span class="font-medium" style="color:${INK}">${esc(r.name)}</span>${/^CVE-/i.test(r.vuln_id) ? `<span class="font-mono text-[11px] rounded border px-1.5 py-0.5" style="border-color:${HAIR};color:${INK2}">${esc(r.vuln_id.toLowerCase())}</span>` : ""}</div>` },
        { field: "vuln_id", title: "ID", filter: "text", width: 150, hidden: true },
        { field: "ip", title: "Asset", filter: "text", width: 220, tooltip: (r) => [r.ip + (r.port ? ":" + r.port : ""), r.hostname || r.org].filter(Boolean).join(" — "),
          render: (r) => `<button data-nlhost="${esc(r.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(r.ip)}</button>${r.port ? `<span class="font-mono text-[11px]" style="color:${GRAY}">:${r.port}</span>` : ""} <span class="text-[11px]" style="color:${GRAY}">${esc(r.hostname || r.org || "")}</span>` },
        { field: "port", title: "Port", width: 90, hidden: true },
        { field: "category", title: "Category", width: 160, render: (r) => `<span class="text-[12.5px]" style="color:${INK2}">${esc(r.category || "—")}</span>` },
        { field: "cvss", title: "CVSS", filter: "number", width: 100, render: (r) => `<span class="tnum text-[12.5px]" style="color:${INK2}">${r.cvss ? r.cvss : "—"}</span>` },
        { field: "epss", title: "EPSS", filter: "number", width: 100, render: (r) => `<span class="tnum text-[12.5px]" style="color:${INK2}">${r.epss ? Math.round(r.epss * 100) + "%" : "—"}</span>` },
        { field: "status", title: "Status", width: 120, value: (r) => r.status || "open", render: (r) => `<span class="state-pill" style="${(r.status || "open") === "open" ? "background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf" : ""}">${esc((r.status || "open")[0].toUpperCase() + (r.status || "open").slice(1))}</span>` },
      ], rows, "No findings match that question. Try “critical”, “exposed”, “risky ports” or an IP address.",
      { rowClick: (r) => asIpPanel(r.ip), onRender: (root) => root.querySelectorAll("[data-nlhost]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); asIpPanel(b.dataset.nlhost); }) });

    };
    $("#nlg", v).onclick = run;
    $("#nli", v).onkeydown = (e) => { if (e.key === "Enter") run(); };
    if (q) run();
  }

  /* ---------------------------------------------------------------- Anomaly — deviation / change-rate outlier detection ---------------------------------------------------------------- */
  async function anomaly(v) {
    const [an, ch] = await Promise.all([
      api("/ai/anomaly").catch(() => ({ anomalies: [], burst_days: [], severity_mix: {} })),
      api("/changes?size=200").catch(() => ({ rows: [] })),
    ]);
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const mix = an.severity_mix || {};
    const kinds = {}; (ch.rows || []).forEach((c) => { kinds[c.kind] = (kinds[c.kind] || 0) + 1; });
    const topKinds = Object.entries(kinds).sort((a, b) => b[1] - a[1]).slice(0, 8);
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-3">
        <div class="flex items-center gap-2.5"><span style="color:${ORANGE}">${ph("activity", "text-[20px]")}</span><span class="text-[20px] font-semibold" style="color:${INK}">Change &amp; anomaly detection</span></div>
        <span class="ai-badge">${ph("sparkle", "text-[12px]")}Z-score outlier model over ${an.window_days || 14}-day window</span></div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
        ${[["Total changes", fmt(an.total_changes || 0), "git-diff"], ["Unique IPs moving", fmt(an.unique_ips || 0), "wifi-high"], ["Mean per IP", an.mean ?? "—", "chart-line"], ["Flag rule", "z ≥ " + (an.z_threshold || 1.5), "funnel"]].map(([l, n, i]) =>
          `<div class="r7card p-5"><div class="flex items-center gap-2 text-[12px]" style="color:${GRAY}">${ph(i, "text-[15px]")}${l}</div><div class="text-[28px] leading-none font-semibold tnum mt-2" style="color:${INK}">${n}</div></div>`).join("")}</div>
      <div class="grid lg:grid-cols-2 gap-4">
        <div class="r7card p-5"><div class="text-[14.5px] font-semibold mb-3" style="color:${INK}">Detected anomalies</div>
          ${(an.anomalies || []).length ? `<div class="space-y-2.5">${an.anomalies.map((a) => `<div class="rounded-xl border p-3.5 flex items-center gap-3" style="border-color:${HAIR}">
            <button data-ahost="${esc(a.ip)}" class="font-mono text-[13px] font-medium hover:underline" style="color:${INK}">${esc(a.ip)}</button>
            <span class="text-[12.5px]" style="color:${INK2}">${fmt(a.count)} changes</span>
            <div class="flex flex-wrap gap-1 ml-auto">${(a.sample_kinds || []).map((k) => chip(k)).join("")}</div>
            <span class="text-[12px] tnum font-semibold px-2 py-0.5 rounded-md" style="background:#fbe9e1;color:#b3261e">z ${a.z}</span></div>`).join("")}</div>`
            : `<div class="text-[13px]" style="color:${GRAY}">No statistically significant change bursts. Each rescan adds history the model can compare against.</div>`}</div>
        <div class="r7card p-5"><div class="text-[14.5px] font-semibold mb-3" style="color:${INK}">Severity mix of changes</div>
          <div class="relative" style="height:200px"><canvas id="an-sev"></canvas></div></div></div>
      <div class="r7card overflow-hidden"><div class="px-5 py-4 flex items-center gap-2.5" style="border-bottom:1px solid ${HAIR}">
          <span class="text-[14.5px] font-semibold" style="color:${INK}">Recent deviations</span>
          <a href="#events" class="ml-auto text-[12.5px] font-medium hover:underline" style="color:${INDIGO}">Open events</a></div>
        <div id="an-table"></div></div></div>`;
    const bw = SEV_ORDER.filter((s) => mix[s]);
    chart("an-sev", "bar", { labels: bw.map((s) => s[0].toUpperCase() + s.slice(1)), datasets: [{ data: bw.map((s) => mix[s]), backgroundColor: bw.map((s) => SEVC[s]), borderRadius: 4 }] }, { plugins: { legend: { display: false } } });
    v.querySelectorAll("[data-ahost]").forEach((b) => b.onclick = () => asIpPanel(b.dataset.ahost));
    fcGrid($("#an-table", v), "anomaly.changes", [
      { field: "at", title: "When", filter: "date", width: 140, render: (c) => `<span class="whitespace-nowrap" style="color:${INK2}">${rel(c.at)}</span>`, tooltip: (c) => c.at || "" },
      { field: "kind", title: "Change", width: 170, render: (c) => `<span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none whitespace-nowrap" style="background:${HAIR2};color:${INK2}">${esc(c.kind)}</span>` },
      { field: "ip", title: "Host", width: 190, render: (c) => `<button data-ahost="${esc(c.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(c.ip)}</button>${c.port ? `<span class="font-mono text-[11px]" style="color:${GRAY}">:${c.port}</span>` : ""}` },
      { field: "port", title: "Port", width: 90, hidden: true },
      { field: "detail", title: "Detail", filter: "text", widthGrow: 3, minWidth: 240, render: (c) => `<span style="color:${INK2}">${esc(c.detail || "")}</span>` },
      sevCol("severity", (c) => c.severity),
    ], ch.rows || [], "No changes recorded — deviations appear here after each rescan.",
    { rowClick: (c) => asIpPanel(c.ip), onRender: (root) => root.querySelectorAll("[data-ahost]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); asIpPanel(b.dataset.ahost); }) });
  }

  /* ---------------------------------------------------------------- Surface Inventory — FireCompass rich per-target tabs ---------------------------------------------------------------- */
  const SUF_TABS = [["dom", "Domains"], ["sub", "SubDomains"], ["ips", "Active IPs"], ["net", "NetBlocks"], ["ports", "Ports"], ["apps", "Web Apps"], ["dns", "DNS"], ["leak", "Leaked"], ["api", "APIs"]];

  async function surface(v) {
    const [tg, hs] = await Promise.all([
      api("/domains").catch(() => ({ rows: [] })),
      api("/hosts?size=600").catch(() => ({ rows: [] })),
    ]);
    const targets = tg.rows || [];
    const ipsByTarget = {}; (hs.rows || []).forEach((h) => { const k = h.target_id; (ipsByTarget[k] = ipsByTarget[k] || []).push(h.ip); });
    // the bare value (strip CIDR) is the domain / ip we filter everything else by
    const baseOf = (t) => String(t.value || "").replace(/\/.*$/, "");
    const isNet = (t) => /\/\d/.test(String(t.value || "")) || /^[0-9.]+$/.test(baseOf(t));
    const q = state.routeQuery || {};   // deep-link: #surface?target=<id|value>&tab=<key>
    const qT = q.target != null ? targets.find((t) => String(t.id) === String(q.target) || t.value === q.target) : null;
    if (qT) state.sufSel = qT.id;
    else state.sufSel = targets.some((t) => t.id === state.sufSel) ? state.sufSel : (targets[0] || {}).id;
    v.innerHTML = `<div class="grid lg:grid-cols-[300px_minmax(0,1fr)] gap-4 items-start anim">
      <div class="r7card overflow-hidden flex flex-col" style="max-height:min(80dvh,760px)">
        <div class="px-4 py-3.5 text-[14px] font-semibold flex items-center gap-2" style="color:${INK};border-bottom:1px solid ${HAIR}">${ph("stack", "text-[16px]" )}Surfaces<span class="ml-auto text-[12px] font-normal" style="color:${GRAY}">${fmt(targets.length)}</span></div>
        <div id="suf-list" class="flex-1 overflow-y-auto divide-y" style="border-color:${HAIR2}"></div></div>
      <div class="r7card overflow-hidden min-w-0" id="suf-panel"><div class="px-5 py-16 text-center text-[13px]" style="color:${GRAY}">Select a surface to inspect its inventory.</div></div></div>`;
    const listEl = $("#suf-list", v);
    listEl.innerHTML = targets.length ? targets.map((t) => { const sel = t.id === state.sufSel;
      return `<button data-suf="${t.id}" class="w-full text-left px-4 py-3 hover:bg-surface2/50 transition-colors ${sel ? "bg-surface2" : ""}">
        <div class="flex items-center gap-2"><span class="text-[13px] font-medium truncate" style="color:${INK}">${esc(t.label || t.value)}</span>
          <span class="ml-auto text-[10.5px] uppercase tracking-wide px-1.5 py-0.5 rounded" style="background:${isNet(t) ? "#eef0f3" : "#fdece0"};color:${isNet(t) ? INK2 : RUST}">${esc(t.kind || (isNet(t) ? "net" : "domain"))}</span></div>
        <div class="text-[11.5px] mt-1 flex items-center gap-3" style="color:${GRAY}"><span class="font-mono">${esc(t.value)}</span><span>${fmt(t.hosts || 0)} hosts</span>${t.subdomains ? `<span>${fmt(t.subdomains)} subs</span>` : ""}</div></button>`; }).join("")
      : `<div class="px-4 py-12 text-center text-[12.5px]" style="color:${GRAY}">No surfaces. Add a domain or IP target to build the inventory.</div>`;
    listEl.querySelectorAll("[data-suf]").forEach((b) => b.onclick = () => { state.sufSel = +b.dataset.suf; render(); });

    const t = targets.find((x) => x.id === state.sufSel);
    const panel = $("#suf-panel", v);
    if (!t) return;
    const base = baseOf(t), ips = ipsByTarget[t.id] || [];
    state.sufTab = (q.tab && SUF_TABS.some(([k]) => k === q.tab)) ? q.tab : (state.sufTab || "dom");
    const tabHost = `<div class="px-4 pt-4"><div class="flex items-center gap-2.5 flex-wrap mb-3"><span style="color:${ORANGE}">${ph("compass", "text-[18px]")}</span>
      <span class="text-[16px] font-semibold" style="color:${INK}">${esc(t.label || t.value)}</span>
      <span class="font-mono text-[12px] px-2 py-0.5 rounded-md" style="background:${HAIR2};color:${INK2}">${esc(t.value)}</span>
      <button id="suf-new" class="ml-2 inline-flex items-center gap-1.5 text-[12px] px-2.5 py-1 rounded-md border transition-colors" style="${state.sufNew ? `border-color:${ORANGE};color:${ORANGE};background:#fdece0` : `border-color:${HAIR};color:${INK2};background:#fff`}">${ph("funnel", "text-[13px]")}Newly added domains</button>
      <span class="ml-auto text-[12.5px]" style="color:${GRAY}">last scan ${t.last_scan_at ? rel(t.last_scan_at) : "never"}</span></div>
      <div id="suf-tabs" class="flex flex-wrap gap-1 border-b" style="border-color:${HAIR}"></div></div>
      <div id="suf-body"><div class="px-5 py-12 text-center text-[13px]" style="color:${GRAY}"><span class="inline-flex items-center gap-2">${ph("circle-notch", "text-[16px] spin")}Loading…</span></div></div>`;
    panel.innerHTML = tabHost;
    $("#suf-new", v).onclick = () => { state.sufNew = !state.sufNew; load(); };

    const drawTabs = (counts) => fcTabs($("#suf-tabs", v), SUF_TABS.map(([k, l]) => [k, l, counts[k]]), state.sufTab, (k) => { state.sufTab = k; load(); });
    const load = async () => {
      const [sd, dns, nb, pr, wb, lk] = await Promise.all([
        api("/subdomains?target_id=" + t.id).catch(() => ({ rows: [] })),
        api("/dns?q=" + encodeURIComponent(base) + "&size=300").catch(() => ({ rows: [] })),
        api("/netblocks").catch(() => ({ rows: [] })),
        api("/ports?state=open&size=800").catch(() => ({ rows: [] })),
        api("/web?size=400").catch(() => ({ rows: [] })),
        api("/leaked?q=" + encodeURIComponent(base.split(".").slice(-2).join(".")) + "&size=200").catch(() => ({ rows: [] })),
      ]);
      const ipset = new Set(ips);
      const ports = (pr.rows || []).filter((r) => ipset.has(r.ip) || r.ip === base);
      const webs = (wb.rows || []).filter((r) => ipset.has(r.ip) || r.ip === base);
      const apis = webs.filter((r) => /api|graphql|rest|\/v\d/i.test((r.url || "") + " " + (r.tech || "")));
      const prefixes = new Set(ips.map((ip) => ip.split(".").slice(0, 3).join(".")).filter(Boolean));
      const netb = (nb.rows || []).filter((r) => prefixes.has(r.netblock.split(".").slice(0, 3).join(".")));
      const domAll = targets.filter((x) => !isNet(x));
      const domRows = state.sufNew ? domAll.filter((x) => x.created_at && Date.now() - tsDate(x.created_at) < 30 * 864e5) : domAll;
      const counts = { dom: domAll.length, sub: (sd.rows || []).length, ips: ips.length, net: netb.length, ports: ports.length, apps: webs.length, dns: (dns.rows || []).length, leak: (lk.rows || []).length, api: apis.length };
      drawTabs(counts);
      const body = $("#suf-body", v);
      const mono = (s) => `<span class="font-mono text-[12.5px]" style="color:${INK}">${esc(s)}</span>`;
      // breached account names are masked by default; the reveal toggle shows them in full.
      const mask = (s, keep = 2) => { s = String(s || ""); if (!s) return "—"; if (s.length <= keep + 1) return "*".repeat(s.length); return s.slice(0, keep) + "*".repeat(Math.max(3, s.length - keep - 1)) + s.slice(-1); };
      const maskUser = (a) => { a = String(a || ""); const at = a.indexOf("@"); if (at < 0) return mask(a); const loc = a.slice(0, at), dom = a.slice(at); return (loc.length <= 2 ? mask(loc) : loc.slice(0, 2) + "*".repeat(Math.max(3, loc.length - 3)) + loc.slice(-1)) + dom; };
      const G = (key, cols, rows, empty, extra) => fcGrid(body, "surface." + key, cols, rows, empty, extra);
      const dateCol = (field, title, hidden) => ({ field, title, filter: "date", width: 130, hidden: !!hidden, render: (r) => `<span style="color:${GRAY}">${dshort(r[field])}</span>`, tooltip: (r) => r[field] || "" });
      const riskCol = (field, title) => ({ field, title, filter: "number", width: 110, value: (r) => r[field] || 0, render: (r) => riskPill(r[field] || 0) });
      const monoCol = (field, title, extra) => Object.assign({ field, title, filter: "text", width: 200, render: (r) => mono(r[field] || "—") }, extra || {});
      if (state.sufTab === "dom") {
        const certNote = (d) => d == null ? "" : d < 0
          ? `<span class="text-[11.5px] inline-flex items-center gap-1" style="color:#b3261e">${ph("warning-circle", "text-[12px]")}Cert expired ~${fmt(Math.max(1, Math.round(-d / 30)))} mo ago</span>`
          : d <= 30 ? `<span class="text-[11.5px] inline-flex items-center gap-1" style="color:#ea580c">${ph("warning-circle", "text-[12px]")}Cert expires in ${fmt(d)} days</span>` : "";
        const tagsCell = (a) => { a = a || []; const s = a.slice(0, 2).map((x) => `<span class="inline-flex items-center rounded-md px-1.5 py-0.5 text-[10.5px] font-medium mr-1" style="background:${HAIR2};color:${INK2}">${esc(x)}</span>`).join(""); return (s || `<span style="color:${GRAY}">—</span>`) + (a.length > 2 ? `<span class="text-[10.5px]" style="color:${GRAY}">+${a.length - 2}</span>` : ""); };
        // registration data is looked up per domain (RDAP, cached on the server); rows fill in as answers arrive
        const whois = state.sufWhois = state.sufWhois || {};
        const rows = domRows.map((x) => Object.assign({}, x, { _w: whois[baseOf(x)] }));
        const wcell = (r, k) => r._w === undefined ? `<span class="text-[12.5px]" style="color:${GRAY}">${ph("circle-notch", "text-[12px] spin")} looking up…</span>`
          : r._w && r._w[k] ? `<span class="text-[12.5px]" style="color:${INK2}">${esc(r._w[k])}</span>` : `<span style="color:${GRAY}">—</span>`;
        const grid = G("dom", [
          { field: "value", title: "Domain", filter: "text", widthGrow: 2, minWidth: 240, tooltip: (x) => `${x.value} — observed ${fmt(x.hosts || 0)}, ${fmt(x.subdomains || 0)} sub-domains`,
            render: (x) => `<button data-sufgo="${x.id}" class="font-mono text-[13px] hover:underline text-left" style="color:${INK}">${esc(x.value)}</button> <span class="text-[11.5px] font-medium" style="color:${INDIGO}">Obs: ${fmt(x.hosts || 0)}&ensp;Ins: ${fmt(x.subdomains || 0)}</span> ${certNote(x.cert_days)}` },
          { field: "tags", title: "Tags", width: 170, sortable: false, values: (x) => x.tags || [], csv: (x) => (x.tags || []).join("; "), render: (x) => tagsCell(x.tags) },
          { field: "subdomains", title: "Sub Domain", filter: "number", width: 140, value: (x) => x.subdomains || 0, render: (x) => `<button data-sufsub="${x.id}" class="hover:underline tnum" style="color:${INDIGO}">${fmt(x.subdomains || 0)}</button>` },
          { field: "cert_days", title: "Certificate days left", filter: "number", width: 150, hidden: true },
          { field: "expiry", title: "Domain Expiry", width: 160, value: (x) => (x._w && x._w.expiry) || "", render: (x) => wcell(x, "expiry") },
          { field: "registrar", title: "Registrant Details", width: 200, value: (x) => (x._w && x._w.registrar) || "", render: (x) => wcell(x, "registrar") },
        ], rows, state.sufNew ? "No domains added in the last 30 days." : "No registered-domain surfaces yet — add a domain seed to build the tree.", {
          rowClick: (x) => { state.sufSel = x.id; render(); },
          onRender: (root) => {
            root.querySelectorAll("[data-sufgo]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); state.sufSel = +b.dataset.sufgo; render(); });
            root.querySelectorAll("[data-sufsub]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); state.sufSel = +b.dataset.sufsub; state.sufTab = "sub"; render(); });
          } });
        let tm = null;
        const refill = () => { clearTimeout(tm); tm = setTimeout(() => { if (grid && body.isConnected && state.sufTab === "dom" && !document.querySelector(".et-pop")) grid.setData(domRows.map((x) => Object.assign({}, x, { _w: whois[baseOf(x)] }))); }, 250); };
        domRows.forEach(async (x) => {
          const k = baseOf(x);
          if (whois[k] !== undefined) return;
          try { const w = await api("/whois?domain=" + encodeURIComponent(k)); whois[k] = (w && w.whois) || null; }
          catch { whois[k] = null; /* offline — show the dash */ }
          refill();
        });
      } else if (state.sufTab === "sub") G("sub", [
        monoCol("host", "Sub-domain", { widthGrow: 2, minWidth: 220 }),
        { field: "ips", title: "Resolved IPs", widthGrow: 2, minWidth: 180, values: (r) => jparse(r.ips, []) || [], csv: (r) => (jparse(r.ips, []) || []).join(", "), sortValue: (r) => (jparse(r.ips, []) || []).join(", "),
          render: (r) => esc(((jparse(r.ips, []) || []).join(", ")) || "—") },
        { field: "source", title: "Source", width: 150, render: (r) => `<span style="color:${INK2}">${esc(r.source || "—")}</span>` },
        dateCol("first_seen", "First seen"), dateCol("last_seen", "Last seen"),
      ], sd.rows || [], "No sub-domains found. Passive recon runs when you add a registered-domain target.");
      else if (state.sufTab === "ips") G("ips", [
        monoCol("ip", "IP address"),
        { field: "up", title: "Hosts up", width: 110, value: (h) => (h.up ? "Up" : "Down"), render: (h) => `<span style="color:${INK2}">${h.up ? "Up" : "Down"}</span>` },
        { field: "open_ports", title: "Open ports", filter: "number", width: 120, value: (h) => h.open_ports || 0, render: (h) => `<span class="tnum" style="color:${INK2}">${fmt(h.open_ports || 0)}</span>` },
        riskCol("risk", "Risk"),
        { field: "owner", title: "Owner", width: 220, value: (h) => h.org || h.asn_holder || "", render: (h) => `<span style="color:${INK2}">${esc(h.org || h.asn_holder || "—")}</span>` },
        { field: "last_seen", title: "Last seen", filter: "date", width: 130, render: (h) => `<span style="color:${GRAY}">${rel(h.last_seen)}</span>`, tooltip: (h) => h.last_seen || "" },
      ], (hs.rows || []).filter((h) => ipset.has(h.ip) || h.ip === base), "No live addresses resolved for this surface yet.", { rowClick: (h) => asIpPanel(h.ip) });
      else if (state.sufTab === "net") G("net", [
        monoCol("netblock", "NetBlock"),
        { field: "hosts", title: "Hosts", filter: "number", width: 100, render: (r) => `<span class="tnum" style="color:${INK2}">${fmt(r.hosts || 0)}</span>` },
        { field: "ports", title: "Open ports", filter: "number", width: 120, render: (r) => `<span class="tnum" style="color:${INK2}">${fmt(r.ports || 0)}</span>` },
        riskCol("top_risk", "Top risk"),
        { field: "asn", title: "ASN", width: 120 },
        { field: "holder", title: "Holder", width: 220, value: (r) => r.asn_holder || r.org || "" },
        { field: "country", title: "Country", width: 110 },
      ], netb, "No net-blocks spanned by this surface.");
      else if (state.sufTab === "ports") G("ports", [
        monoCol("ip", "IP"),
        { field: "port", title: "Port", width: 100, render: (r) => `<span class="tnum" style="color:${INK}">${r.port}</span>` },
        { field: "proto", title: "Proto", width: 90, value: (r) => r.proto || "tcp" },
        { field: "service", title: "Service", width: 150 },
        { field: "product", title: "Product / version", filter: "text", widthGrow: 2, minWidth: 180, value: (r) => [r.product, r.version].filter(Boolean).join(" ") },
        { field: "tls", title: "TLS", width: 90, value: (r) => (r.tls ? "TLS" : ""), render: (r) => r.tls ? `<span class="pill-amber">TLS</span>` : `<span style="color:${GRAY}">—</span>` },
        riskCol("risk", "Risk"),
      ], ports, "No open ports recorded on this surface.", { rowClick: (r) => (typeof openServicePanel === "function" ? openServicePanel(r.ip, r.proto || "tcp", r.port) : asIpPanel(r.ip)) });
      else if (state.sufTab === "apps") G("apps", [
        { field: "url", title: "URL", filter: "text", widthGrow: 3, minWidth: 260, render: (r) => `<a href="${esc(r.url)}" target="_blank" rel="noopener" class="hover:underline" style="color:${INDIGO}">${esc(r.url)}</a>` },
        { field: "status", title: "Status", width: 100, render: (r) => `<span class="tnum" style="color:${INK2}">${r.status || "—"}</span>` },
        { field: "title", title: "Title", filter: "text", widthGrow: 2, minWidth: 180 },
        { field: "server", title: "Server", width: 160, render: (r) => (r.server ? techChip(r.server) : "—") },
        { field: "tech", title: "Tech", width: 220, sortable: false, values: (r) => jparse(r.tech, []) || [], csv: (r) => (jparse(r.tech, []) || []).join("; "), tooltip: (r) => (jparse(r.tech, []) || []).join(", "), render: (r) => techLine(jparse(r.tech, []) || [], 3) },
        { field: "edge", title: "WAF / CDN", width: 150, value: (r) => [r.waf, r.cdn].filter(Boolean).join(" / ") },
        { field: "tls_grade", title: "TLS grade", width: 110, render: (r) => r.tls_grade ? `<span class="flow-pill">${esc(r.tls_grade)}</span>` : "—" },
      ], webs, "No fingerprinted web applications on this surface.");
      else if (state.sufTab === "dns") G("dns", [
        monoCol("host", "Host", { widthGrow: 2, minWidth: 200 }),
        { field: "type", title: "Type", width: 100, render: (r) => `<span class="flow-pill">${esc(r.type)}</span>` },
        { field: "value", title: "Value", filter: "text", widthGrow: 3, minWidth: 220, render: (r) => `<span style="color:${INK2}">${esc(r.value)}</span>` },
        dateCol("first_seen", "First seen"), dateCol("last_seen", "Last seen"),
      ], dns.rows || [], "No DNS records resolved for this surface.");
      else if (state.sufTab === "leak") {
        const rv = !!state.sufLeakReveal, rows = lk.rows || [];
        const bar = `<div class="flex items-center gap-2 px-5 py-3 flex-wrap" style="border-bottom:1px solid ${HAIR}">
          <span class="text-[15px] font-semibold" style="color:${INK}">Leaked Credentials <span style="color:${GRAY};font-weight:400">(${fmt(rows.length)})</span></span>
          <button id="leak-reveal" class="ml-auto inline-flex items-center gap-1.5 text-[12.5px] px-3 py-1.5 rounded-md border transition-colors" style="${rv ? `border-color:${ORANGE};color:${ORANGE};background:#fdece0` : `border-color:${HAIR};color:${INK2};background:#fff`}" aria-pressed="${rv}">${ph(rv ? "eye-slash" : "eye", "text-[14px]")}Show account names</button></div>`;
        body.innerHTML = bar + `<div id="leak-table"></div>`;
        // Aether stores which account leaked where, never a password: the import path discards that column.
        // Masked names stay masked in the filter values, the search and the CSV too.
        const acct = (r) => (rv ? r.account : maskUser(r.account));
        fcGrid($("#leak-table", body), "surface.leak", [
          { field: "account", title: "Account", filter: "text", widthGrow: 2, minWidth: 220, value: acct, render: (r) => `<span class="font-mono text-[12.5px]" style="color:${INK}">${esc(acct(r))}</span>` },
          { field: "source", title: "Source", width: 200 },
          dateCol("first_seen", "Created At"),
          { field: "breach_date", title: "Last Breach Date", filter: "date", width: 150 },
        ], rows, "No leaked credentials matched to this surface.");
        $("#leak-reveal", body).onclick = () => { state.sufLeakReveal = !rv; load(); };
      }
      else G("api", [
        { field: "url", title: "Endpoint", filter: "text", widthGrow: 3, minWidth: 260, render: (r) => `<a href="${esc(r.url)}" target="_blank" rel="noopener" class="hover:underline" style="color:${INDIGO}">${esc(r.url)}</a>` },
        { field: "method", title: "Method hint", width: 120, filter: false, sortable: false, value: () => "GET", render: () => `<span class="flow-pill">GET</span>` },
        { field: "app", title: "Owning app", width: 200, value: (r) => r.title || r.server || r.ip },
        { field: "status", title: "Status", width: 100, render: (r) => `<span class="tnum" style="color:${INK2}">${r.status || "—"}</span>` },
        { field: "tech", title: "Tech", width: 220, sortable: false, values: (r) => jparse(r.tech, []) || [], csv: (r) => (jparse(r.tech, []) || []).join("; "), tooltip: (r) => (jparse(r.tech, []) || []).join(", "), render: (r) => techLine(jparse(r.tech, []) || [], 2) },
      ], apis, "No API endpoints fingerprinted on this surface.");
    };
    await load();
  }

  /* ---------------------------------------------------------------- register the views + re-deep-link guard ---------------------------------------------------------------- */
  const AI_ROUTES = ["ai", "nlquery", "anomaly", "surface"];
  Object.assign(VIEWS, { ai: aiCenter, nlquery, anomaly, surface });

  try {
    const vw = document.getElementById("view");
    if (vw && AI_ROUTES.includes(state.route) && /Page not found/.test(vw.innerHTML)) render();
  } catch (e) { /* first paint only */ }
})();
