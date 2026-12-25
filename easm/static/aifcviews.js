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

  /* a plain, dense table used inside the tab panels (FireCompass data-grid look) */
  function fcTable(cols, rows, emptyMsg) {
    if (!rows.length) return `<div class="px-5 py-12 text-center text-[13px] text-[#6b7280]">${esc(emptyMsg || "Nothing recorded for this tab yet.")}</div>`;
    return `<div class="overflow-x-auto"><table class="text-[13px] w-full"><thead><tr class="border-b" style="border-color:${HAIR}">`
      + cols.map((c, i) => `<th class="${i ? "px-2" : "pl-5 pr-2"} py-2.5 text-left font-medium text-[#6b7280] whitespace-nowrap">${esc(c)}</th>`).join("")
      + `</tr></thead><tbody>${rows.map((r) => `<tr class="border-b last:border-0" style="border-color:${HAIR2}">`
        + r.map((c, i) => `<td class="${i ? "px-2" : "pl-5 pr-2"} py-2.5 align-top">${c}</td>`).join("") + `</tr>`).join("")}</tbody></table></div>`;
  }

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
    // the exploitability-ranked queue is vulnerability prioritisation: shown only while vuln_priority_enabled is on
    const queue = pr.enabled !== false && !(window.prioOn && !prioOn());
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

      <div class="grid ${queue ? "lg:grid-cols-[minmax(0,1fr)_360px]" : ""} gap-4 items-start">
        ${queue ? `<div class="r7card overflow-hidden">
          <div class="px-5 py-4 flex items-center gap-2.5" style="border-bottom:1px solid ${HAIR}">
            <span style="color:${ORANGE}">${ph("list-checks", "text-[18px]")}</span>
            <span class="text-[15px] font-semibold" style="color:${INK}">Prioritised remediation queue</span>
            <span class="ai-badge ml-auto">${ph("sparkle", "text-[12px]")}Exploitability-weighted</span></div>
          ${(pr.rows || []).length ? `<div class="overflow-x-auto"><table class="text-[13px] w-full"><thead><tr class="border-b" style="border-color:${HAIR}">
            ${["Asset", "AI score", "Why it ranks", "Exposure"].map((c, i) => `<th class="${i ? "px-2" : "pl-5 pr-2"} py-2.5 text-left font-medium text-[#6b7280]">${c}</th>`).join("")}</tr></thead>
            <tbody>${pr.rows.map((r) => { const sc = r.score || 0, c2 = scoreColor(sc);
              return `<tr class="border-b last:border-0 hover:bg-surface2/40" style="border-color:${HAIR2}">
                <td class="pl-5 pr-2 py-3.5"><button data-aihost="${esc(r.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(r.ip)}</button>
                  <div class="text-[11.5px] mt-0.5" style="color:${GRAY}">${esc(r.hostname || r.org || "—")}</div></td>
                <td class="px-2 py-3.5"><div class="flex items-center gap-2"><span class="text-[16px] font-semibold tnum" style="color:${c2}">${sc}</span>
                  <span class="h-1.5 w-16 rounded-full overflow-hidden" style="background:${HAIR}"><span class="block h-full rounded-full" style="width:${sc}%;background:${c2}"></span></span></div></td>
                <td class="px-2 py-3.5 max-w-[360px]"><div class="flex flex-wrap gap-1">${(r.drivers || []).map((d) => chip(d)).join("")}</div></td>
                <td class="px-2 py-3.5 whitespace-nowrap"><div class="flex items-center gap-1.5 flex-wrap">${badge(r.max_severity || "info")}${r.kev ? kev() : ""}${r.risky_ports ? `<span class="flow-pill">${r.risky_ports} risky svc</span>` : ""}${r.open_ports ? `<span class="text-[11.5px]" style="color:${GRAY}">${r.open_ports} open</span>` : ""}</div></td></tr>`; }).join("")}</tbody></table></div>`
            : `<div class="px-5 py-16 flex flex-col items-center justify-center text-center gap-3.5">
              <div class="grid place-items-center w-14 h-14 rounded-2xl" style="background:#fdf1ea;color:${ORANGE}">${ph("sparkle", "text-[26px]")}</div>
              <div><div class="text-[14px] font-semibold" style="color:${INK}">No scored assets yet</div>
                <div class="text-[12.5px] mt-1 max-w-[320px]" style="color:${GRAY}">Run a scan and the ML engine will rank what to fix first.</div></div>
              <button data-aiscan class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("magnifying-glass", "text-[14px]")}Go to scan console</button></div>`}</div>` : ""}

        <div class="${queue ? "space-y-4" : "grid lg:grid-cols-2 gap-4 items-start"}">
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
    v.querySelectorAll("[data-aihost]").forEach((b) => b.onclick = () => asIpPanel(b.dataset.aihost));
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
        + fcTable(["Severity", "Finding", "Asset", "Category", "CVSS / EPSS", "Status"],
            rows.map((r) => [badge(r.severity),
              `<div class="flex items-center gap-1.5 flex-wrap">${r.kev ? kev() : ""}<span class="font-medium" style="color:${INK}">${esc(r.name)}</span>${/^CVE-/i.test(r.vuln_id) ? `<span class="font-mono text-[11px] rounded border px-1.5 py-0.5" style="border-color:${HAIR};color:${INK2}">${esc(r.vuln_id.toLowerCase())}</span>` : ""}</div>`,
              `<button data-nlhost="${esc(r.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(r.ip)}</button>${r.port ? `<span class="font-mono text-[11px]" style="color:${GRAY}">:${r.port}</span>` : ""}<div class="text-[11px]" style="color:${GRAY}">${esc(r.hostname || r.org || "")}</div>`,
              `<span class="text-[12.5px]" style="color:${INK2}">${esc(r.category || "—")}</span>`,
              `<span class="tnum text-[12.5px]" style="color:${INK2}">${r.cvss ? "CVSS " + r.cvss : "—"}${r.epss ? " · EPSS " + Math.round(r.epss * 100) + "%" : ""}</span>`,
              `<span class="state-pill" style="${r.status === "open" ? "background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf" : ""}">${esc((r.status || "open")[0].toUpperCase() + (r.status || "open").slice(1))}</span>`]),
            "No findings match that question. Try “critical”, “exposed”, “risky ports” or an IP address.");
      $("#nlout", v).querySelectorAll("[data-nlhost]").forEach((b) => b.onclick = () => asIpPanel(b.dataset.nlhost));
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
        <div class="overflow-x-auto"><table class="text-[13px] w-full"><thead><tr class="border-b" style="border-color:${HAIR}">
          ${["When", "Change", "Host", "Detail", "Severity"].map((c, i) => `<th class="${i ? "px-2" : "pl-5 pr-2"} py-2.5 text-left font-medium text-[#6b7280]">${c}</th>`).join("")}</tr></thead>
          <tbody>${(ch.rows || []).slice(0, 25).map((c) => `<tr class="border-b last:border-0" style="border-color:${HAIR2}">
            <td class="pl-5 pr-2 py-2.5 whitespace-nowrap" style="color:${INK2}">${rel(c.at)}</td>
            <td class="px-2 py-2.5"><span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none whitespace-nowrap" style="background:${HAIR2};color:${INK2}">${esc(c.kind)}</span></td>
            <td class="px-2 py-2.5"><button data-ahost="${esc(c.ip)}" class="font-mono text-[12.5px] hover:underline" style="color:${INK}">${esc(c.ip)}</button>${c.port ? `<span class="font-mono text-[11px]" style="color:${GRAY}">:${c.port}</span>` : ""}</td>
            <td class="px-2 py-2.5" style="color:${INK2}">${esc(c.detail || "")}</td>
            <td class="px-2 py-2.5">${badge(c.severity)}</td></tr>`).join("")
            || `<tr><td colspan="5" class="px-5 py-12 text-center text-[13px]" style="color:${GRAY}">No changes recorded — deviations appear here after each rescan.</td></tr>`}</tbody></table></div></div></div>`;
    const bw = SEV_ORDER.filter((s) => mix[s]);
    chart("an-sev", "bar", { labels: bw.map((s) => s[0].toUpperCase() + s.slice(1)), datasets: [{ data: bw.map((s) => mix[s]), backgroundColor: bw.map((s) => SEVC[s]), borderRadius: 4 }] }, { plugins: { legend: { display: false } } });
    v.querySelectorAll("[data-ahost]").forEach((b) => b.onclick = () => asIpPanel(b.dataset.ahost));
  }

  /* The old per-seed "Surface inventory" (#surface) is retired: it counted from the first 600 hosts, 800 ports and 400 web
     rows, so its tabs undercounted any real surface, and no page linked to it. #surface now redirects to #assets
     (ROUTE_ALIASES in app.js), whose lists count on the server. */

  /* ---------------------------------------------------------------- register the views + re-deep-link guard ---------------------------------------------------------------- */
  const AI_ROUTES = ["ai", "nlquery", "anomaly"];
  Object.assign(VIEWS, { ai: aiCenter, nlquery, anomaly });

  try {
    const vw = document.getElementById("view");
    if (vw && AI_ROUTES.includes(state.route) && /Page not found/.test(vw.innerHTML)) render();
  } catch (e) { /* first paint only */ }
})();
