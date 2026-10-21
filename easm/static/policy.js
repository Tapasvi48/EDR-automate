/* policy.js — Scan Console → Scan Policies (loads after recon.js).
   A matrix of pipeline steps × cadences (every day, every week, every month, a seed's first scan) with toggles, a
   plain-language summary per cadence and the defaults explained. Backend: GET / PUT /policies (easm/server.py over
   easm/policy.py); editing is admin-only, everyone else sees the matrix read-only. */
(function () {
  const sw = (on, attrs, disabled) => `<label class="relative inline-flex items-center ${disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer"} shrink-0"><input type="checkbox" ${attrs} ${on ? "checked" : ""} ${disabled ? "disabled" : ""} class="sr-only peer"/><span class="block w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] peer-focus-visible:ring-2 peer-focus-visible:ring-[#2f6bed]/40 transition-colors relative"><span class="absolute top-0.5 left-0.5 block size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></span></span></label>`;
  const sel = "h-8 rounded-lg border border-border bg-surface px-2 text-[12.5px] outline-none focus:border-borderStrong";
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const NEEDS_VERIFY = ["udp", "katana", "nuclei", "web", "mirror"];
  const hours = (m) => m % 1440 === 0 ? plural(m / 1440, "day") : m % 60 === 0 ? plural(m / 60, "hour") : plural(m, "minute");

  /* the same sentence the server builds (policy.summary), redrawn live while the matrix is edited */
  function summary(cad, p, d) {
    const top = (d.settings || {}).warm_top_ports || "1000";
    const lead = { daily: "Every day", weekly: "Every week", monthly: "Every month", first: "On a seed's first scan" }[cad];
    const parts = [];
    if (p.passive) parts.push("passive sources");
    if (p.ports === "top") parts.push(`a top-${top} port sweep (plus known ports)`);
    if (p.ports === "full") parts.push("a full 65,535-port sweep");
    if (p.verify) parts.push("nmap verification of known and new ports");
    if (p.udp) parts.push("UDP");
    if (p.katana) parts.push("katana crawl");
    if (p.nuclei) parts.push("nuclei");
    const tools = (d.steps.find((s) => s.key === "web") || {}).tools || [];
    if (p.web.length) parts.push(p.web.length === tools.length ? "the full web / TLS set" : `web / TLS (${p.web.join(", ")})`);
    if (p.mirror) parts.push("site mirror and screenshots");
    if (p.identity) parts.push("identity");
    if (p.bbot) parts.push("BBOT");
    if (p.deep === "on") parts.push("a deep scan");
    if (p.deep === "due") parts.push("a deep scan when one is due");
    const body = parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : (parts[0] || "nothing");
    return `${lead}: ${body}.`;
  }

  /* keep a policy runnable while it is edited: the server refuses the same combinations (policy.validate) */
  function settle(p, key) {
    // switching a dependent step on brings verification (and a sweep) with it; switching those off takes the
    // dependents with them
    if (NEEDS_VERIFY.includes(key) && (key === "web" ? p.web.length : p[key]) && !p.verify) p.verify = true;
    if (key === "ports" && p.ports === "off") p.verify = false;
    if (p.verify && p.ports === "off") p.ports = "top";
    if (!p.verify) NEEDS_VERIFY.forEach((k) => { p[k] = k === "web" ? [] : false; });
  }

  async function policiesView(v) {
    let d;
    try { d = await api("/policies"); } catch (e) { v.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (typeof viewStale === "function" && viewStale(v)) return;
    const canEdit = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const cads = d.cadences.map((c) => c.key);
    let work = clone(d.policies);
    const st = d.settings || {};
    const dirty = () => JSON.stringify(work) !== JSON.stringify(d.policies);

    const cell = (step, cad) => {
      const p = work[cad], dis = !canEdit;
      const data = `data-cad="${cad}" data-step="${step.key}"`;
      if (step.type === "bool") return sw(!!p[step.key], `${data} aria-label="${esc(step.label)} · ${cad}"`, dis);
      if (step.type === "ports") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Port sweep · ${cad}">${[["off", "Off"], ["top", `Top ${st.warm_top_ports || 1000}`], ["full", "Full 65,535"]].map(([k, l]) => `<option value="${k}" ${p.ports === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      if (step.type === "deep") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Deep scan · ${cad}">${[["off", "Off"], ["due", "When due"], ["on", "Every run"]].map(([k, l]) => `<option value="${k}" ${p.deep === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      // web / TLS: one switch for the group, a chip per tool
      return `<div class="flex flex-col items-center gap-1.5">${sw(p.web.length > 0, `${data} data-group="1" aria-label="Web / TLS · ${cad}"`, dis)}
        <div class="flex flex-wrap justify-center gap-1 max-w-[170px]">${step.tools.map((t) => { const on = p.web.includes(t); return `<button type="button" data-cad="${cad}" data-tool="${t}" ${dis ? "disabled" : ""} aria-pressed="${on}" class="rounded-md border px-1.5 py-0.5 text-[10.5px] font-mono transition-colors ${on ? "border-[#2f6bed]/40 bg-[#eef3fb] text-[#2f6bed]" : "border-border text-muted line-through"} ${dis ? "cursor-not-allowed" : "hover:border-borderStrong"}">${t}</button>`; }).join("")}</div></div>`;
    };
    const stepNote = (step) => {
      if (step.key === "bbot" && st.bbot_enabled !== "1") return `<div class="text-[11px] text-warn mt-1">Off in Settings, so no cadence runs it.</div>`;
      if (step.key === "bbot") return `<div class="text-[11px] text-muted mt-1">Active modules ${st.bbot_active === "1" ? "on" : "off"} (Settings).</div>`;
      if (step.key === "deep") return `<div class="text-[11px] text-muted mt-1">Engine: ${esc(st.deep_scan_engine || "off")} · "When due" = Settings' first-scan / every-14-days toggles (${st.first_scan_deep === "1" ? "first scan on" : "first scan off"}, ${st.deep_scan_biweekly === "1" ? "14-day on" : "14-day off"}).</div>`;
      return "";
    };

    function paint() {
      const sums = cads.map((c) => `<li class="flex items-start gap-2.5"><span class="mt-1.5 size-1.5 rounded-full bg-[#2f6bed] shrink-0"></span><span><span class="font-medium text-fg">${esc(summary(c, work[c], d).split(":")[0])}:</span>${esc(summary(c, work[c], d).slice(summary(c, work[c], d).indexOf(":") + 1))}</span></li>`).join("");
      const head = cads.map((c) => { const cd = d.cadences.find((x) => x.key === c); const m = (d.meta || {})[c]; return `<th class="px-3 py-3 text-center align-bottom min-w-[150px]"><div class="text-[13px] font-semibold text-fg">${esc(cd.label)}</div><div class="text-[11px] font-normal text-muted mt-0.5">${m ? `edited ${esc(dshort(m.updated_at))}${m.updated_by ? " · " + esc(m.updated_by) : ""}` : "default"}</div></th>`; }).join("");
      const rows = d.steps.map((step) => `<tr class="border-b border-border/50 last:border-0 align-top">
          <td class="pl-5 pr-3 py-3.5 min-w-[260px]"><div class="text-[13px] font-medium">${esc(step.label)}</div><div class="text-[11.5px] text-muted mt-0.5 leading-snug max-w-[340px]">${esc(step.what)}</div>${stepNote(step)}</td>
          ${cads.map((c) => `<td class="px-3 py-3.5 text-center ${JSON.stringify(work[c][step.key]) !== JSON.stringify(d.defaults[c][step.key]) ? "bg-[#fffbeb]" : ""}">${cell(step, c)}</td>`).join("")}</tr>`).join("");
      const seeds = (d.seeds || []).map((s) => `<tr class="border-b border-border/40 last:border-0"><td class="pl-5 pr-2 py-2.5 font-mono text-[12.5px]">${esc(s.value)}</td><td class="px-2 py-2.5 text-fg2">every ${hours(s.schedule_minutes)}</td><td class="px-2 pr-5 py-2.5"><span class="rounded-md bg-[#eef3fb] text-[#2f6bed] px-2 py-0.5 text-[12px] font-medium">${esc((d.cadences.find((x) => x.key === s.next_cadence) || {}).label || s.next_cadence)}</span></td></tr>`).join("");
      v.innerHTML = `<div class="space-y-4 anim">
        ${st.auto_scan_minutes === "0" ? `<div class="card px-4 py-3 flex items-start gap-2.5 text-[12.5px] border-warn/40 bg-[#fffbeb]">${ph("warning", "text-[15px] text-warn shrink-0 mt-0.5")}<span>The background scheduler is off in <a href="#settings" class="text-accent font-medium hover:underline">Settings</a>, so no scheduled scan runs and these policies have no effect until it is switched on.</span></div>` : ""}
        <section class="card p-5"><div class="flex flex-wrap items-start justify-between gap-3"><div class="flex items-start gap-3"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph("sliders-horizontal", "text-[18px]")}</span><div><div class="text-[15px] font-semibold text-[#17181c]">What each scheduled scan runs</div><div class="text-[12px] text-muted mt-0.5 leading-snug max-w-[720px]">A seed's own repeat interval decides <em>when</em> it is scanned; the tier it is in decides <em>which</em> policy runs. Manual scans are not affected: they run every step Settings switches on.</div></div></div>
          <div class="flex gap-2">${canEdit ? `<button id="pol-reset" class="btn h-9 px-3 border border-border rounded-lg text-[13px] hover:bg-surface2">Restore defaults</button><button id="pol-save" class="btn btn-accent h-9 px-4 rounded-lg text-[13px] ${dirty() ? "" : "opacity-50 pointer-events-none"}">Save policies</button>` : `<span class="text-[12px] text-muted self-center">${ph("lock-simple", "text-[13px]")} Only an admin can edit policies</span>`}</div></div>
          <ul class="mt-4 space-y-1.5 text-[13px] text-fg2 leading-snug">${sums}</ul></section>
        <section class="card overflow-hidden"><div class="overflow-x-auto"><table class="w-full min-w-[900px] text-[13px]"><thead><tr class="border-b border-border text-left"><th class="pl-5 pr-3 py-3 align-bottom text-[12px] font-medium text-muted">Pipeline step</th>${head}</tr></thead><tbody>${rows}</tbody></table></div>
          <div class="px-5 py-3 border-t border-border/60 text-[11.5px] text-muted flex items-start gap-2">${ph("info", "text-[14px] shrink-0 mt-0.5")}<span>Shaded cells differ from the default. A step runs only when the policy <em>and</em> Settings switch it on, and the tool is installed. UDP, katana, nuclei, web / TLS and the site mirror work on the services nmap verified, so they need verification on; verification needs a port sweep.</span></div></section>
        <div class="grid gap-4 lg:grid-cols-2">
          <section class="card p-5"><div class="text-[14px] font-semibold mb-3">The defaults, and why</div><dl class="space-y-3 text-[12.5px]">${d.cadences.map((c) => `<div><dt class="font-medium text-fg">${esc(c.label)}</dt><dd class="text-fg2 mt-0.5 leading-snug">${esc(c.note)}</dd></div>`).join("")}</dl></section>
          <section class="card p-5"><div class="text-[14px] font-semibold mb-1">How a due seed's policy is picked</div>
            <ol class="list-decimal pl-5 space-y-1 text-[12.5px] text-fg2 leading-snug mb-4">
              <li><b class="text-fg">First scan</b> — the seed has no completed full scan yet.</li>
              <li><b class="text-fg">Every month</b> — its last full 65,535-port sweep is older than ${esc(st.full_sweep_days || "30")} days (Settings → full sweep days).</li>
              <li><b class="text-fg">Every week</b> — no weekly-or-heavier scan in ${d.week_days || 7} days (a manual full scan counts).</li>
              <li><b class="text-fg">Every day</b> — otherwise.</li></ol>
            <div class="text-[12px] font-medium text-muted mb-1.5">Next scheduled run of each scheduled seed</div>
            <div class="rounded-xl border border-border/70 overflow-hidden"><table class="w-full text-[12.5px]"><tbody>${seeds || `<tr><td class="px-4 py-4 text-muted">No enabled seed has a repeat interval.</td></tr>`}</tbody></table></div></section>
        </div></div>`;
      bind();
    }

    function bind() {
      v.querySelectorAll("input[data-step]").forEach((inp) => inp.onchange = () => {
        const p = work[inp.dataset.cad], k = inp.dataset.step;
        if (inp.dataset.group) p.web = inp.checked ? clone((d.defaults.weekly || {}).web || []) : [];
        else p[k] = inp.checked;
        settle(p, k); paint();
      });
      v.querySelectorAll("select[data-step]").forEach((s) => s.onchange = () => { const p = work[s.dataset.cad]; p[s.dataset.step] = s.value; settle(p, s.dataset.step); paint(); });
      v.querySelectorAll("button[data-tool]").forEach((b) => b.onclick = () => {
        const p = work[b.dataset.cad], t = b.dataset.tool;
        const order = (d.steps.find((s) => s.key === "web") || {}).tools || [];
        const set = new Set(p.web); set.has(t) ? set.delete(t) : set.add(t);
        p.web = order.filter((x) => set.has(x)); settle(p, "web"); paint();
      });
      const reset = $("#pol-reset", v), save = $("#pol-save", v);
      if (reset) reset.onclick = () => { work = clone(d.defaults); paint(); toast("Defaults restored in the matrix — save to apply"); };
      if (save) save.onclick = async () => {
        save.disabled = true;
        try {
          d = await api("/policies", { method: "PUT", body: { policies: work } });
          work = clone(d.policies); paint(); toast("Scan policies saved");
        } catch (e) { toast(e.message, true); save.disabled = false; }
      };
    }
    paint();
  }

  Object.assign(VIEWS, { policies: policiesView });   // the sidebar entry lives in app.js NAV, beside Scan Console
})();
