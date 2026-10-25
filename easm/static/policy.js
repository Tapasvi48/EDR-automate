/* policy.js — Scan Console → Scan Policies (loads after recon.js).
   Two policies: On-demand (every "Scan now") and Weekly (the recurring scan, with its own on/off schedule switch).
   Each step can be switched per policy, and the tool steps (passive recon, discovery engine, web / TLS) per tool.
   Backend: GET / PUT /policies (easm/server.py over easm/policy.py); editing is admin-only. */
(function () {
  // knob is a sibling of the input (not nested in the track) so `peer-checked` can move it
  const sw = (on, attrs, disabled) => `<label class="relative inline-flex items-center ${disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer"} shrink-0"><input type="checkbox" ${attrs} ${on ? "checked" : ""} ${disabled ? "disabled" : ""} class="sr-only peer"/><span class="block w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] peer-focus-visible:ring-2 peer-focus-visible:ring-[#2f6bed]/40 transition-colors"></span><span class="pointer-events-none absolute left-0.5 top-0.5 size-4 rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-4"></span></label>`;
  const sel = "h-8 w-full max-w-[150px] rounded-lg border border-border bg-surface px-2 text-[12.5px] outline-none focus:border-borderStrong";
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const NEEDS_VERIFY = ["udp", "katana", "nuclei", "web", "mirror"];
  const TOOL_KEYS = ["passive", "engines", "web"];
  const hours = (m) => m % 1440 === 0 ? plural(m / 1440, "day") : m % 60 === 0 ? plural(m / 60, "hour") : plural(m, "minute");
  const GROUPS = [
    { label: "Discovery", icon: "radar", keys: ["passive", "ports", "engines", "verify", "udp"] },
    { label: "Web & application", icon: "globe", keys: ["katana", "nuclei", "web", "mirror"] },
    { label: "Enrichment & deep scan", icon: "stack", keys: ["identity", "bbot", "deep"] },
  ];
  const SHORT = { passive: "Passive", ports: "Ports", engines: "Engine", verify: "Verify", udp: "UDP", katana: "Katana",
    nuclei: "Nuclei", web: "Web/TLS", mirror: "Mirror", identity: "Identity", bbot: "BBOT", deep: "Deep" };
  const ICON = { ondemand: "lightning", weekly: "calendar-check" };

  const isOn = (p, k) => TOOL_KEYS.includes(k) ? p[k].length > 0 : k === "ports" || k === "deep" ? p[k] !== "off" : !!p[k];

  /* keep a policy runnable while it is edited: the server refuses the same combinations (policy.validate) */
  function settle(p, key, byKey) {
    if (NEEDS_VERIFY.includes(key) && isOn(p, key) && !p.verify) p.verify = true;
    if (key === "engines" && !p.engines.length) p.ports = "off";
    if (key === "ports" && p.ports === "off") p.verify = false;
    if (p.verify && p.ports === "off") p.ports = "top";
    if (p.ports !== "off" && !p.engines.length) p.engines = ["masscan"];
    if (!p.verify) NEEDS_VERIFY.forEach((k) => { p[k] = k === "web" ? [] : false; });
    // a policy that runs neither a sweep nor a passive source is refused by the server, so keep one
    if (p.ports === "off" && !p.passive.length && byKey) p.passive = (byKey.passive || { tools: [] }).tools.slice(0, 2);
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
    const changed = (cad, key) => JSON.stringify(work[cad][key]) !== JSON.stringify(d.defaults[cad][key]);
    const byKey = Object.fromEntries(d.steps.map((s) => [s.key, s]));
    const stepKeys = d.steps.map((s) => s.key);
    const toolLabel = (step, t) => (step.tool_labels || {})[t] || t;

    const cell = (step, cad) => {
      const p = work[cad], dis = !canEdit;
      const data = `data-cad="${cad}" data-step="${step.key}"`;
      if (step.type === "bool") return sw(!!p[step.key], `${data} aria-label="${esc(step.label)} · ${cad}"`, dis);
      if (step.type === "ports") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Port sweep · ${cad}">${[["off", "Off"], ["top", `Top ${st.warm_top_ports || 1000} ports`], ["auto", "Auto · top, full when due"], ["full", "Full 65,535 (live hosts)"]].map(([k, l]) => `<option value="${k}" ${p.ports === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      if (step.type === "deep") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Deep scan · ${cad}">${[["off", "Off"], ["due", "When due"], ["on", "Every run"]].map(([k, l]) => `<option value="${k}" ${p.deep === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      // a tool step: one switch for the group, a chip per tool
      const list = p[step.key];
      return `<div class="flex flex-col items-center gap-1.5">${sw(list.length > 0, `${data} data-group="1" aria-label="${esc(step.label)} · ${cad}"`, dis)}
        <div class="flex flex-wrap justify-center gap-1 max-w-[240px]">${step.tools.map((t) => { const on = list.includes(t); return `<button type="button" data-cad="${cad}" data-tstep="${step.key}" data-tool="${t}" ${dis ? "disabled" : ""} aria-pressed="${on}" class="rounded-md border px-1.5 py-0.5 text-[10.5px] font-mono transition-colors ${on ? "border-[#2f6bed]/40 bg-[#eef3fb] text-[#2f6bed]" : "border-border text-muted line-through"} ${dis ? "cursor-not-allowed" : "hover:border-borderStrong"}">${esc(toolLabel(step, t))}</button>`; }).join("")}</div></div>`;
    };
    const stepNote = (step) => {
      if (step.key === "bbot" && st.bbot_enabled !== "1") return `<span class="inline-flex items-center gap-1 mt-1.5 rounded-md bg-[#fff7e6] text-[#9a6200] px-1.5 py-0.5 text-[10.5px] font-medium">${ph("power", "text-[11px]")}Off in Settings — no policy runs it</span>`;
      if (step.key === "ports") return `<div class="text-[11px] text-muted mt-1">Discovery rate: <b class="font-medium text-fg2">${esc(st.fast_rate || "3000")} packets/s</b> (Settings).</div>`;
      if (step.key === "deep") return `<div class="text-[11px] text-muted mt-1">Engine: <b class="font-medium text-fg2">${esc(st.deep_scan_engine || "off")}</b> · "When due" follows Settings (first scan ${st.first_scan_deep === "1" ? "on" : "off"}, every 14 days ${st.deep_scan_biweekly === "1" ? "on" : "off"}).</div>`;
      return "";
    };

    /* one card per policy: steps on, sweep, engine, deep — and the weekly schedule switch */
    const policyCard = (c) => {
      const cd = d.cadences.find((x) => x.key === c), m = (d.meta || {})[c], p = work[c];
      const on = stepKeys.filter((k) => isOn(p, k));
      const edited = stepKeys.some((k) => changed(c, k));
      const sweep = p.ports === "full" ? "Full 65,535 (live hosts)" : p.ports === "auto" ? `Auto · top ${st.warm_top_ports || 1000}, full when due` : p.ports === "top" ? `Top ${st.warm_top_ports || 1000}` : "None";
      const deep = { off: "Off", due: "When due", on: "Every run" }[p.deep] || p.deep;
      const sched = c === "weekly"
        ? `<div class="flex items-center justify-between gap-3 rounded-lg border ${d.weekly_enabled ? "border-[#cfe0fb] bg-[#f5f9ff]" : "border-border bg-surface2/60"} px-3 py-2.5">
             <div><div class="text-[12.5px] font-medium text-fg">${d.weekly_enabled ? "Runs every week" : "Weekly schedule is off"}</div>
               <div class="text-[11px] text-muted mt-0.5">Every enabled seed, 7 days after its last scan.</div></div>
             ${sw(!!d.weekly_enabled, `id="pol-weekly" aria-label="Run the weekly scan"`, !canEdit)}</div>`
        : `<div class="rounded-lg border border-border bg-surface2/60 px-3 py-2.5 text-[11.5px] text-muted">Used by <b class="text-fg2 font-medium">Scan now</b>, the Scan Console and every newly added seed.</div>`;
      return `<div class="rounded-xl border ${edited ? "border-[#f3d48a]" : "border-border"} bg-surface p-4 flex flex-col gap-3">
        <div class="flex items-start justify-between gap-2">
          <div class="flex items-start gap-2.5"><span class="size-8 rounded-lg grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph(ICON[c] || "sliders-horizontal", "text-[16px]")}</span>
            <div><div class="text-[14px] font-semibold text-fg">${esc(cd.label)}</div>
              <div class="text-[11px] text-muted mt-0.5">${m ? `edited ${esc(dshort(m.updated_at))}${m.updated_by ? " · " + esc(m.updated_by) : ""}` : "default policy"}</div></div></div>
          ${edited ? `<span class="rounded-md bg-[#fff7e6] text-[#9a6200] px-1.5 py-0.5 text-[10.5px] font-semibold">Custom</span>` : ""}
        </div>
        <div class="text-[12px] text-fg2 leading-snug">${esc(cd.note)}</div>
        <div class="flex items-baseline gap-1.5"><span class="text-[24px] font-bold leading-none tabular-nums text-fg">${on.length}</span><span class="text-[12px] text-muted">of ${stepKeys.length} steps on</span></div>
        <div class="h-1.5 rounded-full bg-[#e6ecf5] overflow-hidden"><span class="block h-full rounded-full bg-[#2f6bed]" style="width:${Math.round(100 * on.length / Math.max(1, stepKeys.length))}%"></span></div>
        <div class="flex flex-wrap gap-1">${stepKeys.map((k) => `<span class="rounded px-1.5 py-0.5 text-[10.5px] font-medium ${isOn(p, k) ? "bg-[#eef3fb] text-[#2f6bed]" : "bg-surface2 text-muted line-through"}">${SHORT[k] || k}</span>`).join("")}</div>
        <dl class="grid grid-cols-3 gap-2 text-[11.5px] border-t border-border/60 pt-2.5">
          <div><dt class="text-muted">Port sweep</dt><dd class="font-medium text-fg">${sweep}</dd></div>
          <div><dt class="text-muted">Engine</dt><dd class="font-medium text-fg">${esc(p.ports === "off" ? "—" : (p.engines.join(" + ") || "—"))}</dd></div>
          <div><dt class="text-muted">Deep scan</dt><dd class="font-medium text-fg">${esc(deep)}</dd></div></dl>
        ${sched}
      </div>`;
    };

    function paint() {
      const head = cads.map((c) => { const cd = d.cadences.find((x) => x.key === c); const ed = stepKeys.some((k) => changed(c, k)); return `<th class="px-3 py-3 text-center align-bottom min-w-[220px]"><div class="inline-flex items-center gap-1.5 text-[13px] font-semibold text-fg">${ph(ICON[c] || "sliders-horizontal", "text-[14px] text-[#2f6bed]")}${esc(cd.label)}</div><div><span class="inline-block mt-1 rounded px-1.5 py-0.5 text-[10px] font-medium ${ed ? "bg-[#fff7e6] text-[#9a6200]" : "bg-surface2 text-muted"}">${ed ? "custom" : "default"}</span></div></th>`; }).join("");
      const grouped = GROUPS.map((g) => ({ ...g, steps: g.keys.map((k) => byKey[k]).filter(Boolean) }));
      const rest = d.steps.filter((s) => !GROUPS.some((g) => g.keys.includes(s.key)));
      if (rest.length) grouped.push({ label: "Other", icon: "dots-three", steps: rest });
      const rows = grouped.filter((g) => g.steps.length).map((g) => `
        <tr class="bg-surface2/70"><td colspan="${cads.length + 1}" class="pl-5 pr-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-muted">${ph(g.icon, "text-[13px] mr-1 align-[-2px]")}${esc(g.label)}</td></tr>
        ${g.steps.map((step) => `<tr class="group border-b border-border/50 align-middle hover:bg-[#f7f9fc]">
          <td class="pl-5 pr-3 py-3 min-w-[260px] sticky left-0 bg-surface group-hover:bg-[#f7f9fc] z-[1]"><div class="text-[13px] font-medium text-fg">${esc(step.label)}</div><div class="text-[11.5px] text-muted mt-0.5 leading-snug max-w-[340px]">${esc(step.what)}</div>${stepNote(step)}</td>
          ${cads.map((c) => `<td class="px-3 py-3 text-center relative ${changed(c, step.key) ? "bg-[#fffbeb]" : ""}">${changed(c, step.key) ? `<span class="absolute top-2 right-2 size-1.5 rounded-full bg-[#e8a317]" title="Differs from the default"></span>` : ""}${cell(step, c)}</td>`).join("")}</tr>`).join("")}`).join("");
      const now = Date.now();
      // the scheduler keys "due" on the last scan ATTEMPT, not the last one that finished: a seed whose scan failed
      // before stamping last_scan_at is not due again on the next tick
      const nextRun = (s) => {
        const mins = s.schedule_minutes || (d.weekly_enabled ? 7 * 1440 : 0);
        if (!mins) return `<span class="text-muted">not scheduled</span>`;
        const last = [s.last_scan_at, s.last_attempt].filter(Boolean).sort().pop();
        if (!last) return `<span class="font-medium text-fg">next scheduler tick</span>`;
        const due = new Date(last).getTime() + mins * 60000;
        return due <= now ? `<span class="font-medium text-fg">due now</span>` : `<span class="text-fg2">${esc(dshort(new Date(due).toISOString()))}</span>`;
      };
      const seeds = (d.seeds || []).map((s) => `<tr class="border-b border-border/40 last:border-0"><td class="pl-4 pr-2 py-2.5 font-mono text-[12.5px]">${esc(s.value)}</td><td class="px-2 py-2.5 text-fg2">${s.schedule_minutes ? "own: every " + hours(s.schedule_minutes) : d.weekly_enabled ? "weekly" : "—"}</td><td class="px-2 pr-4 py-2.5 text-right">${nextRun(s)}</td></tr>`).join("");
      v.innerHTML = `<div class="space-y-5 anim">
        <section class="card p-5">
          <div class="flex flex-wrap items-start justify-between gap-3">
            <div class="flex items-start gap-3"><span class="size-10 rounded-xl grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph("sliders-horizontal", "text-[19px]")}</span>
              <div><div class="text-[15px] font-semibold text-fg">Scan policies</div>
                <div class="text-[12px] text-muted mt-0.5 leading-snug max-w-[640px]">Choose exactly which tools run in a <b class="font-medium text-fg2">Scan now</b> and in the <b class="font-medium text-fg2">weekly</b> scan. A tool also needs to be on in Settings and installed.</div></div></div>
            <div class="flex items-center gap-2">${canEdit ? `${dirty() ? `<span class="text-[12px] font-medium text-[#9a6200] mr-1">Unsaved changes</span>` : ""}<button id="pol-reset" class="btn h-9 px-3 border border-border rounded-lg text-[13px] hover:bg-surface2">Restore defaults</button><button id="pol-save" class="btn btn-accent h-9 px-4 rounded-lg text-[13px] ${dirty() ? "" : "opacity-50 pointer-events-none"}">Save policies</button>` : `<span class="text-[12px] text-muted">${ph("lock-simple", "text-[13px]")} Only an admin can edit policies</span>`}</div>
          </div>
          <div class="mt-4 grid gap-3 md:grid-cols-2">${cads.map(policyCard).join("")}</div>
        </section>
        <section class="card overflow-hidden">
          <div class="px-5 pt-4 pb-3 border-b border-border/60">
            <div class="text-[14px] font-semibold text-fg">Tools by stage</div><div class="text-[11.5px] text-muted mt-0.5">Switch a stage on or off per policy, or pick individual tools. <span class="inline-flex items-center gap-1"><span class="size-1.5 rounded-full bg-[#e8a317]"></span>differs from default</span></div>
          </div>
          <div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[760px] text-[13px]"><thead><tr class="border-b border-border text-left"><th class="pl-5 pr-3 py-3 align-bottom text-[11px] font-semibold uppercase tracking-wider text-muted sticky left-0 bg-surface z-[2]">Stage</th>${head}</tr></thead><tbody>${rows}</tbody></table></div>
          <div class="px-5 py-3 border-t border-border/60 text-[11.5px] text-muted flex items-start gap-2">${ph("info", "text-[14px] shrink-0 mt-0.5")}<span>UDP, katana, nuclei, web / TLS and the site mirror work on the services nmap verified, so they need verification on; verification needs a port sweep, and a port sweep needs a discovery engine.</span></div>
        </section>
        <details class="card group/sum"><summary class="px-5 py-3.5 cursor-pointer list-none flex items-center justify-between text-[13.5px] font-semibold text-fg">In plain words${ph("caret-down", "text-[14px] text-muted transition-transform group-open/sum:rotate-180")}</summary>
          <ul class="px-5 pb-4 space-y-1.5 text-[12.5px] text-fg2 leading-snug">${cads.map((c) => { const s = (d.summaries || {})[c] || ""; const i = s.indexOf(":"); return `<li class="flex items-start gap-2.5"><span class="mt-1.5 size-1.5 rounded-full bg-[#2f6bed] shrink-0"></span><span><span class="font-medium text-fg">${esc(s.slice(0, i))}:</span>${esc(s.slice(i + 1))}</span></li>`; }).join("")}</ul></details>
        <section class="card p-5"><div class="flex items-center justify-between gap-3 mb-3"><div class="text-[14px] font-semibold">Recurring schedule</div><span class="text-[11.5px] text-muted">${d.weekly_enabled ? "Weekly scan on" : "Weekly scan off — seeds run only on Scan now or their own interval"}</span></div>
          <div class="rounded-xl border border-border/70 overflow-hidden"><table data-native-filters="1" class="w-full text-[12.5px]"><thead><tr class="border-b border-border/60 text-left text-[11px] uppercase tracking-wider text-muted"><th class="pl-4 py-2 font-semibold">Seed</th><th class="px-2 py-2 font-semibold">Repeats</th><th class="px-2 pr-4 py-2 text-right font-semibold">Next run</th></tr></thead><tbody>${seeds || `<tr><td colspan="3" class="px-4 py-4 text-muted">No enabled seeds.</td></tr>`}</tbody></table></div></section>
      </div>`;
      bind();
    }

    function bind() {
      v.querySelectorAll("input[data-step]").forEach((inp) => inp.onchange = () => {
        const p = work[inp.dataset.cad], k = inp.dataset.step;
        if (inp.dataset.group) {
          const dflt = (d.defaults[inp.dataset.cad] || {})[k] || [];
          p[k] = inp.checked ? clone(dflt.length ? dflt : byKey[k].tools.slice(0, 1)) : [];
        } else p[k] = inp.checked;
        settle(p, k, byKey); paint();
      });
      v.querySelectorAll("select[data-step]").forEach((s) => s.onchange = () => { const p = work[s.dataset.cad]; p[s.dataset.step] = s.value; settle(p, s.dataset.step, byKey); paint(); });
      v.querySelectorAll("button[data-tool]").forEach((b) => b.onclick = () => {
        const p = work[b.dataset.cad], k = b.dataset.tstep, t = b.dataset.tool;
        const order = byKey[k].tools;
        const set = new Set(p[k]); set.has(t) ? set.delete(t) : set.add(t);
        p[k] = order.filter((x) => set.has(x)); settle(p, k, byKey); paint();
      });
      const wk = $("#pol-weekly", v);
      if (wk) wk.onchange = async () => {
        try { d = { ...(await api("/policies", { method: "PUT", body: { weekly_enabled: wk.checked } })) }; work = dirty() ? work : clone(d.policies); paint(); toast(wk.checked ? "Weekly scan switched on" : "Weekly scan switched off"); }
        catch (e) { toast(e.message, true); wk.checked = !wk.checked; }
      };
      const reset = $("#pol-reset", v), save = $("#pol-save", v);
      if (reset) reset.onclick = () => { work = clone(d.defaults); paint(); toast("Defaults restored — save to apply"); };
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
