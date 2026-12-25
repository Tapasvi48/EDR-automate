/* policies.js — the command preview blocks of Scan Policies, and the Settings page search / defaults / scan speed.
   Loads after policy.js. Backend: GET /api/easm/policies/preview, GET /api/easm/settings/catalog and
   GET / PUT /api/easm/scan-rate (easm/ui_policies.py). policy.js calls window.POLUI to draw each step's commands;
   the Settings view from app.js is wrapped (not replaced) to add search, groups, default-vs-changed marks and the
   Scan speed card (packet rates with presets). */
(function () {
  const STAGE_CMD = { passive: ["passive"], ports: ["ports"], engines: ["ports"], verify: ["verify"], nmap_mode: ["verify"],
    udp: ["udp"], katana: ["katana"], web: ["web"], screenshots: ["screenshots"], mirror: ["mirror"], identity: ["identity"], deep: ["deep"] };
  const LIMIT_NAME = { host_timeout: "per host", nmap_script_timeout: "per script", udp_host_timeout: "per host", curl_timeout: "curl", whatweb_timeout: "whatweb" };
  const secs = (v) => (v === "" || v == null ? "by mode" : `${v} s`);
  const DOC = () => window.TOOLDOC || { tools: {}, parse: () => ({ items: [] }) };

  /* ---------------------------------------------------------------- one command, as a read-only preview */
  function cmdBlock(c) {
    const isCmd = c.kind === "cmd";
    const parsed = isCmd ? DOC().parse(c.cmd) : { items: [] };
    const lim = (c.limits || []).map((l) => `<span class="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-1.5 py-0.5 text-[11px] ${l.changed ? "text-warn" : "text-fg2"}" title="${esc(l.what)} · setting ${esc(l.key)}${l.changed ? ` · default ${esc(secs(l.default))}` : ""}">${ph("timer", "text-[12px]")}${(c.limits || []).length > 1 ? `<span class="text-muted">${esc(LIMIT_NAME[l.key] || l.key.replace(/_timeout$/, ""))}</span> ` : ""}${esc(l.value === "" && l.effective ? `${l.effective} s` : secs(l.value))}${l.changed ? " · changed" : ""}</span>`).join("");
    return `<div class="rounded-lg border border-border overflow-hidden">
      <div class="px-3 py-2 flex flex-wrap items-center gap-2 bg-surface2/70 border-b border-border/70">
        <span class="text-[12.5px] font-semibold text-fg">${esc(c.tool || "")}</span>
        <span class="rounded px-1.5 py-0.5 text-[10.5px] font-medium ${isCmd ? "bg-accent/10 text-accent" : "bg-good/10 text-good"}">${isCmd ? "runs on the scanner" : "API call · no packets to the target"}</span>
        ${c.note ? `<span class="text-[11.5px] text-muted min-w-0 truncate max-w-[52ch]" title="${esc(c.note)}">${esc(c.note)}</span>` : ""}
        <span class="ml-auto flex flex-wrap items-center gap-1.5">${lim}<button type="button" data-pvcopy="${esc(c.cmd)}" class="inline-flex items-center gap-1 h-6 px-1.5 rounded text-[11.5px] text-accent hover:bg-accent/10">${ph("copy", "text-[12px]")}Copy</button></span></div>
      <pre class="cmd-pre m-0 bg-fg text-surface px-3 py-2.5 text-[11.5px] leading-relaxed whitespace-pre-wrap break-all max-h-[150px] overflow-auto">${isCmd ? '<span class="opacity-60">$ </span>' : ""}${esc(c.cmd)}</pre>
      ${parsed.items.length ? `<details class="group/a border-t border-border/60"><summary class="list-none cursor-pointer px-3 py-1.5 text-[11.5px] font-medium text-fg2 hover:bg-surface2 flex items-center gap-1.5">${ph("caret-right", "text-[11px] transition-transform group-open/a:rotate-90")}Arguments explained <span class="text-muted font-normal">(${parsed.items.length})</span></summary>
        <table data-native-filters="1" class="w-full table-fixed text-[11.5px]"><colgroup><col style="width:24%"><col style="width:30%"><col></colgroup><tbody>${parsed.items.map((x) => `<tr class="border-t border-border/50 align-top"><td class="pl-3 pr-2 py-1.5 font-mono break-all ${x.flag ? "text-accent" : "text-muted"}">${x.flag ? esc(x.flag) : "target"}</td><td class="px-2 py-1.5 font-mono break-all"><span class="block max-h-[72px] overflow-y-auto">${x.value != null ? esc(x.value) : ""}</span></td><td class="pr-3 py-1.5 text-fg2 whitespace-normal">${esc(x.meaning || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}</div>`;
  }

  function bindCopy(root) {
    root.querySelectorAll("[data-pvcopy]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); navigator.clipboard?.writeText(b.dataset.pvcopy); toast("Command copied"); });
  }

  /* ---------------------------------------------------------------- nmap modes side by side */
  function nmapModes(modes, current) {
    if (!modes || !modes.length) return "";
    const yes = (b) => b ? `<span class="text-good">${ph("check", "text-[12px]")} yes</span>` : `<span class="text-muted">no</span>`;
    const rows = [
      ["OS guess (-O)", (m) => yes(m.os_guess)],
      ["Version probes", (m) => esc(m.version)],
      ["nmap default scripts", (m) => yes(m.default_scripts)],
      ["NSE scripts in --script", (m) => esc(String(m.scripts))],
      ["--script-timeout", (m) => `<span class="font-mono">${esc(m.script_timeout)}</span>`],
      ["--host-timeout", (m) => `<span class="font-mono">${esc(m.host_timeout)}</span>`],
    ];
    const col = (m) => m.key === current ? "bg-accent/[.06]" : "";
    return `<div class="mt-7 pt-6 border-t border-border/70">
      <div class="mb-3"><h3 class="text-[13.5px] font-semibold text-fg">Nmap modes</h3><p class="text-[12.5px] text-muted mt-0.5">What changes between the three modes, read from the verification command each one builds.</p></div>
      <div class="overflow-x-auto rounded-lg border border-border"><table data-native-filters="1" class="w-full min-w-[520px] text-[12px]">
        <thead><tr class="text-left"><th class="px-3 py-2 font-medium text-muted w-[34%]"></th>${modes.map((m) => `<th class="px-3 py-2 font-semibold ${col(m)} ${m.key === current ? "text-accent" : "text-fg"}">${esc(m.label)}${m.key === current ? ` <span class="ml-1 rounded-full bg-accent/10 px-1.5 py-0.5 text-[10.5px] font-semibold text-accent">this policy</span>` : ""}</th>`).join("")}</tr></thead>
        <tbody>${rows.map(([l, f]) => `<tr class="border-t border-border/60"><td class="px-3 py-2 text-fg2">${l}</td>${modes.map((m) => `<td class="px-3 py-2 text-fg2 ${col(m)}">${f(m)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`;
  }

  /* ---------------------------------------------------------------- the commands of one stage */
  function stageCommands(commands, stageKeys, opts = {}) {
    const steps = [...new Set(stageKeys.flatMap((k) => STAGE_CMD[k] || []))];
    const blocks = steps.flatMap((s) => (commands[s] || []).map((c) => ({ ...c, step: s })));
    const head = `<div class="flex flex-wrap items-end gap-2 mb-3"><div><h3 class="text-[13.5px] font-semibold text-fg">Command preview <span class="ml-1 rounded-full bg-surface2 px-2 py-0.5 text-[11px] font-medium text-muted align-middle">preview</span></h3>
      <p class="text-[12.5px] text-muted mt-0.5">${opts.dirty ? "For the policy as edited (not saved yet). " : ""}Built by the scanner's own command builders; &lt;host&gt;, &lt;range&gt;, &lt;domain&gt; and &lt;url&gt; stand for the real targets. ${ph("timer", "text-[12px] align-[-1px]")} = the tool's time limit (Connectors page).</p></div></div>`;
    if (!blocks.length) return head + `<div class="rounded-lg border border-dashed border-border px-4 py-5 text-[12.5px] text-muted">Nothing runs in this stage with the current choices.</div>`;
    return head + `<div class="space-y-2.5">${blocks.map(cmdBlock).join("")}</div>`;
  }

  window.POLUI = { stageCommands, nmapModes, bindCopy, cmdBlock };

  /* ================================================================ Settings: search, groups, defaults vs changed */
  const show = (v) => (v === "1" ? "On" : v === "0" ? "Off" : v === "" ? "empty" : v);
  function enhanceSettings(v, cat) {
    const root = v.querySelector(".anim");
    if (!root || !cat || v.querySelector("#st-tools")) return;
    const byKey = Object.fromEntries(cat.settings.map((r) => [r.key, r]));
    const sections = [...root.querySelectorAll(":scope > .space-y-5 > section")];
    sections.forEach((s, i) => { s.id = s.id || `st-sec-${i}`; s.dataset.ssec = "1"; s.classList.add("scroll-mt-24"); });

    /* mark every existing control: its row, its key, its default */
    const ctrls = [...root.querySelectorAll("[data-set]")];
    ctrls.forEach((c) => {
      const row = c.closest(".border-b") || c.closest(".rounded-xl") || c.parentElement;
      if (!row || row.dataset.srow) return;
      const key = c.dataset.set, meta = byKey[key];
      row.dataset.srow = key;
      row.dataset.stext = (row.textContent + " " + key + " " + ((meta || {}).what || "")).toLowerCase();
      const title = row.querySelector(".text-\\[13px\\].font-medium, .text-\\[12\\.5px\\].font-medium");
      if (title && !title.querySelector("[data-skey]")) title.insertAdjacentHTML("beforeend", `<span data-skey class="ml-2 align-middle font-mono text-[10.5px] font-normal text-muted">${esc(key)}</span><span data-sdef="${esc(key)}"></span>`);
    });
    const current = (c) => (c.type === "checkbox" ? (c.checked ? "1" : "0") : c.value);
    const paintDefaults = () => {
      ctrls.forEach((c) => {
        const meta = byKey[c.dataset.set], slot = root.querySelector(`[data-sdef="${CSS.escape(c.dataset.set)}"]`);
        if (!meta || !slot) return;
        const changed = String(current(c)) !== String(meta.default);
        const row = c.closest("[data-srow]"); if (row) row.dataset.schanged = changed ? "1" : "";
        slot.innerHTML = changed ? ` <span class="ml-1.5 inline-flex items-center gap-1 rounded-full bg-warn/10 px-1.5 py-0.5 align-middle text-[10.5px] font-medium text-warn">Changed · default ${esc(show(meta.default))}</span><button type="button" data-sreset="${esc(c.dataset.set)}" class="ml-1.5 align-middle text-[11px] font-medium text-accent hover:underline">Reset</button>` : "";
      });
      root.querySelectorAll("[data-sreset]").forEach((b) => b.onclick = (e) => {
        e.preventDefault(); e.stopPropagation();
        const c = root.querySelector(`[data-set="${CSS.escape(b.dataset.sreset)}"]`), meta = byKey[b.dataset.sreset];
        if (!c || !meta) return;
        if (c.type === "checkbox") c.checked = meta.default === "1"; else c.value = meta.default;
        c.dispatchEvent(new Event("change", { bubbles: true }));
        paintDefaults(); filter();
      });
    };

    /* the reference: every setting, grouped, read-only */
    const groups = cat.groups.map((g) => {
      const rows = cat.settings.filter((r) => r.group === g);
      const nCh = rows.filter((r) => r.changed).length;
      return `<details data-sgroup class="group/g border-b border-border/60 last:border-0"><summary class="list-none cursor-pointer flex items-center gap-2 px-4 py-2.5 hover:bg-surface2/60">${ph("caret-right", "text-[12px] text-muted transition-transform group-open/g:rotate-90")}<span class="text-[13px] font-medium text-fg">${esc(g)}</span><span class="text-[11.5px] text-muted">${rows.length}</span>${nCh ? `<span class="rounded-full bg-warn/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warn">${nCh} changed</span>` : ""}</summary>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[640px] table-fixed text-[12px]"><colgroup><col style="width:30%"><col style="width:17%"><col style="width:17%"><col></colgroup>
          <thead><tr class="text-left text-[11px] text-muted"><th class="px-4 py-1.5 font-medium">Setting</th><th class="px-2 py-1.5 font-medium">Value</th><th class="px-2 py-1.5 font-medium">Default</th><th class="px-2 pr-4 py-1.5 font-medium">What it does</th></tr></thead>
          <tbody>${rows.map((r) => `<tr data-sref="${esc(r.key)}" data-stext="${esc((r.key + " " + r.what + " " + r.group).toLowerCase())}" data-schanged="${r.changed ? "1" : ""}" class="border-t border-border/50 align-top">
            <td class="px-4 py-1.5 font-mono text-[11.5px] text-fg break-all whitespace-normal">${esc(r.key)}</td>
            <td class="px-2 py-1.5 font-mono text-[11.5px] break-all whitespace-normal ${r.changed ? "text-warn font-medium" : "text-fg2"}">${r.secret ? (r.changed ? "set" : `<span class="text-muted">not set</span>`) : esc(show(r.value))}</td>
            <td class="px-2 py-1.5 font-mono text-[11.5px] text-muted break-all whitespace-normal">${r.secret ? "—" : esc(show(r.default))}</td>
            <td class="px-2 pr-4 py-1.5 text-fg2 whitespace-normal break-words">${esc(r.what || "—")}</td></tr>`).join("")}</tbody></table></div></details>`;
    }).join("");
    const ref = `<section class="card p-5 scroll-mt-24" id="st-sec-all" data-ssec="1" data-sall="1">
      <div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("list-magnifying-glass", "text-[18px]")}</span>
        <div><div class="text-[15px] font-semibold text-fg">All settings</div><div class="text-[12px] text-muted mt-0.5 leading-snug">Every stored setting with its value and default, read-only. Tools and time limits are edited on <a href="#policies" class="text-accent hover:underline">Scan Policies</a> and <a href="#connectors" class="text-accent hover:underline">Connectors</a>; credentials only show whether they are set.</div></div></div>
      <div class="rounded-xl border border-border overflow-hidden">${groups}</div></section>`;
    const danger = sections.find((s) => s.querySelector("#st-wipe"));
    if (danger) danger.insertAdjacentHTML("beforebegin", ref); else root.querySelector(":scope > .space-y-5")?.insertAdjacentHTML("beforeend", ref);

    /* the toolbar: search, changed only, jump to a group */
    const secs_ = [...root.querySelectorAll("[data-ssec]")];
    const name = (s) => (s.querySelector(".text-\\[15px\\].font-semibold") || {}).textContent || "";
    (root.firstElementChild || root).insertAdjacentHTML(root.firstElementChild ? "afterend" : "afterbegin", `<div id="st-tools" class="md:sticky md:top-[56px] z-20 -mx-1 px-1 pt-1 pb-3 mb-2 bg-bg">
      <div class="card px-3 py-2.5 flex flex-wrap items-center gap-2.5">
        <label class="relative flex-1 min-w-[220px]">${ph("magnifying-glass", "absolute left-3 top-1/2 -translate-y-1/2 text-[15px] text-muted")}
          <input id="st-q" type="search" autocomplete="off" placeholder="Search settings" aria-label="Search settings" class="w-full h-9 rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-accent"/></label>
        <label class="inline-flex items-center gap-2 h-9 px-3 rounded-lg border border-border text-[12.5px] font-medium text-fg2 cursor-pointer select-none"><input id="st-only" type="checkbox" class="accent-accent size-3.5"/>Changed only <span class="rounded-full bg-surface2 px-1.5 text-[11px] tnum text-muted" title="Settings whose saved value differs from the default">${cat.changed}</span></label>
        <nav class="flex flex-wrap gap-1" aria-label="Setting groups">${secs_.map((s) => `<a href="#settings" data-sjump="${s.id}" class="h-8 px-2.5 inline-flex items-center rounded-md text-[12px] font-medium text-fg2 hover:bg-surface2">${esc(name(s).trim())}</a>`).join("")}</nav></div>
      <div id="st-empty" class="hidden card mt-2 px-4 py-6 text-center text-[12.5px] text-muted">No setting matches.</div></div>`);
    root.querySelectorAll("[data-sjump]").forEach((a) => a.onclick = (e) => { e.preventDefault(); document.getElementById(a.dataset.sjump)?.scrollIntoView({ behavior: "smooth", block: "start" }); });

    const q = root.querySelector("#st-q"), only = root.querySelector("#st-only");
    function filter() {
      const t = q.value.trim().toLowerCase(), ch = only.checked, active = !!t || ch;
      const hit = (n) => (!t || t.split(/\s+/).every((w) => (n.dataset.stext || "").includes(w))) && (!ch || n.dataset.schanged === "1");
      let any = 0;
      secs_.forEach((s) => {
        const rows = [...s.querySelectorAll("[data-srow], [data-sref]")];
        let n = 0;
        rows.forEach((r) => { const ok = !active || hit(r); r.classList.toggle("hidden", !ok); if (ok) n++; });
        if (s.dataset.sall) s.querySelectorAll("[data-sgroup]").forEach((g) => {
          const m = g.querySelectorAll("[data-sref]:not(.hidden)").length;
          g.classList.toggle("hidden", active && !m); if (active) g.open = m > 0 && (!!t || ch); });
        const keep = !active || n > 0;
        s.classList.toggle("hidden", !keep);
        if (keep && active) any++;
      });
      root.querySelector("#st-empty").classList.toggle("hidden", !active || any > 0);
    }
    q.oninput = filter; only.onchange = filter;
    const prev = v.onchange;   // app.js's save-bar painter (property handler): keep it, add the default marks
    v.onchange = v.oninput = (e) => { if (prev) prev(e); if (!root.isConnected) return; if (e && e.target && e.target.closest && e.target.closest("#st-tools")) return; paintDefaults(); };
    paintDefaults();
  }

  /* ================================================================ Settings: Scan speed (packet budget) */
  /* scan_rate_pps (easm/ratebudget.py) is the one ceiling every scanner shares; the other rates are advanced. Read with
     GET /scan-rate, saved with PUT /settings. */
  function scanSpeedCard(v, R) {
    const root = v.querySelector(".anim > .space-y-5") || v.querySelector(".anim");
    if (!root || !R || v.querySelector("#st-speed")) return;
    const admin = typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
    const saved = () => ({ scan_rate_pps: String(R.scan_rate_pps), ...Object.fromEntries((R.advanced || []).map((a) => [a.key, String(a.value || "")])) });
    let val = saved(), adv = false;
    const host = document.createElement("section");
    host.id = "st-speed"; host.className = "card p-5 scroll-mt-24"; host.dataset.ssec = "1";
    const paint = () => {
      const rate = val.scan_rate_pps, n = +rate || 0, isPreset = (R.presets || []).some((x) => String(x.value) === rate);
      const S0 = saved(), changed = Object.keys(val).some((k) => val[k] !== S0[k]), E = R.effective || {};
      host.innerHTML = `<div class="flex items-start gap-3 mb-3"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("gauge", "text-[18px]")}</span>
          <div class="min-w-0"><div class="text-[15px] font-semibold text-fg">Scan speed</div><div class="text-[12px] text-muted mt-0.5 leading-snug">One packet budget for every scanner running at once (masscan, nmap verify, UDP). Lower it if your laptop, Wi-Fi or router struggles during a scan. A saved profile on <a href="#policies" class="text-accent hover:underline">Scan Policies</a> can sweep slower, never faster.</div></div></div>
        <div data-srow="scan_rate_pps" data-stext="scan speed packet budget rate pps scan_rate_pps masscan fast_rate rate_limit nmap min-rate router wi-fi throttle slow" class="rounded-xl border border-border px-4 py-3 space-y-2.5">
          <div class="flex flex-wrap items-center gap-1.5"><span class="text-[12.5px] font-medium text-fg2 w-[170px] shrink-0">Packet budget <span class="font-mono text-[10.5px] font-normal text-muted">scan_rate_pps</span></span>
            ${(R.presets || []).map((x) => `<button type="button" data-sp="${x.value}" ${admin ? "" : "disabled"} title="${esc(x.hint)}" class="h-8 px-2.5 rounded-md border text-[12.5px] tnum whitespace-nowrap ${String(x.value) === rate ? "border-accent/40 bg-accent/10 text-accent font-semibold" : "border-border text-fg2 hover:border-borderStrong"}">${fmt(x.value)}<span class="hidden 2xl:inline text-[11px] font-normal ${String(x.value) === rate ? "" : "text-muted"}"> · ${esc(x.hint)}</span></button>`).join("")}
            <label class="inline-flex items-center gap-1 h-8 pl-2.5 pr-1.5 rounded-md border ${!isPreset ? "border-accent/40 bg-accent/10" : "border-border"}"><span class="text-[12px] text-muted">Custom</span><input data-spc type="number" min="${R.min}" max="${R.max}" step="10" value="${isPreset ? "" : esc(rate)}" ${admin ? "" : "disabled"} class="w-[74px] bg-transparent text-right text-[12.5px] tnum outline-none"/></label>
            <span class="text-[12px] text-muted">packets / sec</span></div>
          <p class="text-[11.5px] text-muted leading-snug">Home laptop behind a consumer router: 100–500 · office or VPN: 1,000 · data centre: 3,000+. Default ${fmt(+R.default)}, lowest ${fmt(R.min)}.
            Saved now: sweeps at ${fmt(E.discovery || 0)} pps, each nmap run up to ${fmt(E.probe || 0)} pps, all together at most ${fmt(E.total || 0)} pps.${n > 1000 ? ` <span class="text-warn font-medium">Above 1,000 pps can overload a home router or Wi-Fi.</span>` : ""}</p>
          <details data-spadv class="group/spa pt-1 border-t border-border/60" ${adv ? "open" : ""}><summary class="list-none cursor-pointer inline-flex items-center gap-1.5 pt-1.5 text-[12px] font-medium text-fg2">${ph("caret-right", "text-[11px] text-muted transition-transform group-open/spa:rotate-90")}Advanced rates</summary>
            <div class="grid sm:grid-cols-2 gap-2 pt-2">${(R.advanced || []).map((a) => `<label class="flex items-center justify-between gap-3 rounded-lg border border-border px-3 py-2"><span class="min-w-0"><span class="block text-[12.5px] text-fg2">${esc(a.label)} <span class="font-mono text-[10.5px] text-muted">${esc(a.key)}</span></span><span class="block text-[11px] text-muted leading-snug">${esc(a.what)} Default ${esc(a.default)}.</span></span>
              <input data-spa="${esc(a.key)}" type="number" min="${a.min}" max="${a.max}" value="${esc(val[a.key])}" ${admin ? "" : "disabled"} class="w-[90px] h-8 shrink-0 rounded-md border border-border bg-surface px-2 text-right text-[12.5px] tnum outline-none focus:border-accent"/></label>`).join("")}</div></details>
          ${admin ? `<div class="flex items-center gap-2 pt-1"><button type="button" data-spsave ${changed ? "" : "disabled"} class="btn btn-accent h-8 px-3.5 text-[12.5px] disabled:opacity-50">Apply scan speed</button>${changed ? `<button type="button" data-sprevert class="btn btn-ghost h-8 px-3 text-[12.5px]">Revert</button>` : `<span class="text-[11.5px] text-muted">Saved: ${fmt(+R.scan_rate_pps || 0)} pps budget</span>`}</div>` : ""}</div>`;
      host.querySelectorAll("[data-sp]").forEach((b) => b.onclick = () => { val.scan_rate_pps = b.dataset.sp; paint(); });
      const c = host.querySelector("[data-spc]"); if (c) c.onchange = () => { if (c.value) val.scan_rate_pps = String(parseInt(c.value, 10)); paint(); };
      host.querySelectorAll("[data-spa]").forEach((i) => i.onchange = () => { val[i.dataset.spa] = i.value === "" ? "" : String(parseInt(i.value, 10)); paint(); });
      const ad = host.querySelector("[data-spadv]"); if (ad) ad.ontoggle = () => { adv = ad.open; };
      const rv = host.querySelector("[data-sprevert]"); if (rv) rv.onclick = () => { val = saved(); paint(); };
      const sv = host.querySelector("[data-spsave]"); if (sv) sv.onclick = async () => {
        sv.disabled = true;
        const S0 = saved(), body = Object.fromEntries(Object.entries(val).filter(([k, x]) => x !== S0[k] && x !== ""));
        try { if (Object.keys(body).length) await api("/settings", { method: "PUT", body }); R = await api("/scan-rate"); val = saved(); toast("Scan speed saved"); paint(); }
        catch (e) { toast(e.message, true); sv.disabled = false; }
      };
    };
    // stop app.js's save bar from counting these inputs (they save on their own)
    host.addEventListener("input", (e) => e.stopPropagation()); host.addEventListener("change", (e) => e.stopPropagation());
    paint();
    const first = root.querySelector(":scope > section");
    if (first) first.insertAdjacentElement("afterend", host); else root.prepend(host);
  }

  if (typeof VIEWS !== "undefined" && VIEWS.settings) {
    const original = VIEWS.settings;
    VIEWS.settings = async function (v) {
      const catP = api("/settings/catalog").catch(() => null);
      const rateP = api("/scan-rate").catch(() => null);
      await original.call(this, v);
      const [cat, rate] = await Promise.all([catP, rateP]);
      if (typeof viewStale === "function" && viewStale(v)) return;
      if (state.route !== "settings") return;
      scanSpeedCard(v, rate);
      enhanceSettings(v, cat);
    };
  }
})();
