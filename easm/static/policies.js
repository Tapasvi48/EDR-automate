/* policies.js — Scan Policies profile comparison + command preview, and the Settings page search / defaults.
   Loads after policy.js. Backend: GET /api/easm/policies/preview and GET /api/easm/settings/catalog
   (easm/ui_policies.py, read-only). policy.js calls window.POLUI to draw the comparison and each stage's commands;
   the Settings view from app.js is wrapped (not replaced) to add search, groups and default-vs-changed marks. */
(function () {
  const STAGE_CMD = { passive: ["passive"], ports: ["ports"], engines: ["ports"], verify: ["verify"], nmap_mode: ["verify"],
    udp: ["udp"], katana: ["katana"], web: ["web"], screenshots: ["screenshots"], mirror: ["mirror"], identity: ["identity"], deep: ["deep"] };
  const STAGE_LABEL = { passive: "Passive recon", ports: "Port discovery", verify: "Nmap verification", udp: "UDP services",
    katana: "Crawl (hakrawler)", web: "Web / TLS", screenshots: "Landing-page screenshots", mirror: "Site mirror", identity: "Ownership", deep: "Deep scan" };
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

  /* ---------------------------------------------------------------- Basic / Standard / Complete side by side */
  function compareCard(pv, ctx) {
    if (!pv || !pv.profiles) return "";
    const P = pv.profiles;
    const now = ctx.now;
    const hl = (p) => p.key === now ? "bg-accent/[.05]" : "";
    const head = (p) => {
      const isCur = p.key === now;
      return `<th scope="col" class="px-4 pt-4 pb-3 align-top text-left font-normal ${hl(p)} ${isCur ? "border-t-2 border-accent" : "border-t-2 border-transparent"}">
        <div class="flex flex-wrap items-center gap-2"><span class="text-[15px] font-semibold text-fg">${esc(p.label)}</span>
          ${isCur ? `<span class="inline-flex items-center gap-1 rounded-full bg-accent px-2 py-0.5 text-[10.5px] font-semibold text-white">${ph("check", "text-[11px]")}Current</span>` : ""}</div>
        <div class="text-[12px] text-muted mt-0.5">${esc(p.speed)}${p.designed_for ? ` · made for ${esc(p.designed_for)}` : ""}</div>
        <div class="mt-3 flex flex-wrap gap-1.5">
          ${isCur ? `<span class="inline-flex items-center h-8 px-3 rounded-lg bg-surface2 text-[12.5px] font-medium text-muted">In use</span>`
            : ctx.canEdit ? `<button type="button" data-switchprofile="${esc(p.key)}" class="btn btn-accent h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5" title="Save the ${esc(p.label)} profile to the ${esc(ctx.curLabel)}">${ph("arrows-left-right", "text-[13px]")}Use ${esc(p.label)}</button>`
            : ""}
          <button type="button" data-pvprofile="${esc(p.key)}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5 border border-border" title="Every command this profile runs">${ph("terminal-window", "text-[14px]")}Commands</button></div></th>`;
    };
    const cell = (p, st) => {
      const c = (p.cells || {})[st.key] || { on: false, text: "Off" };
      const count = c.of ? `<span class="ml-1 rounded bg-surface2 px-1 text-[10.5px] text-muted tnum">${c.n}/${c.of}</span>` : "";
      return `<td class="px-4 py-2.5 align-top ${hl(p)}"><div class="flex items-start gap-1.5">${c.on ? ph("check-circle-fill", "text-[14px] text-good mt-px shrink-0") : ph("minus-circle", "text-[14px] text-muted/60 mt-px shrink-0")}
        <span class="min-w-0 break-words whitespace-normal ${c.on ? "text-fg2" : "text-muted"}">${esc(c.text)}${c.on ? count : ""}</span></div></td>`;
    };
    const extra = [
      ["Time for ~1,000 IPs", (p) => `<span class="text-muted italic" title="${esc(pv.timing_note || "")}">${esc(p.time_1000_ips)}</span>`],
    ];
    const custom = now === "custom";
    /* phones: one collapsible block per profile, the current one open */
    const mobileProfile = (p) => {
      const isCur = p.key === now;
      const rows = (pv.stages || []).map((st) => { const c = (p.cells || {})[st.key] || { on: false, text: "Off" };
        return `<div class="flex items-start gap-3 py-2 border-t border-border/50"><span class="w-[118px] shrink-0 text-[12px] font-medium text-fg2">${esc(st.label)}</span><span class="min-w-0 flex-1 flex items-start gap-1.5 text-[12px] ${c.on ? "text-fg2" : "text-muted"}">${c.on ? ph("check-circle-fill", "text-[13px] text-good mt-px shrink-0") : ph("minus-circle", "text-[13px] text-muted/60 mt-px shrink-0")}<span class="min-w-0 break-words">${esc(c.text)}</span></span></div>`; }).join("");
      return `<details class="group/p px-4 py-3 ${isCur ? "bg-accent/[.04]" : ""}" ${isCur ? "open" : ""}><summary class="list-none cursor-pointer flex items-center gap-2">
          ${ph("caret-right", "text-[12px] text-muted transition-transform group-open/p:rotate-90")}<span class="text-[14px] font-semibold text-fg">${esc(p.label)}</span>
          ${isCur ? `<span class="rounded-full bg-accent px-2 py-0.5 text-[10.5px] font-semibold text-white">Current</span>` : ""}<span class="ml-auto text-[11.5px] text-muted truncate">${esc(p.speed)}</span></summary>
        <div class="mt-2">${p.designed_for ? `<div class="text-[12px] text-muted mb-2">Made for ${esc(p.designed_for)}</div>` : ""}${rows}
          <div class="flex items-start gap-3 py-2 border-t border-border/50"><span class="w-[118px] shrink-0 text-[12px] font-medium text-fg2">Time for ~1,000 IPs</span><span class="text-[12px] italic text-muted">${esc(p.time_1000_ips)}</span></div>
          <div class="flex flex-wrap gap-2 pt-2">${!isCur && ctx.canEdit ? `<button type="button" data-switchprofile="${esc(p.key)}" class="btn btn-accent h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("arrows-left-right", "text-[13px]")}Use ${esc(p.label)}</button>` : ""}
            <button type="button" data-pvprofile="${esc(p.key)}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5 border border-border">${ph("terminal-window", "text-[14px]")}Commands</button></div></div></details>`;
    };
    return `<section class="card overflow-hidden" id="pol-compare">
      <div class="px-5 py-4 flex flex-wrap items-start gap-3 border-b border-border">
        <div class="min-w-0 flex-1 basis-[300px]"><h2 class="text-[14.5px] font-semibold text-fg">Scan profiles</h2>
          <p class="text-[12.5px] text-muted mt-0.5">${custom ? `The ${esc(ctx.curLabel)} matches no profile (edited by hand). ` : ""}Stage by stage, what each profile runs. “Use” saves that profile to the ${esc(ctx.curLabel)}.</p></div>
        <span class="inline-flex items-center gap-1.5 text-[11.5px] text-muted">${ph("info", "text-[13px]")}Scan times for ~1,000 IPs are not measured, so none is shown</span></div>
      <div class="md:hidden divide-y divide-border">${P.map((p) => mobileProfile(p)).join("")}</div>
      <div class="hidden md:block overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[820px] table-fixed text-[12.5px]">
        <colgroup><col style="width:190px">${P.map(() => "<col>").join("")}</colgroup>
        <thead><tr><th class="px-4 pt-4 pb-3 text-left align-bottom text-[11px] font-semibold uppercase tracking-[.06em] text-muted border-t-2 border-transparent">Stage</th>${P.map(head).join("")}</tr></thead>
        <tbody>${(pv.stages || []).map((st) => `<tr class="border-t border-border/60"><th scope="row" class="px-4 py-2.5 text-left align-top font-medium text-fg2">${esc(st.label)}</th>${P.map((p) => cell(p, st)).join("")}</tr>`).join("")}
          ${extra.map(([l, f]) => `<tr class="border-t border-border/60"><th scope="row" class="px-4 py-2.5 text-left align-top font-medium text-fg2">${l}</th>${P.map((p) => `<td class="px-4 py-2.5 ${hl(p)}">${f(p)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></section>`;
  }

  /* ---------------------------------------------------------------- every command of one profile, in a drawer */
  function openProfileCommands(prof, pv) {
    document.querySelectorAll(".pol-cmd-drawer").forEach((e) => e.remove());
    const order = ["passive", "ports", "verify", "udp", "katana", "web", "screenshots", "mirror", "identity", "deep"];
    const sections = order.filter((s) => (prof.commands[s] || []).length).map((s) => `<section><h3 class="text-[12.5px] font-semibold text-fg mb-2">${esc(STAGE_LABEL[s] || s)}</h3><div class="space-y-2">${prof.commands[s].map(cmdBlock).join("")}</div></section>`).join("");
    const lims = (pv.time_limits || []);
    const dr = document.createElement("div");
    dr.className = "pol-cmd-drawer fixed inset-0 z-[80] flex justify-end";
    dr.innerHTML = `<div data-x class="absolute inset-0 bg-black/30"></div>
      <aside class="relative h-full w-full max-w-[860px] bg-surface shadow-2xl overflow-y-auto" role="dialog" aria-label="${esc(prof.label)} profile commands">
        <div class="sticky top-0 z-[1] bg-surface border-b border-border px-5 py-4 flex items-start gap-3">
          <span class="size-10 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("terminal-window", "text-[20px]")}</span>
          <div class="flex-1 min-w-0"><div class="text-[16px] font-semibold text-fg">${esc(prof.label)} profile <span class="ml-1 rounded-full bg-surface2 px-2 py-0.5 text-[11px] font-medium text-muted align-middle">preview</span></div>
            <div class="text-[12px] text-fg2 mt-0.5">${esc(prof.port_range)}${prof.nmap_mode ? ` · nmap ${esc(prof.nmap_mode)} mode` : ""}</div></div>
          <button type="button" data-x class="size-8 grid place-items-center rounded-lg hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
        <div class="p-5 space-y-6">
          <p class="text-[12px] text-muted">${Object.entries(pv.placeholders || {}).map(([k, v]) => `<span class="font-mono text-fg2">${esc(k)}</span> ${esc(v)}`).join(" · ")}</p>
          ${sections}
          ${nmapModes(pv.nmap_modes, prof.nmap_mode)}
          <section class="pt-2"><h3 class="text-[12.5px] font-semibold text-fg mb-2">Per-tool time limits</h3>
            <div class="overflow-x-auto rounded-lg border border-border"><table data-native-filters="1" class="w-full text-[12px]"><thead><tr class="text-left text-muted"><th class="px-3 py-2 font-medium">Tool</th><th class="px-3 py-2 font-medium">Limit</th><th class="px-3 py-2 font-medium">Setting</th><th class="px-3 py-2 font-medium">What it bounds</th></tr></thead>
              <tbody>${lims.map((l) => `<tr class="border-t border-border/60"><td class="px-3 py-1.5 text-fg">${esc(l.tool)}</td><td class="px-3 py-1.5 tnum ${l.changed ? "text-warn font-medium" : "text-fg2"}">${esc(secs(l.value))}${l.changed ? ` <span class="text-muted font-normal">(default ${esc(secs(l.default))})</span>` : ""}</td><td class="px-3 py-1.5 font-mono text-[11px] text-muted">${esc(l.key)}</td><td class="px-3 py-1.5 text-fg2 whitespace-normal">${esc(l.what)}</td></tr>`).join("")}</tbody></table></div>
            <p class="text-[11.5px] text-muted mt-2">Edited on the <a href="#connectors" class="text-accent hover:underline">Connectors</a> page.</p></section></div></aside>`;
    document.body.appendChild(dr);
    const close = () => { dr.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    dr.querySelectorAll("[data-x]").forEach((x) => x.onclick = close);
    document.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", close, { once: true });
    bindCopy(dr);
  }

  window.POLUI = { compareCard, stageCommands, nmapModes, openProfileCommands, bindCopy, cmdBlock };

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

    /* the reference: every setting with its group, value and default, read-only, on the shared table */
    const valText = (r) => (r.secret ? (r.changed ? "set" : "not set") : show(r.value));
    const ref = `<section class="card p-5 scroll-mt-24" id="st-sec-all" data-ssec="1" data-sall="1">
      <div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("list-magnifying-glass", "text-[18px]")}</span>
        <div><div class="text-[15px] font-semibold text-fg">All settings</div><div class="text-[12px] text-muted mt-0.5 leading-snug">Every stored setting with its value and default, read-only. Tools and time limits are edited on <a href="#policies" class="text-accent hover:underline">Scan Policies</a> and <a href="#connectors" class="text-accent hover:underline">Connectors</a>; credentials only show whether they are set.</div></div></div>
      <div class="rounded-xl border border-border overflow-hidden"><div id="st-ref-table"></div></div></section>`;
    const danger = sections.find((s) => s.querySelector("#st-wipe"));
    if (danger) danger.insertAdjacentHTML("beforebegin", ref); else root.querySelector(":scope > .space-y-5")?.insertAdjacentHTML("beforeend", ref);
    const refTable = root.querySelector("#st-ref-table") ? easmTable(root.querySelector("#st-ref-table"), {
      key: "settings.all", data: cat.settings, exportName: "settings", search: false, maxHeight: "560px", empty: "No setting matches.",
      // a chip removed on the table (search or "Changed") clears the page's own search box / "Changed only" too
      onChange: (st) => { const q_ = root.querySelector("#st-q"), o_ = root.querySelector("#st-only"); if (!q_ || !o_) return;
        let moved = false;
        if (!st.q && q_.value.trim()) { q_.value = ""; moved = true; }
        if (o_.checked && !(st.filters.changed && st.filters.changed.values && st.filters.changed.values.length)) { o_.checked = false; moved = true; }
        if (moved) q_.dispatchEvent(new Event("input")); },
      searchText: (r) => `${r.key} ${r.what || ""} ${r.group}`,
      columns: [
        { field: "group", title: "Group", width: 170 },
        { field: "key", title: "Setting", filter: "text", width: 240, render: (r) => `<span class="font-mono text-[11.5px] text-fg">${esc(r.key)}</span>` },
        { field: "value", title: "Value", filter: "text", width: 170, value: valText,
          render: (r) => `<span class="font-mono text-[11.5px] ${r.changed ? "text-warn font-medium" : "text-fg2"}">${r.secret && !r.changed ? `<span class="text-muted">not set</span>` : esc(valText(r))}</span>` },
        { field: "default", title: "Default", filter: "text", width: 150, value: (r) => (r.secret ? "" : show(r.default)), render: (r) => `<span class="font-mono text-[11.5px] text-muted">${r.secret ? "—" : esc(show(r.default))}</span>` },
        { field: "changed", title: "Changed", width: 120, value: (r) => (r.changed ? "1" : "0"), labels: { 1: "Changed", 0: "Default" },
          render: (r) => (r.changed ? `<span class="rounded-full bg-warn/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warn">Changed</span>` : `<span class="text-[11.5px] text-muted">Default</span>`) },
        { field: "what", title: "What it does", filter: "text", widthGrow: 3, minWidth: 260, render: (r) => `<span class="text-fg2">${esc(r.what || "—")}</span>` },
      ],
    }) : null;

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
      const refHit = (r) => (!t || t.split(/\s+/).every((w) => `${r.key} ${r.what || ""} ${r.group}`.toLowerCase().includes(w))) && (!ch || r.changed);
      if (refTable) { refTable.setFilter("changed", ch ? { values: ["1"] } : null, true); refTable.setSearch(t); }
      let any = 0;
      secs_.forEach((s) => {
        let n = 0;
        if (s.dataset.sall) n = cat.settings.filter(refHit).length;
        else [...s.querySelectorAll("[data-srow]")].forEach((r) => { const ok = !active || hit(r); r.classList.toggle("hidden", !ok); if (ok) n++; });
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

  if (typeof VIEWS !== "undefined" && VIEWS.settings) {
    const original = VIEWS.settings;
    VIEWS.settings = async function (v) {
      const catP = api("/settings/catalog").catch(() => null);
      await original.call(this, v);
      const cat = await catP;
      if (typeof viewStale === "function" && viewStale(v)) return;
      if (state.route === "settings") enhanceSettings(v, cat);
    };
  }
})();
