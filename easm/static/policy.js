/* policy.js — Scanning → Scan Policies (route #policies; loads after app.js, before policies.js).
   A compact profile builder instead of a side-by-side profile comparison:
     · "Runs with": which profile the On-demand scan and the Weekly scan run (a select each), and how many seeds run
       their own profile.
     · Profiles: the built-in templates (Fast … Complete, read-only) and the profiles saved here. Pick one, switch the
       scan steps on and off, set their options and the packet rate, then Save as new / Update / Rename / Delete.
     · Each step row opens to its description and the exact commands it runs (the scanner's own command builders).
     · Collapsed at the bottom: the ports nmap always checks, the deep-scan profile, and every seed with its profile.
   Backend: the saved profiles of easm/ui_profiles.py (GET/POST/PUT/DELETE /profiles…, POST /profiles/preview), the
   cadence links of PUT /policies {cadence_profiles}, a seed's profile through PUT /targets/{id} {scan_profile}, and
   easm/ui_policies.py (GET /policies/seeds, GET /scan-rate, GET /policies/preview). The packet budget
   (scan_rate_pps) saves through PUT /settings. Editing is admin-only. */
(function () {
  if (typeof VIEWS === "undefined") return;
  if (!document.getElementById("cmd-pre-css")) {
    const st = document.createElement("style"); st.id = "cmd-pre-css";
    // the dark command blocks inherited the light-theme selection colour: highlighted text was unreadable
    st.textContent = "pre::selection, pre *::selection { background:#3b82f6; color:#fff; } .cmd-pre::selection, .cmd-pre *::selection { background:#3b82f6; color:#fff; }";
    document.head.appendChild(st);
  }
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const NEEDS_VERIFY = ["udp", "katana", "web", "screenshots", "mirror"];
  const LIST_STEPS = ["passive", "engines", "web", "reputation_feeds", "osint_sources"];
  const isOn = (p, k) => k === "nmap_mode" ? !!p.verify : LIST_STEPS.includes(k) ? (p[k] || []).length > 0 : k === "ports" || k === "deep" ? p[k] !== "off" : !!p[k];
  const hours = (m) => m % 1440 === 0 ? plural(m / 1440, "day") : m % 60 === 0 ? plural(m / 60, "hour") : plural(m, "minute");
  const pps = (n) => `${fmt(+n)} pps`;

  /* the builder's rows, in pipeline order. key = the policy step the row's switch drives; opts = what sits beside it */
  const GROUPS = [
    { title: "Discovery", rows: [
      { key: "passive", label: "Passive sources", icon: "binoculars", short: "Internet databases — no packets to the target" },
      { key: "ports", label: "Port discovery", icon: "target", short: "Finds the open TCP ports", rate: true },
      { key: "verify", label: "Service detection", icon: "crosshair", short: "nmap -sV: confirms, versions and CVE-matches each port" },
      { key: "udp", label: "UDP services", icon: "broadcast", short: "nmap UDP probe of DNS, SNMP, NTP, IKE, SIP …" },
    ] },
    { title: "Web & vulnerabilities", rows: [
      { key: "web", label: "Web & TLS", icon: "globe", short: "Fingerprint, TLS audit, web checks" },
      { key: "katana", label: "Crawl", icon: "path", short: "Extra same-site pages (katana; hakrawler fallback)" },
      { key: "nuclei", label: "Nuclei templates", icon: "bug-beetle", short: "Non-intrusive templates, no callbacks (-ni)" },
      { key: "screenshots", label: "Screenshots", icon: "camera", short: "Home page screenshot + HTML snapshot" },
      { key: "mirror", label: "Site mirror", icon: "copy", short: "Follows each site's links, page screenshots (slow)" },
    ] },
    { title: "Enrichment", rows: [
      { key: "identity", label: "Ownership", icon: "identification-card", short: "ASN / owner / country (RDAP, cached a day)" },
      { key: "deep", label: "Deep scan", icon: "shield-check", short: "Nessus / OpenVAS plugin scan" },
    ] },
  ];
  const CMD_STEPS = { passive: ["passive"], ports: ["ports"], verify: ["verify"], udp: ["udp"], web: ["web"], katana: ["katana"],
    nuclei: ["nuclei"], screenshots: ["screenshots"], mirror: ["mirror"], identity: ["identity"], deep: ["deep"] };
  const STATUS_OF = { verify: "nmap", udp: "nmap", katana: "katana", nuclei: "nuclei", screenshots: "chromium", mirror: "chromium" };
  const TEST_OF = { reputation: "reputation", osint: "osint", masscan: "masscan", rdap: "rdap" };
  const SRC_TEST = { virustotal: "virustotal", alienvault: "alienvault", abuseipdb: "abuseipdb", leakix: "leakix", urlhaus: "urlhaus",
    hackertarget: "osint_hackertarget", wayback: "osint_wayback", certspotter: "osint_certspotter", anubis: "osint_anubis", rapiddns: "osint_rapiddns",
    urlscan: "urlscan_key", securitytrails: "securitytrails_key", gau: "gau", findomain: "findomain" };

  /* keep a profile runnable while it is edited: the server refuses the same combinations (policy.validate) */
  function settle(p, key) {
    if (NEEDS_VERIFY.includes(key) && isOn(p, key) && !p.verify) p.verify = true;
    if (key === "engines" && !p.engines.length) p.ports = "off";
    if (key === "ports" && p.ports === "off") p.verify = false;
    if (p.verify && p.ports === "off") p.ports = "top";
    if (p.ports !== "off" && !p.engines.length) p.engines = ["masscan"];
    if (!p.verify) NEEDS_VERIFY.forEach((k) => { p[k] = k === "web" ? [] : false; });
    if (p.ports === "off" && !p.passive.length) p.passive = ["internetdb"];
  }

  /* GET /profiles → the builder's lists: built-in templates, saved profiles, and what each cadence runs */
  function shape(P) {
    const all = (P.profiles || []).map((p) => ({ key: p.key, label: p.name, note: p.description || "", builtin: !!p.builtin,
      steps: p.steps, tuning: p.tuning || {}, base: p.based_on || "", cads: (p.used_by || {}).cadences || [] }));
    const names = Object.fromEntries(all.map((p) => [p.key, p.label]));
    all.forEach((p) => { p.label_base = names[p.base] || p.base || "Standard"; });
    const C = P.cadences || {};
    return { builtin: all.filter((p) => p.builtin), custom: all.filter((p) => !p.builtin),
      cadences: ["ondemand", "weekly"].map((k) => ({ key: k, label: (C[k] || {}).label || k, profile: (C[k] || {}).profile || "custom", follows: (C[k] || {}).follows || "" })),
      weekly_enabled: !!(C.weekly || {}).enabled };
  }
  const TUNE = [["fast_rate", "Port sweep rate", "pps", 10, 100000], ["rate_limit", "nmap minimum rate", "pps", 1, 100000],
    ["verify_workers", "nmap runs at once", "", 1, 64], ["warm_top_ports", "Top ports swept", "", 10, 65535]];

  async function policiesView(v) {
    let d, pol, sp, R;
    try { let P; [P, pol, sp, R] = await Promise.all([api("/profiles"), api("/policies"), api("/policies/seeds").catch(() => null), api("/scan-rate").catch(() => null)]); d = shape(P); }
    catch (e) { v.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (typeof viewStale === "function" && viewStale(v)) return;
    const canEdit = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const byKey = Object.fromEntries((pol.steps || []).map((s) => [s.key, s]));
    const PS = pol.settings || {};
    const top = PS.warm_top_ports || 1000;
    const setting = (k) => k === "warm_top_ports" ? PS.warm_top_ports : ((R || {}).advanced || []).find((x) => x.key === k)?.value || PS[k] || "";
    let TS = pol.tool_status || {};
    const PL = pol.port_lists || {}, DP = pol.deep_profile || {};
    const all = () => [...d.builtin, ...d.custom];
    const find = (k) => all().find((p) => p.key === k);
    const labelOf = (k) => (find(k) || {}).label || (k === "custom" ? "Custom (edited by hand)" : k);
    const S = (state.polB = state.polB || { open: {}, adv: false });
    const rq = state.routeQuery || {};
    let selKey = find(rq.profile) ? rq.profile : find(S.sel) ? S.sel : (d.cadences.find((c) => c.key === "ondemand") || {}).profile;
    if (!find(selKey)) selKey = "standard";
    let draft, orig;
    const load = (k) => { const p = find(k); selKey = k; S.sel = k; draft = { steps: clone(p.steps), tuning: clone(p.tuning || {}) }; orig = JSON.stringify(draft); };
    load(selKey);
    const dirty = () => JSON.stringify(draft) !== orig;
    const cur = () => find(selKey);
    const seedRows = () => (sp || {}).seeds || [];
    const seedCount = (k) => seedRows().filter((x) => x.scan_profile === k && !x.scan_profile_missing).length;

    /* ---------------------------------------------------------------- small pieces */
    const sw = (on, attrs, dis) => `<button type="button" role="switch" aria-checked="${on}" ${attrs} ${dis ? "disabled" : ""}
      class="relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full transition-colors ${on ? "bg-accent" : "bg-border"} ${dis ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}">
      <span class="inline-block size-[14px] rounded-full bg-surface shadow-sm transition-transform ${on ? "translate-x-[16px]" : "translate-x-[2px]"}"></span></button>`;
    const dot = (st) => !st ? "" : `<span class="size-1.5 rounded-full shrink-0 ${st.state === "ok" ? "bg-good" : st.state === "fail" ? "bg-crit" : "bg-warn"}" title="${esc(st.label + (st.note ? " — " + st.note : ""))}"></span>`;
    const chip = (step, t, label, on) => {
      const st = TS[t] || TS[(step === "web" && t === "httpx") ? "httpx" : t];
      return `<button type="button" data-chip="${step}" data-tool="${esc(t)}" aria-pressed="${on}" ${canEdit ? "" : "disabled"} title="${esc(on ? "Included — click to leave out" : "Left out — click to include")}${st && on ? " · " + esc(st.label) : ""}"
        class="inline-flex items-center gap-1.5 h-[26px] px-2 rounded-md border text-[12px] whitespace-nowrap transition-colors ${on ? "border-accent/40 bg-accent/10 text-accent font-medium" : "border-border text-muted hover:text-fg2 hover:border-borderStrong"}">
        ${ph(on ? "check" : "plus", "text-[11px]")}${esc(label)}${on ? dot(st) : ""}</button>`;
    };
    const selectEl = (attrs, opts, val, dis) => `<select ${attrs} ${dis ? "disabled" : ""} class="h-[26px] rounded-md border border-border bg-surface pl-2 pr-6 text-[12px] text-fg outline-none focus:border-accent">${opts.map(([k, l]) => `<option value="${esc(k)}" ${String(val) === String(k) ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
    const toolChips = (step) => {
      const s = byKey[step]; if (!s) return "";
      const lab = (t) => (s.tool_labels || {})[t] || t;
      return s.tools.map((t) => chip(step, t, lab(t), (draft.steps[step] || []).includes(t))).join("");
    };

    /* the options beside a row's switch */
    function rowOptions(r) {
      const p = draft.steps, dis = !canEdit;
      if (r.key === "passive") return toolChips("passive");
      if (r.key === "ports") return `${toolChips("engines")}<span class="w-px h-4 bg-border mx-0.5"></span>
        ${selectEl(`data-opt="ports" aria-label="Port sweep"`, [["top", `Top ${top} + known`], ["auto", `Top ${top}, all 65,535 when due`], ["full", "All 65,535 ports"], ...(p.ports === "off" ? [["off", "Off"]] : [])], p.ports, dis)}`;
      if (r.key === "verify") return selectEl(`data-opt="nmap_mode" aria-label="nmap mode"`, Object.entries(byKey.nmap_mode.choices).map(([k, l]) => [k, `${l} mode`]), p.nmap_mode, dis || !p.verify);
      if (r.key === "web") return toolChips("web");
      if (r.key === "deep") return selectEl(`data-opt="deep" aria-label="Deep scan"`, [["off", "Off"], ["due", "When due (first scan / every 14 days)"], ["on", "Every run"]], p.deep, dis);
      return "";
    }
    const rowOn = (k) => k === "ports" ? draft.steps.ports !== "off" : isOn(draft.steps, k);

    /* the packet budget under Port discovery: scan_rate_pps, shared by every scanner running at once (all scans) */
    function rateLine() {
      if (!R) return "";
      const val = String(R.scan_rate_pps || R.default), n = +val, E = R.effective || {};
      const isPreset = (R.presets || []).some((x) => String(x.value) === val);
      const own = (draft.tuning || {}).fast_rate;
      const btn = (x) => `<button type="button" data-budget="${x.value}" ${canEdit ? "" : "disabled"} title="${esc(x.hint)}"
        class="h-[26px] px-2 rounded-md border text-[12px] tnum whitespace-nowrap ${String(x.value) === val ? "border-accent/40 bg-accent/10 text-accent font-semibold" : "border-border text-fg2 hover:border-borderStrong"}">${fmt(x.value)}</button>`;
      return `<div class="flex flex-wrap items-center gap-1.5 pl-[42px] pr-3 pb-2.5 -mt-0.5">
        <span class="text-[11.5px] text-muted mr-1 w-[118px] shrink-0 inline-flex items-center gap-1" title="One packets-per-second ceiling for every scanner running at once (masscan, nmap verify, UDP). Applies to every scan, not only this profile.">${ph("gauge", "text-[13px]")}Packet budget</span>
        ${(R.presets || []).map(btn).join("")}
        <label class="inline-flex items-center gap-1 h-[26px] pl-2 pr-1 rounded-md border ${!isPreset ? "border-accent/40 bg-accent/10" : "border-border"}"><span class="text-[11.5px] text-muted">Custom</span>
          <input data-budget-custom type="number" min="${R.min || 10}" max="${R.max || 100000}" step="10" value="${isPreset ? "" : esc(val)}" placeholder="pps" ${canEdit ? "" : "disabled"} class="w-[64px] h-5 bg-transparent text-right text-[12px] tnum outline-none"/></label>
        <span class="text-[11.5px] text-muted">pps · every scan</span>
        ${n > 500 ? `<span class="inline-flex items-center gap-1 text-[11.5px] text-warn" title="100–500 pps suits a laptop behind a home router">${ph("warning", "text-[12px]")}High for a home router</span>` : ""}
        <span class="basis-full text-[11px] text-muted">Sweeps at ${fmt(own ? Math.min(+own, n) : E.discovery || n)} pps${own ? " (this profile's sweep rate)" : ""}, each nmap run up to ${fmt(E.probe || n)} pps — together never above ${fmt(n)} pps.</span></div>`;
    }

    /* one step row: switch · name · options · expand */
    function stepRow(r) {
      const on = rowOn(r.key), open = !!S.open[r.key], step = byKey[r.key === "ports" ? "engines" : r.key] || {};
      const removed = !!(byKey[r.key] || {}).removed;
      const sw_ = r.key === "deep" ? `<span class="w-8 shrink-0 grid place-items-center">${ph(on ? "check-circle" : "minus-circle", `text-[16px] ${on ? "text-accent" : "text-muted"}`)}</span>`
        : sw(on, `data-sw="${r.key}" aria-label="${esc(r.label)}"`, !canEdit || removed);
      const st = STATUS_OF[r.key] ? TS[STATUS_OF[r.key]] : null;
      const opts = on || r.key === "deep" ? rowOptions(r) : "";
      const wide = ["passive", "ports", "web"].includes(r.key);   // tool chips get their own line under the name
      return `<div class="border-t border-border/60 first:border-t-0 ${on ? "" : "bg-surface2/40"}">
        <div class="flex flex-wrap md:flex-nowrap items-center gap-x-3 gap-y-1.5 px-3 ${wide && on ? "pt-2 pb-1.5" : "py-1.5"} min-h-[40px]">
          ${sw_}
          <button type="button" data-exp="${r.key}" class="flex items-center gap-2 min-w-0 ${wide ? "flex-1" : "flex-1 md:flex-none md:w-[440px] md:shrink-0"} text-left group" aria-expanded="${open}">
            ${ph(r.icon, `text-[15px] shrink-0 ${on ? "text-accent" : "text-muted"}`)}
            <span class="min-w-0 flex items-baseline gap-2"><span class="shrink-0 inline-flex items-center gap-1.5 text-[13px] font-medium ${on ? "text-fg" : "text-muted"}">${esc(r.label)}${on ? dot(st) : ""}</span>
              <span class="min-w-0 text-[11.5px] text-muted truncate" title="${esc(step.what || r.short)}">${esc(r.short)}</span></span></button>
          ${wide ? "" : `<div class="${opts ? "" : "hidden md:flex"} flex flex-wrap items-center gap-1.5 order-last w-full pl-[42px] md:order-none md:w-auto md:pl-0 md:flex-1 min-w-0">${opts || (on ? "" : `<span class="text-[12px] text-muted">Off</span>`)}</div>`}
          <button type="button" data-exp="${r.key}" class="size-7 grid place-items-center rounded-md text-muted hover:bg-surface2 hover:text-fg2 shrink-0" aria-label="Details for ${esc(r.label)}" title="Details and commands">${ph("caret-down", `text-[13px] transition-transform ${open ? "rotate-180" : ""}`)}</button></div>
        ${wide && on ? `<div class="flex flex-wrap items-center gap-1.5 pl-[42px] pr-3 pb-2">${opts}</div>` : ""}
        ${r.rate && on ? rateLine() : ""}
        ${r.key === "passive" && on ? subSources() : ""}
        ${open ? `<div class="px-3 pb-3 pl-[42px]"><p class="text-[12px] text-fg2 leading-relaxed max-w-[110ch]">${esc((byKey[r.key] || step).what || r.short)}${r.key === "ports" ? " " + esc(byKey.ports.what) : ""}</p>
          <div data-cmds="${r.key}" class="mt-2.5"></div></div>` : ""}</div>`;
    }
    /* the reputation feeds and OSINT databases, when their source is on */
    function subSources() {
      const ps = new Set(draft.steps.passive || []), out = [];
      if (ps.has("reputation")) out.push(["reputation_feeds", "Reputation feeds"]);
      if (ps.has("osint")) out.push(["osint_sources", "OSINT databases"]);
      return out.map(([k, l]) => `<div class="flex flex-wrap items-center gap-1.5 pl-[42px] pr-3 pb-2.5"><span class="text-[11.5px] text-muted mr-1 w-[118px] shrink-0">${l} <span class="tnum">${(draft.steps[k] || []).length}/${byKey[k].tools.length}</span></span>${toolChips(k)}</div>`).join("");
    }
    /* advanced tuning: this profile's own rates and sizes (empty = the Settings value) */
    function advanced() {
      return `<details data-adv class="group/adv border-t border-border" ${S.adv ? "open" : ""}><summary class="list-none cursor-pointer flex items-center gap-2 px-3 py-2 text-[12.5px] font-medium text-fg2 hover:bg-surface2/60">${ph("caret-right", "text-[11px] text-muted transition-transform group-open/adv:rotate-90")}Advanced limits <span class="min-w-0 truncate text-[11.5px] font-normal text-muted">sweep rate, nmap rate, hosts at once, top-port count — this profile only, empty = Settings</span></summary>
        <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-2 px-3 pb-3">${TUNE.map(([k, label, unit, lo, hi]) => `<label class="flex items-center justify-between gap-2 rounded-lg border border-border px-2.5 py-1.5"><span class="min-w-0"><span class="block text-[12px] text-fg2 truncate" title="${esc(label)}">${esc(label)}${unit ? ` <span class="text-muted">${unit}</span>` : ""}</span><span class="block text-[11px] text-muted">Settings: ${esc(setting(k) || "—")}</span></span>
          <input data-tune="${k}" type="number" min="${lo}" max="${hi}" value="${esc((draft.tuning || {})[k] || "")}" placeholder="${esc(setting(k) || "")}" ${canEdit ? "" : "disabled"} class="w-[76px] h-7 rounded-md border border-border bg-surface px-2 text-right text-[12px] tnum outline-none focus:border-accent"/></label>`).join("")}</div>
        <p class="px-3 pb-3 text-[11.5px] text-muted leading-relaxed">The packet budget (above, Settings → Scan speed) still caps every rate here. nuclei sends web requests, not raw packets, and is not counted.</p></details>`;
    }

    /* ---------------------------------------------------------------- the page */
    const usedBy = (k) => d.cadences.filter((c) => c.profile === k).map((c) => c.key === "ondemand" ? "On-demand" : "Weekly");
    function listItem(p) {
      const active = p.key === selKey, tags = usedBy(p.key), n = seedCount(p.key);
      return `<button type="button" data-pick="${esc(p.key)}" class="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-left ${active ? "bg-accent/10" : "hover:bg-surface2"}">
        ${ph(p.builtin ? "lock-simple" : "sliders-horizontal", `text-[13px] shrink-0 ${active ? "text-accent" : "text-muted"}`)}
        <span class="min-w-0 flex-1 truncate text-[13px] ${active ? "text-accent font-semibold" : "text-fg"}" title="${esc(p.label)}">${esc(p.label)}</span>
        ${tags.map((t) => `<span class="shrink-0 rounded px-1 text-[10.5px] font-medium bg-good/15 text-good" title="The ${t} scan runs this profile">${t === "On-demand" ? "OD" : "WK"}</span>`).join("")}
        ${n ? `<span class="shrink-0 rounded px-1 text-[10.5px] font-medium bg-surface2 text-fg2 tnum" title="${plural(n, "seed")} run this profile">${n}</span>` : ""}</button>`;
    }
    function cadenceSel(c) {
      const opts = [...d.builtin.map((p) => [p.key, p.label]), ...d.custom.map((p) => [p.key, p.label])];
      if (!find(c.profile)) opts.unshift([c.profile, "Custom (edited by hand)"]);
      return `<label class="inline-flex items-center gap-2 h-8 pl-2.5 pr-1 rounded-lg border border-border bg-surface">
        ${ph(c.key === "ondemand" ? "lightning" : "calendar-check", "text-[14px] text-accent")}<span class="text-[12.5px] text-fg2 whitespace-nowrap">${esc(c.label)}</span>
        <select data-assign="${c.key}" ${canEdit ? "" : "disabled"} class="h-6 rounded-md bg-surface2 pl-2 pr-6 text-[12.5px] font-semibold text-fg outline-none">${opts.map(([k, l]) => `<option value="${esc(k)}" ${k === c.profile ? "selected" : ""} ${find(k) ? "" : "disabled"}>${esc(l)}</option>`).join("")}</select></label>`;
    }
    function summary() {
      const p = draft.steps, mains = GROUPS.flatMap((g) => g.rows).filter((r) => r.key !== "deep");
      const n = mains.filter((r) => rowOn(r.key)).length;
      const budget = +((R || {}).scan_rate_pps || 0), rate = (draft.tuning || {}).fast_rate ? Math.min(+draft.tuning.fast_rate, budget || Infinity) : ((R || {}).effective || {}).discovery || budget;
      const sweep = { off: "no port sweep", top: `top ${(draft.tuning || {}).warm_top_ports || top} ports`, auto: `top ${(draft.tuning || {}).warm_top_ports || top}, all when due`, full: "all 65,535 ports" }[p.ports];
      return [`${n} of ${mains.length} steps on`, sweep, p.ports !== "off" && rate ? `${pps(rate)}` : "", p.verify ? `nmap ${p.nmap_mode}` : "no nmap", p.deep !== "off" ? "deep scan" : ""].filter(Boolean)
        .map((x) => `<span class="whitespace-nowrap">${esc(x)}</span>`).join(`<span class="text-border">·</span>`);
    }

    function paint() {
      const c = cur(), builtin = c.builtin, dt = dirty();
      const seedsOwn = seedRows().filter((x) => x.scan_profile && !x.scan_profile_missing).length;
      v.innerHTML = `<div class="anim space-y-3 pb-16">
        <div class="card px-3 py-2 flex flex-wrap items-center gap-2">
          <span class="text-[12px] font-semibold uppercase tracking-[.06em] text-muted mr-1">Runs with</span>
          <div class="flex flex-wrap items-center gap-2">${d.cadences.map(cadenceSel).join("")}
            <label class="inline-flex items-center gap-2 h-8 px-2.5 rounded-lg border border-border bg-surface text-[12.5px] text-fg2" title="Re-scan every enabled seed 7 days after its last scan">Weekly on ${sw(!!d.weekly_enabled, `id="pol-weekly" aria-label="Run the weekly scan"`, !canEdit)}</label>
            <a href="#policies" data-seedjump class="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg border border-border bg-surface text-[12.5px] text-fg2 hover:text-accent" title="Seeds that run their own profile">${ph("crosshair", "text-[14px]")}<span class="tnum font-semibold text-fg">${fmt(seedsOwn)}</span> seed${seedsOwn === 1 ? "" : "s"} with own profile</a></div>
</div>

        <div class="grid lg:grid-cols-[230px_minmax(0,1fr)] gap-3 items-start">
          <label class="lg:hidden card px-3 py-2 flex items-center gap-2"><span class="text-[12px] text-muted shrink-0">Profile</span>
            <select data-picksel class="h-8 flex-1 min-w-0 rounded-md border border-border bg-surface px-2 text-[13px] font-medium text-fg outline-none">
              <optgroup label="Templates">${d.builtin.map((p) => `<option value="${esc(p.key)}" ${p.key === selKey ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</optgroup>
              ${d.custom.length ? `<optgroup label="Saved profiles">${d.custom.map((p) => `<option value="${esc(p.key)}" ${p.key === selKey ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</optgroup>` : ""}</select>
            ${canEdit ? `<button type="button" data-new class="btn btn-ghost h-8 px-2.5 shrink-0" aria-label="New profile">${ph("plus", "text-[13px]")}</button>` : ""}</label>
          <nav class="hidden lg:block card p-1.5 lg:sticky lg:top-[72px]" aria-label="Profiles">
            <div class="px-2.5 pt-1.5 pb-1 text-[10.5px] font-semibold uppercase tracking-[.06em] text-muted">Templates</div>
            ${d.builtin.map(listItem).join("")}
            <div class="px-2.5 pt-3 pb-1 text-[10.5px] font-semibold uppercase tracking-[.06em] text-muted flex items-center">Saved profiles <span class="ml-auto tnum normal-case tracking-normal">${d.custom.length}</span></div>
            ${d.custom.length ? d.custom.map(listItem).join("") : `<div class="px-2.5 py-1.5 text-[12px] text-muted">None yet — edit a template and save it.</div>`}
            ${canEdit ? `<button type="button" data-new class="mt-1.5 w-full inline-flex items-center justify-center gap-1.5 h-8 rounded-md border border-dashed border-border text-[12.5px] font-medium text-fg2 hover:border-accent/50 hover:text-accent">${ph("plus", "text-[13px]")}New profile</button>` : ""}</nav>

          <section class="card overflow-hidden min-w-0">
            <div class="flex flex-wrap items-center gap-2 px-3.5 py-2.5 border-b border-border">
              <div class="min-w-0 mr-auto"><div class="flex items-center gap-2 min-w-0"><span class="text-[15px] font-semibold text-fg truncate" title="${esc(c.label)}">${esc(c.label)}</span>
                <span class="shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium ${builtin ? "bg-surface2 text-fg2" : "bg-accent/10 text-accent"}">${builtin ? "Template" : `Saved · based on ${esc(c.label_base || c.base)}`}</span>
                ${dt ? `<span class="shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium bg-warn/15 text-warn">Unsaved changes</span>` : ""}</div>
                <div class="flex flex-wrap items-center gap-x-1.5 text-[11.5px] text-muted mt-0.5">${summary()}</div></div>
              ${canEdit ? `<div class="flex flex-wrap items-center gap-1.5">
                ${dt ? `<button type="button" data-discard class="btn btn-ghost h-8 px-2.5 text-[12.5px]">Discard</button>` : ""}
                ${!builtin ? `<button type="button" data-update ${dt ? "" : "disabled"} class="btn btn-accent h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5 disabled:opacity-50">${ph("floppy-disk", "text-[13px]")}Update</button>` : ""}
                <button type="button" data-saveas class="btn ${builtin && dt ? "btn-accent" : "btn-ghost"} h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("copy-simple", "text-[13px]")}Save as new</button>
                ${!builtin ? `<button type="button" data-rename class="btn btn-ghost h-8 px-2.5 text-[12.5px]" title="Rename">${ph("pencil-simple", "text-[13px]")}</button>
                  <button type="button" data-delete class="btn btn-ghost h-8 px-2.5 text-[12.5px] text-crit" title="Delete">${ph("trash", "text-[13px]")}</button>` : ""}
                <button type="button" data-testall class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5" title="Run a live check of every tool this profile uses">${ph("stethoscope", "text-[13px]")}Check tools</button></div>`
                : `<span class="text-[12px] text-muted inline-flex items-center gap-1">${ph("lock-simple", "text-[13px]")}Admin only</span>`}</div>
            ${builtin && canEdit ? `<div class="px-3.5 py-1.5 text-[11.5px] text-muted bg-surface2/60 border-b border-border">${ph("info", "text-[12px] align-[-2px]")} A template stays as shipped: change its steps here and <b class="font-medium text-fg2">Save as new</b> to keep them.</div>` : ""}
            ${GROUPS.map((g) => `<details data-grp="${esc(g.title)}" class="group/g" ${S.open["g:" + g.title] === false ? "" : "open"}>
              <summary class="list-none cursor-pointer flex items-center gap-2 px-3.5 py-1.5 bg-surface2/70 border-b border-border text-[11px] font-semibold uppercase tracking-[.06em] text-muted">${ph("caret-right", "text-[11px] transition-transform group-open/g:rotate-90")}${esc(g.title)}
                <span class="ml-auto normal-case tracking-normal font-normal tnum">${g.rows.filter((r) => rowOn(r.key)).length} of ${g.rows.length} on</span></summary>
              <div class="border-b border-border">${g.rows.map(stepRow).join("")}</div></details>`).join("")}
            ${advanced()}
          </section></div>

        ${portsCard()}${seedsCard()}
      </div>`;
      bind();
    }

    /* ---------------------------------------------------------------- collapsed extras */
    function portsCard() {
      const list = (proto) => (PL[proto] || []);
      const eng = String(DP.engine || "").split(",").filter((x) => x && x !== "off");
      return `<details class="card overflow-hidden group/pc"><summary class="list-none cursor-pointer flex items-center gap-2 px-3.5 py-2.5 text-[13px] font-semibold text-fg">${ph("caret-right", "text-[11px] text-muted transition-transform group-open/pc:rotate-90")}Ports nmap always checks & deep-scan profile
        <span class="ml-auto text-[12px] font-normal text-muted">TCP ${list("tcp").length} · UDP ${list("udp").length}${PL.tcp_custom || PL.udp_custom ? " · custom" : ""} · deep: ${esc(eng.length ? eng.join(" + ") : "off")}</span></summary>
        <div class="border-t border-border px-3.5 py-3 space-y-3 text-[12.5px]">
          ${["tcp", "udp"].map((proto) => `<div class="flex items-start gap-3"><span class="w-12 shrink-0 pt-1 text-[11.5px] font-semibold text-muted uppercase">${proto}</span>
            <div class="flex-1 min-w-0 flex flex-wrap gap-1">${list(proto).slice(0, 60).map((x) => `<span class="h-6 px-1.5 rounded bg-surface2 text-[11.5px] font-mono text-fg2 grid place-items-center">${x}</span>`).join("")}${list(proto).length > 60 ? `<span class="self-center text-[11.5px] text-muted px-1">+${list(proto).length - 60} more</span>` : ""}</div>
            ${canEdit ? `<button type="button" data-ports="${proto}" class="btn btn-ghost h-7 px-2.5 text-[12px] shrink-0">Edit</button>` : ""}</div>`).join("")}
          <div class="flex flex-wrap items-center gap-2 pt-2 border-t border-border/60"><span class="text-[11.5px] font-semibold text-muted uppercase w-12">Deep</span>
            ${eng.length ? eng.map((e) => `<span class="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border border-border"><span class="text-muted">${e === "openvas" ? "OpenVAS config" : "Nessus template"}</span><b class="font-medium text-fg">${esc((e === "openvas" ? DP.openvas : DP.nessus) || (e === "openvas" ? "Full and fast" : "Basic Network Scan"))}</b>${canEdit ? `<button type="button" data-deepprof="${e}" class="text-accent hover:underline ml-1">Change</button>` : ""}</span>`).join("") : `<span class="text-muted">No deep-scan engine (Settings → Deep vulnerability engine).</span>`}</div></div></details>`;
    }
    function seedsCard() {
      if (!sp) return "";
      const rows = seedRows(), wk = d.cadences.find((c) => c.key === "weekly") || {};
      return `<details class="card overflow-hidden group/sc" ${S.seedsOpen ? "open" : ""} data-seedcard><summary class="list-none cursor-pointer flex items-center gap-2 px-3.5 py-2.5 text-[13px] font-semibold text-fg">${ph("caret-right", "text-[11px] text-muted transition-transform group-open/sc:rotate-90")}Seeds and the profile each runs
        <span class="ml-auto text-[12px] font-normal text-muted">${plural(rows.length, "seed")} · default: ${esc(labelOf(wk.profile))}</span></summary>
        <div class="border-t border-border">
          <div class="flex flex-wrap items-center gap-2 px-3.5 pb-2 pt-2"><input data-seedq type="search" value="${esc(S.seedQ || "")}" placeholder="Filter seeds or profiles" class="h-8 w-full sm:w-[260px] rounded-lg border border-border bg-surface px-2.5 text-[12.5px] outline-none focus:border-accent"/>
            <span class="text-[11.5px] text-muted">A seed set to the default runs the Weekly scan's profile when scheduled and the On-demand scan's on Scan now.</span></div>
          <div class="max-h-[420px] overflow-auto"><table data-native-filters="1" class="w-full text-[12.5px] table-fixed min-w-[640px]"><colgroup><col><col style="width:230px"><col style="width:170px"><col style="width:110px"></colgroup>
            <thead class="sticky top-0 bg-surface"><tr class="text-left text-[11px] text-muted border-b border-border"><th class="pl-3.5 py-1.5 font-medium">Seed</th><th class="px-2 py-1.5 font-medium">Profile</th><th class="px-2 py-1.5 font-medium">Next scheduled run uses</th><th class="px-2 pr-3.5 py-1.5 font-medium text-right">Next run</th></tr></thead>
            <tbody data-seedrows>${seedBody()}</tbody></table></div></div></details>`;
    }
    function seedBody() {
      const q = (S.seedQ || "").trim().toLowerCase(), wk = d.cadences.find((c) => c.key === "weekly") || {};
      const opts = [["", `Default (${labelOf(wk.profile)})`], ...[...d.builtin, ...d.custom].map((p) => [p.key, p.label])];
      const all = seedRows().filter((x) => !q || `${x.value} ${x.label || ""} ${x.scan_profile_name || ""} ${x.scheduled_profile_name || ""}`.toLowerCase().includes(q));
      const rows = all.slice(0, 300), now = Date.now();
      const next = (x) => !x.enabled ? `<span class="text-muted">disabled</span>` : !x.next_scan_at ? `<span class="text-muted">not scheduled</span>`
        : tsDate(x.next_scan_at).getTime() <= now ? "due now" : `<span title="${esc(new Date(x.next_scan_at).toLocaleString())}">${esc(dshort(x.next_scan_at))}</span>`;
      return rows.map((x) => { const k = x.scan_profile_missing ? "" : x.scan_profile || ""; return `<tr class="border-b border-border/50 last:border-0 ${x.enabled ? "" : "opacity-60"}">
        <td class="pl-3.5 pr-2 py-1.5 min-w-0"><span class="block truncate font-mono text-[12px] text-fg" title="${esc(x.value)}">${esc(x.value)}</span>${x.label && x.label !== x.value ? `<span class="block truncate text-[11px] text-muted" title="${esc(x.label)}">${esc(x.label)}</span>` : ""}</td>
        <td class="px-2 py-1">${canEdit ? `<select data-seedprof="${x.id}" aria-label="Profile for ${esc(x.value)}" class="h-7 w-full rounded-md border ${k ? "border-accent/40 text-accent font-medium" : "border-border text-fg2"} bg-surface px-1.5 text-[12px] outline-none">${opts.map(([o, l]) => `<option value="${esc(o)}" ${o === k ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>` : `<span class="block truncate">${esc(k ? labelOf(k) : opts[0][1])}</span>`}
          ${x.scan_profile_missing ? `<span class="block text-[11px] text-warn truncate">${esc(x.scan_profile_name)}</span>` : ""}</td>
        <td class="px-2 py-1.5 text-fg2"><span class="block truncate" title="${esc(x.scheduled_profile_name || "")}">${esc(x.scheduled_profile_name || "—")}</span><span class="block text-[11px] text-muted">${x.scheduled_source === "seed" ? "the seed's own" : "Weekly scan default"}${x.schedule_minutes ? ` · every ${hours(x.schedule_minutes)}` : ""}</span></td>
        <td class="px-2 pr-3.5 py-1.5 text-right text-fg2 tnum whitespace-nowrap">${next(x)}</td></tr>`; }).join("")
        + (all.length > rows.length ? `<tr><td colspan="4" class="px-3.5 py-2 text-[11.5px] text-muted">${fmt(all.length - rows.length)} more — filter to narrow the list.</td></tr>` : "")
        || `<tr><td colspan="4" class="px-3.5 py-4 text-muted">${q ? "No seed matches the filter." : "No seeds yet."}</td></tr>`;
    }

    /* ---------------------------------------------------------------- command preview per row */
    const pvCache = {};
    let nmCache = null;
    async function fillCmds() {
      const slots = [...v.querySelectorAll("[data-cmds]")]; if (!slots.length || !window.POLUI) return;
      const dt = dirty(), ck = dt ? JSON.stringify(draft) + selKey : "saved:" + selKey;
      const draw = (r) => slots.forEach((slot) => { if (!slot.isConnected) return;
        const k = slot.dataset.cmds;
        slot.innerHTML = POLUI.stageCommands(r.commands, CMD_STEPS[k] ? [k] : [], { dirty: dt });
        if (k === "verify" && draft.steps.verify && r.nmap_modes) slot.insertAdjacentHTML("beforeend", POLUI.nmapModes(r.nmap_modes, draft.steps.nmap_mode));
        POLUI.bindCopy(slot); });
      if (pvCache[ck]) { draw(pvCache[ck]); return; }
      slots.forEach((s) => { s.innerHTML = `<div class="text-[12px] text-muted inline-flex items-center gap-2">${ph("circle-notch", "spin text-[13px]")}Building the command preview…</div>`; });
      try {
        let r;
        if (!dt || !canEdit) { const g = await api("/policies/preview?profile=" + encodeURIComponent(selKey)); nmCache = g.nmap_modes; r = { commands: g.profiles[0].commands, nmap_modes: g.nmap_modes }; }
        else {   // an unsaved edit: the backend's draft preview (steps + this profile's rates laid over Settings)
          const [p, g] = await Promise.all([api("/profiles/preview", { method: "POST", body: { from: selKey, steps: draft.steps, tuning: draft.tuning || {} } }),
            nmCache ? null : api("/policies/preview?profile=" + encodeURIComponent(selKey)).catch(() => null)]);
          if (g) nmCache = g.nmap_modes;
          r = { commands: p.commands, nmap_modes: nmCache };
        }
        pvCache[ck] = r; draw(r);
      } catch (e) { slots.forEach((s) => { if (s.isConnected) s.innerHTML = `<div class="text-[12px] text-muted">Command preview unavailable: ${esc(e.message)}</div>`; }); }
    }

    /* ---------------------------------------------------------------- actions */
    async function reload(keep) {
      const [P, S2, R2] = await Promise.all([api("/profiles"), api("/policies/seeds").catch(() => null), api("/scan-rate").catch(() => null)]);
      d = shape(P); if (S2) sp = S2; if (R2) R = R2;
      if (keep && find(keep)) load(keep); else if (!find(selKey)) load("standard");
      paint();
    }
    const errIn = (dlg, err) => { const p = dlg.form.querySelector("[data-err]"); p.textContent = err.message; p.classList.remove("hidden"); };
    function nameDialog({ title, verb, value = "", withBase = false, onSave }) {
      const dlg = dialogShell({ title, verb, icon: "sliders-horizontal",
        body: `<label class="block"><span class="text-[12px] text-fg2">Profile name</span><input data-name maxlength="80" value="${esc(value)}" placeholder="e.g. Home router (gentle)" class="mt-1.5 h-10 w-full rounded-lg border border-border bg-surface px-3 text-[13px] outline-none focus:border-accent"/></label>
          ${withBase ? `<label class="block"><span class="text-[12px] text-fg2">Start from template</span><select data-base class="mt-1.5 h-10 w-full rounded-lg border border-border bg-surface px-3 text-[13px] outline-none">${d.builtin.map((p) => `<option value="${p.key}" ${p.key === "fast" ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</select></label>` : ""}` });
      const inp = dlg.form.querySelector("[data-name]"); setTimeout(() => inp.focus(), 0);
      dlg.form.onsubmit = async (e) => { e.preventDefault();
        try { await onSave(inp.value.trim(), withBase ? dlg.form.querySelector("[data-base]").value : null); dlg.close(); } catch (err) { errIn(dlg, err); } };
    }
    async function runTests(btn) {
      const p = draft.steps, names = new Set();
      (p.passive || []).forEach((t) => { if (t === "reputation") (p.reputation_feeds || []).forEach((x) => names.add(SRC_TEST[x] || x)); else if (t === "osint") (p.osint_sources || []).forEach((x) => names.add(SRC_TEST[x] || x)); else names.add(TEST_OF[t] || t); });
      if (p.ports !== "off") (p.engines || []).forEach((t) => names.add(TEST_OF[t] || t));
      if (p.verify || p.udp) names.add("nmap");
      (p.web || []).forEach((t) => names.add(t));
      if (p.katana) names.add("katana"); if (p.nuclei) names.add("nuclei"); if (p.screenshots || p.mirror) names.add("screenshot"); if (p.identity) names.add("rdap");
      const list = [...names];
      const prev = btn.innerHTML; btn.disabled = true; btn.innerHTML = `${ph("circle-notch", "spin text-[13px]")}Checking…`;
      let ok = 0; const bad = [];
      for (const n of list) { try { const r = await api(`/connectors/test/${encodeURIComponent(n)}`, { method: "POST" }); r.ok ? ok++ : bad.push(n); } catch (_e) { bad.push(n); } }
      try { TS = (await api("/policies")).tool_status || TS; } catch (_e) { /* keep */ }
      if (btn.isConnected) { btn.disabled = false; btn.innerHTML = prev; }
      toast(bad.length ? `${ok} passed, ${bad.length} failed: ${bad.slice(0, 4).join(", ")}${bad.length > 4 ? "…" : ""}` : `${plural(ok, "check")} passed`, !!bad.length);
      paint();
    }
    function editPorts(proto) {
      const curList = (PL[proto] || []).join(", "), dflt = (PL[proto + "_default"] || []).join(", ");
      const dlg = dialogShell({ title: `${proto.toUpperCase()} ports nmap always checks`, verb: "Save ports", icon: "list-numbers",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${proto === "tcp" ? "Verified on every live host on top of what the sweep found." : "Probed on every live host by the UDP pass."} Applies to every profile. Numbers and ranges, e.g. 22, 80, 8000-8100.</p>
          <textarea data-pl rows="6" class="w-full rounded-lg border border-border bg-surface px-3 py-2 font-mono text-[12px] leading-relaxed outline-none focus:border-accent">${esc(curList)}</textarea>
          <div class="text-right"><button type="button" data-pld class="text-[11.5px] text-accent hover:underline">Reset to the built-in list (${(PL[proto + "_default"] || []).length})</button></div>` });
      dlg.panel.style.width = "min(600px, 96vw)";
      const ta = dlg.panel.querySelector("[data-pl]");
      dlg.panel.querySelector("[data-pld]").onclick = () => { ta.value = dflt; };
      dlg.form.onsubmit = async (e) => { e.preventDefault();
        const val = ta.value.trim() === dflt ? "" : ta.value.trim();
        try { await api("/settings", { method: "PUT", body: { [proto + "_major_ports"]: val } }); dlg.close(); toast(`${proto.toUpperCase()} ports saved`); policiesView(v); } catch (err) { errIn(dlg, err); } };
    }
    async function deepProfile(engine) {
      let pr = null; try { pr = await api("/deep/profiles"); } catch (_e) { pr = null; }
      const P = (pr || {})[engine] || { options: [] };
      const curV = (engine === "openvas" ? DP.openvas : DP.nessus) || "";
      const opts = [...new Set([...(curV ? [curV] : []), ...(P.options || [])])];
      const dlg = dialogShell({ title: engine === "openvas" ? "OpenVAS scan config" : "Nessus scan template", verb: "Use this", icon: "shield-check",
        body: `<input data-prof list="pol-prof-list" value="${esc(curV)}" placeholder="${engine === "openvas" ? "Full and fast" : "Basic Network Scan"}" class="h-10 w-full rounded-lg border border-border bg-surface px-3 text-[13px] outline-none focus:border-accent"/>
          <datalist id="pol-prof-list">${opts.map((o) => `<option value="${esc(o)}"></option>`).join("")}</datalist>
          <p class="text-[11.5px] text-muted">${P.live ? "Read from the server just now." : "Standard names; the scanner looks the name up on its side."}</p>` });
      dlg.form.onsubmit = async (e) => { e.preventDefault();
        try { await api("/settings", { method: "PUT", body: { [engine === "openvas" ? "openvas_config" : "nessus_policy"]: dlg.form.querySelector("[data-prof]").value.trim() } }); dlg.close(); toast("Deep-scan profile saved"); policiesView(v); } catch (err) { errIn(dlg, err); } };
    }

    function bind() {
      fillCmds();
      const on = (sel, fn, ev = "onclick") => v.querySelectorAll(sel).forEach((x) => { x[ev] = (e) => fn(x, e); });
      const pick = async (k, sel) => {
        if (k === selKey) return;
        if (dirty() && !(await askConfirm({ title: "Discard your changes?", body: `The changes to ${cur().label} are not saved.`, verb: "Discard", icon: "warning" }))) { if (sel) sel.value = selKey; return; }
        load(k); paint();
      };
      on("[data-pick]", (b) => pick(b.dataset.pick));
      on("[data-picksel]", (s_) => pick(s_.value, s_), "onchange");
      on("[data-exp]", (b) => { S.open[b.dataset.exp] = !S.open[b.dataset.exp]; paint(); });
      on("details[data-grp]", (x) => { S.open["g:" + x.dataset.grp] = x.open; }, "ontoggle");
      on("details[data-adv]", (x) => { S.adv = x.open; }, "ontoggle");
      on("details[data-seedcard]", (x) => { S.seedsOpen = x.open; }, "ontoggle");
      on("[data-sw]", (b) => {
        const k = b.dataset.sw, p = draft.steps, now = rowOn(k);
        if (k === "ports") { p.ports = now ? "off" : "top"; if (!now && !p.engines.length) p.engines = ["masscan"]; }
        else if (LIST_STEPS.includes(k)) p[k] = now ? [] : clone((cur().steps[k] || []).length ? cur().steps[k] : (find("standard").steps[k] || byKey[k].tools.slice(0, 1)));
        else p[k] = !now;
        if (k === "passive" && !now) { p.reputation_feeds = p.reputation_feeds.length ? p.reputation_feeds : clone(byKey.reputation_feeds.tools); p.osint_sources = p.osint_sources.length ? p.osint_sources : clone(byKey.osint_sources.tools); }
        settle(p, k); paint();
      });
      on("[data-chip]", (b) => {
        const k = b.dataset.chip, t = b.dataset.tool, p = draft.steps, set = new Set(p[k] || []);
        set.has(t) ? set.delete(t) : set.add(t);
        p[k] = byKey[k].tools.filter((x) => set.has(x));
        if (k === "passive" && t === "reputation" && set.has(t) && !p.reputation_feeds.length) p.reputation_feeds = clone(byKey.reputation_feeds.tools);
        if (k === "passive" && t === "osint" && set.has(t) && !p.osint_sources.length) p.osint_sources = clone(byKey.osint_sources.tools);
        settle(p, k); paint();
      });
      on("select[data-opt]", (s) => { draft.steps[s.dataset.opt] = s.value; settle(draft.steps, s.dataset.opt); paint(); }, "onchange");
      const setBudget = async (n) => {   // Settings → scan_rate_pps: every scan, saved at once
        if (!(n >= (R.min || 10) && n <= (R.max || 100000))) { toast(`The packet budget must be ${R.min || 10}–${fmt(R.max || 100000)} pps`, true); paint(); return; }
        try { await api("/settings", { method: "PUT", body: { scan_rate_pps: String(n) } }); R = await api("/scan-rate"); toast(`Packet budget set to ${fmt(n)} pps for every scan`); }
        catch (e) { toast(e.message, true); }
        paint();
      };
      on("[data-budget]", (b) => setBudget(+b.dataset.budget));
      on("[data-budget-custom]", (i) => { if (i.value) setBudget(parseInt(i.value, 10)); }, "onchange");
      on("[data-tune]", (i) => { draft.tuning = draft.tuning || {}; const t = TUNE.find((x) => x[0] === i.dataset.tune), n = parseInt(i.value, 10);
        if (i.value === "") delete draft.tuning[i.dataset.tune];
        else if (t && (n < t[3] || n > t[4])) toast(`${t[1]} must be ${fmt(t[3])}–${fmt(t[4])}`, true);
        else draft.tuning[i.dataset.tune] = String(n);
        paint(); }, "onchange");
      on("[data-discard]", () => { load(selKey); paint(); });
      on("[data-update]", async (b) => {
        b.disabled = true;
        try { await api(`/profiles/${encodeURIComponent(selKey)}`, { method: "PUT", body: { steps: draft.steps, tuning: draft.tuning || {} } });
          const used = usedBy(selKey), n = seedCount(selKey);
          const who = [...used.map((x) => `the ${x} scan`), n ? plural(n, "seed") : ""].filter(Boolean);
          toast(`${cur().label} updated${who.length ? ` — used by ${who.join(" and ")}` : ""}`); await reload(selKey); }
        catch (e) { toast(e.message, true); b.disabled = false; }
      });
      on("[data-saveas]", () => nameDialog({ title: "Save as a new profile", verb: "Save profile", value: cur().builtin ? `${cur().label} (custom)` : `${cur().label} copy`,
        onSave: async (name) => { const r = await api("/profiles", { method: "POST", body: { name, from: selKey, steps: draft.steps, tuning: draft.tuning || {} } });
          toast(`${r.profile.name} saved`); await reload(r.profile.key); } }));
      on("[data-new]", () => nameDialog({ title: "New profile", verb: "Create", withBase: true,
        onSave: async (name, base) => { const r = await api("/profiles", { method: "POST", body: { name, from: base } });
          toast(`${r.profile.name} created — switch its steps on and off, then Update`); await reload(r.profile.key); } }));
      on("[data-rename]", () => nameDialog({ title: `Rename ${cur().label}`, verb: "Rename", value: cur().label,
        onSave: async (label) => { await api(`/profiles/${encodeURIComponent(selKey)}`, { method: "PUT", body: { name: label } }); toast("Profile renamed"); const keep = JSON.stringify(draft); await reload(selKey); draft = JSON.parse(keep); paint(); } }));
      on("[data-delete]", async () => {
        const c = cur(), n = seedCount(c.key), used = usedBy(c.key);
        if (!(await askConfirm({ title: `Delete ${c.label}?`, danger: true, verb: "Delete profile",
          body: `${n ? `${plural(n, "seed")} that run${n === 1 ? "s" : ""} it go back to the policy default. ` : ""}${used.length ? `The ${used.join(" and ")} scan keeps its current steps. ` : ""}This cannot be undone.` }))) return;
        try { await api(`/profiles/${encodeURIComponent(c.key)}?reassign=`, { method: "DELETE" }); toast(`${c.label} deleted`); await reload((d.cadences.find((x) => x.key === "ondemand") || {}).profile); }
        catch (e) { toast(e.message, true); }
      });
      on("[data-assign]", async (s) => {
        const c = d.cadences.find((x) => x.key === s.dataset.assign), prev = c.profile;
        try { await api("/policies", { method: "PUT", body: { cadence_profiles: { [c.key]: s.value } } }); toast(`The ${c.label} now runs ${labelOf(s.value)}`); await reload(selKey); }
        catch (e) { toast(e.message, true); s.value = prev; }
      }, "onchange");
      on("#pol-weekly", async (b) => {
        const want = b.getAttribute("aria-checked") !== "true";
        try { await api("/policies", { method: "PUT", body: { weekly_enabled: want } }); d.weekly_enabled = want; toast(want ? "Weekly scan switched on" : "Weekly scan switched off"); paint(); }
        catch (e) { toast(e.message, true); }
      });
      on("[data-seedjump]", (a, e) => { e.preventDefault(); S.seedsOpen = true; paint(); const c = v.querySelector("[data-seedcard]"); if (c) c.scrollIntoView({ behavior: "smooth", block: "start" }); });
      const bindSeeds = () => v.querySelectorAll("select[data-seedprof]").forEach((s) => { s.onchange = async () => {
        const x = seedRows().find((r) => String(r.id) === s.dataset.seedprof), prev = x ? x.scan_profile : "";
        try { await api(`/targets/${s.dataset.seedprof}`, { method: "PUT", body: { scan_profile: s.value } }); toast(s.value ? `${x ? x.value : "Seed"} runs ${labelOf(s.value)}` : `${x ? x.value : "Seed"} uses the default again`);
          const S2 = await api("/policies/seeds").catch(() => null); if (S2) sp = S2; paint(); }
        catch (e) { toast(e.message, true); s.value = prev || ""; }
      }; });
      bindSeeds();
      on("[data-seedq]", (i) => { S.seedQ = i.value; const tb = v.querySelector("[data-seedrows]"); if (tb) { tb.innerHTML = seedBody(); bindSeeds(); } }, "oninput");
      on("[data-testall]", (b) => runTests(b));
      on("[data-ports]", (b) => editPorts(b.dataset.ports));
      on("[data-deepprof]", (b) => deepProfile(b.dataset.deepprof));
    }
    paint();
  }

  Object.assign(VIEWS, { policies: policiesView });   // the sidebar entry lives in app.js NAV, beside Scan Console
})();
