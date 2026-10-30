/* policy.js — Scan Console → Scan Policies (loads after recon.js and tools.js).
   Two policies: On-demand (every "Scan now" and every new seed) and Weekly (the recurring scan, with its own schedule
   switch). One policy is edited at a time, laid out as the pipeline it runs: each stage says what it takes in and what
   it hands to the next, and every tool is a tile — its switch turns it on or off, a click on the tile shows the exact
   command the scan will run (built by the scanner's own command builders) with every argument explained.
   Backend: GET / PUT /policies (easm/server.py over easm/policy.py); editing is admin-only. */
(function () {
  if (!document.getElementById("cmd-pre-css")) {
    const st = document.createElement("style"); st.id = "cmd-pre-css";
    // the dark command blocks inherited the light-theme selection colour: highlighted text was unreadable
    st.textContent = "pre::selection, pre *::selection { background:#3b82f6; color:#fff; } .cmd-pre::selection, .cmd-pre *::selection { background:#3b82f6; color:#fff; }";
    document.head.appendChild(st);
  }
  // knob is a sibling of the input (not nested in the track) so `peer-checked` can move it
  const sw = (on, attrs, disabled) => `<label class="relative inline-flex items-center ${disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer"} shrink-0" data-noopen><input type="checkbox" ${attrs} ${on ? "checked" : ""} ${disabled ? "disabled" : ""} class="sr-only peer"/><span class="block w-8 h-[18px] rounded-full bg-[#dfe3ea] peer-checked:bg-[#2f6bed] peer-focus-visible:ring-2 peer-focus-visible:ring-[#2f6bed]/40 transition-colors"></span><span class="pointer-events-none absolute left-[2px] top-[2px] size-[14px] rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-[14px]"></span></label>`;
  const sel = "h-7 rounded-md border border-[#e4e6eb] bg-white pl-2.5 pr-7 text-[12.5px] text-[#17181c] outline-none hover:border-[#cfd4dc] focus:border-[#2f6bed] focus:ring-2 focus:ring-[#2f6bed]/15";
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const NEEDS_VERIFY = ["udp", "katana", "nuclei", "web", "mirror"];
  const TOOL_KEYS = ["passive", "engines", "web"];
  const hours = (m) => m % 1440 === 0 ? plural(m / 1440, "day") : m % 60 === 0 ? plural(m / 60, "hour") : plural(m, "minute");
  const ICON = { ondemand: "lightning", weekly: "calendar-check" };
  const isOn = (p, k) => TOOL_KEYS.includes(k) ? p[k].length > 0 : k === "ports" || k === "deep" ? p[k] !== "off" : !!p[k];

  /* the pipeline, in the order the scan runs it: what each stage takes in and what it hands on */
  const STAGES = [
    { keys: ["passive"], icon: "binoculars", title: "Passive intel", tone: "#0e7c86",
      input: "The seed: IPs, ranges and domains", output: "Ports and CVEs other databases saw, sub-domains, hostnames, VirusTotal reputation",
      next: "Claimed ports go to nmap to be confirmed; nothing is sent to the target" },
    { keys: ["ports", "engines"], icon: "target", title: "Port discovery", tone: "#2f6bed",
      input: "Every address of the seed", output: "Open TCP ports per live host",
      next: "Handed to nmap verification" },
    { keys: ["verify"], icon: "crosshair", title: "Service verification", tone: "#5a3fd1",
      input: "Ports from discovery + ports claimed by passive sources + ports open in earlier scans + ~50 major ports",
      output: "Confirmed services, product and version, OS, version-matched CVEs with CVSS (vulners), Heartbleed, SMBv1",
      next: "Web services go to the web stages, every service to nuclei; ports not confirmed are closed" },
    { keys: ["udp"], icon: "broadcast", title: "UDP services", tone: "#5a3fd1",
      input: "Live hosts", output: "Open UDP services (DNS, SNMP, NTP, IKE, SIP …)", next: "Stored with the TCP services" },
    { keys: ["web", "katana"], icon: "globe", title: "Web & TLS", tone: "#c2410c",
      input: "HTTP(S) and TLS services nmap confirmed", output: "Title, technology stack, TLS grade and protocols, WAF / CDN, missing headers, nikto findings, crawled URLs",
      next: "URLs (and katana's extra pages) go to nuclei" },
    { keys: ["nuclei"], icon: "bug-beetle", title: "Vulnerability scan", tone: "#b91c1c",
      input: "Web URLs + crawled pages + every network service (ip:port)", output: "Findings with CVE, CVSS, KEV and EPSS",
      next: "Merged with nmap / passive / Nessus findings of the same weakness" },
    { keys: ["mirror"], icon: "camera", title: "Screenshots", tone: "#0f766e",
      input: "Web URLs", output: "A screenshot and an HTML snapshot of each site", next: "Shown on Web apps" },
    { keys: ["identity"], icon: "identification-card", title: "Ownership", tone: "#475569",
      input: "Hosts without an owner yet", output: "ASN, owner, network and country (RDAP / RIPEstat, cached a day)", next: "Shown on every asset" },
    { keys: ["bbot"], icon: "robot", title: "BBOT recon", tone: "#475569",
      input: "The seed", output: "Extra sub-domains and hosts", next: "New hosts join the next scan" },
    { keys: ["deep"], icon: "shield-check", title: "Deep scan", tone: "#1e40af",
      input: "Live hosts", output: "Nessus / OpenVAS plugin findings", next: "Merged with the findings above" },
  ];

  // section headings, by the index of the stage they open
  const GROUP_AT = { 0: "Discovery", 4: "Web & vulnerabilities", 7: "Enrichment" };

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
    let cur = (state.routeQuery || {}).policy && cads.includes(state.routeQuery.policy) ? state.routeQuery.policy : cads[0];
    const st = d.settings || {};
    const top = st.warm_top_ports || 1000;
    const dirty = () => JSON.stringify(work) !== JSON.stringify(d.policies);
    const changed = (cad, key) => JSON.stringify(work[cad][key]) !== JSON.stringify(d.defaults[cad][key]);
    const byKey = Object.fromEntries(d.steps.map((s) => [s.key, s]));
    const stepKeys = d.steps.map((s) => s.key);
    const toolLabel = (step, t) => (step.tool_labels || {})[t] || t;
    const DOC = () => window.TOOLDOC || { tools: {}, parse: () => ({ items: [] }) };
    const cmdsOf = (cad, key) => ((d.commands || {})[cad] || {})[key] || [];
    const SWEEP = { off: "Off", top: `Top ${top}`, auto: `Auto (top ${top}, full when due)`, full: "All 65,535 ports" };
    const DEEP = { off: "Off", due: "When due", on: "Every run" };

    /* a tool pill. Selectable tools toggle on click (on = filled light blue, off = plain grey); a code button that shows
       on hover opens the exact command. Fixed tools (nmap, nuclei …) are neutral pills that open their command. */
    /* is the tool there on the machines that scan? (this console, or the scanners on a remote-only console) */
    const TS = d.tool_status || {};
    const statusOf = (stepKey, tool) => {
      const k = stepKey === "mirror" ? "chromium" : stepKey === "deep" ? tool : tool;
      const a = TS[k], b = stepKey === "mirror" ? TS.httpx : null;
      if (!a) return null;
      if (b && !b.ok) return b;
      return a;
    };
    const dot = (st) => !st ? "" : `<span class="size-1.5 rounded-full shrink-0 ${st.ok ? "bg-[#22a06b]" : "bg-[#e5484d]"}" title="${esc(st.ok ? (st.where ? "Available · " + st.where : "Available") : st.note || "Not available")}"></span>`;
    /* a tool: a selectable one is a checkbox chip (ticked = runs in this policy), a fixed one (nmap, nuclei …) a plain
       chip; both carry the availability dot and a </> button that opens the exact command */
    const tile = (cad, stepKey, tool, label, on, toggle) => {
      const what = (DOC().tools[tool] || {}).what || "";
      const st = statusOf(stepKey, tool);
      const logo = `<span class="grid place-items-center size-4 shrink-0 ${on ? "" : "opacity-40 grayscale"}">${engIcon(tool, "14px")}</span>`;
      const code = `<button type="button" data-open="${stepKey}" data-tool="${esc(tool)}" title="Show the exact command" aria-label="Show the ${esc(label)} command"
        class="grid place-items-center size-6 -mr-1 rounded-md text-[#9aa1ab] hover:text-[#1e4fc2] hover:bg-[#eef3fb] transition-colors">${ph("code", "text-[13px]")}</button>`;
      if (toggle) {
        const box = `<span class="grid place-items-center size-4 rounded-[5px] border shrink-0 transition-colors ${on ? "bg-[#2f6bed] border-[#2f6bed] text-white" : "bg-white border-[#c9ced6]"}">${on ? ph("check", "text-[11px]") : ""}</span>`;
        return `<span class="inline-flex items-center gap-1 h-9 pl-1 pr-1.5 rounded-lg border transition-colors ${on ? "bg-white border-[#d6dbe3] shadow-[0_1px_2px_rgba(16,24,40,.05)]" : "bg-[#fafbfc] border-[#e8ebf0]"}">
          <button type="button" data-cad="${cad}" data-tstep="${stepKey}" data-tool="${esc(tool)}" ${canEdit ? "" : "disabled"} aria-pressed="${on}" title="${esc(what)}${canEdit ? (on ? " — click to leave it out" : " — click to run it") : ""}"
            class="inline-flex items-center gap-2 h-full px-2 rounded-md text-[12.5px] ${on ? "text-[#17181c] font-medium" : "text-[#8a919c]"} ${canEdit ? "cursor-pointer hover:bg-[#f5f7fa]" : "cursor-default"}">${box}${logo}<span class="whitespace-nowrap">${esc(label)}</span>${on ? dot(st) : ""}</button>${code}</span>`;
      }
      return `<span class="inline-flex items-center gap-2 h-9 pl-3 pr-1.5 rounded-lg border text-[12.5px] ${on ? "bg-white border-[#d6dbe3] text-[#17181c] font-medium" : "bg-[#fafbfc] border-[#e8ebf0] text-[#9aa1ab]"}" title="${esc(what)}">${logo}<span class="whitespace-nowrap">${esc(label)}</span>${on ? dot(st) : ""}${code}</span>`;
    };

    /* the stage controls (switch / select) for the edited policy */
    const control = (cad, key) => {
      const step = byKey[key], p = work[cad], dis = !canEdit, data = `data-cad="${cad}" data-step="${key}"`;
      if (!step) return "";
      if (step.type === "bool") return sw(!!p[key], `${data} aria-label="${esc(step.label)}"`, dis);
      if (step.type === "ports") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Port sweep">${Object.entries(SWEEP).map(([k, l]) => `<option value="${k}" ${p.ports === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      if (step.type === "deep") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Deep scan">${Object.entries(DEEP).map(([k, l]) => `<option value="${k}" ${p.deep === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      return sw(p[key].length > 0, `${data} data-group="1" aria-label="${esc(step.label)}"`, dis);
    };

    const stageCard = (cad, sg, i) => {
      const p = work[cad];
      const keys = sg.keys.filter((k) => byKey[k]);
      if (!keys.length) return "";
      const on = keys.some((k) => isOn(p, k));
      const edited = keys.some((k) => changed(cad, k)) || (keys.includes("passive") && ["reputation_feeds", "osint_sources"].some((k) => changed(cad, k)));
      let tiles = "";
      for (const k of keys) {
        const step = byKey[k];
        if (step.type === "tools") tiles += step.tools.map((t) => tile(cad, k, t, toolLabel(step, t), p[k].includes(t), true)).join("");
        else if (k === "ports") tiles += cmdsOf(cad, "ports").some((c) => c.tool === "nmap") ? tile(cad, "ports", "nmap", "nmap ping", p.ports !== "off", false) : "";
        else {
          const tools = [...new Set(cmdsOf(cad, k).map((c) => c.tool))];
          const names = tools.length ? tools : [{ verify: "nmap", udp: "nmap", katana: "katana", nuclei: "nuclei", mirror: "httpx", identity: "rdap", bbot: "bbot", deep: st.deep_scan_engine === "openvas" ? "openvas" : "nessus" }[k] || k];
          tiles += names.map((t) => tile(cad, k, t, k === "katana" ? "katana" : k === "mirror" ? "httpx screenshots" : k === "udp" ? "nmap UDP" : t, isOn(p, k), false)).join("");
        }
      }
      tiles += extraFor(cad, keys);
      const panels = panelsFor(cad, keys);
      if (keys.includes("ports")) return stageRow(cad, sg, i, on, edited, tiles, `<span class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-[#f1f3f6] text-[12px] text-[#3c4048] whitespace-nowrap" title="The sweep is fixed: masscan over all 65,535 ports, then nmap verifies what it found">${ph("lock-simple", "text-[12px] text-[#9aa1ab]")}All 65,535 ports · one pass up to ${esc(String(st.full_sweep_one_stage_max || 256))} addresses</span>`, panels);
      const controls = keys.map((k) => `<span class="inline-flex items-center gap-2">${keys.length > 1 ? `<span class="text-[11.5px] text-[#8a919c]">${esc({ ports: "Sweep", engines: "Engine", web: "Web/TLS", katana: "Crawl" }[k] || byKey[k].label)}</span>` : ""}${control(cad, k)}</span>`).join("");
      return stageRow(cad, sg, i, on, edited, tiles, controls, panels);
    };
    /* what a stage holds beyond its tools: the reputation feeds and OSINT sources (each selectable, with whether it
       will return anything), the exact port lists nmap probes, and the Nessus / OpenVAS scan profile */
    const SD = d.sources_detail || {}, PL = d.port_lists || {}, DP = d.deep_profile || {};
    const KEYSTATE = { ready: ["Key set", "text-[#1e7f4f] bg-[#e7f5ee]"], keyless: ["No key needed", "text-[#4b5563] bg-[#f1f3f6]"], "needs key": ["Needs API key", "text-[#9a6200] bg-[#fdf3dc]"] };
    const sourcePanel = (cad, stepKey, title, hint, detail) => {
      const step = byKey[stepKey]; if (!step) return "";
      const chosen = new Set(work[cad][stepKey] || []);
      const info = Object.fromEntries((detail || []).map((x) => [x.key === "otx-dns" ? "alienvault" : x.key, x]));
      const items = step.tools.map((t) => {
        const on = chosen.has(t), x = info[t] || {}, ks = KEYSTATE[x.state] || KEYSTATE.keyless;
        return `<button type="button" data-cad="${cad}" data-tstep="${stepKey}" data-tool="${esc(t)}" ${canEdit ? "" : "disabled"} aria-pressed="${on}"
          class="flex items-center gap-2.5 w-full text-left px-3 py-2 rounded-lg border transition-colors ${on ? "bg-white border-[#d6dbe3]" : "bg-transparent border-transparent hover:bg-white/70"} ${canEdit ? "cursor-pointer" : "cursor-default"}">
          <span class="grid place-items-center size-4 rounded-[5px] border shrink-0 ${on ? "bg-[#2f6bed] border-[#2f6bed] text-white" : "bg-white border-[#c9ced6]"}">${on ? ph("check", "text-[11px]") : ""}</span>
          <span class="flex-1 min-w-0 truncate text-[12.5px] ${on ? "text-[#17181c] font-medium" : "text-[#6b7280]"}">${esc(toolLabel(step, t))}</span>
          <span class="shrink-0 rounded-md px-1.5 py-0.5 text-[10.5px] ${x.on === false ? "text-[#9aa1ab] bg-[#f3f4f6]" : ks[1]}" title="${x.state === "needs key" ? "Returns nothing until its API key is set on Connectors" : ""}">${x.on === false ? "Off in Settings" : ks[0]}</span></button>`;
      }).join("");
      return `<div class="rounded-xl bg-[#f7f9fc] border border-[#eef0f3] p-3">
        <div class="flex items-center gap-2 px-1 pb-2"><span class="text-[12.5px] font-semibold text-[#17181c]">${title}</span><span class="text-[11.5px] text-[#8a919c]">${chosen.size} of ${step.tools.length} selected</span>
          ${canEdit ? `<span class="ml-auto flex items-center gap-2 text-[11.5px]"><button type="button" data-srcall="${stepKey}" data-cad="${cad}" class="text-[#2f6bed] hover:underline">All</button><span class="text-[#d0d5dd]">·</span><button type="button" data-srcnone="${stepKey}" data-cad="${cad}" class="text-[#6b7280] hover:underline">None</button></span>` : ""}</div>
        <p class="px-1 pb-2 text-[11.5px] text-[#8a919c]">${hint}</p>
        <div class="grid sm:grid-cols-2 xl:grid-cols-3 gap-1">${items}</div></div>`;
    };
    const panelsFor = (cad, keys) => {
      if (!keys.includes("passive")) return "";
      const ps = new Set(work[cad].passive || []);
      const out = [];
      if (ps.has("reputation")) out.push(sourcePanel(cad, "reputation_feeds", "Reputation feeds", "Asked about every address: is it known for malware, abuse or exposure?", SD.reputation));
      if (ps.has("osint")) out.push(sourcePanel(cad, "osint_sources", "OSINT sources", "Queried for domain seeds to find more sub-domains.", SD.osint));
      return out.length ? `<div class="grid gap-3 ${out.length > 1 ? "2xl:grid-cols-2" : ""}">${out.join("")}</div>` : "";
    };
    const portBtn = (proto) => { const n = (PL[proto] || []).length;
      return `<button type="button" data-ports="${proto}" class="inline-flex items-center gap-1.5 h-9 px-3 rounded-lg border border-dashed border-[#c9ced6] bg-white text-[12.5px] text-[#3c4048] hover:border-[#2f6bed] hover:text-[#1e4fc2] transition-colors" title="See and change the ${proto.toUpperCase()} ports nmap always checks">${ph("list-numbers", "text-[13px]")}${n} ${proto.toUpperCase()} ports${PL[proto + "_custom"] ? ' <span class="text-[#9a6200]">· custom</span>' : ""}${ph("pencil-simple", "text-[12px] text-[#9aa1ab]")}</button>`; };
    const extraFor = (cad, keys) => {
      const p = work[cad];
      if (keys.includes("verify") && p.verify) return portBtn("tcp");
      if (keys.includes("udp") && p.udp) return portBtn("udp");
      if (keys.includes("deep") && p.deep !== "off") {
        const eng = String(DP.engine || "").split(",").filter((x) => x && x !== "off");
        return eng.map((e) => `<button type="button" data-profile="${e}" class="inline-flex items-center gap-1.5 h-9 px-3 rounded-lg border border-dashed border-[#c9ced6] bg-white text-[12.5px] text-[#3c4048] hover:border-[#2f6bed] hover:text-[#1e4fc2] transition-colors" title="The ${e === "openvas" ? "OpenVAS scan config" : "Nessus template / policy"} the deep scan uses">${ph("sliders-horizontal", "text-[13px]")}${e === "openvas" ? "OpenVAS profile" : "Nessus profile"}: <b class="font-medium">${esc((e === "openvas" ? DP.openvas : DP.nessus) || (e === "openvas" ? "Full and fast" : "Basic Network Scan"))}</b>${ph("pencil-simple", "text-[12px] text-[#9aa1ab]")}</button>`).join("");
      }
      return "";
    };
    const stageRow = (cad, sg, i, on, edited, tiles, controls, panels = "") => `<div class="px-5 py-4 transition-colors ${on ? "" : "bg-[#fcfcfd]"}">
        <div class="flex items-start gap-3.5">
          <span class="size-9 rounded-xl grid place-items-center shrink-0 transition-colors" style="${on ? `background:${sg.tone}14;color:${sg.tone}` : "background:#f3f4f6;color:#b6bcc5"}">${ph(sg.icon, "text-[18px]")}</span>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
              <span class="text-[14px] font-semibold ${on ? "text-[#17181c]" : "text-[#9aa1ab]"}">${esc(sg.title)}</span>${edited ? `<span class="rounded-md px-1.5 py-0.5 text-[10.5px] font-medium bg-[#fdf3dc] text-[#9a6200]" title="Changed from the default">edited</span>` : ""}
              <div class="ml-auto flex flex-wrap items-center gap-3">${controls}</div></div>
            <p class="text-[12.5px] leading-relaxed text-[#6b7280] mt-0.5 max-w-[90ch]">${esc(sg.output)}</p>
            ${on ? `<div class="flex flex-wrap items-center gap-2 mt-3">${tiles}</div>${panels ? `<div class="mt-3">${panels}</div>` : ""}` : `<p class="text-[12px] text-[#9aa1ab] mt-2">Off in this policy — switch it on to choose its tools.</p>`}
          </div></div></div>`;
    /* stages grouped into cards: Discovery, Web & vulnerabilities, Enrichment */
    const groupsHtml = (cad) => {
      const p = work[cad], out = [];
      let cur_ = null;
      STAGES.forEach((sg, i) => {
        if (GROUP_AT[i]) { cur_ = { title: GROUP_AT[i], rows: [], on: 0, n: 0 }; out.push(cur_); }
        const html = stageCard(cad, sg, i); if (!html) return;
        cur_.rows.push(html); cur_.n += 1; if (sg.keys.some((k) => byKey[k] && isOn(p, k))) cur_.on += 1;
      });
      return out.filter((g) => g.rows.length).map((g) => `<section class="card overflow-hidden">
        <div class="flex items-center gap-2 px-5 py-3 border-b border-[#eef0f3]"><span class="text-[13px] font-semibold text-[#17181c]">${g.title}</span><span class="text-[12px] text-[#8a919c]">${g.on} of ${g.n} on</span></div>
        <div class="divide-y divide-[#f0f1f4]">${g.rows.join("")}</div></section>`).join("");
    };

    const policyTab = (c) => {
      const cd = d.cadences.find((x) => x.key === c);
      const edited = stepKeys.some((k) => changed(c, k));
      const active = c === cur;
      return `<button data-pol="${c}" class="inline-flex items-center gap-1.5 h-7 px-3 rounded-md text-[12.5px] font-medium transition-all ${active ? "bg-white text-[#17181c] shadow-[0_1px_2px_rgba(16,24,40,.08)] ring-1 ring-[#e4e6eb]" : "text-[#6b7280] hover:text-[#17181c]"}">
        ${ph(ICON[c] || "sliders-horizontal", `text-[15px] ${active ? "text-[#2f6bed]" : ""}`)}${esc(cd.label)}${edited ? `<span class="size-1.5 rounded-full bg-[#e8a317]" title="Custom"></span>` : ""}</button>`;
    };

    const whereBanner = () => {
      const nodes = d.scanners || [];
      const missing = Object.entries(TS).filter(([k, v]) => !v.ok && !["openvas", "nessus", "theharvester", "amass", "asnmap", "mapcidr", "gau", "cdncheck"].includes(k)).map(([k]) => k);
      const where = d.remote_only
        ? (nodes.length ? `Every tool runs on your scanners (${nodes.map((n) => `${esc(n.name)}${n.online ? "" : " · offline"}`).join(", ")}); this console only plans the scan and stores the results. The dots show what those scanners report.`
          : "This console has no scan tools and no scanner is registered yet: nothing can run. Add one on the Scanners page.")
        : `Tools run on this server${nodes.length ? ", and on the scanner a seed is pinned to" : ""}. The dots show what is installed.`;
      return `<div class="card px-4 py-3 flex items-start gap-3 text-[12.5px]"><span class="size-8 rounded-lg grid place-items-center shrink-0 ${d.remote_only && !nodes.length ? "bg-[#fdecec] text-[#c4302b]" : "bg-[#eef3fb] text-[#2f6bed]"}">${ph(d.remote_only ? "hard-drives" : "desktop-tower", "text-[16px]")}</span>
        <div class="min-w-0 flex-1"><div class="text-[#17181c]">${where}</div>
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1 mt-1.5 text-[11.5px] text-[#6b7280]"><span class="inline-flex items-center gap-1.5"><span class="size-1.5 rounded-full bg-[#22a06b]"></span>available</span><span class="inline-flex items-center gap-1.5"><span class="size-1.5 rounded-full bg-[#e5484d]"></span>missing — the scan skips it and says so</span>${missing.length ? `<span class="text-[#c4302b]">Missing: ${esc(missing.join(", "))}</span>` : ""}</div></div></div>`;
    };

    function paint() {
      const now = Date.now();
      const nextRun = (s) => {
        const mins = s.schedule_minutes || (d.weekly_enabled ? 7 * 1440 : 0);
        if (!mins) return `<span class="text-muted">not scheduled</span>`;
        const last = [s.last_scan_at, s.last_attempt].filter(Boolean).sort().pop();
        if (!last) return `<span class="font-medium text-fg">next scheduler tick</span>`;
        const due = new Date(last).getTime() + mins * 60000;
        return due <= now ? `<span class="font-medium text-fg">due now</span>` : `<span class="text-fg2">${esc(dshort(new Date(due).toISOString()))}</span>`;
      };
      const seeds = (d.seeds || []).map((s) => `<tr class="border-b border-border/40 last:border-0"><td class="pl-4 pr-2 py-2 font-mono text-[12px]">${esc(s.value)}</td><td class="px-2 py-2 text-fg2">${s.schedule_minutes ? "own: every " + hours(s.schedule_minutes) : d.weekly_enabled ? "weekly" : "—"}</td><td class="px-2 pr-4 py-2 text-right">${nextRun(s)}</td></tr>`).join("");
      const p = work[cur];
      const mainKeys = stepKeys.filter((k) => !byKey[k].sub_of);
      const nOn = mainKeys.filter((k) => isOn(p, k)).length;
      const facts = [[`${nOn} of ${mainKeys.length}`, "stages on"], [SWEEP[p.ports] || p.ports, "port sweep"], [DEEP[p.deep] || p.deep, "deep scan"]];
      const cd = d.cadences.find((x) => x.key === cur) || {};
      v.innerHTML = `<div class="space-y-4 anim pb-16">
        <section class="card p-5">
          <div class="flex flex-wrap items-center gap-3">
            <div class="inline-flex p-1 rounded-xl bg-[#f1f3f6]">${cads.map(policyTab).join("")}</div>
            ${cur === "weekly" ? `<label class="inline-flex items-center gap-2.5 h-9 px-3 rounded-lg border border-[#e8ebf0] text-[12.5px] text-[#3c4048]">Run every week ${sw(!!d.weekly_enabled, `id="pol-weekly" aria-label="Run the weekly scan"`, !canEdit)}</label>` : ""}
            <span class="ml-auto flex items-center gap-2">${canEdit ? `<button id="pol-reset" class="h-9 px-3.5 rounded-lg text-[12.5px] text-[#3c4048] border border-[#e8ebf0] hover:bg-[#f5f7fa]">Reset to defaults</button>` : `<span class="text-[12px] text-[#6b7280]">${ph("lock-simple", "text-[13px]")} Admin only</span>`}</span></div>
          ${cd.note ? `<p class="mt-3 text-[12.5px] leading-relaxed text-[#6b7280] max-w-[110ch]">${esc(cd.note)}</p>` : ""}
          <div class="mt-4 grid grid-cols-3 gap-3 max-w-[640px]">${facts.map(([v_, l]) => `<div class="rounded-xl bg-[#f7f9fc] px-3.5 py-2.5"><div class="text-[11.5px] text-[#8a919c]">${l}</div><div class="text-[14px] font-semibold text-[#17181c] mt-0.5">${esc(v_)}</div></div>`).join("")}</div>
        </section>
        ${whereBanner()}
        ${groupsHtml(cur)}
        <details class="card overflow-hidden"><summary class="px-4 py-3 cursor-pointer text-[12.5px] font-semibold flex items-center gap-2 list-none">${ph("calendar-blank", "text-[15px] text-[#6b7280]")}Schedule <span class="ml-auto text-[12px] font-normal text-[#6b7280]">${d.weekly_enabled ? "Weekly on" : "Weekly off"} · ${plural((d.seeds || []).length, "seed")}</span>${ph("caret-down", "text-[13px] text-[#9aa1ab]")}</summary>
          <table data-native-filters="1" class="w-full text-[12.5px] border-t border-[#eef0f3]"><thead><tr class="text-left text-[11px] text-[#6b7280]"><th class="pl-5 py-2 font-medium">Seed</th><th class="px-2 py-2 font-medium">Repeats</th><th class="px-2 pr-5 py-2 text-right font-medium">Next run</th></tr></thead><tbody>${seeds || `<tr><td colspan="3" class="px-5 py-3 text-[#6b7280]">No enabled seeds.</td></tr>`}</tbody></table></details>
      </div>
      ${canEdit && dirty() ? `<div class="pol-savebar fixed bottom-14 left-1/2 -translate-x-1/2 z-[60] flex items-center gap-3 rounded-xl bg-[#17181c] text-white pl-4 pr-2 py-2 shadow-[0_12px_32px_-8px_rgba(16,24,40,.45)]">
        <span class="inline-flex items-center gap-2 text-[12.5px]"><span class="size-2 rounded-full bg-[#f5a524]"></span>Unsaved changes to the ${esc(cd.label || "")}</span>
        <button type="button" data-discard class="h-8 px-3 rounded-lg text-[12.5px] text-white/80 hover:text-white hover:bg-white/10">Discard</button>
        <button id="pol-save" type="button" class="h-8 px-4 rounded-lg text-[12.5px] font-medium bg-[#2f6bed] hover:bg-[#245bd6]">Save changes</button></div>` : ""}`;
      bind();
    }

    /* the command drawer: what this tool runs in the chosen policy, every argument explained, and what it feeds */
    function openCommands(stepKey, tool) {
      document.querySelectorAll(".pol-cmd-drawer").forEach((e) => e.remove());
      const D = DOC();
      const key = stepKey === "engines" ? "ports" : stepKey;
      const stage = STAGES.find((sg) => sg.keys.includes(stepKey)) || {};
      const block = (c) => {
        const p = c.kind === "cmd" ? D.parse(c.cmd) : { items: [] };
        return `<div class="rounded-xl border border-border overflow-hidden">
          <div class="px-3.5 py-2.5 flex items-center gap-2 flex-wrap bg-surface2/60 border-b border-border/70">
            <span class="rounded px-1.5 py-0.5 text-[10.5px] font-medium ${c.kind === "cmd" ? "bg-[#eef3fb] text-[#1e50c9]" : "bg-[#ecf7f0] text-[#1e7f4f]"}">${c.kind === "cmd" ? "runs on the scanner" : "API call · no packets to the target"}</span>
            ${c.note ? `<span class="text-[11.5px] text-fg2">${esc(c.note)}</span>` : ""}
            <button data-copy="${esc(c.cmd)}" class="ml-auto inline-flex items-center gap-1 text-[11.5px] text-[#1e50c9] hover:underline">${ph("copy", "text-[12px]")}Copy</button></div>
          <pre class="cmd-pre bg-[#0f141a] text-[#d7e2ee] px-3.5 py-2.5 text-[11.5px] leading-relaxed whitespace-pre-wrap break-all m-0 max-h-[140px] overflow-auto">${c.kind === "cmd" ? '<span class="text-[#7dd3fc]">$</span> ' : ""}${esc(c.cmd)}</pre>
          ${p.items.length ? `<details class="group/a border-t border-border/60"><summary class="list-none cursor-pointer px-3.5 py-2 text-[11.5px] font-medium text-fg2 hover:bg-surface2/60 flex items-center gap-1.5">${ph("caret-right", "text-[11px] transition-transform group-open/a:rotate-90")}Arguments explained <span class="text-muted font-normal">(${p.items.length})</span></summary>
            <table data-native-filters="1" class="w-full table-fixed text-[11.5px]"><colgroup><col style="width:22%"><col style="width:36%"><col></colgroup><tbody>${p.items.map((x) => `<tr class="border-t border-border/50 align-top"><td class="pl-3.5 pr-2 py-1.5 font-mono whitespace-normal break-all ${x.flag ? "text-[#1e50c9]" : "text-muted"}">${x.flag ? esc(x.flag) : "target"}</td><td class="px-2 py-1.5 font-mono whitespace-normal break-all"><span class="block max-h-[84px] overflow-y-auto whitespace-normal">${x.value != null ? esc(x.value) : ""}</span></td><td class="pr-3.5 py-1.5 text-fg2 whitespace-normal break-words">${esc(x.meaning === "target" ? "What the tool runs against" : x.meaning || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}
        </div>`;
      };
      // the commands come from the SAVED policy; a tool switched on but not saved yet has none to show
      const offWhy = (c) => {
        const p = work[c], st_ = byKey[stepKey];
        const onNow = st_ && st_.type === "tools" ? (p[stepKey] || []).includes(tool) : isOn(p, key);
        const onSaved = st_ && st_.type === "tools" ? ((d.policies[c] || {})[stepKey] || []).includes(tool) : isOn(d.policies[c] || {}, key);
        if (onNow && !onSaved) return "Switched on but not saved yet — save the policy and the exact command appears here.";
        if (!onNow) return `${esc(tool)} is off in this policy, so nothing runs. ${canEdit ? "Click its name to switch it on." : ""}`;
        return "This step has no command preview (it runs only when its condition is met during the scan).";
      };
      const cols = [cur].map((c) => {
        const all = cmdsOf(c, key);
        const list = tool ? all.filter((x) => x.tool === tool) : all;
        const cdx = d.cadences.find((x) => x.key === c);
        return `<section><div class="flex items-center gap-1.5 mb-2 text-[12.5px] font-semibold text-fg">${ph(ICON[c] || "sliders-horizontal", "text-[14px] text-[#2f6bed]")}${esc(cdx.label)}</div>
          ${list.length ? `<div class="space-y-2">${list.map(block).join("")}</div>` : `<div class="rounded-xl border border-dashed border-border px-3 py-4 text-[12px] text-muted">${offWhy(c)}</div>`}</section>`;
      }).join("");
      const what = (D.tools[tool] || {}).what || "";
      const dr = document.createElement("div");
      dr.className = "pol-cmd-drawer fixed inset-0 z-[80] flex justify-end";
      dr.innerHTML = `<div data-x class="absolute inset-0 bg-black/30"></div>
        <aside class="relative h-full w-full max-w-[820px] bg-surface shadow-2xl overflow-y-auto">
          <div class="sticky top-0 z-[1] bg-surface border-b border-border px-5 py-4 flex items-start gap-3">
            <span class="size-10 rounded-xl grid place-items-center shrink-0 bg-[#f4f6f9] border border-border/70">${engIcon(tool, "20px")}</span>
            <div class="flex-1 min-w-0"><div class="text-[16px] font-semibold">${esc(tool)} <span class="text-muted font-normal text-[13px]">· ${esc(stage.title || stepKey)}</span></div>
              ${what ? `<div class="text-[12px] text-fg2 mt-0.5">${esc(what)}</div>` : ""}</div>
            <button type="button" data-x class="size-8 grid place-items-center rounded-lg hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
          <div class="p-5 space-y-5">
            <div class="grid gap-5">${cols}</div></div></aside>`;
      document.body.appendChild(dr);
      dr.querySelectorAll("[data-x]").forEach((x) => x.onclick = () => dr.remove());
      dr.querySelectorAll("[data-copy]").forEach((b) => b.onclick = () => { navigator.clipboard?.writeText(b.dataset.copy); toast("Command copied"); });
      const esc_ = (e) => { if (e.key === "Escape") { dr.remove(); document.removeEventListener("keydown", esc_); } };
      document.addEventListener("keydown", esc_);
      window.addEventListener("hashchange", () => dr.remove(), { once: true });   // never outlive the page it belongs to
    }

    /* the TCP / UDP port lists nmap always probes: shared by both policies, editable, resettable to the built-in list */
    function editPorts(proto) {
      const cur_ = (PL[proto] || []).join(", "), dflt = (PL[proto + "_default"] || []).join(", ");
      const dlg = dialogShell({ title: `${proto.toUpperCase()} ports nmap always checks`, verb: "Save ports", icon: "list-numbers",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${proto === "tcp" ? "On every live host, nmap verifies these TCP ports on top of what the discovery sweep found — so a sweep that missed 22 or 3389 never leaves it unchecked." : "The UDP pass probes these ports on every live host (DNS, SNMP, NTP, IKE, SIP, telecom …)."} Applies to both policies. Numbers and ranges, e.g. <span class="font-mono">22, 80, 8000-8100</span>.</p>
          <textarea data-pl rows="7" ${canEdit ? "" : "disabled"} class="w-full rounded-lg border border-border px-3 py-2 font-mono text-[12px] leading-relaxed outline-none focus:border-borderStrong">${esc(cur_)}</textarea>
          <div class="flex items-center justify-between text-[11.5px] text-muted"><span data-plc></span><button type="button" data-pld class="text-accent hover:underline">Reset to the built-in list (${(PL[proto + "_default"] || []).length})</button></div>` });
      dlg.panel.style.width = "min(640px, 96vw)";
      const ta = dlg.panel.querySelector("[data-pl]"), cnt = dlg.panel.querySelector("[data-plc]");
      const count = () => { cnt.textContent = `${(ta.value.match(/\d+(\s*-\s*\d+)?/g) || []).length} entries`; };
      ta.oninput = count; count();
      dlg.panel.querySelector("[data-pld]").onclick = () => { ta.value = dflt; count(); };
      dlg.form.onsubmit = async (e) => {
        e.preventDefault(); if (!canEdit) { dlg.close(); return; }
        const val = ta.value.trim() === dflt ? "" : ta.value.trim();
        try { await api("/settings", { method: "PUT", body: { [proto + "_major_ports"]: val } }); dlg.close(); toast(`${proto.toUpperCase()} ports saved`); policiesView(v); }
        catch (err) { const eb = dlg.panel.querySelector("[data-err]"); eb.textContent = err.message; eb.classList.remove("hidden"); }
      };
    }
    /* which Nessus template / policy or OpenVAS scan config the deep scan uses */
    async function chooseProfile(engine) {
      let pr = null; try { pr = await api("/deep/profiles"); } catch (_e) { pr = null; }
      const P = (pr || {})[engine] || { options: [], current: "" };
      const cur_ = (engine === "openvas" ? DP.openvas : DP.nessus) || "";
      const opts = [...new Set([...(cur_ ? [cur_] : []), ...(P.options || [])])];
      const dlg = dialogShell({ title: `${engine === "openvas" ? "OpenVAS scan config" : "Nessus scan profile"}`, verb: "Use this profile", icon: "sliders",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${P.live ? "Read from the server just now." : `Standard names${P.error ? " — the server could not be read from this console (" + esc(P.error) + ")" : ""}; the scanner running the deep scan looks the name up on its side.`} Type another name to use a custom ${engine === "openvas" ? "config" : "template or saved policy"}.</p>
          <input data-prof list="prof-list" value="${esc(cur_)}" placeholder="${engine === "openvas" ? "Full and fast" : "Basic Network Scan"}" class="h-10 w-full rounded-lg border border-border px-3 text-[13px] outline-none focus:border-borderStrong" ${canEdit ? "" : "disabled"}/>
          <datalist id="prof-list">${opts.map((o) => `<option value="${esc(o)}"></option>`).join("")}</datalist>
          <div class="flex flex-wrap gap-1.5">${opts.slice(0, 14).map((o) => `<button type="button" data-po="${esc(o)}" class="h-7 px-2.5 rounded-md border border-border text-[12px] hover:border-borderStrong ${o === cur_ ? "border-accent/50 bg-accent/10 text-accent" : "text-fg2"}">${esc(o)}</button>`).join("")}</div>` });
      dlg.panel.style.width = "min(560px, 96vw)";
      const inp = dlg.panel.querySelector("[data-prof]");
      dlg.panel.querySelectorAll("[data-po]").forEach((b) => b.onclick = () => { inp.value = b.dataset.po; dlg.panel.querySelectorAll("[data-po]").forEach((x) => x.classList.toggle("text-accent", x === b)); });
      dlg.form.onsubmit = async (e) => {
        e.preventDefault(); if (!canEdit) { dlg.close(); return; }
        try { await api("/settings", { method: "PUT", body: { [engine === "openvas" ? "openvas_config" : "nessus_policy"]: inp.value.trim() } }); dlg.close(); toast("Deep-scan profile saved"); policiesView(v); }
        catch (err) { const eb = dlg.panel.querySelector("[data-err]"); eb.textContent = err.message; eb.classList.remove("hidden"); }
      };
    }

    function bind() {
      v.querySelectorAll("[data-discard]").forEach((b) => b.onclick = () => { work = clone(d.policies); paint(); });
      v.querySelectorAll("[data-srcall],[data-srcnone]").forEach((b) => b.onclick = () => {
        const k = b.dataset.srcall || b.dataset.srcnone, p = work[b.dataset.cad];
        p[k] = b.dataset.srcall ? clone(byKey[k].tools) : []; paint(); });
      v.querySelectorAll("[data-ports]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); editPorts(b.dataset.ports); });
      v.querySelectorAll("[data-profile]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); chooseProfile(b.dataset.profile); });
      v.querySelectorAll("[data-pol]").forEach((b) => b.onclick = () => { cur = b.dataset.pol; paint(); });
      v.querySelectorAll("[data-open]").forEach((t) => t.onclick = (e) => { e.stopPropagation(); openCommands(t.dataset.open, t.dataset.tool); });
      v.querySelectorAll("input[data-step]").forEach((inp) => inp.onchange = () => {
        const p = work[inp.dataset.cad], k = inp.dataset.step;
        if (inp.dataset.group) {
          const dflt = (d.defaults[inp.dataset.cad] || {})[k] || [];
          p[k] = inp.checked ? clone(dflt.length ? dflt : byKey[k].tools.slice(0, 1)) : [];
        } else p[k] = inp.checked;
        settle(p, k, byKey); paint();
      });
      v.querySelectorAll("select[data-step]").forEach((s) => s.onchange = () => { const p = work[s.dataset.cad]; p[s.dataset.step] = s.value; settle(p, s.dataset.step, byKey); paint(); });
      v.querySelectorAll("button[data-tstep]").forEach((b) => b.onclick = () => {
        const p = work[b.dataset.cad], k = b.dataset.tstep, t = b.dataset.tool;
        const set = new Set(p[k]); set.has(t) ? set.delete(t) : set.add(t);
        p[k] = byKey[k].tools.filter((x) => set.has(x)); settle(p, k, byKey); paint();
      });
      const wk = $("#pol-weekly", v);
      if (wk) wk.onchange = async () => {
        try { const was = dirty(); d = { ...(await api("/policies", { method: "PUT", body: { weekly_enabled: wk.checked } })) }; if (!was) work = clone(d.policies); paint(); toast(wk.checked ? "Weekly scan switched on" : "Weekly scan switched off"); }
        catch (e) { toast(e.message, true); wk.checked = !wk.checked; }
      };
      const reset = $("#pol-reset", v), save = $("#pol-save", v);
      if (reset) reset.onclick = () => { work = clone(d.defaults); paint(); toast("Defaults restored — save to apply"); };
      if (save) save.onclick = async () => {
        save.disabled = true;
        try { d = await api("/policies", { method: "PUT", body: { policies: work } }); work = clone(d.policies); paint(); toast("Scan policies saved"); }
        catch (e) { toast(e.message, true); save.disabled = false; }
      };
    }
    paint();
  }

  Object.assign(VIEWS, { policies: policiesView });   // the sidebar entry lives in app.js NAV, beside Scan Console
})();
