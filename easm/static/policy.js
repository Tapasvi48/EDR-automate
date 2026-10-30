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

    /* ---- real status of every tool / source (server: _policy_tool_status) ---- */
    let TS = d.tool_status || {};
    const RUN = TS._runner || {};
    const SD = d.sources_detail || {}, PL = d.port_lists || {}, DP = d.deep_profile || {};
    const TONE = { ok: ["#1e7f4f", "#e7f5ee", "#22a06b"], warn: ["#9a6200", "#fdf3dc", "#e8a317"], fail: ["#b42318", "#fdecec", "#e5484d"] };
    const statusKey = (stepKey, tool) => stepKey === "mirror" ? "chromium" : tool;
    const phd = (name, cls = "") => `<i class="ph-duotone ph-${name} ${cls}" aria-hidden="true"></i>`;
    const badge = (st, big) => { if (!st) return ""; const t = TONE[st.state] || TONE.warn;
      return `<span class="inline-flex items-center gap-1.5 ${big ? "h-7 px-2.5 text-[12px]" : "h-6 px-2 text-[11.5px]"} rounded-full font-medium whitespace-nowrap" style="color:${t[0]};background:${t[1]}"><span class="relative flex size-2"><span class="absolute inline-flex size-full rounded-full opacity-60 ${st.state === "ok" ? "animate-ping" : ""}" style="background:${t[2]}"></span><span class="relative inline-flex size-2 rounded-full" style="background:${t[2]}"></span></span>${esc(st.label)}</span>`; };
    const ago = (iso) => { if (!iso) return ""; const sec = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
      return sec < 60 ? "just now" : sec < 3600 ? `${Math.round(sec / 60)} min ago` : sec < 86400 ? `${Math.round(sec / 3600)} h ago` : `${Math.round(sec / 86400)} d ago`; };
    /* which tools a stage shows, in order: [stepKey, tool, label, selectable] */
    const stageTools = (sg) => {
      const out = [];
      for (const k of sg.keys) {
        const step = byKey[k]; if (!step) continue;
        if (step.type === "tools") step.tools.forEach((t) => out.push([k, t, toolLabel(step, t), true]));
        else if (k === "verify") out.push([k, "nmap", "nmap", false]);
        else if (k === "udp") out.push([k, "nmap", "nmap (UDP)", false]);
        else if (k === "katana") out.push([k, "katana", "katana crawler", false]);
        else if (k === "nuclei") out.push([k, "nuclei", "nuclei", false]);
        else if (k === "mirror") out.push([k, "httpx", "httpx + Chromium", false]);
        else if (k === "identity") out.push([k, "rdap", "RDAP / RIPEstat", false]);
        else if (k === "bbot") out.push([k, "bbot", "BBOT", false]);
        else if (k === "deep") String(DP.engine || "nessus").split(",").filter((e) => e && e !== "off").forEach((e) => out.push([k, e, e === "openvas" ? "OpenVAS" : "Nessus", false]));
      }
      return out;
    };
    const TOOL_WHAT = { internetdb: "Ports, CVEs and names Shodan already recorded", crtsh: "Certificate-transparency names",
      reputation: "Malware / abuse / exposure reputation of each address", subfinder: "Passive sub-domain enumeration", dnsx: "Resolves the names found",
      takeover: "Dangling CNAMEs a third party could claim", osint: "More sub-domains from public databases", masscan: "Fast raw SYN port sweep",
      naabu: "Second sweep engine (halves each engine's rate)", rdap: "Owner, ASN and country of each host", bbot: "Recursive recon (slow)",
      nessus: "Plugin-based deep vulnerability scan", openvas: "Greenbone deep vulnerability scan" };
    const stageState = (cad, sg) => {
      const p = work[cad];
      const on = sg.keys.some((k) => byKey[k] && isOn(p, k));
      if (!on) return { on, worst: null, n: 0 };
      const tools = stageTools(sg).filter(([k, t, , selectable]) => !selectable || (p[k] || []).includes(t));
      const states = tools.map(([k, t]) => (TS[statusKey(k, t)] || {}).state).filter(Boolean);
      return { on, worst: states.includes("fail") ? "fail" : states.includes("warn") ? "warn" : states.length ? "ok" : null, n: tools.length,
               bad: states.filter((x) => x !== "ok").length };
    };
    const TEST_OF = { reputation: "reputation", osint: "osint", masscan: "masscan", naabu: "naabu", rdap: "rdap" };
    const SRC_TEST = { virustotal: "virustotal", alienvault: "alienvault", abuseipdb: "abuseipdb", leakix: "leakix", urlhaus: "urlhaus",
      hackertarget: "osint_hackertarget", wayback: "osint_wayback", certspotter: "osint_certspotter", anubis: "osint_anubis", rapiddns: "osint_rapiddns",
      urlscan: "urlscan_key", securitytrails: "securitytrails_key", chaos: "chaos_key", gau: "gau" };
    /* a pill switch for including a tool / source in this policy (the button keeps the data-tstep contract) */
    const pill = (cad, stepKey, tool, on, label) => `<button type="button" role="switch" aria-checked="${on}" aria-label="Include ${esc(label)}" data-cad="${cad}" data-tstep="${stepKey}" data-tool="${esc(tool)}" ${canEdit ? "" : "disabled"}
        class="relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors duration-200 ${on ? "bg-[#2f6bed]" : "bg-[#d5dae1]"} ${canEdit ? "cursor-pointer" : "cursor-not-allowed opacity-60"}" title="${on ? "Included — click to leave it out" : "Left out — click to include"}">
        <span class="inline-block size-[18px] rounded-full bg-white shadow-[0_1px_3px_rgba(16,24,40,.25)] transition-transform duration-200 ${on ? "translate-x-[18px]" : "translate-x-[2px]"}"></span></button>`;
    const runBtn = (name, label = "Run check") => `<button type="button" data-test="${esc(name)}" class="group/rb inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-[#dfe3ea] bg-white text-[12.5px] font-medium text-[#24292f] hover:border-[#2f6bed] hover:text-[#1e4fc2] hover:bg-[#f5f8ff] transition-colors" title="Run a live check now">${phd("play-circle", "text-[16px] text-[#2f6bed]")}${label}</button>`;
    const cmdBtn = (stepKey, tool) => `<button type="button" data-open="${stepKey}" data-tool="${esc(tool)}" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg text-[12.5px] font-medium text-[#57606a] hover:bg-[#f1f3f6] hover:text-[#24292f] transition-colors" title="Show the exact command this runs">${phd("terminal-window", "text-[16px]")}Command</button>`;
    const lastCheck = (st) => { const t = st && st.tested;
      if (!t) return `<span class="inline-flex items-center gap-1.5 text-[11.5px] text-[#8a919c]">${phd("clock-counter-clockwise", "text-[14px]")}Not checked yet</span>`;
      return `<span class="inline-flex items-center gap-1.5 text-[11.5px] ${t.ok ? "text-[#1e7f4f]" : "text-[#b42318]"}" title="${esc(t.detail || "")}">${phd(t.ok ? "check-circle" : "x-circle", "text-[14px]")}${t.ok ? "Check passed" : "Check failed"} · ${esc(ago(t.at))}</span>`; };
    /* a tool / source card: big logo, what it does, real status with the reason, include switch, last check, actions */
    const toolCard = (cad, stepKey, tool, label, selectable, on, testName, opts = {}) => {
      const st = TS[statusKey(stepKey, tool)] || TS[tool];
      const what = opts.what || TOOL_WHAT[tool] || (DOC().tools[tool] || {}).what || "";
      const tone = st ? TONE[st.state] : null;
      return `<div class="group relative flex flex-col rounded-2xl border bg-white transition-all ${on ? "border-[#e3e7ed] hover:border-[#c9d3e3] hover:shadow-[0_6px_18px_-8px_rgba(16,24,40,.18)]" : "border-dashed border-[#dfe3ea] bg-[#fbfcfd]"}">
        ${on && tone ? `<span class="absolute left-0 top-4 bottom-4 w-[3px] rounded-r-full" style="background:${tone[2]}"></span>` : ""}
        <div class="flex items-start gap-3.5 p-4 ${opts.compact ? "pb-3" : ""}">
          <span class="${opts.compact ? "size-10" : "size-12"} rounded-xl grid place-items-center shrink-0 border border-[#eef0f3] bg-gradient-to-b from-white to-[#f4f6f9] ${on ? "" : "grayscale opacity-60"}">${engIcon(tool, opts.compact ? "22px" : "26px")}</span>
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-2"><span class="text-[14px] font-semibold text-[#17181c] truncate">${esc(label)}</span>
              ${selectable ? "" : `<span class="inline-flex items-center gap-1 rounded-md bg-[#f1f3f6] px-1.5 py-0.5 text-[10.5px] font-medium text-[#6b7280]" title="Runs whenever this stage is on">${ph("lock-simple", "text-[10px]")}Always on</span>`}</div>
            <p class="text-[12px] text-[#6b7280] leading-snug mt-0.5 line-clamp-2">${esc(what)}</p>
            <div class="mt-2.5 flex flex-wrap items-center gap-2">${on ? badge(st) : `<span class="inline-flex h-6 items-center rounded-full bg-[#f1f3f6] px-2 text-[11.5px] font-medium text-[#8a919c]">Not included</span>`}</div>
            ${on && st && st.note ? `<p class="text-[11.5px] text-[#8a919c] leading-snug mt-1.5 line-clamp-2" title="${esc(st.note)}">${esc(st.note)}</p>` : ""}
          </div>
          ${selectable ? pill(cad, stepKey, opts.toolKey || tool, on, label) : ""}
        </div>
        <div class="mt-auto flex items-center gap-2 border-t border-[#f0f2f5] px-4 py-2.5">
          ${lastCheck(st)}
          <span class="ml-auto flex items-center gap-1">${opts.noCmd ? "" : cmdBtn(stepKey, tool)}${testName ? runBtn(testName, opts.compact ? "Check" : "Run check") : ""}</span></div></div>`;
    };
    const cardGrid = (cards, cols = "md:grid-cols-2") => `<div class="grid ${cols} gap-3">${cards}</div>`;
    const sectionHead = (title, sub, right = "") => `<div class="flex flex-wrap items-end gap-3 mb-3"><div><h3 class="text-[14px] font-semibold text-[#17181c]">${title}</h3>${sub ? `<p class="text-[12.5px] text-[#6b7280] mt-0.5">${sub}</p>` : ""}</div><div class="ml-auto flex items-center gap-2">${right}</div></div>`;
    const sourceTable = (cad, stepKey, title, hint) => {
      const step = byKey[stepKey]; if (!step) return "";
      const chosen = new Set(work[cad][stepKey] || []);
      const cards = step.tools.map((t) => toolCard(cad, stepKey, t, toolLabel(step, t), true, chosen.has(t), SRC_TEST[t] || t,
        { compact: true, noCmd: true, toolKey: t, what: "" })).join("");
      const right = `${canEdit ? `<div class="inline-flex rounded-lg border border-[#dfe3ea] bg-white p-0.5"><button type="button" data-srcall="${stepKey}" data-cad="${cad}" class="h-7 px-2.5 rounded-md text-[12px] font-medium text-[#3c4048] hover:bg-[#f1f3f6]">Include all</button><button type="button" data-srcnone="${stepKey}" data-cad="${cad}" class="h-7 px-2.5 rounded-md text-[12px] font-medium text-[#3c4048] hover:bg-[#f1f3f6]">None</button></div>` : ""}${runBtn(stepKey === "reputation_feeds" ? "reputation" : "osint", "Check all")}`;
      return `<div class="mt-7">${sectionHead(`${title} <span class="ml-1 rounded-full bg-[#eef3fb] px-2 py-0.5 text-[11.5px] font-medium text-[#1e4fc2]">${chosen.size} / ${step.tools.length}</span>`, hint, right)}${cardGrid(cards, "sm:grid-cols-2 xl:grid-cols-3")}</div>`;
    };
    const flowStep = (n, icon, label, text, last) => `<div class="relative flex-1 min-w-[180px]"><div class="flex items-start gap-3 rounded-xl border border-[#eef0f3] bg-white/70 p-3.5 h-full">
        <span class="size-8 rounded-lg grid place-items-center shrink-0 bg-[#f1f5ff] text-[#2f6bed]">${phd(icon, "text-[17px]")}</span>
        <div class="min-w-0"><div class="text-[11px] font-semibold uppercase tracking-wide text-[#8a919c]">${n} · ${label}</div><div class="text-[12.5px] text-[#24292f] leading-snug mt-0.5">${esc(text || "—")}</div></div></div>
        ${last ? "" : `<span class="hidden lg:grid absolute -right-[13px] top-1/2 -translate-y-1/2 z-10 size-6 place-items-center rounded-full border border-[#eef0f3] bg-white text-[#9aa1ab]">${ph("caret-right", "text-[12px]")}</span>`}</div>`;
    /* the right-hand panel: one stage in full */
    const stagePanel = (cad, idx) => {
      const sg = STAGES[idx], p = work[cad];
      const keys = sg.keys.filter((k) => byKey[k]);
      const ss = stageState(cad, sg);
      const edited = keys.some((k) => changed(cad, k)) || (keys.includes("passive") && ["reputation_feeds", "osint_sources"].some((k) => changed(cad, k)));
      const controls = keys.includes("ports")
        ? `<span class="inline-flex items-center gap-1.5 h-9 px-3 rounded-xl bg-white/80 border border-[#e3e7ed] text-[12.5px] text-[#3c4048]">${phd("lock-key", "text-[15px] text-[#8a919c]")}All 65,535 ports · one pass up to ${esc(String(st.full_sweep_one_stage_max || 256))} addresses</span>`
        : keys.map((k) => `<label class="inline-flex items-center gap-2.5 h-9 pl-3 pr-2 rounded-xl bg-white/80 border border-[#e3e7ed] text-[12.5px] font-medium text-[#3c4048]">${keys.length > 1 ? esc({ web: "Web / TLS", katana: "Crawl" }[k] || byKey[k].label) : (isOn(p, k) ? "Stage on" : "Stage off")}${control(cad, k)}</label>`).join("");
      const tools = stageTools(sg);
      const cards = tools.map(([k, t, label, selectable]) => toolCard(cad, k, t, label, selectable, selectable ? (p[k] || []).includes(t) : isOn(p, k), TEST_OF[t] || (k === "mirror" ? "screenshot" : t))).join("");
      const stageTests = tools.filter(([k, t, , sel_]) => !sel_ || (p[k] || []).includes(t)).map(([k, t]) => TEST_OF[t] || (k === "mirror" ? "screenshot" : t));
      let extra = "";
      if (keys.includes("passive") && ss.on) {
        const ps = new Set(p.passive || []);
        if (ps.has("reputation")) extra += sourceTable(cad, "reputation_feeds", "Reputation feeds", "Asked about every address: is it known for malware, abuse or exposure?");
        if (ps.has("osint")) extra += sourceTable(cad, "osint_sources", "OSINT sources", "Queried for domain seeds to find more sub-domains.");
      }
      if (keys.includes("verify") || keys.includes("udp")) {
        const proto = keys.includes("udp") ? "udp" : "tcp", list = PL[proto] || [];
        extra += `<div class="mt-7">${sectionHead(`${proto.toUpperCase()} ports nmap always checks <span class="ml-1 rounded-full bg-[#f1f3f6] px-2 py-0.5 text-[11.5px] font-medium text-[#57606a]">${list.length} · ${PL[proto + "_custom"] ? "custom" : "built-in"}</span>`,
          proto === "tcp" ? "Verified on every live host on top of what the sweep found. Shared by both policies." : "Probed on every live host by the UDP pass. Shared by both policies.",
          `<button type="button" data-ports="${proto}" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-[#dfe3ea] bg-white text-[12.5px] font-medium text-[#24292f] hover:border-[#2f6bed] hover:text-[#1e4fc2]">${phd("pencil-simple-line", "text-[15px]")}Edit ports</button>`)}
          <div class="rounded-2xl border border-[#eef0f3] bg-[#fbfcfd] p-4 flex flex-wrap gap-1.5">${list.slice(0, 80).map((x) => `<span class="h-7 min-w-[44px] px-2 rounded-lg border border-[#e7eaef] bg-white text-[12px] font-mono text-[#24292f] grid place-items-center">${x}</span>`).join("")}${list.length > 80 ? `<span class="self-center text-[12px] text-[#8a919c] px-1">+${list.length - 80} more</span>` : ""}</div></div>`;
      }
      if (keys.includes("deep") && p.deep !== "off") {
        const eng = String(DP.engine || "").split(",").filter((x) => x && x !== "off");
        extra += `<div class="mt-7">${sectionHead("Scan profile", "The template or config the deep scanner runs.")}<div class="grid sm:grid-cols-2 gap-3">${eng.map((e) => `<div class="rounded-2xl border border-[#e3e7ed] bg-white p-4 flex items-center gap-3.5">
          <span class="size-11 rounded-xl grid place-items-center border border-[#eef0f3] bg-gradient-to-b from-white to-[#f4f6f9]">${engIcon(e, "24px")}</span>
          <div class="min-w-0"><div class="text-[11.5px] text-[#8a919c]">${e === "openvas" ? "OpenVAS scan config" : "Nessus template / policy"}</div><div class="text-[14px] font-semibold text-[#17181c] truncate">${esc((e === "openvas" ? DP.openvas : DP.nessus) || (e === "openvas" ? "Full and fast" : "Basic Network Scan"))}</div></div>
          <button type="button" data-profile="${e}" class="ml-auto inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-[#dfe3ea] bg-white text-[12.5px] font-medium text-[#24292f] hover:border-[#2f6bed] hover:text-[#1e4fc2]">${phd("swap", "text-[15px]")}Change</button></div>`).join("")}</div></div>`;
      }
      const on = ss.on || keys.includes("ports");
      return `<section class="card overflow-hidden">
        <div class="relative px-6 pt-6 pb-5 border-b border-[#eef0f3]" style="background:linear-gradient(180deg, ${sg.tone}0d 0%, rgba(255,255,255,0) 100%)">
          <div class="flex flex-wrap items-start gap-4">
            <span class="size-14 rounded-2xl grid place-items-center shrink-0 shadow-[0_6px_16px_-6px_${sg.tone}66]" style="background:linear-gradient(145deg, ${sg.tone}, ${sg.tone}cc);color:#fff">${phd(sg.icon, "text-[28px]")}</span>
            <div class="min-w-0 flex-1"><div class="flex flex-wrap items-center gap-2"><h2 class="text-[19px] font-semibold tracking-[-0.01em] text-[#17181c]">${esc(sg.title)}</h2>${edited ? `<span class="rounded-full px-2 py-0.5 text-[11px] font-medium bg-[#fdf3dc] text-[#9a6200]">edited</span>` : ""}${on && ss.worst ? badge({ state: ss.worst, label: ss.bad ? `${ss.bad} need${ss.bad === 1 ? "s" : ""} attention` : "All ready" }, true) : ""}</div>
              <p class="text-[13px] text-[#57606a] mt-1 leading-relaxed max-w-[80ch]">${esc(sg.output)}</p></div>
            <div class="flex flex-wrap items-center gap-2">${controls}</div></div>
          <div class="flex flex-wrap gap-3 mt-5">${flowStep(1, "arrow-circle-down", "Takes in", sg.input)}${flowStep(2, "sparkle", "Produces", sg.output)}${flowStep(3, "arrow-circle-right", "Hands to", sg.next, true)}</div></div>
        <div class="px-6 py-6">${on ? `${cards ? sectionHead(`Tools <span class="ml-1 rounded-full bg-[#f1f3f6] px-2 py-0.5 text-[11.5px] font-medium text-[#57606a]">${tools.length}</span>`, tools.some((x) => x[3]) ? "Switch a tool off to leave it out of this policy. Every tool can be checked live." : "These run whenever the stage is on. Check them live.", stageTests.length ? runBtn(stageTests.join(","), "Check stage") : "") + cardGrid(cards) : ""}${extra}`
          : `<div class="rounded-2xl border border-dashed border-[#d9dee6] bg-[#fbfcfd] px-6 py-12 text-center"><span class="mx-auto size-12 rounded-2xl grid place-items-center bg-white border border-[#eef0f3] text-[#9aa1ab]">${phd("power", "text-[24px]")}</span><div class="mt-3 text-[14px] font-medium text-[#24292f]">This stage is off in the ${esc((d.cadences.find((x) => x.key === cad) || {}).label || "")}</div><div class="text-[12.5px] text-[#8a919c] mt-1">Switch it on above to choose its tools.</div></div>`}</div></section>`;
    };
    /* the left-hand list of stages, grouped */
    const stageNav = (cad) => {
      let html = "";
      STAGES.forEach((sg, i) => {
        if (!sg.keys.some((k) => byKey[k])) return;
        if (GROUP_AT[i]) html += `<div class="px-3 pt-5 pb-2 text-[11px] font-semibold uppercase tracking-[.08em] text-[#9aa1ab] first:pt-2">${GROUP_AT[i]}</div>`;
        const ss = stageState(cad, sg), active = i === state.polStage;
        const t = ss.worst ? TONE[ss.worst] : null;
        const sub = !ss.on ? "Off" : ss.bad ? `${ss.bad} need${ss.bad === 1 ? "s" : ""} attention` : `${plural(ss.n, "tool")} ready`;
        html += `<button type="button" data-stage="${i}" class="relative w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-left transition-all ${active ? "bg-white shadow-[0_2px_10px_-4px_rgba(16,24,40,.18)] ring-1 ring-[#e3e7ed]" : "hover:bg-white/70"}">
          ${active ? `<span class="absolute left-0 top-2.5 bottom-2.5 w-[3px] rounded-r-full" style="background:${sg.tone}"></span>` : ""}
          <span class="size-9 rounded-xl grid place-items-center shrink-0 transition-colors" style="${ss.on ? `background:${sg.tone}17;color:${sg.tone}` : "background:#eef0f3;color:#b6bcc5"}">${phd(sg.icon, "text-[19px]")}</span>
          <span class="min-w-0 flex-1"><span class="block text-[13px] font-semibold truncate ${ss.on ? "text-[#17181c]" : "text-[#9aa1ab]"}">${esc(sg.title)}</span>
            <span class="block text-[11.5px] truncate" style="color:${ss.on && ss.bad && t ? t[0] : "#8a919c"}">${sub}</span></span>
          <span class="size-2 rounded-full shrink-0" style="background:${ss.on && t ? t[2] : "#dfe3ea"}"></span></button>`;
      });
      return `<nav class="rounded-2xl bg-[#f5f7fa] border border-[#eef0f3] p-2 lg:sticky lg:top-[72px] self-start">${html}</nav>`;
    };
    const runnerTile = () => {
      const on = RUN.online || [], off = RUN.offline || [];
      const good = !RUN.remote_only || on.length;
      const text = !RUN.remote_only ? `This server${on.length ? ` + ${on.join(", ")}` : ""}` : on.length ? on.join(", ") : "No scanner online";
      const sub = !RUN.remote_only ? "tools installed here" : on.length ? (off.length ? `offline: ${off.join(", ")}` : "all scanners online") : (off.length ? `${off.join(", ")} offline — nothing can run` : "add one on the Scanners page");
      return `<div class="rounded-2xl border ${good ? "border-[#e3e7ed] bg-white" : "border-[#f5c2c0] bg-[#fef6f6]"} px-4 py-3 min-w-[220px]"><div class="flex items-center gap-1.5 text-[11.5px] text-[#8a919c]">${phd("hard-drives", "text-[14px]")}Runs on</div>
        <div class="flex items-center gap-2 mt-0.5"><span class="relative flex size-2.5">${good ? `<span class="absolute inline-flex size-full rounded-full bg-[#22a06b] opacity-60 animate-ping"></span>` : ""}<span class="relative inline-flex size-2.5 rounded-full ${good ? "bg-[#22a06b]" : "bg-[#e5484d]"}"></span></span><span class="text-[15px] font-semibold ${good ? "text-[#17181c]" : "text-[#b42318]"} truncate">${esc(text)}</span></div>
        <div class="text-[11.5px] ${good ? "text-[#8a919c]" : "text-[#b42318]"} truncate mt-0.5">${esc(sub)}</div></div>`;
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

    const policyTab = (c) => {
      const cd = d.cadences.find((x) => x.key === c);
      const edited = stepKeys.some((k) => changed(c, k));
      const active = c === cur;
      return `<button data-pol="${c}" class="inline-flex items-center gap-2 h-9 px-4 rounded-lg text-[13px] font-medium transition-all ${active ? "bg-white text-[#17181c] shadow-[0_1px_3px_rgba(16,24,40,.12)]" : "text-[#6b7280] hover:text-[#17181c]"}">
        <i class="ph-duotone ph-${ICON[c] || "sliders-horizontal"} text-[17px] ${active ? "text-[#2f6bed]" : ""}"></i>${esc(cd.label)}${edited ? `<span class="size-1.5 rounded-full bg-[#e8a317]" title="Changed from the default"></span>` : ""}</button>`;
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
      if (state.polStage == null || !STAGES[state.polStage]) state.polStage = 0;
      const kpi = (icon, label, value, sub) => `<div class="rounded-2xl border border-[#e3e7ed] bg-white px-4 py-3 min-w-[150px]"><div class="flex items-center gap-1.5 text-[11.5px] text-[#8a919c]">${phd(icon, "text-[14px]")}${label}</div><div class="text-[15px] font-semibold text-[#17181c] mt-0.5">${esc(value)}</div>${sub ? `<div class="text-[11.5px] text-[#8a919c] mt-0.5">${esc(sub)}</div>` : ""}</div>`;
      v.innerHTML = `<div class="space-y-5 anim pb-20">
        <section class="rounded-2xl border border-[#e3e7ed] bg-gradient-to-br from-white via-white to-[#f3f6fd] p-5 shadow-[0_1px_2px_rgba(16,24,40,.04)]">
          <div class="flex flex-wrap items-center gap-3">
            <div class="inline-flex p-1 rounded-xl bg-[#eef1f6]">${cads.map(policyTab).join("")}</div>
            ${cur === "weekly" ? `<label class="inline-flex items-center gap-2.5 h-10 px-3.5 rounded-xl border border-[#e3e7ed] bg-white text-[12.5px] font-medium text-[#3c4048]">${phd("calendar-check", "text-[16px] text-[#2f6bed]")}Run every week ${sw(!!d.weekly_enabled, `id="pol-weekly" aria-label="Run the weekly scan"`, !canEdit)}</label>` : ""}
            <span class="ml-auto flex items-center gap-2">${canEdit ? `<button id="pol-reset" class="inline-flex items-center gap-1.5 h-10 px-3.5 rounded-xl text-[12.5px] font-medium text-[#57606a] hover:bg-white">${phd("arrow-counter-clockwise", "text-[16px]")}Reset to defaults</button><button type="button" data-testall class="inline-flex items-center gap-2 h-10 px-4 rounded-xl bg-[#17181c] text-white text-[13px] font-medium hover:bg-black shadow-[0_6px_16px_-8px_rgba(16,24,40,.6)]">${phd("play-circle", "text-[18px] text-[#8fb3ff]")}Check everything</button>` : `<span class="text-[12px] text-[#6b7280]">${ph("lock-simple", "text-[13px]")} Admin only</span>`}</span></div>
          ${cd.note ? `<p class="mt-3 text-[13px] leading-relaxed text-[#57606a] max-w-[110ch]">${esc(cd.note)}</p>` : ""}
          <div class="mt-4 flex flex-wrap gap-3">${kpi("stack", "Stages on", facts[0][0])}${kpi("radar", "Port sweep", facts[1][0], "one pass up to " + (st.full_sweep_one_stage_max || 256) + " addresses")}${kpi("shield-check", "Deep scan", facts[2][0])}${runnerTile()}</div>
        </section>
        <div class="grid lg:grid-cols-[272px_minmax(0,1fr)] gap-5 items-start">
          ${stageNav(cur)}
          ${stagePanel(cur, state.polStage)}
        </div>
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

    /* live checks: each name is a connector test; a group (reputation / osint) tests every included member */
    const allTests = () => {
      const p = work[cur], names = new Set();
      STAGES.forEach((sg) => { if (!sg.keys.some((k) => byKey[k] && isOn(p, k))) return;
        stageTools(sg).forEach(([k, t, , selectable]) => { if (!selectable || (p[k] || []).includes(t)) names.add(TEST_OF[t] || (k === "mirror" ? "screenshot" : t)); }); });
      return [...names];
    };
    const expand = (name) => name === "reputation" ? (work[cur].reputation_feeds || []).map((t) => SRC_TEST[t] || t)
      : name === "osint" ? (work[cur].osint_sources || []).map((t) => SRC_TEST[t] || t) : [name];
    async function runTests(names, btn) {
      const list = [...new Set(names.flatMap(expand))].filter((n) => !["reputation", "osint"].includes(n));
      if (!list.length) { toast("Nothing to test here"); return; }
      const prev = btn ? btn.innerHTML : ""; if (btn) { btn.disabled = true; btn.innerHTML = `${ph("circle-notch", "spin text-[15px]")}Checking…`; }
      let ok = 0, bad = [];
      for (const n of list) {
        try { const r = await api(`/connectors/test/${encodeURIComponent(n)}`, { method: "POST" }); r.ok ? ok++ : bad.push(n); } catch (_e) { bad.push(n); }
      }
      try { const fresh = await api("/policies"); TS = fresh.tool_status || TS; } catch (_e) { /* keep the old status */ }
      if (btn && btn.isConnected) { btn.disabled = false; btn.innerHTML = prev; }
      toast(bad.length ? `${ok} passed, ${bad.length} failed: ${bad.slice(0, 4).join(", ")}${bad.length > 4 ? "…" : ""}` : `${plural(ok, "check")} passed`, !!bad.length);
      paint();
    }

    function bind() {
      v.querySelectorAll("[data-discard]").forEach((b) => b.onclick = () => { work = clone(d.policies); paint(); });
      v.querySelectorAll("[data-stage]").forEach((b) => b.onclick = () => { state.polStage = +b.dataset.stage; paint(); });
      v.querySelectorAll("[data-test]").forEach((b) => b.onclick = () => runTests(b.dataset.test.split(","), b));
      v.querySelectorAll("[data-testall]").forEach((b) => b.onclick = () => runTests(allTests(), b));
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
