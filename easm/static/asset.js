/* asset.js — the asset side panel and the relationship graph (loads after app.js and assetpage.js).

   Side panel (asIpPanel / openAssetPanel): slides over the list from the right. Header with the asset name, an
   expand button (the full asset page, #host) and a ⋮ menu; a search box over the properties; a "General" tab with
   the correlated value of every property and, per property, the sources that reported it (click the icons for each
   source's value and time); then one tab per source / engine that holds data about the asset (masscan, nmap, curl,
   whatweb, openssl, sslscan, nuclei, ZAP, passive databases, RDAP / BGP, attribution, the seed).
   Data: GET /host/{ip}/sources (easm/ui_asset.py).

   Relationship graph (#graph?ip=<addr>&depth=1|2): the asset and its neighbours — services, certificates (and the
   other hosts serving the same certificate), host names, ASN, netblock, seed and open findings — on a pan / zoom
   canvas with Types and Hidden-nodes chips, zoom controls and a node inspector. Data: GET /graph/{ip}. */
(function () {
  const enc = encodeURIComponent;
  const KIND = {
    active: ["Active", "text-good", "bg-good/10", "Our engine sent packets to the asset and measured the answer."],
    discovery: ["Discovery", "text-info", "bg-info/10", "Port discovery: a SYN-ACK and nothing more; confirmed by a service engine."],
    passive: ["Passive", "text-warn", "bg-warn/10", "A third-party database claims it; nothing we sent confirmed it."],
    registry: ["Registry", "text-accent", "bg-accent/10", "Regional internet registry and BGP routing records."],
    derived: ["Derived", "text-fg2", "bg-surface2", "Computed by the console from the other sources."],
    operator: ["Operator", "text-fg2", "bg-surface2", "Typed by a person: the seed, its owner and tags."],
  };
  const SRC_ICON = { rdap: "identification-card", bgp: "tree-structure", identity: "identification-card", attribution: "seal-check",
    seed: "plant", curl: "globe-simple", openssl: "lock-simple", dig: "list-magnifying-glass", chromium: "camera", findomain: "globe",
    hakrawler: "spider", zap: "bug", unknown: "question" };
  const SRC_LOGO = { rdap: "ripe.png", chromium: "chromium.png", zap: "owasp.png" };
  const srcIcon = (id, size = 16) => {
    if (SRC_LOGO[id]) return `<img src="/static/logos/${SRC_LOGO[id]}" alt="" class="shrink-0 object-contain" style="width:${size}px;height:${size}px"/>`;
    if (SRC_ICON[id]) return ph(SRC_ICON[id], "shrink-0 text-fg2").replace("<i ", `<i style="font-size:${size}px" `);
    return typeof engIcon === "function" ? engIcon(id, size + "px") : ph("plug", "shrink-0");
  };
  const dtLong = (iso) => { if (!iso) return "—"; const d = typeof tsDate === "function" ? tsDate(iso) : new Date(iso); return isNaN(d) ? String(iso) : d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const copyText = (t) => { try { navigator.clipboard.writeText(String(t)); toast("Copied to clipboard"); } catch (e) { toast("Copy is not available here", true); } };
  const LIMIT = 6;   // values shown per property before "Show N more"
  if (!document.getElementById("apx-css")) {
    const st = document.createElement("style"); st.id = "apx-css";
    st.textContent = `.apx{width:min(900px,64vw);min-width:440px;animation:apxIn .22s cubic-bezier(.22,.8,.3,1)}
      @keyframes apxIn{from{transform:translateX(40px);opacity:.4}to{transform:none;opacity:1}}
      @media (max-width:700px){.apx{width:100vw;min-width:0}}
      .apx-tabs{scrollbar-width:thin}.ax-det[open] summary .ph-caret-down{transform:rotate(180deg)}
      .gcanvas{background-image:radial-gradient(rgb(var(--c-border)) 1px,transparent 1px);background-size:22px 22px}
      .gcanvas .gnode{will-change:transform}`;
    document.head.appendChild(st);
  }

  /* ================================================================ side panel */
  async function openAssetPanel(ip, opts = {}) {
    document.querySelectorAll(".easm-drawer").forEach((e) => e.remove());
    const back = el(`<div class="easm-drawer apx-back fixed inset-0 z-[70] bg-black/30"></div>`);
    const panel = el(`<aside role="dialog" aria-modal="true" aria-label="Asset ${esc(ip)}" class="easm-drawer apx fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-surface text-fg border-l border-border shadow-2xl">
      <div class="shrink-0 px-5 pt-4 border-b border-border">
        <div class="flex items-start gap-1">
          <div class="min-w-0 flex-1 pt-1">
            <div data-ax-title class="text-[19px] font-semibold leading-tight tracking-tight truncate">${esc(ip)}</div>
            <div data-ax-sub class="mt-1 text-[12px] text-muted flex flex-wrap items-center gap-x-2 gap-y-1 min-h-[18px]"></div></div>
          <button data-ax-full class="btn btn-ghost size-9 grid place-items-center shrink-0" title="Open the full asset page" aria-label="Open the full asset page">${ph("arrows-out-simple", "text-[17px]")}</button>
          <div class="relative shrink-0">
            <button data-ax-menu class="btn btn-ghost size-9 grid place-items-center" title="Actions" aria-label="Actions">${ph("dots-three-vertical", "text-[17px]")}</button>
            <div data-ax-pop class="hidden absolute right-0 top-10 z-20 w-[260px] card p-1.5 text-[13px] shadow-xl">
              ${[["full", "arrows-out", "Open full asset page"], ["graph", "graph", "View relationship graph"], ["scan", "play", "Scan this asset now"],
                 ["tag", "tag", "Tag asset"], ["owner", "user", "Set owner & LOB"], ["vt", "shield-check", "Check reputation (VirusTotal)"], ["copy", "copy", "Copy IP address"]]
                .map(([k, i, t]) => `<button data-ax-act="${k}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph(i, "text-[15px] text-muted")}<span class="flex-1 truncate">${t}</span></button>`).join("")}
            </div></div>
          <button data-ax-x class="btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
        <div class="flex items-center gap-2 mt-3">
          <div class="relative flex-1">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}
            <input data-ax-q placeholder="Search" aria-label="Search properties" class="h-10 w-full pl-9 pr-3 rounded-lg border border-border bg-surface text-[13.5px] outline-none focus:border-accent"/></div>
          <div class="relative">
            <button data-ax-opt class="btn btn-ghost size-10 grid place-items-center" title="Display options" aria-label="Display options">${ph("sliders-horizontal", "text-[17px]")}</button>
            <div data-ax-optpop class="hidden absolute right-0 top-11 z-20 w-[240px] card p-2 text-[12.5px] shadow-xl">
              <label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-ax-o="icons" checked class="accent-[rgb(var(--c-accent))]"/>Show source icons</label>
              <label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-ax-o="times" class="accent-[rgb(var(--c-accent))]"/>Show when each value was reported</label>
              <label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-ax-o="all" class="accent-[rgb(var(--c-accent))]"/>Expand every list</label></div></div></div>
        <div class="relative mt-2 -mb-px">
          <div data-ax-tabs class="apx-tabs flex items-end gap-1 overflow-x-auto whitespace-nowrap"></div>
          <button data-ax-tl class="hidden absolute left-0 top-0 bottom-0 w-9 grid place-items-center bg-gradient-to-r from-surface via-surface to-transparent text-fg2" aria-label="Scroll tabs left">${ph("caret-left", "text-[15px]")}</button>
          <button data-ax-tr class="hidden absolute right-0 top-0 bottom-0 w-9 grid place-items-center bg-gradient-to-l from-surface via-surface to-transparent text-fg2" aria-label="Scroll tabs right">${ph("caret-right", "text-[15px]")}</button></div></div>
      <div data-ax-body class="flex-1 overflow-y-auto px-5 py-4"></div></aside>`);
    document.body.append(back, panel);
    // a phone: cover the visible width from the left edge, even when the page under it is wider than the screen
    const vw = Math.max(document.documentElement.clientWidth, Math.round((window.visualViewport || {}).width || 0));
    if (vw < 700) Object.assign(panel.style, { left: "0px", right: "auto", width: vw + "px", minWidth: "0" });
    const $p = (s) => panel.querySelector(s);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; escClose(panel, close);
    $p("[data-ax-x]").onclick = close;
    $p("[data-ax-full]").onclick = () => { close(); openHost(ip); };
    const pop = $p("[data-ax-pop]"), opt = $p("[data-ax-optpop]");
    $p("[data-ax-menu]").onclick = (e) => { e.stopPropagation(); opt.classList.add("hidden"); pop.classList.toggle("hidden"); };
    $p("[data-ax-opt]").onclick = (e) => { e.stopPropagation(); pop.classList.add("hidden"); opt.classList.toggle("hidden"); };
    panel.addEventListener("click", (e) => {
      if (!e.target.closest("[data-ax-pop],[data-ax-menu]")) pop.classList.add("hidden");
      if (!e.target.closest("[data-ax-optpop],[data-ax-opt]")) opt.classList.add("hidden");
      if (!e.target.closest("[data-ax-srcpop],[data-ax-srcs]")) panel.querySelectorAll("[data-ax-srcpop]").forEach((x) => x.remove());
    });
    const ui = { tab: opts.tab || "general", q: "", icons: true, times: false, all: false, more: new Set() };
    let d = null;
    panel.querySelectorAll("[data-ax-act]").forEach((b) => b.onclick = async () => {
      pop.classList.add("hidden");
      const k = b.dataset.axAct;
      if (k === "full") { close(); openHost(ip); }
      else if (k === "graph") { close(); location.hash = "graph?ip=" + enc(ip); }
      else if (k === "scan") runWorkflow("Scan now", ip);
      else if (k === "tag") runWorkflow("Tag Object", ip);
      else if (k === "owner") runWorkflow("Set owner & LOB", ip);
      else if (k === "copy") copyText(ip);
      else if (k === "vt") {
        try { await api(`/host/${enc(ip)}/intel`, { method: "POST" }); toast("Reputation checked"); await load(); }
        catch (e) { toast(e.message, true); }
      }
    });
    panel.querySelectorAll("[data-ax-o]").forEach((c) => c.onchange = () => { ui[c.dataset.axO] = c.checked; paint(); });
    $p("[data-ax-q]").oninput = (e) => { ui.q = e.target.value.trim().toLowerCase(); paint(); };

    /* ---- pieces */
    const valueHtml = (key, v) => {
      if (key === "ip" || key === "hostnames") return `<span class="font-mono text-[13px]">${esc(v)}</span>`;
      if (key === "risk") return typeof riskPill === "function" ? riskPill(+v || 0) : esc(v);
      if (key === "first_seen" || key === "last_seen") return `${esc(dtLong(v))} <span class="text-muted text-[12px]">· ${esc(rel(v))}</span>`;
      if (key === "findings") { const [id, sev] = String(v).split(" · "); return `<span class="font-mono text-[12.5px]">${esc(id)}</span>${sev ? ` <span class="text-[11.5px] capitalize ${({ critical: "text-crit", high: "text-serious", medium: "text-warn", low: "text-info" })[sev] || "text-muted"}">${esc(String(v).slice(id.length + 3))}</span>` : ""}`; }
      if (/^(open_ports|unverified_ports|claimed_ports|closed_ports|services|web_urls|certificates|cert_serials)$/.test(key)) return `<span class="font-mono text-[12.5px]">${esc(v)}</span>`;
      return esc(v);
    };
    const valueRow = (key, v, at) => `<div class="group flex items-start gap-2 py-[2px] min-w-0 leading-[20px]">
        <button data-ax-copy="${esc(v)}" class="shrink-0 h-5 grid place-items-center text-muted hover:text-accent" title="Copy value" aria-label="Copy value">${ph("copy", "text-[14px]")}</button>
        <span class="min-w-0 flex-1 break-words text-[13.5px] text-fg">${valueHtml(key, v)}</span>
        ${ui.times && at ? `<span class="shrink-0 text-[11px] text-muted tnum" title="${esc(dtLong(at))}">${esc(rel(at))}</span>` : ""}</div>`;
    const values = (key, vals, atOf, ctx) => {
      const id = ctx + ":" + key, open = ui.all || ui.more.has(id) || ui.q;
      const shown = open ? vals : vals.slice(0, LIMIT);
      return shown.map((v) => valueRow(key, v, atOf(v))).join("")
        + (vals.length > shown.length ? `<button data-ax-more="${esc(id)}" class="mt-1 text-[12px] font-medium text-accent hover:underline">Show ${vals.length - shown.length} more</button>` : "")
        + (open && !ui.all && !ui.q && vals.length > LIMIT ? `<button data-ax-less="${esc(id)}" class="mt-1 text-[12px] font-medium text-accent hover:underline">Show less</button>` : "");
    };
    const srcStack = (g) => {
      const ids = g.source_ids || [];
      if (!ids.length || !ui.icons) return "";
      const meta = Object.fromEntries((d.sources || []).map((s) => [s.id, s]));
      return `<button data-ax-srcs="${esc(g.key)}" class="ml-auto shrink-0 inline-flex items-center gap-1 h-7 pl-1.5 pr-2 rounded-full border border-border bg-surface hover:border-accent/60" title="Reported by ${esc(ids.map((i) => (meta[i] || {}).label || i).join(", "))} — click for each source's value">
          <span class="flex items-center -space-x-1">${ids.slice(0, 4).map((i) => `<span class="size-[20px] rounded-full bg-surface ring-1 ring-border grid place-items-center overflow-hidden">${srcIcon(i, 13)}</span>`).join("")}</span>
          <span class="text-[11px] text-muted tnum">${ids.length}</span></button>`;
    };
    const matches = (label, vals) => !ui.q || label.toLowerCase().includes(ui.q) || vals.some((v) => String(v).toLowerCase().includes(ui.q));
    const propBlock = (key, label, info, vals, atOf, ctx, right) => `<div class="py-3 border-b border-border/60 last:border-0" data-prop="${esc(label.toLowerCase())}">
        <div class="flex items-center gap-1.5 mb-1 min-h-[28px]"><span class="text-[12.5px] text-muted">${esc(label)}</span>
          <span class="text-muted cursor-help" title="${esc(info || label)}">${ph("info", "text-[13px]")}</span>${right || ""}</div>
        ${values(key, vals, atOf, ctx)}</div>`;

    function generalHtml() {
      const gen = (d.general || []).filter((g) => matches(g.label, g.values));
      const kinds = {};
      (d.sources || []).forEach((s) => { kinds[s.kind] = (kinds[s.kind] || 0) + 1; });
      const cov = d.coverage || {};
      const coverage = ui.q ? "" : `<div class="rounded-xl border border-border bg-surface2/50 px-4 py-3 mb-2">
          <div class="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]"><span class="font-semibold text-fg">Data coverage</span>
            <span class="text-muted">${cov.sources || 0} sources · ${cov.properties || 0} properties</span>
            <span class="ml-auto text-muted">Completeness</span><span class="font-semibold tnum ${cov.completeness >= 70 ? "text-good" : cov.completeness >= 40 ? "text-warn" : "text-crit"}">${cov.completeness || 0}%</span></div>
          <div class="h-1.5 rounded-full bg-border/70 mt-2 overflow-hidden"><div class="h-full rounded-full bg-accent" style="width:${Math.max(2, cov.completeness || 0)}%"></div></div>
          <div class="flex flex-wrap gap-1.5 mt-2.5">${Object.entries(kinds).map(([k, n]) => { const m = KIND[k] || KIND.derived; return `<span class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${m[1]} ${m[2]}" title="${esc(m[3])}">${esc(m[0])} · ${n}</span>`; }).join("")}</div></div>`;
      const atOf = (g) => (v) => { const s = (g.sources || []).filter((x) => x.value === v).map((x) => x.at).sort().pop(); return s; };
      const corr = (d.correlation || []).filter((c) => matches(c.property, c.values));
      return `<button data-ax-tag class="mb-2 inline-flex items-center gap-1.5 h-7 px-3 rounded-full bg-surface2 hover:bg-elevated text-[12.5px] font-medium text-fg">${ph("plus", "text-[13px]")}Tag</button>
        ${coverage}
        ${gen.length ? gen.map((g) => propBlock(g.key, g.label, g.info, g.values, atOf(g), "g", srcStack(g))).join("") : `<div class="py-10 text-center text-[13px] text-muted">No property matches “${esc(ui.q)}”.</div>`}
        ${corr.length ? `<details class="ax-det mt-4 rounded-xl border border-border" ${ui.q ? "open" : ""}>
          <summary class="flex items-center gap-2 px-4 py-3 cursor-pointer select-none list-none text-[14px] font-semibold">Correlation information<span class="ml-auto text-muted">${ph("caret-down", "text-[14px]")}</span></summary>
          <div class="border-t border-border divide-y divide-border/70">${corr.map((c) => `<div class="px-4 py-3">
            <div class="flex items-center gap-2.5"><span class="size-8 rounded-full bg-accent/12 text-accent grid place-items-center shrink-0">${ph({ ip: "desktop-tower", hostname: "globe-simple", cert_serial: "certificate", seed: "plant" }[c.key] || "link", "text-[16px]")}</span>
              <span class="text-[13px]"><span class="text-muted">Key:</span> <span class="font-mono">${esc(c.key)}</span></span>
              <span class="ml-auto flex -space-x-1">${(c.sources || []).slice(0, 6).map((s) => `<span class="size-[20px] rounded-full bg-surface ring-1 ring-border grid place-items-center overflow-hidden" title="${esc(s)}">${srcIcon(s, 13)}</span>`).join("")}</span></div>
            <div class="pl-[42px] mt-1.5 text-[13px]"><span class="text-muted">Property:</span> ${esc(c.property)}</div>
            <div class="pl-[42px] mt-1 text-[13px] flex items-start gap-2"><span class="text-muted shrink-0">Value:</span><span class="min-w-0 flex-1">${c.values.length ? c.values.map((v) => valueRow(c.key === "hostname" ? "hostnames" : "ip", v)).join("") : `<span class="text-muted">(empty)</span>`}</span></div></div>`).join("")}</div></details>` : ""}`;
    }

    function sourceHtml(s) {
      const m = KIND[s.kind] || KIND.derived, c = s.commands;
      const props = (s.properties || []).filter((p) => matches(p.label, p.values));
      const head = ui.q ? "" : `<div class="rounded-xl border border-border px-4 py-3.5 mb-2">
          <div class="flex items-center gap-3">
            <span class="size-10 rounded-full bg-surface2 ring-1 ring-border grid place-items-center shrink-0">${srcIcon(s.id, 20)}</span>
            <div class="min-w-0 flex-1"><div class="text-[14.5px] font-semibold truncate">${esc(s.label)}</div><div class="text-[12px] text-muted truncate">${esc(s.role || "")}</div></div>
            <span class="shrink-0 inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium ${m[1]} ${m[2]}" title="${esc(m[3])}">${esc(m[0])}</span></div>
          <div class="grid grid-cols-2 gap-x-4 gap-y-1.5 mt-3 text-[12px]">
            <div><div class="text-muted">First reported</div><div class="text-fg">${esc(dtLong(s.first_seen))}</div></div>
            <div><div class="text-muted">Last reported</div><div class="text-fg">${esc(dtLong(s.last_seen))} <span class="text-muted">· ${esc(rel(s.last_seen))}</span></div></div></div>
          ${c ? `<div class="mt-3 pt-3 border-t border-border/70">
            <div class="flex items-center gap-2 text-[12px]"><span class="text-muted">${ph("terminal-window", "text-[13px]")}</span><span class="text-fg2">${c.count} command${c.count === 1 ? "" : "s"} ran${c.host_count !== c.count ? ` <span class="text-muted">(${c.host_count} on this address, ${c.count - c.host_count} on a range holding it)</span>` : ""}</span>
              <span class="ml-auto shrink-0 ${c.exit_code === 0 ? "text-good" : c.exit_code == null ? "text-muted" : "text-warn"}">${c.timed_out ? "timed out" : c.exit_code == null ? "" : "exit " + c.exit_code}</span></div>
            ${c.command ? `<div class="mt-1.5 flex items-start gap-2 rounded-lg bg-surface2 px-2.5 py-1.5"><code class="min-w-0 flex-1 text-[11.5px] font-mono text-fg2 break-all">${esc(c.command)}</code><button data-ax-copy="${esc(c.command)}" class="shrink-0 text-muted hover:text-accent" title="Copy command">${ph("copy", "text-[13px]")}</button></div>` : ""}
            <button data-ax-cmds class="mt-1.5 text-[12px] font-medium text-accent hover:underline">All commands for this address</button></div>` : ""}</div>`;
      const body = props.length ? props.map((p) => propBlock(p.key, p.label, p.info, p.values, () => p.at, s.id)).join("")
        : `<div class="py-10 text-center text-[13px] text-muted flex flex-col items-center gap-2">${ph(ui.q ? "magnifying-glass" : "tray", "text-[22px]")}<span>${ui.q ? `No property matches “${esc(ui.q)}”.` : "This engine ran against the address but stored no properties of its own."}</span></div>`;
      return head + body;
    }

    function tabsHtml() {
      const t = (id, label, icon, extra) => `<button data-ax-tab="${esc(id)}" class="apx-tab group h-11 shrink-0 inline-flex items-center gap-2 px-3 border-b-2 text-[13.5px] ${ui.tab === id ? "border-fg text-fg font-semibold" : "border-transparent text-muted hover:text-fg"}">${icon}<span>${esc(label)}</span>${extra || ""}</button>`;
      return t("general", "General", `<span class="size-[20px] rounded-full bg-fg text-surface grid place-items-center">${ph("target", "text-[12px]")}</span>`)
        + (d.sources || []).map((s) => t(s.id, s.label, `<span class="size-[20px] rounded-full bg-surface ring-1 ring-border grid place-items-center overflow-hidden">${srcIcon(s.id, 13)}</span>`,
          `<span data-ax-copysrc="${esc(s.id)}" role="button" tabindex="-1" aria-label="Copy the source record key" class="text-muted hover:text-accent transition-opacity ${ui.tab === s.id ? "opacity-70" : "opacity-0 group-hover:opacity-70"}" title="Copy the source record key">${ph("copy", "text-[13px]")}</span>`)).join("");
    }

    function openSrcPop(btn, key) {
      panel.querySelectorAll("[data-ax-srcpop]").forEach((x) => x.remove());
      const g = (d.general || []).find((x) => x.key === key); if (!g) return;
      const meta = Object.fromEntries((d.sources || []).map((s) => [s.id, s]));
      const by = {};
      (g.sources || []).forEach((x) => { (by[x.source] = by[x.source] || []).push(x); });
      const box = el(`<div data-ax-srcpop class="absolute z-30 right-5 w-[min(440px,calc(100%-40px))] card p-4 shadow-2xl text-[12.5px]">
          <div class="flex items-start gap-2"><div class="min-w-0 flex-1"><div class="text-[15px] font-semibold">Property ${esc(g.label)}</div>
            <div class="mt-1.5 flex items-center gap-2 text-muted"><button data-ax-copy="${esc(g.key)}" class="hover:text-accent">${ph("copy", "text-[14px]")}</button><span class="font-mono">${esc(g.key)}</span></div></div>
            <button data-ax-popx class="btn btn-ghost size-7 grid place-items-center" aria-label="Close">${ph("x", "text-[14px]")}</button></div>
          <div class="mt-3 text-[13.5px] font-semibold">All values</div>
          <div class="mt-2 space-y-3 max-h-[46vh] overflow-y-auto pr-1">${Object.entries(by).map(([sid, list]) => { const s = meta[sid] || { label: sid, kind: "derived" }, m = KIND[s.kind] || KIND.derived;
            return `<div class="flex items-start gap-3"><span class="size-9 rounded-full bg-surface2 ring-1 ring-border grid place-items-center shrink-0">${srcIcon(sid, 18)}</span>
              <div class="min-w-0 flex-1"><div class="flex items-center gap-2"><span class="font-semibold text-[13px]">${esc(s.label)}</span><span class="rounded-full px-1.5 py-px text-[10.5px] ${m[1]} ${m[2]}">${esc(m[0])}</span></div>
                <div class="text-muted text-[11.5px] font-mono">key=${esc(sid)}:${esc(ip)}</div>
                ${list.map((x) => `<div class="mt-1 flex items-start gap-2"><span class="min-w-0 flex-1 break-words">property ${esc(g.key)}=<b class="font-semibold">${esc(x.value)}</b></span><span class="shrink-0 text-muted text-[11px]" title="${esc(dtLong(x.at))}">${esc(x.at ? rel(x.at) : "")}</span></div>`).join("")}</div></div>`; }).join("")}</div></div>`);
      const body = $p("[data-ax-body]");
      body.style.position = "relative";
      body.appendChild(box);
      const top = btn.getBoundingClientRect().bottom - body.getBoundingClientRect().top + body.scrollTop + 6;
      box.style.top = top + "px";
      box.querySelector("[data-ax-popx]").onclick = (e) => { e.stopPropagation(); box.remove(); };
      box.querySelectorAll("[data-ax-copy]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); copyText(b.dataset.axCopy); });
    }

    function tabArrows() {
      const t = $p("[data-ax-tabs]"), l = $p("[data-ax-tl]"), r = $p("[data-ax-tr]");
      l.classList.toggle("hidden", t.scrollLeft < 4);
      r.classList.toggle("hidden", t.scrollLeft + t.clientWidth >= t.scrollWidth - 4);
    }
    $p("[data-ax-tabs]").addEventListener("scroll", tabArrows, { passive: true });
    $p("[data-ax-tl]").onclick = () => $p("[data-ax-tabs]").scrollBy({ left: -260, behavior: "smooth" });
    $p("[data-ax-tr]").onclick = () => $p("[data-ax-tabs]").scrollBy({ left: 260, behavior: "smooth" });
    function paint() {
      const tabs = $p("[data-ax-tabs]"), body = $p("[data-ax-body]");
      const sl = tabs.scrollLeft;
      tabs.innerHTML = tabsHtml(); tabs.scrollLeft = sl;
      const s = (d.sources || []).find((x) => x.id === ui.tab);
      if (!s) ui.tab = "general";
      body.innerHTML = ui.tab === "general" ? generalHtml() : sourceHtml(s);
      tabs.querySelectorAll("[data-ax-tab]").forEach((b) => b.onclick = (e) => { if (e.target.closest("[data-ax-copysrc]")) return; ui.tab = b.dataset.axTab; body.scrollTop = 0; paint(); });
      tabs.querySelectorAll("[data-ax-copysrc]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); copyText(`${b.dataset.axCopysrc}:${ip}`); });
      body.querySelectorAll("[data-ax-copy]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); copyText(b.dataset.axCopy); });
      body.querySelectorAll("[data-ax-more]").forEach((b) => b.onclick = () => { ui.more.add(b.dataset.axMore); paint(); });
      body.querySelectorAll("[data-ax-less]").forEach((b) => b.onclick = () => { ui.more.delete(b.dataset.axLess); paint(); });
      body.querySelectorAll("[data-ax-srcs]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); openSrcPop(b, b.dataset.axSrcs); });
      const tag = body.querySelector("[data-ax-tag]"); if (tag) tag.onclick = () => runWorkflow("Tag Object", ip);
      const cm = body.querySelector("[data-ax-cmds]"); if (cm) cm.onclick = () => { close(); openHost(ip, "commands"); };
      const t = tabs.querySelector(`[data-ax-tab="${CSS.escape(ui.tab)}"]`); if (t && (t.offsetLeft < tabs.scrollLeft || t.offsetLeft + t.offsetWidth > tabs.scrollLeft + tabs.clientWidth)) tabs.scrollLeft = t.offsetLeft - 16;
      tabArrows();
    }

    async function load() {
      try { d = await api(`/host/${enc(ip)}/sources`); }
      catch (e) { if (!panel.isConnected) return; $p("[data-ax-body]").innerHTML = `<div class="py-12 text-center text-[13px] text-crit">${esc(e.message)}</div>`; return; }
      if (!panel.isConnected) return;
      $p("[data-ax-title]").textContent = d.hostname ? `${d.hostname}` : ip;
      $p("[data-ax-title]").title = d.hostname ? `${d.hostname} · ${ip}` : ip;
      const last = (d.general || []).find((g) => g.key === "last_seen");
      // each fact keeps its "|" with it, so a wrapped line never ends on a dangling separator (phone width)
      const sep = (inner, first) => `<span class="inline-flex items-center gap-2 whitespace-nowrap">${first ? "" : `<span class="text-border" aria-hidden="true">|</span>`}${inner}</span>`;
      $p("[data-ax-sub]").innerHTML = (d.hostname ? sep(`<span class="font-mono">${esc(ip)}</span>`, true) : "")
        + sep(`<span>Risk</span>${typeof riskPill === "function" ? riskPill(d.risk || 0) : esc(d.risk)}`, !d.hostname)
        + sep(`<span>${(d.sources || []).length} sources</span>`) + (last ? sep(`<span>Last seen ${esc(rel(last.values[0]))}</span>`) : "") + `
        <button data-ax-graph class="ml-1 inline-flex items-center gap-1 text-accent font-medium hover:underline">${ph("graph", "text-[13px]")}View graph</button>`;
      $p("[data-ax-graph]").onclick = () => { close(); location.hash = "graph?ip=" + enc(ip); };
      paint();
    }
    $p("[data-ax-body]").innerHTML = `<div class="space-y-3">${Array(6).fill('<div class="skel h-12 rounded-lg"></div>').join("")}</div>`;
    await load();
    return { close };
  }

  /* ================================================================ relationship graph */
  const TYPES = {
    ip: ["Asset", "desktop-tower", "bg-accent text-white", "rgb(var(--c-accent))"],
    service: ["Service", "plugs-connected", "bg-info/15 text-info", "rgb(var(--c-info))"],
    certificate: ["Certificate", "certificate", "bg-good/15 text-good", "rgb(var(--c-good))"],
    hostname: ["Host name", "globe-simple", "bg-accent/15 text-accent", "rgb(var(--c-accent))"],
    asn: ["ASN", "tree-structure", "bg-fg2/15 text-fg2", "rgb(var(--c-fg2))"],
    netblock: ["Netblock", "graph", "bg-info/15 text-info", "rgb(var(--c-info))"],
    seed: ["Seed", "plant", "bg-warn/15 text-warn", "rgb(var(--c-warn))"],
    finding: ["Finding", "shield-warning", "bg-crit/15 text-crit", "rgb(var(--c-crit))"],
  };
  const TYPE_ORDER = ["service", "certificate", "hostname", "netblock", "asn", "seed", "finding", "ip"];
  const SEVC = { critical: "bg-crit/15 text-crit", high: "bg-serious/15 text-serious", medium: "bg-warn/15 text-warn", low: "bg-info/15 text-info", info: "bg-surface2 text-muted" };
  const gstate = { hiddenTypes: new Set(), hiddenNodes: new Set() };

  function layout(g) {
    const pos = {}, nodes = g.nodes, center = nodes.find((n) => n.center) || nodes[0];
    if (!center) return pos;
    pos[center.id] = { x: 0, y: 0, a: 0 };
    const adj = {}, byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    g.edges.forEach((e) => { (adj[e.source] = adj[e.source] || []).push(e.target); (adj[e.target] = adj[e.target] || []).push(e.source); });
    const rank = (n) => TYPE_ORDER.indexOf(n.type);
    // breadth-first tree from the asset: every node hangs off the neighbour that reached it first
    const kids = {}, seen = new Set([center.id]);
    let frontier = [center.id];
    while (frontier.length) {
      const next = [];
      frontier.forEach((id) => {
        const ns = (adj[id] || []).filter((x) => !seen.has(x) && byId[x]).sort((p, q) => rank(byId[p]) - rank(byId[q]) || String(byId[p].label).localeCompare(String(byId[q].label), undefined, { numeric: true }));
        ns.forEach((x) => { seen.add(x); (kids[id] = kids[id] || []).push(x); next.push(x); });
      });
      frontier = next;
    }
    nodes.forEach((n) => { if (!seen.has(n.id)) (kids[center.id] = kids[center.id] || []).push(n.id); });
    const size = (id) => 1 + (kids[id] || []).reduce((s, k) => s + size(k), 0);
    const hop1 = kids[center.id] || [];
    const weight = (id) => 1 + Math.min(8, size(id) - 1) * 0.6;
    const total = hop1.reduce((s, id) => s + weight(id), 0) || 1;
    const R1 = Math.max(230, hop1.length * 96 / (2 * Math.PI));
    let acc = -Math.PI / 2;
    const place = (id, a) => {
      const ks = kids[id] || [], p = pos[id];
      if (!ks.length) return;
      const spread = Math.min(2.4, 0.62 * ks.length), step = ks.length > 1 ? spread / (ks.length - 1) : 0;
      ks.forEach((k, i) => {
        const ka = a + (ks.length > 1 ? -spread / 2 + i * step : 0), d = 165 + (ks.length > 5 && i % 2 ? 62 : 0);
        pos[k] = { x: p.x + Math.cos(ka) * d, y: p.y + Math.sin(ka) * d, a: ka };
        place(k, ka);
      });
    };
    hop1.forEach((id) => {
      const share = (weight(id) / total) * 2 * Math.PI, a = acc + share / 2;
      acc += share;
      pos[id] = { x: Math.cos(a) * R1, y: Math.sin(a) * R1, a };
      place(id, a);
    });
    // push overlapping labels apart (a node is ~150 x 76 px with its caption); the centre stays put
    const ids = Object.keys(pos), W = 156, H = 80;
    for (let it = 0; it < 90; it++) {
      let moved = false;
      for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
        const a = pos[ids[i]], b = pos[ids[j]], dx = b.x - a.x, dy = b.y - a.y;
        const ox = W - Math.abs(dx), oy = H - Math.abs(dy);
        if (ox <= 0 || oy <= 0) continue;
        moved = true;
        const fa = ids[i] === center.id ? 0 : ids[j] === center.id ? 1 : 0.5, fb = 1 - fa;
        if (ox / W < oy / H) { const m = (ox / 2 + 1) * Math.sign(dx || 1) * 2; a.x -= m * fa; b.x += m * fb; }
        else { const m = (oy / 2 + 1) * Math.sign(dy || 1) * 2; a.y -= m * fa; b.y += m * fb; }
      }
      if (!moved) break;
    }
    return pos;
  }

  function nodeHtml(n, sel) {
    const t = TYPES[n.type] || TYPES.ip;
    let tone = t[2];
    if (n.type === "finding") tone = SEVC[(n.data || {}).severity] || tone;
    if (n.type === "ip" && !n.center) tone = n.risk >= 80 ? "bg-crit/15 text-crit" : n.risk >= 40 ? "bg-warn/15 text-warn" : "bg-surface2 text-fg2";
    if ((n.type === "service" || n.type === "certificate") && n.risk >= 75) tone = "bg-crit/15 text-crit";
    const size = n.center ? 58 : 44;
    const flag = (n.type === "service" && n.risk >= 75) || (n.type === "certificate" && n.risk >= 40) || (n.type === "ip" && !n.center && n.risk >= 80);
    return `<div data-gn="${esc(n.id)}" class="gnode absolute flex flex-col items-center cursor-pointer select-none" style="left:0;top:0;width:150px;margin-left:-75px;margin-top:-${size / 2}px">
        <span class="relative grid place-items-center rounded-full ${tone} ${sel ? "ring-4 ring-accent/40" : "ring-2 ring-surface"} shadow-sm transition-transform hover:scale-110" style="width:${size}px;height:${size}px">${ph(t[1], n.center ? "text-[26px]" : "text-[20px]")}
          ${flag ? `<span class="absolute -top-0.5 -right-0.5 size-3 rounded-full bg-crit ring-2 ring-surface"></span>` : ""}</span>
        <span class="mt-1.5 max-w-[150px] truncate text-center text-[12px] leading-tight ${n.center ? "font-semibold text-fg" : "text-fg2"}" title="${esc(n.label)}">${esc(n.label)}</span>
        ${n.sub && (n.center || n.type !== "finding") ? `<span class="max-w-[150px] truncate text-center text-[10.5px] text-muted leading-tight" title="${esc(n.sub)}">${esc(n.sub)}</span>` : ""}</div>`;
  }

  function inspectorHtml(g, n) {
    const t = TYPES[n.type] || TYPES.ip, x = n.data || {};
    const row = (k, v) => (v == null || v === "" || (Array.isArray(v) && !v.length)) ? "" : `<div class="py-2 border-b border-border/60 last:border-0"><div class="text-[11.5px] text-muted">${esc(k)}</div><div class="text-[13px] text-fg break-words mt-0.5">${Array.isArray(v) ? v.map((s) => esc(s)).join("<br>") : esc(v)}</div></div>`;
    const links = g.edges.filter((e) => e.source === n.id || e.target === n.id).map((e) => {
      const o = g.nodes.find((m) => m.id === (e.source === n.id ? e.target : e.source)); return o ? { e, o } : null; }).filter(Boolean);
    let props = "";
    if (n.type === "ip") props = row("IP address", x.ip) + row("Host name", x.hostname) + row("Operating system", x.os) + row("Open ports", x.open_ports != null ? String(x.open_ports) : "") + row("Risk", String(n.risk || 0)) + row("First seen", x.first_seen ? dtLong(x.first_seen) : "") + row("Last seen", x.last_seen ? dtLong(x.last_seen) : "");
    else if (n.type === "service") props = row("Port", `${x.port}/${x.proto}`) + row("Service", x.service) + row("Product", x.product) + row("Web", x.url ? `${x.url}${x.status ? " · " + x.status : ""}` : "") + row("Page title", x.title) + row("Technologies", x.tech) + row("Reported by", (x.source || "").split("+").filter(Boolean).map((s) => (typeof engMeta === "function" ? engMeta(s)[0] : s)).join(", ")) + row("Last seen", x.last_seen ? dtLong(x.last_seen) : "");
    else if (n.type === "certificate") props = row("Subject", n.label) + row("Issuer", x.issuer) + row("Serial", x.serial) + row("Expires", x.expires ? `${dtLong(x.expires)}${x.days != null ? ` (${x.days < 0 ? "expired " + -x.days + "d ago" : x.days + "d left"})` : ""}` : "") + row("Self-signed", x.self_signed ? "Yes" : "No") + row("Protocols", x.protocols) + row("Alternative names", x.sans) + row("Hosts serving it", String(links.filter((l) => l.o.type === "ip").length + (links.some((l) => l.o.type === "service") ? 1 : 0)));
    else if (n.type === "hostname") props = row("Name", x.name) + row("Reported by", (x.sources || []).join(", "));
    else if (n.type === "asn") props = row("ASN", x.asn) + row("Holder", x.holder) + row("Hosts in inventory", String(x.hosts || 0));
    else if (n.type === "netblock") props = row("CIDR", x.cidr) + row("Network", x.netname) + row("Hosts in inventory", String(x.hosts || 0));
    else if (n.type === "seed") props = row("Seed", n.label) + row("Value", x.value) + row("Kind", x.kind) + row("Hosts discovered", String(x.hosts || 0));
    else if (n.type === "finding") props = row("Finding", n.label) + row("Name", x.name) + row("Severity", x.severity) + row("Port", x.port ? String(x.port) : "") + row("Known exploited", x.kev ? "Yes (CISA KEV)" : "") + row("Reported by", (x.source || "").split("+").filter(Boolean).map((s) => (typeof engMeta === "function" ? engMeta(s)[0] : s)).join(", "));
    const acts = [];
    if (n.type === "ip") { acts.push(["asset", "sidebar-simple", "Open asset panel"]); if (!n.center) acts.push(["center", "crosshair", "Centre the graph here"]); acts.push(["full", "arrows-out", "Open full asset page"]); }
    if (n.type === "service") acts.push(["service", "plugs-connected", "Open service"]);
    if (n.type === "finding") acts.push(["vulns", "warning", "Open findings on this asset"]);
    if (n.type === "seed") acts.push(["seed", "plant", "Open Discovery Seeds"]);
    if (n.type === "netblock") acts.push(["net", "list", "Hosts in this netblock"]);
    if (!n.center) acts.push(["hide", "eye-slash", "Hide this node"]);
    return `<div class="flex items-start gap-3 px-4 py-3.5 border-b border-border">
        <span class="size-10 rounded-full grid place-items-center shrink-0 ${n.type === "finding" ? SEVC[x.severity] || t[2] : t[2]}">${ph(t[1], "text-[19px]")}</span>
        <div class="min-w-0 flex-1"><div class="text-[11px] uppercase tracking-wide text-muted font-semibold">${esc(t[0])}</div><div class="text-[14.5px] font-semibold break-words leading-snug">${esc(n.label)}</div></div>
        <button data-gi-x class="btn btn-ghost size-8 grid place-items-center shrink-0" aria-label="Close inspector">${ph("x", "text-[15px]")}</button></div>
      <div class="flex-1 overflow-y-auto px-4 py-2">
        ${props}
        ${links.length ? `<div class="mt-3 text-[12px] font-semibold text-fg">Relationships <span class="text-muted font-normal">${links.length}</span></div>
          <div class="mt-1.5 space-y-1">${links.slice(0, 30).map(({ e, o }) => `<button data-gi-go="${esc(o.id)}" class="w-full text-left flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-surface2 text-[12.5px]">
            <span class="shrink-0 text-[10px] font-semibold tracking-wide text-muted w-[92px] truncate">${esc(e.label)}</span>${ph((TYPES[o.type] || TYPES.ip)[1], "text-[14px] text-muted shrink-0")}<span class="truncate">${esc(o.label)}</span></button>`).join("")}</div>` : ""}
      </div>
      <div class="shrink-0 border-t border-border p-3 flex flex-wrap gap-2">${acts.map(([k, i, l]) => `<button data-gi-act="${k}" class="btn ${k === acts[0][0] && k !== "hide" ? "btn-accent" : "btn-ghost"} h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(i, "text-[14px]")}${l}</button>`).join("")}</div>`;
  }

  async function graphView(v) {
    const rq = state.routeQuery || {};
    let ip = rq.ip || "";
    const depth = rq.depth === "1" ? 1 : 2;
    if (!ip) {
      try { const r = await api("/graph-pick"); ip = (r.hosts[0] || {}).ip || ""; } catch (e) { /* empty inventory */ }
      if (viewStale(v)) return;
      if (!ip) { v.innerHTML = `<div class="card p-10 text-center text-[13px] text-muted">No assets yet — run a scan, then open any asset's relationship graph.</div>`; return; }
      history.replaceState(null, "", `#graph?ip=${enc(ip)}${depth === 1 ? "&depth=1" : ""}`);
    }
    let g;
    try { g = await api(`/graph/${enc(ip)}?depth=${depth}`); }
    catch (e) { if (viewStale(v)) return; v.innerHTML = `<div class="card p-10 text-center"><div class="text-[15px] font-semibold">No graph for ${esc(ip)}</div><div class="text-[13px] text-muted mt-1">${esc(e.message)}</div><a href="#graph" class="btn btn-accent inline-flex h-9 px-4 items-center mt-4">Pick another asset</a></div>`; return; }
    if (viewStale(v)) return;
    if (gstate.ip !== ip) { gstate.hiddenNodes = new Set(); gstate.ip = ip; }
    const center = g.nodes.find((n) => n.center) || g.nodes[0];
    v.innerHTML = `<div class="anim flex flex-col gap-3">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div class="min-w-0 flex items-center gap-2.5">
          <span class="size-9 rounded-full bg-accent text-white grid place-items-center shrink-0">${ph("desktop-tower", "text-[17px]")}</span>
          <div class="min-w-0"><div class="font-mono text-[16px] font-semibold truncate leading-tight">${esc(ip)}</div>
            <div class="text-[12px] text-muted truncate">${center && center.sub ? esc(center.sub) + " · " : ""}${g.nodes.length - 1} related nodes</div></div></div>
        <div class="ml-auto flex flex-wrap items-center gap-2">
          <div class="relative"><input data-g-pick placeholder="Centre on IP or host name…" class="h-9 w-[230px] max-w-[60vw] pl-8 pr-3 rounded-lg border border-border bg-surface text-[13px] outline-none focus:border-accent"/>${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none")}
            <div data-g-pickpop class="hidden absolute right-0 top-10 z-30 w-[300px] card p-1 shadow-xl max-h-[320px] overflow-y-auto"></div></div>
          <div class="inline-flex rounded-lg border border-border p-0.5 bg-surface">${[1, 2].map((dpt) => `<button data-g-depth="${dpt}" class="h-8 px-3 rounded-md text-[12.5px] ${depth === dpt ? "bg-accent text-white font-medium" : "text-fg2 hover:bg-surface2"}">${dpt} hop${dpt > 1 ? "s" : ""}</button>`).join("")}</div>
          <button data-g-asset class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("sidebar-simple", "text-[15px]")}Asset panel</button></div></div>
      <div data-g-canvas class="gcanvas relative rounded-xl border border-border bg-bg overflow-hidden touch-none">
        <div data-g-stage class="absolute left-0 top-0 origin-top-left"><svg data-g-edges class="absolute left-0 top-0 overflow-visible" width="1" height="1"></svg><div data-g-nodes></div></div>
        <div class="absolute left-3 top-3 z-10 flex items-center gap-2">
          <div class="relative"><button data-g-types class="h-8 px-3.5 rounded-full border border-border bg-surface shadow-sm text-[12.5px] font-medium hover:border-accent/60">Types</button>
            <div data-g-typespop class="hidden absolute left-0 top-10 w-[230px] card p-1.5 shadow-xl text-[12.5px]"></div></div>
          <div class="relative"><button data-g-hidden class="h-8 px-3.5 rounded-full border border-border bg-surface shadow-sm text-[12.5px] font-medium hover:border-accent/60">Hidden nodes</button>
            <div data-g-hiddenpop class="hidden absolute left-0 top-10 w-[260px] card p-1.5 shadow-xl text-[12.5px]"></div></div></div>
        <button data-g-back class="absolute right-3 top-3 z-10 btn btn-ghost size-9 grid place-items-center bg-surface border border-border rounded-full shadow-sm" title="Back to the asset" aria-label="Back">${ph("arrow-left", "text-[17px]")}</button>
        <div class="absolute left-3 bottom-3 z-10 flex flex-col rounded-xl border border-border bg-surface shadow-sm overflow-hidden">
          <button data-g-zoom="in" class="size-9 grid place-items-center hover:bg-surface2 border-b border-border" title="Zoom in" aria-label="Zoom in">${ph("plus", "text-[16px]")}</button>
          <button data-g-zoom="out" class="size-9 grid place-items-center hover:bg-surface2 border-b border-border" title="Zoom out" aria-label="Zoom out">${ph("minus", "text-[16px]")}</button>
          <button data-g-zoom="fit" class="size-9 grid place-items-center hover:bg-surface2 border-b border-border" title="Fit to screen" aria-label="Fit to screen">${ph("corners-out", "text-[16px]")}</button>
          <button data-g-zoom="reset" class="size-9 grid place-items-center hover:bg-surface2" title="Re-run the layout" aria-label="Re-run the layout">${ph("broom", "text-[16px]")}</button></div>
        <div data-g-foot class="absolute right-3 bottom-3 z-10 text-[11.5px] text-muted bg-surface/90 border border-border rounded-lg px-2.5 py-1"></div>
        <aside data-g-insp class="hidden absolute z-20 right-0 top-0 bottom-0 w-[340px] max-w-full flex flex-col bg-surface border-l border-border shadow-2xl"></aside>
      </div></div>`;
    const $v = (s) => v.querySelector(s);
    const sizeCanvas = () => { const c = $v("[data-g-canvas]"); if (c) c.style.height = Math.max(460, window.innerHeight - c.getBoundingClientRect().top - 72) + "px"; };
    sizeCanvas();
    const onResize = () => { if (!v.isConnected || viewStale(v)) { window.removeEventListener("resize", onResize); return; } sizeCanvas(); };
    window.addEventListener("resize", onResize);
    const canvas = $v("[data-g-canvas]"), stage = $v("[data-g-stage]"), svg = $v("[data-g-edges]"), layer = $v("[data-g-nodes]");
    let pos = layout(g), sel = null;
    const view = { x: 0, y: 0, k: 1 };
    const visible = (n) => n && !gstate.hiddenTypes.has(n.type) && !gstate.hiddenNodes.has(n.id) || (n && n.center);
    const byId = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
    const apply = () => { stage.style.transform = `translate(${view.x}px,${view.y}px) scale(${view.k})`; };
    const drawEdges = () => {
      const es = g.edges.filter((e) => visible(byId[e.source]) && visible(byId[e.target]) && pos[e.source] && pos[e.target]);
      const lbl = es.length <= 18;
      svg.innerHTML = es.map((e) => {
        const a = pos[e.source], b = pos[e.target], hot = sel && (e.source === sel || e.target === sel);
        const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${hot ? "rgb(var(--c-accent))" : "rgb(var(--c-borderStrong))"}" stroke-width="${hot ? 2 : 1.2}" stroke-opacity="${sel && !hot ? 0.45 : 1}"/>`
          + ((lbl || hot) ? `<g transform="translate(${mx},${my})"><rect x="${-e.label.length * 3.4 - 6}" y="-8" width="${e.label.length * 6.8 + 12}" height="16" rx="8" fill="rgb(var(--c-bg))"/><text text-anchor="middle" dy="3.5" font-size="9.5" font-weight="600" letter-spacing=".04em" fill="${hot ? "rgb(var(--c-accent))" : "rgb(var(--c-muted))"}">${esc(e.label)}</text></g>` : "");
      }).join("");
    };
    const drawNodes = () => {
      layer.innerHTML = g.nodes.filter(visible).map((n) => nodeHtml(n, n.id === sel)).join("");
      layer.querySelectorAll("[data-gn]").forEach((el2) => { const p = pos[el2.dataset.gn]; if (p) el2.style.transform = `translate(${p.x}px,${p.y}px)`; });
    };
    const fit = () => {
      const pts = g.nodes.filter(visible).map((n) => pos[n.id]).filter(Boolean);
      if (!pts.length) return;
      const xs = pts.map((p) => p.x), ys = pts.map((p) => p.y);
      const minx = Math.min(...xs) - 90, maxx = Math.max(...xs) + 90, miny = Math.min(...ys) - 60, maxy = Math.max(...ys) + 80;
      const W = canvas.clientWidth - (sel ? 340 : 0), H = canvas.clientHeight;
      view.k = Math.max(0.45, Math.min(1.3, Math.min(W / (maxx - minx), H / (maxy - miny))));
      view.x = W / 2 - ((minx + maxx) / 2) * view.k; view.y = H / 2 - ((miny + maxy) / 2) * view.k;
      apply();
    };
    const zoomAt = (f, cx, cy) => {
      const k = Math.max(0.2, Math.min(3, view.k * f));
      view.x = cx - (cx - view.x) * (k / view.k); view.y = cy - (cy - view.y) * (k / view.k); view.k = k; apply();
    };
    const foot = () => { const shown = g.nodes.filter(visible).length; $v("[data-g-foot]").textContent = `${shown} of ${g.nodes.length} nodes · ${g.edges.length} relationships · ${depth} hop${depth > 1 ? "s" : ""}${g.truncated ? ` · capped at ${g.limit}` : ""}`; };
    const paintChips = () => {
      const counts = {};
      g.nodes.forEach((n) => { if (!n.center) counts[n.type] = (counts[n.type] || 0) + 1; });
      $v("[data-g-typespop]").innerHTML = `<div class="px-2 pt-1 pb-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Show node types</div>`
        + Object.keys(TYPES).filter((t) => counts[t]).map((t) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-g-type="${t}" ${gstate.hiddenTypes.has(t) ? "" : "checked"} class="accent-[rgb(var(--c-accent))]"/>
            <span class="size-5 rounded-full grid place-items-center ${TYPES[t][2]}">${ph(TYPES[t][1], "text-[11px]")}</span><span class="flex-1">${TYPES[t][0]}${t === "ip" ? " (other hosts)" : ""}</span><span class="text-muted tnum">${counts[t]}</span></label>`).join("");
      const hid = [...gstate.hiddenNodes].map((id) => byId[id]).filter(Boolean);
      const ht = [...gstate.hiddenTypes].filter((t) => counts[t]);
      $v("[data-g-hiddenpop]").innerHTML = (hid.length || ht.length) ? `<div class="px-2 pt-1 pb-1.5 flex items-center"><span class="text-[11px] uppercase tracking-wide text-muted font-semibold">Hidden</span><button data-g-showall class="ml-auto text-accent text-[12px] font-medium hover:underline">Show all</button></div>`
          + ht.map((t) => `<div class="flex items-center gap-2 px-2 py-1.5"><span class="size-5 rounded-full grid place-items-center ${TYPES[t][2]}">${ph(TYPES[t][1], "text-[11px]")}</span><span class="flex-1 truncate">All ${TYPES[t][0].toLowerCase()} nodes (${counts[t]})</span><button data-g-unhidet="${t}" class="text-accent text-[12px] hover:underline">Show</button></div>`).join("")
          + hid.map((n) => `<div class="flex items-center gap-2 px-2 py-1.5"><span class="size-5 rounded-full grid place-items-center ${(TYPES[n.type] || TYPES.ip)[2]}">${ph((TYPES[n.type] || TYPES.ip)[1], "text-[11px]")}</span><span class="flex-1 truncate" title="${esc(n.label)}">${esc(n.label)}</span><button data-g-unhide="${esc(n.id)}" class="text-accent text-[12px] hover:underline">Show</button></div>`).join("")
        : `<div class="px-2 py-3 text-muted text-center">No hidden nodes. Hide one from its inspector, or untick a type.</div>`;
      const hb = $v("[data-g-hidden]"); const nh = hid.length + ht.reduce((s, t) => s + counts[t], 0);
      hb.innerHTML = `Hidden nodes${nh ? ` <span class="ml-1 inline-grid place-items-center min-w-[18px] h-[18px] px-1 rounded-full bg-accent text-white text-[10.5px] tnum">${nh}</span>` : ""}`;
      v.querySelectorAll("[data-g-type]").forEach((c) => c.onchange = () => { c.checked ? gstate.hiddenTypes.delete(c.dataset.gType) : gstate.hiddenTypes.add(c.dataset.gType); redraw(); });
      v.querySelectorAll("[data-g-unhide]").forEach((b) => b.onclick = () => { gstate.hiddenNodes.delete(b.dataset.gUnhide); redraw(); });
      v.querySelectorAll("[data-g-unhidet]").forEach((b) => b.onclick = () => { gstate.hiddenTypes.delete(b.dataset.gUnhidet); redraw(); });
      const sa = $v("[data-g-showall]"); if (sa) sa.onclick = () => { gstate.hiddenNodes.clear(); gstate.hiddenTypes.clear(); redraw(); };
    };
    const inspect = (id) => {
      sel = id; const n = byId[id], box = $v("[data-g-insp]");
      if (!n) { box.classList.add("hidden"); sel = null; drawNodes(); drawEdges(); return; }
      box.innerHTML = inspectorHtml(g, n); box.classList.remove("hidden"); box.classList.add("flex");
      box.querySelector("[data-gi-x]").onclick = () => { box.classList.add("hidden"); sel = null; drawNodes(); drawEdges(); };
      box.querySelectorAll("[data-gi-go]").forEach((b) => b.onclick = () => inspect(b.dataset.giGo));
      box.querySelectorAll("[data-gi-act]").forEach((b) => b.onclick = () => {
        const k = b.dataset.giAct, x = n.data || {};
        if (k === "asset") openAssetPanel(x.ip || ip);
        else if (k === "center") location.hash = `graph?ip=${enc(x.ip)}${depth === 1 ? "&depth=1" : ""}`;
        else if (k === "full") openHost(x.ip || ip);
        else if (k === "service") { if (typeof openServicePanel === "function") openServicePanel(ip, x.proto || "tcp", x.port); else openHost(ip, "services"); }
        else if (k === "vulns") openHost(ip, "vulns");
        else if (k === "seed") location.hash = "assets?tab=seeds";
        else if (k === "net") location.hash = `qips?q=${enc(x.cidr || "")}`;
        else if (k === "hide") { gstate.hiddenNodes.add(n.id); box.classList.add("hidden"); sel = null; redraw(); }
      });
      drawNodes(); drawEdges();
    };
    const redraw = () => { drawNodes(); drawEdges(); paintChips(); foot(); };
    redraw();
    requestAnimationFrame(fit);
    // ---- interactions: drag a node to move it, drag the background to pan, wheel / buttons to zoom
    let drag = null;
    canvas.addEventListener("pointerdown", (e) => {
      if (e.target.closest("button,input,label,aside,[data-g-typespop],[data-g-hiddenpop]")) return;
      const nd = e.target.closest("[data-gn]");
      drag = { id: nd ? nd.dataset.gn : null, sx: e.clientX, sy: e.clientY, vx: view.x, vy: view.y, moved: false, p0: nd ? { ...pos[nd.dataset.gn] } : null };
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener("pointermove", (e) => {
      if (!drag) return;
      const dx = e.clientX - drag.sx, dy = e.clientY - drag.sy;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      if (!drag.moved) return;
      if (drag.id) { pos[drag.id] = { ...drag.p0, x: drag.p0.x + dx / view.k, y: drag.p0.y + dy / view.k }; const el2 = layer.querySelector(`[data-gn="${CSS.escape(drag.id)}"]`); if (el2) el2.style.transform = `translate(${pos[drag.id].x}px,${pos[drag.id].y}px)`; drawEdges(); }
      else { view.x = drag.vx + dx; view.y = drag.vy + dy; apply(); }
    });
    canvas.addEventListener("pointerup", () => {
      if (drag && !drag.moved) { if (drag.id) inspect(drag.id); else if (sel) { $v("[data-g-insp]").classList.add("hidden"); sel = null; drawNodes(); drawEdges(); } }
      drag = null;
    });
    canvas.addEventListener("wheel", (e) => { e.preventDefault(); const r = canvas.getBoundingClientRect(); zoomAt(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top); }, { passive: false });
    v.querySelectorAll("[data-g-zoom]").forEach((b) => b.onclick = () => {
      const z = b.dataset.gZoom, W = canvas.clientWidth / 2, H = canvas.clientHeight / 2;
      if (z === "in") zoomAt(1.25, W, H); else if (z === "out") zoomAt(0.8, W, H); else if (z === "fit") fit();
      else { pos = layout(g); redraw(); fit(); }
    });
    const tp = $v("[data-g-typespop]"), hp = $v("[data-g-hiddenpop]");
    $v("[data-g-types]").onclick = (e) => { e.stopPropagation(); hp.classList.add("hidden"); tp.classList.toggle("hidden"); };
    $v("[data-g-hidden]").onclick = (e) => { e.stopPropagation(); tp.classList.add("hidden"); hp.classList.toggle("hidden"); };
    v.addEventListener("click", (e) => {
      if (!e.target.closest("[data-g-typespop],[data-g-types]")) tp.classList.add("hidden");
      if (!e.target.closest("[data-g-hiddenpop],[data-g-hidden]")) hp.classList.add("hidden");
      if (!e.target.closest("[data-g-pickpop],[data-g-pick]")) $v("[data-g-pickpop]").classList.add("hidden");
    });
    $v("[data-g-back]").onclick = () => { if (history.length > 1 && document.referrer !== "") history.back(); else openAssetPanel(ip); };
    $v("[data-g-asset]").onclick = () => openAssetPanel(ip);
    v.querySelectorAll("[data-g-depth]").forEach((b) => b.onclick = () => { location.hash = `graph?ip=${enc(ip)}${b.dataset.gDepth === "1" ? "&depth=1" : ""}`; });
    // centre picker
    const pick = $v("[data-g-pick]"), pp = $v("[data-g-pickpop]");
    let pt = 0;
    const runPick = async () => {
      const q = pick.value.trim(), my = ++pt;
      let r; try { r = await api(`/graph-pick?q=${enc(q)}`); } catch (e) { return; }
      if (my !== pt || !v.isConnected) return;
      pp.innerHTML = r.hosts.length ? r.hosts.map((h) => `<button data-g-go="${esc(h.ip)}" class="w-full text-left flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface2"><span class="font-mono text-[12.5px]">${esc(h.ip)}</span><span class="text-[11.5px] text-muted truncate flex-1">${esc(h.hostname || "")}</span>${typeof riskPill === "function" ? riskPill(h.risk || 0) : ""}</button>`).join("")
        : `<div class="px-3 py-3 text-[12.5px] text-muted">No asset matches.</div>`;
      pp.classList.remove("hidden");
      pp.querySelectorAll("[data-g-go]").forEach((b) => b.onclick = () => { location.hash = `graph?ip=${enc(b.dataset.gGo)}${depth === 1 ? "&depth=1" : ""}`; });
    };
    pick.onfocus = runPick;
    pick.oninput = () => { clearTimeout(pick._t); pick._t = setTimeout(runPick, 160); };
    pick.onkeydown = (e) => { if (e.key === "Enter") { const f = pp.querySelector("[data-g-go]"); if (f) f.click(); } };
    if (rq.node && byId[rq.node]) inspect(rq.node);
  }

  /* ================================================================ registration */
  window.asIpPanelLegacy = typeof asIpPanel === "function" ? asIpPanel : null;
  window.openAssetPanel = openAssetPanel;
  // every existing caller (IP Addresses rows, drawers, the AI views, deep links #qips?ip=) now opens the new panel
  // eslint-disable-next-line no-global-assign
  asIpPanel = openAssetPanel;
  VIEWS.graph = graphView;
  if (typeof ic === "object") ic.graph = "graph";
  if (typeof NAV_PARENT === "object") NAV_PARENT.graph = "qips";
  if (typeof FOLDED === "object") FOLDED.graph = ["Relationship graph", "How one asset connects to its services, certificates, names, network, seed and findings."];
  if (!NAV.some((n) => n[0] === "graph")) {
    let at = -1; NAV.forEach((n, i) => { if (n[2] === "Inventory") at = i; });
    NAV.splice(at < 0 ? NAV.length : at + 1, 0,
      ["graph", "Relationship Graph", "Attack Surface", "graph", "How one asset connects to its services, certificates, names, network, seed and findings."]);
  }
})();
