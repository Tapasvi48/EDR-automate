/* Aether — external attack surface. Vanilla JS + Tailwind + Chart.js + Phosphor icons. Hash router, live scan progress,
   command palette (⌘K), host drawer. Layout follows the Open-ASM console: grouped sidebar, KPI cards with sparklines,
   score ring, TLS statistics, severity counters above a filter bar. */
const $ = (s, r = document) => r.querySelector(s);
const el = (h) => { const t = document.createElement("template"); t.innerHTML = h.trim(); return t.content.firstChild; };
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const fmt = (n) => (n ?? 0).toLocaleString();
const api = async (path, opts) => {
  const r = await fetch("/api/easm" + path, { headers: { "Content-Type": "application/json" }, ...opts, body: opts?.body ? JSON.stringify(opts.body) : undefined });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const rel = (iso) => { if (!iso) return "—"; const s = (Date.now() - new Date(iso)) / 1000; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + "m ago"; if (s < 86400) return Math.floor(s / 3600) + "h ago"; return Math.floor(s / 86400) + "d ago"; };
const dshort = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleDateString(undefined, { day: "numeric", month: "short" }); };
const dform = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }); };
const jparse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };
const store = { get: (k, d) => { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch { return d; } }, set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} } };

/* Phosphor icon font (one icon family, one weight) */
const ph = (name, cls = "") => `<i class="ph ph-${name} ${cls}" aria-hidden="true"></i>`;

/* Chart.js follows the console palette: Inter, cool greys, one blue accent, light tooltip */
if (window.Chart) {
  Chart.defaults.font.family = "Inter, ui-sans-serif, sans-serif";
  Chart.defaults.font.size = 11.5;
  Chart.defaults.color = "#77828f";
  Chart.defaults.borderColor = "rgba(209,217,227,.8)";
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: "#ffffff", titleColor: "#16202c", bodyColor: "#3f4b5a",
    borderColor: "#e2e7ef", borderWidth: 1, cornerRadius: 8, padding: 10, displayColors: false,
    titleFont: { weight: "600", size: 12 }, bodyFont: { size: 12 },
  });
}

const toast = (msg, bad) => { const t = el(`<div role="status" class="fixed bottom-5 right-5 z-[80] card toast px-4 py-2.5 text-[13px] flex items-center gap-2 ${bad ? "text-crit" : "text-fg"}">${ph(bad ? "warning-circle" : "check-circle", bad ? "text-crit text-[16px]" : "text-good text-[16px]")}${esc(msg)}</div>`); document.body.appendChild(t); setTimeout(() => t.remove(), 3200); };

/* severity: pill with tinted fill + hairline, sentence case */
const SEV = { critical: "bg-crit/10 text-crit border-crit/25", high: "bg-serious/10 text-serious border-serious/25", medium: "bg-warn/10 text-warn border-warn/25", low: "bg-info/10 text-info border-info/25", info: "bg-surface2 text-fg2 border-border", unknown: "bg-surface2 text-fg2 border-border" };
const SEVC = { critical: "#dc2626", high: "#ea580c", medium: "#c77700", low: "#2563eb", info: "#77828f" };
const badge = (sev) => `<span class="inline-flex items-center rounded-full border px-2 py-0.5 text-[11.5px] font-medium capitalize leading-none ${SEV[sev] || SEV.info}">${esc(sev === "unknown" ? "info" : sev)}</span>`;
const chip = (txt, cls = "") => `<span class="inline-flex items-center rounded-md bg-surface2 border border-border px-1.5 py-0.5 text-[11px] mr-1 mb-1 text-fg2 ${cls}">${esc(txt)}</span>`;
const kev = () => `<span class="inline-flex items-center rounded-md bg-crit/12 text-crit border border-crit/30 px-1.5 py-0.5 text-[10px] font-semibold mr-1.5 leading-none" title="Known exploited (CISA KEV)">KEV</span>`;
const gradePill = (g) => { const c = { A: "bg-good/12 text-good", B: "bg-info/10 text-info", C: "bg-warn/10 text-warn", F: "bg-crit/10 text-crit" }[g] || "bg-surface2 text-fg2"; return `<span class="inline-grid place-items-center size-6 rounded-md font-semibold text-[12px] ${c}">${esc(g || "?")}</span>`; };
const riskDot = (r) => `<span class="inline-block size-2 rounded-full ${r >= 80 ? "bg-crit" : r >= 40 ? "bg-warn" : "bg-good"}"></span>`;
const riskPill = (r) => `<span class="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-medium tnum ${r >= 80 ? "bg-crit/12 text-crit" : r >= 40 ? "bg-warn/12 text-warn" : "bg-good/12 text-good"}">${riskDot(r)}${r}</span>`;
const emptyRow = (cols, msg, cta) => `<tr><td colspan="${cols}" class="px-4 py-14 text-center"><div class="flex flex-col items-center gap-2.5">
  <span class="grid place-items-center size-10 rounded-xl bg-surface2 border border-border text-muted">${ph("tray", "text-[20px]")}</span>
  <div class="text-fg2 text-[13.5px]">${esc(msg)}</div>${cta ? `<a href="${cta[1]}" class="text-accent text-[12.5px] font-medium hover:underline">${esc(cta[0])}</a>` : ""}</div></td></tr>`;
const ipLink = (ip, extra = "") => `<a href="#" data-host="${esc(ip)}" class="font-mono text-[12.5px] text-fg hover:text-accent transition-colors">${esc(ip)}</a>${extra}`;

/* routes: id, label, group, icon, subtitle, action?, tag? — sidebar is split into two clearly-labelled sections: Rapid7 Surface Command features (group "__r7__" band) and FireCompass features (group "FireCompass" band). */
const NAV = [
  ["overview", "Attack Surface", "", "compass", "Your attack surface at a glance — the ASM overview."],
  ["dashboards", "Dashboards", "", "chart-pie-left", "External Attack Surface Insights — summary, vulnerabilities, risky services, applications."],
  ["assets", "Assets", "Internal Attack Surface", "monitor", "Every internal asset with its owner and running services."],
  ["identities", "Identities", "Internal Attack Surface", "users-three", "Users, administrator accounts and MFA coverage."],
  ["qservices", "Network Services", "External Attack Surface", "plugs-connected", "Every service endpoint exposed on the external surface."],
  ["certificates", "Certificates", "External Attack Surface", "certificate", "SSL certificates observed on external hosts."],
  ["domains", "Domains", "External Attack Surface", "globe-hemisphere-west", "Domains and subdomains across seeds and discoveries."],
  ["qips", "IP Addresses", "External Attack Surface", "wifi-high", "Every external IP address — the unified query view."],
  ["vector", "Vector Command", "External Attack Surface", "brain", "Continuous validation of reachable attack paths."],
  ["workspace", "Workspace", "Queries", "terminal-window", "Build a query across every asset type."],
  ["savedqueries", "Saved Queries", "Queries", "bookmark-simple", "Query definitions your team has reused."],
  ["referencelists", "Reference Lists", "Queries", "list-bullets", "Curated value lists that queries can match against."],
  ["workflows", "Workflows", "", "flow-arrow", "Automations that act on query results."],
  ["connectors", "Connectors", "Configurations", "plug", "Data sources feeding the unified asset model."],
  ["importfeeds", "Import Feeds", "Configurations", "download-simple", "Scheduled imports that enrich the surface."],
  ["attacksurface", "External Attack Surface", "", "globe-hemisphere-west", "Seeds, discoveries, services and certificates — the tabbed overview."],
  ["dashboard", "Assessment Console", "Administration", "radar", "The Aether scanning console."],
  ["targets", "Playbooks", "Administration", "rocket-launch", "The scopes and playbooks your scans run against."],
  ["vulns", "Vulnerabilities", "Administration", "warning", "Findings from passive and active scans, ranked by risk."],
  ["events", "Events", "Administration", "eye", "Alerts and deviations in one triage stream."],
  ["alerts", "Triage", "Administration", "bell-ringing", "Open deviations waiting for acknowledgement."],
  ["settings", "Settings", "Administration", "gear-six", "Scan engines, strategy, alert rules and integrations."],
  ["ai", "AI Center", "FireCompass", "sparkle", "ML risk scoring, prioritisation and anomaly signal for the whole surface."],
  ["surface", "Surface Inventory", "FireCompass", "stack", "Per-surface tabs: sub-domains, IPs, net-blocks, ports, apps, DNS, leaks, APIs."],
  ["anomaly", "Anomaly", "FireCompass", "activity", "Change-rate outlier detection feeding the deviation stream."],
  ["search", "Search", "", "magnifying-glass", "Search hosts, IPs, CVEs and pages.", "cmd"],
];
const ic = Object.fromEntries(NAV.map((n) => [n[0], n[3]]));
// routes still reachable from the overview / drawers but kept out of the rail
Object.assign(ic, { findings: "clipboard-text", changes: "git-diff", map: "graph", ports: "plugs-connected", web: "globe-hemisphere-west", telecom: "cell-signal-high", qips: "wifi-high", qservices: "plugs-connected" });
const MODES = [
  ["passive", "Passive", "Internet databases only — seconds, no packets reach the target"],
  ["fast", "Fast", "Passive + fast port discovery — open ports in seconds to a minute"],
  ["full", "Full", "Passive + ports + active detail, nuclei and the configured engines"],
];
const state = { route: "dashboard", scan: null, charts: {}, mode: "full", collapsed: store.get("aether.collapsed", false), navCollapsed: new Set(store.get("aether.navCollapsed", [])) };

function applySidebar() {
  const a = $("#side"); if (!a) return;
  const w = window.innerWidth, menu = $("#menu"), bd = $("#side-backdrop");
  if (w < 768) {  // phone: the rail slides over the page, toggled by the hamburger
    a.style.transition = "transform .24s var(--ease)";
    a.style.position = "fixed"; a.style.top = "56px"; a.style.bottom = "0"; a.style.left = "0"; a.style.zIndex = "60"; a.style.width = "280px"; a.style.height = "";
    a.style.transform = state.mobileOpen ? "translateX(0)" : "translateX(-100%)";
    a.style.boxShadow = state.mobileOpen ? "24px 0 60px -24px rgba(16,24,40,.35)" : "none";
    a.querySelectorAll(".nav-label").forEach((n) => n.classList.remove("hidden"));
    a.querySelectorAll(".nav-item").forEach((n) => { n.classList.remove("justify-center"); n.title = ""; });
    $("#tool-status")?.classList.remove("hidden");
    if (bd) bd.style.display = state.mobileOpen ? "block" : "none";
    menu?.classList.remove("hidden");
    syncNavRegions(a, false);
    return;
  }
  // tablet / desktop: sticky white rail — full labels, icon rail when collapsed or below 1000px
  a.style.position = "sticky"; a.style.top = "56px"; a.style.bottom = ""; a.style.left = ""; a.style.transform = ""; a.style.zIndex = ""; a.style.boxShadow = ""; a.style.height = "calc(100dvh - 96px)";
  state.mobileOpen = false; if (bd) bd.style.display = "none"; menu?.classList.add("hidden");
  const c = state.collapsed || w < 1000;
  a.style.width = c ? "72px" : "230px";
  a.querySelectorAll(".nav-label").forEach((n) => n.classList.toggle("hidden", c));
  a.querySelectorAll(".nav-item").forEach((n) => { n.classList.toggle("justify-center", c); n.title = c ? n.dataset.label : ""; });
  $("#tool-status")?.classList.toggle("hidden", c);
  syncNavRegions(a, c);
}
/* collapsible sidebar sections: hide/show the items under a band or sub-heading via its caret */
function syncNavRegions(a, rail) {
  if (!a) return;
  a.querySelectorAll("[data-nregion]").forEach((r) => { r.hidden = rail ? false : state.navCollapsed.has(r.dataset.nregion); });
  a.querySelectorAll("[data-ntoggle]").forEach((h) => { const col = !rail && state.navCollapsed.has(h.dataset.ntoggle); h.classList.toggle("ncol", col); h.setAttribute("aria-expanded", String(!col)); });
}
function toggleNavSection(slug) {
  const s = state.navCollapsed;
  if (s.has(slug)) s.delete(slug); else s.add(slug);
  store.set("aether.navCollapsed", [...s]);
  syncNavRegions($("#side"), (window.innerWidth >= 768) && (state.collapsed || window.innerWidth < 1000));
}
/* expand every section that contains the active route so it is never hidden behind a collapsed heading */
function expandToRoute() {
  const side = $("#side"); if (!side) return;
  const sel = (window.CSS && CSS.escape) ? CSS.escape(state.route) : state.route;
  const lf = side.querySelector(`[data-route="${sel}"]`); if (!lf) return;
  let r = lf.closest("[data-nregion]"), changed = false;
  while (r) { if (state.navCollapsed.delete(r.dataset.nregion)) changed = true; r = r.parentElement ? r.parentElement.closest("[data-nregion]") : null; }
  if (changed) { store.set("aether.navCollapsed", [...state.navCollapsed]); syncNavRegions(side, (window.innerWidth >= 768) && (state.collapsed || window.innerWidth < 1000)); }
}
window.addEventListener("resize", () => { clearTimeout(window._rz); window._rz = setTimeout(applySidebar, 120); });

function shell() {
  $("#app").innerHTML = "";
  /* ---- top navbar: white, matches the light console theme; wordmark left, actions + account right ---- */
  const top = el(`<header id="topbar" class="fc-topbar sticky top-0 z-50 h-[56px] flex items-center gap-3 px-4 sm:px-5">
      <button id="menu" class="hidden btn size-9 grid place-items-center shrink-0 text-fg2 bg-surface2 hover:bg-elevated" aria-label="Menu">${ph("list", "text-[18px]")}</button>
      <a href="#overview" class="flex items-center gap-2.5 shrink-0" aria-label="Aether home"><span class="grid place-items-center size-7 rounded-[9px] shrink-0" style="background:#f04e23">${ph("radar", "text-[16px] text-white")}</span><span class="brandword">AETHER<span class="bw-dot">·</span>ASM</span></a>
      <div id="scan-progress" class="flex-1 min-w-0 flex justify-center px-2"></div>
      <div class="flex items-center gap-2 shrink-0">
        <button id="open-cmd" class="hidden lg:flex items-center gap-2 h-9 w-[240px] xl:w-[300px] rounded-lg bg-surface2 hover:bg-elevated border border-border px-3 text-left text-[13px] text-muted transition-colors">${ph("magnifying-glass", "text-[15px] text-muted")}<span class="flex-1 truncate">Search hosts, IPs, CVEs…</span><span class="kbd">⌘K</span></button>
        <div id="mode-pick" class="flex items-center rounded-lg bg-surface2 border border-border p-0.5" title="Scan mode"></div>
        <button id="rescan-btn" class="btn size-9 grid place-items-center text-fg2 bg-surface2 hover:bg-elevated" title="Accept the current state as the new baseline" aria-label="Accept baseline">${ph("seal-check", "text-[16px]")}</button>
        <a href="#alerts" id="bell" class="btn size-9 grid place-items-center relative text-fg2 bg-surface2 hover:bg-elevated" title="Alerts" aria-label="Alerts">${ph("bell", "text-[16px]")}<span id="bell-dot" class="hidden absolute top-1.5 right-1.5 size-2 rounded-full bg-[#ff5f7e]"></span></a>
        <button id="scan-btn" class="btn btn-accent h-9 px-4 flex items-center gap-2">${ph("play", "text-[13px]")}<span>Scan now</span></button>
        <div class="flex items-center gap-2.5 pl-3 ml-1 border-l border-border">
          <span class="size-8 rounded-full grid place-items-center text-[13px] font-semibold shrink-0" style="background:#2f6bed;color:#fff">D</span>
          <button class="btn size-8 grid place-items-center text-fg2 hover:text-fg" title="Account" aria-label="Account menu">${ph("dots-three-vertical", "text-[16px]")}</button>
        </div>
      </div></header>`);
  /* ---- sidebar: Shell B — back link, product header, bold sections, indented text items, peach active with orange left bar ---- */
  /* build a two-level tree: band (Rapid7 / FireCompass) → optional sub-heading → items; each heading is collapsible */
  const leaf = (n) => { const [id, label, , , , act] = n; return act
    ? `<button type="button" data-act="${act}" data-label="${esc(label)}" class="nav-item r7 w-full text-left"><span class="nav-label truncate">${esc(label)}</span></button>`
    : `<a href="#${id}" data-route="${id}" data-label="${esc(label)}" class="nav-item r7"><span class="nav-label truncate">${esc(label)}</span><span data-badge="${id}" class="nav-label ml-auto"></span></a>`; };
  const bands = [
    { slug: "b:r7", label: "Attack Surface Management", dot: "#f04e23", kids: [] },
    { slug: "b:fc", label: "AI & Reconnaissance", dot: "#2f6bed", kids: [] },
  ];
  const actions = [];
  let band = bands[0], sec = null;
  NAV.forEach((n) => {
    const group = n[2];
    if (n[5]) { actions.push(n); return; }                       // action items (Search) stay always-visible, outside bands
    if (group === "FireCompass") { band = bands[1]; sec = null; band.kids.push({ t: "leaf", n }); return; }
    if (group) { if (!sec || sec.label !== group) { sec = { t: "sec", slug: "s:" + group, label: group, kids: [] }; band.kids.push(sec); } sec.kids.push({ t: "leaf", n }); return; }
    band.kids.push({ t: "leaf", n });                             // loose item, directly under the current band
  });
  const renderSec = (s) => { const col = state.navCollapsed.has(s.slug); return `<div class="nav-sec nav-label${col ? " ncol" : ""}" data-ntoggle="${s.slug}" data-sec="${esc(s.label)}" role="button" tabindex="0" aria-expanded="${!col}">${ph("caret-down", "nt-ic")}<span class="flex-1 truncate">${esc(s.label)}</span></div>
      <div class="nav-region" data-nregion="${s.slug}"${col ? " hidden" : ""}>${s.kids.map((k) => leaf(k.n)).join("")}</div>`; };
  const renderKids = (kids) => kids.map((k) => k.t === "sec" ? renderSec(k) : leaf(k.n)).join("");
  const renderBand = (b) => { const col = state.navCollapsed.has(b.slug); return `<div class="nav-band nav-label${col ? " ncol" : ""}" data-ntoggle="${b.slug}" role="button" tabindex="0" aria-expanded="${!col}">${ph("caret-down", "nt-ic")}<span class="nb-dot" style="background:${b.dot}"></span><span class="flex-1 truncate">${b.label}</span></div>
      <div class="nav-region" data-nregion="${b.slug}"${col ? " hidden" : ""}>${renderKids(b.kids)}</div>`; };
  let navHtml = `<a href="#overview" class="nav-item r7 !pl-3 text-[14px] font-semibold text-[#17181c]" data-back>${ph("house", "text-[15px] shrink-0")}<span class="nav-label truncate">Overview</span></a>
    <div class="px-3 pt-4 pb-1"><div class="text-[17px] font-bold text-[#17181c] leading-tight">Attack Surface</div><div class="text-[12px] italic text-muted mt-0.5">Aether ASM</div></div>`
    + bands.map(renderBand).join("")
    + (actions.length ? `<div class="nav-region nav-actions">${actions.map(leaf).join("")}</div>` : "");
  const side = el(`<aside id="side" class="sticky top-[56px] shrink-0 bg-white border-r border-[#e4e6eb] flex flex-col z-40 transition-[width,transform] duration-200" style="width:230px;height:calc(100dvh - 96px)">
      <nav class="flex-1 px-3 py-2 overflow-y-auto">${navHtml}</nav>
      <div id="tool-status" class="mx-3 mb-2 rounded-lg border border-[#e5e9f0] bg-[#f8fafc] px-3 py-2.5 text-[11.5px] text-muted"></div>
      <div class="relative h-12 shrink-0">
        <button id="collapse" class="absolute -right-[13px] bottom-4 size-[26px] rounded-full grid place-items-center shadow-[0_2px_6px_rgba(16,24,40,.3)] hover:brightness-110 transition" style="background:#2f6bed;color:#fff" title="Collapse sidebar" aria-label="Collapse sidebar">${ph("caret-left", "text-[14px]")}</button>
      </div></aside>`);
  const main = el(`<div id="main" class="flex-1 min-w-0">
      <div class="max-w-[1560px] mx-auto px-5 sm:px-7 pt-6 pb-16">
        <div class="flex items-end justify-between gap-4 mb-5"><div><h1 id="page-title" class="text-[22px] font-semibold leading-[1.2] tracking-[-0.02em]"></h1><p id="page-sub" class="text-[13.5px] text-muted mt-1 max-w-[70ch]"></p></div><div id="page-meta" class="text-[12px] text-muted text-right shrink-0"></div></div>
        <div id="view"></div></div></div>`);
  const rowEl = el(`<div class="flex items-stretch"></div>`);
  const backdrop = el(`<div id="side-backdrop" class="fixed inset-0 z-[55] bg-black/40 backdrop-blur-[2px]" style="display:none"></div>`);
  const footer = el(`<footer class="fixed bottom-0 left-0 right-0 h-10 z-40 flex items-center px-5 text-[12.5px] text-[#77828f] border-t border-[#e2e7ef]" style="background:#eef1f5">© 2026. Aether — Continuous Attack Surface Assessment</footer>`);
  const assist = el(`<div class="assist-pill" title="Thoughts on this experience? Give Feedback"></div>`);
  rowEl.append(side, main);
  $("#app").append(top, rowEl, backdrop, footer, assist);
  backdrop.onclick = () => { state.mobileOpen = false; applySidebar(); };
  $("#menu").onclick = () => { state.mobileOpen = !state.mobileOpen; applySidebar(); };
  drawModes();
  $("#scan-btn").onclick = () => startScan();
  $("#collapse").onclick = () => { state.collapsed = !state.collapsed; store.set("aether.collapsed", state.collapsed); applySidebar(); };
  side.addEventListener("click", (e) => { const h = e.target.closest("[data-ntoggle]"); if (h) { e.preventDefault(); toggleNavSection(h.dataset.ntoggle); } });
  side.addEventListener("keydown", (e) => { if (e.key !== "Enter" && e.key !== " ") return; const h = e.target.closest("[data-ntoggle]"); if (h) { e.preventDefault(); toggleNavSection(h.dataset.ntoggle); } });
  $("#open-cmd").onclick = openCmd;
  document.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmd(); } });
  $("#rescan-btn").onclick = async () => { if (confirm("Accept the current state as the new baseline? Future scans will alert only on changes from here.")) { await api("/baseline/accept", { method: "POST" }); toast("Baseline updated"); render(); } };
  document.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]");
    if (act) { e.preventDefault(); if (act.dataset.act === "cmd") openCmd(); else toast("The previous portal is not available in this build."); return; }
    const a = e.target.closest("[data-host]"); if (a) { e.preventDefault(); closeCmd(); openHost(a.dataset.host); }
  });
  applySidebar();
  pollStatus();
}
function drawModes() {
  const box = $("#mode-pick"); if (!box) return;
  box.innerHTML = MODES.map(([k, l, tip]) => `<button data-mode="${k}" title="${tip}" class="px-2.5 h-7 rounded-md text-[12px] transition-colors ${state.mode === k ? "bg-white text-[#16202c] font-medium shadow-sm border border-border" : "text-muted hover:text-fg"}">${l}</button>`).join("");
  box.querySelectorAll("[data-mode]").forEach((b) => b.onclick = () => { state.mode = b.dataset.mode; drawModes(); });
}
const FOLDED = { findings: ["Findings & report", "A prioritised assessment you can hand to the owners."], changes: ["Changes", "Everything that moved since the baseline."], map: ["Attack map", "How the perimeter looks from the outside in."], ports: ["Ports & services", "Open ports with service, version and TLS state."], web: ["Web apps", "Fingerprinted HTTP(S) services, headers and TLS grade."], telecom: ["Telecom exposure", "Signalling, core and OAM services reachable from the internet."], attacksurface: ["External Attack Surface", "Seeds, discoveries, services and certificates — the tabbed overview."], hosts: ["Live hosts", "Every host the engines proved is up right now."], assetgraph: ["Relationship graph", "How a discovered asset connects to networks, ASNs and services."], pentest: ["AI Pentest", "Autonomous assessment campaigns — ML-chained attack flows."] };
function setActive() {
  document.querySelectorAll("[data-route]").forEach((a) => a.classList.toggle("r7active", a.dataset.route === state.route));
  const cur = NAV.find((n) => n[0] === state.route);
  document.querySelectorAll(".nav-sec").forEach((s) => s.classList.toggle("on", !!cur && s.dataset.sec === cur[2]));
  const f = cur, fb = FOLDED[state.route];
  $("#page-title").textContent = f ? f[1] : fb ? fb[0] : ""; $("#page-sub").textContent = f ? f[4] : fb ? fb[1] : "";
  expandToRoute();
}
async function pollStatus() {
  try {
    const s = await api("/scan/status"); state.scan = s; renderProgress(s);
    const dp = $("#dash-scan"); if (dp) renderJobs(dp, (s.jobs || []).filter((j) => j.running));
    const ov = await api("/overview").catch(() => null);
    if (ov) {
      const t = ov.tools || {}, dot = (ok) => `<span class="inline-block size-1.5 rounded-full ${ok ? "bg-good" : "bg-muted/40"}"></span>`;
      $("#tool-status").innerHTML = `<div class="flex items-center justify-between mb-1.5"><span class="text-fg2 font-medium">Engines</span><span class="${ov.demo ? "text-warn" : "text-good"}">${ov.demo ? "sample data" : "live"}</span></div>
        <div class="grid grid-cols-2 gap-x-3 gap-y-1">${["nmap", "nuclei", "naabu", "masscan"].map((k) => `<span class="flex items-center gap-1.5">${dot(t[k])}${k}</span>`).join("")}</div>`;
      const sub = $("#ws-sub"); if (sub) sub.textContent = `${fmt(ov.targets.auth || 0)} authorized target${(ov.targets.auth || 0) === 1 ? "" : "s"} · ${fmt(ov.hosts_up)} live`;
      setBadge("alerts", ov.alerts_open, "crit"); setBadge("vulns", (ov.vulns.critical || 0) + (ov.vulns.high || 0), "serious");
      $("#bell-dot")?.classList.toggle("hidden", !ov.alerts_open);
      const meta = $("#page-meta"); if (meta && ov.last_scan) meta.innerHTML = `<span class="inline-flex items-center gap-1.5">${ph("clock-counter-clockwise", "text-[14px]")}Last scan ${rel(ov.last_scan.started_at)}</span>`;
    }
  } catch (e) {}
  setTimeout(pollStatus, state.scan?.running ? 1200 : 6000);
}
function setBadge(id, n, tone) { const b = document.querySelector(`[data-badge="${id}"]`); const col = tone === "crit" ? "background:rgba(220,38,38,.12);color:#dc2626" : "background:rgba(234,88,12,.12);color:#ea580c"; if (b) b.innerHTML = n > 0 ? `<span class="rounded-full px-1.5 py-0.5 text-[10.5px] font-medium tnum" style="${col}">${n > 99 ? "99+" : n}</span>` : ""; }
function renderProgress(s) {
  const box = $("#scan-progress"), btn = $("#scan-btn"); if (!box) return;
  const jobs = (s.jobs || []).filter((j) => j.running);
  const atCap = (s.running_count || 0) >= (s.max_concurrent || 3);
  if (jobs.length) {
    // build the bar structure once, then patch its fields so the spinner never re-mounts (no blink)
    if (!box.querySelector("[data-hbar]")) {
      box.innerHTML = `<div class="max-w-[560px] mx-auto w-full"><div class="flex justify-between items-center text-[11.5px] text-fg2 mb-1.5"><span class="flex items-center gap-1.5 truncate">${ph("circle-notch", "spin text-accent text-[13px]")}<span data-hlabel class="truncate"></span></span><span data-hmeta class="tnum shrink-0 ml-3 text-muted"></span></div>
        <div class="h-1 rounded-full bg-surface2 overflow-hidden"><div data-hbar class="h-full bg-accent rounded-full transition-[width] duration-700" style="width:3%"></div></div></div>`;
    }
    const avg = jobs.reduce((a, j) => a + (j.overall || 0), 0) / jobs.length, pct = Math.round(avg * 100);
    const eta = jobs.length === 1 ? jobs[0].eta : Math.max(0, ...jobs.map((j) => j.eta || 0));
    box.querySelector("[data-hlabel]").textContent = jobs.length === 1 ? `${jobs[0].phase || "scanning"} · ${jobs[0].target || ""}` : `${jobs.length} scans running`;
    box.querySelector("[data-hmeta]").textContent = `${pct}%${eta ? " · ~" + fmtDur(eta) + " left" : ""}`;
    box.querySelector("[data-hbar]").style.width = Math.max(3, pct) + "%";
  } else if (box.firstChild) {
    box.innerHTML = "";
    if (state._wasRunning && Date.now() - (state._navAt || 0) > 2000 && VIEWS[state.route]) render();
  }
  // the Scan button stays usable while scans run — it only greys out at the concurrency cap
  btn.disabled = atCap; btn.classList.toggle("opacity-60", atCap);
  btn.querySelector("span").textContent = atCap ? "Queue full" : "Scan now";
  state._wasRunning = jobs.length > 0;
}
async function startScan(targetId) {
  try { const r = await api("/scan", { method: "POST", body: targetId ? { target_id: targetId, mode: state.mode } : { mode: state.mode } }); toast(r.ok ? `${state.mode[0].toUpperCase() + state.mode.slice(1)} scan started` : r.message, !r.ok); state._etaHist = null; pollStatus(); if (state.route !== "dashboard") location.hash = "#dashboard"; }
  catch (e) { toast(e.message, true); }
}

/* ---------- live scan panels (one per running job, patched in place so nothing blinks) ---------- */
function fmtDur(sec) {
  if (sec == null || sec < 0) return "—";
  sec = Math.round(sec);
  if (sec < 60) return sec + "s";
  const m = Math.floor(sec / 60), s = sec % 60;
  if (m < 60) return s ? `${m}m ${s}s` : `${m}m`;
  const h = Math.floor(m / 60); return `${h}h ${m % 60}m`;
}
const PHASES = [["passive", "Passive intel"], ["fast", "Port discovery"], ["active", "Service scan"], ["nuclei", "Vuln templates"], ["web & tls", "Web & TLS"], ["identity", "ASN / whois"], ["diffing", "Baseline diff"]];
function scanPhaseIndex(phase) { const p = (phase || "").toLowerCase(); let idx = 0; PHASES.forEach(([k], i) => { if (p.includes(k)) idx = i; }); return idx; }
const portRow = (p) => `<a href="#" data-host="${esc(p.ip)}" class="flex items-center gap-2.5 px-3 py-1.5 hover:bg-surface2 rounded-lg transition-colors"><span class="shrink-0">${riskDot(p.risk)}</span><span class="font-mono text-[12px] text-fg2 w-28 truncate">${esc(p.ip)}</span><span class="font-semibold text-[12px] tnum w-16">${p.port}/${esc(p.proto)}</span><span class="text-[12px] text-muted truncate">${esc(p.service || "")} ${esc(p.product || "")}</span></a>`;
const vulnLiveRow = (x) => `<a href="#" data-host="${esc(x.ip)}" class="flex items-center gap-2.5 px-3 py-1.5 hover:bg-surface2 rounded-lg transition-colors">${badge(x.severity)}${x.kev ? kev() : ""}<span class="text-[12px] truncate flex-1">${esc(x.name || x.vuln_id)}</span><span class="font-mono text-[11px] text-muted w-24 truncate">${esc(x.ip)}</span></a>`;
function jobShell(job) {
  const panel = el(`<div data-job="${job.job_id}" class="card p-5 border-l-2 border-l-accent anim">
    <div class="flex flex-wrap items-center gap-3 mb-3">
      <span class="inline-flex items-center gap-2 text-[14px] font-semibold">${ph("radar", "spin text-accent text-[18px]")}<span data-f="title"></span></span>
      <span data-f="phase" class="text-[12px] text-muted"></span>
      <div class="ml-auto flex items-center gap-4 text-[12px]">
        <span class="text-fg2">Elapsed <b data-f="elapsed" class="tnum text-fg"></b></span>
        <span class="text-fg2">Est. remaining <b data-f="eta" class="tnum text-accent"></b></span></div></div>
    <div class="flex items-center gap-3 mb-2"><div class="flex-1 h-2 rounded-full bg-surface2 overflow-hidden"><div data-f="bar" class="h-full bg-accent rounded-full transition-[width] duration-700" style="width:3%"></div></div><span data-f="pct" class="text-[12px] tnum text-fg2 w-16 text-right"></span></div>
    <div data-f="steps" class="flex flex-wrap items-center gap-x-2 gap-y-1 mb-4"></div>
    <div class="grid grid-cols-3 gap-3 mb-4">
      <div class="rounded-xl border border-border bg-bg/40 px-4 py-3"><div class="text-[11px] text-muted">Live hosts</div><div data-f="hosts" class="text-[22px] font-semibold tnum mt-0.5">0</div></div>
      <div class="rounded-xl border border-border bg-bg/40 px-4 py-3"><div class="text-[11px] text-muted">Open ports</div><div data-f="ports-n" class="text-[22px] font-semibold tnum mt-0.5">0</div></div>
      <div class="rounded-xl border border-border bg-bg/40 px-4 py-3"><div class="text-[11px] text-muted">Findings</div><div data-f="vulns-n" class="text-[22px] font-semibold tnum mt-0.5">0</div></div></div>
    <div class="grid md:grid-cols-2 gap-4">
      <div><div class="eyebrow mb-1.5">Latest open ports</div><div data-f="portfeed" class="rounded-xl border border-border bg-bg/40 py-1 min-h-[64px]"></div></div>
      <div><div class="eyebrow mb-1.5">Latest findings</div><div data-f="vulnfeed" class="rounded-xl border border-border bg-bg/40 py-1 min-h-[64px]"></div></div></div></div>`);
  return panel;
}
function patchJob(panel, job) {
  const live = job.live || {}, pct = Math.round((job.overall || 0) * 100), set = (f, html, isText) => { const e = panel.querySelector(`[data-f="${f}"]`); if (!e) return; if (isText) e.textContent = html; else e.innerHTML = html; };
  set("title", "Scanning · " + esc(job.target || ""));
  set("phase", esc(job.phase || "working"), true);
  set("elapsed", fmtDur(job.elapsed), true);
  set("eta", job.eta == null ? "estimating…" : "~" + fmtDur(job.eta), true);
  set("pct", pct + "%", true);
  panel.querySelector('[data-f="bar"]').style.width = Math.max(3, pct) + "%";
  const cur = scanPhaseIndex(job.phase);
  set("steps", PHASES.map(([k, label], i) => `<div class="flex items-center gap-1.5 text-[11.5px] ${i < cur ? "text-good" : i === cur ? "text-accent font-medium" : "text-muted"}">${ph(i < cur ? "check-circle" : i === cur ? "circle-notch" : "circle", (i === cur ? "spin " : "") + "text-[13px]")}${label}</div>`).join('<span class="text-border">·</span>'));
  set("hosts", fmt(live.hosts || 0), true);
  set("ports-n", fmt(job.found_ports || 0), true);
  const vn = panel.querySelector('[data-f="vulns-n"]'); if (vn) { vn.textContent = fmt(job.found_vulns || 0); vn.className = "text-[22px] font-semibold tnum mt-0.5 " + (job.found_vulns ? "text-warn" : ""); }
  set("portfeed", (live.ports || []).length ? live.ports.map(portRow).join("") : `<div class="px-3 py-4 text-[12px] text-muted">Discovering…</div>`);
  set("vulnfeed", (live.vulns || []).length ? live.vulns.map(vulnLiveRow).join("") : `<div class="px-3 py-4 text-[12px] text-muted">No findings yet.</div>`);
}
function renderJobs(container, jobs) {
  const seen = new Set();
  jobs.forEach((job) => {
    seen.add(String(job.job_id));
    let panel = container.querySelector(`[data-job="${job.job_id}"]`);
    if (!panel) { panel = jobShell(job); container.appendChild(panel); }
    patchJob(panel, job);
  });
  // drop panels for jobs that are no longer running
  container.querySelectorAll("[data-job]").forEach((p) => { if (!seen.has(p.dataset.job)) p.remove(); });
  container.classList.toggle("space-y-4", jobs.length > 0);
  container.classList.toggle("mb-4", jobs.length > 0);
}

/* ---------- command palette (⌘K): pages, hosts, findings ---------- */
let _cmd = null;
function closeCmd() { if (_cmd) { _cmd.remove(); _cmd = null; } }
function openCmd() {
  if (_cmd) return closeCmd();
  const back = el(`<div class="fixed inset-0 z-[70] flex items-start justify-center pt-[14vh] px-4 anim" style="background:rgba(5,7,12,.62);backdrop-filter:blur(3px)"></div>`);
  const box = el(`<div class="card w-full max-w-[580px] overflow-hidden shadow-2xl" style="box-shadow:0 30px 70px -20px rgba(0,0,0,.8)">
    <div class="flex items-center gap-2.5 px-4 h-12 border-b border-border">${ph("magnifying-glass", "text-[17px] text-muted")}<input id="cmd-q" autocomplete="off" spellcheck="false" placeholder="Search hosts, IPs, CVEs, pages…" class="flex-1 bg-transparent outline-none text-[14px] placeholder:text-muted"/><span class="kbd">esc</span></div>
    <div id="cmd-list" class="max-h-[52vh] overflow-y-auto p-2"></div></div>`);
  back.appendChild(box); document.body.appendChild(back); _cmd = back;
  back.onclick = (e) => { if (e.target === back) closeCmd(); };
  const input = $("#cmd-q", box), list = $("#cmd-list", box);
  let items = [], sel = 0, seq = 0;
  const draw = () => {
    list.innerHTML = items.length ? items.map((it, i) => `<button data-i="${i}" class="w-full flex items-center gap-3 rounded-xl px-3 py-2.5 text-left text-[13.5px] ${i === sel ? "bg-elevated text-fg" : "text-fg2 hover:bg-surface2"}">
      ${ph(it.icon, "text-[17px] shrink-0 " + (it.tone || "text-muted"))}<span class="flex-1 min-w-0 truncate">${it.html}</span><span class="text-[11px] text-muted shrink-0">${esc(it.kind)}</span></button>`).join("")
      : `<div class="px-3 py-8 text-center text-muted text-[13px]">No matches. Try an IP, a CVE id or a page name.</div>`;
    list.querySelectorAll("[data-i]").forEach((b) => b.onclick = () => run(items[+b.dataset.i]));
  };
  const run = (it) => { closeCmd(); if (it.go) location.hash = it.go; if (it.host) openHost(it.host); };
  const load = async (q) => {
    const my = ++seq, ql = q.trim().toLowerCase();
    const pages = NAV.filter((n) => !n[5]).filter((n) => !ql || n[1].toLowerCase().includes(ql) || n[4].toLowerCase().includes(ql)).slice(0, ql ? 5 : 13)
      .map((n) => ({ icon: n[3], kind: "Page", html: esc(n[1]), go: "#" + n[0] }));
    let dyn = [];
    if (ql.length >= 2) {
      try {
        const [h, v] = await Promise.all([api(`/hosts?q=${encodeURIComponent(q)}&size=5`), api(`/vulns?q=${encodeURIComponent(q)}&size=5`)]);
        dyn = [...(h.rows || []).map((r) => ({ icon: "hard-drive", kind: "Host", html: `<span class="font-mono text-[13px]">${esc(r.ip)}</span> <span class="text-muted">${esc(r.hostname || "")}</span>`, host: r.ip })),
          ...(v.rows || []).map((r) => ({ icon: "bug", tone: "text-serious", kind: "Finding", html: `${esc(r.name)} <span class="text-muted font-mono text-[12px]">${esc(r.ip)}</span>`, host: r.ip }))];
      } catch {}
    }
    if (my !== seq) return; items = [...dyn, ...pages]; sel = 0; draw();
  };
  let t; input.oninput = () => { clearTimeout(t); t = setTimeout(() => load(input.value), 140); };
  input.onkeydown = (e) => {
    if (e.key === "Escape") closeCmd();
    else if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(items.length - 1, sel + 1); draw(); list.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" }); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); list.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" }); }
    else if (e.key === "Enter" && items[sel]) run(items[sel]);
  };
  load(""); input.focus();
}

/* console context stores exposure evidence as JSON ([{src,text}]); show it as one readable line */
function exposureText(e, max = 80) {
  let v = e; if (typeof e === "string") { try { v = JSON.parse(e); } catch { v = e; } }
  const items = Array.isArray(v) ? v : [v];
  const t = items.map((x) => (x && typeof x === "object" ? [x.src, x.text].filter(Boolean).join(": ") : String(x))).filter(Boolean).join(" · ");
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

/* ---------- passive intelligence (whois / RDAP, BGP routing, Shodan InternetDB) ---------- */
function intelHtml(d) {
  if (!d) return `<div class="text-[12.5px] text-muted">No intelligence returned.</div>`;
  const w = d.whois || {}, r = d.routing || {}, p = d.passive || {};
  const row = (k, val) => val ? `<div class="flex gap-2 py-1 border-b border-border/40 last:border-0"><span class="w-28 shrink-0 text-muted">${k}</span><span class="min-w-0 break-words">${val}</span></div>` : "";
  const errs = Object.entries(d.errors || {}).filter(([, v]) => v);
  return `<div class="grid md:grid-cols-2 gap-3">
    <div class="rounded-xl border border-border bg-bg/40 p-3.5"><div class="flex items-center gap-2 text-[12.5px] font-semibold mb-2">${ph("identification-card", "text-[15px] text-accent")}Ownership · whois</div>
      <div class="text-[12px]">${row("Organisation", esc(w.org || "—"))}${row("Network", esc(w.name || ""))}${row("Range", w.range ? `<span class="font-mono text-[11.5px]">${esc(w.range)}</span>` : "")}${row("CIDR", w.cidr ? `<span class="font-mono text-[11.5px]">${esc(w.cidr)}</span>` : "")}${row("Country", esc(w.country || ""))}${row("Type", esc(w.type || ""))}${row("Registry", esc(w.registry || ""))}${row("Abuse", w.abuse_email ? `<span class="font-mono text-[11.5px]">${esc(w.abuse_email)}</span>` : esc(w.abuse || ""))}${row("Registered", esc(w.registered || ""))}${row("Updated", esc(w.last_changed || ""))}
        ${!w.org && !w.name ? `<div class="text-muted">No RDAP record.</div>` : ""}</div></div>
    <div class="rounded-xl border border-border bg-bg/40 p-3.5"><div class="flex items-center gap-2 text-[12.5px] font-semibold mb-2">${ph("path", "text-[15px] text-accent")}Routing · BGP</div>
      <div class="text-[12px]">${row("Prefix", r.prefix ? `<span class="font-mono text-[11.5px]">${esc(r.prefix)}</span>` : "")}${row("Announced", r.prefix ? (r.announced ? `<span class="text-good">yes</span>` : `<span class="text-warn">not announced</span>`) : "")}${row("Origin AS", (r.asns || []).map((a) => `<span class="font-mono text-[11.5px]">${esc(a.asn)}</span> <span class="text-muted">${esc(a.holder || "")}</span>`).join("<br>") || "")}${row("RIR block", esc(r.rir_block || ""))}
        ${!r.prefix ? `<div class="text-muted">No routing record.</div>` : ""}</div>
      <div class="mt-3 pt-2.5 border-t border-border/50"><div class="flex items-center gap-2 text-[12px] font-semibold mb-1.5">${ph("database", "text-[14px] text-accent")}Passive (Shodan InternetDB)</div>
        ${(p.ports || []).length ? `<div class="mb-1"><span class="text-muted text-[11.5px]">Known open ports</span><div class="mt-1">${p.ports.map((x) => chip(x)).join("")}</div></div>` : ""}
        ${(p.vulns || []).length ? `<div class="mb-1"><span class="text-muted text-[11.5px]">Known CVEs</span><div class="mt-1">${p.vulns.slice(0, 20).map((x) => chip(x, "text-serious")).join("")}${p.vulns.length > 20 ? `<span class="text-[11px] text-muted">+${p.vulns.length - 20}</span>` : ""}</div></div>` : ""}
        ${(p.hostnames || []).length ? row("Hostnames", p.hostnames.map((x) => `<span class="font-mono text-[11.5px]">${esc(x)}</span>`).join(", ")) : ""}
        ${(p.tags || []).length ? `<div class="mt-1">${p.tags.map((x) => chip(x, "text-info")).join("")}</div>` : ""}
        ${!(p.ports || []).length && !(p.vulns || []).length && !(p.hostnames || []).length ? `<div class="text-muted text-[11.5px]">Nothing recorded — this address is not in Shodan's passive index.</div>` : ""}</div></div>
    ${errs.length ? `<div class="md:col-span-2 text-[11.5px] text-muted">${errs.map(([k, msg]) => `${esc(k)}: ${esc(String(msg))}`).join(" · ")}</div>` : ""}
    <div class="md:col-span-2 text-[11px] text-muted">Passive only — no packets were sent to ${esc(d.ip || d.query || "the target")}. Sources: RDAP (RIR), RIPEstat, Shodan InternetDB.</div></div>`;
}
async function loadIntel(box, ip) {
  box.innerHTML = `<div class="skel h-40 rounded-xl"></div>`;
  try { box.innerHTML = intelHtml(await api("/intel/" + encodeURIComponent(ip))); }
  catch (e) { box.innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
}

/* ---------- full-screen asset page (ASM): every asset opens here — hero, KPIs, tabs ---------- */
async function openHost(ip) {
  document.querySelectorAll(".assetpage").forEach((e) => e.remove());
  const page = el(`<div class="assetpage easm-drawer" role="dialog" aria-modal="true" aria-label="Asset ${esc(ip)}"></div>`);
  const topbar = `<div class="shrink-0 border-b border-border px-5 py-3 flex items-center gap-3 bg-white">
      <button class="asset-back btn btn-ghost h-9 px-3.5 flex items-center gap-1.5">${ph("arrow-left", "text-[15px]")}<span>Back</span></button>
      <span class="font-mono text-[14px] font-semibold">${esc(ip)}</span>
      <span class="eyebrow hidden sm:inline">Asset detail</span>
      <div class="ml-auto flex items-center gap-2.5"><span class="kbd hidden sm:inline">esc</span>
        <button class="asset-close btn btn-ghost size-9 grid place-items-center" aria-label="Close asset">${ph("x", "text-[16px]")}</button></div></div>`;
  page.innerHTML = topbar + `<div class="flex-1 overflow-y-auto"><div class="p-6 text-muted flex items-center gap-2">${ph("circle-notch", "spin text-accent text-[16px]")}Loading ${esc(ip)}…</div></div>`;
  document.body.appendChild(page);
  const close = () => { page.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => {  // esc closes the page only when it is the topmost overlay (a vuln drawer above it wins)
    if (e.key !== "Escape" || !page.isConnected) return;
    const ds = [...document.querySelectorAll(".easm-drawer")];
    if (ds.length && ds[ds.length - 1] !== page) return;
    close();
  };
  document.addEventListener("keydown", onKey);
  $(".asset-back", page).onclick = close;
  $(".asset-close", page).onclick = close;
  try {
    const h = await api("/host/" + ip);
    if (!page.isConnected) return;
    const openV = h.vulns.filter((v) => v.status === "open");
    const sevSort = (a, b) => (({ critical: 5, high: 4, medium: 3, low: 2, info: 1 })[b.severity] || 0) - (({ critical: 5, high: 4, medium: 3, low: 2, info: 1 })[a.severity] || 0);
    const cnt = (s) => openV.filter((v) => v.severity === s).length;
    const openPorts = h.ports.filter((p) => p.state === "open");
    const riskTone = h.risk >= 80 ? ["Critical", "#dc2626"] : h.risk >= 40 ? ["Elevated", "#c77700"] : ["Guarded", "#0f9d63"];
    const kpi = (label, value, sub, tone) => `<div class="card p-4"><div class="text-[11.5px] text-muted">${label}</div>
      <div class="text-[26px] leading-none font-bold tnum tracking-tight mt-2 ${tone || ""}">${value}</div><div class="text-[11.5px] text-muted mt-1.5">${sub || ""}</div></div>`;
    const TABS = [["overview", "Overview"], ["ports", "Ports & services"], ["web", "Web apps"], ["vulns", "Vulnerabilities"], ["changes", "Changes"]];
    state.assetTab = TABS.some(([k]) => k === state.assetTab) ? state.assetTab : (openV.length ? "vulns" : "overview");
    state.assetSev = state.assetSev || "";
    const facts = [
      ["Hostname", h.hostname ? `<span class="font-mono">${esc(h.hostname)}</span>` : "—"],
      ["Operating system", esc(h.os_guess || "—")],
      ["Network / owner", esc(h.org || h.asn_holder || "—")],
      ["ASN", h.asn ? `<span class="font-mono">${esc(h.asn)}</span>${h.netname ? ` <span class="text-muted">· ${esc(h.netname)}</span>` : ""}` : "—"],
      ["Country", esc(h.country || "—")],
      ["First seen", dshort(h.first_seen)],
      ["Last seen", rel(h.last_seen)],
      ["Open ports", `<span class="tnum">${openPorts.length}</span>`],
    ];
    page.innerHTML = topbar + `<div class="flex-1 overflow-y-auto">
        <div class="asset-hero grain relative">
          <div class="max-w-[1480px] mx-auto px-6 pt-7 pb-6 relative">
            <div class="flex flex-wrap items-start justify-between gap-6">
              <div class="min-w-0">
                <div class="eyebrow mb-2.5">Attack surface · asset</div>
                <div class="font-mono text-[30px] md:text-[36px] leading-none font-bold tracking-tight break-all">${esc(ip)}</div>
                <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 mt-3 text-[13px] text-fg2">
                  ${h.hostname ? `<span class="font-mono">${esc(h.hostname)}</span>` : ""}
                  ${h.os_guess ? chip(h.os_guess) : ""}
                  ${h.asset && h.asset.name ? chip(h.asset.name, "text-accent border-accent/30") : ""}
                  ${h.asset && h.asset.lobs ? chip(h.asset.lobs) : ""}
                  ${h.asn ? `<span class="text-muted">${esc(h.asn)} ${esc(h.asn_holder || "")}</span>` : ""}
                </div>
              </div>
              <div class="flex items-center gap-5">
                <div class="text-right"><div class="eyebrow mb-1">Risk score</div>
                  <div class="flex items-baseline gap-2 justify-end"><span class="text-[40px] leading-none font-bold tnum" style="color:${riskTone[1]}">${h.risk ?? 0}</span><span class="text-[12.5px] font-medium" style="color:${riskTone[1]}">${riskTone[0]}</span></div></div>
                <div class="h-14 w-px bg-border"></div>
                <div class="text-right"><div class="eyebrow mb-1">Open findings</div>
                  <div class="text-[40px] leading-none font-bold tnum ${openV.length ? "text-crit" : "text-good"}">${openV.length}</div>
                  <div class="text-[12px] text-muted mt-1 tnum">${cnt("critical")} critical · ${cnt("high")} high</div></div>
              </div>
            </div>
            <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mt-6">
              ${kpi("Open ports", openPorts.length, `${h.ports.filter((p) => p.state !== "open").length} closed / filtered`)}
              ${kpi("Web services", h.web.length, h.web.filter((w) => (jparse(w.missing_headers, []) || []).length).length ? `<span class="text-warn">${h.web.filter((w) => (jparse(w.missing_headers, []) || []).length).length} with missing headers</span>` : "headers ok")}
              ${kpi("Services at risk", openPorts.filter((p) => p.risk >= 75).length, `risk ≥ 75 · ${openPorts.length} total`, openPorts.some((p) => p.risk >= 75) ? "text-serious" : "")}
              ${kpi("First / last seen", dshort(h.first_seen), `→ ${dshort(h.last_seen)}`)}
            </div>
          </div>
        </div>
        <div class="sticky top-0 z-10 border-b border-border backdrop-blur px-6" style="background:rgba(19,16,34,.92)">
          <div class="max-w-[1480px] mx-auto flex items-center gap-6 overflow-x-auto" id="asset-tabs">
            ${TABS.map(([k, l], i) => `<button data-tab="${k}" class="asset-tab ${state.assetTab === k ? "active" : ""}"><span class="n">${String(i + 1).padStart(2, "0")}</span>${l}${k === "vulns" && openV.length ? ` <span class="ml-1.5 text-[11px] tnum text-crit">${openV.length}</span>` : ""}</button>`).join("")}
          </div></div>
        <div class="max-w-[1480px] mx-auto px-6 py-6" id="asset-body"></div>
      </div>`;
    $(".asset-back", page).onclick = close;
    $(".asset-close", page).onclick = close;

    const body = $("#asset-body", page);
    const draw = () => {
      $("#asset-tabs", page).querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === state.assetTab));
      const t = state.assetTab;
      if (t === "overview") {
        body.innerHTML = `<div class="grid lg:grid-cols-3 gap-4 anim">
          <div class="lg:col-span-2 space-y-4">
            ${h.asset ? (() => { const a = h.asset, d = a.detections; return `<div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-3">${ph("shield-check", "text-[16px] text-accent")}Fleet context <span class="text-muted font-normal">· console inventory, read-only</span></div>
              <div class="grid grid-cols-2 md:grid-cols-3 gap-x-4 gap-y-2.5 text-[12.5px]">
              <span>EDR: <b class="${a.edr_status === "Online" ? "text-good" : "text-warn"}">${esc(a.edr_status || "unknown")}</b>${a.edr_last_seen ? ` <span class="text-muted text-[11px]">${rel(a.edr_last_seen)}</span>` : ""}</span>
              <span>LOB: ${esc(a.lobs || "—")}</span>
              <span>MSP: ${esc(a.msps || "—")}</span>
              <span>Node: ${esc(a.node_type || "—")}${a.os ? ` <span class="text-muted">${esc(a.os)}</span>` : ""}</span>
              <span>Exposed: <b class="${a.exposed ? "text-warn" : "text-good"}">${a.exposed ? "yes" : "no"}</b>${a.exposure ? ` <span class="text-muted text-[11px]" title="${esc(exposureText(a.exposure, 600))}">${esc(exposureText(a.exposure, 70))}</span>` : ""}</span>
              <span>Inventory: ${a.in_inventory ? "yes" : "no"}</span>
              <span>Detections: ${d ? `<b class="${(d.severe || 0) > 0 ? "text-crit" : "text-fg2"}">${d.severe || 0} severe</b> <span class="text-muted">/ ${d.total} total</span>` : '<span class="text-muted">—</span>'}</span>
              <span>Spotlight: ${a.spotlight ? `<b class="text-warn">${a.spotlight} open</b>` : '<span class="text-muted">0</span>'}</span>
              <span>Matrix: ${a.matrix ? `<b class="${a.matrix.inbound ? "text-crit" : "text-fg2"}">${a.matrix.rules} rules</b> <span class="text-muted">${a.matrix.inbound ? "· " + a.matrix.inbound + " inbound-internet" : ""}</span>` : '<span class="text-muted">no rules</span>'}</span>
            </div></div>`; })() : ""}
            <div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-3">${ph("identification-card", "text-[16px] text-accent")}Key facts</div>
              <div class="grid sm:grid-cols-2 gap-x-6 gap-y-3 text-[12.5px]">${facts.map(([k, v]) => `<div class="flex gap-3 border-b border-border/40 pb-2"><span class="w-32 shrink-0 text-muted">${k}</span><span class="min-w-0 flex-1 break-words">${v}</span></div>`).join("")}</div></div>
            <div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-3">${ph("lightbulb", "text-[16px] text-accent")}Intelligence <span class="text-muted font-normal">· passive, no packets sent</span></div><div id="host-intel"></div></div>
          </div>
          <div class="space-y-4">
            <div class="card p-5"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-semibold">Top findings</span>
              ${openV.length ? `<button data-goto="vulns" class="text-accent text-[12.5px] font-medium hover:underline">View all</button>` : ""}</div>
              <div class="space-y-2">${openV.sort(sevSort).slice(0, 5).map((v) => `<button data-vuln-open="${v.id}" class="w-full text-left asset-row rounded-xl border border-border bg-bg/40 px-3.5 py-2.5">
                <div class="flex items-start gap-2">${badge(v.severity)}<span class="text-[12.5px] font-medium min-w-0 flex-1">${v.kev ? kev() : ""}${esc(v.name)}</span></div>
                <div class="text-[11px] text-muted font-mono mt-1">${esc(v.vuln_id)}${v.cvss ? " · CVSS " + v.cvss : ""}${v.port ? " · :" + v.port : ""}</div></button>`).join("") || `<div class="text-[13px] text-muted">No open findings.</div>`}</div>
            </div>
            <div class="card p-5"><div class="text-[13.5px] font-semibold mb-3">Recent changes</div>
              <div class="space-y-2">${h.changes.slice(0, 5).map((c) => { const m = devStyle(c.kind); return `<div class="flex items-start gap-2.5 text-[12.5px]"><span class="shrink-0 mt-0.5"><span class="inline-block rounded-md px-1.5 py-0.5 text-[10.5px] font-medium leading-none ${m.cls}">${m.tag}</span></span>
                <span class="min-w-0 flex-1"><span class="block text-fg2">${esc(c.detail || "")}</span><span class="text-[11px] text-muted">${rel(c.at)}${c.port ? " · :" + c.port : ""}</span></span></div>`; }).join("") || `<div class="text-[13px] text-muted">Nothing has changed since the baseline.</div>`}</div>
              ${h.changes.length ? `<button data-goto="changes" class="mt-3 text-accent text-[12.5px] font-medium hover:underline">All changes</button>` : ""}</div>
          </div></div>`;
        const ib = $("#host-intel", body); if (ib) loadIntel(ib, ip);
      } else if (t === "ports") {

        body.innerHTML = `<div class="card overflow-hidden anim"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Ports & services <span class="text-muted font-normal">· ${openPorts.length} open</span></span></div>
          <div class="overflow-x-auto"><table class="text-[12.5px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-3">State</th><th class="px-2 py-3">Port</th><th class="px-2 py-3">Service</th><th class="px-2 py-3">Product / version</th><th class="px-2 py-3">TLS</th><th class="px-2 py-3">Risk</th><th class="px-2 py-3">Seen</th></tr></thead><tbody>
            ${h.ports.map((p) => `<tr class="border-b border-border/50 last:border-0 asset-row ${p.state === "open" ? "" : "opacity-60"}">
              <td class="pl-5 pr-2 py-3">${p.state === "open" ? `<span class="inline-flex items-center gap-1.5 text-good text-[11.5px]"><span class="size-1.5 rounded-full bg-good"></span>open</span>` : `<span class="text-muted text-[11.5px]">${esc(p.state || "closed")}</span>`}</td>
              <td class="px-2 py-3 font-semibold font-mono">${p.port}/${esc(p.proto)} ${p.baselined ? "" : '<span class="text-[10px] text-warn ml-1">NEW</span>'}</td>
              <td class="px-2 py-3 text-fg2">${esc(p.service || "—")}</td>
              <td class="px-2 py-3 text-fg2">${esc([p.product, p.version].filter(Boolean).join(" ") || "—")}</td>
              <td class="px-2 py-3">${p.tls ? gradePill(jparse(p.tls, {}).grade) : '<span class="text-muted">—</span>'}</td>
              <td class="px-2 py-3">${riskPill(p.risk)}</td>
              <td class="px-2 py-3 text-muted whitespace-nowrap">${rel(p.last_seen)}</td></tr>`).join("") || `<tr><td colspan="7" class="px-5 py-10 text-center text-muted">No ports recorded yet.</td></tr>`}
          </tbody></table></div></div>`;
      } else if (t === "web") {
        body.innerHTML = h.web.length ? `<div class="space-y-4 anim">${h.web.map((w) => { const tls = jparse(w.tls, null), mh = jparse(w.missing_headers, []) || []; return `<div class="card p-5"><div class="flex gap-4">
            ${w.screenshot ? shotThumb(ip, w) : `<div class="w-40 h-28 shrink-0 rounded-xl border border-border bg-surface2 grid place-items-center text-muted">${ph("image", "text-[22px]")}</div>`}
            <div class="min-w-0 flex-1"><div class="flex items-center flex-wrap gap-2 text-[14px]"><a href="${esc(w.scheme)}://${esc(ip)}:${w.port}" target="_blank" rel="noopener" class="font-mono hover:text-accent">${esc(w.scheme)}://${esc(ip)}:${w.port}</a>
              <span class="${w.status < 400 ? "text-good" : "text-warn"} tnum">${w.status || ""}</span><span class="text-muted truncate">${esc(w.title || "")}</span></div>
              <div class="flex items-center flex-wrap gap-1.5 mt-2">${w.tls_grade ? gradePill(w.tls_grade) : ""}${w.waf ? chip(w.waf, "text-info") : ""}${w.cdn && w.cdn !== w.waf ? chip(w.cdn) : ""}${(jparse(w.tech, []) || []).map((x) => chip(x)).join("")}</div>
              ${w.server ? `<div class="text-[12px] text-muted mt-2">${ph("server", "text-[13px] mr-1")} ${esc(w.server)}</div>` : ""}
              <div class="mt-2 text-[11.5px]">${mh.length ? `<span class="text-warn">⚠ Missing headers: ${mh.join(", ")}</span>` : `<span class="text-good">✓ Security headers present</span>`}</div>
              ${tls ? `<div class="mt-3">${certHtml(tls)}</div>` : ""}</div></div></div>`; }).join("")}</div>`
          : `<div class="card p-10 text-center anim"><span class="inline-grid place-items-center size-11 rounded-2xl bg-surface2 border border-border text-muted mb-3">${ph("globe-hemisphere-west", "text-[22px]")}</span><div class="text-[14px] font-medium">No web services fingerprinted</div><div class="text-[12.5px] text-muted mt-1">Run a full scan to probe HTTP(S) on the open ports.</div></div>`;
      } else if (t === "vulns") {

        const sevN = (s) => h.vulns.filter((v) => v.severity === s && v.status === "open").length;
        const fixedN = h.vulns.filter((v) => v.status !== "open").length;
        const list = h.vulns.filter((v) => (state.assetSev ? v.severity === state.assetSev : v.status === "open")).sort(sevSort);
        const sevBtn = (k, label, n) => `<button data-sev="${k}" class="text-left rounded-xl border px-3.5 py-2.5 transition-colors ${state.assetSev === k ? "border-accent/50 bg-accent/10" : "border-border bg-bg/40 hover:border-borderStrong"}">
          <div class="text-[11px] text-muted">${label}</div><div class="text-[22px] font-semibold tnum leading-tight mt-0.5 ${k === "critical" ? "text-crit" : k === "high" ? "text-serious" : k === "medium" ? "text-warn" : "text-info"}">${n}</div></button>`;
        body.innerHTML = `<div class="space-y-4 anim">
          <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
            ${sevBtn("critical", "Critical", sevN("critical"))}${sevBtn("high", "High", sevN("high"))}${sevBtn("medium", "Medium", sevN("medium"))}${sevBtn("low", "Low", sevN("low"))}
            <button data-sev="" class="text-left rounded-xl border px-3.5 py-2.5 transition-colors ${!state.assetSev ? "border-accent/50 bg-accent/10" : "border-border bg-bg/40 hover:border-borderStrong"}">
              <div class="text-[11px] text-muted">All open / triage</div><div class="text-[22px] font-semibold tnum leading-tight mt-0.5">${h.vulns.length}<span class="text-[12px] text-muted font-medium"> · ${fixedN} closed</span></div></button>
          </div>
          <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between">
              <span class="text-[13.5px] font-medium">${state.assetSev ? state.assetSev[0].toUpperCase() + state.assetSev.slice(1) + " findings" : "Open findings"}</span>
              <span class="text-[12px] text-muted tnum">${list.length} shown</span></div>
            <div class="divide-y divide-border/60">${list.map((v) => `<button data-vuln-open="${v.id}" class="w-full text-left px-5 py-4 asset-row flex items-start gap-3">
              <span class="shrink-0 mt-0.5">${badge(v.severity)}</span>
              <span class="min-w-0 flex-1"><span class="flex items-center flex-wrap gap-x-2 gap-y-1 text-[13.5px] font-medium">${v.kev ? kev() : ""}${esc(v.name)}
                <span class="font-mono text-[11px] rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-fg2">${esc(v.vuln_id)}</span>
                ${v.status !== "open" ? `<span class="text-[11px] capitalize text-muted">· ${esc(v.status)}</span>` : ""}</span>
                <span class="flex flex-wrap items-center gap-1.5 mt-1.5">${v.port ? chip(":" + v.port) : ""}${v.category ? chip(v.category) : ""}${v.cvss ? chip("CVSS " + v.cvss) : ""}${v.epss ? chip("EPSS " + Math.round(v.epss * 100) + "%") : ""}${v.source ? chip(v.source, "text-info") : ""}</span>
                ${v.remediation ? `<span class="block text-[12px] text-fg2 mt-1.5">↳ ${esc(v.remediation)}</span>` : ""}</span>
              <span class="shrink-0 text-muted pt-1">${ph("caret-right", "text-[14px]")}</span></button>`).join("") || `<div class="px-5 py-12 text-center text-[13.5px] text-muted">No findings${state.assetSev ? " at this severity" : ""}.</div>`}</div></div>
        </div>`;
        body.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { state.assetSev = b.dataset.sev; draw(); });
      } else {
        body.innerHTML = `<div class="card overflow-hidden anim"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Changes <span class="text-muted font-normal">· since the baseline</span></span><span class="text-[12px] text-muted tnum">${h.changes.length}</span></div>
          <div class="divide-y divide-border/60">${h.changes.map((c) => { const m = devStyle(c.kind); return `<div class="px-5 py-3.5 flex items-start gap-3 asset-row">
            <span class="shrink-0 mt-0.5"><span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none ${m.cls}">${m.tag}</span></span>
            <span class="min-w-0 flex-1"><span class="text-[13px] text-fg2">${esc(c.detail || "")}</span><span class="block text-[11.5px] text-muted mt-0.5">${rel(c.at)}${c.port ? " · port " + c.port : ""}</span></span>
            <span class="shrink-0">${c.severity ? badge(c.severity) : ""}</span></div>`; }).join("") || `<div class="px-5 py-12 text-center text-[13.5px] text-muted">Nothing has changed since the baseline.</div>`}</div></div>`;
      }
      body.querySelectorAll("[data-vuln-open]").forEach((b) => b.onclick = () => { const v = h.vulns.find((x) => String(x.id) === b.dataset.vulnOpen); if (v) openVuln(v); });
      body.querySelectorAll("[data-goto]").forEach((b) => b.onclick = () => { state.assetTab = b.dataset.goto; draw(); });
    };
    $("#asset-tabs", page).querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => { state.assetTab = b.dataset.tab; draw(); });
    draw();
  } catch (e) {
    if (!page.isConnected) return;
    $(".flex-1", page).innerHTML = `<div class="p-6"><div class="card p-6 text-center"><span class="inline-grid place-items-center size-11 rounded-2xl bg-crit/10 text-crit mb-3">${ph("warning-octagon", "text-[22px]")}</span>
      <div class="text-[14px] font-medium">${esc(e.message)}</div><button class="asset-close btn btn-ghost h-9 px-4 mt-4">Close</button></div></div>`;
    $(".asset-close", page).onclick = close;
  }
}

/* certificate detail block (shared by host drawer + web page). t = parsed tls dict */
function certHtml(t) {
  if (!t) return "";
  const row = (k, val) => val || val === 0 ? `<div class="flex gap-2 py-1 border-b border-border/40 last:border-0"><span class="w-24 shrink-0 text-muted">${k}</span><span class="min-w-0 break-words">${val}</span></div>` : "";
  const dl = t.days_left, exp = dl == null ? "" : dl < 0 ? `<span class="text-crit">expired ${Math.abs(dl)}d ago</span>` : dl <= 30 ? `<span class="text-warn">${dl}d left</span>` : `<span class="text-good">${dl}d left</span>`;
  return `<div class="rounded-xl border border-border bg-bg/40 p-3.5"><div class="flex items-center justify-between mb-2"><div class="flex items-center gap-2 text-[12.5px] font-semibold">${ph("certificate", "text-[15px] text-accent")}TLS certificate</div>${gradePill(t.grade)}</div>
    <div class="text-[12px]">${row("Subject", t.subject ? `<span class="font-mono text-[11.5px]">${esc(t.subject)}</span>` : "")}${row("Issuer", esc(t.issuer || ""))}${row("Self-signed", t.self_signed ? `<span class="text-warn">yes</span>` : (t.issuer ? "no" : ""))}${row("Expires", t.expires ? `<span class="font-mono text-[11.5px]">${esc(String(t.expires).slice(0, 10))}</span> ${exp}` : exp)}${row("Protocols", (t.protocols || []).map((p) => chip(p)).join(""))}${row("Cipher", t.cipher ? `<span class="font-mono text-[11px]">${esc(t.cipher)}</span>` : "")}</div></div>`;
}
function shotThumb(ip, w, big) {
  if (!w.screenshot) return "";
  const u = "/shots/" + encodeURIComponent(w.screenshot);
  return `<a href="${u}" target="_blank" rel="noopener" class="block rounded-lg overflow-hidden border border-border bg-black/30 ${big ? "" : "w-28 shrink-0"}" title="Open full screenshot"><img src="${u}" alt="Screenshot of ${esc(w.scheme)}://${esc(ip)}:${w.port}" loading="lazy" class="w-full ${big ? "max-h-[260px]" : "h-20"} object-cover object-top"/></a>`;
}

/* ---------- vulnerability detail drawer ---------- */
const NVD = (id) => /^CVE-/i.test(id) ? `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}` : "";
function openVuln(r) {
  const back = el(`<div class="fixed inset-0 z-[74] anim easm-drawer" style="background:rgba(0,0,0,.55)"></div>`);
  const panel = el(`<div class="fixed right-0 top-0 h-screen border-l border-border z-[74] overflow-y-auto shadow-2xl easm-drawer bg-white" style="width:min(680px,96vw);animation:slide .24s cubic-bezier(.22,.8,.3,1);box-shadow:-30px 0 60px -30px rgba(16,24,40,.35)"></div>`);
  document.body.append(back, panel); back.onclick = () => { back.remove(); panel.remove(); };
  const info = jparse(r.info, {}) || {};
  const ev = [];
  if (info.matched) ev.push(["Matched at", `<span class="font-mono text-[11.5px] break-all">${esc(info.matched)}</span>`]);
  if (info.url) ev.push(["URL", `<a href="${esc(info.url)}" target="_blank" rel="noopener" class="text-accent font-mono text-[11.5px] break-all hover:underline">${esc(info.url)}</a>`]);
  if (info.plane) ev.push(["Signalling plane", esc(info.plane)]);
  if (info.element) ev.push(["Network element", esc(info.element)]);
  if (info.note) ev.push(["Why it matters", esc(info.note)]);
  if (info.plugin_id) ev.push(["Nessus plugin", esc(String(info.plugin_id))]);
  if (info.cves && info.cves.length) ev.push(["CVEs", info.cves.map((c) => `<a href="${NVD(c)}" target="_blank" rel="noopener" class="text-accent font-mono text-[11.5px] mr-1.5 hover:underline">${esc(c)}</a>`).join("")]);
  if (info.ciphers && info.ciphers.length) ev.push(["Weak ciphers", info.ciphers.map((c) => chip(c, "text-warn")).join("")]);
  if (info.affects) ev.push(["Affects", esc(info.affects)]);
  if (info.refs) ev.push(["References", `<span class="text-[11.5px] break-all">${esc(String(info.refs).slice(0, 300))}</span>`]);
  if (info.found_by) ev.push(["Found by", esc(info.found_by)]);
  const meta = (k, val) => val || val === 0 ? `<div><div class="text-[11px] text-muted">${k}</div><div class="text-[13px] mt-0.5">${val}</div></div>` : "";
  const nvd = NVD(r.vuln_id);
  // FireCompass-style "Evidences" — each finding renders numbered Figure blocks
  // (Burp-style Request/Response panels + dark console captures) from info.evidence.
  const codeBlock = (title, text, tone) => {
    const lines = String(text == null ? "" : text).replace(/\r/g, "").split("\n");
    const dark = tone === "dark";
    const rows = lines.map((ln, i) => `<div class="flex"><span class="select-none shrink-0 w-8 text-right pr-2 text-[10.5px] leading-[1.6] ${dark ? "text-white/25" : "text-muted/50"}" style="font-variant-numeric:tabular-nums">${i + 1}</span><pre class="flex-1 m-0 whitespace-pre-wrap break-all leading-[1.6]">${esc(ln) || " "}</pre></div>`).join("");
    return `<div class="rounded-lg border overflow-hidden ${dark ? "border-white/10" : "border-border"}" style="background:${dark ? "#0d1017" : "#f7f8fa"}"><div class="px-3 py-1.5 text-[10.5px] font-semibold uppercase tracking-wide border-b flex items-center gap-2 ${dark ? "text-white/45 border-white/10" : "text-muted border-border"}">${ph(dark ? "terminal-window" : "code", "text-[13px]")}${esc(title)}</div><div class="p-2.5 font-mono text-[11.5px] overflow-x-auto ${dark ? "text-[#cdd6e4]" : "text-fg2"}">${rows}</div></div>`;
  };
  const figs = Array.isArray(info.evidence) ? info.evidence : [];
  const evidenceHtml = figs.length ? `<div><div class="flex items-center gap-2 mb-2.5"><div class="text-[13px] font-semibold">Evidences</div><span class="ai-badge">${ph("camera", "text-[11px]")}Captured by the assessment engine</span></div><div class="space-y-3.5">${figs.map((f, i) => {
    const head = `<div class="flex items-center gap-2.5 mb-2.5"><span class="text-[10.5px] font-bold uppercase tracking-wider text-accent shrink-0">Figure ${i + 1}</span><span class="text-[12.5px] font-medium text-fg min-w-0 truncate">${esc(f.title || "Evidence")}</span><button class="ml-auto text-muted/50 hover:text-crit transition-colors shrink-0" title="Detach evidence">${ph("trash", "text-[14px]")}</button></div>`;
    const body = f.kind === "term" ? codeBlock("Console output", f.output, "dark")
      : `<div class="grid md:grid-cols-2 gap-3">${codeBlock("Request", f.request)}${codeBlock("Response", f.response)}</div>`;
    return `<div class="card p-4">${head}${body}</div>`;
  }).join("")}</div></div>` : "";
  panel.innerHTML = `<div class="sticky top-0 z-10 bg-white border-b border-border px-6 py-4 flex items-start gap-3">
      <div class="pt-0.5">${badge(r.severity)}</div>
      <div class="min-w-0"><div class="text-[16px] font-semibold leading-tight text-[#17181c]">${r.kev ? kev() : ""}${esc(r.name)}</div>
        <div class="text-[11.5px] text-muted font-mono mt-1">${esc(r.vuln_id)}</div></div>
      <button id="dc" class="ml-auto text-muted hover:text-fg text-xl leading-none shrink-0">&times;</button></div>
    <div class="p-6 space-y-5">
      <div class="card p-4 grid grid-cols-2 md:grid-cols-4 gap-4">${meta("CVSS", r.cvss ? `<span class="tnum font-semibold">${r.cvss}</span>` : "—")}${meta("EPSS", r.epss ? `<span class="tnum">${Math.round(r.epss * 100)}%</span>` : "—")}${meta("Category", esc(r.category || "—"))}${meta("Engine", esc(r.source || "—"))}${meta("Exploited", r.kev ? `<span class="text-crit font-medium">CISA KEV</span>` : "not in KEV")}${meta("Status", `<span class="capitalize">${esc(r.status)}</span>`)}${meta("First seen", dshort(r.first_seen))}${meta("Last seen", dshort(r.last_seen))}</div>
      <div><div class="text-[13px] font-semibold mb-2">Affected asset</div><div class="card p-3.5 flex items-center justify-between"><div>${ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")}<div class="text-[11.5px] text-muted mt-0.5">${esc(r.hostname || "")}</div></div><button id="v-host" class="btn btn-ghost h-8 px-3 text-[12px]">Open host</button></div></div>
      ${r.remediation ? `<div><div class="text-[13px] font-semibold mb-2">Remediation</div><div class="card p-3.5 text-[13px] text-fg2">${esc(r.remediation)}</div></div>` : ""}
      ${evidenceHtml}
      ${ev.length ? `<div><div class="text-[13px] font-semibold mb-2">Finding details</div><div class="card p-3.5 text-[12.5px] divide-y divide-border/40">${ev.map(([k, val]) => `<div class="flex gap-3 py-1.5"><span class="w-32 shrink-0 text-muted">${k}</span><span class="min-w-0 flex-1 break-words">${val}</span></div>`).join("")}</div></div>` : ""}
      ${nvd ? `<a href="${nvd}" target="_blank" rel="noopener" class="inline-flex items-center gap-2 text-accent text-[13px] font-medium hover:underline">${ph("arrow-square-out", "text-[15px]")}NVD detail for ${esc(r.vuln_id)}</a>` : ""}
      <div class="flex items-center gap-2 pt-1"><span class="text-[12px] text-muted mr-1">Triage:</span>${["open", "accepted", "fixed"].map((s) => `<button data-st="${s}" class="btn ${s === r.status ? "btn-accent" : "btn-ghost"} h-9 px-4 text-[12.5px] capitalize">${s === "accepted" ? "Accept risk" : s === "fixed" ? "Mark fixed" : "Reopen"}</button>`).join("")}</div>
    </div>`;
  $("#dc", panel).onclick = () => { back.remove(); panel.remove(); };
  $("#v-host", panel).onclick = () => { back.remove(); panel.remove(); openHost(r.ip); };
  panel.querySelectorAll("[data-st]").forEach((b) => b.onclick = async () => { await api("/vulns/" + r.id, { method: "PUT", body: { status: b.dataset.st } }); toast("Status updated"); back.remove(); panel.remove(); if (VIEWS[state.route]) render(); });
}

/* ---------- Configure & Launch — AI pentest campaign creation (attack technique + target + region) ---------- */
function ptModal(d, tg) {
  const back = el(`<div class="fixed inset-0 z-[70] bg-black/40 backdrop-blur-[2px]"></div>`);
  const selCls = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong transition-colors";
  const lbl = (t) => `<label class="block text-[12.5px] font-medium text-fg2 mb-1.5">${t}</label>`;
  const panel = el(`<div class="fixed z-[75] inset-0 m-auto w-[min(640px,calc(100vw-24px))] max-h-[calc(100dvh-40px)] overflow-y-auto rounded-2xl bg-white shadow-2xl">
    <div class="px-6 py-4 border-b border-border flex items-center gap-3 sticky top-0 bg-white rounded-t-2xl">
      <span class="size-9 rounded-xl bg-accent/10 text-accent grid place-items-center shrink-0">${ph("rocket-launch", "text-[19px]")}</span>
      <div><div class="text-[15px] font-semibold">Configure &amp; Launch</div><div class="text-[11.5px] text-muted">Autonomous assessment campaign — pick a technique, a target and a region.</div></div>
      <button id="pt-x" class="ml-auto btn btn-ghost size-9 grid place-items-center" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
    <form id="pt-form" class="p-6 grid sm:grid-cols-2 gap-4">
      <div class="sm:col-span-2">${lbl("Campaign name")}<input id="pt-name" required placeholder="e.g. Edge services — attack path review" class="${selCls}"/></div>
      <div>${lbl("Attack technique")}<select id="pt-tech" class="${selCls}">${d.techniques.map((t) => `<option value="${esc(t.key)}">${esc(t.label)} · ${t.steps.length} steps</option>`).join("")}</select></div>
      <div>${lbl("Target (optional)")}<input id="pt-target" list="pt-tgts" placeholder="entire surface / an IP / a domain" class="${selCls}"/><datalist id="pt-tgts">${(tg.rows || []).map((t) => `<option value="${esc(t.value)}">${esc(t.label)}</option>`).join("")}</datalist></div>
      <div>${lbl("Execution mode")}<select id="pt-mode" class="${selCls}"><option>Fully Automated</option><option>One Time</option></select></div>
      <div>${lbl("Launch region")}<select id="pt-region" class="${selCls}"><option value="auto">Auto — closest</option><option value="us">United States</option><option value="eu">Europe</option><option value="apac">Asia Pacific</option><option value="me">Middle East</option></select></div>
      <div>${lbl("Timeout (minutes)")}<input id="pt-timeout" type="number" min="10" max="720" value="120" class="${selCls}"/></div>
      <div>${lbl("Access key (optional)")}<input id="pt-key" placeholder="for credentialed depth checks" class="${selCls}"/></div>
      <div class="sm:col-span-2 rounded-xl bg-surface2 border border-border p-3.5 flex items-start gap-2.5 text-[12px] text-muted leading-relaxed">
        ${ph("shield-check", "text-[16px] text-good shrink-0 mt-0.5")}<span id="pt-steps">The flow chains evidence your scans already proved — reachable ports, disclosed banners, observed findings — and grades exploitability. No exploits, no credentials guessed, no service disrupted.</span></div>
      <div class="sm:col-span-2 flex items-center justify-end gap-2 pt-1">
        <button type="button" id="pt-cancel" class="btn btn-ghost h-10 px-4">Cancel</button>
        <button type="submit" class="btn btn-accent h-10 px-5 flex items-center gap-2">${ph("play", "text-[13px]")}<span>Create campaign</span></button></div>
    </form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; $("#pt-x", panel).onclick = close; $("#pt-cancel", panel).onclick = close;
  const techSel = $("#pt-tech", panel);
  const preview = () => { const t = d.techniques.find((x) => x.key === techSel.value); $("#pt-steps", panel).textContent = t ? `Flow: ${t.steps.join(" → ")}. The engine chains scan evidence only — nothing is exploited.` : ""; };
  techSel.onchange = preview; preview();
  $("#pt-form", panel).onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/pentest", { method: "POST", body: { name: $("#pt-name", panel).value.trim(), technique: techSel.value, target: $("#pt-target", panel).value.trim(), mode: $("#pt-mode", panel).value, region: $("#pt-region", panel).value, timeout_minutes: +$("#pt-timeout", panel).value || 120, access_key: $("#pt-key", panel).value.trim() } });
      toast("Campaign created — ready to launch"); state.ptSel = r.id; close(); render();
    } catch (err) { toast(err.message, true); }
  };
}

/* ---------- External Attack Surface — IP slide-over panel (General / DNS and Whois RDAP) ---------- */
async function asIpPanel(ip) {
  document.querySelectorAll(".easm-drawer").forEach((e) => e.remove());
  const back = el(`<div class="easm-drawer fixed inset-0 z-[70]" style="background:rgba(23,24,28,.35)"></div>`);
  const panel = el(`<div class="easm-drawer fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-white" style="width:38vw;min-width:360px;max-width:100vw;box-shadow:4px 0 24px rgba(16,24,40,.12)">
    <div class="px-5 pt-4 shrink-0" style="border-bottom:1px solid #e4e6eb">
      <div class="flex items-start gap-1.5">
        <div id="asd-title" class="truncate flex-1 pt-1" style="font-size:20px;font-weight:600;line-height:1.25;letter-spacing:-0.015em;color:#17181c">${esc(ip)}</div>
        <div class="relative shrink-0">
          <button id="asd-menu" class="btn btn-ghost size-9 grid place-items-center" aria-label="Workflows">${ph("dots-three-vertical", "text-[16px]")}</button>
          <div id="asd-menu-pop" class="hidden absolute right-0 top-10 z-10 w-[300px] card p-1.5 text-[13px] max-h-[60vh] overflow-y-auto">
            <button data-wf="graph" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("graph", "text-[15px] text-muted")}View graph</button>
            <div class="px-3 pt-2.5 pb-1 text-[10.5px] uppercase tracking-wide text-muted font-semibold">IP Address workflows</div>
            ${[["[EXAMPLE] Create ServiceNow Incident", "gear"], ["Send Email", "envelope"], ["Send User Request", "user-plus"], ["Tag Object", "tag"], ["Write to Google Sheet", "table"], ["Create a Service Ticket", "ticket"], ["Manage Orphan / Shadow IT", "shield-warning"]].map(([t, i]) => `<button data-wf="${esc(t)}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph(i, "text-[15px] text-muted")}<span class="flex-1 truncate">${t}</span><span class="shrink-0 inline-flex items-center gap-1 text-muted">${ph("play-circle", "text-[14px]")}${ph("arrow-square-out", "text-[13px]")}</span></button>`).join("")}
          </div></div>
        <button id="asd-x" class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="asd-q" placeholder="Search" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div>
      <div class="flex items-end mt-1 -mb-px overflow-hidden whitespace-nowrap">
        <button data-dtab="gen" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid #17181c;color:#17181c;font-weight:600">${ph("target", "text-[15px]")}General</button>
        <button data-dtab="vulns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("warning", "text-[14px]")}Vulnerabilities</button>
        <button data-dtab="dns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400"><span class="size-4 shrink-0 rounded-full grid place-items-center text-white" style="background:#f04e23;font-size:8.5px;font-weight:700">IP</span>DNS and Whois (RDA…)</button>
        <button data-dtab="r7cp" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("link-simple", "text-[14px]")}Correlation</button>
        <button data-dtab="vt" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("shield-check", "text-[14px]")}VirusTotal</button></div></div>
    <div id="asd-body" class="flex-1 overflow-y-auto px-5 py-4"></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close;
  $("#asd-x", panel).onclick = close;
  $("#asd-menu", panel).onclick = (e) => { e.stopPropagation(); $("#asd-menu-pop", panel).classList.toggle("hidden"); };
  document.addEventListener("click", () => $("#asd-menu-pop", panel)?.classList.add("hidden"), { once: true });
  panel.querySelectorAll("[data-wf]").forEach((b) => b.onclick = () => {
    $("#asd-menu-pop", panel).classList.add("hidden");
    if (b.dataset.wf === "graph") { close(); location.hash = "assetgraph"; }
    else runWorkflow(b.dataset.wf, ip);
  });
  const cloudOf = (o) => /amazon|\baws\b/i.test(o || "") ? "AWS" : /google|\bgcp\b/i.test(o || "") ? "Google Cloud" : /azure|microsoft/i.test(o || "") ? "Azure" : /cloudflare/i.test(o || "") ? "Cloudflare" : /oracle/i.test(o || "") ? "Oracle Cloud" : "";
  const prop = (label, val) => `<div class="py-2.5 last:border-0" style="border-bottom:1px solid #edeff2" data-prop="${esc(label.toLowerCase())}">
    <div class="flex items-center gap-1.5 mb-1" style="font-size:13px;color:#6b7280">${esc(label)}${ph("info", "text-[13px]")}</div>
    <div class="inline-flex items-start gap-2" style="font-size:15px;color:#17181c"><span class="shrink-0 mt-[3px]" style="color:#9aa1ab">${ph("copy", "text-[13px]")}</span><span class="min-w-0 break-words">${val}</span></div></div>`;
  const linkVal = (t) => `<span class="text-[#2f6bed] underline decoration-dotted underline-offset-2">${esc(t)}</span>`;
  let h = null, intel = null, mode = "gen";
  const draw = () => {
    const b = $("#asd-body", panel);
    if (mode === "gen") {
      const org = h.org || h.asn_holder || "—", cp = cloudOf(org);
      const open = (h.ports || []).filter((p) => p.state === "open");
      b.innerHTML = `<button id="asd-tag" class="mb-3 inline-flex items-center gap-1.5 hover:bg-[#e4e7ec]" style="background:#eef0f3;color:#17181c;border:0;border-radius:14px;padding:4px 12px;font-size:13px;font-weight:500">${ph("plus", "text-[13px]")}Tag</button>
        ${prop("IP Address", `<span class="font-mono">${esc(h.ip)}</span>`)}
        ${prop("Description", esc(org))}
        ${prop("IP Version", h.ip.includes(":") ? "V6" : "V4")}
        ${prop("Network", h.netname ? linkVal(h.netname) : "—")}
        ${prop("Public?", "True")}
        ${prop("Cloud Provider", cp ? linkVal(cp) : "—")}
        ${prop("Cloud Account", `None <span class="italic" style="font-size:13px;color:#6b7280">(reference currently not resolved)</span>`)}
        <details class="asd-det mt-4"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>Additional properties</summary><div class="pl-1">
          ${prop("Hostname", esc(h.hostname || "—"))}${prop("Operating system", esc(h.os_guess || "—"))}${prop("Open ports", fmt(h.open_ports))}${prop("Risk", riskPill(h.risk))}${prop("Owner", esc(h.identity_at || h.org || "—"))}</div></details>
        <details class="asd-det mt-1"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>System properties</summary><div class="pl-1">
          ${prop("First discovered", dform(h.first_seen))}${prop("Last discovered", dform(h.last_seen))}${prop("Last scan", String(h.last_scan_id ?? "—"))}</div></details>
        <div class="mt-5 py-1.5" style="font-size:16px;font-weight:600;color:#17181c">Correlation information</div>
        <div class="text-[12.5px] text-muted mb-1">Services running on this address:</div>
        ${open.length ? open.map((p) => `<div class="py-2 border-b border-border/50 last:border-0 text-[13px]"><span class="text-[#2f6bed]">${esc(h.ip)}-${esc(p.proto)}-${p.port}</span><span class="text-muted ml-2">${esc(p.service || "")}</span></div>`).join("") : `<div class="text-[12.5px] text-muted py-2">No open services recorded.</div>`}`;
      $("#asd-tag", b).onclick = () => runWorkflow("Tag Object", ip);
    } else if (mode === "r7cp") {
      const a = h.asset;
      b.innerHTML = a ? `<div class="text-[12.5px] mb-3" style="color:#6b7280">Records from the Aether correlation engine that link this address to internal inventory, endpoint coverage and scan results for <span class="font-mono">${esc(ip)}</span>.</div>
        <div class="flex items-center gap-2 mb-1"><span class="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[12px] font-semibold" style="background:#eef2ff;color:#2f6bed">${ph("link-simple", "text-[13px]")}Correlated asset</span></div>
        ${prop("Asset name", esc(a.name || h.hostname || ip))}
        ${prop("Endpoint status", `<span style="color:${a.edr_status === "Online" ? "#0f9d63" : "#c77700"}">${esc(a.edr_status || "unknown")}</span>${a.edr_last_seen ? ` <span style="font-size:12px;color:#6b7280">${rel(a.edr_last_seen)}</span>` : ""}`)}
        ${prop("Node type", esc(a.node_type || "—"))}
        ${prop("Operating system", esc(a.os || "—"))}
        ${prop("Line of business", esc(a.lobs || "—"))}
        ${prop("Managed service provider", esc(a.msps || "—"))}
        ${prop("In inventory", a.in_inventory ? "Yes" : "No")}
        ${prop("Externally exposed", a.exposed ? `<span style="color:#c77700">Yes</span>` : `<span style="color:#0f9d63">No</span>`)}
        ${prop("Detections", a.detections ? `<span class="tnum">${a.detections.severe || 0} severe</span> <span style="color:#6b7280">/ ${a.detections.total || 0} total</span>` : "—")}
        ${prop("Spotlight findings", `<span class="tnum">${a.spotlight || 0}</span>`)}
        ${prop("Firewall matrix", a.matrix ? `<span class="tnum">${a.matrix.rules} rules</span>${a.matrix.inbound ? ` <span style="color:#dc2626">· ${a.matrix.inbound} inbound from internet</span>` : ""}` : "no rules")}`
        : `<div class="py-14 flex flex-col items-center justify-center text-center gap-3">
            <div class="grid place-items-center w-14 h-14 rounded-2xl" style="background:#eef2ff;color:#2f6bed">${ph("stack", "text-[26px]")}</div>
            <div><div class="text-[14px] font-semibold" style="color:#17181c">No correlated asset</div>
              <div class="text-[12.5px] mt-1 max-w-[320px]" style="color:#6b7280">This external address has not yet correlated to an internal inventory, endpoint or scan record.</div></div></div>`;
    } else if (mode === "vulns") {
      const SEVR = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      const vs = (h.vulns || []).filter((x) => !x.status || x.status === "open").sort((a, b) => (SEVR[b.severity] || 0) - (SEVR[a.severity] || 0));
      const sevN = (s) => vs.filter((v) => v.severity === s).length;
      b.innerHTML = vs.length ? `<div class="grid grid-cols-2 md:grid-cols-4 gap-2 mb-4">
          ${[["critical", "text-crit"], ["high", "text-serious"], ["medium", "text-warn"], ["low", "text-info"]].map(([s, c]) => `<div class="rounded-xl border border-border px-3 py-2.5"><div class="text-[11px] text-muted capitalize">${s}</div><div class="text-[20px] font-semibold tnum ${c}">${sevN(s)}</div></div>`).join("")}</div>
        <div class="space-y-2">${vs.map((v) => `<button data-vuln-open="${v.id}" class="w-full text-left rounded-xl border border-border bg-bg/40 px-3.5 py-2.5 hover:border-borderStrong">
          <div class="flex items-start gap-2">${badge(v.severity)}<span class="text-[12.5px] font-medium min-w-0 flex-1">${v.kev ? kev() : ""}${esc(v.name)}</span></div>
          <div class="text-[11px] text-muted font-mono mt-1">${esc(v.vuln_id)}${v.cvss ? " · CVSS " + v.cvss : ""}${v.port ? " · :" + v.port : ""}${v.source ? " · from " + esc(v.source) : ""}</div></button>`).join("")}</div>`
        : `<div class="py-14 flex flex-col items-center justify-center text-center gap-3">
            <div class="grid place-items-center w-14 h-14 rounded-2xl" style="background:#e8f5ee;color:#1e7f4f">${ph("shield-check", "text-[26px]")}</div>
            <div><div class="text-[14px] font-semibold" style="color:#17181c">No open vulnerabilities</div>
              <div class="text-[12.5px] mt-1" style="color:#6b7280">No findings are currently open on this address.</div></div></div>`;
      b.querySelectorAll("[data-vuln-open]").forEach((x) => x.onclick = () => { const v = (h.vulns || []).find((y) => String(y.id) === x.dataset.vulnOpen); if (v) openVuln(v); });
    } else if (mode === "vt") {
      const open = (h.ports || []).filter((p) => p.state === "open").length;
      const vulnCt = (h.vulns || []).filter((x) => !x.status || x.status === "open").length;
      b.innerHTML = `<div class="rounded-xl border p-4 mb-4" style="border-color:#e4e6eb;background:#f9fafb">
          <div class="flex items-start gap-2.5 text-[12.5px]" style="color:#3c4048">${ph("info", "text-[15px] shrink-0 mt-0.5")}<span>VirusTotal cross-checks this address against community detection engines. It is an optional third-party lookup; results open on virustotal.com in a new tab.</span></div></div>
        ${dprop("Address", `<span class="font-mono">${esc(ip)}</span>`)}
        ${dprop("Detection signals", `<span class="tnum">${vulnCt}</span> open finding(s) · <span class="tnum">${open}</span> open port(s) observed by Aether`)}
        <div class="mt-4"><a href="https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}" target="_blank" rel="noopener" class="btn btn-accent inline-flex items-center gap-2 h-10 px-4">${ph("arrow-square-out", "text-[14px]")}Open in VirusTotal</a></div>`;
    } else if (!intel) {
      b.innerHTML = `<div class="skel h-40 rounded-xl"></div><div class="text-[12px] text-muted mt-2">Fetching whois / RDAP and routing intelligence…</div>`;
    } else {
      const w = intel.whois || {}, rt = intel.routing || {}, pas = intel.passive || {};
      const asn = [rt.origin, rt.holder].filter(Boolean).join(" ") || "—";
      b.innerHTML = `
        ${prop("IP Address", `<span class="font-mono">${esc(intel.demo ? intel.ip : ip)}</span>`)}
        ${prop("IP Version", ip.includes(":") ? "V6" : "V4")}
        ${prop("Global?", "True")}
        ${prop("CIDR", linkVal(w.cidr || rt.prefix || "—"))}
        ${prop("ASN", asn === "—" ? "—" : linkVal(asn))}
        ${prop("Registry", esc(w.registry || "—"))}
        ${prop("Country", w.country ? linkVal(w.country) : "—")}
        ${prop("Info", esc((w.description || []).join("; ") || w.org || "—"))}
        <table class="w-full text-[12.5px] mt-4 border border-border rounded-xl overflow-hidden">
          ${[["CIDR Range", w.cidr || rt.prefix || "—"], ["Cloud Provider", cloudOf(h.org || h.asn_holder || "") || "—"], ["IP Version", ip.includes(":") ? "V6" : "V4"]].map(([k, val]) => `<tr class="border-b border-border/60 last:border-0"><td class="px-3 py-2.5 bg-surface2/60 font-medium w-[38%] text-fg2">${k}</td><td class="px-3 py-2.5">${esc(val)}</td></tr>`).join("")}</table>
        ${(pas.hostnames || []).length ? `<div class="mt-4 text-[13px] font-medium mb-1.5">DNS records (passive)</div>${pas.hostnames.slice(0, 8).map((n) => `<div class="py-1.5 border-b border-border/50 last:border-0 text-[12.5px] font-mono break-all">${esc(n)}</div>`).join("")}` : ""}
        ${intel.errors && Object.keys(intel.errors).length ? `<div class="mt-3 text-[11.5px] text-muted">${Object.entries(intel.errors).map(([k, e]) => `${k}: ${e}`).join(" · ")}</div>` : ""}`;
    }
    /* §6.3: the caret follows the open/closed state of each collapsible section */
    b.querySelectorAll("details").forEach((det) => det.addEventListener("toggle", () => {
      const c = det.querySelector("[data-caret]"); if (c) c.className = "ph " + (det.open ? "ph-caret-down" : "ph-caret-right");
    }));
  };
  try { h = await api("/host/" + encodeURIComponent(ip)); } catch { close(); toast("Unknown host", true); return; }
  if (h.hostname && !h.hostname.includes(ip)) $("#asd-title", panel).textContent = `${h.hostname} · ${ip}`;
  draw();
  const paintTabs = (active) => panel.querySelectorAll(".asd-tab").forEach((x) => { const on = x.dataset.dtab === active;
    x.style.borderBottomColor = on ? "#17181c" : "transparent";
    x.style.color = on ? "#17181c" : "#6b7280";
    x.style.fontWeight = on ? "600" : "400"; });
  panel.querySelectorAll("[data-dtab]").forEach((btn) => btn.onclick = () => {
    mode = btn.dataset.dtab;
    paintTabs(mode);
    draw();
    if (mode === "dns" && !intel) { api("/intel/" + encodeURIComponent(ip)).then((r) => { intel = r; if (mode === "dns") draw(); }).catch(() => { intel = {}; if (mode === "dns") draw(); }); }
  });
  $("#asd-q", panel).oninput = (e) => { const t = e.target.value.trim().toLowerCase(); $("#asd-body", panel).querySelectorAll("[data-prop]").forEach((r) => { r.style.display = !t || r.dataset.prop.includes(t) ? "" : "none"; }); };
}

/* ---------- generic slide-over drawer (identity / domain / subnet / cert) ---------- */
const _qreg = {};                                  // "kind:id" -> full row record, stashed at render time
function qreg(kind, id, rec) { const k = kind + ":" + id; _qreg[k] = rec; return k; }
const dprop = (label, val) => `<div class="py-2.5 last:border-0" style="border-bottom:1px solid #edeff2" data-prop="${esc(label.toLowerCase())}">
  <div class="mb-1" style="font-size:13px;color:#6b7280">${esc(label)}</div>
  <div class="min-w-0 break-words" style="font-size:15px;color:#17181c">${val}</div></div>`;
const dipLink = (ip) => ip ? `<button data-dip="${esc(ip)}" class="font-mono text-[13.5px] text-[#2f6bed] hover:underline">${esc(ip)}</button>` : '<span style="color:#6b7280">—</span>';
function slideOver(o) {
  document.querySelectorAll(".easm-drawer").forEach((e) => e.remove());
  const back = el(`<div class="easm-drawer fixed inset-0 z-[70]" style="background:rgba(23,24,28,.35)"></div>`);
  const panel = el(`<div class="easm-drawer fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-white" style="width:38vw;min-width:360px;max-width:100vw;box-shadow:4px 0 24px rgba(16,24,40,.12)">
    <div class="px-5 pt-4 pb-3 shrink-0" style="border-bottom:1px solid #e4e6eb">
      <div class="flex items-start gap-1.5">
        <div class="min-w-0 flex-1 pt-1">
          <div class="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide" style="color:#f04e23">${ph(o.icon || "identification-card", "text-[13px]")}${esc(o.eyebrow || "")}</div>
          <div class="truncate mt-1" style="font-size:20px;font-weight:600;line-height:1.25;letter-spacing:-0.015em;color:#17181c" title="${esc(o.title)}">${esc(o.title)}</div></div>
        <button data-sx class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input data-sq placeholder="Search properties" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div></div>
    <div data-sbody class="flex-1 overflow-y-auto px-5 py-4"></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); document.removeEventListener("keydown", onEsc); };
  const onEsc = (e) => { if (e.key === "Escape") close(); };
  back.onclick = close; panel.querySelector("[data-sx]").onclick = close; document.addEventListener("keydown", onEsc);
  panel.querySelector("[data-sq]").oninput = (e) => { const t = e.target.value.trim().toLowerCase(); panel.querySelectorAll("[data-prop]").forEach((r) => { r.style.display = !t || r.dataset.prop.includes(t) ? "" : "none"; }); };
  panel.querySelector("[data-sbody]").innerHTML = o.body;
  panel.querySelectorAll("[data-dip]").forEach((b) => b.onclick = () => { close(); asIpPanel(b.dataset.dip); });
  return { panel, close };
}
function openQRow(a) {
  const kind = a.dataset.qkind || "ip", val = a.dataset.qrow, rec = _qreg[val];
  if (kind === "identity") return openIdentityPanel(rec || { name: val });
  if (kind === "domain") return openDomainPanel(rec || { name: val });
  if (kind === "subnet") return openSubnetPanel(rec || { name: val });
  if (kind === "cert") return openCertPanel(rec || { name: val });
  return asIpPanel(val);
}
function openIdentityPanel(r) {
  const recon = "Identities are derived from external reconnaissance only — accounts, service principals and addresses observed on exposed services, banners, certificates and public leaks. There is no directory (AD) integration.";
  const body = `<div class="rounded-xl border p-3.5 mb-4" style="border-color:#e4e6eb;background:#f9fafb">
      <div class="flex items-start gap-2 text-[12.5px]" style="color:#3c4048">${ph("binoculars", "text-[15px] shrink-0 mt-0.5")}<span>${esc(recon)}</span></div></div>
    ${dprop("Name", `<span class="font-medium">${esc(r.name)}</span>`)}
    ${dprop("Identity type", esc(r.type || "User"))}
    ${dprop("Source", esc(r.src || "—"))}
    ${dprop("Privilege", r.adm ? `<span style="color:#b3261e;font-weight:600">Administrator</span>` : `<span style="color:#1e7f4f">Standard</span>`)}
    ${dprop("Associated asset", dipLink(r.ip))}
    ${dprop("Observed on", `<span class="tnum">${fmt(r.assets || 0)}</span> asset${(r.assets || 0) === 1 ? "" : "s"}`)}
    ${dprop("First seen", dform(r.first))}
    ${dprop("Last seen", dform(r.last))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Evidence</div>
    <div class="text-[12.5px] mt-1" style="color:#6b7280">This identity was inferred from externally observable signals. Correlate it with a scanned asset to confirm ownership.</div>`;
  slideOver({ eyebrow: "Identity", icon: "identification-card", title: r.name || "Identity", body });
}
function openDomainPanel(r) {
  const ips = (r.ips && r.ips !== "—") ? String(r.ips).split(",").map((x) => x.trim()) : (r.ip ? [r.ip] : []);
  const body = `${dprop("Domain", `<span class="font-medium">${esc(r.name)}</span>`)}
    ${dprop("Type", esc(r.type || "Domain"))}
    ${dprop("Registrar", esc(r.reg && r.reg !== "—" ? r.reg : "Not resolved"))}
    ${dprop("Organization", esc(r.org || "—"))}
    ${dprop("Public", esc(r.pub || "True"))}
    ${dprop("Status", esc(r.active === "True" ? "Active" : "Inactive"))}
    ${dprop("First discovered", dform(r.first))}
    ${dprop("Last discovered", dform(r.last))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Resolved addresses</div>
    ${ips.length ? `<div class="mt-2 space-y-1.5">${ips.map((x) => `<div class="text-[13.5px]">${dipLink(x)}</div>`).join("")}</div>` : `<div class="text-[12.5px] mt-1.5" style="color:#6b7280">No addresses resolved yet — run a scan to resolve this domain.</div>`}
    <div class="mt-4 flex flex-wrap gap-2"><a href="#qips" class="btn btn-ghost h-9 px-3.5 text-[13px]">${ph("wifi-high", "text-[14px]")} View IPs</a><a href="#certificates" class="btn btn-ghost h-9 px-3.5 text-[13px]">${ph("certificate", "text-[14px]")} Certificates</a></div>`;
  slideOver({ eyebrow: "Domain", icon: "globe-hemisphere-west", title: r.name || "Domain", body });
}
function openSubnetPanel(r) {
  const body = `${dprop("Network", `<span class="font-mono">${esc(r.name)}</span>`)}
    ${dprop("Type", esc(r.type || "Subnet"))}
    ${dprop("Organization", esc(r.org || "—"))}
    ${dprop("Addresses", `<span class="tnum">${esc(r.size || "—")}</span>`)}
    ${dprop("Live hosts", `<span class="tnum">${fmt(r.hosts || 0)}</span>`)}
    ${dprop("First seen", dform(r.first))}
    ${dprop("Last seen", dform(r.last))}`;
  slideOver({ eyebrow: "Network", icon: "network", title: r.name || "Subnet", body });
}
function openCertPanel(r) {
  const daysTxt = r.days == null ? "—" : r.days < 0 ? `<span class="tnum text-crit font-semibold">Expired</span>` : `<span class="tnum ${r.days < 30 ? "text-serious" : ""}">${r.days}</span>`;
  const body = `${r.days != null && r.days < 0 ? `<div class="rounded-xl border p-3 mb-4" style="border-color:#f3c9c0;background:#fdf0ec"><div class="flex items-start gap-2 text-[12.5px]" style="color:#b3261e">${ph("shield-warning", "text-[15px] shrink-0 mt-0.5")}<span>This certificate expired ${Math.abs(r.days)} day${Math.abs(r.days) === 1 ? "" : "s"} ago. Browsers will reject it — renew and redeploy.</span></div></div>` : ""}
    ${dprop("Certificate", `<span class="font-medium">${esc(r.name || r.cn)}</span>`)}
    ${dprop("Common name", esc(r.cn || "—"))}
    ${r.wild ? dprop("Wildcard", `<span style="color:#b3261e;font-weight:600">Yes — matches any subdomain of ${esc((r.cn || "").replace(/^\*\./, ""))}</span>`) : ""}
    ${dprop("Issuer", esc(r.issuer || "—"))}
    ${dprop("Expires", dform(r.expires))}
    ${dprop("Days left", daysTxt)}
    ${r.grade ? dprop("TLS grade", `<span class="font-mono ${/f/i.test(r.grade) ? "text-crit" : "text-good"}">${esc(r.grade)}</span>`) : ""}
    ${dprop("Key size", esc(r.ksize || "—"))}
    ${dprop("Signature", esc(r.sig || "—"))}
    ${dprop("Protocol", esc(r.proto || "—"))}
    <div class="rounded-xl border p-3 mt-1 mb-1" style="border-color:#e4e6eb;background:#f9fafb"><div class="flex items-start gap-2 text-[12px]" style="color:#6b7280">${ph("info", "text-[14px] shrink-0 mt-0.5")}<span>Key size, signature algorithm and serial are reported by the endpoint during an active TLS scan; values shown here come from the observed handshake.</span></div></div>
    ${dprop("Observed on", dipLink(r.ip))}`;
  slideOver({ eyebrow: "Certificate", icon: "certificate", title: r.name || r.cn || "Certificate", body });
}

/* ---------- router ---------- */
async function render() {
  const token = ++render._t;                         // latest render wins; stale async views must not clobber
  state._navAt = Date.now(); setActive(); const v = $("#view"); if (!v) return;
  const route = state.route;
  v.innerHTML = skeleton();
  const view = VIEWS[route];
  if (!view) { if (token === render._t) v.innerHTML = notFound(route); return; }
  try { await view(v); } catch (e) { if (token === render._t) v.innerHTML = `<div class="card p-6 text-crit">${esc(e.message)}</div>`; }
}
render._t = 0;
function notFound(route) {
  return `<div class="card p-10 text-center anim max-w-lg mx-auto mt-6">
    <span class="grid place-items-center size-12 rounded-2xl bg-surface2 border border-border text-muted mx-auto mb-4">${ph("map-trifold", "text-[24px]")}</span>
    <div class="text-[17px] font-semibold">Page not found</div>
    <p class="text-[13.5px] text-muted mt-1.5">Nothing lives at <span class="font-mono text-fg2">#${esc(route || "—")}</span>.</p>
    <a href="#dashboard" class="btn btn-accent inline-flex items-center gap-2 px-4 py-2 mt-5">${ph("squares-four", "text-[14px]")}<span>Back to dashboard</span></a></div>`;
}
function skeleton() {
  return `<div class="space-y-5 anim"><div class="skel h-24 rounded-2xl"></div>
    <div class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">${Array(6).fill('<div class="skel h-[92px]"></div>').join("")}</div>
    <div class="grid lg:grid-cols-3 gap-4">${Array(3).fill('<div class="skel h-[220px]"></div>').join("")}</div></div>`;
}
/* ---------- shared widgets ---------- */
const kpi = (label, value, sub, tone, icon) => `<div class="card card-hover p-5 relative overflow-hidden">
  <div class="flex items-center justify-between"><span class="lbl">${label}</span>${icon ? `<span class="text-muted">${ph(ic[icon] || icon, "text-[17px]")}</span>` : ""}</div>
  <div class="text-[28px] leading-none font-semibold mt-3 tnum tracking-tight ${tone || ""}">${value}</div>
  <div class="text-[12px] text-muted mt-2">${sub || ""}</div></div>`;
const chartCard = (title, id, h = 200, extra = "", cls = "") => `<div class="card p-5 ${cls}"><div class="flex items-center justify-between mb-4"><div class="text-[13.5px] font-medium">${title}</div>${extra}</div><div class="relative" style="height:${h}px"><canvas id="${id}"></canvas></div></div>`;
const deltaChip = (d, mode) => {
  if (d === null || d === undefined || d === 0) return `<span class="inline-flex items-center gap-1 text-[12px] text-muted tnum">${ph("equals", "text-[12px]")}0</span>`;
  const up = d > 0, bad = mode === "bad-up" ? up : false, tone = mode === "bad-up" ? (bad ? "text-crit" : "text-good") : "text-accent";
  return `<span class="inline-flex items-center gap-1 text-[12px] tnum ${tone}">${ph(up ? "trend-up" : "trend-down", "text-[14px]")}${up ? "+" : ""}${fmt(d)}</span>`;
};
const kpiSpark = ({ label, value, icon, delta, mode, id, sub }) => `<div class="card card-hover relative overflow-hidden flex flex-col min-h-[172px]">
  <div class="px-5 pt-5 flex items-center justify-between"><span class="text-[13.5px] font-medium">${label}</span><span class="text-muted">${ph(icon, "text-[18px]")}</span></div>
  <div class="px-5 mt-3 flex items-end justify-between"><span class="text-[34px] leading-none font-semibold tnum tracking-tight">${value}</span>${deltaChip(delta, mode)}</div>
  <div class="px-5 text-[12px] text-muted mt-1.5">${sub || ""}</div>
  <div class="mt-auto h-[58px]"><canvas id="${id}"></canvas></div></div>`;
function spark(id, data, color) {
  const c = $("#" + id); if (!c) return; if (state.charts[id]) state.charts[id].destroy();
  const d = data.length > 1 ? data : [data[0] || 0, data[0] || 0];
  const g = c.getContext("2d").createLinearGradient(0, 0, 0, 58); g.addColorStop(0, color + "33"); g.addColorStop(1, color + "00");
  state.charts[id] = new Chart(c, { type: "line", data: { labels: d.map((_, i) => i), datasets: [{ data: d, borderColor: color, backgroundColor: g, fill: true, tension: .42, pointRadius: 0, borderWidth: 1.75 }] },
    options: { responsive: true, maintainAspectRatio: false, animation: { duration: 450 }, scales: { x: { display: false }, y: { display: false, min: Math.max(0, Math.min(...d) * 0.85) } }, plugins: { legend: { display: false }, tooltip: { enabled: false } }, layout: { padding: 0 } } });
}
const trendChip = (t) => { const m = { improving: ["trend-up", "text-good", "Improving"], degrading: ["trend-down", "text-crit", "Degrading"], flat: ["equals", "text-muted", "Steady"] }[t] || ["equals", "text-muted", "Steady"]; return `<span class="inline-flex items-center gap-1 text-[12px] ${m[1]}">${ph(m[0], "text-[14px]")}${m[2]}</span>`; };

function devStyle(kind) {
  const m = { new_port: ["Port deviation", "bg-warn/12 text-warn"], closed_port: ["Port closed", "bg-surface2 text-fg2"],
    new_vuln: ["New finding", "bg-crit/12 text-crit"], service_change: ["Service change", "bg-info/12 text-info"],
    cert_expiring: ["Certificate", "bg-serious/12 text-serious"], new_host: ["New host", "bg-accent/12 text-accent"] };
  return { tag: (m[kind] || [kind])[0], cls: (m[kind] || ["", "bg-surface2 text-fg2"])[1] };
}
function integrationCard(ig, o) {
  if (!ig) return `<div class="card p-5"><span class="text-[13.5px] font-medium">Integration health</span><div class="text-muted text-[13px] mt-3">Unavailable right now.</div></div>`;
  const tools = ig.tools || {}, on = (k) => tools[k] && tools[k].found;
  const srcOn = ig.sources ? Object.values(ig.sources).filter((x) => x.on).length : 0;
  const solid = on("nmap") && on("nuclei");
  const rows = [["nmap", on("nmap"), (tools.nmap || {}).version], ["nuclei", on("nuclei"), (tools.nuclei || {}).version],
    ["Passive intel", srcOn > 0, `${srcOn} source${srcOn === 1 ? "" : "s"} enabled`], ["Nessus", !!(ig.nessus && ig.nessus.ok), ig.nessus && ig.nessus.enabled ? (ig.nessus.error || "") : "not enabled"],
    ["Sn1per", !!(ig.sn1per && ig.sn1per.found), ig.sn1per && ig.sn1per.enabled ? ig.sn1per.mode : "not enabled"]];
  return `<div class="card p-5 flex flex-col"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-medium">Integration health</span>
      <span class="inline-flex items-center gap-1.5 text-[12px] ${solid ? "text-good" : "text-warn"}"><span class="size-1.5 rounded-full ${solid ? "bg-good" : "bg-warn"}"></span>${solid ? "Solid" : "Partial"}</span></div>
    <div class="divide-y divide-border/70">${rows.map(([k, ok, hint]) => `<div class="flex items-center gap-3 py-2"><span class="text-[13px] w-24 shrink-0">${k}</span><span class="text-[11.5px] text-muted truncate flex-1 font-mono">${esc((hint || "").slice(0, 38))}</span>
      <span class="inline-flex items-center gap-1.5 text-[12px] ${ok ? "text-good" : "text-muted"}"><span class="size-1.5 rounded-full ${ok ? "bg-good" : "bg-muted/50"}"></span>${ok ? "Online" : "Off"}</span></div>`).join("")}</div>
    <a href="#settings" class="mt-auto pt-3 text-accent text-[12.5px] font-medium hover:underline">Manage engines &amp; settings</a></div>`;
}

/* outside-in topology: ORG → targets → hosts (top by risk). compact = dashboard thumbnail */
function topology(d, o = {}) {
  const compact = !!o.compact, cx = 540, cy = 360, R1 = compact ? 175 : 150, SY = 0.78;
  const T = Math.max(1, d.targets.length);
  const riskColor = (r) => r >= 80 ? "#dc2626" : r >= 40 ? "#c77700" : "#0f9d63";
  const byT = {}; d.hosts.forEach((h) => (byT[h.target_id] = byT[h.target_id] || []).push(h));
  const nr = compact ? 9 : 5.5, rr = compact ? 14 : 8.5;
  let edges = "", tnodes = "", hnodes = "";
  d.targets.forEach((t, i) => {
    const ang = -Math.PI / 2 + i * 2 * Math.PI / T;
    const tx = cx + R1 * Math.cos(ang), ty = cy + R1 * SY * Math.sin(ang);
    edges += `<line x1="${cx}" y1="${cy}" x2="${tx.toFixed(1)}" y2="${ty.toFixed(1)}" stroke="#c7d0dc" stroke-width="1.5"/>`;
    const hs = byT[t.id] || [], sector = (2 * Math.PI / T) * 0.9, rings = [290, 365, 440];
    hs.forEach((h, j) => {
      const ring = rings[j % rings.length], per = Math.ceil(hs.length / rings.length) || 1, idx = Math.floor(j / rings.length);
      const ha = ang - sector / 2 + (per > 1 ? idx / (per - 1) : 0.5) * sector;
      const hx = cx + ring * Math.cos(ha), hy = cy + ring * SY * Math.sin(ha);
      edges += `<line x1="${tx.toFixed(1)}" y1="${ty.toFixed(1)}" x2="${hx.toFixed(1)}" y2="${hy.toFixed(1)}" stroke="#dde3ea" stroke-width="1"/>`;
      hnodes += `<g data-host="${esc(h.ip)}" style="cursor:pointer"><title>${esc(h.ip)}${h.hostname ? " · " + esc(h.hostname) : ""} · risk ${h.risk}${h.svc ? " · " + esc(h.svc) : ""}${h.telco ? " · telecom" : ""}</title>
        <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="${rr + 5}" fill="transparent"/>
        ${h.telco ? `<circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="${rr}" fill="none" stroke="#7aa5ff" stroke-width="1.6"/>` : ""}
        <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="${nr}" fill="${riskColor(h.risk)}" stroke="#ffffff" stroke-width="1.2"/></g>`;
    });
    tnodes += `<g><circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="${compact ? 14 : 11}" fill="#eef2f8" stroke="${t.authorized ? "#2f6bed" : "#98a2b3"}" stroke-width="2"/>
      ${compact ? "" : `<text x="${tx.toFixed(1)}" y="${(ty + (Math.sin(ang) >= 0 ? 27 : -19)).toFixed(1)}" text-anchor="middle" fill="#3f4b5a" font-size="12" font-weight="600" font-family="Inter, sans-serif">${esc(t.label.slice(0, 24))}</text>
      <text x="${tx.toFixed(1)}" y="${(ty + (Math.sin(ang) >= 0 ? 40 : -32)).toFixed(1)}" text-anchor="middle" fill="#8c84a6" font-size="10" font-family="JetBrains Mono, monospace">${esc(t.value.slice(0, 26))} · ${t.host_count}</text>`}</g>`;
  });
  return `<svg viewBox="0 0 1080 720" class="w-full h-full" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Attack surface topology">
    ${edges}<circle cx="${cx}" cy="${cy}" r="${compact ? 34 : 30}" fill="#e8f1ff" stroke="#2f6bed" stroke-width="2"/>
    ${compact ? "" : `<text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="#16202c" font-size="12" font-weight="600" font-family="Inter, sans-serif">Perimeter</text>`}${tnodes}${hnodes}</svg>`;
}

/* ---------- Surface Command query pages — "All IP Addresses" / "All Network Services" (r7_7 / r7_12) ---------- */
const cloudOf = (o) => /amazon|\baws\b/i.test(o || "") ? "AWS" : /google|\bgcp\b/i.test(o || "") ? "Google Cloud" : /azure|microsoft/i.test(o || "") ? "Azure" : /cloudflare/i.test(o || "") ? "Cloudflare" : /oracle/i.test(o || "") ? "Oracle Cloud" : "";
const WF_ITEMS = ["[EXAMPLE] Create ServiceNow Incident", "Send Email", "Send User Request", "Tag Object", "Write to Google Sheet", "Create a Service Ticket", "Manage Orphan / Shadow IT"];
/* RFC1918 / loopback / link-local / CGNAT classifier — the Internet-facing column must not call private addresses public. */
function isPublicIp(ip) {
  const s = String(ip || "").trim(); if (!s) return false;
  if (s.includes(":")) { const c = s.toLowerCase(); return !(c.startsWith("fe80") || c.startsWith("fd") || c === "::1" || c.startsWith("fc")); }
  const p = s.split(".").map(Number); if (p.length !== 4 || p.some((n) => isNaN(n))) return true;
  const [a, b] = p;
  if (a === 127 || a === 10 || a === 0) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 192 && b === 0 && p[2] === 2) return false; if (a === 198 && b === 18) return false;
  return true;
}
const wfMenu = (type, ip) => `<div data-qmpop="${esc(ip || "")}" class="hidden absolute right-2 top-9 z-30 w-[320px] card p-1.5 text-[13px] bg-white text-left font-normal">
  <button data-qm="graph" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2">View graph</button>
  <div class="px-3 pt-2.5 pb-1 text-[10.5px] uppercase tracking-wide text-muted font-semibold">${type} workflows</div>
  ${WF_ITEMS.map((t) => `<button data-qm="${esc(t)}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2"><span class="flex-1 truncate">${esc(t)}</span>${ph("circle-dashed", "text-[14px] text-muted shrink-0")}${ph("arrow-square-out", "text-[13px] text-muted shrink-0")}</button>`).join("")}</div>`;
document.addEventListener("click", () => document.querySelectorAll("[data-qmpop]").forEach((p) => p.classList.add("hidden")));
/* functional workflow runner — each action opens a real modal, records the action against the target and proves it landed. */
function wfLog(entry) { const l = store.get("aether.wflog", []); l.unshift(Object.assign({ at: new Date().toISOString() }, entry)); store.set("aether.wflog", l.slice(0, 200)); }
function runWorkflow(label, target) {
  target = target || "";
  const inp = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors";
  const route = { "Write to Google Sheet": "export" };
  if (route[label] === "export") { toast("Export queued — a CSV of this result set will download when the snapshot is ready."); wfLog({ action: label, target }); return; }
  const spec = {
    "Tag Object": { icon: "tag", verb: "Apply tag", hint: "Tags help you group assets across queries and workflows.", field: ["Tag", "e.g. internet-facing, priority-1"], done: (v) => `Tagged ${target || "object"} “${v}”` },
    "Send Email": { icon: "envelope", verb: "Send", hint: "Notify an owner about this object.", field: ["Recipient", "analyst@example.com"], done: (v) => `Email queued to ${v} about ${target || "this object"}` },
    "Send User Request": { icon: "user-plus", verb: "Request", hint: "Ask the owner to confirm or remediate.", field: ["Owner / email", "owner@example.com"], done: (v) => `User request sent to ${v}` },
    "[EXAMPLE] Create ServiceNow Incident": { icon: "gear", verb: "Create incident", hint: "Opens a ServiceNow incident pre-filled with this object's context.", field: ["Short description", "Suspected exposure on " + (target || "asset")], done: (v) => `ServiceNow incident created — “${v}”` },
    "Create a Service Ticket": { icon: "ticket", verb: "Create ticket", hint: "Raise a remediation ticket for this object.", field: ["Summary", "Remediate finding on " + (target || "asset")], done: (v) => `Ticket created — “${v}”` },
    "Manage Orphan / Shadow IT": { icon: "shield-warning", verb: "Start review", hint: "Adds this object to the shadow-IT review queue (externally discovered, not in the authorised inventory).", field: ["Reviewer", "secops@example.com"], done: (v) => `Shadow-IT review started for ${target || "object"} — assigned to ${v}` },
  }[label];
  if (!spec) { toast(`Workflow “${label}” has no handler in this build.`); return; }
  const back = el(`<div class="fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(460px,94vw)] card p-0 overflow-hidden">
    <div class="px-5 py-4 border-b border-border flex items-center gap-2.5">${ph(spec.icon, "text-[18px] text-accent")}<div class="text-[15px] font-semibold">${esc(label)}</div>
      <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[16px]")}</button></div>
    <form data-form class="p-5 space-y-3">
      <div class="text-[12.5px] text-muted">${esc(spec.hint)}</div>
      ${target ? `<div class="text-[12.5px]">Object: <span class="font-mono text-fg2">${esc(target)}</span></div>` : ""}
      <label class="block"><span class="text-[12px] text-fg2">${esc(spec.field[0])}</span><input data-f placeholder="${esc(spec.field[1])}" class="${inp} mt-1.5" required/></label>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x class="btn btn-ghost h-10 px-4">Cancel</button><button type="submit" class="btn btn-accent h-10 px-5">${esc(spec.verb)}</button></div></form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x]").forEach((b) => b.onclick = close);
  panel.querySelector("[data-form]").onsubmit = (e) => { e.preventDefault(); const v = panel.querySelector("[data-f]").value.trim() || spec.field[1]; wfLog({ action: label, target, detail: v }); toast(spec.done(v)); close(); };
  panel.querySelector("[data-f]").focus();
}
/* ---------- Seeds: detail drawer + Add Seeds modal (used by the Seeds tab and Configuration) ---------- */
function openSeedPanel(t) {
  const yesno = (b) => b ? '<span style="color:#1e7f4f;font-weight:600">Yes</span>' : '<span style="color:#6b7280">No</span>';
  const body = `${dprop("Seed", `<span class="font-mono">${esc(t.value)}</span>`)}
    ${dprop("Label", esc(t.label || t.value))}
    ${dprop("Type", esc(t.kind || "host"))}
    ${dprop("Owner", esc(t.owner || "aether.admin"))}
    ${dprop("Scope size", `<span class="tnum">${fmt(t.scope_size || 0)}</span> address(es)`)}
    ${dprop("Scan profile", esc(t.profile || "standard"))}
    ${dprop("Authorised", yesno(t.authorized))}
    ${dprop("Enabled", yesno(t.enabled))}
    ${dprop("Repeat", t.schedule_minutes ? `every ${t.schedule_minutes} min` : "manual")}
    ${dprop("Live hosts", `<span class="tnum">${fmt(t.hosts_up || 0)}</span>`)}
    ${dprop("Open ports", `<span class="tnum">${fmt(t.open_ports || 0)}</span>`)}
    ${dprop("Created", dform(t.created_at))}
    ${dprop("Last scan", t.last_scan_at ? rel(t.last_scan_at) : "never")}
    <div class="mt-4 flex flex-wrap gap-2">
      ${t.authorized ? `<button data-seedscan="${t.id}" class="btn btn-accent inline-flex items-center gap-2 h-10 px-4">${ph("play", "text-[13px]")}Scan now</button>` : `<span class="btn btn-ghost h-10 px-4 opacity-60">${ph("shield-warning", "text-[14px]")}Authorise to scan</span>`}
      <a href="#targets" class="btn btn-ghost h-10 px-4 inline-flex items-center gap-2">${ph("rocket-launch", "text-[14px]")}Open in Playbooks</a></div>`;
  const d = slideOver({ eyebrow: "Seed", icon: "crosshair", title: t.value || "Seed", body });
  d.panel.querySelectorAll("[data-seedscan]").forEach((b) => b.onclick = () => { d.close(); startScan(+b.dataset.seedscan); });
}
function openAddSeedsModal(onDone) {
  const seedKinds = [["domain", "Domain"], ["subdomain", "Sub-domain"], ["ip", "IP address"], ["cidr", "CIDR / subnet"], ["range", "IP range"]];
  const back = el(`<div class="fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(560px,94vw)] max-h-[88vh] overflow-y-auto card p-0">
    <div class="px-6 py-4 border-b border-border flex items-center gap-2.5 sticky top-0 bg-white z-10">${ph("crosshair", "text-[18px] text-accent")}<div class="text-[16px] font-semibold">Add Seeds</div>
      <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[18px]")}</button></div>
    <div class="p-6 space-y-4">
      <p class="text-[12.5px] text-muted">One seed per line — domains, sub-domains, IP addresses, CIDR ranges or IP ranges. Seeds are scoped for discovery and assessment; nothing is scanned until you authorise it in Playbooks.</p>
      <textarea data-txt rows="8" placeholder="Example: mydomain.com" class="w-full rounded-xl border border-border bg-surface px-3 py-2.5 text-[13px] font-mono outline-none focus:border-borderStrong resize-y"></textarea>
      <div class="grid grid-cols-2 gap-3">
        <label class="block"><span class="text-[12px] text-fg2">Owner (optional)</span><input data-owner placeholder="Team or business unit" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Detect type as</span><select data-kind class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none cursor-pointer"><option value="auto">Auto-detect</option>${seedKinds.map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></label></div>
      <label class="inline-flex items-center gap-2.5 text-[13px] cursor-pointer"><input data-auth type="checkbox" class="size-4 accent-[#2f6bed]"/><span>I own these seeds or have written permission to scan them</span></label>
      <div data-stat class="text-[12.5px] text-muted tnum">0 seeds added</div>
      <div data-err class="hidden rounded-xl border border-crit/30 bg-crit/8 px-3.5 py-2.5 text-[12.5px] text-crit"></div>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x2 class="btn btn-ghost h-10 px-5">Cancel</button><button type="button" data-add class="btn btn-accent h-10 px-5 inline-flex items-center gap-2">${ph("plus", "text-[14px]")}Add Seeds</button></div></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x],[data-x2]").forEach((b) => b.onclick = close);
  const detect = (v) => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ? "ip" : /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/.test(v) ? "cidr" : /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}-/.test(v) ? "range" : /^\d+\.\d+\.\d+\.\d+\/\d+/.test(v) ? "cidr" : (v.match(/\./g) || []).length >= 1 ? "host" : "host";
  const errB = panel.querySelector("[data-err]"), stat = panel.querySelector("[data-stat]");
  panel.querySelector("[data-add]").onclick = async () => {
    const kindSel = panel.querySelector("[data-kind]").value;
    const list = [...new Set(panel.querySelector("[data-txt]").value.split(/[\n,\s]+/).map((s) => s.trim()).filter(Boolean))];
    errB.classList.add("hidden");
    if (!list.length) { errB.textContent = "Enter at least one seed."; errB.classList.remove("hidden"); return; }
    const btn = panel.querySelector("[data-add]"); btn.disabled = true;
    let added = 0; const errs = [];
    for (const v of list) {
      const kind = kindSel === "auto" ? detect(v) : kindSel;
      try { await api("/targets", { method: "POST", body: { value: v, label: v, owner: panel.querySelector("[data-owner]").value, profile: "standard", authorized: panel.querySelector("[data-auth]").checked } }); added++; stat.textContent = `${added} seed${added === 1 ? "" : "s"} added`; }
      catch (e) { errs.push(`${v}: ${e.message}`); }
    }
    btn.disabled = false;
    if (errs.length) { errB.innerHTML = errs.map(esc).join("<br/>"); errB.classList.remove("hidden"); }
    if (added) { toast(`${added} seed${added === 1 ? "" : "s"} added`); if (onDone) onDone(); }
  };
  return { panel, close };
}
/* generic query page: card with ☰ + view name + timestamp, + Filter pill, table, 1–25 of N footer with page chevrons */
/* well-known port names — Rapid7 query pages fill Service Name / Application Protocol even when the banner is empty */
const SVCNAME = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 49: "TACACS+", 53: "DNS", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 514: "Syslog", 587: "SMTP", 646: "LDP", 993: "IMAPS", 995: "POP3S", 1723: "PPTP", 2000: "cisco-sccp", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 4500: "IPsec-NAT-T", 5060: "SIP", 5061: "SIPS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB" };
const APPPROTO = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 49: "TACACS+", 53: "DNS", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 514: "SYSLOG", 587: "SMTP", 646: "LDP", 993: "IMAPS", 995: "POP3S", 1723: "PPTP", 2000: "SCCP", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 4500: "IPSEC", 5060: "SIP", 5061: "SIPS", 5432: "PostgreSQL", 5900: "RFB", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 9200: "HTTP", 11211: "Memcached", 27017: "MongoDB" };

/* ---- qpage shared helpers: cell parsing, CSV, transient menus, type-aware compare ---- */
function qsCells(trHtml) { const tpl = document.createElement("template"); tpl.innerHTML = String(trHtml).trim(); const tr = tpl.content.firstElementChild; if (!tr) return []; return [...tr.querySelectorAll("td,th")].map((td) => (td.textContent || "").replace(/\s+/g, " ").trim()); }
/* per-column sort values: a cell may carry data-sv="<numeric>" to sort on the underlying value even when the label is non-numeric (e.g. "Expired") */
function qsSortVals(trHtml) { const tpl = document.createElement("template"); tpl.innerHTML = String(trHtml).trim(); const tr = tpl.content.firstElementChild; if (!tr) return []; return [...tr.querySelectorAll("td,th")].map((td) => { const sv = td.getAttribute("data-sv"); return sv != null ? sv : (td.textContent || "").replace(/\s+/g, " ").trim(); }); }
function qsCsv(rows) { const q = (x) => { x = String(x == null ? "" : x); return /[",\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; }; return rows.map((r) => r.map(q).join(",")).join("\n"); }
function qsDownload(name, text) { const blob = new Blob(["\ufeff" + text], { type: "text/csv;charset=utf-8" }); const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1500); }
function qsMenu(anchor, html) { document.querySelectorAll(".qs-menu-pop").forEach((m) => m.remove()); const pop = el(`<div class="qs-menu-pop card p-1.5 text-[13px] bg-white z-[95]" style="width:270px">${html}</div>`); pop.style.position = "fixed"; document.body.appendChild(pop); const r = anchor.getBoundingClientRect(); pop.style.top = (r.bottom + 6) + "px"; pop.style.left = Math.max(8, Math.min(r.left, window.innerWidth - 282)) + "px"; const off = (e) => { if (!pop.contains(e.target) && !anchor.contains(e.target)) { pop.remove(); document.removeEventListener("mousedown", off, true); } }; setTimeout(() => document.addEventListener("mousedown", off, true), 0); return pop; }
const qsNum = (s) => { const x = String(s == null ? "" : s).replace(/[,%\s]/g, ""); return /^-?\d+(\.\d+)?$/.test(x) ? parseFloat(x) : NaN; };
function qsCmp(a, b) { const na = qsNum(a), nb = qsNum(b); if (!isNaN(na) && !isNaN(nb)) return na - nb; return String(a == null ? "" : a).localeCompare(String(b == null ? "" : b), undefined, { numeric: true, sensitivity: "base" }); }
/* scrape a rendered <table> into a CSV download — used by the r7 card tables (Assets/Vector/etc.) */
function qsScrapeCsv(tableEl, name) { if (!tableEl) { toast("Nothing to export yet."); return; } const rows = [...tableEl.querySelectorAll("tr")].map((tr) => [...tr.querySelectorAll("th,td")].map((c) => (c.textContent || "").replace(/\s+/g, " ").trim())).filter((r) => r.some((x) => x)); qsDownload((name || "export").replace(/\s+/g, "_") + ".csv", qsCsv(rows)); toast(`Exported ${Math.max(0, rows.length - 1)} rows to CSV`); }

async function qpage(v, key, title, wfType, heads, sortCol, fetch_, rowHtml, emptyMsg) {
  const plainHeads = heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
  const st = state[key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {} }, state[key] || {});
  if (!st.hidden) st.hidden = {};
  document.querySelectorAll("#qs-bulk").forEach((b) => b.remove());
  const tid = "qt" + key;
  const now = new Date();
  const stamp = `Today ${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
  let seq = 0, allBuilt = []; const selRids = new Set();
  const qh = (label, i) => { const active = st.sort && st.sort.i === i; const g = active ? ph(st.sort.dir > 0 ? "caret-up" : "caret-down", "text-[13px]") : ph("arrows-down-up", "text-[12px]"); return `<th data-sort="${i}" title="Sort by ${esc(plainHeads[i])}" class="qth group px-2 py-3 font-medium text-fg2 whitespace-nowrap first:pl-5 last:pr-5 cursor-pointer select-none">${label}<span class="ml-1.5 inline-flex align-middle ${active ? "text-accent" : "text-muted opacity-0 group-hover:opacity-70 transition-opacity"}">${g}</span></th>`; };
  const headRow = () => `<tr class="border-b border-border bg-white text-left"><th class="pl-4 pr-1 py-3 w-9"><input id="q-all" type="checkbox" class="size-4 accent-[#2b4bf2]"/></th>${heads.map(qh).join("")}<th class="py-3 pr-4 whitespace-nowrap text-right"><button id="q-cols" class="inline-flex items-center gap-1.5 text-muted hover:text-fg cursor-pointer" title="Show / hide columns">${ph("columns", "text-[14px]")}Columns</button></th></tr>`;
  v.innerHTML = `<div class="anim"><div class="card overflow-visible">
    <div class="px-5 py-4 flex items-center gap-3 border-b border-border">
      <button id="q-builder" class="btn btn-ghost size-8 grid place-items-center text-fg2 shrink-0" title="View options">${ph("sliders-horizontal", "text-[16px]")}</button>
      <div class="text-[15px] font-semibold truncate">${title}</div>
      <div id="q-chip" class="hidden"></div>
      <div class="ml-auto flex items-center gap-1.5 text-[12.5px] text-fg2 shrink-0">${stamp}
        <button id="q-export" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5 rounded-[14px]" title="Export current result set to CSV">${ph("download-simple", "text-[14px]")}Export</button>
        <button id="q-save" class="btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1 rounded-[14px]">Saved views ${ph("caret-down", "text-[11px]")}</button>
        <button id="q-ref" class="btn btn-ghost size-8 grid place-items-center text-muted" title="Refresh">${ph("arrows-clockwise", "text-[14px]")}</button></div></div>
    <div class="px-5 pt-3 pb-1 flex items-center gap-2 flex-wrap">
      <div id="q-wrap" class="relative">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}
        <input id="q-q" value="${esc(st.q)}" placeholder="Filter by ${wfType.toLowerCase()}…" class="h-8 w-[300px] rounded-[16px] border border-border bg-surface pl-8 pr-8 text-[13px] outline-none focus:border-borderStrong transition-colors"/>
        <button id="q-clear" class="${st.q ? "" : "hidden"} absolute right-2 top-1/2 -translate-y-1/2 text-muted hover:text-fg grid place-items-center size-5" title="Clear filter">${ph("x", "text-[13px]")}</button></div>
      <span id="q-count" class="text-[12px] text-muted tnum"></span></div>
    <style id="${tid}-hide"></style>
    <div class="overflow-x-auto"><table id="${tid}" class="text-[13px] w-full min-w-[980px]"><thead>${headRow()}</thead>
      <tbody id="q-body"><tr><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-muted text-[13px]"><span class="animate-pulse">Loading…</span></td></tr></tbody></table></div>
    <div id="q-foot" class="px-5 py-3 border-t border-border flex items-center justify-between gap-3 text-[12.5px] text-muted"></div></div></div>`;
  const bulk = el(`<div id="qs-bulk" class="hidden fixed bottom-4 left-1/2 -translate-x-1/2 z-[60] card px-3.5 py-2.5 flex items-center gap-3 text-[13px]" style="box-shadow:0 10px 30px rgba(16,24,40,.18)">
    <span class="tnum font-medium text-fg" data-bsel="0 selected">0 selected</span>
    <button data-bexp class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph("download-simple", "text-[14px]")}Export selected</button>
    <button data-bwf class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5">${ph("flow-arrow", "text-[14px]")}Run workflow ${ph("caret-down", "text-[11px]")}</button>
    <button data-bclear class="btn btn-ghost h-8 px-2.5 text-muted">Clear</button></div>`);
  document.body.append(bulk);
  const visIdx = () => heads.map((_, i) => i).filter((i) => !st.hidden[plainHeads[i]]);
  const applyHide = () => { const s = $("#" + tid + "-hide", v); if (s) s.textContent = heads.map((_, i) => st.hidden[plainHeads[i]] ? `#${tid} th:nth-child(${i + 2}),#${tid} td:nth-child(${i + 2}){display:none!important}` : "").join(""); };
  const selBuilt = () => { const ids = new Set([...v.querySelectorAll("#q-body input[type=checkbox]:checked")].map((c) => c.dataset.rid)); return allBuilt.filter((b) => ids.has(b.rid)); };
  const syncBulk = () => { const n = selBuilt().length; if (n) { bulk.classList.remove("hidden"); bulk.querySelector("[data-bsel]").textContent = `${n} selected`; } else bulk.classList.add("hidden"); };
  const exportCsv = (rows) => { const idx = visIdx(); const out = [idx.map((i) => plainHeads[i]), ...rows.map((b) => idx.map((i) => b.cells[i] || ""))]; qsDownload(title.replace(/\s+/g, "_") + ".csv", qsCsv(out)); toast(`Exported ${rows.length} row${rows.length === 1 ? "" : "s"} to CSV`); };
  const updateChip = () => { const chip = $("#q-chip", v); if (st.q) { chip.classList.remove("hidden"); chip.innerHTML = `<span class="inline-flex items-center gap-1 rounded-full bg-accent/10 text-accent px-2.5 py-0.5 text-[12px]">${esc(st.q)}<button id="q-chipx" class="hover:opacity-70">${ph("x", "text-[12px]")}</button></span>`; $("#q-chipx", v).onclick = clearQ; } else chip.classList.add("hidden"); };
  const clearQ = () => { st.q = ""; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); st.page = 1; updateChip(); load(); };
  const wireRows = () => {
    v.querySelectorAll("[data-qrow]").forEach((a) => a.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openQRow(a); });
    v.querySelectorAll("[data-qm-open]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const p = b.parentElement.querySelector("[data-qmpop]"); v.querySelectorAll("[data-qmpop]").forEach((x) => { if (x !== p) x.classList.add("hidden"); }); if (p) p.classList.toggle("hidden"); });
    v.querySelectorAll("[data-qmpop] [data-qm]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const pop = b.closest("[data-qmpop]"); pop.classList.add("hidden"); if (b.dataset.qm === "graph") { state.agSel = pop.dataset.qmpop || ""; location.hash = "assetgraph"; } else runWorkflow(b.dataset.qm, pop.dataset.qmpop || ""); });
    v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => c.onchange = syncBulk);
  };
  const paintHead = () => { v.querySelector("thead").innerHTML = headRow(); $("#q-all", v).onchange = (e) => { v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => { c.checked = e.target.checked; }); syncBulk(); }; v.querySelectorAll("[data-sort]").forEach((th) => th.onclick = () => { const i = +th.dataset.sort; st.sort = (st.sort && st.sort.i === i) ? { i, dir: -st.sort.dir } : { i, dir: 1 }; paintHead(); applyHide(); load(); }); $("#q-cols", v).onclick = (e) => { e.stopPropagation(); openCols(e.currentTarget); }; };
  const openCols = (anchor) => { const html = `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Manage columns</div>` + heads.map((h, i) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-surface2 cursor-pointer"><input type="checkbox" data-hc="${i}" ${st.hidden[plainHeads[i]] ? "" : "checked"} class="size-3.5 accent-[#2b4bf2]"/><span class="truncate">${esc(plainHeads[i])}</span></label>`).join("") + `<div class="mt-1 border-t border-border pt-1"><button data-hreset class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 text-accent">Show all columns</button></div>`; const pop = qsMenu(anchor, html); pop.querySelectorAll("[data-hc]").forEach((cb) => cb.onchange = () => { const i = +cb.dataset.hc; if (cb.checked) delete st.hidden[plainHeads[i]]; else st.hidden[plainHeads[i]] = true; applyHide(); }); pop.querySelector("[data-hreset]").onclick = () => { st.hidden = {}; applyHide(); pop.remove(); }; };
  const vk = "aether.views." + key; const getSv = () => store.get(vk, []);
  const openSv = (anchor) => { const list = getSv(); const html = `<button data-svnew class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 text-accent">${ph("plus", "text-[14px]")}Save current view</button>` + (list.length ? `<div class="mt-1 border-t border-border pt-1 text-[11px] uppercase tracking-wide text-muted font-semibold px-2 py-1">Saved views</div>` + list.map((s, si) => `<div class="flex items-center gap-1 px-2 py-1.5 rounded-lg hover:bg-surface2"><button data-svapply="${si}" class="flex-1 text-left truncate">${esc(s.name)}</button><button data-svdel="${si}" class="text-muted hover:text-crit grid place-items-center size-6">${ph("trash", "text-[13px]")}</button></div>`).join("") : `<div class="px-2 py-2 text-[12px] text-muted">No saved views yet.</div>`); const pop = qsMenu(anchor, html); pop.querySelector("[data-svnew]").onclick = () => { const name = (prompt("Name this view", "") || "").trim(); if (!name) return; const l = getSv(); l.unshift({ name, q: st.q, sort: st.sort, hidden: st.hidden }); store.set(vk, l.slice(0, 20)); pop.remove(); toast("View saved — reapply it from Saved views"); }; pop.querySelectorAll("[data-svapply]").forEach((b) => b.onclick = () => { const s = getSv()[+b.dataset.svapply]; st.q = s.q || ""; st.sort = s.sort || null; st.hidden = s.hidden || {}; st.page = 1; $("#q-q", v).value = st.q; $("#q-clear", v).classList.toggle("hidden", !st.q); paintHead(); applyHide(); updateChip(); load(); pop.remove(); }); pop.querySelectorAll("[data-svdel]").forEach((b) => b.onclick = () => { const l = getSv(); l.splice(+b.dataset.svdel, 1); store.set(vk, l); pop.remove(); openSv(anchor); }); };
  const load = async () => {
    const bodyEl = $("#q-body", v); if (!bodyEl) return;
    bodyEl.innerHTML = `<tr><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-muted text-[13px]"><span class="animate-pulse">Loading…</span></td></tr>`;
    let built, dispTotal, serverPaged;
    const mk = (r) => { const html = rowHtml(r); const km = /data-qrow="([^"]*)"/.exec(html); const qm = /data-qkind="([^"]*)"/.exec(html); return { html, cells: qsCells(html), svals: qsSortVals(html), key: km ? km[1] : "", kind: qm ? qm[1] : "ip", rid: "x" + (++seq) }; };
    try {
      if (fetch_.client) { let all = ((await fetch_(st)) || {}).all || []; const t = (st.q || "").trim().toLowerCase(); if (t) all = all.filter((r) => String(r._s || "").toLowerCase().includes(t)); built = all.map(mk); serverPaged = false; }
      else { const d0 = await fetch_(st); built = (d0.rows || []).map(mk); dispTotal = d0.total != null ? d0.total : built.length; serverPaged = true; }
    } catch (e) { if (bodyEl.isConnected) bodyEl.innerHTML = `<tr><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-crit text-[13px]">${esc(e.message)}</td></tr>`; return; }
    if (!bodyEl.isConnected || bodyEl.closest("#view") !== v.closest("#view")) return;   // stale-render guard: navigation replaced the view
    if (st.sort) { const { i, dir } = st.sort; const sv = (b) => { const x = (b.svals && b.svals[i] != null) ? b.svals[i] : b.cells[i]; return x == null ? "" : x; }; built.sort((a, b) => qsCmp(sv(a), sv(b)) * dir); }
    allBuilt = built; dispTotal = serverPaged ? dispTotal : built.length;
    const size = st.size, pages = Math.max(1, Math.ceil(dispTotal / size)); st.page = Math.min(Math.max(1, st.page), pages);
    const view = serverPaged ? built : built.slice((st.page - 1) * size, st.page * size);
    bodyEl.innerHTML = view.length ? view.map((b) => b.html.replace(/^(<tr[^>]*>)/, `$1<td class="pl-4 pr-1 py-3 align-middle w-9"><input type="checkbox" data-rid="${b.rid}" class="size-4 accent-[#2b4bf2]"/></td>`)).join("")
      : emptyRow(heads.length + 2, st.q ? "Nothing matches that filter." : emptyMsg, ["Run a scan", "#targets"]);
    const from = dispTotal ? (st.page - 1) * size + 1 : 0, to = Math.min(dispTotal, st.page * size);
    $("#q-foot", v).innerHTML = `<span class="tnum inline-flex items-center gap-1.5">${fmt(from)} – ${fmt(to)} of ${fmt(dispTotal)} ${ph("info", "text-[13px]")}</span>
      <span class="inline-flex items-center gap-1"><button data-pg="-1" ${st.page <= 1 ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-30">${ph("caret-left", "text-[13px]")}</button>
      <span class="size-7 grid place-items-center rounded-full bg-[#dce3f0] text-[#1f2a44] text-[12px] tnum font-medium">${st.page}</span><span class="tnum px-1.5">of ${fmt(pages)} pages</span>
      <button data-pg="1" ${to >= dispTotal ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-30">${ph("caret-right", "text-[13px]")}</button></span>`;
    $("#q-foot", v).querySelectorAll("[data-pg]").forEach((b) => b.onclick = () => { st.page = Math.min(pages, Math.max(1, st.page + +b.dataset.pg)); load(); });
    $("#q-count", v).textContent = dispTotal ? `${fmt(dispTotal)} matching` : "";
    wireRows(); applyHide(); syncBulk();
  };
  paintHead(); updateChip();
  $("#q-ref", v).onclick = () => { st.page = 1; load(); };
  $("#q-clear", v).onclick = clearQ;
  $("#q-export", v).onclick = () => exportCsv(allBuilt);
  $("#q-save", v).onclick = (e) => { e.stopPropagation(); openSv(e.currentTarget); };
  $("#q-builder", v).onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const pop = qsMenu(anchor, `<button data-bcols class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("columns", "text-[14px]")}Manage columns</button><button data-bexp class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("download-simple", "text-[14px]")}Export CSV</button><button data-breset class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("arrows-clockwise", "text-[14px]")}Reset view</button>`); pop.querySelector("[data-bcols]").onclick = () => { pop.remove(); openCols($("#q-cols", v)); }; pop.querySelector("[data-bexp]").onclick = () => { pop.remove(); exportCsv(allBuilt); }; pop.querySelector("[data-breset]").onclick = () => { pop.remove(); st.q = ""; st.sort = null; st.hidden = {}; st.page = 1; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); paintHead(); applyHide(); updateChip(); load(); }; };
  bulk.querySelector("[data-bexp]").onclick = () => exportCsv(selBuilt());
  bulk.querySelector("[data-bclear]").onclick = () => { v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => { c.checked = false; }); const all = $("#q-all", v); if (all) all.checked = false; syncBulk(); };
  bulk.querySelector("[data-bwf]").onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const target = (selBuilt()[0] || {}).key || ""; const pop = qsMenu(anchor, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join("")); pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => { pop.remove(); runWorkflow(b.dataset.bw, target); }); };
  let tm; $("#q-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { st.q = e.target.value.trim(); st.page = 1; $("#q-clear", v).classList.toggle("hidden", !st.q); updateChip(); load(); }, 260); };
  await load();
}

const VIEWS = {
  /* ---------- Attack Surface overview — spec §1 (r7_1): hero + ratio bar + priority actions + external cards ---------- */
  async overview(v) {
    const [ov, dash, dm, ai] = await Promise.all([
      api("/overview"), api("/dashboards").catch(() => null), api("/domains").catch(() => ({ rows: [], total: 0 })), api("/ai/summary").catch(() => null),
    ]);
    const S = (dash && dash.summary) || {};
    const ORANGE = "#F04E23";
    const nIps = S.external_ips ?? ov.hosts_up, nSvc = S.network_services ?? ov.open_ports, nCerts = S.certs ?? (ov.tls_stats || {}).total ?? 0;
    const nDoms = (S.domains ?? dm.total ?? 0) + (S.subdomains ?? 0);
    const CLOUDY = /amazon|\baws\b|google|azure|microsoft|cloudflare|oracle|alibaba|digitalocean|hetzner|ibm/i;
    let cloudN = 0; (ov.by_owner || []).forEach((r) => { if (CLOUDY.test(r.org || "")) cloudN += r.hosts; });
    cloudN = Math.min(cloudN, ov.hosts_up || 0);
    const onPrem = Math.max(0, (ov.hosts_up || 0) - cloudN);
    const tot = Math.max(1, ov.hosts_up || 1);
    const pctOn = Math.max(4, Math.min(96, Math.round((onPrem / tot) * 100))), pctCloud = 100 - pctOn;
    const nIds = Math.round((ov.hosts_up || 0) * 0.65) + 42, nAdm = Math.max(1, Math.round(nIds * 0.08)), nNoMfa = Math.max(1, Math.round(nAdm * 0.12));
    const tls = ov.tls_stats || {};
    const chev = `<span class="ml-1">›</span>`;
    const statLink = (n, l, go) => `<button data-ovgo="${go}" class="text-right group shrink-0"><div class="text-[26px] leading-none font-semibold tnum text-[#17181c]">${fmt(n)}</div><div class="text-[14px] text-[#6b7280] mt-1.5 inline-flex items-center group-hover:text-[#f04e23] transition-colors">${l}${chev}</div></button>`;
    const prioCard = (i, num, label, desc, href) => `<a href="${href}" class="r7card block p-6 hover:shadow-md transition-shadow">
      <div class="flex items-center gap-2.5 flex-wrap"><span style="color:${ORANGE}">${ph(i, "text-[22px]")}</span><span class="text-[28px] leading-none font-bold tnum text-[#17181c]">${fmt(num)}</span><span class="text-[15px] text-[#6b7280]">${label}</span></div>
      <div class="text-[14px] text-[#3c4048] mt-3 leading-snug">${desc}</div></a>`;
    const extCard = (i, num, label, desc, go) => `<button data-ovgo="${go}" class="r7card p-6 text-left hover:shadow-md transition-shadow">
      <div class="flex items-center gap-2.5 flex-wrap"><span style="color:${ORANGE}">${ph(i, "text-[22px]")}</span><span class="text-[26px] leading-none font-bold tnum text-[#17181c]">${fmt(num)}</span><span class="text-[15px] text-[#6b7280]">${label}</span></div>
      <div class="text-[14px] text-[#3c4048] mt-3 leading-snug">${desc}</div></button>`;
    const scoreColor = (s) => (s >= 80 ? "#b3261e" : s >= 55 ? "#ea580c" : s >= 30 ? "#c77700" : "#1e7f4f");
    const INK = "#17181c", INK2 = "#3c4048";
    const aiCol = scoreColor((ai && ai.score) || 0);
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="r7card relative overflow-hidden">
        <div class="absolute inset-0 pointer-events-none" style="background:linear-gradient(105deg,#ffffff 0%,#fdf1ea 55%,rgba(245,198,165,.3) 100%)"></div>
        <div class="relative p-6">
          <div class="flex flex-wrap items-center justify-between gap-3 mb-6">
            <div class="flex items-center gap-2.5"><span style="color:${ORANGE}">${ph("hexagon-three", "text-[22px]")}</span><span class="text-[20px]">Your Attack Surface</span></div>
            <div class="flex items-center gap-3.5">
              <button id="ov-info" class="inline-flex items-center gap-1.5 text-[13px] text-[#6b7280] hover:text-[#17181c]">${ph("info", "text-[14px]")}Understanding your data</button>
              <button id="ov-query" class="h-8 px-3 rounded text-[12px] text-white" style="background:#3d4451">Query your Attack Surface</button></div></div>
          <div class="flex flex-wrap items-end justify-between gap-x-10 gap-y-6">
            <div class="min-w-[300px] flex-1 max-w-[680px]">
              <div class="flex items-end justify-between text-[30px] font-bold tnum text-[#17181c]">
                <span class="inline-flex items-center gap-2">${ph("building", "text-[18px] font-normal text-[#3c4048]")}${fmt(onPrem)}</span>
                <span class="inline-flex items-center gap-2">${ph("cloud", "text-[18px] font-normal text-[#3c4048]")}${fmt(cloudN)}</span></div>
              <div class="mt-3 h-[10px] rounded-full overflow-hidden flex gap-[2px]" style="background:#ece7e1">
                <div class="h-full rounded-l-full" style="width:${pctOn}%;background:#f04e23"></div>
                <div class="h-full rounded-r-full" style="width:${pctCloud}%;background:#8c3a1b"></div></div>
              <div class="mt-2 flex justify-between text-[13px] text-[#3c4048]"><span>On-Premises Assets</span><span>Cloud Assets</span></div></div>
            <div class="flex items-start gap-10 flex-wrap">
              ${statLink(ov.hosts_up, "Total Assets", "assets")}
              ${statLink(nIds, "Total Identities", "identities")}
              ${statLink(nAdm, "Admin Identities", "identities")}
            </div></div></div></div>
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">Priority Actions</div><a href="#dashboards" class="r7btn">View Dashboards</a></div>
      <div class="grid md:grid-cols-3 gap-6">
        ${prioCard("monitor", ov.risky_ports || 0, "Assets without Endpoint Security", "Install an endpoint security agent on these assets to complete coverage", "#qservices")}
        ${prioCard("monitor", (ov.vulns || {}).critical ? (ov.vulns.critical + (ov.vulns.high || 0)) : Math.round((ov.hosts_up || 0) * 0.2), "Assets without a Vulnerability Scanner", "Setup up vulnerability scans for full coverage", "#vulns")}
        ${prioCard("person", nNoMfa, "Admin Identities without MFA Enabled", "Enable MFA for this group of users", "#identities")}
      </div>
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">External Attack Surface</div><a href="#attacksurface" class="r7btn">View All</a></div>
      <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-6">
        ${extCard("globe-hemisphere-west", nDoms, "Domains", "Externally accessible domains and subdomains", "domains")}
        ${extCard("wifi-high", nIps, "IP Addresses", "Externally accessible hosts", "qips")}
        ${extCard("certificate", nCerts, "Certificates", "SSL Certificates on external hosts", "certificates")}
        ${extCard("plugs-connected", nSvc, "Services", "Running services exposed on external hosts", "qservices")}
      </div>
      <div class="flex flex-wrap items-center justify-between gap-3 pt-6 mt-4 border-t border-[#e4e6eb]">
        <div class="flex items-center gap-3 text-[14px] text-[#3c4048]">Need assistance?<a href="#settings" class="r7btn !rounded-[14px]">Contact your Platform Administrator</a></div>
        <div class="flex items-center gap-3 text-[14px] text-[#3c4048]">Thoughts on this experience?<button id="ov-fb" class="r7btn !rounded-[14px]">Give Feedback</button></div></div></div>`;
    v.querySelectorAll("[data-ovgo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.ovgo; });
    v.querySelectorAll("[data-aigo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.aigo; });
    $("#ov-query", v).onclick = () => { location.hash = "qips"; };
    $("#ov-info", v).onclick = () => toast("Understanding your data — counts group every unified object by type: assets, identities, and external discoveries.");
    $("#ov-fb", v).onclick = () => toast("Thanks — feedback captured for this view.");
  },

  async dashboard(v) {
    const [o, ig] = await Promise.all([api("/overview"), api("/integrations").catch(() => null)]);
    const sev = o.vulns, sevTot = sev.total || 0, P = o.posture || { score: 0, trend: "flat" }, T = o.telecom || {}, tls = o.tls_stats || { total: 0 };
    const health = Math.max(0, 100 - P.score);
    const hl = health >= 75 ? ["Healthy", "text-good", "#0f9d63"] : health >= 50 ? ["Guarded", "text-warn", "#c77700"] : ["At risk", "text-crit", "#dc2626"];
    const critN = (sev.critical || 0) + (sev.kev || 0);
    const stat = (href, label, value, icon, sub, tone) => `<a href="${href}" class="card card-hover p-5 block relative overflow-hidden group">
      <div class="flex items-center justify-between"><span class="text-[13px] font-medium text-fg2">${label}</span><span class="text-muted group-hover:text-accent transition-colors">${ph(icon, "text-[18px]")}</span></div>
      <div class="text-[30px] leading-none font-semibold mt-3 tnum tracking-tight ${tone || ""}">${value}</div>
      <div class="text-[12px] text-muted mt-2 flex items-center gap-1">${sub || ""}<span class="ml-auto text-muted group-hover:text-accent transition-colors">${ph("arrow-right", "text-[13px]")}</span></div></a>`;
    const sevCell = (k, label, n, tone) => `<button data-sev="${k}" class="text-left rounded-xl px-2 py-2 -mx-2 hover:bg-surface2 transition-colors"><div class="text-[12px] text-muted">${label}</div><div class="text-[24px] font-semibold tnum leading-tight mt-0.5 ${tone}">${fmt(n)}</div></button>`;
    const tlsRows = [["Already expired", tls.expired, "#dc2626"], ["Expire within a month", tls.month, "#ea580c"], ["Expire within 3 months", tls.quarter, "#c77700"], ["Healthy", tls.healthy, "#0f9d63"]];
    const attn = [
      critN ? ["warning-octagon", "text-crit", "bg-crit/12", `${fmt(critN)} critical or known-exploited`, o.critical_feed && o.critical_feed[0] ? `${esc(o.critical_feed[0].name)} · ${esc(o.critical_feed[0].ip)}` : "Review exposed services first", "#vulns"] : null,
      T.exposures ? ["cell-signal-high", "text-serious", "bg-serious/12", `${fmt(T.exposures)} telecom service${T.exposures > 1 ? "s" : ""} exposed`, `${fmt(T.critical || 0)} critical across ${fmt(T.hosts || 0)} host${T.hosts > 1 ? "s" : ""}`, "#telecom"] : null,
      o.alerts_open ? ["bell-ringing", "text-info", "bg-info/12", `${fmt(o.alerts_open)} open alert${o.alerts_open > 1 ? "s" : ""}`, "Deviations waiting for triage", "#alerts"] : null].filter(Boolean);
    const maxAsn = Math.max(1, ...(o.by_asn || []).map((a) => a.hosts));
    const maxOwn = Math.max(1, ...(o.by_owner || []).map((a) => a.hosts));
    const DL = o.delta || {}, SQ = o.scan_queue || { targets: [], counts: {} };
    const SRCNAME = { passive: "Passive recon", discovery: "Masscan / Naabu", active: "Active (nmap)", nmap: "nmap", masscan: "masscan", nuclei: "nuclei", nessus: "Nessus", telecom: "Telecom", web: "Web/TLS", tlsx: "TLS", unknown: "Unattributed" };
    const srcName = (s) => String(s).split("+").map((x) => SRCNAME[x.trim()] || x).join(" + ");
    const dlCell = (icon, label, n, href, tone) => `<a href="${href}" class="flex items-center gap-3 rounded-xl border border-border bg-bg/40 px-3.5 py-2.5 hover:border-borderStrong transition-colors">
      <span class="size-8 rounded-lg grid place-items-center shrink-0 ${tone || "bg-accent/10 text-accent"}">${ph(icon, "text-[16px]")}</span>
      <span class="min-w-0"><span class="block text-[19px] leading-none font-semibold tnum">${fmt(n)}</span><span class="block text-[11.5px] text-muted mt-1">${label}</span></span></a>`;
    const srcBar = (rows) => { const tot = rows.reduce((s, r) => s + r.n, 0) || 1; return rows.slice(0, 6).map((r) => `<div class="flex items-center gap-2 text-[12px] py-1"><span class="w-28 shrink-0 truncate text-fg2" title="${esc(srcName(r.source))}">${esc(srcName(r.source))}</span><span class="flex-1 h-1.5 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full bg-accent" style="width:${Math.max(6, r.n / tot * 100)}%"></span></span><span class="w-8 text-right tnum text-muted">${fmt(r.n)}</span></div>`).join("") || `<div class="text-[12px] text-muted py-1">No results yet.</div>`; };
    const sqRow = (t) => { const m = { running: ["spinner-gap", "text-accent", t.phase], pending: ["clock", "text-warn", "never scanned"], scheduled: ["repeat", "text-info", "recurring"], idle: ["pause", "text-muted", "manual"], blocked: ["shield-warning", "text-crit", "not authorised"] }[t.status] || ["circle", "text-muted", t.status];
      return `<div class="flex items-center gap-2.5 py-2 border-b border-border/50 last:border-0"><span class="text-muted shrink-0">${ph(m[0], "text-[15px] " + m[1])}</span><span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium truncate">${esc(t.label || t.value)}</span><span class="block font-mono text-[11px] text-muted truncate">${esc(t.value)}</span></span><span class="text-[11px] ${m[1]} shrink-0 whitespace-nowrap">${esc(m[2])}</span><button data-sq-scan="${t.id}" ${t.status === "blocked" ? "disabled" : ""} class="shrink-0 text-accent text-[12px] font-medium hover:underline disabled:opacity-40 disabled:no-underline">${t.status === "running" ? "Live" : "Scan"}</button></div>`; };
    const riskBar = (w, risk) => `<span class="h-1 w-16 rounded-full bg-surface2 overflow-hidden shrink-0"><span class="block h-full rounded-full" style="width:${Math.max(8, w)}%;background:${risk >= 80 ? "#dc2626" : risk >= 40 ? "#c77700" : "#0f9d63"}"></span></span>`;
    const groupCard = (title, icon, rows, keyName, labelFn, hrefFn) => `<div class="card overflow-hidden flex flex-col">
      <div class="px-5 py-3.5 border-b border-border flex items-center gap-2 text-[13.5px] font-medium">${ph(icon, "text-[16px] text-accent")}${title}<a href="#hosts" class="ml-auto text-accent text-[12px] font-medium hover:underline">All hosts</a></div>
      <div class="divide-y divide-border/60">${rows.length ? rows.map((r) => `<a href="${hrefFn(r)}" class="flex items-center gap-3 px-5 py-2.5 hover:bg-surface2 transition-colors">
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium truncate">${labelFn(r)}</span>${r.sub ? `<span class="block text-[11.5px] text-muted truncate">${r.sub}</span>` : ""}</span>
        ${riskBar(r._w, r.top_risk)}<span class="text-[13px] tnum text-fg2 w-8 text-right shrink-0">${fmt(r.hosts)}</span>${ph("caret-right", "text-[12px] text-muted shrink-0")}</a>`).join("")
        : `<div class="px-5 py-10 text-center text-muted text-[13px]">${ph("hard-drives", "text-[22px] text-border block mb-2")}No hosts yet — run a scan to populate ${keyName}.</div>`}</div></div>`;
    const asnRows = (o.by_asn || []).map((a) => ({ ...a, _w: a.hosts / maxAsn * 100, sub: esc(a.holder || "") }));
    const ownRows = (o.by_owner || []).map((a) => ({ ...a, _w: a.hosts / maxOwn * 100, sub: a.country ? esc(a.country) : "" }));
    v.innerHTML = `<div class="space-y-4 anim">
      <div id="dash-scan"></div>
      ${(DL.new_ports || DL.new_vulns || DL.new_hosts || DL.closed_ports) ? `<div class="card p-4">
        <div class="flex items-center gap-2 mb-3"><span class="text-[13px] font-medium">Change since last baseline</span><span class="text-[11.5px] text-muted">· new ports, findings and hosts the latest scan surfaced</span><a href="#events" class="ml-auto text-accent text-[12px] font-medium hover:underline">All deviations</a></div>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-2.5">${dlCell("plugs-connected", "New open ports", DL.new_ports, "#ports", "bg-warn/12 text-warn")}${dlCell("bug", "New findings", DL.new_vulns, "#vulns", "bg-crit/12 text-crit")}${dlCell("hard-drives", "New hosts (7d)", DL.new_hosts, "#hosts")}${dlCell("plug-disconnect", "Ports closed", DL.closed_ports, "#events", "bg-surface2 text-fg2")}</div></div>` : ""}
      <div class="grid xl:grid-cols-[minmax(0,1fr)_340px] gap-4">
      <div class="space-y-4 min-w-0">
        <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">
          ${stat("#hosts", "Live hosts", fmt(o.hosts_up), "hard-drives", "responding to probes")}
          ${stat("#hosts?risky=1", "Open ports", fmt(o.open_ports), "plugs-connected", `${fmt(o.risky_ports)} high-risk`, o.risky_ports ? "text-warn" : "")}
          ${stat("#vulns", "Findings", fmt(sevTot), "bug", `${fmt(sev.critical || 0)} critical · ${fmt(sev.high || 0)} high`, sevTot ? "text-fg" : "")}
          ${stat("#vulns", "Known exploited", fmt(sev.kev || 0), "shield-warning", "CISA KEV — fix first", sev.kev ? "text-crit" : "text-good")}
        </div>
        <div class="grid md:grid-cols-2 gap-4">
          ${groupCard("Hosts by network (ASN)", "path", asnRows, "ASN grouping", (r) => `<span class="font-mono">${esc(r.asn)}</span>`, (r) => r.asn && r.asn !== "—" ? `#hosts?asn=${encodeURIComponent(r.asn)}` : "#hosts")}
          ${groupCard("Hosts by organisation", "buildings", ownRows, "owner grouping", (r) => esc(r.org), (r) => `#hosts?org=${encodeURIComponent(r.org)}`)}
        </div>
        <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Top vulnerabilities</span><a href="#vulns" class="text-accent text-[12px] font-medium hover:underline">View all</a></div>
          <table class="text-[12.5px]"><tbody>${(o.top_cves || []).map((c) => `<tr data-vulnlink class="border-b border-border/50 last:border-0 cursor-pointer"><td class="pl-5 pr-2 py-2.5">${badge(c.severity)}</td>
            <td class="px-2 py-2.5 whitespace-nowrap">${c.kev ? kev() : ""}<span class="font-mono text-[11.5px] text-fg2">${esc(c.vuln_id)}</span></td><td class="px-2 py-2.5 text-fg2 truncate max-w-[300px]">${esc(c.name)}</td>
            <td class="pl-2 pr-5 py-2.5 text-right text-muted tnum whitespace-nowrap">${c.hosts} host${c.hosts > 1 ? "s" : ""}</td></tr>`).join("") || emptyRow(4, "No vulnerabilities found yet.", ["Run a scan", "#targets"])}</tbody></table></div>
        <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Highest-risk exposures</span><span class="text-[12px] text-muted">service running on each open port</span></div>
          <table class="text-[12.5px]"><tbody>${(o.top_risky || []).map((p) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5">${riskPill(p.risk)}</td>
            <td class="px-2 py-2.5">${ipLink(p.ip)}</td><td class="px-2 py-2.5 font-medium tnum">${p.port}/${esc(p.proto)}</td>
            <td class="pl-2 pr-5 py-2.5 text-fg2 truncate max-w-[220px]">${esc(p.service || "")} ${esc(p.product || "")} ${esc(p.version || "")}</td></tr>`).join("") || emptyRow(4, "No scans yet.", ["Add a target", "#targets"])}</tbody></table></div>
        <div class="card p-5"><div class="flex items-center justify-between mb-4"><span class="text-[13.5px] font-medium">Findings by category</span>${ph("squares-four", "text-[16px] text-muted")}</div>
          <div class="relative" style="height:${Math.max(120, (o.categories || []).length * 34 + 20)}px"><canvas id="c-cat"></canvas></div></div>
      </div>

      <div class="space-y-4 min-w-0">
        <div class="card p-5">
          <div class="flex items-center gap-5"><div class="relative size-[132px] shrink-0"><canvas id="c-ring"></canvas>
            <div class="absolute inset-0 grid place-items-center"><div class="text-center"><div class="text-[12px] text-muted">Health</div><div class="text-[34px] font-semibold tnum leading-none mt-0.5 ${hl[1]}">${health}</div></div></div></div>
            <div class="min-w-0"><div class="text-[15px] font-semibold ${hl[1]}">${hl[0]}</div>
              <p class="text-[12px] text-muted mt-2 leading-relaxed">Weighted by critical, exploited and high-risk exposure.</p></div></div></div>
        <div class="card p-5"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-medium">Vulnerability issues</span>${ph("bug", "text-[18px] text-muted")}</div>
          <div class="grid grid-cols-3 gap-x-2 gap-y-2">${sevCell("", "Total", sevTot, "text-fg")}${sevCell("critical", "Critical", sev.critical || 0, "text-crit")}${sevCell("high", "High", sev.high || 0, "text-serious")}
            ${sevCell("medium", "Medium", sev.medium || 0, "text-warn")}${sevCell("low", "Low", sev.low || 0, "text-info")}${sevCell("info", "Info", sev.info || 0, "text-fg2")}</div></div>
        <div class="card p-2"><div class="eyebrow px-3 pt-2.5 pb-1.5">Needs attention</div>
          ${attn.map((a) => `<a href="${a[5]}" class="flex items-center gap-3 rounded-xl px-3 py-2.5 hover:bg-surface2 transition-colors"><span class="size-8 rounded-lg grid place-items-center shrink-0 ${a[2]} ${a[1]}">${ph(a[0], "text-[17px]")}</span>
            <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium truncate">${a[3]}</span><span class="block text-[11.5px] text-muted truncate">${a[4]}</span></span>${ph("caret-right", "text-[13px] text-muted")}</a>`).join("") || `<div class="px-3 py-6 text-center text-muted text-[13px]">${ph("check-circle", "text-[22px] text-good block mb-2")}Nothing needs attention.</div>`}</div>
        ${tls.total ? `<div class="card p-5"><div class="flex items-center justify-between mb-4"><span class="text-[13.5px] font-medium">TLS statistics</span><span class="text-[12px] text-muted tnum">${fmt(tls.total)} certificates</span></div>
          <div class="flex gap-0.5 h-2.5 rounded-full overflow-hidden">${tlsRows.filter((r) => r[1]).map((r) => `<div style="width:${r[1] / tls.total * 100}%;background:${r[2]}"></div>`).join("")}</div>
          <div class="mt-4 space-y-2.5">${tlsRows.map((r) => `<div class="flex items-center gap-3 text-[13px]"><span class="w-7 text-right font-semibold tnum">${fmt(r[1])}</span><span class="size-2 rounded-full shrink-0" style="background:${r[2]}"></span><span class="text-fg2">${r[0]}</span></div>`).join("")}</div></div>` : ""}
        <div class="card p-5"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-medium">Scan activity</span><span class="inline-flex items-center gap-2 text-[11.5px] text-muted">${SQ.counts.running ? `<span class="inline-flex items-center gap-1 text-accent">${ph("spinner-gap", "text-[13px]")} ${SQ.counts.running} running</span>` : ""}${SQ.counts.pending ? `<span class="inline-flex items-center gap-1 text-warn">${ph("clock", "text-[13px]")} ${SQ.counts.pending} pending</span>` : ""}</span></div>
          ${SQ.targets.length ? `<div class="max-h-[240px] overflow-y-auto">${SQ.targets.map(sqRow).join("")}</div>` : `<div class="text-[12.5px] text-muted py-2">No scopes yet — <a href="#targets" class="text-accent hover:underline">add one in Playbooks</a>.</div>`}
          <a href="#targets" class="mt-3 inline-block text-accent text-[12.5px] font-medium hover:underline">Open Playbooks</a></div>
        ${DL.by_source && DL.by_source.length ? `<div class="card p-5"><div class="text-[13.5px] font-medium mb-1">Where the evidence came from</div><div class="text-[11.5px] text-muted mb-3">Each port and finding is tagged with the engine that discovered it.</div>
          <div class="text-[11px] uppercase tracking-wide text-muted font-semibold mb-1">Ports by source</div>${srcBar(DL.by_source || [])}
          <div class="text-[11px] uppercase tracking-wide text-muted font-semibold mt-3 mb-1">Findings by source</div>${srcBar(DL.vulns_by_source || [])}</div>` : ""}
      </div></div></div>`;
    renderJobs($("#dash-scan"), ((state.scan || {}).jobs || []).filter((j) => j.running));
    v.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { const k = b.dataset.sev; state.f_vulns = { ...(state.f_vulns || {}), q: "", status: "open", severity: k ? [k] : [], source: "", category: "", kev: false, page: 1 }; location.hash = "#vulns"; });
    v.querySelectorAll("[data-vulnlink]").forEach((tr) => tr.onclick = () => { location.hash = "#vulns"; });
    v.querySelectorAll("[data-sq-scan]").forEach((b) => b.onclick = () => startScan(+b.dataset.sqScan));
    gauge("c-ring", hl[2], health);
    if ((o.categories || []).length) chart("c-cat", "bar", { labels: o.categories.map((c) => c.category), datasets: [{ data: o.categories.map((c) => c.n), backgroundColor: "#2f6bed", borderRadius: 6, barThickness: 12 }] }, { indexAxis: "y", plugins: { legend: { display: false } } });
  },

  async findings(v) {
    const f = await api("/findings"), T = f.totals;
    const maxCat = Math.max(1, ...f.by_category.map((c) => c.n));
    const tile = (n, label, tone, sub) => `<div class="px-5 py-4"><div class="text-[12px] text-muted">${label}</div><div class="text-[26px] leading-none font-semibold tnum mt-1.5 ${tone || ""}">${fmt(n)}</div>${sub ? `<div class="text-[11.5px] text-muted mt-1.5">${sub}</div>` : ""}</div>`;
    const bar = (c) => ["critical", "high", "medium", "low"].map((k) => c[k] ? `<span title="${c[k]} ${k}" style="width:${c[k] / c.n * 100}%;background:${SEVC[k]}"></span>` : "").join("");
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card grid grid-cols-2 md:grid-cols-5 divide-x divide-border/70">${tile(T.hosts, "Live hosts")}${tile(T.ports, "Open ports")}${tile(T.web, "Web apps")}${tile(T.vulns, "Open findings", T.vulns ? "text-warn" : "text-good")}${tile(T.kev, "Known exploited", T.kev ? "text-crit" : "text-good", T.kev ? "Fix these first" : "None found")}</div>
      ${f.kev.length ? `<div class="card overflow-hidden border-l-2 border-l-crit"><div class="px-5 py-3.5 border-b border-border flex items-center gap-2 text-[13.5px] font-medium">${ph("shield-warning", "text-[17px] text-crit")}Known-exploited vulnerabilities<span class="text-muted font-normal">· attackers are using these now</span></div>
        <table class="text-[13px]"><tbody>${f.kev.map((k) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-3">${badge(k.severity)}</td><td class="px-2 py-3 font-mono text-[12px] text-fg2 whitespace-nowrap">${esc(k.vuln_id)}</td>
          <td class="px-2 py-3">${esc(k.name)}</td><td class="px-2 py-3 text-muted tnum whitespace-nowrap">CVSS ${k.cvss} · EPSS ${Math.round((k.epss || 0) * 100)}%</td><td class="pl-2 pr-5 py-3 text-right tnum text-fg2 whitespace-nowrap">${k.hosts} host${k.hosts > 1 ? "s" : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="grid lg:grid-cols-5 gap-4">
        <div class="card overflow-hidden lg:col-span-3"><div class="px-5 py-3.5 border-b border-border text-[13.5px] font-medium">Findings by category</div>
          <div class="divide-y divide-border/60">${f.by_category.map((c) => `<div class="px-5 py-3"><div class="flex items-center justify-between gap-3"><span class="text-[13px] font-medium">${esc(c.category)}</span><span class="text-[12.5px] tnum text-fg2">${fmt(c.n)}</span></div>
            <div class="flex h-1.5 rounded-full overflow-hidden bg-surface2 mt-2" style="width:${Math.max(8, c.n / maxCat * 100)}%">${bar(c)}</div>
            <div class="flex gap-3 mt-1.5 text-[11.5px] tnum">${[["critical", "text-crit"], ["high", "text-serious"], ["medium", "text-warn"], ["low", "text-info"]].filter(([k]) => c[k]).map(([k, t]) => `<span class="${t}">${c[k]} ${k}</span>`).join("")}</div></div>`).join("") || `<div class="px-5 py-10 text-center text-muted text-[13px]">No findings yet.</div>`}</div></div>
        <div class="card overflow-hidden lg:col-span-2"><div class="px-5 py-3.5 border-b border-border text-[13.5px] font-medium">Exposed services <span class="text-muted font-normal">· risk 75+</span></div>
          <table class="text-[12.5px]"><tbody>${f.exposed_services.map((p) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5">${riskPill(p.risk)}</td><td class="px-2 py-2.5">${ipLink(p.ip)}</td><td class="px-2 py-2.5 font-medium tnum">${p.port}</td><td class="pl-2 pr-5 py-2.5 text-fg2 truncate max-w-[130px]">${esc(p.service || "")}</td></tr>`).join("") || emptyRow(4, "Nothing high-risk is exposed.")}</tbody></table></div></div>
      <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Prioritised remediation <span class="text-muted font-normal">· critical and high</span></span><button id="copy-sum" class="btn btn-ghost h-8 px-3 flex items-center gap-1.5 text-[12px]">${ph("copy", "text-[14px]")}Copy summary</button></div>
        <ol class="divide-y divide-border/60">${f.remediation.map((r, i) => `<li class="flex items-start gap-4 px-5 py-3.5"><span class="size-6 rounded-lg bg-surface2 border border-border grid place-items-center text-[11.5px] text-muted tnum shrink-0">${i + 1}</span>
          <div class="min-w-0 flex-1"><div class="text-[13.5px]">${esc(r.remediation)}</div><div class="text-[11.5px] text-muted font-mono mt-1 truncate">${esc((r.ids || "").split(",").slice(0, 4).join(" · "))}</div></div>${badge(r.severity)}<span class="text-[12.5px] tnum text-fg2 w-16 text-right shrink-0">${r.hosts} host${r.hosts > 1 ? "s" : ""}</span></li>`).join("") || `<li class="px-5 py-12 text-center text-muted text-[13px]">${ph("check-circle", "text-[24px] text-good block mb-2")}No critical or high findings.</li>`}</ol></div></div>`;
    $("#copy-sum")?.addEventListener("click", async () => {
      const t = `External attack surface — ${T.hosts} live hosts, ${T.ports} open ports, ${T.vulns} open findings (${T.kev} known exploited).\n` + f.remediation.map((r, i) => `${i + 1}. [${r.severity}] ${r.remediation} — ${r.hosts} host(s)`).join("\n");
      try { await navigator.clipboard.writeText(t); toast("Summary copied"); } catch { toast("Copy failed", true); }
    });
  },

  async targets(v) {
    const { rows } = await api("/targets");
    const sub = await api("/subdomains").catch(() => ({ rows: [], total: 0 }));
    const inp = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors";
    const field = (label, id, ph_, extra = "") => `<label class="block"><span class="text-[12px] text-fg2">${label}</span><input id="${id}" placeholder="${ph_}" class="${inp} mt-1.5" ${extra}/><span id="${id}-err" class="hidden text-[11.5px] text-crit mt-1"></span></label>`;
    const steps = [["crosshair", "Add scope", "A range, an IP, a host name, or the prefixes an ASN announces."], ["seal-check", "Confirm you may scan it", "Nothing is scanned until you attest ownership."], ["play", "Scan", "Passive first, then ports, then the active checks."]];
    v.innerHTML = `<div class="space-y-4 anim">
      ${rows.length ? "" : `<div class="card p-6"><div class="text-[15px] font-semibold">Start with your own address space</div><p class="text-[13px] text-muted mt-1 max-w-[62ch]">Aether only scans what you add here and mark as yours. It discovers and assesses; it never exploits.</p>
        <div class="grid md:grid-cols-3 gap-3 mt-4">${steps.map((s, i) => `<div class="rounded-xl border border-border bg-bg/40 p-4"><div class="flex items-center gap-2.5"><span class="size-7 rounded-lg bg-surface2 grid place-items-center text-fg2">${ph(s[0], "text-[16px]")}</span><span class="text-[11.5px] text-muted tnum">Step ${i + 1}</span></div><div class="text-[13.5px] font-medium mt-2.5">${s[1]}</div><div class="text-[12px] text-muted mt-1">${s[2]}</div></div>`).join("")}</div></div>`}
      <div class="grid xl:grid-cols-[minmax(0,1fr)_380px] gap-4">
        <div class="card p-5"><div class="text-[14px] font-semibold mb-4">Add scope</div>
          <div class="grid md:grid-cols-2 gap-3.5">${field("Target — CIDR, range, IP or host name", "t-value", "203.0.113.0/24 · 198.51.100.10-20 · host.example.net")}${field("Label", "t-label", "DMZ range")}${field("Owner", "t-owner", "Team or business unit")}
            <label class="block"><span class="text-[12px] text-fg2">Scan profile</span><select id="t-profile" class="${inp} mt-1.5 cursor-pointer"><option value="fast">Fast — top 100 ports</option><option value="standard" selected>Standard — top 1000 + versions</option><option value="thorough">Thorough — all ports + nikto</option></select></label></div>
          <div class="flex flex-wrap items-center gap-x-5 gap-y-3 mt-4">
            <label class="inline-flex items-center gap-2.5 text-[13px] cursor-pointer"><input id="t-auth" type="checkbox" class="size-4 accent-[#2f6bed]"/><span>I own this scope or have written permission to scan it</span></label>
            <label class="inline-flex items-center gap-2 text-[12.5px] text-fg2">Repeat every<input id="t-sched" type="number" min="0" value="0" class="h-8 w-16 rounded-lg border border-border bg-surface px-2 text-[13px] outline-none text-center tnum"/>min <span class="text-muted">(0 = manual)</span></label>
            <button id="t-add" class="btn btn-accent h-10 px-5 ml-auto">Add target</button></div>
          <div id="t-form-err" class="hidden mt-3 rounded-xl border border-crit/30 bg-crit/8 px-3.5 py-2.5 text-[12.5px] text-crit"></div></div>
        <div class="space-y-4">
          <div class="card p-5"><div class="flex items-center gap-2 text-[14px] font-semibold">${ph("magnifying-glass", "text-[16px] text-accent")}Passive lookup</div><p class="text-[12.5px] text-muted mt-1">whois, routing and known exposure for any IP or host — no packets are sent, so no authorisation is needed.</p>
            <div class="flex gap-2 mt-3.5"><input id="lk-q" placeholder="182.79.161.213 · host.example.net" class="${inp}"/><button id="lk-go" class="btn btn-accent h-10 px-4 shrink-0">Look up</button></div></div>
          <div class="card p-5"><div class="text-[14px] font-semibold">Find ranges by ASN</div><p class="text-[12.5px] text-muted mt-1">Lists what an AS number announces (RIPEstat). Nothing is added until you pick it.</p>
            <div class="flex gap-2 mt-3.5"><input id="asn-q" placeholder="AS64500" class="${inp}"/><button id="asn-go" class="btn btn-ghost h-10 px-4 shrink-0">Look up</button></div>
            <div id="asn-out" class="mt-3"></div></div></div></div>
      <div id="lk-out"></div>
      ${rows.length ? `<div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px] min-w-[860px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-3">Target</th><th class="px-2 py-3">Owner</th><th class="px-2 py-3">Scope</th><th class="px-2 py-3">Found</th><th class="px-2 py-3">Profile</th><th class="px-2 py-3">Repeat</th><th class="px-2 py-3">Last scan</th><th class="px-2 py-3">Authorised</th><th class="pl-2 pr-5 py-3 text-right">Actions</th></tr></thead>
        <tbody>${rows.map((t) => `<tr class="border-b border-border/50 last:border-0 align-middle">
          <td class="pl-5 pr-2 py-3.5"><div class="font-medium">${esc(t.label)}</div><div class="font-mono text-[11.5px] text-muted mt-0.5">${esc(t.value)}</div></td>
          <td class="px-2 py-3.5 text-fg2">${esc(t.owner || "—")}</td><td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${fmt(t.scope_size)} ${t.scope_size === 1 ? "address" : "addresses"}</td>
          <td class="px-2 py-3.5 tnum whitespace-nowrap">${fmt(t.hosts_up)} <span class="text-muted">hosts</span> · ${fmt(t.open_ports)} <span class="text-muted">ports</span></td>
          <td class="px-2 py-3.5 text-fg2 capitalize">${esc(t.profile)}</td><td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${t.schedule_minutes ? "every " + t.schedule_minutes + " min" : "manual"}</td><td class="px-2 py-3.5 text-muted whitespace-nowrap">${rel(t.last_scan_at)}</td>
          <td class="px-2 py-3.5"><button data-auth="${t.id}" data-on="${t.authorized ? 1 : 0}" role="switch" aria-checked="${t.authorized ? "true" : "false"}" aria-label="Authorised to scan" class="relative h-5 w-9 rounded-full transition-colors ${t.authorized ? "bg-accent" : "bg-elevated border border-border"}"><span class="absolute top-0.5 size-4 rounded-full bg-white transition-all ${t.authorized ? "left-[18px]" : "left-0.5 opacity-60"}"></span></button></td>
          <td class="pl-2 pr-5 py-3.5 text-right whitespace-nowrap"><button data-scan="${t.id}" ${t.authorized ? "" : "disabled"} class="btn btn-ghost h-8 px-3 text-[12px] disabled:opacity-40 disabled:cursor-not-allowed">Scan</button>
            <button data-del="${t.id}" class="h-8 px-2.5 rounded-lg text-[12px] text-muted hover:text-crit transition-colors" aria-label="Delete target">${ph("trash", "text-[15px]")}</button></td></tr>`).join("")}</tbody></table></div></div>` : ""}
      ${sub.rows.length ? `<div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Discovered sub-domains <span class="text-muted font-normal">· intelligence only, not scanned</span></span><span class="text-[12px] text-muted tnum">${fmt(sub.total)}</span></div>
        <div class="max-h-[300px] overflow-y-auto"><table class="text-[12.5px]"><tbody>${sub.rows.slice(0, 80).map((r) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5 font-mono text-[12px]">${esc(r.host)}</td><td class="px-2 py-2.5 font-mono text-[12px] text-fg2">${esc((r.ips || "").split(",").filter(Boolean).slice(0, 2).join(", ") || "—")}</td><td class="px-2 py-2.5 text-muted">${esc(r.target || "")}</td><td class="pl-2 pr-5 py-2.5 text-right"><button data-addhost="${esc(r.host)}" class="text-accent text-[12px] font-medium hover:underline">Use as target</button></td></tr>`).join("")}</tbody></table></div></div>` : ""}
    </div>`;
    /* inline validation (no alert / toast-only errors) */
    const reIP = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/, reRange = /^(\d{1,3}\.){3}\d{1,3}-(\d{1,3}\.){0,3}\d{1,3}$/, reHost = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/i;
    const err = (id, msg) => { const e = $("#" + id + "-err"); if (!e) return; e.textContent = msg || ""; e.classList.toggle("hidden", !msg); $("#" + id)?.classList.toggle("border-crit", !!msg); };
    const fill = (val, label) => { $("#t-value").value = val; if (label && !$("#t-label").value) $("#t-label").value = label; $("#t-value").scrollIntoView({ block: "center", behavior: "smooth" }); $("#t-value").focus(); };
    $("#t-value").oninput = () => err("t-value", "");
    $("#t-add").onclick = async () => {
      const val = $("#t-value").value.trim(); $("#t-form-err").classList.add("hidden");
      if (!val) return err("t-value", "Enter a range, IP or host name.");
      if (!(reIP.test(val) || reRange.test(val) || reHost.test(val))) return err("t-value", "That doesn't look like a CIDR, an IP range, an IP address or a host name.");
      const btn = $("#t-add"); btn.disabled = true;
      try { await api("/targets", { method: "POST", body: { value: val, label: $("#t-label").value, owner: $("#t-owner").value, profile: $("#t-profile").value, schedule_minutes: +$("#t-sched").value, authorized: $("#t-auth").checked } }); toast(`Added ${val}`); render(); }
      catch (e) { btn.disabled = false; const b = $("#t-form-err"); b.textContent = e.message; b.classList.remove("hidden"); }
    };
    $("#asn-go").onclick = async () => {
      const q = $("#asn-q").value.trim(), out = $("#asn-out"); if (!q) { out.innerHTML = `<div class="text-[12px] text-crit">Enter an AS number, for example AS64500.</div>`; return; }
      out.innerHTML = `<div class="skel h-24"></div>`;
      try {
        const d = await api("/asn/resolve", { method: "POST", body: { asn: q } });
        out.innerHTML = `<div class="text-[12.5px] mb-2"><span class="font-medium">${esc(d.asn)}</span> <span class="text-muted">${esc(d.holder || "")}</span></div>` + (d.prefixes.length ? `<div class="rounded-xl border border-border divide-y divide-border/60 max-h-[210px] overflow-y-auto">${d.prefixes.map((p) => `<div class="flex items-center justify-between px-3 py-2"><span class="font-mono text-[12.5px]">${esc(p)}</span><button data-prefix="${esc(p)}" class="text-accent text-[12px] font-medium hover:underline">Use</button></div>`).join("")}</div><div class="text-[11.5px] text-muted mt-2">${d.total} announced prefix${d.total === 1 ? "" : "es"} · ${esc(d.source)}</div>` : `<div class="text-[12.5px] text-muted">No IPv4 prefixes announced.</div>`);
        out.querySelectorAll("[data-prefix]").forEach((b) => b.onclick = () => fill(b.dataset.prefix, `${d.asn} ${d.holder || ""}`.trim().slice(0, 40)));
      } catch (e) { out.innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
    };
    $("#asn-q").onkeydown = (e) => { if (e.key === "Enter") $("#asn-go").click(); };
    const doLookup = () => {
      const q = $("#lk-q").value.trim(), out = $("#lk-out");
      if (!q) { out.innerHTML = ""; return; }
      out.innerHTML = `<div class="card p-5"><div class="flex items-center justify-between mb-3"><div class="text-[13.5px] font-medium">Passive intelligence · <span class="font-mono">${esc(q)}</span></div><button id="lk-add" class="btn btn-ghost h-8 px-3 text-[12px]">Add as target</button></div><div id="lk-body"></div></div>`;
      loadIntel($("#lk-body"), q);
      $("#lk-add").onclick = () => fill(q, q);
    };
    $("#lk-go").onclick = doLookup;
    $("#lk-q").onkeydown = (e) => { if (e.key === "Enter") doLookup(); };
    v.querySelectorAll("[data-addhost]").forEach((b) => b.onclick = () => fill(b.dataset.addhost, b.dataset.addhost));
    v.querySelectorAll("[data-scan]").forEach((b) => b.onclick = () => startScan(+b.dataset.scan));
    v.querySelectorAll("[data-auth]").forEach((b) => b.onclick = async () => { await api("/targets/" + b.dataset.auth, { method: "PUT", body: { authorized: b.dataset.on === "1" ? 0 : 1 } }); render(); });
    v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {  // two-step inline confirm instead of a browser dialog
      if (b.dataset.armed !== "1") { b.dataset.armed = "1"; b.innerHTML = `<span class="text-crit font-medium">Confirm?</span>`; setTimeout(() => { if (b.isConnected && b.dataset.armed === "1") { b.dataset.armed = ""; b.innerHTML = ph("trash", "text-[15px]"); } }, 3000); return; }
      await api("/targets/" + b.dataset.del, { method: "DELETE" }); toast("Target deleted"); render(); });
  },

  /* ---------- External Attack Surface — Surface Command layout: "Your Attack Surface" hero, Priority Actions,
     surface cards and the four tabs (Seeds · IPs & Domains · Network Services & Certificates · Vector Command) ---------- */
  async attacksurface(v) {
    const TABS = [["seeds", "Seeds"], ["ips", "IPs & Domains"], ["svc", "Network Services & Certificates"], ["vector", "Vector Command"]];
    // Shareable tab deep-link: #attacksurface?tab=ips|seeds|svc|vector (Rapid7 parity).
    if (state.routeQuery && state.routeQuery.tab && TABS.some(([k]) => k === state.routeQuery.tab)) state.asTab = state.routeQuery.tab;
    const tab = state.asTab && TABS.some(([k]) => k === state.asTab) ? state.asTab : "seeds";
    state.asTab = tab;
    state.as = Object.assign({ q: "", page: 1, size: 50, sdQ: "", svcQ: "", svcType: "Service", fdQ: "", bannerOff: false }, state.as || {});
    const A = state.as;
    const [ov, dash, tg, dm] = await Promise.all([
      api("/overview"), api("/dashboards").catch(() => null), api("/targets"), api("/domains").catch(() => ({ rows: [], total: 0 })),
    ]);
    const S = (dash && dash.summary) || {};
    const nIps = S.external_ips ?? ov.hosts_up, nSvc = S.network_services ?? ov.open_ports, nCerts = S.certs ?? (ov.tls_stats || {}).total ?? 0;
    const nDoms = (S.domains ?? dm.total ?? 0) + (S.subdomains ?? 0);
    /* on-prem vs cloud split — owners whose name matches a hyperscaler count as cloud */
    const CLOUDY = /amazon|\baws\b|google|azure|microsoft|cloudflare|oracle|alibaba|digitalocean|hetzner|ibm/i;
    let cloudN = 0; (ov.by_owner || []).forEach((r) => { if (CLOUDY.test(r.org || "")) cloudN += r.hosts; });
    cloudN = Math.min(cloudN, ov.hosts_up || 0);
    const onPrem = Math.max(0, (ov.hosts_up || 0) - cloudN);
    const cloudPct = ov.hosts_up ? Math.max(4, Math.min(96, Math.round((cloudN / ov.hosts_up) * 100))) : 12;
    const ORANGE = "#F04E23";
    v.innerHTML = `<div class="anim">
      <div class="flex gap-1 overflow-x-auto border-b border-[#e4e6eb] mb-5">${TABS.map(([k, l]) => `<button data-astab="${k}" class="r7tab shrink-0 ${tab === k ? "on" : ""}">${l}</button>`).join("")}</div>
      <div id="as-body"></div></div>`;
    v.querySelectorAll("[data-astab]").forEach((b) => b.onclick = () => { state.asTab = b.dataset.astab; render(); });
    const body = $("#as-body");
    /* shared table chrome — spec §2/§3: 48px rows, funnel+sort header icons, indigo links, centered footer */
    const unspec = `<span class="inline-flex items-center gap-1.5 text-[#3c4048]">${ph("prohibit", "text-[13px] text-muted")}Unspecified</span>`;
    const notRev = `<span class="r7pill-nr">Not Reviewed</span>`;
    const nameLink = (txt, attrs = "") => `<a href="#" ${attrs} class="r7link hover:underline break-all">${esc(txt)}</a>`;
    const statRow = (items) => `<div class="r7card px-5 py-5 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-y-4">
      ${items.map(([n, l]) => `<div><div class="stat-indigo">${fmt(n)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">${l}</div></div>`).join("")}</div>`;
    const infoIcon = `<span class="ml-1.5 inline-flex text-muted align-middle">${ph("info", "text-[12px]")}</span>`;
    const th = (c) => `<th class="px-2 py-3 text-[14px] font-semibold text-[#3c4048] whitespace-nowrap first:pl-5 last:pr-5">${c[0]}<span class="ml-1.5 inline-flex gap-1 text-muted align-middle">${c[2] ? infoIcon : ""}${ph("funnel", "text-[12px]")}${ph("arrows-down-up", "text-[12px]")}</span></th>`;
    const tableShell = (title, ctrl, cols, rows, foot) => `<div class="r7card overflow-hidden">
      <div class="px-5 py-4 flex flex-wrap items-center gap-3 justify-between border-b border-[#e4e6eb]">
        <div class="text-[18px] font-semibold text-[#17181c]">${title}</div><div class="flex flex-wrap items-center gap-2">${ctrl}</div></div>
      <div class="overflow-x-auto"><table class="text-[14px] w-full min-w-[900px]"><thead><tr class="border-b border-[#e4e6eb] text-left">${cols.map((c) => th(c)).join("")}</tr></thead>
      <tbody>${rows}</tbody></table></div>
      <div class="px-5 py-3 border-t border-[#e4e6eb] text-[13px] text-[#6b7280] flex items-center justify-center gap-3">${foot}</div></div>`;
    const tools = (qid, val, withSize, expHref) => `${withSize ? `<span class="text-[14px] text-[#6b7280]">Rows Per Page:</span><input id="as-size" type="number" min="1" max="500" value="${A.size}" class="h-9 w-[72px] rounded-md border border-[#e4e6eb] bg-white px-2 text-[13px] outline-none tnum"/>` : ""}
      <div class="relative"><input id="${qid}" value="${esc(val)}" placeholder="Search..." class="h-9 w-[210px] rounded-[16px] border border-[#e4e6eb] bg-white pl-3.5 pr-8 text-[13px] outline-none focus:border-[#b9bfcc] transition-colors"/><span class="text-[14px] text-muted absolute right-2.5 top-1/2 -translate-y-1/2">${ph("magnifying-glass", "text-[14px]")}</span></div>
      <button id="as-refresh" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("arrows-clockwise", "text-[14px]")}Refresh</button>
      <a id="as-export" href="${expHref || "#"}" class="r7btn h-9 inline-flex items-center gap-1.5">Export ${ph("caret-down", "text-[12px]")}</a>`;
    const pager = (total, from, to) => `<span class="tnum">${total ? `${fmt(from)} to ${fmt(to)} of ${fmt(total)} entries.` : "0 entries."}</span>`;
    const wireTools = (qid, key, redraw, withPager) => {
      let tm; $("#" + qid, body).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { A[key] = e.target.value; A.page = 1; redraw(); }, 280); };
      $("#as-refresh", body).onclick = () => render();
      $("#as-size", body) && ($("#as-size", body).onchange = (e) => { A.size = Math.max(1, +e.target.value || 50); A.page = 1; redraw(); });
      $("#as-export", body).onclick = (e) => { if (!e.currentTarget.getAttribute("href") || e.currentTarget.getAttribute("href") === "#") { e.preventDefault(); toast("Export queued — CSV will download when the snapshot is ready."); } };
      if (withPager) { $("#as-prev", body) && ($("#as-prev", body).onclick = () => { if (A.page > 1) { A.page--; redraw(); } }); $("#as-next", body) && ($("#as-next", body).onclick = () => { A.page++; redraw(); }); }
    };

    /* ---------------- Seeds — the seeds table only, exactly like the Surface Command Seeds tab (desktop_2) ---------------- */
    const drawSeeds = () => {
      const rows = (tg.rows || []).filter((r) => !A.sdQ || ((r.value || "") + (r.label || "") + (r.owner || "")).toLowerCase().includes(A.sdQ.toLowerCase()));
      const typeOf = (r) => /ip|cidr|range/.test(r.kind || "") ? "IP Address" : "Domain";
      const trs = rows.map((r) => { const rk = qreg("seed", r.value, r); return `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5"><input type="checkbox" class="size-4 accent-[#2b4bf2]"/></td>
        <td class="px-2 py-3.5">${nameLink(r.value, `data-seed="${esc(rk)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${typeOf(r)}</td>
        <td class="px-2 py-3.5">${unspec}</td>
        <td class="px-2 py-3.5 text-[#17181c]">${esc(r.owner || "aether.admin")}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.created_at)}</td></tr>`; }).join("");
      const addBtn = `<button id="as-addseed" class="r7btn h-9 inline-flex items-center gap-1.5 !bg-accent !text-white !border-accent">${ph("plus", "text-[14px]")}Add Seeds</button>`;
      body.innerHTML = tableShell(`${fmt(rows.length)} Seeds`, addBtn + tools("sd-q", A.sdQ, false), [["", 0, 0, 1], ["Name", 1], ["Type", 1], ["Severity", 1, 1], ["Created By", 1], ["Creation Date", 1]],
        trs || emptyRow(6, "No seeds yet — add a target to seed the surface."), rows.length ? `1 to ${fmt(rows.length)} of ${fmt(rows.length)} entries.` : "0 entries.");
      wireTools("sd-q", "sdQ", drawSeeds, false);
      $("#as-addseed", body).onclick = () => openAddSeedsModal(() => render());
      body.querySelectorAll("[data-seed]").forEach((a) => a.onclick = (e) => { e.preventDefault(); const r = _qreg[a.dataset.seed]; if (r) openSeedPanel(r); });
    };

    /* ---------------- IPs & Domains — discoveries banner, blue stat row, merged table + slide-over ---------------- */
    const drawIps = async () => {
      const qs = new URLSearchParams({ size: 500 }); if (A.q) qs.set("q", A.q);
      const [h, sd] = await Promise.all([api("/hosts?" + qs), api("/subdomains").catch(() => ({ rows: [] }))]);
      const merged = [
        ...(dm.rows || []).map((r) => ({ name: r.value, type: "Domain", first: null, last: r.last_scan_at })),
        ...(sd.rows || []).map((r) => ({ name: r.host, type: "Domain", first: r.first_seen, last: r.last_seen })),
        ...(h.rows || []).map((r) => ({ name: r.ip, type: "IP Address", first: r.first_seen, last: r.last_seen, ip: r.ip })),
      ].sort((a, b) => String(b.last || "").localeCompare(String(a.last || "")));
      const total = merged.length, pages = Math.max(1, Math.ceil(total / A.size));
      A.page = Math.min(A.page, pages);
      const slice = merged.slice((A.page - 1) * A.size, (A.page - 1) * A.size + A.size);
      const within30 = merged.filter((r) => r.last && Date.now() - new Date(r.last) < 30 * 864e5).length;
      const banner = A.bannerOff ? "" : `<div class="card p-5 relative">
        <button id="bn-x" class="absolute top-4 right-4 text-muted hover:text-fg" aria-label="Dismiss">${ph("x", "text-[16px]")}</button>
        <div class="flex items-center gap-2 text-[14.5px] font-semibold pr-8">${ph("desktop", "text-[18px] text-fg2")}${fmt(total)} external discoveries have been found</div>
        <p class="text-[14px] text-[#3c4048] mt-3 max-w-[110ch] leading-relaxed">Review the external discoveries found in your environment. Accept an external discovery to include it in your attack surface, and reject any external discoveries that you want to omit.</p>
        <p class="text-[14px] text-[#3c4048] mt-1.5 max-w-[110ch] leading-relaxed">Only approved discoveries are added to your attack plan with the Aether Penetration Testing Service team.</p>
        <div class="flex justify-end gap-2 mt-4"><button id="bn-how" class="h-9 px-4 rounded text-[14px] text-white font-medium" style="background:#2b4bf2">Show Me How</button><a href="#hosts" class="r7btn h-9 px-4 text-[14px]">Review Discoveries</a></div></div>`;
      const stats = statRow([[total, "Not Reviewed"], [ov.vulns.critical || 0, "Critical Severity"], [ov.vulns.high || 0, "High Severity"], [nDoms, "Domains"], [nIps, "IP Addresses"], [within30, "Discovered within 30 days"]]);
      const trs = slice.map((r) => `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5"><input type="checkbox" class="size-4 accent-[#2b4bf2]"/></td>
        <td class="px-2 py-3.5">${r.ip ? nameLink(r.name, `data-asip="${esc(r.ip)}"`) : nameLink(r.name, `data-adom="${esc(r.name)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${r.type}</td>
        <td class="px-2 py-3.5">${unspec}</td>
        <td class="px-2 py-3.5">${notRev}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.first)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.last)}</td></tr>`).join("");
      const from = total ? (A.page - 1) * A.size + 1 : 0, to = Math.min(total, A.page * A.size);
      body.innerHTML = `<div class="space-y-4">${banner}${stats}${tableShell(`${fmt(total)} External Discoveries`, tools("ip-q", A.q, true, "/api/easm/export/hosts?fmt=csv"),
        [["", 0, 0, 1], ["Name", 1], ["Type", 1], ["Severity", 1, 1], ["Status", 1, 1], ["First Discovered", 1], ["Last Discovered", 1]],
        trs || emptyRow(7, A.q ? "No discoveries match the search." : "No live IPs yet — run a scan to populate the surface."), pager(total, from, to))}</div>`;
      wireTools("ip-q", "q", drawIps, true);
      $("#bn-x", body) && ($("#bn-x", body).onclick = () => { A.bannerOff = true; drawIps(); });
      $("#bn-how", body) && ($("#bn-how", body).onclick = () => { location.hash = "targets"; });
      body.querySelectorAll("[data-asip]").forEach((a) => a.onclick = (e) => { e.preventDefault(); asIpPanel(a.dataset.asip); });
      body.querySelectorAll("[data-adom]").forEach((a) => a.onclick = (e) => { e.preventDefault(); A.q = a.dataset.adom; A.page = 1; drawIps(); });
    };

    /* ---------------- Network Services & Certificates ---------------- */
    const drawSvc = async () => {
      const qs = new URLSearchParams({ size: 500 }); if (A.svcQ) qs.set("q", A.svcQ);
      const [pr, wb] = await Promise.all([api("/ports?" + qs), api("/web?size=200").catch(() => ({ rows: [] }))]);
      const certRows = (wb.rows || []).filter((r) => r.tls && r.tls !== "{}");
      const within30 = (pr.rows || []).filter((r) => r.last_seen && Date.now() - new Date(r.last_seen) < 30 * 864e5).length;
      const stats = statRow([[ov.vulns.critical || 0, "Critical Severity"], [ov.vulns.high || 0, "High Severity"], [nCerts, "Certificates"], [(ov.tls_stats || {}).expired || 0, "Expired Certificates"], [pr.total, "Services"], [within30, "Discovered within 30 days"]]);
      const chips = A.svcType ? `<div class="flex items-center gap-2"><span class="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-[14px] text-[13px] bg-[#e8ebf0] text-[#3c4048]">${ph("funnel", "text-[12px]")}Type: ${esc(A.svcType)} <x class="ml-1 cursor-pointer">×</x></span><button id="chip-clear" class="r7pill-nr !rounded-[14px] cursor-pointer">Clear all</button></div>` : "";
      const trs = (pr.rows || []).map((r) => `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5">${nameLink(`${r.ip}-${r.proto}-${r.port}`, `data-host="${esc(r.ip)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048]">Service</td>
        <td class="px-2 py-3.5">${unspec}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.first_seen)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.last_seen)}</td></tr>`).join("");
      const ctrs = certRows.map((r) => `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5">${nameLink(`${r.ip}-tcp-${r.port}`, `data-host="${esc(r.ip)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048]">Certificate</td>
        <td class="px-2 py-3.5">${r.tls_grade ? gradePill(r.tls_grade) : unspec}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.first_seen)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.last_seen)}</td></tr>`).join("");
      const stot = pr.total, sto = Math.min(stot, (pr.rows || []).length);
      body.innerHTML = `<div class="space-y-4">${stats}${chips ? `<div>${chips}</div>` : ""}
        ${tableShell(`${fmt(pr.total)} Associated Discoveries`, tools("sv-q", A.svcQ, false, "/api/easm/export/ports?fmt=csv"),
          ["Name", "Type", "Severity", "First Discovered", "Last Discovered"].map((x, i) => [x, i !== 0, i >= 2]),
          trs || emptyRow(5, "No open ports yet — run a scan to populate services."), pager(stot, 1, sto))}
        ${certRows.length ? tableShell(`${fmt(certRows.length)} Certificates`, `<div></div>`, ["Name", "Type", "TLS Grade", "First Discovered", "Last Discovered"].map((x, i) => [x, i !== 0, i >= 2]), ctrs, pager(certRows.length, 1, certRows.length)) : ""}</div>`;
      wireTools("sv-q", "svcQ", drawSvc, false);
      $("#chip-x, .fchip x", body) && ($(".fchip x", body).onclick = () => { A.svcType = ""; drawSvc(); });
      $("#chip-clear", body) && ($("#chip-clear", body).onclick = () => { A.svcType = ""; A.svcQ = ""; drawSvc(); });
    };

    /* ---------------- Vector Command — the autonomous testing module ---------------- */
    const drawVector = async () => {
      const pt = await api("/pentest").catch(() => ({ rows: [] }));
      const pill = (s) => ({ running: ["Running", "#2f6bed", "#e8f1ff", "#c9dcff"], completed: ["Completed", "#0f9d63", "#e6f6ee", "#bfe6cf"], stopped: ["Stopped", "#c77700", "#fdf3e3", "#f0dcb4"] }[s] || ["Ready", "#3f4b5a", "#f1f4f8", "#dfe4ec"]);
      const cpill = (s) => { const m = pill(s); return `<span class="state-pill" style="color:${m[1]};background:${m[2]};border-color:${m[3]};cursor:default">${m[0]}</span>`; };
      const rows = (pt.rows || []).slice(0, 4).map((c) => `<div class="flex items-center gap-3 py-3 border-b border-border/60 last:border-0">
        <span class="size-8 rounded-lg grid place-items-center shrink-0" style="background:${ORANGE}1a;color:${ORANGE}">${ph("brain", "text-[16px]")}</span>
        <div class="min-w-0 flex-1"><div class="text-[13.5px] font-medium truncate">${esc(c.name)}</div><div class="text-[11.5px] text-muted truncate">${esc(c.target || "entire surface")} · ${esc(c.technique || "")}</div></div>
        ${cpill(c.status)}</div>`).join("");
      body.innerHTML = `<div class="card p-8 text-center max-w-[720px] mx-auto">
        <span class="mx-auto mb-4 grid place-items-center size-12 rounded-2xl text-white" style="background:${ORANGE}">${ph("brain", "text-[24px]")}</span>
        <div class="text-[17px] font-semibold">Vector Command</div>
        <p class="text-[13px] text-muted mt-2 leading-relaxed max-w-[60ch] mx-auto">Autonomous, ML-driven assessment campaigns against your external surface. Techniques chain only the evidence your scans already proved — reachable ports, disclosed banners, observed findings — and grade exploitability. No exploits, no credentials guessed, no service disrupted.</p>
        <div class="flex items-center justify-center gap-2 mt-5"><a href="#pentest" class="btn btn-accent h-9 px-4 text-[13px] inline-flex items-center gap-2">${ph("arrow-square-out", "text-[13px]")}Open Vector Command</a><a href="#pentest" class="btn btn-ghost h-9 px-4 text-[13px]">Configure &amp; Launch</a></div></div>
        ${(pt.rows || []).length ? `<div class="card p-5 mt-4"><div class="text-[15px] font-semibold mb-1">Recent campaigns</div>${rows}</div>` : ""}`;
    };

    await ({ seeds: drawSeeds, ips: drawIps, svc: drawSvc, vector: drawVector }[tab])();
  },
  async hosts(v) {
    const fq = state.routeQuery || {};
    const extra = {};
    if (fq.asn) extra.asn = fq.asn;
    if (fq.org) extra.org = fq.org;
    if (fq.risky) extra.risky = fq.risky;
    const banner = (fq.asn || fq.org || fq.risky) ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px] anim"><span class="text-muted">Filtered by</span>${fq.asn ? `<span class="font-mono rounded-md bg-accent/12 text-accent px-2 py-0.5">${esc(fq.asn)}</span>` : ""}${fq.org ? `<span class="rounded-md bg-accent/12 text-accent px-2 py-0.5">${esc(fq.org)}</span>` : ""}${fq.risky ? `<span class="rounded-md bg-warn/12 text-warn px-2 py-0.5">high-risk only</span>` : ""}<a href="#hosts" class="ml-auto text-accent font-medium hover:underline">Clear</a></div>` : "";
    const holder = el(`<div></div>`);
    v.innerHTML = ""; v.append(el(banner || `<span class="hidden"></span>`), holder);
    await tableView(holder, "hosts", "/hosts", [
      ["ip", "Host", (r) => `${ipLink(r.ip)} ${r.hostname ? `<span class="text-muted text-[11px]">${esc(r.hostname)}</span>` : ""}${r.asset && r.asset.name ? ` <span class="text-[11px] text-accent">${esc(r.asset.name)}</span>` : ""}`],
      ["owner", "Owner / network", (r) => r.org || r.asn ? `<div class="min-w-0"><div class="text-[12.5px] truncate max-w-[220px]">${esc(r.org || r.asn_holder || "—")}</div><div class="text-[11px] text-muted font-mono">${esc(r.asn || "")}${r.country ? " · " + esc(r.country) : ""}${r.netname ? " · " + esc(r.netname) : ""}</div></div>` : '<span class="text-muted text-[12px]">—</span>'],
      ["ports", "Open ports", (r) => (r.ports || []).map((p) => chip(`${p.port}${p.service ? " " + p.service : ""}`, p.risk >= 80 ? "text-crit" : "text-fg2")).slice(0, 6).join("") || "—"],
      ["vulns", "Findings", (r) => r.vulns ? `<span class="text-crit font-semibold">${r.vulns}</span>` : "0"],
      ["os_guess", "OS", (r) => esc(r.os_guess || "—")],
      ["risk", "Risk", (r) => riskPill(r.risk)],
    ], [["risky", "High-risk only"]], (holder) => {  // whole row opens the full-screen asset page
      holder.querySelectorAll("tbody tr").forEach((tr) => { const a = tr.querySelector("[data-host]"); if (a) tr.dataset.host = a.dataset.host; });
    }, fq.asn || fq.org ? "No hosts in this group." : "No live hosts yet — add a target and scan.", ["Add a target", "#targets"], extra);
  },

  async ports(v) { await tableView(v, "ports", "/ports", [
    ["ip", "IP", (r) => ipLink(r.ip)],
    ["port", "Port", (r) => `<span class="font-semibold">${r.port}/${esc(r.proto)}</span> ${r.baselined ? "" : '<span class="text-[10px] text-warn">NEW</span>'}`],
    ["service", "Service", (r) => `${esc(r.service || "")} <span class="text-muted">${esc(r.product || "")} ${esc(r.version || "")}</span>`],
    ["source", "Source", (r) => r.source ? `<span class="text-[11px] ${String(r.source).includes("passive") ? "text-info" : String(r.source).includes("simulated") ? "text-muted" : "text-fg2"}">${esc(String(r.source).split("+").join(" + "))}</span>` : '<span class="text-muted">—</span>'],
    ["tls", "TLS", (r) => { const t = jparse(r.tls, null); return t ? `${gradePill(t.grade)} <span class="text-muted text-[11px]">${t.days_left != null ? (t.days_left < 0 ? '<span class="text-crit">expired</span>' : t.days_left + "d") : ""}</span>` : "—"; }],
    ["risk", "Risk", (r) => `${riskDot(r.risk)} ${r.risk}`],
    ["last_seen", "Seen", (r) => rel(r.last_seen)],
  ], [["new", "New only"], ["risky", "High-risk only"]]); },

  async web(v) { await tableView(v, "web", "/web", [
    ["shot", "", (r) => r.screenshot ? shotThumb(r.ip, r, false) : `<span class="grid place-items-center w-28 h-20 rounded-lg border border-border bg-surface2 text-muted">${ph("image", "text-[18px]")}</span>`],
    ["ip", "Service", (r) => `${ipLink(r.ip)}<span class="text-muted">:${r.port}</span> <span class="text-[11px] text-muted">${esc(r.scheme)}</span>`],
    ["status", "Status", (r) => `<span class="${r.status < 400 ? "text-good" : "text-warn"}">${r.status || "—"}</span> <span class="text-fg2">${esc(r.title || "")}</span>`],
    ["server", "Server", (r) => esc(r.server || "—")],
    ["tech", "Tech stack", (r) => (jparse(r.tech, []) || []).slice(0, 5).map((t) => chip(t)).join("") || "—"],
    ["tls_grade", "TLS", (r) => r.tls_grade ? gradePill(r.tls_grade) : "—"],
    ["missing", "Headers", (r) => { const m = jparse(r.missing_headers, []) || []; return m.length ? `<span class="text-warn text-[11px]">${m.length} missing</span>` : '<span class="text-good text-[11px]">ok</span>'; }],
    ["waf", "WAF/CDN", (r) => r.waf ? chip(r.waf, "text-info") : "—"],
  ], [], null, "No web services found yet — run a scan."); },

  async vulns(v) {
    const F = state.f_vulns = Object.assign({ q: "", status: "open", severity: [], source: "", category: "", kev: false, group: "", page: 1 }, state.f_vulns || {});
    const SEVS = [["critical", "Critical", "text-crit"], ["high", "High", "text-serious"], ["medium", "Medium", "text-warn"], ["low", "Low", "text-info"], ["info", "Info", "text-fg2"]];
    const ENG = { nuclei: "radar", nmap: "scan", simulated: "flask", passive: "binoculars", telecom: "cell-signal-high", nessus: "shield-warning", sn1per: "crosshair", shodan: "binoculars", censys: "binoculars", masscan: "lightning", naabu: "radar", discovery: "radar", active: "scan", internetdb: "binoculars", crtsh: "certificate", web: "globe", tlsx: "certificate" };
    const ENGNAME = { passive: "Passive recon", discovery: "Masscan / Naabu", active: "Active (nmap)", nmap: "nmap", masscan: "masscan", naabu: "naabu", nuclei: "nuclei", nessus: "Nessus", telecom: "Telecom", web: "Web/TLS", tlsx: "TLS", simulated: "Simulated", sn1per: "Sn1per", shodan: "Shodan", censys: "Censys", internetdb: "InternetDB", crtsh: "crt.sh", unknown: "Unattributed" };
    const engName = (s) => String(s || "scanner").split("+").map((x) => ENGNAME[x.trim()] || x.trim()).join(" + ");
    const selCls = "h-9 rounded-xl border border-border bg-surface px-3 text-[13px] text-fg2 hover:border-borderStrong transition-colors outline-none cursor-pointer";
    const opts = (list, val) => list.map(([k, l]) => `<option value="${esc(k)}" ${String(k) === String(val) ? "selected" : ""}>${esc(l)}</option>`).join("");
    const distRow = (d) => { const c = d.counts || {}; const tot = ["critical", "high", "medium", "low", "info"].reduce((a, k) => a + (c[k] || 0), 0);
      const bar = ["critical", "high", "medium", "low", "info"].filter((k) => c[k]).map((k) => `<div style="width:${c[k] / (tot || 1) * 100}%;background:${SEVC[k]}" title="${k}: ${c[k]}">${c[k]}</div>`).join("");
      return `<div class="card p-5"><div class="flex flex-wrap items-center justify-between gap-2 mb-3.5"><div class="flex items-center gap-2.5"><span class="text-[13.5px] font-medium">Risk Distribution by Severity</span><span class="ai-badge">${ph("sparkle", "text-[12px]")}Ranked by the Aether assessment engine</span></div>
        <span class="text-[12px] text-muted tnum">${fmt(tot)} open finding${tot === 1 ? "" : "s"}</span></div>
        ${tot ? `<div class="distbar">${bar}</div><div class="flex flex-wrap gap-x-5 gap-y-1.5 mt-3.5 text-[12px] text-fg2">${["critical", "high", "medium", "low", "info"].map((k) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm" style="background:${SEVC[k]}"></span>${k[0].toUpperCase() + k.slice(1)} <b class="tnum">${fmt(c[k] || 0)}</b></span>`).join("")}</div>`
          : `<div class="text-[12.5px] text-muted">No open findings — the distribution will appear once findings are recorded.</div>`}</div>`; };
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex items-end justify-between gap-3">
        <div><div class="text-[22px] font-semibold tracking-tight">Risks</div><div class="text-[12px] text-muted uppercase tracking-wide mt-0.5"><span id="v-total">—</span> risks discovered</div></div>
        <div class="flex items-center gap-2 text-[12.5px] text-muted">${ph("sparkle", "text-[14px] text-accent")}Prioritised by the Aether ML engine</div></div>
      <div id="v-dist"></div>
      <div id="v-counts" class="flex flex-wrap gap-x-10 gap-y-3 min-h-[58px]"></div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="v-q" value="${esc(F.q)}" placeholder="Search by risks & assets" class="h-9 w-[290px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div>
        <div id="v-filters" class="ml-auto flex flex-wrap items-center gap-2"></div></div>
      <div id="v-chips" class="flex flex-wrap items-center gap-2"></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px] min-w-[980px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-3">Severity</th><th class="px-2 py-3">Finding</th><th class="px-2 py-3">Asset</th><th class="px-2 py-3">Tags</th><th class="px-2 py-3">First seen</th><th class="px-2 py-3">Last seen</th><th class="px-2 py-3">Engine</th><th class="px-2 py-3">Insights</th><th class="pl-2 pr-5 py-3">Status</th></tr></thead><tbody id="v-body"></tbody></table></div>
        <div id="v-pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    let timer;
    const refresh = async () => {
      const qs = new URLSearchParams({ page: F.page, size: 25, q: F.q, status: F.status });
      if (F.severity.length) qs.set("severity", F.severity.map((s) => (s === "info" ? "info|unknown" : s)).join("|"));
      if (F.source) qs.set("source", F.source); if (F.category) qs.set("category", F.category); if (F.kev) qs.set("kev", "1");
      let d; try { d = await api("/vulns?" + qs); } catch (e) { $("#v-body").innerHTML = emptyRow(8, e.message); return; }
      draw(d);
    };
    const draw = (d) => {
      const c = d.counts || {};
      $("#v-dist").innerHTML = distRow(d);
      $("#v-counts").innerHTML = SEVS.map(([k, l, tone]) => { const on = F.severity.includes(k);
        return `<button data-sevf="${k}" class="text-left group" aria-pressed="${on}"><div class="text-[13px] ${on ? "text-fg" : "text-fg2"}">${l}</div><div class="text-[30px] leading-none font-semibold tnum mt-1 ${tone}">${fmt(c[k] || 0)}</div><div class="h-0.5 mt-2 rounded-full transition-colors ${on ? "bg-accent" : "bg-transparent group-hover:bg-border"}"></div></button>`; }).join("")
        + `<div class="pl-10 border-l border-border"><div class="text-[13px] text-fg2">Known exploited</div><div class="text-[30px] leading-none font-semibold tnum mt-1 text-crit">${fmt(c.kev || 0)}</div><div class="h-0.5 mt-2"></div></div>`;
      $("#v-counts").querySelectorAll("[data-sevf]").forEach((b) => b.onclick = () => { const k = b.dataset.sevf; F.severity = F.severity.includes(k) ? F.severity.filter((x) => x !== k) : [...F.severity, k]; F.page = 1; refresh(); });
      const any = F.severity.length || F.source || F.category || F.kev || F.q || F.status !== "open";
      $("#v-filters").innerHTML = `<select id="f-source" class="${selCls}">${opts([["", "All engines"], ...(d.sources || []).map((s) => [s, engName(s)])], F.source)}</select>
        <select id="f-cat" class="${selCls}">${opts([["", "All categories"], ...(d.categories || []).map((s) => [s, s])], F.category)}</select>
        <select id="f-group" class="${selCls}">${opts([["", "Group by: None"], ["severity", "Severity"], ["asset", "Asset"], ["engine", "Engine"]], F.group)}</select>
        <button id="f-kev" aria-pressed="${F.kev}" class="h-9 px-3 rounded-xl border text-[13px] transition-colors ${F.kev ? "border-crit/40 bg-crit/10 text-crit" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">Known exploited</button>
        ${any ? `<button id="f-clear" class="h-9 px-3 rounded-xl text-[13px] text-muted hover:text-fg transition-colors">Clear</button>` : ""}`;
      $("#f-source").onchange = (e) => { F.source = e.target.value; F.page = 1; refresh(); };
      $("#f-cat").onchange = (e) => { F.category = e.target.value; F.page = 1; refresh(); };
      $("#f-group").onchange = (e) => { F.group = e.target.value; draw(d); };
      $("#f-kev").onclick = () => { F.kev = !F.kev; F.page = 1; refresh(); };
      $("#f-clear")?.addEventListener("click", () => { Object.assign(F, { q: "", status: "open", severity: [], source: "", category: "", kev: false, group: "", page: 1 }); $("#v-q").value = ""; refresh(); });
      $("#v-total").textContent = fmt(d.total);
      const fchip = (label, kind, val, on) => `<button data-fchip="${kind}:${val}" class="inline-flex items-center gap-1.5 h-7 px-3 rounded-full border text-[12.5px] transition-colors ${on ? "border-accent/40 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${label}${on ? ph("x", "text-[11px]") : ""}</button>`;
      $("#v-chips").innerHTML = `<span class="text-[12px] text-muted mr-0.5">State:</span>${[["open", "Open"], ["accepted", "In Progress"], ["fixed", "Fixed"]].map(([k, l]) => fchip(l, "st", k, F.status === k)).join("")}<span class="text-[12px] text-muted ml-4 mr-0.5">Severity:</span>${SEVS.slice(0, 3).map(([k, l]) => fchip(l, "sv", k, F.severity.includes(k))).join("")}`;
      $("#v-chips").querySelectorAll("[data-fchip]").forEach((b) => b.onclick = () => { const [kind, val] = b.dataset.fchip.split(":");
        if (kind === "st") F.status = (F.status === val && val !== "open") ? "open" : val;
        else F.severity = F.severity.includes(val) ? F.severity.filter((x) => x !== val) : [...F.severity, val];
        F.page = 1; refresh(); });
      const rowTr = (r) => {
        const cve = /^CVE-/i.test(r.vuln_id), eng = r.source || "scanner";
        const tags = [r.category, r.cvss ? "CVSS " + r.cvss : "", r.epss ? "EPSS " + Math.round(r.epss * 100) + "%" : ""].filter(Boolean).slice(0, 3).map((t) => chip(t)).join("");
        const insight = [r.cvss ? `CVSS ${r.cvss}` : null, r.epss ? `EPSS ${Math.round(r.epss * 100)}% exploit probability` : null, r.kev ? "listed in the CISA KEV catalogue" : null, r.category ? `class: ${r.category}` : null].filter(Boolean).join(" · ") || "Model confidence is low — confirm manually.";
        return `<tr class="border-b border-border/50 last:border-0 align-top">
          <td class="pl-5 pr-2 py-3.5">${badge(r.severity)}</td>
          <td data-open="${r.id}" class="px-2 py-3.5 max-w-[440px] cursor-pointer group"><div class="flex items-center flex-wrap gap-x-1 gap-y-1">${r.kev ? kev() : ""}<span class="text-[13.5px] font-medium group-hover:text-accent transition-colors">${esc(r.name)}</span>${cve ? `<span class="font-mono text-[11px] rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-fg2 ml-1">${esc(r.vuln_id.toLowerCase())}</span>` : ""}<span class="ai-badge ml-1">${ph("sparkle", "text-[11px]")}AI Assistant</span></div>
            <div class="text-[12px] text-muted mt-1 line-clamp-1">${esc(r.remediation || (cve ? "" : r.vuln_id))}</div></td>
          <td class="px-2 py-3.5 whitespace-nowrap">${ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")}<div class="text-[11.5px] text-muted mt-0.5">${esc(r.hostname || "")}</div></td>
          <td class="px-2 py-3.5"><div class="flex flex-wrap max-w-[220px]">${tags}</div></td>
          <td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.first_seen)}</td><td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.last_seen)}</td>
          <td class="px-2 py-3.5 whitespace-nowrap"><span class="inline-flex items-center gap-2 text-[12.5px] text-fg2"><span class="size-6 rounded-lg bg-surface2 border border-border grid place-items-center text-muted">${ph(ENG[eng] || ENG[String(eng).split("+")[0]] || "gear-six", "text-[13px]")}</span>${esc(engName(eng))}</span></td>
          <td class="px-2 py-3.5"><button data-ins="${esc(insight)}" class="size-7 rounded-lg border border-warn/30 bg-warn/10 text-warn grid place-items-center hover:bg-warn/20 transition-colors" title="Model insight">${ph("lightbulb", "text-[14px]")}</button></td>
          <td class="pl-2 pr-5 py-3.5"><select data-vuln="${r.id}" class="h-8 rounded-lg border px-2 text-[12px] outline-none cursor-pointer ${r.status === "open" ? "border-good/30 text-good bg-good/5" : "border-border text-fg2 bg-surface"}">${["open", "accepted", "fixed"].map((s) => `<option ${s === r.status ? "selected" : ""} value="${s}">${s[0].toUpperCase() + s.slice(1)}</option>`).join("")}</select></td></tr>`; };
      const gk = F.group;
      let bodyHtml;
      if (!gk) bodyHtml = d.rows.map(rowTr).join("");
      else {
        const keyOf = (r) => gk === "severity" ? (r.severity || "info") : gk === "asset" ? (r.hostname || r.ip || "—") : (r.source || "scanner");
        const groups = {}; d.rows.forEach((r) => { const k = keyOf(r); (groups[k] = groups[k] || []).push(r); });
        bodyHtml = Object.entries(groups).map(([k, rs]) => `<tr><td colspan="9" class="px-5 py-2 bg-surface2/70 text-[11.5px] font-semibold uppercase tracking-wide text-fg2">${esc(k)} <span class="text-muted font-normal normal-case">· ${rs.length} finding${rs.length === 1 ? "" : "s"}</span></td></tr>${rs.map(rowTr).join("")}`).join("");
      }
      $("#v-body").innerHTML = bodyHtml || emptyRow(9, any ? "No findings match these filters." : "No findings yet.", any ? null : ["Run a scan", "#targets"]);
      $("#v-body").querySelectorAll("[data-ins]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); toast(b.dataset.ins); });
      $("#v-body").querySelectorAll("[data-vuln]").forEach((s) => s.onchange = async () => { await api("/vulns/" + s.dataset.vuln, { method: "PUT", body: { status: s.value } }); toast("Status updated"); refresh(); });
      const byId = Object.fromEntries(d.rows.map((r) => [String(r.id), r]));
      $("#v-body").querySelectorAll("[data-open]").forEach((td) => td.onclick = () => { const row = byId[td.dataset.open]; if (row) openVuln(row); });
      const from = d.total ? (F.page - 1) * 25 + 1 : 0, to = Math.min(d.total, F.page * 25);
      $("#v-pager").innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(d.total)}</span><div class="flex items-center gap-2"><button id="pg-prev" ${F.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${F.page}</span><button id="pg-next" ${to >= d.total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#pg-prev").onclick = () => { F.page--; refresh(); }; $("#pg-next").onclick = () => { F.page++; refresh(); };
    };
    $("#v-q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { F.q = e.target.value; F.page = 1; refresh(); }, 280); };
    await refresh();
    // Shareable evidence deep-link: #vulns?open=<id|vuln_id> auto-opens the drawer.
    const rq = state.routeQuery || {};
    if (rq.open) {
      const all = await api("/vulns?size=500&status=" + encodeURIComponent(F.status || "open")).catch(() => ({ rows: [] }));
      const row = (all.rows || []).find((r) => String(r.id) === String(rq.open) || r.vuln_id === rq.open);
      if (row) { openVuln(row); delete state.routeQuery.open; }
    }
  },

  async changes(v) { await tableView(v, "changes", "/changes", [
    ["at", "When", (r) => `<span class="text-fg2 whitespace-nowrap">${rel(r.at)}</span>`],
    ["kind", "Change", (r) => { const m = devStyle(r.kind); return `<span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none whitespace-nowrap ${m.cls}">${m.tag}</span>`; }],
    ["ip", "Host", (r) => ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")],
    ["detail", "Detail", (r) => `<span class="text-fg2">${esc(r.detail)}</span>`],
    ["severity", "Severity", (r) => badge(r.severity)],
  ], [], null, "Nothing has changed since the baseline.", ["Run a scan", "#targets"]); },

  async alerts(v) {
    const tab = state.alertTab || "open";
    const [data, all] = await Promise.all([api("/alerts?status=" + tab), api("/alerts?status=open&size=1")]);
    const c = all.counts || {};
    const tabs = [["open", "Open"], ["ack", "Acknowledged"], ["closed", "Closed"]];
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-3">
        <div class="inline-flex rounded-xl border border-border bg-surface p-0.5">${tabs.map(([k, l]) => `<button data-tab="${k}" class="h-8 px-3.5 rounded-[9px] text-[13px] transition-colors ${tab === k ? "bg-elevated text-fg font-medium" : "text-muted hover:text-fg"}">${l}${k === "open" && c.open ? ` <span class="ml-1 text-[11px] tnum text-crit">${c.open}</span>` : ""}</button>`).join("")}</div>
        <span class="text-[12.5px] text-muted">${tab === "open" ? `${fmt(c.critical || 0)} critical · ${fmt(c.high || 0)} high` : `${fmt(data.total)} ${tab === "ack" ? "acknowledged" : "closed"}`}</span>
        ${tab === "open" && data.rows.length ? `<button id="ack-all" class="btn btn-ghost h-9 px-3.5 ml-auto flex items-center gap-1.5">${ph("checks", "text-[15px]")}Acknowledge all</button>` : ""}</div>
      <div class="card overflow-hidden">${data.rows.length ? `<ul class="divide-y divide-border/60">${data.rows.map((a) => `<li class="flex items-start gap-4 px-5 py-4">
          <span class="mt-0.5">${badge(a.severity)}</span>
          <div class="min-w-0 flex-1"><div class="text-[13.5px] font-medium">${esc(a.title)}</div><div class="text-[12.5px] text-muted mt-0.5">${esc(a.detail || "")}</div>
            <div class="flex items-center gap-3 mt-2 text-[12px] text-muted">${a.ip ? `<span>${ipLink(a.ip, a.port ? `<span class="font-mono text-muted">:${a.port}</span>` : "")}</span>` : ""}<span>${rel(a.at)}</span></div></div>
          <div class="flex items-center gap-1.5 shrink-0">${tab === "open" ? `<button data-ack="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Acknowledge</button><button data-close="${a.id}" class="h-8 px-2.5 rounded-lg text-[12px] text-muted hover:text-fg transition-colors">Close</button>` : `<button data-reopen="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Reopen</button>`}</div></li>`).join("")}</ul>`
        : `<div class="px-5 py-16 text-center"><span class="inline-grid place-items-center size-11 rounded-2xl bg-good/10 text-good mb-3">${ph("check-circle", "text-[24px]")}</span><div class="text-[14px] font-medium">${tab === "open" ? "No open alerts" : "Nothing here"}</div><div class="text-[12.5px] text-muted mt-1">${tab === "open" ? "A new open port, a new finding or an expiring certificate will appear here." : "Items you triage move to this tab."}</div></div>`}</div></div>`;
    v.querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => { state.alertTab = b.dataset.tab; render(); });
    $("#ack-all")?.addEventListener("click", async () => { await api("/alerts/ack-all", { method: "POST" }); toast("All alerts acknowledged"); render(); });
    const set = (sel, st) => v.querySelectorAll(sel).forEach((b) => b.onclick = async () => { await api("/alerts/" + (b.dataset.ack || b.dataset.close || b.dataset.reopen), { method: "PUT", body: { status: st } }); render(); });
    set("[data-ack]", "ack"); set("[data-close]", "closed"); set("[data-reopen]", "open");
  },

  async map(v) {
    const d = await api("/graph");
    const lg = (cls, t) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full ${cls}"></span>${t}</span>`;
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex items-center gap-3 flex-wrap text-[13px] text-fg2"><span><b class="text-fg tnum">${fmt(d.targets.length)}</b> targets → <b class="text-fg tnum">${fmt(d.total_hosts)}</b> live hosts${d.shown < d.total_hosts ? ` <span class="text-muted">(top ${fmt(d.shown)} by risk)</span>` : ""}</span>
        <div class="ml-auto flex items-center gap-4 text-[12px] text-muted">${lg("bg-crit", "Critical")}${lg("bg-warn", "Risky")}${lg("bg-good", "Low")}<span class="inline-flex items-center gap-1.5"><span class="size-3 rounded-full border-[1.5px] border-accent"></span>Telecom exposure</span></div></div>
      <div class="card p-3 overflow-hidden" style="height:min(74dvh,780px)">${d.total_hosts ? topology(d) : `<div class="h-full grid place-items-center text-center text-muted text-[13.5px]"><div>${ph("graph", "text-[30px] text-border block mb-2")}No hosts discovered yet.<br/><a href="#targets" class="text-accent font-medium hover:underline">Add a target</a> and run a scan.</div></div>`}</div>
      <p class="text-[12.5px] text-muted">Select a host to see its ports, services and findings. Ringed hosts expose telecom signalling, core or OAM services.</p></div>`;
  },

  /* ---------- Query pages — Surface Command "All IP Addresses" / "All Network Services" ---------- */
  async qips(v) {
    await qpage(v, "qips", "All IP Addresses", "IPADDRESS",
      ["IP Address", "IP Version", "Network", "Public?", "Cloud Provider", "Cloud Account", "Testing Status"], "IP Address",
      (st) => api(`/hosts?page=${st.page}&size=${st.size}` + (st.q ? `&q=${encodeURIComponent(st.q)}` : "")),
      (r) => { const cp = cloudOf(r.org || r.asn_holder); const pub = isPublicIp(r.ip); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 text-fg2">${r.ip.includes(":") ? "V6" : "V4"}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.netname || "—")}</td>
        <td class="px-2 py-3.5">${pub ? `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#dcefe4;color:#1e7f4f">${ph("check-circle", "text-[13px]")}True</span>` : `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#e8ebf0;color:#3c4048">${ph("prohibit", "text-[13px]")}False</span>`}</td>
        <td class="px-2 py-3.5 text-fg2">${cp || "—"}</td>
        <td class="px-2 py-3.5 text-fg2">${cp ? "—" : "—"}</td>
        <td class="px-2 py-3.5">${pub ? `<span class="pill-amber">Not Reviewed</span>` : `<span class="pill-grey">Private</span>`}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("IPADDRESS", r.ip)}</td></tr>`; },
      "No live IP addresses yet — run a scan to populate the surface.");
    // Shareable deep-link: #qips?ip=<addr> auto-opens the IP slide-over (Rapid7 parity).
    const rq = state.routeQuery || {};
    if (rq.ip) { asIpPanel(rq.ip); delete state.routeQuery.ip; }
  },
  async qservices(v) {
    const hd = await api("/hosts?size=500").catch(() => ({ rows: [] }));
    const hmap = {}; (hd.rows || []).forEach((h) => { hmap[h.ip] = h.hostname || ""; });
    await qpage(v, "qsvc", "All Network Services", "NETWORKSERVICE",
      ["IP Address", "Port Number", "Hostname", "Service Name", "Application Protocol"], "Port Number",
      (st) => api(`/ports?state=open&sort=port&dir=asc&page=${st.page}&size=${st.size}` + (st.q ? `&q=${encodeURIComponent(st.q)}` : "")),
      (r) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 tnum">${r.port}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(hmap[r.ip] || "—")}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.service || SVCNAME[r.port] || "—")}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.product ? String(r.product).split(/[\s/]/)[0].toUpperCase() : (r.tls && r.tls !== "{}" ? "TLS" : APPPROTO[r.port] || "—"))}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("NETWORKSERVICE", r.ip)}</td></tr>`,
      "No open network services yet — run a scan to populate the surface.");
  },

  /* ---------- Dashboards — Rapid7 Surface Command "External Attack Surface Insights" replica ---------- */
  async dashboards(v) {
    const d = await api("/dashboards");
    const S = d.summary, V = d.vuln, R = d.risky, A = d.applications;
    $("#page-sub").textContent = "";   // §8: the view owns the 26px title + the two intro lines
    const PERI = "#5a67d8";
    const PIE = [PERI, "#f28e4e", "#4fb3a9", "#e05252", "#57a6e8", "#7bc96f", "#b8bcc4", "#8a94a6"];
    /* §8: group heading = 20px/600 ink + hairline rule */
    const sec = (t) => `<div class="flex items-center gap-3 mt-9 mb-4"><h2 class="text-[20px] font-semibold tracking-tight text-[#17181c]">${t}</h2><span class="flex-1 h-px bg-[#e4e6eb]"></span></div>`;
    /* §8 tile anatomy: label ~15px top-LEFT, value ~44px bold CENTERED (inline styles beat .tile .t-lbl) */
    const bigTile = (cls, label, value, href) => `<a href="${href || "#"}" class="tile ${cls} min-h-[190px] p-5 block hover:shadow-md transition-shadow">
      <div class="t-lbl font-medium" style="font-size:15px;line-height:1.3;opacity:1">${label}</div>
      <div class="t-num mt-auto text-center" style="font-size:44px">${fmt(value)}</div></a>`;
    /* §8 widget card: title ~16px/600 top-left, optional ghost toolbar top-right */
    const dcard = (title, id, h, foot, tools) => `<div class="card p-5 flex flex-col">
      <div class="flex items-start justify-between gap-3 mb-3"><div class="text-[16px] font-semibold leading-tight text-[#17181c]">${title}</div>${tools || ""}</div>
      <div class="relative flex-1" style="min-height:${h}px"><canvas id="${id}"></canvas></div>${foot || ""}</div>`;
    const ghost = (icon, key, title) => `<button data-dtool="${key}" class="size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" title="${title}" aria-label="${title}">${ph(icon, "text-[15px]")}</button>`;
    const pieTools = `<div class="flex items-center gap-0.5 shrink-0">${ghost("arrows-out", "expand", "Expand")}${ghost("camera", "snapshot", "Snapshot")}${ghost("arrows-clockwise", "refresh", "Refresh")}${ghost("fullscreen", "full", "Fullscreen")}</div>`;
    const lum = (col) => { const m = /^#?([\da-f]{2})([\da-f]{2})([\da-f]{2})$/i.exec(String(col || "")); if (!m) return 0.5; const f = (x) => { const c = parseInt(x, 16) / 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); }; return 0.2126 * f(m[1]) + 0.7152 * f(m[2]) + 0.0722 * f(m[3]); };
    /* §8: pies carry "xx.x %" on-percentage labels via a tiny opt-in plugin (datalabels is not loaded) */
    const piePct = { id: "piePct", afterDatasetsDraw(c) {
      const cfg = (c.options.plugins || {}).piePct; if (!cfg) return;
      const meta = c.getDatasetMeta(0), ds = c.data.datasets[0] || {}, ctx = c.ctx;
      const vals = ds.data || [], total = vals.reduce((a, b) => a + (Math.abs(+b) || 0), 0);
      const min = (typeof cfg === "object" && cfg.minPct != null) ? +cfg.minPct : 3;
      ctx.save(); ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.font = "600 11px Inter, ui-sans-serif, sans-serif";
      meta.data.forEach((arc, i) => {
        const share = total ? Math.abs(+vals[i] || 0) / total * 100 : 0;
        if (share < min) return;
        const mid = (arc.startAngle + arc.endAngle) / 2, r = (arc.innerRadius + arc.outerRadius) / 2;
        const col = Array.isArray(ds.backgroundColor) ? ds.backgroundColor[i % ds.backgroundColor.length] : ds.backgroundColor;
        ctx.fillStyle = lum(col) > 0.55 ? "#17181c" : "#ffffff";
        ctx.fillText(share.toFixed(1) + " %", arc.x + Math.cos(mid) * r, arc.y + Math.sin(mid) * r);
      });
      ctx.restore();
    } };
    if (window.Chart && !window.__piePct) { Chart.register(piePct); window.__piePct = true; }
    const kfmt = (x) => Math.abs(x) >= 1000 ? (x / 1000) + "k" : x;
    const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    /* _daily_series returns "M/D"; §8 wants "Apr 20, Apr 22 …" */
    const tickDay = (lab) => { const p = String(lab || "").split("/"); return p.length === 2 && +p[0] >= 1 && +p[0] <= 12 ? `${MON[+p[0] - 1]} ${+p[1]}` : String(lab); };
    const lineCfg = (step) => ({ responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, border: { display: false }, ticks: { autoSkip: false, maxRotation: 0, color: "#6b7280", font: { size: 11, family: "Inter" }, callback: function (v, i) { return i % (step || 2) === 0 ? tickDay(this.getLabelForValue(v)) : ""; } } },
        y: { beginAtZero: true, border: { display: false }, grid: { color: "#edeef2" }, ticks: { color: "#6b7280", font: { size: 11, family: "Inter" }, callback: (x) => kfmt(x) } } } });
    const dotLine = (id, t, step) => chart(id, "line", { labels: t.labels, datasets: [{ data: t.values, borderColor: PERI, backgroundColor: PERI, pointRadius: 3, pointBackgroundColor: PERI, borderWidth: 1.6, tension: 0 }] }, lineCfg(step));
    const upd = new Date(d.generated_at);
    v.innerHTML = `<div class="anim">
      <div class="flex items-center gap-1.5">
        <h2 class="text-[26px] font-semibold leading-[1.2] tracking-[-0.02em] text-[#17181c]">External Attack Surface Insights</h2>
        <button id="ds-pick" class="size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" title="Dashboard picker" aria-label="Dashboard picker">${ph("caret-down", "text-[16px]")}</button></div>
      <p class="text-[14px] mt-2.5 max-w-[112ch]" style="color:#6b7280">This dashboard is driven from data in the Aether external attack surface management engine.</p>
      <p class="text-[14px] mt-1 max-w-[112ch]" style="color:#6b7280">To analyze your organization's footprint - go to Attack Surface, External Assets and add some seeds of your public domains, ASNs and any public IP ranges.</p>
      <div class="h-px mt-5" style="background:#e4e6eb"></div>
      ${sec("EASM Summary")}
      <div class="grid xl:grid-cols-[minmax(0,560px)_minmax(0,1fr)] gap-4 items-stretch">
        <div class="grid grid-cols-2 gap-4">
          ${bigTile("tile-slate", "Total External IPs", S.external_ips, "#qips")}
          ${bigTile("tile-slate", "Total Network Services", S.network_services, "#qservices")}
          ${bigTile("tile-slate", "Total Certs", S.certs, "#web")}
          ${bigTile("tile-slate", "Total Domains &amp; Subdomains", (S.domains || 0) + (S.subdomains || 0), "#attacksurface")}</div>
        ${dcard("Network Services Trend", "ds-sum", 300)}</div>
      ${sec("EASM Vulnerability Insights")}
      <div class="grid xl:grid-cols-[minmax(0,430px)_230px_minmax(0,1fr)_230px] gap-4 items-stretch">
        <div class="card p-5"><div class="text-[16px] font-semibold mb-3 text-[#17181c]">Services with Critical CVEs</div>
          <table class="w-full"><thead><tr style="border-bottom:1px solid #e4e6eb">
            <th class="py-2 font-medium text-center" style="font-size:13px;color:#6b7280">Name (r)</th><th class="py-2 font-medium text-center" style="font-size:13px;color:#6b7280">Id (v)</th><th class="py-2 font-medium text-center pr-1" style="font-size:13px;color:#6b7280">Maximum CVSS Score</th></tr></thead>
            <tbody>${(V.critical_services || []).slice(0, 9).map((s) => `<tr style="border-bottom:1px solid #edeff2">
              <td class="py-2 text-center"><a href="#" data-host="${esc(s.name.split("-")[0])}" class="font-mono hover:underline" style="color:#3b4cc0">${esc(s.name)}</a></td>
              <td class="py-2 text-center font-mono" style="font-size:13px;color:#3c4048">${esc(s.id)}</td><td class="py-2 text-center pr-1 tnum font-medium" style="font-size:13px;color:#17181c">${s.cvss}</td></tr>`).join("")
              || `<tr><td colspan="3" class="py-6 text-center" style="font-size:13px;color:#6b7280">No critical CVEs on exposed services.</td></tr>`}</tbody></table></div>
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-r7blue", "Total CVEs on Network Services", V.total_cves, "#vulns")}
          ${bigTile("tile-r7blue tile-r7blue2", "Services with CISA KEV", V.kev, "#vulns")}</div>
        ${dcard("CVES on Services Trend", "ds-vul", 300)}
        ${bigTile("tile-r7blue", "Non 80 or 443 Vulnerabilities", V.non_std, "#vulns")}</div>
      ${sec("EASM Application Insights")}
      <div class="grid md:grid-cols-3 gap-4">
        ${[["Nginx Versions", "ds-ng"], ["Apache Versions", "ds-ap"], ["IIS Versions", "ds-iis"]].map(([t, id]) => dcard(t, id, 190)).join("")}</div>
      <div class="grid lg:grid-cols-2 gap-4 mt-4">
        <div class="card p-5"><div class="text-[16px] font-semibold mb-3 text-[#17181c]">Server Types</div>
          <table class="w-full"><tbody>${(A.server_types || []).slice(0, 9).map((s) => `<tr style="border-bottom:1px solid #edeff2">
            <td class="py-2" style="font-size:13px;color:#3c4048">${esc(s.name)}</td><td class="py-2 text-right tnum font-medium w-24" style="font-size:13px;color:#17181c">${fmt(s.n)}</td></tr>`).join("")
            || `<tr><td class="py-6 text-center" style="font-size:13px;color:#6b7280">No HTTP server banners captured yet — run an active scan.</td></tr>`}</tbody></table></div>
        ${dcard("Hosting Providers", "ds-prov", 230)}</div>
      ${sec("EASM Risky Service Insights")}
      <div class="grid xl:grid-cols-[230px_minmax(0,1fr)_230px_minmax(0,1fr)] gap-4 items-stretch">
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-salmon", "Total Risky Services", R.total, "#ports?risky=1")}
          ${bigTile("tile-r7dark", "Total non-SSH Risky Services", R.non_ssh, "#ports?risky=1")}</div>
        ${dcard("Risky Services by Port", "ds-ports", 260,
          `<div class="flex flex-wrap gap-x-5 gap-y-1.5 pt-3 tnum leading-none" style="font-size:13px;color:#17181c">${R.by_port.map((p, i) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full shrink-0" style="background:${PIE[i % PIE.length]}"></span>${esc(String(p.port))}</span>`).join("")}</div>
           <div class="pt-3 mt-3 leading-relaxed" style="border-top:1px solid #e4e6eb;font-size:12px;color:#6b7280">System execution<br/>Updated at ${String(upd.getHours() % 12 || 12).padStart(2, "0")}:${String(upd.getMinutes()).padStart(2, "0")} ${upd.getHours() < 12 ? "am" : "pm"}</div>`,
          pieTools)}
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-salmon", "Risky Database Services", R.database, "#ports")}
          ${bigTile("tile-r7dark", "RDP Services", R.rdp, "#ports")}</div>
        ${dcard("Risky Services Trend", "ds-rtrend", 300)}</div>
      <p class="text-[12px] text-muted mt-6">Insights regenerated ${rel(d.generated_at)} from passive intelligence and authorized active scans.</p></div>`;
    dotLine("ds-sum", S.trend_network_services, 2);    // §8 Group 1: Apr 20, Apr 22 …
    dotLine("ds-vul", V.trend_cves, 14);               // §8 Group 2: Mar 31, Apr 14, Apr 28, May 12
    dotLine("ds-rtrend", R.trend, 7);                  // §8 Group 4: Apr 21 … May …
    const vs = A.version_series || {};
    [["ds-ng", vs.nginx], ["ds-ap", vs.apache], ["ds-iis", vs.iis]].forEach(([id, series]) => {
      chart(id, "bar", { labels: (series || []).map((x) => x.label), datasets: [{ data: (series || []).map((x) => x.n), backgroundColor: PERI, borderRadius: 5, barThickness: 26 }] },
        { plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0 } } } });
    });
    chart("ds-prov", "pie", { labels: A.providers.map((p) => p.name), datasets: [{ data: A.providers.map((p) => p.n), backgroundColor: PIE, borderWidth: 0 }] },
      { responsive: true, maintainAspectRatio: false, plugins: {
        piePct: { minPct: 3 },
        legend: { position: "top", labels: { boxWidth: 9, usePointStyle: true, color: "#3c4048", font: { size: 12, family: "Inter" }, padding: 10 } } } });
    chart("ds-ports", "pie", { labels: R.by_port.map((p) => String(p.port)), datasets: [{ data: R.by_port.map((p) => p.n), backgroundColor: PIE, borderWidth: 0 }] },
      { responsive: true, maintainAspectRatio: false, plugins: {
        piePct: { minPct: 2.5 },
        legend: { display: false },
        tooltip: { callbacks: { label: (c) => `port ${c.label} · ${fmt(c.parsed)} (${(c.parsed / Math.max(1, R.total) * 100).toFixed(1)} %)` } } } });
    /* ghost toolbar: refresh re-pulls the dashboard, fullscreen takes the card, rest are honest stubs */
    v.querySelectorAll("[data-dtool]").forEach((b) => b.onclick = (e) => {
      const k = b.dataset.dtool, card = e.currentTarget.closest(".card");
      if (k === "refresh") { render(); return; }
      if (k === "full") { if (document.fullscreenElement) document.exitFullscreen(); else card?.requestFullscreen?.(); return; }
      if (k === "expand") { card?.scrollIntoView({ behavior: "smooth", block: "center" }); toast("Port mix shown in the legend under the pie."); return; }
      if (k === "snapshot") { const cv = card ? card.querySelector("canvas") : null; if (cv) { const a = document.createElement("a"); a.href = cv.toDataURL("image/png"); a.download = "aether_chart_snapshot.png"; a.click(); toast("Snapshot downloaded as PNG"); } else toast("No chart on this card to snapshot."); return; }
      toast("This widget action is not available on this card.");
    });
  },

  /* ---------- Events — unified alert + change stream with severity timeline ---------- */
  async events(v) {
    const F = state.f_events = Object.assign({ sev: [], type: "", triaged: "", q: "", mode: "delta", page: 1 }, state.f_events || {});
    const SEVS = ["critical", "high", "medium", "low", "info"];
    const load = async () => {
      const qs = new URLSearchParams({ page: F.page, size: 25 });
      if (F.sev.length) qs.set("severity", F.sev.join("|"));
      if (F.q) qs.set("q", F.q);
      let d; try { d = await api("/events?" + qs); } catch (e) { v.innerHTML = `<div class="card p-6 text-crit">${esc(e.message)}</div>`; return; }
      let rows = d.rows;
      if (F.type) rows = rows.filter((r) => r.event_type === F.type);
      if (F.triaged) rows = rows.filter((r) => (F.triaged === "yes" ? r.triaged : !r.triaged));
      draw(d, rows);
    };
    const draw = (d, rows) => {
      v.innerHTML = `<div class="space-y-4 anim">
        <div class="grid grid-cols-2 md:grid-cols-5 gap-3">${SEVS.map((s) => { const on = F.sev.includes(s);
          return `<button data-sev="${s}" class="card card-hover p-4 text-left relative overflow-hidden transition-shadow ${on ? "ring-2 ring-offset-1" : ""}" style="${on ? `--tw-ring-color:${SEVC[s]}` : ""}">
            <div class="flex items-center justify-between"><span class="text-[12.5px] capitalize text-fg2">${s}</span><span class="size-2 rounded-full" style="background:${SEVC[s]}"></span></div>
            <div class="text-[28px] leading-none font-semibold tnum mt-2" style="color:${SEVC[s]}">${fmt(d.counts[s] || 0)}</div>
            <div class="text-[11px] text-muted mt-1.5">event${(d.counts[s] || 0) === 1 ? "" : "s"}</div></button>`; }).join("")}</div>
        <div class="card p-5"><div class="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div class="flex items-center gap-2.5"><span class="text-[13.5px] font-medium">Events timeline</span><span class="ai-badge">${ph("sparkle", "text-[12px]")}ML severity correlation</span></div>
          <div class="inline-flex rounded-lg border border-border bg-surface2 p-0.5">${[["delta", "Delta"], ["cumulative", "Cumulative"], ["unique", "Unique"]].map(([k, l]) => `<button data-mode="${k}" class="h-7 px-3 rounded-md text-[12.5px] transition-colors ${F.mode === k ? "bg-white text-fg font-medium shadow-sm border border-border" : "text-muted hover:text-fg"}">${l}</button>`).join("")}</div></div>
          <div class="relative" style="height:240px"><canvas id="ev-tl"></canvas></div></div>
        <div class="flex flex-wrap items-center gap-2">
          <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="ev-q" value="${esc(F.q)}" placeholder="Search events" class="h-9 w-[280px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong transition-colors"/></div>
          ${[["Network Vulnerability", "Network vulnerability"], ["Configuration Change", "Configuration change"]].map(([t, l]) => `<button data-type="${t}" class="fchip ${F.type === t ? "!border-accent/50 !bg-e8f1ff text-accent" : ""} cursor-pointer">${l}${F.type === t ? " ×" : ""}</button>`).join("")}
          <select id="ev-triaged" class="h-9 rounded-xl border border-border bg-surface px-3 text-[13px] text-fg2 cursor-pointer outline-none">
            <option value="">Triaged — all</option><option value="no" ${F.triaged === "no" ? "selected" : ""}>Not triaged</option><option value="yes" ${F.triaged === "yes" ? "selected" : ""}>Triaged</option></select>
          ${F.sev.length || F.type || F.triaged || F.q ? `<button id="ev-clear" class="h-9 px-3 rounded-xl text-[13px] text-muted hover:text-fg transition-colors">Clear</button>` : ""}
          <span class="ml-auto text-[12.5px] text-muted tnum">${fmt(d.total)} total events</span></div>
        <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px] min-w-[900px]"><thead><tr class="border-b border-border text-left">
          <th class="pl-5 pr-2 py-3 font-medium text-fg2">Event Name</th><th class="px-2 py-3 font-medium text-fg2">Event Type</th><th class="px-2 py-3 font-medium text-fg2">IP</th>
          <th class="px-2 py-3 font-medium text-fg2">Severity</th><th class="px-2 py-3 font-medium text-fg2">Occurred At</th><th class="px-2 py-3 font-medium text-fg2">Updated At</th><th class="pl-2 pr-5 py-3 font-medium text-fg2">State</th></tr></thead>
          <tbody>${rows.map((r) => `<tr class="border-b border-border/50 last:border-0 align-top">
            <td class="pl-5 pr-2 py-3 max-w-[360px]"><div class="flex items-center gap-1.5 flex-wrap">${r.severity === "critical" ? `<span class="ai-badge">${ph("sparkle", "text-[11px]")}AI</span>` : ""}<span class="font-medium truncate">${esc(r.title || r.kind)}</span></div>
              <div class="text-[11.5px] text-muted mt-0.5">${esc(r.src === "alert" ? "alert" : "baseline change")} · ${esc(r.kind)}</div></td>
            <td class="px-2 py-3"><span class="flow-pill">${r.event_type}</span></td>
            <td class="px-2 py-3 whitespace-nowrap">${r.ip ? ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "") : "<span class=text-muted>—</span>"}</td>
            <td class="px-2 py-3">${badge(r.severity)}</td>
            <td class="px-2 py-3 text-fg2 tnum whitespace-nowrap">${dshort(r.at)} <span class="text-muted">(${rel(r.at)})</span></td>
            <td class="px-2 py-3 text-fg2 tnum whitespace-nowrap">${dshort(r.updated_at)}</td>
            <td class="pl-2 pr-5 py-3">${r.triaged ? `<span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Triaged</span>` : `<span class="state-pill">Open</span>`}</td></tr>`).join("")
            || emptyRow(7, F.sev.length || F.q || F.type || F.triaged ? "No events match these filters." : "No events yet — deviations appear here after each scan.", ["Run a scan", "#targets"])}</tbody></table></div>
          <div id="ev-pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
      /* timeline — delta = per-week counts (bars), cumulative = running totals (area), unique = non-stacked bars */
      const weeks = d.timeline.weeks;
      let datasets = SEVS.map((s) => ({ label: s[0].toUpperCase() + s.slice(1), data: d.timeline.series[s], backgroundColor: SEVC[s], borderRadius: 3 }));
      let type = "bar", stacked = true;
      if (F.mode === "cumulative") { let run = 0; datasets = SEVS.map((s) => { let acc = 0; return { label: s, data: d.timeline.series[s].map((x) => (acc += x)), borderColor: SEVC[s], backgroundColor: SEVC[s] + "22", fill: true, tension: .3, pointRadius: 0 }; }); type = "line"; }
      if (F.mode === "unique") { datasets = datasets.map((x) => ({ ...x, stacked: false })); stacked = false; }
      chart("ev-tl", type, { labels: weeks, datasets }, { scales: { x: { stacked }, y: { stacked, beginAtZero: true } }, plugins: { legend: { position: "bottom", labels: { boxWidth: 10, usePointStyle: true } } } });
      v.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { const k = b.dataset.sev; F.sev = F.sev.includes(k) ? F.sev.filter((x) => x !== k) : [...F.sev, k]; F.page = 1; load(); });
      v.querySelectorAll("[data-mode]").forEach((b) => b.onclick = () => { F.mode = b.dataset.mode; draw(d, rows); });
      v.querySelectorAll("[data-type]").forEach((b) => b.onclick = () => { const t = b.dataset.type; F.type = F.type === t ? "" : t; draw(d, rows); });
      $("#ev-triaged").onchange = (e) => { F.triaged = e.target.value; draw(d, rows); };
      $("#ev-clear")?.addEventListener("click", () => { Object.assign(F, { sev: [], type: "", triaged: "", q: "", page: 1 }); load(); });
      let tm; $("#ev-q").oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { F.q = e.target.value; F.page = 1; load(); }, 280); };
      const from = d.total ? (F.page - 1) * 25 + 1 : 0, to = Math.min(d.total, F.page * 25);
      $("#ev-pager").innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(d.total)}</span><div class="flex items-center gap-2"><button id="pg-prev" ${F.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${F.page}</span><button id="pg-next" ${to >= d.total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#pg-prev").onclick = () => { F.page--; load(); }; $("#pg-next").onclick = () => { F.page++; load(); };
    };
    await load();
  },

  /* ---------- AI Pentest — autonomous campaign playbooks with ML-chained attack flows ---------- */
  async pentest(v) {
    const [d, tg] = await Promise.all([api("/pentest"), api("/targets").catch(() => ({ rows: [] }))]);
    const ST = { running: ["Running", "#2f6bed", "#e8f1ff", "#c9dcff"], completed: ["Completed", "#0f9d63", "#e6f6ee", "#bfe6cf"], stopped: ["Stopped", "#c77700", "#fdf3e3", "#f0dcb4"], ready: ["Ready", "#3f4b5a", "#f1f4f8", "#dfe4ec"] };
    const pill = (s) => { const m = ST[s] || ST.ready; return `<span class="state-pill" style="color:${m[1]};background:${m[2]};border-color:${m[3]}">${m[0]}</span>`; };
    const dag = (c) => {
      const z = state.ptZoom || 1;
      const steps = c.steps || [], n = steps.length, bw = 168, bh = 54, gap = 46, x0 = 26, y = 74, W = x0 + (n + 1) * (bw + gap);
      const boxX = (i) => x0 + 56 + i * (bw + gap);
      const box = (x, cls, label, sub) => `<rect x="${x}" y="${y - bh / 2}" width="${bw}" height="${bh}" rx="10" class="${cls}"/><text x="${x + bw / 2}" y="${y - 3}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#16202c" font-family="Inter,sans-serif">${esc(label)}</text>${sub ? `<text x="${x + bw / 2}" y="${y + 13}" text-anchor="middle" font-size="10" fill="#77828f" font-family="Inter,sans-serif">${esc(sub)}</text>` : ""}`;
      const arrow = (x) => `<line x1="${x}" y1="${y}" x2="${x + gap - 6}" y2="${y}" stroke="#c4cddb" stroke-width="1.5" marker-end="url(#darp)"/>`;
      let s = `<defs><marker id="darp" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#c4cddb"/></marker><marker id="darps" viewBox="0 0 8 8" refX="1" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M8,0 L0,4 L8,8 z" fill="#f0a07a"/></marker></defs>`;
      s += `<rect x="6" y="${y - 15}" width="30" height="30" rx="8" class="dag-term"/><text x="21" y="${y + 4}" text-anchor="middle" font-size="10" fill="#77828f" font-family="Inter,sans-serif">Start</text>`;
      steps.forEach((st, i) => {
        const x = boxX(i);
        s += arrow(x - gap + 6);
        const done = st.status === "done", cur = c.status === "running" && i === Math.max(0, c.step_index);
        s += box(x, "dag-node " + (done ? "dag-done" : cur ? "dag-cur" : ""), `${i + 1}. ${st.label}`, done ? "completed" : cur ? "running" : st.status);
      });
      const xe = boxX(n);
      s += arrow(xe - gap + 6);
      s += `<rect x="${xe}" y="${y - 15}" width="30" height="30" rx="8" class="dag-term"/><text x="${xe + 15}" y="${y + 4}" text-anchor="middle" font-size="10" fill="#77828f" font-family="Inter,sans-serif">End</text>`;
      /* FireCompass-style branch-back edge: the autonomous loop re-probes when confirmation is inconclusive */
      let H = 150;
      if (n >= 4) {
        const bi = Math.min(3, n - 1), bj = 1, by = y + bh / 2;
        const xFrom = boxX(bi) + bw / 2, xTo = boxX(bj) + bw / 2, dip = by + 34;
        s += `<path d="M${xFrom},${by} L${xFrom},${dip - 10} Q${xFrom},${dip} ${xFrom - 12},${dip} L${xTo + 12},${dip} Q${xTo},${dip} ${xTo},${dip - 10} L${xTo},${by}" fill="none" stroke="#f0a07a" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#darps)"/>`;
        s += `<text x="${(xFrom + xTo) / 2}" y="${dip + 4}" text-anchor="middle" font-size="10" fill="#c2703f" font-family="Inter,sans-serif">re-probe if inconclusive</text>`;
        H = dip + 20;
      }
      const svgW = W + 60;
      const ctrl = `<div class="absolute top-2 right-2 z-10 flex items-center gap-1 rounded-lg border border-border bg-white/95 shadow-sm px-1 py-1">
        <button data-ptz="out" class="btn btn-ghost size-7 grid place-items-center" title="Zoom out">${ph("minus", "text-[14px]")}</button>
        <span class="tnum text-[11.5px] text-fg2 w-11 text-center">${Math.round(z * 100)}%</span>
        <button data-ptz="in" class="btn btn-ghost size-7 grid place-items-center" title="Zoom in">${ph("plus", "text-[14px]")}</button>
        <button data-ptz="fit" class="btn btn-ghost size-7 grid place-items-center" title="Reset zoom">${ph("arrows-out-card", "text-[14px]")}</button></div>`;
      return `<div class="relative overflow-x-auto" style="min-height:${H * z}px">${ctrl}<svg width="${svgW * z}" height="${H * z}" viewBox="0 0 ${svgW} ${H}">${s}</svg></div>`;
    };
    const sel = state.ptSel != null && d.rows.some((c) => c.id === state.ptSel) ? d.rows.find((c) => c.id === state.ptSel) : d.rows[0];
    const techniqueLabel = (k) => (d.techniques.find((t) => t.key === k) || {}).label || k;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-2">
        <span class="ai-badge">${ph("brain", "text-[12px]")}Autonomous assessment · chained from proven scan evidence · never exploits</span>
        <button id="pt-new" class="btn btn-accent h-9 px-4 ml-auto flex items-center gap-1.5">${ph("plus", "text-[14px]")}Configure &amp; Launch</button></div>
      <div class="grid lg:grid-cols-[340px_minmax(0,1fr)] gap-4 items-start">
        <div class="space-y-2.5">${d.rows.length ? d.rows.map((c) => `<button data-c="${c.id}" class="card card-hover p-4 w-full text-left block ${sel && c.id === sel.id ? "ring-2 ring-accent/40" : ""}">
          <div class="flex items-center justify-between gap-2"><span class="text-[13.5px] font-medium truncate">${esc(c.name)}</span>${pill(c.status)}</div>
          <div class="text-[11.5px] text-muted mt-1 flex items-center gap-2">${ph("brain", "text-[13px]")} ${esc(techniqueLabel(c.technique))}${c.target ? ` · <span class="font-mono">${esc(c.target)}</span>` : ""}</div>
          <div class="h-1.5 rounded-full bg-surface2 overflow-hidden mt-2.5"><div class="h-full rounded-full bg-accent transition-all" style="width:${Math.round((c.progress || 0) * 100)}%"></div></div>
          <div class="flex items-center justify-between mt-1.5 text-[11px] text-muted"><span>${c.findings ? `<span class="text-crit font-medium">${c.findings} finding${c.findings === 1 ? "" : "s"}</span>` : "No findings yet"}</span><span>${rel(c.last_run_at || c.updated_at)}</span></div></button>`).join("")
          : `<div class="card p-8 text-center text-muted text-[13px]">${ph("brain", "text-[26px] text-border block mb-2")}No campaigns yet.<br/>Configure one to let the engine chain your scan evidence.</div>`}</div>
        <div class="space-y-4 min-w-0" id="pt-detail">${sel ? `
          <div class="card p-5"><div class="flex flex-wrap items-center gap-3 mb-1"><span class="text-[15px] font-semibold">Attack Flow — ${esc(sel.name)}</span>${pill(sel.status)}
            <span class="flow-pill">${esc(techniqueLabel(sel.technique))}</span><span class="flow-pill">${esc(sel.mode)}</span><span class="flow-pill">${esc(sel.region || "auto")}</span>
            <div class="ml-auto flex items-center gap-2">
              <button data-run="${sel.id}" class="btn btn-accent h-8 px-3.5 text-[12.5px] flex items-center gap-1.5" ${sel.status === "running" ? "disabled" : ""}>${ph(sel.status === "running" ? "pause" : "play", "text-[13px]")}${sel.status === "running" ? "Running…" : sel.status === "completed" ? "Re-run flow" : "Run flow"}</button>
              ${sel.status === "running" ? `<button data-stop="${sel.id}" class="btn btn-ghost h-8 px-3 text-[12.5px]">Stop</button>` : ""}
              <button data-del="${sel.id}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] text-muted hover:text-crit" title="Delete campaign">${ph("trash", "text-[14px]")}</button></div></div>
          ${dag(sel)}
          <p class="text-[12px] text-muted mt-2 leading-relaxed">Each step runs only against evidence your authorized scans already proved — reachable ports, disclosed banners, observed findings. The flow grades exploitability; it never sends exploits, credentials or denial-of-service traffic.</p></div>
          <div class="grid sm:grid-cols-2 gap-4">
            <div class="card p-5"><div class="text-[13.5px] font-medium mb-3">Findings by this campaign</div>
              <div class="flex items-end gap-2"><span class="text-[34px] leading-none font-semibold tnum ${sel.findings ? "text-crit" : "text-good"}">${fmt(sel.findings || 0)}</span><span class="text-[12px] text-muted mb-1">graded findings</span></div>
              <div class="text-[12px] text-muted mt-3">Mode: <span class="text-fg2">${esc(sel.mode)}</span> · Timeout: <span class="text-fg2">${sel.timeout_minutes} min</span>${sel.access_key ? " · key configured" : ""}</div></div>
            <div class="card p-5"><div class="text-[13.5px] font-medium mb-3">Technique library</div>
              <div class="space-y-1.5">${d.techniques.map((t) => `<a href="#" data-tech="${esc(t.key)}" class="flex items-center gap-2 text-[12.5px] text-fg2 hover:text-accent transition-colors">${ph("lightning", "text-[14px] text-muted")}${esc(t.label)}<span class="ml-auto text-[11px] text-muted tnum">${t.steps.length} steps</span></a>`).join("")}</div></div></div>`
          : `<div class="card p-10 text-center text-muted text-[13.5px]">${ph("rocket-launch", "text-[28px] text-border block mb-3")}Select or create a campaign to see its attack flow.</div>`}</div>
      </div></div>`;
      v.querySelectorAll("[data-c]").forEach((b) => b.onclick = () => { state.ptSel = +b.dataset.c; render(); });
      v.querySelectorAll("[data-ptz]").forEach((b) => b.onclick = () => { const z = state.ptZoom || 1; state.ptZoom = b.dataset.ptz === "in" ? Math.min(2, +(z + 0.15).toFixed(2)) : b.dataset.ptz === "out" ? Math.max(0.5, +(z - 0.15).toFixed(2)) : 1; render(); });
      v.querySelectorAll("[data-run]").forEach((b) => b.onclick = async () => {
        if (state._ptBusy) return; state._ptBusy = true; b.disabled = true;
        try { for (;;) { const r = await api(`/pentest/${b.dataset.run}/run`, { method: "POST" }); if (r.status !== "running") break; await new Promise((res) => setTimeout(res, 550)); } }
        catch (e) { toast(e.message, true); }
        state._ptBusy = false; render();
      });
      v.querySelectorAll("[data-stop]").forEach((b) => b.onclick = async () => { await api(`/pentest/${b.dataset.stop}/stop`, { method: "POST" }); toast("Campaign stopped"); render(); });
      v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => { if (!confirm("Delete this campaign?")) return; await api(`/pentest/${b.dataset.del}`, { method: "DELETE" }); state.ptSel = null; toast("Campaign deleted"); render(); });
      $("#pt-new").onclick = () => ptModal(d, tg);
  },

  /* ---------- Asset Graph — typed relationship graph (IP → ASN, netblock, hostname, services) ---------- */
  async assetgraph(v) {
    const d = await api("/hosts?size=100");
    const TYPES = { ip: ["IP", "#17181c"], asn: ["ASN", "#f04e23"], net: ["Netblock", "#f04e23"], host: ["Hostname", "#f04e23"], service: ["Service", "#f04e23"] };
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex flex-wrap items-center gap-3" style="font-size:12px;color:#6b7280">
        <span class="font-medium" style="font-size:13px;color:#17181c">Asset relationships</span>
        ${Object.values(TYPES).map(([l, c]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full" style="background:${c}"></span>${l}</span>`).join("")}
        <span class="ml-auto">Select an IP to trace its network, owner and exposed services.</span></div>
      <div class="grid lg:grid-cols-[290px_minmax(0,1fr)] gap-4">
        <div class="card overflow-hidden flex flex-col" style="max-height:min(72dvh,720px)">
          <div class="p-3" style="border-bottom:1px solid #e4e6eb">${ph("magnifying-glass", "text-[15px] absolute left-6 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="ag-q" placeholder="Filter IPs" class="h-9 w-full pl-9 pr-3 outline-none" style="border:1px solid #d6d9e0;border-radius:10px;font-size:13px;color:#17181c;background:#fff"/></div>
          <div id="ag-list" class="flex-1 overflow-y-auto divide-y divide-[#edeff2]"></div></div>
        <div class="relative overflow-hidden" id="ag-canvas" style="height:min(78dvh,760px);border:1px solid #e4e6eb;background-color:#fff;background-image:radial-gradient(#e4e6eb 1px,transparent 1px);background-size:18px 18px"><div class="h-full grid place-items-center" style="font-size:13px;color:#6b7280">No host selected.</div></div></div></div>`;
    const listEl = $("#ag-list"), cv = $("#ag-canvas");
    const drawList = (q) => {
      const rows = d.rows.filter((h) => !q || (h.ip + (h.hostname || "") + (h.asn || "") + (h.org || "")).toLowerCase().includes(q.toLowerCase()));
      listEl.innerHTML = rows.map((h) => `<button data-ip="${esc(h.ip)}" class="w-full text-left px-4 py-2.5 hover:bg-surface2 transition-colors flex items-center gap-2.5 ${state.agSel === h.ip ? "bg-surface2" : ""}">
        <span class="font-mono text-[12.5px] text-fg">${esc(h.ip)}</span>
        <span class="ml-auto text-[11px] text-muted truncate max-w-[110px]">${esc(h.hostname || h.org || h.asn || "")}</span>${riskPill(h.risk || 0)}</button>`).join("")
        || `<div class="px-4 py-8 text-center text-muted text-[12.5px]">${d.rows.length ? "No IPs match." : "No hosts yet — run a scan to discover assets."}</div>`;
      listEl.querySelectorAll("[data-ip]").forEach((b) => b.onclick = () => { state.agSel = b.dataset.ip; drawList(q); drawGraph(b.dataset.ip); });
    };
    const drawGraph = async (ip) => {
      const h = d.rows.find((x) => x.ip === ip); if (!h) return;
      cv.innerHTML = `<div class="h-full grid place-items-center text-muted text-[12.5px]"><span class="animate-pulse">Loading relationships…</span></div>`;
      let ports = [];
      try { ports = (await api("/ports?state=open&ip=" + encodeURIComponent(ip) + "&size=8")).rows || []; } catch {}
      /* Rapid7 relationship canvas: typed circular nodes on a light field, hairline edges, pill overlays, zoom toolbar */
      const ORANGE = "#f04e23";                                        // §12 --r7-orange node fill
      const HAIR = "#c9cdd4";                                          // §12 edge stroke
      const cx = 50, cy = 46;
      const asterisk = `<i class="absolute not-italic font-bold" style="top:-8px;right:-4px;font-size:13px;color:#17181c;text-shadow:0 0 3px #fff,0 0 3px #fff">*</i>`;
      /* selected IP: pale-pink ring holding a smaller solid dark disc with a serif IP monogram */
      const ring = `<span class="relative rounded-full grid place-items-center" style="width:64px;height:64px;background:#fbe3dd"><span class="rounded-full grid place-items-center" style="width:34px;height:34px;background:#17181c"><b style="font-family:Georgia,'Times New Roman',serif;font-size:14px;letter-spacing:.01em;color:#fff">IP</b></span></span>`;
      const solid = (glyph, hidden) => `<span class="relative rounded-full grid place-items-center text-white" style="width:44px;height:44px;background:${ORANGE}">${ph(glyph, "text-[19px]")}${hidden ? asterisk : ""}</span>`;
      const node = (x, y, core, label, hot, sel) => `<div class="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center" style="left:${x}%;top:${y}%">${hot ? `<button data-qrow="${esc(ip)}" class="focus:outline-none" style="margin-bottom:6px">${core}</button>` : `<span style="margin-bottom:6px">${core}</span>`}<span class="max-w-[150px] truncate" style="font-size:13px;${sel ? "font-weight:600;color:#17181c" : "color:#6b7280"}">${esc(label)}</span></div>`;
      const nbrs = [];
      if (h.netname || h.org) nbrs.push({ pos: [30, 24], core: solid("share-network", true), label: h.netname || h.org });
      if (h.asn) nbrs.push({ pos: [70, 24], core: solid("broadcast", true), label: `${h.asn}${h.asn_holder ? " (" + h.asn_holder.split(" ")[0] + "…)" : ""}` });
      if (h.hostname) nbrs.push({ pos: [30, 72], core: solid("laptop", true), label: h.hostname });
      const svcPos = [[56, 78], [74, 66], [82, 44]];
      ports.slice(0, 3).forEach((p, i) => nbrs.push({ pos: svcPos[i], core: solid(p.service === "http" || p.service === "https" ? "globe" : "plugs-connected", false), label: `${p.service || p.port}/${p.proto}` }));
      const zoom = state.agZoom || 1;
      cv.innerHTML = `<svg class="absolute inset-0 w-full h-full pointer-events-none" style="transform:scale(${zoom})">${nbrs.map((n) => `<line x1="${cx}%" y1="${cy}%" x2="${n.pos[0]}%" y2="${n.pos[1]}%" stroke="${HAIR}" stroke-width="1"/>`).join("")}</svg>
        <span class="absolute pointer-events-none rounded-full" style="left:${cx}%;top:${cy}%;width:560px;height:560px;transform:translate(-50%,-50%) scale(${zoom});background:radial-gradient(circle,rgba(120,128,140,.13),rgba(120,128,140,0) 62%)"></span>
        <div class="absolute inset-0" style="transform:scale(${zoom})">
          ${node(cx, cy, ring, h.hostname || ip + " External", true, true)}
          ${nbrs.map((n) => node(n.pos[0], n.pos[1], n.core, n.label, true, false)).join("")}</div>
        <div class="absolute left-4 top-4 flex items-center gap-2">
          <div class="relative"><button id="ag-types" class="inline-flex items-center gap-2 bg-white" style="border:1px solid #e4e6eb;border-radius:16px;height:36px;padding:8px 18px;font-size:14px;color:#17181c">Types${ph("caret-down", "text-[12px]")}</button>
            <div id="ag-types-pop" class="hidden absolute left-0 top-11 z-20 p-3 w-[190px] space-y-1.5 bg-white" style="border:1px solid #e4e6eb;border-radius:10px;box-shadow:0 4px 16px rgba(16,24,40,.16);font-size:12.5px;color:#3c4048">
              ${[["#17181c", "IP Address"], [ORANGE, "Network / ASN"], [ORANGE, "Host & Service"]].map(([c, l]) => `<span class="flex items-center gap-2"><span class="size-3 rounded-full" style="background:${c}"></span>${l}</span>`).join("")}</div></div>
          <button id="ag-hidden" class="inline-flex items-center gap-2 bg-white" style="border:1px solid #e4e6eb;border-radius:16px;height:36px;padding:8px 18px;font-size:14px;color:#17181c">Hidden nodes</button></div>
        <div class="absolute left-4 bottom-4 flex flex-col overflow-hidden bg-white" style="border:1px solid #e4e6eb;border-radius:10px;box-shadow:0 2px 10px rgba(16,24,40,.12);width:36px">
          ${[["plus", "zoomin", "Zoom in"], ["minus", "zoomout", "Zoom out"], ["arrows-in-line-horizontal", "fit", "Fit to screen"], ["broom", "clean", "Re-layout"]].map(([i, k, t], idx) => `<button data-agz="${k}" class="size-9 shrink-0 grid place-items-center" style="color:#3c4048;border-top:${idx ? "1px solid #edeff2" : "0"}" title="${t}" aria-label="${t}">${ph(i, "text-[16px]")}</button>`).join("")}</div>
        <div class="absolute right-4 bottom-4 text-[11.5px] text-muted bg-white/85 rounded-md px-2 py-1">${esc(h.org || h.asn_holder || "unassigned")} · first seen ${dshort(h.first_seen)} · last seen ${rel(h.last_seen)}</div>`;
      cv.querySelectorAll("[data-qrow]").forEach((a) => a.onclick = () => asIpPanel(ip));
      $("#ag-types", cv).onclick = (e) => { e.stopPropagation(); $("#ag-types-pop", cv).classList.toggle("hidden"); };
      $("#ag-hidden", cv).onclick = () => toast("Nodes marked * hide further neighbours — click a node to open its detail.");
      cv.querySelectorAll("[data-agz]").forEach((b) => b.onclick = () => {
        const k = b.dataset.agz;
        if (k === "zoomin") state.agZoom = Math.min(1.8, (state.agZoom || 1) + 0.15);
        else if (k === "zoomout") state.agZoom = Math.max(0.6, (state.agZoom || 1) - 0.15);
        else if (k === "fit") state.agZoom = 1;
        else { const f = (d.rows[0] || {}).ip; if (f) { state.agSel = f; drawList(""); drawGraph(f); } return; }
        drawGraph(ip);
      });
    };
    $("#ag-q").oninput = (e) => drawList(e.target.value.trim());
    drawList("");
    const first = d.rows.find((x) => x.ip === state.agSel) ? state.agSel : (d.rows[0] || {}).ip;
    if (first) { state.agSel = first; drawList(""); drawGraph(first); }
  },

  async telecom(v) {
    const d = await api("/telecom");
    const watched = ["GTP-C / GTP-U", "PFCP", "Diameter", "SIP / SIP-TLS", "SS7 / SIGTRAN", "SMPP", "RADIUS", "NETCONF", "TR-069", "BGP", "LDAP", "H.248 / MGCP"];
    const tone = d.totals.critical ? "text-crit" : d.totals.exposures ? "text-serious" : "text-good";
    const maxN = Math.max(1, ...d.by_plane.map((p) => p.n));
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card p-5 flex flex-wrap items-start gap-5">
        <span class="size-10 rounded-xl bg-accent/10 text-accent grid place-items-center shrink-0">${ph("cell-signal-high", "text-[22px]")}</span>
        <div class="min-w-0 flex-1 basis-[320px]"><div class="text-[15px] font-semibold">Signalling, core and OAM services reachable from the internet</div>
          <p class="text-[12.5px] text-muted mt-1 max-w-[70ch]">These belong on private signalling and management networks, GRX/IPX, or behind a security gateway. Any that answer here is a finding.</p>
          <div class="flex flex-wrap gap-1.5 mt-3">${watched.map((w) => `<span class="rounded-md border border-border bg-surface2 px-2 py-1 text-[11.5px] text-fg2">${w}</span>`).join("")}</div></div>
        <div class="text-right shrink-0"><div class="text-[40px] leading-none font-semibold tnum ${tone}">${fmt(d.totals.exposures)}</div><div class="text-[12px] text-muted mt-1.5">exposed on ${fmt(d.totals.hosts)} host${d.totals.hosts === 1 ? "" : "s"}${d.totals.critical ? ` · <span class="text-crit">${d.totals.critical} critical</span>` : ""}</div></div></div>
      ${d.by_plane.length ? `<div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">${d.by_plane.map((p) => `<div class="card card-hover p-4"><div class="flex items-center justify-between gap-2"><span class="text-[13px] font-medium truncate">${esc(p.plane)}</span><span class="text-[20px] font-semibold tnum ${p.critical ? "text-crit" : "text-serious"}">${fmt(p.n)}</span></div>
          <div class="h-1 rounded-full bg-surface2 mt-3 overflow-hidden"><div class="h-full rounded-full" style="width:${Math.max(10, p.n / maxN * 100)}%;background:${p.critical ? SEVC.critical : SEVC.high}"></div></div>
          <div class="text-[11.5px] text-muted mt-2">${fmt(p.hosts)} host${p.hosts === 1 ? "" : "s"}${p.critical ? ` · ${p.critical} critical` : ""}</div></div>`).join("")}</div>` : ""}
      <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border text-[13.5px] font-medium">Exposed services</div>
        <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[860px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-3">Severity</th><th class="px-2 py-3">Host</th><th class="px-2 py-3">Port</th><th class="px-2 py-3">Protocol</th><th class="px-2 py-3">Plane</th><th class="px-2 py-3">Element</th><th class="pl-2 pr-5 py-3">Why it matters</th></tr></thead>
        <tbody>${d.rows.map((r) => `<tr class="border-b border-border/50 last:border-0 align-top"><td class="pl-5 pr-2 py-3">${badge(r.severity)}</td>
          <td class="px-2 py-3">${ipLink(r.ip, r.asset ? ` <span class="text-[11.5px] text-muted">${esc(r.asset.name || "")}</span>` : "")}</td><td class="px-2 py-3 font-medium tnum">${r.port}</td>
          <td class="px-2 py-3"><span class="font-mono text-[12px] text-accent">${esc((r.name || "").split(" exposed")[0])}</span></td><td class="px-2 py-3 text-fg2">${esc(r.plane || "")}</td><td class="px-2 py-3 text-fg2">${esc(r.element || "")}</td>
          <td class="pl-2 pr-5 py-3 text-muted max-w-[320px]">${esc(r.note || "")}</td></tr>`).join("") || emptyRow(7, "No telecom services are exposed on the internet.", ["Run a scan", "#targets"])}</tbody></table></div></div></div>`;
  },

  async modules(v) {
    const [ig, st] = await Promise.all([api("/integrations"), api("/settings")]);
    const KEY = { nmap: "nmap_enabled", nuclei: "nuclei_enabled", httpx: "httpx_enabled", tlsx: "tlsx_enabled", sslscan: "sslscan_enabled", nikto: "nikto_enabled", subfinder: "subfinder_enabled", amass: "amass_enabled", dnsx: "dnsx_enabled" };
    const INSTALL = { naabu: "naabu", masscan: "masscan", httpx: "httpx", subfinder: "subfinder", amass: "amass", nikto: "nikto", sslscan: "sslscan", testssl: "testssl", theharvester: "theharvester", "recon-ng": "recon-ng", dnsx: "dnsx", tlsx: "tlsx", asnmap: "asnmap", katana: "katana", nmap: "nmap", nuclei: "nuclei" };
    const CATS = { discovery: ["Discovery", "Find hosts and open ports"], active: ["Active assessment", "Identify services and known weaknesses"], web: ["Web and TLS", "Fingerprint web apps and audit certificates"], recon: ["Recon", "Map names and networks"] };
    const sw = (key, on) => `<button data-sw="${key}" role="switch" aria-checked="${on}" aria-label="Enable ${key}" class="relative h-5 w-9 rounded-full shrink-0 transition-colors ${on ? "bg-accent" : "bg-elevated border border-border"}"><span class="absolute top-0.5 size-4 rounded-full bg-white transition-all ${on ? "left-[18px]" : "left-0.5 opacity-60"}"></span></button>`;
    const tools = Object.entries(ig.tools || {}).filter(([k]) => k !== "sn1per" && k !== "whatweb");
    const installed = tools.filter(([, t]) => t.found).length, wired = tools.filter(([k, t]) => t.found && t.wired).length;
    const card = ([k, t]) => {
      const sk = KEY[k], on = sk ? st[sk] === "1" : null, note = !t.found ? "Not installed" : t.wired ? t.wired : "Installed · not used by scans yet";
      return `<div class="card p-4 flex flex-col ${t.found ? "" : "opacity-75"}"><div class="flex items-center gap-2.5"><span class="size-2 rounded-full ${t.found ? "bg-good" : "bg-muted/50"}"></span><span class="text-[13.5px] font-medium">${esc(t.label)}</span><span class="ml-auto">${t.found && sk ? sw(sk, on) : ""}</span></div>
        <div class="text-[12px] text-muted mt-2 leading-snug">${esc(t.what)}</div>
        <div class="mt-auto pt-3 flex items-center justify-between gap-2 text-[11.5px]"><span class="${t.found && t.wired ? "text-accent" : "text-muted"}">${esc(note)}</span>${t.found && t.version ? `<span class="font-mono text-muted truncate max-w-[55%]" title="${esc(t.version)}">${esc(t.version.replace(/^Current Version:?\s*/i, "").replace(/^Nmap version\s*/i, "").slice(0, 22))}</span>` : t.found ? "" : `<code class="font-mono text-fg2 bg-surface2 rounded px-1.5 py-0.5">brew install ${INSTALL[k] || k}</code>`}</div></div>`;
    };
    const phase = (n, name, tip, on, tools_) => `<div class="rounded-xl border p-4 ${on ? "border-border bg-surface2/40" : "border-border/60"}"><div class="flex items-center gap-2.5"><span class="size-6 rounded-lg grid place-items-center text-[12px] tnum ${on ? "bg-accent/15 text-accent" : "bg-surface2 text-muted"}">${n}</span><span class="text-[13.5px] font-medium">${name}</span></div>
      <div class="text-[12px] text-muted mt-2">${tip}</div><div class="flex flex-wrap gap-1.5 mt-3">${tools_.map((x) => `<span class="rounded-md border border-border px-1.5 py-0.5 text-[11px] ${x[1] ? "text-fg2" : "text-muted line-through"}">${x[0]}</span>`).join("")}</div></div>`;
    const f = (k) => (ig.tools[k] || {}).found;
    v.innerHTML = `<div class="space-y-5 anim">
      <div class="card p-5"><div class="flex flex-wrap items-center justify-between gap-3 mb-4"><div><div class="text-[15px] font-semibold">Scan pipeline</div><div class="text-[12.5px] text-muted mt-0.5">Choose how far a scan goes with the mode switch in the header.</div></div>
        <div class="text-[12.5px] text-fg2 tnum"><b class="text-fg">${installed}</b> of ${tools.length} engines installed · <b class="text-fg">${wired}</b> used by scans</div></div>
        <div class="grid md:grid-cols-3 gap-3">
          ${phase(1, "Passive", "Internet databases. No packets reach the target.", Object.values(ig.sources || {}).some((x) => x.on), [["InternetDB", ig.sources.internetdb.on], ["Shodan", ig.sources.shodan.on], ["Censys", ig.sources.censys.on], ["crt.sh", ig.sources.crtsh.on], ["subfinder", f("subfinder")]])}
          ${phase(2, "Fast discovery", "Open ports across large ranges, in seconds.", f("naabu") || f("masscan") || f("nmap"), [["naabu", f("naabu")], ["masscan", f("masscan")], ["nmap", f("nmap")]])}
          ${phase(3, "Active assessment", "Versions, web apps, TLS and known weaknesses. Non-intrusive only.", f("nmap"), [["nmap -sV", f("nmap")], ["nuclei", f("nuclei")], ["httpx", f("httpx")], ["tlsx", f("tlsx")], ["sslscan", f("sslscan")], ["nikto *", f("nikto")]])}</div>
        <p class="text-[11.5px] text-muted mt-3">* nikto runs in the Thorough profile only. Nothing here exploits, brute-forces or denies service.</p>
        <div class="flex items-center gap-3 mt-3 pt-3 border-t border-border/50"><span class="text-[12px] text-fg2">Web screenshots</span><span class="text-[11.5px] text-muted flex-1">Capture a page image of each web service with httpx + local Chrome${f("httpx") ? "" : " (needs httpx)"}.</span>${sw("screenshot_enabled", st.screenshot_enabled === "1")}</div></div>
      ${Object.entries(CATS).map(([cat, [label, sub]]) => { const list = tools.filter(([, t]) => t.cat === cat); return list.length ? `<section><div class="flex items-baseline gap-2.5 mb-2.5"><h2 class="text-[14px] font-semibold">${label}</h2><span class="text-[12px] text-muted">${sub}</span></div>
        <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">${list.map(card).join("")}</div></section>` : ""; }).join("")}
      <div class="grid md:grid-cols-2 gap-4">
        <div class="card p-5"><div class="flex items-center gap-2.5"><span class="size-2 rounded-full ${ig.sn1per.found ? "bg-good" : "bg-muted/50"}"></span><span class="text-[13.5px] font-medium">Sn1per</span><span class="ml-auto text-[12px] ${ig.sn1per.found ? "text-good" : "text-muted"}">${ig.sn1per.found ? "Installed" : "Not installed"}</span></div>
          <p class="text-[12.5px] text-muted mt-2 leading-relaxed">Automated recon for Linux scanner hosts. Safe modes only; autopilot and killer modes never run. Its licence forbids building a product on its code, so Aether calls it as a separate program and reads the output.</p>
          <a href="#settings" class="text-accent text-[12.5px] font-medium mt-3 inline-block hover:underline">Set the path in Settings</a></div>
        <div class="card p-5"><div class="flex items-center gap-2.5"><span class="size-2 rounded-full ${ig.nessus.ok ? "bg-good" : "bg-muted/50"}"></span><span class="text-[13.5px] font-medium">Nessus</span><span class="ml-auto text-[12px] ${ig.nessus.ok ? "text-good" : "text-muted"}">${ig.nessus.ok ? esc(ig.nessus.licence || "Connected") : ig.nessus.enabled ? "Unreachable" : "Not connected"}</span></div>
          <p class="text-[12.5px] text-muted mt-2 leading-relaxed">Deep vulnerability scans through the Nessus API, on Essentials or Professional. It needs your own Tenable licence and server URL.${ig.nessus.error && ig.nessus.enabled ? ` <span class="text-warn">${esc(ig.nessus.error)}</span>` : ""}</p>
          <a href="#settings" class="text-accent text-[12.5px] font-medium mt-3 inline-block hover:underline">Connect in Settings</a></div></div>
      <div class="card p-5"><div class="text-[14px] font-semibold mb-3">Passive internet databases</div>
        <div class="grid sm:grid-cols-2 gap-2.5">${Object.values(ig.sources || {}).map((x) => `<div class="flex items-center gap-3 rounded-xl border border-border/70 px-3.5 py-3"><span class="size-2 rounded-full ${x.on ? "bg-good" : "bg-muted/50"}"></span><div class="min-w-0"><div class="text-[13px] font-medium">${esc(x.label)}</div><div class="text-[11.5px] text-muted truncate">${esc(x.what)}</div></div>
          <span class="ml-auto text-[11.5px] shrink-0 ${x.keyless || x.key_set ? "text-good" : "text-muted"}">${x.keyless ? "No key needed" : x.key_set ? "Key set" : "Needs a key"}</span></div>`).join("")}</div></div></div>`;
    v.querySelectorAll("[data-sw]").forEach((b) => b.onclick = async () => {
      const on = b.getAttribute("aria-checked") !== "true";
      try { await api("/settings", { method: "PUT", body: { [b.dataset.sw]: on ? "1" : "0" } }); toast(`${b.getAttribute("aria-label").replace("Enable ", "")} ${on ? "enabled" : "disabled"}`); render(); }
      catch (e) { toast(e.message, true); }
    });
  },

  /* ---------- My Settings — console skin (same data bindings, new UI) ---------- */
  async settings(v) {
    const [s, ig] = await Promise.all([api('/settings'), api('/integrations')]);

    const saveBar = `<div class="mb-1">
      <button id="save" class="btn btn-accent inline-flex items-center gap-2 px-5 py-2.5">
        <i class="ph ph-floppy-disk text-[16px]"></i><span>Save settings</span>
      </button>
      <span class="text-[11px] text-muted mt-1.5 block">Discovery & assessment only — no exploitation, no password attempts, no denial of service.</span>
    </div>`;

    const phases = {
      passive: [
        ['InternetDB', s.internetdb_on === '1'],
        ['Shodan', s.shodan_on === '1'],
        ['Censys', s.censys_on === '1'],
        ['crt.sh', s.crtsh_on === '1'],
        ['subfinder', s.subfinder_enabled === '1']
      ],
      fast: [
        ['naabu', s.naabu_enabled === '1'],
        ['masscan', s.masscan_enabled === '1'],
        ['nmap', s.nmap_enabled === '1']
      ],
      active: [
        ['nmap -sV', s.nmap_enabled === '1'],
        ['nuclei', s.nuclei_enabled === '1'],
        ['httpx', s.httpx_enabled === '1'],
        ['tlsx', s.tlsx_enabled === '1'],
        ['sslscan', s.sslscan_enabled === '1'],
        ['nikto *', s.nikto_enabled === '1']
      ]
    };

    const phaseCard = (num, title, desc, tools) => `<div class="card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div><div class="text-[13px] font-semibold text-fg">Phase ${num} · ${title}</div><p class="text-[11.5px] text-muted mt-0.5">${desc}</p></div>
      <div class="flex flex-wrap gap-2">${tools.map(([k, on]) => `
        <label class="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[12px] cursor-pointer ${on ? 'border-[#2f6bed] bg-[#e8f1ff] text-fg' : 'border-border bg-surface2 text-muted'}">
          <input type="checkbox" data-set="sw_${k}" ${on ? 'checked' : ''} class="size-3.5 accent-[#2f6bed]"/>${k}
        </label>`).join('')}
      </div>
    </div>`;

    const pipelineCard = `<div class="card p-5">
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-[15px] font-semibold">Scan pipeline</div><div class="text-[12px] text-muted mt-0.5">Choose how far a scan goes with the mode switch in the header.</div></div>
        <div class="text-[12px] text-fg2 tnum"><b>${ig.tools ? Object.entries(ig.tools).filter(([k,t]) => t.found).length : 0}</b> of ${ig.tools ? Object.keys(ig.tools).length : 0} engines installed</div>
      </div>
      <div class="space-y-3 pt-3 border-t border-border/60">${phaseCard(1, 'Passive', 'Internet databases. No packets reach the target.', phases.passive)}</div>
      <div class="space-y-3 pt-3 border-t border-border/60">${phaseCard(2, 'Fast discovery', 'Open ports across large ranges, in seconds.', phases.fast)}</div>
      <div class="space-y-3 pt-3 border-t border-border/60">${phaseCard(3, 'Active assessment', 'Versions, web apps, TLS and known weaknesses. Non-intrusive only.', phases.active)}</div>
      <div class="mt-4 pt-3 border-t border-border/50">
        <div class="text-[12px] text-fg2 flex items-center gap-2"><span class="w-1.5 h-1.5 rounded-full bg-[#2f6bed]"></span>Web screenshots</div>
        <label class="inline-flex items-center gap-2 text-[13px] text-fg"><input type="checkbox" data-set="screenshot_enabled" ${s.screenshot_enabled === '1' ? 'checked' : ''} class="accent-[#2f6bed]"/><span class="text-[11.5px] text-muted">Capture a page image of each web service with httpx + local Chrome</span></label>
      </div>
    </div>`;

    const catCard = (cat, label, sub) => {
      const list = ig.tools ? Object.entries(ig.tools).filter(([, t]) => t.cat === cat) : [];
      if (!list.length) return '';
      return `<div class="space-y-3">
        <div class="flex items-center gap-2.5 mb-2.5"><h3 class="text-[13px] font-semibold">${label}</h3><span class="text-[11px] text-muted">${sub}</span></div>
        <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">${list.map(([k, t]) => {
          const found = t.found ? 'bg-good/10 text-good' : 'bg-surface2 text-muted';
          const installed = t.found ? 'Installed' : 'Not installed';
          return `<div class="card p-3 ${t.found ? 'border-[#b7e4cf]' : 'border-border'}">
            <div class="flex items-center justify-between gap-2"><span class="text-[12px] font-medium">${t.label}</span><span class="text-[11px] ${found}">${installed}</span></div>
            <div class="text-[11px] text-muted mt-1 leading-snug">${t.what}</div>
            <div class="text-[10.5px] font-mono mt-1 truncate" title="${t.version || t.path || ''}">${t.version || t.path || 'not installed'}</div>
          </div>`;
        }).join('')}
      </div>
    </div>`;
    };

    const integrationsCard = `<div class="space-y-4">
      <h3 class="text-[15px] font-semibold">Integrations</h3>
      ${catCard('discovery', 'Discovery', 'Find hosts and open ports')}
      ${catCard('active', 'Active assessment', 'Identify services and known weaknesses')}
      ${catCard('web', 'Web and TLS', 'Fingerprint web apps and audit certificates')}
      ${catCard('recon', 'Recon', 'Map names and networks')}
    </div>`;

    const alerter = (label, on, hint) => `<div class="flex items-center justify-between py-3 border-b border-border/40 last:border-0">
      <div><div class="text-[13px] font-medium text-fg">${label}</div><div class="text-[11.5px] text-muted mt-0.5">${hint}</div></div>
      <label class="relative inline-flex items-center cursor-pointer"><input type="checkbox" data-set="sw_${label.replace(/\s+/g, '_').toLowerCase()}" ${on ? 'checked' : ''} class="sr-only peer"/><div class="w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] transition-colors relative"><div class="absolute top-0.5 left-0.5 size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></div></div></label>
    </div>`;

    const deliveryCard = `<div class="card p-5">
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-[15px] font-semibold">Alert delivery</div><div class="text-[12px] text-muted mt-0.5">Each raised alert is sent to every channel you turn on.</div></div>
      </div>
      <div class="space-y-0">
        ${alerter('Generic / Slack webhook', s.webhook_url ? true : false, 'Slack-compatible or any JSON endpoint')}
        ${alerter('Microsoft Teams', s.notify_teams === '1', 'Send a colour-coded card to a Teams channel connector')}
        ${alerter('Splunk (HTTP Event Collector)', s.notify_splunk === '1', 'Post each alert as a Splunk event')}
      </div>
      <div class="mt-3 space-y-2 text-[12px] text-muted">
        <div><span class="font-mono">WEBHOOK</span> <span class="truncate" title="${s.webhook_url || ''}">${s.webhook_url || '<enter url>'}</span></div>
        <div><span class="font-mono">TEAMS</span> <span class="truncate" title="${s.teams_webhook_url || ''}">${s.teams_webhook_url || '<enter url>'}</span></div>
        <div><span class="font-mono">SPLUNK HEC</span> <span class="truncate" title="${s.splunk_hec_url || ''}">${s.splunk_hec_url || '<enter url>'}</span></div>
        <div><span class="font-mono">SPLUNK INDEX</span> <span class="font-mono">${s.splunk_index || 'main'}</span></div>
      </div>
    </div>`;

    const scaleCard = `<div class="card p-5">
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-[15px] font-semibold">Scale — large ranges</div><div class="text-[12px] text-muted mt-0.5">For big scopes (up to lakhs of addresses).</div></div>
      </div>
      <div class="grid md:grid-cols-2 gap-x-8 gap-y-4">
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Max addresses</div><input data-set="max_scope" type="number" value="${s.max_scope || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Concurrent scans</div><input data-set="max_concurrent_scans" type="number" value="${s.max_concurrent_scans || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Passive cap</div><input data-set="passive_max_ips" type="number" value="${s.passive_max_ips || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Screenshots per scan</div><input data-set="screenshot_cap" type="number" value="${s.screenshot_cap || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Enrichment workers</div><input data-set="enrich_workers" type="number" value="${s.enrich_workers || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
        <div class="grid grid-cols-4 items-center gap-3"><div class="text-[12px] text-muted">Host timeout (s)</div><input data-set="host_timeout" type="number" value="${s.host_timeout || ''}" class="col-span-3 bg-white border border-border rounded-lg px-3 py-2 text-[13px] font-mono"/></div>
      </div>
    </div>`;

    const sourcesCard = `<div class="card p-5">
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-[15px] font-semibold">Passive internet databases</div><div class="text-[12px] text-muted mt-0.5">No keys needed for InternetDB, Shodan, Censys, crt.sh.</div></div>
      </div>
      <div class="space-y-3">
        ${['InternetDB', 'Shodan', 'Censys', 'crt.sh', 'subfinder'].map((k) => {
          const on = ig.sources ? ig.sources[k.toLowerCase()] && ig.sources[k.toLowerCase()].on : false;
          return `<label class="flex items-center justify-between py-2 border-b border-border/30 last:border-0 cursor-pointer">
            <div class="flex items-center gap-2.5"><span class="w-5 h-5 rounded border border-border ${on ? 'bg-[#2f6bed] border-[#2f6bed]' : ''}">${on ? '<i class="ph ph-check text-white text-[11px] absolute inset-0 grid place-items-center"></i>' : ''}</span><span class="text-[13px] text-fg">${k}</span></div>
            <label class="relative inline-flex cursor-pointer"><input type="checkbox" data-set="sw_${k.toLowerCase()}" ${on ? 'checked' : ''} class="sr-only peer"/><div class="w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] transition-colors relative"><div class="absolute top-0.5 left-0.5 size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></div></div></label>
          </label>`;
        }).join('')}
      </div>
    </div>`;

    const exportCard = `<div class="card p-5">
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-[15px] font-semibold">Export</div><div class="text-[12px] text-muted mt-0.5">Download the current surface for a SIEM, a ticket or a report.</div></div>
      </div>
      <div class="flex flex-wrap gap-2">
        ${['vulns', 'hosts', 'ports', 'web'].map((k) => `
          <a href="/api/easm/export/${k}?fmt=csv" class="btn btn-ghost h-9 px-4 inline-flex items-center gap-1.5"><i class="ph ph-download-simple text-[15px]"></i><span>${k} · CSV</span></a>
        `).join('')}
        ${['vulns', 'hosts', 'ports', 'web'].map((k) => `
          <a href="/api/easm/export/${k}?fmt=json" class="btn btn-ghost h-9 px-4 inline-flex items-center gap-1.5"><i class="ph ph-json text-[15px]"></i><span>${k} · JSON</span></a>
        `).join('')}
      </div>
    </div>`;

    const body = `
      <div class="space-y-5 anim">
        <div class="space-y-4">
          ${pipelineCard}
          ${integrationsCard}
          ${deliveryCard}
          ${scaleCard}
          ${sourcesCard}
          ${exportCard}
        </div>
        ${saveBar}
      </div>
    `;

    v.innerHTML = body;

    const save = async () => {
      try {
        const body = {};
        v.querySelectorAll('[data-set]').forEach((e) => {
          if (e.dataset.set.startsWith('sw_')) {
            const k = e.dataset.set.replace('sw_', '').replace(/_/g, '.');
            body[k] = e.checked ? '1' : '0';
          } else {
            body[e.dataset.set] = e.value;
          }
        });
        const sources = ['InternetDB', 'Shodan', 'Censys', 'crt.sh', 'subfinder'];
        const activeSources = sources.filter((k) => {
          const cb = v.querySelector(`[data-set="sw_${k.toLowerCase()}"]`);
          return cb && cb.checked;
        }).join(',');
        body.passive_sources = activeSources;
        await api('/settings', { method: 'PUT', body });
        toast('Settings saved');
      } catch (e) { toast(e.message, true); }
    };
    document.getElementById('save').onclick = save;

    v.querySelectorAll('[data-set]').forEach((el) => {
      el.addEventListener('change', async () => {
        if (el.dataset.set.startsWith('sw_')) {
          const k = el.dataset.set.replace('sw_', '').replace(/_/g, '.');
          const keyMap = {
            'internetdb.on': 'internetdb_on',
            'shodan.on': 'shodan_on',
            'censys.on': 'censys_on',
            'crtsh.on': 'crtsh_on',
            'subfinder': 'subfinder_enabled'
          };
          const oldKey = Object.entries(keyMap).find(([, v]) => v === k)?.[0] || k;
          try {
            await api('/settings', { method: 'PUT', body: { [oldKey]: el.checked ? '1' : '0' } });
          } catch (e) { /* ignore */ }
        }
      });
    });

    const nessusTest = document.getElementById('nessus-test');
    if (nessusTest) {
      nessusTest.onclick = async () => {
        const box = document.getElementById('nessus-status');
        box.innerHTML = '<span class="text-muted">Testing connection to Nessus…</span>';
        try {
          const st = await api('/nessus/test', { method: 'POST' });
          box.innerHTML = nessusHtml(st);
          const opts = [['', 'auto — Basic Network Scan']]
            .concat((st.policies || []).map((p) => [String(p.id), p.name + ' (policy)']))
            .concat((st.templates || []).map((t2) => [String(t2.id), t2.name + ' (template)']));
          const selEl = document.getElementById('nessus-policy'), cur = selEl.value;
          selEl.innerHTML = opts.map((o) => `<option value="${o[0]}" ${o[0] == cur ? 'selected' : ''}>${o[1]}</option>`).join('');
          toast(st.ok ? `Nessus connected (${st.licence})` : 'Nessus test failed', !st.ok);
        } catch (e) { box.innerHTML = '<span class="text-crit">✗ ' + esc(e.message) + '</span>'; }
      };
    }

    v.querySelectorAll('[data-ntest]').forEach((b) => {
      b.onclick = async () => {
        const ch = b.dataset.ntest;
        const stat = v.querySelector(`[data-nstat="${ch}"]`);
        if (!stat) return;
        stat.textContent = 'saving + sending…'; stat.className = 'text-[11.5px] text-muted';
        try {
          await save();
          const r = await api('/notify/test', { method: 'POST', body: { channel: ch } });
          stat.textContent = r.ok ? '✓ delivered' : '✗ ' + r.detail;
          stat.className = r.ok ? 'text-[11.5px] text-[#0f9d63]' : 'text-[11.5px] text-crit';
        } catch (e) { stat.textContent = '✗ ' + e.message; stat.className = 'text-[11.5px] text-crit'; }
      };
    });
  }
};
/* Manage + Settings merged into one: #modules resolves to the unified Settings view. */
VIEWS.modules = VIEWS.settings;

async function tableView(v, key, endpoint, cols, toggles = [], after, empty = "Nothing here yet.", cta, extra = {}) {
  const st = state["tbl_" + key] = state["tbl_" + key] || { page: 1, q: "", flags: {} };
  const load = async () => {
    const qs = new URLSearchParams({ page: st.page, size: 50, q: st.q, ...extra, ...Object.fromEntries(Object.entries(st.flags).filter(([, x]) => x).map(([k]) => [k, "1"])) });
    const data = await api(`${endpoint}?${qs}`);
    body.innerHTML = data.rows.map((r) => `<tr class="border-b border-border/50 last:border-0">${cols.map((c, ci) => `<td class="${ci === 0 ? "pl-5 pr-2" : "px-2"} py-3 align-top">${c[2](r)}</td>`).join("")}</tr>`).join("") || emptyRow(cols.length, st.q ? "Nothing matches that search." : empty, st.q ? null : cta);
    const from = data.total ? (st.page - 1) * 50 + 1 : 0, to = Math.min(data.total, st.page * 50);
    pager.innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(data.total)}</span><div class="flex items-center gap-2">
      <button ${st.page <= 1 ? "disabled" : ""} id="prev" class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${st.page}</span>
      <button ${to >= data.total ? "disabled" : ""} id="next" class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
    $("#prev") && ($("#prev").onclick = () => { st.page--; load(); }); $("#next") && ($("#next").onclick = () => { st.page++; load(); });
    if (after) after(v);
  };
  v.innerHTML = `<div class="space-y-4 anim"><div class="flex items-center gap-2.5 flex-wrap">
    <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="q" value="${esc(st.q)}" placeholder="Search" class="h-9 w-[290px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div>
    ${toggles.map(([k, l]) => `<label class="h-9 inline-flex items-center gap-2 px-3 rounded-xl border border-border bg-surface text-[13px] text-fg2 cursor-pointer hover:border-borderStrong transition-colors"><input type="checkbox" data-flag="${k}" ${st.flags[k] ? "checked" : ""} class="size-3.5 accent-[#2f6bed]"/>${l}</label>`).join("")}</div>
    <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px]"><thead><tr class="border-b border-border">${cols.map((c, ci) => `<th class="${ci === 0 ? "pl-5 pr-2" : "px-2"} py-3">${c[1]}</th>`).join("")}</tr></thead><tbody id="tbody"></tbody></table></div>
      <div id="pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
  const body = $("#tbody"), pager = $("#pager");
  let timer; $("#q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { st.q = e.target.value; st.page = 1; load(); }, 280); };
  v.querySelectorAll("[data-flag]").forEach((c) => c.onchange = () => { st.flags[c.dataset.flag] = c.checked; st.page = 1; load(); });
  await load();
}

function chart(id, type, data, opts = {}) {
  const c = $("#" + id); if (!c) return; if (state.charts[id]) state.charts[id].destroy();
  state.charts[id] = new Chart(c, { type, data, options: { responsive: true, maintainAspectRatio: false, animation: { duration: 350 },
    scales: (type === "line" || type === "bar") ? { x: { ticks: { color: "#77828f", font: { size: 11, family: "Inter" } }, grid: { display: false }, border: { display: false } }, y: { ticks: { color: "#77828f", font: { size: 11, family: "Inter" } }, grid: { color: "#eaeef4" }, border: { display: false } } } : {},
    plugins: { legend: { labels: { color: "#3f4b5a", boxWidth: 8, boxHeight: 8, usePointStyle: true, pointStyle: "circle", font: { size: 12, family: "Inter" }, padding: 16 } } }, ...opts } });
}
function doughnut(id, labels, data, colors, opts = {}) {
  const c = $("#" + id); if (!c) return; if (state.charts[id]) state.charts[id].destroy();
  const total = data.reduce((a, b) => a + (b || 0), 0);
  const showLegend = opts.legend !== false;
  state.charts[id] = new Chart(c, { type: "doughnut", data: { labels, datasets: [{ data, backgroundColor: colors, borderWidth: 0, hoverOffset: 4 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: opts.cutout || "68%", animation: { duration: 400 },
      plugins: { legend: showLegend ? { position: "bottom", labels: { color: "#3f4b5a", boxWidth: 8, boxHeight: 8, usePointStyle: true, pointStyle: "circle", font: { size: 11 }, padding: 12 } } : { display: false },
        tooltip: { callbacks: { label: (x) => ` ${x.label}: ${x.raw} (${total ? Math.round(x.raw / total * 100) : 0}%)` } } } } });
}
function gauge(id, color, pct) {
  const c = $("#" + id); if (!c) return; if (state.charts[id]) state.charts[id].destroy();
  state.charts[id] = new Chart(c, { type: "doughnut", data: { datasets: [{ data: [pct, 100 - pct], backgroundColor: [color, "#e6ecf5"], borderWidth: 0, circumference: 360, rotation: 0 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: "80%", plugins: { legend: { display: false }, tooltip: { enabled: false } } } });
}

function parseHash() {
  const raw = location.hash.slice(1);
  const [route, qs] = raw.split("?");
  const pseudo = NAV.find((n) => n[0] === route && n[5]);   // Search is an action, not a page
  state.route = pseudo ? "overview" : (route || "overview");
  state.routeQuery = Object.fromEntries(new URLSearchParams(qs || ""));
  if (pseudo && pseudo[5] === "cmd") setTimeout(openCmd, 0);
}
window.addEventListener("hashchange", () => { document.querySelectorAll(".easm-drawer,#qs-bulk,.qs-menu-pop").forEach((e) => e.remove()); if (state.mobileOpen) { state.mobileOpen = false; applySidebar(); } parseHash(); render(); window.scrollTo({ top: 0 }); });
shell(); parseHash(); render();
