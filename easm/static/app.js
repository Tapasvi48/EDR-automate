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

/* --------------------------------------------------------------- evidence provenance
   An active engine touched the target and measured the answer; a passive database only claims it.
   Mirrors easm/evidence.py — same tokens, same classes. [label, monogram, colour, class] */
const ENGINE = {
  nmap: ["Nmap", "NM", "#3d6fe0", "active"], masscan: ["Masscan", "MS", "#0f9d8f", "active"], naabu: ["Naabu", "NB", "#7b5ce0", "active"],
  discovery: ["Port discovery", "PD", "#5b6b7f", "active"], active: ["Active scan", "AC", "#2b4bf2", "active"],
  httpx: ["httpx", "HX", "#1f8f5f", "active"], tlsx: ["tlsx", "TX", "#178a66", "active"], sslscan: ["sslscan", "SL", "#0f8fa8", "active"],
  testssl: ["testssl.sh", "TS", "#0b7fa0", "active"], nuclei: ["Nuclei", "NU", "#8b3ff0", "active"], nikto: ["Nikto", "NK", "#d1495b", "active"],
  nessus: ["Tenable Nessus", "TN", "#1f7a3f", "active"], openvas: ["OpenVAS", "OV", "#2f8f5b", "active"], greenbone: ["Greenbone", "GB", "#2f8f5b", "active"],
  osp: ["OpenVAS", "OV", "#2f8f5b", "active"], sn1per: ["Sn1per", "S1", "#9b4fd8", "active"], katana: ["Katana", "KA", "#3aa15d", "active"],
  gau: ["gau (URL archives)", "GA", "#4b9e6b", "passive"], whatweb: ["WhatWeb", "WW", "#12a09a", "active"], wafw00f: ["wafw00f", "W0", "#d1477e", "active"],
  cdncheck: ["cdn-check", "CC", "#0f9ec9", "active"], telecom: ["Telecom classifier", "TC", "#5a67d8", "active"],
  shodan: ["Shodan", "SH", "#e0a33a", "passive"], censys: ["Censys", "CE", "#2aa7d8", "passive"], internetdb: ["Shodan InternetDB", "ID", "#d98a2b", "passive"],
  crtsh: ["crt.sh", "CT", "#6b7280", "passive"], "crt.sh": ["crt.sh", "CT", "#6b7280", "passive"], alienvault: ["AlienVault OTX", "OT", "#e2683c", "passive"],
  otx: ["AlienVault OTX", "OT", "#e2683c", "passive"], virustotal: ["VirusTotal", "VT", "#f08a24", "passive"], urlscan: ["urlscan.io", "US", "#3f6fd8", "passive"],
  securitytrails: ["SecurityTrails", "ST", "#4f7bd8", "passive"], chaos: ["Chaos", "CH", "#7a5ad0", "passive"], subfinder: ["Subfinder", "SF", "#8b3ff0", "passive"],
  amass: ["Amass", "AM", "#6a7a8f", "passive"], passive: ["Passive intel", "PI", "#6b7280", "passive"], anubis: ["Anubis", "AN", "#7c8aa0", "passive"],
  certspotter: ["CertSpotter", "CS", "#6b7280", "passive"], hackertarget: ["HackerTarget", "HT", "#8a94a4", "passive"], wayback: ["Wayback", "WB", "#8a94a4", "passive"],
  rapiddns: ["RapidDNS", "RD", "#8a94a4", "passive"],
  riddler: ["Riddler", "RI", "#8a94a4", "passive"], threatcrowd: ["ThreatCrowd", "TC", "#8a94a4", "passive"], dnsdumpster: ["DNSDumpster", "DD", "#8a94a4", "passive"],
  simulated: ["Demo data", "DE", "#a3aab5", "unverified"], simulator: ["Demo data", "DE", "#a3aab5", "unverified"],
  demo: ["Demo data", "DE", "#a3aab5", "unverified"],
  scanner: ["Unattributed", "??", "#a3aab5", "unverified"], unknown: ["Unattributed", "??", "#a3aab5", "unverified"],
};
const engTokens = (s) => String(s || "").split(/[+,]/).map((x) => x.trim().toLowerCase()).filter(Boolean);
/* a token can carry its transport ("nmap-udp"); the engine is the part before the dash, so a UDP port we scanned
   ourselves does not render as an unknown grey chip. Mirrors evidence.classify(). */
const engMeta = (t) => ENGINE[t] || ENGINE[String(t || "").split("-")[0]] || [t, String(t || "??").slice(0, 2).toUpperCase(), "#a3aab5", "unverified"];
const engClass = (s) => { const t = engTokens(s);
  return t.some((x) => engMeta(x)[3] === "active") ? "active" : t.some((x) => engMeta(x)[3] === "passive") ? "passive" : "unverified"; };

/* one engine drawn as its monogram tile — hover/tooltip carries the real name */
const evClassLabel = (c) => ({ active: "confirmed by an active scan", passive: "passive intelligence · unconfirmed", unverified: "no engine recorded" }[c] || c);
const engTile = (t, withLabel) => { const [label, mono, color] = engMeta(t);
  return `<span class="inline-flex items-center gap-1.5 min-w-0" title="${esc(label)} · ${evClassLabel(engMeta(t)[3])}">
    <span class="size-[18px] shrink-0 rounded-[5px] grid place-items-center text-white font-semibold text-[9.5px] leading-none tracking-tight" style="background:${color}">${esc(mono)}</span>
    ${withLabel ? `<span class="truncate text-[11.5px] text-fg2">${esc(label)}</span>` : ""}</span>`; };
const EV_TONE = { active: ["text-good", "border-good/30", "bg-good/8", "check-circle", "Measured"],
  passive: ["text-info", "border-info/30", "bg-info/8", "binoculars", "Passive intel"],
  unverified: ["text-muted", "border-border", "bg-surface2", "question", "Unverified"] };
/* the evidence pill: what class of proof backs this record */
const evPill = (r, long) => { const c = r.evidence || engClass(r.source); const m = EV_TONE[c] || EV_TONE.unverified;
  return `<span class="inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10.5px] font-medium leading-none ${m[0]} ${m[1]} ${m[2]}" title="${esc(evClassLabel(c))}">${ph(m[3], "text-[11px]")} ${long ? esc(m[4]) : esc(c === "active" ? "Measured" : c === "passive" ? "Passive" : "Unverified")}</span>`; };
/* every engine that saw this record, as logo tiles (labels only where the row has room) */
const srcTiles = (source, withLabel) => engTokens(source).map((t) => engTile(t, withLabel)).join(`<span class="text-border">·</span>`) || `<span class="text-[11.5px] text-muted">—</span>`;
/* the evidence filter every inventory table offers: measured by us, or only claimed about us */
const EV_SEG = { param: "evidence", label: "Evidence", options: [["", "All evidence"], ["active", "Measured"], ["passive", "Passive intel"]] };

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

/* Toasts stack in one column instead of piling on the same pixel, wrap instead of running off the edge of the
   screen, and stay up long enough to be read — a 3-second limit made a long "Test all" result impossible to finish
   reading. Hovering holds a toast in place; clicking it dismisses it. */
const TOAST_MS_PER_CHAR = 22, TOAST_MIN_MS = 4000, TOAST_MAX_MS = 14000;
let _toastHost = null;
function toastHost() {
  if (_toastHost && document.body.contains(_toastHost)) return _toastHost;
  _toastHost = el(`<div id="toasts" class="fixed bottom-5 right-5 z-[99] flex flex-col items-end gap-2 pointer-events-none"></div>`);
  document.body.appendChild(_toastHost);
  return _toastHost;
}
function toast(msg, bad, detail) {
  const text = String(msg ?? "");
  // A detail block is the part that takes time to read, so it counts towards how long the toast stays.
  const ms = Math.min(TOAST_MAX_MS, Math.max(TOAST_MIN_MS, (text.length + String(detail || "").length * 0.6) * TOAST_MS_PER_CHAR));
  const t = el(`<div role="status" class="toast card pointer-events-auto max-w-[min(460px,calc(100vw-2.5rem))] px-3.5 py-2.5 text-[13px] shadow-lg">
    <div class="flex items-start gap-2">
      ${ph(bad ? "warning-circle" : "check-circle", (bad ? "text-crit" : "text-good") + " text-[16px] shrink-0 mt-0.5")}
      <div class="min-w-0 flex-1 break-words leading-snug text-fg">${esc(text)}</div>
      <button class="shrink-0 text-muted hover:text-fg grid place-items-center size-5 -mr-0.5" title="Dismiss">${ph("x", "text-[13px]")}</button>
    </div>
    ${detail ? `<div class="mt-1.5 pt-1.5 border-t border-border/60 text-[12px] text-fg2 max-h-[9.5rem] overflow-y-auto whitespace-pre-line break-words leading-relaxed">${esc(detail)}</div>` : ""}
  </div>`);
  const host = toastHost();
  host.appendChild(t);
  while (host.children.length > 5) host.firstChild.remove();   // a runaway loop must not bury the screen
  let left = ms, started = 0, timer = null;
  const kill = () => { clearTimeout(timer); timer = null; t.classList.add("toast-out"); setTimeout(() => t.remove(), 180); };
  const arm = () => { started = Date.now(); clearTimeout(timer); timer = setTimeout(kill, left); };
  const hold = () => { if (timer) { left -= Date.now() - started; clearTimeout(timer); timer = null; } };
  t.onmouseenter = hold; t.onmouseleave = arm;
  t.querySelector("button").onclick = () => { hold(); kill(); };
  arm();
  return t;
}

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
  ["overview", "Overview", "", "compass", "Your attack surface at a glance — the ASM overview."],
  ["dashboards", "Dashboards", "", "chart-pie-left", "External attack-surface insights — summary, vulnerabilities, risky services, applications."],
  ["dashboard", "Scan Console", "", "radar", "Dashboard 2 — every scan task: active, processing, scheduled, recurring, failed and completed."],
  ["attacksurface", "External Attack Surface", "", "globe-hemisphere-west", "Add seeds and explore the external surface — domains, IPs, ports, apps and more."],
  ["assets", "Assets", "Inventory", "monitor", "Every asset with its owner and running services."],
  ["qips", "IP Addresses", "Inventory", "wifi-high", "Every external IP address — the unified query view."],
  ["qservices", "Network Services", "Inventory", "plugs-connected", "Every service endpoint exposed on the surface."],
  ["domains", "Domains", "Inventory", "globe-hemisphere-west", "Domains and subdomains across seeds and discoveries."],
  ["certificates", "Certificates", "Inventory", "certificate", "SSL certificates observed on external hosts."],
  ["screenshots", "Screenshots", "Inventory", "camera", "Captured page screenshots of every web service on the surface."],
  ["identities", "Identities", "Inventory", "users-three", "E-mail identities from OSINT recon and accounts from imported breach data — no directory source."],
  ["vulns", "Vulnerabilities", "Risk", "warning", "Findings from passive and active scans, ranked by risk."],
  ["takeover", "Takeover Risk", "Risk", "link-break", "Dangling sub-domains that point at claimable third-party services."],
  ["events", "Events", "Risk", "eye", "Alerts and deviations in one stream — open and closed."],
  ["workspace", "Query Builder", "Queries & Automation", "terminal-window", "Build a query across every asset type."],
  ["savedqueries", "Saved Queries", "Queries & Automation", "bookmark-simple", "Query definitions your team has reused."],
  ["referencelists", "Reference Lists", "Queries & Automation", "list-bullets", "Curated value lists that queries can match against."],
  ["workflows", "Workflows", "Queries & Automation", "flow-arrow", "Automations that act on query results."],
  ["importfeeds", "Import Feeds", "Administration", "download-simple", "Scheduled imports that enrich the surface."],
  ["connectors", "Connectors", "Administration", "plug", "Scan engines, data sources and alert delivery."],
  ["settings", "Settings", "Administration", "gear-six", "Scan pipeline depth, throughput limits and deviation alerts."],
  ["ai", "AI Center", "FireCompass", "sparkle", "ML risk scoring, prioritisation and anomaly signal for the whole surface."],
  ["vector", "Vector Command", "FireCompass", "brain", "Continuous validation of reachable attack paths."],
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
const state = { route: "dashboard", scan: null, charts: {}, mode: "full", collapsed: store.get("aether.collapsed", false), navCollapsed: new Set(store.get("aether.navCollapsed", [])), hideScanInd: store.get("aether.hideScanInd", false) };
// Brand mark: a radar sweeping concentric rings (the external surface) with one orange "detected asset" blip —
// brand-blue with a single accent, scales crisply at 24–32px. `s` sizes the square in px.
const AETHER_LOGO = (s = 28) => `<svg width="${s}" height="${s}" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" class="shrink-0" aria-hidden="true">
  <defs><linearGradient id="aeg" x1="2" y1="2" x2="30" y2="30" gradientUnits="userSpaceOnUse"><stop stop-color="#3b63f2"/><stop offset="1" stop-color="#1a37c0"/></linearGradient></defs>
  <rect width="32" height="32" rx="9" fill="url(#aeg)"/>
  <circle cx="16" cy="16" r="9.2" stroke="#fff" stroke-opacity=".85" stroke-width="1.5"/>
  <circle cx="16" cy="16" r="5.3" stroke="#fff" stroke-opacity=".45" stroke-width="1.3"/>
  <path d="M16 16 L16 6.8 A9.2 9.2 0 0 1 24.1 11.5 Z" fill="#fff" fill-opacity=".8"/>
  <circle cx="16" cy="16" r="1.7" fill="#fff"/>
  <circle cx="22.6" cy="9.4" r="1.9" fill="#ff7a45"/>
</svg>`;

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
      <a href="#overview" class="flex items-center gap-2.5 shrink-0" aria-label="Aether home">${AETHER_LOGO(28)}<span class="brandword">AETHER<span class="bw-dot">·</span>ASM</span></a>
      <div class="flex-1 min-w-0"></div>
      <div class="flex items-center gap-2 shrink-0">
        <button id="open-cmd" class="hidden lg:flex items-center gap-2 h-9 w-[240px] xl:w-[300px] rounded-lg bg-surface2 hover:bg-elevated border border-border px-3 text-left text-[13px] text-muted transition-colors">${ph("magnifying-glass", "text-[15px] text-muted")}<span class="flex-1 truncate">Search hosts, IPs, CVEs…</span><span class="kbd">⌘K</span></button>
        <button id="rescan-btn" class="btn size-9 grid place-items-center text-fg2 bg-surface2 hover:bg-elevated" title="Accept the current state as the new baseline" aria-label="Accept baseline">${ph("seal-check", "text-[16px]")}</button>
        <a href="#alerts" id="bell" class="btn size-9 grid place-items-center relative text-fg2 bg-surface2 hover:bg-elevated" title="Alerts" aria-label="Alerts">${ph("bell", "text-[16px]")}<span id="bell-dot" class="hidden absolute top-1.5 right-1.5 size-2 rounded-full bg-[#ff5f7e]"></span></a>
        <a href="#dashboard" id="scan-ind" class="hidden items-center gap-2 h-9 pl-3 pr-1 rounded-lg bg-[#eef3fb] border border-[#d5e2f8] text-[12.5px] text-fg2 hover:border-borderStrong transition-colors" title="A scan is running — open the scan console">${ph("circle-notch", "spin text-accent text-[14px]")}<span id="scan-ind-txt" class="max-w-[170px] truncate">Scanning…</span><span class="w-14 h-1 rounded-full bg-[#d7e3f7] overflow-hidden shrink-0"><span id="scan-ind-bar" class="block h-full bg-accent rounded-full transition-[width] duration-700" style="width:3%"></span></span><button id="scan-ind-hide" class="size-7 grid place-items-center rounded-md text-muted hover:text-fg hover:bg-white/70" title="Hide the scan indicator" aria-label="Hide scan indicator">${ph("x", "text-[12px]")}</button></a>
        <button id="scan-ind-mini" class="hidden size-9 grid place-items-center relative text-fg2 bg-surface2 hover:bg-elevated" title="Scan running — click to show the indicator" aria-label="Show scan indicator">${ph("circle-notch", "spin text-accent text-[16px]")}<span class="absolute top-1.5 right-1.5 size-2 rounded-full bg-accent"></span></button>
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
    { slug: "b:fc", label: "Labs · Experimental", dot: "#2f6bed", kids: [] },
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
  let navHtml = `<div class="px-3 pt-4 pb-1"><div class="text-[17px] font-bold text-[#17181c] leading-tight">Attack Surface</div><div class="text-[12px] italic text-muted mt-0.5">Aether ASM</div></div>`
    + bands.map(renderBand).join("");  // left-panel Search removed — the top-bar search (⌘K) covers it
  const side = el(`<aside id="side" class="sticky top-[56px] shrink-0 bg-white border-r border-[#e4e6eb] flex flex-col z-40 transition-[width,transform] duration-200" style="width:230px;height:calc(100dvh - 96px)">
      <nav class="flex-1 px-3 py-2 overflow-y-auto">${navHtml}</nav>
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
  rowEl.append(side, main);
  $("#app").append(top, rowEl, backdrop, footer);
  backdrop.onclick = () => { state.mobileOpen = false; applySidebar(); };
  $("#menu").onclick = () => { state.mobileOpen = !state.mobileOpen; applySidebar(); };
  $("#collapse").onclick = () => { state.collapsed = !state.collapsed; store.set("aether.collapsed", state.collapsed); applySidebar(); };
  side.addEventListener("click", (e) => { const h = e.target.closest("[data-ntoggle]"); if (h) { e.preventDefault(); toggleNavSection(h.dataset.ntoggle); } });
  side.addEventListener("keydown", (e) => { if (e.key !== "Enter" && e.key !== " ") return; const h = e.target.closest("[data-ntoggle]"); if (h) { e.preventDefault(); toggleNavSection(h.dataset.ntoggle); } });
  $("#open-cmd").onclick = openCmd;
  document.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmd(); } });
  $("#rescan-btn").onclick = async () => { if (confirm("Accept the current state as the new baseline? Future scans will alert only on changes from here.")) { await api("/baseline/accept", { method: "POST" }); toast("Baseline updated"); render(); } };
  $("#scan-ind-hide").onclick = (e) => { e.preventDefault(); e.stopPropagation(); state.hideScanInd = true; store.set("aether.hideScanInd", true); renderProgress(state.scan || {}); toast("Scan indicator hidden — click the pulsing icon in the top bar to show it again"); };
  $("#scan-ind-mini").onclick = () => { state.hideScanInd = false; store.set("aether.hideScanInd", false); renderProgress(state.scan || {}); };
  document.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]");
    if (act) { e.preventDefault(); if (act.dataset.act === "cmd") openCmd(); else toast("The previous portal is not available in this build."); return; }
    const a = e.target.closest("[data-host]"); if (a) { e.preventDefault(); closeCmd(); openHost(a.dataset.host); }
  });
  applySidebar();
  pollStatus();
}
function drawModes() {
  const box = $("#mode-menu"); if (!box) return;
  box.innerHTML = `<div class="px-2.5 pt-1.5 pb-1 text-[11px] font-semibold uppercase tracking-wide text-muted">Scan depth</div>`
    + MODES.map(([k, l, tip]) => `<button data-mode="${k}" class="w-full text-left rounded-lg px-2.5 py-2 flex items-start gap-2.5 transition-colors ${state.mode === k ? "bg-surface2" : "hover:bg-surface2"}">
        <span class="mt-0.5 ${state.mode === k ? "text-accent" : "text-transparent"}">${ph("check", "text-[14px]")}</span>
        <span class="min-w-0"><span class="block text-[13px] font-medium text-fg">${l}</span><span class="block text-[11.5px] text-muted leading-snug">${tip}</span></span></button>`).join("");
  box.insertAdjacentHTML("beforeend", `<div class="mt-1 pt-1.5 border-t border-border px-2.5 py-1.5">
      <a href="#connectors" data-nessus-link class="flex items-center gap-2 text-[12.5px] text-fg2 hover:text-accent"><span class="text-accent">${ph("shield-check", "text-[14px]")}</span><span>Deep vulnerability scan — ${state.nessusOn ? "Nessus connected" : "connect Nessus"}</span></a></div>`);
  box.querySelectorAll("[data-mode]").forEach((b) => b.onclick = () => { state.mode = b.dataset.mode; box.classList.add("hidden"); drawModes(); toast(`Scan depth: ${b.dataset.mode}`); });
  box.querySelector("[data-nessus-link]").onclick = () => box.classList.add("hidden");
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
      const sub = $("#ws-sub"); if (sub) sub.textContent = `${fmt(ov.targets.n || 0)} seed${(ov.targets.n || 0) === 1 ? "" : "s"} · ${fmt(ov.hosts_up)} live`;
      setBadge("alerts", ov.alerts_open, "crit"); setBadge("vulns", (ov.vulns.critical || 0) + (ov.vulns.high || 0), "serious");
      $("#bell-dot")?.classList.toggle("hidden", !ov.alerts_open);
      const meta = $("#page-meta"); if (meta && ov.last_scan) meta.innerHTML = `<span class="inline-flex items-center gap-1.5">${ph("clock-counter-clockwise", "text-[14px]")}Last scan ${rel(ov.last_scan.started_at)}</span>`;
    }
    // live propagation: while a scan runs, inventory results land in the DB continuously. Auto-re-rendering the
    // whole table every few seconds flickered and reset scroll/selection, so instead we show an unobtrusive pill
    // with the live counts and let the reader refresh on demand — no teardown of the table they are reading.
    liveRefreshPill(state.scan?.running && LIVE_ROUTES.has(state.route) && VIEWS[state.route], ov);
    // Patch seed-row spinners in place (no re-render → no flicker on the Seeds tab).
    const seedRunEls = document.querySelectorAll("[data-seedrun]");
    if (seedRunEls.length) {
      const live = {}; (state.scan?.jobs || []).filter((j) => j.running && j.target_id).forEach((j) => { live[+j.target_id] = j; });
      seedRunEls.forEach((elm) => { const j = live[+elm.dataset.seedrun]; const next = j ? seedRunHtml(j) : ""; if (elm.innerHTML !== next) elm.innerHTML = next; });
    }
  } catch (e) {}
  setTimeout(pollStatus, state.scan?.running ? 1200 : 6000);
}
function seedRunHtml(job) { return `<span class="inline-flex items-center gap-1 text-[11px] text-accent ml-2 align-middle">${ph("circle-notch", "spin text-[11px]")}${esc((job.phase || "scanning").split(" · ")[0])}</span>`; }
/* Live-results pill: a fixed, dismissible chip shown during a scan on an inventory view. It updates its counts
   in place every poll (no view re-render → no flicker). Clicking it refreshes the current view once, on demand. */
function liveRefreshPill(show, ov) {
  let pill = document.getElementById("live-pill");
  if (!show) { pill?.remove(); return; }
  const n = ov ? `${fmt(ov.hosts_up || 0)} hosts · ${fmt(ov.open_ports || 0)} ports · ${fmt(ov.vulns?.total || 0)} findings` : "updating…";
  if (!pill) {
    pill = el(`<button id="live-pill" class="fixed bottom-5 left-1/2 -translate-x-1/2 z-[55] inline-flex items-center gap-2.5 h-10 pl-3.5 pr-2 rounded-full bg-[#17181c] text-white shadow-lg text-[12.5px] hover:bg-black transition-colors" title="New scan results are available — click to refresh this view">
      ${ph("circle-notch", "spin text-accent text-[14px]")}<span>Scan running · <b id="live-pill-n" class="tnum font-medium"></b></span>
      <span class="inline-flex items-center gap-1 h-7 px-2.5 rounded-full bg-white/15 font-medium">${ph("arrows-clockwise", "text-[13px]")}Refresh</span></button>`);
    pill.onclick = () => { if (VIEWS[state.route]) render(); };
    document.body.appendChild(pill);
  }
  const nb = document.getElementById("live-pill-n"); if (nb) nb.textContent = n;
}
// Inventory routes worth auto-refreshing during a live scan (results land incrementally in these tables).
// NOTE: "attacksurface" is intentionally excluded — its Seeds tab holds inputs/selection and a full re-render
// every few seconds flickers. Seed-row spinners are patched in place by pollStatus instead (no re-render).
const LIVE_ROUTES = new Set(["assets", "domains", "hosts", "ports", "web", "vulns", "changes", "map"]);
function setBadge(id, n, tone) { const b = document.querySelector(`[data-badge="${id}"]`); const col = tone === "crit" ? "background:rgba(220,38,38,.12);color:#dc2626" : "background:rgba(234,88,12,.12);color:#ea580c"; if (b) b.innerHTML = n > 0 ? `<span class="rounded-full px-1.5 py-0.5 text-[10.5px] font-medium tnum" style="${col}">${n > 99 ? "99+" : n}</span>` : ""; }
function renderProgress(s) {
  const jobs = (s.jobs || []).filter((j) => j.running);
  const ind = $("#scan-ind"), mini = $("#scan-ind-mini");
  if (ind) {
    const show = jobs.length > 0 && !state.hideScanInd;
    ind.classList.toggle("hidden", !show);
    ind.classList.toggle("flex", show);
    if (mini) { mini.classList.toggle("hidden", !(jobs.length > 0 && state.hideScanInd)); mini.classList.toggle("grid", jobs.length > 0 && state.hideScanInd); }
    if (show) {
      const avg = jobs.reduce((a, j) => a + (j.overall || 0), 0) / jobs.length, pct = Math.max(3, Math.round(avg * 100));
      const eta = jobs.length === 1 ? jobs[0].eta : Math.max(0, ...jobs.map((j) => j.eta || 0));
      $("#scan-ind-txt").textContent = jobs.length === 1 ? `${jobs[0].target || "Scan"} · ${pct}%` : `${jobs.length} scans · ${pct}%`;
      $("#scan-ind-bar").style.width = pct + "%";
      ind.title = (jobs.length === 1 ? `${jobs[0].phase || "scanning"} · ${jobs[0].target || ""}` : `${jobs.length} scans running`)
        + (eta ? ` · ~${fmtDur(eta)} left` : "") + " — click to open the scan console";
    }
  }
  if (!jobs.length && state._wasRunning && Date.now() - (state._navAt || 0) > 2000 && VIEWS[state.route]) render();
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
      <span class="inline-flex items-center gap-2 text-[14px] font-semibold">${ph("crosshair", "spin text-accent text-[18px]")}<span data-f="title"></span></span>
      <span data-f="phase" class="text-[12px] text-muted"></span>
      <div class="ml-auto flex items-center gap-4 text-[12px]">
        <span class="text-fg2">Elapsed <b data-f="elapsed" class="tnum text-fg"></b></span>
        <span class="text-fg2">Est. remaining <b data-f="eta" class="tnum text-accent"></b></span>
        <button data-cancel-job="${job.job_id}" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-crit/30 text-crit text-[12px] font-medium hover:bg-crit/10 transition-colors">${ph("x-circle", "text-[14px]")}Cancel</button></div></div>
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
    if (!panel) {
      panel = jobShell(job); container.appendChild(panel);
      const cb = panel.querySelector("[data-cancel-job]");
      if (cb) cb.onclick = async () => { cb.disabled = true; cb.innerHTML = `${ph("circle-notch", "spin text-[14px]")}Cancelling…`; try { const r = await api(`/scan/${cb.dataset.cancelJob}/cancel`, { method: "POST" }); toast(r.message || "Cancellation requested"); pollStatus(); } catch (e) { toast(e.message, true); cb.disabled = false; cb.innerHTML = `${ph("x-circle", "text-[14px]")}Cancel`; } };
    }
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
    if (document.querySelector(".evdrawer")) return;   // an event drawer is on top of the asset page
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
    const TABS = [["overview", "Overview"], ["ports", "Ports & services"], ["web", "Web apps"], ["vulns", "Vulnerabilities"], ["changes", "Changes"], ["triage", "Triage & remarks"]];
    // Start every newly opened asset at its overview so the port inventory and source provenance
    // are immediately visible; the findings tab remains one click away.
    state.assetTab = "overview";
    state.assetSev = state.assetSev || "";
    // Every identity fact carries the system that produced it. The backend classifies the authority
    // (registry / measured / claimed / operator) so the UI can say whether we saw it or take it on trust.
    const ID_TONE = {
      registry: ["text-info", "book-open"],
      measured: ["text-good", "radar"],
      claimed: ["text-warn", "binoculars"],
      operator: ["text-muted", "user-focus"],
      observed: ["text-muted", "clock"],
    };
    const idn = [...(h.identity || []),
      { label: "First seen", value: dshort(h.first_seen), source: "Aether discovery log", kind: "observed" },
      { label: "Last seen", value: rel(h.last_seen), source: "Aether discovery log", kind: "observed" },
      { label: "Open ports", value: String(openPorts.length), source: openPorts.some((p) => (p.evidence || engClass(p.source)) === "active") ? "Counted by an active engine" : "Passive intelligence, not counted by us", kind: openPorts.some((p) => (p.evidence || engClass(p.source)) === "active") ? "measured" : "claimed" },
      { label: "Nessus scan", value: String(h.nessus_status || "unknown").replaceAll("_", " "), source: h.nessus_last_scan?.started_at ? `Authenticated vulnerability scan, ${rel(h.nessus_last_scan.started_at)}` : "No authenticated scan run yet", kind: "measured" },
    ];
    const identityCard = `<div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-1">${ph("identification-card", "text-[16px] text-accent")}Identity &amp; where it came from</div>
      <div class="text-[11.5px] text-muted mb-3">Registry and BGP facts are authoritative for ownership. Measured means an active engine saw it on this host. Claimed comes from passive intelligence we have not confirmed.</div>
      <div class="divide-y divide-border/40">${idn.map((f) => { const [tone, icon] = ID_TONE[f.kind] || ID_TONE.claimed; return `<div class="flex items-start gap-3 py-2.5 text-[12.5px]">
            <span class="w-32 shrink-0 text-muted">${esc(f.label)}</span>
            <span class="min-w-0 flex-1 break-words font-medium text-fg capitalize">${esc(f.value)}</span>
            <span class="shrink-0 inline-flex items-center gap-1.5 text-[11px] ${tone}" title="${esc(f.source)}">${ph(icon, "text-[13px]")}<span class="max-w-[210px] truncate">${esc(f.source)}</span></span></div>`; }).join("")}</div></div>`;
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
        <div class="sticky top-0 z-10 border-b border-border backdrop-blur px-6" style="background:rgba(255,255,255,.92)">
          <div class="max-w-[1480px] mx-auto flex items-center gap-6 overflow-x-auto" id="asset-tabs">
            ${TABS.map(([k, l], i) => `<button data-tab="${k}" class="asset-tab ${state.assetTab === k ? "active" : ""}"><span class="n">${String(i + 1).padStart(2, "0")}</span>${l}${k === "vulns" && openV.length ? ` <span class="ml-1.5 text-[11px] tnum text-crit">${openV.length}</span>` : ""}</button>`).join("")}
            <div class="ml-auto shrink-0 flex items-center gap-2 py-2">
              <button id="asset-scan-one" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-accent text-white text-[12px] font-medium hover:bg-accent/90 transition-colors disabled:opacity-60">${ph("crosshair", "text-[14px]")}Scan this asset</button>
              <button id="asset-scan-nessus" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-border text-fg2 text-[12px] font-medium hover:border-borderStrong hover:text-fg transition-colors disabled:opacity-60" title="Authenticated deep scan via a connected Nessus scanner">${ph("shield-check", "text-[14px]")}Deep scan · Nessus</button>
              <button id="asset-scan-openvas" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-border text-fg2 text-[12px] font-medium hover:border-borderStrong hover:text-fg transition-colors disabled:opacity-60" title="Authenticated deep scan via a Greenbone OpenVAS scanner">${ph("shield-check", "text-[14px]")}Deep scan · OpenVAS</button>
            </div>
          </div></div>
        <div class="max-w-[1480px] mx-auto px-6 py-6" id="asset-body"></div>
      </div>`;
    $(".asset-back", page).onclick = close;
    $(".asset-close", page).onclick = close;
    const kickAsset = async (btn, mode, label) => {
      const prev = btn.innerHTML; btn.disabled = true; btn.innerHTML = `${ph("circle-notch", "spin text-[14px]")}Starting…`;
      try {
        const r = await api("/scan", { method: "POST", body: { mode, ips: [ip] } });
        if (r.ok) { toast(`${label} started for ${ip} — opening Scan Console`); close(); setTimeout(() => { location.hash = "#dashboard"; }, 150); }
        else { toast(r.message || "Scan not started", true); btn.disabled = false; btn.innerHTML = prev; }
      } catch (e) { toast(e.message, true); btn.disabled = false; btn.innerHTML = prev; }
    };
    $("#asset-scan-one", page).onclick = (e) => kickAsset(e.currentTarget, "full", "Full scan");
    $("#asset-scan-nessus", page).onclick = (e) => kickAsset(e.currentTarget, "nessus", "Nessus deep scan");
    $("#asset-scan-openvas", page).onclick = (e) => kickAsset(e.currentTarget, "openvas", "OpenVAS deep scan");

    const body = $("#asset-body", page);
    const draw = async () => {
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
            ${identityCard}
            <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-semibold">Open ports & services</span><button data-goto="ports" class="text-accent text-[12px] font-medium">View all ${openPorts.length}</button></div>
              <div class="divide-y divide-border/50">${openPorts.slice(0, 8).map((p) => `<div class="px-5 py-3 flex items-center gap-3 text-[12.5px]"><span class="font-mono font-semibold text-accent w-24 shrink-0">${p.port}/${esc(p.proto || "tcp")}</span><span class="min-w-0 flex-1 truncate">${esc(p.service || SVCNAME[p.port] || "Unknown service")}${p.product || p.version ? ` · ${esc([p.product,p.version].filter(Boolean).join(" "))}` : ""}</span>${riskPill(p.risk || 0)}<span class="shrink-0">${evPill(p)}</span><span class="shrink-0">${srcTiles(p.source, false)}</span></div>`).join("") || `<div class="px-5 py-5 text-[12.5px] text-muted">No open ports recorded.</div>`}</div></div>
            <div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-1">${ph("engine", "text-[16px] text-accent")}Engines that touched this asset</div>
              <div class="text-[11.5px] text-muted mb-3">Measured = an engine sent packets here and saw the answer. Passive = a third-party database claims it, and we have not confirmed it.</div>
              <div class="flex flex-wrap gap-2">${(h.scan_sources || []).map((s) => engTile(s, true)).join("") || `<span class="text-[12.5px] text-muted">No scan-source metadata recorded yet.</span>`}</div>
              <div class="mt-3 text-[11.5px] text-muted">Nessus status: ${esc(String(h.nessus_status || "unknown").replaceAll("_", " "))}${h.nessus_last_scan?.started_at ? ` · last run ${esc(rel(h.nessus_last_scan.started_at))}` : ""}</div></div>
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
                <span class="min-w-0 flex-1"><span class="block text-fg2">${esc(c.detail || "")}</span><span class="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">${rel(c.at)}${c.port ? " · :" + c.port : ""}${evPill(c)}</span></span></div>`; }).join("") || `<div class="text-[13px] text-muted">Nothing has changed since the baseline.</div>`}</div>
              ${h.changes.length ? `<button data-goto="changes" class="mt-3 text-accent text-[12.5px] font-medium hover:underline">All changes</button>` : ""}</div>
          </div></div>`;
        const ib = $("#host-intel", body); if (ib) loadIntel(ib, ip);
      } else if (t === "ports") {
        const COLS = `<th class="pl-5 pr-2 py-3">State</th><th class="px-2 py-3">Port</th><th class="px-2 py-3">Service</th><th class="px-2 py-3">Product / version</th><th class="px-2 py-3">TLS</th><th class="px-2 py-3">Risk</th><th class="px-2 py-3">Observed by</th><th class="px-2 py-3">Seen</th>`;
        const prows = (list) => list.map((p) => `<tr class="border-b border-border/50 last:border-0 asset-row ${p.state === "open" ? "" : "opacity-60"}">
              <td class="pl-5 pr-2 py-3">${p.state === "open" ? `<span class="inline-flex items-center gap-1.5 text-good text-[11.5px]"><span class="size-1.5 rounded-full bg-good"></span>open</span>` : `<span class="text-muted text-[11.5px]">${esc(p.state || "closed")}</span>`}</td>
              <td class="px-2 py-3 font-semibold font-mono">${p.port}/${esc(p.proto)} ${p.baselined ? "" : '<span class="text-[10px] text-warn ml-1">NEW</span>'}</td>
              <td class="px-2 py-3 text-fg2">${esc(p.service || "—")}</td>
              <td class="px-2 py-3 text-fg2">${esc([p.product, p.version].filter(Boolean).join(" ") || "—")}</td>
              <td class="px-2 py-3">${p.tls ? gradePill(jparse(p.tls, {}).grade) : '<span class="text-muted">—</span>'}</td>
              <td class="px-2 py-3">${riskPill(p.risk)}</td>
              <td class="px-2 py-3 whitespace-nowrap">${srcTiles(p.source, false)}</td>
              <td class="px-2 py-3 text-muted whitespace-nowrap">${rel(p.last_seen)}</td></tr>`).join("");
        const shell = (title, note, list, tone) => `<div class="card overflow-hidden">
          <div class="px-5 py-3.5 border-b border-border flex flex-wrap items-center gap-x-3 gap-y-1">
            <span class="text-[13.5px] font-medium">${title} <span class="text-muted font-normal">· ${list.length}</span></span>
            <span class="text-[11.5px] ${tone}">${note}</span></div>
          <div class="overflow-x-auto"><table class="text-[12.5px]"><thead><tr class="border-b border-border">${COLS}</tr></thead>
            <tbody>${prows(list) || `<tr><td colspan="8" class="px-5 py-8 text-center text-muted">None recorded.</td></tr>`}</tbody></table></div></div>`;
        // active engines measured this host; a passive database only claims it — shown apart, never blended in
        const confirmed = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "active");
        const claimed = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "passive");
        const rest = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "unverified");
        body.innerHTML = `<div class="space-y-4 anim">${shell("Confirmed by our own scan", "an active engine reached this port", confirmed, "text-good")}
          ${claimed.length ? shell("Passive intelligence · not confirmed by us", "reported by a third-party database — no packet we sent proved it", claimed, "text-info") : ""}
          ${rest.length ? shell("Unattributed", "recorded without an engine — re-run the scan to attribute it", rest, "text-muted") : ""}</div>`;
      } else if (t === "web") {
        body.innerHTML = h.web.length ? `<div class="space-y-4 anim">${h.web.map((w) => { const tls = jparse(w.tls, null), mh = jparse(w.missing_headers, []) || []; return `<div class="card p-5"><div class="flex gap-4">
            ${w.screenshot ? shotThumb(ip, w) : `<div class="w-40 h-28 shrink-0 rounded-xl border border-border bg-surface2 grid place-items-center text-muted">${ph("image", "text-[22px]")}</div>`}
            <div class="min-w-0 flex-1"><div class="flex items-center flex-wrap gap-2 text-[14px]"><a href="${esc(w.scheme)}://${esc(ip)}:${w.port}" target="_blank" rel="noopener" class="font-mono hover:text-accent">${esc(w.scheme)}://${esc(ip)}:${w.port}</a>
              <span class="${w.status < 400 ? "text-good" : "text-warn"} tnum">${w.status || ""}</span><span class="text-muted truncate">${esc(w.title || "")}</span></div>
              <div class="flex items-center flex-wrap gap-1.5 mt-2">${w.tls_grade ? gradePill(w.tls_grade) : ""}${w.waf ? chip(w.waf, "text-info") : ""}${w.cdn && w.cdn !== w.waf ? chip(w.cdn) : ""}${(jparse(w.tech, []) || []).map((x) => chip(x)).join("")}</div>
              <div class="flex flex-wrap items-center gap-1.5 mt-2 text-[11.5px] text-muted">${evPill(w)}<span>${srcTiles(w.source, true)}</span></div>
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
                <span class="flex flex-wrap items-center gap-1.5 mt-1.5">${v.port ? chip(":" + v.port) : ""}${v.category ? chip(v.category) : ""}${v.cvss ? chip("CVSS " + v.cvss) : ""}${v.epss ? chip("EPSS " + Math.round(v.epss * 100) + "%") : ""}${evPill(v)}${srcTiles(v.source, false)}</span>
                ${v.remediation ? `<span class="block text-[12px] text-fg2 mt-1.5">↳ ${esc(v.remediation)}</span>` : ""}</span>
              <span class="shrink-0 text-muted pt-1">${ph("caret-right", "text-[14px]")}</span></button>`).join("") || `<div class="px-5 py-12 text-center text-[13.5px] text-muted">No findings${state.assetSev ? " at this severity" : ""}.</div>`}</div></div>
        </div>`;
        body.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { state.assetSev = b.dataset.sev; draw(); });
      } else if (t === "triage") {
        body.innerHTML = `<div id="asset-triage" class="card p-6 text-muted flex items-center gap-2 anim">${ph("circle-notch", "spin text-accent text-[16px]")}Loading triage history…</div>`;
        const box = $("#asset-triage", body);
        try {
          const ev = await api("/events?ip=" + encodeURIComponent(ip) + "&size=200");
          const rem = ev.rows.filter((r) => (r.remark || "").trim());
          const open = ev.rows.filter((r) => r.status !== "closed");
          box.outerHTML = `<div class="space-y-4 anim">
            <div class="grid grid-cols-2 md:grid-cols-3 gap-3">
              ${[["Events on this asset", fmt(ev.total), ""], ["Open", fmt(open.length), open.length ? "text-crit" : "text-good"],
              ["Closed with a remark", fmt(rem.length), ""]].map(([l, n, cls]) => `<div class="card p-4"><div class="text-[11.5px] text-muted">${l}</div><div class="text-[26px] leading-none font-bold tnum tracking-tight mt-2 ${cls}">${n}</div></div>`).join("")}</div>
            <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between">
              <span class="text-[13.5px] font-medium">Closure remarks <span class="text-muted font-normal">· recorded when an event was closed</span></span>
              <span class="text-[12px] text-muted tnum">${rem.length}</span></div>
              <div class="divide-y divide-border/60">${rem.map((r) => `<div class="px-5 py-4">
                <div class="flex items-center gap-2 flex-wrap">${badge(r.severity)}
                  <button data-ev-open="${r.id}" class="text-[13.5px] font-medium hover:text-accent text-left min-w-0 flex-1 truncate">${esc(eventTitle(r))}</button>
                  <span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Closed</span>
                  <span class="text-[11.5px] text-muted shrink-0">${dshort(r.updated_at || r.at)}</span></div>
                <div class="text-[13px] text-fg2 mt-2 leading-relaxed whitespace-pre-wrap">“${esc(r.remark)}”</div>
                ${r.ip ? `<div class="text-[11.5px] text-muted mt-1">${esc(r.ip)}${r.port ? ":" + r.port : ""} · ${esc(r.src === "alert" ? "deviation alert" : "baseline change")}</div>` : ""}</div>`).join("")
                || `<div class="px-5 py-10 text-center text-[13px] text-muted">No remarks yet on this asset. ${open.length ? `Close one of its ${open.length} open event${open.length === 1 ? "" : "s"} to record why it is accepted, a false positive, or handled elsewhere.` : ""}</div>`}</div></div>
            <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between">
              <span class="text-[13.5px] font-medium">All events <span class="text-muted font-normal">· open and closed</span></span>
              <span class="text-[12px] text-muted tnum">${ev.rows.length}</span></div>
              <div class="divide-y divide-border/60">${ev.rows.map((r) => `<button data-ev-open="${r.id}" class="w-full text-left px-5 py-3 asset-row flex items-start gap-3">
                <span class="shrink-0 mt-0.5">${badge(r.severity)}</span>
                <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium truncate">${esc(eventTitle(r))}</span>
                  <span class="text-[11.5px] text-muted">${dshort(r.at)} · ${rel(r.at)}${r.port ? " · port " + r.port : ""} · ${r.status === "closed" ? "closed" : "open"}${(r.remark || "").trim() ? " · has remark" : ""}</span></span>
                <span class="shrink-0 text-muted pt-1">${ph("caret-right", "text-[14px]")}</span></button>`).join("")
                || `<div class="px-5 py-10 text-center text-[13px] text-muted">Nothing has been recorded for this asset.</div>`}</div></div></div>`;
          body.querySelectorAll("[data-ev-open]").forEach((b) => b.onclick = () => openEvent(b.dataset.evOpen));
        } catch (e) { if (box.isConnected) box.outerHTML = `<div class="card p-6 text-crit">${esc(e.message)}</div>`; }
      } else {
        body.innerHTML = `<div class="card overflow-hidden anim"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Changes <span class="text-muted font-normal">· since the baseline</span></span><span class="text-[12px] text-muted tnum">${h.changes.length}</span></div>
          <div class="divide-y divide-border/60">${h.changes.map((c) => { const m = devStyle(c.kind); return `<div class="px-5 py-3.5 flex items-start gap-3 asset-row">
            <span class="shrink-0 mt-0.5"><span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none ${m.cls}">${m.tag}</span></span>
            <span class="min-w-0 flex-1"><span class="text-[13px] text-fg2">${esc(c.detail || "")}</span><span class="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted mt-0.5">${rel(c.at)}${c.port ? " · port " + c.port : ""} · ${c.acknowledged ? "closed" : "open"}${evPill(c)}</span>${c.remark ? `<span class="block text-[11.5px] text-muted italic mt-1">“${esc(c.remark)}”</span>` : ""}</span>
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

/* ---------- event detail drawer: the asset diff behind an event, plus closure remarks ---------- */
const PORTN = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB" };
const FAMILY_LABEL = { port_open: "New exposure", port_closed: "Exposure removed", vuln: "Vulnerability", host_up: "Host reachability", host_down: "Host reachability", subdomain: "New asset", cert: "Certificate", takeover: "Subdomain takeover", change: "Configuration change" };
function eventTitle(r) {
  const k = (r.kind || "").toLowerCase(), svc = r.port ? (PORTN[r.port] || "") : "", host = r.ip || "";
  if (k.includes("new_port") || k === "new-port") return `New service exposed — ${svc ? svc + " " : ""}port ${r.port}/tcp${host ? ` on ${host}` : ""}`;
  if (k.includes("port") && (k.includes("clos") || k.includes("gone") || k.includes("remov"))) return `Service no longer exposed — port ${r.port}/tcp${host ? ` on ${host}` : ""}`;
  if (k.includes("new_vuln")) return r.title || `New ${r.severity} vulnerability${host ? ` on ${host}` : ""}`;
  if (k.includes("host_down") || k.includes("offline") || k.includes("unreachable")) return `Host offline${host ? ` — ${host}` : ""}`;
  if (k.includes("back_up") || k.includes("online")) return `Host back online${host ? ` — ${host}` : ""}`;
  return r.title || r.kind || "Event";
}
const evProp = (label, html) => html == null || html === "" ? "" : `<div class="flex items-start justify-between gap-4 py-2 border-b border-[#edeff2] last:border-0">
  <span class="text-[12.5px] text-[#6b7280] shrink-0">${esc(label)}</span><span class="text-[13px] text-[#17181c] text-right min-w-0 break-words">${html}</span></div>`;
const evTxt = (v) => v == null || v === "" ? "" : esc(String(v));
const evBlock = (title, rows, tone) => `<div class="r7card p-4 ${tone === "before" ? "bg-[#f7f8fa]" : ""}">
  <div class="flex items-center gap-2 mb-1.5"><span class="text-[11px] font-semibold uppercase tracking-wide ${tone === "before" ? "text-[#8d95a1]" : "text-[#2f6bed]"}">${esc(title)}</span></div>
  ${rows.filter(Boolean).join("") || `<div class="text-[13px] text-[#6b7280]">No record retained.</div>`}</div>`;

async function openEvent(eid, tab) {
  document.querySelectorAll(".evdrawer").forEach((e) => e.remove());
  const back = el(`<div class="evdrawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.35)"></div>`);
  const panel = el(`<div class="evdrawer fixed z-[85] top-0 right-0 bottom-0 flex flex-col bg-white" style="width:min(700px,100vw);box-shadow:-24px 0 48px -24px rgba(16,24,40,.3)">
    <div data-eh class="px-5 pt-4 border-b border-[#e4e6eb] shrink-0"></div>
    <div data-eb class="flex-1 overflow-y-auto px-5 py-4 text-[13.5px] text-[#3c4048]">
      <div class="flex items-center gap-2 text-muted">${ph("circle-notch", "spin text-[16px]")}Loading event…</div></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); document.removeEventListener("keydown", onEsc); };
  const onEsc = (e) => { if (e.key === "Escape") close(); };
  back.onclick = close; document.addEventListener("keydown", onEsc);
  let D;
  try { D = await api("/events/" + encodeURIComponent(eid)); }
  catch (e) { $("[data-eb]", panel).innerHTML = `<div class="r7card p-4 text-crit">${esc(e.message)}</div>`; return; }
  const ev = D.event, df = D.diff || {}, as = D.asset || {}, pr = D.provenance;

  const TABS = [["change", "The change"], ["asset", "Asset"], ["triage", "Triage & remarks"]];
  let cur = tab || "change";

  const deliveryHtml = (ev.delivery || []).length
    ? `<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-2">Alert delivery</div>
      ${["teams", "splunk"].map((ch) => { const d = (ev.delivery || []).find((x) => x.channel === ch);
        const st = d ? (d.status === "sent" ? "Delivered" : d.status === "failed" ? "Failed" : "Not configured") : "Not configured";
        const dup = !d || !d.detail || String(d.detail).trim().toLowerCase() === st.toLowerCase();
        return evProp(ch === "teams" ? "Microsoft Teams" : "Splunk HEC", `<span class="${st === "Delivered" ? "text-[#1e7f4f]" : st === "Failed" ? "text-[#b3261e]" : "text-[#6b7280]"}">${st}</span>${dup ? "" : ` <span class="text-[12px] text-[#6b7280]">· ${esc(String(d.detail).slice(0, 90))}</span>`}`); }).join("")}</div>`
    : "";

  const drows = (list) => (list || []).map((x) => {
    const v = x.value == null || x.value === "" ? "" : /seen$/i.test(x.label) ? `${dshort(x.value)} <span class="text-[12px] text-[#6b7280]">(${rel(x.value)})</span>` : evTxt(x.value);
    return evProp(x.label, v);
  });
  const recordHtml = () => {
    const p = df.port, v = df.vuln, w = df.web;
    const bits = [];
    if (p) bits.push(`<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Current port record</div><div class="r7card p-4">
      ${evProp("Port", `<span class="font-mono">${p.port}/${esc(p.proto || "tcp")}</span>`)}${evProp("State", evTxt(p.state))}
      ${evProp("Service", evTxt([p.service, p.product, p.version].filter(Boolean).join(" ")))}
      ${evProp("Found by", `${evPill(p)} ${srcTiles(p.source, true)}`)}${evProp("Risk", p.risk ? riskPill(p.risk) : "")}
      ${evProp("First seen", p.first_seen ? dshort(p.first_seen) : "")}${evProp("Last seen", p.last_seen ? rel(p.last_seen) : "")}
      ${evProp("Baselined", p.baselined ? "yes" : "no")}</div></div>`);
    if (v) bits.push(`<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Current finding</div><div class="r7card p-4">
      <button data-ev-vuln="${v.id}" class="text-left w-full">${v.kev ? kev() : ""}<span class="font-medium">${esc(v.name)}</span> <span class="font-mono text-[11.5px] text-[#6b7280]">${esc(v.vuln_id)}</span></button>
      ${evProp("Severity", badge(v.severity))}${evProp("CVSS", v.cvss == null ? "" : String(v.cvss))}${evProp("EPSS", v.epss ? Math.round(v.epss * 100) + "%" : "")}
      ${evProp("Found by", `${evPill(v)} ${srcTiles(v.source, true)}`)}${evProp("Status", evTxt(v.status))}
      ${evProp("Remediation", evTxt(v.remediation))}</div></div>`);
    if (w) bits.push(`<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Web service on this port</div><div class="r7card p-4 flex gap-4">
      ${w.screenshot ? shotThumb(as.ip, w) : ""}
      <div class="min-w-0 flex-1"><a href="${esc(w.scheme)}://${esc(as.ip)}:${w.port}" target="_blank" rel="noopener" class="font-mono text-[13px] text-[#2f6bed] hover:underline">${esc(w.scheme)}://${esc(as.ip)}:${w.port}</a>
        <div class="text-[12.5px] text-[#6b7280] mt-1 truncate">${esc(w.title || "")} ${w.server ? "· " + esc(w.server) : ""}</div>
        <div class="mt-1.5">${(jparse(w.tech, []) || []).map((x) => chip(x)).join("")}${w.waf ? chip("WAF " + w.waf) : ""}</div></div></div></div>`);
    if (df.tls && Object.keys(df.tls).length) bits.push(`<div class="mt-4">${certHtml(df.tls)}</div>`);
    return bits.join("");
  };

  const render = () => {
    $("[data-eh]", panel).innerHTML = `
      <div class="flex items-start gap-3">
        <span class="size-10 rounded-lg grid place-items-center shrink-0 text-white" style="background:${SEVC[ev.severity] || SEVC.info}">${ph(df.family === "vuln" ? "bug" : df.family === "host_down" || df.family === "host_up" ? "pulse" : df.family === "cert" ? "certificate" : "lightning", "text-[18px]")}</span>
        <div class="min-w-0 flex-1">
          <div class="text-[11px] font-semibold uppercase tracking-wide text-[#f04e23]">${esc(ev.event_type || "Event")}</div>
          <div class="text-[18px] font-semibold text-[#17181c] leading-[1.25] mt-0.5 break-words">${esc(eventTitle(ev))}</div>
          <div class="flex flex-wrap items-center gap-2 mt-2">${badge(ev.severity)}
            ${ev.status === "closed" ? `<span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Closed</span>` : `<span class="state-pill">Open</span>`}
            <span class="text-[12.5px] text-[#6b7280]">${esc(ev.src === "alert" ? "Deviation alert" : "Baseline change")} · occurred ${dshort(ev.at)} (${rel(ev.at)}) · updated ${dshort(ev.updated_at)}</span>${evPill(ev)}</div></div>
        <button data-ex class="btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
      <div class="flex gap-6 mt-3 -mb-px overflow-x-auto">${TABS.map(([k, l]) => `<button data-etab="${k}" class="r7tab !text-[13.5px] !px-1 shrink-0 ${cur === k ? "on" : ""}">${l}${k === "triage" && (D.remarks || []).length ? ` <span class="text-[12px] text-[#6b7280]">${D.remarks.length}</span>` : ""}</button>`).join("")}</div>`;
    $("[data-ex]", panel).onclick = close;
    panel.querySelectorAll("[data-etab]").forEach((b) => b.onclick = () => { cur = b.dataset.etab; render(); });
    const b = $("[data-eb]", panel);
    if (cur === "change") {
      b.innerHTML = `<div class="text-[14px] font-semibold text-[#17181c] mb-1">${esc(FAMILY_LABEL[df.family] || "Change")} on <span class="font-mono">${esc(df.subject || "")}</span></div>
        <div class="text-[13px] text-[#6b7280] mb-3 leading-relaxed">${esc(ev.detail || ev.title || "")}</div>
        <div class="grid sm:grid-cols-2 gap-3">${evBlock("Before", drows(df.before), "before")}${evBlock("After · now observed", drows(df.after))}</div>
        ${recordHtml()}
        <div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Detected by</div><div class="r7card p-4">
          ${pr ? `${evProp("Scan run", `<span class="font-mono">#${pr.id}</span> ${esc(pr.kind || "")}`)}${evProp("Engine", engTile(pr.tool || "scanner", true))}${evProp("Profile", evTxt(pr.profile))}
            ${evProp("Window", `${dshort(pr.started_at)} → ${pr.finished_at ? dshort(pr.finished_at) : "running"}${pr.started_at ? ` <span class="text-[12px] text-[#6b7280]">(${fmtDur(Math.round(((pr.finished_at ? new Date(pr.finished_at) : new Date()) - new Date(pr.started_at)) / 1000))})</span>` : ""}`)}
            ${evProp("Coverage", `${fmt(pr.ips_up || 0)} of ${fmt(pr.ips_total || 0)} hosts answered`)}
            ${evProp("Message", evTxt(pr.message))}`
            : evProp("Provenance", "Raised outside a scan run (scheduled check or manual import).")}
        </div></div>
        ${deliveryHtml}
        <div class="mt-5 flex items-center gap-2 flex-wrap">
          ${as.ip ? `<button data-ev-asset class="r7btn h-9 inline-flex items-center gap-1.5">${ph("monitor", "text-[14px]")}Open asset</button>` : ""}
          ${ev.status === "closed" ? "" : `<button data-ev-go class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("seal-check", "text-[14px]")}Close with remark</button>`}</div>`;
    } else if (cur === "asset") {
      b.innerHTML = as.missing
        ? `<div class="r7card p-4 text-[13px] text-[#6b7280]">The asset ${esc(ev.ip || "")} no longer has a host record — it was seen once and has aged out of the inventory.</div>`
        : `<div class="r7card p-4">
            ${evProp("IP address", `<button data-ev-openip class="font-mono text-[13px] text-[#2f6bed] hover:underline">${esc(as.ip)}</button>`)}
            ${evProp("Hostname", as.hostname ? `<span class="font-mono">${esc(as.hostname)}</span>` : "")}${evProp("Operating system", evTxt(as.os_guess))}
            ${evProp("ASN", as.asn ? `<span class="font-mono">${esc(as.asn)}</span>${as.netname ? ` · ${esc(as.netname)}` : ""}` : "")}${evProp("Registry holder", evTxt(as.asn_holder))}
            ${evProp("Organisation", evTxt(as.org))}${evProp("Country", evTxt(as.country))}
            ${evProp("Attribution", evTxt(as.attribution))}${evProp("Owner", as.seed ? evTxt(as.seed.owner) : "")}${evProp("Line of business", as.seed ? evTxt(as.seed.lob) : "")}
            ${evProp("Seed", as.seed ? `${esc(as.seed.label || as.seed.value || "")} <span class="text-[12px] text-[#6b7280]">· ${esc(as.seed.surface || "")} ${esc(as.seed.profile || "")}</span>` : "")}
            ${evProp("Tags", (as.tags || []).length ? (as.tags || []).map((t) => chip(t)).join("") : "")}
            ${evProp("Risk score", riskPill(as.risk || 0))}${evProp("Open ports", `<span class="tnum">${fmt(as.open_ports || 0)}</span>`)}
            ${evProp("First seen", as.first_seen ? dshort(as.first_seen) : "")}${evProp("Last seen", as.last_seen ? rel(as.last_seen) : "")}</div>
          <div class="mt-4 text-[14px] font-semibold text-[#17181c]">Other events on this asset</div>
          <div class="mt-2 divide-y divide-[#edeff2] r7card">${(D.asset_events || []).map((r) => `<button data-ev-goto="${r.id}" class="w-full text-left px-4 py-3 flex items-start gap-3 hover:bg-[#f7f8fa]">
            <span class="shrink-0 mt-0.5">${badge(r.severity)}</span>
            <span class="min-w-0 flex-1"><span class="block text-[13px] text-[#17181c] truncate">${esc(eventTitle(r))}</span>
              <span class="text-[11.5px] text-[#6b7280]">${dshort(r.at)} · ${rel(r.at)}${r.port ? " · :" + r.port : ""} · ${r.status === "closed" ? "closed" : "open"}</span>
              ${r.remark ? `<span class="block text-[11.5px] text-[#6b7280] italic mt-0.5 line-clamp-2">“${esc(r.remark)}”</span>` : ""}</span>
            ${r.id === ev.id ? `<span class="r7pill-nr shrink-0">This event</span>` : ""}</button>`).join("") || `<div class="px-4 py-6 text-[13px] text-[#6b7280]">No other events recorded for this asset.</div>`}</div>`;
    } else {
      b.innerHTML = `<div class="r7card p-4">
          <div class="flex items-center justify-between gap-3"><div class="text-[14px] font-semibold text-[#17181c]">Triage state</div>
            ${ev.status === "closed" ? `<span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Closed ${rel(ev.updated_at)}</span>` : `<span class="state-pill">Open</span>`}</div>
          ${ev.remark ? `<div class="mt-3 rounded-lg border border-[#bfe6cf] bg-[#f1faf4] p-3"><div class="text-[11px] font-semibold uppercase tracking-wide text-[#1e7f4f] mb-1">Closure remark</div>
            <div class="text-[13px] text-[#17181c] leading-relaxed whitespace-pre-wrap">${esc(ev.remark)}</div>
            <div class="text-[11.5px] text-[#6b7280] mt-1.5">Recorded ${dshort(ev.updated_at)}</div></div>` : ""}
          <div class="mt-3"><label class="text-[12.5px] text-[#6b7280] block mb-1.5">${ev.status === "closed" ? "Update the closure remark" : "Why is this being closed? The remark is stored and shown on the event and the asset."}</label>
            <textarea data-ev-remark rows="3" placeholder="${ev.remark ? "" : "e.g. Expected — BGP peer added by the network team on 12 Oct, ticket NET-4471."}" class="w-full rounded-lg border border-[#e4e6eb] bg-white px-3 py-2 text-[13.5px] outline-none focus:border-[#b9bfcc] resize-y">${esc(ev.remark || "")}</textarea>
            <div data-ev-err class="text-[12px] text-[#b3261e] mt-1 hidden"></div></div>
          <div class="mt-3 flex items-center gap-2 flex-wrap">
            ${ev.status === "closed"
              ? `<button data-ev-save class="r7btn h-9 inline-flex items-center gap-1.5">${ph("floppy-disk", "text-[14px]")}Update remark</button><button data-ev-reopen class="r7btn h-9 inline-flex items-center gap-1.5">${ph("arrow-counter-clockwise", "text-[14px]")}Reopen event</button>`
              : `<button data-ev-close class="h-9 px-4 rounded-md text-[14px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("seal-check", "text-[14px]")}Close event</button>`}
          </div></div>
        ${deliveryHtml}
        <div class="mt-4 text-[14px] font-semibold text-[#17181c]">Remarks on this asset</div>
        <div class="mt-2 text-[12.5px] text-[#6b7280]">${(D.remarks || []).length ? "" : "No closed events with remarks on " + esc(ev.ip || "this asset") + " yet."}</div>
        ${(D.remarks || []).map((r) => `<div class="r7card p-3.5 mt-2">
          <div class="flex items-center gap-2 flex-wrap">${badge(r.severity)}<button data-ev-goto="${r.id}" class="text-[13px] font-medium text-[#17181c] hover:text-[#2f6bed] text-left min-w-0 flex-1 truncate">${esc(eventTitle(r))}</button>
            <span class="text-[11.5px] text-[#6b7280] shrink-0">${dshort(r.at)}</span></div>
          <div class="text-[13px] text-[#3c4048] mt-1.5 leading-relaxed whitespace-pre-wrap">“${esc(r.remark)}”</div></div>`).join("")}`;
    }
    const goto = (id) => { panel.remove(); back.remove(); openEvent(id); };
    panel.querySelectorAll("[data-ev-goto]").forEach((x) => x.onclick = () => goto(x.dataset.evGoto));
    const oip = $("[data-ev-openip]", panel); if (oip) oip.onclick = () => { close(); openHost(as.ip); };
    const oa = $("[data-ev-asset]", panel); if (oa) oa.onclick = () => { close(); openHost(as.ip); };
    const ova = $("[data-ev-vuln]", panel); if (ova) ova.onclick = () => { close(); openVuln(df.vuln); };
    const err = (m) => { const e = $("[data-ev-err]", panel); if (e) { e.textContent = m; e.classList.remove("hidden"); } };
    const setState = async (st, btn, remark) => {
      if (btn) btn.disabled = true;
      try { await api(`/events/${encodeURIComponent(eid)}/state`, { method: "POST", body: remark ? { state: st, remark } : { state: st } }); toast(`Event ${st === "closed" ? "closed" : "reopened"}`); D = await api("/events/" + encodeURIComponent(eid)); Object.assign(ev, D.event); render(); if (state.evRefresh) state.evRefresh(); }
      catch (e) { err(e.message); toast(e.message, true); if (btn) btn.disabled = false; }
    };
    const cb = $("[data-ev-close]", panel); if (cb) cb.onclick = () => { const t = $("[data-ev-remark]", panel).value.trim(); if (!t) return err("A closure remark is required."); setState("closed", cb, t); };
    const sb = $("[data-ev-save]", panel); if (sb) sb.onclick = () => { const t = $("[data-ev-remark]", panel).value.trim(); if (!t) return err("Enter a remark to save."); setState("closed", sb, t); };
    const rb = $("[data-ev-reopen]", panel); if (rb) rb.onclick = () => setState("open", rb);
    const gc = $("[data-ev-go]", panel); if (gc) gc.onclick = () => { cur = "triage"; render(); const t = $("[data-ev-remark]", panel); if (t) t.focus(); };
  };
  render();
}

/* ---------- vulnerability detail drawer ---------- */
const NVD = (id) => /^CVE-/i.test(id) ? `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}` : "";
function openVuln(r) {
  const back = el(`<div class="fixed inset-0 z-[90] anim easm-drawer" style="background:rgba(0,0,0,.55)"></div>`);
  const panel = el(`<div class="fixed right-0 top-0 h-screen border-l border-border z-[91] overflow-y-auto shadow-2xl easm-drawer bg-white" style="width:min(680px,96vw);animation:slide .24s cubic-bezier(.22,.8,.3,1);box-shadow:-30px 0 60px -30px rgba(16,24,40,.35)"></div>`);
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
      <div class="card p-4 grid grid-cols-2 md:grid-cols-4 gap-4">${meta("CVSS", r.cvss ? `<span class="tnum font-semibold">${r.cvss}</span>` : "—")}${meta("EPSS", r.epss ? `<span class="tnum">${Math.round(r.epss * 100)}%</span>` : "—")}${meta("Category", esc(r.category || "—"))}${meta("Evidence", `${evPill(r)} ${srcTiles(r.source, true)}`)}${meta("Exploited", r.kev ? `<span class="text-crit font-medium">CISA KEV</span>` : "not in KEV")}${meta("Status", `<span class="capitalize">${esc(r.status)}</span>`)}${meta("First seen", dshort(r.first_seen))}${meta("Last seen", dshort(r.last_seen))}</div>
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
            <button data-wf="__fullhost" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("arrows-out", "text-[15px] text-muted")}Open Full Asset View<span class="shrink-0 ml-auto text-muted">${ph("arrow-square-out", "text-[13px]")}</span></button>
            <div class="px-3 pt-2.5 pb-1 text-[10.5px] uppercase tracking-wide text-muted font-semibold">External IP address actions</div>
            ${[["Add to Surface Inventory", "database"], ["Send Email", "envelope"], ["Create ServiceNow Ticket", "gear"], ["Tag Object", "tag"], ["Send User Request", "user-plus"]].map(([t, i]) => `<button data-wf="${esc(t)}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph(i, "text-[15px] text-muted")}<span class="flex-1 truncate">${t}</span><span class="shrink-0 inline-flex items-center gap-1 text-muted">${ph("play-circle", "text-[14px]")}${ph("arrow-square-out", "text-[13px]")}</span></button>`).join("")}
          </div></div>
        <button id="asd-x" class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="asd-q" placeholder="Search" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div>
      <div class="flex items-end mt-1 -mb-px overflow-x-auto whitespace-nowrap" style="scrollbar-width:thin">
        <button data-dtab="gen" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid #17181c;color:#17181c;font-weight:600">${ph("target", "text-[15px]")}General</button>
        <button data-dtab="vulns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("warning", "text-[14px]")}Vulnerabilities</button>
        <button data-dtab="dns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400"><span class="size-4 shrink-0 rounded-full grid place-items-center text-white" style="background:#f04e23;font-size:8.5px;font-weight:700">IP</span>DNS and Whois (RDAP)</button>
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
    if (b.dataset.wf === "__fullhost") { close(); openHost(ip); }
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
      const sw = (h.whois && h.whois.rdap) || {}, srt = (h.whois && h.whois.routing) || {};
      const nb = (...vals) => vals.find((x) => x != null && String(x).trim() && x !== "—") || "—";
      const org = nb(h.org, h.asn_holder, sw.org, srt.holder);
      const cp = cloudOf(org);
      const osVal = nb(h.os_guess, h.asset && h.asset.os, (h.web || []).map((x) => x.server).find(Boolean));
      const open = (h.ports || []).filter((p) => p.state === "open");
      const sourceIcon = (s) => /nessus|tenable/i.test(s) ? "shield-check" : /nuclei/i.test(s) ? "crosshair" : /nmap|masscan|naabu/i.test(s) ? "radar" : /internetdb|shodan|censys/i.test(s) ? "globe" : /ssl|tls|testssl/i.test(s) ? "lock-key" : /nikto|httpx/i.test(s) ? "browser" : "engine";
      const sources = h.scan_sources || [];
      b.innerHTML = `<button id="asd-tag" class="mb-3 inline-flex items-center gap-1.5 hover:bg-[#e4e7ec]" style="background:#eef0f3;color:#17181c;border:0;border-radius:14px;padding:4px 12px;font-size:13px;font-weight:500">${ph("plus", "text-[13px]")}Tag</button>
        ${prop("IP Address", `<span class="font-mono">${esc(h.ip)}</span>`)}
        ${prop("Description", esc(org))}
        ${prop("IP Version", h.ip.includes(":") ? "V6" : "V4")}
        ${prop("Network", h.netname || sw.name ? linkVal(nb(h.netname, sw.name)) : "—")}
        ${prop("ASN", nb(h.asn, [srt.origin, srt.holder].filter(Boolean).join(" ")) === "—" ? "—" : linkVal(nb(h.asn, [srt.origin, srt.holder].filter(Boolean).join(" "))))}
        ${prop("Country", nb(h.country, sw.country))}
        ${prop("Operating system", esc(osVal))}
        ${prop("Public?", isPublicIp(h.ip) ? "True" : "False")}
        ${prop("Cloud Provider", cp ? linkVal(cp) : "—")}
        ${prop("Cloud Account", `None <span class="italic" style="font-size:13px;color:#6b7280">(reference currently not resolved)</span>`)}
        ${prop("Nessus scan", `<span class="capitalize">${esc(String(h.nessus_status || "unknown").replaceAll("_", " "))}</span>${h.nessus_last_scan?.started_at ? ` <span class="text-muted text-[12px]">· ${esc(rel(h.nessus_last_scan.started_at))}</span>` : ""}`)}
        <details class="asd-det mt-4"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>Additional properties</summary><div class="pl-1">
          ${prop("Hostname", esc(h.hostname || "—"))}${prop("OS / device fingerprint", h.os_guess ? esc(h.os_guess) : `<span class="text-muted">not identified${h.up ? " (nmap -O runs on the next scan)" : ""}</span>`)}${prop("Seed", `<span class="font-mono">${esc(nb(h.seed && h.seed.value, "—"))}</span>`)}${prop("Open ports", fmt(h.open_ports))}${prop("Risk", riskPill(h.risk))}${prop("Owner", esc(nb(h.owner, h.org, h.asn_holder)))}${prop("LOB", esc(nb(h.lob)))}${prop("Tags", (h.tags || []).length ? h.tags.map((t) => `<span class="r7pill-nr mr-1.5">${esc(t)}</span>`).join("") : "—")}${prop("Identity resolved", h.identity_at ? esc(rel(h.identity_at)) : "not yet — runs on the next scan")}</div></details>
        <details class="asd-det mt-1"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>System properties</summary><div class="pl-1">
          ${prop("First discovered", dform(h.first_seen))}${prop("Last discovered", dform(h.last_seen))}${prop("Last scanned", h.last_seen ? `${dform(h.last_seen)}${h.last_scan_id ? ` <span class="text-muted text-[12px]">· scan #${h.last_scan_id}</span>` : ""}` : "—")}</div></details>
        <div class="mt-5 py-1.5" style="font-size:16px;font-weight:600;color:#17181c">Correlation information</div>
        <div class="text-[12.5px] text-muted mb-1">Observed by scan engines:</div>
        ${sources.length ? `<div class="flex flex-wrap gap-2 mb-4">${sources.map((s) => `<span title="Scan or evidence source" class="inline-flex items-center gap-1.5 rounded-full border border-border px-2.5 py-1 text-[12px] text-fg2">${ph(sourceIcon(s), "text-[14px] text-accent")}${esc(s)}</span>`).join("")}</div>` : `<div class="text-[12.5px] text-muted py-1 mb-3">No scan-source metadata recorded yet.</div>`}
        <div class="flex items-center justify-between mt-4 py-1.5"><div style="font-size:16px;font-weight:600;color:#17181c">Open ports</div><span class="text-[12px] text-muted">${open.length} observed</span></div>
        ${open.length ? `<div class="rounded-xl border border-border overflow-hidden">${open.map((p) => `<div class="px-3 py-2.5 border-b border-border/50 last:border-0"><div class="flex items-center gap-2"><span class="font-mono text-[13px] font-semibold text-[#2f6bed]">${esc(String(p.port))}/${esc(p.proto || "tcp")}</span><span class="font-medium text-[13px]">${esc(p.service || SVCNAME[p.port] || "Unknown service")}</span><span class="ml-auto">${riskPill(p.risk || 0)}</span></div><div class="mt-1 text-[11.5px] text-muted">${esc([p.product, p.version].filter(Boolean).join(" ") || "Product/version not identified")}${p.source ? ` · source ${esc(p.source)}` : ""}${p.last_seen ? ` · last observed ${esc(rel(p.last_seen))}` : ""}</div></div>`).join("")}</div>` : `<div class="text-[12.5px] text-muted py-2">No open ports recorded.</div>`}`;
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
    } else if (mode === "dns") {
      if (!intel) { b.innerHTML = `<div class="skel h-40 rounded-xl"></div><div class="text-[12px] text-muted mt-2">Refreshing whois / RDAP and routing intelligence…</div>`; return; }
      // stored identity (written by the scan pipeline) so the tab is never blank when the live lookup is slow or blocked
      const sw = (h.whois && h.whois.rdap) || {}, srt = (h.whois && h.whois.routing) || {};
      const has = (o) => o && Object.keys(o).length;
      const w = (has(intel.whois) && intel.whois) || sw, rt = (has(intel.routing) && intel.routing) || srt, pas = intel.passive || {};
      const nonEmpty = (...vals) => vals.find((x) => x != null && String(x).trim() && x !== "—") || "—";
      const asn = [rt.origin, rt.holder].filter(Boolean).join(" ") || h.asn || h.asn_holder || "—";
      const dnsNames = [...new Set([h.hostname, ...(pas.hostnames || [])].filter(Boolean))];
      b.innerHTML = `
        ${prop("IP Address", `<span class="font-mono">${esc(ip)}</span>`)}
        ${prop("IP Version", ip.includes(":") ? "V6" : "V4")}
        ${prop("Hostname", dnsNames.length ? esc(dnsNames[0]) : "—")}
        ${prop("Network / netname", nonEmpty(w.name, h.netname))}
        ${prop("CIDR", nonEmpty(w.cidr, rt.prefix))}
        ${prop("Range", nonEmpty(w.range))}
        ${prop("ASN", asn === "—" ? "—" : linkVal(asn))}
        ${prop("Organization", nonEmpty(w.org, h.org, h.asn_holder))}
        ${prop("Registry", nonEmpty(w.registry))}
        ${prop("Country", nonEmpty(w.country, h.country))}
        ${prop("Assignment type", nonEmpty(w.type))}
        ${prop("Abuse contact", nonEmpty(w.abuse, w.abuse_email))}
        ${prop("Registered", nonEmpty(w.registered))}
        ${prop("Last changed", nonEmpty(w.last_changed))}
        ${prop("Info", esc((w.description || []).join("; ") || w.org || "—"))}
        ${h.identity_at ? `<div class="mt-2 text-[11.5px] text-muted">Stored identity checked ${esc(rel(h.identity_at))}${has(intel.whois) ? " · live RDAP refresh shown" : " · from the scan record"}</div>` : ""}
        <table class="w-full text-[12.5px] mt-4 border border-border rounded-xl overflow-hidden">
          ${[["CIDR Range", nonEmpty(w.cidr, rt.prefix)], ["Cloud Provider", cloudOf(w.org || h.org || h.asn_holder || "") || "—"], ["Origin AS", nonEmpty(rt.origin)], ["Announced prefix", nonEmpty(rt.prefix)]].map(([k, val]) => `<tr class="border-b border-border/60 last:border-0"><td class="px-3 py-2.5 bg-surface2/60 font-medium w-[38%] text-fg2">${k}</td><td class="px-3 py-2.5">${esc(val)}</td></tr>`).join("")}</table>
        ${dnsNames.length ? `<div class="mt-4 text-[13px] font-medium mb-1.5">DNS records (passive)</div>${dnsNames.slice(0, 12).map((n) => `<div class="py-1.5 border-b border-border/50 last:border-0 text-[12.5px] font-mono break-all">${esc(n)}</div>`).join("")}` : `<div class="mt-4 text-[13px] font-medium mb-1.5">DNS records (passive)</div><div class="text-[12.5px] text-muted py-1">No hostnames recorded for this address yet — they appear after a scan with a passive source enabled.</div>`}
        ${(intel.errors && Object.keys(intel.errors).length) ? `<div class="mt-3 text-[11.5px] text-muted">${Object.entries(intel.errors).map(([k, e]) => `${k}: ${e}`).join(" · ")}</div>` : ""}`;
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
  if (kind === "service") return openServicePanel((rec || {}).ip, (rec || {}).proto || "tcp", (rec || {}).port);
  return asIpPanel(val);
}
function openIdentityPanel(r) {
  const recon = "Identities come from external reconnaissance only — e-mail addresses harvested from public sources during a scan, and accounts from imported breach data. This deployment has no directory (AD), agent or endpoint integration, so it never reports a local account, an MFA state or a department.";
  const body = `<div class="rounded-xl border p-3.5 mb-4" style="border-color:#e4e6eb;background:#f9fafb">
      <div class="flex items-start gap-2 text-[12.5px]" style="color:#3c4048">${ph("binoculars", "text-[15px] shrink-0 mt-0.5")}<span>${esc(recon)}</span></div></div>
    ${dprop("Name", `<span class="font-medium">${esc(r.name)}</span>`)}
    ${dprop("Identity type", esc(r.type || "Email address"))}
    ${dprop("Source", esc(r.src || "—"))}
    ${dprop("Access", r.adm ? `<span style="color:#b3261e;font-weight:600">Privileged role in the address</span>` : `<span style="color:#1e7f4f">Standard</span>`)}
    ${dprop("Target", esc(r.scope || "—"))}
    ${dprop("First seen", dform(r.first))}
    ${dprop("Last seen", dform(r.last))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Evidence</div>
    <div class="text-[12.5px] mt-1" style="color:#6b7280">Collected by the source named above — link it to a scanned asset to confirm it belongs to your surface.</div>`;
  slideOver({ eyebrow: "Identity", icon: "identification-card", title: r.name || "Identity", body });
}
async function openDomainPanel(r) {
  const ips = (r.ips && r.ips !== "—") ? String(r.ips).split(",").map((x) => x.trim()) : (r.ip ? [r.ip] : []);
  const hostDetails = (await Promise.all(ips.map((ip) => api("/host/" + encodeURIComponent(ip)).catch(() => null)))).filter(Boolean);
  const vulns = hostDetails.flatMap((h) => (h.vulns || []).filter((x) => !x.status || x.status === "open"));
  const certs = hostDetails.flatMap((h) => (h.web || []).filter((w) => w.tls && w.tls !== "{}"));
  const ipsParam = encodeURIComponent(ips.join(","));
  const body = `${dprop("Domain", `<span class="font-medium">${esc(r.name)}</span>`)}
    ${dprop("Type", esc(r.type || "Domain"))}
    ${dprop("Registrar", esc(r.reg && r.reg !== "—" ? r.reg : "Not in the registry — RDAP returned no registrar for this name"))}
    ${r.expiry ? dprop("Registry expiry", dform(r.expiry)) : ""}
    ${dprop("Organization", esc(r.org || "—"))}
    ${dprop("Status", r.active ? `<span style="color:#1e7f4f;font-weight:600">Active — resolves to a live host</span>` : `<span style="color:#6b7280">No live address resolved</span>`)}
    ${dprop("First discovered", dform(r.first))}
    ${dprop("Last discovered", dform(r.last))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Resolved addresses</div>
    ${dprop("Live hosts", `<span class="tnum">${fmt(hostDetails.length)}</span>`)}${dprop("Open ports", `<span class="tnum">${fmt(hostDetails.reduce((n, h) => n + (h.ports || []).filter((p) => p.state === "open").length, 0))}</span>`)}
    ${dprop("Open vulnerabilities", `<span class="tnum">${fmt(vulns.length)}</span>`)}${dprop("Certificates", `<span class="tnum">${fmt(certs.length)}</span>`)}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Resolved IP addresses</div>
    ${ips.length ? `<div class="mt-2 space-y-1.5">${ips.map((x) => `<div class="text-[13.5px] font-mono">${esc(x)}</div>`).join("")}</div>` : `<div class="text-[12.5px] mt-1.5" style="color:#6b7280">No addresses resolved yet — run a scan to resolve this domain.</div>`}
    <div class="mt-4 flex flex-wrap gap-2"><a href="#qips?ips=${ipsParam}&domain=${encodeURIComponent(r.name || "")}" class="btn btn-ghost h-9 px-3.5 text-[13px]">${ph("wifi-high", "text-[14px]")} View this domain's IPs</a><a href="#certificates?ips=${ipsParam}&domain=${encodeURIComponent(r.name || "")}" class="btn btn-ghost h-9 px-3.5 text-[13px]">${ph("certificate", "text-[14px]")} View these certificates</a><a href="#vulns?q=${encodeURIComponent(r.name || "")}" class="btn btn-ghost h-9 px-3.5 text-[13px]">${ph("warning", "text-[14px]")} Review findings</a></div>
    ${vulns.length ? `<div class="mt-4 text-[14px] font-semibold">Recent findings</div><div class="mt-2 space-y-2">${vulns.slice(0, 8).map((x) => `<div class="rounded-xl border border-border p-3 flex items-start gap-2">${badge(x.severity)}<span class="text-[12.5px]">${esc(x.name)}<span class="flex flex-wrap items-center gap-1.5 text-[11px] text-muted mt-1">${esc(x.ip)}${evPill(x)}${srcTiles(x.source, false)}</span></span></div>`).join("")}</div>` : ""}`;
  const d = slideOver({ eyebrow: "Domain", icon: "globe-hemisphere-west", title: r.name || "Domain", body });
  d.panel.querySelectorAll('a[href^="#qips?"],a[href^="#certificates?"],a[href^="#vulns?"]').forEach((a) => a.onclick = (e) => { e.preventDefault(); location.hash = a.getAttribute("href"); });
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

async function openServicePanel(ip, proto, port) {
  const host = await api("/host/" + encodeURIComponent(ip)).catch(() => null);
  if (!host) { toast("Service details are unavailable for this host.", true); return; }
  const svc = (host.ports || []).find((p) => +p.port === +port && (p.proto || "tcp") === proto) || {};
  const vulns = (host.vulns || []).filter((x) => +x.port === +port && (!x.status || x.status === "open"));
  const body = `${dprop("Endpoint", `<span class="font-mono">${esc(ip)}:${esc(port)}/${esc(proto)}</span>`)}
    ${dprop("Service", esc(svc.service || SVCNAME[svc.port] || "Unknown service"))}${dprop("Product / version", esc([svc.product, svc.version].filter(Boolean).join(" ") || "Not identified"))}
    ${dprop("State", esc(svc.state || "open"))}${dprop("Risk", riskPill(svc.risk || 0))}${dprop("Observed by", `${evPill(svc)} ${srcTiles(svc.source, true)}`)}${dprop("ASN", esc(host.asn || "—"))}
    ${dprop("First seen", dform(svc.first_seen))}${dprop("Last seen", dform(svc.last_seen))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Service findings <span class="text-muted font-normal">· ${vulns.length}</span></div>
    ${vulns.length ? `<div class="mt-2 space-y-2">${vulns.map((x) => `<button data-service-vuln="${x.id}" class="w-full text-left rounded-xl border border-border p-3 hover:bg-surface2"><span>${badge(x.severity)} ${esc(x.name)}</span><span class="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted mt-1">${esc(x.vuln_id)}${evPill(x)}${srcTiles(x.source, false)}</span></button>`).join("")}</div>` : `<div class="text-[12.5px] text-muted mt-1.5">No open findings are currently attached to this service.</div>`}
    <div class="mt-4"><button data-service-host class="btn btn-ghost h-9 px-3">Open host details</button></div>`;
  const d = slideOver({ eyebrow: "Network service", icon: "plugs-connected", title: `${svc.service || "Service"} · ${ip}:${port}`, body });
  d.panel.querySelectorAll("[data-service-vuln]").forEach((b) => b.onclick = () => { const r = vulns.find((x) => String(x.id) === b.dataset.serviceVuln); if (r) openVuln(r); });
  d.panel.querySelector("[data-service-host]").onclick = () => { d.close(); asIpPanel(ip); };
}

/* ---------- router ---------- */
async function render() {
  const token = ++render._t;                         // latest render wins; stale async views must not clobber
  state._navAt = Date.now(); setActive(); const v = $("#view"); if (!v) return;
  const route = state.route;
  v.innerHTML = skeleton();
  v.dataset.rt = String(token);                    // views compare this before painting after an await
  const view = VIEWS[route];
  if (!view) { if (token === render._t) v.innerHTML = notFound(route); return; }
  try { await view(v); } catch (e) { if (token === render._t) v.innerHTML = `<div class="card p-6 text-crit">${esc(e.message)}</div>`; }
}
render._t = 0;

/* A view that awaited data before painting must not overwrite a newer route that already rendered. */
function viewStale(v) { const cur = document.getElementById("view"); return !cur || cur !== v || v.dataset.rt !== String(render._t); }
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
    ["OpenVAS", !!(ig.openvas && ig.openvas.enabled), ig.openvas && ig.openvas.host ? `${ig.openvas.host}:${ig.openvas.port || "9390"}` : "not configured"]];
  return `<div class="card p-5 flex flex-col"><div class="flex items-center justify-between mb-3"><span class="text-[13.5px] font-medium">Integration health</span>
      <span class="inline-flex items-center gap-1.5 text-[12px] ${solid ? "text-good" : "text-warn"}"><span class="size-1.5 rounded-full ${solid ? "bg-good" : "bg-warn"}"></span>${solid ? "Solid" : "Partial"}</span></div>
    <div class="divide-y divide-border/70">${rows.map(([k, ok, hint]) => `<div class="flex items-center gap-3 py-2"><span class="text-[13px] w-24 shrink-0">${k}</span><span class="text-[11.5px] text-muted truncate flex-1 font-mono">${esc((hint || "").slice(0, 38))}</span>
      <span class="inline-flex items-center gap-1.5 text-[12px] ${ok ? "text-good" : "text-muted"}"><span class="size-1.5 rounded-full ${ok ? "bg-good" : "bg-muted/50"}"></span>${ok ? "Online" : "Off"}</span></div>`).join("")}</div>
    <a href="#connectors" class="mt-auto pt-3 text-accent text-[12.5px] font-medium hover:underline">Manage engines &amp; connectors</a></div>`;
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
    tnodes += `<g><circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="${compact ? 14 : 11}" fill="#eef2f8" stroke="${t.enabled ? "#2f6bed" : "#98a2b3"}" stroke-width="2"/>
      ${compact ? "" : `<text x="${tx.toFixed(1)}" y="${(ty + (Math.sin(ang) >= 0 ? 27 : -19)).toFixed(1)}" text-anchor="middle" fill="#3f4b5a" font-size="12" font-weight="600" font-family="Inter, sans-serif">${esc(t.label.slice(0, 24))}</text>
      <text x="${tx.toFixed(1)}" y="${(ty + (Math.sin(ang) >= 0 ? 40 : -32)).toFixed(1)}" text-anchor="middle" fill="#8c84a6" font-size="10" font-family="JetBrains Mono, monospace">${esc(t.value.slice(0, 26))} · ${t.host_count}</text>`}</g>`;
  });
  return `<svg viewBox="0 0 1080 720" class="w-full h-full" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Attack surface topology">
    ${edges}<circle cx="${cx}" cy="${cy}" r="${compact ? 34 : 30}" fill="#e8f1ff" stroke="#2f6bed" stroke-width="2"/>
    ${compact ? "" : `<text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="#16202c" font-size="12" font-weight="600" font-family="Inter, sans-serif">Perimeter</text>`}${tnodes}${hnodes}</svg>`;
}

/* ---------- Surface Command query pages — "All IP Addresses" / "All Network Services" (r7_7 / r7_12) ---------- */
const cloudOf = (o) => /amazon|\baws\b/i.test(o || "") ? "AWS" : /google|\bgcp\b/i.test(o || "") ? "Google Cloud" : /azure|microsoft/i.test(o || "") ? "Azure" : /cloudflare/i.test(o || "") ? "Cloudflare" : /oracle/i.test(o || "") ? "Oracle Cloud" : "";
const WF_ITEMS = ["Add to Surface Inventory", "Send Email", "Create ServiceNow Ticket", "Tag Object", "Send User Request"];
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
function wfMenu(type, ip, noHost) {
  const heading = type === "IPADDRESS" ? "External IP address actions" : `${esc(type)} actions`;
  return `<div data-qmpop="${esc(ip || "")}" class="hidden absolute right-2 top-9 z-30 w-[320px] card p-1.5 text-[13px] bg-white text-left font-normal">
  ${noHost ? "" : `<button data-qm="__fullhost" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2"><span class="flex-1">Open Full Asset View</span>${ph("arrow-square-out", "text-[13px] text-muted shrink-0")}</button>`}
  <div class="px-3 pt-2.5 pb-1 text-[10.5px] uppercase tracking-wide text-muted font-semibold">${heading}</div>
  ${WF_ITEMS.map((t) => `<button data-qm="${esc(t)}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2"><span class="flex-1 truncate">${esc(t)}</span>${ph("arrow-square-out", "text-[13px] text-muted shrink-0")}</button>`).join("")}</div>`;
}
document.addEventListener("click", () => document.querySelectorAll("[data-qmpop]").forEach((p) => p.classList.add("hidden")));
/* functional workflow runner — each action opens a real modal, records the action against the target and proves it landed. */
function wfLog(entry) { const l = store.get("aether.wflog", []); l.unshift(Object.assign({ at: new Date().toISOString() }, entry)); store.set("aether.wflog", l.slice(0, 200)); }
async function runWorkflow(label, target) {
  target = target || "";
  const inp = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors";
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(target) || target.includes(":");
  const spec = {
    "Add to Surface Inventory": { icon: "database", verb: "Add to inventory", hint: "Confirms this object belongs to your external attack surface and registers it in the inventory.", field: ["LOB / business unit (optional)", "e.g. Core Network"],
      run: async (v) => { if (!isIp) throw new Error(`Surface inventory tracks discovered addresses — “${target || "this object"}” is not one. Open the asset it was observed on and attribute that address instead.`); await api("/attribution", { method: "POST", body: { ip: target, attribution: "owned" } }); return `${target} added to the surface inventory${v ? ` · ${v}` : ""}`; } },
    "Send Email": { icon: "envelope", verb: "Send", hint: "Notify an owner about this object.", field: ["Recipient", "analyst@example.com"],
      run: async () => { throw new Error("This build delivers alerts over webhook / Teams / Splunk, not email — no message was sent."); } },
    "Create ServiceNow Ticket": { icon: "gear", verb: "Create ticket", hint: "Opens a ServiceNow ticket pre-filled with this object's context.", field: ["Short description", "Remediation for " + (target || "asset")],
      run: async () => { throw new Error("ServiceNow is not connected in this app — no ticket was created."); } },
    "Tag Object": { icon: "tag", verb: "Apply tags", hint: "Tags group assets across queries and workflows. Choose from the Settings tag library or type your own.", field: ["Tags", "comma separated"], tags: true,
      run: async (v) => { if (!isIp) throw new Error(`Tags are stored against assets by address — “${target || "this object"}” has no address to tag.`); await api(`/host/${encodeURIComponent(target)}/tags`, { method: "PUT", body: { tags: v } }); regTags(v); state.tagCatalog = null; return `Tagged ${target} “${v}”`; } },
    "Send User Request": { icon: "user-plus", verb: "Request", hint: "Ask the owner to confirm or remediate.", field: ["Owner / email", "owner@example.com"],
      run: async () => { throw new Error("No user-request endpoint in this build — nothing was sent to the owner."); } },
  }[label];
  if (!spec) { toast(`Workflow “${label}” has no handler in this build.`); return; }
  const back = el(`<div class="fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(460px,94vw)] card p-0 overflow-hidden">
    <div class="px-5 py-4 border-b border-border flex items-center gap-2.5">${ph(spec.icon, "text-[18px] text-accent")}<div class="text-[15px] font-semibold">${esc(label)}</div>
      <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[16px]")}</button></div>
    <form data-form class="p-5 space-y-3">
      <div class="text-[12.5px] text-muted">${esc(spec.hint)}</div>
      ${target ? `<div class="text-[12.5px]">Object: <span class="font-mono text-fg2">${esc(target)}</span></div>` : ""}
      <label class="block"><span class="text-[12px] text-fg2">${esc(spec.field[0])}</span><input data-f ${spec.tags ? 'list="wf-taglib"' : ""} placeholder="${esc(spec.field[1])}" class="${inp} mt-1.5" ${spec.run && ["Add to Surface Inventory"].includes(label) ? "" : "required"}/></label>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x class="btn btn-ghost h-10 px-4">Cancel</button><button type="submit" class="btn btn-accent h-10 px-5">${esc(spec.verb)}</button></div></form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x]").forEach((b) => b.onclick = close);
  if (spec.tags) {
    const dl = el(`<datalist id="wf-taglib"></datalist>`);
    panel.append(dl);
    api("/tags").then((d) => { dl.innerHTML = (d.library || []).map((t) => `<option value="${esc(t)}"></option>`).join(""); }).catch(() => {});
  }
  panel.querySelector("[data-form]").onsubmit = async (e) => {
    e.preventDefault();
    const v = panel.querySelector("[data-f]").value.trim();
    const btn = panel.querySelector("[type=submit]"); btn.disabled = true;
    try {
      const msg = await spec.run(spec.tags ? v : (v || spec.field[1]));
      wfLog({ action: label, target, detail: v }); toast(msg); close(); render();
    } catch (err) { toast(err.message || "Action failed", true); btn.disabled = false; }
  };
  panel.querySelector("[data-f]").focus();
}
/* a tag typed on a seed or asset joins the shared library so it is suggested next time */
function regTags(names) { const list = [...new Set(String(names || "").split(",").map((x) => x.trim()).filter(Boolean))];
  if (!list.length) return Promise.resolve();
  return Promise.all(list.map((name) => api("/tags", { method: "POST", body: { name } }).catch(() => null))); }

/* ---------- Seeds: detail drawer + Add Seeds modal (used by the Seeds tab and Configuration) ---------- */
/* a seed click jumps to the assets discovered under it with the filter applied (not the scope panel) */
function seedAssetsUrl(t) {
  if (t.id) return `#assets?target=${t.id}`;
  const v = encodeURIComponent(t.value || "");
  return t.kind === "cidr" ? `#assets?cidr=${v}` : t.kind === "domain" || t.kind === "subdomain" ? `#assets?domain=${v}` : `#assets?ips=${v}`;
}
function openSeedPanel(t) {
  const yesno = (b) => b ? '<span style="color:#1e7f4f;font-weight:600">Yes</span>' : '<span style="color:#6b7280">No</span>';
  const body = `${dprop("Seed", `<span class="font-mono">${esc(t.value)}</span>`)}
    ${dprop("Label", esc(t.label || t.value))}
    ${dprop("Type", esc(t.kind || "host"))}
    ${dprop("Owner", esc(t.owner || "—"))}
    ${dprop("Tags", (t.tags || "").split(",").filter(Boolean).map((x) => `<span class="inline-flex items-center rounded-full border border-border px-2 py-0.5 text-[11.5px] text-fg2 mr-1.5">${esc(x.trim())}</span>`).join("") || '<span class="text-muted">none</span>')}
    ${dprop("LOB", esc(t.lob || "—"))}
    ${dprop("Scope size", `<span class="tnum">${fmt(t.scope_size || 0)}</span> address(es)`)}
    ${dprop("Enabled", yesno(t.enabled))}
    ${dprop("Repeat", t.schedule_minutes ? `every ${t.schedule_minutes / 60} hour${t.schedule_minutes === 60 ? "" : "s"}` : "manual")}
    ${dprop("Live hosts", `<span class="tnum">${fmt(t.hosts_up || 0)}</span><span class="text-[12px] text-muted ml-2">up hosts discovered by scans in this seed</span>`)}
    ${dprop("Open ports", `<span class="tnum">${fmt(t.open_ports || 0)}</span><span class="text-[12px] text-muted ml-2">currently open ports on those hosts</span>`)}
    ${dprop("Created", dform(t.created_at))}
    ${dprop("Last scan", `${t.last_scan_at ? rel(t.last_scan_at) : "never"}${t.last_scan_status ? ` <span class="text-[12px] ml-1 ${t.last_scan_status === "error" ? "text-crit" : "text-good"}">(${esc(t.last_scan_status)})</span>` : ""}`)}
    <div class="mt-4 flex flex-wrap gap-2">
      <button data-seedscan="${t.id}" class="btn btn-accent inline-flex items-center gap-2 h-10 px-4">${ph("play", "text-[13px]")}Scan now</button>
      <a href="${seedAssetsUrl(t)}" class="btn btn-ghost h-10 px-4 inline-flex items-center gap-2">${ph("globe-hemisphere-west", "text-[14px]")}View assets in this seed</a></div>`;
  const d = slideOver({ eyebrow: "Seed", icon: "crosshair", title: t.value || "Seed", body });
  d.panel.querySelectorAll("[data-seedscan]").forEach((b) => b.onclick = () => { d.close(); startScan(+b.dataset.seedscan); });
}
function openAddSeedsModal(onDone, surface = "external") {
  const seedKinds = [["domain", "Domain"], ["subdomain", "Sub-domain"], ["ip", "IP address"], ["cidr", "CIDR / subnet"], ["range", "IP range"]];
  const back = el(`<div class="fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(620px,94vw)] max-h-[88vh] overflow-y-auto card p-0">
    <div class="px-6 py-4 border-b border-border flex items-center gap-2.5 sticky top-0 bg-white z-10">${ph("crosshair", "text-[18px] text-accent")}<div class="text-[16px] font-semibold">Add Seeds</div>
      <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[18px]")}</button></div>
    <div class="p-6 space-y-4">
      <details class="rounded-xl border border-border bg-surface2/40 px-4 py-3 text-[12.5px] text-fg2 open:mb-1">
        <summary class="cursor-pointer select-none font-medium text-fg">How to enter seeds<span class="ml-1.5 text-muted">(formats and examples)</span></summary>
        <ul class="mt-2.5 space-y-1.5 list-disc pl-4">
          <li><b>One seed per line</b> (spaces/commas also separate entries).</li>
          <li><b>Public IP subnet / CIDR:</b> <span class="font-mono">203.0.113.0/24</span> — enter several subnets on separate lines.</li>
          <li><b>Public IP range:</b> <span class="font-mono">203.0.113.10-203.0.113.250</span> (start-end, both addresses included).</li>
          <li><b>Single IP:</b> <span class="font-mono">203.0.113.7</span>.</li>
          <li><b>Domain / sub-domain:</b> <span class="font-mono">example.com</span> or <span class="font-mono">shop.example.com</span> — sub-domains are enumerated passively (Amass / crt.sh / OSINT) and resolved.</li>
          <li><b>ASN:</b> enter as <span class="font-mono">AS9583</span> or <span class="font-mono">asn:9583</span> — with asnmap installed its announced CIDRs are expanded and scanned; otherwise add the org's public ranges as CIDR seeds.</li>
        </ul></details>
      <textarea data-txt rows="8" placeholder="Example:&#10;mydomain.com&#10;203.0.113.0/24&#10;198.51.100.10-198.51.100.50&#10;192.0.2.7" class="w-full rounded-xl border border-border bg-surface px-3 py-2.5 text-[13px] font-mono outline-none focus:border-borderStrong resize-y"></textarea>
      <div class="grid grid-cols-2 gap-3">
        <label class="block"><span class="text-[12px] text-fg2">Owner</span><input data-owner placeholder="Team or business unit" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">LOB</span><input data-lob placeholder="Line of business (optional)" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Tags</span><input data-tags list="seed-taglib" placeholder="comma separated — new names are suggested later" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Detect type as</span><select data-kind class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none cursor-pointer"><option value="auto">Auto-detect</option>${seedKinds.map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}<option value="asn">ASN</option></select></label></div>
      <div data-stat class="text-[12.5px] text-muted tnum">0 seeds added</div>
      <div data-err class="hidden rounded-xl border border-crit/30 bg-crit/8 px-3.5 py-2.5 text-[12.5px] text-crit"></div>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x2 class="btn btn-ghost h-10 px-5">Cancel</button><button type="button" data-add class="btn btn-accent h-10 px-5 inline-flex items-center gap-2">${ph("plus", "text-[14px]")}Add Seeds</button></div></div></div>`);
  document.body.append(back, panel);
  const dl = el(`<datalist id="seed-taglib"></datalist>`); panel.append(dl);
  api("/tags").then((d) => { dl.innerHTML = (d.library || []).map((t) => `<option value="${esc(t)}"></option>`).join(""); }).catch(() => {});
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x],[data-x2]").forEach((b) => b.onclick = close);
  const detect = (v) => /^as[n:]?\d+$/i.test(v.replace(/[\s.]/g, "")) && !/^(\d{1,3}\.){3}/.test(v) ? "asn" : /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ? "ip" : /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/.test(v) ? "cidr" : /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}-\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(v) ? "range" : /^\d+\.\d+\.\d+\.\d+\/\d+/.test(v) ? "cidr" : (v.match(/\./g) || []).length >= 1 ? "host" : "host";
  const errB = panel.querySelector("[data-err]"), stat = panel.querySelector("[data-stat]");
  panel.querySelector("[data-add]").onclick = async () => {
    const kindSel = panel.querySelector("[data-kind]").value;
    const list = [...new Set(panel.querySelector("[data-txt]").value.split(/[\n,\s]+/).map((s) => s.trim()).filter(Boolean))];
    errB.classList.add("hidden");
    if (!list.length) { errB.textContent = "Enter at least one seed."; errB.classList.remove("hidden"); return; }
    const btn = panel.querySelector("[data-add]"); btn.disabled = true;
    const owner = panel.querySelector("[data-owner]").value, lob = panel.querySelector("[data-lob]").value, tags = panel.querySelector("[data-tags]").value;
    let added = 0; const errs = [];
    for (const v of list) {
      const kind = kindSel === "auto" ? detect(v) : kindSel;
      try { const res = await api("/targets", { method: "POST", body: { value: v, label: v, owner, lob, tags, kind, surface } }); if (tags) regTags(tags); state.tagCatalog = null; added++; stat.textContent = `${added} seed${added === 1 ? "" : "s"} added${res.scan_started ? " · scan started" : ""}`; }
      catch (e) { errs.push(`${v}: ${e.message}`); }
    }
    btn.disabled = false;
    if (errs.length) { errB.innerHTML = errs.map(esc).join("<br/>"); errB.classList.remove("hidden"); }
    if (added) { toast(`${added} seed${added === 1 ? "" : "s"} added`); if (onDone) onDone(); if (!errs.length) close(); }
  };
  // Enter submits: a single-line (one seed) textarea submits on Enter; Cmd/Ctrl+Enter always submits.
  panel.querySelector("[data-txt]").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const multiline = e.target.value.includes("\n");
    if ((e.metaKey || e.ctrlKey) || !multiline) { e.preventDefault(); panel.querySelector("[data-add]").click(); }
  });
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

/* Discovery attribution control: mark a discovered host owned / third-party / out-of-scope (Rapid7 parity). */
const ATTRS = [["unverified", "Unverified"], ["owned", "Owned"], ["third-party", "Third-party"], ["out-of-scope", "Out of scope"]];
const ATTR_COLOR = { unverified: "#c77700;background:#fdf1e7", owned: "#1e7f4f;background:#dcefe4", "third-party": "#2b4bf2;background:#e7ecfe", "out-of-scope": "#6b7280;background:#eef0f3" };
function attrSelect(ip, value, cloudHint) {
  const v = value || "unverified";
  // when a cloud/SaaS network is detected and the asset is still unverified, hint that it is likely third-party
  const hint = cloudHint && v === "unverified" ? `<span class="block text-[10.5px] text-muted mt-0.5">likely third-party (${esc(cloudHint)})</span>` : "";
  return `<select data-attr-ip="${esc(ip)}" class="h-7 rounded-[5px] border-0 px-2 text-[11.5px] font-medium outline-none cursor-pointer" style="color:${ATTR_COLOR[v]}">${ATTRS.map(([k, l]) => `<option value="${k}" ${k === v ? "selected" : ""}>${l}</option>`).join("")}</select>${hint}`;
}
if (!window.__attrEvents) {
  window.__attrEvents = true;
  document.addEventListener("change", async (e) => {
    const sel = e.target.closest("[data-attr-ip]"); if (!sel) return;
    const ip = sel.dataset.attrIp, value = sel.value;
    try { await api("/attribution", { method: "POST", body: { ip, attribution: value } }); sel.style.cssText = `color:${ATTR_COLOR[value]}`; toast(`${ip} marked ${value}`); }
    catch (err) { toast(err.message, true); }
  });
}

/* Custom tags: typed on a seed or an asset, collected into a shared library, shown as an editable column cell. */
function tagsCell(ip, tagsStr) {
  const tags = String(tagsStr || "").split(",").map((t) => t.trim()).filter(Boolean);
  return `<span class="inline-flex flex-wrap items-center gap-1" data-tags-cell="${esc(ip)}" data-tags="${esc(tags.join(","))}">${tags.map((t) => `<span class="inline-flex items-center rounded-[4px] px-1.5 py-0.5 text-[11px] font-medium bg-accent/10 text-accent">${esc(t)}</span>`).join("")}<button data-tags-ip="${esc(ip)}" class="inline-grid place-items-center size-5 rounded border border-dashed border-border text-muted hover:text-accent hover:border-accent" title="Edit tags">${ph("plus", "text-[11px]")}</button></span>`;
}
if (!window.__tagEvents) {
  window.__tagEvents = true;
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-tags-ip]"); if (!b) return;
    e.preventDefault(); e.stopPropagation();
    const ip = b.dataset.tagsIp, cell = b.closest("[data-tags-cell]");
    const current = new Set(String(cell?.dataset.tags || "").split(",").map((t) => t.trim()).filter(Boolean));
    let cat = state.tagCatalog;
    if (!cat) { try { cat = state.tagCatalog = (await api("/tags")).library || []; } catch (_e) { cat = []; } }
    const opts = [...new Set([...cat, ...current])].map((t) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-tg value="${esc(t)}" ${current.has(t) ? "checked" : ""}/><span class="truncate">${esc(t)}</span></label>`).join("");
    const pop = qsMenu(b, `<div class="px-2 pt-2 pb-1 text-[11px] text-muted">Tags for ${esc(ip)}</div><div class="max-h-56 overflow-y-auto">${opts || '<div class="px-2 py-2 text-muted text-[12px]">No tags yet — type a new one below.</div>'}</div><div class="border-t border-border mt-1 pt-1.5 px-1"><input data-tgnew placeholder="+ new tag, Enter" class="w-full h-8 rounded-lg border border-border px-2 text-[12px] outline-none"/></div><div class="border-t border-border mt-1.5 pt-1.5 flex justify-end"><button data-tgsave class="btn btn-accent h-8 px-3 text-[12px]">Save</button></div>`);
    const input = pop.querySelector("[data-tgnew]");
    input.onkeydown = (ev) => { if (ev.key === "Enter") { ev.preventDefault(); const val = input.value.trim(); if (val) { const lbl = document.createElement("label"); lbl.className = "flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"; lbl.innerHTML = `<input type="checkbox" data-tg value="${esc(val)}" checked/><span class="truncate">${esc(val)}</span>`; pop.querySelector(".max-h-56").appendChild(lbl); input.value = ""; } } };
    pop.querySelector("[data-tgsave]").onclick = async () => {
      const chosen = [...pop.querySelectorAll("[data-tg]:checked")].map((x) => x.value);
      try { await api(`/host/${encodeURIComponent(ip)}/tags`, { method: "PUT", body: { tags: chosen } }); regTags(chosen.join(",")); if (cell) cell.outerHTML = tagsCell(ip, chosen.join(",")); state.tagCatalog = null; toast("Tags updated"); } catch (err) { toast(err.message, true); }
      pop.remove();
    };
  });
}

/* Shared column filters use values already present in the table and support multi-select. */
const _tableColFilters = new Map();
function installTableColumnFilters(root = document) {
  root.querySelectorAll("table").forEach((table) => {
    if (table.dataset.nativeFilters === "1") return;  // qpage tables carry their own filter/sort integrated with pagination
    const tableKey = table.id || (table.closest(".card,.r7card")?.querySelector("h1,h2,h3,[data-table-title]")?.textContent || "table") + ":" + [...table.querySelectorAll("th")].map((x) => x.textContent.trim()).join("|");
    table.dataset.columnFilterKey = tableKey;
    const filters = _tableColFilters.get(tableKey) || {};
    table.querySelectorAll("thead th").forEach((th, i) => {
      const label = (th.textContent || "").replace(/\s+/g, " ").trim();
      if (!label || th.querySelector("[data-col-filter]")) return;
      const b = document.createElement("button"); b.type = "button"; b.dataset.colFilter = String(i); b.title = `Filter ${label}`; b.setAttribute("aria-label", `Filter ${label}`);
      b.className = `ml-1.5 inline-grid place-items-center size-6 rounded-md align-middle ${filters[i] ? "text-accent bg-accent/10" : "text-muted hover:bg-surface2"}`;
      b.innerHTML = '<i class="ph ph-funnel-simple text-[13px]"></i>'; th.appendChild(b);
    });
    const apply = () => table.querySelectorAll("tbody tr").forEach((tr) => {
      const cells = tr.querySelectorAll("td");
      tr.hidden = Object.entries(filters).some(([idx, selected]) => selected?.length && !selected.includes((cells[+idx]?.textContent || "").replace(/\s+/g, " ").trim()));
    });
    apply();
  });
}
if (!window.__tableColumnFilterEvents) {
  window.__tableColumnFilterEvents = true;
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-col-filter]"); if (!b) return;
    e.preventDefault(); e.stopPropagation();
    const table = b.closest("table"), key = table?.dataset.columnFilterKey, idx = b.dataset.colFilter;
    if (!table || !key) return;
    const th = b.closest("th"), label = (th.textContent || "").replace(/\s+/g, " ").trim();
    const cells = [...table.querySelectorAll("tbody tr")].map((tr) => (tr.querySelectorAll("td")[+idx]?.textContent || "").replace(/\s+/g, " ").trim());
    const values = [...new Set(cells.filter(Boolean))].sort((a, c) => a.localeCompare(c, undefined, { numeric: true, sensitivity: "base" }));
    const selected = (_tableColFilters.get(key) || {})[idx] || [];
    const options = values.map((value) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-col-value value="${esc(value)}" ${selected.includes(value) ? "checked" : ""}/><span class="truncate">${esc(value)}</span></label>`).join("");
    const pop = qsMenu(b, `<div class="px-2 pt-2 pb-1 text-[11px] text-muted">Filter ${esc(label)}</div><div class="flex gap-2 px-2 py-1 text-[11px]"><button type="button" data-col-select-all class="text-accent">Select all</button><button type="button" data-col-select-none class="text-muted">Clear</button></div><div class="max-h-64 overflow-y-auto">${options || '<div class="px-2 py-2 text-muted">No values available</div>'}</div><div class="border-t border-border mt-1 pt-1 flex justify-end"><button type="button" data-col-done class="btn btn-accent h-8 px-3 text-[12px]">Apply</button></div>`);
    const update = () => { const fs = _tableColFilters.get(key) || {}; const checked = [...pop.querySelectorAll("[data-col-value]:checked")].map((x) => x.value); if (checked.length === values.length || !checked.length) delete fs[idx]; else fs[idx] = checked; _tableColFilters.set(key, fs); const active = !!fs[idx]; b.className = `ml-1.5 inline-grid place-items-center size-6 rounded-md align-middle ${active ? "text-accent bg-accent/10" : "text-muted hover:bg-surface2"}`; table.querySelectorAll("tbody tr").forEach((tr) => { const cells = tr.querySelectorAll("td"); tr.hidden = Object.entries(fs).some(([col, vals]) => vals?.length && !vals.includes((cells[+col]?.textContent || "").replace(/\s+/g, " ").trim())); }); };
    pop.querySelectorAll("[data-col-value]").forEach((x) => x.onchange = update);
    pop.querySelector("[data-col-select-all]").onclick = () => { pop.querySelectorAll("[data-col-value]").forEach((x) => x.checked = true); update(); };
    pop.querySelector("[data-col-select-none]").onclick = () => { pop.querySelectorAll("[data-col-value]").forEach((x) => x.checked = false); update(); };
    pop.querySelector("[data-col-done]").onclick = () => pop.remove();
  });
  const obs = new MutationObserver(() => installTableColumnFilters());
  obs.observe(document.getElementById("app") || document.body, { childList: true, subtree: true });
}

async function qpage(v, key, title, wfType, heads, sortCol, fetch_, rowHtml, emptyMsg) {
  if (viewStale(v)) return;   // the caller awaited data; a newer route may already own #view
  const plainHeads = heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
  const st = state[key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {}, colFilters: {} }, state[key] || {});
  if (!st.hidden) st.hidden = {};
  if (!st.colFilters) st.colFilters = {};
  document.querySelectorAll("#qs-bulk").forEach((b) => b.remove());
  const tid = "qt" + key;
  const now = new Date();
  const stamp = `Today ${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
  let seq = 0, allBuilt = []; const selRids = new Set();
  const qh = (label, i) => { const active = st.sort && st.sort.i === i; const g = active ? ph(st.sort.dir > 0 ? "caret-up" : "caret-down", "text-[13px]") : ph("arrows-down-up", "text-[12px]"); const filtered = !!(st.colFilters[i] && st.colFilters[i].length); return `<th data-sort="${i}" title="Sort by ${esc(plainHeads[i])}" class="qth group px-2 py-3 font-medium text-fg2 whitespace-nowrap first:pl-5 last:pr-5 cursor-pointer select-none">${label}<span class="ml-1.5 inline-flex align-middle ${active ? "text-accent" : "text-muted opacity-0 group-hover:opacity-70 transition-opacity"}">${g}</span><button type="button" data-qfilter="${i}" title="Filter ${esc(plainHeads[i])}" class="ml-1 inline-grid place-items-center size-5 rounded align-middle transition-opacity ${filtered ? "text-accent bg-accent/10" : "text-muted opacity-0 group-hover:opacity-70 hover:bg-surface2"}">${ph("funnel-simple", "text-[12px]")}</button></th>`; };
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
    <div class="overflow-x-auto"><table id="${tid}" data-native-filters="1" class="text-[13px] w-full min-w-[980px]"><thead>${headRow()}</thead>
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
    v.querySelectorAll("[data-qmpop] [data-qm]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const pop = b.closest("[data-qmpop]"); pop.classList.add("hidden"); const who = pop.dataset.qmpop || ""; if (b.dataset.qm === "__fullhost") { if (who) openHost(who); else toast("No asset selected.", true); } else runWorkflow(b.dataset.qm, who); });
    v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => c.onchange = syncBulk);
  };
  const cellText = (b, i) => (b.cells[i] == null ? "" : String(b.cells[i])).replace(/\s+/g, " ").trim();
  const openColFilter = (anchor, i) => {
    const values = [...new Set(allBuilt.map((b) => cellText(b, i)).filter(Boolean))].sort((a, c) => a.localeCompare(c, undefined, { numeric: true, sensitivity: "base" }));
    const sel = st.colFilters[i] || [];
    const opts = values.map((val) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-cv value="${esc(val)}" ${sel.includes(val) ? "checked" : ""}/><span class="truncate">${esc(val)}</span></label>`).join("");
    const pop = qsMenu(anchor, `<div class="px-2 pt-2 pb-1 text-[11px] text-muted">Filter ${esc(plainHeads[i])}</div><div class="flex gap-3 px-2 py-1 text-[11px]"><button type="button" data-ca class="text-accent">Select all</button><button type="button" data-cn class="text-muted">Clear</button></div><div class="max-h-64 overflow-y-auto">${opts || '<div class="px-2 py-2 text-muted">No values available</div>'}</div><div class="border-t border-border mt-1 pt-1 flex justify-end"><button type="button" data-cd class="btn btn-accent h-8 px-3 text-[12px]">Apply</button></div>`);
    const applyNow = () => { const checked = [...pop.querySelectorAll("[data-cv]:checked")].map((x) => x.value); if (!checked.length || checked.length === values.length) delete st.colFilters[i]; else st.colFilters[i] = checked; st.page = 1; paintHead(); load(); };
    pop.querySelector("[data-ca]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => x.checked = true);
    pop.querySelector("[data-cn]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => x.checked = false);
    pop.querySelector("[data-cd]").onclick = () => { applyNow(); pop.remove(); };
  };
  const paintHead = () => { v.querySelector("thead").innerHTML = headRow(); $("#q-all", v).onchange = (e) => { v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => { c.checked = e.target.checked; }); syncBulk(); }; v.querySelectorAll("[data-sort]").forEach((th) => th.onclick = () => { const i = +th.dataset.sort; st.sort = (st.sort && st.sort.i === i) ? { i, dir: -st.sort.dir } : { i, dir: 1 }; paintHead(); applyHide(); load(); }); v.querySelectorAll("[data-qfilter]").forEach((b) => b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openColFilter(b, +b.dataset.qfilter); }); $("#q-cols", v).onclick = (e) => { e.stopPropagation(); openCols(e.currentTarget); }; };
  const openCols = (anchor) => { const html = `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Manage columns</div>` + heads.map((h, i) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-surface2 cursor-pointer"><input type="checkbox" data-hc="${i}" ${st.hidden[plainHeads[i]] ? "" : "checked"} class="size-3.5 accent-[#2b4bf2]"/><span class="truncate">${esc(plainHeads[i])}</span></label>`).join("") + `<div class="mt-1 border-t border-border pt-1"><button data-hreset class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 text-accent">Show all columns</button></div>`; const pop = qsMenu(anchor, html); pop.querySelectorAll("[data-hc]").forEach((cb) => cb.onchange = () => { const i = +cb.dataset.hc; if (cb.checked) delete st.hidden[plainHeads[i]]; else st.hidden[plainHeads[i]] = true; applyHide(); }); pop.querySelector("[data-hreset]").onclick = () => { st.hidden = {}; applyHide(); pop.remove(); }; };
  const vk = "aether.views." + key; const getSv = () => store.get(vk, []);
  const openSv = (anchor) => { const list = getSv(); const html = `<button data-svnew class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 text-accent">${ph("plus", "text-[14px]")}Save current view</button>` + (list.length ? `<div class="mt-1 border-t border-border pt-1 text-[11px] uppercase tracking-wide text-muted font-semibold px-2 py-1">Saved views</div>` + list.map((s, si) => `<div class="flex items-center gap-1 px-2 py-1.5 rounded-lg hover:bg-surface2"><button data-svapply="${si}" class="flex-1 text-left truncate">${esc(s.name)}</button><button data-svdel="${si}" class="text-muted hover:text-crit grid place-items-center size-6">${ph("trash", "text-[13px]")}</button></div>`).join("") : `<div class="px-2 py-2 text-[12px] text-muted">No saved views yet.</div>`); const pop = qsMenu(anchor, html); pop.querySelector("[data-svnew]").onclick = () => { const name = (prompt("Name this view", "") || "").trim(); if (!name) return; const l = getSv(); l.unshift({ name, q: st.q, sort: st.sort, hidden: st.hidden, colFilters: st.colFilters }); store.set(vk, l.slice(0, 20)); pop.remove(); toast("View saved — reapply it from Saved views"); }; pop.querySelectorAll("[data-svapply]").forEach((b) => b.onclick = () => { const s = getSv()[+b.dataset.svapply]; st.q = s.q || ""; st.sort = s.sort || null; st.hidden = s.hidden || {}; st.colFilters = s.colFilters || {}; st.page = 1; $("#q-q", v).value = st.q; $("#q-clear", v).classList.toggle("hidden", !st.q); paintHead(); applyHide(); updateChip(); load(); pop.remove(); }); pop.querySelectorAll("[data-svdel]").forEach((b) => b.onclick = () => { const l = getSv(); l.splice(+b.dataset.svdel, 1); store.set(vk, l); pop.remove(); openSv(anchor); }); };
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
    // native per-column value filters (multi-select) — applied before sort + pagination so counts stay correct
    const cf = Object.entries(st.colFilters || {}).filter(([, vals]) => vals && vals.length);
    if (cf.length) { built = built.filter((b) => cf.every(([i, vals]) => vals.includes(cellText(b, +i)))); serverPaged = false; }
    if (st.sort) { const { i, dir } = st.sort; const sv = (b) => { const x = (b.svals && b.svals[i] != null) ? b.svals[i] : b.cells[i]; return x == null ? "" : x; }; built.sort((a, b) => qsCmp(sv(a), sv(b)) * dir); }
    allBuilt = built; dispTotal = serverPaged ? dispTotal : built.length;
    const size = st.size, pages = Math.max(1, Math.ceil(dispTotal / size)); st.page = Math.min(Math.max(1, st.page), pages);
    const view = serverPaged ? built : built.slice((st.page - 1) * size, st.page * size);
    bodyEl.innerHTML = view.length ? view.map((b) => b.html.replace(/^(<tr[^>]*>)/, `$1<td class="pl-4 pr-1 py-3 align-middle w-9"><input type="checkbox" data-rid="${b.rid}" class="size-4 accent-[#2b4bf2]"/></td>`)).join("")
      : emptyRow(heads.length + 2, st.q ? "Nothing matches that filter." : emptyMsg, ["Run a scan", "#dashboard"]);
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
  $("#q-builder", v).onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const pop = qsMenu(anchor, `<button data-bcols class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("columns", "text-[14px]")}Manage columns</button><button data-bexp class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("download-simple", "text-[14px]")}Export CSV</button><button data-breset class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("arrows-clockwise", "text-[14px]")}Reset view</button>`); pop.querySelector("[data-bcols]").onclick = () => { pop.remove(); openCols($("#q-cols", v)); }; pop.querySelector("[data-bexp]").onclick = () => { pop.remove(); exportCsv(allBuilt); }; pop.querySelector("[data-breset]").onclick = () => { pop.remove(); st.q = ""; st.sort = null; st.hidden = {}; st.colFilters = {}; st.page = 1; $("#q-q", v).value = ""; $("#q-clear", v).classList.add("hidden"); paintHead(); applyHide(); updateChip(); load(); }; };
  bulk.querySelector("[data-bexp]").onclick = () => exportCsv(selBuilt());
  bulk.querySelector("[data-bclear]").onclick = () => { v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => { c.checked = false; }); const all = $("#q-all", v); if (all) all.checked = false; syncBulk(); };
  bulk.querySelector("[data-bwf]").onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const target = (selBuilt()[0] || {}).key || ""; const pop = qsMenu(anchor, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join("")); pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => { pop.remove(); runWorkflow(b.dataset.bw, target); }); };
  let tm; $("#q-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { st.q = e.target.value.trim(); st.page = 1; $("#q-clear", v).classList.toggle("hidden", !st.q); updateChip(); load(); }, 260); };
  await load();
}

const VIEWS = {
  /* ---------- Attack Surface overview — spec §1 (r7_1): hero + ratio bar + priority actions + external cards ---------- */
  async overview(v) {
    const [ov, dash, dm, ai, idres] = await Promise.all([
      api("/overview"), api("/dashboards").catch(() => null), api("/domains").catch(() => ({ rows: [], total: 0 })), api("/ai/summary").catch(() => null),
      api("/identities").catch(() => ({ rows: [] })),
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
    // identities come from what recon actually collected — OSINT e-mails and imported breach accounts, nothing inferred
    const idRows = (idres && idres.rows) || [];
    const PRIV_LOCAL = ["root", "admin", "administrator", "postmaster", "webmaster", "hostmaster", "abuse", "sysadmin", "devops", "security"];
    const nIds = idRows.length, nAdm = idRows.filter((r) => r.privileged || PRIV_LOCAL.includes(String(r.name || "").split("@")[0].toLowerCase())).length;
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
    const SF = ov.surfaces || { external: {}, internal: {} };
    const EDR = ov.edr || { configured: false, total: 0, protected: 0, missing: 0, rows: [] };
    const covPct = EDR.total ? Math.round((EDR.protected || 0) / EDR.total * 100) : 0;
    // Compact EDR coverage strip — one headline number, same visual weight as the boxes around it.
    const covTone = covPct >= 80 ? "#1e7f4f" : covPct >= 50 ? "#c77700" : "#b3261e";
    // EDR coverage as a compact box — one headline number, same shape as the surface tiles beside it.
    const edrStrip = () => {
      if (!EDR.configured) return `<button data-ovgo="connectors" class="r7card p-6 text-left hover:shadow-md transition-shadow">
        <div class="flex items-center gap-2.5 flex-wrap"><span style="color:${ORANGE}">${ph("shield-half", "text-[22px]")}</span><span class="text-[26px] leading-none font-bold tnum text-[#6b7280]">—</span><span class="text-[15px] text-[#6b7280]">EDR coverage</span></div>
        <div class="text-[14px] text-[#3c4048] mt-3 leading-snug">Connect the console inventory on the Connectors page</div></button>`;
      return `<button data-ovgo="assets" class="r7card p-6 text-left hover:shadow-md transition-shadow">
        <div class="flex items-center gap-2.5 flex-wrap"><span style="color:${ORANGE}">${ph("shield-half", "text-[22px]")}</span><span class="text-[26px] leading-none font-bold tnum" style="color:${covTone}">${covPct}%</span><span class="text-[15px] text-[#6b7280]">EDR coverage</span></div>
        <div class="text-[14px] text-[#3c4048] mt-3 leading-snug">${fmt(EDR.protected)} of ${fmt(EDR.total)} live assets protected${EDR.missing ? ` · ${fmt(EDR.missing)} without an agent` : ""}</div></button>`;
    };
    const surfCard = (surf) => `<div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-6">
        ${extCard("crosshair", surf.targets || 0, "Seeds", "Active scopes feeding this surface", "attacksurface?tab=seeds")}
        ${extCard("hard-drives", surf.hosts || 0, "Live hosts", "Reachable assets on this surface", "assets")}
        ${extCard("plugs-connected", surf.open_ports || 0, "Open ports", "Listening services discovered", "qservices")}
        ${extCard("warning", surf.vulns || 0, "Open findings", "Unresolved vulnerabilities", "vulns")}</div>`;
    // Active scanning is truth; passive intelligence is an unverified delta — stated once, up front.
    const ev = ov.evidence || {};
    const evNum = (n, unit) => `<span class="font-semibold tnum">${fmt(n || 0)}</span> <span class="text-[#6b7280]">${unit}</span>`;
    const evStrip = `<div class="r7card px-5 py-3 flex flex-wrap items-center gap-x-7 gap-y-2 text-[12.5px] text-[#3c4048]">
        <span class="eyebrow">Evidence</span>
        <button data-ev="active" class="inline-flex items-center gap-1.5 text-good hover:underline" title="Open the services we proved with an active scan">${ph("check-circle", "text-[14px]")} Measured by our scans · ${evNum((ev.ports || {}).active, "services")} · ${evNum((ev.vulns || {}).active, "findings")}</button>
        <button data-ev="passive" class="inline-flex items-center gap-1.5 text-info hover:underline" title="Open the services only a third-party database claims">${ph("binoculars", "text-[14px]")} Passive intel, not confirmed by us · ${evNum((ev.ports || {}).passive, "services")} · ${evNum((ev.vulns || {}).passive, "findings")}</button>
        <span class="ml-auto text-muted">${ph("hard-drives", "text-[13px]")} ${(ev.hosts || {}).active || 0} hosts proved live · ${(ev.hosts || {}).passive || 0} known only from databases</span></div>`;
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
              ${statLink(nAdm, "Privileged Identities", "identities")}
            </div></div></div></div>
      ${evStrip}
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">Priority Actions</div><a href="#dashboards" class="r7btn">View Dashboards</a></div>
      <div class="grid md:grid-cols-2 xl:grid-cols-4 gap-6">
        ${prioCard("shield-warning", (ov.vulns || {}).kev || 0, "Known-exploited vulnerabilities", "CISA KEV findings on your surface — remediate these first", "#vulns?kev=1")}
        ${prioCard("plugs-connected", ov.risky_ports || 0, "High-risk services exposed", "Risky services reachable from the internet — review and restrict", "#qservices")}
        ${prioCard("certificate", (tls.expired || 0) + (tls.month || 0), "Certificates expired or expiring", "TLS certificates expired or expiring within 30 days — renew them", "#certificates")}
        ${prioCard("git-diff", ov.changes_7d || 0, "Changes / deviations (7d)", "Ports, hosts and findings that moved since the baseline — review the deltas", "#changes")}
      </div>
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">External Attack Surface</div><a href="#attacksurface" class="r7btn">View All</a></div>
      <div class="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-6">
        ${extCard("globe-hemisphere-west", nDoms, "Domains", "Externally accessible domains and subdomains", "domains")}
        ${extCard("wifi-high", nIps, "IP Addresses", "Externally accessible hosts", "qips")}
        ${extCard("certificate", nCerts, "Certificates", "SSL Certificates on external hosts", "certificates")}
        ${extCard("plugs-connected", nSvc, "Services", "Running services exposed on external hosts", "qservices")}
        ${edrStrip()}
      </div>
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">Internal Attack Surface</div><a href="#assets" class="r7btn">View All</a></div>
      ${surfCard(SF.internal || {})}
      <div class="flex flex-wrap items-center justify-between gap-3 pt-6 mt-4 border-t border-[#e4e6eb]">
        <div class="flex items-center gap-3 text-[14px] text-[#3c4048]">Need assistance?<a href="#settings" class="r7btn !rounded-[14px]">Contact your Platform Administrator</a></div>
        <div class="flex items-center gap-3 text-[14px] text-[#3c4048]">Thoughts on this experience?<button id="ov-fb" class="r7btn !rounded-[14px]">Give Feedback</button></div></div></div>`;
    v.querySelectorAll("[data-ovgo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.ovgo; });
    v.querySelectorAll("[data-aigo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.aigo; });
    $("#ov-query", v).onclick = () => { location.hash = "qips"; };
    v.querySelectorAll("[data-ev]").forEach((b) => b.onclick = () => { location.hash = `#ports?evidence=${b.dataset.ev}`; });
    $("#ov-info", v).onclick = () => toast("Understanding your data — counts group every unified object by type: assets, identities, and external discoveries.");
    $("#ov-fb", v).onclick = () => toast("Thanks — feedback captured for this view.");
  },

  async dashboard(v) {
    /* Scan Console (Dashboard 2) — Rapid7 Tasks layout: status tabs over a live task list, one task per seed. */
    const TABS = [["all", "All"], ["active", "Active"], ["processing", "Processing"], ["scheduled", "Scheduled"], ["recurring", "Recurring"], ["failed", "Failed"], ["completed", "Completed"]];
    if (!TABS.some(([k]) => k === state.scTab)) state.scTab = "all";
    let SQ = { targets: [] }, s = { jobs: [], runs: [] };
    const build = () => { const live = {}; (s.jobs || []).filter((j) => j.running).forEach((j) => { if (j.target_id) live[j.target_id] = j; });
      return (SQ.targets || []).map((t) => ({ ...t, job: live[t.id] || null, live: live[t.id] ? "running" : t.status, lastSt: t.last_scan_status || (t.last_scan_at ? "ok" : "never"), recurring: !!t.schedule_minutes })); };
    const inTab = (rows, tab) => tab === "all" ? rows
      : tab === "active" ? rows.filter((r) => r.live === "running")
      : tab === "processing" ? rows.filter((r) => r.live === "pending")
      : tab === "scheduled" ? rows.filter((r) => r.live === "scheduled")
      : tab === "recurring" ? rows.filter((r) => r.recurring)
      : tab === "failed" ? rows.filter((r) => r.lastSt === "error" || r.lastSt === "cancelled")
      : rows.filter((r) => r.lastSt === "ok" && r.live !== "running");
    const STP = { running: ["Running", "#2f6bed", "#e7ecfe"], pending: ["Pending", "#c77700", "#fdf1e7"], scheduled: ["Scheduled", "#2b4bf2", "#eef3fb"], idle: ["Idle", "#6b7280", "#eef0f3"] };
    const LST = { ok: ["Completed", "#1e7f4f", "#dcefe4", "check-circle"], error: ["Failed", "#b3261e", "#fbe9e1", "warning-octagon"], cancelled: ["Cancelled", "#6b7280", "#eef0f3", "prohibit"], never: ["Never run", "#6b7280", "#eef0f3", "question"] };
    const pill = (m) => `<span class="inline-flex items-center gap-1.5 rounded-[5px] px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap" style="color:${m[1]};background:${m[2]}">${m[3] ? ph(m[3], "text-[11px]") : ""}${m[0]}</span>`;
    const ring = (pct) => { const R = 15, C = 2 * Math.PI * R, off = C * (1 - Math.min(100, Math.max(0, pct || 0)) / 100);
      return `<span class="relative size-9 shrink-0 inline-grid place-items-center"><svg width="36" height="36" viewBox="0 0 36 36" class="-rotate-90"><circle cx="18" cy="18" r="${R}" fill="none" stroke="#e4e6eb" stroke-width="3.4"/><circle cx="18" cy="18" r="${R}" fill="none" stroke="#2f6bed" stroke-width="3.4" stroke-linecap="round" stroke-dasharray="${C.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"/></svg><span class="absolute text-[9px] font-semibold tnum text-accent">${Math.round(pct || 0)}%</span></span>`; };
    const CAD = [[0, "Manual (no repeats)"], [360, "Every 6 hours"], [720, "Every 12 hours"], [1440, "Every 24 hours"], [2880, "Every 48 hours"], [10080, "Every 7 days"]];
    const rowHtml = (r) => {
      const st = STP[r.live] || STP.idle;
      const pct = r.job ? Math.round((r.job.overall || 0) * 100) : null;
      const phase = r.job ? `${esc(r.job.phase || "scanning")}${r.job.eta ? " · ~" + fmtDur(r.job.eta) + " left" : ""}` : esc(r.phase || "");
      const known = CAD.some(([mv]) => mv === (r.schedule_minutes || 0));
      const cadSel = `<select data-sc-cad="${r.id}" class="h-8 rounded-lg border border-border bg-white px-2 text-[12px] text-fg2 outline-none focus:border-borderStrong cursor-pointer">${CAD.map(([mv, ml]) => `<option value="${mv}" ${mv === (r.schedule_minutes || 0) ? "selected" : ""}>${ml}</option>`).join("")}${known || !r.schedule_minutes ? "" : `<option value="${r.schedule_minutes}" selected>Every ${Math.round(r.schedule_minutes / 60)} hours</option>`}</select>`;
      return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40 align-middle">
        <td class="pl-5 pr-2 py-3"><a href="#assets?target=${r.id}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate max-w-[240px]" title="${esc(r.label || r.value)}">${esc(r.label || r.value)}</a><span class="block font-mono text-[11px] text-muted truncate max-w-[240px]">${esc(r.value)}</span></td>
        <td class="px-2 py-3"><div class="flex items-center gap-2.5">${r.live === "running" ? ring(pct) : `<span class="size-9 shrink-0 grid place-items-center text-muted">${ph(r.live === "scheduled" ? "calendar-dots" : r.live === "pending" ? "hourglass-medium" : "pause-circle", "text-[17px]")}</span>`}<span class="min-w-0">${pill(st)}<span class="block text-[11px] text-muted mt-1 truncate max-w-[170px]">${phase}</span></span></div></td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap text-[12px] capitalize">${esc((r.job && r.job.mode) || r.profile || "full")}</td>
        <td class="px-2 py-3 whitespace-nowrap">${pill(LST[r.lastSt] || LST.never)}<span class="block text-[11px] text-muted mt-1">${r.last_scan_at ? rel(r.last_scan_at) : "—"}</span></td>
        <td class="px-2 py-3">${cadSel}</td>
        <td class="pl-2 pr-5 py-3 text-right whitespace-nowrap">
          <button data-sc-run="${r.id}" class="inline-flex items-center gap-1 h-8 px-3 rounded-lg bg-accent text-white text-[12px] font-medium hover:bg-accent/90 transition-colors">${ph("play", "text-[12px]")}Run now</button>
          ${r.job ? `<button data-sc-cancel="${r.job.job_id}" class="ml-1.5 inline-flex items-center h-8 px-2.5 rounded-lg border border-crit/30 text-crit text-[12px] font-medium hover:bg-crit/10 transition-colors">Cancel</button>` : ""}
          <a href="#assets?target=${r.id}" class="inline-flex items-center h-8 px-2.5 rounded-lg border border-border text-[12px] text-fg2 hover:border-borderStrong transition-colors ml-1.5">Assets</a></td></tr>`;
    };
    const TRIG = { "manual": "Manual", "seed-added": "Seed added", "schedule": "Scheduled", "daily-delta": "Scheduled", "weekly-full": "Scheduled", "api": "API" };
    const kpi = (rows, n, label, tone, icon, tab) => `<button data-sc-tab="${tab}" class="card card-hover p-4 text-left block"><div class="flex items-center justify-between"><span class="text-[12px] text-muted">${label}</span>${ph(icon, "text-[16px] " + (tone || "text-muted"))}</div><div class="text-[26px] font-semibold tnum mt-1.5 ${tone || ""}">${fmt(n)}</div></button>`;
    v.innerHTML = `<div class="space-y-4 anim">
      <div id="dash-scan"></div>
      <div id="sc-kpis" class="grid grid-cols-2 xl:grid-cols-4 gap-3"></div>
      <div class="card overflow-hidden">
        <div class="px-4 pt-3.5 flex flex-wrap items-center gap-2 border-b border-border">
          <div class="flex items-center gap-1 flex-wrap pb-3" id="sc-tabs"></div>
          <div class="ml-auto flex items-center gap-2 pb-3">
            <select id="sc-mode" class="h-8 rounded-lg border border-border bg-white px-2 text-[12px] outline-none cursor-pointer">${MODES.map(([k, l]) => `<option value="${k}" ${state.mode === k ? "selected" : ""}>${l} scan</option>`).join("")}</select>
            <button id="sc-run-all" class="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-lg bg-accent text-white text-[12.5px] font-medium hover:bg-accent/90 transition-colors">${ph("crosshair", "text-[13px]")}Scan all seeds</button></div></div>
        <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[1080px] w-full"><thead><tr class="border-b border-border text-left text-muted">
          <th class="pl-5 pr-2 py-2.5 font-medium">Task / seed</th><th class="px-2 py-2.5 font-medium">State</th><th class="px-2 py-2.5 font-medium">Mode</th><th class="px-2 py-2.5 font-medium">Last scan</th><th class="px-2 py-2.5 font-medium">Repeat</th><th class="pl-2 pr-5 py-2.5 font-medium text-right">Actions</th></tr></thead>
          <tbody id="sc-rows"></tbody></table></div></div>
      <div class="card p-5"><div class="text-[13.5px] font-medium mb-1">Recent runs</div><div class="text-[11.5px] text-muted mb-3">The last scans across every seed — pick a task above to drill into its assets.</div>
        <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[760px] w-full"><thead><tr class="border-b border-border text-left text-muted"><th class="pl-5 pr-2 py-2.5 font-medium">Scope</th><th class="px-2 py-2.5 font-medium">Type</th><th class="px-2 py-2.5 font-medium">Trigger</th><th class="px-2 py-2.5 font-medium">Started</th><th class="px-2 py-2.5 font-medium">Duration</th><th class="px-2 py-2.5 font-medium">Status</th><th class="pl-2 pr-5 py-2.5 font-medium">Results</th></tr></thead>
          <tbody id="sc-hist"></tbody></table></div></div>
    </div>`;
    const paint = () => {
      const rows = build(), n = (t) => inTab(rows, t).length;
      $("#sc-kpis", v).innerHTML = kpi(rows, n("active"), "Active now", n("active") ? "text-accent" : "", "circle-notch", "active")
        + kpi(rows, n("scheduled"), "Scheduled", "", "calendar-dots", "scheduled")
        + kpi(rows, n("failed"), "Failed", n("failed") ? "text-crit" : "text-good", "warning-octagon", "failed")
        + kpi(rows, n("completed"), "Completed", "", "seal-check", "completed");
      $("#sc-tabs", v).innerHTML = TABS.map(([k, l]) => `<button data-sc-tab="${k}" class="h-8 px-3 rounded-lg text-[12.5px] font-medium transition-colors ${state.scTab === k ? "bg-accent/10 text-accent" : "text-fg2 hover:bg-surface2"}">${l}<span class="ml-1.5 tnum ${state.scTab === k ? "text-accent/70" : "text-muted"}">${n(k)}</span></button>`).join("");
      const list = inTab(rows, state.scTab);
      $("#sc-rows", v).innerHTML = list.length ? list.map(rowHtml).join("") : emptyRow(6, state.scTab === "all" ? "No seeds yet — add one from External Attack Surface → Seeds." : `Nothing in ${state.scTab}.`, state.scTab === "all" ? ["Add seeds", "#attacksurface?tab=seeds"] : null);
      const runs = (s.runs || []).slice(0, 12);
      $("#sc-hist", v).innerHTML = runs.length ? runs.map((r) => {
        const dur = r.started_at ? fmtDur(Math.round(((r.finished_at ? new Date(r.finished_at) : new Date()) - new Date(r.started_at)) / 1000)) : "—";
        const st = (r.status || "").toLowerCase();
        return `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5 font-mono text-[11.5px]"><span class="block truncate max-w-[220px]" title="${esc(r.scope || '')}">${esc(r.scope || "—")}</span></td><td class="px-2 py-2.5 text-fg2 capitalize">${esc(r.kind || "full")}</td><td class="px-2 py-2.5 text-muted whitespace-nowrap">${esc(TRIG[r.trigger] || r.trigger || "—")}</td><td class="px-2 py-2.5 text-muted whitespace-nowrap">${r.started_at ? rel(r.started_at) : "—"}</td><td class="px-2 py-2.5 text-fg2 tnum whitespace-nowrap">${dur}</td><td class="px-2 py-2.5">${pill(st === "ok" ? LST.ok : st === "error" ? LST.error : st === "cancelled" ? LST.cancelled : ["Running", "#2f6bed", "#e7ecfe"])}</td><td class="pl-2 pr-5 py-2.5 text-muted whitespace-nowrap tnum">${fmt(r.ips_up || 0)} up · ${fmt(r.ports_found || 0)} ports · ${fmt(r.vulns_found || 0)} vulns${r.changes ? ` · <span class="text-accent">${fmt(r.changes)} Δ</span>` : ""}</td></tr>`;
      }).join("") : emptyRow(7, "No scans have run yet.");
      renderJobs($("#dash-scan"), (s.jobs || []).filter((j) => j.running));
      v.querySelectorAll("[data-sc-tab]").forEach((b) => b.onclick = () => { state.scTab = b.dataset.scTab; paint(); });
      v.querySelectorAll("[data-sc-run]").forEach((b) => b.onclick = () => startScan(+b.dataset.scRun));
      v.querySelectorAll("[data-sc-cancel]").forEach((b) => b.onclick = async () => { b.disabled = true; try { const r = await api(`/scan/${b.dataset.scCancel}/cancel`, { method: "POST" }); toast(r.message || "Cancellation requested"); load(); } catch (e) { toast(e.message, true); b.disabled = false; } });
      v.querySelectorAll("[data-sc-cad]").forEach((sel) => sel.onchange = async () => { try { await api(`/targets/${sel.dataset.scCad}`, { method: "PUT", body: { schedule_minutes: +sel.value, enabled: 1 } }); toast(+sel.value ? `Recurring scan set — every ${Math.round(sel.value / 60)}h` : "Periodic scanning turned off (manual only)"); load(); } catch (e) { toast(e.message, true); } });
    };
    const load = async () => {
      const [o2, s2] = await Promise.all([api("/overview").catch(() => null), api("/scan/status").catch(() => null)]);
      if (!document.getElementById("sc-rows")) return;
      if (o2 && o2.scan_queue) SQ = o2.scan_queue;
      if (s2) { state.scan = s2; s = s2; }
      paint();
    };
    $("#sc-mode", v).onchange = (e) => { state.mode = e.target.value; };
    $("#sc-run-all", v).onclick = () => startScan(null);
    await load();
    if (state._scTimer) clearInterval(state._scTimer);
    state._scTimer = setInterval(() => {
      if (state.route !== "dashboard" || !document.getElementById("sc-rows")) { clearInterval(state._scTimer); state._scTimer = null; return; }
      load();
    }, 2500);
  },

  // Subdomain-takeover risk: dangling CNAMEs pointing at claimable third-party services (real detection).
  async takeover(v) {
    const sevTone = { high: ["#b3261e", "#fbe9e1"], medium: ["#c77700", "#fdf1e7"], low: ["#3c4048", "#eef0f3"] };
    const sevPill = (s) => { const m = sevTone[s] || sevTone.low; return `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium capitalize" style="color:${m[0]};background:${m[1]}">${esc(s || "low")}</span>`; };
    const confPill = (c) => c === "confirmed" ? `<span class="inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#b3261e;background:#fbe9e1">${ph("seal-warning", "text-[12px]")}Confirmed</span>` : `<span class="inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#c77700;background:#fdf1e7">${ph("question", "text-[12px]")}Potential</span>`;
    const statePill = (st) => ({ open: `<span class="pill-amber">Open</span>`, acknowledged: `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#2b4bf2;background:#e7ecfe">Acknowledged</span>`, resolved: `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#1e7f4f;background:#dcefe4">Resolved</span>`, ignored: `<span class="pill-grey">Ignored</span>` }[st] || `<span class="pill-grey">${esc(st)}</span>`);
    const load = async () => {
      const d = await api("/takeovers").catch(() => ({ rows: [], summary: {} }));
      if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
      const S = d.summary || {}, rows = d.rows || [];
      const sTile = (n, label, tone, icon) => `<div class="card p-4"><div class="flex items-center justify-between"><span class="text-[12px] text-muted">${label}</span>${ph(icon, "text-[16px] " + (tone || "text-muted"))}</div><div class="text-[26px] font-semibold tnum mt-1.5 ${tone || ""}">${fmt(n)}</div></div>`;
      v.innerHTML = `<div class="space-y-4 anim">
        <div class="card p-4 flex items-start gap-3" style="background:#fff8f3">
          <span class="text-[#c77700] mt-0.5">${ph("info", "text-[18px]")}</span>
          <div class="text-[13px] text-fg2 leading-relaxed">A sub-domain whose <b>CNAME points at a third-party service that is no longer claimed</b> can be taken over by anyone who re-registers that resource. Detection follows the <span class="font-medium">can-i-take-over-xyz</span> reference: a match is <b>confirmed</b> when the target no longer resolves (NXDOMAIN) or the provider's "unclaimed" page fingerprint is served.</div></div>
        <div class="grid grid-cols-2 md:grid-cols-3 gap-3">
          ${sTile(S.total || 0, "Open candidates", (S.total ? "text-warn" : "text-good"), "link-break")}
          ${sTile(S.confirmed || 0, "Confirmed", (S.confirmed ? "text-crit" : "text-good"), "seal-warning")}
          ${sTile(S.high || 0, "High severity", (S.high ? "text-crit" : ""), "warning-octagon")}</div>
        <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Takeover candidates</span><span class="text-[12px] text-muted">${fmt(rows.length)} shown</span></div>
          <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[920px] w-full"><thead><tr class="border-b border-border text-left text-muted">
            <th class="pl-5 pr-2 py-3 font-medium">Sub-domain</th><th class="px-2 py-3 font-medium">Points at (CNAME)</th><th class="px-2 py-3 font-medium">Service</th><th class="px-2 py-3 font-medium">Severity</th><th class="px-2 py-3 font-medium">Confidence</th><th class="px-2 py-3 font-medium">Evidence</th><th class="px-2 py-3 font-medium">State</th><th class="pl-2 pr-5 py-3 font-medium text-right">Action</th></tr></thead>
            <tbody>${rows.length ? rows.map((r) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
              <td class="pl-5 pr-2 py-3 font-mono text-[12px]"><span class="block truncate max-w-[240px]" title="${esc(r.host)}">${esc(r.host)}</span></td>
              <td class="px-2 py-3 font-mono text-[11.5px] text-fg2"><span class="block truncate max-w-[220px]" title="${esc(r.cname)}">${esc(r.cname)}</span></td>
              <td class="px-2 py-3 text-fg2 whitespace-nowrap">${esc(r.service)}</td>
              <td class="px-2 py-3">${sevPill(r.severity)}</td>
              <td class="px-2 py-3">${confPill(r.confidence)}</td>
              <td class="px-2 py-3 text-muted"><span class="block truncate max-w-[280px]" title="${esc(r.evidence)}">${esc(r.evidence)}</span></td>
              <td class="px-2 py-3">${statePill(r.state)}</td>
              <td class="pl-2 pr-5 py-3 text-right"><div class="inline-flex items-center gap-1">
                ${r.state !== "acknowledged" ? `<button data-tk="${r.id}" data-st="acknowledged" class="btn btn-ghost h-7 px-2 text-[11.5px]" title="Acknowledge">Ack</button>` : ""}
                ${r.state !== "resolved" ? `<button data-tk="${r.id}" data-st="resolved" class="btn btn-ghost h-7 px-2 text-[11.5px] text-good" title="Mark resolved">Resolve</button>` : ""}
                ${r.state !== "ignored" ? `<button data-tk="${r.id}" data-st="ignored" class="btn btn-ghost h-7 px-2 text-[11.5px] text-muted" title="Ignore (false positive)">Ignore</button>` : ""}
              </div></td></tr>`).join("") : emptyRow(8, "No takeover candidates — run a scan on a domain target with sub-domain discovery enabled.", ["Add a domain", "#attacksurface?tab=seeds"])}</tbody></table></div></div></div>`;
      v.querySelectorAll("[data-tk]").forEach((b) => b.onclick = async () => { b.disabled = true; try { await api(`/takeovers/${b.dataset.tk}`, { method: "POST", body: { state: b.dataset.st } }); toast(`Marked ${b.dataset.st}`); load(); } catch (e) { toast(e.message, true); b.disabled = false; } });
    };
    await load();
  },

  // Screenshots inventory — a gallery of captured page screenshots for every web service on the surface.
  async screenshots(v) {
    const [d, pg] = await Promise.all([api("/web?size=1000").catch(() => ({ rows: [] })), api("/page-shots").catch(() => ({ rows: [] }))]);
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const rows = (d.rows || []).filter((w) => w.screenshot);
    const pages = pg.rows || [];
    const st = state.f_shots = Object.assign({ q: "" }, state.f_shots || {});
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-3">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="sh-q" value="${esc(st.q)}" placeholder="Search screenshots — IP, title, server" class="h-9 w-[320px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong transition-colors"/></div>
        <span id="sh-count" class="ml-auto text-[12.5px] text-muted"></span></div>
      <div id="sh-grid"></div>
      <div id="sh-pages"></div></div>`;
    const card = (w) => { const u = "/shots/" + encodeURIComponent(w.screenshot), url = `${w.scheme || "http"}://${w.ip}:${w.port}`;
      return `<div class="card overflow-hidden flex flex-col">
        <a href="${u}" target="_blank" rel="noopener" class="block bg-black/5 border-b border-border" title="Open full screenshot"><img src="${u}" alt="Screenshot of ${esc(url)}" loading="lazy" class="w-full h-44 object-cover object-top"/></a>
        <div class="p-3.5">
          <div class="flex items-center gap-2"><span class="inline-flex items-center text-[11px] font-medium rounded-[4px] px-1.5 py-0.5 ${w.status && w.status < 400 ? "text-good bg-good/10" : "text-warn bg-warn/10"}">${w.status || "—"}</span><a href="#" data-shot-host="${esc(w.ip)}" class="font-mono text-[12.5px] text-fg hover:text-accent truncate">${esc(w.ip)}:${w.port}</a></div>
          <div class="text-[13px] font-medium mt-1.5 truncate" title="${esc(w.title || "")}">${esc(w.title || "Untitled page")}</div>
          <div class="text-[11.5px] text-muted mt-0.5 truncate">${esc(w.server || "unknown server")}${w.tls_grade ? ` · TLS ${esc(w.tls_grade)}` : ""}</div>
          <a href="${url}" target="_blank" rel="noopener" class="mt-2 text-[11px] text-accent hover:underline inline-flex items-center gap-1 truncate max-w-full">${ph("arrow-square-out", "text-[12px]")}${esc(url)}</a>
        </div></div>`; };
    const paint = () => {
      const q = (st.q || "").toLowerCase();
      const list = rows.filter((w) => !q || `${w.ip} ${w.title || ""} ${w.server || ""} ${w.port}`.toLowerCase().includes(q));
      $("#sh-count", v).textContent = `${fmt(list.length)} of ${fmt(rows.length)} web service${rows.length === 1 ? "" : "s"} with a screenshot`;
      $("#sh-grid", v).innerHTML = !rows.length && pages.length ? ""   // only crawled pages so far — they render below
        : list.length
        ? `<div class="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">${list.map(card).join("")}</div>`
        : `<div class="card p-12 text-center text-muted text-[13px]">${ph("camera", "text-[26px] text-border block mb-2")}${rows.length ? "No screenshots match that search." : "No screenshots yet — run a scan with screenshot capture enabled (Settings) on a target that exposes web services."}</div>`;
      $("#sh-grid", v).querySelectorAll("[data-shot-host]").forEach((a) => a.onclick = (e) => { e.preventDefault(); openHost(a.dataset.shotHost); });
      // crawled pages, grouped per host:port — each thumbnail opens the full image, the link opens the live page
      const plist = pages.filter((x) => !q || `${x.ip} ${x.url} ${x.title || ""}`.toLowerCase().includes(q));
      const groups = {}; plist.forEach((x) => { (groups[`${x.ip}:${x.port}`] = groups[`${x.ip}:${x.port}`] || []).push(x); });
      const keys = Object.keys(groups).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      $("#sh-pages", v).innerHTML = !pages.length ? "" : `<div class="card overflow-hidden">
        <div class="px-5 py-3.5 border-b border-border flex items-center gap-2">${ph("files", "text-[16px] text-accent")}<span class="text-[13.5px] font-semibold">Crawled pages</span>
          <span class="text-[12px] text-muted">${fmt(plist.length)} page${plist.length === 1 ? "" : "s"} across ${fmt(keys.length)} web service${keys.length === 1 ? "" : "s"} · pages katana found, captured per host</span></div>
        ${keys.length ? keys.map((k) => `<details class="border-b border-border/60 last:border-0" open>
          <summary class="px-5 py-3 cursor-pointer select-none flex items-center gap-2 text-[13px]"><span class="font-mono font-medium">${esc(k)}</span><span class="text-muted">· ${groups[k].length} page${groups[k].length === 1 ? "" : "s"}</span></summary>
          <div class="px-5 pb-4 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6 gap-3">${groups[k].map((x) => { const u = "/shots/" + encodeURIComponent(x.file); let path = x.url; try { path = new URL(x.url).pathname + new URL(x.url).search; } catch (e) {}
            return `<div class="rounded-lg border border-border overflow-hidden bg-white">
              <a href="${u}" target="_blank" rel="noopener" title="Open full screenshot"><img src="${u}" alt="Screenshot of ${esc(x.url)}" loading="lazy" class="w-full h-28 object-cover object-top bg-black/5"/></a>
              <div class="px-2 py-1.5"><div class="text-[11.5px] font-medium truncate" title="${esc(x.title || "")}">${esc(x.title || "Untitled")}</div>
                <a href="${esc(x.url)}" target="_blank" rel="noopener" class="block text-[10.5px] font-mono text-accent truncate hover:underline" title="${esc(x.url)}">${esc(path || "/")}</a>
                <div class="text-[10.5px] text-muted tnum">${x.status || "—"}</div></div></div>`; }).join("")}</div></details>`).join("")
        : `<div class="px-5 py-8 text-center text-muted text-[13px]">No crawled pages match that search.</div>`}</div>`;
    };
    $("#sh-q", v).oninput = (e) => { st.q = e.target.value.trim(); paint(); };
    paint();
  },

  async findings(v) {
    const f = await api("/findings"), T = f.totals;
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const maxCat = Math.max(1, ...f.by_category.map((c) => c.n));
    const tile = (n, label, tone, sub) => `<div class="px-5 py-4"><div class="text-[12px] text-muted">${label}</div><div class="text-[26px] leading-none font-semibold tnum mt-1.5 ${tone || ""}">${fmt(n)}</div>${sub ? `<div class="text-[11.5px] text-muted mt-1.5">${sub}</div>` : ""}</div>`;
    const bar = (c) => ["critical", "high", "medium", "low"].map((k) => c[k] ? `<span title="${c[k]} ${k}" style="width:${c[k] / c.n * 100}%;background:${SEVC[k]}"></span>` : "").join("");
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card grid grid-cols-2 md:grid-cols-5 divide-x divide-border/70">${tile(T.hosts, "Live hosts")}${tile(T.ports, "Open ports")}${tile(T.web, "Web apps")}${tile(T.vulns, "Open findings", T.vulns ? "text-warn" : "text-good")}${tile(T.kev, "Known exploited", T.kev ? "text-crit" : "text-good", T.kev ? "Fix these first" : "None found")}</div>
      ${f.kev.length ? `<div class="card overflow-hidden border-l-2 border-l-crit"><div class="px-5 py-3.5 border-b border-border flex items-center gap-2 text-[13.5px] font-medium">${ph("shield-warning", "text-[17px] text-crit")}Known-exploited vulnerabilities<span class="text-muted font-normal">· attackers are using these now</span></div>
        <table class="text-[13px]"><tbody>${f.kev.map((k) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-3">${badge(k.severity)}</td><td class="px-2 py-3 font-mono text-[12px] text-fg2 whitespace-nowrap">${esc(k.vuln_id)}</td>
          <td class="px-2 py-3"><span class="block truncate max-w-[320px]" title="${esc(k.name)}">${esc(k.name)}</span></td><td class="px-2 py-3 text-muted tnum whitespace-nowrap">CVSS ${k.cvss} · EPSS ${Math.round((k.epss || 0) * 100)}%</td><td class="pl-2 pr-5 py-3 text-right tnum text-fg2 whitespace-nowrap">${k.hosts} host${k.hosts > 1 ? "s" : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="grid lg:grid-cols-5 gap-4">
        <div class="card overflow-hidden lg:col-span-3"><div class="px-5 py-3.5 border-b border-border text-[13.5px] font-medium">Findings by category</div>
          <div class="divide-y divide-border/60">${f.by_category.map((c) => `<div class="px-5 py-3"><div class="flex items-center justify-between gap-3"><span class="text-[13px] font-medium">${esc(c.category)}</span><span class="text-[12.5px] tnum text-fg2">${fmt(c.n)}</span></div>
            <div class="flex h-1.5 rounded-full overflow-hidden bg-surface2 mt-2" style="width:${Math.max(8, c.n / maxCat * 100)}%">${bar(c)}</div>
            <div class="flex gap-3 mt-1.5 text-[11.5px] tnum">${[["critical", "text-crit"], ["high", "text-serious"], ["medium", "text-warn"], ["low", "text-info"]].filter(([k]) => c[k]).map(([k, t]) => `<span class="${t}">${c[k]} ${k}</span>`).join("")}</div></div>`).join("") || `<div class="px-5 py-10 text-center text-muted text-[13px]">No findings yet.</div>`}</div></div>
        <div class="card overflow-hidden lg:col-span-2"><div class="px-5 py-3.5 border-b border-border text-[13.5px] font-medium">Exposed services <span class="text-muted font-normal">· risk 75+</span></div>
          <table class="text-[12.5px]"><tbody>${f.exposed_services.map((p) => `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5">${riskPill(p.risk)}</td><td class="px-2 py-2.5">${ipLink(p.ip)}</td><td class="px-2 py-2.5 font-medium tnum">${p.port}</td><td class="pl-2 pr-5 py-2.5 text-fg2"><span class="block truncate max-w-[130px]">${esc(p.service || "")}</span></td></tr>`).join("") || emptyRow(4, "Nothing high-risk is exposed.")}</tbody></table></div></div>
      <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Prioritised remediation <span class="text-muted font-normal">· critical and high</span></span><button id="copy-sum" class="btn btn-ghost h-8 px-3 flex items-center gap-1.5 text-[12px]">${ph("copy", "text-[14px]")}Copy summary</button></div>
        <ol class="divide-y divide-border/60">${f.remediation.map((r, i) => `<li class="flex items-start gap-4 px-5 py-3.5"><span class="size-6 rounded-lg bg-surface2 border border-border grid place-items-center text-[11.5px] text-muted tnum shrink-0">${i + 1}</span>
          <div class="min-w-0 flex-1"><div class="text-[13.5px]">${esc(r.remediation)}</div><div class="text-[11.5px] text-muted font-mono mt-1 truncate">${esc((r.ids || "").split(",").slice(0, 4).join(" · "))}</div></div>${badge(r.severity)}<span class="text-[12.5px] tnum text-fg2 w-16 text-right shrink-0">${r.hosts} host${r.hosts > 1 ? "s" : ""}</span></li>`).join("") || `<li class="px-5 py-12 text-center text-muted text-[13px]">${ph("check-circle", "text-[24px] text-good block mb-2")}No critical or high findings.</li>`}</ol></div></div>`;
    $("#copy-sum")?.addEventListener("click", async () => {
      const t = `External attack surface — ${T.hosts} live hosts, ${T.ports} open ports, ${T.vulns} open findings (${T.kev} known exploited).\n` + f.remediation.map((r, i) => `${i + 1}. [${r.severity}] ${r.remediation} — ${r.hosts} host(s)`).join("\n");
      try { await navigator.clipboard.writeText(t); toast("Summary copied"); } catch { toast("Copy failed", true); }
    });
  },

  async targets(v) {
    // #targets (Scopes) removed: seed management now lives in External Attack Surface → Seeds and the Scan Console.
    location.replace("#attacksurface?tab=seeds");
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
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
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
    const nameLink = (txt, attrs = "") => `<a href="#" ${attrs} class="r7link hover:underline block max-w-[340px] truncate" title="${esc(txt)}">${esc(txt)}</a>`;
    const statRow = (items) => `<div class="r7card px-5 py-5 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-y-4">
      ${items.map(([n, l, href]) => href ? `<a href="${href}" class="block hover:opacity-80 transition-opacity cursor-pointer" title="View ${esc(l)}"><div class="stat-indigo">${fmt(n)}</div><div class="text-[14px] text-[#3c4048] mt-1.5 underline decoration-transparent hover:decoration-[#2b4bf2] decoration-2 underline-offset-4 transition-all">${l}</div></a>` : `<div><div class="stat-indigo">${fmt(n)}</div><div class="text-[14px] text-[#3c4048] mt-1.5">${l}</div></div>`).join("")}</div>`;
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
      const externalSeeds = (tg.rows || []).filter((r) => r.surface !== "internal");
      const rows = externalSeeds.filter((r) => !A.sdQ || ((r.value || "") + (r.label || "") + (r.owner || "")).toLowerCase().includes(A.sdQ.toLowerCase()));
      const typeOf = (r) => /cidr|range/i.test(r.kind || "") ? "Network range" : /ip/i.test(r.kind || "") ? "IP Address" : "Domain";
      // seeds with a scan currently running — show a spinner + phase so the table reflects live activity
      const liveJobs = {}; (state.scan?.jobs || []).filter((j) => j.running && j.target_id).forEach((j) => { liveJobs[+j.target_id] = j; });
      const trs = rows.map((r) => { const rk = qreg("seed", r.value, r); const job = liveJobs[+r.id];
        const run = job ? seedRunHtml(job) : ""; return `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5"><input data-seed-check="${r.id}" type="checkbox" ${A.selectedSeeds?.includes(+r.id) ? "checked" : ""} class="size-4 accent-[#2b4bf2]"/></td>
        <td class="px-2 py-3.5">${nameLink(r.value, `data-seed="${esc(rk)}"`)}<span data-seedrun="${r.id}">${run}</span></td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${typeOf(r)}</td>
        <td class="px-2 py-3.5">${unspec}</td>
        <td class="px-2 py-3.5 text-[#17181c]">${esc(r.created_by || "aether.admin")}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.created_at)}</td></tr>`; }).join("");
      const selected = A.selectedSeeds || [];
      const addBtn = `<button id="as-addseed" class="r7btn h-9 inline-flex items-center gap-1.5 !bg-accent !text-white !border-accent">${ph("plus", "text-[14px]")}Add Seeds</button><button id="as-seed-export" class="r7btn h-9 inline-flex items-center gap-1.5">${ph("download-simple", "text-[14px]")}Export${selected.length ? ` ${selected.length} selected` : ""}</button><button id="as-seed-scan" ${selected.length ? "" : "disabled"} class="r7btn h-9 inline-flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed">${ph("play", "text-[14px]")}Scan selected</button>`;
      body.innerHTML = tableShell(`${fmt(rows.length)} Seeds`, addBtn + tools("sd-q", A.sdQ, false), [["", 0, 0, 1], ["Name", 1], ["Type", 1], ["Severity", 1, 1], ["Created By", 1], ["Creation Date", 1]],
        trs || emptyRow(6, "No seeds yet — add a target to seed the surface."), rows.length ? `1 to ${fmt(rows.length)} of ${fmt(rows.length)} entries.` : "0 entries.");
      wireTools("sd-q", "sdQ", drawSeeds, false);
      $("#as-addseed", body).onclick = () => openAddSeedsModal(() => render());
      body.querySelectorAll("[data-seed-check]").forEach((cb) => cb.onchange = () => { const id = +cb.dataset.seedCheck; A.selectedSeeds = cb.checked ? [...new Set([...(A.selectedSeeds || []), id])] : (A.selectedSeeds || []).filter((x) => x !== id); drawSeeds(); });
      $("#as-seed-export", body).onclick = () => {
        const picked = A.selectedSeeds?.length ? externalSeeds.filter((r) => A.selectedSeeds.includes(+r.id)) : rows;
        const csvRows = [["Name", "Type", "Owner", "Tags", "LOB", "Created", "Live hosts", "Open ports"], ...picked.map((r) => [r.value, typeOf(r), r.owner || "", r.tags || "", r.lob || "", r.created_at || "", r.hosts_up || 0, r.open_ports || 0])];
        qsDownload("external_seeds.csv", qsCsv(csvRows)); toast(`Exported ${picked.length} seed${picked.length === 1 ? "" : "s"}`);
      };
      $("#as-seed-scan", body).onclick = async () => {
        const picked = externalSeeds.filter((r) => A.selectedSeeds?.includes(+r.id));
        if (!picked.length) { toast("Select at least one seed before scanning.", true); return; }
        let started = 0; for (const r of picked) { try { const result = await api("/scan", { method: "POST", body: { target_id: r.id, mode: "full" } }); if (result.ok) started++; else toast(`${r.value}: ${result.message || "scan not started"}`, true); } catch (e) { toast(`${r.value}: ${e.message}`, true); } }
        toast(`${started} scan${started === 1 ? "" : "s"} started`); pollStatus();
      };
      body.querySelectorAll("[data-seed]").forEach((a) => a.onclick = (e) => { e.preventDefault(); const r = _qreg[a.dataset.seed]; if (r) { location.hash = seedAssetsUrl(r); } });
    };

    /* ---------------- IPs & Domains — discoveries banner, blue stat row, merged table + slide-over ---------------- */
    const drawIps = async () => {
      const rq = state.routeQuery || {};
      if (rq.type != null) A.dtype = rq.type === "domain" ? "Domain" : rq.type === "ip" ? "IP Address" : "";
      if (rq.notreviewed != null) A.dtype = A.dtype || "All";
      const qs = new URLSearchParams({ size: 500 }); if (A.q) qs.set("q", A.q);
      const [h, sd] = await Promise.all([api("/hosts?" + qs), api("/subdomains").catch(() => ({ rows: [] }))]);
      const merged = [
        ...(dm.rows || []).filter((r) => !/^(ip|cidr|range)$/i.test(r.kind || "")).map((r) => ({ name: r.value, type: "Domain", first: r.created_at, last: r.last_scan_at, ips: r.ips || "" })),
        ...(sd.rows || []).map((r) => ({ name: r.host, type: "Domain", first: r.first_seen, last: r.last_seen, ips: (() => { const a = jparse(r.ips, r.ips || []); return Array.isArray(a) ? a.join(", ") : String(a || ""); })() })),
        ...(h.rows || []).map((r) => ({ name: r.ip, type: "IP Address", first: r.first_seen, last: r.last_seen, ip: r.ip })),
      ].sort((a, b) => String(b.last || "").localeCompare(String(a.last || "")));
      const shown = A.dtype && A.dtype !== "All" ? merged.filter((r) => r.type === A.dtype) : merged;
      const total = shown.length, pages = Math.max(1, Math.ceil(total / A.size));
      A.page = Math.min(A.page, pages);
      const slice = shown.slice((A.page - 1) * A.size, (A.page - 1) * A.size + A.size);
      const within30 = shown.filter((r) => r.last && Date.now() - new Date(r.last) < 30 * 864e5).length;
      const banner = A.bannerOff ? "" : `<div class="card p-5 relative">
        <button id="bn-x" class="absolute top-4 right-4 text-muted hover:text-fg" aria-label="Dismiss">${ph("x", "text-[16px]")}</button>
        <div class="flex items-center gap-2 text-[14.5px] font-semibold pr-8">${ph("desktop", "text-[18px] text-fg2")}${fmt(total)} external discoveries found</div>
        <p class="text-[14px] text-[#3c4048] mt-3 max-w-[110ch] leading-relaxed">Select the discoveries you own and include them in your attack surface.</p>
        <div class="flex items-center justify-end gap-2 mt-4"><span id="bn-selcount" class="text-[13px] text-muted mr-auto"></span><button id="bn-include" class="inline-flex items-center gap-1.5 h-9 px-4 rounded text-[14px] text-white font-medium disabled:opacity-50" style="background:#2b4bf2" disabled>${ph("check", "text-[14px]")}Include selected in attack surface</button></div></div>`;
      const stats = statRow([[merged.length, "Not Reviewed", `#attacksurface?tab=ips&notreviewed=1`], [ov.vulns.critical || 0, "Critical Severity", "#vulns?severity=critical"], [ov.vulns.high || 0, "High Severity", "#vulns?severity=high"], [nDoms, "Domains", "#attacksurface?tab=ips&type=domain"], [nIps, "IP Addresses", "#qips"], [within30, "Discovered within 30 days", "#qips?new30=1"]]);
      const dtypeChip = A.dtype && A.dtype !== "All" ? `<div class="flex items-center gap-2"><span class="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-[14px] text-[13px] bg-[#e8ebf0] text-[#3c4048]">${ph("funnel", "text-[12px]")}Type: ${esc(A.dtype)} <button id="dtype-x" class="cursor-pointer ml-0.5">×</button></span><button id="dtype-clear" class="r7pill-nr !rounded-[14px] cursor-pointer">Clear all</button></div>` : "";
      const trs = slice.map((r) => `<tr class="border-b border-[#edeff2] last:border-0 hover:bg-[#fafbfc]">
        <td class="pl-5 pr-2 py-3.5"><input type="checkbox" class="disc-check size-4 accent-[#2b4bf2]" ${r.ip ? `data-disc-ip="${esc(r.ip)}"` : `data-disc-host="${esc(r.name)}"`}/></td>
        <td class="px-2 py-3.5">${r.ip ? nameLink(r.name, `data-asip="${esc(r.ip)}"`) : nameLink(r.name, `data-adom="${esc(r.name)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] whitespace-nowrap">${r.type}</td>
        <td class="px-2 py-3.5">${unspec}</td>
        <td class="px-2 py-3.5">${notRev}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.first)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum whitespace-nowrap">${dform(r.last)}</td></tr>`).join("");
      const from = total ? (A.page - 1) * A.size + 1 : 0, to = Math.min(total, A.page * A.size);
      body.innerHTML = `<div class="space-y-4">${banner}${stats}${tableShell(`${fmt(total)} External Discoveries`, (dtypeChip ? dtypeChip + `<span class="w-2"></span>` : "") + tools("ip-q", A.q, true, "/api/easm/export/hosts?fmt=csv"),
        [["", 0, 0, 1], ["Name", 1], ["Type", 1], ["Severity", 1, 1], ["Status", 1, 1], ["First Discovered", 1], ["Last Discovered", 1]],
        trs || emptyRow(7, A.q ? "No discoveries match the search." : "No live IPs yet — run a scan to populate the surface."), pager(total, from, to))}</div>`;
      wireTools("ip-q", "q", drawIps, true);
      const clearDtype = () => { A.dtype = ""; delete state.routeQuery.type; delete state.routeQuery.notreviewed; A.page = 1; drawIps(); };
      $("#dtype-x", body) && ($("#dtype-x", body).onclick = clearDtype);
      $("#dtype-clear", body) && ($("#dtype-clear", body).onclick = clearDtype);
      $("#bn-x", body) && ($("#bn-x", body).onclick = () => { A.bannerOff = true; drawIps(); });
      // select discoveries and include the owned ones in the attack surface (sets attribution=owned)
      const checks = () => [...body.querySelectorAll(".disc-check")];
      const syncInclude = () => { const n = checks().filter((c) => c.checked).length; const btn = $("#bn-include", body), cnt = $("#bn-selcount", body); if (btn) btn.disabled = !n; if (cnt) cnt.textContent = n ? `${n} selected` : ""; };
      checks().forEach((c) => c.onchange = syncInclude);
      $("#bn-include", body) && ($("#bn-include", body).onclick = async (e) => {
        const sel = checks().filter((c) => c.checked); if (!sel.length) return;
        const btn = e.currentTarget; btn.disabled = true; const prev = btn.innerHTML; btn.innerHTML = `${ph("circle-notch", "spin text-[14px]")}Including…`;
        let ok = 0;
        for (const c of sel) { try { await api("/attribution", { method: "POST", body: c.dataset.discIp ? { ip: c.dataset.discIp, attribution: "owned" } : { host: c.dataset.discHost, attribution: "owned" } }); ok++; } catch (err) { /* keep going */ } }
        toast(`Included ${ok} discover${ok === 1 ? "y" : "ies"} in your attack surface`);
        drawIps();
      });
      syncInclude();
      body.querySelectorAll("[data-asip]").forEach((a) => a.onclick = (e) => { e.preventDefault(); asIpPanel(a.dataset.asip); });
      body.querySelectorAll("[data-adom]").forEach((a) => a.onclick = (e) => { e.preventDefault(); const rec = merged.find((x) => x.name === a.dataset.adom); if (rec) openDomainPanel(rec); });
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
        <td class="pl-5 pr-2 py-3.5">${nameLink(`${r.ip}-${r.proto}-${r.port}`, `data-service="${esc(r.ip)}" data-proto="${esc(r.proto || "tcp")}" data-port="${r.port}"`)}</td>
        <td class="px-2 py-3.5 font-mono">${nameLink(r.ip, `data-asip="${esc(r.ip)}"`)}</td>
        <td class="px-2 py-3.5 text-[#3c4048] tnum">${r.port}/${esc(r.proto || "tcp")}</td>
        <td class="px-2 py-3.5 text-[#3c4048]"><span class="block truncate max-w-[160px]">${esc(r.service || SVCNAME[r.port] || "Unknown")}</span></td>
        <td class="px-2 py-3.5 text-[#3c4048]"><span class="block truncate max-w-[190px]" title="${esc([r.product, r.version].filter(Boolean).join(" "))}">${esc([r.product, r.version].filter(Boolean).join(" ") || "—")}</span></td>
        <td class="px-2 py-3.5 text-[#3c4048]"><span class="block truncate max-w-[260px]" title="${esc(r.http || r.banner || '')}">${esc(r.http || r.banner || "—")}</span></td>
        <td class="px-2 py-3.5">${riskPill(r.risk || 0)}</td>
        <td class="px-2 py-3.5"><span class="flex flex-wrap items-center gap-1.5 max-w-[220px]">${evPill(r)}${srcTiles(r.source, true)}</span></td>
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
          ["Service", "IP Address", "Port / Protocol", "Service Name", "Product / Version", "Response", "Risk", "Evidence / source", "First Discovered", "Last Discovered"].map((x, i) => [x, i > 0, i >= 6]),
          trs || emptyRow(10, "No open ports yet — run a scan to populate services."), pager(stot, 1, sto))}
        ${certRows.length ? tableShell(`${fmt(certRows.length)} Certificates`, `<div></div>`, ["Name", "Type", "TLS Grade", "First Discovered", "Last Discovered"].map((x, i) => [x, i !== 0, i >= 2]), ctrs, pager(certRows.length, 1, certRows.length)) : ""}</div>`;
      wireTools("sv-q", "svcQ", drawSvc, false);
      body.querySelectorAll("[data-service]").forEach((a) => a.onclick = (e) => { e.preventDefault(); openServicePanel(a.dataset.service, a.dataset.proto, a.dataset.port); });
      body.querySelectorAll("[data-asip]").forEach((a) => a.onclick = (e) => { e.preventDefault(); asIpPanel(a.dataset.asip); });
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
      ["asn", "ASN", (r) => `<span class="font-mono">${esc(r.asn || "—")}</span>`],
      ["owner", "Owner / network", (r) => r.org || r.asn ? `<div class="min-w-0"><div class="text-[12.5px] truncate max-w-[220px]">${esc(r.org || r.asn_holder || "—")}</div><div class="text-[11px] text-muted font-mono">${esc(r.asn || "")}${r.country ? " · " + esc(r.country) : ""}${r.netname ? " · " + esc(r.netname) : ""}</div></div>` : '<span class="text-muted text-[12px]">—</span>'],
      ["ports", "Open ports", (r) => (r.ports || []).map((p) => chip(`${p.port}${p.service ? " " + p.service : ""}`, p.risk >= 80 ? "text-crit" : "text-fg2")).slice(0, 6).join("") || "—"],
      ["vulns", "Findings", (r) => r.vulns ? `<span class="text-crit font-semibold">${r.vulns}</span>` : "0"],
      ["os_guess", "OS", (r) => esc(r.os_guess || "—")],
      ["risk", "Risk", (r) => riskPill(r.risk)],
    ], [["risky", "High-risk only"]], (holder) => {  // whole row opens the full-screen asset page
      holder.querySelectorAll("tbody tr").forEach((tr) => { const a = tr.querySelector("[data-host]"); if (a) tr.dataset.host = a.dataset.host; });
    }, fq.asn || fq.org ? "No hosts in this group." : "No live hosts yet — add a target and scan.", ["Add a seed", "#attacksurface?tab=seeds"], extra);
  },

  async ports(v) { await tableView(v, "ports", "/ports", [
    ["ip", "IP", (r) => ipLink(r.ip)],
    ["asn", "ASN", (r) => `<span class="font-mono">${esc(r.asn || "—")}</span>`],
    ["port", "Port", (r) => `<span class="font-semibold">${r.port}/${esc(r.proto)}</span> ${r.baselined ? "" : '<span class="text-[10px] text-warn">NEW</span>'}`],
    ["service", "Service", (r) => `${esc(r.service || "")} <span class="text-muted">${esc(r.product || "")} ${esc(r.version || "")}</span>`],
    ["source", "Evidence / source", (r) => `<div class="flex flex-wrap items-center gap-1.5 max-w-[240px]">${evPill(r)}${srcTiles(r.source, true)}</div>`],
    ["tls", "TLS", (r) => { const t = jparse(r.tls, null); return t ? `${gradePill(t.grade)} <span class="text-muted text-[11px]">${t.days_left != null ? (t.days_left < 0 ? '<span class="text-crit">expired</span>' : t.days_left + "d") : ""}</span>` : "—"; }],
    ["risk", "Risk", (r) => `${riskDot(r.risk)} ${r.risk}`],
    ["last_seen", "Seen", (r) => rel(r.last_seen)],
  ], [["new", "New only"], ["risky", "High-risk only"]], null, "No open ports yet — run a scan to populate the surface.", null, {}, EV_SEG); },

  async web(v) { await tableView(v, "web", "/web", [
    ["shot", "", (r) => r.screenshot ? shotThumb(r.ip, r, false) : `<span class="grid place-items-center w-28 h-20 rounded-lg border border-border bg-surface2 text-muted">${ph("image", "text-[18px]")}</span>`],
    ["ip", "Service", (r) => `${ipLink(r.ip)}<span class="text-muted">:${r.port}</span> <span class="text-[11px] text-muted">${esc(r.scheme)}</span>`],
    ["asn", "ASN", (r) => `<span class="font-mono">${esc(r.asn || "—")}</span>`],
    ["status", "Status", (r) => `<span class="${r.status < 400 ? "text-good" : "text-warn"}">${r.status || "—"}</span> <span class="text-fg2">${esc(r.title || "")}</span>`],
    ["server", "Server", (r) => esc(r.server || "—")],
    ["tech", "Tech stack", (r) => (jparse(r.tech, []) || []).slice(0, 5).map((t) => chip(t)).join("") || "—"],
    ["source", "Evidence / source", (r) => `<div class="flex flex-wrap items-center gap-1.5 max-w-[220px]">${evPill(r)}${srcTiles(r.source, true)}</div>`],
    ["tls_grade", "TLS", (r) => r.tls_grade ? gradePill(r.tls_grade) : "—"],
    ["missing", "Headers", (r) => { const m = jparse(r.missing_headers, []) || []; return m.length ? `<span class="text-warn text-[11px]">${m.length} missing</span>` : '<span class="text-good text-[11px]">ok</span>'; }],
    ["waf", "WAF/CDN", (r) => r.waf ? chip(r.waf, "text-info") : "—"],
  ], [], null, "No web services found yet — run a scan.", null, {}, EV_SEG); },

  async vulns(v) {
    const F = state.f_vulns = Object.assign({ q: "", status: "open", severity: [], source: "", evidence: "", category: "", kev: false, group: "", page: 1 }, state.f_vulns || {});
    // honour deep-link filters, e.g. #vulns?kev=1 or #vulns?severity=critical|high, so redirects land pre-filtered
    const _rqv = state.routeQuery || {};
    if (_rqv.kev != null) { F.kev = _rqv.kev === "1" || _rqv.kev === "true"; F.page = 1; }
    if (_rqv.severity) { F.severity = String(_rqv.severity).split("|"); F.page = 1; }
    if (_rqv.status) { F.status = _rqv.status; F.page = 1; }
    if (_rqv.source) { F.source = _rqv.source; F.page = 1; }
    if (_rqv.evidence) { F.evidence = _rqv.evidence; F.page = 1; }
    if (_rqv.category) { F.category = _rqv.category; F.page = 1; }
    const SEVS = [["critical", "Critical", "text-crit"], ["high", "High", "text-serious"], ["medium", "Medium", "text-warn"], ["low", "Low", "text-info"], ["info", "Info", "text-fg2"]];
    const selCls = "h-9 rounded-xl border border-border bg-surface px-3 text-[13px] text-fg2 hover:border-borderStrong transition-colors outline-none cursor-pointer";
    const opts = (list, val) => list.map(([k, l]) => `<option value="${esc(k)}" ${String(k) === String(val) ? "selected" : ""}>${esc(l)}</option>`).join("");
    const distRow = (d) => { const c = d.counts || {}; const tot = ["critical", "high", "medium", "low", "info"].reduce((a, k) => a + (c[k] || 0), 0);
      const bar = ["critical", "high", "medium", "low", "info"].filter((k) => c[k]).map((k) => `<div style="width:${c[k] / (tot || 1) * 100}%;background:${SEVC[k]}" title="${k}: ${c[k]}">${c[k]}</div>`).join("");
      return `<div class="card p-5"><div class="flex flex-wrap items-center justify-between gap-2 mb-3.5"><span class="text-[13.5px] font-medium">Risk Distribution by Severity</span>
        <span class="text-[12px] text-muted tnum">${fmt(tot)} finding${tot === 1 ? "" : "s"}</span></div>
        ${tot ? `<div class="distbar">${bar}</div><div class="flex flex-wrap gap-x-5 gap-y-1.5 mt-3.5 text-[12px] text-fg2">${["critical", "high", "medium", "low", "info"].map((k) => { const on = F.severity.includes(k); return `<button data-distsev="${k}" class="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 -mx-1 transition-colors ${on ? "bg-accent/10 text-accent" : "hover:bg-surface2"}"><span class="size-2.5 rounded-sm" style="background:${SEVC[k]}"></span>${k[0].toUpperCase() + k.slice(1)} <b class="tnum">${fmt(c[k] || 0)}</b></button>`; }).join("")}</div>`
          : `<div class="text-[12.5px] text-muted">No findings — the distribution will appear once findings are recorded.</div>`}</div>`; };
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex items-end justify-between gap-3">
        <div><div class="text-[22px] font-semibold tracking-tight">Risks</div><div class="text-[12px] text-muted uppercase tracking-wide mt-0.5"><span id="v-total">—</span> risks discovered</div></div>
        <div class="flex items-center gap-2 text-[12.5px] text-muted">${ph("sparkle", "text-[14px] text-accent")}Prioritised by the Aether ML engine</div></div>
      <div id="v-dist"></div>
      <div id="v-counts" class="flex flex-wrap gap-x-10 gap-y-3 min-h-[58px]"></div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="v-q" value="${esc(F.q)}" placeholder="Search by risks & assets" class="h-9 w-[290px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div></div>
      <div id="v-chips" class="flex flex-wrap items-center gap-2"></div>
      <div id="v-bulk" class="hidden items-center gap-2 rounded-xl border border-accent/30 bg-accent/5 px-4 py-2.5">
        <span id="v-bulk-n" class="text-[13px] font-medium text-fg"></span>
        <span class="text-[12px] text-muted">Move to:</span>
        <button data-bulk="in-progress" class="h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] text-fg2 hover:border-borderStrong">In Progress</button>
        <button data-bulk="fixed" class="h-8 px-3 rounded-lg border border-good/30 bg-good/10 text-[12.5px] text-good hover:bg-good/20">Fixed</button>
        <button data-bulk="open" class="h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] text-fg2 hover:border-borderStrong">Reopen</button>
        <button id="v-bulk-clear" class="ml-auto h-8 px-2.5 text-[12.5px] text-muted hover:text-fg">Clear selection</button></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px] min-w-[1120px]"><thead><tr class="border-b border-border"><th class="pl-4 pr-1 py-3 w-9"><input id="v-all" type="checkbox" class="size-4 accent-[#2b4bf2]"/></th><th class="pl-2 pr-2 py-3">Severity</th><th class="px-2 py-3">Finding</th><th class="px-2 py-3">Asset</th><th class="px-2 py-3">Exploit?</th><th class="px-2 py-3">Tags</th><th class="px-2 py-3">First seen</th><th class="px-2 py-3">Last seen</th><th class="px-2 py-3">Evidence / source</th><th class="pl-2 pr-5 py-3">Status</th></tr></thead><tbody id="v-body"></tbody></table></div>
        <div id="v-pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    let timer;
    const refresh = async () => {
      const qs = new URLSearchParams({ page: F.page, size: 25, q: F.q, status: F.status });
      if (F.severity.length) qs.set("severity", F.severity.map((s) => (s === "info" ? "info|unknown" : s)).join("|"));
      if (F.source) qs.set("source", F.source); if (F.category) qs.set("category", F.category); if (F.kev) qs.set("kev", "1"); if (F.evidence) qs.set("evidence", F.evidence);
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
      const any = F.severity.length || F.q || F.status !== "open" || F.evidence;
      // clickable Risk Distribution numbers → toggle that severity filter
      $("#v-dist").querySelectorAll("[data-distsev]").forEach((b) => b.onclick = () => { const k = b.dataset.distsev; F.severity = F.severity.includes(k) ? F.severity.filter((x) => x !== k) : [...F.severity, k]; F.page = 1; refresh(); });
      $("#v-total").textContent = fmt(d.total);
      const fchip = (label, kind, val, on) => `<button data-fchip="${kind}:${val}" class="inline-flex items-center gap-1.5 h-7 px-3 rounded-full border text-[12.5px] transition-colors ${on ? "border-accent/40 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${label}${on && kind === "sv" ? ph("x", "text-[11px]") : ""}</button>`;
      const evc = d.evidence || {};
      $("#v-chips").innerHTML = `<span class="text-[12px] text-muted mr-0.5">State:</span>${[["open", "Open"], ["in-progress", "In Progress"], ["fixed", "Fixed"]].map(([k, l]) => fchip(l, "st", k, F.status === k)).join("")}`
        + `<span class="text-[12px] text-muted ml-4 mr-0.5">Evidence:</span>${[["", "All"], ["active", `Measured · ${fmt(evc.active || 0)}`], ["passive", `Passive intel · ${fmt(evc.passive || 0)}`]].map(([k, l]) => fchip(l, "ev", k, F.evidence === k)).join("")}`
        + (F.severity.length ? `<span class="text-[12px] text-muted ml-4 mr-0.5">Severity:</span>${F.severity.map((k) => fchip(k[0].toUpperCase() + k.slice(1), "sv", k, true)).join("")}` : "");
      $("#v-chips").querySelectorAll("[data-fchip]").forEach((b) => b.onclick = () => { const [kind, val] = b.dataset.fchip.split(":");
        if (kind === "st") F.status = val;
        else if (kind === "ev") F.evidence = val;
        else F.severity = F.severity.filter((x) => x !== val);
        F.page = 1; refresh(); });
      const rowTr = (r) => {
        const cve = /^CVE-/i.test(r.vuln_id);
        const exploited = r.kev || (r.epss && r.epss >= 0.5);
        const exploitCell = exploited
          ? `<span class="inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#b3261e;background:#fbe9e1">${ph("warning-octagon", "text-[12px]")}${r.kev ? "KEV" : "Likely"}</span>`
          : `<span class="text-[12px] text-muted">No</span>`;
        const tags = [r.category, r.cvss ? "CVSS " + r.cvss : "", r.epss ? "EPSS " + Math.round(r.epss * 100) + "%" : ""].filter(Boolean).slice(0, 3).map((t) => chip(t)).join("");
        const stCls = r.status === "open" ? "border-good/30 text-good bg-good/5" : r.status === "fixed" ? "border-border text-muted bg-surface" : "border-warn/30 text-warn bg-warn/5";
        const stNorm = r.status === "accepted" ? "in-progress" : (r.status || "open");
        return `<tr class="border-b border-border/50 last:border-0 align-top">
          <td class="pl-4 pr-1 py-3.5"><input type="checkbox" data-vck="${r.id}" class="size-4 accent-[#2b4bf2]"/></td>
          <td class="pl-2 pr-2 py-3.5">${badge(r.severity)}</td>
          <td data-open="${r.id}" class="px-2 py-3.5 cursor-pointer group"><div class="flex items-center gap-x-1 max-w-[460px]">${r.kev ? kev() : ""}<span class="text-[13.5px] font-medium truncate group-hover:text-accent transition-colors" title="${esc(r.name)}">${esc(r.name)}</span>${cve ? `<span class="font-mono text-[11px] rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-fg2 ml-1 shrink-0">${esc(r.vuln_id.toLowerCase())}</span>` : `<span class="text-[11px] rounded-md border border-border bg-surface2 px-1.5 py-0.5 text-muted ml-1 shrink-0">no CVE</span>`}</div>
            <div class="text-[12px] text-muted mt-1 truncate max-w-[460px]" title="${esc(r.remediation || '')}">${esc(r.remediation || (cve ? "" : r.vuln_id))}</div></td>
          <td class="px-2 py-3.5 whitespace-nowrap">${ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")}<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]">${esc(r.hostname || r.asn || "")}</div></td>
          <td class="px-2 py-3.5 whitespace-nowrap">${exploitCell}</td>
          <td class="px-2 py-3.5"><div class="flex flex-nowrap overflow-hidden max-w-[220px]">${tags}</div></td>
          <td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.first_seen)}</td><td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.last_seen)}</td>
          <td class="px-2 py-3.5"><div class="flex flex-wrap items-center gap-1.5 max-w-[210px]">${evPill(r)}${srcTiles(r.source, true)}</div></td>
          <td class="pl-2 pr-5 py-3.5"><select data-vuln="${r.id}" class="h-8 rounded-lg border px-2 text-[12px] outline-none cursor-pointer ${stCls}">${[["open", "Open"], ["in-progress", "In Progress"], ["fixed", "Fixed"]].map(([s, l]) => `<option ${s === stNorm ? "selected" : ""} value="${s}">${l}</option>`).join("")}</select></td></tr>`; };
      $("#v-body").innerHTML = d.rows.map(rowTr).join("") || emptyRow(10, any ? "No findings match these filters." : "No findings yet.", any ? null : ["Run a scan", "#dashboard"]);
      // multi-select + bulk status
      const selected = new Set();
      const syncBulk = () => { const n = selected.size; const bar = $("#v-bulk"); bar.classList.toggle("hidden", !n); bar.classList.toggle("flex", !!n); if (n) $("#v-bulk-n").textContent = `${n} finding${n === 1 ? "" : "s"} selected`; const all = $("#v-all"); if (all) all.checked = n > 0 && n === $("#v-body").querySelectorAll("[data-vck]").length; };
      $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => cb.onchange = () => { cb.checked ? selected.add(cb.dataset.vck) : selected.delete(cb.dataset.vck); syncBulk(); });
      $("#v-all").onchange = (e) => { $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => { cb.checked = e.target.checked; cb.checked ? selected.add(cb.dataset.vck) : selected.delete(cb.dataset.vck); }); syncBulk(); };
      $("#v-bulk-clear").onclick = () => { selected.clear(); $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => cb.checked = false); syncBulk(); };
      $("#v-bulk").querySelectorAll("[data-bulk]").forEach((b) => b.onclick = async () => { if (!selected.size) return; try { const r = await api("/vulns/bulk", { method: "POST", body: { ids: [...selected], status: b.dataset.bulk } }); toast(`${r.updated} finding${r.updated === 1 ? "" : "s"} → ${b.dataset.bulk}`); selected.clear(); refresh(); } catch (e) { toast(e.message, true); } });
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
    ["asn", "ASN", (r) => `<span class="font-mono text-fg2">${esc(r.asn || "—")}</span>`],
    ["detail", "Detail", (r) => `<span class="text-fg2">${esc(r.detail)}</span>`],
    ["evidence", "Evidence", (r) => `<span class="flex flex-wrap items-center gap-1.5 max-w-[200px]">${evPill(r)}${(r.engines || []).length ? srcTiles(r.engines.join("+"), false) : ""}</span>`],
    ["severity", "Severity", (r) => badge(r.severity)],
  ], [], null, "Nothing has changed since the baseline.", ["Run a scan", "#dashboard"]); },

  async alerts(v) {
    const tab = state.alertTab || "open";
    const [data, all] = await Promise.all([api("/alerts?status=" + tab), api("/alerts?status=open&size=1")]);
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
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
            <div class="flex flex-wrap items-center gap-3 mt-2 text-[12px] text-muted">${a.ip ? `<span>${ipLink(a.ip, a.port ? `<span class="font-mono text-muted">:${a.port}</span>` : "")}</span>` : ""}<span>${rel(a.at)}</span>${(a.delivery || []).map((d) => `<span class="${d.status === "sent" ? "text-good" : d.status === "failed" ? "text-crit" : "text-muted"}" title="${esc(d.detail || "")}">${d.channel === "teams" ? "Teams" : "Splunk"}: ${d.status === "sent" ? "sent" : d.status === "failed" ? "failed" : "not configured"}</span>`).join("")}${a.remark ? `<span>Closure: ${esc(a.remark)}</span>` : ""}</div></div>
          <div class="flex items-center gap-1.5 shrink-0">${tab === "open" ? `<button data-ack="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Acknowledge</button><button data-close="${a.id}" class="h-8 px-2.5 rounded-lg text-[12px] text-muted hover:text-fg transition-colors">Close</button>` : `<button data-reopen="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Reopen</button>`}</div></li>`).join("")}</ul>`
        : `<div class="px-5 py-16 text-center"><span class="inline-grid place-items-center size-11 rounded-2xl bg-good/10 text-good mb-3">${ph("check-circle", "text-[24px]")}</span><div class="text-[14px] font-medium">${tab === "open" ? "No open alerts" : "Nothing here"}</div><div class="text-[12.5px] text-muted mt-1">${tab === "open" ? "A new open port, a new finding or an expiring certificate will appear here." : "Items you triage move to this tab."}</div></div>`}</div></div>`;
    v.querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => { state.alertTab = b.dataset.tab; render(); });
    $("#ack-all")?.addEventListener("click", async () => { await api("/alerts/ack-all", { method: "POST" }); toast("All alerts acknowledged"); render(); });
    v.querySelectorAll("[data-ack]").forEach((b) => b.onclick = async () => { await api("/alerts/" + b.dataset.ack, { method: "PUT", body: { status: "ack" } }); render(); });
    v.querySelectorAll("[data-close]").forEach((b) => b.onclick = async () => { const remark = (prompt("Why are you closing this alert? The remark will be saved in the triage history.") || "").trim(); if (!remark) { toast("A closure remark is required.", true); return; } await api("/alerts/" + b.dataset.close, { method: "PUT", body: { status: "closed", remark } }); render(); });
    v.querySelectorAll("[data-reopen]").forEach((b) => b.onclick = async () => { await api("/alerts/" + b.dataset.reopen, { method: "PUT", body: { status: "open" } }); render(); });
  },

  async map(v) {
    const d = await api("/graph");
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const lg = (cls, t) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full ${cls}"></span>${t}</span>`;
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex items-center gap-3 flex-wrap text-[13px] text-fg2"><span><b class="text-fg tnum">${fmt(d.targets.length)}</b> targets → <b class="text-fg tnum">${fmt(d.total_hosts)}</b> live hosts${d.shown < d.total_hosts ? ` <span class="text-muted">(top ${fmt(d.shown)} by risk)</span>` : ""}</span>
        <div class="ml-auto flex items-center gap-4 text-[12px] text-muted">${lg("bg-crit", "Critical")}${lg("bg-warn", "Risky")}${lg("bg-good", "Low")}<span class="inline-flex items-center gap-1.5"><span class="size-3 rounded-full border-[1.5px] border-accent"></span>Telecom exposure</span></div></div>
      <div class="card p-3 overflow-hidden" style="height:min(74dvh,780px)">${d.total_hosts ? topology(d) : `<div class="h-full grid place-items-center text-center text-muted text-[13.5px]"><div>${ph("graph", "text-[30px] text-border block mb-2")}No hosts discovered yet.<br/><a href="#attacksurface?tab=seeds" class="text-accent font-medium hover:underline">Add a seed</a> and run a scan.</div></div>`}</div>
      <p class="text-[12.5px] text-muted">Select a host to see its ports, services and findings. Ringed hosts expose telecom signalling, core or OAM services.</p></div>`;
  },

  /* ---------- Query pages — Surface Command "All IP Addresses" / "All Network Services" ---------- */
  async qips(v) {
    const rq = state.routeQuery || {};
    const qs = [];
    if (rq.ips) qs.push(`ips=${encodeURIComponent(rq.ips)}`);
    if (rq.domain) qs.push(`domain=${encodeURIComponent(rq.domain)}`);
    if (rq.target) qs.push(`target=${encodeURIComponent(rq.target)}`);
    if (rq.cidr) qs.push(`cidr=${encodeURIComponent(rq.cidr)}`);
    state.qipsFilter = qs.length ? Object.fromEntries(qs.map((x) => x.split("=")).map(([k, v]) => [k, decodeURIComponent(v)])) : null;
    // client mode: fetch the full set once so search, sort, column filters and pagination all run over every row
    const cut30 = Date.now() - 30 * 864e5;
    const ipsFetch = (st) => api(`/hosts?size=5000` + (state.qipsFilter ? Object.entries(state.qipsFilter).map(([k, val]) => `&${k}=${encodeURIComponent(val)}`).join("") : "")).then((d) => ({ all: (d.rows || []).filter((r) => !rq.new30 || (r.first_seen && new Date(r.first_seen).getTime() >= cut30)).map((r) => ({ ...r, _s: [r.ip, r.netname, r.asn, r.org, r.asn_holder, r.hostname, r.os_guess, r.country].filter(Boolean).join(" ") })) }));
    ipsFetch.client = true;
    await qpage(v, "qips", "All IP Addresses", "IPADDRESS",
      ["IP Address", "IP Version", "Network", "ASN", "Owner / Organization", "Operating System", "Public?", "Cloud Provider", "Attribution", "Tags"], "IP Address",
      ipsFetch,
      (r) => { const cp = cloudOf(r.org || r.asn_holder); const pub = isPublicIp(r.ip); const attr = r.attribution || "unverified"; const os = r.os_guess || (r.asset && r.asset.os) || "—"; const own = r.org || r.asn_holder || "—"; return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 text-fg2">${r.ip.includes(":") ? "V6" : "V4"}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc(r.netname || '')}">${esc(r.netname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[220px]" title="${esc(own)}">${esc(own)}${r.country && r.country !== "—" ? ` <span class="text-muted">· ${esc(r.country)}</span>` : ""}</span></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[190px]" title="${esc(os)}">${esc(os)}</span></td>
        <td class="px-2 py-3.5">${pub ? `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#dcefe4;color:#1e7f4f">${ph("check-circle", "text-[13px]")}True</span>` : `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium" style="background:#e8ebf0;color:#3c4048">${ph("prohibit", "text-[13px]")}False</span>`}</td>
        <td class="px-2 py-3.5 text-fg2">${cp || "—"}</td>
        <td class="px-2 py-3.5">${attrSelect(r.ip, attr, cp)}</td>
        <td class="px-2 py-3.5">${tagsCell(r.ip, r.tags)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("IPADDRESS", r.ip)}</td></tr>`; },
      "No live IP addresses yet — run a scan to populate the surface.");
    // banner chip for seed-scoped views: #assets?target=<id> opened from a seed click
    if (state.qipsFilter && (rq.target || rq.cidr || rq.domain)) {
      const seedLbl = rq.target ? "seed scope" : rq.cidr ? esc(rq.cidr) : esc(rq.domain);
      v.querySelector(".qpage-head, .card")?.insertAdjacentHTML("beforebegin", `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px] anim mb-3"><span class="text-muted">Showing assets discovered under</span><span class="rounded-md bg-accent/12 text-accent px-2 py-0.5 font-medium">${seedLbl}</span><a href="#qips" class="ml-auto text-accent font-medium hover:underline">Clear filter</a></div>`);
    }
    // Shareable deep-link: #qips?ip=<addr> auto-opens the IP slide-over (Rapid7 parity).
    if (rq.ip) { asIpPanel(rq.ip); delete state.routeQuery.ip; }
  },
  async qservices(v) {
    const rq = state.routeQuery || {};
    const hd = await api("/hosts?size=500").catch(() => ({ rows: [] }));
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const hmap = {}; (hd.rows || []).forEach((h) => { hmap[h.ip] = { hostname: h.hostname || "", asn: h.asn || "—" }; });
    const svcFetch = (st) => api(`/ports?state=open&sort=port&dir=asc&size=10000${rq.port ? "&port=" + encodeURIComponent(rq.port) : ""}`).then((d) => ({ all: (d.rows || []).map((r) => ({ ...r, _s: [r.ip, r.asn, r.port, r.proto, hmap[r.ip]?.hostname, r.service, r.product, r.version].filter(Boolean).join(" ") })) }));
    svcFetch.client = true;
    let host_ = v;
    if (rq.port) {
      const banner = el(`<div class="card px-4 py-2.5 mb-3 flex items-center gap-2 text-[12.5px] anim"><span class="text-muted">Filtered by</span><span class="font-mono rounded-md bg-accent/12 text-accent px-2 py-0.5">port ${esc(String(rq.port))}</span><a href="#qservices" class="ml-auto text-accent font-medium hover:underline">Clear filter</a></div>`);
      host_ = el(`<div></div>`);
      v.innerHTML = ""; v.append(banner, host_);
    }
    await qpage(host_, "qsvc", "All Network Services", "NETWORKSERVICE",
      ["IP Address", "ASN", "Port Number", "Protocol", "Hostname", "Service Name", "Product / Version", "Response", "Risk", "First Seen", "Last Seen"], "Port Number",
      svcFetch,
      (r) => { const sk = qreg("service", `${r.ip}:${r.port}/${r.proto || "tcp"}`, r); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || hmap[r.ip]?.asn || "—")}</td>
        <td class="px-2 py-3.5 tnum">${r.port}</td>
        <td class="px-2 py-3.5 text-fg2">${esc(r.proto || "tcp")}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[240px]" title="${esc(hmap[r.ip]?.hostname || '')}">${esc(hmap[r.ip]?.hostname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2"><a href="#" data-qkind="service" data-qrow="${esc(sk)}" class="inline-block max-w-[150px] truncate align-bottom hover:text-accent hover:underline">${esc(r.service || SVCNAME[r.port] || "Unknown")}</a></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc([r.product, r.version].filter(Boolean).join(' '))}">${esc([r.product, r.version].filter(Boolean).join(" ") || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[260px]" title="${esc(r.http || r.banner || '')}">${esc(r.http || r.banner || "—")}</span></td>
        <td class="px-2 py-3.5">${riskPill(r.risk || 0)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dshort(r.first_seen)}</td><td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dshort(r.last_seen)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("NETWORKSERVICE", r.ip)}</td></tr>`; },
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
    /* §8 tile anatomy: label top-LEFT, value bottom-LEFT (left-aligned so it never clips), hover arrow signals it is clickable */
    const bigTile = (cls, label, value, href) => `<a href="${href || "#"}" class="tile ${cls} min-h-[150px] p-5 group relative block hover:shadow-md transition-shadow">
      <div class="flex items-start justify-between gap-2">
        <div class="t-lbl font-medium" style="font-size:14px;line-height:1.3;opacity:1">${label}</div>
        <span class="shrink-0 mt-0.5 opacity-0 group-hover:opacity-80 transition-opacity">${ph("arrow-up-right", "text-[14px]")}</span></div>
      <div class="t-num mt-auto leading-none truncate" style="font-size:40px">${fmt(value)}</div></a>`;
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
          ${bigTile("tile-slate", "Total Certs", S.certs, "#certificates")}
          ${bigTile("tile-slate", "Total Domains &amp; Subdomains", (S.domains || 0) + (S.subdomains || 0), "#domains")}</div>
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
          ${bigTile("tile-r7blue tile-r7blue2", "Services with CISA KEV", V.kev, "#vulns?kev=1")}</div>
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
          `<div class="flex flex-wrap gap-x-5 gap-y-1.5 pt-3 tnum leading-none" style="font-size:13px;color:#17181c">${R.by_port.map((p, i) => `<a href="#qservices?port=${encodeURIComponent(p.port)}" class="inline-flex items-center gap-1.5 hover:opacity-70 transition-opacity" title="Open network services on port ${esc(String(p.port))}"><span class="size-2.5 rounded-full shrink-0" style="background:${PIE[i % PIE.length]}"></span>${esc(String(p.port))}<span class="text-[11px] text-muted">${fmt(p.n)}</span></a>`).join("")}</div>
           <div class="pt-3 mt-3 leading-relaxed" style="border-top:1px solid #e4e6eb;font-size:12px;color:#6b7280">Click a port (or a pie slice) to open its network services<br/>Updated at ${String(upd.getHours() % 12 || 12).padStart(2, "0")}:${String(upd.getMinutes()).padStart(2, "0")} ${upd.getHours() < 12 ? "am" : "pm"}</div>`,
          pieTools)}
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-salmon", "Risky Database Services", R.database, "#ports?q=sql")}
          ${bigTile("tile-r7dark", "RDP Services", R.rdp, "#ports?q=3389")}</div>
        ${dcard("Risky Services Trend", "ds-rtrend", 300)}</div>
      <p class="text-[12px] text-muted mt-6">Insights regenerated ${rel(d.generated_at)} from passive intelligence and active scans.</p></div>`;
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
      { responsive: true, maintainAspectRatio: false, onClick: (e, els) => { if (els.length) { const p = R.by_port[els[0].index]; if (p) location.hash = "#qservices?port=" + encodeURIComponent(p.port); } },
        plugins: {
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
    const F = state.f_events = Object.assign({ sev: [], type: "", status: "", q: "", ev: "", mode: "delta", page: 1 }, state.f_events || {});
    const _rqe = state.routeQuery || {};
    if (_rqe.evidence) { F.ev = _rqe.evidence; F.page = 1; }
    if (F.triaged !== undefined) delete F.triaged;
    const SEVS = ["critical", "high", "medium", "low", "info"];
    const load = async () => {
      const qs = new URLSearchParams({ page: F.page, size: 25 });
      if (F.sev.length) qs.set("severity", F.sev.join("|"));
      if (F.status) qs.set("status", F.status);
      if (F.ev) qs.set("evidence", F.ev);
      if (F.q) qs.set("q", F.q);
      let d; try { d = await api("/events?" + qs); } catch (e) { if (!viewStale(v)) v.innerHTML = `<div class="card p-6 text-crit">${esc(e.message)}</div>`; return; }
      if (viewStale(v)) return;   // the user moved on while the page was loading — don't paint over the new route
      let rows = d.rows;
      if (F.type) rows = rows.filter((r) => r.event_type === F.type);
      draw(d, rows);
    };
    state.evRefresh = () => { if (location.hash.startsWith("#events")) load(); };
    const draw = (d, rows) => {
      const openN = rows.filter((r) => r.status !== "closed").length;
      v.innerHTML = `<div class="space-y-4 anim">
        <div class="grid grid-cols-2 md:grid-cols-5 gap-3">${SEVS.map((s) => { const on = F.sev.includes(s);
          return `<button data-sev="${s}" class="r7card card-hover p-4 text-left relative overflow-hidden transition-shadow ${on ? "ring-2 ring-offset-1" : ""}" style="${on ? `--tw-ring-color:${SEVC[s]}` : ""}">
            <span class="absolute left-0 top-0 bottom-0 w-[3px]" style="background:${SEVC[s]}"></span>
            <div class="flex items-center justify-between"><span class="text-[12.5px] capitalize text-fg2">${s}</span><span class="size-2 rounded-full" style="background:${SEVC[s]}"></span></div>
            <div class="text-[28px] leading-none font-semibold tnum mt-2" style="color:${SEVC[s]}">${fmt(d.counts[s] || 0)}</div>
            <div class="text-[11px] text-muted mt-1.5">event${(d.counts[s] || 0) === 1 ? "" : "s"}</div></button>`; }).join("")}</div>
        ${(d.type_counts || []).length ? `<div class="r7card p-4"><div class="text-[13px] font-medium mb-3">By event type</div>
          <div class="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-6 gap-2.5">${d.type_counts.map((t) => `<button data-etype="${esc(t.event_type)}" class="rounded-xl border px-3 py-2.5 text-left transition-colors ${F.type === t.event_type ? "border-accent/50 bg-accent/5" : "border-border hover:border-borderStrong"}"><div class="text-[11.5px] text-fg2 truncate" title="${esc(t.event_type)}">${esc(t.event_type)}</div><div class="text-[22px] font-semibold tnum mt-1">${fmt(t.total)}</div><div class="mt-1 flex flex-wrap gap-x-2 text-[10.5px]">${t.critical ? `<span class="text-crit">${t.critical} critical</span>` : ""}${t.high ? `<span class="text-serious">${t.high} high</span>` : ""}${t.medium ? `<span class="text-warn">${t.medium} med</span>` : ""}${(!t.critical && !t.high && !t.medium) ? `<span class="text-muted">low / info</span>` : ""}</div></button>`).join("")}</div></div>` : ""}
        <div class="r7card p-5"><div class="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div class="flex items-center gap-2.5"><span class="text-[13.5px] font-medium">Events timeline</span><span class="ai-badge">${ph("sparkle", "text-[12px]")}ML severity correlation</span></div>
          <div class="inline-flex rounded-lg border border-border bg-surface2 p-0.5">${[["delta", "Delta"], ["cumulative", "Cumulative"], ["unique", "Unique"]].map(([k, l]) => `<button data-mode="${k}" class="h-7 px-3 rounded-md text-[12.5px] transition-colors ${F.mode === k ? "bg-white text-fg font-medium shadow-sm border border-border" : "text-muted hover:text-fg"}">${l}</button>`).join("")}</div></div>
          <div class="relative" style="height:240px"><canvas id="ev-tl"></canvas></div></div>
        <div class="flex flex-wrap items-center gap-2">
          <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="ev-q" value="${esc(F.q)}" placeholder="Search events" class="h-9 w-[280px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong transition-colors"/></div>
          <div class="inline-flex rounded-lg border border-border bg-surface2 p-0.5">${[["", "All"], ["open", "Open"], ["closed", "Closed"]].map(([k, l]) => `<button data-state="${k}" class="h-8 px-3 rounded-md text-[12.5px] transition-colors ${F.status === k ? "bg-white text-fg font-medium shadow-sm border border-border" : "text-muted hover:text-fg"}">${l}</button>`).join("")}</div>
          ${[["Network Vulnerability", "Network vulnerability"], ["Configuration Change", "Configuration change"]].map(([t, l]) => `<button data-type="${t}" class="fchip ${F.type === t ? "!border-accent/50 !bg-e8f1ff text-accent" : ""} cursor-pointer">${l}${F.type === t ? " ×" : ""}</button>`).join("")}
          <span class="text-[12px] text-muted ml-1">Evidence:</span>${[["", "All"], ["active", `Measured · ${fmt((d.evidence || {}).active || 0)}`], ["passive", `Passive intel · ${fmt((d.evidence || {}).passive || 0)}`]].map(([k, l]) => `<button data-evf="${k}" class="fchip ${F.ev === k ? "!border-accent/50 !bg-e8f1ff text-accent" : ""} cursor-pointer">${l}</button>`).join("")}
          ${F.sev.length || F.type || F.status || F.q || F.ev ? `<button id="ev-clear" class="h-9 px-3 rounded-xl text-[13px] text-muted hover:text-fg transition-colors">Clear</button>` : ""}
          <span class="ml-auto text-[12.5px] text-muted tnum"><b class="text-fg2">${fmt(openN)}</b> open · ${fmt(d.total)} total</span></div>
        <div class="r7card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px] min-w-[980px] w-full"><thead><tr class="border-b border-border text-left bg-surface2/60">
          <th class="pl-5 pr-2 py-3 font-medium text-fg2">Event</th><th class="px-2 py-3 font-medium text-fg2">Type</th><th class="px-2 py-3 font-medium text-fg2">Asset</th>
          <th class="px-2 py-3 font-medium text-fg2">Severity</th><th class="px-2 py-3 font-medium text-fg2">Occurred</th><th class="px-2 py-3 font-medium text-fg2">Delivery</th><th class="pl-2 pr-5 py-3 font-medium text-fg2">State</th></tr></thead>
          <tbody>${rows.map((r) => `<tr data-ev-open="${r.id}" class="border-b border-border/50 last:border-0 align-top cursor-pointer hover:bg-surface2/50 transition-colors">
            <td class="pl-5 pr-2 py-3"><div class="flex items-start gap-2 max-w-[420px]">
              <span class="mt-1 size-2 rounded-full shrink-0" style="background:${SEVC[r.severity] || SEVC.info}" title="${esc(r.severity)}"></span>
              <span class="min-w-0"><span class="block font-medium text-fg truncate" title="${esc(eventTitle(r))}">${esc(eventTitle(r))}</span>
                <span class="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted mt-0.5">${esc(r.src === "alert" ? "deviation alert" : "baseline change")}${r.ip ? " · " + esc(r.ip) : ""}${r.port ? ":" + r.port : ""}${evPill(r)}${(r.engines || []).length ? srcTiles(r.engines.join("+"), false) : ""}</span>
                ${r.remark ? `<span class="block text-[11.5px] text-muted italic mt-0.5 truncate max-w-[400px]" title="${esc(r.remark)}">“${esc(r.remark)}”</span>` : ""}</span></div></td>
            <td class="px-2 py-3"><span class="flow-pill">${esc(r.event_type)}</span></td>
            <td class="px-2 py-3 whitespace-nowrap">${r.ip ? ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "") : `<span class="text-muted">—</span>`}
              <div class="font-mono text-[11.5px] text-muted mt-0.5">${esc(r.asn || "")}</div></td>
            <td class="px-2 py-3">${badge(r.severity)}</td>
            <td class="px-2 py-3 text-fg2 tnum whitespace-nowrap">${dshort(r.at)} <span class="text-muted">· ${rel(r.at)}</span>
              ${r.status !== "open" ? `<div class="text-[11px] text-muted mt-0.5">updated ${dshort(r.updated_at)}</div>` : ""}</td>
            <td class="px-2 py-3 whitespace-nowrap">${r.src === "alert" ? ["teams", "splunk"].map((ch) => { const dv = (r.delivery || []).find((x) => x.channel === ch); const label = dv?.status === "sent" ? "Sent" : dv?.status === "failed" ? "Failed" : "Not configured"; const tone = dv?.status === "sent" ? "text-good" : dv?.status === "failed" ? "text-crit" : "text-muted"; return `<span class="mr-2 ${tone}" title="${esc(dv?.detail || "Configure delivery on the Connectors page")}">${ch === "teams" ? "Teams" : "Splunk"}: ${label}</span>`; }).join("") : `<span class="text-muted">—</span>`}</td>
            <td class="pl-2 pr-5 py-3 whitespace-nowrap">${r.status === "closed"
              ? `<span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Closed</span><button data-ev-reopen="${r.id}" class="ml-2 text-[11px] text-muted hover:text-accent">Reopen</button>`
              : `<span class="state-pill">Open</span><button data-ev-close="${r.id}" class="ml-2 text-[11px] text-accent hover:underline">Close</button>`}
              <span class="ml-1.5 text-muted">${ph("caret-right", "text-[13px]")}</span></td></tr>`).join("")
            || emptyRow(7, F.sev.length || F.q || F.type || F.status ? "No events match these filters." : "No events yet — deviations appear here after each scan.", ["Run a scan", "#dashboard"])}</tbody></table></div>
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
      v.querySelectorAll("[data-type]").forEach((b) => b.onclick = () => { const t = b.dataset.type; F.type = F.type === t ? "" : t; load(); });
      v.querySelectorAll("[data-etype]").forEach((b) => b.onclick = () => { const t = b.dataset.etype; F.type = F.type === t ? "" : t; load(); });
      v.querySelectorAll("[data-state]").forEach((b) => b.onclick = () => { F.status = b.dataset.state; F.page = 1; load(); });
      v.querySelectorAll("[data-evf]").forEach((b) => b.onclick = () => { F.ev = b.dataset.evf; F.page = 1; load(); });
      $("#ev-clear")?.addEventListener("click", () => { Object.assign(F, { sev: [], type: "", status: "", q: "", ev: "", page: 1 }); load(); });
      v.querySelectorAll("[data-ev-open]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("[data-host],button,a")) return; openEvent(tr.dataset.evOpen); });
      v.querySelectorAll("[data-ev-close]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); openEvent(b.dataset.evClose, "triage"); });
      v.querySelectorAll("[data-ev-reopen]").forEach((b) => b.onclick = async (e) => { e.stopPropagation(); try { await api(`/events/${b.dataset.evReopen}/state`, { method: "POST", body: { state: "open" } }); toast("Event reopened"); load(); } catch (x) { toast(x.message, true); } });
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
          <p class="text-[12px] text-muted mt-2 leading-relaxed">Each step runs only against evidence your scans already proved — reachable ports, disclosed banners, observed findings. The flow grades exploitability; it never sends exploits, credentials or denial-of-service traffic.</p></div>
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
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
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
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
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
          <td class="pl-2 pr-5 py-3 text-muted"><span class="block truncate max-w-[320px]" title="${esc(r.note || '')}">${esc(r.note || "")}</span></td></tr>`).join("") || emptyRow(7, "No telecom services are exposed on the internet.", ["Run a scan", "#dashboard"])}</tbody></table></div></div></div>`;
  },

  async settings(v) {
    const [s, ig] = await Promise.all([api('/settings'), api('/integrations')]);
    const tools = ig.tools || {};
    const f = (k) => !!(tools[k] || {}).found;
    const src = ig.sources || {};
    const inp = 'w-full bg-white border border-border rounded-lg px-3 py-2 text-[13px] focus:border-[#2f6bed] focus:outline-none transition-colors';
    const sw = (k, on) => `<label class="relative inline-flex items-center cursor-pointer shrink-0"><input type="checkbox" data-set="${k}" ${on ? 'checked' : ''} class="sr-only peer" aria-label="${k}"/><span class="block w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] transition-colors relative"><span class="absolute top-0.5 left-0.5 block size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></span></span></label>`;
    const head = (icon, title, sub) => `<div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph(icon, 'text-[18px]')}</span><div><div class="text-[15px] font-semibold text-[#17181c]">${title}</div><div class="text-[12px] text-muted mt-0.5 leading-snug">${sub}</div></div></div>`;
    const sect = (icon, title, sub, inner) => `<section class="card p-5">${head(icon, title, sub)}${inner}</section>`;
    const num = (k, lbl, hint, unit, min, max) => `<div class="rounded-xl border border-border/70 px-4 py-3.5">
        <div class="flex items-center justify-between gap-3"><div class="text-[12.5px] font-medium text-fg2">${lbl}</div>
          <div class="flex items-center gap-1.5"><input data-set="${k}" type="number" min="${min}" max="${max}" value="${esc(s[k] ?? '')}" class="${inp} w-[112px] text-right tnum font-mono"/><span class="text-[11.5px] text-muted w-[46px]">${unit}</span></div></div>
        <div class="text-[11.5px] text-muted mt-2 leading-snug">${hint}</div></div>`;
    const toggleRow = (k, name, tip) => `<div class="flex items-center gap-4 py-3 border-b border-border/40 last:border-0">
        <div class="min-w-0 flex-1"><div class="text-[13px] font-medium">${name}</div><div class="text-[11.5px] text-muted mt-0.5 leading-snug">${tip}</div></div>${sw(k, s[k] === '1')}</div>`;
    const phase = (n, key, name, tip, chips) => `<div class="flex items-start gap-4 rounded-xl border border-border/70 px-4 py-3.5 ${s[key] === '1' ? 'bg-[#f7faff]' : ''}">
        <span class="size-6 rounded-lg grid place-items-center text-[12px] tnum shrink-0 ${s[key] === '1' ? 'bg-[#e3edfd] text-[#2f6bed]' : 'bg-surface2 text-muted'}">${n}</span>
        <div class="min-w-0 flex-1"><div class="text-[13.5px] font-medium">${name}</div><div class="text-[12px] text-muted mt-1 leading-snug">${tip}</div>
          <div class="flex flex-wrap gap-1.5 mt-2.5">${chips.map(([l, on]) => `<span class="rounded-md border border-border px-1.5 py-0.5 text-[11px] ${on ? 'text-fg2' : 'text-muted line-through'}" title="${on ? 'Installed on this scanner host' : 'Not installed — this scan skips it'}">${l}</span>`).join('')}</div></div>
        ${sw(key, s[key] === '1')}</div>`;

    const installedCount = Object.values(tools).filter((t) => t.found).length, totalCount = Object.keys(tools).length;
    const pipeline = `${phase(1, 'passive_enabled', 'Passive lookup', 'Internet databases answer first — no packet reaches a target, so this phase is safe on production ranges.', [['InternetDB', src.internetdb.on], ['crt.sh', src.crtsh.on], ['AlienVault OTX', src.alienvault.on], ['VirusTotal', src.virustotal.on], ['subfinder', f('subfinder')]])}
      ${phase(2, 'fast_enabled', 'Fast port discovery', 'naabu, masscan or nmap sweep the common ports across a whole range in seconds. No version probes in this phase.', [['naabu', f('naabu')], ['masscan', f('masscan')], ['nmap', f('nmap')]])}
      ${phase(3, 'active_enabled', 'Active assessment', 'nmap -sV service/version + UDP (-sU) + known-weakness templates. Non-intrusive only — no exploits, brute force or denial-of-service checks.', [['nmap -sV', f('nmap')], ['nmap -sU', f('nmap')], ['nuclei', f('nuclei')], ['nikto', f('nikto')]])}
      ${phase(4, 'enrich_enabled', 'Web, TLS & name enrichment', 'Fingerprints web apps, audits certificates, resolves sub-domains and checks them for takeover. Deep work runs in a bounded worker pool.', [['httpx', f('httpx')], ['tlsx', f('tlsx')], ['sslscan', f('sslscan')], ['testssl.sh', f('testssl')], ['katana', f('katana')], ['subfinder', f('subfinder')], ['amass', f('amass')], ['dnsx', f('dnsx')]])}
      <div class="flex items-start gap-2.5 mt-4 pt-4 border-t border-border/50 text-[11.5px] text-muted leading-snug">${ph('info', 'text-[14px] shrink-0 mt-0.5')}<span>Turn a phase off and every seed stops using it. Per-engine switches, data-source keys and deep-scan credentials live on the <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a> page.</span></div>`;

    // ---- Consolidated "Sources by stage": every source/engine with its on/off in one place ----
    const psSet = new Set((s.passive_sources || '').split(',').map((x) => x.trim()).filter(Boolean));
    const metaPill = (kind) => { const m = { keyless: ['Keyless', '#e7f5ec', '#1e7f4f'], key: ['Needs key', '#fdf1e7', '#9a5b00'], tool: ['Local tool', '#eef1f6', '#3c4048'], missing: ['Not installed', '#f1f2f4', '#6b7280'] }[kind] || ['', '#eef1f6', '#3c4048']; return `<span class="text-[10.5px] font-medium rounded px-1.5 py-0.5 shrink-0" style="background:${m[1]};color:${m[2]}">${m[0]}</span>`; };
    // a flag-backed toggle (writes <key>_enabled via the shared collect()); `inst` false shows a greyed "not installed" note
    // derive the connector-test name from the row's own control, so each source can show a live status chip
    const NO_TEST = new Set(['os_detect', 'verify_major_ports', 'udp', 'takeover', 'fast', 'active', 'passive', 'enrich']);
    const srow = (label, meta, ctrl, on2 = true) => {
      let tn = '', m;
      if ((m = ctrl.match(/data-psrc="([^"]+)"/))) tn = m[1];
      else if ((m = ctrl.match(/data-set="([a-z0-9]+)_enabled"/))) tn = m[1];
      const chip = (tn && !NO_TEST.has(tn)) ? `<span data-srcstat="${tn}" class="shrink-0 text-[11px] text-muted whitespace-nowrap">· not checked</span>` : '';
      return `<div class="flex items-center gap-3 py-2.5 border-b border-border/40 last:border-0 ${on2 ? '' : 'opacity-55'}"><div class="min-w-0 flex-1 flex items-center gap-2"><span class="text-[13px] font-medium truncate">${label}</span>${meta}</div>${chip}${ctrl}</div>`;
    };
    const swFlag = (k) => sw(k, s[k] === '1');
    // passive source toggle (list membership, not a flag) — recomputed into a hidden passive_sources input
    const swPsrc = (tok) => `<label class="relative inline-flex items-center cursor-pointer shrink-0"><input type="checkbox" data-psrc="${tok}" ${psSet.has(tok) ? 'checked' : ''} class="sr-only peer"/><span class="block w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] transition-colors relative"><span class="absolute top-0.5 left-0.5 block size-4 rounded-full bg-white transition-transform peer-checked:translate-x-4"></span></span></label>`;
    const selRow = (k, label, opts) => `<div class="flex items-center gap-3 py-2.5 border-b border-border/40"><div class="text-[13px] font-medium flex-1">${label}</div><select data-set="${k}" class="${inp} w-auto min-w-[160px]">${opts.map(([val, l]) => `<option value="${val}" ${String(s[k]) === String(val) ? 'selected' : ''}>${l}</option>`).join('')}</select></div>`;
    const stageBox = (title, phaseKey, rows) => `<div class="rounded-xl border border-border/70 overflow-hidden">
        <div class="flex items-center justify-between gap-2 px-4 py-2.5 bg-surface2/50 border-b border-border/60">
          <span class="text-[12.5px] font-semibold text-fg2">${title}</span>${phaseKey ? `<span class="inline-flex items-center gap-1.5 text-[11.5px] text-muted">phase ${sw(phaseKey, s[phaseKey] === '1')}</span>` : ''}</div>
        <div class="px-4">${rows}</div></div>`;
    const sourcesByStage = `<input type="hidden" data-set="passive_sources" id="ps-hidden" value="${esc([...psSet].join(','))}"/>
      <div class="flex items-center gap-2 mb-3"><button id="src-check" class="btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5 border border-border rounded-lg">${ph('lightning', 'text-[13px]')}Check which sources work</button><span id="src-check-note" class="text-[11.5px] text-muted"></span></div>
      <div class="grid lg:grid-cols-2 gap-3">
        ${stageBox('1 · Passive intel', null, [
          srow('Shodan InternetDB', metaPill('keyless'), swPsrc('internetdb')),
          srow('crt.sh', metaPill('keyless'), swPsrc('crtsh')),
          srow('AlienVault OTX', metaPill('key'), swPsrc('alienvault')),
          srow('VirusTotal', metaPill('key'), swPsrc('virustotal')),
          srow('AbuseIPDB', metaPill('key'), swPsrc('abuseipdb')),
          srow('LeakIX', metaPill('key'), swPsrc('leakix')),
          srow('URLhaus', metaPill('key'), swPsrc('urlhaus'))].join(''))}
        ${stageBox('2 · Recon (domain seeds)', null, [
          srow('subfinder', metaPill(f('subfinder') ? 'tool' : 'missing'), swFlag('subfinder_enabled'), f('subfinder')),
          srow('OWASP Amass', metaPill(f('amass') ? 'tool' : 'missing'), swFlag('amass_enabled'), f('amass')),
          srow('dnsx (resolve)', metaPill(f('dnsx') ? 'tool' : 'missing'), swFlag('dnsx_enabled'), f('dnsx')),
          srow('gau (URL archives)', metaPill(f('gau') ? 'tool' : 'missing'), swFlag('gau'), f('gau')),
          srow('Keyless OSINT feeds', metaPill('keyless'), '<span class="text-[11.5px] text-muted whitespace-nowrap">Anubis · RapidDNS · CertSpotter · HackerTarget · Wayback</span>'),
          srow('Subdomain-takeover check', metaPill('keyless'), swFlag('takeover_enabled'))].join(''))}
        ${stageBox('3 · TCP discovery + service', null, [
          selRow('tcp_discovery_engine', 'Discovery engine', [['both', 'masscan + naabu'], ['masscan', 'masscan only'], ['naabu', 'naabu only']]),
          srow('nmap service/version (-sV)', metaPill(f('nmap') ? 'tool' : 'missing'), swFlag('nmap_enabled'), f('nmap')),
          srow('OS / device fingerprint (-O)', metaPill('tool'), swFlag('os_detect_enabled')),
          srow('Verify major TCP ports', metaPill('tool'), swFlag('verify_major_ports')),
          srow('Shard large ranges (mapcidr)', metaPill(f('mapcidr') ? 'tool' : 'missing'), swFlag('mapcidr'), f('mapcidr')),
          srow('UDP service scan (nmap -sU)', metaPill('tool'), swFlag('udp_enabled'))].join(''))}
        ${stageBox('4 · Vulnerability checks', null, [
          srow('nuclei templates', metaPill(f('nuclei') ? 'tool' : 'missing'), swFlag('nuclei_enabled'), f('nuclei')),
          srow('nikto web-server checks', metaPill(f('nikto') ? 'tool' : 'missing'), swFlag('nikto_enabled'), f('nikto'))].join(''))}
        ${stageBox('5 · Web & TLS fingerprint', null, [
          srow('httpx (web probe)', metaPill(f('httpx') ? 'tool' : 'missing'), swFlag('httpx_enabled'), f('httpx')),
          srow('katana (crawl)', metaPill(f('katana') ? 'tool' : 'missing'), swFlag('katana_enabled'), f('katana')),
          srow('whatweb (tech)', metaPill(f('whatweb') ? 'tool' : 'missing'), swFlag('whatweb_enabled'), f('whatweb')),
          srow('wafw00f (WAF)', metaPill(f('wafw00f') ? 'tool' : 'missing'), swFlag('wafw00f_enabled'), f('wafw00f')),
          srow('cdncheck (CDN)', metaPill(f('cdncheck') ? 'tool' : 'missing'), swFlag('cdncheck_enabled'), f('cdncheck')),
          srow('tlsx (certs)', metaPill(f('tlsx') ? 'tool' : 'missing'), swFlag('tlsx_enabled'), f('tlsx')),
          srow('sslscan (ciphers)', metaPill(f('sslscan') ? 'tool' : 'missing'), swFlag('sslscan_enabled'), f('sslscan')),
          srow('testssl.sh (TLS audit)', metaPill(f('testssl') ? 'tool' : 'missing'), swFlag('testssl_enabled'), f('testssl')),
          srow('Page screenshots', metaPill('tool'), swFlag('screenshot_enabled'))].join(''))}
        ${stageBox('6 · Deep vulnerability scan', null, [
          selRow('deep_scan_engine', 'Deep-scan engine', [['openvas', 'OpenVAS only'], ['nessus', 'Nessus only'], ['nessus,openvas', 'Both'], ['off', 'Off']]),
          srow('OpenVAS / Greenbone (free)', metaPill('key'), swFlag('openvas_enabled')),
          srow('Nessus (paid)', metaPill('key'), swFlag('nessus_enabled'))].join(''))}
      </div>
      <div class="flex items-start gap-2.5 mt-4 text-[11.5px] text-muted leading-snug">${ph('info', 'text-[14px] shrink-0 mt-0.5')}<span>Every toggle here maps to the exact source the pipeline uses. API keys for the keyed sources are entered on the <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a> page.</span></div>`;

    const scale = `<div class="grid sm:grid-cols-2 gap-3">
        ${num('max_concurrent_scans', 'Scans at the same time', 'How many scan jobs the queue runs in parallel. Raise it on a beefy scanner host; each job opens its own sockets.', 'jobs', 1, 32)}
        ${num('scan_target_workers', 'Seeds in parallel', 'Within one scan, how many seed targets are discovered and assessed at once. The main speed-up for scans with many seeds.', 'seeds', 1, 16)}
        ${num('passive_workers', 'Passive lookup workers', 'Parallel internet-database lookups across IPs in the passive phase.', 'IPs', 1, 24)}
        ${num('deep_workers', 'Deep-scan workers', 'Worker pool for nuclei, katana and the active phase per host.', 'workers', 1, 64)}
        ${num('enrich_workers', 'Enrichment workers', 'Hosts fingerprinted (web, TLS, screenshots) in parallel.', 'hosts', 1, 64)}
        ${num('rate_limit', 'nmap packet rate', 'nmap --min-rate. Higher is faster and louder on the target network.', 'p/sec', 100, 20000)}
        ${num('fast_rate', 'Discovery rate', 'naabu / masscan rate for the fast port phase. Sharding divides it across the lanes, so the offered rate stays the same.', 'p/sec', 100, 50000)}
        ${num('discovery_shard_ips', 'Discovery shard size', 'A single range seed bigger than this is sliced into shards of this many addresses and swept in parallel (0 disables sharding). A /8 becomes 256 /16 sweeps instead of one long scan.', 'addrs', 0, 1048576)}
        ${num('host_timeout', 'Host timeout', 'nmap --host-timeout: stop waiting on a filtered host instead of stalling the scan.', 'sec', 30, 3600)}
        ${num('passive_max_ips', 'Passive per-IP limit', 'Above this scope size the per-IP passive lookups are skipped — they cannot keep up with very large ranges.', 'IPs', 1, 2000000)}
        ${num('nvd_max_lookups', 'NVD CVE enrichment budget', 'How many CVEs a scan scores from NIST NVD. NVD allows 5 requests per 30 s without a key (so 10 costs about a minute) and 50 with a free key. Answers are cached for a day, so the next scan picks up the rest; known-exploited (KEV) and high-EPSS CVEs are served first.', 'CVEs', 0, 500)}
        ${num('max_scope', 'Largest seed scope', 'Addresses a single seed may hold. The default is a /8.', 'addrs', 256, 4294967296)}
        ${num('screenshot_cap', 'Screenshots per scan', 'Upper bound on captured page images, so a big range stays bounded.', 'pages', 0, 1000)}</div>`;

    const alerts = `<div class="-mt-1">${toggleRow('alert_new_host', 'New or recovered host', 'Alert when a host first appears, comes back online after being unreachable, or drops offline.')}${toggleRow('alert_new_port', 'New open port', 'Alert when a scan finds a port that was not in the accepted baseline.')}${toggleRow('alert_new_subdomain', 'New sub-domain', 'Alert when a newly discovered name appears on an already-mapped target.')}${toggleRow('alert_new_vuln', 'New vulnerability', 'Alert on a finding that was not there at the last accepted baseline.')}</div>
      <div class="grid sm:grid-cols-2 gap-3 mt-4 pt-4 border-t border-border/50">
        <div class="rounded-xl border border-border/70 px-4 py-3.5"><div class="text-[12.5px] font-medium text-fg2 mb-2">Minimum severity to alert on</div>
          <select data-set="alert_min_vuln_severity" class="${inp}">${[['critical', 'Critical only'], ['high', 'High and above'], ['medium', 'Medium and above'], ['low', 'Low and above'], ['informational', 'Every finding']].map(([k, l]) => `<option value="${k}" ${s.alert_min_vuln_severity === k ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
        ${num('alert_cert_days', 'Certificate expiry warning', 'Raise an alert when a TLS certificate expires within this many days.', 'days', 0, 365)}</div>
      <div class="flex items-start gap-2.5 mt-4 text-[11.5px] text-muted leading-snug">${ph('bell-ringing', 'text-[14px] shrink-0 mt-0.5')}<span>Where alerts go — webhook, Microsoft Teams, Splunk — is set on the <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a> page. Change history and deviations stay visible on <a href="#events" class="text-accent font-medium hover:underline">Deviations</a>.</span></div>`;

    const surface = `<div class="grid sm:grid-cols-2 gap-3">
        <div class="rounded-xl border border-border/70 px-4 py-4"><div class="flex items-center gap-2.5"><span class="size-8 rounded-lg grid place-items-center bg-[#0b2540] text-white shrink-0">${ph('plug', 'text-[15px]')}</span><div class="min-w-0"><div class="text-[13.5px] font-medium">Connectors</div><div class="text-[11.5px] text-muted">${installedCount} of ${totalCount} scan engines found on this host</div></div></div>
          <p class="text-[11.5px] text-muted mt-3 leading-snug">Turn engines, passive data sources and alert channels on or off here, and enter the credentials they read.</p>
          <a href="#connectors" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center gap-1.5 mt-3">Open Connectors ${ph('arrow-right', 'text-[13px]')}</a></div>
        <div class="rounded-xl border border-border/70 px-4 py-4"><div class="flex items-center gap-2.5"><span class="size-8 rounded-lg grid place-items-center bg-[#eef3fb] text-[#2f6bed] shrink-0">${ph('download-simple', 'text-[15px]')}</span><div class="min-w-0"><div class="text-[13.5px] font-medium">Export the surface</div><div class="text-[11.5px] text-muted">Vulnerabilities, hosts, ports and web findings</div></div></div>
          <div class="flex flex-wrap gap-2 mt-3">${['vulns', 'hosts', 'ports', 'web'].flatMap((k) => [['csv', 'CSV'], ['json', 'JSON']].map(([fmtk, l]) => `<a href="/api/easm/export/${k}?fmt=${fmtk}" class="btn btn-ghost h-8 px-2.5 text-[11.5px] inline-flex items-center gap-1">${k} · ${l}</a>`)).join('')}</div></div></div>`;

    v.innerHTML = `<div class="anim max-w-[1160px] pb-24">
      <div class="flex flex-wrap items-center justify-between gap-3 mb-5">
        <div class="text-[12.5px] text-muted max-w-[72ch] leading-relaxed">Console-wide policy. Engine switches, data-source keys and alert channels live on the <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a> page.</div>
        <div class="text-[11.5px] text-muted flex items-center gap-1.5">${ph('shield-check', 'text-[14px]')}Non-intrusive scanning only</div></div>
      <div class="space-y-5">${sect('lightning', 'Scan pipeline', 'Four phases run in order on every scan. Switch off a phase to skip its engines for all seeds.', pipeline)}
        ${sect('sliders-horizontal', 'Sources by stage', 'Every data source and engine, grouped by the stage it runs in — turn each one on or off here.', sourcesByStage)}
        ${sect('gauge', 'Speed &amp; scale', 'How hard the scanner host pushes, and how large a scope it will accept.', scale)}
        ${sect('bell-ringing', 'Deviation alerts', 'What counts as a change worth raising an alert on.', alerts)}
        ${sect('plug', 'Surface &amp; data', 'Engines, credentials, alert channels and downloads.', surface)}</div></div>
      <div id="st-bar" class="fixed bottom-6 left-1/2 z-40 -translate-x-1/2 flex items-center gap-2.5 rounded-full border border-[#d8dce3] bg-white shadow-lg pl-4 pr-2 py-2 opacity-0 translate-y-3 pointer-events-none transition-all duration-200">
        <span class="text-[12.5px] text-fg2 whitespace-nowrap"><b id="st-n" class="tnum text-[#17181c]">0</b> unsaved</span>
        <button id="st-discard" class="btn btn-ghost h-8 px-3 text-[12.5px]">Discard</button>
        <button id="st-save" class="btn btn-accent h-8 px-4 text-[12.5px] inline-flex items-center gap-1.5">${ph('floppy-disk', 'text-[14px]')}Save settings</button></div>`;

    const bar = document.getElementById('st-bar');
    const collect = () => { const body = {}; v.querySelectorAll('[data-set]').forEach((e) => { body[e.dataset.set] = e.type === 'checkbox' ? (e.checked ? '1' : '0') : e.value; }); return body; };
    let baseObj = collect();
    const dirty = () => Object.keys(baseObj).filter((k) => String(collect()[k]) !== String(baseObj[k]));
    const paint = () => { const d = dirty(); $('#st-n', v).textContent = d.length; bar.classList.toggle('opacity-0', !d.length); bar.classList.toggle('translate-y-3', !d.length); bar.classList.toggle('pointer-events-none', !d.length); };
    // passive sources are a single comma list, not per-source flags: recompute the hidden field from the toggles
    const syncPsrc = () => { const h = document.getElementById('ps-hidden'); if (h) h.value = [...v.querySelectorAll('[data-psrc]:checked')].map((c) => c.dataset.psrc).join(','); };
    v.addEventListener('input', () => { syncPsrc(); paint(); });
    v.addEventListener('change', () => { syncPsrc(); paint(); });
    // per-source live check: test every source in the panel and badge each row working / needs key / failing
    const srcCheck = document.getElementById('src-check');
    if (srcCheck) srcCheck.onclick = async () => {
      const chips = [...v.querySelectorAll('[data-srcstat]')];
      if (!chips.length) return;
      srcCheck.disabled = true; const note = document.getElementById('src-check-note');
      chips.forEach((c) => { c.textContent = '· checking…'; c.style.color = '#6b7280'; });
      let ok = 0, key = 0, fail = 0, done = 0;
      const classify = (r) => r.ok ? 'ok' : /key|not installed|configured|disabled|required|running|anonymous/i.test(r.detail || '') ? 'setup' : 'fail';
      // small concurrency so we don't open too many connections at once on a modest VM
      const queue = chips.slice();
      const worker = async () => {
        while (queue.length) {
          const c = queue.shift(); const name = c.dataset.srcstat;
          let r; try { r = await api('/connectors/test/' + encodeURIComponent(name), { method: 'POST' }); } catch (e) { r = { ok: false, detail: String(e.message || e) }; }
          const k = classify(r);
          k === 'ok' ? ok++ : k === 'setup' ? key++ : fail++;
          // an installed binary and a source that answered are different claims — say which one happened
          const PROVE = { answered: 'answered with data', connected: 'connected', delivered: 'alert delivered', binary: 'installed', 'binary-off': 'installed · switched off' };
          const style = { ok: ['✓ ' + (PROVE[r.proves] || 'working'), '#1e7f4f'], setup: ['needs key / setup', '#9a5b00'], fail: ['✗ not working', '#b42318'] }[k];
          c.textContent = '· ' + style[0]; c.style.color = style[1]; c.title = r.detail || '';
          note.textContent = `${++done}/${chips.length} checked`;
        }
      };
      await Promise.all(Array.from({ length: 3 }, worker));
      note.textContent = `${ok} passed · ${key} need a key/setup · ${fail} not working`;
      srcCheck.disabled = false;
    };
    const save = async () => { const btn = document.getElementById('st-save'); btn.disabled = true; try { const r = await api('/settings', { method: 'PUT', body: collect() }); baseObj = collect(); paint(); toast('Settings saved'); return r; } catch (e) { toast(e.message, true); } finally { btn.disabled = false; } };
    document.getElementById('st-save').onclick = save;
    document.getElementById('st-discard').onclick = () => render();
  },
};

async function tableView(v, key, endpoint, cols, toggles = [], after, empty = "Nothing here yet.", cta, extra = {}, seg = null) {
  const st = state["tbl_" + key] = Object.assign({ page: 1, q: "", flags: {}, seg: "" }, state["tbl_" + key] || {});
  // honour deep-link filters, e.g. #ports?risky=1 or #ports?q=3389, so a redirect lands pre-filtered
  const _rq = state.routeQuery || {};
  toggles.forEach(([k]) => { if (_rq[k] === "1" || _rq[k] === "true") { st.flags[k] = true; st.page = 1; } });
  if (seg && _rq[seg.param] != null && _rq[seg.param] !== "") { st.seg = _rq[seg.param]; st.page = 1; }
  if (_rq.q != null && _rq.q !== "") { st.q = _rq.q; st.page = 1; }
  const load = async () => {
    const qs = new URLSearchParams({ page: st.page, size: 50, q: st.q, ...extra, ...Object.fromEntries(Object.entries(st.flags).filter(([, x]) => x).map(([k]) => [k, "1"])) });
    if (seg && st.seg) qs.set(seg.param, st.seg);
    const data = await api(`${endpoint}?${qs}`);
    body.innerHTML = data.rows.map((r) => `<tr class="border-b border-border/50 last:border-0">${cols.map((c, ci) => `<td class="${ci === 0 ? "pl-5 pr-2" : "px-2"} py-3 align-top">${c[2](r)}</td>`).join("")}</tr>`).join("") || emptyRow(cols.length, st.q ? "Nothing matches that search." : empty, st.q ? null : cta);
    const from = data.total ? (st.page - 1) * 50 + 1 : 0, to = Math.min(data.total, st.page * 50);
    pager.innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(data.total)}</span><div class="flex items-center gap-2">
      <button ${st.page <= 1 ? "disabled" : ""} id="prev" class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${st.page}</span>
      <button ${to >= data.total ? "disabled" : ""} id="next" class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
    $("#prev") && ($("#prev").onclick = () => { st.page--; load(); }); $("#next") && ($("#next").onclick = () => { st.page++; load(); });
    if (after) after(v);
  };
  const segCls = (on) => `h-8 px-3 rounded-[10px] text-[12.5px] font-medium transition-colors ${on ? "bg-accent/10 text-accent" : "text-fg2 hover:bg-surface2"}`;
  v.innerHTML = `<div class="space-y-4 anim"><div class="flex items-center gap-2.5 flex-wrap">
    <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="q" value="${esc(st.q)}" placeholder="Search" class="h-9 w-[290px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div>
    ${toggles.map(([k, l]) => `<label class="h-9 inline-flex items-center gap-2 px-3 rounded-xl border border-border bg-surface text-[13px] text-fg2 cursor-pointer hover:border-borderStrong transition-colors"><input type="checkbox" data-flag="${k}" ${st.flags[k] ? "checked" : ""} class="size-3.5 accent-[#2f6bed]"/>${l}</label>`).join("")}
    ${seg ? `<div class="inline-flex h-9 items-center rounded-xl border border-border bg-surface p-0.5" role="group" aria-label="${esc(seg.label)}">${seg.options.map(([val, l]) => `<button data-seg="${esc(val)}" aria-pressed="${st.seg === val}" class="${segCls(st.seg === val)}">${esc(l)}</button>`).join("")}</div>` : ""}</div>
    <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px]"><thead><tr class="border-b border-border">${cols.map((c, ci) => `<th class="${ci === 0 ? "pl-5 pr-2" : "px-2"} py-3">${c[1]}</th>`).join("")}</tr></thead><tbody id="tbody"></tbody></table></div>
      <div id="pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
  const body = $("#tbody"), pager = $("#pager");
  let timer; $("#q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { st.q = e.target.value; st.page = 1; load(); }, 280); };
  v.querySelectorAll("[data-flag]").forEach((c) => c.onchange = () => { st.flags[c.dataset.flag] = c.checked; st.page = 1; load(); });
  v.querySelectorAll("[data-seg]").forEach((b) => b.onclick = () => {
    st.seg = b.dataset.seg; st.page = 1;
    // load() repaints only the table, so the segmented control has to show the new selection itself
    v.querySelectorAll("[data-seg]").forEach((x) => { x.className = segCls(x.dataset.seg === st.seg); x.setAttribute("aria-pressed", x.dataset.seg === st.seg); });
    load();
  });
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

// old route ids that no longer have a page of their own — redirected, never "Page not found"
const ROUTE_ALIASES = { scans: "dashboard", remediation: "vulns", modules: "settings" };

function parseHash() {
  const raw = location.hash.slice(1);
  const [route, qs] = raw.split("?");
  const pseudo = NAV.find((n) => n[0] === route && n[5]);   // Search is an action, not a page
  const moved = ROUTE_ALIASES[route];
  state.route = pseudo ? "overview" : (moved || route || "overview");
  state.routeQuery = Object.fromEntries(new URLSearchParams(qs || ""));
  if (moved) { const next = `#${moved}${qs ? "?" + qs : ""}`; history.length > 1 ? history.replaceState(null, "", next) : (location.hash = moved); }
  if (pseudo && pseudo[5] === "cmd") setTimeout(openCmd, 0);
}
window.addEventListener("hashchange", () => { document.querySelectorAll(".easm-drawer,.evdrawer,#qs-bulk,.qs-menu-pop").forEach((e) => e.remove()); if (state.mobileOpen) { state.mobileOpen = false; applySidebar(); } parseHash(); render(); window.scrollTo({ top: 0 }); });
shell(); parseHash(); render();
