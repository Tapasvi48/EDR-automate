/* Aether — external attack surface. Vanilla JS + Tailwind + Chart.js + Phosphor icons. Hash router, live scan progress,
   command palette (⌘K), host drawer. Layout follows the Open-ASM console: grouped sidebar, KPI cards with sparklines,
   score ring, TLS statistics, severity counters above a filter bar. */
const $ = (s, r = document) => r.querySelector(s);
const el = (h) => { const t = document.createElement("template"); t.innerHTML = h.trim(); return t.content.firstChild; };
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const fmt = (n) => (n ?? 0).toLocaleString();
const api = async (path, opts) => {
  // auth.js adds the CSRF header to writes and sends the reader back to the sign-in page when the session ends
  let r;
  try { r = await fetch("/api/easm" + path, { headers: { "Content-Type": "application/json", ...(typeof authHeaders === "function" ? authHeaders() : {}) }, ...opts, body: opts?.body ? JSON.stringify(opts.body) : undefined }); }
  catch (e) { throw new Error("The console server did not answer — check that it is running and that this computer can reach it"); }
  if (r.status === 401 && typeof onAuthLost === "function") onAuthLost();
  if (!r.ok) {
    const det = (await r.json().catch(() => ({}))).detail;
    // FastAPI validation errors arrive as a list of {loc, msg}: say which field and why, not "[object Object]"
    const msg = Array.isArray(det) ? det.map((x) => `${(x.loc || []).slice(-1)[0] || "value"}: ${x.msg}`).join("; ")
      : typeof det === "string" && det ? det
      : r.status >= 500 ? `The server hit an error (${r.status}) — see the console log for the cause` : r.status === 403 ? "Your role does not allow this" : r.statusText || `Request failed (${r.status})`;
    throw new Error(msg);
  }
  return r.json();
};
const rel = (iso) => { if (!iso) return "—"; const s = (Date.now() - new Date(iso)) / 1000; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + "m ago"; if (s < 86400) return Math.floor(s / 3600) + "h ago"; return Math.floor(s / 86400) + "d ago"; };
const dshort = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleDateString(undefined, { day: "numeric", month: "short" }); };
const dform = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }); };
const jparse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };
/* A raw library error (requests / urllib3 / curl / openssl) said plainly, for notes, intel panels and toasts.
   The raw text stays available in a title attribute where it is shown. */
function plainError(msg) {
  const m = String(msg || "").trim();
  if (!m) return "failed";
  const host = (m.match(/host='([^']+)'/) || m.match(/https?:\/\/([^/:\s]+)/) || [])[1];
  const at = host ? ` (${host})` : "";
  if (/CERTIFICATE_VERIFY_FAILED|SSLCertVerificationError|self[- ]signed certificate|unable to get local issuer/i.test(m))
    return `certificate not trusted${at} — a TLS-inspecting proxy (e.g. Zscaler) is in the path; put its root certificate in easm/certs and restart`;
  if (/SSLError|SSL routines|handshake/i.test(m)) return `TLS handshake failed${at}`;
  if (/\b403\b|Forbidden|ProxyError|Tunnel connection failed|connect_rejected/i.test(m)) return `blocked by the network or proxy${at}`;
  if (/\b429\b|rate.?limit|Too Many Requests/i.test(m)) return `rate limited by the service${at} — try again later`;
  if (/timed? ?out|ReadTimeout|ConnectTimeout|Operation timed out|\(28\)/i.test(m)) return `no answer in time${at}`;
  if (/Name or service not known|getaddrinfo|NameResolutionError|Could not resolve|\(6\)/i.test(m)) return `name could not be resolved${at} — check DNS on the scanner`;
  if (/Connection refused|\(7\)/i.test(m)) return `connection refused${at}`;
  if (/Network is unreachable|No route to host/i.test(m)) return `no network route${at} — the scanner may be offline`;
  if (/Max retries exceeded/i.test(m)) return `could not connect${at}`;
  if (/not found|No such file/i.test(m) && /command|executable|No such file/i.test(m)) return "tool not installed on this scanner";
  return m.length > 140 ? m.slice(0, 139) + "…" : m;
}
const store = { get: (k, d) => { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch { return d; } }, set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} } };

/* Phosphor icon font (one icon family, one weight) */
/* Phosphor's filled weight is a class before the icon name (ph-fill ph-star), never a -fill suffix, so a caller
   asking for "star-fill" would otherwise render an empty <i>. */
const ph = (name, cls = "") => (name.endsWith("-fill")
  ? `<i class="ph ph-fill ph-${name.slice(0, -5)} ${cls}" aria-hidden="true"></i>`
  : `<i class="ph ph-${name} ${cls}" aria-hidden="true"></i>`);

/* --------------------------------------------------------------- evidence provenance
   An active engine touched the target and measured the answer; a passive database only claims it.
   Mirrors easm/evidence.py — same tokens, same classes. [label, monogram, colour, class] */
const ENGINE = {
  nmap: ["Nmap", "NM", "#3d6fe0", "active"], masscan: ["Masscan", "MS", "#0f9d8f", "active"], naabu: ["Naabu", "NB", "#7b5ce0", "active"],
  discovery: ["Port discovery", "PD", "#5b6b7f", "active"], active: ["Active scan", "AC", "#2b4bf2", "active"],
  httpx: ["httpx", "HX", "#1f8f5f", "active"], tlsx: ["tlsx", "TX", "#178a66", "active"], sslscan: ["sslscan", "SL", "#0f8fa8", "active"],
  testssl: ["testssl.sh", "TS", "#0b7fa0", "active"], nuclei: ["Nuclei", "NU", "#8b3ff0", "active"], nikto: ["Nikto", "NK", "#d1495b", "active"],
  zap: ["OWASP ZAP", "ZP", "#00549e", "active"],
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
  snapshot: ["Page snapshot", "PS", "#0f766e", "active"],
};
/* "1 host" / "3 hosts": the number and the word agree */
const plural = (n, word, many) => `${fmt(n)} ${n === 1 ? word : (many || word + "s")}`;
const engTokens = (s) => [...new Set(String(s || "").split(/[+,]/).map((x) => x.trim().toLowerCase()).filter(Boolean))];
/* a token can carry its transport ("nmap-udp"); the engine is the part before the dash, so a UDP port we scanned
   ourselves does not render as an unknown grey chip. Mirrors evidence.classify(). */
const engMeta = (t) => ENGINE[t] || ENGINE[String(t || "").split("-")[0]] || [t, String(t || "??").slice(0, 2).toUpperCase(), "#a3aab5", "unverified"];
const engClass = (s) => { const t = engTokens(s);
  return t.some((x) => engMeta(x)[3] === "active") ? "active" : t.some((x) => engMeta(x)[3] === "passive") ? "passive" : "unverified"; };

/* one engine drawn as its monogram tile — hover/tooltip carries the real name */
const evClassLabel = (c, r) => (c === "unverified" && r && isVersionMatch(r) ? "Version match — the service version our scan read is listed as affected by this CVE. Likely, but no probe proved the flaw." : {
  active: "Active — one of our engines sent packets to this asset and measured the answer. Counted as confirmed.",
  passive: "Passive — a third-party database claims this. No packet we sent has confirmed it, so it is not counted.",
  unverified: "No engine recorded — shown for transparency only. Not counted, and re-run a scan to attribute it.",
}[c] || c);
/* Real icons, never letter monograms: the vendor logo where we have one, otherwise a Phosphor glyph. */
const ENGINE_LOGO = { nmap: "nmap.png", internetdb: "shodan.png", shodan: "shodan.png", nessus: "tenable.png", openvas: "greenbone.png",
  greenbone: "greenbone.png", osp: "greenbone.png", nikto: "nikto.gif", testssl: "testssl.png", wafw00f: "wafw00f.png",
  nuclei: "projectdiscovery.png", httpx: "projectdiscovery.png", katana: "projectdiscovery.png", naabu: "projectdiscovery.png",
  subfinder: "projectdiscovery.png", tlsx: "projectdiscovery.png", cdncheck: "projectdiscovery.png", alienvault: "otx.ico",
  otx: "otx.ico", virustotal: "virustotal.png", urlscan: "urlscan.png", securitytrails: "securitytrails.png",
  hackertarget: "hackertarget.ico", wayback: "archive.png", certspotter: "sslmate.png", urlhaus: "abusech.png",
  abuseipdb: "abuseipdb.png", leakix: "leakix.png", gau: "archive.png", reputation: "virustotal.png", osint: "archive.png",
  rdap: "ripe.png", dnsx: "projectdiscovery.png" };
const ENGINE_ICON = { masscan: "lightning", naabu: "radar", discovery: "magnifying-glass", active: "crosshair", sslscan: "lock-key",
  tlsx: "lock-simple", katana: "spider", whatweb: "fingerprint", telecom: "cell-signal-high", "crt.sh": "certificate", crtsh: "certificate",
  anubis: "globe", rapiddns: "globe", riddler: "globe", threatcrowd: "globe", dnsdumpster: "globe", chaos: "shuffle",
  amass: "tree-structure", passive: "binoculars", censys: "globe", simulated: "flask", simulator: "flask", demo: "flask",
  scanner: "question", unknown: "question", cloud: "cloud", snapshot: "camera", takeover: "flag", bbot: "robot", "nmap-vulners": "bug-beetle",
  "nmap-nse": "bug-beetle" };
const engIcon = (t, size = "16px") => {
  const raw = String(t || "").toLowerCase(), k = engKey(raw), base = raw.split("-")[0];
  const logo = ENGINE_LOGO[k] || ENGINE_LOGO[base];
  if (logo) return `<img src="/static/logos/${logo}" alt="" class="shrink-0 object-contain" style="width:${size};height:${size}"/>`;
  return ph(ENGINE_ICON[k] || ENGINE_ICON[base] || "plug", "shrink-0 text-muted").replace("<i ", `<i style="font-size:${size}" `);
};
const engTile = (t, withLabel) => { const [label] = engMeta(t);
  return `<span class="inline-flex items-center gap-1.5 min-w-0" title="${esc(label)} · ${evClassLabel(engMeta(t)[3])}">${engIcon(t)}${withLabel ? `<span class="truncate text-[12px] text-fg2">${esc(label)}</span>` : ""}</span>`; };
const EV_TONE = { active: ["text-good", "border-good/30", "bg-good/8", "check-circle", "Active"],
  passive: ["text-info", "border-info/30", "bg-info/8", "binoculars", "Passive"],
  unverified: ["text-muted", "border-border", "bg-surface2", "question", "No engine"] };
/* the evidence pill: what class of proof backs this record */
const evPill = (r, long) => { const c = r.evidence || engClass(r.source); const m = EV_TONE[c] || EV_TONE.unverified;
  return `<span class="inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10.5px] font-medium leading-none ${m[0]} ${m[1]} ${m[2]}" title="${esc(evClassLabel(c, r))}">${ph(m[3], "text-[11px]")} ${long ? esc(m[4]) : esc(c === "active" ? "Active" : c === "passive" ? "Passive" : isVersionMatch(r) ? "Version match" : "No engine")}</span>`; };
/* a CVE matched from the service version our scan read (cvematch / vulners lookup) — likely, not proved by a probe */
const isVersionMatch = (r) => /(^|[+,])\s*(cve-match|vulners)\b/i.test(String((r && r.source) || ""));
/* the engines that saw this record, de-duplicated. A token can carry the transport it was found with ("nmap-udp");
   that is folded back to its engine so one scanner is never drawn twice. */
const engKey = (t) => (ENGINE[t.split("-")[0]] ? t.split("-")[0] : t);
const engineList = (r) => [...new Set(engTokens((r.engines || []).length ? r.engines.join("+") : r.source).map(engKey))];
/* One row, one verdict: Active or Passive. The engines behind the verdict are folded away — a port seen by five
   engines must not turn its cell into a logo wall — and open on click when you want the provenance.
   `noPill` is for rows that already carry their own verdict, so the same word never appears twice. */
const srcCell = (r, width, noPill) => (noPill ? "" : evPill(r));
/* in a detail view: the verdict plus the real engines that reported it, with their icons */
const engChips = (r) => {
  const t = engineList(r);
  return `<span class="inline-flex flex-wrap items-center gap-1.5">${evPill(r)}${t.map((x) => `<span class="inline-flex items-center gap-1.5 h-6 px-2 rounded-md border border-border bg-surface" title="${esc(engMeta(x)[0])}">${engIcon(x, "14px")}<span class="text-[12px] text-fg2">${esc(engMeta(x)[0])}</span></span>`).join("")}</span>`;
};
/* the evidence filter every inventory table offers: measured by us, or only claimed about us */
const EV_SEG = { param: "evidence", label: "Source", options: [["", "All sources"], ["active", "Active"], ["passive", "Passive"]] };
/* port state: open is measured by us; claimed is only reported by a third-party database (never counted as open);
   unverified is a discovery-only sighting nmap did not confirm */
const PORT_STATE_TIP = { claimed: "Reported by a third-party database, not confirmed by our scans",
  unverified: "Seen by fast discovery only — our service scan did not confirm it open. Not counted as open.",
  open: "Confirmed open by one of our scans", closed: "Was open before; our scans no longer see it" };
const portStatePill = (st) => {
  const s = st || "open";
  if (s === "open") return `<span class="inline-flex items-center gap-1.5 text-good text-[11.5px]" title="${esc(PORT_STATE_TIP.open)}"><span class="size-1.5 rounded-full bg-good"></span>open</span>`;
  if (s === "claimed") return `<span class="inline-flex items-center gap-1 rounded-full border border-border bg-surface2 px-1.5 py-0.5 text-[10.5px] font-medium leading-none text-muted" title="${esc(PORT_STATE_TIP.claimed)}">${ph("binoculars", "text-[11px]")} Claimed</span>`;
  if (s === "unverified") return `<span class="inline-flex items-center gap-1 rounded-full border border-border bg-surface2 px-1.5 py-0.5 text-[10.5px] font-medium leading-none text-muted" title="${esc(PORT_STATE_TIP.unverified)}">${ph("question", "text-[11px]")} Unverified</span>`;
  return `<span class="text-muted text-[11.5px]" title="${esc(PORT_STATE_TIP[s] || "")}">${esc(s)}</span>`;
};

/* An OS name is a claim of differing strength: a fingerprint we ran, a guess read from a service banner, or the OS of
   an internal record this address correlates to. The table shows the name; the tooltip says how it was learned. */
const OS_HOW = { nmap: "Nmap OS fingerprint", banner: "Inferred from a service banner — not a fingerprint" };
const osNote = (r) => (r.os_guess ? (OS_HOW[r.os_source] || "Reported by a scan") : r.os ? "From the correlated internal asset record" : "");
/* Brand marks for operating systems and web technologies: Phosphor for Microsoft / Apple / generic Linux, otherwise a
   coloured Simple Icons (CC0) mark vendored under /static/logos/tech, so no asset name ever leaves for a third-party CDN.
   First match wins: specific distributions and products before the generic family. */
const BRAND_ICONS = [
  [/windows|microsoft|\biis\b|asp\.net|exchange|sharepoint/i, "ph:windows-logo:#0078d4"],
  [/ubuntu/i, "ubuntu"], [/debian/i, "debian"], [/centos/i, "centos"], [/red ?hat|rhel/i, "redhat"], [/fedora/i, "fedora"],
  [/alma ?linux/i, "almalinux"], [/rocky/i, "rockylinux"], [/opensuse/i, "opensuse"], [/\bsuse|sles/i, "suse"], [/alpine/i, "alpinelinux"],
  [/freebsd/i, "freebsd"], [/openbsd/i, "openbsd"], [/android/i, "android"], [/mac ?os|darwin|ios\b|apple/i, "ph:apple-logo:#3c4048"],
  [/cisco|ios[- ]?xe|nx-?os|asa\b/i, "cisco"], [/fortinet|fortigate|fortios|fortiweb/i, "fortinet"], [/palo ?alto|pan-?os|globalprotect/i, "paloaltonetworks"],
  [/juniper|junos/i, "ph:router:#84b135"], [/mikrotik|routeros/i, "mikrotik"], [/vmware|esxi|vcenter|vsphere/i, "vmware"], [/synology/i, "synology"],
  [/huawei/i, "huawei"], [/\bf5\b|big-?ip/i, "f5"], [/ubiquiti|unifi|edgeos/i, "ubiquiti"], [/netgear/i, "netgear"], [/tp-?link/i, "tplink"],
  [/tomcat|coyote/i, "apachetomcat"], [/nginx|openresty/i, "nginx"], [/apache|httpd/i, "apache"], [/litespeed/i, "ph:lightning:#00a7e1"], [/caddy/i, "caddy"],
  [/envoy/i, "envoyproxy"], [/traefik/i, "traefikproxy"], [/cloudflare/i, "cloudflare"], [/akamai/i, "akamai"], [/fastly/i, "fastly"],
  [/amazon|aws|cloudfront|elb\b/i, "amazonwebservices"], [/google|gws|gfe/i, "googlecloud"], [/azure/i, "ph:cloud:#0078d4"],
  [/wordpress/i, "wordpress"], [/drupal/i, "drupal"], [/joomla/i, "joomla"], [/magento/i, "magento"], [/shopify/i, "shopify"], [/wix/i, "wix"],
  [/squarespace/i, "squarespace"], [/php/i, "php"], [/jquery/i, "jquery"], [/bootstrap/i, "bootstrap"], [/react|next\.?js/i, "react"], [/angular/i, "angular"],
  [/vue/i, "vuedotjs"], [/node\.?js/i, "nodedotjs"], [/express/i, "express"], [/spring/i, "spring"], [/laravel/i, "laravel"], [/django/i, "django"],
  [/flask|werkzeug/i, "flask"], [/rails|ruby/i, "rubyonrails"], [/\.net|dotnet/i, "dotnet"], [/jenkins/i, "jenkins"], [/grafana/i, "grafana"], [/kibana/i, "kibana"],
  [/elastic/i, "elasticsearch"], [/gitlab/i, "gitlab"], [/jira/i, "jira"], [/confluence/i, "confluence"], [/atlassian/i, "atlassian"], [/docker/i, "docker"],
  [/kubernetes|k8s/i, "kubernetes"], [/prometheus/i, "prometheus"], [/oracle|weblogic/i, "oracle"], [/mysql|mariadb/i, "mysql"], [/postgres/i, "postgresql"],
  [/mongo/i, "mongodb"], [/redis/i, "redis"], [/rabbitmq/i, "rabbitmq"], [/kafka/i, "apachekafka"], [/keycloak/i, "keycloak"], [/okta/i, "okta"], [/auth0/i, "auth0"],
  [/nextcloud/i, "nextcloud"], [/owncloud/i, "owncloud"], [/webmin/i, "webmin"], [/cpanel/i, "cpanel"], [/plesk/i, "plesk"], [/roundcube/i, "roundcube"],
  [/openssl/i, "openssl"], [/vercel/i, "vercel"], [/netlify/i, "netlify"], [/heroku/i, "heroku"], [/digitalocean/i, "digitalocean"], [/hetzner/i, "hetzner"], [/\bovh/i, "ovh"],
  [/linux|unix|embedded/i, "ph:linux-logo:#3c4048"],
];
function brandIcon(name, px = 14) {
  const hit = name && BRAND_ICONS.find(([re]) => re.test(name));
  if (!hit) return "";
  const v = hit[1];
  if (v.startsWith("ph:")) { const [, icon, color] = v.split(":"); return `<i class="ph ph-${icon} shrink-0" style="font-size:${px + 1}px;color:${color}" aria-hidden="true"></i>`; }
  return `<img src="/static/logos/tech/${v}.svg" alt="" aria-hidden="true" class="shrink-0 inline-block" style="width:${px}px;height:${px}px" loading="lazy">`;
}
/* the kind of service on a port, as a Phosphor glyph (service name first, then the well-known port) */
const SVC_GLYPH = [[/^(ssh|sftp)/, "terminal-window"], [/https|ssl|tls/, "lock-simple"], [/http|www|web/, "globe"], [/smtp|imap|pop3|submission|mail/, "envelope-simple"],
  [/domain|dns/, "tree-structure"], [/ntp/, "clock"], [/ms-wbt|rdp|vnc|x11/, "desktop"], [/ftp|tftp/, "folder-simple"], [/telnet/, "terminal"],
  [/mysql|postgres|mssql|ms-sql|oracle|mongo|redis|memcache|elastic|cassandra|db2/, "database"], [/snmp/, "chart-line"], [/sip|rtp|h323/, "phone"],
  [/ldap|kerberos|msrpc|netbios|microsoft-ds|smb/, "users-three"], [/vpn|ipsec|isakmp|openvpn|pptp|l2tp|wireguard/, "shield"], [/bgp|diameter|sctp|gtp|ss7/, "cell-signal-high"]];
const PORT_GLYPH = { 22: "terminal-window", 80: "globe", 443: "lock-simple", 8080: "globe", 8443: "lock-simple", 25: "envelope-simple", 53: "tree-structure",
  123: "clock", 3389: "desktop", 21: "folder-simple", 23: "terminal", 3306: "database", 5432: "database", 1433: "database", 6379: "database", 27017: "database",
  161: "chart-line", 5060: "phone", 445: "users-three", 389: "users-three", 500: "shield", 1194: "shield", 179: "cell-signal-high" };
const svcGlyph = (service, port) => { const sv = String(service || "").toLowerCase(); const hit = sv && SVC_GLYPH.find(([re]) => re.test(sv));
  return ph(hit ? hit[1] : PORT_GLYPH[port] || "plugs", "text-[14px] text-[#6b7280] shrink-0"); };
/* a technology / server chip with its brand mark */
const techChip = (name, extra = "") => `<span class="inline-flex items-center gap-1 rounded-full border border-border bg-white px-2 py-0.5 text-[11px] text-fg2 ${extra}">${brandIcon(name, 12)}${esc(name)}</span>`;
const techLine = (list, n = 3) => (list || []).length ? `<span class="inline-flex flex-wrap items-center gap-1" data-fvm="${esc(list.join("|"))}">${list.slice(0, n).map((t) => techChip(t)).join("")}${list.length > n ? `<span class="text-[11px] text-muted">+${list.length - n}</span>` : ""}</span>` : "—";
const osCell = (r) => {
  const v = r.os_guess || r.os || "";
  if (!v) return `<span class="text-muted" title="No operating system identified — nmap -O runs on the next scan">—</span>`;
  return `<span class="inline-flex items-center gap-1.5 max-w-full" title="${esc(osNote(r))}">${brandIcon(v, 15) || ph("desktop-tower", "text-[15px] text-muted")}<span class="truncate">${esc(v)}</span>${r.os_source === "banner" ? `<span class="ml-1 text-[10.5px] uppercase tracking-wide text-muted align-middle">inferred</span>` : ""}</span>`;
};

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

/* One Escape key for every overlay: each drawer, modal and menu registers itself here when it opens, and Escape
   closes only the topmost one still on the page. Per-overlay document listeners closed everything at once (a
   modal and the drawer under it) and leaked after the overlay was removed some other way. */
const _escStack = [];
function escClose(node, close) { _escStack.push({ node, close }); }
window.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  for (let i = _escStack.length - 1; i >= 0; i--) {
    const t = _escStack[i]; _escStack.splice(i, 1);
    if (!t.node.isConnected) continue;                  // closed by a button or a route change — skip the stale entry
    e.preventDefault(); e.stopImmediatePropagation(); t.close(); return;
  }
  // nothing registered: fold away any open row menu instead
  document.querySelectorAll("[data-qmpop]:not(.hidden),#asd-menu-pop:not(.hidden)").forEach((p) => p.classList.add("hidden"));
}, true);

/* In-app replacements for confirm() / prompt(): same chrome as the owner & LOB form, keyboard-first
   (Enter confirms, Escape cancels), focus returns to where it was. Both resolve, never reject. */
function dialogShell(o) {
  const prevFocus = document.activeElement;
  const back = el(`<div class="easm-drawer fixed inset-0 z-[96]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div role="dialog" aria-modal="true" aria-label="${esc(o.title)}" class="easm-drawer fixed z-[97] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(460px,94vw)] card p-0 overflow-hidden shadow-2xl">
    <div class="px-5 py-4 border-b border-border flex items-center gap-2.5">${ph(o.icon || "question", "text-[18px] " + (o.danger ? "text-crit" : "text-accent"))}<div class="text-[15px] font-semibold min-w-0 truncate">${esc(o.title)}</div>
      <button type="button" data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
    <form data-form class="p-5 space-y-3">${o.body}
      <p data-err role="alert" class="hidden text-[12.5px] text-crit"></p>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-cancel class="btn btn-ghost h-10 px-4">${esc(o.cancel || "Cancel")}</button>
        <button type="submit" class="btn h-10 px-4 ${o.danger ? "text-white bg-crit hover:brightness-110" : "btn-accent"}">${esc(o.verb || "OK")}</button></div></form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); if (prevFocus && prevFocus.isConnected) prevFocus.focus(); };
  // an informational dialog (e.g. "Scanner created") has no onCancel: Escape / ✕ / Cancel used to throw on it
  const cancel = () => { close(); if (typeof o.onCancel === "function") o.onCancel(); };
  escClose(panel, cancel);
  back.onclick = cancel;
  panel.querySelectorAll("[data-x],[data-cancel]").forEach((b) => b.onclick = cancel);
  return { panel, close, form: panel.querySelector("[data-form]") };
}
function askConfirm({ title, body = "", verb = "Confirm", danger = false, icon }) {
  return new Promise((resolve) => {
    const d = dialogShell({ title, verb, danger, icon: icon || (danger ? "warning" : "question"),
      body: `<div class="text-[13px] text-fg2 leading-relaxed whitespace-pre-line">${esc(body)}</div>`, onCancel: () => resolve(false) });
    d.form.onsubmit = (e) => { e.preventDefault(); d.close(); resolve(true); };
    setTimeout(() => d.form.querySelector("[type=submit]").focus(), 0);
  });
}
/* ASN → choose subnets. Nothing is pre-ticked: the user picks which announced ranges become seeds ("Add") and which
   of those are scanned now ("Scan now"); the rest stay out. Ranges an existing seed already covers cannot be picked.
   Resolves {cidrs, scan} or null when cancelled / nothing picked. */
function openAsnChooser(res) {
  return new Promise((resolve) => {
    const rows = res.prefixes || [];
    const d = dialogShell({ title: `Choose subnets from ${res.asn}`, verb: "Add selected", icon: "share-network", onCancel: () => resolve(null),
      body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${esc(res.asn)} announces ${plural(res.total || rows.length, "subnet")}. Tick the ones that are yours to add as seeds, and tick <b>Scan now</b> only for those you want scanned straight away. Nothing else is added or scanned.</p>
        <div class="flex flex-wrap items-center gap-2 text-[12px]">
          <input data-f placeholder="Filter subnets…" class="h-8 w-[200px] rounded-lg border border-border bg-surface px-2.5 outline-none focus:border-borderStrong"/>
          <button type="button" data-all class="btn btn-ghost h-8 px-2.5">Select all shown</button>
          <button type="button" data-none class="btn btn-ghost h-8 px-2.5">Clear</button>
          <span data-n class="ml-auto text-muted tnum"></span></div>
        <div class="max-h-[46vh] overflow-auto rounded-lg border border-border">
          <table class="w-full text-[12.5px]"><thead class="sticky top-0 bg-surface2 text-left text-fg2"><tr>
            <th class="px-3 py-2 w-14">Add</th><th class="px-2 py-2">Subnet</th><th class="px-2 py-2 text-right">Addresses</th><th class="px-3 py-2 w-24">Scan now</th></tr></thead>
          <tbody>${rows.map((p, i) => `<tr data-row="${i}" class="border-t border-border/60">
            <td class="px-3 py-1.5"><input type="checkbox" data-add="${i}" class="size-4 accent-[#2f6bed]" ${p.covered_by ? "disabled" : ""} aria-label="Add ${esc(p.cidr)}"/></td>
            <td class="px-2 py-1.5"><span class="font-mono">${esc(p.cidr)}</span>${p.covered_by ? `<div class="text-[11px] text-muted">Already added: ${esc(p.covered_by)}</div>` : ""}</td>
            <td class="px-2 py-1.5 text-right tnum text-fg2">${fmt(p.addresses)}</td>
            <td class="px-3 py-1.5"><input type="checkbox" data-scan="${i}" class="size-4 accent-[#2f6bed]" disabled aria-label="Scan ${esc(p.cidr)} now"/></td></tr>`).join("")}</tbody></table></div>` });
    d.panel.style.width = "min(720px, 94vw)";
    const $$ = (s) => [...d.panel.querySelectorAll(s)];
    const count = () => {
      const a = $$("[data-add]:checked").length, s = $$("[data-scan]:checked").length;
      d.panel.querySelector("[data-n]").textContent = `${a} to add · ${s} to scan now`;
    };
    const sync = (i) => { const add = d.panel.querySelector(`[data-add="${i}"]`), sc = d.panel.querySelector(`[data-scan="${i}"]`);
      sc.disabled = !add.checked; if (!add.checked) sc.checked = false; };
    $$("[data-add]").forEach((c) => c.onchange = () => { sync(c.dataset.add); count(); });
    $$("[data-scan]").forEach((c) => c.onchange = count);
    const shown = () => $$("[data-row]").filter((r) => r.style.display !== "none");
    d.panel.querySelector("[data-f]").oninput = (e) => { const q = e.target.value.trim(); $$("[data-row]").forEach((r) => { r.style.display = !q || rows[r.dataset.row].cidr.includes(q) ? "" : "none"; }); };
    d.panel.querySelector("[data-all]").onclick = () => { shown().forEach((r) => { const c = r.querySelector("[data-add]"); if (!c.disabled) { c.checked = true; sync(r.dataset.row); } }); count(); };
    d.panel.querySelector("[data-none]").onclick = () => { $$("[data-add]").forEach((c) => { c.checked = false; sync(c.dataset.add); }); count(); };
    count();
    d.form.onsubmit = (e) => { e.preventDefault();
      const cidrs = $$("[data-add]:checked").map((c) => rows[c.dataset.add].cidr);
      const scan = $$("[data-scan]:checked").map((c) => rows[c.dataset.scan].cidr);
      if (!cidrs.length) { const er = d.form.querySelector("[data-err]"); er.textContent = "Tick at least one subnet to add, or cancel."; er.classList.remove("hidden"); return; }
      d.close(); resolve({ cidrs, scan }); };
  });
}
function askText({ title, label, value = "", placeholder = "", verb = "Save", hint = "", multiline = false, required = true, icon = "pencil-simple" }) {
  return new Promise((resolve) => {
    const cls = "w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors mt-1.5";
    const d = dialogShell({ title, verb, icon, onCancel: () => resolve(null),
      body: `${hint ? `<div class="text-[12.5px] text-muted">${esc(hint)}</div>` : ""}<label class="block"><span class="text-[12px] text-fg2">${esc(label)}</span>
        ${multiline ? `<textarea data-v rows="3" placeholder="${esc(placeholder)}" class="${cls} py-2 resize-y">${esc(value)}</textarea>` : `<input data-v value="${esc(value)}" placeholder="${esc(placeholder)}" class="${cls} h-10"/>`}</label>` });
    const inp = d.form.querySelector("[data-v]"), err = d.form.querySelector("[data-err]");
    if (multiline) inp.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); d.form.requestSubmit(); } });
    d.form.onsubmit = (e) => { e.preventDefault(); const v = inp.value.trim();
      if (required && !v) { err.textContent = `Enter ${label.toLowerCase()} to continue.`; err.classList.remove("hidden"); inp.focus(); return; }
      d.close(); resolve(v); };
    setTimeout(() => { inp.focus(); if (!multiline) inp.select(); }, 0);
  });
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
  ["dashboard", "Scan Console", "", "radar", "Every scan task — running, queued, scheduled, recurring, failed and completed."],
  ["artifacts", "Scan Artifacts", "", "scroll", "Every command a scan ran — exact arguments, exit code, duration and output tail."],
  ["policies", "Scan Policies", "", "sliders-horizontal", "Which tools run in a Scan now and in the weekly scan — per stage, per tool."],
  ["assets", "Assets", "Inventory", "monitor", "Every asset with its owner and running services."],
  ["qips", "IP Addresses", "Inventory", "wifi-high", "Every external IP address — the unified query view."],
  ["qservices", "Network Services", "Inventory", "plugs-connected", "Every service endpoint exposed on the surface."],
  ["domains", "Domains", "Inventory", "globe-hemisphere-west", "Domains and subdomains across seeds and discoveries."],
  ["attribution", "Attribution Review", "Inventory", "git-fork", "Related assets proposed from certificates, registrant data, DNS and favicons — review before anything is added."],
  ["recon", "Recon intelligence", "Inventory", "robot", "What BBOT found beyond hosts and ports: code, cloud storage, sister domains, people and apps."],
  ["certificates", "Certificates", "Inventory", "certificate", "SSL certificates observed on external hosts."],
  ["screenshots", "Screenshots", "Inventory", "camera", "Site mirror of every web service — each page with its screenshot and the HTML it served."],
  ["technologies", "Technologies", "Inventory", "stack", "Web servers, frameworks, CMS and libraries across the surface — with the assets that expose them."],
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
  ["scanners", "Scanners", "Administration", "hard-drives", "Scanner workers that run scans from a machine you control."],
  ["settings", "Settings", "Administration", "gear-six", "Scan pipeline depth, throughput limits and deviation alerts."],
  ["sync", "Central console sync", "Administration", "arrows-left-right", "Send every scan that finishes on this console to the central console (e.g. the VM, over the VPN)."],
  ["ai", "AI Center", "FireCompass", "sparkle", "ML risk scoring, prioritisation and anomaly signal for the whole surface."],
  ["vector", "Vector Command", "FireCompass", "brain", "Continuous validation of reachable attack paths."],
  ["anomaly", "Anomaly", "FireCompass", "activity", "Change-rate outlier detection feeding the deviation stream."],
  ["search", "Search", "", "magnifying-glass", "Search hosts, IPs, CVEs and pages.", "cmd"],
];
const ic = Object.fromEntries(NAV.map((n) => [n[0], n[3]]));
// routes still reachable from the overview / drawers but kept out of the rail
Object.assign(ic, { findings: "clipboard-text", changes: "git-diff", map: "graph", ports: "plugs-connected", web: "globe-hemisphere-west", telecom: "cell-signal-high", qips: "wifi-high", qservices: "plugs-connected" });
/* one full scan every time — the only choice is whether to add the deep scan (Connectors / Scan Console) */
const state = { route: "dashboard", scan: null, charts: {}, deepScan: store.get("aether.deepScan", false), scanNode: store.get("aether.scanNode", ""), nodes: [], collapsed: store.get("aether.collapsed", false), navCollapsed: new Set(store.get("aether.navCollapsed", [])), hideScanInd: store.get("aether.hideScanInd", false) };
// Brand mark: a radar sweeping concentric rings (the external surface) with one orange "detected asset" blip —
// brand-blue with a single accent, scales crisply at 24–32px. `s` sizes the square in px.
const AETHER_LOGO = (s = 28) => `<svg width="${s}" height="${s}" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" class="shrink-0" aria-hidden="true">
  <defs>
    <linearGradient id="aeg" x1="4" y1="2" x2="28" y2="30" gradientUnits="userSpaceOnUse"><stop stop-color="#4b74ff"/><stop offset=".55" stop-color="#2f58f0"/><stop offset="1" stop-color="#1630ad"/></linearGradient>
    <linearGradient id="aeHi" x1="6" y1="3" x2="20" y2="18" gradientUnits="userSpaceOnUse"><stop stop-color="#fff" stop-opacity=".35"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
    <linearGradient id="aeSweep" x1="16" y1="16" x2="24.4" y2="10.6" gradientUnits="userSpaceOnUse"><stop stop-color="#fff" stop-opacity=".9"/><stop offset="1" stop-color="#fff" stop-opacity=".06"/></linearGradient>
  </defs>
  <rect width="32" height="32" rx="9.5" fill="url(#aeg)"/>
  <rect width="32" height="32" rx="9.5" fill="url(#aeHi)"/>
  <rect x=".6" y=".6" width="30.8" height="30.8" rx="9" stroke="#fff" stroke-opacity=".14"/>
  <circle cx="16" cy="16" r="9.3" stroke="#fff" stroke-opacity=".9" stroke-width="1.5"/>
  <circle cx="16" cy="16" r="5.4" stroke="#fff" stroke-opacity=".4" stroke-width="1.2"/>
  <path d="M16 16 L16 6.7 A9.3 9.3 0 0 1 24.4 10.6 Z" fill="url(#aeSweep)"/>
  <circle cx="16" cy="16" r="1.8" fill="#fff"/>
  <circle cx="22.7" cy="9.3" r="3.2" fill="#ff7a45" fill-opacity=".28"/>
  <circle cx="22.7" cy="9.3" r="1.9" fill="#ff7a45"/>
  <circle cx="22.7" cy="9.3" r="1.9" stroke="#fff" stroke-opacity=".5" stroke-width=".7"/>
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
  const rt = (typeof NAV_PARENT !== "undefined" && NAV_PARENT[state.route]) || state.route;
  const sel = (window.CSS && CSS.escape) ? CSS.escape(rt) : rt;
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
        <div id="user-menu" class="flex items-center gap-2.5 pl-3 ml-1 border-l border-border"></div>
      </div></header>`);
  /* ---- sidebar: Shell B — back link, product header, bold sections, indented text items, peach active with orange left bar ---- */
  /* build a two-level tree: band (Rapid7 / FireCompass) → optional sub-heading → items; each heading is collapsible */
  const leaf = (n) => { const [id, label, , icon, , act] = n; const ico = ph(icon || ic[id] || "circle", "nav-ico text-[17px]"); return act
    ? `<button type="button" data-act="${act}" data-label="${esc(label)}" class="nav-item r7 w-full text-left">${ico}<span class="nav-label truncate">${esc(label)}</span></button>`
    : `<a href="#${id}" data-route="${id}" data-label="${esc(label)}" class="nav-item r7">${ico}<span class="nav-label truncate">${esc(label)}</span><span data-badge="${id}" class="nav-label ml-auto"></span></a>`; };
  const bands = [
    { slug: "b:r7", label: "Modules", dot: "#2f6bed", kids: [] },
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
  let navHtml = `<div class="nav-head px-2.5 pt-3.5 pb-3 mb-1 flex items-center gap-2.5">
      ${AETHER_LOGO(30)}
      <div class="min-w-0 nav-label"><div class="text-[14px] font-bold text-[#17181c] leading-tight tracking-[-0.01em] truncate">Attack Surface</div><div class="text-[11px] text-muted mt-0.5 truncate">Aether ASM · Continuous · <span id="easm-ver"></span></div></div>
    </div>`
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
  $("#rescan-btn").onclick = async () => {
    if (!(await askConfirm({ title: "Accept the current baseline?", icon: "seal-check", verb: "Accept baseline",
      body: "Everything on the surface right now becomes the expected state. Future scans raise alerts only for changes from here." }))) return;
    try { await api("/baseline/accept", { method: "POST" }); toast("Baseline accepted"); render(); }
    catch (e) { toast(`Could not accept the baseline: ${e.message}`, true); }
  };
  // the skip link jumps to the content; as a plain #view href it was routed as a page and showed "Page not found"
  document.querySelector(".skip-link")?.addEventListener("click", (e) => { e.preventDefault(); const vw = $("#view"); if (vw) { vw.tabIndex = -1; vw.focus(); } });
  $("#scan-ind-hide").onclick = (e) => { e.preventDefault(); e.stopPropagation(); state.hideScanInd = true; store.set("aether.hideScanInd", true); renderProgress(state.scan || {}); toast("Scan indicator hidden — click the pulsing icon in the top bar to show it again"); };
  $("#scan-ind-mini").onclick = () => { state.hideScanInd = false; store.set("aether.hideScanInd", false); renderProgress(state.scan || {}); };
  // The running-scan pill always opens the Scan Console — even if a child element is clicked or we are already on
  // #dashboard (where changing the hash to the same value fires no hashchange, so we re-render explicitly).
  $("#scan-ind").onclick = (e) => {
    if (e.target.closest("#scan-ind-hide")) return;   // the hide button has its own handler
    e.preventDefault();
    // one scan running: straight to its live progress page; several: the console that lists them
    const live = ((state.scan && state.scan.jobs) || []).filter((j) => j.running);
    const dest = live.length === 1 ? `#scan?job=${live[0].job_id}` : "#dashboard";
    if (location.hash !== dest) location.hash = dest;
    else { parseHash(); render(); }
  };
  document.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]");
    if (act) { e.preventDefault(); if (act.dataset.act === "cmd") openCmd(); else toast("The previous portal is not available in this build."); return; }
    const a = e.target.closest("[data-host]"); if (a) { e.preventDefault(); closeCmd(); openHost(a.dataset.host); }
  });
  applySidebar();
  pollStatus();
  if (typeof paintVersion === "function") paintVersion();   // the version may have arrived before the shell existed
}
const FOLDED = { findings: ["Findings & report", "A prioritised assessment you can hand to the owners."], changes: ["Changes", "Everything that moved since the baseline."], map: ["Attack map", "How the perimeter looks from the outside in."], ports: ["Ports & services", "Open ports with service, version and TLS state."], web: ["Web apps", "Fingerprinted HTTP(S) services, headers and TLS grade."], telecom: ["Telecom exposure", "Signalling, core and OAM services reachable from the internet."], attacksurface: ["External Attack Surface", "Seeds, discoveries, services and certificates — the tabbed overview."], hosts: ["Live hosts", "Every host the engines proved is up right now."], assetgraph: ["Relationship graph", "How a discovered asset connects to networks, ASNs and services."], pentest: ["AI Pentest", "Evidence review — attack paths built from proven scan results. Sends no traffic to targets."], alerts: ["Alerts", "Deviation alerts raised by scans — acknowledge, close with a remark, or reopen."], nlquery: ["Ask the surface", "Plain-language questions turned into a structured findings query."], surface: ["Surface inventory", "Per-seed domains, sub-domains, addresses, ports, web apps, DNS and leaks."] };
/* pages kept out of the rail light up the rail item they belong to, so the reader always knows where they are */
const NAV_PARENT = { alerts: "events", changes: "events", hosts: "assets", ports: "qservices", web: "screenshots", findings: "vulns", map: "assetgraph", telecom: "qservices", pentest: "vector", assetgraph: "workspace", nlquery: "ai", surface: "domains" };
function setActive() {
  const navRoute = NAV_PARENT[state.route] || state.route;
  document.querySelectorAll("[data-route]").forEach((a) => a.classList.toggle("r7active", a.dataset.route === navRoute));
  const cur = NAV.find((n) => n[0] === state.route);
  document.querySelectorAll(".nav-sec").forEach((s) => s.classList.toggle("on", !!cur && s.dataset.sec === cur[2]));
  const f = cur, fb = FOLDED[state.route];
  // the sign-in page replaces the shell, so the title slots can be absent while a render is still in flight
  const pt = $("#page-title"), ps = $("#page-sub");
  if (pt) pt.textContent = f ? f[1] : fb ? fb[0] : "";
  if (ps) ps.textContent = f ? f[4] : fb ? fb[1] : "";
  expandToRoute();
}
let _pollTimer = null;
async function pollStatus() {
  // single-flight: clear any pending run so manual callers (start/cancel scan) don't stack a second loop on top of
  // the self-scheduled one — stacked loops multiplied into hundreds of /overview + /scan-status requests a second.
  if (_pollTimer) { clearTimeout(_pollTimer); _pollTimer = null; }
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
  _pollTimer = setTimeout(pollStatus, state.scan?.running ? 1200 : 6000);
}
function seedRunHtml(job) { return `<span class="inline-flex items-center gap-1 text-[11px] text-accent ml-2 align-middle">${ph("circle-notch", "spin text-[11px]")}${esc((job.phase || "scanning").split(" · ")[0])}</span>`; }
/* Live-results pill: a fixed chip shown during a scan on an inventory view. It updates its counts in place every poll
   (no view re-render → no flicker). The chip opens the scan console; its Refresh button reloads this view once. */
function liveRefreshPill(show, ov) {
  let pill = document.getElementById("live-pill");
  if (!show || state.livePillOff) { pill?.remove(); return; }
  const n = ov ? `${plural(ov.hosts_up || 0, "host")} · ${plural(ov.open_ports || 0, "port")} · ${plural(ov.vulns?.total || 0, "finding")}` : "updating…";
  if (!pill) {
    pill = el(`<div id="live-pill" class="fixed bottom-14 right-5 z-[55] inline-flex items-center gap-1 h-10 pl-1 pr-1 rounded-full bg-[#17181c] text-white shadow-lg text-[12.5px]">
      <a href="#dashboard" class="inline-flex items-center gap-2 h-8 pl-2.5 pr-2 rounded-full hover:bg-white/10 transition-colors" title="Open the scan console">${ph("circle-notch", "spin text-accent text-[14px]")}<span>Scan running · <b id="live-pill-n" class="tnum font-medium"></b></span>${ph("arrow-up-right", "text-[12px] text-white/60")}</a>
      <button type="button" data-live-refresh class="inline-flex items-center gap-1 h-8 px-2.5 rounded-full bg-white/15 hover:bg-white/25 font-medium transition-colors" title="Load the newest results into this page">${ph("arrows-clockwise", "text-[13px]")}Refresh</button>
      <button type="button" data-live-close class="size-8 grid place-items-center rounded-full text-white/60 hover:text-white hover:bg-white/10 transition-colors" title="Hide until the next scan" aria-label="Hide">${ph("x", "text-[12px]")}</button></div>`);
    pill.querySelector("[data-live-refresh]").onclick = () => { if (VIEWS[state.route]) render(); };
    pill.querySelector("[data-live-close]").onclick = () => { state.livePillOff = true; pill.remove(); };
    document.body.appendChild(pill);
  }
  const nb = document.getElementById("live-pill-n"); if (nb) nb.textContent = n;
}
// Inventory routes worth auto-refreshing during a live scan (results land incrementally in these tables).
// NOTE: "attacksurface" is intentionally excluded — its Seeds tab holds inputs/selection and a full re-render
// every few seconds flickers. Seed-row spinners are patched in place by pollStatus instead (no re-render).
const LIVE_ROUTES = new Set(["assets", "qips", "qservices", "domains", "certificates", "screenshots", "identities", "hosts", "ports", "web", "vulns", "takeover", "events", "changes", "map"]);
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
      $("#scan-ind-txt").textContent = jobs.length === 1 ? `${jobs[0].target || "Scan"} · ${pct}%` : `${plural(jobs.length, "scan")} · ${pct}%`;
      $("#scan-ind-bar").style.width = pct + "%";
      ind.title = (jobs.length === 1 ? `${jobs[0].phase || "scanning"} · ${jobs[0].target || ""}` : `${plural(jobs.length, "scan")} running`)
        + (eta ? ` · ~${fmtDur(eta)} left` : "") + (jobs.length === 1 ? " — click for the live progress" : " — click to open the scan console");
    }
  }
  if (!jobs.length && state._wasRunning && Date.now() - (state._navAt || 0) > 2000 && VIEWS[state.route]) render();
  if (!jobs.length) state.livePillOff = false;
  state._wasRunning = jobs.length > 0;
}
async function startScan(targetId) {
  try {
    const node = state.scanNode ? +state.scanNode : null;
    if (node && !targetId) { toast("Choose a seed to scan on a chosen scanner — an all-seed scan goes to the default scanner", true); return; }
    const body = { mode: "full", deep: !!state.deepScan };
    if (targetId) body.target_id = targetId;
    if (node) body.node_id = node;
    const r = await api("/scan", { method: "POST", body });
    const label = r.message || (node ? "Scan queued on the remote scanner" : `Full scan started${state.deepScan ? " + deep scan" : ""}`);
    toast(r.ok ? label : r.message, !r.ok);
    state._etaHist = null; pollStatus(); if (state.route !== "dashboard") location.hash = "#dashboard";
  } catch (e) { toast(e.message, true); }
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
        <a href="#scan?job=${job.job_id}" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-accent text-white text-[12px] font-medium hover:bg-accent/90 transition-colors">${ph("pulse", "text-[14px]")}Live view</a>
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
  set("title", "Scanning · " + esc(job.target || "") + (job.node ? ` <span class="text-[12px] font-normal text-muted">on ${esc(job.node)}</span>` : ""));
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
    ${errs.length ? `<div class="md:col-span-2 rounded-lg border border-warn/25 bg-warn/[.05] px-3 py-2 text-[11.5px] text-fg2"><div class="flex items-center gap-1.5 font-medium text-warn mb-0.5">${ph("warning", "text-[13px]")}Some look-ups did not answer</div>${errs.map(([k, msg]) => `<div title="${esc(String(msg))}"><span class="text-muted">${esc(k)}:</span> ${esc(plainError(msg))}</div>`).join("")}</div>` : ""}
    <div class="md:col-span-2 text-[11px] text-muted">Passive only — no packets were sent to ${esc(d.ip || d.query || "the target")}. Sources: RDAP (RIR), RIPEstat, Shodan InternetDB.</div></div>`;
}
/* ---------- VirusTotal: the reputation verdict of an address (stored by every passive lookup) ---------- */
function vtPill(vt) {
  if (!vt) return `<span class="text-muted text-[11.5px]" title="Not checked with VirusTotal yet">—</span>`;
  const bad = (vt.malicious || 0) + (vt.suspicious || 0), total = bad + (vt.harmless || 0) + (vt.undetected || 0);
  const cls = vt.malicious ? "bg-crit/10 text-crit border-crit/30" : vt.suspicious ? "bg-warn/10 text-warn border-warn/30" : "bg-good/10 text-good border-good/30";
  return `<a href="${esc(vt.link || "#")}" target="_blank" rel="noopener" class="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-semibold tnum whitespace-nowrap ${cls}" title="VirusTotal: ${bad} of ${total} vendors flag this address · checked ${esc(rel(vt.fetched_at))}">${ph(bad ? "warning-octagon" : "shield-check", "text-[12px]")}${bad}/${total}</a>`;
}
function vtCard(ip, vt) {
  const head = `<div class="flex items-center gap-2 mb-3"><span class="text-[13.5px] font-semibold flex items-center gap-2">${ph("virus", "text-[16px] text-accent")}VirusTotal</span>
    <span class="text-muted text-[11.5px]">· reputation, passive</span>
    <button data-vt-refresh="${esc(ip)}" class="ml-auto btn btn-ghost h-7 px-2 text-[11.5px] inline-flex items-center gap-1">${ph("arrows-clockwise", "text-[12px]")}${vt ? "Re-check" : "Check now"}</button></div>`;
  if (!vt) return `<div class="card p-5">${head}<div class="text-[12.5px] text-muted">Not checked yet. Scans with the VirusTotal source on (and an API key in Settings) record it automatically.</div></div>`;
  const bad = (vt.malicious || 0) + (vt.suspicious || 0), total = bad + (vt.harmless || 0) + (vt.undetected || 0);
  const tone = vt.malicious ? "text-crit" : vt.suspicious ? "text-warn" : "text-good";
  const bar = (n, c) => total ? `<span style="width:${(100 * n) / total}%;background:${c}" class="h-full"></span>` : "";
  const row = (k, v) => v ? `<div class="flex gap-3 py-1.5 text-[12.5px]"><span class="w-28 shrink-0 text-muted">${k}</span><span class="min-w-0 flex-1 break-words">${v}</span></div>` : "";
  const votes = vt.total_votes || {};
  return `<div class="card p-5">${head}
    <div class="flex items-baseline gap-2"><span class="text-[30px] leading-none font-bold tnum ${tone}">${bad}</span><span class="text-[13px] text-muted">/ ${total} security vendors flag this address</span></div>
    <div class="flex h-1.5 rounded-full overflow-hidden bg-surface2 mt-3">${bar(vt.malicious || 0, "#dc2626")}${bar(vt.suspicious || 0, "#c77700")}${bar(vt.harmless || 0, "#0f9d63")}${bar(vt.undetected || 0, "#d4d7de")}</div>
    <div class="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted mt-1.5 tnum"><span>${vt.malicious || 0} malicious</span><span>${vt.suspicious || 0} suspicious</span><span>${vt.harmless || 0} harmless</span><span>${vt.undetected || 0} undetected</span></div>
    ${(vt.flagged || []).length ? `<div class="mt-3 flex flex-wrap gap-1">${vt.flagged.map((f) => `<span class="rounded-md border border-crit/30 bg-crit/5 px-1.5 py-0.5 text-[11px]"><b>${esc(f.engine)}</b> ${esc(f.result || f.category || "")}</span>`).join("")}</div>` : ""}
    <div class="mt-3 divide-y divide-border/40">
      ${row("Reputation", `<span class="tnum ${vt.reputation < 0 ? "text-crit" : ""}">${vt.reputation ?? 0}</span> <span class="text-muted text-[11px]">community score · ${votes.harmless || 0} harmless / ${votes.malicious || 0} malicious votes</span>`)}
      ${row("Network", esc([vt.network, vt.rir].filter(Boolean).join(" · ")))}
      ${row("Owner", esc([vt.asn ? "AS" + vt.asn : "", vt.as_owner].filter(Boolean).join(" ")))}
      ${row("Country", esc(vt.country || ""))}
      ${row("TLS certificate", esc([vt.cert_subject, vt.cert_issuer].filter(Boolean).join(" · issued by ")))}
      ${row("Tags", (vt.tags || []).map((t) => chip(t)).join(" "))}
      ${row("Last analysed", vt.last_analysis_date ? esc(dshort(new Date(vt.last_analysis_date * 1000).toISOString())) : "")}
      ${row("Checked by us", esc(rel(vt.fetched_at)))}
    </div>
    <a href="${esc(vt.link)}" target="_blank" rel="noopener" class="mt-3 inline-flex items-center gap-1 text-accent text-[12px] font-medium hover:underline">Open in VirusTotal ${ph("arrow-square-out", "text-[12px]")}</a></div>`;
}
async function vtRefresh(btn, after) {
  const ip = btn.dataset.vtRefresh, prev = btn.innerHTML;
  btn.disabled = true; btn.innerHTML = `${ph("circle-notch", "spin text-[12px]")}Checking…`;
  try { const r = await api(`/host/${encodeURIComponent(ip)}/intel`, { method: "POST" }); toast("VirusTotal verdict updated"); after(r.virustotal); }
  catch (e) { toast(e.message, true); btn.disabled = false; btn.innerHTML = prev; }
}

async function loadIntel(box, ip) {
  box.innerHTML = `<div class="skel h-40 rounded-xl"></div>`;
  try { const html = intelHtml(await api("/intel/" + encodeURIComponent(ip))); if (box.isConnected) box.innerHTML = html; }
  catch (e) { if (box.isConnected) box.innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
}

/* ---------- full-screen asset page (ASM): every asset opens here — hero, KPIs, tabs ---------- */
async function openHost(ip) {
  document.querySelectorAll(".assetpage").forEach((e) => e.remove());
  const page = el(`<div class="assetpage easm-drawer" role="dialog" aria-modal="true" aria-label="Asset ${esc(ip)}"></div>`);
  const topbar = `<div class="shrink-0 border-b border-border px-5 py-3 flex items-center gap-3 bg-white">
      <button class="asset-back btn btn-ghost h-9 px-3.5 flex items-center gap-1.5">${ph("arrow-left", "text-[15px]")}<span>Back</span></button>
      <span class="font-mono text-[14px] font-semibold">${esc(ip)}</span>
      <button id="asset-watch" class="btn btn-ghost size-8 grid place-items-center" aria-label="Toggle watchlist" title="Watchlist">${ph("star", "text-[16px]")}</button>
      <span class="eyebrow hidden sm:inline">Asset detail</span>
      <div class="ml-auto flex items-center gap-2.5"><span class="kbd hidden sm:inline">esc</span>
        <button class="asset-close btn btn-ghost size-9 grid place-items-center" aria-label="Close asset">${ph("x", "text-[16px]")}</button></div></div>`;
  page.innerHTML = topbar + `<div class="flex-1 overflow-y-auto"><div class="p-6 text-muted flex items-center gap-2">${ph("circle-notch", "spin text-accent text-[16px]")}Loading ${esc(ip)}…</div></div>`;
  document.body.appendChild(page);
  const close = () => { page.remove(); };
  escClose(page, close);   // the shared Escape stack closes whatever opened last (a vuln or event drawer above it wins)
  $(".asset-back", page).onclick = close;
  $(".asset-close", page).onclick = close;
  try {
    const h = await api("/host/" + encodeURIComponent(ip));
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
    state.assetSev = "";   // a severity or engine chosen on one asset means nothing on the next
    state.assetEng = "";
    state.assetEvidence = "active";   // confirmed evidence first, passive claims one click away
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
                  ${h.os_guess ? `<span title="${esc(OS_HOW[h.os_source] || "Reported by a scan")}">${chip(h.os_guess)}</span>` : ""}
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
              ${kpi("Open ports", openPorts.length, [[h.ports.filter((p) => p.state === "claimed").length, "claimed (not confirmed)"], [h.ports.filter((p) => p.state === "unverified").length, "unverified"], [h.ports.filter((p) => !["open", "claimed", "unverified"].includes(p.state)).length, "closed / filtered"]].filter(([n], i) => n || i === 2).map(([n, l]) => `${n} ${l}`).join(" · "))}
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
    const paintWatch = () => { const b = $("#asset-watch", page); if (!b) return; b.innerHTML = ph(h.watched ? "star-fill" : "star", "text-[16px]"); b.classList.toggle("text-[#d29a00]", !!h.watched); b.title = h.watched ? "Remove from watchlist" : "Add to watchlist"; };
    paintWatch();
    $("#asset-watch", page).onclick = async () => {
      const b = $("#asset-watch", page); b.disabled = true;
      try { const r = await api(`/hosts/${encodeURIComponent(ip)}/watch`, { method: "PUT", body: { watched: !h.watched } }); h.watched = r.watched ? 1 : 0; paintWatch(); toast(h.watched ? "Added to watchlist" : "Removed from watchlist"); }
      catch (e) { toast(e.message, true); } finally { b.disabled = false; }
    };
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
              <div class="divide-y divide-border/50">${openPorts.slice(0, 8).map((p) => { const nv = h.vulns.filter((v) => +v.port === +p.port && v.status !== "fixed").length;
                return `<div data-goto="ports" data-goto-port="${p.port}/${esc(p.proto || "tcp")}" role="button" tabindex="0" title="Open this port's findings, certificate and web page" class="px-5 py-3 flex items-center gap-3 text-[12.5px] cursor-pointer asset-row"><span class="font-mono font-semibold text-accent w-24 shrink-0">${p.port}/${esc(p.proto || "tcp")}</span><span class="min-w-0 flex-1 truncate">${esc(p.service || SVCNAME[p.port] || "Unknown service")}${p.product || p.version ? ` · ${esc([p.product,p.version].filter(Boolean).join(" "))}` : ""}</span>${nv ? `<span class="shrink-0 text-[11.5px] text-warn tnum">${plural(nv, "finding")}</span>` : ""}${riskPill(p.risk || 0)}<span class="shrink-0">${srcCell(p, "max-w-[170px]")}</span></div>`; }).join("") || `<div class="px-5 py-5 text-[12.5px] text-muted">No open ports recorded.</div>`}
              ${h.ports.filter((p) => p.state === "claimed").slice(0, 8).map((p) => `<div class="px-5 py-3 flex items-center gap-3 text-[12.5px] opacity-75"><span class="font-mono font-semibold text-muted w-24 shrink-0">${p.port}/${esc(p.proto || "tcp")}</span><span class="min-w-0 flex-1 truncate text-muted">${esc(p.service || SVCNAME[p.port] || "Unknown service")}</span>${portStatePill("claimed")}</div>`).join("")}</div></div>
            
            <div class="card p-5"><div class="flex items-center gap-2 text-[13.5px] font-semibold mb-3">${ph("lightbulb", "text-[16px] text-accent")}Intelligence <span class="text-muted font-normal">· passive, no packets sent</span></div><div id="host-intel"></div></div>
          </div>
          <div class="space-y-4">
            <div id="vt-slot">${vtCard(ip, (h.intel || {}).virustotal)}</div>
            <div class="card overflow-hidden"><div class="px-4 py-2.5 border-b border-border flex items-center justify-between"><span class="text-[13px] font-semibold">Top findings <span class="text-muted font-normal tnum">${openV.length}</span></span>
              ${openV.length ? `<button data-goto="vulns" class="text-accent text-[12px] font-medium hover:underline">View all</button>` : ""}</div>
              <div class="divide-y divide-border/50">${openV.sort(sevSort).slice(0, 4).map((v) => { const cve = /^CVE-/i.test(v.vuln_id || "");
                return `<button data-vuln-open="${v.id}" class="w-full text-left asset-row px-4 py-2 flex items-center gap-2 min-w-0" title="${esc(v.name)}">
                  <span class="size-2 rounded-full shrink-0" style="background:${SEVC[v.severity] || SEVC.info}"></span>
                  <span class="min-w-0 flex-1 truncate text-[12.5px]">${v.kev ? kev() : ""}<span class="font-medium ${cve ? "font-mono" : ""}">${esc(cve ? v.vuln_id.toUpperCase() : shortText(v.name, 48))}</span>${cve ? ` <span class="text-muted whitespace-nowrap">${esc(shortText(v.name, 40))}</span>` : ""}</span>
                  <span class="shrink-0 text-[11px] text-muted tnum">${v.cvss ? v.cvss : ""}${v.port ? ` · :${v.port}` : ""}</span></button>`; }).join("") || `<div class="px-4 py-5 text-center text-[12.5px] text-muted">No open findings.</div>`}</div>
            </div>
            <div class="card overflow-hidden"><div class="px-4 py-2.5 border-b border-border flex items-center justify-between"><span class="text-[13px] font-semibold">Recent changes</span>
              ${h.changes.length ? `<button data-goto="changes" class="text-accent text-[12px] font-medium hover:underline">All changes</button>` : ""}</div>
              <div class="divide-y divide-border/50">${h.changes.slice(0, 4).map((c) => { const m = devStyle(c.kind);
                return `<button type="button" data-open-event="C${esc(c.id)}" class="w-full text-left asset-row px-4 py-2 flex items-center gap-2 min-w-0" title="${esc(eventLine(c))}">
                  <span class="shrink-0 rounded px-1.5 py-0.5 text-[10.5px] font-semibold leading-none ${m.cls}">${esc(m.tag)}</span>
                  <span class="min-w-0 flex-1 truncate text-[12.5px]"><span class="font-medium whitespace-nowrap">${esc(eventTitle(c))}</span> <span class="text-muted whitespace-nowrap">${esc(eventLine(c))}</span></span>
                  <span class="shrink-0 text-[11px] text-muted">${rel(c.at)}</span></button>`; }).join("") || `<div class="px-4 py-5 text-center text-[12.5px] text-muted">Nothing changed since the baseline.</div>`}</div>
            </div>
          </div></div>`;
        const ib = $("#host-intel", body); if (ib) loadIntel(ib, ip);
        const wireVt = () => { const b = $("[data-vt-refresh]", body); if (b) b.onclick = () => vtRefresh(b, (vt) => { h.intel = { ...(h.intel || {}), virustotal: vt }; if (!body.isConnected) return; $("#vt-slot", body).innerHTML = vtCard(ip, vt); wireVt(); }); };
        wireVt();
      } else if (t === "ports") {
        /* every port with its service, version and CPE, and — one click away — what was found on it: CVE matches,
           nmap scripts, TLS and web checks, the certificate and the web page it serves */
        const VK = (v) => { const src = String(v.source || "").toLowerCase(), cat = String(v.category || "").toLowerCase();
          if (isVersionMatch(v) || cat.includes("version match")) return "cve";
          if (/sslscan|testssl|openssl|tlsx/.test(src) || /tls|ssl|cert|cipher/.test(cat + " " + String(v.vuln_id || "").toLowerCase())) return "tls";
          if (/whatweb|curl|nuclei|zap|nikto|hakrawler|katana|httpx|wafw00f/.test(src)) return "web";
          if (/nmap/.test(src)) return "nse";
          return "other"; };
        const VKL = { cve: ["CVE matches", "bug"], nse: ["nmap scripts", "terminal-window"], tls: ["TLS", "lock-key"], web: ["Web", "globe-hemisphere-west"], other: ["Other", "dots-three"] };
        const portVulns = (p) => h.vulns.filter((v) => +v.port === +p.port && v.status !== "fixed");
        const cpesOf = (p, vl) => { const out = new Set();
          (Array.isArray(p.cpe) ? p.cpe : String(p.cpe || "").split(/[\s,]+/)).filter(Boolean).forEach((c) => out.add(c));
          vl.forEach((v) => { const i = jparse(v.info, null); const c = i && (i.cpe || i.cpe23); (Array.isArray(c) ? c : c ? [c] : []).forEach((x) => out.add(String(x))); });
          return [...out]; };
        const webOf = (p) => h.web.find((w) => +w.port === +p.port);
        const COLS = `<th class="pl-5 pr-2 py-3 w-8"></th><th class="px-2 py-3">State</th><th class="px-2 py-3">Port</th><th class="px-2 py-3">Service</th><th class="px-2 py-3">Product / version</th><th class="px-2 py-3">Findings</th><th class="px-2 py-3">TLS</th><th class="px-2 py-3">Risk</th><th class="px-2 py-3">Observed by</th><th class="pl-2 pr-5 py-3">Last seen</th>`;
        const detail = (p) => {
          const vl = portVulns(p), w = webOf(p), cpes = cpesOf(p, vl), tls = jparse(p.tls, null) || (w && jparse(w.tls, null));
          const groups = {}; vl.forEach((v) => (groups[VK(v)] = groups[VK(v)] || []).push(v));
          const vrow = (v) => `<button data-vuln-open="${v.id}" class="w-full text-left flex items-center gap-2 px-2 py-1.5 rounded-md hover:bg-white min-w-0">${badge(v.severity)}${v.kev ? kev() : ""}
              <span class="font-mono text-[11.5px] shrink-0">${esc(/^CVE-/i.test(v.vuln_id || "") ? v.vuln_id.toUpperCase() : v.vuln_id || "")}</span><span class="truncate text-[12px] text-fg2" title="${esc(v.name)}">${esc(v.name || "")}</span>
              <span class="ml-auto shrink-0 text-[11px] text-muted tnum">${v.cvss ? "CVSS " + v.cvss : ""}${v.epss ? ` · EPSS ${Math.round(v.epss * 100)}%` : ""}</span></button>`;
          const tech = w ? (jparse(w.tech, []) || []) : [], mh = w ? (jparse(w.missing_headers, []) || []) : [];
          return `<div class="grid lg:grid-cols-2 gap-4 px-5 py-4 bg-surface2/40 border-t border-border/60">
            <div class="space-y-3 min-w-0">
              <div class="rounded-xl border border-border bg-white p-3.5 text-[12px]"><div class="flex items-center gap-2 text-[12.5px] font-semibold mb-2">${ph("plugs-connected", "text-[15px] text-accent")}Service</div>
                <div class="grid grid-cols-[96px_1fr] gap-y-1"><span class="text-muted">Service</span><span>${esc(p.service || "—")}</span>
                <span class="text-muted">Product</span><span>${esc(p.product || "—")}</span><span class="text-muted">Version</span><span class="font-mono text-[11.5px]">${esc(p.version || "—")}</span>
                ${p.extrainfo ? `<span class="text-muted">Detail</span><span>${esc(p.extrainfo)}</span>` : ""}
                <span class="text-muted">CPE</span><span class="min-w-0">${cpes.length ? cpes.map((c) => `<span class="block font-mono text-[11px] break-all">${esc(c)}</span>`).join("") : `<span class="text-muted">${p.version ? "not recorded for this port" : "no version, so no CPE"}</span>`}</span></div></div>
              ${tls ? certHtml(tls) : ""}
              ${w ? `<div class="rounded-xl border border-border bg-white p-3.5 text-[12px]"><div class="flex items-center gap-2 text-[12.5px] font-semibold mb-2">${ph("globe-hemisphere-west", "text-[15px] text-accent")}Web</div>
                <div class="flex gap-3">${w.screenshot ? shotThumb(ip, w) : ""}<div class="min-w-0"><div class="truncate"><span class="${w.status < 400 ? "text-good" : "text-warn"} tnum">${w.status || ""}</span> <span class="font-medium">${esc(w.title || "(no title)")}</span></div>
                  ${w.server ? `<div class="text-muted mt-1">${esc(w.server)}</div>` : ""}<div class="mt-1.5">${tech.slice(0, 10).map((x) => chip(typeof x === "string" ? x : (x.name || JSON.stringify(x)))).join("")}</div>
                  ${mh.length ? `<div class="text-warn mt-1">Missing headers: ${esc(mh.join(", "))}</div>` : ""}</div></div></div>` : ""}</div>
            <div class="rounded-xl border border-border bg-white p-3.5 min-w-0"><div class="flex items-center gap-2 text-[12.5px] font-semibold mb-1">${ph("warning", "text-[15px] text-accent")}Findings on this port <span class="text-muted font-normal tnum">${vl.length}</span></div>
              ${vl.length ? Object.keys(VKL).filter((k) => groups[k]).map((k) => `<div class="mt-2"><div class="flex items-center gap-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold mb-0.5">${ph(VKL[k][1], "text-[12px]")}${VKL[k][0]} · ${groups[k].length}</div>${groups[k].sort(sevSort).map(vrow).join("")}</div>`).join("")
                : `<div class="text-[12px] text-muted mt-2">${p.state === "open" ? "Nothing found on this port in the latest scans." : "Not open now, so not checked."}</div>`}</div></div>`;
        };
        const prows = (list) => list.map((p) => { const vl = portVulns(p), worst = vl.slice().sort(sevSort)[0], key = `${p.port}/${p.proto}`;
          return `<tr data-port-row="${esc(key)}" class="border-b border-border/50 last:border-0 asset-row cursor-pointer ${p.state === "open" ? "" : "opacity-60"}">
              <td class="pl-5 pr-2 py-3 text-muted">${ph("caret-right", "text-[13px] transition-transform")}</td>
              <td class="px-2 py-3">${portStatePill(p.state || "closed")}</td>
              <td class="px-2 py-3 font-semibold font-mono">${p.port}/${esc(p.proto)} ${p.baselined ? "" : '<span class="text-[10px] text-warn ml-1">NEW</span>'}</td>
              <td class="px-2 py-3 text-fg2">${esc(p.service || "—")}</td>
              <td class="px-2 py-3 text-fg2 max-w-[260px] truncate" title="${esc([p.product, p.version, p.extrainfo].filter(Boolean).join(" "))}">${esc([p.product, p.version].filter(Boolean).join(" ") || "—")}</td>
              <td class="px-2 py-3">${vl.length ? `<span class="inline-flex items-center gap-1.5">${badge(worst.severity)}<span class="tnum text-fg2">${vl.length}</span></span>` : '<span class="text-muted">—</span>'}</td>
              <td class="px-2 py-3">${p.tls ? gradePill(jparse(p.tls, {}).grade) : '<span class="text-muted">—</span>'}</td>
              <td class="px-2 py-3">${riskPill(p.risk)}</td>
              <td class="px-2 py-3">${srcCell(p, "max-w-[180px]")}</td>
              <td class="pl-2 pr-5 py-3 text-muted whitespace-nowrap">${rel(p.last_seen)}</td></tr>
            <tr data-port-detail="${esc(key)}" class="hidden"><td colspan="10" class="p-0">${detail(p)}</td></tr>`; }).join("");
        const shell = (title, note, list, tone) => `<div class="card overflow-hidden">
          <div class="px-5 py-3.5 border-b border-border flex flex-wrap items-center gap-x-3 gap-y-1">
            <span class="text-[13.5px] font-medium">${title} <span class="text-muted font-normal">· ${list.length}</span></span>
            <span class="text-[11.5px] ${tone}">${note}</span>${list.length ? `<button data-port-all class="ml-auto text-[12px] text-accent font-medium hover:underline">Expand all</button>` : ""}</div>
          <div class="overflow-x-auto"><table class="text-[12.5px]"><thead><tr class="border-b border-border">${COLS}</tr></thead>
            <tbody>${prows(list) || `<tr><td colspan="10" class="px-5 py-8 text-center text-muted">None recorded.</td></tr>`}</tbody></table></div></div>`;
        // active engines measured this host; a passive database only claims it — shown apart, never blended in
        const confirmed = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "active");
        const claimed = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "passive");
        const rest = h.ports.filter((p) => (p.evidence || engClass(p.source)) === "unverified");
        body.innerHTML = `<div class="space-y-4 anim">${shell("Confirmed by our own scan", "an active engine reached this port · click a port for its findings, certificate and web page", confirmed, "text-good")}
          ${claimed.length ? shell("Passive intelligence · not confirmed by us", "reported by a third-party database — no packet we sent proved it", claimed, "text-info") : ""}
          ${rest.length ? shell("Unattributed", "recorded without an engine — re-run the scan to attribute it", rest, "text-muted") : ""}</div>`;
        const toggle = (tr, open) => { const d_ = tr.nextElementSibling; if (!d_) return; const on = open ?? d_.classList.contains("hidden"); d_.classList.toggle("hidden", !on); const c = tr.querySelector(".ph-caret-right, .ph"); if (c) c.style.transform = on ? "rotate(90deg)" : ""; };
        body.querySelectorAll("[data-port-row]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("a,button")) return; toggle(tr); });
        body.querySelectorAll("[data-port-all]").forEach((b) => b.onclick = () => { const rows = b.closest(".card").querySelectorAll("[data-port-row]"); const open = b.textContent === "Expand all"; rows.forEach((tr) => toggle(tr, open)); b.textContent = open ? "Collapse all" : "Expand all"; });
        // a port named in the reader's last click (e.g. from the overview list) opens already expanded
        if (state.assetPort) { const tr = body.querySelector(`[data-port-row="${CSS.escape(state.assetPort)}"]`); if (tr) { toggle(tr, true); tr.scrollIntoView({ block: "center" }); } state.assetPort = ""; }
      } else if (t === "web") {
        body.innerHTML = h.web.length ? `<div class="space-y-4 anim">${h.web.map((w) => { const tls = jparse(w.tls, null), mh = jparse(w.missing_headers, []) || []; return `<div class="card p-5"><div class="flex gap-4">
            ${w.screenshot ? shotThumb(ip, w) : `<div class="w-40 h-28 shrink-0 rounded-xl border border-border bg-surface2 grid place-items-center text-muted">${ph("image", "text-[22px]")}</div>`}
            <div class="min-w-0 flex-1"><div class="flex items-center flex-wrap gap-2 text-[14px]"><a href="${esc(w.scheme)}://${esc(ip)}:${w.port}" target="_blank" rel="noopener" class="font-mono hover:text-accent">${esc(w.scheme)}://${esc(ip)}:${w.port}</a>
              <span class="${w.status < 400 ? "text-good" : "text-warn"} tnum">${w.status || ""}</span><span class="text-muted truncate">${esc(w.title || "")}</span></div>
              <div class="flex items-center flex-wrap gap-1.5 mt-2">${w.login_form ? `<span class="inline-flex items-center gap-1 rounded-full border border-warn/30 bg-warn/5 px-2 py-0.5 text-[11px] text-warn">${ph("lock-key", "text-[12px]")}Login form</span>` : ""}${w.favicon_hash != null ? `<span class="inline-flex items-center rounded-full border border-border px-2 py-0.5 text-[11px] font-mono text-fg2" title="Favicon hash (Shodan-compatible)">favicon ${esc(String(w.favicon_hash))}</span>` : ""}${w.snapshot_path ? `<a href="/api/easm/web/snapshot?ip=${encodeURIComponent(ip)}&port=${w.port}" target="_blank" rel="noopener" class="inline-flex items-center gap-1 rounded-full border border-border px-2 py-0.5 text-[11px] text-accent hover:underline">${ph("file-code", "text-[12px]")}View HTML snapshot</a>` : ""}${w.tls_grade ? gradePill(w.tls_grade) : ""}${w.waf ? chip(w.waf, "text-info") : ""}${w.cdn && w.cdn !== w.waf ? chip(w.cdn) : ""}${(jparse(w.tech, []) || []).map((x) => techChip(x)).join("")}</div>
              <div class="flex flex-wrap items-center gap-1.5 mt-2 text-[11.5px] text-muted">${srcCell(w, "max-w-[320px]")}</div>
              ${w.server ? `<div class="text-[12px] text-muted mt-2">${ph("server", "text-[13px] mr-1")} ${esc(w.server)}</div>` : ""}
              <div class="mt-2 text-[11.5px]">${mh.length ? `<span class="text-warn inline-flex items-start gap-1">${ph("warning", "text-[13px] mt-px")}Missing headers: ${esc(mh.join(", "))}</span>` : `<span class="text-good inline-flex items-center gap-1">${ph("check-circle", "text-[13px]")}Security headers present</span>`}</div>
              ${tls ? `<div class="mt-3">${certHtml(tls)}</div>` : ""}</div></div></div>`; }).join("")}</div>`
          : `<div class="card p-10 text-center anim"><span class="inline-grid place-items-center size-11 rounded-2xl bg-surface2 border border-border text-muted mb-3">${ph("globe-hemisphere-west", "text-[22px]")}</span><div class="text-[14px] font-medium">No web services fingerprinted</div><div class="text-[12.5px] text-muted mt-1">Run a full scan to probe HTTP(S) on the open ports.</div></div>`;
      } else if (t === "vulns") {
        const sevN = (s) => h.vulns.filter((v) => v.severity === s && v.status === "open").length;
        const fixedN = h.vulns.filter((v) => v.status !== "open").length;
        // Active evidence is the default here too: the tab leads with what our scanners proved. Passive claims are a
        // separate filter, so a third-party database can never inflate this asset's confirmed finding count.
        state.assetEng = state.assetEng || "";
        if (state.assetEvidence === undefined || state.assetEvidence === null) state.assetEvidence = "active";
        const vev = (v) => v.evidence || engClass(v.source);
        const activeN = h.vulns.filter((v) => vev(v) === "active").length;
        const passiveN = h.vulns.filter((v) => vev(v) === "passive").length;
        const srcBtn = (label, val, on, n, tone) => `<button data-aev="${esc(val)}" class="inline-flex items-center gap-1.5 h-7 px-3 rounded-full border text-[12px] font-medium transition-colors ${on ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${val === "active" ? ph("check-circle", "text-[12px] " + (on ? "" : tone)) : val === "passive" ? ph("binoculars", "text-[12px] " + (on ? "" : tone)) : ""}${esc(label)}${n != null ? `<span class="tnum text-[11px] opacity-70">${n}</span>` : ""}</button>`;
        const list = h.vulns.filter((v) => (state.assetSev ? v.severity === state.assetSev : v.status === "open")
          && (!state.assetEvidence || vev(v) === state.assetEvidence)).sort(sevSort);
        const sevBtn = (k, label, n) => `<button data-sev="${k}" class="text-left rounded-xl border px-3.5 py-2.5 transition-colors ${state.assetSev === k ? "border-accent/50 bg-accent/10" : "border-border bg-bg/40 hover:border-borderStrong"}">
          <div class="text-[11px] text-muted">${label}</div><div class="text-[22px] font-semibold tnum leading-tight mt-0.5 ${k === "critical" ? "text-crit" : k === "high" ? "text-serious" : k === "medium" ? "text-warn" : "text-info"}">${n}</div></button>`;
        body.innerHTML = `<div class="space-y-4 anim">
          <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
            ${sevBtn("critical", "Critical", sevN("critical"))}${sevBtn("high", "High", sevN("high"))}${sevBtn("medium", "Medium", sevN("medium"))}${sevBtn("low", "Low", sevN("low"))}
            <button data-sev="" class="text-left rounded-xl border px-3.5 py-2.5 transition-colors ${!state.assetSev ? "border-accent/50 bg-accent/10" : "border-border bg-bg/40 hover:border-borderStrong"}">
              <div class="text-[11px] text-muted">All open / triage</div><div class="text-[22px] font-semibold tnum leading-tight mt-0.5">${h.vulns.length}<span class="text-[12px] text-muted font-medium"> · ${fixedN} closed</span></div></button>
          </div>
          ${(activeN || passiveN) ? `<div class="flex flex-wrap items-center gap-1.5">
            <span class="text-[11.5px] uppercase tracking-wide text-muted font-semibold mr-1">Source</span>
            ${srcBtn("All", "", !state.assetEvidence, h.vulns.length)}${activeN ? srcBtn("Active", "active", state.assetEvidence === "active", activeN, "text-good") : ""}${passiveN ? srcBtn("Passive", "passive", state.assetEvidence === "passive", passiveN, "text-info") : ""}
            <span class="text-[11px] text-muted ml-1">Active = confirmed by our scans · Passive = third-party intel, not confirmed</span></div>` : ""}
          <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2">
              <span class="text-[13.5px] font-medium">${state.assetSev ? state.assetSev[0].toUpperCase() + state.assetSev.slice(1) + " findings" : "Open findings"} <span class="text-muted font-normal">· ${list.length} shown</span></span>
              ${state.assetEvidence === "active" && passiveN ? `<button data-aev="passive" class="text-[12px] font-medium text-info hover:underline">Review ${passiveN} passive claim${passiveN === 1 ? "" : "s"}</button>` : ""}</div>
            <div class="overflow-x-auto"><table data-colkey="asset-vulns" class="w-full min-w-[1060px] table-fixed text-[12.5px]"><thead><tr class="border-b border-border text-left text-muted">
              <th class="pl-5 pr-2 py-2.5 w-[96px]">Severity</th><th class="px-2 py-2.5 w-[125px]">CVE / Check</th><th class="px-2 py-2.5 w-[320px]">Finding</th><th class="px-2 py-2.5 w-[70px]">Port</th><th class="px-2 py-2.5 w-[85px]">Exploit?</th><th class="px-2 py-2.5 w-[150px]">Source</th><th class="px-2 py-2.5 w-[105px]">Status</th><th class="pl-2 pr-5 py-2.5 w-[40px]"></th></tr></thead>
              <tbody>${list.map((v) => { const cve = /^CVE-/i.test(v.vuln_id || ""); const exploited = v.kev || (v.epss && v.epss >= 0.5);
                return `<tr data-vuln-open="${v.id}" class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer align-top">
                  <td class="pl-5 pr-2 py-3">${badge(v.severity)}</td>
                  <td class="px-2 py-3 whitespace-nowrap">${cve ? `<span class="font-mono text-[12px] font-medium">${esc(v.vuln_id.toUpperCase())}</span>${v.cvss ? `<div class="text-[11px] text-muted tnum mt-0.5">CVSS ${v.cvss}</div>` : ""}` : `<span class="text-muted">Configuration check</span>`}</td>
                  <td class="px-2 py-3"><div class="flex items-start gap-1.5 min-w-0">${v.kev ? `<span class="shrink-0 mt-0.5">${kev()}</span>` : ""}<span class="text-[13px] font-medium leading-snug whitespace-normal break-words line-clamp-2" title="${esc(v.name)}">${esc(v.name)}</span></div>${v.remediation ? `<div class="text-[11.5px] text-muted mt-0.5 leading-snug whitespace-normal break-words line-clamp-1" title="${esc(v.remediation)}">${esc(v.remediation)}</div>` : ""}${String(v.name || "").length > 110 || String(v.remediation || "").length > 90 ? `<span class="text-[11.5px] font-medium text-accent">See more</span>` : ""}</td>
                  <td class="px-2 py-3">${v.port ? chip(":" + v.port) : `<span class="text-muted">—</span>`}</td>
                  <td class="px-2 py-3 whitespace-nowrap">${exploited ? `<span class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium" style="color:#b3261e;background:#fbe9e1">${ph("warning-octagon", "text-[11px]")}${v.kev ? "KEV" : "Likely"}</span>` : `<span class="text-muted">No</span>`}</td>
                  <td class="px-2 py-3"><span class="inline-flex flex-wrap items-center gap-1">${srcCell(v)}</span></td>
                  <td class="px-2 py-3"><span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium ${v.status === "open" ? "bg-good/10 text-good" : v.status === "fixed" ? "bg-surface2 text-muted" : "bg-warn/10 text-warn"}">${esc((v.status || "open").replace("-", " "))}</span></td>
                  <td class="pl-2 pr-5 py-3 text-right text-muted">${ph("caret-right", "text-[13px]")}</td></tr>`; }).join("")
                || `<tr><td colspan="8" class="px-5 py-10 text-center text-[13px] text-muted">No findings${state.assetSev ? " at this severity" : ""}${state.assetEvidence === "active" ? " confirmed by our scans" : ""}.</td></tr>`}</tbody></table></div></div>
        </div>`;
        body.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { state.assetSev = b.dataset.sev; draw(); });
        body.querySelectorAll("[data-aev]").forEach((b) => b.onclick = () => { state.assetEvidence = b.dataset.aev === state.assetEvidence ? "" : b.dataset.aev; draw(); });
        body.querySelectorAll("[data-vuln-open]").forEach((tr) => tr.onclick = () => { const v = h.vulns.find((x) => String(x.id) === tr.dataset.vulnOpen); if (v) openVuln(v); });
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
        body.innerHTML = `<div class="space-y-4 anim"><div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Changes <span class="text-muted font-normal">· since the baseline</span></span><span class="text-[12px] text-muted tnum">${h.changes.length}</span></div>
          <div class="divide-y divide-border/60">${h.changes.map((c) => { const m = devStyle(c.kind); return `<div class="px-5 py-3.5 flex items-start gap-3 asset-row">
            <span class="shrink-0 mt-0.5"><span class="inline-block rounded-md px-1.5 py-1 text-[11px] font-medium leading-none ${m.cls}">${m.tag}</span></span>
            <span class="min-w-0 flex-1"><span class="text-[13px] font-medium text-fg">${esc(eventTitle(c))}</span> <span class="text-[12.5px] text-fg2">${esc(eventLine(c))}</span><span class="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted mt-0.5">${eventCve(c) ? `<span class="font-mono">${esc(eventCve(c))}</span>` : ""}${rel(c.at)}${c.port ? " · port " + c.port : ""} · ${c.acknowledged ? "closed" : "open"}${evPill(c)}<button type="button" data-open-event="C${esc(c.id)}" class="text-accent font-medium hover:underline">See more</button></span>${c.remark ? `<span class="block text-[11.5px] text-muted italic mt-1">“${esc(c.remark)}”</span>` : ""}</span>
            <span class="shrink-0">${c.severity ? badge(c.severity) : ""}</span></div>`; }).join("") || `<div class="px-5 py-12 text-center text-[13.5px] text-muted">Nothing has changed since the baseline.</div>`}</div></div>
          <div class="card overflow-hidden"><div class="px-5 py-3.5 border-b border-border flex items-center justify-between"><span class="text-[13.5px] font-medium">Scan history <span class="text-muted font-normal">· runs that covered this asset</span></span><span class="text-[12px] text-muted tnum">${(h.scan_history || []).length}</span></div>
            <div class="divide-y divide-border/60">${(h.scan_history || []).map((r) => { const st = String(r.status || "").toLowerCase();
              return `<a href="#scan?scan=${+r.id}" class="px-5 py-3 flex items-center gap-3 asset-row text-[12.5px]">
                <span class="w-20 shrink-0 font-medium ${st === "ok" ? "text-good" : st === "error" ? "text-crit" : "text-fg2"}">${esc(st === "ok" ? "Completed" : st === "error" ? "Failed" : st || "—")}</span>
                <span class="w-28 shrink-0 text-fg2">${r.started_at ? dshort(r.started_at) + " · " + rel(r.started_at) : "—"}</span>
                <span class="w-16 shrink-0 text-muted capitalize">${esc(r.kind || "full")}</span>
                <span class="min-w-0 flex-1 truncate text-muted" title="${esc(r.message || "")}">${esc(r.message || "")}</span>${ph("caret-right", "text-[13px] text-muted shrink-0")}</a>`; }).join("")
              || `<div class="px-5 py-10 text-center text-[13px] text-muted">No scan run is recorded for this asset yet.</div>`}</div></div></div>`;
      }
      body.querySelectorAll("[data-vuln-open]").forEach((b) => b.onclick = () => { const v = h.vulns.find((x) => String(x.id) === b.dataset.vulnOpen); if (v) openVuln(v); });
      body.querySelectorAll("[data-goto]").forEach((b) => b.onclick = () => { state.assetTab = b.dataset.goto; state.assetPort = b.dataset.gotoPort || ""; draw(); });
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
/* A CVE id is metadata, not a headline: keep it in a small label and out of the event title. */
function eventCve(r) {
  const m = /CVE-\d{4}-\d{4,}/i.exec(`${r.vuln_id || ""} ${r.title || ""} ${r.detail || ""}`);
  return m ? m[0].toUpperCase() : "";
}
function shortText(s, n = 120) {
  const t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, Math.max(1, n - 1)).trimEnd() + "…" : t;
}
/* "See more" on a truncated event change opens the full event drawer instead of dumping the whole CVE text into
   a table cell or a dashboard card. */
if (!window.__evMore) {
  window.__evMore = true;
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-open-event]"); if (!b) return;
    e.preventDefault(); e.stopPropagation();
    openEvent(b.dataset.openEvent);
  });
}
function eventTitle(r) {
  const k = (r.kind || "").toLowerCase(), svc = r.port ? (PORTN[r.port] || "") : "", cve = eventCve(r);
  // Specific kinds first: the old order nested confirmed/fixed/reopened inside `new_vuln`, so those exact kinds
  // never matched and fell through to the raw CVE prose title. A finding event leads with its CVE and the one thing
  // that happened to it — the prose stays in the detail line instead of becoming the headline.
  if (k.includes("confirm")) return cve ? `New vulnerability ${cve} found` : "New vulnerability found";
  if (k.includes("reopen")) return cve ? `Vulnerability ${cve} is back` : "Vulnerability is back";
  if (k.includes("fixed") || k.includes("resolved")) return cve ? `Vulnerability ${cve} fixed` : "Vulnerability fixed";
  if (k.includes("new_vuln") || k === "vuln") return cve ? `New vulnerability ${cve} found` : "New vulnerability found";
  if (k.includes("new_port") || k === "new-port") return `Port ${r.port} opened${svc ? ` (${svc})` : ""}`;
  if (k.includes("port") && (k.includes("clos") || k.includes("gone") || k.includes("remov"))) return `Port ${r.port} closed${svc ? ` (${svc})` : ""}`;
  if (k.includes("host_down") || k.includes("offline") || k.includes("unreachable")) return "Host went offline";
  if (k.includes("back_up") || k.includes("host_up") || k.includes("online")) return "Host back online";
  if (k.includes("takeover")) return "Sub-domain takeover detected";
  if (k.includes("subdomain")) return "New sub-domain discovered";
  if (k.includes("cert") && (k.includes("expir") || k.includes("days"))) return "Certificate expiring";
  if (k.includes("cert")) return "Certificate changed";
  if (k.includes("new_host")) return "New host discovered";
  if (k.includes("service")) return "Service changed";
  return shortText(r.title || r.kind || "Event", 90);
}
/* One short line under an event title, in plain words. The stored detail is the scanner's full sentence
   ("CVE-x confirmed by internetdb+nmap-vulners (was a passive claim): <NVD prose> (critical)"); this reads it back
   as "nmap verified it · before: InternetDB claim". */
const ENG_NAME = { internetdb: "InternetDB", "nmap-vulners": "nmap", "nmap-nse": "nmap", "nmap-udp": "nmap", nmap: "nmap", nuclei: "nuclei",
  nessus: "Nessus", openvas: "OpenVAS", nikto: "nikto", zap: "ZAP", httpx: "httpx", testssl: "testssl", sslscan: "sslscan", virustotal: "VirusTotal", masscan: "masscan" };
const engNames = (txt) => [...new Set(String(txt || "").split("+").map((t) => ENG_NAME[t.trim().toLowerCase()] || t.trim()).filter(Boolean))];
function eventLine(r) {
  const k = String(r.kind || "").toLowerCase(), d = String(r.detail || "");
  const after = (t) => { const i = t.indexOf("): "); const j = t.indexOf(": "); return i >= 0 ? t.slice(i + 3) : j >= 0 ? t.slice(j + 2) : t; };
  const name = (t) => shortText(after(t).replace(/\s*\((critical|high|medium|low|info|unknown)\)(\s*\[KEV\])?\s*$/i, ""), 70);
  if (k.includes("confirm")) return name(d);   // the vulnerability itself, in a few words — not which engine saw it
  if (k.includes("fixed")) return name(d);

  if (k.includes("reopen")) return name(d);
  if (k.includes("vuln")) return name(d);
  return shortText(d, 90);
}
const evProp = (label, html) => html == null || html === "" ? "" : `<div class="flex items-start justify-between gap-4 py-2 border-b border-[#edeff2] last:border-0">
  <span class="text-[12.5px] text-[#6b7280] shrink-0">${esc(label)}</span><span class="text-[13px] text-[#17181c] text-right min-w-0 break-words">${html}</span></div>`;
const evTxt = (v) => v == null || v === "" ? "" : esc(String(v));
/* Long CVE prose is clamped to three lines; "See more" expands it in place (the drawer itself is already wide). */
const CLAMP = "display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden";
const evLong = (text) => {
  const t = String(text == null ? "" : text).replace(/\r/g, "").trim();
  if (!t) return "";
  if (t.length <= 260) return `<div class="text-[13px] text-[#6b7280] leading-relaxed whitespace-pre-wrap">${esc(t)}</div>`;
  return `<div data-clamp style="${CLAMP}" class="text-[13px] text-[#6b7280] leading-relaxed whitespace-pre-wrap">${esc(t)}</div>
    <button type="button" data-clamp-toggle class="mt-1 text-[12px] font-medium text-accent hover:underline">See more</button>`;
};
const wireClamp = (root) => { root.querySelectorAll("[data-clamp-toggle]").forEach((b) => b.onclick = (e) => {
  e.preventDefault(); const box = b.previousElementSibling; if (!box) return;
  const open = box.style.webkitLineClamp !== "unset";
  box.style.webkitLineClamp = open ? "unset" : "3"; box.style.display = open ? "block" : "-webkit-box";
  b.textContent = open ? "See less" : "See more";
}); };
const evBlock = (title, rows, tone) => `<div class="r7card p-4 ${tone === "before" ? "bg-[#f7f8fa]" : ""}">
  <div class="flex items-center gap-2 mb-1.5"><span class="text-[11px] font-semibold uppercase tracking-wide ${tone === "before" ? "text-[#8d95a1]" : "text-[#2f6bed]"}">${esc(title)}</span></div>
  ${rows.filter(Boolean).join("") || `<div class="text-[13px] text-[#6b7280]">No record retained.</div>`}</div>`;

// Alert delivery, recorded per channel by the scanner. A channel that is configured but switched off on the
// Connectors page is "off" — a different fact from "not configured", and reporting it as that would blame the URL.
const deliveryRows = (list) => [
  ["webhook", "Webhook", "Webhook"], ["teams", "Microsoft Teams", "Teams"], ["splunk", "Splunk HEC", "Splunk"],
].map(([ch, name, short]) => {
  const d = (list || []).find((x) => x.channel === ch) || {};
  const s = { sent: ["Delivered", "good"], failed: ["Failed", "crit"], off: ["Switched off", "muted"] }[d.status]
    || ["Not configured", "muted"];
  return { name, short, status: s[0], tone: s[1], detail: d.detail || "" };
});

async function openEvent(eid, tab) {
  document.querySelectorAll(".evdrawer").forEach((e) => e.remove());
  const back = el(`<div class="evdrawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.35)"></div>`);
  const panel = el(`<div class="evdrawer fixed z-[85] top-0 right-0 bottom-0 flex flex-col bg-white" style="width:min(980px,100vw);box-shadow:-24px 0 48px -24px rgba(16,24,40,.3)">
    <div data-eh class="px-5 pt-4 border-b border-[#e4e6eb] shrink-0"></div>
    <div data-eb class="flex-1 overflow-y-auto px-5 py-4 text-[13.5px] text-[#3c4048]">
      <div class="flex items-center gap-2 text-muted">${ph("circle-notch", "spin text-[16px]")}Loading event…</div></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; escClose(panel, close);
  let D;
  try { D = await api("/events/" + encodeURIComponent(eid)); }
  catch (e) {
    if (panel.isConnected) $("[data-eb]", panel).innerHTML = `<div class="r7card p-4 text-crit">${esc(e.message)}</div>`;
    return;
  }
  if (!panel.isConnected) return;   // the drawer was closed while the event was loading
  const ev = D.event, df = D.diff || {}, as = D.asset || {}, pr = D.provenance;

  const TABS = [["change", "The change"], ["asset", "Asset"], ["triage", "Triage & remarks"]];
  let cur = tab || "change";

  const deliveryHtml = (ev.delivery || []).length
    ? `<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-2">Alert delivery</div>
      ${deliveryRows(ev.delivery).map((d) => evProp(d.name,
        `<span class="${d.tone === "good" ? "text-[#1e7f4f]" : d.tone === "crit" ? "text-[#b3261e]" : "text-[#6b7280]"}">${d.status}</span>${!d.detail || d.detail.trim().toLowerCase().startsWith(d.status.toLowerCase()) ? "" : ` <span class="text-[12px] text-[#6b7280]">· ${esc(d.detail.slice(0, 90))}</span>`}`)).join("")}</div>`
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
      ${evProp("Found by", engChips(p))}${evProp("Risk", p.risk ? riskPill(p.risk) : "")}
      ${evProp("First seen", p.first_seen ? dshort(p.first_seen) : "")}${evProp("Last seen", p.last_seen ? rel(p.last_seen) : "")}
      ${evProp("Baselined", p.baselined ? "yes" : "no")}</div></div>`);
    if (v) bits.push(`<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Current finding</div><div class="r7card p-4">
      <button data-ev-vuln="${v.id}" class="text-left w-full">${v.kev ? kev() : ""}<span class="font-medium">${esc(v.name)}</span> <span class="font-mono text-[11.5px] text-[#6b7280]">${esc(v.vuln_id)}</span></button>
      ${evProp("Severity", badge(v.severity))}${evProp("CVSS", v.cvss == null ? "" : String(v.cvss))}${evProp("EPSS", v.epss ? Math.round(v.epss * 100) + "%" : "")}
      ${evProp("Found by", engChips(v))}${evProp("Status", evTxt(v.status))}
      ${evProp("Remediation", evTxt(v.remediation))}</div></div>`);
    if (w) bits.push(`<div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Web service on this port</div><div class="r7card p-4 flex gap-4">
      ${w.screenshot ? shotThumb(as.ip, w) : ""}
      <div class="min-w-0 flex-1"><a href="${esc(w.scheme)}://${esc(as.ip)}:${w.port}" target="_blank" rel="noopener" class="font-mono text-[13px] text-[#2f6bed] hover:underline">${esc(w.scheme)}://${esc(as.ip)}:${w.port}</a>
        <div class="text-[12.5px] text-[#6b7280] mt-1 truncate">${esc(w.title || "")} ${w.server ? "· " + esc(w.server) : ""}</div>
        <div class="mt-1.5 flex flex-wrap gap-1">${(jparse(w.tech, []) || []).map((x) => techChip(x)).join("")}${w.waf ? chip("WAF " + w.waf) : ""}</div></div></div></div>`);
    if (df.tls && Object.keys(df.tls).length) bits.push(`<div class="mt-4">${certHtml(df.tls)}</div>`);
    return bits.join("");
  };

  const render = () => {
    if (!panel.isConnected) return;
    $("[data-eh]", panel).innerHTML = `
      <div class="flex items-start gap-3">
        <span class="size-10 rounded-lg grid place-items-center shrink-0 text-white" style="background:${SEVC[ev.severity] || SEVC.info}">${ph(df.family === "vuln" ? "bug" : df.family === "host_down" || df.family === "host_up" ? "pulse" : df.family === "cert" ? "certificate" : "lightning", "text-[18px]")}</span>
        <div class="min-w-0 flex-1">
          <div class="text-[11px] font-semibold uppercase tracking-wide text-accent">${esc(ev.event_type || "Event")}</div>
          <div class="text-[18px] font-semibold text-[#17181c] leading-[1.25] mt-0.5 break-words">${esc(eventTitle(ev))}</div>
          <div class="flex flex-wrap items-center gap-2 mt-2">${eventCve(ev) && !eventTitle(ev).includes(eventCve(ev)) ? `<span class="rounded border border-[#e4e6eb] bg-[#f7f8fa] px-1.5 py-0.5 font-mono text-[11px] text-[#6b7280]">${esc(eventCve(ev))}</span>` : ""}${badge(ev.severity)}
            ${ev.status === "closed" ? `<span class="state-pill" style="background:#e6f6ee;color:#0f9d63;border-color:#bfe6cf">Closed</span>` : `<span class="state-pill">Open</span>`}
            <span class="text-[12.5px] text-[#6b7280]">${esc(ev.src === "alert" ? "Deviation alert" : "Baseline change")} · occurred ${dshort(ev.at)} (${rel(ev.at)}) · updated ${dshort(ev.updated_at)}</span>${evPill(ev)}</div></div>
        <button data-ex class="btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
      <div class="flex gap-6 mt-3 -mb-px overflow-x-auto">${TABS.map(([k, l]) => `<button data-etab="${k}" class="r7tab !text-[13.5px] !px-1 shrink-0 ${cur === k ? "on" : ""}">${l}${k === "triage" && (D.remarks || []).length ? ` <span class="text-[12px] text-[#6b7280]">${D.remarks.length}</span>` : ""}</button>`).join("")}</div>`;
    $("[data-ex]", panel).onclick = close;
    panel.querySelectorAll("[data-etab]").forEach((b) => b.onclick = () => { cur = b.dataset.etab; render(); });
    const b = $("[data-eb]", panel);
    if (cur === "change") {
      b.innerHTML = `<div class="text-[14px] font-semibold text-[#17181c] mb-1">${esc(FAMILY_LABEL[df.family] || "Change")} on <span class="font-mono">${esc(df.subject || "")}</span></div>
        <div class="mb-3">${evLong(ev.detail || ev.title || "")}</div>
        <div class="grid sm:grid-cols-2 gap-3">${evBlock("Before", drows(df.before), "before")}${evBlock("After · now observed", drows(df.after))}</div>
        ${recordHtml()}
        <div class="mt-4"><div class="text-[14px] font-semibold text-[#17181c] mb-1.5">Detected by</div><div class="r7card p-4">
          ${pr ? `${evProp("Scan run", `<span class="font-mono">#${pr.id}</span> ${esc(pr.kind || "")}`)}${evProp("Engine", engTile(pr.tool || "scanner", true))}${evProp("Profile", evTxt(pr.profile))}
            ${evProp("Window", `${dshort(pr.started_at)} → ${pr.finished_at ? dshort(pr.finished_at) : "running"}${pr.started_at ? ` <span class="text-[12px] text-[#6b7280]">(${fmtDur(Math.round(((pr.finished_at ? new Date(pr.finished_at) : new Date()) - new Date(pr.started_at)) / 1000))})</span>` : ""}`)}
            ${evProp("Coverage", `${fmt(pr.ips_up || 0)} of ${plural(pr.ips_total || 0, "host")} answered`)}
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
        ${ev.src === "alert" ? `<div data-ev-ticket class="mt-4"></div>` : ""}
        ${deliveryHtml}
        <div class="mt-4 text-[14px] font-semibold text-[#17181c]">Remarks on this asset</div>
        <div class="mt-2 text-[12.5px] text-[#6b7280]">${(D.remarks || []).length ? "" : "No closed events with remarks on " + esc(ev.ip || "this asset") + " yet."}</div>
        ${(D.remarks || []).map((r) => `<div class="r7card p-3.5 mt-2">
          <div class="flex items-center gap-2 flex-wrap">${badge(r.severity)}<button data-ev-goto="${r.id}" class="text-[13px] font-medium text-[#17181c] hover:text-[#2f6bed] text-left min-w-0 flex-1 truncate">${esc(eventTitle(r))}</button>
            <span class="text-[11.5px] text-[#6b7280] shrink-0">${dshort(r.at)}</span></div>
          <div class="text-[13px] text-[#3c4048] mt-1.5 leading-relaxed whitespace-pre-wrap">“${esc(r.remark)}”</div></div>`).join("")}`;
    }
    wireClamp(b);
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
    const tk = $("[data-ev-ticket]", panel);   // integrations.js: Jira / ServiceNow ticket for an alert
    if (tk && window.aetherTicketPanel) window.aetherTicketPanel(tk, "alert", { id: Number(String(ev.id).slice(1)) });
    const gc = $("[data-ev-go]", panel); if (gc) gc.onclick = () => { cur = "triage"; render(); const t = $("[data-ev-remark]", panel); if (t) t.focus(); };
  };
  render();
}

/* ---------- vulnerability detail drawer ---------- */
const NVD = (id) => /^CVE-/i.test(id) ? `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}` : "";
function openVuln(r) {
  const back = el(`<div class="fixed inset-0 z-[90] anim easm-drawer" style="background:rgba(0,0,0,.55)"></div>`);
  const panel = el(`<div class="fixed right-0 top-0 h-screen border-l border-border z-[91] overflow-y-auto shadow-2xl easm-drawer bg-white" style="width:min(680px,96vw);animation:slide .24s cubic-bezier(.22,.8,.3,1);box-shadow:-30px 0 60px -30px rgba(16,24,40,.35)"></div>`);
  document.body.append(back, panel);
  const closeV = () => { back.remove(); panel.remove(); };
  back.onclick = closeV; escClose(panel, closeV);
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
  if (info.found_by) ev.push(["Found by", engChips(r)]);
  const meta = (k, val) => val || val === 0 ? `<div><div class="text-[11px] text-muted">${k}</div><div class="text-[13px] mt-0.5">${val}</div></div>` : "";
  const nvd = NVD(r.vuln_id);
  // Detection provenance: which check found this on which asset, and which engine(s) reported it. Nessus calls
  // the check a plugin (187315 = "OpenSSH Terrapin Attack - Detection"); nmap-vulners matches the CVE from the
  // service version. Both are shown here instead of being buried in the Finding-details table.
  const cveIds = [...new Set([...(info.cves || []), /^CVE-/i.test(r.vuln_id || "") ? r.vuln_id : ""].filter(Boolean))];
  const detChips = [
    ...cveIds.map((c) => `<a href="${NVD(c)}" target="_blank" rel="noopener" class="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2 h-6 font-mono text-[11.5px] text-accent hover:underline">${esc(c)}</a>`),
    info.plugin_id ? chip(`Nessus plugin ${info.plugin_id}`) : "",
    info.engine ? chip(`Detection engine: ${info.engine}`) : "",
  ].filter(Boolean).join("");
  const detectedBy = `<div><div class="text-[13px] font-semibold mb-2">Detected by</div><div class="card p-3.5">
      <div class="text-[13.5px] font-medium text-fg">${esc(r.name)}</div>
      <div class="flex flex-wrap items-center gap-1.5 mt-2">${detChips || `<span class="text-[12px] text-muted">No detection id recorded</span>`}</div>
      <div class="mt-2.5">${engChips(r)}</div>
      <div class="text-[11.5px] text-muted mt-2 leading-snug">The engine(s) above reported this check on ${esc(r.ip || "the asset")}${r.port ? " port " + esc(r.port) : ""}. A version-based match (nmap-vulners) is inferred from the service banner; a plugin result (Nessus/Nuclei) is a direct check.</div></div></div>`;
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
    const head = `<div class="flex items-center gap-2.5 mb-2.5"><span class="text-[10.5px] font-bold uppercase tracking-wider text-accent shrink-0">Figure ${i + 1}</span><span class="text-[12.5px] font-medium text-fg min-w-0 truncate">${esc(f.title || "Evidence")}</span></div>`;
    const body = f.kind === "term" ? codeBlock("Console output", f.output, "dark")
      : `<div class="grid md:grid-cols-2 gap-3">${codeBlock("Request", f.request)}${codeBlock("Response", f.response)}</div>`;
    return `<div class="card p-4">${head}${body}</div>`;
  }).join("")}</div></div>` : "";
  panel.innerHTML = `<div class="sticky top-0 z-10 bg-white border-b border-border px-6 py-4 flex items-start gap-3">
      <div class="pt-0.5">${badge(r.severity)}</div>
      <div class="min-w-0"><div class="text-[16px] font-semibold leading-tight text-[#17181c]">${r.kev ? kev() : ""}${esc(r.name)}</div>
        <div class="text-[11.5px] text-muted font-mono mt-1">${esc(r.vuln_id)}</div></div>
      <button id="dc" class="ml-auto btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close finding">${ph("x", "text-[16px]")}</button></div>
    <div class="p-6 space-y-5">
      <div class="card p-4 grid grid-cols-2 md:grid-cols-4 gap-4">${meta("CVSS", r.cvss ? `<span class="tnum font-semibold">${r.cvss}</span>` : "—")}${meta("EPSS", r.epss ? `<span class="tnum">${Math.round(r.epss * 100)}%</span>` : "—")}${meta("Category", esc(r.category || "—"))}${meta("Source", `${srcCell(r, "max-w-[320px]")}`)}${meta("Exploited", r.kev ? `<span class="text-crit font-medium">CISA KEV</span>` : "not in KEV")}${meta("Status", `<span class="capitalize">${esc(r.status)}</span>`)}${meta("First seen", dshort(r.first_seen))}${meta("Last seen", dshort(r.last_seen))}</div>
      <div><div class="text-[13px] font-semibold mb-2">Affected asset</div><div class="card p-3.5 flex items-center justify-between"><div>${ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")}<div class="text-[11.5px] text-muted mt-0.5">${esc(r.hostname || "")}</div></div><button id="v-host" class="btn btn-ghost h-8 px-3 text-[12px]">Open host</button></div></div>
      ${detectedBy}
      ${r.remediation ? `<div><div class="text-[13px] font-semibold mb-2">Remediation</div><div class="card p-3.5 text-[13px] text-fg2">${esc(r.remediation)}</div></div>` : ""}
      ${evidenceHtml}
      ${ev.length ? `<div><div class="text-[13px] font-semibold mb-2">Finding details</div><div class="card p-3.5 text-[12.5px] divide-y divide-border/40">${ev.map(([k, val]) => `<div class="flex gap-3 py-1.5"><span class="w-32 shrink-0 text-muted">${k}</span><span class="min-w-0 flex-1 break-words">${val}</span></div>`).join("")}</div></div>` : ""}
      ${nvd ? `<a href="${nvd}" target="_blank" rel="noopener" class="inline-flex items-center gap-2 text-accent text-[13px] font-medium hover:underline">${ph("arrow-square-out", "text-[15px]")}NVD detail for ${esc(r.vuln_id)}</a>` : ""}
      <div class="flex items-center gap-2 pt-1"><span class="text-[12px] text-muted mr-1">Triage:</span>${["open", "accepted", "fixed"].map((s) => `<button data-st="${s}" class="btn ${s === r.status ? "btn-accent" : "btn-ghost"} h-9 px-4 text-[12.5px] capitalize">${s === "accepted" ? "Accept risk" : s === "fixed" ? "Mark fixed" : "Reopen"}</button>`).join("")}</div>
      <div id="v-ticket"></div>
    </div>`;
  $("#dc", panel).onclick = closeV;
  $("#v-host", panel).onclick = () => { closeV(); openHost(r.ip); };
  if (window.aetherTicketPanel) window.aetherTicketPanel($("#v-ticket", panel), "vuln", r);   // integrations.js
  const ST_DONE = { open: "Finding reopened", accepted: "Risk accepted", fixed: "Finding marked fixed" };
  panel.querySelectorAll("[data-st]").forEach((b) => b.onclick = async () => {
    if (b.dataset.st === r.status) return;
    panel.querySelectorAll("[data-st]").forEach((x) => { x.disabled = true; });
    try { await api("/vulns/" + r.id, { method: "PUT", body: { status: b.dataset.st } }); r.status = b.dataset.st; toast(ST_DONE[b.dataset.st] || "Status updated"); closeV(); if (VIEWS[state.route]) render(); }
    catch (e) { toast(`Could not update the finding: ${e.message}`, true); panel.querySelectorAll("[data-st]").forEach((x) => { x.disabled = false; }); }
  });
}

/* ---------- Configure & Launch — AI pentest campaign creation (attack technique + target + region) ---------- */
function ptModal(d, tg, presetTech) {
  const back = el(`<div class="easm-drawer fixed inset-0 z-[70] bg-black/40 backdrop-blur-[2px]"></div>`);
  const selCls = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong transition-colors";
  const lbl = (t) => `<label class="block text-[12.5px] font-medium text-fg2 mb-1.5">${t}</label>`;
  const panel = el(`<div class="easm-drawer fixed z-[75] inset-0 m-auto w-[min(640px,calc(100vw-24px))] max-h-[calc(100dvh-40px)] overflow-y-auto rounded-2xl bg-white shadow-2xl">
    <div class="px-6 py-4 border-b border-border flex items-center gap-3 sticky top-0 bg-white rounded-t-2xl">
      <span class="size-9 rounded-xl bg-accent/10 text-accent grid place-items-center shrink-0">${ph("rocket-launch", "text-[19px]")}</span>
      <div><div class="text-[15px] font-semibold">New evidence review</div><div class="text-[11.5px] text-muted">Evidence review: pick a technique and a target. It reads your scan results and sends no traffic to targets</div></div>
      <button id="pt-x" class="ml-auto btn btn-ghost size-9 grid place-items-center" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
    <form id="pt-form" class="p-6 grid sm:grid-cols-2 gap-4">
      <div class="sm:col-span-2">${lbl("Campaign name")}<input id="pt-name" required placeholder="e.g. Edge services — attack path review" class="${selCls}"/></div>
      <div>${lbl("Attack technique")}<select id="pt-tech" class="${selCls}">${d.techniques.map((t) => `<option value="${esc(t.key)}">${esc(t.label)} · ${t.steps.length} steps</option>`).join("")}</select></div>
      <div>${lbl("Target (optional)")}<input id="pt-target" list="pt-tgts" placeholder="entire surface / an IP / a domain" class="${selCls}"/><datalist id="pt-tgts">${(tg.rows || []).map((t) => `<option value="${esc(t.value)}">${esc(t.label)}</option>`).join("")}</datalist></div>
      <div>${lbl("Execution mode")}<select id="pt-mode" class="${selCls}"><option>Run to completion</option><option>One Time</option></select></div>
      <div>${lbl("Launch region")}<select id="pt-region" class="${selCls}"><option value="auto">Auto — closest</option><option value="us">United States</option><option value="eu">Europe</option><option value="apac">Asia Pacific</option><option value="me">Middle East</option></select></div>
      <div>${lbl("Timeout (minutes)")}<input id="pt-timeout" type="number" min="10" max="720" value="120" class="${selCls}"/></div>
      <div class="sm:col-span-2 rounded-xl bg-surface2 border border-border p-3.5 flex items-start gap-2.5 text-[12px] text-muted leading-relaxed">
        ${ph("shield-check", "text-[16px] text-good shrink-0 mt-0.5")}<span id="pt-steps">The flow chains evidence your scans already proved — reachable ports, disclosed banners, observed findings — and grades exploitability. No exploits, no credentials guessed, no service disrupted.</span></div>
      <div class="sm:col-span-2 flex items-center justify-end gap-2 pt-1">
        <button type="button" id="pt-cancel" class="btn btn-ghost h-10 px-4">Cancel</button>
        <button type="submit" class="btn btn-accent h-10 px-5 flex items-center gap-2">${ph("play", "text-[13px]")}<span>Create campaign</span></button></div>
    </form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; $("#pt-x", panel).onclick = close; $("#pt-cancel", panel).onclick = close; escClose(panel, close);
  setTimeout(() => $("#pt-name", panel)?.focus(), 0);
  const techSel = $("#pt-tech", panel);
  const preview = () => { const t = d.techniques.find((x) => x.key === techSel.value); $("#pt-steps", panel).textContent = t ? `Flow: ${t.steps.join(" → ")}. The engine chains scan evidence only — nothing is exploited.` : ""; };
  if (presetTech && d.techniques.some((t) => t.key === presetTech)) techSel.value = presetTech;
  techSel.onchange = preview; preview();
  $("#pt-form", panel).onsubmit = async (e) => {
    e.preventDefault();
    const sb = e.currentTarget.querySelector("[type=submit]"); if (sb) sb.disabled = true;   // one click, one campaign
    try {
      const r = await api("/pentest", { method: "POST", body: { name: $("#pt-name", panel).value.trim(), technique: techSel.value, target: $("#pt-target", panel).value.trim(), mode: $("#pt-mode", panel).value, region: $("#pt-region", panel).value, timeout_minutes: +$("#pt-timeout", panel).value || 120 } });
      toast("Campaign created — ready to launch"); state.ptSel = r.id; close(); render();
    } catch (err) { toast(`Could not create the campaign: ${err.message}`, true); if (sb) sb.disabled = false; }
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
            ${[["Tag Object", "tag"], ["Scan now", "play"], ["Set owner & LOB", "user"]].map(([t, i]) => `<button data-wf="${esc(t)}" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph(i, "text-[15px] text-muted")}<span class="flex-1 truncate">${t}</span><span class="shrink-0 inline-flex items-center gap-1 text-muted">${ph("play-circle", "text-[14px]")}${ph("arrow-square-out", "text-[13px]")}</span></button>`).join("")}
          </div></div>
        <button id="asd-x" class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="asd-q" placeholder="Search" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div>
      <div class="flex items-end mt-1 -mb-px overflow-x-auto whitespace-nowrap" style="scrollbar-width:thin">
        <button data-dtab="gen" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid #17181c;color:#17181c;font-weight:600">${ph("target", "text-[15px]")}General</button>
        <button data-dtab="vulns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("warning", "text-[14px]")}Vulnerabilities</button>
        <button data-dtab="dns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400"><span class="size-4 shrink-0 rounded-full grid place-items-center text-white" style="background:#2f6bed;font-size:8.5px;font-weight:700">IP</span>DNS and Whois (RDAP)</button>
        <button data-dtab="r7cp" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("link-simple", "text-[14px]")}Correlation</button>
        <button data-dtab="vt" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400">${ph("shield-check", "text-[14px]")}VirusTotal</button></div></div>
    <div id="asd-body" class="flex-1 overflow-y-auto px-5 py-4"></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; escClose(panel, close);
  $("#asd-x", panel).onclick = close;
  $("#asd-menu", panel).onclick = (e) => { e.stopPropagation(); $("#asd-menu-pop", panel).classList.toggle("hidden"); };
  // any click outside the menu folds it — a { once: true } document listener only ever worked for the first click
  panel.addEventListener("click", (e) => { if (!e.target.closest("#asd-menu-pop,#asd-menu")) $("#asd-menu-pop", panel)?.classList.add("hidden"); });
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
  let vf = { eng: "" };   // engine filter on the drawer's Vulnerabilities tab — "" is every engine
  const draw = () => {
    const b = $("#asd-body", panel);
    if (mode === "gen") {
      const sw = (h.whois && h.whois.rdap) || {}, srt = (h.whois && h.whois.routing) || {};
      const nb = (...vals) => vals.find((x) => x != null && String(x).trim() && x !== "—") || "—";
      const org = nb(h.org, h.asn_holder, sw.org, srt.holder);
      const cp = cloudOf(org);
      const open = (h.ports || []).filter((p) => p.state === "open");
      const claimedP = (h.ports || []).filter((p) => p.state === "claimed" || p.state === "unverified");
      const openConfirmed = open.filter((p) => (p.evidence || engClass(p.source)) === "active").length;
      const openPassive = open.length - openConfirmed;
      const sources = h.scan_sources || [];
      // never present a guess as a measurement: the label says how the OS was learned
      const osHow = h.os_guess ? (OS_HOW[h.os_source] || "Reported by a scan") : "";
      const osVal = h.os_guess ? `${esc(h.os_guess)}${osHow ? ` <span class="text-[12px] text-muted whitespace-nowrap">· ${esc(osHow)}</span>` : ""}`
        : (h.asset && h.asset.os) ? `${esc(h.asset.os)} <span class="text-[12px] text-muted">· ${esc(osNote({ os: h.asset.os }))}</span>`
        : "—";
      b.innerHTML = `<button id="asd-tag" class="mb-3 inline-flex items-center gap-1.5 hover:bg-[#e4e7ec]" style="background:#eef0f3;color:#17181c;border:0;border-radius:14px;padding:4px 12px;font-size:13px;font-weight:500">${ph("plus", "text-[13px]")}Tag</button>
        ${prop("IP Address", `<span class="font-mono">${esc(h.ip)}</span>`)}
        ${prop("Description", esc(org))}
        ${prop("IP Version", h.ip.includes(":") ? "V6" : "V4")}
        ${prop("Network", h.netname || sw.name ? linkVal(nb(h.netname, sw.name)) : "—")}
        ${prop("ASN", nb(h.asn, [srt.origin, srt.holder].filter(Boolean).join(" ")) === "—" ? "—" : linkVal(nb(h.asn, [srt.origin, srt.holder].filter(Boolean).join(" "))))}
        ${prop("Country", nb(h.country, sw.country))}
        ${prop("Operating system", osVal)}
        ${prop("Public?", isPublicIp(h.ip) ? "True" : "False")}
        ${prop("Cloud Provider", cp ? linkVal(cp) : "—")}
        ${prop("Cloud Account", `None <span class="italic" style="font-size:13px;color:#6b7280">(reference currently not resolved)</span>`)}
        ${prop("Nessus scan", `<span class="capitalize">${esc(String(h.nessus_status || "unknown").replaceAll("_", " "))}</span>${h.nessus_last_scan?.started_at ? ` <span class="text-muted text-[12px]">· ${esc(rel(h.nessus_last_scan.started_at))}</span>` : ""}`)}
        <details class="asd-det mt-4"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>Additional properties</summary><div class="pl-1">
          ${prop("Hostname", esc(h.hostname || "—"))}${prop("OS / device fingerprint", h.os_guess ? esc(osHow || "reported by the scan") : `<span class="text-muted">not identified${h.up ? " (nmap -O runs on the next scan)" : ""}</span>`)}${prop("Seed", `<span class="font-mono">${esc(nb(h.seed && h.seed.value, "—"))}</span>`)}${prop("Open ports", fmt(h.open_ports))}${prop("Risk", riskPill(h.risk))}${prop("Owner", esc(nb(h.owner, h.org, h.asn_holder)))}${prop("LOB", esc(nb(h.lob)))}${prop("Tags", (h.tags || []).length ? h.tags.map((t) => `<span class="r7pill-nr mr-1.5">${esc(t)}</span>`).join("") : "—")}${prop("Identity resolved", h.identity_at ? esc(rel(h.identity_at)) : "not yet — runs on the next scan")}</div></details>
        <details class="asd-det mt-1"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>System properties</summary><div class="pl-1">
          ${prop("First discovered", dform(h.first_seen))}${prop("Last discovered", dform(h.last_seen))}${prop("Last scanned", h.last_seen ? `${dform(h.last_seen)}${h.last_scan_id ? ` <span class="text-muted text-[12px]">· scan #${h.last_scan_id}</span>` : ""}` : "—")}</div></details>
        <div class="mt-5 py-1.5" style="font-size:16px;font-weight:600;color:#17181c">Correlation information</div>
        <div class="text-[12.5px] text-muted mb-1">How the scans saw this host:</div>
        ${sources.length ? `<div class="flex flex-wrap items-center gap-x-3 gap-y-2 mb-4 px-2.5 py-2 rounded-xl border border-border bg-bg/40">${[...new Set(sources.map((x) => engClass(x)))].map((c) => evPill({ evidence: c })).join("")}</div>` : `<div class="text-[12.5px] text-muted py-1 mb-3">No scan-source metadata recorded yet.</div>`}
        <div class="flex items-center justify-between mt-4 py-1.5"><div style="font-size:16px;font-weight:600;color:#17181c">Open ports</div><span class="text-[12px] text-muted tnum">${openConfirmed} confirmed${openPassive ? ` · ${openPassive} passive` : ""}</span></div>
        ${open.length ? `<div class="rounded-xl border border-border overflow-hidden divide-y divide-border/50">${open.map((p) => `<div class="px-3.5 py-3">
            <div class="flex items-center gap-2 min-w-0"><span class="font-mono text-[13px] font-semibold text-[#2f6bed] shrink-0">${esc(String(p.port))}/${esc(p.proto || "tcp")}</span><span class="text-[13px] font-medium truncate">${esc(p.service || SVCNAME[p.port] || "Unknown service")}</span><span class="ml-auto shrink-0">${riskPill(p.risk || 0)}</span></div>
            <div class="mt-1.5 flex items-center gap-2 min-w-0"><span class="text-[12px] text-muted truncate flex-1">${esc([p.product, p.version].filter(Boolean).join(" ") || "Product / version not identified")}</span><span class="shrink-0">${srcCell(p)}</span></div>
            ${p.last_seen ? `<div class="mt-1 text-[11.5px] text-muted">Last observed ${esc(rel(p.last_seen))}</div>` : ""}</div>`).join("")}</div>` : `<div class="text-[12.5px] text-muted py-2">No open ports recorded.</div>`}
        ${claimedP.length ? `<div class="flex items-center justify-between mt-4 py-1.5"><div style="font-size:14px;font-weight:600;color:#17181c">Claimed &amp; unverified ports</div><span class="text-[12px] text-muted tnum" title="${esc(PORT_STATE_TIP.claimed)}">${claimedP.length} not counted as open</span></div>
        <div class="rounded-xl border border-border overflow-hidden divide-y divide-border/50 opacity-80">${claimedP.map((p) => `<div class="px-3.5 py-2.5 flex items-center gap-2 min-w-0"><span class="font-mono text-[13px] font-semibold text-muted shrink-0">${esc(String(p.port))}/${esc(p.proto || "tcp")}</span><span class="text-[13px] text-muted truncate">${esc(p.service || SVCNAME[p.port] || "Unknown service")}</span><span class="ml-auto shrink-0">${portStatePill(p.state)}</span></div>`).join("")}</div>` : ""}`;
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
      const all = (h.vulns || []).filter((x) => !x.status || x.status === "open").sort((a, b) => (SEVR[b.severity] || 0) - (SEVR[a.severity] || 0));
      const vs = all;
      const chips = "";
      const sevN = (s) => vs.filter((v) => v.severity === s).length;
      const list = vs.length ? `<div class="grid grid-cols-2 md:grid-cols-4 gap-2 mb-4">
          ${[["critical", "text-crit"], ["high", "text-serious"], ["medium", "text-warn"], ["low", "text-info"]].map(([s, c]) => `<div class="rounded-xl border border-border px-3 py-2.5"><div class="text-[11px] text-muted capitalize">${s}</div><div class="text-[20px] font-semibold tnum ${c}">${sevN(s)}</div></div>`).join("")}</div>
        <div class="space-y-2">${vs.map((v) => `<button data-vuln-open="${v.id}" class="w-full text-left rounded-xl border border-border bg-bg/40 px-3.5 py-2.5 hover:border-borderStrong">
          <div class="flex items-start gap-2">${badge(v.severity)}<span class="text-[12.5px] font-medium min-w-0 flex-1">${v.kev ? kev() : ""}${esc(v.name)}</span>${evPill(v)}</div>
          <div class="text-[11px] text-muted font-mono mt-1 flex flex-wrap items-center gap-x-2">${esc(v.vuln_id)}${v.cvss ? "<span>· CVSS " + v.cvss + "</span>" : ""}${v.port ? "<span>· :" + v.port + "</span>" : ""}<span class="font-sans">${srcCell(v, "max-w-[240px]", true)}</span></div></button>`).join("")}</div>`
        : `<div class="py-14 flex flex-col items-center justify-center text-center gap-3">
            <div class="grid place-items-center w-14 h-14 rounded-2xl" style="background:#e8f5ee;color:#1e7f4f">${ph("shield-check", "text-[26px]")}</div>
            <div><div class="text-[14px] font-semibold" style="color:#17181c">${vf.eng ? "No findings from " + esc(engMeta(vf.eng)[0]) : "No open vulnerabilities"}</div>
              <div class="text-[12.5px] mt-1" style="color:#6b7280">${vf.eng ? "This engine reported nothing open on this address." : "No findings are currently open on this address."}</div></div></div>`;
      b.innerHTML = chips + list;
      b.querySelectorAll("[data-vf]").forEach((x) => x.onclick = () => { vf.eng = x.dataset.vf === vf.eng ? "" : x.dataset.vf; draw(); });
      b.querySelectorAll("[data-vuln-open]").forEach((x) => x.onclick = () => { const v = (h.vulns || []).find((y) => String(y.id) === x.dataset.vulnOpen); if (v) openVuln(v); });
    } else if (mode === "vt") {
      b.innerHTML = `<div id="asd-vt">${vtCard(ip, (h.intel || {}).virustotal)}</div>`;
      const wire = () => { const btn = $("[data-vt-refresh]", b); if (btn) btn.onclick = () => vtRefresh(btn, (vt) => { h.intel = { ...(h.intel || {}), virustotal: vt }; draw(); }); };
      wire();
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
        ${(intel.errors && Object.keys(intel.errors).filter((k) => intel.errors[k]).length) ? `<div class="mt-3 rounded-lg border border-warn/25 bg-warn/[.05] px-3 py-2 text-[11.5px] text-fg2"><div class="font-medium text-warn mb-0.5">Some look-ups did not answer</div>${Object.entries(intel.errors).filter(([, e]) => e).map(([k, e]) => `<div title="${esc(String(e))}"><span class="text-muted">${esc(k)}:</span> ${esc(plainError(e))}</div>`).join("")}</div>` : ""}`;
    }
    /* §6.3: the caret follows the open/closed state of each collapsible section */
    b.querySelectorAll("details").forEach((det) => det.addEventListener("toggle", () => {
      const c = det.querySelector("[data-caret]"); if (c) c.className = "ph " + (det.open ? "ph-caret-down" : "ph-caret-right");
    }));
  };
  $("#asd-body", panel).innerHTML = `<div class="flex items-center gap-2 text-[13px] text-muted py-6">${ph("circle-notch", "spin text-accent text-[16px]")}Loading ${esc(ip)}…</div>`;
  try { h = await api("/host/" + encodeURIComponent(ip)); }
  catch (e) { close(); toast(`Could not open ${ip}: ${e.message}`, true); return; }
  if (!panel.isConnected) return;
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
          <div class="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide" style="color:#2f6bed">${ph(o.icon || "identification-card", "text-[13px]")}${esc(o.eyebrow || "")}</div>
          <div class="truncate mt-1" style="font-size:20px;font-weight:600;line-height:1.25;letter-spacing:-0.015em;color:#17181c" title="${esc(o.title)}">${esc(o.title)}</div></div>
        <button data-sx class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input data-sq placeholder="Search properties" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div></div>
    <div data-sbody class="flex-1 overflow-y-auto px-5 py-4"></div></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelector("[data-sx]").onclick = close; escClose(panel, close);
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
  // the list cell abbreviates to "a, b +3"; ipsFull carries every resolved address, so the panel counts are complete
  const raw = r.ipsFull || r.ips;
  const ips = ((raw && raw !== "—") ? String(raw).split(",").map((x) => x.trim().replace(/\s*\+\d+$/, "")) : (r.ip ? [r.ip] : [])).filter(Boolean);
  // open the drawer at once: the per-address lookups below can take a few seconds on a large domain
  const d = slideOver({ eyebrow: "Domain", icon: "globe-hemisphere-west", title: r.name || "Domain",
    body: `<div class="flex items-center gap-2 text-[13px] text-muted py-6">${ph("circle-notch", "spin text-accent text-[16px]")}Loading ${esc(r.name || "domain")}…</div>` });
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
    ${vulns.length ? `<div class="mt-4 text-[14px] font-semibold">Recent findings</div><div class="mt-2 space-y-2">${vulns.slice(0, 8).map((x) => `<div class="rounded-xl border border-border p-3 flex items-start gap-2">${badge(x.severity)}<span class="text-[12.5px]">${esc(x.name)}<span class="flex flex-wrap items-center gap-1.5 text-[11px] text-muted mt-1">${esc(x.ip)}${srcCell(x)}</span></span></div>`).join("")}</div>` : ""}`;
  if (!d.panel.isConnected) return;
  d.panel.querySelector("[data-sbody]").innerHTML = body;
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
    ${dprop("State", esc(svc.state || "open"))}${dprop("Risk", riskPill(svc.risk || 0))}${dprop("Observed by", engChips(svc))}${dprop("ASN", esc(host.asn || "—"))}
    ${dprop("First seen", dform(svc.first_seen))}${dprop("Last seen", dform(svc.last_seen))}
    <div class="mt-4 text-[15px] font-semibold" style="color:#17181c">Service findings <span class="text-muted font-normal">· ${vulns.length}</span></div>
    ${vulns.length ? `<div class="mt-2 space-y-2">${vulns.map((x) => `<button data-service-vuln="${x.id}" class="w-full text-left rounded-xl border border-border p-3 hover:bg-surface2"><span>${badge(x.severity)} ${esc(x.name)}</span><span class="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted mt-1">${esc(x.vuln_id)}${srcCell(x)}</span></button>`).join("")}</div>` : `<div class="text-[12.5px] text-muted mt-1.5">No open findings are currently attached to this service.</div>`}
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
  v.onclick = v.onkeydown = v.oninput = v.onchange = null;   // delegated handlers a previous page hung on #view
  if (state._scTimer && route !== "dashboard") { clearInterval(state._scTimer); state._scTimer = null; }
  const view = VIEWS[route];
  if (!view) { if (token === render._t) v.innerHTML = notFound(route); return; }
  try { await view(v); } catch (e) { if (token === render._t) v.innerHTML = viewError(e); }
}
/* a page that failed to load says what failed and offers the one useful next step */
function viewError(e) {
  return `<div class="card p-8 text-center anim max-w-xl mx-auto mt-4">
    <span class="grid place-items-center size-11 rounded-2xl bg-crit/10 text-crit mx-auto mb-3">${ph("warning-octagon", "text-[22px]")}</span>
    <div class="text-[15px] font-semibold">This page could not load</div>
    <p class="text-[13px] text-muted mt-1.5 break-words">${esc((e && e.message) || "The server did not answer.")} — check that the EASM service is running, then try again.</p>
    <button onclick="render()" class="btn btn-accent inline-flex items-center gap-2 h-9 px-4 mt-4">${ph("arrows-clockwise", "text-[14px]")}Try again</button></div>`;
}
render._t = 0;

/* A view that awaited data before painting must not overwrite a newer route that already rendered. */
// a view may render into a child of #view (e.g. a table under a filter bar): that child is current while it still sits
// inside the #view of the latest render
function viewStale(v) { const cur = document.getElementById("view"); return !cur || !v || (cur !== v && !cur.contains(v)) || cur.dataset.rt !== String(render._t); }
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
  const raw = String(kind || "").toLowerCase();
  // one or two words: the title beside the tag already names the CVE / port, so the tag only says what happened
  const m = {
    new_port: ["New port", "bg-warn/12 text-warn"], port_open: ["New port", "bg-warn/12 text-warn"],
    closed_port: ["Port closed", "bg-surface2 text-fg2"], port_closed: ["Port closed", "bg-surface2 text-fg2"],
    new_vuln: ["New vulnerability", "bg-crit/12 text-crit"], vuln: ["New vulnerability", "bg-crit/12 text-crit"],
    vuln_confirmed: ["New vulnerability", "bg-crit/12 text-crit"], confirmed: ["New vulnerability", "bg-crit/12 text-crit"],
    vuln_fixed: ["Fixed", "bg-good/12 text-good"], fixed: ["Fixed", "bg-good/12 text-good"],
    vuln_reopened: ["Back", "bg-crit/12 text-crit"], reopened: ["Back", "bg-crit/12 text-crit"],
    service_change: ["Service", "bg-info/12 text-info"],
    cert_expiring: ["Certificate", "bg-serious/12 text-serious"],
    new_host: ["New host", "bg-accent/12 text-accent"],
    host_down: ["Offline", "bg-surface2 text-fg2"], host_back_up: ["Online", "bg-info/12 text-info"],
    new_subdomain: ["Sub-domain", "bg-info/12 text-info"],
    subdomain_takeover: ["Takeover", "bg-crit/12 text-crit"],  };
  // Kinds have arrived with both underscores and hyphens over time; normalize the lookup so a label never
  // degrades to the raw database token.
  const hit = m[raw] || m[raw.replace(/-/g, "_")] || m[raw.replace(/_/g, "-")];
  return { tag: (hit || [kind || "Change"])[0], cls: (hit || ["", "bg-surface2 text-fg2"])[1] };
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
const WF_ITEMS = ["Tag Object", "Scan now", "Set owner & LOB"];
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
/* A row's workflow menu lives inside a scrolling table, which clipped it (the last rows' menus were cut off or hidden).
   Opened, it floats above the page beside its button — and flips upward when there is no room below. */
function placeQmPop(btn, pop) {
  pop.style.position = "fixed"; pop.style.zIndex = "90"; pop.style.left = "auto"; pop.style.top = "0px";
  const r = btn.getBoundingClientRect(), h = pop.offsetHeight || 320, w = pop.offsetWidth || 320;
  const below = r.bottom + 4 + h <= window.innerHeight - 8;
  pop.style.top = `${Math.max(8, below ? r.bottom + 4 : r.top - h - 4)}px`;
  pop.style.right = `${Math.max(8, window.innerWidth - r.right)}px`;
  if (r.right - w < 8) { pop.style.right = "auto"; pop.style.left = "8px"; }
}
function toggleQmPop(root, btn) {
  const p = btn.parentElement.querySelector("[data-qmpop]");
  root.querySelectorAll("[data-qmpop]").forEach((x) => { if (x !== p) x.classList.add("hidden"); });
  if (!p) return;
  p.classList.toggle("hidden");
  if (!p.classList.contains("hidden")) placeQmPop(btn, p);
}
window.addEventListener("scroll", () => document.querySelectorAll("[data-qmpop]:not(.hidden)").forEach((p) => p.classList.add("hidden")), true);
/* functional workflow runner — each action opens a real modal, records the action against the target and proves it landed. */
function wfLog(entry) { const l = store.get("aether.wflog", []); l.unshift(Object.assign({ at: new Date().toISOString() }, entry)); store.set("aether.wflog", l.slice(0, 200)); }
/* Full view of one captured page: its screenshot, the HTML it served (as text, never rendered), or the live page.
   Layout is inline so it never depends on utility classes being compiled for a dynamically built element. */
function openShotViewer(items, index, tab) {
  let i = index, cur = tab || "shot";
  const btn = (extra) => `style="background:transparent;border:1px solid rgba(255,255,255,.18);color:#fff;border-radius:8px;padding:6px 10px;font-size:12px;cursor:pointer;${extra || ""}"`;
  const back = el(`<div class="easm-drawer" role="dialog" aria-modal="true" aria-label="Page viewer" style="position:fixed;inset:0;z-index:1000;background:rgba(16,20,24,.94);display:flex;flex-direction:column;color:#fff;font-family:Inter,system-ui,sans-serif">
    <div style="display:flex;align-items:center;gap:12px;padding:10px 18px;border-bottom:1px solid rgba(255,255,255,.1)">
      <div style="min-width:0;flex:1"><div data-t style="font-size:14px;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></div><div data-u style="font-family:'JetBrains Mono',monospace;font-size:11.5px;color:rgba(255,255,255,.65);overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></div></div>
      <span data-n style="font-size:12px;color:rgba(255,255,255,.65)"></span>
      <button data-prev ${btn()} aria-label="Previous page">Prev</button>
      <button data-next ${btn()} aria-label="Next page">Next</button>
      <button data-close aria-label="Close" style="background:transparent;border:0;color:#fff;font-size:22px;line-height:1;padding:4px 8px;cursor:pointer">&times;</button>
    </div>
    <div style="display:flex;gap:4px;padding:0 18px;border-bottom:1px solid rgba(255,255,255,.1)">
      <button data-tab="shot" style="background:none;border:0;color:#fff;padding:10px 12px;font-size:13px;cursor:pointer">Screenshot</button>
      <button data-tab="html" style="background:none;border:0;color:#fff;padding:10px 12px;font-size:13px;cursor:pointer">HTML source</button>
      <button data-tab="live" style="background:none;border:0;color:#fff;padding:10px 12px;font-size:13px;cursor:pointer">Live page</button>
    </div>
    <div data-body style="flex:1;min-height:0;overflow:auto;padding:16px;display:flex;align-items:flex-start;justify-content:center"></div>
    <div data-meta style="padding:8px 18px;border-top:1px solid rgba(255,255,255,.1);font-size:12px;color:rgba(255,255,255,.7)"></div></div>`);
  document.body.appendChild(back);
  const body = back.querySelector("[data-body]");
  const paintTabs = () => back.querySelectorAll("[data-tab]").forEach((b) => {
    const on = b.dataset.tab === cur;
    b.style.color = on ? "#fff" : "rgba(255,255,255,.6)";
    b.style.borderBottom = on ? "2px solid #2f6bed" : "2px solid transparent";
  });
  const show = async () => {
    const it = items[i];
    back.querySelector("[data-t]").textContent = it.title || "Untitled page";
    back.querySelector("[data-u]").textContent = it.url;
    back.querySelector("[data-n]").textContent = `${i + 1} of ${items.length}`;
    back.querySelector("[data-meta]").textContent = `${it.kind} · ${it.ip} port ${it.port} · HTTP ${it.status || "—"}${it.size ? " · " + Math.round(it.size / 1024) + " KB" : ""}${it.server ? " · " + it.server : ""}`;
    back.querySelector("[data-prev]").disabled = i <= 0;
    back.querySelector("[data-next]").disabled = i >= items.length - 1;
    paintTabs();
    body.style.alignItems = cur === "shot" ? "center" : "flex-start";
    if (cur === "shot") {
      body.innerHTML = it.file
        ? `<img src="/shots/${encodeURIComponent(it.file)}" alt="Screenshot of ${esc(it.url)}" style="max-width:100%;max-height:calc(100vh - 210px);object-fit:contain;border-radius:8px;background:#fff;box-shadow:0 20px 50px rgba(0,0,0,.5)"/>`
        : `<div style="color:rgba(255,255,255,.7);font-size:13px;padding:24px">No screenshot was taken for this page.</div>`;
    } else if (cur === "html") {
      body.innerHTML = `<div style="color:rgba(255,255,255,.6);font-size:12.5px">Loading the HTML this page served…</div>`;
      if (!it.htmlUrl) { body.innerHTML = `<div style="color:rgba(255,255,255,.7);font-size:13px;padding:24px">No HTML was saved for this page.</div>`; return; }
      try {
        const r = await fetch(`/api/easm/page-html?url=${encodeURIComponent(it.htmlUrl || it.url)}`);
        if (cur !== "html" || items[i] !== it) return;
        if (!r.ok) { const d = await r.json().catch(() => ({})); body.innerHTML = `<div style="color:rgba(255,255,255,.7);font-size:13px;padding:24px">${esc(d.detail || "No HTML saved for this page yet.")}</div>`; return; }
        body.innerHTML = `<pre style="width:100%;margin:0;white-space:pre-wrap;word-break:break-all;font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.55;color:rgba(255,255,255,.92);background:rgba(0,0,0,.3);border-radius:8px;padding:16px"></pre>`;
        body.querySelector("pre").textContent = await r.text();   // text, never rendered
      } catch (e) { body.innerHTML = `<div style="color:rgba(255,255,255,.7);font-size:13px;padding:24px">Could not load the HTML: ${esc(e.message)}</div>`; }
    } else {
      body.innerHTML = `<div style="color:rgba(255,255,255,.85);font-size:13px;padding:24px;display:flex;flex-direction:column;gap:12px;align-items:flex-start">
        <span>The page is served live by the target. Opening it sends your browser to that address.</span>
        <a href="${esc(it.url)}" target="_blank" rel="noopener noreferrer" style="color:#fff;background:#2f6bed;border-radius:8px;padding:8px 14px;text-decoration:none;font-size:13px">Open ${esc(it.url)}</a></div>`;
    }
  };
  const close = () => { back.remove(); document.removeEventListener("keydown", key); };
  escClose(back, close);
  const key = (e) => {
    if (!back.isConnected) return;
    if (e.key === "ArrowLeft" && i > 0) { i--; show(); }
    else if (e.key === "ArrowRight" && i < items.length - 1) { i++; show(); }
  };
  document.addEventListener("keydown", key);
  back.querySelector("[data-close]").onclick = close;
  back.querySelector("[data-prev]").onclick = () => { if (i > 0) { i--; show(); } };
  back.querySelector("[data-next]").onclick = () => { if (i < items.length - 1) { i++; show(); } };
  back.querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => { cur = b.dataset.tab; show(); });
  show();
  back.querySelector("[data-close]").focus();
}

/* Owner and line of business: one small form, reused for assets and seeds. */
function openOwnerLobModal(title, current, onSave) {
  const inp = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors mt-1.5";
  const back = el(`<div class="easm-drawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="easm-drawer fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(440px,94vw)] card p-0 overflow-hidden">
    <div class="px-5 py-4 border-b border-border flex items-center gap-2.5">${ph("user", "text-[18px] text-accent")}<div class="text-[15px] font-semibold truncate">${esc(title)}</div>
      <button type="button" data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[16px]")}</button></div>
    <form data-form class="p-5 space-y-3">
      <label class="block"><span class="text-[12px] text-fg2">Owner</span><input name="owner" value="${esc(current.owner || "")}" placeholder="e.g. Platform team" class="${inp}"/></label>
      <label class="block"><span class="text-[12px] text-fg2">LOB / business unit</span><input name="lob" value="${esc(current.lob || "")}" placeholder="e.g. Core Network" class="${inp}"/></label>
      <p data-err role="alert" class="hidden text-[12.5px] text-crit"></p>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-cancel class="btn btn-ghost h-10 px-4">Cancel</button><button type="submit" class="btn btn-accent h-10 px-4">Save</button></div>
    </form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; escClose(panel, close);
  panel.querySelectorAll("[data-x],[data-cancel]").forEach((b) => b.onclick = close);
  const form = panel.querySelector("[data-form]");
  form.onsubmit = async (e) => {
    e.preventDefault();
    const owner = form.owner.value.trim(), lob = form.lob.value.trim();
    const errBox = form.querySelector("[data-err]"), sb = form.querySelector("[type=submit]");
    errBox.classList.add("hidden"); sb.disabled = true;
    try { await onSave({ owner, lob }); close(); }
    catch (err) { errBox.textContent = `Could not save: ${err.message}. Check the connection and try again.`; errBox.classList.remove("hidden"); sb.disabled = false; }
  };
  setTimeout(() => form.owner.focus(), 0);
}
/* Owner & LOB for one or more addresses (asset panel, Run workflow, or the selection bar). */
async function setOwnerLobFor(ips) {
  ips = (ips || []).filter(Boolean);
  if (!ips.length) { toast("Select at least one address.", true); return; }
  const cur = ips.length === 1 ? (await api(`/host/${encodeURIComponent(ips[0])}`).catch(() => ({}))) : {};
  openOwnerLobModal(`Owner & LOB · ${ips.length === 1 ? ips[0] : ips.length + " addresses"}`, cur, async ({ owner, lob }) => {
    for (const ip of ips) await api(`/host/${encodeURIComponent(ip)}/owner`, { method: "PUT", body: { owner, lob } });
    toast(`Owner & LOB saved for ${ips.length} address${ips.length === 1 ? "" : "es"}`);
    if (state.route && VIEWS[state.route]) render();
  });
}
/* Owner & LOB for a seed. */
function setSeedOwnerLob(t, after) {
  openOwnerLobModal(`Owner & LOB · ${t.value}`, t, async ({ owner, lob }) => {
    await api(`/targets/${t.id}`, { method: "PUT", body: { owner, lob } });
    toast("Seed owner & LOB saved");
    if (after) after();
  });
}

/* Full scan on the given addresses now. Deep scan only when the "Include deep scan" switch is on. */
async function scanIpsNow(ips) {
  ips = (ips || []).filter(Boolean);
  if (!ips.length) { toast("Select at least one address.", true); return; }
  try {
    // ips may hold domains too: the server resolves each asset to its seed and starts one scan per seed
    const r = await api("/scan", { method: "POST", body: { mode: "full", ips, deep: !!state.deepScan } });
    const many = r.started > 1 ? ` — ${plural(r.started, "scan")} (one per seed)` : "";
    toast(r.ok ? `Full scan started for ${plural(ips.length, "asset")}${many}${r.message ? ". Not started: " + r.message : ""}` : (r.message || "Scan not started"), !r.ok);
    if (r.ok && typeof pollStatus === "function") pollStatus();
  }
  catch (e) { toast(e.message, true); }
}
async function runWorkflow(label, target) {
  target = target || "";
  if (label === "Scan now") { await scanIpsNow([target]); return; }
  if (label === "Set owner & LOB") { await setOwnerLobFor([target]); return; }
  const inp = "h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors";
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(target) || target.includes(":");
  const spec = {
    "Tag Object": { icon: "tag", verb: "Apply tags", hint: "Tags group assets across queries and workflows. Choose from the Settings tag library or type your own.", field: ["Tags", "comma separated"], tags: true,
      run: async (v) => { if (!isIp) throw new Error(`Tags are stored against assets by address — “${target || "this object"}” has no address to tag.`); await api(`/host/${encodeURIComponent(target)}/tags`, { method: "PUT", body: { tags: v } }); regTags(v); state.tagCatalog = null; return `Tagged ${target} “${v}”`; } },
  }[label];
  if (!spec) { toast(`Workflow “${label}” has no handler in this build.`); return; }
  const back = el(`<div class="easm-drawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="easm-drawer fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(460px,94vw)] card p-0 overflow-hidden">
    <div class="px-5 py-4 border-b border-border flex items-center gap-2.5">${ph(spec.icon, "text-[18px] text-accent")}<div class="text-[15px] font-semibold">${esc(label)}</div>
      <button data-x class="ml-auto size-8 grid place-items-center rounded-md hover:bg-surface2 text-muted">${ph("x", "text-[16px]")}</button></div>
    <form data-form class="p-5 space-y-3">
      <div class="text-[12.5px] text-muted">${esc(spec.hint)}</div>
      ${target ? `<div class="text-[12.5px]">Object: <span class="font-mono text-fg2">${esc(target)}</span></div>` : ""}
      <label class="block"><span class="text-[12px] text-fg2">${esc(spec.field[0])}</span><input data-f ${spec.tags ? 'list="wf-taglib"' : ""} placeholder="${esc(spec.field[1])}" class="${inp} mt-1.5" required/></label>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x class="btn btn-ghost h-10 px-4">Cancel</button><button type="submit" class="btn btn-accent h-10 px-5">${esc(spec.verb)}</button></div></form></div>`);
  document.body.append(back, panel);
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x]").forEach((b) => b.onclick = close); escClose(panel, close);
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
    ${dprop("Last deep scan", `${t.last_deep_scan_at ? rel(t.last_deep_scan_at) : "never"}<span class="text-[12px] text-muted ml-2">Nessus / OpenVAS, run automatically on the first scan and every 14 days when an engine is configured</span>`)}
    <div class="mt-4 flex flex-wrap gap-2">
      <button data-seedscan="${t.id}" class="btn btn-accent inline-flex items-center gap-2 h-10 px-4">${ph("play", "text-[13px]")}Scan now</button>
      <button data-seedown="${t.id}" class="btn btn-ghost inline-flex items-center gap-2 h-10 px-4">${ph("user", "text-[14px]")}Edit owner &amp; LOB</button>
      <a href="${seedAssetsUrl(t)}" class="btn btn-ghost h-10 px-4 inline-flex items-center gap-2">${ph("globe-hemisphere-west", "text-[14px]")}View assets in this seed</a></div>`;
  const d = slideOver({ eyebrow: "Seed", icon: "crosshair", title: t.value || "Seed", body });
  d.panel.querySelectorAll("[data-seedscan]").forEach((b) => b.onclick = () => { d.close(); startScan(+b.dataset.seedscan); });
  d.panel.querySelectorAll("[data-seedown]").forEach((b) => b.onclick = () => setSeedOwnerLob(t, () => { d.close(); if (state.route === "assets") render(); }));
}
function openAddSeedsModal(onDone, surface = "external") {
  if (!(state.nodes || []).length) api("/nodes").then((r) => { state.nodes = r.rows || []; state._nodesAt = Date.now();
    const sel = document.querySelector("[data-scanner]"); if (sel && sel.options.length === 1) sel.insertAdjacentHTML("beforeend", state.nodes.map((n) => `<option value="${n.id}">${esc(n.name)}${n.online ? "" : " (offline)"}</option>`).join("")); }).catch(() => {});
  const seedKinds = [["domain", "Domain"], ["subdomain", "Sub-domain"], ["ip", "IP address"], ["cidr", "CIDR / subnet"], ["range", "IP range"]];
  const back = el(`<div class="easm-drawer fixed inset-0 z-[80]" style="background:rgba(23,24,28,.42)"></div>`);
  const panel = el(`<div class="easm-drawer fixed z-[85] top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(620px,94vw)] max-h-[88vh] overflow-y-auto card p-0">
    <div class="px-6 py-4 border-b border-border flex items-center gap-2.5 sticky top-0 bg-white z-10">${ph("crosshair", "text-[18px] text-accent")}<div class="text-[16px] font-semibold">Add seeds</div>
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
          <li><b>ASN:</b> enter as <span class="font-mono">AS9583</span> or <span class="font-mono">asn:9583</span> — you then choose which of its announced subnets to add, and which of those to scan now. Nothing is added or scanned until you pick.</li>
          <li><b>Already added?</b> An IP or subnet that an existing seed already covers is refused, with the seed that covers it.</li>
        </ul></details>
      <textarea data-txt rows="8" placeholder="Example:&#10;mydomain.com&#10;203.0.113.0/24&#10;198.51.100.10-198.51.100.50&#10;192.0.2.7" class="w-full rounded-xl border border-border bg-surface px-3 py-2.5 text-[13px] font-mono outline-none focus:border-borderStrong resize-y"></textarea>
      <div class="grid grid-cols-2 gap-3">
        <label class="block"><span class="text-[12px] text-fg2">Owner</span><input data-owner placeholder="Team or business unit" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">LOB</span><input data-lob placeholder="Line of business (optional)" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Tags</span><input data-tags list="seed-taglib" placeholder="comma separated — new names are suggested later" class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Detect type as</span><select data-kind class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none cursor-pointer"><option value="auto">Auto-detect</option>${seedKinds.map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}<option value="asn">ASN</option></select></label></div>
      <label class="block"><span class="text-[12px] text-fg2">Scan with</span><select data-scanner class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none cursor-pointer">
        <option value="">${(typeof AUTH !== "undefined" && AUTH.user && AUTH.user.scan_mode === "remote") ? "Default scanner" : "This server"}</option>${(state.nodes || []).map((n) => `<option value="${n.id}">${esc(n.name)}${n.online ? "" : " (offline)"}</option>`).join("")}</select>
        <span class="block text-[11.5px] text-muted mt-1">Every scan of these seeds — the first one, Scan now and the weekly scan — runs on this scanner. Change it later in Scan Console.</span></label>
      <div data-stat class="text-[12.5px] text-muted tnum">0 seeds added</div>
      <div data-err class="hidden rounded-xl border border-crit/30 bg-crit/8 px-3.5 py-2.5 text-[12.5px] text-crit"></div>
      <div class="flex justify-end gap-2 pt-1"><button type="button" data-x2 class="btn btn-ghost h-10 px-5">Cancel</button><button type="button" data-add class="btn btn-accent h-10 px-5 inline-flex items-center gap-2">${ph("plus", "text-[14px]")}Add seeds</button></div></div></div>`);
  document.body.append(back, panel);
  const dl = el(`<datalist id="seed-taglib"></datalist>`); panel.append(dl);
  api("/tags").then((d) => { dl.innerHTML = (d.library || []).map((t) => `<option value="${esc(t)}"></option>`).join(""); }).catch(() => {});
  const close = () => { back.remove(); panel.remove(); };
  back.onclick = close; panel.querySelectorAll("[data-x],[data-x2]").forEach((b) => b.onclick = close); escClose(panel, close);
  setTimeout(() => panel.querySelector("[data-txt]")?.focus(), 0);
  const detect = (v) => /^as[n:]?\d+$/i.test(v.replace(/[\s.]/g, "")) && !/^(\d{1,3}\.){3}/.test(v) ? "asn" : /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ? "ip" : /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/.test(v) ? "cidr" : /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}-\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(v) ? "range" : /^\d+\.\d+\.\d+\.\d+\/\d+/.test(v) ? "cidr" : (v.match(/\./g) || []).length >= 1 ? "host" : "host";
  const errB = panel.querySelector("[data-err]"), stat = panel.querySelector("[data-stat]");
  panel.querySelector("[data-add]").onclick = async () => {
    const kindSel = panel.querySelector("[data-kind]").value;
    const list = [...new Set(panel.querySelector("[data-txt]").value.split(/[\n,\s]+/).map((s) => s.trim()).filter(Boolean))];
    errB.classList.add("hidden");
    if (!list.length) { errB.textContent = "Enter at least one seed."; errB.classList.remove("hidden"); return; }
    const btn = panel.querySelector("[data-add]"); btn.disabled = true;
    const owner = panel.querySelector("[data-owner]").value, lob = panel.querySelector("[data-lob]").value, tags = panel.querySelector("[data-tags]").value;
    const scannerId = panel.querySelector("[data-scanner]").value;
    let added = 0; const errs = [];
    for (const v of list) {
      const kind = kindSel === "auto" ? detect(v) : kindSel;
      const body = { value: v, label: v, owner, lob, tags, kind, surface, ...(scannerId ? { scanner_id: +scannerId } : {}) };
      try {
        let res;
        try { res = await api("/targets", { method: "POST", body }); }
        catch (e) {
          // a new range that contains seeds already added: say which, and add it only if the user confirms
          if (!/^Overlaps existing seeds/.test(e.message || "")) throw e;
          const ok = await askConfirm({ title: `${v} overlaps seeds you already added`, body: e.message.replace(/^Overlaps existing seeds: /, "") + "\n\nAdd it anyway? The smaller seeds stay as they are.", verb: "Add anyway" });
          if (!ok) { errs.push(`${v}: not added — overlaps existing seeds`); continue; }
          res = await api("/targets", { method: "POST", body: { ...body, confirm_overlap: true } });
        }
        if (res.choose) {
          // an ASN: nothing is added until the user picks subnets, and only the ticked ones are scanned
          const pick = await openAsnChooser(res);
          if (!pick) { errs.push(`${v}: no subnets chosen`); continue; }
          res = await api("/targets", { method: "POST", body: { ...body, cidrs: pick.cidrs, scan: pick.scan } });
          added += res.cidrs || 0;
          stat.textContent = `${added} seed${added === 1 ? "" : "s"} added${res.scans_started ? ` · ${plural(res.scans_started, "scan")} started` : " · not scanned"}`;
          if ((res.skipped || []).length) errs.push(`${v}: ${plural(res.skipped.length, "subnet")} already covered by existing seeds — skipped`);
        } else {
          added++;
          stat.textContent = `${added} seed${added === 1 ? "" : "s"} added${res.scan_started ? " · scan started" : ""}`;
        }
        if (tags) regTags(tags); state.tagCatalog = null;
      }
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
/* Reads a cell the way a person reads it: a separator is kept between block-level children, so two stacked
   values ("45.33.32.156" above "scanme.nmap.org", a count above "2 critical") never collapse into one run of
   text like "45.33.32.156scanme.nmap.org". */
function qsCellText(node) {
  let out = "";
  const BLOCK = /^(ADDRESS|ARTICLE|ASIDE|BLOCKQUOTE|BR|DD|DIV|DL|DT|FIELDSET|FIGCAPTION|FIGURE|FOOTER|FORM|H[1-6]|HEADER|HR|LI|MAIN|NAV|OL|P|PRE|SECTION|TABLE|TBODY|TD|TFOOT|TH|THEAD|TR|UL)$/;
  const walk = (n) => {
    if (n.nodeType === 3) { out += n.nodeValue; return; }
    if (n.nodeType !== 1) return;
    const block = BLOCK.test(n.tagName);
    if (block) out += " · ";
    n.childNodes.forEach(walk);
    if (block) out += " · ";
  };
  walk(node);
  const txt = out.replace(/\s+/g, " ").trim().replace(/(?:\s*·\s*)+/g, " · ");
  return txt.replace(/^·\s*|\s*·$/g, "").trim();
}
function qsCells(trHtml) { const tpl = document.createElement("template"); tpl.innerHTML = String(trHtml).trim(); const tr = tpl.content.firstElementChild; if (!tr) return []; return [...tr.querySelectorAll("td,th")].map(qsCellText); }
/* Facet values: a cell may carry data-fv="…" to expose one clean, delimited value for column filters
   (IP only, comma-separated ports, "1,203 total · 2 critical · 76 high") instead of its stacked display text. */
/* per-column filter values. A cell holding several values (tags, a tech stack) marks them with data-fvm="a|b|c" — on the
   cell or any element inside it — so the column filter offers each value on its own and a row matches on any of them. */
function qsFilterVals(trHtml) { const tpl = document.createElement("template"); tpl.innerHTML = String(trHtml).trim(); const tr = tpl.content.firstElementChild; if (!tr) return []; return [...tr.querySelectorAll("td,th")].map((td) => {
  const multi = td.getAttribute("data-fvm") ?? td.querySelector("[data-fvm]")?.getAttribute("data-fvm");
  if (multi != null) return multi.split("|").map((x) => x.trim()).filter(Boolean);
  const fv = td.getAttribute("data-fv"); return fv != null ? fv : qsCellText(td); }); }
const qsVals = (x) => Array.isArray(x) ? x : (x == null || x === "" ? [] : [x]);
/* per-column sort values: a cell may carry data-sv="<numeric>" to sort on the underlying value even when the label is non-numeric (e.g. "Expired") */
function qsSortVals(trHtml) { const tpl = document.createElement("template"); tpl.innerHTML = String(trHtml).trim(); const tr = tpl.content.firstElementChild; if (!tr) return []; return [...tr.querySelectorAll("td,th")].map((td) => { const sv = td.getAttribute("data-sv"); return sv != null ? sv : qsCellText(td); }); }
function qsCsv(rows) { const q = (x) => { x = String(x == null ? "" : x); return /[",\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; }; return rows.map((r) => r.map(q).join(",")).join("\n"); }
function qsDownload(name, text) { const blob = new Blob(["\ufeff" + text], { type: "text/csv;charset=utf-8" }); const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1500); }
function qsMenu(anchor, html) { document.querySelectorAll(".qs-menu-pop").forEach((m) => m.remove());
  const pop = el(`<div class="qs-menu-pop card p-1.5 text-[13px] bg-white z-[95]" style="width:270px">${html}</div>`); pop.style.position = "fixed"; document.body.appendChild(pop); const r = anchor.getBoundingClientRect(); // open below the anchor when there is room; otherwise flip above it, so a menu on a bottom bar is never off-screen
  const ph_ = pop.offsetHeight || 240, below = r.bottom + 6, above = r.top - ph_ - 6;
  pop.style.top = (below + ph_ > window.innerHeight - 8 && above >= 8 ? above : Math.min(below, window.innerHeight - ph_ - 8)) + "px";
  pop.style.left = Math.max(8, Math.min(r.left, window.innerWidth - 282)) + "px"; const off = (e) => { if (!pop.contains(e.target) && !anchor.contains(e.target)) { pop.remove(); document.removeEventListener("mousedown", off, true); } }; setTimeout(() => document.addEventListener("mousedown", off, true), 0);
  escClose(pop, () => { pop.remove(); document.removeEventListener("mousedown", off, true); if (anchor.isConnected) anchor.focus(); });
  return pop; }
const qsNum = (s) => { const x = String(s == null ? "" : s).replace(/[,%\s]/g, ""); return /^-?\d+(\.\d+)?$/.test(x) ? parseFloat(x) : NaN; };
function qsCmp(a, b) { const na = qsNum(a), nb = qsNum(b); if (!isNaN(na) && !isNaN(nb)) return na - nb; return String(a == null ? "" : a).localeCompare(String(b == null ? "" : b), undefined, { numeric: true, sensitivity: "base" }); }
/* scrape a rendered <table> into a CSV download — used by the r7 card tables (Assets/Vector/etc.) */
function qsScrapeCsv(tableEl, name) { if (!tableEl) { toast("Nothing to export yet."); return; } const rows = [...tableEl.querySelectorAll("tr")].map((tr) => [...tr.querySelectorAll("th,td")].map(qsCellText)).filter((r) => r.some((x) => x)); qsDownload((name || "export").replace(/\s+/g, "_") + ".csv", qsCsv(rows)); toast(`Exported ${Math.max(0, rows.length - 1)} rows to CSV`); }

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
  return `<span class="inline-flex flex-wrap items-center gap-1" data-tags-cell="${esc(ip)}" data-tags="${esc(tags.join(","))}" data-fvm="${esc(tags.join("|"))}">${tags.map((t) => `<span class="inline-flex items-center rounded-[4px] px-1.5 py-0.5 text-[11px] font-medium bg-accent/10 text-accent">${esc(t)}</span>`).join("")}<button data-tags-ip="${esc(ip)}" class="inline-grid place-items-center size-5 rounded border border-dashed border-border text-muted hover:text-accent hover:border-accent" title="Edit tags">${ph("plus", "text-[11px]")}</button></span>`;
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
/* What one cell means to a column filter: the values a cell declares (data-fvm="a|b", data-fv), the CHOSEN option
   of a dropdown (a select's text is every option run together — "OpenIn ProgressFixed"), else its readable text
   without buttons and option lists. A cell can hold several values; a row matches when any of them is selected. */
function colCellVals(td) {
  if (!td) return [];
  const multi = td.getAttribute("data-fvm") ?? td.querySelector("[data-fvm]")?.getAttribute("data-fvm");
  if (multi != null) return multi.split("|").map((x) => x.trim()).filter(Boolean);
  const fv = td.getAttribute("data-fv"); if (fv != null) return fv ? [fv] : [];
  const sel = td.querySelector("select");
  if (sel) { const o = sel.options[sel.selectedIndex]; return o ? [o.text.trim()] : []; }
  const c = td.cloneNode(true);
  c.querySelectorAll("option,select,button,input,script,style,[data-col-filter]").forEach((n) => n.remove());
  const t = qsCellText(c);
  return t ? [t] : [];
}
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
      tr.hidden = Object.entries(filters).some(([idx, selected]) => selected?.length && !colCellVals(cells[+idx]).some((x) => selected.includes(x)));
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
    const cells = [...table.querySelectorAll("tbody tr")].flatMap((tr) => colCellVals(tr.querySelectorAll("td")[+idx]));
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

/* Drag the right edge of any table header to resize that column. One delegated pointer handler serves every table
   (including ones rendered later by qpage/tableView), so no page has to opt in. Double-click the edge to reset. */
if (!window.__colResize) {
  window.__colResize = true;
  const css = el(`<style id="col-resize-css">
    #view table th{position:relative}
    #view table th::after{content:"";position:absolute;top:0;right:-4px;width:8px;height:100%;cursor:col-resize;z-index:3}
    #view table td,#view table th{overflow-wrap:anywhere;word-break:break-word}
    #view table td>*{min-width:0}
    #view table td .flex,#view table td .inline-flex{max-width:100%}
    body.col-resizing,body.col-resizing *{cursor:col-resize!important;user-select:none!important}
  </style>`);
  document.head.append(css);
  // Column widths are remembered per table shape, not per DOM node: a scan refresh replaces the <table>, and the
  // old cache died with it. Re-applying the saved widths after every repaint keeps the layout from jumping.
  const cwKey = (table) => table.dataset.colkey || [...table.querySelectorAll("thead th")].map((x) => (x.textContent || "").replace(/\s+/g, " ").trim()).join("|");
  const cwStore = window.__cwStore = window.__cwStore || (() => {
    try { const v = JSON.parse(localStorage.getItem("easm.colWidths") || "{}"); return v && typeof v === "object" ? v : {}; } catch (_e) { return {}; }
  })();
  const cwSave = () => { try { localStorage.setItem("easm.colWidths", JSON.stringify(cwStore)); } catch (_e) { /* private mode / quota */ } };
  const cwApply = (table) => {
    const widths = cwStore[cwKey(table)];
    if (!widths || !widths.length) return;
    const ths = [...table.querySelectorAll("thead th")];
    if (ths.length !== widths.length) return;
    let cg = table.querySelector("colgroup[data-resize]");
    const sig = widths.join(",");
    // Re-writing the colgroup would mutate the DOM again and re-trigger the observer forever; once the saved
    // widths are on the table, there is nothing left to do.
    if (cg && cg.dataset.cwSig === sig) return;
    if (!cg) { cg = document.createElement("colgroup"); cg.dataset.resize = "1"; table.prepend(cg); }
    cg.innerHTML = widths.map((w) => `<col style="width:${w}px"/>`).join("");
    cg.dataset.cwSig = sig;
    const total = widths.reduce((a, b) => a + (Number(b) || 0), 0);
    table.style.tableLayout = "fixed"; table.style.width = total + "px"; table.style.minWidth = total + "px";
  };
  const cwAll = () => document.querySelectorAll("#view table").forEach(cwApply);
  new MutationObserver(() => requestAnimationFrame(cwAll)).observe(document.getElementById("app") || document.body, { childList: true, subtree: true });
  let drag = null, moved = false, suppressUntil = 0;
  const edge = (e) => {
    if (e.button !== 0 || !e.target.closest) return null;
    const th = e.target.closest("#view table th"); if (!th) return null;
    const r = th.getBoundingClientRect();
    return (e.clientX >= r.right - 7 && e.clientX <= r.right + 2) ? th : null;
  };
  document.addEventListener("pointerdown", (e) => {
    const th = edge(e); if (!th) return;
    const table = th.closest("table"); if (!table) return;
    e.preventDefault(); e.stopPropagation();
    const ths = [...table.querySelectorAll("thead th")];
    // A hidden <th> measures 0; writing 0 into its <col> collapsed the column permanently once shown again.
    table._cw = table._cw || {};
    const widths = ths.map((x, i) => {
      if (x.style.display === "none") return table._cw[i] || 120;
      const w = Math.round(x.getBoundingClientRect().width);
      if (w > 0) table._cw[i] = w;
      return w;
    });
    let cg = table.querySelector("colgroup[data-resize]");
    if (!cg) { cg = document.createElement("colgroup"); cg.dataset.resize = "1"; table.prepend(cg); }
    cg.innerHTML = widths.map((w) => `<col style="width:${w}px"/>`).join("");
    table.style.tableLayout = "fixed";
    table.style.width = widths.reduce((a, b) => a + b, 0) + "px";
    table.style.minWidth = table.style.width;
    drag = { table, cg, i: ths.indexOf(th), startX: e.clientX, startW: widths[ths.indexOf(th)] };
    moved = false;
    document.body.classList.add("col-resizing");
    th.setPointerCapture?.(e.pointerId);
  }, true);
  document.addEventListener("pointermove", (e) => {
    if (!drag) { return; }
    const dx = e.clientX - drag.startX;
    if (Math.abs(dx) > 1) moved = true;
    const w = Math.max(52, drag.startW + dx);
    const col = drag.cg.children[drag.i]; if (col) col.style.width = w + "px";
    const total = [...drag.cg.children].reduce((a, c) => a + (parseFloat(c.style.width) || 0), 0);
    drag.table.style.width = total + "px"; drag.table.style.minWidth = total + "px";
  }, true);
  const stop = (e) => {
    if (!drag) return;
    if (moved && drag.cg.children.length) {
      window.__cwStore[cwKey(drag.table)] = [...drag.cg.children].map((c) => Math.round(parseFloat(c.style.width) || 120));
      cwSave();
      suppressUntil = Date.now() + 260;
    }
    drag = null; document.body.classList.remove("col-resizing");
  };
  document.addEventListener("pointerup", stop, true);
  document.addEventListener("pointercancel", stop, true);
  document.addEventListener("click", (e) => {
    if (Date.now() < suppressUntil && edge(e)) { e.preventDefault(); e.stopPropagation(); }
  }, true);
  document.addEventListener("dblclick", (e) => {
    const th = edge(e); if (!th) return;
    const table = th.closest("table"); if (!table) return;
    e.preventDefault(); e.stopPropagation();
    // only the colgroup this feature created is ours to remove; some tables ship their own template colgroup
    table.querySelector("colgroup[data-resize]")?.remove();
    delete window.__cwStore[cwKey(table)];
    cwSave();
    table.style.tableLayout = ""; table.style.width = ""; table.style.minWidth = "";
  }, true);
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
  let seq = 0, allBuilt = [], tableServerPaged = false; const selRids = new Set();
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
  const bulk = el(`<div id="qs-bulk" class="hidden fixed bottom-14 left-1/2 -translate-x-1/2 z-[60] card px-3.5 py-2.5 flex items-center gap-3 text-[13px]" style="box-shadow:0 10px 30px rgba(16,24,40,.18)">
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
    v.querySelectorAll("[data-qm-open]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); toggleQmPop(v, b); });
    v.querySelectorAll("[data-qmpop] [data-qm]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); const pop = b.closest("[data-qmpop]"); pop.classList.add("hidden"); const who = pop.dataset.qmpop || ""; if (b.dataset.qm === "__fullhost") { if (who) openHost(who); else toast("No asset selected.", true); } else runWorkflow(b.dataset.qm, who); });
    v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => c.onchange = syncBulk);
  };
  const cellText = (b, i) => (b.cells[i] == null ? "" : String(b.cells[i])).replace(/\s+/g, " ").trim();
  const openColFilter = (anchor, i) => {
    const values = [...new Set([...allBuilt.flatMap((b) => qsVals(b.fv && b.fv[i] != null ? b.fv[i] : cellText(b, i))), ...(st.colFilters[i] || [])].filter(Boolean))].sort((a, c) => String(a).localeCompare(String(c), undefined, { numeric: true, sensitivity: "base" }));
    const sel = st.colFilters[i] || [];
    const opts = values.map((val) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" data-cv value="${esc(val)}" ${sel.includes(val) ? "checked" : ""}/><span class="truncate">${esc(val)}</span></label>`).join("");
    const pop = qsMenu(anchor, `<div class="px-2 pt-2 pb-1 text-[11px] text-muted">Filter ${esc(plainHeads[i])}</div><div class="flex gap-3 px-2 py-1 text-[11px]"><button type="button" data-ca class="text-accent">Select all</button><button type="button" data-cn class="text-muted">Clear</button></div><div class="max-h-64 overflow-y-auto">${opts || '<div class="px-2 py-2 text-muted">No values available</div>'}</div><div class="border-t border-border mt-1 pt-1 flex justify-end"><button type="button" data-cd class="btn btn-accent h-8 px-3 text-[12px]">Apply</button></div>`);
    const applyNow = () => { if (tableServerPaged && !(fetch_.colParams || {})[plainHeads[i]]) { toast(`${plainHeads[i]} cannot be filtered on this table — use the search box.`, true); return; } const checked = [...pop.querySelectorAll("[data-cv]:checked")].map((x) => x.value); if (!checked.length || checked.length === values.length) delete st.colFilters[i]; else st.colFilters[i] = checked; st.page = 1; paintHead(); load(); };
    pop.querySelector("[data-ca]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => x.checked = true);
    pop.querySelector("[data-cn]").onclick = () => pop.querySelectorAll("[data-cv]").forEach((x) => x.checked = false);
    pop.querySelector("[data-cd]").onclick = () => { applyNow(); pop.remove(); };
  };
  const paintHead = () => { v.querySelector("thead").innerHTML = headRow(); $("#q-all", v).onchange = (e) => { v.querySelectorAll("#q-body input[type=checkbox]").forEach((c) => { c.checked = e.target.checked; }); syncBulk(); }; v.querySelectorAll("[data-sort]").forEach((th) => th.onclick = () => { const i = +th.dataset.sort; st.sort = (st.sort && st.sort.i === i) ? { i, dir: -st.sort.dir } : { i, dir: 1 }; paintHead(); applyHide(); load(); }); v.querySelectorAll("[data-qfilter]").forEach((b) => b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openColFilter(b, +b.dataset.qfilter); }); $("#q-cols", v).onclick = (e) => { e.stopPropagation(); openCols(e.currentTarget); }; };
  const openCols = (anchor) => { const html = `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Manage columns</div>` + heads.map((h, i) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-surface2 cursor-pointer"><input type="checkbox" data-hc="${i}" ${st.hidden[plainHeads[i]] ? "" : "checked"} class="size-3.5 accent-[#2b4bf2]"/><span class="truncate">${esc(plainHeads[i])}</span></label>`).join("") + `<div class="mt-1 border-t border-border pt-1"><button data-hreset class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 text-accent">Show all columns</button></div>`; const pop = qsMenu(anchor, html); pop.querySelectorAll("[data-hc]").forEach((cb) => cb.onchange = () => { const i = +cb.dataset.hc; if (cb.checked) delete st.hidden[plainHeads[i]]; else st.hidden[plainHeads[i]] = true; applyHide(); }); pop.querySelector("[data-hreset]").onclick = () => { st.hidden = {}; applyHide(); pop.remove(); }; };
  const vk = "aether.views." + key; const getSv = () => store.get(vk, []);
  const openSv = (anchor) => { const list = getSv(); const html = `<button data-svnew class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 text-accent">${ph("plus", "text-[14px]")}Save current view</button>` + (list.length ? `<div class="mt-1 border-t border-border pt-1 text-[11px] uppercase tracking-wide text-muted font-semibold px-2 py-1">Saved views</div>` + list.map((s, si) => `<div class="flex items-center gap-1 px-2 py-1.5 rounded-lg hover:bg-surface2"><button data-svapply="${si}" class="flex-1 text-left truncate">${esc(s.name)}</button><button data-svdel="${si}" class="text-muted hover:text-crit grid place-items-center size-6">${ph("trash", "text-[13px]")}</button></div>`).join("") : `<div class="px-2 py-2 text-[12px] text-muted">No saved views yet.</div>`); const pop = qsMenu(anchor, html); pop.querySelector("[data-svnew]").onclick = async () => { pop.remove(); const name = await askText({ title: "Save this view", label: "View name", placeholder: "e.g. Public hosts in AWS", verb: "Save view", icon: "bookmark-simple", hint: "Keeps the current search, sort, column filters and hidden columns." }); if (!name) return; const l = getSv(); l.unshift({ name, q: st.q, sort: st.sort, hidden: st.hidden, colFilters: st.colFilters }); store.set(vk, l.slice(0, 20)); pop.remove(); toast("View saved — reapply it from Saved views"); }; pop.querySelectorAll("[data-svapply]").forEach((b) => b.onclick = () => { const s = getSv()[+b.dataset.svapply]; st.q = s.q || ""; st.sort = s.sort || null; st.hidden = s.hidden || {}; st.colFilters = s.colFilters || {}; st.page = 1; $("#q-q", v).value = st.q; $("#q-clear", v).classList.toggle("hidden", !st.q); paintHead(); applyHide(); updateChip(); load(); pop.remove(); }); pop.querySelectorAll("[data-svdel]").forEach((b) => b.onclick = () => { const l = getSv(); l.splice(+b.dataset.svdel, 1); store.set(vk, l); pop.remove(); openSv(anchor); }); };
  const load = async () => {
    const bodyEl = $("#q-body", v); if (!bodyEl) return;
    bodyEl.innerHTML = `<tr><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-muted text-[13px]"><span class="animate-pulse">Loading…</span></td></tr>`;
    let built, dispTotal, serverPaged;
    const mk = (r) => { const html = rowHtml(r); const km = /data-qrow="([^"]*)"/.exec(html); const qm = /data-qkind="([^"]*)"/.exec(html); return { html, cells: qsCells(html), fv: qsFilterVals(html), svals: qsSortVals(html), key: km ? km[1] : "", kind: qm ? qm[1] : "ip", rid: "x" + (++seq) }; };
    try {
      if (fetch_.client) { let all = ((await fetch_(st)) || {}).all || []; const t = (st.q || "").trim().toLowerCase(); if (t) all = all.filter((r) => String(r._s || "").toLowerCase().includes(t)); built = all.map(mk); serverPaged = false; }
      else {
        // a server-paged table filters on the server: each mapped column's picked values travel as one "a|b" parameter
        st.serverFilters = Object.fromEntries(Object.entries(st.colFilters || {}).filter(([ci, vals]) => vals && vals.length && (fetch_.colParams || {})[plainHeads[+ci]])
          .map(([ci, vals]) => [fetch_.colParams[plainHeads[+ci]], vals.join("|")]));
        const d0 = await fetch_(st); built = (d0.rows || []).map(mk); dispTotal = d0.total != null ? d0.total : built.length; serverPaged = true; }
    } catch (e) { if (bodyEl.isConnected) bodyEl.innerHTML = `<tr><td colspan="${heads.length + 2}" class="px-5 py-10 text-center text-crit text-[13px]">${esc(e.message)}</td></tr>`; return; }
    if (!bodyEl.isConnected || bodyEl.closest("#view") !== v.closest("#view")) return;   // stale-render guard: navigation replaced the view
    // native per-column value filters (multi-select) — applied before sort + pagination so counts stay correct
    const cf = Object.entries(st.colFilters || {}).filter(([, vals]) => vals && vals.length);
    // A server-paged table has only the current page in `built`; filtering it client-side and then paginating it
    // locally collapsed the result to one page and showed the wrong total. Those endpoints do their own filtering.
    if (cf.length && !serverPaged) { built = built.filter((b) => cf.every(([i, vals]) => qsVals(b.fv && b.fv[+i] != null ? b.fv[+i] : cellText(b, +i)).some((x) => vals.includes(x)))); }
    if (st.sort) { const { i, dir } = st.sort; const sv = (b) => { const x = (b.svals && b.svals[i] != null) ? b.svals[i] : b.cells[i]; return x == null ? "" : x; }; built.sort((a, b) => qsCmp(sv(a), sv(b)) * dir); }
    allBuilt = built; tableServerPaged = serverPaged; dispTotal = serverPaged ? dispTotal : built.length;
    const size = st.size, pages = Math.max(1, Math.ceil(dispTotal / size)); st.page = Math.min(Math.max(1, st.page), pages);
    const view = serverPaged ? built : built.slice((st.page - 1) * size, st.page * size);
    bodyEl.innerHTML = view.length ? view.map((b) => b.html.replace(/^(<tr[^>]*>)/, `$1<td class="pl-4 pr-1 py-3 align-middle w-9"><input type="checkbox" data-rid="${b.rid}" class="size-4 accent-[#2b4bf2]"/></td>`)).join("")
      : emptyRow(heads.length + 2, st.q ? "Nothing matches that filter." : emptyMsg, ["Run a scan", "#dashboard"]);
    const from = dispTotal ? (st.page - 1) * size + 1 : 0, to = Math.min(dispTotal, st.page * size);
    $("#q-foot", v).innerHTML = `<span class="tnum inline-flex items-center gap-1.5">${fmt(from)} – ${fmt(to)} of ${fmt(dispTotal)} ${ph("info", "text-[13px]")}</span>
      <span class="inline-flex items-center gap-1"><button data-pg="-1" ${st.page <= 1 ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-30">${ph("caret-left", "text-[13px]")}</button>
      <span class="size-7 grid place-items-center rounded-full bg-[#dce3f0] text-[#1f2a44] text-[12px] tnum font-medium">${st.page}</span><span class="tnum px-1.5">of ${plural(pages, "page")}</span>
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
  const scanSelectedNow = () => scanIpsNow(selBuilt().map((b) => b.key));
  bulk.querySelector("[data-bwf]").onclick = (e) => { e.stopPropagation(); const anchor = e.currentTarget; const target = (selBuilt()[0] || {}).key || ""; const pop = qsMenu(anchor, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join("")); pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => { pop.remove(); if (b.dataset.bw === "Scan now") scanSelectedNow(); else if (b.dataset.bw === "Set owner & LOB") setOwnerLobFor(selBuilt().map((x) => x.key)); else runWorkflow(b.dataset.bw, target); }); };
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
    const statLink = (n, l, go, cap) => `<button data-ovgo="${go}" class="text-right group shrink-0"><div class="text-[26px] leading-none font-semibold tnum text-[#17181c]">${fmt(n)}</div><div class="text-[14px] text-[#6b7280] mt-1.5 inline-flex items-center group-hover:text-accent transition-colors">${l}${chev}</div>${cap ? `<div class="text-[11.5px] text-muted mt-0.5">${cap}</div>` : ""}</button>`;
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
        <span class="eyebrow">Source</span>
        <button data-ev="active" class="inline-flex items-center gap-1.5 text-good hover:underline" title="Open the services we proved with an active scan">${ph("check-circle", "text-[14px]")} Active · measured by our scans · ${evNum((ev.ports || {}).active, "services")} · ${evNum((ev.vulns || {}).active, "findings")}</button>
        <button data-ev="passive" class="inline-flex items-center gap-1.5 text-info hover:underline" title="Open the services only a third-party database claims">${ph("binoculars", "text-[14px]")} Passive · claimed by a database, not confirmed by us · ${evNum((ev.ports || {}).passive, "services")} · ${evNum((ev.vulns || {}).passive, "findings")}</button>
        <span class="ml-auto text-muted">${ph("hard-drives", "text-[13px]")} ${plural((ev.hosts || {}).active || 0, "host")} proved live · ${plural((ev.hosts || {}).passive || 0, "host")} known only from databases</span></div>`;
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
              ${statLink(ov.hosts_up, "Total Assets", "assets", "measured by scans")}
              ${statLink(nIds, "Total Identities", "identities", "claimed, not verified")}
              ${statLink(nAdm, "Privileged Identities", "identities", "claimed, not verified")}
            </div></div></div></div>
      ${evStrip}
      <div class="flex items-center justify-between mt-7"><div class="text-[20px] font-semibold text-[#17181c]">Priority Actions</div><a href="#dashboards" class="r7btn">View Dashboards</a></div>
      <div class="grid md:grid-cols-2 xl:grid-cols-4 gap-6">
        ${prioCard("shield-warning", (ov.vulns || {}).kev || 0, "Known-exploited vulnerabilities", "Confirmed by an active scan — CISA KEV findings on your surface, remediate these first", "#vulns?kev=1")}
        ${prioCard("plugs-connected", ov.risky_ports || 0, "High-risk services exposed", "Confirmed open services with a high risk score — review and restrict", "#qservices")}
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
        <div class="flex items-center gap-3 text-[14px] text-[#3c4048]">Need assistance?<a href="#settings" class="r7btn !rounded-[14px]">Open platform settings</a></div></div></div>`;
    v.querySelectorAll("[data-ovgo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.ovgo; });
    v.querySelectorAll("[data-aigo]").forEach((b) => b.onclick = () => { location.hash = b.dataset.aigo; });
    $("#ov-query", v).onclick = () => { location.hash = "qips"; };
    v.querySelectorAll("[data-ev]").forEach((b) => b.onclick = () => { location.hash = `#ports?evidence=${b.dataset.ev}`; });
    $("#ov-info", v).onclick = () => toast("How these numbers are counted", false, "Total assets are hosts an active scan proved live. Identities are e-mail addresses found by reconnaissance or imported breach data — claimed, not verified. Active counts were measured by our own engines; passive counts are what third-party databases report and are not confirmed.");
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
        <td class="px-2 py-3 text-fg2 whitespace-nowrap text-[12px] capitalize">${esc((r.job && r.job.mode) || r.kind || "full")}</td>
        <td class="px-2 py-3 whitespace-nowrap">${pill(LST[r.lastSt] || LST.never)}<span class="block text-[11px] text-muted mt-1">${r.last_scan_at ? rel(r.last_scan_at) : "—"}</span></td>
        <td class="px-2 py-3">${cadSel}</td>
        <td class="px-2 py-3">${nodeSel(r)}</td>
        <td class="pl-2 pr-5 py-3 text-right whitespace-nowrap">
          <button data-sc-run="${r.id}" class="inline-flex items-center gap-1 h-8 px-3 rounded-lg bg-accent text-white text-[12px] font-medium hover:bg-accent/90 transition-colors">${ph("play", "text-[12px]")}Run now</button>
          ${r.job ? `<button data-sc-cancel="${r.job.job_id}" class="ml-1.5 inline-flex items-center h-8 px-2.5 rounded-lg border border-crit/30 text-crit text-[12px] font-medium hover:bg-crit/10 transition-colors">Cancel</button>` : ""}
          <a href="#assets?target=${r.id}" class="inline-flex items-center h-8 px-2.5 rounded-lg border border-border text-[12px] text-fg2 hover:border-borderStrong transition-colors ml-1.5">Assets</a>
          ${isAdmin_ ? `<button data-sc-del="${r.id}" class="ml-1.5 inline-grid place-items-center size-8 align-middle rounded-lg border border-border text-muted hover:text-crit hover:border-crit/40 transition-colors" title="Delete this seed and its scan configuration">${ph("trash", "text-[14px]")}</button>` : ""}
          ${r.job ? `<a href="#scan?job=${r.job.job_id}" class="inline-flex items-center gap-1 h-8 px-2.5 rounded-lg border border-accent/30 text-[12px] text-accent hover:bg-accent/10 transition-colors ml-1.5" title="Live progress of this scan">${ph("pulse", "text-[12px]")}Progress</a>` : ""}
          ${r.job ? `<a href="#artifacts?job=${r.job.job_id}" class="inline-flex items-center gap-1 h-8 px-2.5 rounded-lg border border-border text-[12px] text-fg2 hover:border-borderStrong transition-colors ml-1.5" title="Commands this scan ran">${ph("scroll", "text-[12px]")}Artifacts</a>` : ""}</td></tr>`;
    };
    const remoteOnly_ = (typeof AUTH !== "undefined") && AUTH.user && AUTH.user.scan_mode === "remote";
    const isAdmin_ = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    /* the scanner every scan of this seed runs on: pinned here, or the default ("this server" on a console with
       tools, the default / least-busy scanner on a remote-only console) */
    const nodeSel = (r) => `<select data-sc-node="${r.id}" class="h-8 max-w-[170px] rounded-lg border border-border bg-white px-2 text-[12px] text-fg2 outline-none focus:border-borderStrong cursor-pointer" title="Where this seed is scanned">
      <option value="">${remoteOnly_ ? "Default scanner" : "This server"}</option>${(state.nodes || []).map((n) => `<option value="${n.id}" ${String(n.id) === String(r.scanner_id || "") ? "selected" : ""}>${esc(n.name)}${n.online ? "" : " (offline)"}</option>`).join("")}</select>`;
    const TRIG = { "manual": "Manual", "seed-added": "Seed added", "schedule": "Scheduled", "daily-delta": "Scheduled", "weekly-full": "Scheduled", "api": "API" };
    const kpi = (rows, n, label, tone, icon, tab) => `<button data-sc-tab="${tab}" class="card card-hover p-4 text-left block"><div class="flex items-center justify-between"><span class="text-[12px] text-muted">${label}</span>${ph(icon, "text-[16px] " + (tone || "text-muted"))}</div><div class="text-[26px] font-semibold tnum mt-1.5 ${tone || ""}">${fmt(n)}</div></button>`;
    v.innerHTML = `<div class="space-y-4 anim">
      <div id="dash-scan"></div>
      <div id="sc-kpis" class="grid grid-cols-2 xl:grid-cols-4 gap-3"></div>
      <div class="card overflow-hidden">
        <div class="px-4 pt-3.5 flex flex-wrap items-center gap-2 border-b border-border">
          <div class="flex items-center gap-1 flex-wrap pb-3" id="sc-tabs"></div>
          <div class="ml-auto flex items-center gap-2 pb-3">
            <label class="inline-flex items-center gap-2 h-8 px-2.5 rounded-lg border border-border bg-white text-[12.5px] text-fg2 cursor-pointer select-none" title="The full scan always runs. Turn this on to also run the deep vulnerability scan (Nessus / OpenVAS) with it.">
              <input id="sc-deep" type="checkbox" class="size-4 accent-[#2b4bf2]" ${state.deepScan ? "checked" : ""}/>Include deep scan</label>
            <select id="sc-node" title="Run the selected scan on this server or on a remote scanner" class="h-8 max-w-[190px] rounded-lg border border-border bg-white px-2 text-[12.5px] text-fg2 outline-none focus:border-borderStrong"></select>
            <button id="sc-run-all" class="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-lg bg-accent text-white text-[12.5px] font-medium hover:bg-accent/90 transition-colors">${ph("crosshair", "text-[13px]")}Scan all seeds</button></div></div>
        <div class="overflow-x-auto"><table class="text-[12.5px] min-w-[1080px] w-full"><thead><tr class="border-b border-border text-left text-muted">
          <th class="pl-5 pr-2 py-2.5 font-medium">Task / seed</th><th class="px-2 py-2.5 font-medium">State</th><th class="px-2 py-2.5 font-medium">Mode</th><th class="px-2 py-2.5 font-medium">Last scan</th><th class="px-2 py-2.5 font-medium">Repeat</th><th class="px-2 py-2.5 font-medium">Scanner</th><th class="pl-2 pr-5 py-2.5 font-medium text-right">Actions</th></tr></thead>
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
      $("#sc-rows", v).innerHTML = list.length ? list.map(rowHtml).join("") : emptyRow(7, state.scTab === "all" ? "No seeds yet — add one from External Attack Surface → Seeds." : `Nothing in ${state.scTab}.`, state.scTab === "all" ? ["Add seeds", "#attacksurface?tab=seeds"] : null);
      const paintNodes = () => {
        const sel = $("#sc-node", v); if (!sel) return;
        const cur = String(state.scanNode || "");
        const remoteOnly = (typeof AUTH !== "undefined") && AUTH.user && AUTH.user.scan_mode === "remote";
        sel.innerHTML = `<option value="">${remoteOnly ? "Default scanner" : "This server"}</option>` + (state.nodes || []).map((n) => `<option value="${n.id}" ${String(n.id) === cur ? "selected" : ""}>${esc(n.name)}${n.online ? "" : " (offline)"}</option>`).join("");
        sel.value = (state.nodes || []).some((n) => String(n.id) === cur) ? cur : "";
        if (state.scanNode !== sel.value) { state.scanNode = sel.value; store.set("aether.scanNode", sel.value); }
      };
      paintNodes();
      const runs = (s.runs || []).slice(0, 12);
      $("#sc-hist", v).innerHTML = runs.length ? runs.map((r) => {
        const dur = r.started_at ? fmtDur(Math.round(((r.finished_at ? new Date(r.finished_at) : new Date()) - new Date(r.started_at)) / 1000)) : "—";
        const st = (r.status || "").toLowerCase();
        return `<tr class="border-b border-border/50 last:border-0"><td class="pl-5 pr-2 py-2.5 font-mono text-[11.5px]"><span class="block truncate max-w-[220px]" title="${esc(r.scope || '')}">${esc(r.scope || "—")}</span></td><td class="px-2 py-2.5 text-fg2 capitalize">${esc(r.kind || "full")}</td><td class="px-2 py-2.5 text-muted whitespace-nowrap">${esc(TRIG[r.trigger] || r.trigger || "—")}</td><td class="px-2 py-2.5 text-muted whitespace-nowrap">${r.started_at ? rel(r.started_at) : "—"}</td><td class="px-2 py-2.5 text-fg2 tnum whitespace-nowrap">${dur}</td><td class="px-2 py-2.5">${pill(st === "ok" ? LST.ok : st === "error" ? LST.error : st === "cancelled" ? LST.cancelled : ["Running", "#2f6bed", "#e7ecfe"])}</td><td class="pl-2 pr-5 py-2.5 text-muted whitespace-nowrap tnum">${fmt(r.ips_up || 0)} up · ${plural(r.ports_found || 0, "port")} · ${plural(r.vulns_found || 0, "vuln")}${r.changes ? ` · <span class="text-accent">${fmt(r.changes)} Δ</span>` : ""}${/DEGRADED/.test(r.message || "") ? `<a href="#scan?scan=${r.id}" class="ml-2 inline-flex items-center gap-1 rounded px-1.5 py-px text-[11px] font-medium" style="color:#9a6200;background:#fff3dc" title="${esc(String(r.message || "").replace(/^.*?DEGRADED:\s*/, "").split(" · ")[0])}">${ph("warning", "text-[11px]")}Incomplete</a>` : String(r.message || "").split(" · ").length > 1 ? `<a href="#scan?scan=${r.id}" class="ml-2 inline-flex items-center gap-1 text-muted hover:text-accent" title="${esc(String(r.message || "").split(" · ").slice(1).join("\n"))}">${ph("note", "text-[11px]")}${String(r.message).split(" · ").length - 1} note${String(r.message).split(" · ").length === 2 ? "" : "s"}</a>` : ""}<a href="#scan?scan=${r.id}" class="ml-2 inline-flex items-center gap-1 text-accent hover:underline">${ph("pulse", "text-[11px]")}Details</a><a href="#artifacts?scan=${r.id}" class="ml-2 inline-flex items-center gap-1 text-accent hover:underline">${ph("scroll", "text-[11px]")}Artifacts</a></td></tr>`;
      }).join("") : emptyRow(7, "No scans have run yet.");
      renderJobs($("#dash-scan"), (s.jobs || []).filter((j) => j.running));
      v.querySelectorAll("[data-sc-tab]").forEach((b) => b.onclick = () => { state.scTab = b.dataset.scTab; paint(); });
      v.querySelectorAll("[data-sc-run]").forEach((b) => b.onclick = () => startScan(+b.dataset.scRun));
      v.querySelectorAll("[data-sc-cancel]").forEach((b) => b.onclick = async () => { b.disabled = true; try { const r = await api(`/scan/${b.dataset.scCancel}/cancel`, { method: "POST" }); toast(r.message || "Cancellation requested"); load(); } catch (e) { toast(e.message, true); b.disabled = false; } });
      v.querySelectorAll("[data-sc-node]").forEach((sel) => sel.onchange = async () => {
        try { await api(`/targets/${sel.dataset.scNode}`, { method: "PUT", body: { scanner_id: sel.value ? +sel.value : null } }); toast(sel.value ? `Scans of this seed now run on ${sel.options[sel.selectedIndex].text}` : "This seed uses the default scanner again"); load(); }
        catch (e) { toast(e.message, true); load(); } });
      v.querySelectorAll("[data-sc-del]").forEach((b) => b.onclick = async () => {
        const r = (SQ.targets || []).find((x) => String(x.id) === b.dataset.scDel) || {};
        if (!(await askConfirm({ title: `Delete “${r.label || r.value || "this seed"}”?`, icon: "trash", danger: true, verb: "Delete seed",
          body: "The seed, its schedule and the scan results that belong only to it are removed. A scan of it that is running now is stopped first." }))) return;
        b.disabled = true;
        try { const res = await api(`/targets/${b.dataset.scDel}`, { method: "DELETE" }); toast(`Seed deleted${res.stopped_scans ? ` · ${plural(res.stopped_scans, "running scan")} stopped` : ""}`); load(); }
        catch (e) { toast(e.message, true); b.disabled = false; } });
      v.querySelectorAll("[data-sc-cad]").forEach((sel) => sel.onchange = async () => { try { await api(`/targets/${sel.dataset.scCad}`, { method: "PUT", body: { schedule_minutes: +sel.value, enabled: 1 } }); const lbl = sel.options[sel.selectedIndex]?.text || ""; toast(+sel.value ? `Recurring scan set — ${lbl.toLowerCase()}` : "Recurring scan turned off — this seed now scans only on demand"); load(); } catch (e) { toast(`Could not change the schedule: ${e.message}`, true); load(); } });
    };
    const load = async () => {
      const needNodes = !state.nodes.length || Date.now() - (state._nodesAt || 0) > 60000;
      const [o2, s2, n2] = await Promise.all([api("/overview").catch(() => null), api("/scan/status").catch(() => null),
        needNodes ? api("/nodes").catch(() => null) : Promise.resolve(null)]);
      if (!document.getElementById("sc-rows")) return;
      if (o2 && o2.scan_queue) SQ = o2.scan_queue;
      if (n2) { state.nodes = n2.rows || []; state._nodesAt = Date.now(); }
      if (s2) { state.scan = s2; s = s2; }
      paint();
    };
    $("#sc-deep", v).onchange = (e) => { state.deepScan = e.target.checked; store.set("aether.deepScan", state.deepScan); };
    $("#sc-node", v).onchange = (e) => { state.scanNode = e.target.value; store.set("aether.scanNode", state.scanNode); };
    $("#sc-run-all", v).onclick = () => startScan(null);
    await load();
    if (state._scTimer) clearInterval(state._scTimer);
    state._scTimer = setInterval(() => {
      if (state.route !== "dashboard" || !document.getElementById("sc-rows")) { clearInterval(state._scTimer); state._scTimer = null; return; }
      // a repaint replaces the rows — never pull a Repeat dropdown out from under the reader while it is open
      const fa = document.activeElement; if (fa && fa.tagName === "SELECT" && v.contains(fa)) return;
      if (typeof window.uiSelectIsOpen === "function" && window.uiSelectIsOpen()) return;
      load();
    }, 2500);
  },

  /* Scan Artifacts — the command ledger for one run: argv, exit status, duration, output tail. This is the
     "why do you say that port is open" evidence trail, alongside the live feed in Scan Console. */
  async artifacts(v) {
    /* Scan Artifacts: every external command a run executed, laid out as the pipeline ran it. One compact row per
       command with what it produced (parsed from its output); a click opens the command, each argument explained,
       the targets it was handed on stdin and its stdout / stderr. nmap verification rows say which of their ports the
       discovery sweep found and which were added (major ports, passive claims, ports known from earlier scans). */
    const routeKey = state.routeQuery.job ? `job:${state.routeQuery.job}` : state.routeQuery.scan ? `scan:${state.routeQuery.scan}` : "";
    state.artKey = routeKey || state.artKey || "";
    state.artQ = state.artQ || ""; state.artStage = state.artStage || ""; state.artStatus = state.artStatus || "";
    state.artView = state.artView || "table"; state.artHost = state.artHost || "";
    const isAdmin = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const DOC = (window.TOOLDOC || { tools: {}, parse: () => ({ exe: "", what: "", items: [] }) });
    let timer = null;
    const cache = { rows: [], runs: [], sel: null, open: new Set(), liveJob: false, tab: {} };
    v.innerHTML = `<div class="space-y-3"><div class="card h-12 animate-pulse bg-surface2/60"></div><div class="card h-[420px] animate-pulse bg-surface2/60"></div></div>`;

    const bad = (r) => r.timed_out || r.cancelled || (r.exit_code !== null && r.exit_code !== undefined && r.exit_code !== 0);
    /* why a command failed, in plain words, with what to do about it: [reason, hint] — read from the tool's own exit
       code and the tail of what it printed. Empty for a command that succeeded. */
    const CURL_RC = { 6: ["the host name could not be resolved", "Check DNS on the scanner."], 7: ["the target refused the connection", "The port is closed or a firewall rejects the scanner."],
      28: ["the target did not answer in time", "The port is filtered or very slow. If every web check times out, a proxy or firewall may be holding the connection."],
      35: ["the TLS handshake failed", "The service may not speak TLS on this port, or an intercepting proxy broke the handshake."], 52: ["the server closed the connection without a reply", "Often a proxy or a non-HTTP service on a web port."],
      56: ["the connection broke while reading the reply", "A reset from the target or a proxy."], 60: ["the certificate could not be verified", "A TLS-inspecting proxy (e.g. Zscaler) is in the path — add its root certificate in easm/certs."] };
    const failWhy = (r) => {
      if (!bad(r)) return null;
      const t = String(r.tool || "").toLowerCase(), out = String(r.output || "").toLowerCase(), rc = r.exit_code;
      if (r.cancelled) return ["stopped because the scan was cancelled", ""];
      if (r.timed_out || rc === -9 || rc === 137) return ["ran past its time limit and was stopped", "What it found before the limit is kept. Raise this tool's limit under Connectors, or narrow its work in Scan Policies."];
      if (t === "curl" && CURL_RC[rc]) return CURL_RC[rc];
      if (/command not found|no such file or directory|executable file not found/.test(out)) return ["the tool is not installed on this scanner", "Rebuild or update the scanner image."];
      if (/certificate verify failed|self[- ]signed certificate|unable to get local issuer|certificate_verify_failed/.test(out)) return CURL_RC[60];
      if (/could not resolve|name or service not known|failed to resolve|nxdomain/.test(out)) return CURL_RC[6];
      if (/connection refused|errno=111|econnrefused/.test(out)) return CURL_RC[7];
      if (/timed out|timeout|etimedout/.test(out)) return CURL_RC[28];
      if (/handshake failure|wrong version number|ssl routines|no peer certificate/.test(out)) return CURL_RC[35];
      if (/permission denied|operation not permitted|requires root|you requested a scan type which requires root/.test(out)) return ["the scanner lacks a permission it needs", "Raw-socket tools (masscan, nmap -sS / -O) need root or the NET_RAW capability."];
      if (/403|forbidden|blocked|proxy/.test(out)) return ["blocked by the network or a proxy", "The scanner's network refused this connection."];
      if (t === "openssl" && rc === 1) return ["no TLS service answered", "Nothing on this port completed a TLS handshake."];
      return [`exited with code ${rc}`, "Open the command to read its output."];
    };
    const stateOf = (r) => r.cancelled ? ["cancelled", "#6b7280", "#eef0f3"] : r.timed_out ? ["timed out", "#9a6200", "#fff3dc"]
      : bad(r) ? [`exit ${r.exit_code}`, "#b3261e", "#fbe9e1"] : r.exit_code === null || r.exit_code === undefined ? ["running", "#1e50c9", "#eef3fb"] : ["ok", "#1e7f4f", "#dcefe4"];
    const pill = (r) => { const [t, c, b] = stateOf(r); return `<span class="inline-flex items-center rounded px-1.5 py-px text-[10.5px] font-medium shrink-0" style="color:${c};background:${b}">${t}</span>`; };
    const secs = (ms) => { const s = (ms || 0) / 1000; return s < 1 ? `${Math.round(ms || 0)} ms` : s < 60 ? `${s.toFixed(1)} s` : fmtDur(Math.round(s)); };
    /* when a command started and ended (created_at is written when it ends) */
    const endOf = (r) => { const t = Date.parse(r.created_at || r.at || ""); return isNaN(t) ? null : t; };
    const startOf = (r) => { const e = endOf(r); return e === null ? null : e - (r.duration_ms || 0); };
    /* a TLS / web answer that came from the scanner's own TLS-inspecting proxy (Zscaler …), not from the target */
    const PROXY_RX = /zscaler|netskope|forcepoint|websense|blue ?coat|palo ?alto networks|fortigate|cisco umbrella|skyhigh/i;
    const proxied = (r) => ["tlsx", "sslscan", "testssl", "testssl.sh", "httpx", "nuclei"].includes(String(r.tool || "").toLowerCase()) && PROXY_RX.test(String(r.output || ""));
    const hostOf = (r) => { const t = String(r.ip || "") || ""; if (t) return t.split("/")[0];
      const m = /(\d{1,3}(?:\.\d{1,3}){3})/.exec(String(r.command || "")); return m ? m[1] : ""; };
    /* stored output = optional "stdin (n lines):" block, then "stdout:" and "stderr:" blocks */
    const sections = (text) => {
      const out = []; const re = /^(stdin \([^)]*\)|stdout|stderr):$/gm; let m, last = null, lastIdx = 0;
      const t = String(text || "");
      while ((m = re.exec(t))) { if (last) out.push([last, t.slice(lastIdx, m.index).replace(/\n$/, "")]); last = m[1]; lastIdx = m.index + m[0].length + 1; }
      if (last) out.push([last, t.slice(lastIdx)]); else if (t.trim()) out.push(["stdout", t]);
      return out;
    };
    const stdout = (r) => (sections(r.output).find(([l]) => l === "stdout") || ["", ""])[1];

    /* the pipeline stage of a command, from the tool and its flags */
    const STAGES = [
      ["recon", "Passive & recon", "binoculars"], ["hosts", "Host discovery", "broadcast"], ["ports", "Port discovery", "radar"],
      ["verify", "Service verification", "crosshair"], ["udp", "UDP services", "wave-sine"], ["web", "Web & TLS", "globe"],
      ["vuln", "Vulnerability templates", "bug-beetle"], ["shots", "Screenshots", "camera"], ["deep", "Deep scan", "shield-check"], ["other", "Other", "terminal-window"],
    ];
    const stageOf = (r) => {
      const t = String(r.tool || "").toLowerCase(), c = " " + String(r.command || "") + " ";
      if (t === "nmap") return / -sn /.test(c) ? "hosts" : / -sU /.test(c) ? "udp" : "verify";
      if (t === "masscan" || t === "naabu") return "ports";
      if (t === "httpx" && / -ss /.test(c)) return "shots";
      if (["chromium", "chromium-browser", "chrome", "google-chrome", "gowitness"].includes(t)) return "shots";
      if (["httpx", "tlsx", "sslscan", "testssl", "testssl.sh", "nikto", "zap", "whatweb", "wafw00f", "cdncheck", "katana", "curl", "openssl", "hakrawler", "gospider", "xnlinkfinder", "sslyze"].includes(t)) return "web";
      if (t === "nuclei") return "vuln";
      if (["subfinder", "dnsx", "gau", "amass", "bbot", "recon-ng", "dig", "assetfinder", "findomain", "puredns", "whois", "host"].includes(t)) return "recon";
      if (["nessus", "openvas", "gvm"].includes(t)) return "deep";
      return "other";
    };
    const portsArg = (cmd) => { const m = / -p\s+([\d,\-]+)/.exec(" " + (cmd || "")); if (!m) return null;
      const out = new Set(); m[1].split(",").forEach((x) => { const [a, b] = x.split("-").map(Number); if (b && b - a < 70000) { if (b - a <= 2000) for (let i = a; i <= b; i++) out.add(i); else out.add(`${a}-${b}`); } else if (a) out.add(a); }); return out; };
    const targetOf = (r) => { const p = DOC.parse(r.command); return p.items.filter((x) => !x.flag).map((x) => x.value).pop() || r.ip || ""; };

    /* what a command produced, read from its captured output (the tail, so a long output may be counted short) */
    const discovered = {};   // ip -> Set(ports) masscan / naabu reported in this run
    const result = (r) => {
      const t = String(r.tool || "").toLowerCase(), out = stdout(r), st = stageOf(r);
      if (st === "hosts") { const n = (out.match(/<status state="up"/g) || []).length; return { text: `${plural(n, "live host")}`, n }; }
      if (st === "ports") {
        const hits = [...out.matchAll(/^open\s+(tcp|udp)\s+(\d+)\s+(\S+)/gm)].map((m) => [m[3], +m[2]])
          .concat([...out.matchAll(/^([\d.]+):(\d+)$/gm)].map((m) => [m[1], +m[2]]));
        const by = {}; hits.forEach(([ip, p]) => { (by[ip] = by[ip] || new Set()).add(p); (discovered[ip] = discovered[ip] || new Set()).add(p); });
        const ports = [...new Set(hits.map((h) => h[1]))].sort((a, b) => a - b);
        return { text: hits.length ? `${plural(ports.length, "open port")} on ${plural(Object.keys(by).length, "host")}: ${ports.slice(0, 12).join(", ")}${ports.length > 12 ? " …" : ""}` : "no open ports", n: hits.length };
      }
      if (st === "verify" || st === "udp") {
        const ports = [...out.matchAll(/<port protocol="(\w+)" portid="(\d+)"><state state="open"[^>]*\/?>(?:<service name="([^"]*)"(?:[^>]*?product="([^"]*)")?(?:[^>]*?version="([^"]*)")?)?/g)]
          .map((m) => `${m[2]}${m[3] ? " " + m[3] : ""}${m[4] ? " (" + m[4] + (m[5] ? " " + m[5] : "") + ")" : ""}`);
        const cves = new Set((out.match(/CVE-\d{4}-\d{4,7}/g) || []));
        const os = (/<osmatch name="([^"]+)"/.exec(out) || [])[1];
        return { text: ports.length ? `${plural(ports.length, "service")} confirmed: ${ports.slice(0, 5).join(", ")}${ports.length > 5 ? " …" : ""}${os ? ` · OS ${os}` : ""}${cves.size ? ` · ${plural(cves.size, "CVE")} (vulners)` : ""}` : "nothing open on the probed ports", n: ports.length };
      }
      const lines = out.split("\n").filter((l) => l.trim());
      if (t === "nuclei") { const sev = {}; lines.forEach((l) => { const m = /"severity":"(\w+)"/.exec(l); if (m) sev[m[1]] = (sev[m[1]] || 0) + 1; });
        const n = Object.values(sev).reduce((a, b) => a + b, 0); return { text: n ? `${plural(n, "finding")}: ${Object.entries(sev).map(([k, x]) => `${x} ${k}`).join(", ")}` : "no findings", n }; }
      if (t === "httpx") { const sc = lines.map((l) => (/"status_code":(\d+)/.exec(l) || [])[1]).filter(Boolean); return { text: sc.length ? `${plural(sc.length, "web service")} (${[...new Set(sc)].join(", ")})` : "no web service answered", n: sc.length }; }
      if (t === "nikto") { const n = (out.match(/"id":/g) || []).length; return { text: n ? plural(n, "nikto item") : "no issues reported", n }; }
      if (t === "zap") { const m = /Job spider found (\d+) URLs/i.exec(out); return { text: m ? `${plural(+m[1], "URL")} spidered · passive rules run (no active scan)` : "passive baseline run", n: m ? +m[1] : 0 }; }
      if (t === "katana") return { text: plural(lines.length, "URL") + " crawled", n: lines.length };
      if (t === "subfinder") return { text: plural(lines.length, "sub-domain"), n: lines.length };
      if (t === "dnsx") return { text: plural(lines.length, "name") + " resolved", n: lines.length };
      if (t === "tlsx") { const v = (/"tls_version":"([^"]+)"/.exec(out) || [])[1]; return { text: v ? `TLS ${v}` : lines.length ? "certificate read" : "no TLS answer", n: lines.length }; }
      if (t === "wafw00f") { const w = (/"firewall":\s*"([^"]+)"/.exec(out) || [])[1]; return { text: w && w !== "None" ? `WAF: ${w}` : "no WAF detected", n: 1 }; }
      if (t === "whatweb") { const pl = [...new Set([...out.matchAll(/"([A-Z][\w .-]{1,30})":\{/g)].map((m) => m[1]))].filter((x) => !/^(HTTPServer|Country|IP|Title|RedirectLocation|UncommonHeaders)$/.test(x)); return { text: pl.length ? pl.slice(0, 5).join(", ") : "no technology identified", n: pl.length }; }
      return { text: lines.length ? plural(lines.length, "line") + " of output" : "no output", n: lines.length };
    };
    /* nmap verification: which of its ports came from the discovery sweep */
    const feedNote = (r) => {
      if (stageOf(r) !== "verify") return "";
      const want = portsArg(r.command); const ip = targetOf(r);
      if (!want) return "";
      const disc = discovered[ip] || new Set();
      const fromDisc = [...want].filter((p) => disc.has(p));
      return `<span class="text-muted">probed ${plural(want.size, "port")}:</span> ${fromDisc.length ? `<b class="text-fg">${fromDisc.join(", ")}</b> from the discovery sweep` : "none from the discovery sweep"}${want.size - fromDisc.length ? ` + ${want.size - fromDisc.length} major / passive / previously-open ports` : ""}`;
    };

    const visible = () => cache.rows.filter((r) => (!state.artStage || stageOf(r) === state.artStage)
      && (!state.artHost || hostOf(r) === state.artHost)
      && (!state.artStatus || (state.artStatus === "bad" ? bad(r) : state.artStatus === "slow" ? !!r.timed_out : !bad(r)))
      && (!state.artQ || `${r.tool || ""} ${r.command || ""} ${r.output || ""} ${r.ip || ""}`.toLowerCase().includes(state.artQ.toLowerCase())));
    const keyOf = (r) => String(r.id ?? cache.rows.indexOf(r));

    const detail = (r) => {
      const p = DOC.parse(r.command);
      const secs_ = sections(r.output);
      const tab = cache.tab[keyOf(r)] || (secs_.find(([l]) => l === "stdout") ? "stdout" : (secs_[0] || [""])[0]);
      const body = (secs_.find(([l]) => l === tab) || ["", ""])[1];
      return `<div class="px-5 py-4 space-y-4">
        ${p.what ? `<div class="text-[11.5px] text-muted">${esc(p.what)}</div>` : ""}
        <div class="relative"><pre class="rounded-lg bg-[#0f141a] text-[#d7e2ee] pl-3 pr-20 py-2 text-[11.5px] leading-relaxed whitespace-pre-wrap break-all m-0 max-h-[132px] overflow-auto"><span class="text-[#7dd3fc]">$</span> ${esc(r.command || "")}</pre>
          <button type="button" data-copy-cmd="${keyOf(r)}" class="absolute top-1.5 right-1.5 h-6 px-2 rounded bg-white/10 text-[#d7e2ee] text-[11px] hover:bg-white/20">Copy</button></div>
        ${p.items.length ? `<details><summary class="cursor-pointer text-[11.5px] font-medium text-fg2">Arguments explained (${p.items.length})</summary>
          <table data-native-filters="1" class="w-full mt-1"><tbody>${p.items.map((x) => `<tr class="border-b border-border/40 last:border-0 align-top"><td class="py-1 pr-3 font-mono text-[11px] whitespace-nowrap ${x.flag ? "text-[#1e50c9]" : "text-muted"}">${x.flag ? esc(x.flag) : "target"}</td><td class="py-1 pr-3 font-mono text-[11px] break-all">${x.value != null ? esc(x.value) : ""}</td><td class="py-1 text-[11px] text-fg2">${esc(x.meaning === "target" ? "What the tool runs against" : x.meaning || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}
        <div>
          <div class="flex items-center gap-1 mb-1">${secs_.map(([l]) => `<button type="button" data-otab="${keyOf(r)}" data-t="${esc(l)}" class="h-6 px-2 rounded text-[11px] font-mono ${l === tab ? "bg-[#0f141a] text-white" : "text-fg2 hover:bg-surface2"}">${esc(l.replace(/ \(.*/, ""))}${l.startsWith("stdin") ? ` <span class="opacity-60">${esc((/\((.*)\)/.exec(l) || [])[1] || "")}</span>` : ""}</button>`).join("")}
            <span class="ml-auto text-[10.5px] text-muted">${r.bytes_out ? fmt(r.bytes_out) + " bytes" : ""}${r.truncated ? " · tail only" : ""}</span>
            <button type="button" data-copy-out="${keyOf(r)}" class="text-[11px] text-[#1e50c9] hover:underline">Copy</button>
            ${isAdmin && r.id ? `<button type="button" data-del="${r.id}" class="text-[11px] text-crit hover:underline ml-2">Delete</button>` : ""}</div>
          ${secs_.length ? `<pre class="rounded-lg ${tab === "stderr" ? "bg-[#1c1214] text-[#f3c7c7]" : "bg-[#0f141a] text-[#d7e2ee]"} px-3 py-2 text-[11px] leading-relaxed whitespace-pre-wrap break-words max-h-[60vh] overflow-auto m-0">${esc(body.trim() || "(empty)")}</pre>`
            : `<div class="rounded-lg border border-dashed border-border px-3 py-3 text-[11.5px] text-muted">The command printed nothing.</div>`}
        </div></div>`;
    };

    const tableHtml = () => {
      for (const k in discovered) delete discovered[k];
      cache.rows.filter((r) => stageOf(r) === "ports").forEach(result);   // discovery first: verify rows read it
      const shown = visible();
      if (!shown.length) return `<tbody><tr><td colspan="5" class="px-4 py-10 text-center text-[12.5px] text-muted">${cache.rows.length ? "No command matches these filters." : cache.sel ? "This run recorded no commands. Passive-only runs call APIs, not tools." : "No run has recorded commands yet. Start a scan and its commands appear here live."}</td></tr></tbody>`;
      const order = Object.fromEntries(STAGES.map(([k], i) => [k, i]));
      const groups = {};
      shown.forEach((r) => (groups[stageOf(r)] = groups[stageOf(r)] || []).push(r));
      return Object.keys(groups).sort((a, b) => order[a] - order[b]).map((g) => {
        const [, label, icon] = STAGES.find(([k]) => k === g);
        const rows = groups[g].sort((a, b) => String(a.created_at || "").localeCompare(String(b.created_at || "")));
        const ms = rows.reduce((a, r) => a + (r.duration_ms || 0), 0), nb = rows.filter(bad).length;
        return `<tbody><tr><td colspan="5" class="pl-4 pr-4 pt-3.5 pb-1.5 border-t border-border/60"><span class="inline-flex items-center gap-2 text-[12px] font-semibold text-fg">${ph(icon, "text-[14px] text-[#2f6bed]")}${label}
            <span class="font-normal text-muted text-[11.5px]">${plural(rows.length, "command")} · ${secs(ms)}${nb ? ` · <span class="text-crit">${nb} failed</span>` : ""}</span></span></td></tr>
          ${rows.map((r) => { const k = keyOf(r), on = cache.drawer === k, res = result(r), fn = feedNote(r);
            return `<tr data-row="${k}" class="cursor-pointer transition-colors ${on ? "bg-[#f3f7fe]" : "hover:bg-[#f7f9fc]"}">
              <td class="pl-4 pr-2 py-2.5 w-[150px]"><span class="inline-flex items-center gap-2">${engIcon(r.tool, "15px")}<span class="text-[12.5px] font-semibold">${esc(r.tool || "tool")}</span></span></td>
              <td class="px-2 py-2.5 font-mono text-[11.5px] text-fg2 max-w-[200px] overflow-hidden"><span class="block truncate" title="${esc(targetOf(r))}">${esc(targetOf(r))}</span></td>
              <td class="px-2 py-2.5 text-[12px] min-w-0 overflow-hidden">${failWhy(r) ? `<span class="block truncate text-crit font-medium" title="${esc(failWhy(r)[1])}">${ph("warning-circle", "text-[12px] mr-1")}${esc(failWhy(r)[0])}</span>` : ""}<span class="block truncate ${failWhy(r) ? "text-[11px] text-muted" : res.n ? "text-fg" : "text-muted"}" title="${esc(res.text)}">${proxied(r) ? `<span class="inline-flex items-center rounded px-1.5 py-px mr-1.5 text-[10.5px] font-medium" style="color:#9a6200;background:#fff3dc" title="The answer came from the scanner's own TLS-inspecting proxy, not from the target">proxy</span>` : ""}${esc(res.text)}</span>${fn ? `<span class="block truncate text-[11px] mt-0.5">${fn}</span>` : ""}</td>
              <td class="px-2 py-2.5 text-[11.5px] text-muted tnum whitespace-nowrap text-right">${secs(r.duration_ms)}</td>
              <td class="pl-2 pr-4 py-2.5 text-right whitespace-nowrap">${pill(r)} ${ph("caret-right", "text-[11px] text-muted ml-1")}</td></tr>`; }).join("")}</tbody>`;
      }).join("");
    };
    const stageChips = () => {
      const cnt = {}, failed = {}; cache.rows.forEach((r) => { const g = stageOf(r); cnt[g] = (cnt[g] || 0) + 1; if (bad(r)) failed[g] = (failed[g] || 0) + 1; });
      const tab = (k, label, icon, n, nb) => `<button data-stage="${k}" class="relative h-10 px-3 inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap transition-colors ${state.artStage === k ? "text-[#1e50c9]" : "text-fg2 hover:text-fg"}">${icon ? ph(icon, "text-[14px]") : ""}${label}<span class="tnum text-[11px] rounded-full px-1.5 py-px ${state.artStage === k ? "bg-[#e3ecfd]" : "bg-surface2 text-muted"}">${n}</span>${nb ? `<span class="size-1.5 rounded-full bg-crit" title="${nb} failed"></span>` : ""}${state.artStage === k ? `<span class="absolute left-2 right-2 bottom-0 h-0.5 rounded-full bg-[#2f6bed]"></span>` : ""}</button>`;
      return tab("", "All", "", fmt(cache.rows.length), cache.rows.filter(bad).length)
        + STAGES.filter(([k]) => cnt[k]).map(([k, l, i]) => tab(k, l, i, cnt[k], failed[k])).join("");
    };
    const span = () => { const st = cache.rows.map(startOf).filter((x) => x !== null), en = cache.rows.map(endOf).filter((x) => x !== null);
      return st.length ? { t0: Math.min(...st), t1: Math.max(...en) } : null; };
    const summary = () => {
      const rows = cache.rows, nbad = rows.filter(bad).length, ms = rows.reduce((a, r) => a + (r.duration_ms || 0), 0);
      const nslow = rows.filter((r) => r.timed_out).length, sp = span();
      const tile = (icon, label, value, tone = "text-fg", sub = "", attrs = "") => `<div class="card px-4 py-3 flex items-center gap-3" ${attrs}><span class="size-9 rounded-lg grid place-items-center bg-surface2 text-fg2 shrink-0">${ph(icon, "text-[17px]")}</span><div class="min-w-0"><div class="text-[11.5px] text-muted">${label}</div><div class="text-[18px] font-semibold tnum leading-tight ${tone}">${value}</div>${sub ? `<div class="text-[11px] text-muted truncate">${sub}</div>` : ""}</div></div>`;
      return tile("terminal-window", "Commands run", fmt(rows.length), "text-fg", `${plural(new Set(rows.map((r) => r.tool)).size, "tool")}`)
        + tile(nbad ? "warning-circle" : "check-circle", "Failed", fmt(nbad), nbad ? "text-crit" : "text-good", nbad ? "click to show them" : "", nbad ? `data-astatus-tile="bad" role="button" style="cursor:pointer"` : "")
        + tile("hourglass-high", "Hit their time limit", fmt(nslow), nslow ? "text-[#9a6200]" : "text-good", nslow ? "click to show them" : "kept what they found so far", nslow ? `data-astatus-tile="slow" role="button" style="cursor:pointer"` : "")
        + tile("timer", "Wall clock", sp ? secs(sp.t1 - sp.t0) : "—", "text-fg", `${secs(ms)} of tool time in parallel`);
    };
    /* every failure of the run grouped by its plain reason: how many, which tools, on which hosts — one click filters */
    const failures = () => {
      const groups = {};
      cache.rows.forEach((r) => { const w = failWhy(r); if (!w) return; const g = groups[w[0]] = groups[w[0]] || { why: w, n: 0, tools: new Set(), hosts: new Set() }; g.n++; g.tools.add(r.tool || "?"); const h = hostOf(r); if (h) g.hosts.add(h); });
      const list = Object.values(groups).sort((a, b) => b.n - a.n);
      if (!list.length) return "";
      return `<div class="px-4 py-3 border-b border-border/60 bg-[#fffafa]"><div class="text-[12px] font-semibold text-crit mb-2 flex items-center gap-1.5">${ph("warning-octagon", "text-[14px]")}What failed, and why</div>
        <div class="space-y-1.5">${list.map((g) => `<button type="button" data-fail-why="${esc(g.why[0])}" class="w-full text-left rounded-md px-2 py-1.5 hover:bg-white border border-transparent hover:border-crit/20">
          <div class="flex items-center gap-2 text-[12.5px]"><span class="tnum font-semibold text-crit w-8 shrink-0">${fmt(g.n)}×</span><span class="font-medium text-fg">${esc(g.why[0])}</span>
            <span class="text-muted text-[11.5px] truncate">${esc([...g.tools].join(", "))}${g.hosts.size ? ` · ${plural(g.hosts.size, "host")}` : ""}</span></div>
          ${g.why[1] ? `<div class="text-[11.5px] text-fg2 pl-10 mt-0.5">${esc(g.why[1])}</div>` : ""}</button>`).join("")}</div></div>`;
    };
    /* the commands that cost the run most, as a share of its wall clock */
    const slowest = () => {
      const sp = span(); const rows = [...cache.rows].filter((r) => r.duration_ms).sort((a, b) => (b.duration_ms || 0) - (a.duration_ms || 0)).slice(0, 5);
      if (!rows.length || !sp) return "";
      const wall = Math.max(1, sp.t1 - sp.t0);
      return `<div class="px-4 py-3 border-b border-border/60"><div class="text-[12px] font-semibold text-fg mb-2 flex items-center gap-1.5">${ph("gauge", "text-[14px] text-[#2f6bed]")}Slowest commands</div>
        <div class="space-y-1.5">${rows.map((r) => { const pc = Math.min(100, Math.round(100 * (r.duration_ms || 0) / wall)), [, col] = stateOf(r);
          return `<button type="button" data-row="${keyOf(r)}" class="w-full grid grid-cols-[110px_minmax(0,1fr)_200px_70px] items-center gap-3 text-left rounded-md px-1.5 py-1 hover:bg-[#f7f9fc]">
            <span class="inline-flex items-center gap-1.5 text-[12px] font-medium truncate">${engIcon(r.tool, "13px")}${esc(r.tool || "")}</span>
            <span class="font-mono text-[11px] text-muted truncate" title="${esc(targetOf(r))}">${esc(targetOf(r))}</span>
            <span class="h-2 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full" style="width:${Math.max(2, pc)}%;background:${r.timed_out ? "#d99a1e" : bad(r) ? "#d9534f" : "#2f6bed"}"></span></span>
            <span class="text-[11.5px] tnum text-right" style="color:${col}">${secs(r.duration_ms)}</span></button>`; }).join("")}</div></div>`;
    };
    /* every command as a bar on the run's clock, one lane per stage: what ran in parallel and what held the run up */
    const timelineHtml = () => {
      const shown = visible().filter((r) => startOf(r) !== null), sp = span();
      if (!shown.length || !sp) return `<div class="px-4 py-10 text-center text-[12.5px] text-muted">No command with a recorded time matches these filters.</div>`;
      const wall = Math.max(1, sp.t1 - sp.t0), order = Object.fromEntries(STAGES.map(([k], i) => [k, i]));
      const groups = {}; shown.forEach((r) => (groups[stageOf(r)] = groups[stageOf(r)] || []).push(r));
      const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => `<span class="absolute top-0 text-[10.5px] text-muted tnum" style="left:${f * 100}%;transform:translateX(${f === 1 ? "-100%" : f ? "-50%" : "0"})">${secs(f * wall)}</span>`).join("");
      return `<div class="px-4 py-3"><div class="grid grid-cols-[150px_minmax(0,1fr)] gap-3"><div></div><div class="relative h-4">${ticks}</div></div>
        ${Object.keys(groups).sort((a, b) => order[a] - order[b]).map((g) => {
          const [, label, icon] = STAGES.find(([k]) => k === g);
          const rows = groups[g].sort((a, b) => startOf(a) - startOf(b));
          /* pack overlapping commands into sub-lanes so none hides another */
          const lanes = []; rows.forEach((r) => { const s0 = startOf(r); let i = lanes.findIndex((end) => end <= s0); if (i < 0) { i = lanes.length; lanes.push(0); } lanes[i] = endOf(r); r._lane = i; });
          const h = Math.max(1, lanes.length) * 14 + 6;
          return `<div class="grid grid-cols-[150px_minmax(0,1fr)] gap-3 items-start py-1.5 border-t border-border/40">
            <div class="text-[11.5px] font-medium text-fg2 inline-flex items-center gap-1.5 pt-0.5">${ph(icon, "text-[13px] text-[#2f6bed]")}${label}<span class="text-muted font-normal">${rows.length}</span></div>
            <div class="relative rounded bg-[#f7f9fc]" style="height:${h}px">${rows.map((r) => {
              const l = 100 * (startOf(r) - sp.t0) / wall, w = Math.max(0.4, 100 * (r.duration_ms || 0) / wall);
              const col = r.cancelled ? "#9aa1ab" : r.timed_out ? "#d99a1e" : bad(r) ? "#d9534f" : "#2f6bed";
              return `<button type="button" data-row="${keyOf(r)}" title="${esc(`${r.tool} · ${targetOf(r)} · ${secs(r.duration_ms)}${r.timed_out ? " · hit its time limit" : bad(r) ? " · failed" : ""}`)}"
                class="absolute rounded-sm hover:ring-2 hover:ring-[#2f6bed]/40" style="left:${l}%;width:${w}%;top:${3 + r._lane * 14}px;height:10px;background:${col}"></button>`; }).join("")}</div></div>`;
        }).join("")}
        <div class="mt-2 flex flex-wrap gap-3 text-[11px] text-muted">${[["#2f6bed", "ok"], ["#d99a1e", "hit its time limit"], ["#d9534f", "failed"], ["#9aa1ab", "cancelled"]].map(([c, l]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm" style="background:${c}"></span>${l}</span>`).join("")}</div></div>`;
    };
    const hostOptions = () => { const hs = [...new Set(cache.rows.map(hostOf).filter(Boolean))].sort((a, b) => (typeof ipaddrNum === "function" ? ipaddrNum(a) - ipaddrNum(b) : a.localeCompare(b, undefined, { numeric: true })));
      if (state.artHost && !hs.includes(state.artHost)) state.artHost = "";
      return `<option value="">All hosts (${hs.length})</option>` + hs.map((h) => `<option value="${esc(h)}" ${h === state.artHost ? "selected" : ""}>${esc(h)}</option>`).join(""); };
    const paint = () => {
      const tl = $("#art-timeline", v), tw = $("#art-tablewrap", v), sl = $("#art-slow", v);
      if (tl && tw) { tl.classList.toggle("hidden", state.artView !== "timeline"); tw.classList.toggle("hidden", state.artView === "timeline"); }
      if (tl && state.artView === "timeline") tl.innerHTML = timelineHtml();
      if (sl) sl.innerHTML = failures() + slowest();
      const hs = $("#art-host", v); if (hs) hs.innerHTML = hostOptions();
      v.querySelectorAll("[data-aview]").forEach((x) => { const on = x.dataset.aview === state.artView; x.classList.toggle("bg-white", on); x.classList.toggle("text-fg", on); x.classList.toggle("shadow-sm", on); x.classList.toggle("text-muted", !on); });
      const t = $("#art-table", v); if (t) t.innerHTML = `<colgroup><col style="width:170px"><col style="width:190px"><col><col style="width:80px"><col style="width:110px"></colgroup>
        <thead><tr class="border-b border-border text-left text-[11.5px] text-muted bg-[#fafbfc]"><th class="pl-4 py-2.5 font-medium">Tool</th><th class="px-2 py-2.5 font-medium">Target</th><th class="px-2 py-2.5 font-medium">What it found</th><th class="px-2 py-2.5 font-medium text-right">Time</th><th class="pl-2 pr-4 py-2.5 font-medium text-right">Status</th></tr></thead>${tableHtml()}`;
      const c = $("#art-stages", v); if (c) c.innerHTML = stageChips();
      const s = $("#art-sum", v); if (s) s.innerHTML = summary();
      bindRows();
    };
    const rowBy = (k) => cache.rows.find((x) => keyOf(x) === k);
    /* one command in a side panel: what ran, every argument, what it was handed and what it printed */
    const openDrawer = (k) => {
      const r = rowBy(k); if (!r) return;
      cache.drawer = k;
      document.querySelectorAll(".art-drawer").forEach((e) => e.remove());
      const dr = document.createElement("div");
      dr.className = "art-drawer fixed inset-0 z-[80] flex justify-end";
      const close = () => { dr.remove(); cache.drawer = null; paint(); };
      const draw = () => {
        const res = result(r), fn = feedNote(r);
        dr.innerHTML = `<div data-x class="absolute inset-0 bg-black/25"></div>
          <aside class="relative h-full w-full max-w-[880px] bg-white shadow-2xl flex flex-col">
            <div class="px-5 py-3.5 border-b border-border flex items-center gap-3">
              <span class="size-9 rounded-lg grid place-items-center bg-[#f4f6f9] border border-border/70">${engIcon(r.tool, "18px")}</span>
              <div class="min-w-0 flex-1"><div class="flex items-center gap-2"><span class="text-[15px] font-semibold">${esc(r.tool || "command")}</span>${pill(r)}</div>
                <div class="text-[12px] text-muted truncate">${esc(targetOf(r))} · ${secs(r.duration_ms)}${r.created_at ? " · " + rel(r.created_at) : ""}</div></div>
              <button type="button" data-prev class="size-8 grid place-items-center rounded-lg hover:bg-surface2" title="Previous command">${ph("caret-up", "text-[14px]")}</button>
              <button type="button" data-next class="size-8 grid place-items-center rounded-lg hover:bg-surface2" title="Next command">${ph("caret-down", "text-[14px]")}</button>
              <button type="button" data-x class="size-8 grid place-items-center rounded-lg hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
            ${failWhy(r) ? `<div class="px-5 py-3 border-b border-crit/20 bg-[#fdf3f1] flex items-start gap-2.5"><span class="text-crit mt-0.5">${ph("warning-octagon", "text-[16px]")}</span><div class="min-w-0"><div class="text-[13px] font-semibold text-crit">Why it failed: ${esc(failWhy(r)[0])}</div>${failWhy(r)[1] ? `<div class="text-[12px] text-fg2 mt-0.5">${esc(failWhy(r)[1])}</div>` : ""}</div></div>` : ""}
            <div class="px-5 py-2.5 border-b border-border/60 bg-[#fafbfd] text-[12.5px]"><span class="text-muted">Result</span> <b class="font-medium">${esc(res.text)}</b>${fn ? `<div class="text-[11.5px] mt-0.5">${fn}</div>` : ""}</div>
            <div class="flex-1 overflow-y-auto">${detail(r)}</div></aside>`;
        dr.querySelectorAll("[data-x]").forEach((x) => x.onclick = close);
        const vis = visible(), idx = vis.findIndex((x) => keyOf(x) === k);
        const go = (d) => { const n = vis[idx + d]; if (n) { close(); openDrawer(keyOf(n)); } };
        dr.querySelector("[data-prev]").onclick = () => go(-1);
        dr.querySelector("[data-next]").onclick = () => go(1);
        dr.querySelectorAll("[data-otab]").forEach((b) => b.onclick = () => { cache.tab[b.dataset.otab] = b.dataset.t; draw(); });
        dr.querySelectorAll("[data-copy-cmd]").forEach((b) => b.onclick = async () => { try { await navigator.clipboard.writeText(r.command || ""); toast("Command copied"); } catch (e) { toast("Copy failed", true); } });
        dr.querySelectorAll("[data-copy-out]").forEach((b) => b.onclick = async () => { try { await navigator.clipboard.writeText(r.output || ""); toast("Output copied"); } catch (e) { toast("Copy failed", true); } });
        dr.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
          if (!(await askConfirm({ title: "Delete this command?", body: `${r.tool}: the recorded command and its output are removed. Findings are not affected.`, verb: "Delete", danger: true, icon: "trash" }))) return;
          try { await api(`/scan/artifacts/${r.id}`, { method: "DELETE" }); cache.rows = cache.rows.filter((x) => x !== r); toast("Command deleted"); close(); } catch (e) { toast(e.message, true); } });
      };
      draw();
      document.body.appendChild(dr);
      const onKey = (e) => { if (!dr.isConnected) { document.removeEventListener("keydown", onKey); return; } if (e.key === "Escape") { close(); document.removeEventListener("keydown", onKey); } };
      document.addEventListener("keydown", onKey);
      window.addEventListener("hashchange", () => dr.remove(), { once: true });
      paint();
    };
    const bindRows = () => {
      v.querySelectorAll("[data-row]").forEach((b) => b.onclick = () => openDrawer(b.dataset.row));
      v.querySelectorAll("[data-fail-why]").forEach((b) => b.onclick = () => { state.artStatus = "bad"; state.artQ = "";
        const qi = $("#art-q", v); if (qi) qi.value = "";
        v.querySelectorAll("[data-astatus]").forEach((x) => { const on = x.dataset.astatus === "bad"; x.classList.toggle("bg-white", on); x.classList.toggle("text-fg", on); x.classList.toggle("shadow-sm", on); x.classList.toggle("text-muted", !on); });
        paint(); $("#art-tablewrap", v)?.scrollIntoView({ block: "start", behavior: "smooth" }); });
      v.querySelectorAll("[data-astatus-tile]").forEach((b) => b.onclick = () => { state.artStatus = b.dataset.astatusTile;
        v.querySelectorAll("[data-astatus]").forEach((x) => { const on = x.dataset.astatus === state.artStatus; x.classList.toggle("bg-white", on); x.classList.toggle("text-fg", on); x.classList.toggle("shadow-sm", on); x.classList.toggle("text-muted", !on); });
        paint(); });
      v.querySelectorAll("[data-stage]").forEach((b) => b.onclick = () => { state.artStage = b.dataset.stage; paint(); });
      v.querySelectorAll("[data-otab]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); cache.tab[b.dataset.otab] = b.dataset.t; paint(); });
      v.querySelectorAll("[data-copy-cmd]").forEach((b) => b.onclick = async () => { try { await navigator.clipboard.writeText(rowBy(b.dataset.copyCmd)?.command || ""); toast("Command copied"); } catch (e) { toast("Copy failed", true); } });
      v.querySelectorAll("[data-copy-out]").forEach((b) => b.onclick = async () => { try { await navigator.clipboard.writeText(rowBy(b.dataset.copyOut)?.output || ""); toast("Output copied"); } catch (e) { toast("Copy failed", true); } });
      v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
        const r = cache.rows.find((x) => String(x.id) === b.dataset.del); if (!r) return;
        if (!(await askConfirm({ title: "Delete this command?", body: `${r.tool}: the recorded command and its output are removed. Findings are not affected.`, verb: "Delete", danger: true, icon: "trash" }))) return;
        try { await api(`/scan/artifacts/${r.id}`, { method: "DELETE" }); cache.rows = cache.rows.filter((x) => x !== r); toast("Command deleted"); paint(); } catch (e) { toast(e.message, true); } });
    };
    const pull = async () => {
      const sel = cache.sel;
      if (!sel) { cache.rows = []; return false; }
      const params = sel.key.startsWith("job:") ? `job_id=${sel.key.slice(4)}` : `scan_id=${sel.key.slice(5)}`;
      const data = await api(`/scan/artifacts?${params}&limit=1000`).catch(() => ({ rows: [], live: [] }));
      if (viewStale(v)) return null;
      cache.rows = (data.live && data.live.length) ? data.live : (data.rows || []);
      return !!(sel.key.startsWith("job:") && (data.live || []).length);
    };
    const load = async () => {
      const [st, runs] = await Promise.all([api("/scan/status").catch(() => ({ jobs: [] })), api("/scan/artifacts/runs").catch(() => ({ rows: [] }))]);
      if (viewStale(v)) return;
      const jobs = (st.jobs || []).filter((j) => j.running);
      cache.runs = runs.rows || [];
      const opts = [
        ...jobs.map((j) => ({ key: `job:${j.job_id}`, label: `● Running · ${j.target || "scan"} (job ${j.job_id})`, live: true })),
        ...cache.runs.map((r) => ({ key: `scan:${r.scan_id}`, scanner: r.scanner || "", label: `Run #${r.scan_id} · ${r.scope || "scan"}${r.scanner ? ` · ${r.trigger === "sync" ? "synced from" : "on"} ${r.scanner}` : ""} · ${fmt(r.n)} command${r.n === 1 ? "" : "s"}${r.errors ? ` · ${r.errors} failed` : ""} · ${r.last_at ? rel(r.last_at) : ""}`, live: false })),
      ];
      if (!opts.some((o) => o.key === state.artKey)) state.artKey = opts[0]?.key || "";
      cache.sel = opts.find((o) => o.key === state.artKey);
      cache.liveJob = !!(await pull());
      if (viewStale(v)) return;
      const recOff = String(((state.settings || {}).artifacts_enabled) ?? "1") === "0";
      v.innerHTML = `<div class="space-y-3 anim">
        ${recOff ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px] border-[#f3d48a] bg-[#fffbeb]">${ph("pause-circle", "text-[15px] text-[#b7791f]")}<span>Command recording is <b>off</b> — new scans record nothing here. Commands already stored are shown below.</span><a href="#settings" class="ml-auto text-accent font-medium hover:underline">Turn on in Settings</a></div>` : ""}
        <section class="card px-4 py-3 flex flex-wrap items-center gap-2.5">
          <label class="relative inline-flex items-center min-w-0">${ph("clock-counter-clockwise", "absolute left-2.5 text-[15px] text-muted pointer-events-none")}
            <select id="art-run" class="h-9 rounded-lg border border-border bg-white pl-8 pr-2 text-[12.5px] max-w-[420px] font-medium" aria-label="Scan run">${opts.length ? opts.map((o) => `<option value="${o.key}" ${o.key === state.artKey ? "selected" : ""}>${esc(o.label)}</option>`).join("") : `<option>No recorded runs yet</option>`}</select></label>
          ${cache.liveJob ? `<span class="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-full bg-[#eef3fb] text-[12px] font-medium text-[#1e50c9]"><span class="size-2 rounded-full bg-[#2f6bed] animate-pulse"></span>Live</span>` : ""}
          <div class="ml-auto flex flex-wrap items-center gap-2">
            <label class="relative">${ph("magnifying-glass", "absolute left-2.5 top-1/2 -translate-y-1/2 text-[14px] text-muted pointer-events-none")}<input id="art-q" value="${esc(state.artQ)}" placeholder="Search commands and output" class="h-9 w-[240px] rounded-lg border border-border bg-white pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></label>
            <select id="art-host" class="h-9 rounded-lg border border-border bg-white px-2 text-[12.5px] max-w-[180px]" aria-label="Host"></select>
            <div class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Result">${[["", "All"], ["ok", "Succeeded"], ["bad", "Failed"], ["slow", "Timed out"]].map(([k, l]) => `<button type="button" data-astatus="${k}" class="px-3 rounded-md text-[12px] font-medium transition-colors ${state.artStatus === k ? "bg-white text-fg shadow-sm" : "text-muted hover:text-fg"}">${l}</button>`).join("")}</div>
            <div class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="View">${[["table", "Table", "list-bullets"], ["timeline", "Timeline", "chart-bar-horizontal"]].map(([k, l, i]) => `<button type="button" data-aview="${k}" class="px-3 rounded-md text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors ${state.artView === k ? "bg-white text-fg shadow-sm" : "text-muted hover:text-fg"}">${ph(i, "text-[13px]")}${l}</button>`).join("")}</div>
            ${state.artKey ? `<a href="#scan?${state.artKey.replace(":", "=")}" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5" title="Hosts, stages, timings and notes of this run">${ph("pulse", "text-[14px]")}Scan progress</a>` : ""}
            <button id="art-export" class="btn btn-ghost size-9 grid place-items-center" title="Download these commands (JSON)" aria-label="Download">${ph("download-simple", "text-[14px]")}</button>
            <button id="art-refresh" class="btn btn-ghost size-9 grid place-items-center" title="Refresh" aria-label="Refresh">${ph("arrows-clockwise", "text-[14px]")}</button>
            ${isAdmin && cache.sel && !cache.sel.live && cache.rows.length ? `<button id="art-del-run" class="btn btn-ghost size-9 grid place-items-center text-crit" title="Delete this run's commands" aria-label="Delete run">${ph("trash", "text-[15px]")}</button>` : ""}
          </div></section>
        <div id="art-sum" class="grid grid-cols-2 lg:grid-cols-4 gap-3"></div>
        ${cache.sel && cache.sel.scanner ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px]">${ph("broadcast", "text-[15px] text-[#2f6bed]")}<span>These commands ran on the scanner <b>${esc(cache.sel.scanner)}</b> and were uploaded with its result. Times are that machine's clock.</span></div>` : ""}
        <section class="card overflow-hidden">
          <div id="art-slow"></div>
          <div id="art-stages" class="flex items-center gap-1 px-2 border-b border-border overflow-x-auto overflow-y-hidden"></div>
          <div id="art-timeline" class="hidden"></div>
          <div id="art-tablewrap" class="overflow-x-auto"><table id="art-table" data-native-filters="1" class="w-full min-w-[760px] table-fixed text-[12.5px]"></table></div></section>
        <p class="flex items-start gap-1.5 text-[11.5px] text-muted leading-relaxed">${ph("info", "text-[13px] mt-px shrink-0")}<span>Kept ${esc(String((state.settings || {}).artifact_retention_days || 30))} days, output tail only. API lookups (InternetDB, VirusTotal …) are listed on each asset. Deleting a run removes its command trail; ports and findings stay.</span></p></div>`;
      paint();
      $("#art-run", v).onchange = (e) => { state.artKey = e.target.value; const [kind, id] = e.target.value.split(":"); history.replaceState(null, "", `#artifacts?${kind}=${id}`); state.routeQuery = { [kind]: id }; cache.open.clear(); load(); };
      v.querySelectorAll("[data-astatus]").forEach((b) => b.onclick = () => { state.artStatus = b.dataset.astatus;
        v.querySelectorAll("[data-astatus]").forEach((x) => { const on = x.dataset.astatus === state.artStatus; x.classList.toggle("bg-white", on); x.classList.toggle("text-fg", on); x.classList.toggle("shadow-sm", on); x.classList.toggle("text-muted", !on); });
        paint(); });
      $("#art-q", v).oninput = (e) => { state.artQ = e.target.value.trim(); paint(); };
      $("#art-refresh", v).onclick = () => load();
      $("#art-host", v).onchange = (e) => { state.artHost = e.target.value; paint(); };
      v.querySelectorAll("[data-aview]").forEach((b) => b.onclick = () => { state.artView = b.dataset.aview; paint(); });
      $("#art-export", v).onclick = () => {
        const blob = new Blob([JSON.stringify(visible().map(({ _lane, ...r }) => r), null, 2)], { type: "application/json" });
        const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `scan-artifacts-${(cache.sel || {}).key || "run"}.json`.replace(":", "-");
        document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); };
      const dr = $("#art-del-run", v); if (dr) dr.onclick = async () => {
        const sid = cache.sel.key.slice(5);
        if (!(await askConfirm({ title: `Delete the commands of run #${sid}?`, body: `${fmt(cache.rows.length)} recorded command(s) and their output are removed. Ports, findings and the scan itself are not affected.`, verb: "Delete run", danger: true, icon: "trash" }))) return;
        try { const r = await api(`/scan/artifacts?scan_id=${sid}`, { method: "DELETE" }); toast(`Deleted ${fmt(r.deleted)} command(s)`); state.artKey = ""; history.replaceState(null, "", "#artifacts"); state.routeQuery = {}; load(); } catch (e) { toast(e.message, true); } };
      if (timer) clearInterval(timer);
      timer = cache.sel && cache.sel.live ? setInterval(() => { if (state.route !== "artifacts" || !document.getElementById("art-table")) { clearInterval(timer); return; } pull().then(paint); }, 3000) : null;
    };
    await load();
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
    const d = await api("/page-shots").catch(() => ({ rows: [], services: [] }));
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    // the API already merged each page (ip, port, path) with its screenshot and saved HTML; the viewer wants this shape
    const pages = (d.rows || []).map((x) => ({ ...x, htmlUrl: x.html_url, html: !!x.html_url, kind: x.path === "/" ? "Home page" : "Page",
      server: "", url: x.url }));
    const services = d.services || [];
    const svcOf = {}; services.forEach((s) => { svcOf[`${s.ip}:${s.port}`] = s; pages.filter((p) => p.ip === s.ip && p.port === s.port).forEach((p) => { p.server = s.server; }); });
    const st = state.f_shots = Object.assign({ q: "", f: "all" }, state.f_shots || {});
    const FILTERS = [["all", "All"], ["shot", "Has screenshot"], ["html", "HTML only"], ["err", "Errors"], ["stale", "Not in latest scan"]];
    const kb = (n) => n == null ? "" : n < 1024 ? `${n} B` : `${Math.round(n / 1024)} KB`;
    const hosts = new Set(pages.map((p) => p.ip));
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center gap-3">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="sh-q" value="${esc(st.q)}" placeholder="Search IP, host, path or title" class="h-9 w-[300px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/></div>
        <div class="inline-flex h-9 items-center rounded-xl border border-border bg-surface p-0.5" role="group" aria-label="Show pages">${FILTERS.map(([k, l]) => `<button type="button" data-f="${k}" aria-pressed="${st.f === k}" class="h-8 px-3 rounded-[10px] text-[12.5px] font-medium transition-colors">${l}</button>`).join("")}</div>
        <span id="sh-count" class="ml-auto text-[12.5px] text-muted tnum"></span></div>
      <div id="sh-list" class="space-y-4"></div></div>`;
    const keep = (p) => st.f === "all" || (st.f === "shot" && p.file) || (st.f === "html" && !p.file && p.html) || (st.f === "err" && p.error) || (st.f === "stale" && p.stale);
    const thumb = (p, idx) => {
      const ratio = "aspect-[16/10]";
      if (p.file) return `<button data-shot="${idx}" data-tab="shot" class="block w-full ${ratio} overflow-hidden bg-surface2 border-b border-border" aria-label="Open screenshot of ${esc(p.url)}"><img src="/shots/${encodeURIComponent(p.file)}" alt="" loading="lazy" class="w-full h-full object-cover object-top transition-transform duration-300 group-hover:scale-[1.02]"/></button>`;
      const [icon, line] = p.error ? ["warning-circle", `HTTP ${p.status} — the server returned an error page`] : p.html ? ["code", "HTML saved · no screenshot"] : ["image", "No screenshot"];
      return `<button data-shot="${idx}" data-tab="${p.html ? "html" : "shot"}" class="w-full ${ratio} grid place-items-center bg-surface2/70 border-b border-border text-muted" aria-label="Open ${esc(p.url)}"><span class="flex flex-col items-center gap-1.5 px-4 text-center text-[11.5px]">${ph(icon, "text-[22px]")}${line}</span></button>`;
    };
    const card = (p) => {
      const idx = pages.indexOf(p);
      const tone = !p.status ? "text-muted bg-surface2" : p.status < 300 ? "text-good bg-good/10" : p.status < 400 ? "text-info bg-info/10" : "text-warn bg-warn/10";
      return `<article class="group card overflow-hidden flex flex-col ${p.stale ? "opacity-70" : ""}">
        ${thumb(p, idx)}
        <div class="p-3 flex-1 flex flex-col gap-1.5 min-w-0">
          <div class="flex items-center gap-2 min-w-0"><span class="font-mono text-[12.5px] font-medium truncate" title="${esc(p.url)}">${esc(p.path)}</span>
            <span class="ml-auto inline-flex items-center text-[10.5px] font-semibold rounded-[4px] px-1.5 py-px shrink-0 ${tone}">${p.status || "—"}</span></div>
          <div class="text-[12px] text-fg2 truncate" title="${esc(p.title || "")}">${esc(p.title || (p.error ? "Error page" : "No title"))}</div>
          <div class="mt-auto pt-1 flex items-center gap-2 text-[11px] text-muted tnum">
            ${p.stale ? `<span class="inline-flex items-center gap-1 text-warn" title="The latest scan of this service did not find this page again">${ph("clock-counter-clockwise", "text-[12px]")}Not in latest scan</span>` : `<span title="${esc(p.last_seen || "")}">Seen ${dshort(p.last_seen)}</span>`}
            ${p.size ? `<span>· ${kb(p.size)}</span>` : ""}
            <span class="ml-auto flex items-center gap-1">
              ${p.file ? `<button data-shot="${idx}" data-tab="shot" class="h-6 px-2 rounded-md text-[11px] text-fg2 border border-border hover:bg-surface2">View</button>` : ""}
              ${p.html ? `<button data-shot="${idx}" data-tab="html" class="h-6 px-2 rounded-md text-[11px] text-fg2 border border-border hover:bg-surface2">HTML</button>` : ""}</span></div></div></article>`;
    };
    const svcHead = (s, list) => {
      const addr = `${s.scheme}://${s.host}${(s.scheme === "https" && s.port === 443) || (s.scheme === "http" && s.port === 80) ? "" : ":" + s.port}`;
      const chips = [s.server, s.tls_grade ? `TLS ${s.tls_grade}` : "", s.waf ? `WAF ${s.waf}` : "", s.cdn ? `CDN ${s.cdn}` : ""].filter(Boolean);
      return `<div class="px-4 py-3 border-b border-border/70 flex flex-wrap items-center gap-x-3 gap-y-1.5">
        ${ph(s.scheme === "https" ? "lock-simple" : "globe-simple", "text-[15px] text-muted")}
        <span class="font-mono text-[13px] font-medium">${esc(addr)}</span>
        ${s.host !== s.ip ? `<span class="font-mono text-[11.5px] text-muted">${esc(s.ip)}:${s.port}</span>` : ""}
        <span class="text-[12.5px] text-fg2 truncate max-w-[340px]" title="${esc(s.title)}">${esc(s.title || "")}</span>
        ${chips.map((c) => `<span class="text-[11px] rounded-md border border-border px-1.5 py-px text-fg2">${esc(c)}</span>`).join("")}
        <span class="ml-auto text-[11.5px] text-muted tnum">${plural(s.pages, "page")} · ${fmt(s.shots)} with screenshot · ${fmt(s.html)} with HTML${s.stale ? ` · ${fmt(s.stale)} not in latest scan` : ""}</span></div>
        ${list.length ? `<div class="p-4 grid gap-4" style="grid-template-columns:repeat(auto-fill,minmax(230px,1fr))">${list.map(card).join("")}</div>`
          : `<div class="px-4 py-5 text-[12.5px] text-muted">${s.pages ? "No page on this service matches the current filter." : `No pages captured${s.status >= 400 ? ` — the service answers HTTP ${s.status} at its root and links to nothing` : " yet"}.`}</div>`}`;
    };
    const paint = () => {
      FILTERS.forEach(([k]) => { const b = v.querySelector(`[data-f="${k}"]`); b.setAttribute("aria-pressed", String(st.f === k)); b.className = `h-8 px-3 rounded-[10px] text-[12.5px] font-medium transition-colors ${st.f === k ? "bg-accent/10 text-accent" : "text-fg2 hover:bg-surface2"}`; });
      const q = (st.q || "").toLowerCase();
      const list = pages.filter((p) => keep(p) && (!q || `${p.ip} ${p.host} ${p.port} ${p.path} ${p.title} ${p.server}`.toLowerCase().includes(q)));
      $("#sh-count", v).textContent = `${fmt(list.length)} of ${plural(pages.length, "page")} · ${plural(services.length, "web service")} on ${plural(hosts.size || new Set(services.map((s) => s.ip)).size, "host")}`;
      if (!services.length) { $("#sh-list", v).innerHTML = `<div class="card p-10 text-center max-w-xl mx-auto">${ph("camera", "text-[28px] text-muted block mb-3")}<div class="text-[15px] font-semibold">No web pages captured yet</div><p class="text-[13px] text-fg2 mt-2 leading-relaxed">A full scan finds each web service, follows its own links (same site, up to 3 clicks deep), saves every page's HTML and takes a screenshot of the main pages. Run a full scan on a web-facing seed to fill this page.</p></div>`; return; }
      const ips = [...new Set(services.map((s) => s.ip))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      const shownIps = ips.filter((ip) => !q && st.f === "all" || list.some((p) => p.ip === ip));
      if (!shownIps.length) { $("#sh-list", v).innerHTML = `<div class="card p-10 text-center text-muted text-[13px]">No pages match. Clear the search or choose “All”.</div>`; return; }
      $("#sh-list", v).innerHTML = shownIps.map((ip) => {
        const svcs = services.filter((s) => s.ip === ip).sort((a, b) => a.port - b.port);
        const names = [...new Set(svcs.map((s) => s.host).filter((h) => h !== ip))];
        const n = svcs.reduce((a, s) => a + s.pages, 0);
        return `<section class="card overflow-hidden">
          <header class="px-4 py-3 bg-surface2/60 border-b border-border flex flex-wrap items-center gap-x-3 gap-y-1">
            <a href="#" data-ip="${esc(ip)}" class="font-mono text-[14px] font-semibold hover:text-accent">${esc(ip)}</a>
            ${names.length ? `<span class="text-[12.5px] text-fg2">${names.map(esc).join(", ")}</span>` : ""}
            <span class="ml-auto text-[12px] text-muted tnum">${plural(svcs.length, "web service")} · ${plural(n, "page")}</span></header>
          ${svcs.map((s) => svcHead(s, list.filter((p) => p.ip === s.ip && p.port === s.port))).join("")}</section>`;
      }).join("");
      $("#sh-list", v).querySelectorAll("[data-shot]").forEach((b) => b.onclick = (e) => { e.preventDefault(); openShotViewer(list, list.indexOf(pages[+b.dataset.shot]), b.dataset.tab); });
      $("#sh-list", v).querySelectorAll("[data-ip]").forEach((a) => a.onclick = (e) => { e.preventDefault(); openHost(a.dataset.ip); });
    };
    $("#sh-q", v).oninput = (e) => { st.q = e.target.value.trim(); paint(); };
    v.querySelectorAll("[data-f]").forEach((b) => b.onclick = () => { st.f = b.dataset.f; paint(); });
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
      try { await navigator.clipboard.writeText(t); toast("Summary copied to the clipboard"); } catch { toast("The browser blocked clipboard access — allow it for this site and try again.", true); }
    });
  },

  async targets(v) {
    // #targets (Scopes) removed: seed management now lives in External Attack Surface → Seeds and the Scan Console.
    location.replace("#attacksurface?tab=seeds");
  },

  /* External Attack Surface is retired: seeds (external + internal) live under Assets → Seeds, the inventory pages
     hold IPs / services / domains / certificates, and Vector Command lives under Labs. Old links are redirected. */
  async attacksurface(v) {
    const q = state.routeQuery || {};
    if (q.tab === "seeds" || !q.tab) { state.r7asTab = "seeds"; state.r7seedScope = "external"; location.replace("#assets"); }
    else if (q.tab === "ips") location.replace("#qips");
    else if (q.tab === "svc") location.replace("#qservices");
    else if (q.tab === "vector") location.replace("#vector");
    else location.replace("#assets");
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
      ["os_guess", "OS", (r) => osCell(r)],
      ["risk", "Risk", (r) => riskPill(r.risk)],
    ], [["risky", "High-risk only"]], (holder) => {  // whole row opens the full-screen asset page
      holder.querySelectorAll("tbody tr").forEach((tr) => { const a = tr.querySelector("[data-host]"); if (a) tr.dataset.host = a.dataset.host; });
    }, fq.asn || fq.org ? "No hosts in this group." : "No live hosts yet — add a target and scan.", ["Add a seed", "#attacksurface?tab=seeds"], extra);
  },

  async ports(v) { await tableView(v, "ports", "/ports", [
    ["ip", "IP", (r) => ipLink(r.ip)],
    ["asn", "ASN", (r) => `<span class="font-mono">${esc(r.asn || "—")}</span>`],
    ["port", "Port", (r) => `<span class="font-semibold">${r.port}/${esc(r.proto)}</span> ${r.baselined ? "" : '<span class="text-[10px] text-warn">NEW</span>'}`],
    ["state", "State", (r) => portStatePill(r.state)],
    ["service", "Service", (r) => `${esc(r.service || "")} <span class="text-muted">${esc(r.product || "")} ${esc(r.version || "")}</span>`],
    ["source", "Source", (r) => `<div class="flex flex-wrap items-start gap-1.5 max-w-[240px]">${srcCell(r)}</div>`],
    ["tls", "TLS", (r) => { const t = jparse(r.tls, null); return t ? `${gradePill(t.grade)} <span class="text-muted text-[11px]">${t.days_left != null ? (t.days_left < 0 ? '<span class="text-crit">expired</span>' : t.days_left + "d") : ""}</span>` : "—"; }],
    ["risk", "Risk", (r) => `${riskDot(r.risk)} ${r.risk}`],
    ["last_seen", "Seen", (r) => rel(r.last_seen)],
  ], [["new", "New only"], ["risky", "High-risk only"]], null, "No ports in this state yet — run a scan to populate the surface.", null, {}, [EV_SEG]); },

  async web(v) { await tableView(v, "web", "/web", [
    ["shot", "", (r) => r.screenshot ? shotThumb(r.ip, r, false) : `<span class="grid place-items-center w-28 h-20 rounded-lg border border-border bg-surface2 text-muted">${ph("image", "text-[18px]")}</span>`],
    ["ip", "Service", (r) => `${ipLink(r.ip)}<span class="text-muted">:${r.port}</span> <span class="text-[11px] text-muted">${esc(r.scheme)}</span>`],
    ["asn", "ASN", (r) => `<span class="font-mono">${esc(r.asn || "—")}</span>`],
    ["status", "Status", (r) => `<span class="${r.status < 400 ? "text-good" : "text-warn"}">${r.status || "—"}</span> <span class="text-fg2">${esc(r.title || "")}</span>`],
    ["server", "Server", (r) => (r.server ? techChip(r.server) : "—")],
    ["tech", "Tech stack", (r) => techLine(jparse(r.tech, []) || [], 5)],
    ["source", "Source", (r) => `<div class="flex flex-wrap items-start gap-1.5 max-w-[220px]">${srcCell(r)}</div>`],
    ["tls_grade", "TLS", (r) => r.tls_grade ? gradePill(r.tls_grade) : "—"],
    ["missing", "Headers", (r) => { const m = jparse(r.missing_headers, []) || []; return m.length ? `<span class="text-warn text-[11px]">${m.length} missing</span>` : '<span class="text-good text-[11px]">ok</span>'; }],
    ["waf", "WAF/CDN", (r) => r.waf ? chip(r.waf, "text-info") : "—"],
  ], [], null, "No web services found yet — run a scan.", null, {}, EV_SEG); },

  async vulns(v) {
    // Findings are confirmed evidence by default: the table opens on what our own scanners measured. Third-party
    // claims that we never confirmed stay one explicit filter away, instead of being mixed into the same count.
    // Every column filters on the server (all findings, not just the page on screen) and each filter keeps its own
    // values: status is open / in progress / fixed, source is the evidence class plus the engines that saw it.
    const DEF = { q: "", status: ["open"], severity: [], evidence: "active", engines: [], category: [], exploit: [], cve: "", cvss: "", asset: "", first: "", last: "", cveid: "", port: "", sort: "", dir: "desc", group: false, size: 25, page: 1 };
    const prev = state.f_vulns || {};
    const F = state.f_vulns = Object.assign({}, DEF, prev);
    ["status", "severity", "engines", "category", "exploit"].forEach((k) => { if (!Array.isArray(F[k])) F[k] = F[k] && F[k] !== "all" ? String(F[k]).split("|") : (k === "status" && F[k] !== "all" ? ["open"] : []); });
    // honour deep-link filters, e.g. #vulns?kev=1 or #vulns?severity=critical|high, so redirects land pre-filtered
    const _rqv = state.routeQuery || {};
    const list_ = (x) => String(x).split("|").filter(Boolean);
    if (_rqv.kev != null) { F.exploit = (_rqv.kev === "1" || _rqv.kev === "true") ? ["kev"] : []; F.page = 1; }
    if (_rqv.severity) { F.severity = list_(_rqv.severity); F.page = 1; }
    if (_rqv.status) { F.status = _rqv.status === "all" ? [] : list_(_rqv.status); F.page = 1; }
    if (_rqv.source) { F.engines = list_(_rqv.source); F.page = 1; }
    if (_rqv.evidence != null) { F.evidence = _rqv.evidence; F.page = 1; }
    if (_rqv.category) { F.category = list_(_rqv.category); F.page = 1; }
    if (_rqv.cve) { F.cve = _rqv.cve; F.page = 1; }
    if (_rqv.cve_id) { F.cveid = String(_rqv.cve_id).toUpperCase(); F.page = 1; }
    if (_rqv.asset) { F.asset = String(_rqv.asset); F.page = 1; }
    if (_rqv.port) { F.port = String(_rqv.port); F.page = 1; }
    const SEVS = [["critical", "Critical", "text-crit"], ["high", "High", "text-serious"], ["medium", "Medium", "text-warn"], ["low", "Low", "text-info"], ["info", "Info", "text-fg2"]];
    const STATUSES = [["open", "Open"], ["in-progress", "In progress"], ["fixed", "Fixed"]];
    const EXPLOIT = [["kev", "Known exploited (KEV)"], ["likely", "Likely (EPSS ≥ 50%)"], ["no", "No"]];
    const DAYS = [["", "Any time"], ["1", "Last 24 hours"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]];
    const DAYL = Object.fromEntries(DAYS);
    let facets = { sources: [], categories: [] };
    const fbtn = (key, on) => `<button type="button" data-vf="${key}" title="Filter" aria-label="Filter this column" class="ml-1 inline-grid place-items-center size-5 rounded align-middle transition-colors ${on ? "text-accent bg-accent/10" : "text-muted/70 hover:text-fg hover:bg-surface2"}">${ph("funnel-simple", "text-[11.5px]")}</button>`;
    const th = (label, key, cls, style) => `<th ${style ? `style="${style}"` : ""} class="${cls} py-3 font-medium text-[12px] text-fg2 whitespace-nowrap">${label}${key ? `<span data-vfh="${key}"></span>` : ""}</th>`;
    v.innerHTML = `<div class="space-y-4 anim">
      <div id="v-counts" class="grid grid-cols-3 md:grid-cols-6 gap-2.5"></div>
      <div class="card px-3 py-2.5 flex flex-wrap items-center gap-2">
        <div class="relative flex-1 min-w-[220px] max-w-[420px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="v-q" value="${esc(F.q)}" placeholder="Search findings, IPs, or paste CVE ids" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong"/></div>
        <div id="v-ev" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Evidence"></div>
        <div class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="View">
          <button type="button" data-vgrp="0" title="One row per finding on each host" class="px-3 rounded-md text-[12.5px] font-medium transition-colors">List</button>
          <button type="button" data-vgrp="1" title="One row per finding, with how many hosts carry it" class="px-3 rounded-md text-[12.5px] font-medium transition-colors">Group by finding</button></div>
        <label class="inline-flex items-center gap-1.5 text-[12px] text-muted">Sort
          <select id="v-sort" class="h-9 rounded-lg border border-border bg-surface px-2 text-[12.5px] text-fg2 outline-none focus:border-borderStrong cursor-pointer"></select></label>
        <button id="v-dir" type="button" class="btn btn-ghost h-9 w-9 grid place-items-center" aria-label="Reverse the sort order"></button>
        <span class="ml-auto text-[12px] text-muted"><span id="v-total" class="font-semibold text-fg tnum">—</span> <span id="v-total-l">findings</span></span>
        <button id="v-export" type="button" class="btn btn-ghost inline-flex items-center gap-1.5 h-9 px-3" title="Download every finding that matches these filters (not only this page) as CSV">${ph("download-simple", "text-[14px]")}Export CSV</button></div>
      <div id="v-chips" class="flex flex-wrap items-center gap-1.5 empty:hidden"></div>
      <div id="v-bulk" class="hidden items-center gap-2 rounded-xl border border-accent/30 bg-accent/5 px-4 py-2.5">
        <span id="v-bulk-n" class="text-[13px] font-medium text-fg"></span>
        <span class="text-[12px] text-muted">Move to:</span>
        <button data-bulk="in-progress" class="h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] text-fg2 hover:border-borderStrong">In Progress</button>
        <button data-bulk="fixed" class="h-8 px-3 rounded-lg border border-good/30 bg-good/10 text-[12.5px] text-good hover:bg-good/20">Fixed</button>
        <button data-bulk="open" class="h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] text-fg2 hover:border-borderStrong">Reopen</button>
        <button id="v-bulk-clear" class="ml-auto h-8 px-2.5 text-[12.5px] text-muted hover:text-fg">Clear selection</button></div>
      <div id="v-group" class="card overflow-hidden hidden"></div>
      <div id="v-list" class="card overflow-hidden"><div class="overflow-x-auto"><table data-colkey="vulns-v3" data-native-filters="1" class="vuln-table w-full table-fixed text-[13px]"><thead><tr class="border-b border-border bg-[#fafbfc] text-left">
        <th style="width:4%" class="pl-4 pr-1 py-3"><input id="v-all" type="checkbox" class="size-4 accent-[#2b4bf2]"/></th>
        ${th("Severity", "severity", "pl-2 pr-2", "width:7.5%")}${th("CVE", "cve", "px-2", "width:10%")}${th("Finding", "finding", "px-2")}${th("Asset", "asset", "px-2", "width:12%")}
        ${th("Exploit", "exploit", "px-2", "width:6.5%")}${th("Tags", "category", "px-2", "width:8%")}${th("First seen", "first", "px-2", "width:6.5%")}${th("Last seen", "last", "px-2", "width:6.5%")}
        ${th("Source", "source", "px-2", "width:7%")}${th("Status", "status", "pl-2 pr-5", "width:9%")}</tr></thead><tbody id="v-body"></tbody></table></div>
        <div id="v-pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    let timer;
    const isOn = (key) => ({ severity: F.severity.length, cve: F.cve || F.cvss || F.cveid, finding: false, asset: F.asset || F.port, exploit: F.exploit.length, category: F.category.length,
      first: F.first, last: F.last, source: F.engines.length, status: !(F.status.length === 1 && F.status[0] === "open") })[key];
    const paintHeads = () => v.querySelectorAll("[data-vfh]").forEach((sp) => { sp.innerHTML = fbtn(sp.dataset.vfh, !!isOn(sp.dataset.vfh)); });
    const refresh = async () => {
      const qs = filterQs();
      qs.set("page", F.page); qs.set("size", F.group ? 1 : F.size);
      let d, g = null;
      try {
        [d, g] = await Promise.all([api("/vulns?" + qs), F.group ? api("/vulns/grouped?" + groupQs()) : null]);
      } catch (e) { if (!viewStale(v) && $("#v-body")) { $("#v-body").innerHTML = emptyRow(11, `Could not load findings: ${e.message}`); $("#v-group").innerHTML = `<div class="px-5 py-10 text-center text-[13px] text-crit">Could not load findings: ${esc(e.message)}</div>`; } return; }
      if (viewStale(v) || !$("#v-body")) return;   // the reader left the page while the request was in flight
      draw(d, g);
    };
    /* the filters on screen as query parameters — shared by the list, the grouped view and the CSV export */
    const filterQs = () => {
      const qs = new URLSearchParams({ q: F.q, status: F.status.length ? F.status.join("|") : "all" });
      if (F.severity.length) qs.set("severity", F.severity.map((x) => (x === "info" ? "info|unknown" : x)).join("|"));
      if (F.engines.length) qs.set("source", F.engines.join("|"));
      if (F.category.length) qs.set("category", F.category.join("|"));
      if (F.exploit.length) qs.set("exploit", F.exploit.join("|"));
      if (F.evidence) qs.set("evidence", F.evidence);
      if (F.cve) qs.set("cve", F.cve); if (F.cvss) qs.set("cvss_min", F.cvss); if (F.cveid) qs.set("cve_id", F.cveid);
      if (F.asset) qs.set("asset", F.asset); if (F.first) qs.set("first_days", F.first); if (F.last) qs.set("last_days", F.last);
      if (F.port) qs.set("port", F.port);
      if (F.sort && !F.group) { qs.set("sort", F.sort); qs.set("dir", F.dir); }
      return qs;
    };
    const groupQs = () => { const qs = filterQs(); qs.set("page", F.page); qs.set("size", F.size); qs.set("sort", F.gsort || "severity"); qs.set("dir", F.dir); return qs; };
    const SORTS = [["", "Severity"], ["kev", "Known exploited, then EPSS"], ["epss", "EPSS"], ["cvss", "CVSS"], ["first_seen", "First seen"], ["last_seen", "Last seen"], ["ip", "Host"], ["port", "Port"], ["name", "Finding"], ["cve", "CVE id"], ["source", "Source"]];
    const GSORTS = [["severity", "Severity"], ["hosts", "Hosts affected"], ["kev", "Known exploited, then EPSS"], ["epss", "EPSS"], ["cvss", "CVSS"], ["first_seen", "First seen"], ["last_seen", "Last seen"], ["name", "Finding"], ["cve", "CVE id"]];
    const paintTools = () => {
      v.querySelectorAll("[data-vgrp]").forEach((b) => b.className = `px-3 rounded-md text-[12.5px] font-medium transition-colors ${(b.dataset.vgrp === "1") === !!F.group ? "bg-white text-fg shadow-sm" : "text-muted hover:text-fg"}`);
      const list = F.group ? GSORTS : SORTS, cur = F.group ? (F.gsort || "severity") : F.sort;
      $("#v-sort").innerHTML = list.map(([k, l]) => `<option value="${k}" ${k === cur ? "selected" : ""}>${l}</option>`).join("");
      $("#v-dir").innerHTML = ph(F.dir === "asc" ? "sort-ascending" : "sort-descending", "text-[15px]");
      $("#v-dir").title = F.dir === "asc" ? "Lowest / oldest first — click to reverse" : "Highest / newest first — click to reverse";
      $("#v-group").classList.toggle("hidden", !F.group); $("#v-list").classList.toggle("hidden", !!F.group);
      $("#v-total-l").textContent = F.group ? "distinct findings" : "findings";
    };
    v.querySelectorAll("[data-vgrp]").forEach((b) => b.onclick = () => { F.group = b.dataset.vgrp === "1"; F.page = 1; paintTools(); refresh(); });
    $("#v-sort").onchange = (e) => { if (F.group) F.gsort = e.target.value; else F.sort = e.target.value; F.page = 1; refresh(); };
    $("#v-dir").onclick = () => { F.dir = F.dir === "asc" ? "desc" : "asc"; F.page = 1; paintTools(); refresh(); };
    $("#v-export").onclick = async () => {
      const b = $("#v-export"), qs = F.group ? groupQs() : filterQs(); qs.delete("page"); qs.delete("size"); if (F.group) qs.set("group", "1");
      const prev = b.innerHTML; b.disabled = true; b.innerHTML = `${ph("circle-notch", "spin text-[14px]")}Preparing…`;
      try {
        const r = await fetch("/api/easm/vulns/export?" + qs, { credentials: "same-origin", headers: { ...(typeof authHeaders === "function" ? authHeaders() : {}) } });
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
        const blob = await r.blob(), url = URL.createObjectURL(blob), a = document.createElement("a");
        a.href = url; a.download = (r.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "easm-findings.csv";
        document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 4000);
        toast(`Exported ${F.group ? "grouped findings" : "findings"} as CSV`);
      } catch (e) { toast(`Could not export: ${e.message}`, true); }
      finally { b.disabled = false; b.innerHTML = prev; }
    };
    paintTools();
    /* a column's filter: a small popover with that column's own values (checkboxes, one choice, or text) */
    const openFilter = (anchor, key) => {
      const checks = (name, items, sel) => `<div class="px-1 pb-1 max-h-60 overflow-y-auto">${items.length ? items.map(([k, l]) => `<label class="flex items-center gap-2.5 px-2 py-1.5 rounded-md hover:bg-surface2 cursor-pointer"><input type="checkbox" data-c="${name}" value="${esc(k)}" ${sel.includes(k) ? "checked" : ""} class="size-4 accent-[#2b4bf2]"/><span class="truncate">${esc(l)}</span></label>`).join("") : `<div class="px-2 py-2 text-[12px] text-muted">No values yet.</div>`}</div>`;
      const radios = (name, items, cur) => `<div class="px-1 pb-1">${items.map(([k, l]) => `<label class="flex items-center gap-2.5 px-2 py-1.5 rounded-md hover:bg-surface2 cursor-pointer"><input type="radio" name="vf-${name}" data-r="${name}" value="${esc(k)}" ${String(cur) === String(k) ? "checked" : ""} class="size-4 accent-[#2b4bf2]"/><span>${esc(l)}</span></label>`).join("")}</div>`;
      const sub = (t) => `<div class="px-3 pt-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-muted">${t}</div>`;
      const text = (name, val, ph_) => `<div class="px-2 pb-2"><input data-t="${name}" value="${esc(val)}" placeholder="${esc(ph_)}" class="h-9 w-full rounded-md border border-border px-2.5 text-[13px] outline-none focus:border-borderStrong"/></div>`;
      const body = {
        severity: () => checks("severity", SEVS.map(([k, l]) => [k, l]), F.severity),
        cve: () => sub("Identifier") + radios("cve", [["", "Any"], ["only", "Has a CVE"], ["none", "No CVE (configuration, crypto, end-of-life)"]], F.cve)
          + sub("CVSS") + radios("cvss", [["", "Any score"], ["9", "9.0 or higher"], ["7", "7.0 or higher"], ["4", "4.0 or higher"]], F.cvss),
        finding: () => sub("Finding contains") + text("q", F.q, "name, CVE or plugin"),
        asset: () => sub("IP, host name or ASN contains") + text("asset", F.asset, "e.g. 45.33. or scanme") + sub("Port") + text("port", F.port, "e.g. 443"),
        exploit: () => checks("exploit", EXPLOIT, F.exploit),
        category: () => checks("category", (facets.categories || []).map((x) => [x, x]), F.category),
        first: () => radios("first", DAYS, F.first),
        last: () => radios("last", DAYS, F.last),
        source: () => sub("Engines that reported it") + checks("engines", (facets.sources || []).map((x) => [x, x]), F.engines),
        status: () => checks("status", STATUSES, F.status),
      }[key];
      if (!body) return;
      const pop = qsMenu(anchor, `${body()}<div class="flex items-center justify-between gap-2 border-t border-border mt-1 px-2 pt-2 pb-1"><button type="button" data-fx class="h-8 px-2.5 rounded-md text-[12.5px] text-muted hover:text-fg hover:bg-surface2">Clear</button><button type="button" data-fok class="h-8 px-3.5 rounded-md bg-accent text-white text-[12.5px] font-medium hover:bg-accent/90">Apply</button></div>`);
      const read = () => {
        const got = {};
        pop.querySelectorAll("[data-c]").forEach((x) => { (got[x.dataset.c] = got[x.dataset.c] || []); if (x.checked) got[x.dataset.c].push(x.value); });
        pop.querySelectorAll("[data-r]:checked").forEach((x) => { got[x.dataset.r] = x.value; });
        pop.querySelectorAll("[data-t]").forEach((x) => { got[x.dataset.t] = x.value.trim(); });
        return got;
      };
      const apply = (vals) => { Object.assign(F, vals); if (key === "finding") $("#v-q").value = F.q; F.page = 1; pop.remove(); refresh(); };
      pop.querySelector("[data-fok]").onclick = () => apply(read());
      pop.querySelector("[data-fx]").onclick = () => apply({ severity: { severity: [] }, cve: { cve: "", cvss: "", cveid: "" }, finding: { q: "" }, asset: { asset: "", port: "" }, exploit: { exploit: [] }, category: { category: [] }, first: { first: "" }, last: { last: "" }, source: { engines: [] }, status: { status: ["open"] } }[key]);
      pop.querySelectorAll("[data-t]").forEach((x) => { x.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); apply(read()); } }; setTimeout(() => x.focus(), 0); });
    };
    v.querySelector("thead").addEventListener("click", (e) => { const b = e.target.closest("[data-vf]"); if (b) { e.stopPropagation(); openFilter(b, b.dataset.vf); } });
    const draw = (d, g) => {
      const c = d.counts || {};
      facets = { sources: d.sources || [], categories: d.categories || [] };
      paintHeads();
      const tile = (k, l, tone, n, on) => `<button data-sevf="${k}" aria-pressed="${on}" class="card px-3.5 py-3 text-left transition-colors ${on ? "!border-accent/50 bg-accent/[.06]" : "hover:border-borderStrong"}"><div class="flex items-center justify-between text-[12px] ${on ? "text-fg" : "text-muted"}">${l}${on ? ph("check", "text-[12px] text-accent") : ""}</div><div class="text-[24px] leading-tight font-semibold tnum mt-0.5 ${tone}">${fmt(n || 0)}</div></button>`;
      $("#v-counts").innerHTML = SEVS.map(([k, l, tone]) => tile(k, l, tone, c[k], F.severity.includes(k))).join("")
        + tile("kev", "Known exploited", "text-crit", c.kev, F.exploit.length === 1 && F.exploit[0] === "kev");
      $("#v-counts").querySelectorAll("[data-sevf]").forEach((b) => b.onclick = () => { const k = b.dataset.sevf;
        if (k === "kev") F.exploit = F.exploit.length === 1 && F.exploit[0] === "kev" ? [] : ["kev"];
        else F.severity = F.severity.includes(k) ? F.severity.filter((x) => x !== k) : [...F.severity, k];
        F.page = 1; refresh(); });
      const es = d.evidence || {};
      const passiveElsewhere = F.evidence === "active" && !d.rows.length && (es.passive || 0) > 0;
      // the Active view leaves version-matched CVEs out: say how many and offer them, above the table
      const vmN = F.evidence === "active" ? (es.unverified || 0) : 0;
      let vmBar = $("#v-vmbar");
      if (!vmBar) { vmBar = el(`<div id="v-vmbar" class="hidden"></div>`); $("#v-chips").before(vmBar); }
      vmBar.className = vmN ? "flex flex-wrap items-center gap-2 rounded-xl border border-info/25 bg-info/[.05] px-4 py-2.5 text-[12.5px]" : "hidden";
      vmBar.innerHTML = vmN ? `${ph("info", "text-[15px] text-info")}<span class="text-fg2"><b class="text-fg tnum">${fmt(vmN)}</b> more finding${vmN === 1 ? "" : "s"} come from matching the service versions our scan read against known CVEs. No probe proved them, so they are not in Active.</span>
        <button type="button" data-ev-go="unverified" class="ml-auto h-7 px-3 rounded-lg border border-info/30 bg-white text-[12px] font-medium text-info hover:bg-info/10">Show version matches</button><button type="button" data-ev-go="" class="h-7 px-3 rounded-lg border border-border bg-white text-[12px] font-medium text-fg2 hover:border-borderStrong">Show all</button>` : "";
      vmBar.querySelectorAll("[data-ev-go]").forEach((b) => b.onclick = () => { F.evidence = b.dataset.evGo; F.page = 1; refresh(); });
      $("#v-total").textContent = fmt(d.total);
      // Version-matched CVEs (a service version looked up in the CVE databases, no probe proved it) are neither active
      // nor passive: they get their own choice, and "All" counts them, so they can never vanish from every view.
      const evOpts = [["", "All", es.active != null && es.passive != null ? (es.active || 0) + (es.passive || 0) + (es.unverified || 0) : null], ["active", "Active", es.active],
        ...((es.unverified || 0) || F.evidence === "unverified" ? [["unverified", "Version match", es.unverified]] : []), ["passive", "Passive", es.passive]];
      $("#v-ev").innerHTML = evOpts.map(([k, l, n]) =>
        `<button type="button" data-ev="${k}" title="${k === "active" ? "Confirmed by our own scanners" : k === "passive" ? "Reported by third-party intelligence, not confirmed by a scan" : k === "unverified" ? "A service version our scan read, matched to known CVEs — likely, but no probe proved the flaw" : "Every source"}" class="px-3 rounded-md text-[12.5px] font-medium transition-colors ${F.evidence === k ? "bg-white text-fg shadow-sm" : "text-muted hover:text-fg"}">${l}${n != null ? `<span class="ml-1.5 tnum text-[11px] ${F.evidence === k ? "text-muted" : "text-muted/70"}">${fmt(n)}</span>` : ""}</button>`).join("");
      $("#v-ev").querySelectorAll("[data-ev]").forEach((b) => b.onclick = () => { F.evidence = b.dataset.ev; F.page = 1; refresh(); });
      // every filter that is set, as one removable chip each; the defaults (open, active) are not repeated here
      const chipB = (label, clear) => ({ label, clear });
      const chips = [
        ...F.severity.map((k) => chipB(`Severity: ${k}`, () => { F.severity = F.severity.filter((x) => x !== k); })),
        ...(isOn("status") ? [chipB(`Status: ${F.status.length ? F.status.map((x) => (Object.fromEntries(STATUSES))[x] || x).join(", ") : "any"}`, () => { F.status = ["open"]; })] : []),
        ...F.engines.map((x) => chipB(`Engine: ${x}`, () => { F.engines = F.engines.filter((y) => y !== x); })),
        ...F.category.map((x) => chipB(`Tag: ${x}`, () => { F.category = F.category.filter((y) => y !== x); })),
        ...F.exploit.map((x) => chipB(`Exploit: ${(Object.fromEntries(EXPLOIT))[x] || x}`, () => { F.exploit = F.exploit.filter((y) => y !== x); })),
        ...(F.cve ? [chipB(F.cve === "only" ? "Has a CVE" : "No CVE", () => { F.cve = ""; })] : []),
        ...(F.cvss ? [chipB(`CVSS ≥ ${F.cvss}`, () => { F.cvss = ""; })] : []),
        ...(F.cveid ? [chipB(F.cveid, () => { F.cveid = ""; })] : []),
        ...(F.asset ? [chipB(`Asset: ${F.asset}`, () => { F.asset = ""; })] : []),
        ...(F.port ? [chipB(`Port: ${F.port}`, () => { F.port = ""; })] : []),
        ...(F.first ? [chipB(`First seen: ${DAYL[F.first]}`, () => { F.first = ""; })] : []),
        ...(F.last ? [chipB(`Last seen: ${DAYL[F.last]}`, () => { F.last = ""; })] : []),
      ];
      $("#v-chips").innerHTML = chips.length ? chips.map((ch, i) => `<button data-chip="${i}" class="inline-flex items-center gap-1.5 h-7 pl-2.5 pr-2 rounded-full border border-accent/30 bg-accent/[.07] text-[12px] text-accent hover:bg-accent/15 transition-colors">${esc(ch.label)}${ph("x", "text-[11px]")}</button>`).join("")
        + `<button id="v-clear" class="h-7 px-2 text-[12px] text-muted hover:text-fg">Clear all</button>` : "";
      $("#v-chips").querySelectorAll("[data-chip]").forEach((b) => b.onclick = () => { chips[+b.dataset.chip].clear(); F.page = 1; refresh(); });
      const clr = $("#v-clear"); if (clr) clr.onclick = () => { Object.assign(F, { ...DEF, evidence: F.evidence, status: ["open"], severity: [], engines: [], category: [], exploit: [] }); $("#v-q").value = ""; refresh(); };
      const any = chips.length || F.q || F.evidence;
      const rowTr = (r) => {
        const cve = /^CVE-/i.test(r.vuln_id);
        const exploited = r.kev || (r.epss && r.epss >= 0.5);
        const exploitCell = exploited
          ? `<span class="inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#b3261e;background:#fbe9e1">${ph("warning-octagon", "text-[12px]")}${r.kev ? "KEV" : "Likely"}</span>`
          : `<span class="text-[12px] text-muted">No</span>`;
        const tags = [r.category, !cve && r.cvss ? "CVSS " + r.cvss : "", r.epss ? "EPSS " + Math.round(r.epss * 100) + "%" : ""].filter(Boolean).slice(0, 3).map((t) => chip(t)).join("");
        const stCls = r.status === "open" ? "border-good/30 text-good bg-good/5" : r.status === "fixed" ? "border-border text-muted bg-surface" : "border-warn/30 text-warn bg-warn/5";
        const stNorm = r.status === "accepted" ? "in-progress" : (r.status || "open");
        return `<tr class="border-b border-border/50 last:border-0 align-top">
          <td class="pl-4 pr-1 py-3.5"><input type="checkbox" data-vck="${r.id}" class="size-4 accent-[#2b4bf2]"/></td>
          <td class="pl-2 pr-2 py-3.5">${badge(r.severity)}</td>
          <td class="px-2 py-3.5 whitespace-nowrap">${cve
            ? `<button data-cvef="${esc(r.vuln_id.toUpperCase())}" class="font-mono text-[12px] font-medium ${F.cveid === r.vuln_id.toUpperCase() ? "text-accent" : "text-fg"} hover:text-accent hover:underline" title="Show every asset with ${esc(r.vuln_id.toUpperCase())}">${esc(r.vuln_id.toUpperCase())}</button>
               <div class="text-[11px] text-muted tnum mt-0.5">${r.cvss ? "CVSS " + r.cvss : "no score"}</div>`
            : `<span class="text-[12px] text-muted" title="Configuration / weak-crypto / end-of-life checks have no CVE">—</span>`}</td>
          <td data-open="${r.id}" class="cell-wrap px-2 py-3.5 cursor-pointer group"><div class="flex items-start gap-x-1 min-w-0">${r.kev ? `<span class="shrink-0 mt-0.5">${kev()}</span>` : ""}<span class="text-[13.5px] font-medium leading-snug whitespace-normal break-words line-clamp-2 group-hover:text-accent transition-colors" title="${esc(r.name)}">${esc(r.name)}</span></div>
            <div class="text-[12px] text-muted mt-1 leading-snug whitespace-normal break-words line-clamp-1" title="${esc(r.remediation || "")}">${esc(r.remediation || (cve ? "" : r.vuln_id))}</div>
            ${String(r.name || "").length > 110 || String(r.remediation || "").length > 90 ? `<span class="inline-block mt-0.5 text-[12px] font-medium text-accent group-hover:underline">See more</span>` : ""}</td>
          <td class="px-2 py-3.5">${ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")}<div class="text-[11.5px] text-muted mt-0.5 truncate" title="${esc(r.hostname || r.asn || "")}">${esc(r.hostname || r.asn || "")}</div></td>
          <td class="px-2 py-3.5 whitespace-nowrap">${exploitCell}</td>
          <td class="px-2 py-3.5"><div class="flex flex-wrap items-center gap-1">${tags}</div></td>
          <td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.first_seen)}</td><td class="px-2 py-3.5 text-fg2 tnum whitespace-nowrap">${dshort(r.last_seen)}</td>
          <td class="px-2 py-3.5"><div class="flex flex-wrap items-start gap-1.5">${srcCell(r)}</div></td>
          <td class="pl-2 pr-5 py-3.5"><select data-vuln="${r.id}" class="h-8 w-full max-w-full rounded-lg border px-2 text-[12px] outline-none cursor-pointer ${stCls}">${[["open", "Open"], ["in-progress", "In Progress"], ["fixed", "Fixed"]].map(([s, l]) => `<option ${s === stNorm ? "selected" : ""} value="${s}">${l}</option>`).join("")}</select></td></tr>`; };
      $("#v-body").innerHTML = d.rows.map(rowTr).join("") || emptyRow(11,
        passiveElsewhere ? `No active findings match. ${fmt(es.passive)} passive finding${es.passive === 1 ? "" : "s"} are reported by third-party intelligence but not confirmed by our scans — choose Passive to review them.`
          : any ? "No findings match these filters." : "No findings yet.", any ? null : ["Run a scan", "#dashboard"]);
      $("#v-body").querySelectorAll("[data-cvef]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); F.cveid = F.cveid === b.dataset.cvef ? "" : b.dataset.cvef; F.page = 1; refresh(); });
      // multi-select + bulk status
      const selected = new Set();
      const syncBulk = () => { const n = selected.size; const bar = $("#v-bulk"); bar.classList.toggle("hidden", !n); bar.classList.toggle("flex", !!n); if (n) $("#v-bulk-n").textContent = `${n} finding${n === 1 ? "" : "s"} selected`; const all = $("#v-all"); if (all) all.checked = n > 0 && n === $("#v-body").querySelectorAll("[data-vck]").length; };
      $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => cb.onchange = () => { cb.checked ? selected.add(cb.dataset.vck) : selected.delete(cb.dataset.vck); syncBulk(); });
      $("#v-all").onchange = (e) => { $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => { cb.checked = e.target.checked; cb.checked ? selected.add(cb.dataset.vck) : selected.delete(cb.dataset.vck); }); syncBulk(); };
      $("#v-bulk-clear").onclick = () => { selected.clear(); $("#v-body").querySelectorAll("[data-vck]").forEach((cb) => cb.checked = false); syncBulk(); };
      syncBulk();   // a repaint starts with nothing selected — hide the bar and untick "select all" left over from the last page
      $("#v-bulk").querySelectorAll("[data-bulk]").forEach((b) => b.onclick = async () => { if (!selected.size) return; try { const r = await api("/vulns/bulk", { method: "POST", body: { ids: [...selected], status: b.dataset.bulk } }); toast(`${plural(r.updated || 0, "finding")} moved to ${b.textContent.trim().toLowerCase()}`); selected.clear(); refresh(); } catch (e) { toast(`Could not update the selected findings: ${e.message}`, true); } });
      $("#v-body").querySelectorAll("[data-vuln]").forEach((s) => s.onchange = async () => {
        s.disabled = true;
        try { await api("/vulns/" + s.dataset.vuln, { method: "PUT", body: { status: s.value } }); toast(`Finding moved to ${s.options[s.selectedIndex].text.toLowerCase()}`); }
        catch (e) { toast(`Could not update the finding: ${e.message}`, true); }
        refresh(); });
      const byId = Object.fromEntries(d.rows.map((r) => [String(r.id), r]));
      $("#v-body").querySelectorAll("[data-open]").forEach((td) => td.onclick = () => { const row = byId[td.dataset.open]; if (row) openVuln(row); });
      if (g) { drawGroups(g, any); return; }
      const from = d.total ? (F.page - 1) * F.size + 1 : 0, to = Math.min(d.total, F.page * F.size);
      pager($("#v-pager"), from, to, d.total);
    };
    /* pager shared by the list and the grouped view: range, page size, previous / next */
    const pager = (box, from, to, total) => {
      box.innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(total)}</span><div class="flex items-center gap-2">
        <label class="inline-flex items-center gap-1.5">Rows <select data-psize class="h-8 rounded-lg border border-border bg-surface px-1.5 text-[12.5px] text-fg2 outline-none cursor-pointer">${[25, 50, 100, 200].map((n) => `<option ${n === F.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
        <button data-pg="-1" ${F.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${F.page}</span><button data-pg="1" ${to >= total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      box.querySelectorAll("[data-pg]").forEach((b) => b.onclick = () => { F.page += +b.dataset.pg; refresh(); });
      box.querySelector("[data-psize]").onchange = (e) => { F.size = +e.target.value || 25; F.page = 1; refresh(); };
    };
    /* group by finding: one row per CVE / check across hosts; a click opens the list filtered to that finding */
    const drawGroups = (g, any) => {
      $("#v-total").textContent = fmt(g.total);
      const box = $("#v-group");
      const row = (r) => {
        const cve = /^CVE-/i.test(r.vuln_id || "");
        const ex = r.kev ? `<span class="inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#b3261e;background:#fbe9e1">${ph("warning-octagon", "text-[12px]")}KEV</span>`
          : r.epss >= 0.5 ? `<span class="inline-flex items-center rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium" style="color:#b3261e;background:#fbe9e1">Likely</span>` : `<span class="text-[12px] text-muted">No</span>`;
        const ports = r.ports || [];
        return `<tr class="border-b border-border/50 last:border-0 align-top hover:bg-surface2/40">
          <td class="pl-4 pr-2 py-3">${badge(r.severity)}</td>
          <td class="px-2 py-3 whitespace-nowrap">${cve ? `<span class="font-mono text-[12px] font-medium">${esc(r.vuln_id.toUpperCase())}</span>` : `<span class="font-mono text-[11.5px] text-muted">${esc(r.vuln_id)}</span>`}<div class="text-[11px] text-muted tnum mt-0.5">${r.cvss ? "CVSS " + r.cvss : "no score"}${r.epss ? ` · EPSS ${Math.round(r.epss * 100)}%` : ""}</div></td>
          <td class="cell-wrap px-2 py-3"><button data-gopen="${esc(r.vuln_id)}" class="text-left text-[13.5px] font-medium leading-snug hover:text-accent">${esc(r.name || r.vuln_id)}</button>
            <div class="text-[12px] text-muted mt-1 line-clamp-1" title="${esc(r.remediation || "")}">${esc(r.remediation || "")}</div></td>
          <td class="px-2 py-3 text-right"><button data-gopen="${esc(r.vuln_id)}" class="text-[15px] font-semibold tnum hover:text-accent" title="Show the ${fmt(r.instances)} instance(s)">${fmt(r.hosts)}</button><div class="text-[11px] text-muted tnum">${r.instances !== r.hosts ? plural(r.instances, "instance") : ""}</div></td>
          <td class="px-2 py-3"><div class="flex flex-wrap gap-x-2 gap-y-0.5">${(r.sample_ips || []).map((ip) => ipLink(ip)).join("")}${r.hosts > (r.sample_ips || []).length ? `<span class="text-[11.5px] text-muted">+${fmt(r.hosts - (r.sample_ips || []).length)} more</span>` : ""}</div></td>
          <td class="px-2 py-3"><div class="flex flex-wrap">${ports.slice(0, 5).map((p_) => chip(":" + p_)).join("")}${ports.length > 5 ? `<span class="text-[11px] text-muted">+${ports.length - 5}</span>` : ""}</div></td>
          <td class="px-2 py-3 whitespace-nowrap">${ex}</td>
          <td class="px-2 py-3 text-fg2 tnum whitespace-nowrap">${dshort(r.first_seen)}<div class="text-[11px] text-muted">last ${dshort(r.last_seen)}</div></td>
          <td class="pl-2 pr-4 py-3"><div class="flex flex-wrap">${(r.engines || []).map((e) => chip(e)).join("")}</div></td></tr>`; };
      box.innerHTML = `<div class="overflow-x-auto"><table class="vuln-table w-full table-fixed text-[13px] min-w-[1000px]"><thead><tr class="border-b border-border bg-[#fafbfc] text-left">
          <th style="width:8%" class="pl-4 pr-2 py-3 text-[12px] font-medium text-fg2">Severity</th><th style="width:12%" class="px-2 py-3 text-[12px] font-medium text-fg2">CVE / check</th><th class="px-2 py-3 text-[12px] font-medium text-fg2">Finding</th>
          <th style="width:7%" class="px-2 py-3 text-[12px] font-medium text-fg2 text-right">Hosts</th><th style="width:15%" class="px-2 py-3 text-[12px] font-medium text-fg2">Sample hosts</th><th style="width:9%" class="px-2 py-3 text-[12px] font-medium text-fg2">Ports</th>
          <th style="width:7%" class="px-2 py-3 text-[12px] font-medium text-fg2">Exploit</th><th style="width:8%" class="px-2 py-3 text-[12px] font-medium text-fg2">First seen</th><th style="width:9%" class="pl-2 pr-4 py-3 text-[12px] font-medium text-fg2">Source</th></tr></thead>
        <tbody>${g.rows.map(row).join("") || emptyRow(9, any ? "No findings match these filters." : "No findings yet.", any ? null : ["Run a scan", "#dashboard"])}</tbody></table></div>
        <div id="v-gpager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div>`;
      box.querySelectorAll("[data-gopen]").forEach((b) => b.onclick = () => {
        const id = b.dataset.gopen;
        if (/^CVE-/i.test(id)) { F.cveid = id.toUpperCase(); } else { F.q = id; $("#v-q").value = id; }
        F.group = false; F.page = 1; paintTools(); refresh(); });
      const from = g.total ? (F.page - 1) * F.size + 1 : 0, to = Math.min(g.total, F.page * F.size);
      pager($("#v-gpager", box), from, to, g.total);
    };
    $("#v-q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { F.q = e.target.value; F.page = 1; refresh(); }, 280); };
    await refresh();
    // Shareable evidence deep-link: #vulns?open=<id|vuln_id> auto-opens the drawer.
    const rq = state.routeQuery || {};
    if (rq.open) {
      const all = await api("/vulns?size=500&status=" + encodeURIComponent(F.status.length ? F.status.join("|") : "all")).catch(() => ({ rows: [] }));
      const row = (all.rows || []).find((r) => String(r.id) === String(rq.open) || r.vuln_id === rq.open);
      if (row) { openVuln(row); delete state.routeQuery.open; }
    }
  },

  async changes(v) { await tableView(v, "changes", "/changes", [
    ["at", "When", (r) => `<span class="text-fg2 whitespace-nowrap">${rel(r.at)}</span>`],
    ["kind", "Change", (r) => { const m = devStyle(r.kind); return `<span class="inline-block rounded-md px-2 py-1 text-[11.5px] font-medium leading-tight ${m.cls}">${esc(m.tag)}</span>`; }],
    ["ip", "Host", (r) => ipLink(r.ip, r.port ? `<span class="font-mono text-[12px] text-muted">:${r.port}</span>` : "")],
    ["asn", "ASN", (r) => `<span class="font-mono text-fg2">${esc(r.asn || "—")}</span>`],
    ["detail", "Detail", (r) => { const cve = eventCve(r); return `<div class="max-w-[560px]"><div class="flex flex-wrap items-center gap-1.5">
      <span class="text-[13px] font-medium text-fg">${esc(eventTitle(r))}</span>
      ${cve && !eventTitle(r).includes(cve) ? `<span class="rounded border border-border bg-surface2 px-1.5 py-0.5 font-mono text-[11px] text-fg2">${esc(cve)}</span>` : ""}</div>
      <span class="block text-[12.5px] text-muted mt-0.5 truncate" title="${esc(r.detail)}">${esc(eventLine(r))} <button type="button" data-open-event="C${esc(r.id)}" class="text-[12px] font-medium text-accent hover:underline">Details</button></span></div>`; }],
    ["evidence", "Source", (r) => `<span class="flex flex-wrap items-center gap-1.5 max-w-[210px]">${srcCell(r)}</span>`],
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
            <div class="flex flex-wrap items-center gap-3 mt-2 text-[12px] text-muted">${a.ip ? `<span>${ipLink(a.ip, a.port ? `<span class="font-mono text-muted">:${a.port}</span>` : "")}</span>` : ""}<span>${rel(a.at)}</span>${deliveryRows(a.delivery).filter((d) => d.tone !== "muted" || d.status === "Switched off").map((d) => `<span class="${d.tone === "good" ? "text-good" : d.tone === "crit" ? "text-crit" : "text-muted"}" title="${esc(d.detail)}">${d.short}: ${d.status.toLowerCase()}</span>`).join("")}${a.remark ? `<span>Closure: ${esc(a.remark)}</span>` : ""}</div></div>
          <div class="flex items-center gap-1.5 shrink-0">${tab === "open" ? `<button data-ack="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Acknowledge</button><button data-close="${a.id}" class="h-8 px-2.5 rounded-lg text-[12px] text-muted hover:text-fg transition-colors">Close</button>` : `<button data-reopen="${a.id}" class="btn btn-ghost h-8 px-3 text-[12px]">Reopen</button>`}</div></li>`).join("")}</ul>`
        : `<div class="px-5 py-16 text-center"><span class="inline-grid place-items-center size-11 rounded-2xl bg-good/10 text-good mb-3">${ph("check-circle", "text-[24px]")}</span><div class="text-[14px] font-medium">${tab === "open" ? "No open alerts" : "Nothing here"}</div><div class="text-[12.5px] text-muted mt-1">${tab === "open" ? "A new open port, a new finding or an expiring certificate will appear here." : "Items you triage move to this tab."}</div></div>`}</div></div>`;
    v.querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => { state.alertTab = b.dataset.tab; render(); });
    // every triage action reports what happened; a failed request leaves the row as it was and says why
    const triage = async (btn, id, body, done) => {
      btn.disabled = true;
      try { await api("/alerts/" + id, { method: "PUT", body }); toast(done); render(); }
      catch (e) { toast(`Could not update the alert: ${e.message}`, true); btn.disabled = false; }
    };
    $("#ack-all")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      if (!(await askConfirm({ title: "Acknowledge every open alert?", icon: "checks", verb: `Acknowledge ${plural(c.open || data.rows.length, "alert")}`,
        body: "They move to the Acknowledged tab. Nothing is closed and no remark is recorded." }))) return;
      btn.disabled = true;
      try { await api("/alerts/ack-all", { method: "POST" }); toast("All open alerts acknowledged"); render(); }
      catch (err) { toast(`Could not acknowledge the alerts: ${err.message}`, true); btn.disabled = false; }
    });
    v.querySelectorAll("[data-ack]").forEach((b) => b.onclick = () => triage(b, b.dataset.ack, { status: "ack" }, "Alert acknowledged"));
    v.querySelectorAll("[data-close]").forEach((b) => b.onclick = async () => {
      const remark = await askText({ title: "Close this alert", label: "Closure remark", multiline: true, verb: "Close alert", icon: "seal-check",
        hint: "Say why it is closed — accepted, a false positive, or handled elsewhere. The remark is kept in the triage history.",
        placeholder: "e.g. Expected — port opened for the new VPN gateway, change CHG-1042." });
      if (remark) triage(b, b.dataset.close, { status: "closed", remark }, "Alert closed with your remark");
    });
    v.querySelectorAll("[data-reopen]").forEach((b) => b.onclick = () => triage(b, b.dataset.reopen, { status: "open" }, "Alert reopened"));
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
  /* ---------- Inventory → Technologies: what the surface is built with, and which assets expose it ---------- */
  async technologies(v) {
    const d = await api("/technologies");
    if (viewStale(v)) return;
    const TERM = [/nginx|apache|iis|httpd|litespeed|caddy|openresty|tomcat|envoy|traefik|jetty|gunicorn|unicorn/i, /wordpress|drupal|joomla|magento|shopify|wix|squarespace|typo3|ghost|contentful/i,
      /react|next\.?js|angular|vue|svelte|node\.?js|express|spring|laravel|django|flask|rails|asp\.?net|dotnet|jquery|bootstrap|tailwind|nuxt|gatsby/i,
      /php|python|ruby|perl|java|golang|\bgo\b|rust|scala/i, /google analytics|gtag|hotjar|matomo|segment|mixpanel|plausible|clarity/i,
      /cloudflare|akamai|sucuri|imperva|waf|recaptcha|hsts|mod_security/i, /mysql|postgres|mongo|redis|elastic|oracle|mssql|mariadb|memcached/i,
      /cloudfront|fastly|vercel|netlify|heroku|azure|amazon|aws|google cloud|digitalocean/i];
    const CATS = ["Web server", "CMS", "Framework / JS", "Language", "Analytics", "Security", "Database", "CDN / cloud", "Other"];
    const catOf = (name) => { const i = TERM.findIndex((re) => re.test(name)); return i < 0 ? "Other" : CATS[i]; };
    const rows = (d.rows || []).map((r) => ({ ...r, cat: catOf(r.name) }));
    const cats = CATS.filter((c) => rows.some((r) => r.cat === c));
    const rq = state.routeQuery || {};
    // several categories and several technologies can be picked; the asset list shows services with any (or all) of them
    let q = rq.q || "", match = "any";
    const cats_ = new Set(String(rq.cat || "").split("|").filter(Boolean));
    const sel = new Set(String(rq.tech || "").split("|").filter(Boolean).map((x) => x.toLowerCase()));
    const icon = (n) => brandIcon(n, 26) || ph("stack", "text-[26px] text-[#9aa1ab]");
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card p-5 flex flex-wrap items-center gap-5">
        <span class="size-11 rounded-2xl bg-[#eef3fb] text-[#2f6bed] grid place-items-center shrink-0">${ph("stack", "text-[22px]")}</span>
        <div class="min-w-0 flex-1 basis-[280px]"><div class="text-[17px] font-semibold text-[#17181c]">Technologies on your surface</div>
          <div class="text-[12.5px] text-muted mt-1">Pick one or more technologies to see the assets exposing them. Categories can be combined too.</div></div>
        <div class="flex gap-6 text-right shrink-0"><div><div class="text-[28px] leading-none font-semibold tnum">${fmt(d.total)}</div><div class="text-[11.5px] text-muted mt-1">technologies</div></div>
          <div><div class="text-[28px] leading-none font-semibold tnum">${fmt(d.hosts)}</div><div class="text-[11.5px] text-muted mt-1">web hosts</div></div></div></div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="relative">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="tech-q" value="${esc(q)}" placeholder="Search technologies" class="h-9 w-[240px] rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong"/></div>
        <div class="flex flex-wrap items-center gap-1">${cats.map((c) => `<button data-cat="${esc(c)}" class="tech-cat h-8 px-3 rounded-full border text-[12.5px] font-medium whitespace-nowrap"></button>`).join("")}</div>
        <span class="ml-auto flex items-center gap-2"><span id="tech-n" class="text-[12px] text-muted tnum"></span>
          <button id="tech-all" class="h-8 px-2.5 rounded-md text-[12px] text-accent hover:bg-accent/10">Select shown</button>
          <button id="tech-none" class="h-8 px-2.5 rounded-md text-[12px] text-muted hover:bg-surface2">Clear</button></span></div>
      <div id="tech-grid" class="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3"></div>
      <section id="tech-assets" class="card overflow-hidden hidden"></section></div>`;
    const grid = $("#tech-grid", v), panel = $("#tech-assets", v), count = $("#tech-n", v);
    const shown = () => { const ql = q.trim().toLowerCase(); return rows.filter((r) => (!cats_.size || cats_.has(r.cat)) && (!ql || r.name.toLowerCase().includes(ql))); };
    const paintCats = () => v.querySelectorAll("[data-cat]").forEach((b) => { const c = b.dataset.cat, on = cats_.has(c), n = rows.filter((r) => r.cat === c).length;
      b.className = `tech-cat h-8 px-3 rounded-full border text-[12.5px] font-medium whitespace-nowrap transition-colors ${on ? "border-accent/50 bg-accent/10 text-accent" : "border-border text-fg2 hover:border-borderStrong"}`;
      b.innerHTML = `${on ? ph("check", "text-[11px] mr-1") : ""}${esc(c)} <span class="tnum opacity-60">${n}</span>`; });
    const paintGrid = () => {
      const list = shown();
      count.textContent = `${fmt(list.length)} of ${fmt(rows.length)}${sel.size ? ` · ${sel.size} selected` : ""}`;
      grid.innerHTML = list.map((r) => { const on = sel.has(r.name.toLowerCase());
        return `<button data-tech="${esc(r.name)}" aria-pressed="${on}" class="card card-hover p-4 text-left flex items-start gap-3 ${on ? "ring-2 ring-accent/50 bg-[#f7faff]" : ""}">
        <span class="size-10 rounded-xl bg-white border border-border grid place-items-center shrink-0">${icon(r.name)}</span>
        <span class="min-w-0 flex-1"><span class="block text-[14px] font-semibold text-[#17181c] truncate" title="${esc(r.name)}">${esc(r.name)}</span>
          <span class="block text-[11.5px] text-muted mt-0.5">${esc(r.cat)}</span>
          <span class="block text-[12px] text-fg2 mt-2 tnum">${fmt(r.count)} service${r.count === 1 ? "" : "s"}</span></span>
        <span class="size-5 rounded-md border grid place-items-center shrink-0 ${on ? "bg-accent border-accent text-white" : "border-border"}">${on ? ph("check", "text-[12px]") : ""}</span></button>`; }).join("")
        || `<div class="card p-10 text-center text-[13px] text-muted col-span-full">No technology matches this filter.</div>`;
      grid.querySelectorAll("[data-tech]").forEach((b) => b.onclick = () => { const k = b.dataset.tech.toLowerCase(); sel.has(k) ? sel.delete(k) : sel.add(k); paintGrid(); paintAssets(); });
    };
    const paintAssets = () => {
      const picked = rows.filter((r) => sel.has(r.name.toLowerCase()));
      if (!picked.length) { panel.classList.add("hidden"); return; }
      const by = new Map();   // ip:port -> {asset, techs}
      picked.forEach((t) => t.assets.forEach((a) => { const k = `${a.ip}:${a.port}`; const e = by.get(k) || { a, techs: [] }; e.techs.push(t.name); by.set(k, e); }));
      const list = [...by.values()].filter((e) => match === "any" || e.techs.length === picked.length);
      panel.classList.remove("hidden");
      panel.innerHTML = `<div class="px-5 py-3 border-b border-border flex flex-wrap items-center gap-2">
          <div class="flex flex-wrap items-center gap-1 min-w-0">${picked.map((t) => `<span class="inline-flex items-center gap-1 h-7 pl-1.5 pr-1 rounded-full border border-border bg-white text-[12px]">${brandIcon(t.name, 14) || ""}${esc(t.name)}<button data-unsel="${esc(t.name)}" class="size-5 grid place-items-center rounded-full text-muted hover:text-fg" aria-label="Remove ${esc(t.name)}">${ph("x", "text-[11px]")}</button></span>`).join("")}</div>
          ${picked.length > 1 ? `<div class="inline-flex p-0.5 rounded-lg bg-[#f1f3f6] ml-1">${[["any", "Any of them"], ["all", "All of them"]].map(([k, l]) => `<button data-match="${k}" class="h-7 px-2.5 rounded-md text-[12px] font-medium ${match === k ? "bg-white shadow-sm ring-1 ring-[#e4e6eb] text-[#17181c]" : "text-[#6b7280]"}">${l}</button>`).join("")}</div>` : ""}
          <span class="ml-auto text-[12px] text-muted tnum">${fmt(list.length)} service${list.length === 1 ? "" : "s"}</span>
          <button id="tech-close" class="text-[12px] text-muted hover:text-fg">Close</button></div>
        <div class="overflow-x-auto"><table class="w-full text-[13px]"><thead><tr class="border-b border-border"><th class="pl-5 pr-2 py-2.5">Asset</th><th class="px-2 py-2.5">Port</th><th class="px-2 py-2.5">Technologies</th><th class="px-2 py-2.5">Page</th><th class="px-2 py-2.5">Server</th></tr></thead>
        <tbody>${list.map(({ a, techs }) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
          <td class="pl-5 pr-2 py-2.5">${ipLink(a.ip)}</td><td class="px-2 py-2.5 font-mono tnum text-fg2">${a.port}<span class="text-muted text-[11px]"> · ${esc(a.scheme)}</span></td>
          <td class="px-2 py-2.5">${techLine(techs, 4)}</td>
          <td class="px-2 py-2.5 text-fg2"><span class="block truncate max-w-[300px]" title="${esc(a.title || a.ip)}">${esc(a.title || "—")}</span></td>
          <td class="px-2 py-2.5 text-fg2"><span class="block truncate max-w-[200px]">${esc(a.server || "—")}</span></td></tr>`).join("")
          || `<tr><td colspan="5" class="px-5 py-8 text-center text-muted">No service runs all of the selected technologies.</td></tr>`}</tbody></table></div>`;
      $("#tech-close", panel).onclick = () => { sel.clear(); panel.classList.add("hidden"); paintGrid(); };
      panel.querySelectorAll("[data-unsel]").forEach((b) => b.onclick = () => { sel.delete(b.dataset.unsel.toLowerCase()); paintGrid(); paintAssets(); });
      panel.querySelectorAll("[data-match]").forEach((b) => b.onclick = () => { match = b.dataset.match; paintAssets(); });
    };
    v.querySelectorAll("[data-cat]").forEach((b) => b.onclick = () => { const c = b.dataset.cat; cats_.has(c) ? cats_.delete(c) : cats_.add(c); paintCats(); paintGrid(); });
    $("#tech-all", v).onclick = () => { shown().forEach((r) => sel.add(r.name.toLowerCase())); paintGrid(); paintAssets(); };
    $("#tech-none", v).onclick = () => { sel.clear(); cats_.clear(); paintCats(); paintGrid(); paintAssets(); };
    let tm; $("#tech-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { q = e.target.value; paintGrid(); }, 200); };
    paintCats(); paintGrid(); paintAssets();
  },

  async qips(v) {
    const rq = state.routeQuery || {};
    const qs = [];
    if (rq.ips) qs.push(`ips=${encodeURIComponent(rq.ips)}`);
    if (rq.domain) qs.push(`domain=${encodeURIComponent(rq.domain)}`);
    if (rq.target) qs.push(`target=${encodeURIComponent(rq.target)}`);
    if (rq.cidr) qs.push(`cidr=${encodeURIComponent(rq.cidr)}`);
    state.qipsFilter = qs.length ? Object.fromEntries(qs.map((x) => x.split("=")).map(([k, v]) => [k, decodeURIComponent(v)])) : null;
    // client mode: fetch the full set once so search, sort, column filters and pagination all run over every row
    // Server mode: sort, search and page in SQLite over the whole inventory. The old client mode fetched 5,000 rows
    // and silently dropped the rest, which is exactly the wrong failure on a million-address surface.
    const ipsFetch = (st) => {
      const q = new URLSearchParams({ page: st.page, size: st.size });
      if (st.q) q.set("q", st.q);
      if (state.qipsFilter) Object.entries(state.qipsFilter).forEach(([k, val]) => q.set(k, val));
      if (rq.new30) q.set("new30", "1");
      Object.entries(st.serverFilters || {}).forEach(([k, val]) => q.set(k, val));
      if (st.sort) { const map = { 0: "ip", 2: "netname", 3: "asn", 4: "org", 5: "os_guess", 9: "attribution" };
        q.set("sort", map[st.sort.i] || "ip"); q.set("dir", st.sort.dir < 0 ? "desc" : "asc"); }
      return api(`/hosts?${q.toString()}`);
    };
    ipsFetch.colParams = { "Tags": "tag", "ASN": "asn", "Operating System": "os", "Network": "netname", "Attribution": "attribution" };
    await qpage(v, "qips", "All IP Addresses", "IPADDRESS",
      ["IP Address", "IP Version", "Network", "ASN", "Owner / Organization", "Operating System", "VirusTotal", "Public?", "Cloud Provider", "Attribution", "Tags"], "IP Address",
      ipsFetch,
      (r) => { const cp = cloudOf(r.org || r.asn_holder); const pub = isPublicIp(r.ip); const attr = r.attribution || "unverified"; const own = r.org || r.asn_holder || "—"; return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 text-fg2">${r.ip.includes(":") ? "V6" : "V4"}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc(r.netname || '')}">${esc(r.netname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[220px]" title="${esc(own)}">${esc(own)}${r.country && r.country !== "—" ? ` <span class="text-muted">· ${esc(r.country)}</span>` : ""}</span></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[190px]">${osCell({ ...r, os: r.asset && r.asset.os })}</span></td>
        <td class="px-2 py-3.5">${vtPill(r.vt)}</td>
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
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const pstate = "open";
    // Server mode, like All IP Addresses: 10k rows was a client-side cap that hid >99% of a million-host surface.
    const svcFetch = (st) => {
      const q = new URLSearchParams({ state: pstate, page: st.page, size: st.size });
      if (st.q) q.set("q", st.q);
      if (rq.port) q.set("port", rq.port);
      Object.entries(st.serverFilters || {}).forEach(([k, val]) => q.set(k, val));
      if (st.sort) { const map = { 0: "ip", 2: "port", 8: "risk", 10: "last_seen" }; q.set("sort", map[st.sort.i] || "port"); q.set("dir", st.sort.dir < 0 ? "desc" : "asc"); }
      else { q.set("sort", "port"); q.set("dir", "asc"); }
      return api(`/ports?${q.toString()}`);
    };
    svcFetch.colParams = { "Port Number": "port", "Protocol": "proto" };
    let host_ = el(`<div></div>`);
    v.innerHTML = "";   // no state filter here: this page lists what our scans measured open (claimed ports stay labelled on each asset)
    if (rq.port) {
      const banner = el(`<div class="card px-4 py-2.5 mb-3 flex items-center gap-2 text-[12.5px] anim"><span class="text-muted">Filtered by</span><span class="font-mono rounded-md bg-accent/12 text-accent px-2 py-0.5">port ${esc(String(rq.port))}</span><a href="#qservices${pstate !== "open" ? "?state=" + pstate : ""}" class="ml-auto text-accent font-medium hover:underline">Clear filter</a></div>`);
      v.append(banner);
    }
    v.append(host_);
    await qpage(host_, "qsvc", "All Network Services", "NETWORKSERVICE",
      ["IP Address", "ASN", "Port Number", "Protocol", "Hostname", "Service Name", "Product / Version", "Response", "Risk", "First Seen", "Last Seen"], "Port Number",
      svcFetch,
      (r) => { const sk = qreg("service", `${r.ip}:${r.port}/${r.proto || "tcp"}`, r); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qrow="${esc(r.ip)}" class="text-fg hover:text-accent transition-colors">${esc(r.ip)}</a></td>
        <td class="px-2 py-3.5 text-fg2 font-mono">${esc(r.asn || "—")}</td>
        <td class="px-2 py-3.5 tnum">${r.port}${r.state && r.state !== "open" ? ` <span class="ml-1 align-middle">${portStatePill(r.state)}</span>` : ""}</td>
        <td class="px-2 py-3.5"><span class="inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase ${(r.proto || "tcp") === "udp" ? "bg-[#f3eefe] text-[#6d3fd1]" : "bg-[#eef3fd] text-[#2f6bed]"}">${esc(r.proto || "tcp")}</span></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[240px]" title="${esc(r.hostname || '')}">${esc(r.hostname || "—")}</span></td>
        <td class="px-2 py-3.5 text-fg2"><a href="#" data-qkind="service" data-qrow="${esc(sk)}" class="inline-flex items-center gap-1.5 max-w-[170px] align-bottom hover:text-accent hover:underline">${svcGlyph(r.service, r.port)}<span class="truncate">${esc(r.service || SVCNAME[r.port] || "Unknown")}</span></a></td>
        <td class="px-2 py-3.5 text-fg2"><span class="inline-flex items-center gap-1.5 max-w-[220px]" title="${esc([r.product, r.version].filter(Boolean).join(' '))}">${r.product ? brandIcon(r.product, 14) : ""}<span class="truncate">${esc([r.product, r.version].filter(Boolean).join(" ") || "—")}</span></span></td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[260px]" title="${esc(r.http || r.banner || '')}">${esc(r.http || r.banner || "—")}</span></td>
        <td class="px-2 py-3.5">${riskPill(r.risk || 0)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dshort(r.first_seen)}</td><td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dshort(r.last_seen)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("NETWORKSERVICE", r.ip)}</td></tr>`; },
      "No open network services yet — run a scan to populate the surface.");
  },

  /* ---------- Dashboards — Rapid7 Surface Command "External Attack Surface Insights" replica ---------- */
  async dashboards(v) {
    const d = await api("/dashboards");
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const S = d.summary || {}, V = d.vuln || {}, R = Object.assign({ by_port: [] }, d.risky), A = Object.assign({ providers: [], server_types: [], version_series: {} }, d.applications);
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
    const pieTools = `<div class="flex items-center gap-0.5 shrink-0">${ghost("camera", "snapshot", "Snapshot")}${ghost("arrows-clockwise", "refresh", "Refresh")}${ghost("fullscreen", "full", "Fullscreen")}</div>`;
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
    const dotLine = (id, t, step) => (t = t || { labels: [], values: [] }, chart(id, "line", { labels: t.labels, datasets: [{ data: t.values, borderColor: PERI, backgroundColor: PERI, pointRadius: 3, pointBackgroundColor: PERI, borderWidth: 1.6, tension: 0 }] }, lineCfg(step)));
    const upd = new Date(d.generated_at);
    v.innerHTML = `<div class="anim">
      <div class="flex items-center gap-1.5">
        <h2 class="text-[26px] font-semibold leading-[1.2] tracking-[-0.02em] text-[#17181c]">External Attack Surface Insights</h2>
</div>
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
      if (k === "snapshot") { const cv = card ? card.querySelector("canvas") : null; if (cv) { const a = document.createElement("a"); a.href = cv.toDataURL("image/png"); a.download = "aether_chart_snapshot.png"; a.click(); toast("Snapshot downloaded as PNG"); } else toast("No chart on this card to snapshot."); return; }
      toast("This widget action is not available on this card.");
    });
  },

  /* ---------- Events — unified alert + change stream with severity timeline ---------- */
  async events(v) {
    const F = state.f_events = Object.assign({ sev: [], type: "", source: "", status: "", q: "", mode: "delta", page: 1, ppage: 1 }, state.f_events || {});
    if (F.ev !== undefined) delete F.ev;   // the source toggle is retired: the two evidence classes are separate sections
    if (F.triaged !== undefined) delete F.triaged;
    if (F.ppage == null) F.ppage = 1;
    const SEVS = ["critical", "high", "medium", "low", "info"];
    const qsFor = (evidence, page, size) => {
      const qs = new URLSearchParams({ page, size, evidence });
      if (F.sev.length) qs.set("severity", F.sev.join("|"));
      if (F.status) qs.set("status", F.status);
      if (F.q) qs.set("q", F.q);
      if (F.type) qs.set("type", F.type);
      if (F.source) qs.set("source", F.source);
      return qs;
    };
    const fetchSection = async (evidence, page, size) => {
      try { return await api("/events?" + qsFor(evidence, page, size)); }
      catch (e) { return { rows: [], total: 0, counts: {}, evidence: {}, type_counts: [], timeline: { weeks: [], series: {} }, error: e.message }; }
    };

    const evPillS = (r) => r.evidence === "active" ? `<span class="inline-flex items-center gap-1 text-[11px] text-good">${ph("check-circle", "text-[12px]")}measured</span>`
      : r.evidence === "passive" ? `<span class="inline-flex items-center gap-1 text-[11px] text-info">${ph("binoculars", "text-[12px]")}passive claim</span>` : "";
    // One honest question on every alert row: did it reach Splunk? The other channels stay in the tooltip so the
    // row keeps a single, scannable delivery fact.
    const delivery = (r) => {
      if (r.src !== "alert") return `<span class="inline-flex items-center gap-1.5 rounded-full border border-[#eef0f3] bg-[#fafbfc] px-2 py-1 text-[11.5px] text-[#9aa1ab]" title="A baseline change is recorded, not sent to an alert channel">${ph("git-diff", "text-[12px]")}Change</span>`;
      const dl = deliveryRows(r.delivery), sp = dl.find((x) => x.short === "Splunk");
      const tip = dl.map((x) => `${x.short}: ${x.status}`).join(" · ") || "No alert channel configured";
      const [tone, label, icon] = !sp ? ["muted", "Splunk not set", "minus-circle"]
        : sp.tone === "good" ? ["good", "Splunk sent", "check-circle"]
        : sp.tone === "crit" ? ["crit", "Splunk failed", "x-circle"]
        : ["muted", sp.status === "Switched off" ? "Splunk off" : "Splunk not set", "bell-slash"];
      const cls = tone === "good" ? "border-[#bfe6cf] bg-[#eefaf3] text-good" : tone === "crit" ? "border-crit/25 bg-crit/5 text-crit" : "border-[#e4e6eb] bg-[#f7f8fa] text-[#77828f]";
      return `<span title="${esc(tip)}" class="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px] font-medium ${cls}">${ph(icon, "text-[12px]")}${label}</span>`;
    };
    const rowHtml = (r) => {
      const m = devStyle(r.kind), cve = eventCve(r), head = eventTitle(r);
      const eng = (r.engines || []).slice(0, 2).map((t) => engMeta(engKey(t))[0]).join(", ");
      return `<div data-ev-open="${r.id}" class="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-4 px-5 py-3.5 cursor-pointer hover:bg-[#fafbfc] ${r.status === "closed" ? "opacity-60" : ""}">
        <div class="min-w-0">
          <div class="flex items-center gap-2.5 min-w-0">
            <span class="shrink-0 rounded-md px-1.5 py-0.5 text-[10.5px] font-semibold ${m.cls}">${esc(m.tag)}</span>
            ${cve && !head.includes(cve) ? `<span class="shrink-0 rounded border border-[#e4e6eb] bg-[#f7f8fa] px-1.5 py-0.5 font-mono text-[10.5px] text-[#6b7280]">${esc(cve)}</span>` : ""}
            <span class="truncate text-[15px] font-semibold text-[#17181c]" title="${esc(head)}">${esc(head)}</span></div>
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1 mt-1.5 text-[12.5px] text-[#6b7280]">
            ${r.ip ? `<span class="inline-flex items-center gap-1 font-mono text-[#3c4048]">${ipLink(r.ip, r.port ? `<span class="text-[#6b7280]">:${r.port}</span>` : "")}</span>` : ""}
            <span class="truncate max-w-[420px]" title="${esc(r.detail || "")}">${esc(eventLine(r))}</span>
            ${evPillS(r)}<span title="${esc(r.at)}">${rel(r.at)}</span>${r.remark ? `<span class="italic truncate max-w-[320px]" title="${esc(r.remark)}">“${esc(r.remark)}”</span>` : ""}</div></div>
        <div class="flex items-center gap-3 shrink-0">
          <span class="hidden xl:inline text-[12px] font-medium text-accent">Details</span>
          ${delivery(r)}${badge(r.severity)}
          ${r.status === "closed" ? `<button data-ev-reopen="${r.id}" class="h-8 px-3 rounded-lg text-[12.5px] text-[#6b7280] hover:bg-[#f1f3f6]">Reopen</button>` : `<button data-ev-close="${r.id}" class="h-8 px-3 rounded-lg text-[12.5px] font-medium text-[#2f6bed] hover:bg-[#eef3fd] inline-flex items-center gap-1.5">${ph("check", "text-[12px]")}Close</button>`}
          ${ph("caret-right", "text-[12px] text-[#c4c9d1] group-hover:text-[#6b7280]")}</div>
      </div>`;
    };
    const pager = (d, page, size, which) => {
      const from = d.total ? (page - 1) * size + 1 : 0, to = Math.min(d.total, page * size);
      return `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(d.total)}</span><div class="flex items-center gap-1"><button data-pg="${which}" data-dir="-1" ${page <= 1 ? "disabled" : ""} class="h-7 px-2.5 rounded-md hover:bg-[#f1f3f6] disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${page}</span><button data-pg="${which}" data-dir="1" ${to >= d.total ? "disabled" : ""} class="h-7 px-2.5 rounded-md hover:bg-[#f1f3f6] disabled:opacity-40">Next</button></div>`;
    };

    v.innerHTML = `<div class="space-y-3 anim">
      <section class="card">
        <div class="flex flex-wrap items-center gap-2 px-4 py-2.5">
          <span class="text-[11px] uppercase tracking-wide font-semibold text-muted mr-1">Filters</span>
          ${SEVS.map((s) => `<button data-sev="${s}" class="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border text-[12px] transition-colors border-transparent hover:bg-[#f3f4f6]">
            <span class="size-2 rounded-full" style="background:${SEVC[s]}"></span><span class="capitalize text-[#3c4048]">${s}</span><b data-sevn="${s}" class="tnum text-[#b0b6bf]">0</b></button>`).join("")}
          <span class="h-5 w-px bg-[#e4e6eb] mx-1"></span>
          <div class="inline-flex p-0.5 rounded-lg bg-[#f1f3f6]">${[["", "All"], ["open", "Open"], ["closed", "Closed"]].map(([k, l]) => `<button data-state="${k}" class="h-7 px-2.5 rounded-md text-[12px] font-medium transition-all ${(F.status || "") === k ? "bg-white text-[#17181c] shadow-[0_1px_2px_rgba(16,24,40,.08)] ring-1 ring-[#e4e6eb]" : "text-[#6b7280] hover:text-[#17181c]"}">${l}</button>`).join("")}</div>
          <select id="ev-type" class="h-7 rounded-md border border-[#e4e6eb] bg-white pl-2 pr-7 text-[12px] text-[#3c4048]"><option value="">All types</option></select>
          <select id="ev-source" title="Only events backed by a record this engine observed" class="h-7 rounded-md border border-[#e4e6eb] bg-white pl-2 pr-7 text-[12px] text-[#3c4048]"><option value="">All sources</option></select>
          <div class="relative ml-auto">${ph("magnifying-glass", "text-[14px] text-[#9aa1ab] absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="ev-q" value="${esc(F.q)}" placeholder="Search events" class="h-7 w-[220px] rounded-md border border-[#e4e6eb] bg-white pl-8 pr-2 text-[12.5px] outline-none focus:border-[#2f6bed]"/></div>
          <button id="ev-clear" class="${F.sev.length || F.type || F.status || F.q ? "" : "hidden"} h-7 px-2 text-[12px] text-[#6b7280] hover:text-[#17181c]">Clear</button>
        </div>
        <details id="ev-tl-box" class="border-t border-[#eef0f3]" ${state.evTimeline ? "open" : ""}><summary class="list-none cursor-pointer px-4 py-2 flex items-center gap-2 text-[12px] text-[#6b7280] hover:text-[#17181c]">${ph("chart-bar", "text-[14px]")}Active evidence timeline<span class="ml-auto">${ph("caret-down", "text-[12px]")}</span></summary>
          <div class="px-4 pb-3"><div class="flex justify-end mb-1"><div class="inline-flex p-0.5 rounded-lg bg-[#f1f3f6]">${[["delta", "Delta"], ["cumulative", "Cumulative"], ["unique", "Unique"]].map(([k, l]) => `<button data-mode="${k}" class="h-7 px-2.5 rounded-md text-[12px] font-medium transition-all ${F.mode === k ? "bg-white text-[#17181c] shadow-[0_1px_2px_rgba(16,24,40,.08)] ring-1 ring-[#e4e6eb]" : "text-[#6b7280] hover:text-[#17181c]"}">${l}</button>`).join("")}</div></div>
            <div class="relative" style="height:160px"><canvas id="ev-tl"></canvas></div></div></details>
      </section>
      <section class="card overflow-hidden">
        <div class="px-4 py-2.5 border-b border-[#eef0f3] flex flex-wrap items-center gap-x-3 gap-y-1">
          <span class="inline-flex items-center gap-1.5 text-[13.5px] font-semibold text-[#17181c]">${ph("check-circle", "text-[15px] text-good")}Active scan evidence</span>
          <span class="text-[12px] text-[#6b7280]">Measured by our own scanners — the default view</span>
          <span id="ev-active-n" class="ml-auto text-[12px] text-[#6b7280] tnum"></span></div>
        <div id="ev-active-list" class="divide-y divide-[#f0f1f4]"></div>
        <div id="ev-active-pager" class="flex items-center justify-between gap-3 px-4 py-2 border-t border-[#eef0f3] text-[12px] text-[#6b7280]"></div></section>
      <section class="card overflow-hidden">
        <div class="px-4 py-2.5 border-b border-[#eef0f3] flex flex-wrap items-center gap-x-3 gap-y-1">
          <span class="inline-flex items-center gap-1.5 text-[13.5px] font-semibold text-[#17181c]">${ph("binoculars", "text-[15px] text-info")}Passive-only deltas</span>
          <span class="text-[12px] text-[#6b7280]">Claimed by third-party intelligence and not confirmed by an active scan</span>
          <span id="ev-passive-n" class="ml-auto text-[12px] text-[#6b7280] tnum"></span></div>
        <div id="ev-passive-list" class="divide-y divide-[#f0f1f4]"></div>
        <div id="ev-passive-pager" class="flex items-center justify-between gap-3 px-4 py-2 border-t border-[#eef0f3] text-[12px] text-[#6b7280]"></div></section></div>`;

    const paint = (a, p) => {
      // severity chip state + active counts
      v.querySelectorAll("[data-sev]").forEach((b) => {
        const on = F.sev.includes(b.dataset.sev), n = (a.counts || {})[b.dataset.sev] || 0;
        b.className = `inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border text-[12px] transition-colors ${on ? "border-[#2f6bed] bg-[#f4f8ff]" : "border-transparent hover:bg-[#f3f4f6]"}`;
        const nEl = b.querySelector("[data-sevn]"); if (nEl) { nEl.textContent = fmt(n); nEl.className = `tnum ${n ? "text-[#17181c]" : "text-[#b0b6bf]"}`; }
      });
      v.querySelectorAll("[data-state]").forEach((b) => { const on = (F.status || "") === b.dataset.state; b.className = `h-7 px-2.5 rounded-md text-[12px] font-medium transition-all ${on ? "bg-white text-[#17181c] shadow-[0_1px_2px_rgba(16,24,40,.08)] ring-1 ring-[#e4e6eb]" : "text-[#6b7280] hover:text-[#17181c]"}`; });
      const ty = $("#ev-type", v);
      if (ty) ty.innerHTML = `<option value="">All types</option>${(a.type_counts || []).map((t) => `<option value="${esc(t.event_type)}" ${F.type === t.event_type ? "selected" : ""}>${esc(t.event_type)} (${fmt(t.total)})</option>`).join("")}`;
      const srcSel = $("#ev-source", v);
      if (srcSel) srcSel.innerHTML = `<option value="">All sources</option>${(a.source_counts || []).map((s) => `<option value="${esc(s.source)}" ${F.source === s.source ? "selected" : ""}>${esc(engMeta(s.source)[0])} (${fmt(s.total)})</option>`).join("")}`;
      const filtered = F.sev.length || F.type || F.source || F.status || F.q;
      $("#ev-clear", v)?.classList.toggle("hidden", !filtered);

      const activeList = $("#ev-active-list", v), passiveList = $("#ev-passive-list", v);
      activeList.innerHTML = a.rows.map(rowHtml).join("") || `<div class="px-4 py-10 text-center text-[12.5px] text-[#6b7280]">${a.error ? esc(a.error) : (filtered ? "No active events match these filters." : "No active events yet — measured deviations appear here after each scan.")}</div>`;
      $("#ev-active-n", v).textContent = `${fmt(a.total)} event${a.total === 1 ? "" : "s"}`;
      $("#ev-active-pager", v).innerHTML = pager(a, F.page, 25, "active");
      passiveList.innerHTML = p.rows.map(rowHtml).join("") || `<div class="px-4 py-8 text-center text-[12.5px] text-[#6b7280]">${p.error ? esc(p.error) : (filtered ? "No passive-only deltas match these filters." : "No passive-only deltas — nothing here is claimed without a supporting active observation.")}</div>`;
      $("#ev-passive-n", v).textContent = `${fmt(p.total)} event${p.total === 1 ? "" : "s"}`;
      $("#ev-passive-pager", v).innerHTML = pager(p, F.ppage, 10, "passive");

      // timeline (active only) — delta = per-week counts (bars), cumulative = running totals (area), unique = non-stacked
      const weeks = (a.timeline || {}).weeks || [], series = (a.timeline || {}).series || {};
      if (weeks.length) {
        let datasets = SEVS.map((s) => ({ label: s[0].toUpperCase() + s.slice(1), data: series[s] || [], backgroundColor: SEVC[s], borderRadius: 3 }));
        let type = "bar", stacked = true;
        if (F.mode === "cumulative") { datasets = SEVS.map((s) => { let acc = 0; return { label: s, data: (series[s] || []).map((x) => (acc += x)), borderColor: SEVC[s], backgroundColor: SEVC[s] + "22", fill: true, tension: .3, pointRadius: 0 }; }); type = "line"; }
        if (F.mode === "unique") { datasets = datasets.map((x) => ({ ...x, stacked: false })); stacked = false; }
        chart("ev-tl", type, { labels: weeks, datasets }, { scales: { x: { stacked }, y: { stacked, beginAtZero: true } }, plugins: { legend: { position: "bottom", labels: { boxWidth: 10, usePointStyle: true } } } });
      } else if (state.charts["ev-tl"]) { state.charts["ev-tl"].destroy(); delete state.charts["ev-tl"]; }

      v.querySelectorAll("#ev-active-list [data-ev-open],#ev-passive-list [data-ev-open]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("[data-host],button,a")) return; openEvent(tr.dataset.evOpen); });
      v.querySelectorAll("[data-ev-close]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); openEvent(b.dataset.evClose, "triage"); });
      v.querySelectorAll("[data-ev-reopen]").forEach((b) => b.onclick = async (e) => { e.stopPropagation(); try { await api(`/events/${b.dataset.evReopen}/state`, { method: "POST", body: { state: "open" } }); toast("Event reopened"); load(); } catch (x) { toast(x.message, true); } });
      v.querySelectorAll("[data-pg]").forEach((b) => b.onclick = () => {
        if (b.dataset.pg === "active") F.page = Math.max(1, F.page + +b.dataset.dir); else F.ppage = Math.max(1, F.ppage + +b.dataset.dir);
        load();
      });
    };

    let loadSeq = 0;
    const load = async () => {
      const seq = ++loadSeq;
      const [a, p] = await Promise.all([fetchSection("active", F.page, 25), fetchSection("passive", F.ppage, 10)]);
      if (seq !== loadSeq || viewStale(v)) return;
      paint(a, p);
      if (state.routeQuery && state.routeQuery.evidence === "passive") { delete state.routeQuery.evidence; $("#ev-passive-list", v)?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
    };
    state.evRefresh = () => { if (location.hash.startsWith("#events")) load(); };

    v.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { const k = b.dataset.sev; F.sev = F.sev.includes(k) ? F.sev.filter((x) => x !== k) : [...F.sev, k]; F.page = F.ppage = 1; load(); });
    v.querySelectorAll("[data-mode]").forEach((b) => b.onclick = () => { F.mode = b.dataset.mode; v.querySelectorAll("[data-mode]").forEach((x) => { const on = x.dataset.mode === F.mode; x.className = `h-7 px-2.5 rounded-md text-[12px] font-medium transition-all ${on ? "bg-white text-[#17181c] shadow-[0_1px_2px_rgba(16,24,40,.08)] ring-1 ring-[#e4e6eb]" : "text-[#6b7280] hover:text-[#17181c]"}`; }); load(); });
    v.querySelectorAll("[data-state]").forEach((b) => b.onclick = () => { F.status = b.dataset.state; F.page = F.ppage = 1; load(); });
    $("#ev-clear")?.addEventListener("click", () => { Object.assign(F, { sev: [], type: "", source: "", status: "", q: "", page: 1, ppage: 1 }); load(); });
    const ty = $("#ev-type", v); if (ty) ty.onchange = () => { F.type = ty.value; F.page = F.ppage = 1; load(); };
    const srcSel = $("#ev-source", v); if (srcSel) srcSel.onchange = () => { F.source = srcSel.value; F.page = F.ppage = 1; load(); };
    const tlb = $("#ev-tl-box", v); if (tlb) tlb.ontoggle = () => { state.evTimeline = tlb.open; };
    let tm; $("#ev-q").oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { F.q = e.target.value; F.page = F.ppage = 1; load(); }, 280); };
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
        <span class="ai-badge">${ph("brain", "text-[12px]")}Evidence review · reads proven scan results · sends no traffic to targets</span>
        <button id="pt-new" class="btn btn-accent h-9 px-4 ml-auto flex items-center gap-1.5">${ph("plus", "text-[14px]")}New evidence review</button></div>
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
              <div class="text-[12px] text-muted mt-3">Mode: <span class="text-fg2">${esc(sel.mode)}</span> · Timeout: <span class="text-fg2">${sel.timeout_minutes} min</span></div></div>
            <div class="card p-5"><div class="text-[13.5px] font-medium mb-3">Technique library</div>
              <div class="space-y-1.5">${d.techniques.map((t) => `<button data-tech="${esc(t.key)}" class="flex items-center gap-2 w-full text-[12.5px] text-fg2 hover:text-accent transition-colors text-left">${ph("lightning", "text-[14px] text-muted")}${esc(t.label)}<span class="ml-auto text-[11px] text-muted tnum">${t.steps.length} steps</span></button>`).join("")}</div></div></div>`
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
      v.querySelectorAll("[data-stop]").forEach((b) => b.onclick = async () => { b.disabled = true; try { await api(`/pentest/${b.dataset.stop}/stop`, { method: "POST" }); toast("Campaign stopped"); render(); } catch (e) { toast(`Could not stop the campaign: ${e.message}`, true); b.disabled = false; } });
      v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
        if (!(await askConfirm({ title: `Delete “${sel ? sel.name : "this campaign"}”?`, danger: true, verb: "Delete campaign", body: "The campaign, its attack flow and its graded findings are removed. Your scan results are not touched." }))) return;
        try { await api(`/pentest/${b.dataset.del}`, { method: "DELETE" }); state.ptSel = null; toast("Campaign deleted"); render(); }
        catch (e) { toast(`Could not delete the campaign: ${e.message}`, true); }
      });
      $("#pt-new").onclick = () => ptModal(d, tg);
      // a library entry starts what it describes: the same new-review drawer, with that technique already chosen
      v.querySelectorAll("[data-tech]").forEach((b) => b.onclick = () => ptModal(d, tg, b.dataset.tech));
  },

  /* ---------- Asset Graph — typed relationship graph (IP → ASN, netblock, hostname, services) ---------- */
  async assetgraph(v) {
    const d = await api("/hosts?size=100");
    if (viewStale(v)) return;   // a newer route already owns #view — stale data must not paint over it
    const TYPES = { ip: ["IP", "#17181c"], asn: ["ASN", "#2f6bed"], net: ["Netblock", "#2f6bed"], host: ["Hostname", "#2f6bed"], service: ["Service", "#2f6bed"] };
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
      const ORANGE = "#2f6bed";                                        // single accent (brand blue)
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
      $("#ag-hidden", cv).onclick = () => toast("A node marked * has more neighbours than the canvas shows — select it to open its detail.");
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

  async scanners(v) {
    const d = await api("/nodes");
    if (viewStale(v)) return;
    const rows = d.rows || [];
    const online = rows.filter((n) => n.online).length;
    const pinned = String(d.default_scanner_id || "");
    const defBadge = (n) => String(n.id) === pinned ? `<span class="inline-flex items-center gap-1 rounded-full bg-accent/10 text-accent px-1.5 py-px text-[10.5px] font-medium">${ph("star-fill", "text-[10px]")}Default</span>`
      : !pinned && d.remote_only && n.id === d.next_scanner_id ? `<span class="inline-flex items-center rounded-full bg-surface2 text-muted px-1.5 py-px text-[10.5px] font-medium" title="No default chosen: scans go to the least busy online scanner">Next scan</span>` : "";
    const isAdmin = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const showDeploy = (r, rotated) => {
      const nid = r.node && r.node.id;
      const envName = r.env_file || "aether-scanner.env";
      const files = { env: [envName, r.deploy_env || ""], compose: ["docker-compose.yml", r.deploy_compose || ""] };
      const run = `docker compose pull\ndocker compose up -d\ndocker compose ps\ndocker compose exec scanner python -m easm.agent --check`;
      const block = (title, text, actions) => `<div class="rounded-lg border border-border bg-surface2/60 p-3">
            <div class="eyebrow mb-1.5">${title}</div>
            <pre class="text-[11.5px] leading-relaxed whitespace-pre-wrap break-all font-mono text-fg2 max-h-[180px] overflow-auto">${esc(text)}</pre>
            <div class="flex flex-wrap gap-1.5 mt-2">${actions}</div></div>`;
      const copyBtn = (k, label) => `<button type="button" data-copy="${k}" class="btn btn-ghost h-8 px-2.5">${ph("copy", "text-[13px]")}${label}</button>`;
      const dlBtn = (k, label) => `<button type="button" data-dl="${k}" class="btn btn-ghost h-8 px-2.5">${ph("download-simple", "text-[13px]")}${label}</button>`;
      const box = dialogShell({ title: rotated ? "New scanner token" : "Scanner created", verb: "Done", icon: "check-circle",
        body: `${r.warning ? `<div class="rounded-lg border border-[#f3d48a] bg-[#fffbeb] px-3 py-2 text-[12px] text-[#7a5a00]">${ph("warning", "text-[13px] align-[-2px] mr-1")}${esc(r.warning)}</div>` : ""}
          <div data-conn class="flex items-center gap-2 rounded-lg border border-border px-3 py-2 text-[12.5px]"><span class="inline-block h-2 w-2 rounded-full bg-[#d4a72c] animate-pulse"></span><span class="text-fg2">Waiting for the scanner to connect…</span></div>
          <p class="text-[12.5px] text-fg2 leading-relaxed">${rotated ? "The old token has stopped working. Replace the env file on the scanner host and run <span class='font-mono'>docker compose up -d</span> again." : "The token is shown <b>once</b>. If you lose it, use <b>Rotate token</b> on this scanner."} It lives only in the env file, never on a command line.</p>
          ${block(`1 · Save both files in one folder on the scanner host`, files.env[1], dlBtn("env", envName) + dlBtn("compose", "docker-compose.yml") + copyBtn("env", "Copy env"))}
          ${block("2 · Start it and check the connection", `chmod 600 ${envName}\n${run}`, copyBtn("run", "Copy commands"))}
          <p class="text-[11.5px] text-muted -mt-1"><span class="font-mono">docker compose ps</span> shows <b>healthy</b> once the scanner has reached this console. <span class="font-mono">--check</span> prints the connection and the tools it found. This panel turns green when it connects.</p>
          <details class="rounded-lg border border-border px-3 py-2"><summary class="cursor-pointer text-[12px] text-fg2">Other ways to run it</summary><div class="mt-2 space-y-2">
          ${block("docker-compose.yml", files.compose[1], copyBtn("compose", "Copy"))}
          ${block("docker run, without compose", r.deploy_docker, copyBtn("docker", "Copy"))}
          ${block("From source", r.deploy_python, copyBtn("python", "Copy"))}</div></details>` });
      box.panel.style.width = "min(780px, 96vw)";
      let poll = null;
      const stop = () => { if (poll) clearInterval(poll); poll = null; };
      box.form.onsubmit = (e) => { e.preventDefault(); stop(); box.close(); render(); };
      const since = Date.now();
      const conn = box.panel.querySelector("[data-conn]");
      if (nid) poll = setInterval(async () => {
        if (!document.body.contains(box.panel)) { stop(); return; }
        try {
          const n = ((await api("/nodes")).rows || []).find((x) => x.id === nid);
          // only a contact made after this dialog opened counts (a rotated scanner was online with the old token)
          if (n && n.online && n.seen_seconds != null && n.seen_seconds <= (Date.now() - since) / 1000 + 2) {
            stop();
            conn.innerHTML = `${ph("check-circle", "text-[15px] text-ok")}<span class="text-fg2"><b>Connected</b>${n.hostname ? ` from <span class="font-mono">${esc(n.hostname)}</span>` : ""}${n.version ? ` · ${esc(n.version)}` : ""}${(n.tools || []).length ? ` · ${(n.tools || []).length} tools` : ""}</span>`;
            conn.classList.add("border-[#a7d8b8]", "bg-[#f0faf3]");
          }
        } catch { /* keep waiting */ }
      }, 4000);
      const text = { env: files.env[1], compose: files.compose[1], docker: r.deploy_docker, python: r.deploy_python, run: `chmod 600 ${envName}\n${run}` };
      box.panel.querySelectorAll("[data-copy]").forEach((b) => b.onclick = async () => {
        try { await navigator.clipboard.writeText(text[b.dataset.copy] || ""); toast("Copied"); }
        catch { toast("The browser blocked clipboard access — select the text and copy it manually", true); }
      });
      box.panel.querySelectorAll("[data-dl]").forEach((b) => b.onclick = () => {
        const [name, body] = files[b.dataset.dl];
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
        a.download = name; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
      });
    };
    const addScanner = () => {
      const dlg = dialogShell({ title: "Add a scanner", verb: "Create scanner", icon: "hard-drives",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">Give the worker a name you will recognise. It gets its own token and runs the same scan pipeline from the machine you deploy it on.</p>
          <label class="block text-[12px] text-fg2">Name<input data-name autocomplete="off" placeholder="e.g. London probe" class="mt-1 w-full h-10 rounded-lg border border-border bg-white px-3 text-[13px] outline-none focus:border-borderStrong"/></label>` });
      dlg.form.onsubmit = async (e) => {
        e.preventDefault();
        const name = (dlg.panel.querySelector("[data-name]").value || "").trim();
        if (!name) { toast("Give the scanner a name", true); return; }
        const btn = dlg.form.querySelector("[type=submit]"); btn.disabled = true;
        try { const r = await api("/nodes", { method: "POST", body: { name } }); dlg.close(); showDeploy(r); render(); }
        catch (err) { toast(err.message, true); btn.disabled = false; }
      };
      setTimeout(() => dlg.panel.querySelector("[data-name]")?.focus(), 0);
    };
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card p-5 flex flex-wrap items-start gap-5">
        <span class="size-10 rounded-xl bg-accent/10 text-accent grid place-items-center shrink-0">${ph("hard-drives", "text-[22px]")}</span>
        <div class="min-w-0 flex-1 basis-[320px]"><div class="text-[15px] font-semibold">Remote scanners</div>
          <p class="text-[12.5px] text-muted mt-1 max-w-[78ch]">Run the scan pipeline from a machine you control — a cloud probe, a branch host or a dedicated scanner. Every worker registers with its own token, runs the same engines locally, and uploads measured hosts, ports, findings and web fingerprints. This console still owns the baseline diff, Events and alert delivery.</p>
          ${d.remote_only ? `<p class="text-[12px] text-fg2 mt-2 rounded-lg bg-[#eef3fb] px-2.5 py-1.5 inline-flex items-center gap-1.5">${ph("info", "text-[13px] text-accent")}This console has no scan tools: every scan, scheduled ones included, runs on a scanner below${rows.length ? "" : " — add one to start scanning"}.</p>` : ""}
          <p class="text-[11.5px] text-muted mt-2">Scan toolbox: <span class="font-mono">nmap · masscan · naabu · nuclei · httpx · tlsx · subfinder · katana · screenshots</span></p></div>
        <div class="flex items-center gap-2 shrink-0">
          <span class="text-[12px] text-muted">${rows.length} scanner${rows.length === 1 ? "" : "s"} · ${online} online</span>
          <button data-refresh class="btn btn-ghost h-8 px-2.5" title="Refresh">${ph("arrows-clockwise", "text-[14px]")}</button>
          ${isAdmin ? `<button data-add class="inline-flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-accent text-white text-[12.5px] font-medium hover:bg-accent/90">${ph("plus", "text-[14px]")}Add scanner</button>` : ""}</div></div>
      <div class="card overflow-hidden">
        <div class="px-5 py-3.5 border-b border-border flex items-center gap-2"><div class="text-[13.5px] font-medium">Scanner fleet</div><span class="text-[11.5px] text-muted">A worker polls every few seconds; scans are queued while it is offline.</span></div>
        <div class="overflow-x-auto"><table class="w-full text-[12.5px] min-w-[860px]"><thead><tr class="border-b border-border text-left text-muted">
          <th class="pl-5 pr-2 py-2.5 font-medium">Scanner</th><th class="px-2 py-2.5 font-medium">Status</th><th class="px-2 py-2.5 font-medium">Last seen</th><th class="px-2 py-2.5 font-medium">Version · tools</th><th class="px-2 py-2.5 font-medium">Jobs</th><th class="px-2 py-2.5 font-medium">Token</th><th class="pl-2 pr-5 py-2.5 font-medium text-right">Actions</th></tr></thead>
          <tbody>${rows.length ? rows.map((n) => `<tr class="border-b border-border/50 last:border-0">
            <td class="pl-5 pr-2 py-3"><div class="flex items-center gap-2.5"><span class="size-8 rounded-lg bg-surface2 border border-border grid place-items-center text-fg2">${ph("desktop-tower", "text-[16px]")}</span><div class="min-w-0"><div class="flex items-center gap-1.5"><span class="font-medium truncate max-w-[200px]">${esc(n.name)}</span>${defBadge(n)}</div><div class="text-[11px] text-muted">#${n.id}${n.last_ip ? ` · ${esc(n.last_ip)}` : ""}</div></div></div></td>
            <td class="px-2 py-3"><span class="inline-flex items-center gap-1.5">${`<span class="size-2 rounded-full ${n.online ? "bg-good" : "bg-muted/40"}"></span>`}<span class="${n.online ? "text-good" : "text-muted"}">${n.online ? "Online" : "Offline"}</span></span></td>
            <td class="px-2 py-3 text-muted whitespace-nowrap">${n.online ? "Now" : n.last_seen_at ? rel(n.last_seen_at) : "Never connected"}</td>
            <td class="px-2 py-3"><div class="text-fg2 font-mono text-[11.5px]">${esc(n.version || "—")}${n.hostname ? ` <span class="text-muted">· ${esc(n.hostname)}</span>` : ""}</div>
              ${(n.tools || []).length ? `<div class="flex flex-wrap gap-1 mt-1 max-w-[300px]" title="${esc(n.tools.join(", "))}">${n.tools.slice(0, 8).map((t) => `<span class="inline-flex items-center gap-1 rounded border border-border bg-surface2 px-1.5 py-px text-[10.5px] text-fg2">${engIcon(t, "11px")}${esc(t)}</span>`).join("")}${n.tools.length > 8 ? `<span class="text-[10.5px] text-muted">+${n.tools.length - 8}</span>` : ""}</div>` : `<div class="text-[10.5px] text-muted mt-0.5">${n.last_seen_at ? "no tools reported" : ""}</div>`}
              ${n.online && (n.tools || []).length && !["nmap", "nuclei"].every((t) => n.tools.includes(t)) ? `<div class="text-[10.5px] text-warn mt-0.5">${ph("warning", "text-[11px] align-[-1px]")} missing ${["nmap", "nuclei"].filter((t) => !n.tools.includes(t)).join(" + ")}</div>` : ""}</td>
            <td class="px-2 py-3 text-fg2 tnum whitespace-nowrap">${n.running ? `<span class="text-accent">${n.running} running</span>` : ""}${n.running && n.queued ? " · " : ""}${n.queued ? `${n.queued} queued` : ""}${!n.running && !n.queued ? `${fmt(n.finished || 0)} finished` : ""}</td>
            <td class="px-2 py-3 text-muted font-mono text-[11.5px]">${esc(n.token_hint || "—")}</td>
            <td class="pl-2 pr-5 py-3 text-right whitespace-nowrap">${isAdmin ? `<button data-default="${n.id}" class="inline-grid place-items-center size-8 rounded-md border border-border mr-1 ${String(n.id) === pinned ? "text-accent border-accent/40" : "text-muted hover:text-accent hover:border-accent/40"}" title="${String(n.id) === pinned ? "Default scanner — click to let scans go to the least busy one" : "Make this the default scanner"}">${ph(String(n.id) === pinned ? "star-fill" : "star", "text-[14px]")}</button><button data-rotate="${n.id}" class="inline-grid place-items-center size-8 rounded-md border border-border text-muted hover:text-accent hover:border-accent/40 mr-1" title="Rotate token (the old token stops working)">${ph("key", "text-[14px]")}</button><button data-del="${n.id}" class="inline-grid place-items-center size-8 rounded-md border border-border text-muted hover:text-crit hover:border-crit/40" title="Delete scanner">${ph("trash", "text-[14px]")}</button>` : `<span class="text-muted">—</span>`}</td></tr>`).join("")
            : `<tr><td colspan="7" class="px-5 py-14 text-center"><div class="flex flex-col items-center gap-2.5"><span class="grid place-items-center size-10 rounded-xl bg-surface2 border border-border text-muted">${ph("hard-drives", "text-[20px]")}</span><div class="text-fg2 text-[13.5px]">No remote scanners yet.</div><div class="text-[12px] text-muted">Add one to run scans from another machine — the console keeps the inventory and alerts.</div>${isAdmin ? `<button data-add class="mt-1 inline-flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-accent text-white text-[12.5px] font-medium">${ph("plus", "text-[14px]")}Add scanner</button>` : ""}</div></td></tr>`}</tbody></table></div></div>
      <div class="card p-5"><div class="text-[13px] font-medium mb-1">How it works</div>
        <div class="grid md:grid-cols-3 gap-3 mt-3 text-[12px] text-fg2">
          <div class="rounded-xl border border-border bg-surface2/40 p-3"><div class="font-medium mb-1">1 · Deploy</div>Run the Docker command on a host that can reach your seeds. The worker keeps a local DB and never writes to this console's database.</div>
          <div class="rounded-xl border border-border bg-surface2/40 p-3"><div class="font-medium mb-1">2 · Scan</div>Pick the scanner in Scan Console and start a seed. The worker runs the same pipeline and streams phase / count heartbeats back.</div>
          <div class="rounded-xl border border-border bg-surface2/40 p-3"><div class="font-medium mb-1">3 · Diff here</div>Results are applied to the central inventory. New ports, measured findings and offline hosts raise changes and alerts here, exactly like a local scan.</div></div></div></div>`;
    v.querySelectorAll("[data-add]").forEach((b) => b.onclick = addScanner);
    v.querySelector("[data-refresh]")?.addEventListener("click", () => render());
    v.querySelectorAll("[data-default]").forEach((b) => b.onclick = async () => {
      const next = b.dataset.default === pinned ? "" : b.dataset.default;
      try { await api("/settings", { method: "PUT", body: { default_scanner_id: next } }); toast(next ? "Default scanner set" : "Scans go to the least busy online scanner"); render(); }
      catch (e) { toast(e.message, true); }
    });
    v.querySelectorAll("[data-rotate]").forEach((b) => b.onclick = async () => {
      const n = rows.find((x) => String(x.id) === b.dataset.rotate) || {};
      if (!(await askConfirm({ title: `Rotate the token of “${n.name || b.dataset.rotate}”?`, body: "A new token is issued and the current one stops working at once. The running worker will be rejected until you give it the new env file and restart it. Scan history is kept.", verb: "Rotate token", icon: "key" }))) return;
      try { const r = await api(`/nodes/${b.dataset.rotate}/rotate`, { method: "POST" }); showDeploy(r, true); render(); }
      catch (e) { toast(e.message, true); }
    });
    v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
      const n = rows.find((x) => String(x.id) === b.dataset.del) || {};
      if (!(await askConfirm({ title: `Delete scanner “${n.name || b.dataset.del}”?`, body: "The token stops working immediately. Its queued scans are cancelled; finished scan history stays.", danger: true, verb: "Delete scanner", icon: "trash" }))) return;
      try { await api(`/nodes/${b.dataset.del}`, { method: "DELETE" }); toast("Scanner deleted"); render(); }
      catch (e) { toast(e.message, true); }
    });
  },

  async settings(v) {
    // /integrations probes every installed scanner; right after a restart, with a scan running, that can take a while.
    // Never let it blank the page: render with what is known after 6s and repaint once tool detection lands.
    const igP = api('/integrations').catch(() => ({ tools: {} }));
    let igLate = false;
    const [s, ig] = await Promise.all([api('/settings'), Promise.race([igP, new Promise((r) => setTimeout(() => { igLate = true; r({ tools: {}, sources: {} }); }, 6000))])]);
    if (viewStale(v)) return;
    if (igLate) igP.then(() => { if (state.route === 'settings' && !viewStale(v)) render(); });
    const tools = ig.tools || {};
    const f = (k) => !!(tools[k] || {}).found;
    const src = new Proxy(ig.sources || {}, { get: (o, k) => o[k] || {} });   // a source missing from /integrations reads as off, never a crash
    const inp = 'w-full bg-white border border-border rounded-lg px-3 py-2 text-[13px] focus:border-[#2f6bed] focus:outline-none transition-colors';
    const sw = (k, on) => `<label class="relative inline-flex items-center cursor-pointer shrink-0"><input type="checkbox" data-set="${k}" ${on ? 'checked' : ''} class="sr-only peer" aria-label="${k}"/><span class="block w-9 h-5 rounded-full bg-[#d7dde6] peer-checked:bg-[#2f6bed] transition-colors"></span><span class="pointer-events-none absolute top-0.5 left-0.5 block size-4 rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-4"></span></label>`;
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
    // Which tools a scan runs is the Scan Policies page's job (On-demand / Weekly). Settings keeps only what applies to
    // every scan whatever its policy: how nmap fingerprints, the deep-scan engine, range sharding and BBOT's flavour.
    const swFlag = (k) => sw(k, s[k] === '1');
    const selRow = (k, label, opts, hint = '') => `<div class="flex items-center gap-3 py-2.5 border-b border-border/40 last:border-0"><div class="flex-1 min-w-0"><div class="text-[13px] font-medium">${label}</div>${hint ? `<div class="text-[11.5px] text-muted mt-0.5 leading-snug">${hint}</div>` : ''}</div><select data-set="${k}" class="${inp} w-auto min-w-[180px]">${opts.map(([val, l]) => `<option value="${val}" ${String(s[k]) === String(val) ? 'selected' : ''}>${l}</option>`).join('')}</select></div>`;
    const policyLink = `<div class="flex flex-wrap items-center gap-3 rounded-xl border border-[#cfe0fb] bg-[#f5f9ff] px-4 py-3.5">
        <span class="size-9 rounded-xl grid place-items-center shrink-0 bg-white text-[#2f6bed] border border-[#cfe0fb]">${ph('sliders-horizontal', 'text-[18px]')}</span>
        <div class="flex-1 min-w-[240px]"><div class="text-[13.5px] font-semibold text-fg">Which tools run is set per scan policy</div>
          <div class="text-[12px] text-fg2 mt-0.5">On-demand (every Scan now) and Weekly each choose their passive sources, discovery engine, port sweep, nmap, UDP, nuclei, web / TLS tools, screenshots and deep scan.</div></div>
        <a href="#policies" class="btn btn-accent h-9 px-4 inline-flex items-center gap-1.5 shrink-0">Open Scan Policies ${ph('arrow-right', 'text-[13px]')}</a></div>`;
    const engines = `${policyLink}
      <div class="grid lg:grid-cols-2 gap-x-8 mt-4">
        <div>${toggleRow('os_detect_enabled', 'OS / device fingerprint', 'nmap -O on the live hosts during verification — identifies routers, firewalls and server OSes. Adds a little time per host.')}
          ${toggleRow('verify_major_ports', 'Always check the major ports', 'Verification also probes 22, 80, 443, 3389 and the other well-known service ports on every live host, so a missed packet in the sweep never hides them.')}
          ${toggleRow('mapcidr_enabled', 'Split large ranges', 'Ranges bigger than the discovery shard size are swept as parallel shards.')}
          ${toggleRow('artifacts_enabled', 'Scan artifacts', 'Record every command a scan runs — the exact arguments, exit code, duration and output — for the Scan Artifacts page. Off: nothing is recorded (already stored commands stay until they age out or are deleted).')}</div>
        <div>${selRow('deep_scan_engine', 'Deep vulnerability engine', [['openvas', 'OpenVAS / Greenbone'], ['nessus', 'Nessus'], ['nessus,openvas', 'Both'], ['off', 'Off']], 'Used when a policy runs a deep scan. Credentials are on Connectors.')}
          ${selRow('bbot_preset', 'BBOT preset', [['aether-free', 'Free modules Aether lacks'], ['subdomain-enum', 'subdomain-enum'], ['subdomain-enum,email-enum', 'subdomain-enum + email-enum'], ['subdomain-enum,cloud-enum', 'subdomain-enum + cloud-enum'], ['email-enum', 'email-enum'], ['web', 'web (needs active modules)']], 'Only used when a policy switches BBOT on (off by default).')}
          ${toggleRow('bbot_active', 'BBOT active modules', 'Lets BBOT send packets in the recon phase. Off: BBOT stays passive, whatever the preset says.')}</div></div>`;

    // Health check: every engine, data source and integration probed in one go. Alert channels are left out on purpose:
    // their test sends a real sample alert, so they are tested one by one on Connectors.
    const alerts = `<div class="-mt-1">${toggleRow('alert_new_port', 'New open port', 'Alert when a scan finds a port that was not in the accepted baseline.')}${toggleRow('alert_new_vuln', 'New or reopened vulnerability', 'Alert on a finding that an active scan measured and that was not there at the last accepted baseline.')}${toggleRow('alert_new_host', 'Host goes offline', 'Alert when a previously reachable host stops answering. A host that merely reappears is recorded as a change, not an alert.')}</div>
      <div class="grid sm:grid-cols-2 gap-3 mt-4 pt-4 border-t border-border/50">
        <div class="rounded-xl border border-border/70 px-4 py-3.5"><div class="text-[12.5px] font-medium text-fg2 mb-2">Minimum severity to alert on</div>
          <select data-set="alert_min_vuln_severity" class="${inp}">${[['critical', 'Critical only'], ['high', 'High and above'], ['medium', 'Medium and above'], ['low', 'Low and above'], ['informational', 'Every finding']].map(([k, l]) => `<option value="${k}" ${s.alert_min_vuln_severity === k ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
        <div class="rounded-xl border border-border/70 px-4 py-3.5"><div class="text-[12.5px] font-medium text-fg2">Only measured deviations alert</div>
          <div class="text-[11.5px] text-muted mt-1 leading-snug">A scan that fails or is cancelled midway never sends an alert. New sub-domains, certificate expiry and host recovery stay in the change feed.</div></div></div>
      <div class="flex items-start gap-2.5 mt-4 text-[11.5px] text-muted leading-snug">${ph('bell-ringing', 'text-[14px] shrink-0 mt-0.5')}<span>Where alerts go — webhook, Microsoft Teams, Splunk — is set on the <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a> page. Delivery status is shown on every alert on <a href="#events" class="text-accent font-medium hover:underline">Events</a>.</span></div>`;

    const surface = `<div class="grid sm:grid-cols-2 gap-3">
        <div class="rounded-xl border border-border/70 px-4 py-4"><div class="flex items-center gap-2.5"><span class="size-8 rounded-lg grid place-items-center bg-[#0b2540] text-white shrink-0">${ph('plug', 'text-[15px]')}</span><div class="min-w-0"><div class="text-[13.5px] font-medium">Connectors</div><div class="text-[11.5px] text-muted">${installedCount} of ${totalCount} scan engines found on this host</div></div></div>
          <p class="text-[11.5px] text-muted mt-3 leading-snug">Turn engines, passive data sources and alert channels on or off here, and enter the credentials they read.</p>
          <a href="#connectors" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center gap-1.5 mt-3">Open Connectors ${ph('arrow-right', 'text-[13px]')}</a></div>
        <div class="rounded-xl border border-border/70 px-4 py-4"><div class="flex items-center gap-2.5"><span class="size-8 rounded-lg grid place-items-center bg-[#eef3fb] text-[#2f6bed] shrink-0">${ph('download-simple', 'text-[15px]')}</span><div class="min-w-0"><div class="text-[13.5px] font-medium">Export the surface</div><div class="text-[11.5px] text-muted">Vulnerabilities, hosts, ports and web findings</div></div></div>
          <div class="flex flex-wrap gap-2 mt-3">${['vulns', 'hosts', 'ports', 'web'].flatMap((k) => [['csv', 'CSV'], ['json', 'JSON']].map(([fmtk, l]) => `<a href="/api/easm/export/${k}?fmt=${fmtk}" class="btn btn-ghost h-8 px-2.5 text-[11.5px] inline-flex items-center gap-1">${k} · ${l}</a>`)).join('')}</div></div></div>`;

    const danger = `<div class="rounded-xl border border-crit/25 bg-crit/[.03] px-4 py-4">
        <div class="flex flex-wrap items-start gap-4">
          <span class="size-9 rounded-xl grid place-items-center shrink-0 bg-crit/10 text-crit">${ph('trash', 'text-[18px]')}</span>
          <div class="min-w-0 flex-1"><div class="text-[13.5px] font-semibold text-fg">Delete all scan data</div>
            <div class="text-[12px] text-fg2 mt-0.5 leading-snug">Removes every scan run, host, port, finding, web fingerprint, screenshot, change and alert. Seeds, scan policies, connectors and users are kept. This cannot be undone.</div></div>
          <button id="st-wipe" class="btn h-9 px-4 shrink-0 inline-flex items-center gap-1.5 text-crit border border-crit/30 bg-white hover:bg-crit/5">${ph('trash', 'text-[14px]')}Delete scan data</button></div></div>`;

    v.innerHTML = `<div class="anim max-w-[1160px] pb-24">
      <div class="flex flex-wrap items-center justify-between gap-3 mb-5">
        <div class="text-[12.5px] text-muted max-w-[72ch] leading-relaxed">Console-wide settings. Which tools a scan runs is on <a href="#policies" class="text-accent font-medium hover:underline">Scan Policies</a>; keys and alert channels are on <a href="#connectors" class="text-accent font-medium hover:underline">Connectors</a>.</div>
        <div class="text-[11.5px] text-muted flex items-center gap-1.5">${ph('shield-check', 'text-[14px]')}Non-intrusive scanning only</div></div>
      <div class="space-y-5">${sect('cpu', 'Scanner behaviour', 'Applies to every scan, whatever its policy.', engines)}
        ${sect('bell-ringing', 'Deviation alerts', 'Only the deviations that need a human: a new port, a measured vulnerability, a host going offline.', alerts)}
        ${sect('plug', 'Surface &amp; data', 'Engines, credentials, alert channels and downloads.', surface)}
        ${sect('trash', 'Danger zone', 'Irreversible cleanup of everything the scanner has collected.', danger)}</div></div>
      <div id="st-bar" class="fixed bottom-14 left-1/2 z-40 -translate-x-1/2 flex items-center gap-2.5 rounded-full border border-[#d8dce3] bg-white shadow-lg pl-4 pr-2 py-2 opacity-0 translate-y-3 pointer-events-none transition-all duration-200">
        <span class="text-[12.5px] text-fg2 whitespace-nowrap"><b id="st-n" class="tnum text-[#17181c]">0</b> unsaved</span>
        <button id="st-discard" class="btn btn-ghost h-8 px-3 text-[12.5px]">Discard</button>
        <button id="st-save" class="btn btn-accent h-8 px-4 text-[12.5px] inline-flex items-center gap-1.5">${ph('floppy-disk', 'text-[14px]')}Save settings</button></div>`;

    const bar = document.getElementById('st-bar');
    const collect = () => { const body = {}; v.querySelectorAll('[data-set]').forEach((e) => { body[e.dataset.set] = e.type === 'checkbox' ? (e.checked ? '1' : '0') : e.value; }); return body; };
    let baseObj = collect();
    const dirty = () => Object.keys(baseObj).filter((k) => String(collect()[k]) !== String(baseObj[k]));
    const paint = () => { const d = dirty(); $('#st-n', v).textContent = d.length; bar.classList.toggle('opacity-0', !d.length); bar.classList.toggle('translate-y-3', !d.length); bar.classList.toggle('pointer-events-none', !d.length); };
    // property handlers, not addEventListener: #view outlives this page, and stacked listeners kept firing (and
    // throwing on the missing #st-n) on every keystroke anywhere in the app after one visit to Settings
    v.oninput = v.onchange = () => { if (!document.getElementById('st-bar')) return; paint(); };
    const save = async () => { const btn = document.getElementById('st-save'); btn.disabled = true; try { const r = await api('/settings', { method: 'PUT', body: collect() }); baseObj = collect(); paint(); toast('Settings saved'); return r; } catch (e) { toast(e.message, true); } finally { btn.disabled = false; } };
    document.getElementById('st-save').onclick = save;
    const wipe = document.getElementById('st-wipe');
    if (wipe) wipe.onclick = async () => {
      const ok = await askConfirm({ title: "Delete all scan data?", danger: true, verb: "Delete everything", icon: "trash",
        body: "Every scan run, host, port, finding, web fingerprint, screenshot, change and alert will be deleted. Seeds, policies, connectors and users stay. This cannot be undone." });
      if (!ok) return;
      wipe.disabled = true;
      try { const r = await api("/scan/data?confirm=DELETE", { method: "DELETE" }); const n = Object.values(r.deleted || {}).reduce((a, b) => a + b, 0); toast(`Scan data deleted — ${fmt(n)} rows removed`); render(); }
      catch (e) { toast(e.message, true); wipe.disabled = false; }
    };
    document.getElementById('st-discard').onclick = () => { render(); toast('Unsaved changes discarded'); };
  },
};

async function tableView(v, key, endpoint, cols, toggles = [], after, empty = "Nothing here yet.", cta, extra = {}, seg = null) {
  const st = state["tbl_" + key] = Object.assign({ page: 1, q: "", flags: {}, seg: "", segs: {} }, state["tbl_" + key] || {});
  // `seg` may be one segmented control or an array of them; the first keeps its value in st.seg (as before), the
  // rest in st.segs[param], defaulting to their first option
  const segAll = Array.isArray(seg) ? seg : seg ? [seg] : [];
  const extraSegs = segAll.slice(1);
  seg = segAll[0] || null;
  extraSegs.forEach((sg) => { if (st.segs[sg.param] == null) st.segs[sg.param] = sg.options[0][0]; });
  // honour deep-link filters, e.g. #ports?risky=1 or #ports?q=3389, so a redirect lands pre-filtered
  const _rq = state.routeQuery || {};
  toggles.forEach(([k]) => { if (_rq[k] === "1" || _rq[k] === "true") { st.flags[k] = true; st.page = 1; } });
  if (seg && _rq[seg.param] != null && _rq[seg.param] !== "") { st.seg = _rq[seg.param]; st.page = 1; }
  extraSegs.forEach((sg) => { if (_rq[sg.param] != null && _rq[sg.param] !== "") { st.segs[sg.param] = _rq[sg.param]; st.page = 1; } });
  if (_rq.q != null && _rq.q !== "") { st.q = _rq.q; st.page = 1; }
  const load = async () => {
    const qs = new URLSearchParams({ page: st.page, size: 50, q: st.q, ...extra, ...Object.fromEntries(Object.entries(st.flags).filter(([, x]) => x).map(([k]) => [k, "1"])) });
    if (seg && st.seg) qs.set(seg.param, st.seg);
    extraSegs.forEach((sg) => { if (st.segs[sg.param]) qs.set(sg.param, st.segs[sg.param]); });
    let data;
    try { data = await api(`${endpoint}?${qs}`); }
    catch (e) { if (body.isConnected) { body.innerHTML = emptyRow(cols.length, `Could not load this table: ${e.message}`); pager.innerHTML = ""; } return; }
    if (!body.isConnected) return;   // the reader moved to another page while this loaded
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
    ${seg ? `<div class="inline-flex h-9 items-center rounded-xl border border-border bg-surface p-0.5" role="group" aria-label="${esc(seg.label)}">${seg.options.map(([val, l]) => `<button data-seg="${esc(val)}" aria-pressed="${st.seg === val}" class="${segCls(st.seg === val)}">${esc(l)}</button>`).join("")}</div>` : ""}
    ${extraSegs.map((sg) => `<div class="inline-flex h-9 items-center rounded-xl border border-border bg-surface p-0.5" role="group" aria-label="${esc(sg.label)}">${sg.options.map(([val, l]) => `<button data-xseg="${esc(sg.param)}" data-val="${esc(val)}" aria-pressed="${st.segs[sg.param] === val}" class="${segCls(st.segs[sg.param] === val)}">${esc(l)}</button>`).join("")}</div>`).join("")}</div>
    <div class="card overflow-hidden"><div class="overflow-x-auto"><table class="text-[13px]"><thead><tr class="border-b border-border">${cols.map((c, ci) => `<th class="${ci === 0 ? "pl-5 pr-2" : "px-2"} py-3">${c[1]}</th>`).join("")}</tr></thead><tbody id="tbody"></tbody></table></div>
      <div id="pager" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
  const body = $("#tbody"), pager = $("#pager");
  let timer; $("#q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { st.q = e.target.value; st.page = 1; load(); }, 280); };
  v.querySelectorAll("[data-flag]").forEach((c) => c.onchange = () => { st.flags[c.dataset.flag] = c.checked; st.page = 1; load(); });
  v.querySelectorAll("[data-xseg]").forEach((b) => b.onclick = () => {
    const prm = b.dataset.xseg; st.segs[prm] = b.dataset.val; st.page = 1;
    v.querySelectorAll(`[data-xseg="${prm}"]`).forEach((x) => { x.className = segCls(x.dataset.val === st.segs[prm]); x.setAttribute("aria-pressed", x.dataset.val === st.segs[prm]); });
    load();
  });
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
const ROUTE_ALIASES = { scans: "dashboard", console: "dashboard", remediation: "vulns", modules: "settings" };

/* modules this deployment turns off (production edition: EASM_EDITION / EASM_HIDE_MODULES on the server). Their code
   stays; they leave the rail and their links land on the overview. */
const HIDDEN = new Set();
function hideModules(ids) {
  (ids || []).forEach((id) => HIDDEN.add(id));
  for (let i = NAV.length - 1; i >= 0; i--) if (HIDDEN.has(NAV[i][0])) NAV.splice(i, 1);
}

function parseHash() {
  const raw = location.hash.slice(1);
  let [route, qs] = raw.split("?");
  if (HIDDEN.has(route) || HIDDEN.has(NAV_PARENT[route])) { route = "overview"; qs = ""; history.replaceState(null, "", "#overview"); }
  const pseudo = NAV.find((n) => n[0] === route && n[5]);   // Search is an action, not a page
  const moved = ROUTE_ALIASES[route];
  state.route = pseudo ? "overview" : (moved || route || "overview");
  state.routeQuery = Object.fromEntries(new URLSearchParams(qs || ""));
  if (moved) { const next = `#${moved}${qs ? "?" + qs : ""}`; history.length > 1 ? history.replaceState(null, "", next) : (location.hash = moved); }
  if (pseudo && pseudo[5] === "cmd") setTimeout(openCmd, 0);
}
window.addEventListener("hashchange", () => { document.querySelectorAll(".easm-drawer,.evdrawer,#qs-bulk,.qs-menu-pop").forEach((e) => e.remove()); closeCmd(); if (state.mobileOpen) { state.mobileOpen = false; applySidebar(); } parseHash(); render(); window.scrollTo({ top: 0 }); });
// auth.js: sign-in first (or the forced password change), then the console for the signed-in role
if (typeof authBoot === "function") authBoot(() => { shell(); parseHash(); render(); }); else { shell(); parseHash(); render(); }

/* the running build, beside the product name: makes a stale image obvious */
/* The shell (and #easm-ver in it) is drawn only after sign-in, which can take longer than the version request: keep
   the version and paint it whenever the element exists — now, on every shell() draw, and on a short retry loop. */
function paintVersion() { const e = document.getElementById("easm-ver"); if (e && window.EASM_VERSION && e.textContent !== window.EASM_VERSION) { e.textContent = window.EASM_VERSION; e.title = "Running build " + window.EASM_VERSION; } return !!e; }
(function easmVersion() {
  fetch("/api/easm/version", { credentials: "same-origin" }).then((r) => r.ok ? r.json() : null).then((d) => {
    if (!d || !d.version) return;
    window.EASM_VERSION = String(d.version);
    let n = 0; const tick = () => { if (!paintVersion() && ++n < 120) setTimeout(tick, 500); };
    tick();
  }).catch(() => {});
})();
