/* tools.js — what each scan tool does and what its flags mean, for Scan Artifacts (explain a recorded command) and
   Scan Policies (show what a tool will run). Flag text matches the command lines built in easm/scanner.py,
   easm/enrich.py and easm/osint.py; a flag not listed here is still shown, just without an explanation. */
(function () {
  const T = {
    masscan: { what: "Stateless TCP SYN sweep — the fastest way to find open ports across a range.", flags: {
      "-p": "Ports to probe (1-65535 = every port)", "--rate": "Packets per second sent on the wire",
      "--wait": "Seconds to keep listening for late replies after the last probe", "-oL": "Plain list output (- = stdout)",
      "--exclude": "Addresses never to probe" } },
    naabu: { what: "ProjectDiscovery SYN/connect port sweep — an optional second discovery engine.", flags: {
      "-host": "Single target", "-list": "File with one target per line", "-p": "Ports to probe (- = all 65,535)",
      "-rate": "Packets per second", "-c": "Worker threads", "-retries": "Re-sends per probe",
      "-warm-up-time": "Seconds to wait before sending", "-silent": "Print results only", "-eh": "Hosts to exclude" } },
    nmap: { what: "Confirms each port, identifies the service and version, and finds live hosts.", flags: {
      "-sV": "Service and version detection on the open ports", "-sU": "UDP scan", "-sS": "TCP SYN scan",
      "-sn": "Host discovery only — no port scan", "-Pn": "Skip host discovery and treat every target as up",
      "-n": "No reverse DNS lookups", "-T4": "Aggressive timing template", "--open": "Report open ports only",
      "-oX": "XML output (- = stdout)", "--host-timeout": "Give up on a host after this long",
      "--min-rate": "Send at least this many packets per second", "--max-retries": "Maximum probe retransmissions",
      "--max-rtt-timeout": "Longest wait for a probe's reply", "--min-parallelism": "Minimum probes in flight",
      "--version-intensity": "How many version probes to try (0 = lightest)", "-p": "Ports to scan", "-p-": "All 65,535 ports",
      "-PE": "ICMP echo ping", "-PP": "ICMP timestamp ping", "-PS": "TCP SYN ping to these ports",
      "-PA": "TCP ACK ping to these ports", "--exclude": "Hosts never to scan", "--script": "NSE scripts to run",
      "-O": "Operating-system detection", "--osscan-guess": "Guess the OS even when the match is not certain",
      "-sC": "Run nmap's default safe scripts (banners, TLS, HTTP titles …)", "-sT": "TCP connect scan",
      "--script-args": "Script settings (vulners.mincvss = lowest CVSS listed)",
      "--defeat-icmp-ratelimit": "Do not wait out ICMP rate limits on closed UDP ports",
      "--top-ports": "The N most common ports" },
      scripts: { default: "nmap's default safe scripts (what -sC runs)", "ssl-cert": "TLS certificate subject, issuer, validity",
        "http-title": "Title of the web page", "http-headers": "HTTP response headers",
        vulners: "Known CVEs (with CVSS) for the exact product + version nmap identified — asks vulners.com about the CPE, never the target",
        "ssl-heartbleed": "Checks TLS for Heartbleed (CVE-2014-0160) with a safe probe", "smb-protocols": "Lists SMB dialects — flags SMBv1" } },
    nuclei: { what: "Template-based vulnerability scanner (CVEs, misconfigurations, exposures) on web and network services.", flags: {
      "-jsonl": "One JSON finding per line", "-nc": "No colour codes", "-severity": "Only these severities",
      "-duc": "Do not check for a new nuclei version", "-ni": "No interactsh — no out-of-band callbacks to a third party",
      "-exclude-tags": "Skip templates with these tags (intrusive / DoS / brute force)", "-mhe": "Errors a host may return before it is skipped",
      "-rate-limit": "Maximum requests per second", "-c": "Templates run in parallel", "-bs": "Hosts per template in parallel",
      "-retries": "Retries per request", "-timeout": "Seconds per request", "-list": "File of target URLs",
      "-o": "Findings file", "-update-templates": "Download the latest templates", "-silent": "Findings only" } },
    httpx: { what: "Probes each web service: status, title, server, technologies, CDN — and takes screenshots.", flags: {
      "-silent": "Results only", "-json": "JSON output", "-irh": "Include response headers", "-title": "Page title",
      "-sc": "Status code", "-server": "Server header", "-td": "Technology detection", "-cdn": "CDN detection",
      "-fr": "Follow redirects", "-timeout": "Seconds per request", "-retries": "Retries per request", "-rl": "Requests per second",
      "-ss": "Take a screenshot", "-system-chrome": "Use the installed Chrome for screenshots", "-esb": "Keep screenshot bytes out of the JSON",
      "-srd": "Folder for responses and screenshots", "-st": "Screenshot timeout (s)", "-sid": "Idle time before the screenshot (s)",
      "-no-screenshot-full-page": "Viewport-sized screenshot" } },
    tlsx: { what: "Grabs the TLS certificate and handshake details of each TLS port.", flags: {
      "-u": "Target host:port", "-json": "JSON output", "-silent": "Results only", "-tv": "Negotiated TLS version",
      "-cipher": "Negotiated cipher", "-ex": "Flag expired certificates", "-ss": "Flag self-signed certificates",
      "-mm": "Flag hostname mismatch", "-timeout": "Seconds per connection", "-retry": "Retries" } },
    sslscan: { what: "Lists every protocol version and cipher suite the server accepts.", flags: {
      "--no-colour": "Plain output", "--no-failed": "Hide rejected ciphers", "--xml=-": "XML to stdout" } },
    testssl: { what: "Full TLS audit: protocols, ciphers, known TLS vulnerabilities (Heartbleed, ROBOT, …).", flags: {
      "--fast": "Skip the slowest checks", "--quiet": "No banner", "--warnings": "Do not stop on warnings",
      "--jsonfile-pretty": "Write findings to this JSON file" } },
    nikto: { what: "Web server checks: dangerous files, misconfigurations, outdated software.", flags: {
      "-h": "Target URL", "-maxtime": "Stop after this long", "-Tuning": "Test groups (1 files · 2 misconfig · 3 info disclosure · b software · d web service · e admin console)",
      "-nointeractive": "Never prompt", "-ask": "Never ask to submit updates", "-Format": "Report format", "-o": "Report file" } },
    zap: { what: "OWASP ZAP passive baseline: a one-minute same-site spider, then ZAP's passive rules (no active scan, no forms posted).", flags: {
      "-cmd": "Command line, no GUI", "-silent": "No unsolicited requests (update checks, news, telemetry)", "-dir": "Fresh home directory for this run",
      "-host": "ZAP's own proxy address (local only)", "-port": "ZAP's own proxy port", "-config": "One ZAP option (update checks off)",
      "-autorun": "Automation plan: spider, passiveScan-wait, report", "-installdir": "ZAP's install directory", "-jar": "ZAP's jar", "-Xmx512m": "JVM heap limit" } },
    whatweb: { what: "Identifies the web technologies (CMS, frameworks, servers) from one request.", flags: {
      "--log-json=-": "JSON to stdout", "--no-errors": "Hide connection errors", "-a": "Aggression (1 = one polite request)" } },
    wafw00f: { what: "Detects a web application firewall in front of the site.", flags: {
      "-a": "Report every matching WAF, not just the first", "-o": "Output (- = stdout)" } },
    cdncheck: { what: "Classifies an address as CDN, cloud or WAF edge (so it is not deep-swept).", flags: {
      "-silent": "Results only", "-resp": "Show the provider type", "-nc": "No colour", "-duc": "No update check", "-i": "Input address" } },
    subfinder: { what: "Passive sub-domain discovery from public sources — no packets to the target.", flags: {
      "-d": "Domain", "-silent": "Sub-domains only", "-timeout": "Seconds per source", "-max-time": "Minutes in total" } },
    dnsx: { what: "Resolves the discovered names to addresses.", flags: {
      "-silent": "Results only", "-json": "JSON output", "-a": "Query A records", "-resp": "Include the answers", "-retry": "Retries" } },
    katana: { what: "Crawls each web service to find more pages and endpoints for nuclei to test.", flags: {
      "-list": "File of start URLs", "-u": "Start URL", "-silent": "URLs only", "-jc": "Parse JavaScript for endpoints",
      "-d": "Crawl depth", "-c": "Concurrency", "-timeout": "Seconds per request", "-rl": "Requests per second" } },
    gau: { what: "Pulls URLs a domain had in public archives (OTX, urlscan).", flags: {
      "--subs": "Include sub-domains", "--threads": "Threads", "--timeout": "Seconds per request", "--providers": "Archives to query" } },
    bbot: { what: "Recursive recon framework (optional, slow).", flags: {} },
    internetdb: { what: "Shodan InternetDB: the open ports, CVEs and hostnames Shodan last saw on the address — free, no key, no packets to the target.", flags: {} },
    crtsh: { what: "Certificate-transparency logs: every name a public certificate was issued for under the domain.", flags: {} },
    reputation: { what: "Reputation feeds: VirusTotal vendor verdicts, AlienVault OTX, AbuseIPDB, LeakIX and URLhaus — what others say about the address.", flags: {} },
    takeover: { what: "Resolves each sub-domain's CNAME and matches it against services that can be claimed by someone else (dangling DNS).", flags: {} },
    osint: { what: "Keyless OSINT: HackerTarget, Wayback CDX, CertSpotter, Anubis and RapidDNS for more names and URLs.", flags: {} },
    rdap: { what: "Registry (RDAP) and RIPEstat lookups: who owns the address, its ASN, network and country.", flags: {} },
    nessus: { what: "Tenable Nessus: an authenticated-capable vulnerability scan driven over its REST API; results are imported.", flags: {} },
    openvas: { what: "Greenbone OpenVAS: vulnerability scan driven over GMP; results are imported.", flags: {} },
  };

  // flags that take no value (everything else consumes the next token as its value)
  const BOOL = new Set(["-sV", "-sU", "-sS", "-sT", "-sC", "-O", "--osscan-guess", "-sn", "-Pn", "-n", "-T4", "--open", "-PE", "-PP", "-p-", "-silent", "-jsonl", "-nc",
    "-duc", "-ni", "-update-templates", "-json", "-irh", "-title", "-sc", "-server", "-td", "-cdn", "-fr", "-ss", "-system-chrome",
    "-esb", "-no-screenshot-full-page", "-tv", "-cipher", "-ex", "-mm", "--no-colour", "--no-failed", "--fast", "--quiet",
    "-nointeractive", "--no-errors", "-resp", "-jc", "--subs"]);
  const BOOL_BY_TOOL = { wafw00f: new Set(["-a"]), dnsx: new Set(["-a"]) };   // -a is a value flag for whatweb
  const ATTACHED = ["-PS", "-PA", "-PU"];   // nmap ping options carry their ports glued on: -PS22,80

  /* split a recorded command into the executable and flag/value pairs, keeping quoted values whole */
  function parse(cmd) {
    const toks = (String(cmd || "").match(/"[^"]*"|'[^']*'|\S+/g) || []).map((t) => t.replace(/^(["'])(.*)\1$/, "$2"));
    let i = 0;
    if (toks[0] && /(^|\/)docker$/.test(toks[0])) {   // sandbox wrapper: docker run … <image> <tool> …
      i = 1; while (i < toks.length && (toks[i] === "run" || toks[i].startsWith("-"))) i++;
      i++;   // the image
    }
    const exe = (toks[i] || "").split("/").pop();
    const doc = T[exe] || { flags: {} };
    const isBool = (f) => BOOL.has(f) || (BOOL_BY_TOOL[exe] || new Set()).has(f);
    const items = [];
    for (let j = i + 1; j < toks.length; j++) {
      const t = toks[j];
      if (!t.startsWith("-") || t === "-") { items.push({ flag: "", value: t, meaning: "target" }); continue; }
      const att = ATTACHED.find((p) => t.startsWith(p) && t.length > p.length);
      if (att) { items.push({ flag: att, value: t.slice(att.length), meaning: doc.flags[att] || "" }); continue; }
      if (doc.flags[t] && t.includes("=")) { items.push({ flag: t, value: null, meaning: doc.flags[t] }); continue; }   // --xml=-
      if (t === "--script" && doc.scripts && j + 1 < toks.length) {   // name every NSE script, not just "scripts to run"
        const val = toks[++j];
        items.push({ flag: t, value: val, meaning: val.split(",").map((n) => doc.scripts[n] ? `${n} — ${doc.scripts[n]}` : n).join(" · ") });
        continue;
      }
      const eq = t.indexOf("=");
      if (eq > 0) { const f = t.slice(0, eq); items.push({ flag: f, value: t.slice(eq + 1), meaning: doc.flags[f] || "" }); continue; }
      let val = null;
      // a value never starts with "-" (the lone "-" meaning stdout excepted), so an unknown boolean cannot swallow the next flag
      if (!isBool(t) && j + 1 < toks.length && (!toks[j + 1].startsWith("-") || toks[j + 1] === "-")) val = toks[++j];
      items.push({ flag: t, value: val, meaning: doc.flags[t] || "" });
    }
    return { exe, what: doc.what || "", items };
  }

  window.TOOLDOC = { tools: T, parse };
})();
