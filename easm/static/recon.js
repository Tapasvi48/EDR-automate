/* recon.js — Inventory → Recon intelligence (loads after app.js / r7views.js / integrations.js).
   Shows what BBOT found that has no inventory table of its own: code repositories, cloud storage, sister domains
   in the same Microsoft tenant, social profiles, mobile apps, e-mail addresses, findings. Backend: GET /recon/events
   (easm/server.py) over the bbot_events table written by easm/bbot_engine.py. */
(function () {
  const KIND = {
    CODE_REPOSITORY: ["Code repositories", "git-branch"], STORAGE_BUCKET: ["Cloud storage", "cloud"],
    AZURE_TENANT: ["Microsoft tenant", "buildings"], SOCIAL: ["Social profiles", "users-three"],
    MOBILE_APP: ["Mobile apps", "device-mobile"], EMAIL_ADDRESS: ["E-mail addresses", "envelope-simple"],
    FINDING: ["Findings", "warning-circle"], VULNERABILITY: ["Vulnerabilities", "shield-warning"],
    TECHNOLOGY: ["Technologies", "cpu"], ORG_STUB: ["Organisation names", "identification-badge"],
    WAF: ["WAFs", "shield"], DNS_NAME: ["Host names", "globe-simple"], URL: ["URLs", "link"],
    FILESYSTEM: ["Downloaded files", "file"], ASN: ["Networks (ASN)", "share-network"],
    OPEN_TCP_PORT: ["Ports", "plugs-connected"], PROTOCOL: ["Protocols", "plugs"], IP_ADDRESS: ["IP addresses", "wifi-high"],
  };
  const label = (t) => (KIND[t] || [String(t || "").replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase())])[0];
  const icon = (t) => (KIND[t] || [0, "dot-outline"])[1];
  const isUrl = (s) => /^https?:\/\/[^\s"'<>]+$/i.test(String(s || ""));

  /* the stored value is either plain text or JSON (BBOT's event data); show the part a person reads first */
  function shown(r) {
    const raw = r.data == null ? "" : String(r.data);
    const o = raw.startsWith("{") ? jparse(raw, null) : null;
    if (!o) return raw;
    if (r.type === "AZURE_TENANT") {
      // one row answers "which Microsoft tenant does this organisation live in" — the fields an analyst reads are
      // the tenant name and id, not the branding URLs BBOT also carries
      const bits = [((o["tenant-names"] || [])[0]) ? `tenant “${o["tenant-names"][0]}”` : "",
        o["tenant-id"] ? `id ${String(o["tenant-id"]).slice(0, 8)}…` : "", o["account-type"], o["cloud-type"], o["tenant-region"]];
      const t = bits.filter(Boolean).join(" · ");
      return t || raw;
    }
    return o.url || o.host || o.description || o.technology || o.name || o.tenant || o.profile_name || o.email || raw;
  }
  function valueCell(r) {
    const v = String(shown(r));
    const raw = r.data == null ? "" : String(r.data);
    const body = isUrl(v) ? `<a href="${esc(v)}" target="_blank" rel="noopener noreferrer" class="text-accent hover:underline">${esc(v)}</a>` : esc(v);
    // a shortened value must still be readable in full: the hover carries the whole event payload
    const title = (raw.startsWith("{") && v !== raw) ? `${v} — ${raw}` : v;
    return `<span class="inline-block max-w-[420px] truncate align-bottom" title="${esc(title)}">${body}</span>`;
  }
  const evPill = (ev) => {
    const active = /active/.test(String(ev || ""));
    return `<span class="inline-flex items-center gap-1 text-[12px] ${active ? "text-good" : "text-muted"}" title="${active ? "Found by a BBOT module that contacted the target" : "Found in public sources — the target was not contacted"}">${ph(active ? "pulse" : "binoculars", "text-[13px]")}${active ? "Active" : "Passive"}</span>`;
  };

  async function reconView(v) {
    const head = await api("/recon/events?size=1").catch(() => ({ types: [], total: 0 }));
    if (typeof viewStale === "function" && viewStale(v)) return;
    const types = head.types || [];
    if (!types.length) {
      v.innerHTML = `<div class="card p-10 text-center anim max-w-xl mx-auto mt-6">
        <span class="grid place-items-center size-12 rounded-2xl bg-surface2 border border-border text-muted mx-auto mb-4">${ph("robot", "text-[24px]")}</span>
        <div class="text-[16px] font-semibold">Nothing beyond what Aether already found</div>
        <p class="text-[13px] text-fg2 mt-2 leading-relaxed">This page lists only what Aether's own scans have no place for: code repositories, cloud storage, sister domains in the same Microsoft tenant, social profiles, mobile apps and organisation names.${head.covered_elsewhere ? ` BBOT's other ${fmt(head.covered_elsewhere)} result${head.covered_elsewhere === 1 ? "" : "s"} (ports, host names, web, findings) are merged into Network Services, Domains and Vulnerabilities instead of being repeated here.` : ""}</p>
        <p class="text-[13px] text-fg2 mt-2 leading-relaxed">To collect it, switch BBOT on in Settings → Scan pipeline, choose the preset “Free modules Aether lacks”, then scan a domain seed. An IP seed gives it almost nothing to work with: its sources are keyed by domain name, so on an address it can only reverse-DNS it and re-check its web ports.</p>
        <a href="#settings" class="btn btn-accent h-9 px-4 inline-flex items-center mt-5">Open settings</a></div>`;
      return;
    }
    const seg = { param: "type", options: [["", `All (${fmt(types.reduce((a, t) => a + t.n, 0))})`], ...types.map((t) => [t.type, `${label(t.type)} (${fmt(t.n)})`])] };
    await tableView(v, "recon", "/recon/events", [
      ["type", "Kind", (r) => `<span class="inline-flex items-center gap-1.5 whitespace-nowrap">${ph(icon(r.type), "text-[14px] text-muted")}${esc(label(r.type))}</span>`, { filter: "values", sortable: true, width: 170 }],
      ["data", "What was found", valueCell, { filter: "text", sortable: true, widthGrow: 3, minWidth: 260 }],
      ["host", "Host", (r) => r.host ? `<span class="font-mono text-[12px] text-fg2">${esc(r.host)}</span>` : `<span class="text-muted">—</span>`, { filter: "text", sortable: true, width: 200 }],
      ["seed", "Seed", (r) => esc(r.seed || "—"), { filter: "values", sortable: true, width: 160 }],
      ["module", "Found by", (r) => `<span class="font-mono text-[12px] text-fg2">${esc(r.module || "—")}</span> ${evPill(r.evidence)}`, { filter: "values", sortable: true, width: 170 }],
      ["last_seen", "Last seen", (r) => `<span class="whitespace-nowrap text-fg2">${dshort(r.last_seen)}</span>`, { filter: "date", sortable: true, width: 120 }],
    ], [], null, "Nothing of this kind yet.", null, {}, seg);
  }

  Object.assign(VIEWS, { recon: reconView });   // the sidebar entry lives in app.js NAV, beside Attribution Review
})();
