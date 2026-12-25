/* certweb.js — Inventory → Certificates and Inventory → Web exposure (loads after app.js and r7views.js).

   Certificates: every certificate the scans read, from GET /api/easm/certificates (server-side paging, sorting, search
   and filters, with summary buckets for the whole scope). The page used to assemble the list in the browser from the
   first 500 web rows and 500 open ports, so a large surface silently lost certificates.
   Web exposure: GET /api/easm/web/summary (status codes, missing security headers, TLS grades, technologies, page
   titles, exposed login / admin panels, plain-HTTP services) with a drill-down list from GET /api/easm/web/exposure. */
(function () {
  "use strict";

  /* ------------------------------------------------------------------ shared bits */
  const BUCKETS = [
    ["expired", "Expired", "bg-crit", "text-crit"],
    ["d7", "< 7 days", "bg-serious", "text-serious"],
    ["d30", "7–30 days", "bg-warn", "text-warn"],
    ["d90", "30–90 days", "bg-info", "text-info"],
    ["later", "90+ days", "bg-good", "text-good"],
    ["unknown", "No expiry date", "bg-borderStrong", "text-muted"],
  ];
  const BLABEL = Object.fromEntries(BUCKETS.map((b) => [b[0], b[1]]));
  const pct = (n, t) => (t ? Math.round((n / t) * 1000) / 10 : 0);
  const tile = (attrs, icon, tone, value, label, sub, on) => `<button type="button" ${attrs} aria-pressed="${!!on}" class="cw-tile card text-left px-4 py-3.5 min-w-0 w-full flex flex-col justify-start overflow-hidden transition-colors hover:border-borderStrong ${on ? "ring-2 ring-accent/40 border-accent/50" : ""}">
      <div class="flex items-center gap-2 text-[12px] text-muted"><span class="${tone}">${ph(icon, "text-[15px]")}</span><span class="truncate">${esc(label)}</span></div>
      <div class="mt-1.5 text-[24px] leading-none font-semibold tnum ${tone === "text-muted" ? "text-fg" : tone}">${fmt(value)}</div>
      ${sub ? `<div class="w-full text-[11.5px] text-muted mt-1.5 truncate" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${sub}</div>` : ""}</button>`;
  const panel = (title, sub, body, extra = "") => `<section class="card p-4 min-w-0 ${extra}"><div class="flex items-baseline justify-between gap-2 mb-3"><h3 class="text-[13.5px] font-semibold text-fg">${title}</h3>${sub ? `<span class="text-[11.5px] text-muted truncate">${sub}</span>` : ""}</div>${body}</section>`;
  const barRow = (attrs, label, n, total, color, on, right) => `<button type="button" ${attrs} aria-pressed="${!!on}" class="cw-bar w-full text-left group rounded-lg px-2 py-1.5 -mx-2 transition-colors ${on ? "bg-accent/10" : "hover:bg-surface2"}">
      <div class="flex items-center justify-between gap-3 text-[12.5px]"><span class="truncate text-fg2 group-hover:text-fg">${label}</span><span class="tnum text-fg shrink-0">${fmt(n)}${right ? ` <span class="text-muted">${right}</span>` : ""}</span></div>
      <div class="mt-1 h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full ${color}" style="width:${Math.max(n ? 2 : 0, pct(n, total))}%"></div></div></button>`;
  const fchip = (label, key) => `<span class="inline-flex items-center gap-1 rounded-full bg-accent/10 text-accent px-2.5 py-1 text-[12px] font-medium">${esc(label)}<button type="button" data-cwx="${esc(key)}" class="hover:opacity-70 grid place-items-center" aria-label="Remove filter ${esc(label)}">${ph("x", "text-[11px]")}</button></span>`;
  // the table's column filters (cf_ / cq_, written by tables.js or given in `cols`) stay in the address beside the page's own
  const setHash = (route, params, cols) => {
    const u = new URLSearchParams(Object.entries(params).filter(([, x]) => x !== "" && x != null && x !== false));
    const cur = new URLSearchParams(location.hash.split("?")[1] || "");
    if (cols) Object.entries(cols).forEach(([k, x]) => { if (x) u.set(k, x); });
    else cur.forEach((x, k) => { if (/^c[fq]_/.test(k)) u.set(k, x); });
    const qs = u.toString();
    history.replaceState(null, "", `#${route}${qs ? "?" + qs : ""}`);
  };

  /* ------------------------------------------------------------------ Certificates */
  const CERT_FLAGS = [["self_signed", "Self-signed"], ["wildcard", "Wildcard"], ["weak", "Weak protocol"], ["shared", "Shared"]];
  // table column index → server sort key (the Name column sorts by address)
  const CERT_SORT = { 0: "ip", 1: "cn", 2: "issuer", 3: "asn", 4: "expires", 5: "days", 6: "ksize", 7: "sig", 8: "proto", 11: "first", 12: "last" };

  function certSeverity(c) {
    if (c.days == null) return "";
    if (c.days < 0) return "High";
    if (c.days < 30) return "Medium";
    return /\bf\b|f$/i.test(String(c.grade)) ? "Medium" : "";
  }

  function certRow(c) {
    const ck = qreg("cert", c.key, c);
    const sev = certSeverity(c);
    const days = c.days == null ? "—" : c.days < 0 ? "Expired" : c.days;
    const dCls = c.days == null ? "text-fg2" : c.days < 0 ? "text-crit font-semibold" : c.days < 30 ? "text-serious" : "text-fg2";
    const weak = c.weak ? ` <span class="inline-flex rounded px-1.5 py-px text-[11px] font-medium bg-warn/10 text-warn" title="Deprecated protocol enabled: ${esc((c.weak_protocols || []).join(", "))}">${esc((c.weak_protocols || [])[0] || "weak")}</span>` : "";
    const sevCell = sev ? badge(sev.toLowerCase()) : `<span class="inline-flex items-center gap-1.5 text-fg2">${ph("prohibit", "text-[13px] text-muted")}Unspecified</span>`;
    return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3.5"><a href="#" data-qkind="cert" data-qrow="${esc(ck)}" class="r7link hover:underline block max-w-[340px] truncate" title="${esc(c.name)}">${esc(c.name)}</a></td>
        <td class="px-2 py-3.5 text-fg2 break-all">${esc(c.cn)}</td>
        <td class="px-2 py-3.5 text-fg2"><span class="block truncate max-w-[260px]" title="${esc(c.issuer)}">${esc(c.issuer)}</span></td>
        <td class="px-2 py-3.5 font-mono">${esc(c.asn || "—")}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dform(c.expires)}</td>
        <td class="px-2 py-3.5 tnum ${dCls}" data-sv="${c.days == null ? 9e9 : c.days}">${days}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${esc(c.ksize)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${esc(c.sig)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${esc(c.proto)}${weak}</td>
        <td class="px-2 py-3.5">${c.days == null ? `<span class="pill-grey">Unknown</span>` : `<span class="pill-amber">Not Reviewed</span>`}</td>
        <td class="px-2 py-3.5">${sevCell}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dform(c.first)}</td>
        <td class="px-2 py-3.5 text-fg2 whitespace-nowrap">${dform(c.last)}</td>
        <td class="relative px-2 py-3.5 text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("CERTIFICATE", c.ip)}</td></tr>`;
  }

  function certSummaryHtml(S, F) {
    const B = S.buckets || {}, tot = S.total || 0;
    const soon = (B.d7 || 0) + (B.d30 || 0);
    const seg = BUCKETS.filter((b) => B[b[0]]).map((b) => `<button type="button" data-cwb="${b[0]}" title="${esc(b[1])}: ${fmt(B[b[0]])} (${pct(B[b[0]], tot)}%)" class="h-full ${b[2]} transition-opacity ${F.bucket && F.bucket !== b[0] ? "opacity-30" : "hover:opacity-80"}" style="width:${pct(B[b[0]], tot)}%"></button>`).join("");
    const legend = BUCKETS.map((b) => `<button type="button" data-cwb="${b[0]}" aria-pressed="${F.bucket === b[0]}" class="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 text-[12px] ${F.bucket === b[0] ? "bg-accent/10 text-accent" : "text-fg2 hover:bg-surface2"}"><span class="size-2 rounded-full ${b[2]}"></span>${esc(b[1])} <span class="tnum font-medium ${b[3]}">${fmt(B[b[0]] || 0)}</span></button>`).join("");
    const grades = Object.entries(S.grades || {});
    const gMax = Math.max(1, ...grades.map(([, n]) => n));
    const gTone = { A: "bg-good", B: "bg-info", C: "bg-warn", F: "bg-crit" };
    const gradeHtml = grades.length ? `<div class="flex items-end gap-3 h-[92px]">${grades.map(([g, n]) => `<button type="button" data-cwg="${esc(g)}" aria-pressed="${F.grade === g}" title="Grade ${esc(g)}: ${fmt(n)}" class="flex-1 min-w-0 flex flex-col items-center justify-end gap-1 h-full group">
        <span class="text-[11.5px] tnum text-fg2">${fmt(n)}</span>
        <span class="w-full max-w-[44px] rounded-t-md ${gTone[g] || "bg-borderStrong"} ${F.grade && F.grade !== g ? "opacity-30" : "group-hover:opacity-80"}" style="height:${Math.max(4, Math.round((n / gMax) * 58))}px"></span>
        <span class="text-[12px] font-semibold ${F.grade === g ? "text-accent" : "text-fg2"}">${esc(g)}</span></button>`).join("")}</div>` : `<div class="text-[12.5px] text-muted">No TLS grades yet.</div>`;
    const issuers = S.issuers || [], iTop = issuers.slice(0, 6);
    const issuerHtml = iTop.length ? iTop.map((i) => barRow(`data-cwi="${esc(i.name)}"`, esc(i.name), i.n, tot, i.name === "Self-signed" ? "bg-warn" : "bg-accent", F.issuer === i.name)).join("")
      + (issuers.length > 6 ? `<div class="text-[11.5px] text-muted mt-1">${plural(issuers.length - 6, "more issuer")} — use the Issuer filter.</div>` : "") : `<div class="text-[12.5px] text-muted">No issuers yet.</div>`;
    const shared = S.shared || [];
    const sharedHtml = shared.length ? `<div class="space-y-1">${shared.slice(0, 5).map((g) => `<button type="button" data-cws="${esc(g.serial)}" aria-pressed="${F.serial === g.serial}" class="w-full text-left rounded-lg px-2 py-1.5 -mx-2 ${F.serial === g.serial ? "bg-accent/10" : "hover:bg-surface2"}">
        <div class="flex items-center justify-between gap-3 text-[12.5px]"><span class="truncate text-fg">${esc(g.cn)}</span><span class="tnum shrink-0 text-fg2">${plural(g.n, "endpoint")}</span></div>
        <div class="text-[11.5px] text-muted truncate">${esc(g.issuer)} · serial <span class="font-mono">${esc(g.serial)}</span></div></button>`).join("")}</div>`
      : `<div class="text-[12.5px] text-muted leading-relaxed">No certificate is served by more than one endpoint.</div>`;
    return `<div class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        ${tile(`data-cwt="all"`, "certificate", "text-accent", tot, "Certificates", S.intercepted ? `${fmt(S.intercepted)} re-signed by a proxy left out` : "on open TLS ports", !F.bucket && !CERT_FLAGS.some(([k]) => F[k]) && !F.issuer && !F.grade && !F.serial)}
        ${tile(`data-cwb="expired"`, "calendar-x", "text-crit", B.expired || 0, "Expired", `${pct(B.expired || 0, tot)}% of certificates`, F.bucket === "expired")}
        ${tile(`data-cwt="soon"`, "hourglass-medium", "text-serious", soon, "Expire within 30 days", `${fmt(B.d7 || 0)} within 7 days`, F.bucket === "soon")}
        ${tile(`data-cwf="self_signed"`, "seal-warning", "text-warn", S.self_signed || 0, "Self-signed", "not trusted by browsers", F.self_signed)}
        ${tile(`data-cwf="weak"`, "lock-open", "text-warn", S.weak || 0, "Weak protocol", "TLS 1.0/1.1 or SSL on", F.weak)}
        ${tile(`data-cwf="wildcard"`, "asterisk", "text-info", S.wildcard || 0, "Wildcard", S.shared_certs ? `${fmt(S.shared_certs)} shared · ${fmt(S.shared_endpoints)} endpoints` : "none shared", F.wildcard)}
      </div>
      <section class="card p-4"><div class="flex flex-wrap items-baseline justify-between gap-2"><h3 class="text-[13.5px] font-semibold">Expiry</h3><span class="text-[11.5px] text-muted">Days left are counted from each certificate's expiry date — click a band to filter</span></div>
        <div class="mt-3 flex h-3.5 w-full rounded-full overflow-hidden bg-surface2 gap-px">${seg || ""}</div>
        <div class="mt-2.5 flex flex-wrap gap-x-2 gap-y-1">${legend}</div></section>
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
        ${panel("TLS grade", "sslscan grade per endpoint", gradeHtml)}
        ${panel("Issuers", plural(issuers.length, "issuer"), `<div class="space-y-0.5">${issuerHtml}</div>`)}
        ${panel("Shared certificates", S.shared_certs ? `${plural(S.shared_certs, "certificate")} on ${fmt(S.shared_endpoints)} endpoints` : "same serial on several endpoints", sharedHtml)}
      </div>`;
  }

  function certFilterBar(S, F) {
    const issuers = (S && S.issuers) || [];
    const sel = "h-8 rounded-[10px] border border-border bg-surface px-2.5 text-[12.5px] text-fg2 outline-none focus:border-borderStrong";
    const chips = [];
    if (F.bucket) chips.push(fchip(F.bucket === "soon" ? "Expire within 30 days" : `Expiry: ${BLABEL[F.bucket] || F.bucket}`, "bucket"));
    if (F.issuer) chips.push(fchip(`Issuer: ${F.issuer}`, "issuer"));
    if (F.grade) chips.push(fchip(`Grade ${F.grade}`, "grade"));
    if (F.serial) chips.push(fchip(`Serial ${F.serial}`, "serial"));
    CERT_FLAGS.forEach(([k, l]) => { if (F[k]) chips.push(fchip(l, k)); });
    return `<div class="card px-4 py-3 flex flex-wrap items-center gap-2">
      <span class="text-[12px] text-muted mr-1">${ph("funnel-simple", "text-[13px] align-middle")} Filter</span>
      <select data-cwsel="bucket" class="${sel}" aria-label="Expiry"><option value="">Any expiry</option>${BUCKETS.map((b) => `<option value="${b[0]}" ${F.bucket === b[0] ? "selected" : ""}>${esc(b[1])}</option>`).join("")}<option value="soon" ${F.bucket === "soon" ? "selected" : ""}>Within 30 days</option></select>
      <select data-cwsel="issuer" class="${sel} max-w-[220px]" aria-label="Issuer"><option value="">Any issuer</option>${issuers.map((i) => `<option value="${esc(i.name)}" ${F.issuer === i.name ? "selected" : ""}>${esc(i.name)} (${fmt(i.n)})</option>`).join("")}</select>
      ${CERT_FLAGS.map(([k, l]) => `<label class="h-8 inline-flex items-center gap-1.5 px-2.5 rounded-[10px] border border-border bg-surface text-[12.5px] text-fg2 cursor-pointer hover:border-borderStrong"><input type="checkbox" data-cwchk="${k}" ${F[k] ? "checked" : ""} class="size-3.5 accent-[#2f6bed]"/>${l}</label>`).join("")}
      ${chips.length ? `<span class="w-px h-5 bg-border mx-1"></span>${chips.join("")}<button type="button" data-cwclear class="text-[12px] text-accent font-medium hover:underline ml-1">Clear all</button>` : ""}</div>`;
  }

  async function certificatesView(v) {
    const rq = state.routeQuery || {};
    const scope = rq.ips ? { ips: rq.ips, domain: rq.domain || "" } : null;
    const dscope = Object.fromEntries(["target", "asn", "country"].filter((k) => rq[k]).map((k) => [k, rq[k]]));   // from a Dashboards link
    state.qcertsFilter = scope;
    const F = state.certF = { bucket: rq.bucket || "", issuer: rq.issuer || "", grade: rq.grade || "", serial: rq.serial || "" };
    CERT_FLAGS.forEach(([k]) => { F[k] = rq[k] === "1"; });
    if (rq.q && state.qcerts) state.qcerts.q = rq.q;
    else if (rq.q) state.qcerts = { q: rq.q };
    if (state.qcerts && !state.qcerts.sort) state.qcerts.sort = { i: 5, dir: 1 };   // soonest expiry first
    if (!state.qcerts) state.qcerts = { sort: { i: 5, dir: 1 } };
    v.innerHTML = `<div class="space-y-3 anim">
      ${scope ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px]"><span class="text-muted">Certificates on</span><span class="rounded-md bg-accent/12 text-accent px-2 py-0.5 font-medium">${esc(scope.domain || "selected addresses")}</span><span class="text-muted">· ${plural(scope.ips.split(",").length, "address", "addresses")}</span><a href="#certificates" class="ml-auto text-accent font-medium hover:underline">Show all certificates</a></div>` : ""}
      ${Object.keys(dscope).length ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px]"><span class="text-muted">Scoped to</span>${Object.entries(dscope).map(([k, x]) => `<span class="rounded-md bg-accent/12 text-accent px-2 py-0.5 font-medium">${esc(webFilterLabel(k, x))}</span>`).join("")}<a href="#certificates" class="ml-auto text-accent font-medium hover:underline">Show all certificates</a></div>` : ""}
      <div id="cw-sum" class="space-y-3"><div class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">${Array.from({ length: 6 }, () => `<div class="card h-[88px] animate-pulse bg-surface2/60"></div>`).join("")}</div></div>
      <div id="cw-filters"></div>
      <div id="cw-table"></div></div>`;
    const sumEl = $("#cw-sum", v), filtEl = $("#cw-filters", v), tableEl = $("#cw-table", v);
    let lastSummary = null;
    const syncHash = () => setHash("certificates", { ...(scope || {}), ...dscope, bucket: F.bucket, issuer: F.issuer, grade: F.grade, serial: F.serial,
      ...Object.fromEntries(CERT_FLAGS.map(([k]) => [k, F[k] ? "1" : ""])) });
    const reload = () => { syncHash(); paint(); const st = state.qcerts; if (st) st.page = 1; tableEl.querySelector("#q-ref")?.click(); };
    const toggle = (k, val) => { F[k] = F[k] === val ? (typeof val === "boolean" ? false : "") : val; reload(); };
    const paint = () => {
      if (!lastSummary) return;
      sumEl.innerHTML = certSummaryHtml(lastSummary, F);
      filtEl.innerHTML = certFilterBar(lastSummary, F);
      sumEl.querySelectorAll("[data-cwb]").forEach((b) => b.onclick = () => toggle("bucket", b.dataset.cwb));
      sumEl.querySelectorAll("[data-cwg]").forEach((b) => b.onclick = () => toggle("grade", b.dataset.cwg));
      sumEl.querySelectorAll("[data-cwi]").forEach((b) => b.onclick = () => toggle("issuer", b.dataset.cwi));
      sumEl.querySelectorAll("[data-cws]").forEach((b) => b.onclick = () => toggle("serial", b.dataset.cws));
      sumEl.querySelectorAll("[data-cwf]").forEach((b) => b.onclick = () => toggle(b.dataset.cwf, true));
      sumEl.querySelectorAll("[data-cwt]").forEach((b) => b.onclick = () => {
        if (b.dataset.cwt === "soon") toggle("bucket", "soon");
        else { Object.assign(F, { bucket: "", issuer: "", grade: "", serial: "" }); CERT_FLAGS.forEach(([k]) => { F[k] = false; }); reload(); }
      });
      filtEl.querySelectorAll("[data-cwsel]").forEach((s) => s.onchange = () => { F[s.dataset.cwsel] = s.value; reload(); });
      filtEl.querySelectorAll("[data-cwchk]").forEach((c) => c.onchange = () => { F[c.dataset.cwchk] = c.checked; reload(); });
      filtEl.querySelectorAll("[data-cwx]").forEach((b) => b.onclick = () => { const k = b.dataset.cwx; F[k] = typeof F[k] === "boolean" ? false : ""; reload(); });
      const clr = filtEl.querySelector("[data-cwclear]");
      if (clr) clr.onclick = () => { Object.assign(F, { bucket: "", issuer: "", grade: "", serial: "" }); CERT_FLAGS.forEach(([k]) => { F[k] = false; }); reload(); };
    };
    const certQ = (st) => {
      const q = new URLSearchParams({ page: st.page, size: st.size });
      if (st.q) q.set("q", st.q);
      if (scope) q.set("ips", scope.ips);
      Object.entries(dscope).forEach(([k, x]) => q.set(k, x));
      if (F.bucket) q.set("bucket", F.bucket === "soon" ? "d7|d30" : F.bucket);
      const iss = [F.issuer, (st.serverFilters || {}).issuer].filter(Boolean).join("|");
      if (iss) q.set("issuer", iss);
      if (F.grade) q.set("grade", F.grade);
      if (F.serial) q.set("serial", F.serial);
      CERT_FLAGS.forEach(([k]) => { if (F[k]) q.set(k, "1"); });
      Object.entries(st.serverFilters || {}).forEach(([k, x]) => { if (k !== "issuer") q.set(k, x); });   // column funnels (cf_ / cq_)
      const s = st.sort || { i: 5, dir: 1 };
      q.set("sort", CERT_SORT[s.i] || "days"); q.set("dir", s.dir < 0 ? "desc" : "asc");
      return q;
    };
    const certFetch = async (st) => {
      const d = await api(`/certificates?${certQ(st).toString()}`);
      if (d.summary && d.total_all == null) d.total_all = d.summary.total;   // the footer's "Filtered from N items", as on every other list
      if (d.summary && v.isConnected) {
        const first = !lastSummary;
        lastSummary = d.summary;
        if (first) paint();
      }
      return d;
    };
    certFetch.colParams = { "Issuer": "issuer" };
    // every column lists its values from the server (ui_filters: ?values=<col>, cf_<col> / cq_<col>)
    certFetch.colKeys = { "Name": "name", "Common Name": "cn", "Issuer": "issuer", "ASN": "asn", "Expires": "expires", "Days Until Expiration": "days", "Key Size": "ksize",
      "Signature Algorithm": "sig", "Protocol": "proto", "Testing Status": "status", "Severity": "severity", "First Discovered": "first_seen", "Last Discovered": "last_seen" };
    certFetch.colValues = (col, search, st) => { const q = Object.fromEntries(certQ(st)); return EX.colValues("/certificates", col, q, search); };
    const title = scope && scope.domain ? `Certificates · ${scope.domain}` : "All Certificates";
    await qpage(tableEl, "qcerts", title, "CERTIFICATE",
      ["Name", "Common Name", "Issuer", "ASN", "Expires", "Days Until Expiration", "Key Size", "Signature Algorithm", "Protocol", "Testing Status", `Severity<span class="ml-1.5 inline-flex text-muted align-middle">${ph("info", "text-[12px]")}</span>`, "First Discovered", "Last Discovered"], "Name",
      certFetch, certRow,
      "No SSL certificates yet. A certificate is read from every HTTPS service a full scan reaches. Run a full scan on a seed that exposes port 443 or another TLS service to start.");
    if (!lastSummary && sumEl.isConnected) sumEl.innerHTML = "";
  }

  /* ------------------------------------------------------------------ Web exposure */
  const STATUS_TONE = { "2xx": "bg-good", "3xx": "bg-info", "4xx": "bg-warn", "5xx": "bg-crit", none: "bg-borderStrong" };
  const STATUS_LABEL = { "2xx": "2xx success", "3xx": "3xx redirect", "4xx": "4xx client error", "5xx": "5xx server error", none: "No status" };
  const WEB_KEYS = ["status", "header", "grade", "title", "tech", "server", "panel", "cleartext", "scheme", "q", "target", "asn", "country"];

  function webFilterLabel(k, val) {
    return ({ status: `Status ${val}`, header: `Missing ${val}`, grade: val === "none" ? "HTTPS without a grade" : `TLS grade ${val}`, title: `Title “${val}”`,
      tech: `Technology: ${val}`, server: `Server: ${val}`, panel: "Login / admin panels", cleartext: "Cleartext HTTP (2xx on http://)", scheme: val.toUpperCase(), q: `“${val}”`,
      target: `Seed ${String(val).split("|").map((x) => (window.__seedLabels || {})[x] || x).join(", ")}`, asn: `ASN ${String(val).replace(/\|/g, ", ")}`, country: `Country ${String(val).replace(/\|/g, ", ")}` })[k] || `${k}: ${val}`;
  }

  async function webExposureView(v) {
    const rq = state.routeQuery || {};
    const F = state.webxF = Object.fromEntries(WEB_KEYS.map((k) => [k, rq[k] || ""]));
    let page = 1;
    const S = await api("/web/summary");
    if (viewStale(v)) return;
    const tot = S.total || 0;
    const empty = !tot;
    const hdrs = S.missing_headers || [];
    const csp = hdrs.find((h) => h.key === "content-security-policy");
    const gradeF = (S.tls_grades || []).filter((g) => g.grade === "F").reduce((a, g) => a + g.n, 0);
    const on = (k, val) => String(F[k]) === String(val);
    const tiles = `<div class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        ${tile(`data-wxclear`, "globe-hemisphere-west", "text-accent", tot, "Web services", `on ${plural(S.hosts || 0, "host")}`, !WEB_KEYS.some((k) => F[k]))}
        ${tile(`data-wx="scheme" data-val="https"`, "lock-simple", "text-good", S.https || 0, "HTTPS", `${pct(S.https || 0, tot)}% of web services`, on("scheme", "https"))}
        ${tile(`data-wx="panel" data-val="1"`, "sign-in", "text-crit", S.panels || 0, "Login / admin panels", `on ${plural(S.panel_hosts || 0, "host")}`, on("panel", "1"))}
        ${tile(`data-wx="cleartext" data-val="1"`, "lock-open", "text-serious", S.http_cleartext || 0, "Cleartext HTTP", `2xx on http:// · ${fmt(S.http_redirect || 0)} redirect`, on("cleartext", "1"))}
        ${tile(`data-wx="header" data-val="content-security-policy"`, "shield-slash", "text-warn", csp ? csp.n : 0, "Missing CSP", "Content-Security-Policy", on("header", "content-security-policy"))}
        ${tile(`data-wx="grade" data-val="F"`, "warning-octagon", "text-crit", gradeF, "TLS grade F", "expired, self-signed or broken TLS", on("grade", "F"))}
      </div>`;
    const classes = Object.entries(S.status_classes || {}).sort((a, b) => a[0].localeCompare(b[0]));
    const statusHtml = classes.length ? `<div class="flex h-3 w-full rounded-full overflow-hidden bg-surface2 gap-px mb-3">${classes.map(([k, n]) => `<span class="${STATUS_TONE[k] || "bg-borderStrong"}" style="width:${pct(n, tot)}%" title="${esc(STATUS_LABEL[k] || k)}: ${fmt(n)}"></span>`).join("")}</div>
        <div class="space-y-0.5">${classes.map(([k, n]) => barRow(`data-wx="status" data-val="${esc(k)}"`, esc(STATUS_LABEL[k] || k), n, tot, STATUS_TONE[k] || "bg-borderStrong", on("status", k), `${pct(n, tot)}%`)).join("")}</div>
        <div class="flex flex-wrap gap-1.5 mt-3">${(S.status_codes || []).slice(0, 10).map((c) => `<button type="button" data-wx="status" data-val="${esc(c.status)}" aria-pressed="${on("status", c.status)}" class="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11.5px] tnum ${on("status", c.status) ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface2 text-fg2 hover:border-borderStrong"}">${esc(c.status == null ? "—" : c.status)} <span class="text-muted">${fmt(c.n)}</span></button>`).join("")}</div>`
      : `<div class="text-[12.5px] text-muted">No status codes yet.</div>`;
    const hdrHtml = hdrs.length ? `<div class="space-y-0.5">${hdrs.map((h) => barRow(`data-wx="header" data-val="${esc(h.key)}"`, esc(h.header), h.n, tot, "bg-warn", on("header", h.key), `${pct(h.n, tot)}%`)).join("")}</div>
        <div class="text-[11.5px] text-muted mt-2 leading-snug">Checked on answers 200–399; Strict-Transport-Security only on HTTPS.</div>`
      : `<div class="text-[12.5px] text-muted">No missing security headers recorded.</div>`;
    const gTone = { A: "bg-good", B: "bg-info", C: "bg-warn", D: "bg-serious", E: "bg-serious", F: "bg-crit" };
    const grades = S.tls_grades || [], gTot = grades.reduce((a, g) => a + g.n, 0) + (S.https_ungraded || 0);
    const gradeHtml = gTot ? `<div class="space-y-0.5">${grades.map((g) => barRow(`data-wx="grade" data-val="${esc(g.grade)}"`, `Grade <b class="text-fg">${esc(g.grade)}</b>`, g.n, gTot, gTone[g.grade] || "bg-borderStrong", on("grade", g.grade), `${pct(g.n, gTot)}%`)).join("")}
        ${S.https_ungraded ? barRow(`data-wx="grade" data-val="none"`, "HTTPS without a grade", S.https_ungraded, gTot, "bg-borderStrong", on("grade", "none")) : ""}</div>`
      : `<div class="text-[12.5px] text-muted">No HTTPS services yet.</div>`;
    const titles = S.top_titles || [];
    const tMax = Math.max(1, ...titles.map((t) => t.n));
    const titleHtml = titles.length ? `<div class="space-y-0.5">${titles.slice(0, 6).map((t) => barRow(`data-wx="title" data-val="${esc(t.title)}"`, `${esc(t.title)}${t.panel ? ` <span class="ml-1 inline-flex rounded px-1.5 py-px text-[10.5px] font-semibold bg-crit/10 text-crit align-middle">PANEL</span>` : ""}`, t.n, tMax, t.panel ? "bg-crit" : "bg-accent", on("title", t.title), `· ${plural(t.hosts, "host")}`)).join("")}</div>`
      : `<div class="text-[12.5px] text-muted">No page titles yet.</div>`;
    const techs = S.top_tech || [];
    const teMax = Math.max(1, ...techs.map((t) => t.n));
    const techHtml = techs.length ? `<div class="space-y-0.5">${techs.slice(0, 6).map((t) => barRow(`data-wx="tech" data-val="${esc(t.name)}"`, esc(t.name), t.n, teMax, "bg-info", on("tech", t.name))).join("")}</div>
        <a href="#technologies" class="inline-block mt-2 text-[12px] text-accent font-medium hover:underline">All technologies ›</a>`
      : `<div class="text-[12.5px] text-muted">No technologies fingerprinted yet.</div>`;
    const srv = S.top_servers || [];
    const sMax = Math.max(1, ...srv.map((t) => t.n));
    const srvHtml = srv.length ? `<div class="space-y-0.5">${srv.slice(0, 6).map((t) => barRow(`data-wx="server" data-val="${esc(t.name)}"`, esc(t.name), t.n, sMax, "bg-accent", on("server", t.name))).join("")}</div>`
      : `<div class="text-[12.5px] text-muted">No Server headers recorded.</div>`;
    v.innerHTML = `<div class="space-y-3 anim">
      ${tiles}
      ${empty ? `<div class="card p-10 text-center text-[13px] text-muted">No web services yet. Every HTTP(S) port a full scan reaches is fingerprinted (status, title, headers, technologies, TLS grade). <a href="#dashboard" class="text-accent font-medium hover:underline">Run a scan</a></div>` : `
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
        ${panel("Status codes", plural(tot, "web service"), statusHtml)}
        ${panel("Missing security headers", "per header", hdrHtml)}
        ${panel("TLS grade", plural(S.https || 0, "HTTPS service"), gradeHtml)}
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
        ${panel("Top page titles", "PANEL = login or admin page", titleHtml)}
        ${panel("Top technologies", "version ignored", techHtml)}
        ${panel("Web servers", "Server header", srvHtml)}
      </div>`}
      <section class="card overflow-hidden" id="wx-list"></section></div>`;
    const listEl = $("#wx-list", v);
    listEl.className = "";   // the table card (tables.js) brings its own frame
    const syncHash = () => setHash("webexposure", F, (wxFetch.filters && wxFetch.filters.params) ? wxFetch.filters.params() : {});
    // the inventory table design (tables.js): the panels above and the pills / + Filter / column funnels drive the
    // same filters (F), and every list row opens the service's side panel
    const WX_HEADS = ["Service", "Status", "Title", "Server", "Technologies", "TLS", "Missing Headers", "Last Seen"];
    const MULTI = { status: true, grade: true };
    const FIELDS = [["status", "Status", "list-numbers"], ["header", "Missing header", "shield-slash"], ["grade", "TLS grade", "lock-simple"], ["tech", "Technology", "stack"],
      ["server", "Server", "hard-drives"], ["title", "Page title", "text-aa"], ["scheme", "Scheme", "globe"], ["panel", "Login / admin panels", "sign-in"], ["cleartext", "Cleartext HTTP", "lock-open"]];
    const valuesOf = (k) => ({
      status: [...Object.entries(S.status_classes || {}).map(([c, n]) => ({ value: c, label: STATUS_LABEL[c] || c, n })), ...(S.status_codes || []).map((c) => ({ value: String(c.status), label: String(c.status), n: c.n }))],
      header: hdrs.map((h) => ({ value: h.key, label: h.header, n: h.n })),
      grade: [...(S.tls_grades || []).map((g) => ({ value: g.grade, label: `Grade ${g.grade}`, n: g.n })), ...(S.https_ungraded ? [{ value: "none", label: "HTTPS without a grade", n: S.https_ungraded }] : [])],
      tech: (S.top_tech || []).map((t) => ({ value: t.name, n: t.n })), server: (S.top_servers || []).map((t) => ({ value: t.name, n: t.n })),
      title: (S.top_titles || []).map((t) => ({ value: t.title, n: t.n })), scheme: [{ value: "https", label: "HTTPS", n: S.https || 0 }, { value: "http", label: "HTTP", n: Math.max(0, tot - (S.https || 0)) }],
      panel: [{ value: "1", label: "Login / admin panels", n: S.panels || 0 }], cleartext: [{ value: "1", label: "Cleartext HTTP (2xx on http://)", n: S.http_cleartext || 0 }],
    })[k] || [];
    const wxFetch = async (st) => {
      const q = new URLSearchParams({ page: st.page, size: st.size });
      F.q = st.q || "";
      WEB_KEYS.forEach((k) => { if (F[k]) q.set(k, F[k]); });
      if (wxFetch.filters && wxFetch.filters.params) Object.entries(wxFetch.filters.params()).forEach(([k, x]) => q.set(k, x));   // column funnels
      const d = await api(`/web/exposure?${q}`);
      d.total_all = tot;
      return d;
    };
    wxFetch.route = "webexposure";
    wxFetch.searchPh = "Search address, title, server…";
    wxFetch.colParams = { "Status": "status", "Server": "server", "Technologies": "tech", "TLS": "grade", "Missing Headers": "header", "Title": "title" };
    wxFetch.filters = {
      fields: () => FIELDS.map(([k, l, i]) => ({ key: k, label: l, icon: i, on: !!F[k] })),
      field: (k) => { const f = FIELDS.find((x) => x[0] === k); return { label: f ? f[1] : k, single: !MULTI[k] }; },
      values: valuesOf,
      get: (k) => (F[k] ? String(F[k]).split("|") : []),
      isNot: () => false,
      set: (k, vals) => { F[k] = (vals || []).join("|"); apply(); },
      chips: () => WEB_KEYS.filter((k) => F[k] && k !== "q").map((k) => ({ key: k, k: (FIELDS.find((x) => x[0] === k) || [k, k])[1], v: webFilterLabel(k, F[k]).replace(/^(Status|Missing|TLS grade|Technology:|Server:|Title) ?/, "") || F[k], clear: () => { F[k] = ""; apply(); } })),
      clearAll: () => { WEB_KEYS.forEach((k) => { F[k] = ""; }); apply(); },
      qs: () => new URLSearchParams(Object.entries(F).filter(([, x]) => x)).toString(),
      apply: (qs) => { const o = Object.fromEntries(new URLSearchParams(qs || "")); WEB_KEYS.forEach((k) => { F[k] = o[k] || ""; }); apply(); },
    };
    // every column funnel lists that column's values from the server (ui_filters: cf_<col> / cq_<col>)
    const WX_COLS = { "Service": "service", "Status": "status", "Title": "title", "Server": "server", "Technologies": "tech", "TLS": "grade", "Missing Headers": "header", "Last Seen": "last_seen" };
    wxFetch.filters = AQ.columnFilters(wxFetch.filters, { path: "/web/exposure", heads: WX_COLS, apply: () => apply(),
      base: () => Object.fromEntries(WEB_KEYS.filter((k) => F[k]).map((k) => [k, F[k]])) });
    wxFetch.colKeys = Object.fromEntries(Object.entries(WX_COLS).map(([h, c]) => [h, "col:" + c]));
    wxFetch.views = [["All web services", ""], ["Login / admin panels", "panel=1"], ["Cleartext HTTP", "cleartext=1"], ["Missing CSP", "header=content-security-policy"], ["TLS grade F", "grade=F"], ["Server errors (5xx)", "status=5xx"]];
    const wxRow = (r) => { const sk = qreg("service", `${r.ip}:${r.port}/tcp`, { ip: r.ip, port: r.port, proto: "tcp" });
      return `<tr>
        <td><a href="#" data-qkind="service" data-qrow="${esc(sk)}" class="text-accent hover:underline font-medium tnum">${esc(r.ip)}<span class="text-muted font-normal">:${esc(r.port)}</span></a><span class="ml-1.5 text-[11px] uppercase text-muted">${esc(r.scheme || "")}</span>${r.hostname ? `<span class="ml-1.5 text-[11.5px] text-muted">${esc(r.hostname)}</span>` : ""}</td>
        <td><span class="tnum font-medium ${r.status >= 500 ? "text-crit" : r.status >= 400 ? "text-warn" : r.status >= 300 ? "text-info" : "text-good"}">${esc(r.status == null ? "—" : r.status)}</span></td>
        <td><span class="inline-flex items-center gap-1.5 max-w-[300px]"><span class="truncate text-fg2" title="${esc(r.title || "")}">${esc(r.title || "—")}</span>${r.panel ? `<span class="inline-flex rounded px-1.5 py-px text-[10.5px] font-semibold bg-crit/10 text-crit">PANEL</span>` : ""}</span></td>
        <td>${r.server ? techChip(r.server) : `<span class="text-muted">—</span>`}</td>
        <td><span class="inline-flex gap-1 max-w-[260px] overflow-hidden">${(r.tech || []).slice(0, 3).map((t) => techChip(String(t))).join("") || `<span class="text-muted">—</span>`}${(r.tech || []).length > 3 ? `<span class="text-[11.5px] text-accent font-medium">+${r.tech.length - 3} more</span>` : ""}</span></td>
        <td>${r.tls_grade ? gradePill(String(r.tls_grade).toUpperCase()) : `<span class="text-muted">—</span>`}</td>
        <td><span class="inline-flex gap-1 max-w-[280px] overflow-hidden">${(r.missing_headers || []).slice(0, 3).map((h) => `<span class="inline-flex rounded px-1.5 py-px text-[11px] bg-warn/10 text-warn">${esc(String(h).toLowerCase().replace("strict-transport-security", "HSTS").replace("content-security-policy", "CSP").replace("x-frame-options", "X-Frame-Options").replace("x-content-type-options", "X-Content-Type").replace("referrer-policy", "Referrer").replace("permissions-policy", "Permissions"))}</span>`).join("") || `<span class="text-muted">—</span>`}${(r.missing_headers || []).length > 3 ? `<span class="text-[11.5px] text-muted">+${r.missing_headers.length - 3}</span>` : ""}</span></td>
        <td class="text-fg2 tnum">${dform(r.last_seen)}</td>
        <td class="relative"><button data-qm-open class="aq-ico" style="width:28px;height:28px" aria-label="Actions">${ph("dots-three-vertical", "text-[16px]")}</button>${wfMenu("NETWORKSERVICE", r.ip)}</td></tr>`; };
    const loadList = async () => {
      if (wxFetch.reload && listEl.querySelector(".aqt")) return wxFetch.reload();
      state.qwebx = Object.assign(state.qwebx || {}, { q: F.q || "", page: 1 });
      await qpage(listEl, "qwebx", "All web services", "WEBSERVICE", WX_HEADS, "Service", wxFetch, wxRow, "No web service matches these filters.");
    };
    // a filter change repaints the panels' selection and reloads the list only (the summary does not change)
    const apply = () => { if (state.qwebx) state.qwebx.page = 1; syncHash(); paintSel(); loadList(); };
    const paintSel = () => {
      v.querySelectorAll("[data-wx]").forEach((b) => {
        const sel = on(b.dataset.wx, b.dataset.val);
        b.setAttribute("aria-pressed", sel);
        if (b.classList.contains("cw-tile")) { b.classList.toggle("ring-2", sel); b.classList.toggle("ring-accent/40", sel); b.classList.toggle("border-accent/50", sel); }
        else if (b.classList.contains("cw-bar")) { b.classList.toggle("bg-accent/10", sel); b.classList.toggle("hover:bg-surface2", !sel); }
        else { b.classList.toggle("border-accent/50", sel); b.classList.toggle("bg-accent/10", sel); b.classList.toggle("text-accent", sel); b.classList.toggle("border-border", !sel); b.classList.toggle("bg-surface2", !sel); }
      });
      const all = v.querySelector("[data-wxclear]"); if (all) { const none = !WEB_KEYS.some((k) => F[k]); all.classList.toggle("ring-2", none); all.classList.toggle("ring-accent/40", none); all.classList.toggle("border-accent/50", none); }
    };
    v.querySelectorAll("[data-wx]").forEach((b) => b.onclick = () => { const k = b.dataset.wx, val = b.dataset.val; F[k] = on(k, val) ? "" : val; apply(); if (k !== "q") listEl.scrollIntoView({ behavior: "smooth", block: "start" }); });
    // the summary panels and the table share F: keep the panels' pressed state in step with the pills
    wxFetch.afterRender = () => { paintSel(); syncHash(); };
    const clearAll = v.querySelector("[data-wxclear]"); if (clearAll) clearAll.onclick = () => { WEB_KEYS.forEach((k) => { F[k] = ""; }); apply(); };
    await loadList();
  }

  /* ------------------------------------------------------------------ register */
  VIEWS.certificates = certificatesView;
  VIEWS.webexposure = webExposureView;
  if (!NAV.some((n) => n[0] === "webexposure")) {
    const at = NAV.findIndex((n) => n[0] === "certificates");
    NAV.splice(at < 0 ? NAV.length : at + 1, 0,
      ["webexposure", "Web exposure", "Inventory", "browsers", "Web services at a glance — status codes, missing security headers, TLS grades, technologies and exposed login or admin pages."]);
  }
  // app.js may already have painted one of these routes with the old view (or "Page not found"): paint it again
  try { if (["certificates", "webexposure"].includes(state.route) && document.getElementById("view")) render(); } catch (e) { /* first paint only */ }
})();
