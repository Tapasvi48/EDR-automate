# patch-dg — three fidelity upgrades for `easm/static/app.js`

Ready-to-apply patch specification. Source of truth for intent: [`rapid7-ui-spec.md`](rapid7-ui-spec.md)
§8 (Dashboards), §6.2 / §6.3 (IP slide-over), §12 (Relationship graph), Design tokens.

**Nothing in this document edits `server.py`, and only one file is touched by the patches
themselves: `easm/static/app.js`.** Every CSS change that is *not* expressible inline is
collected in §5 as an optional `index.html` additions list — the patches work without it.

---

## 0 · How to apply

* Each block is an **exact string replacement**: the *Anchor* is copied verbatim from
  `easm/static/app.js` (2,183-line revision, no trailing whitespace in any anchor range).
  Line numbers are printed as a hint only — match on the text, not on the number.
* Anchors are unique in the file (verified by count: each anchor string occurs exactly once).
* Apply blocks **inside a section in document order**; sections are independent of each other.
  Exception: `D5`/`D7`/`D9` depend on helpers introduced by `D1`, and `S7` depends on the
  `.asd-tab` class introduced by `S2`.
* Only existing helpers are referenced: `api esc fmt ph el $ rel dshort dform chart toast state
  render` plus locals already in scope at the anchor (`S V R A upd PERI PIE d h intel mode ip
  cv listEl nbrs ports zoom cx cy $`). No new imports, no new endpoints.
* Sanity gate after applying: `node --check easm/static/app.js` (every replacement below parses).

### Block inventory

| # | Region (app.js) | What it fixes |
|---|---|---|
| D0 | 1539–1541 | drop duplicated shell subtitle |
| D1 | 1542–1549 | pie palette, 20px/600 group headings, KPI tile anatomy, card header + ghost toolbar, inline `%`-label plugin |
| D2 | 1550–1553 | trend axes: 2-day `Apr 20` date steps |
| D3 | 1554–1560 | 26px page title + ⌄, verbatim intro line 2, hairline |
| D4 | 1570–1577 | Critical-CVEs card: 16px/600 title, 13px centered header/cells |
| D5 | 1578–1582 | `Services with CISA KEV` → lighter blue `#3D7CC4` |
| D6 | 1586–1591 | Server Types card: title + left name / right count |
| D7 | 1592–1601 | Risky group: pie toolbar, dot legend, `System execution / Updated at 09:08 am` |
| D8 | 1603–1605 | per-chart tick cadence (2 / 14 / 7 days) |
| D9 | 1611–1616 | on-percentage pie labels + toolbar wiring, removes DOM-walk legend hack |
| S1 | 660–665 | slide-over frame: 38vw, scrim `rgba(23,24,28,.35)`, 20px/600 title |
| S2 | 673–677 | ✕, full-width rounded search, Rapid7 underline tabs (dark, not blue) + clipped connector tabs |
| S3 | 691–693 | field rows: 13px `#6B7280` label + ⓘ, 15px `#17181C` value + ⧉ |
| S4 | 701–708 | `+ Tag` pill `#EEF0F3` r14, field list colours |
| S5 | 709–713 | collapsible sections with ▶ caret, `Correlation information` 16px/600 |
| S6 | 735–737 | wire ▶/▾ caret swap |
| S7 | 741–746 | tab paint: ink underline `#17181C`, inactive `#6B7280` |
| G1 | 1760–1762 | full-bleed white canvas + dot texture |
| G2 | 1778–1789 | node palette `#F04E23`, white glyph, `*` badge, selected IP ring `#FBE3DD` + serif `IP`, 13px labels |
| G3 | 1791–1801 | edges `#C9CDD4`, radial halo, `Types` / `Hidden nodes` pills (r16), bottom-left 36px toolbar (r10) |
| G4 | 1752–1757 | legend strip recoloured to the graph palette |

* **Status: mechanically verified.** The 21 blocks below were applied in memory to the current
  `app.js`: every anchor matched exactly once, and the patched file passes a full syntax parse. No
  source file in the repo was modified to produce this document.

Blocks: **21**.

---

## 1 · Dashboards — `VIEWS.dashboards` (spec §8)

### D0 · stop the shell subtitle duplicating the in-view header

**Anchor** (`app.js:1539–1541`)

```js
  async dashboards(v) {
    const d = await api("/dashboards");
    const S = d.summary, V = d.vuln, R = d.risky, A = d.applications;
```

**Replacement**

```js
  async dashboards(v) {
    const d = await api("/dashboards");
    const S = d.summary, V = d.vuln, R = d.risky, A = d.applications;
    $("#page-sub").textContent = "";   // §8: the view owns the 26px title + the two intro lines
```

**Rationale** — §8 puts the 26px title and both intro sentences inside the dashboard body; the shell's
`#page-sub` (NAV subtitle) otherwise repeats the same words above it.

### D1 · group headings, KPI tile anatomy, card header + ghost toolbar, `%`-on-slice plugin

**Anchor** (`app.js:1542–1549`)

```js
    const PERI = "#5a67d8";
    const PIE = [PERI, "#e8843c", "#37b6a0", "#c0504d", "#5b9bd5", "#a5b1c2", "#8064a2", "#4bacc6"];
    const sec = (t) => `<div class="flex items-center gap-2.5 mt-8 mb-3"><h2 class="text-[15px] font-semibold">${t}</h2><span class="flex-1 h-px bg-border"></span></div>`;
    const bigTile = (cls, label, value, href) => `<a href="${href || "#"}" class="tile ${cls} min-h-[188px] p-5 block hover:shadow-md transition-shadow">
      <div class="t-lbl font-medium text-[14px]" style="opacity:1">${label}</div>
      <div class="t-num mt-auto" style="font-size:46px">${fmt(value)}</div></a>`;
    const dcard = (title, id, h, foot) => `<div class="card p-5 flex flex-col"><div class="text-[14px] font-medium mb-3">${title}</div>
      <div class="relative flex-1" style="min-height:${h}px"><canvas id="${id}"></canvas></div>${foot || ""}</div>`;
```

**Replacement**

```js
    const PERI = "#5a67d8";
    const PIE = [PERI, "#f28e4e", "#4fb3a9", "#e05252", "#57a6e8", "#7bc96f", "#b8bcc4", "#8a94a6"];
    /* §8: group heading = 20px/600 ink + hairline rule */
    const sec = (t) => `<div class="flex items-center gap-3 mt-9 mb-4"><h2 class="text-[20px] font-semibold tracking-tight text-[#17181c]">${t}</h2><span class="flex-1 h-px bg-[#e4e6eb]"></span></div>`;
    /* §8 tile anatomy: label ~15px top-LEFT, value ~44px bold CENTERED.
       Inline styles are required — `.tile .t-lbl { font-size:13px }` (index.html:106) outranks a
       Tailwind single-class utility, so `text-[15px]` on the same element is silently ignored. */
    const bigTile = (cls, label, value, href) => `<a href="${href || "#"}" class="tile ${cls} min-h-[190px] p-5 block hover:shadow-md transition-shadow">
      <div class="t-lbl font-medium" style="font-size:15px;line-height:1.3;opacity:1">${label}</div>
      <div class="t-num mt-auto text-center" style="font-size:44px">${fmt(value)}</div></a>`;
    /* §8 widget card: title ~16px/600 top-left, optional ghost toolbar top-right */
    const dcard = (title, id, h, foot, tools) => `<div class="card p-5 flex flex-col">
      <div class="flex items-start justify-between gap-3 mb-3"><div class="text-[16px] font-semibold leading-tight text-[#17181c]">${title}</div>${tools || ""}</div>
      <div class="relative flex-1" style="min-height:${h}px"><canvas id="${id}"></canvas></div>${foot || ""}</div>`;
    const ghost = (icon, key, title) => `<button data-dtool="${key}" class="size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" title="${title}" aria-label="${title}">${ph(icon, "text-[15px]")}</button>`;
    const pieTools = `<div class="flex items-center gap-0.5 shrink-0">${ghost("arrows-out", "expand", "Expand")}${ghost("camera", "snapshot", "Snapshot")}${ghost("arrows-clockwise", "refresh", "Refresh")}${ghost("fullscreen", "full", "Fullscreen")}</div>`;
    /* relative luminance, so slice labels pick ink or white automatically */
    const lum = (col) => { const m = /^#?([\da-f]{2})([\da-f]{2})([\da-f]{2})$/i.exec(String(col || "")); if (!m) return 0.5; const f = (x) => { const c = parseInt(x, 16) / 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); }; return 0.2126 * f(m[1]) + 0.7152 * f(m[2]) + 0.0722 * f(m[3]); };
    /* §8: pies carry "xx.x %" on-percentage labels. chartjs-plugin-datalabels is not loaded
       (index.html only ships Chart.js core), so draw them with a tiny inline plugin, opt-in via
       options.plugins.piePct so no other chart in the app is affected. */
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
```

**Rationale** — §8 fixes heading scale (20/600), the tile anatomy (15px label top-left, 44px centred
value), 16px/600 card titles with a 4-icon ghost toolbar, the Rapid7 pie palette, and on-slice `%`
labels, which the CDN build cannot get from the datalabels plugin.

### D2 · trend axes with 2-day `Apr 20` steps

**Anchor** (`app.js:1550–1553`)

```js
    const kfmt = (x) => Math.abs(x) >= 1000 ? (x / 1000) + "k" : x;
    const lineCfg = { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 14 } }, y: { beginAtZero: true, border: { display: false }, ticks: { callback: (x) => kfmt(x) } } } };
    const dotLine = (id, t) => chart(id, "line", { labels: t.labels, datasets: [{ data: t.values, borderColor: PERI, backgroundColor: PERI, pointRadius: 3, pointBackgroundColor: PERI, borderWidth: 1.6, tension: 0 }] }, lineCfg);
```

**Replacement**

```js
    const kfmt = (x) => Math.abs(x) >= 1000 ? (x / 1000) + "k" : x;
    const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    /* _daily_series (server.py:910) returns "M/D"; §8 wants "Apr 20, Apr 22 …" */
    const tickDay = (lab) => { const p = String(lab || "").split("/"); return p.length === 2 && +p[0] >= 1 && +p[0] <= 12 ? `${MON[+p[0] - 1]} ${+p[1]}` : String(lab); };
    const lineCfg = (step) => ({ responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, border: { display: false }, ticks: { autoSkip: false, maxRotation: 0, color: "#6b7280", font: { size: 11, family: "Inter" }, callback: (v, i) => (i % (step || 2) === 0 ? tickDay(v) : "") } },
        y: { beginAtZero: true, border: { display: false }, grid: { color: "#edeef2" }, ticks: { color: "#6b7280", font: { size: 11, family: "Inter" }, callback: (x) => kfmt(x) } } } });
    const dotLine = (id, t, step) => chart(id, "line", { labels: t.labels, datasets: [{ data: t.values, borderColor: PERI, backgroundColor: PERI, pointRadius: 3, pointBackgroundColor: PERI, borderWidth: 1.6, tension: 0 }] }, lineCfg(step));
```

**Rationale** — every point must stay plotted (a flat 30-day cumulative line) while only every N-th
label is painted, which needs `autoSkip:false` + an index-modulo tick callback rather than
`maxTicksLimit`.

### D3 · 26px page title with ⌄ switcher and the verbatim second intro line

**Anchor** (`app.js:1554–1560`)

```js
    const upd = new Date(d.generated_at);
    v.innerHTML = `<div class="anim">
      <div class="flex items-center gap-2">
        <h2 class="text-[19px] font-semibold tracking-tight">External Attack Surface Insights</h2>
        <button class="btn btn-ghost size-8 grid place-items-center text-muted" title="Dashboard picker">${ph("caret-down", "text-[14px]")}</button></div>
      <p class="text-[13px] text-fg2 mt-2">This dashboard is driven from data in the surface command external attack surface management tool.</p>
      <p class="text-[13px] text-fg2 mt-1">To analyze your organizations footprint - go to Playbooks, Attack Surface, External Assets and add some seeds of your public domains, ASNs and any public IP ranges.</p>
```

**Replacement**

```js
    const upd = new Date(d.generated_at);
    v.innerHTML = `<div class="anim">
      <div class="flex items-center gap-1.5">
        <h2 class="text-[26px] font-semibold leading-[1.2] tracking-[-0.02em] text-[#17181c]">External Attack Surface Insights</h2>
        <button id="ds-pick" class="size-8 grid place-items-center rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" title="Dashboard picker" aria-label="Dashboard picker">${ph("caret-down", "text-[16px]")}</button></div>
      <p class="text-[14px] mt-2.5 max-w-[112ch]" style="color:#6b7280">This dashboard is driven from data in the surface command external attack surface management tool.</p>
      <p class="text-[14px] mt-1 max-w-[112ch]" style="color:#6b7280">To analyze your organizations footprint - go to Command Platform, Attack Surface, External Assets and add some seeds of your public domains, ASNs and any public IP ranges.</p>
      <div class="h-px mt-5" style="background:#e4e6eb"></div>
```

**Rationale** — §8 fixes the header at 26px/600 with a `⌄` dashboard switcher, both intro sentences at
~14px grey, and a hairline before the first group; the second sentence must read exactly as spec'd
("go to **Command Platform**, Attack Surface, External Assets …"), not the current "Playbooks" wording.

### D4 · Critical-CVEs card: 16px/600 title, 13px grey centred header and cells

**Anchor** (`app.js:1570–1577`)

```js
        <div class="card p-5"><div class="text-[14px] font-medium mb-3">Services with Critical CVEs</div>
          <table class="text-[12.5px] w-full"><thead><tr class="text-muted border-b border-border">
            <th class="text-left py-2 font-medium">Name (r)</th><th class="text-left py-2 font-medium">Id (v)</th><th class="text-right py-2 pr-1 font-medium">Maximum CVSS Score</th></tr></thead>
            <tbody>${(V.critical_services || []).slice(0, 9).map((s) => `<tr class="border-b border-border/50 last:border-0">
              <td class="py-2"><a href="#" data-host="${esc(s.name.split("-")[0])}" class="font-mono text-fg2 hover:text-accent">${esc(s.name)}</a></td>
              <td class="py-2 font-mono text-muted">${esc(s.id)}</td><td class="py-2 text-right pr-1 tnum font-medium">${s.cvss}</td></tr>`).join("")
              || `<tr><td colspan="3" class="py-6 text-center text-muted">No critical CVEs on exposed services.</td></tr>`}</tbody></table></div>
```

**Replacement**

```js
        <div class="card p-5"><div class="text-[16px] font-semibold mb-3 text-[#17181c]">Services with Critical CVEs</div>
          <table class="w-full"><thead><tr style="border-bottom:1px solid #e4e6eb">
            <th class="py-2 font-medium text-center" style="font-size:13px;color:#6b7280">Name (r)</th><th class="py-2 font-medium text-center" style="font-size:13px;color:#6b7280">Id (v)</th><th class="py-2 font-medium text-center pr-1" style="font-size:13px;color:#6b7280">Maximum CVSS Score</th></tr></thead>
            <tbody>${(V.critical_services || []).slice(0, 9).map((s) => `<tr style="border-bottom:1px solid #edeff2">
              <td class="py-2 text-center"><a href="#" data-host="${esc(s.name.split("-")[0])}" class="font-mono hover:text-accent" style="font-size:13px;color:#3b4cc0">${esc(s.name)}</a></td>
              <td class="py-2 text-center font-mono" style="font-size:13px;color:#3c4048">${esc(s.id)}</td><td class="py-2 text-center pr-1 tnum font-medium" style="font-size:13px;color:#17181c">${s.cvss}</td></tr>`).join("")
              || `<tr><td colspan="3" class="py-6 text-center" style="font-size:13px;color:#6b7280">No critical CVEs on exposed services.</td></tr>`}</tbody></table></div>
```

**Rationale** — §8 group 2 table anatomy: 13px grey centred column headers, 13px centred cells on
`#EDEFF2` row hairlines, asset names as indigo links (`--r7-link`).

### D5 · lighter blue for the CISA-KEV tile

**Anchor** (`app.js:1578–1582`)

```js
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-r7blue", "Total CVEs on Network Services", V.total_cves, "#vulns")}
          ${bigTile("tile-r7blue", "Services with CISA KEV", V.kev, "#vulns")}</div>
        ${dcard("CVES on Services Trend", "ds-vul", 300)}
        ${bigTile("tile-r7blue", "Non 80 or 443 Vulnerabilities", V.non_std, "#vulns")}
```

**Replacement**

```js
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-r7blue", "Total CVEs on Network Services", V.total_cves, "#vulns")}
          ${bigTile("tile-r7blue tile-r7blue2", "Services with CISA KEV", V.kev, "#vulns")}</div>
        ${dcard("CVES on Services Trend", "ds-vul", 300)}
        ${bigTile("tile-r7blue", "Non 80 or 443 Vulnerabilities", V.non_std, "#vulns")}
```

**Rationale** — §8 keeps the lower KEV tile at the lighter blue `#3D7CC4`; carrying both classes means
the CSS addition (§5 item 1) wins when present and `#2F6DB5` is the fallback if it is not applied yet.

### D6 · Server Types card

**Anchor** (`app.js:1586–1591`)

```js
      <div class="grid lg:grid-cols-2 gap-4 mt-4">
        <div class="card p-5"><div class="text-[14px] font-medium mb-3">Server Types</div>
          <table class="text-[12.5px] w-full"><tbody>${(A.server_types || []).slice(0, 9).map((s) => `<tr class="border-b border-border/50 last:border-0">
            <td class="py-2 text-center text-fg2">${esc(s.name)}</td><td class="py-2 text-right tnum font-medium w-24">${fmt(s.n)}</td></tr>`).join("")
            || `<tr><td class="py-6 text-center text-muted">No HTTP server banners captured yet — run an active scan.</td></tr>`}</tbody></table></div>
        ${dcard("Hosting Providers", "ds-prov", 230)}</div>
```

**Replacement**

```js
      <div class="grid lg:grid-cols-2 gap-4 mt-4">
        <div class="card p-5"><div class="text-[16px] font-semibold mb-3 text-[#17181c]">Server Types</div>
          <table class="w-full"><tbody>${(A.server_types || []).slice(0, 9).map((s) => `<tr style="border-bottom:1px solid #edeff2">
            <td class="py-2" style="font-size:13px;color:#3c4048">${esc(s.name)}</td><td class="py-2 text-right tnum font-medium w-24" style="font-size:13px;color:#17181c">${fmt(s.n)}</td></tr>`).join("")
            || `<tr><td class="py-6 text-center" style="font-size:13px;color:#6b7280">No HTTP server banners captured yet — run an active scan.</td></tr>`}</tbody></table></div>
        ${dcard("Hosting Providers", "ds-prov", 230)}</div>
```

**Rationale** — §8 group 3 server-type table is two columns, name left / count right-aligned, 13px with
hairline rows, and card titles move to 16px/600.

### D7 · Risky-service group: pie toolbar, dot legend, corrected footer

**Anchor** (`app.js:1592–1601`)

```js
      ${sec("EASM Risky Service Insights")}
      <div class="grid xl:grid-cols-[230px_minmax(0,1fr)_230px_minmax(0,1fr)] gap-4 items-stretch">
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-salmon", "Total Risky Services", R.total, "#ports?risky=1")}
          ${bigTile("tile-r7dark", "Total non-SSH Risky Services", R.non_ssh, "#ports?risky=1")}</div>
        ${dcard("Risky Services by Port", "ds-ports", 260, `<div class="pt-3 mt-1 border-t border-border text-[11.5px] text-muted">System execution<br/>Updated at ${String(upd.getHours()).padStart(2, "0")}:${String(upd.getMinutes()).padStart(2, "0")} am</div>`)}
        <div class="grid grid-rows-2 gap-4">
          ${bigTile("tile-salmon", "Risky Database Services", R.database, "#ports")}
          ${bigTile("tile-r7dark", "RDP Services", R.rdp, "#ports")}</div>
        ${dcard("Risky Services Trend", "ds-rtrend", 300)}</div>
```

**Replacement**

```js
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
```

**Rationale** — §8 group 4 gives the `Risky Services by Port` card a 4-icon ghost toolbar
(expand / snapshot / refresh / fullscreen), a dot legend of port numbers directly under the pie, and a
12px grey `System execution` / `Updated at 09:08 am` footer with a real 12-hour clock instead of a
hard-coded "am".

### D8 · per-card tick cadence

**Anchor** (`app.js:1603–1605`)

```js
    dotLine("ds-sum", S.trend_network_services);
    dotLine("ds-vul", V.trend_cves);
    dotLine("ds-rtrend", R.trend);
```

**Replacement**

```js
    dotLine("ds-sum", S.trend_network_services, 2);    // §8 Group 1: Apr 20, Apr 22 …
    dotLine("ds-vul", V.trend_cves, 14);               // §8 Group 2: Mar 31, Apr 14, Apr 28, May 12
    dotLine("ds-rtrend", R.trend, 7);                  // §8 Group 4: Apr 21 … May …
```

**Rationale** — the three trend cards show different date cadences in the reference screens; the step is
now an argument of `dotLine` (D2) instead of a global `maxTicksLimit`.

### D9 · on-percentage pie labels + toolbar wiring, legend no longer bolted on via the DOM

**Anchor** (`app.js:1611–1616`)

```js
    chart("ds-prov", "pie", { labels: A.providers.map((p) => p.name), datasets: [{ data: A.providers.map((p) => p.n), backgroundColor: PIE, borderWidth: 0 }] },
      { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "top", labels: { boxWidth: 9, usePointStyle: true } } } });
    chart("ds-ports", "pie", { labels: R.by_port.map((p) => String(p.port)), datasets: [{ data: R.by_port.map((p) => p.n), backgroundColor: PIE, borderWidth: 0 }] },
      { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `port ${c.label} · ${fmt(c.parsed)} (${(c.parsed / Math.max(1, R.total) * 100).toFixed(1)} %)` } } } });
    const leg = $("#ds-ports")?.parentElement?.parentElement;
    if (leg && R.by_port.length) leg.insertAdjacentHTML("beforeend", `<div class="flex flex-wrap gap-x-4 gap-y-1.5 pt-3 text-[12px] text-fg2 tnum">${R.by_port.map((p, i) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full" style="background:${PIE[i % PIE.length]}"></span>${p.port}</span>`).join("")}</div>`);
```

**Replacement**

```js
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
      toast("Snapshot export is not connected in this build.");
    });
```

**Rationale** — turns on the `piePct` plugin for both pies (the `%` labels §8 draws inside the slices),
moves the port legend into the card markup (D7) so it can no longer land *after* the footer via a
`parentElement.parentElement` walk, and gives the new toolbar real behaviour where the product has any.

---

## 2 · IP slide-over — `asIpPanel` (spec §6.2 / §6.3)

There is **one** slide-over in this build: `asIpPanel` (app.js:660). `qpage`, the External Attack
Surface table and the graph all call it through `[data-qrow]` / `[data-asip]` handlers
(app.js:896, 1300, 1803) — there is no separate `openAsPanel`, so these five blocks cover every entry
point.

### S1 · panel frame: 38vw, spec scrim, 20px/600 title

**Anchor** (`app.js:660–665`)

```js
async function asIpPanel(ip) {
  const back = el(`<div class="fixed inset-0 z-[70] bg-black/35"></div>`);
  const panel = el(`<div class="fixed z-[75] top-0 right-0 bottom-0 w-[min(480px,100vw)] bg-white shadow-2xl flex flex-col">
    <div class="px-5 pt-5 border-b border-border shrink-0">
      <div class="flex items-start gap-1.5">
        <div id="asd-title" class="text-[15px] font-semibold truncate flex-1 pt-1.5">${esc(ip)}</div>
```

**Replacement**

```js
async function asIpPanel(ip) {
  const back = el(`<div class="fixed inset-0 z-[70]" style="background:rgba(23,24,28,.35)"></div>`);
  const panel = el(`<div class="fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-white" style="width:38vw;min-width:360px;max-width:100vw;box-shadow:4px 0 24px rgba(16,24,40,.12)">
    <div class="px-5 pt-4 shrink-0" style="border-bottom:1px solid #e4e6eb">
      <div class="flex items-start gap-1.5">
        <div id="asd-title" class="truncate flex-1 pt-1" style="font-size:20px;font-weight:600;line-height:1.25;letter-spacing:-0.015em;color:#17181c">${esc(ip)}</div>
```

**Rationale** — §6.2 defines the frame as a 38vw right panel over an `rgba(23,24,28,.35)` scrim with
`4px 0 24px rgba(16,24,40,.12)` shadow, a ~20px semibold title, and a hairline `#E4E6EB` header rule
(the old `bg-black/35` + `shadow-2xl` + 480px + 15px title matched none of it).

### S2 · ✕, full-width rounded search, Rapid7 underline tabs with clipped connector tabs

**Anchor** (`app.js:673–677`)

```js
        <button id="asd-x" class="btn btn-ghost size-9 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="asd-q" placeholder="Search" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong transition-colors"/></div>
      <div class="flex gap-6 mt-1 -mb-px">
        <button data-dtab="gen" class="h-11 px-1 text-[13px] border-b-2 border-accent text-fg font-medium inline-flex items-center gap-1.5">${ph("gear-six", "text-[14px]")}General</button>
        <button data-dtab="dns" class="h-11 px-1 text-[13px] border-b-2 border-transparent text-muted hover:text-fg inline-flex items-center gap-1.5"><span class="size-4 rounded-full grid place-items-center text-white text-[8.5px] font-bold" style="background:#e8710a">IP</span>DNS and Whois (RDAP)</button></div></div>
```

**Replacement**

```js
        <button id="asd-x" class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-[#f5f6f7]" style="color:#6b7280" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
      <div class="relative mt-2.5">${ph("magnifying-glass", "text-[16px] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="asd-q" placeholder="Search" class="h-10 w-full pl-9 pr-3 outline-none" style="background:#fff;border:1px solid #d6d9e0;border-radius:10px;font-size:14px;color:#17181c"/></div>
      <div class="flex items-end mt-1 -mb-px overflow-hidden whitespace-nowrap">
        <button data-dtab="gen" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid #17181c;color:#17181c;font-weight:600">${ph("target", "text-[15px]")}General</button>
        <button data-dtab="dns" class="asd-tab h-11 shrink-0 inline-flex items-center gap-2 bg-transparent" style="font-size:16px;padding:0 2px;margin-right:40px;border:0;border-bottom:2px solid transparent;color:#6b7280;font-weight:400"><span class="size-4 shrink-0 rounded-full grid place-items-center text-white" style="background:#f04e23;font-size:8.5px;font-weight:700">IP</span>DNS and Whois (RDA…)</button>
        <span class="h-11 shrink-0 inline-flex items-center gap-2" style="font-size:16px;padding:0 2px;margin-right:40px;border-bottom:2px solid transparent;color:#6b7280">${ph("stack", "text-[14px]")}Rapid7 Command Platform …</span>
        <span class="h-11 shrink-0 inline-flex items-center gap-2" style="font-size:16px;padding:0 2px;border-bottom:2px solid transparent;color:#6b7280">${ph("magnet", "text-[14px]")}VirusTotal …</span></div></div>
```

**Rationale** — §6.2/§Design tokens: tabs are 16px labels with a 40px column gap, the active tab is ink
`#17181C`/600 over a **2px dark** underline (not the blue `--r7-primary-blue` used by page tabs),
`General` carries the leading `◎` target glyph, the second tab is the truncated
`DNS and Whois (RDA…)` with a tiny orange `IP` disc, and the connector tabs are decoration clipped by
`overflow-hidden` at the right edge; the ✕ becomes a bare ghost icon button and the search field a
full-width rounded input with a left magnifier and `Search` placeholder.

### S3 · field rows: 13px grey label + ⓘ, 15px ink value + ⧉

**Anchor** (`app.js:691–693`)

```js
  const prop = (label, val) => `<div class="py-2.5 border-b border-border/50 last:border-0" data-prop="${esc(label.toLowerCase())}">
    <div class="text-[12px] text-muted flex items-center gap-1.5 mb-1">${label}${ph("info", "text-[12px]")}</div>
    <div class="text-[13.5px] text-fg inline-flex items-start gap-2">${ph("copy", "text-[13px] text-muted mt-1 shrink-0")}<span class="min-w-0 break-words">${val}</span></div></div>`;
```

**Replacement**

```js
  const prop = (label, val) => `<div class="py-2.5 last:border-0" style="border-bottom:1px solid #edeff2" data-prop="${esc(label.toLowerCase())}">
    <div class="flex items-center gap-1.5 mb-1" style="font-size:13px;color:#6b7280">${esc(label)}${ph("info", "text-[13px]")}</div>
    <div class="inline-flex items-start gap-2" style="font-size:15px;color:#17181c"><span class="shrink-0 mt-[3px]" style="color:#9aa1ab">${ph("copy", "text-[13px]")}</span><span class="min-w-0 break-words">${val}</span></div></div>`;
```

**Rationale** — §6.3 field anatomy (label ~13px `#6B7280` with an `ⓘ`, value ~15px `#17181C` preceded by
a small `⧉` glyph, ~18px vertical rhythm on soft hairlines); this also restyles the §6.5 DNS/RDAP field
list, which reuses `prop`.

### S4 · `+ Tag` pill and the General field list

**Anchor** (`app.js:701–708`)

```js
      b.innerHTML = `<button id="asd-tag" class="state-pill mb-3">${ph("plus", "text-[12px]")}Tag</button>
        ${prop("IP Address", `<span class="font-mono">${esc(h.ip)}</span>`)}
        ${prop("Description", esc(org))}
        ${prop("IP Version", h.ip.includes(":") ? "V6" : "V4")}
        ${prop("Network", h.netname ? linkVal(h.netname) : "—")}
        ${prop("Public?", "True")}
        ${prop("Cloud Provider", cp ? linkVal(cp) : "—")}
        ${prop("Cloud Account", `None <span class="text-muted italic text-[12px]">(reference currently not resolved)</span>`)}
```

**Replacement**

```js
      b.innerHTML = `<button id="asd-tag" class="mb-3 inline-flex items-center gap-1.5 hover:bg-[#e4e7ec]" style="background:#eef0f3;color:#17181c;border:0;border-radius:14px;padding:4px 12px;font-size:13px;font-weight:500">${ph("plus", "text-[13px]")}Tag</button>
        ${prop("IP Address", `<span class="font-mono">${esc(h.ip)}</span>`)}
        ${prop("Description", esc(org))}
        ${prop("IP Version", h.ip.includes(":") ? "V6" : "V4")}
        ${prop("Network", h.netname ? linkVal(h.netname) : "—")}
        ${prop("Public?", "True")}
        ${prop("Cloud Provider", cp ? linkVal(cp) : "—")}
        ${prop("Cloud Account", `None <span class="italic" style="font-size:13px;color:#6b7280">(reference currently not resolved)</span>`)}
```

**Rationale** — §6.3 opens with a `+ Tag` pill on `#EEF0F3` at ~14px radius / ~13px text (the shared
`.state-pill` is a blue outlined chip), and the unresolved-reference annotation is 13px grey italic.
Field order and values are untouched.

### S5 · collapsible `▶` sections and `Correlation information`

**Anchor** (`app.js:709–713`)

```js
        <details class="mt-3"><summary class="text-[13px] font-medium cursor-pointer py-1.5 select-none">Additional properties</summary><div class="pl-2">
          ${prop("Hostname", esc(h.hostname || "—"))}${prop("Operating system", esc(h.os_guess || "—"))}${prop("Open ports", fmt(h.open_ports))}${prop("Risk", riskPill(h.risk))}${prop("Owner", esc(h.identity_at || h.org || "—"))}</div></details>
        <details class="mt-1"><summary class="text-[13px] font-medium cursor-pointer py-1.5 select-none">System properties</summary><div class="pl-2">
          ${prop("First discovered", dform(h.first_seen))}${prop("Last discovered", dform(h.last_seen))}${prop("Last scan", String(h.last_scan_id ?? "—"))}</div></details>
        <div class="mt-4 text-[13px] font-medium py-1.5">Correlation information</div>
```

**Replacement**

```js
        <details class="asd-det mt-4"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>Additional properties</summary><div class="pl-1">
          ${prop("Hostname", esc(h.hostname || "—"))}${prop("Operating system", esc(h.os_guess || "—"))}${prop("Open ports", fmt(h.open_ports))}${prop("Risk", riskPill(h.risk))}${prop("Owner", esc(h.identity_at || h.org || "—"))}</div></details>
        <details class="asd-det mt-1"><summary class="inline-flex items-center gap-2 cursor-pointer py-1.5 select-none list-none" style="font-size:15px;font-weight:600;color:#17181c"><span class="ph ph-caret-right" data-caret style="font-size:12px;color:#6b7280"></span>System properties</summary><div class="pl-1">
          ${prop("First discovered", dform(h.first_seen))}${prop("Last discovered", dform(h.last_seen))}${prop("Last scan", String(h.last_scan_id ?? "—"))}</div></details>
        <div class="mt-5 py-1.5" style="font-size:16px;font-weight:600;color:#17181c">Correlation information</div>
```

**Rationale** — §6.3 renders the two sections as `▶` + bold ~15px labels and the closing section header
at ~16px semibold; `<summary list-none>` drops the platform triangle so the caret glyph is the only
indicator.

### S6 · wire the `▶` → `▾` caret swap

**Anchor** (`app.js:735–737`)

```js
    }
    b.querySelectorAll("[data-prop]").forEach(() => {});
  };
```

**Replacement**

```js
    }
    /* §6.3: the caret follows the open/closed state of each collapsible section */
    b.querySelectorAll("details").forEach((det) => det.addEventListener("toggle", () => {
      const c = det.querySelector("[data-caret]"); if (c) c.className = "ph " + (det.open ? "ph-caret-down" : "ph-caret-right");
    }));
  };
```

**Rationale** — the previous line was a no-op `forEach`; `draw()` re-creates the field list on every tab
switch, so the caret state has to be re-bound there rather than via a CSS `group-open:` gamble.

### S7 · tab painting must use the dark underline, not the accent

**Anchor** (`app.js:741–746`)

```js
  panel.querySelectorAll("[data-dtab]").forEach((btn) => btn.onclick = () => {
    mode = btn.dataset.dtab;
    panel.querySelectorAll("[data-dtab]").forEach((x) => { const on = x === btn; x.classList.toggle("border-accent", on); x.classList.toggle("text-fg", on); x.classList.toggle("font-medium", on); x.classList.toggle("border-transparent", !on); x.classList.toggle("text-muted", !on); });
    draw();
    if (mode === "dns" && !intel) { api("/intel/" + encodeURIComponent(ip)).then((r) => { intel = r; if (mode === "dns") draw(); }).catch(() => { intel = {}; if (mode === "dns") draw(); }); }
  });
```

**Replacement**

```js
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
```

**Rationale** — the old toggles coloured the underline with `border-accent` (`#2f6bed`) and `text-fg`,
which is exactly the blue-under-on-blue behaviour §6.2 forbids; inline style writes also avoid relying
on the Tailwind CDN generating arbitrary-value classes added at runtime. The clipped connector tabs are
`<span>`s, so they stay decoration.

---

## 3 · Relationship graph — `VIEWS.assetgraph` (spec §12)

Data fetch (`api("/hosts?size=100")`, `api("/ports?…")`), the IP rail, `drawList`, the zoom state
(`state.agZoom`) and every click handler stay exactly as they are — only the renderer's palette and
chrome change.

### G1 · full-bleed white canvas with a dot texture

**Anchor** (`app.js:1760–1762`)

```js
          <div class="p-3 border-b border-border">${ph("magnifying-glass", "text-[15px] text-muted absolute left-6 top-1/2 -translate-y-1/2")}<input id="ag-q" placeholder="Filter IPs" class="h-9 w-full rounded-xl border border-border bg-surface pl-9 pr-3 text-[13px] outline-none focus:border-borderStrong"/></div>
          <div id="ag-list" class="flex-1 overflow-y-auto divide-y divide-border/50"></div></div>
        <div class="relative overflow-hidden rounded-xl border border-border" style="height:min(72dvh,720px);background:#f1f2f4" id="ag-canvas"><div class="h-full grid place-items-center text-muted text-[13px]">No host selected.</div></div></div></div>`;
```

**Replacement**

```js
          <div class="p-3" style="border-bottom:1px solid #e4e6eb">${ph("magnifying-glass", "text-[15px] absolute left-6 top-1/2 -translate-y-1/2 pointer-events-none")}<input id="ag-q" placeholder="Filter IPs" class="h-9 w-full pl-9 pr-3 outline-none" style="border:1px solid #d6d9e0;border-radius:10px;font-size:13px;color:#17181c;background:#fff"/></div>
          <div id="ag-list" class="flex-1 overflow-y-auto divide-y divide-[#edeff2]"></div></div>
        <div class="relative overflow-hidden" id="ag-canvas" style="height:min(78dvh,760px);border:1px solid #e4e6eb;background-color:#fff;background-image:radial-gradient(#e4e6eb 1px,transparent 1px);background-size:18px 18px"><div class="h-full grid place-items-center" style="font-size:13px;color:#6b7280">No host selected.</div></div></div></div>`;
```

**Rationale** — §12 canvas is a full-bleed white field (no card radius, no grey wash) carrying a subtle
1px dot grid; the texture is a CSS `radial-gradient` so it costs nothing per frame and survives zoom
(the scaled layers are drawn above it).

### G2 · node palette and anatomy

**Anchor** (`app.js:1778–1789`)

```js
      const AMBER = "#efa63b";
      const cx = 50, cy = 46;
      const ring = `<span class="size-[68px] rounded-full grid place-items-center" style="background:#fdf3ec;border:8px solid #f5d7c3"><b class="font-mono text-[15px] tracking-tight text-[#1c1f24]">IP</b></span>`;
      const solid = (glyph, hidden) => `<span class="relative size-11 rounded-full grid place-items-center text-white shadow-sm" style="background:${AMBER}">${ph(glyph, "text-[19px]")}${hidden ? `<i class="absolute -top-1.5 -right-1 text-[13px] font-bold text-[#5c4a22] not-italic">*</i>` : ""}</span>`;
      const white = (glyph, hidden) => `<span class="relative size-11 rounded-full grid place-items-center bg-white border border-[#e2e7ef] text-[#e08a2e] shadow-sm">${ph(glyph, "text-[19px]")}${hidden ? `<i class="absolute -top-1.5 -right-1 text-[13px] font-bold text-[#5c4a22] not-italic">*</i>` : ""}</span>`;
      const node = (x, y, core, label, hot) => `<div class="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1.5" style="left:${x}%;top:${y}%">${hot ? `<button data-qrow="${esc(ip)}" class="focus:outline-none">${core}</button>` : core}<span class="text-[12px] text-[#3f4b5a] max-w-[150px] truncate">${esc(label)}</span></div>`;
      const nbrs = [];
      if (h.netname || h.org) nbrs.push({ pos: [30, 24], core: solid("share-network", true), label: h.netname || h.org });
      if (h.asn) nbrs.push({ pos: [70, 24], core: solid("broadcast", true), label: `${h.asn}${h.asn_holder ? " (" + h.asn_holder.split(" ")[0] + "…)" : ""}` });
      if (h.hostname) nbrs.push({ pos: [30, 72], core: white("monitor", true), label: h.hostname });
      const svcPos = [[56, 78], [74, 66], [82, 44]];
      ports.slice(0, 3).forEach((p, i) => nbrs.push({ pos: svcPos[i], core: white(p.service === "http" || p.service === "https" ? "globe" : "plugs-connected", false), label: `${p.service || p.port}/${p.proto}` }));
```

**Replacement**

```js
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
```

**Rationale** — §12 nodes are 44px solid `#F04E23` circles with a white glyph and a `*` badge where
neighbours are collapsed; the selected IP hub is a `#FBE3DD` ring around a small dark disc with a serif
`IP`; labels drop to 13px grey (bold ink for the selected node) and truncate with `…`. The `white()`
variant is folded into `solid()` per the "all neighbour nodes solid orange" rule, and the device glyph
becomes `laptop` to match the screenshot's node semantics.

### G3 · edges, halo, pill controls, zoom toolbar

**Anchor** (`app.js:1791–1801`)

```js
      cv.innerHTML = `<svg class="absolute inset-0 w-full h-full pointer-events-none" style="transform:scale(${zoom})">${nbrs.map((n) => `<line x1="${cx}%" y1="${cy}%" x2="${n.pos[0]}%" y2="${n.pos[1]}%" stroke="#ccd1d9" stroke-width="1"/>`).join("")}</svg>
        <div class="absolute inset-0" style="transform:scale(${zoom})">
          ${node(cx, cy, ring, h.hostname || ip + " External", true)}
          ${nbrs.map((n) => node(n.pos[0], n.pos[1], n.core, n.label, true)).join("")}</div>
        <div class="absolute left-4 top-4 flex items-center gap-2">
          <div class="relative"><button id="ag-types" class="btn btn-ghost h-8 px-3.5 text-[12.5px] rounded-full">Types</button>
            <div id="ag-types-pop" class="hidden absolute left-0 top-10 z-20 card p-3 text-[12px] w-[170px] space-y-1.5 bg-white">
              ${[["#f5d7c3", "IP Address"], [AMBER, "Network / ASN"], ["#fff", "Host & Service"]].map(([c, l]) => `<span class="flex items-center gap-2"><span class="size-3 rounded-full border border-[#dfe4ec]" style="background:${c}"></span>${l}</span>`).join("")}</div></div>
          <button id="ag-hidden" class="btn btn-ghost h-8 px-3.5 text-[12.5px] rounded-full">Hidden nodes</button></div>
        <div class="absolute left-4 bottom-4 card p-1 flex flex-col gap-1 bg-white">
          ${[["plus", "zoomin"], ["minus", "zoomout"], ["frames", "fit"], ["broom", "clean"]].map(([i, k]) => `<button data-agz="${k}" class="size-8 grid place-items-center rounded-lg hover:bg-surface2 text-fg2" title="${k}">${ph(i, "text-[15px]")}</button>`).join("")}</div>
```

**Replacement**

```js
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
```

**Rationale** — §12 chrome: 1px `#C9CDD4` edges, a faint grey radial halo behind the cluster centre,
two white hairline pill buttons at 16px radius (`Types`, `Hidden nodes`) top-left, and a white rounded
card bottom-left with 36px stacked buttons (`+ / − / ⛶ / re-layout`) separated by hairlines — replacing
the `.card p-1 gap-1` cluster of 32px tiles. The existing `data-agz` keys and `data-qrow` node click
are preserved so all interaction keeps working.

### G4 · legend strip recoloured to the graph palette

**Anchor** (`app.js:1752–1757`)

```js
    const TYPES = { ip: ["IP", "#2f6bed"], asn: ["ASN", "#8b5cf6"], net: ["Netblock", "#0f9d63"], host: ["Hostname", "#ea580c"], service: ["Service", "#77828f"] };
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex flex-wrap items-center gap-3 text-[12px] text-muted">
        <span class="text-[13px] text-fg2 font-medium">Asset relationships</span>
        ${Object.values(TYPES).map(([l, c]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full" style="background:${c}"></span>${l}</span>`).join("")}
        <span class="ml-auto">Select an IP to trace its network, owner and exposed services.</span></div>
```

**Replacement**

```js
    const TYPES = { ip: ["IP", "#17181c"], asn: ["ASN", "#f04e23"], net: ["Netblock", "#f04e23"], host: ["Hostname", "#f04e23"], service: ["Service", "#f04e23"] };
    v.innerHTML = `<div class="space-y-3 anim">
      <div class="flex flex-wrap items-center gap-3" style="font-size:12px;color:#6b7280">
        <span class="font-medium" style="font-size:13px;color:#17181c">Asset relationships</span>
        ${Object.values(TYPES).map(([l, c]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-full" style="background:${c}"></span>${l}</span>`).join("")}
        <span class="ml-auto">Select an IP to trace its network, owner and exposed services.</span></div>
```

**Rationale** — the rail legend is the only remaining place advertising the old blue/purple/green node
encoding; §12's canvas is orange-on-white, so the key has to say the same thing the canvas draws.

---

## 4 · Verification (run after applying all 21 blocks)

```sh
cd easm
node --check static/app.js                     # must be silent — every replacement parses in place
grep -c 'go to Command Platform, Attack Surface, External Assets' static/app.js   # 1  (§8 intro line 2 verbatim)
grep -c 'text-\[26px\] font-semibold leading-\[1.2\]' static/app.js              # 1  (§8 page title)
grep -c 'tile-r7blue2' static/app.js                                            # 1  (KEV tile)
grep -c 'piePct' static/app.js                                                  # 4  (plugin def + 2 pies + guard)
grep -c 'border-bottom:2px solid #17181c' static/app.js                         # 1  (slide-over active tab, dark underline)
grep -c '#fbe3dd' static/app.js                                                 # 1  (selected IP ring)
grep -c 'stroke="${HAIR}"' static/app.js                                        # 1  (edges #C9CDD4)
```

Then eyeball against the spec, with the app running (`cd easm && ./run.sh`):

| Check | Expect |
|---|---|
| `#dashboards` | 26px title + `⌄`, both intro lines verbatim, 20px/600 group headings, grey/blue/salmon/dark tiles with 15px label top-left + 44px centred value, KEV tile visibly lighter blue than the tile above it |
| Network Services Trend | x labels `Apr 20, Apr 22 …` (no `4/20`), y labels `2k 4k …` |
| Risky Services by Port | 4 ghost icons top-right, `xx.x %` inside slices, dot legend of ports, `System execution` / `Updated at hh:mm am|pm` |
| Hosting Providers pie | `xx.x %` on every slice ≥3 % |
| `#qips` → row click | 38vw panel, `✕` top-right, rounded search, `◎ General` active with **dark** underline, `IP`-badge second tab, connector tabs clipped |
| Panel body | `+ Tag` grey pill, 13px grey labels + `ⓘ`, 15px ink values + `⧉`, `▶` sections that flip to `▾`, `Correlation information` 16px/600 |
| `#assetgraph` | white dotted canvas, orange nodes with white glyphs + `*`, pale-pink ring hub with serif `IP`, bold label under the hub, grey labels elsewhere, `Types` / `Hidden nodes` pills r16, r10 white toolbar r-bottom-left with hairlines; `+ / − / ⛶ / 🧹` still work, node click still opens the slide-over |

Anchor integrity was checked mechanically before writing this file: every *Anchor* string above
occurs **exactly once** in the 2,183-line `app.js`, and applying all 21 replacements in sequence yields a
file that passes a full syntax parse (`node -e 'new Function(src)'`).

---

## 5 · `index.html` additions (optional, append-only)

Everything in the patches is inline-styled, so **§5 is not required for the patches to work** — these
rules only move hard-coded values into the stylesheet where later views can reuse them. Append at the
end of the existing `<style>` block (after line 143, i.e. after `.r7btn:hover`), so the cascade order
below holds.

```css
/* §8 — lighter blue KPI variant used by D5 ("Services with CISA KEV").
   Declared after .tile-r7blue (line 116) so it wins on equal specificity. */
.tile-r7blue2 { background: #3d7cc4; color: #fff; }
.tile-r7blue2 .t-num { color: #fff; }
/* §8 — grey tile label is #3C4048, value is #17181C */
.tile-slate .t-lbl { color: #3c4048; opacity: 1; }
.tile-slate .t-num { color: #17181c; }
/* §6.2 — slide-over tabs (dark underline variant). Dropped in favour of the inline styles used
   by S2/S7, but available if the panel is ever converted to class-driven markup. */
.r7tab-slide.on { color: #17181c; font-weight: 600; border-color: #17181c; }
/* §6.3 — Safari still paints the native <details> triangle next to a list-none summary */
.asd-det summary::-webkit-details-marker { display: none; }
/* §12 — canvas dot field, if the texture is ever moved out of the inline style (G1) */
.ag-field { background-color: #fff; background-image: radial-gradient(#e4e6eb 1px, transparent 1px); background-size: 18px 18px; }
/* §8 card ghost toolbar hover state without Tailwind's arbitrary-value classes (D1) */
.card [data-dtool]:hover { color: #17181c; }
```

Tailwind config additions (only if the palette is ever tokenised, lines 17–25):
`r7: { orange:"#f04e23", ink:"#17181c", grey:"#6b7280", hair:"#e4e6eb", kpiBlue:"#2f6db5", kpiBlue2:"#3d7cc4" }`.
Not required — no patched line depends on it.

---

## 6 · Risks, and what to look at first

1. **CSS specificity trap (highest risk, already handled).** `.tile .t-lbl` / `.tile .t-num`
   (index.html:106–107) are two-class selectors, so a Tailwind single-class utility such as the current
   `text-[14px]` loses to them — that is why the existing 14px label never rendered. Any future edit to
   tile typography must use inline `style` (as D1 does) or raise the stylesheet selector, or it will
   silently do nothing.
2. **`dcard()` gained a 5th parameter.** All six call sites live inside `VIEWS.dashboards`
   (app.js:1568, 1581, 1585, 1591, 1597, 1601); only 1597 passes the new `tools` arg, the rest get
   `undefined` (rendered as an empty string), so nothing outside this view can break. Verified:
   `grep -n "dcard(" app.js` returns only those.
3. **Chart.js plugin is registered globally** (`window.__piePct`) and stays registered for the page
   lifetime. It is opt-in through `options.plugins.piePct`, so no other chart in the app draws labels;
   if a future doughnut sets that key, its `innerRadius` is honoured automatically. If `Chart` fails to
   load from the CDN, the guard `if (window.Chart && …)` keeps the view alive.
4. **Tick cadence depends on the backend label shape.** `_daily_series` (server.py:910–923) emits
   `"M/D"`; `tickDay` (D2) only rewrites two-part numeric labels and otherwise returns the value
   unchanged, so an ISO/`"MMM D"` change degrades to raw labels rather than corrupting the axis — but
   the "Apr 20" fidelity would be lost and the step modulo could then hide half of them.
5. **`autoSkip:false` paints 30 tick objects** and blanks every N-th; on a narrow viewport the visible
   ones can still crowd. Mitigation is a larger `step` (or a width-aware value) in D8, not `maxTicksLimit`,
   which cannot keep the points while thinning the labels.
6. **Tailwind Play CDN dependency.** Layout-only classes in the replacements
   (`hover:bg-[#f5f6f7]`, `truncate`, `size-9`, `grid place-items-center`) need the CDN script; every
   *fidelity-critical* value (colour, size, radius, shadow, border) is written inline precisely so a
   blocked-CDN or offline render still matches §8/§6/§12. Hover states are the only loss.
7. **Slide-over width.** `38vw` with `min-width:360px` matches §6.2 on a laptop; on a phone the
   `max-width:100vw` keeps it usable but the clipped connector tabs disappear entirely — intended.
8. **`.asd-tab` is load-bearing for S7.** The paint helper selects `.asd-tab`, not `[data-dtab]`; the
   two decorative connector tabs are `<span>`s without that class, so they can never be toggled. If a
   later change promotes them to buttons, give them `data-dtab` and a real view or exclude them.
9. **Graph: `white()` and `AMBER` were removed.** Both were referenced only inside the G2/G3 anchor
   ranges (app.js:1782, 1787, 1789, 1798) — verified by grep — but any *future* branch that reintroduces
   them must use `solid()`. Hostnames now render as `laptop` and services as solid orange, i.e. the
   white-circle device variant of §12 is intentionally not implemented because the task rule is "all
   neighbour nodes solid `#F04E23` with a white glyph"; re-adding it is a one-line `solid`/`white` split
   in G2.
10. **§12 is a full-bleed page; this patch keeps the 290px IP rail.** The canvas is now full-bleed
    *within its own cell* (no radius, no grey wash, edges to the hairline). Going truly full-width means
    dropping the `grid lg:grid-cols-[290px_minmax(0,1fr)]` wrapper at app.js:1758 and moving IP picking
    behind the `Types`/search affordance — a structural change deliberately out of scope for a chrome
    patch, and the rail is the only way to reach a non-selected IP today.
11. **`upd.getHours()` formatting.** D7 now derives `am`/`pm` instead of hard-coding `am`
    (`d.generated_at` is UTC-ISO from `db.iso()`), so a dashboard rendered at 21:08 reads
    `Updated at 09:08 pm` — correct per spec's format, but the *value* is browser-local while the
    reference screen shows the workspace timezone. No timezone control exists in this build.
12. **Un-wired affordances, honestly stubbed:** `⌄` dashboard switcher (`#ds-pick`, no other dashboard
    exists), Snapshot export, and `Hidden nodes`. Refresh is wired to `render()`, Fullscreen uses the
    native Fullscreen Element API where available.
13. **No server or DB change is implied.** `/api/easm/dashboards` already returns everything D1–D9
    draws (`summary.trend_network_services`, `vuln.kev`, `risky.by_port`, `applications.providers`), and
    `/host/{ip}` + `/intel/{ip}` already back every field S1–S7 renders.
14. **`index.html:166` loads `/static/r7views.js`, which does not exist in this repo** (404 on boot,
    harmless today). If that file is ever added and re-implements the dashboards / slide-over / graph, or
    if `app.js` is reformatted (prettier, indentation change), **every anchor in this document must be
    re-verified** — they are byte-exact against the current 2,183-line revision and will simply fail to
    match (never half-apply) on any drift.
15. **Phosphor icon names used by the patches** must exist in the pinned 2.1.1 web font:
    `arrows-out · camera · arrows-clockwise · fullscreen · target · stack · magnet · copy · info · plus ·
    caret-right · caret-down · laptop · arrows-in-line-horizontal · broom · share-network · broadcast ·
    globe · plugs-connected`. All but `arrows-out`/`arrows-in-line-horizontal` are already in use nearby;
    a missing one degrades to an empty `<i>`, not a broken layout.

---

**Blocks: 21** — D0–D9 (10, Dashboards §8), S1–S7 (7, slide-over §6.2/6.3), G1–G4 (4, graph §12).
Highest-value first pass if time is short: **D1 (tile anatomy), D3 (verbatim intro),
S2+S7 (dark-underline tabs), G2 (orange nodes / pink ring)**.
