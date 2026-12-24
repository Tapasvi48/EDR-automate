/* remed.js — Remediation Hub, the Vulnerabilities funnel / tabs, remediation plans and risk configuration
   (loads after app.js). Backend: easm/ui_remed.py under /api/easm/remed/…

   * #remediation   Remediation Hub: emergent threats, Total / Network / Web risk, solutions (one remediation action
                    that fixes many findings) with a detail drawer (Overview · Impacted assets with proof · Findings).
   * #vulns         gets a header (overall risk score, unresolved, critical, active plans), the funnel
                    total → per engine → unified → prioritized → plans, and the tabs Vulnerabilities · Unified ·
                    Prioritized · Remediation plans. The existing findings table stays the first tab.
   * #riskconfig    the console's read-side risk score weights and prioritization / plan thresholds. */
(function () {
  "use strict";

  const SEVS = { critical: ["Critical", "bg-crit/12 text-crit border-crit/30"], high: ["High", "bg-serious/12 text-serious border-serious/30"],
    medium: ["Medium", "bg-warn/12 text-warn border-warn/30"], low: ["Low", "bg-info/10 text-info border-info/25"], info: ["Info", "bg-surface2 text-fg2 border-border"] };
  const PRI = { critical: ["Critical", "bg-crit text-white"], high: ["High", "bg-serious text-white"], medium: ["Medium", "bg-warn/90 text-white"], low: ["Low", "bg-good/90 text-white"] };
  const PRI_BORDER = { critical: "border-crit/50", high: "border-serious/45", medium: "border-warn/50", low: "border-good/45" };
  const TYPE_ICON = { network: "hard-drives", web: "globe-hemisphere-west" };
  const PLAN_ST = [["open", "Open"], ["in-progress", "In progress"], ["done", "Done"]];
  const SOL_ST = [["open", "Open"], ["in-progress", "In progress"], ["resolved", "Resolved"], ["accepted", "Accepted"]];
  const n0 = (x) => Number(x) || 0;
  const isAdmin = () => typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
  const kfmt = (n) => { n = n0(n); return n >= 10000 ? (Math.round(n / 100) / 10).toLocaleString() + "K" : n.toLocaleString(); };
  const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && v !== false && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => [k, Array.isArray(v) ? v.join("|") : v === true ? "1" : v])).toString();
  const sevPill = (s) => { const m = SEVS[s] || SEVS.info; return `<span class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11.5px] font-medium leading-none whitespace-nowrap ${m[1]}">${s === "critical" ? ph("warning", "text-[11px]") : ""}${m[0]}</span>`; };
  const priPill = (p) => { const m = PRI[p] || PRI.low; return `<span class="inline-flex items-center rounded-md px-2 py-0.5 text-[11.5px] font-semibold leading-none ${m[1]}">${m[0]}</span>`; };
  const kevPill = () => `<span class="inline-flex items-center gap-1 rounded-md bg-crit text-white px-1.5 py-0.5 text-[10.5px] font-semibold leading-none" title="On the CISA Known Exploited Vulnerabilities list">${ph("warning", "text-[10px]")}KEV</span>`;
  const cvssPill = (c) => c == null || c === "" ? `<span class="text-muted">—</span>` : `<span class="inline-flex min-w-[34px] justify-center rounded-md px-1.5 py-0.5 text-[11.5px] font-semibold tnum ${c >= 9 ? "bg-crit/12 text-crit" : c >= 7 ? "bg-serious/12 text-serious" : c >= 4 ? "bg-warn/12 text-warn" : "bg-surface2 text-fg2"}">${Number(c).toFixed(1)}</span>`;
  const epssBar = (e) => { if (e == null || e === "") return `<span class="text-muted">—</span>`; const p = Math.round(Number(e) * 100);
    return `<span class="inline-flex items-center gap-2 w-full" title="EPSS ${(Number(e) * 100).toFixed(1)}% — chance of exploitation in the next 30 days"><span class="tnum text-[12px] text-fg2 w-8 text-right">${p}%</span><span class="flex-1 h-1.5 rounded-full bg-surface2 overflow-hidden min-w-[36px]"><span class="block h-full rounded-full ${p >= 50 ? "bg-crit" : p >= 10 ? "bg-warn" : "bg-info"}" style="width:${Math.max(2, p)}%"></span></span></span>`; };
  const scorePill = (s) => `<span class="inline-flex min-w-[30px] justify-center rounded-md px-1.5 py-0.5 text-[11.5px] font-semibold tnum ${s >= 80 ? "bg-crit text-white" : s >= 60 ? "bg-serious text-white" : s >= 40 ? "bg-warn/15 text-warn" : "bg-surface2 text-fg2"}">${(s / 10).toFixed(1)}</span>`;
  const statusPill = (s) => { const m = { open: "bg-surface2 text-fg2", "in-progress": "bg-info/10 text-info", resolved: "bg-good/10 text-good", done: "bg-good/10 text-good", accepted: "bg-surface2 text-muted" }[s] || "bg-surface2 text-fg2";
    return `<span class="inline-flex items-center rounded-full px-2 py-0.5 text-[11.5px] font-medium ${m}">${esc((SOL_ST.concat(PLAN_ST).find((x) => x[0] === s) || [s, s])[1])}</span>`; };
  const ago = (iso) => (typeof rel === "function" ? rel(iso) : iso || "—");
  const info = (t) => `<span class="text-muted cursor-help" title="${esc(t)}">${ph("info", "text-[14px]")}</span>`;
  const segBtn = (attr, k, l, on, extra = "") => `<button type="button" ${attr}="${esc(k)}" aria-pressed="${on}" class="h-full px-3 rounded-md text-[12.5px] whitespace-nowrap transition-colors inline-flex items-center gap-1.5 ${on ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}" ${extra}>${l}</button>`;
  const selCls = "h-9 rounded-lg border border-border bg-surface px-2.5 text-[13px] text-fg2 outline-none focus:border-borderStrong";
  const inpCls = "h-9 w-full rounded-lg border border-border bg-surface px-3 text-[13px] text-fg outline-none focus:border-borderStrong";

  /* ------------------------------------------------------------------ wide drawer (token colours, phone = full width) */
  function drawer({ icon, eyebrow, title, chips = "", actions = "" }) {
    document.querySelectorAll(".easm-drawer").forEach((e) => e.remove());
    const back = el(`<div class="easm-drawer fixed inset-0 z-[70] bg-black/35"></div>`);
    const panel = el(`<aside role="dialog" aria-modal="true" aria-label="${esc(title)}" class="easm-drawer fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-surface border-l border-border shadow-2xl w-full sm:w-[min(1080px,88vw)]">
      <div class="px-5 sm:px-6 pt-4 pb-3 shrink-0 border-b border-border">
        <div class="flex items-start gap-3">
          ${icon ? `<span class="size-10 rounded-xl bg-accent/10 text-accent grid place-items-center shrink-0 mt-0.5">${ph(icon, "text-[20px]")}</span>` : ""}
          <div class="min-w-0 flex-1">
            ${eyebrow ? `<div class="text-[11px] font-semibold uppercase tracking-wide text-accent">${eyebrow}</div>` : ""}
            <h2 class="text-[18px] sm:text-[20px] font-semibold leading-snug text-fg break-words">${esc(title)}</h2>
            ${chips ? `<div class="mt-1.5 flex flex-wrap items-center gap-1.5">${chips}</div>` : ""}</div>
          <button type="button" data-dx class="size-9 grid place-items-center shrink-0 rounded-md hover:bg-surface2 text-muted" aria-label="Close">${ph("x", "text-[18px]")}</button></div>
        ${actions ? `<div class="mt-3 flex flex-wrap items-center gap-2">${actions}</div>` : ""}</div>
      <div data-dbody class="flex-1 overflow-y-auto px-5 sm:px-6 py-5"></div></aside>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; panel.querySelector("[data-dx]").onclick = close;
    if (typeof escClose === "function") escClose(panel, close);
    return { panel, body: panel.querySelector("[data-dbody]"), close };
  }

  function tabStrip(tabs, cur, attr) {
    return `<div class="inline-flex max-w-full overflow-x-auto rounded-xl bg-surface2 p-1 gap-0.5" role="tablist">${tabs.map(([k, l, n]) => `<button type="button" role="tab" ${attr}="${esc(k)}" aria-selected="${cur === k}"
      class="h-9 px-3.5 rounded-lg text-[13px] whitespace-nowrap inline-flex items-center gap-2 transition-colors ${cur === k ? "bg-surface text-fg font-semibold shadow-sm" : "text-fg2 hover:text-fg"}">${l}${n != null ? `<span class="rounded-md px-1.5 py-0.5 text-[11.5px] tnum ${cur === k ? "bg-accent/10 text-accent" : "text-muted"}">${esc(n)}</span>` : ""}</button>`).join("")}</div>`;
  }

  function pager(host, page, size, total, go) {
    const pages = Math.max(1, Math.ceil(total / size));
    host.innerHTML = `<span class="tnum">${total ? `${fmt((page - 1) * size + 1)}–${fmt(Math.min(total, page * size))} of ${fmt(total)}` : "No rows"}</span>
      <span class="inline-flex items-center gap-1"><button type="button" data-pg="prev" ${page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-2.5 disabled:opacity-40" aria-label="Previous page">${ph("caret-left", "text-[13px]")}</button>
      <span class="px-2 tnum">Page ${page} of ${pages}</span>
      <button type="button" data-pg="next" ${page >= pages ? "disabled" : ""} class="btn btn-ghost h-8 px-2.5 disabled:opacity-40" aria-label="Next page">${ph("caret-right", "text-[13px]")}</button></span>`;
    host.querySelectorAll("[data-pg]").forEach((b) => b.onclick = () => go(b.dataset.pg === "prev" ? page - 1 : page + 1));
  }

  async function download(path, name) {
    try {
      const r = await fetch("/api/easm" + path, { headers: typeof authHeaders === "function" ? authHeaders() : {} });
      if (!r.ok) throw new Error(r.statusText);
      const b = await r.blob(), a = document.createElement("a");
      a.href = URL.createObjectURL(b); a.download = name; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    } catch (e) { toast("Export failed: " + e.message, true); }
  }

  /* ------------------------------------------------------------------ plan dialogs (create / add to an existing plan) */
  async function planDialog({ items, vulnIds, solution, title, count }) {
    let plans = [];
    try { plans = (await api("/remed/plans?status=active")).rows || []; } catch { /* the list is optional */ }
    const today = new Date(); today.setDate(today.getDate() + 30);
    const due = today.toISOString().slice(0, 10);
    const d = dialogShell({ title: "Add to a remediation plan", icon: "clipboard-text", verb: "Save",
      body: `<p class="text-[12.5px] text-fg2">${esc(count != null ? plural(count, "finding") : "The selected findings")} will be added.</p>
        <div class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group">${segBtn("data-pm", "new", "New plan", true)}${plans.length ? segBtn("data-pm", "add", "Existing plan", false) : ""}</div>
        <div data-pnew class="space-y-3">
          <label class="block"><span class="text-[12px] text-fg2">Plan name</span><input name="name" required maxlength="160" class="${inpCls} mt-1" value="${esc(title || "")}" placeholder="e.g. Patch OpenSSH on the mobile core"/></label>
          <div class="grid grid-cols-2 gap-3"><label class="block"><span class="text-[12px] text-fg2">Owner</span><input name="owner" maxlength="120" class="${inpCls} mt-1" placeholder="Team or person"/></label>
          <label class="block"><span class="text-[12px] text-fg2">Due date</span><input name="due_at" type="date" value="${due}" class="${inpCls} mt-1"/></label></div>
          <label class="block"><span class="text-[12px] text-fg2">Note</span><textarea name="note" maxlength="2000" rows="2" class="w-full rounded-lg border border-border bg-surface px-3 py-2 text-[13px] text-fg outline-none focus:border-borderStrong mt-1"></textarea></label></div>
        <div data-padd class="hidden"><label class="block"><span class="text-[12px] text-fg2">Plan</span><select name="plan" class="${selCls} w-full mt-1">${plans.map((p) => `<option value="${p.id}">${esc(p.name)} · ${plural(p.items, "finding")}</option>`).join("")}</select></label></div>` });
    let mode = "new";
    d.panel.querySelectorAll("[data-pm]").forEach((b) => b.onclick = () => {
      mode = b.dataset.pm;
      d.panel.querySelectorAll("[data-pm]").forEach((x) => { const on = x.dataset.pm === mode; x.setAttribute("aria-pressed", on); x.className = x.className.replace(/bg-surface text-fg font-medium shadow-sm|text-fg2 hover:text-fg/, on ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"); });
      d.panel.querySelector("[data-pnew]").classList.toggle("hidden", mode !== "new");
      d.panel.querySelector("[data-padd]").classList.toggle("hidden", mode !== "add");
      d.form.querySelector("[name=name]").required = mode === "new";
    });
    return new Promise((resolve) => {
      d.form.onsubmit = async (e) => {
        e.preventDefault();
        const f = new FormData(d.form), err = d.panel.querySelector("[data-err]");
        try {
          let r;
          if (mode === "add") {
            const pid = f.get("plan");
            r = await api(`/remed/plans/${pid}`, { method: "POST", body: { add: items || [], add_vuln_ids: vulnIds || [], add_solution: solution || "" } });
            toast(`Added ${plural(r.added, "finding")} to the plan`);
          } else {
            r = await api("/remed/plans", { method: "POST", body: { name: f.get("name"), owner: f.get("owner"), due_at: f.get("due_at"), note: f.get("note"), items: items || [], vuln_ids: vulnIds || [], solution: solution || "" } });
            toast(`Plan created with ${plural(r.items, "finding")}`);
          }
          d.close(); resolve(true);
        } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
      };
      d.form.querySelector("[name=name]").focus();
    });
  }

  /* ================================================================== Remediation Hub */
  async function hubView(v) {
    const rq = state.routeQuery || {};
    const F = { type: ["network", "web"].includes(rq.type) ? rq.type : "", q: rq.q || "", severity: rq.severity ? rq.severity.split("|") : [], priority: rq.priority ? rq.priority.split("|") : [],
      kev: rq.kev === "1", nw: rq.new === "1", status: rq.status || "", owner: rq.owner || "", sort: rq.sort || "risk", dir: rq.dir || "", page: +rq.page || 1, size: 50 };
    let dense = store.get("aether.remedDense", false), filtersOpen = !!(F.q || F.severity.length || F.priority.length || F.kev || F.nw || F.status || F.owner), D = null;
    const params = () => ({ type: F.type, q: F.q, severity: F.severity, priority: F.priority, kev: F.kev, new: F.nw, status: F.status, owner: F.owner,
      sort: F.sort !== "risk" ? F.sort : "", dir: F.dir, page: F.page > 1 ? F.page : "" });
    const setUrl = () => history.replaceState(null, "", "#remediation" + (qs(params()) ? "?" + qs(params()) : ""));
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center justify-end gap-3 -mt-1">
        <div class="relative" id="rh-addwrap"><button id="rh-add" type="button" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]" aria-haspopup="menu" aria-expanded="false">Add ${ph("caret-down", "text-[12px]")}</button></div></div>
      <div id="rh-emergent" class="space-y-3"></div>
      <div id="rh-kpis" class="grid grid-cols-1 sm:grid-cols-3 gap-3">${Array.from({ length: 3 }, () => `<div class="skel h-[104px]"></div>`).join("")}</div>
      <div class="card overflow-hidden">
        <div class="flex flex-wrap items-center justify-between gap-3 px-5 pt-4">
          <div class="text-[15px] font-semibold text-fg"><span id="rh-n" class="tnum">—</span> Solutions</div>
          <div id="rh-type" class="inline-flex h-10 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Type"></div></div>
        <div class="flex flex-wrap items-center gap-1 px-4 pt-2.5 pb-1">
          <button id="rh-ftog" type="button" class="h-8 px-2.5 rounded-md inline-flex items-center gap-1.5 text-[12.5px] font-medium text-fg2 hover:bg-surface2" aria-expanded="false">${ph("funnel-simple", "text-[15px]")}Filters<span id="rh-fcount"></span></button>
          <button id="rh-dens" type="button" class="h-8 px-2.5 rounded-md inline-flex items-center gap-1.5 text-[12.5px] font-medium text-fg2 hover:bg-surface2">${ph("rows", "text-[15px]")}Density</button>
          <span class="ml-auto inline-flex items-center gap-2"><span id="rh-took" class="hidden sm:inline text-[11.5px] text-muted tnum"></span>
            <button id="rh-csv" type="button" class="h-8 px-2.5 rounded-md inline-flex items-center gap-1.5 text-[12.5px] font-medium text-fg2 hover:bg-surface2" title="Download every solution that matches the filters">${ph("download-simple", "text-[14px]")}Export</button></span></div>
        <div id="rh-fpanel" class="hidden mx-4 mb-2 rounded-xl border border-border bg-surface2/50 p-3"></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[860px] table-fixed text-[13px]">
          <thead><tr id="rh-head" class="border-b border-border text-left"></tr></thead><tbody id="rh-body"><tr><td colspan="7" class="p-4"><div class="skel h-64"></div></td></tr></tbody></table></div>
        <div id="rh-foot" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;

    // Add menu
    const addBtn = $("#rh-add", v);
    addBtn.onclick = (e) => {
      e.stopPropagation();
      const old = $("#rh-addmenu", v); if (old) { old.remove(); addBtn.setAttribute("aria-expanded", "false"); return; }
      const m = el(`<div id="rh-addmenu" role="menu" class="absolute right-0 top-11 z-30 w-64 rounded-xl border border-border bg-surface shadow-xl p-1.5 text-[13px]">
        ${isAdmin() ? `<button type="button" role="menuitem" data-am="plan" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("clipboard-text", "text-[16px] text-accent")}<span><span class="block font-medium text-fg">Remediation plan</span><span class="block text-[11.5px] text-muted">From the top solutions on screen</span></span></button>` : ""}
        <a role="menuitem" href="#vulns?rtab=plans" class="px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("list-checks", "text-[16px] text-accent")}<span><span class="block font-medium text-fg">View remediation plans</span><span class="block text-[11.5px] text-muted">Owners, due dates and progress</span></span></a>
        <a role="menuitem" href="#riskconfig" class="px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("sliders-horizontal", "text-[16px] text-accent")}<span><span class="block font-medium text-fg">Risk configuration</span><span class="block text-[11.5px] text-muted">Weights and thresholds</span></span></a>
        <button type="button" role="menuitem" data-am="csv" class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2 flex items-center gap-2.5">${ph("download-simple", "text-[16px] text-accent")}<span class="font-medium text-fg">Export solutions (CSV)</span></button></div>`);
      $("#rh-addwrap", v).append(m); addBtn.setAttribute("aria-expanded", "true");
      const off = (ev) => { if (!m.contains(ev.target)) { m.remove(); addBtn.setAttribute("aria-expanded", "false"); document.removeEventListener("click", off); } };
      setTimeout(() => document.addEventListener("click", off), 0);
      m.querySelectorAll("[data-am]").forEach((b) => b.onclick = async () => {
        m.remove();
        if (b.dataset.am === "csv") return download("/remed/hub?" + qs({ ...params(), page: "", format: "csv" }), "remediation-solutions.csv");
        const top = (D && D.rows || []).slice(0, 1)[0];
        if (!top) return toast("No solution to plan", true);
        if (await planDialog({ solution: top.sid, title: top.title, count: top.findings })) load();
      });
    };
    $("#rh-csv", v).onclick = () => download("/remed/hub?" + qs({ ...params(), page: "", format: "csv" }), "remediation-solutions.csv");
    $("#rh-dens", v).onclick = () => { dense = !dense; store.set("aether.remedDense", dense); paintRows(); };
    $("#rh-ftog", v).onclick = () => { filtersOpen = !filtersOpen; paintFilters(); };

    const COLS = [["type", "Type", "width:64px", ""], ["title", "Solutions", "", ""], ["risk", "Risk Score", "width:12%", "text-right"], ["assets", "Assets", "width:10%", "text-right"],
      ["services", "Services", "width:10%", "text-right"], ["cves", "CVEs", "width:9%", "text-right"], ["findings", "Findings", "width:10%", "text-right pr-6"]];
    const paintHead = () => {
      $("#rh-head", v).innerHTML = COLS.map(([k, l, w, cls]) => {
        const sortable = k !== "type", on = F.sort === k, dir = on ? (F.dir || (k === "title" ? "asc" : "desc")) : "";
        return `<th scope="col" style="${w}" class="px-3 ${k === "type" ? "pl-6" : ""} py-3 text-[12.5px] font-medium text-fg2 whitespace-nowrap ${cls}">${sortable ? `<button type="button" data-sort="${k}" class="inline-flex items-center gap-1 hover:text-fg ${on ? "text-fg" : ""}">${l}${on ? ph(dir === "asc" ? "arrow-up" : "arrow-down", "text-[11px]") : ""}</button>` : l}</th>`;
      }).join("");
      v.querySelectorAll("[data-sort]").forEach((b) => b.onclick = () => {
        const k = b.dataset.sort;
        if (F.sort === k) F.dir = (F.dir || (k === "title" ? "asc" : "desc")) === "desc" ? "asc" : "desc"; else { F.sort = k; F.dir = ""; }
        F.page = 1; load();
      });
    };
    const paintType = () => {
      const t = (D && D.types) || {};
      $("#rh-type", v).innerHTML = [["", "squares-four", "All", (t.network || 0) + (t.web || 0)], ["network", TYPE_ICON.network, "Network", t.network], ["web", TYPE_ICON.web, "Web", t.web]]
        .map(([k, icn, l, n]) => segBtn("data-rht", k, `${ph(icn, "text-[17px]")}<span class="hidden md:inline">${l}</span>${n != null ? `<span class="text-[11px] text-muted tnum">${n}</span>` : ""}`, F.type === k, `title="${l} solutions"`)).join("");
      v.querySelectorAll("[data-rht]").forEach((b) => b.onclick = () => { F.type = b.dataset.rht; F.page = 1; load(); });
    };
    const paintFilters = () => {
      const n = (F.q ? 1 : 0) + F.severity.length + F.priority.length + (F.kev ? 1 : 0) + (F.nw ? 1 : 0) + (F.status ? 1 : 0) + (F.owner ? 1 : 0);
      $("#rh-fcount", v).innerHTML = n ? `<span class="ml-1 rounded-full bg-accent text-white px-1.5 text-[10.5px] tnum">${n}</span>` : "";
      $("#rh-ftog", v).setAttribute("aria-expanded", filtersOpen);
      const p = $("#rh-fpanel", v);
      p.classList.toggle("hidden", !filtersOpen);
      if (!filtersOpen) return;
      const chk = (attr, k, l, on) => `<button type="button" ${attr}="${esc(k)}" aria-pressed="${on}" class="h-8 px-2.5 rounded-lg border text-[12.5px] whitespace-nowrap ${on ? "border-accent/40 bg-accent/10 text-accent font-medium" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${l}</button>`;
      p.innerHTML = `<div class="flex flex-wrap items-center gap-2">
        <div class="relative min-w-[220px] flex-1 max-w-[360px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="rh-q" value="${esc(F.q)}" placeholder="Search solutions, CVE ids, owners" aria-label="Search solutions" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-borderStrong"/></div>
        <span class="text-[12px] text-muted ml-1">Severity</span>${["critical", "high", "medium", "low"].map((s) => chk("data-fsev", s, SEVS[s][0], F.severity.includes(s))).join("")}
        <span class="text-[12px] text-muted ml-1">Priority</span>${["critical", "high", "medium", "low"].map((s) => chk("data-fpri", s, PRI[s][0], F.priority.includes(s))).join("")}
        ${chk("data-fflag", "kev", "Known exploited", F.kev)}${chk("data-fflag", "new", "New since last scan", F.nw)}
        <select id="rh-fst" class="${selCls} h-8" aria-label="Status"><option value="">Any status</option>${SOL_ST.map(([k, l]) => `<option value="${k}" ${F.status === k ? "selected" : ""}>${l}</option>`).join("")}</select>
        <select id="rh-fown" class="${selCls} h-8 max-w-[180px]" aria-label="Owner"><option value="">Any owner</option><option value="—" ${F.owner === "—" ? "selected" : ""}>Unassigned</option>${((D && D.owners) || []).map((o) => `<option ${F.owner === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>
        ${n ? `<button type="button" id="rh-fclear" class="text-[12px] text-muted hover:text-fg px-1.5">Clear all</button>` : ""}</div>`;
      let t;
      $("#rh-q", p).oninput = (e) => { clearTimeout(t); t = setTimeout(() => { F.q = e.target.value.trim(); F.page = 1; load(); }, 250); };
      p.querySelectorAll("[data-fsev]").forEach((b) => b.onclick = () => { const s = b.dataset.fsev; F.severity = F.severity.includes(s) ? F.severity.filter((x) => x !== s) : [...F.severity, s]; F.page = 1; load(); });
      p.querySelectorAll("[data-fpri]").forEach((b) => b.onclick = () => { const s = b.dataset.fpri; F.priority = F.priority.includes(s) ? F.priority.filter((x) => x !== s) : [...F.priority, s]; F.page = 1; load(); });
      p.querySelectorAll("[data-fflag]").forEach((b) => b.onclick = () => { if (b.dataset.fflag === "kev") F.kev = !F.kev; else F.nw = !F.nw; F.page = 1; load(); });
      $("#rh-fst", p).onchange = (e) => { F.status = e.target.value; F.page = 1; load(); };
      $("#rh-fown", p).onchange = (e) => { F.owner = e.target.value; F.page = 1; load(); };
      const cl = $("#rh-fclear", p); if (cl) cl.onclick = () => { Object.assign(F, { q: "", severity: [], priority: [], kev: false, nw: false, status: "", owner: "", page: 1 }); load(); };
    };

    const paintEmergent = () => {
      const E = D.emergent || [];
      $("#rh-emergent", v).innerHTML = E.map((e, i) => `<div class="rounded-xl border border-crit/25 bg-crit/[0.07] px-4 sm:px-5 py-3.5 flex flex-col sm:flex-row sm:items-center gap-3">
          <span class="size-9 rounded-full bg-crit/10 text-crit grid place-items-center shrink-0">${ph("warning", "text-[20px]")}</span>
          <div class="min-w-0 flex-1"><div class="flex flex-wrap items-center gap-2"><span class="text-[14px] font-semibold text-fg">Emergent Threat</span><span class="rounded-full bg-crit/15 text-crit px-2 py-0.5 text-[11.5px] font-medium">${esc(ago(e.first_seen))}</span>${e.kev ? kevPill() : ""}</div>
            <div class="text-[13px] text-fg2 mt-0.5 leading-snug"><span class="font-medium text-fg font-mono text-[12.5px]">${esc(e.vuln_id)}</span>: ${esc(e.name)} — ${plural(e.assets, "asset")} newly affected since the last scan${e.cvss ? ` · CVSS ${Number(e.cvss).toFixed(1)}` : ""}.</div></div>
          <div class="flex items-center gap-2 shrink-0"><button type="button" data-emr="${i}" class="btn btn-ghost h-9 px-3.5 text-[12.5px] bg-surface">Read More</button>
            ${e.sid ? `<button type="button" data-ems="${esc(e.sid)}" class="btn h-9 px-3.5 text-[12.5px] font-semibold text-surface bg-fg hover:opacity-90 inline-flex items-center gap-1">Remediation ${ph("caret-right", "text-[12px]")}</button>` : ""}</div></div>`).join("")
        + (D.emergent_total > E.length ? `<a href="#vulns?kev=1" class="block text-[12.5px] text-accent hover:underline pl-1">${plural(D.emergent_total - E.length, "more emergent threat")} →</a>` : "");
      v.querySelectorAll("[data-emr]").forEach((b) => b.onclick = () => threatDialog(E[+b.dataset.emr]));
      v.querySelectorAll("[data-ems]").forEach((b) => b.onclick = () => openSolution(b.dataset.ems, "assets", load));
    };
    const paintKpis = () => {
      const K = D.kpis, tr = K.total.trend;
      const up = tr.pct > 0, flat = tr.pct === 0;
      const card = (icon, tone, val, label, tip, sub) => `<div class="card px-5 py-4 flex flex-col justify-between min-h-[104px]">
        <div class="flex items-center gap-2.5"><span class="${tone}">${ph(icon, "text-[22px]")}</span><span class="text-[26px] font-semibold tnum text-fg leading-none">${fmt(val)}</span><span class="text-[14px] text-fg2">${label}</span>${info(tip)}</div>
        <div class="mt-3 text-[13px] text-fg2 flex flex-wrap items-center gap-x-4 gap-y-1">${sub}</div></div>`;
      const lnk = (href, n, l) => `<a href="${href}" class="inline-flex items-center gap-1 hover:text-accent"><span class="tnum">${fmt(n)}</span> ${l} ${ph("caret-right", "text-[12px]")}</a>`;
      $("#rh-kpis", v).innerHTML = [
        card("first-aid-kit", "text-accent", K.total.risk, "Total Risk", "Sum of every solution's risk score: each unified finding or exposure scores 0–10 from CVSS, EPSS, KEV and exposure (see Risk configuration).",
          `<span class="inline-flex items-center gap-1.5 ${flat ? "text-muted" : up ? "text-crit" : "text-good"}">${ph(flat ? "equals" : up ? "arrow-up" : "arrow-down", "text-[14px]")}<span class="tnum">${Math.abs(tr.pct)}%</span></span><span class="text-fg2">risk in last 30d</span><span class="text-[11.5px] text-muted tnum" title="Risk added by findings first seen in the last 30 days / removed by findings fixed in the last 30 days">+${fmt(tr.added)} / −${fmt(tr.removed)}</span>`),
        card(TYPE_ICON.network, "text-info", K.network.risk, "Network Risk", "Solutions on network services: exposed services, CVEs on daemons, certificates and TLS.",
          `${lnk("#qservices", K.network.services, "Services")}${lnk("#assets", K.network.assets, "Assets")}`),
        card(TYPE_ICON.web, "text-serious", K.web.risk, "Web Risk", "Solutions on web applications: headers, panels, cleartext HTTP, default pages and dangling DNS.",
          `${lnk("#web", K.web.services, "Web services")}${lnk("#assets", K.web.assets, "Assets")}`),
      ].join("");
    };
    const paintRows = () => {
      const rows = D.rows || [], py = dense ? "py-2" : "py-3.5";
      $("#rh-n", v).textContent = fmt(D.total);
      $("#rh-took", v).textContent = D.took_ms != null ? `${D.took_ms} ms` : "";
      $("#rh-body", v).innerHTML = rows.length ? rows.map((r) => `<tr data-sol="${esc(r.sid)}" tabindex="0" class="border-b border-border/70 last:border-0 cursor-pointer hover:bg-surface2/60 focus:bg-surface2/60 outline-none">
          <td class="pl-6 pr-3 ${py}"><span class="text-fg2" title="${r.type === "web" ? "Web" : "Network"}">${ph(TYPE_ICON[r.type], "text-[20px]")}</span></td>
          <td class="px-3 ${py} min-w-0"><div class="text-[13.5px] text-fg font-medium truncate" title="${esc(r.title)}">${esc(r.title)}</div>
            ${dense ? "" : `<div class="mt-1 flex items-center gap-1.5 text-[11.5px] text-muted min-w-0">${priPill(r.priority)}${r.kev ? kevPill() : ""}${r.new ? `<span class="rounded-md bg-accent/10 text-accent px-1.5 py-0.5 font-medium">${r.new} new</span>` : ""}
              <span class="truncate">${r.owner ? `${ph("user", "text-[11px]")} ${esc(r.owner)} · ` : ""}${r.status !== "open" ? esc((SOL_ST.find((s) => s[0] === r.status) || ["", r.status])[1]) + " · " : ""}${r.cve_ids && r.cve_ids.length ? esc(r.cve_ids.slice(0, 3).join(", ")) + (r.cve_ids.length > 3 ? ` +${r.cve_ids.length - 3}` : "") : plural(r.members.length, "finding type")}</span></div>`}</td>
          <td class="px-3 ${py} text-right tnum font-semibold text-fg">${fmt(r.risk)}</td>
          <td class="px-3 ${py} text-right tnum text-fg2">${fmt(r.assets)}</td>
          <td class="px-3 ${py} text-right tnum ${r.services ? "text-fg2" : "text-muted"}">${r.services ? fmt(r.services) : "N/A"}</td>
          <td class="px-3 ${py} text-right tnum ${r.cves ? "text-fg2" : "text-muted"}">${r.cves ? fmt(r.cves) : "N/A"}</td>
          <td class="px-3 pr-6 ${py} text-right tnum text-fg2">${fmt(r.findings)}</td></tr>`).join("")
        : `<tr><td colspan="7" class="px-4 py-14 text-center text-muted text-[13px]">${ph("check-circle", "text-[26px] text-good block mx-auto mb-2")}No solution matches${D.all ? " these filters" : " — no open findings or exposures"}.</td></tr>`;
      v.querySelectorAll("[data-sol]").forEach((tr) => {
        tr.onclick = () => openSolution(tr.dataset.sol, "overview", load);
        tr.onkeydown = (e) => { if (e.key === "Enter") openSolution(tr.dataset.sol, "overview", load); };
      });
      pager($("#rh-foot", v), D.page, D.size, D.total, (pg) => { F.page = pg; load(); });
    };
    async function load() {
      setUrl();
      paintHead();
      try {
        D = await api("/remed/hub?" + qs({ ...params(), size: F.size }));
      } catch (e) { if (!viewStale(v)) $("#rh-body", v).innerHTML = `<tr><td colspan="7" class="px-4 py-10 text-center text-crit text-[13px]">${esc(e.message)}</td></tr>`; return; }
      if (viewStale(v)) return;
      F.page = D.page;
      paintType(); paintFilters(); paintEmergent(); paintKpis(); paintRows();
    }
    await load();
    if (rq.open) openSolution(rq.open, rq.tab || "overview", load);
  }

  function threatDialog(e) {
    const nvd = /^CVE-/i.test(e.vuln_id) ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(e.vuln_id.toUpperCase())}` : "";
    const d = dialogShell({ title: e.vuln_id, icon: "warning", danger: true, verb: "View findings",
      body: `<div class="text-[14px] font-medium text-fg">${esc(e.name)}</div>
        <div class="flex flex-wrap items-center gap-1.5">${sevPill(e.severity)}${e.kev ? kevPill() : ""}${e.cvss ? `<span class="text-[12px] text-fg2">CVSS ${cvssPill(e.cvss)}</span>` : ""}${e.epss != null ? `<span class="text-[12px] text-fg2">EPSS ${(e.epss * 100).toFixed(1)}%</span>` : ""}</div>
        <dl class="grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px]"><dt class="text-muted">Newly affected assets</dt><dd class="text-fg tnum">${fmt(e.assets)}</dd><dt class="text-muted">First seen</dt><dd class="text-fg">${esc(typeof dform === "function" ? dform(e.first_seen) : e.first_seen)} (${esc(ago(e.first_seen))})</dd></dl>
        ${e.description ? `<p class="text-[12.5px] text-fg2 leading-relaxed">${esc(e.description)}</p>` : ""}
        ${e.remediation ? `<div class="rounded-lg border border-border bg-surface2/60 p-3 text-[12.5px] text-fg2"><div class="font-medium text-fg mb-1">Remediation</div>${esc(e.remediation)}</div>` : ""}
        ${nvd ? `<a href="${nvd}" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 text-[12.5px] text-accent hover:underline">${ph("arrow-square-out", "text-[13px]")}NVD entry</a>` : ""}` });
    d.form.onsubmit = (ev) => { ev.preventDefault(); d.close(); location.hash = `#vulns?cve_id=${encodeURIComponent(e.vuln_id)}`; };
  }

  /* ------------------------------------------------------------------ solution drawer (p-026) */
  async function openSolution(sid, tab = "overview", onChange) {
    let S;
    try { S = await api(`/remed/solutions/${encodeURIComponent(sid)}?size=25`); } catch (e) { return toast(e.message, true); }
    const admin = isAdmin();
    const dr = drawer({ icon: "wrench", eyebrow: "Remediation solution", title: S.title,
      chips: `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-fg2">${ph(TYPE_ICON[S.type], "text-[15px]")}${S.type === "web" ? "Web" : "Network"}</span><span class="text-border">|</span>${priPill(S.priority)}${sevPill(S.severity)}${S.kev ? kevPill() : ""}${statusPill(S.status)}${S.overdue ? `<span class="rounded-full bg-crit/10 text-crit px-2 py-0.5 text-[11.5px] font-medium">Past SLA</span>` : ""}`,
      actions: `<div class="relative" data-expw><button type="button" data-exp class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]">${ph("download-simple", "text-[14px]")}Export ${ph("caret-down", "text-[12px]")}</button></div>
        ${admin ? `<button type="button" data-plan class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]">${ph("clipboard-text", "text-[14px]")}Add to plan</button>` : ""}` });
    const B = dr.body;
    const exp = dr.panel.querySelector("[data-exp]");
    exp.onclick = (e) => {
      e.stopPropagation();
      const w = dr.panel.querySelector("[data-expw]"), old = w.querySelector("[data-expm]"); if (old) return old.remove();
      const m = el(`<div data-expm class="absolute left-0 top-11 z-10 w-60 rounded-xl border border-border bg-surface shadow-xl p-1.5 text-[13px]">
        <button type="button" data-x1 class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2">Impacted assets (CSV)</button>
        <button type="button" data-x2 class="w-full text-left px-3 py-2 rounded-lg hover:bg-surface2">Copy remediation summary</button></div>`);
      w.append(m);
      m.querySelector("[data-x1]").onclick = () => { m.remove(); download(`/remed/solutions/${encodeURIComponent(sid)}?format=csv`, `solution-${sid}-assets.csv`); };
      m.querySelector("[data-x2]").onclick = async () => {
        m.remove();
        const t = `${S.title}\n${S.summary}\n\nSteps:\n${S.steps.map((s, i) => `${i + 1}. ${s}`).join("\n")}\n\nFindings: ${S.members_detail.map((x) => x.vuln_id || x.name).join(", ")}`;
        try { await navigator.clipboard.writeText(t); toast("Summary copied"); } catch { toast("Copy is not allowed in this browser", true); }
      };
    };
    const pb = dr.panel.querySelector("[data-plan]");
    if (pb) pb.onclick = async () => { if (await planDialog({ solution: sid, title: S.title, count: S.findings })) { onChange && onChange(); } };

    const statBox = (icon, label, n) => `<div class="flex items-center justify-between gap-3 py-1.5"><span class="inline-flex items-center gap-2 text-[13px] text-fg2">${ph(icon, "text-[17px] text-muted")}${label}</span><span class="text-[15px] font-semibold tnum text-fg">${fmt(n)}</span></div>`;
    B.innerHTML = `<details open class="card p-0 overflow-hidden group"><summary class="flex items-center justify-between px-5 py-3.5 cursor-pointer list-none text-[14px] font-medium text-fg">Solution Details${ph("caret-down", "text-[15px] text-muted transition-transform group-open:rotate-180")}</summary>
        <div class="grid grid-cols-1 md:grid-cols-[260px_1fr] gap-4 md:gap-0 px-5 pb-5">
          <div class="md:pr-5 md:border-r border-border">${statBox("monitor", "Impacted Assets", S.assets)}${statBox("plugs-connected", "Services", S.services)}${statBox("bug", "Vulnerabilities", S.members_detail.length)}${statBox("identification-badge", "CVEs", S.cves)}</div>
          <div class="md:pl-5"><div class="text-[13px] font-medium text-fg mb-1.5">Description</div><p class="text-[13px] text-fg2 leading-relaxed">${esc(S.summary)}</p>
            <div class="mt-3 grid grid-cols-2 sm:grid-cols-4 gap-2 text-[12px]">${[["Risk score", fmt(S.risk)], ["Highest CVSS", S.cvss != null ? Number(S.cvss).toFixed(1) : "—"], ["Highest EPSS", S.epss != null ? (S.epss * 100).toFixed(1) + "%" : "—"], ["SLA due", S.sla_due ? dshort(S.sla_due) : "—"]]
              .map(([l, x]) => `<div class="rounded-lg bg-surface2/70 px-3 py-2"><div class="text-muted">${l}</div><div class="text-[14px] font-semibold text-fg tnum mt-0.5">${esc(x)}</div></div>`).join("")}</div></div></div></details>
      <div class="mt-5 border-b border-border flex overflow-x-auto" role="tablist">${[["overview", "wrench", "Overview"], ["assets", "monitor", `Impacted Assets (${fmt(S.assets)})`], ["findings", "bug", `Findings (${fmt(S.members_detail.length)})`]]
        .map(([k, icn, l]) => `<button type="button" role="tab" data-st="${k}" class="flex-1 min-w-[150px] h-12 inline-flex items-center justify-center gap-2 text-[13.5px] border-b-2 -mb-px transition-colors">${ph(icn, "text-[17px]")}${l}</button>`).join("")}</div>
      <div data-spanel class="pt-4"></div>`;
    const P = B.querySelector("[data-spanel]");
    const show = (t) => {
      B.querySelectorAll("[data-st]").forEach((b) => { const on = b.dataset.st === t; b.setAttribute("aria-selected", on); b.className = b.className.replace(/ (border-fg text-fg font-semibold|border-transparent text-fg2 hover:text-fg)/g, "") + (on ? " border-fg text-fg font-semibold" : " border-transparent text-fg2 hover:text-fg"); });
      if (t === "assets") return assetsTab(P, sid, S);
      if (t === "findings") return findingsTab(P, S);
      return overviewTab(P, S, sid, onChange);
    };
    B.querySelectorAll("[data-st]").forEach((b) => b.onclick = () => show(b.dataset.st));
    show(tab);
  }

  function overviewTab(P, S, sid, onChange) {
    const admin = isAdmin();
    P.innerHTML = `<div class="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-5">
      <div class="space-y-5">
        <section><h3 class="text-[13.5px] font-semibold text-fg mb-2">Remediation steps</h3>
          <ol class="space-y-2">${(S.steps.length ? S.steps : ["Review each impacted asset and apply the vendor's fix or mitigation."]).map((s, i) => `<li class="flex gap-3 rounded-lg border border-border bg-surface px-3.5 py-2.5"><span class="size-6 rounded-md bg-accent/10 text-accent grid place-items-center text-[12px] font-semibold shrink-0">${i + 1}</span><span class="text-[13px] text-fg2 leading-relaxed">${esc(s)}</span></li>`).join("")}</ol></section>
        ${S.why.length ? `<section><h3 class="text-[13.5px] font-semibold text-fg mb-2">Why it matters</h3><ul class="space-y-1.5 text-[13px] text-fg2 leading-relaxed list-disc pl-5">${S.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></section>` : ""}
        <section><h3 class="text-[13.5px] font-semibold text-fg mb-2">How the risk score adds up</h3>
          <p class="text-[12.5px] text-muted leading-relaxed">Each impacted finding scores 0–10 from CVSS, EPSS, KEV and whether it sits on an exposed remote-access or database service; the solution's ${fmt(S.risk)} is the sum over ${plural(S.findings, "finding")}. Weights: <a href="#riskconfig" class="text-accent hover:underline">Risk configuration</a>.</p></section></div>
      <aside class="card p-4 space-y-3 h-fit"><h3 class="text-[13.5px] font-semibold text-fg">Ownership</h3>
        <label class="block"><span class="text-[12px] text-fg2">Owner</span><input data-own maxlength="120" value="${esc(S.owner)}" ${admin ? "" : "disabled"} placeholder="Team or person" class="${inpCls} mt-1 disabled:opacity-60"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Status</span><select data-sts ${admin ? "" : "disabled"} class="${selCls} w-full mt-1 disabled:opacity-60">${SOL_ST.map(([k, l]) => `<option value="${k}" ${S.status === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <label class="block"><span class="text-[12px] text-fg2">Due date</span><input data-due type="date" value="${esc((S.due_at || "").slice(0, 10))}" ${admin ? "" : "disabled"} class="${inpCls} mt-1 disabled:opacity-60"/></label>
        ${admin ? `<button type="button" data-save class="btn btn-accent h-9 w-full text-[13px]">Save</button>` : `<p class="text-[12px] text-muted">Only an administrator can assign solutions.</p>`}
        <dl class="pt-2 border-t border-border grid grid-cols-2 gap-y-1.5 text-[12px]"><dt class="text-muted">First seen</dt><dd class="text-fg2 text-right">${esc(dform(S.first_seen))}</dd><dt class="text-muted">Last seen</dt><dd class="text-fg2 text-right">${esc(dform(S.last_seen))}</dd><dt class="text-muted">New in last scan</dt><dd class="text-fg2 text-right tnum">${fmt(S.new)}</dd></dl></aside></div>`;
    const sv = P.querySelector("[data-save]");
    if (sv) sv.onclick = async () => {
      try {
        await api(`/remediation/sol-${sid}`, { method: "POST", body: { owner: P.querySelector("[data-own]").value.trim(), status: P.querySelector("[data-sts]").value,
          due_at: P.querySelector("[data-due]").value, title: S.title, severity: S.severity, category: S.type } });
        toast("Solution updated"); onChange && onChange();
      } catch (e) { toast(e.message, true); }
    };
  }

  async function assetsTab(P, sid, S) {
    const A = { q: "", page: 1, sort: "score", dir: "" };
    P.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-3"><div class="relative flex-1 min-w-[200px] max-w-[340px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input data-aq placeholder="Search assets, ports, products, proof" aria-label="Search impacted assets" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-borderStrong"/></div>
      <span class="ml-auto text-[12px] text-muted">One row per affected endpoint · proof is what the scan recorded there.</span></div>
      <div class="rounded-xl border border-border overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[820px] table-fixed text-[12.5px]"><thead><tr class="border-b border-border text-left bg-surface2/50">
        ${[["asset", "Asset Name", "width:19%"], ["port", "Port", "width:8%"], ["target", "Seed", "width:12%"], ["", "Product / detail", "width:16%"], ["", "Findings", "width:14%"], ["", "Proof", ""], ["score", "Risk", "width:7%"], ["first_seen", "First seen", "width:9%"]]
          .map(([k, l, w]) => `<th style="${w}" class="px-3 py-2.5 font-medium text-fg2 whitespace-nowrap">${k ? `<button type="button" data-as="${k}" class="hover:text-fg">${l}</button>` : l}</th>`).join("")}</tr></thead><tbody data-ab></tbody></table></div>
        <div data-af class="flex items-center justify-between gap-3 px-4 py-2.5 border-t border-border text-[12px] text-muted"></div></div>`;
    const load = async () => {
      let d;
      try { d = (await api(`/remed/solutions/${encodeURIComponent(sid)}?` + qs({ q: A.q, page: A.page, size: 25, sort: A.sort, dir: A.dir }))).assets_page; } catch (e) { return toast(e.message, true); }
      P.querySelector("[data-ab]").innerHTML = d.rows.length ? d.rows.map((r) => `<tr class="border-b border-border/70 last:border-0 align-top">
          <td class="px-3 py-2.5 min-w-0">${r.ip ? `<a href="#" data-host="${esc(r.ip)}" class="font-mono text-[12.5px] text-accent hover:underline">${esc(r.ip)}</a>` : `<span class="font-mono text-[12.5px] text-fg">${esc(r.asset)}</span>`}${r.hostname ? `<div class="text-[11.5px] text-muted truncate" title="${esc(r.hostname)}">${esc(r.hostname)}</div>` : ""}</td>
          <td class="px-3 py-2.5 tnum text-fg2">${r.port != null ? esc(r.port) : "—"}</td>
          <td class="px-3 py-2.5 text-fg2 truncate" title="${esc(r.target)}">${esc(r.target || "—")}</td>
          <td class="px-3 py-2.5 text-fg2 truncate" title="${esc(r.detail)}">${esc(r.detail || "—")}</td>
          <td class="px-3 py-2.5"><div class="flex flex-wrap gap-1">${r.findings.slice(0, 3).map((f) => `<span class="rounded-md bg-surface2 border border-border px-1.5 py-0.5 text-[11px] text-fg2 font-mono truncate max-w-full" title="${esc(f)}">${esc(f)}</span>`).join("")}${r.kev ? kevPill() : ""}</div></td>
          <td class="px-3 py-2.5 text-fg2 leading-snug"><span class="line-clamp-2" title="${esc(r.proof)}">${esc(r.proof || "—")}</span></td>
          <td class="px-3 py-2.5">${scorePill(r.score)}</td>
          <td class="px-3 py-2.5 text-fg2 whitespace-nowrap">${esc(dshort(r.first_seen))}</td></tr>`).join("")
        : `<tr><td colspan="8" class="px-4 py-10 text-center text-muted">No impacted asset matches.</td></tr>`;
      pager(P.querySelector("[data-af]"), d.page, d.size, d.total, (pg) => { A.page = pg; load(); });
    };
    let t;
    P.querySelector("[data-aq]").oninput = (e) => { clearTimeout(t); t = setTimeout(() => { A.q = e.target.value.trim(); A.page = 1; load(); }, 250); };
    P.querySelectorAll("[data-as]").forEach((b) => b.onclick = () => { const k = b.dataset.as; A.dir = A.sort === k && A.dir !== "asc" ? "asc" : k === "score" ? "" : (A.sort === k ? "desc" : "asc"); A.sort = k; A.page = 1; load(); });
    load();
  }

  function findingsTab(P, S) {
    const link = (m) => m.kind === "finding" ? `#vulns?cve_id=${encodeURIComponent(m.vuln_id)}` : `#risks?status=open&open=${encodeURIComponent(m.key)}`;
    P.innerHTML = `<div class="rounded-xl border border-border overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[760px] table-fixed text-[12.5px]"><thead><tr class="border-b border-border text-left bg-surface2/50">
      ${[["Vulnerability", ""], ["Severity", "width:11%"], ["Category", "width:13%"], ["CVSS", "width:8%"], ["EPSS", "width:15%"], ["KEV", "width:8%"], ["Assets", "width:8%"], ["", "width:44px"]].map(([l, w]) => `<th style="${w}" class="px-3 py-2.5 font-medium text-fg2">${l}</th>`).join("")}</tr></thead>
      <tbody>${S.members_detail.map((m) => `<tr class="border-b border-border/70 last:border-0">
        <td class="px-3 py-2.5 min-w-0"><div class="text-fg font-medium truncate" title="${esc(m.name)}">${esc(m.name)}</div><div class="text-[11.5px] text-muted font-mono truncate">${esc(m.vuln_id || m.key)}${m.kind === "exposure" ? " · derived exposure" : ""}</div></td>
        <td class="px-3 py-2.5">${sevPill(m.severity)}</td><td class="px-3 py-2.5 text-fg2 truncate">${esc(m.category_label || "")}</td>
        <td class="px-3 py-2.5">${cvssPill(m.cvss)}</td><td class="px-3 py-2.5">${epssBar(m.epss)}</td><td class="px-3 py-2.5">${m.kev ? kevPill() : `<span class="text-muted">—</span>`}</td>
        <td class="px-3 py-2.5 tnum text-fg2">${fmt(m.affected)}</td>
        <td class="px-2 py-2.5"><a href="${link(m)}" class="size-7 grid place-items-center rounded-md hover:bg-surface2 text-muted hover:text-accent" title="Open in ${m.kind === "finding" ? "Vulnerabilities" : "Risks"}">${ph("arrow-square-out", "text-[14px]")}</a></td></tr>`).join("")}</tbody></table></div></div>`;
  }

  window.REMED = { openSolution, planDialog, drawer, tabStrip, pager, sevPill, priPill, kevPill, cvssPill, epssBar, scorePill, statusPill, segBtn, kfmt, qs, download, isAdmin, PRI, PRI_BORDER, SEVS, PLAN_ST, inpCls, selCls, info };
  VIEWS.remediation = hubView;
  if (!NAV.some((n) => n[0] === "remediation")) {
    const at = NAV.findIndex((n) => n[0] === "vulns");
    NAV.splice(at < 0 ? NAV.length : at + 1, 0,
      ["remediation", "Remediation Hub", "Risk", "first-aid-kit", "Open findings and exposures grouped into the remediation actions that fix them, ranked by the risk each one removes."]);
  }
})();
