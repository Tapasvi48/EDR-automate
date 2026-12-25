/* seeds.js — Attack Surface → Discovery Seeds (route #seeds; loads after app.js).
   Tabs: Seeds (Seed Data summary + All Seeds table), Dynamic Seed Queries (seed sources derived from the console's own
   data, each with an Active / Inactive flag) and External Discoveries (review queue: accept / reject what the seeds led
   to). A seed's Assets count opens the list of every host inside it, with its open ports.
   Backend: easm/ui_seeds.py (/api/easm/discovery/*). Seeds are still added / edited / scanned / deleted through the
   existing /targets and /scan endpoints. */
(function () {
  if (typeof VIEWS === "undefined") return;
  const isAdmin = () => typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
  const S = (state.sd = state.sd || { seedPage: 1, seedSize: 25, view: "all", filters: [], q: "", qSort: "name", qDir: "asc",
    dPage: 1, dSize: 25, dSort: "first_seen", dDir: "desc", dSel: [], dF: {}, dQ: "" });
  const TABS = [["seeds", "Seeds"], ["queries", "Dynamic Seed Queries"], ["discoveries", "External Discoveries"]];
  const pill = (text, tone) => {
    const c = { good: "bg-good/15 text-good", bad: "bg-crit/10 text-crit", info: "bg-accent/10 text-accent", mute: "bg-surface2 text-fg2", warn: "bg-warn/15 text-warn" }[tone] || "bg-surface2 text-fg2";
    return `<span class="inline-flex items-center rounded-full px-2.5 py-0.5 text-[12px] font-medium whitespace-nowrap ${c}">${esc(text)}</span>`;
  };
  const iconBtn = (id, icon, title) => `<button id="${id}" type="button" title="${esc(title)}" aria-label="${esc(title)}" class="size-8 grid place-items-center rounded-md text-fg2 hover:bg-surface2 hover:text-fg transition-colors">${ph(icon, "text-[17px]")}</button>`;
  const nowLabel = () => { const d = new Date(); return `Today ${d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}`; };
  const csvCell = (x) => { const s = String(x == null ? "" : x); const t = /^[=+\-@]/.test(s) ? "'" + s : s; return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
  const saveCsv = (name, header, rows) => {
    const blob = new Blob([[header, ...rows].map((r) => r.map(csvCell).join(",")).join("\n")], { type: "text/csv" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.append(a); a.click(); a.remove();
  };
  const download = (path, label) => (window.EX && EX.download ? EX.download(path, label) : (location.href = "/api/easm" + path));
  const sevMark = (s) => {
    const m = { critical: ["diamond-fill", "text-crit", "Critical"], high: ["diamond-fill", "text-serious", "High"], medium: ["square-fill", "text-warn", "Medium"],
      low: ["circle-fill", "text-info", "Low"], info: ["circle-fill", "text-muted", "Info"] }[s] || ["info", "text-muted", "Unspecified"];
    return `<span class="inline-flex items-center gap-1.5 whitespace-nowrap">${ph(m[0], `${m[1]} text-[12px]`)}<span class="text-fg">${m[2]}</span></span>`;
  };
  const reviewPill = (s) => s === "accepted" ? pill("Accepted", "good") : s === "rejected" ? pill("Rejected", "bad") : pill("Not Reviewed", "info");
  /* the scan profile each seed runs: GET /policies/seeds (scan_profile, scheduled_profile_name …; "" = the cadence
     default) and the profiles a seed can pick (GET /scan/profiles). Changed with PUT /targets/{id} {scan_profile}. */
  const sdRow = (t) => ((state.sdProf || {}).map || {})[String(t.id)] || {};
  const profOf = (t) => { const r = sdRow(t); return r.scan_profile_missing ? "" : r.scan_profile || ""; };
  const profOpts = () => state.scanProfiles || [];
  const profName = (k, short) => { if (!k) { const w = (state.sdProf || {}).weekly || "the Weekly scan's"; return short ? "Default" : `Default (${w})`; }
    return (profOpts().find((o) => o.key === k) || {}).label || k; };
  const profSelect = (t, cls = "w-[112px]", short = true) => `<select data-sdprof="${t.id}" aria-label="Scan profile for ${esc(t.value)}" title="${esc(`The scan profile this seed runs. Default = the Weekly scan's profile when scheduled (${(state.sdProf || {}).weekly || "Weekly"}), the On-demand scan's on Scan now`)}" class="h-7 rounded-md border ${profOf(t) ? "border-accent/40 text-accent font-medium" : "border-border text-fg2"} bg-surface px-1.5 text-[12px] outline-none ${cls}">
      <option value="" ${profOf(t) ? "" : "selected"}>${esc(profName("", short))}</option>${profOpts().map((o) => `<option value="${esc(o.key)}" ${o.key === profOf(t) ? "selected" : ""}>${esc(o.label)}${o.builtin === false ? " (saved)" : ""}</option>`).join("")}</select>`;
  const profCell = (t) => isAdmin() ? profSelect(t) : `<span class="block truncate max-w-[112px] ${profOf(t) ? "text-accent font-medium" : "text-fg2"}" title="${esc(profName(profOf(t)))}">${esc(profName(profOf(t), true))}</span>`;
  async function loadSeedProfiles() {
    const [r] = await Promise.all([api("/policies/seeds").catch(() => null), typeof loadScanProfiles === "function" ? loadScanProfiles() : null]);
    if (!r) return;
    const map = Object.fromEntries((r.seeds || []).map((x) => [String(x.id), x]));
    const any = (r.seeds || []).find((x) => x.scheduled_source !== "seed");
    state.sdProf = { map, weekly: any ? any.scheduled_profile_name : ((state.sdProf || {}).weekly || "") };
  }
  async function setSeedProfile(t, key, sel) {
    const prev = profOf(t);
    try { await api(`/targets/${t.id}`, { method: "PUT", body: { scan_profile: key } });
      const r = sdRow(t); r.scan_profile = key; r.scan_profile_missing = false; state.sdProf = state.sdProf || { map: {} }; state.sdProf.map[String(t.id)] = r;
      toast(key ? `${t.value} runs the ${profName(key)} profile` : `${t.value} uses the default profile again`); return true; }
    catch (e) { toast(e.message, true); if (sel) sel.value = prev; return false; }
  }
  const bindProf = (root, list) => root.querySelectorAll("[data-sdprof]").forEach((x) => x.onchange = async () => {
    const t = list.find((s) => s.id === +x.dataset.sdprof); if (!t) return;
    // every picker of this seed follows (the side panel's and the table row's: the row kept the old profile)
    if (await setSeedProfile(t, x.value, x)) document.querySelectorAll(`[data-sdprof="${t.id}"]`).forEach((y) => { y.value = x.value;
      y.classList.toggle("text-accent", !!x.value); y.classList.toggle("font-medium", !!x.value); y.classList.toggle("border-accent/40", !!x.value); y.classList.toggle("text-fg2", !x.value); y.classList.toggle("border-border", !x.value); });
  });

  /* ------------------------------------------------------------------ page shell */
  async function seedsView(v) {
    const rq = state.routeQuery || {};
    const tab = TABS.some(([k]) => k === rq.tab) ? rq.tab : "seeds";
    v.innerHTML = `<div class="anim space-y-4">
      <div class="flex items-end justify-between gap-3 border-b border-border">
        <div class="flex overflow-x-auto" role="tablist">${TABS.map(([k, l]) => `<button role="tab" aria-selected="${k === tab}" data-sdtab="${k}" class="r7tab ${k === tab ? "on" : ""} shrink-0 !text-[14.5px] !mr-7">${l}</button>`).join("")}</div>
        ${isAdmin() ? `<button id="sd-add" aria-label="Add seeds" class="mb-2 shrink-0 inline-flex items-center gap-1.5 h-9 px-4 rounded-lg bg-fg text-surface text-[13px] font-semibold hover:opacity-90 transition-opacity">${ph("plus", "text-[14px]")}<span class="hidden sm:inline">Seeds</span></button>` : ""}</div>
      <div id="sd-body"></div></div>`;
    v.querySelectorAll("[data-sdtab]").forEach((b) => b.onclick = () => { location.hash = b.dataset.sdtab === "seeds" ? "#seeds" : `#seeds?tab=${b.dataset.sdtab}`; });
    const add = $("#sd-add", v); if (add) add.onclick = () => openAddPanel(() => { if (state.route === "seeds") render(); });
    const body = $("#sd-body", v);
    if (tab === "queries") return queriesTab(body);
    if (tab === "discoveries") return discoveriesTab(body);
    await seedsTab(body);
    if (rq.seed) { const t = (state.sdSeeds || []).find((x) => String(x.id) === String(rq.seed)); if (t) openSeedAssets(t); }
    else if (rq.add === "1" && isAdmin()) openAddPanel(() => { if (state.route === "seeds") render(); });
  }

  /* ------------------------------------------------------------------ Seeds tab */
  const VIEWS_ = [["all", "All Seeds"], ["allowed", "Allowed seeds"], ["blocked", "Blocked seeds"], ["domains", "Domain seeds"], ["ranges", "IP ranges and addresses"], ["empty", "Seeds with no assets"]];
  const FILTER_KEYS = [["type", "Type"], ["source", "Seed Source"], ["status", "Status"], ["tag", "Tag"]];
  /* every column of the seeds table filters over the whole seed list (values with counts, search, Only, several,
     contains — the shared AQ.valuePop); a column's value(s) per seed: */
  const SD_COLS = [["seed", "Seed", "pl-4 pr-2"], ["type", "Type", "px-2"], ["source", "Seed Source", "px-2"], ["desc", "Description", "px-2"],
    ["assets", "Assets", "px-2 text-right"], ["last", "Last discovery", "px-2"], ["tags", "Tags", "px-2"], ["profile", "Scan profile", "px-2"], ["status", "Status", "px-2"]];
  const sdVal = (t, k) => ({ seed: [t.value], type: [t.type], source: [(t.source || {}).label || ""], desc: [t.note || (t.label && t.label !== t.value ? t.label : "")],
    assets: [String(t.assets || 0)], last: [t.running ? "Running" : t.last_discovery ? String(t.last_discovery).slice(0, 10) : "Never"], tags: (t.tags_list || []).length ? t.tags_list : [""],
    profile: [profName(profOf(t), true)], status: [t.status === "allowed" ? "Allowed" : "Blocked"] })[k].map((x) => String(x == null ? "" : x));
  const sdColOk = (t, cols, skip) => Object.entries(cols).every(([k, f]) => k === skip || !f || ((!(f.vals || []).length || sdVal(t, k).some((x) => f.vals.includes(x === "" ? "__empty__" : x)))
    && (!f.text || sdVal(t, k).some((x) => x.toLowerCase().includes(f.text.toLowerCase())))));
  /* the seeds table's view, search, filters and column funnels live in the address (#seeds?view=…&q=…&f_type=…&cf_tags=a|b):
     a reload, a shared link and Back / Forward land on the same list (they used to live only in memory) */
  const sdReadUrl = () => {
    const rq = state.routeQuery || {};
    S.view = VIEWS_.some(([k]) => k === rq.view) ? rq.view : "all";
    S.q = String(rq.q || "");
    S.filters = Object.entries(rq).filter(([k, x]) => k.startsWith("f_") && x).map(([k, x]) => ({ key: k.slice(2), value: String(x) }));
    S.cols = {};
    Object.entries(rq).forEach(([k, x]) => { const m = /^c([fq])_(\w+)$/.exec(k); if (!m || !x || !SD_COLS.some((c) => c[0] === m[2])) return;
      const f = (S.cols[m[2]] = S.cols[m[2]] || { vals: [], text: "" }); if (m[1] === "f") f.vals = String(x).split("|").filter(Boolean); else f.text = String(x); });
  };
  let sdSig = null;
  const sdSyncUrl = () => {
    if (state.route !== "seeds" || (state.routeQuery || {}).tab) return;
    const u = new URLSearchParams();
    if (S.view !== "all") u.set("view", S.view);
    S.filters.forEach((f) => u.set("f_" + f.key, f.value));
    Object.entries(S.cols || {}).forEach(([k, f]) => { if (f && (f.vals || []).length) u.set("cf_" + k, f.vals.join("|")); if (f && f.text) u.set("cq_" + k, f.text); });
    const sig = u.toString();
    if (S.q) u.set("q", S.q);
    const qs = u.toString(), h = "#seeds" + (qs ? "?" + qs : "");
    if (h !== location.hash) { history[sdSig !== null && sig !== sdSig ? "pushState" : "replaceState"](null, "", h); state.routeQuery = Object.fromEntries(u); }
    sdSig = sig;
  };
  async function seedsTab(b) {
    sdReadUrl(); sdSig = null;
    b.innerHTML = `<div id="sd-summary" class="grid md:grid-cols-2 gap-4"><div class="skel h-[214px]"></div><div class="skel h-[214px]"></div></div>
      <div class="card overflow-hidden mt-4">
        <div class="flex flex-wrap items-center gap-2 px-4 pt-3 pb-2">
          <button id="sd-viewmenu" class="inline-flex items-center gap-2.5 h-9 pr-2 rounded-md hover:bg-surface2 transition-colors" title="Saved views">${ph("list", "text-[20px] text-fg2")}<span id="sd-viewname" class="text-[16px] font-semibold text-fg"></span>${ph("caret-down", "text-[12px] text-muted")}</button>
          <div class="ml-auto flex items-center gap-1 text-fg2">
            <span id="sd-time" class="text-[13px] text-fg2 mr-1 tnum hidden sm:inline">${nowLabel()}</span>${iconBtn("sd-refresh", "arrows-clockwise", "Refresh")}
            <span class="w-px h-5 bg-border mx-1"></span>${iconBtn("sd-openassets", "arrow-square-out", "Open every seed's assets in Assets")}${iconBtn("sd-csv", "download-simple", "Download these seeds as CSV")}${iconBtn("sd-full", "arrows-out-simple", "Full width")}</div></div>
        <div class="flex flex-wrap items-center gap-2 px-4 pb-3">
          <button id="sd-addfilter" class="inline-flex items-center gap-1 h-8 px-3 rounded-lg border border-border text-[12.5px] font-medium text-fg2 hover:border-borderStrong hover:text-fg transition-colors">${ph("plus", "text-[12px]")}Filter</button>
          <span id="sd-chips" class="flex flex-wrap items-center gap-1.5"></span>
          <div class="relative ml-auto w-full sm:w-[260px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="sd-q" type="search" value="${esc(S.q)}" placeholder="Search seeds" class="h-8 w-full rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></div></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px] min-w-[1040px]"><thead><tr class="border-y border-border text-left">
          ${SD_COLS.map(([k, l, cls]) => `<th class="${cls} py-2.5 whitespace-nowrap">${l}<button type="button" data-sdcf="${k}" class="aq-fbtn ml-1 align-middle" title="Filter ${l}" aria-label="Filter ${l}">${ph("funnel", "text-[13px]")}</button></th>`).join("")}<th class="pl-2 pr-4 py-2.5 w-10 text-right">${ph("columns", "text-[15px]")}</th></tr></thead>
          <tbody id="sd-rows">${typeof skelRows === "function" ? skelRows(9) : ""}</tbody></table></div>
        <div id="sd-foot" class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-border text-[12.5px] text-fg2"></div></div>`;
    let data;
    const profP = loadSeedProfiles().catch(() => null);
    try { data = await api("/discovery/seeds"); await profP; }
    catch (e) { if (!viewStale(b)) $("#sd-rows", b).innerHTML = `<tr><td colspan="10" class="px-4 py-10 text-center text-crit">${esc(e.message)}</td></tr>`; return; }
    if (viewStale(b)) return;
    state.sdSeeds = data.rows || [];
    paintSummary($("#sd-summary", b), data.summary || {});
    const all = state.sdSeeds;
    const filtered = () => {
      const q = S.q.toLowerCase();
      return all.filter((t) => {
        if (S.view === "allowed" && t.status !== "allowed") return false;
        if (S.view === "blocked" && t.status !== "blocked") return false;
        if (S.view === "domains" && !/Domain/.test(t.type)) return false;
        if (S.view === "ranges" && /Domain/.test(t.type)) return false;
        if (S.view === "empty" && t.assets) return false;
        for (const f of S.filters) {
          const val = f.key === "type" ? t.type : f.key === "source" ? (t.source || {}).label : f.key === "status" ? (t.status === "allowed" ? "Allowed" : "Blocked") : null;
          if (f.key === "tag") { if (!(t.tags_list || []).includes(f.value)) return false; } else if (val !== f.value) return false;
        }
        if (!sdColOk(t, S.cols || {})) return false;
        return !q || [t.value, t.label, t.note, t.tags, t.type, (t.source || {}).label, t.owner].some((x) => String(x || "").toLowerCase().includes(q));
      });
    };
    const draw = () => {
      sdSyncUrl();
      const rows = filtered(), total = rows.length, pages = Math.max(1, Math.ceil(total / S.seedSize));
      if (S.seedPage > pages) S.seedPage = pages;
      const from = total ? (S.seedPage - 1) * S.seedSize : 0, page = rows.slice(from, from + S.seedSize);
      $("#sd-viewname", b).textContent = (VIEWS_.find(([k]) => k === S.view) || VIEWS_[0])[1];
      $("#sd-chips", b).innerHTML = S.filters.map((f, i) => `<span class="inline-flex items-center gap-1 h-7 pl-2.5 pr-1 rounded-md bg-accent/10 text-accent text-[12px]">${esc((FILTER_KEYS.find(([k]) => k === f.key) || [0, f.key])[1])}: <b class="font-semibold">${esc(f.value)}</b><button data-chipx="${i}" class="size-5 grid place-items-center rounded hover:bg-accent/15" aria-label="Remove filter">${ph("x", "text-[11px]")}</button></span>`).join("");
      $("#sd-chips", b).querySelectorAll("[data-chipx]").forEach((x) => x.onclick = () => { S.filters.splice(+x.dataset.chipx, 1); S.seedPage = 1; draw(); });
      const cols = S.cols || {}, lab = (k) => (SD_COLS.find((c) => c[0] === k) || [k, k])[1];
      $("#sd-chips", b).insertAdjacentHTML("beforeend", Object.entries(cols).filter(([, f]) => f && ((f.vals || []).length || f.text)).map(([k, f]) => `<span class="aq-pill"><span class="k">${esc(lab(k))}${(f.vals || []).length ? "" : " contains"}</span><span class="v">${esc((f.vals || []).length ? f.vals.map((x) => (x === "__empty__" ? "(blank)" : x)).slice(0, 2).join(", ") + (f.vals.length > 2 ? ` +${f.vals.length - 2}` : "") : `“${f.text}”`)}</span><button type="button" class="x" data-sdcx="${k}" aria-label="Remove filter">${ph("x-circle", "text-[14px]")}</button></span>`).join(""));
      $("#sd-chips", b).querySelectorAll("[data-sdcx]").forEach((x) => x.onclick = () => { delete cols[x.dataset.sdcx]; S.seedPage = 1; draw(); });
      b.querySelectorAll("[data-sdcf]").forEach((x) => { const f = cols[x.dataset.sdcf]; const on = !!(f && ((f.vals || []).length || f.text)); x.classList.toggle("on", on); x.innerHTML = ph(on ? "funnel-fill" : "funnel", "text-[13px]"); });
      $("#sd-rows", b).innerHTML = page.length ? page.map(seedRow).join("") : `<tr><td colspan="10" class="px-4 py-12 text-center text-[13px] text-muted">${all.length ? "No seeds match this view." : `No seeds yet.${isAdmin() ? ` <button data-addfirst class="text-accent font-medium hover:underline">Add your first seeds</button>` : ""}`}</td></tr>`;
      const af = $("[data-addfirst]", b); if (af) af.onclick = () => $("#sd-add").click();
      $("#sd-foot", b).innerHTML = `<span class="tnum">${total ? `${fmt(from + 1)} – ${fmt(from + page.length)} of ${fmt(total)}` : "0 of 0"}</span>
        <div class="flex items-center gap-2"><label class="inline-flex items-center gap-1.5">Rows<select id="sd-size" class="h-8 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100].map((n) => `<option ${n === S.seedSize ? "selected" : ""}>${n}</option>`).join("")}</select></label>
          <input id="sd-pageno" value="${S.seedPage}" inputmode="numeric" aria-label="Page" class="h-8 w-12 rounded-md border border-border bg-surface text-center text-[12.5px] tnum"/><span class="tnum whitespace-nowrap">of ${fmt(pages)} page${pages === 1 ? "" : "s"}</span>
          ${[["first", "caret-line-left", 1], ["prev", "caret-left", S.seedPage - 1], ["next", "caret-right", S.seedPage + 1], ["last", "caret-line-right", pages]].map(([k, ic, to]) => `<button data-pg="${to}" ${to < 1 || to > pages || to === S.seedPage ? "disabled" : ""} aria-label="${k} page" class="size-8 grid place-items-center rounded-md text-fg2 hover:bg-surface2 disabled:opacity-30 disabled:hover:bg-transparent">${ph(ic, "text-[15px]")}</button>`).join("")}</div>`;
      $("#sd-foot", b).querySelectorAll("[data-pg]").forEach((x) => x.onclick = () => { S.seedPage = +x.dataset.pg; draw(); });
      $("#sd-size", b).onchange = (e) => { S.seedSize = +e.target.value; S.seedPage = 1; draw(); };
      $("#sd-pageno", b).onchange = (e) => { const n = parseInt(e.target.value, 10); if (n >= 1 && n <= pages) { S.seedPage = n; draw(); } else e.target.value = S.seedPage; };
      $("#sd-rows", b).querySelectorAll("[data-sdassets]").forEach((x) => x.onclick = (e) => { e.preventDefault(); const t = all.find((s) => s.id === +x.dataset.sdassets); if (t) openSeedAssets(t); });
      $("#sd-rows", b).querySelectorAll("[data-sdmenu]").forEach((x) => x.onclick = (e) => { e.stopPropagation(); const t = all.find((s) => s.id === +x.dataset.sdmenu); if (t) rowMenu(x, t); });
      bindProf($("#sd-rows", b), all);
      state.sdVisible = rows;
    };
    $("#sd-viewmenu", b).onclick = (e) => {
      const pop = qsMenu(e.currentTarget, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Views</div>` + VIEWS_.map(([k, l]) => `<button data-v="${k}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 ${k === S.view ? "text-accent font-medium" : ""}">${ph(k === S.view ? "check" : "list-bullets", "text-[14px]")}${esc(l)} <span class="ml-auto text-muted tnum text-[12px]">${fmt(all.filter((t) => k === "all" || (k === "allowed" ? t.status === "allowed" : k === "blocked" ? t.status === "blocked" : k === "domains" ? /Domain/.test(t.type) : k === "ranges" ? !/Domain/.test(t.type) : !t.assets)).length)}</span></button>`).join(""));
      pop.querySelectorAll("[data-v]").forEach((x) => x.onclick = () => { pop.remove(); S.view = x.dataset.v; S.seedPage = 1; draw(); });
    };
    $("#sd-addfilter", b).onclick = (e) => {
      const opts = { type: [...new Set(all.map((t) => t.type))], source: [...new Set(all.map((t) => (t.source || {}).label))], status: ["Allowed", "Blocked"], tag: [...new Set(all.flatMap((t) => t.tags_list || []))] };
      const pop = qsMenu(e.currentTarget, FILTER_KEYS.map(([k, l]) => `<div class="px-2 pt-2 pb-1 text-[11px] uppercase tracking-wide text-muted font-semibold">${l}</div>` + ((opts[k] || []).length ? opts[k].sort().map((val) => `<button data-fk="${k}" data-fv="${esc(val)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(val)}</button>`).join("") : `<div class="px-2 py-1 text-[12px] text-muted">none</div>`)).join(""));
      pop.style.maxHeight = "60vh"; pop.style.overflowY = "auto";
      pop.querySelectorAll("[data-fk]").forEach((x) => x.onclick = () => { pop.remove(); S.filters = S.filters.filter((f) => f.key !== x.dataset.fk).concat({ key: x.dataset.fk, value: x.dataset.fv }); S.seedPage = 1; draw(); });
    };
    b.querySelectorAll("[data-sdcf]").forEach((x) => x.onclick = (e) => {
      e.stopPropagation();
      const k = x.dataset.sdcf, cols = (S.cols = S.cols || {}), cur = cols[k] || {}, counts = {};
      all.filter((t) => sdColOk(t, cols, k)).forEach((t) => new Set(sdVal(t, k)).forEach((y) => { const v_ = y === "" ? "__empty__" : y; counts[v_] = (counts[v_] || 0) + 1; }));
      const values = Object.keys(counts).sort((a, c) => a.localeCompare(c, undefined, { numeric: true, sensitivity: "base" })).map((y) => ({ value: y, label: y === "__empty__" ? "(blank)" : y, n: counts[y] }));
      const set = (nf) => { if (nf && ((nf.vals || []).length || nf.text)) cols[k] = nf; else delete cols[k]; S.seedPage = 1; draw(); };
      AQ.valuePop(x, { title: (SD_COLS.find((c) => c[0] === k) || [k, k])[1], values, selected: cur.vals || [], contains: cur.text || "",
        onContains: (t) => set({ vals: (cols[k] || {}).vals || [], text: t }), onApply: (vals) => set({ vals, text: (cols[k] || {}).text || "" }), onReset: () => set(null) });
    });
    let tm; $("#sd-q", b).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); S.seedPage = 1; draw(); }, 150); };
    $("#sd-refresh", b).onclick = () => render();
    $("#sd-openassets", b).onclick = () => { location.hash = "#assets"; };
    $("#sd-full", b).onclick = () => { const main = b.closest("main") || document.body; main.classList.toggle("sd-wide"); document.querySelectorAll("#view").forEach((x) => { x.style.maxWidth = x.style.maxWidth ? "" : "none"; }); };
    $("#sd-csv", b).onclick = () => saveCsv("discovery-seeds.csv", ["Seed", "Label", "Type", "Seed source", "Description", "Assets", "Open ports", "Last discovery", "Tags", "Scan profile", "Status"],
      (state.sdVisible || []).map((t) => [t.value, t.label, t.type, (t.source || {}).label, t.note, t.assets, t.ports, t.last_discovery || "", t.tags, profName(profOf(t)), t.status]));
    draw();
  }

  function seedRow(t) {
    const tags = (t.tags_list || []).slice(0, 3).map((x) => `<span class="inline-flex items-center rounded-md border border-border px-1.5 py-px text-[11.5px] text-fg2 mr-1">${esc(x)}</span>`).join("") + ((t.tags_list || []).length > 3 ? `<span class="text-[11.5px] text-muted">+${t.tags_list.length - 3}</span>` : "");
    const desc = t.note || (t.label && t.label !== t.value ? t.label : "");
    return `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/50 align-middle">
      <td class="pl-4 pr-2 py-2.5"><button data-sdassets="${t.id}" class="text-left group"><span class="inline-flex items-center rounded-md bg-surface2 px-2 py-1 font-mono text-[12.5px] text-fg group-hover:text-accent transition-colors">${esc(t.value)}</span></button>
        ${t.label && t.label !== t.value ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[230px]" title="${esc(t.label)}">${esc(t.label)}</div>` : ""}</td>
      <td class="px-2 py-2.5 text-fg">${esc(t.type)}</td>
      <td class="px-2 py-2.5"><span class="inline-flex items-center gap-1.5 text-fg2 max-w-[190px]" title="${esc((t.source || {}).label || "")}">${ph((t.source || {}).icon || "user-circle", "text-[15px] text-muted shrink-0")}<span class="truncate">${esc((t.source || {}).label || "—")}</span></span></td>
      <td class="px-2 py-2.5 text-fg2"><span class="block truncate max-w-[200px]" title="${esc(desc)}">${esc(desc || "")}</span></td>
      <td class="px-2 py-2.5 text-right"><button data-sdassets="${t.id}" class="tnum font-semibold ${t.assets ? "text-accent hover:underline" : "text-muted"}" title="Show the ${fmt(t.assets)} live assets in this seed">${fmt(t.assets)}</button><div class="text-[11px] text-muted tnum">${plural(t.ports || 0, "port")}</div></td>
      <td class="px-2 py-2.5 text-fg2 whitespace-nowrap">${t.running ? `<span class="inline-flex items-center gap-1 text-accent">${ph("circle-notch", "spin text-[13px]")}Running</span>` : t.last_discovery ? `<span title="${esc(new Date(t.last_discovery).toLocaleString())}">${dform(t.last_discovery)}</span><div class="text-[11px] text-muted">${rel(t.last_discovery)}</div>` : '<span class="text-muted">Never</span>'}</td>
      <td class="px-2 py-2.5">${tags || '<span class="text-muted">—</span>'}</td>
      <td class="px-2 py-2">${profCell(t)}</td>
      <td class="px-2 py-2.5">${t.status === "allowed" ? pill("Allowed", "good") : pill("Blocked", "bad")}</td>
      <td class="pl-2 pr-4 py-2.5 text-right"><button data-sdmenu="${t.id}" class="size-8 inline-grid place-items-center rounded-md text-fg2 hover:bg-surface2" aria-label="Actions for ${esc(t.value)}">${ph("dots-three-vertical", "text-[18px]")}</button></td></tr>`;
  }

  function paintSummary(box, s) {
    const p = s.provided || {}, d = s.discovered || {};
    const row = (label, n, href) => `<div class="flex items-center justify-between px-5 h-[34px] border-t border-border/70 text-[13px]"><span class="text-fg2">${label}</span>${href && n ? `<a href="${href}" class="tnum font-semibold text-fg hover:text-accent">${fmt(n)}</a>` : `<span class="tnum font-semibold text-fg">${fmt(n || 0)}</span>`}</div>`;
    box.innerHTML = `<div class="card overflow-hidden"><div class="flex items-center justify-between px-5 h-[42px] bg-surface2/60"><span class="text-[13.5px] font-semibold text-fg">Seeds you provided</span><span class="tnum text-[14px] font-semibold text-fg">${fmt(p.total)}</span></div>
        ${row("IP addresses", p.ips)}${row("Domains", p.domains)}${row("CIDRs", p.cidrs)}${row("IP ranges", p.ranges)}${row("ASNs", p.asns)}</div>
      <div class="card overflow-hidden"><div class="flex items-center justify-between px-5 h-[42px] bg-accent/10"><span class="text-[13.5px] font-semibold text-accent">Total discovered assets</span><span class="tnum text-[14px] font-semibold text-accent">${fmt(d.total)}</span></div>
        ${row("IP addresses", d.ips, "#qips")}${row("Domains", d.domains, "#domains")}${row("Subdomains", d.subdomains, "#domains")}${row("Certificates", d.certificates, "#certificates")}${row("Open services", d.services, "#qservices")}</div>`;
  }

  /* ------------------------------------------------------------------ row actions */
  function rowMenu(anchor, t) {
    const adm = isAdmin();
    const item = (k, icon, label, cls = "") => `<button data-act="${k}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 ${cls}">${ph(icon, "text-[15px]")}${label}</button>`;
    const pop = qsMenu(anchor, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold truncate">${esc(t.value)}</div>
      ${adm && t.enabled ? item("scan", "play", "Run discovery now") : ""}${item("assets", "list-magnifying-glass", "View assets")}
      ${adm ? item("edit", "pencil-simple", "Edit") + item("toggle", t.enabled ? "prohibit" : "check-circle", t.enabled ? "Block (exclude from scans)" : "Allow (include in scans)") + `<div class="my-1 border-t border-border"></div>` + item("delete", "trash", "Delete seed…", "text-crit") : ""}`);
    pop.querySelectorAll("[data-act]").forEach((x) => x.onclick = () => {
      pop.remove();
      const a = x.dataset.act;
      if (a === "scan") return runDiscovery(t);
      if (a === "assets") return openSeedAssets(t);
      if (a === "edit") return editSeed(t);
      if (a === "toggle") return toggleSeed(t);
      if (a === "delete") return deleteSeed(t);
    });
  }
  async function runDiscovery(t) {
    const profiles = typeof loadScanProfiles === "function" ? await loadScanProfiles() : [];
    const pol = state.ondemandProfile && state.ondemandProfile !== "custom" && typeof profileLabel === "function" ? ` (${profileLabel(state.ondemandProfile)})` : "";
    const d = dialogShell({ title: `Run discovery on ${t.value}`, verb: "Start scan", icon: "play",
      body: `<p class="text-[12.5px] text-fg2 leading-relaxed">A full scan of this seed: passive discovery, port discovery, service identification and safe checks. Pick the profile for this run only${profOf(t) ? ` — this seed runs ${esc(profName(profOf(t)))}` : ""}.</p>
        <label class="block"><span class="text-[12px] text-fg2">Scan profile</span><select data-prof class="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none cursor-pointer">
          <option value="">On-demand policy${esc(pol)}</option>${(profiles || []).map((p) => `<option value="${esc(p.key)}" title="${esc(p.note || "")}" ${p.key === (profOf(t) || state.scanProfile) ? "selected" : ""}>${esc(p.label)} profile${p.key === profOf(t) ? " (this seed's)" : ""}</option>`).join("")}</select></label>
        <div class="text-[11.5px] text-muted">${plural(t.scope_size || 0, "address", "addresses")} in scope${t.scanner_name ? ` · runs on ${esc(t.scanner_name)}` : ""}.</div>` });
    d.form.onsubmit = async (e) => {
      e.preventDefault();
      const prof = d.form.querySelector("[data-prof]").value, body = { mode: "full", target_id: t.id };
      if (prof) body.profile = prof;
      try { const r = await api("/scan", { method: "POST", body }); d.close(); toast(r.ok === false ? (r.message || "Scan not started") : r.message ? `${t.value}: ${r.message}` : `Discovery started on ${t.value}${prof && typeof profileLabel === "function" ? ` (${profileLabel(prof)} profile)` : ""} — follow it in Scan Console`, r.ok === false);
        if (typeof pollStatus === "function") pollStatus(); }
      catch (err) { const p = d.form.querySelector("[data-err]"); p.textContent = err.message; p.classList.remove("hidden"); }
    };
  }
  function editSeed(t) {
    const inp = "mt-1.5 h-10 w-full rounded-xl border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong";
    const sched = [[0, "Manual only"], [1440, "Every day"], [10080, "Every week"], [43200, "Every 30 days"]];
    const d = dialogShell({ title: `Edit ${t.value}`, verb: "Save", icon: "pencil-simple",
      body: `<label class="block"><span class="text-[12px] text-fg2">Name</span><input data-k="label" value="${esc(t.label || "")}" class="${inp}"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Description</span><input data-k="note" value="${esc(t.note || "")}" placeholder="What this seed is" class="${inp}"/></label>
        <label class="block"><span class="text-[12px] text-fg2">Tags</span><input data-k="tags" value="${esc(t.tags || "")}" placeholder="comma separated" class="${inp}"/></label>
        <div class="grid grid-cols-2 gap-3"><label class="block"><span class="text-[12px] text-fg2">Owner</span><input data-k="owner" value="${esc(t.owner || "")}" class="${inp}"/></label>
          <label class="block"><span class="text-[12px] text-fg2">Max addresses scanned</span><input data-k="max_ips" type="number" min="1" max="1048576" value="${esc(t.max_ips || 1024)}" class="${inp} tnum"/></label></div>
        <label class="block"><span class="text-[12px] text-fg2">Repeat discovery</span><select data-k="schedule_minutes" class="${inp} cursor-pointer">${sched.map(([m, l]) => `<option value="${m}" ${+t.schedule_minutes === m ? "selected" : ""}>${l}</option>`).join("")}${sched.some(([m]) => m === +t.schedule_minutes) ? "" : `<option value="${esc(t.schedule_minutes)}" selected>Every ${esc(t.schedule_minutes)} minutes</option>`}</select></label>
        <label class="block"><span class="text-[12px] text-fg2">Scan profile</span><select data-editprof class="${inp} cursor-pointer"><option value="">${esc(profName(""))}</option>${profOpts().map((o) => `<option value="${esc(o.key)}" ${o.key === profOf(t) ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select></label>` });
    d.form.onsubmit = async (e) => {
      e.preventDefault();
      const body = {}; d.form.querySelectorAll("[data-k]").forEach((x) => { body[x.dataset.k] = x.type === "number" || x.dataset.k === "schedule_minutes" ? +x.value : x.value; });
      const prof = d.form.querySelector("[data-editprof]").value;
      try { if (prof !== profOf(t)) body.scan_profile = prof; await api(`/targets/${t.id}`, { method: "PUT", body }); d.close(); toast("Seed saved"); if (body.tags && typeof regTags === "function") regTags(body.tags); render(); }
      catch (err) { const p = d.form.querySelector("[data-err]"); p.textContent = err.message; p.classList.remove("hidden"); }
    };
  }
  async function toggleSeed(t) {
    const block = !!t.enabled;
    if (block && !(await askConfirm({ title: `Block ${t.value}?`, body: "A blocked seed stays in the list but is left out of every scan (Scan now, Scan all seeds and the repeat schedule) until you allow it again. Its assets and findings are kept.", verb: "Block seed", icon: "prohibit" }))) return;
    try { await api(`/targets/${t.id}`, { method: "PUT", body: { enabled: !block } }); toast(block ? `${t.value} blocked — left out of scans` : `${t.value} allowed`); render(); }
    catch (e) { toast(e.message, true); }
  }
  async function deleteSeed(t) {
    if (!(await askConfirm({ title: `Delete ${t.value}?`, danger: true, verb: "Delete seed",
      body: `This removes the seed and its scan results: ${plural(t.assets || 0, "live asset")} and their ports and findings, unless another seed still covers the same addresses. It cannot be undone.\n\nTo keep the data and only stop scanning it, Block the seed instead.` }))) return;
    try { await api(`/targets/${t.id}`, { method: "DELETE" }); toast(`${t.value} deleted`); render(); }
    catch (e) { toast(e.message, true); }
  }

  /* ------------------------------------------------------------------ right-side panel (token colours, dark-safe) */
  function sidePanel(o) {
    document.querySelectorAll(".sd-panel").forEach((e) => e.remove());
    const back = el(`<div class="sd-panel easm-drawer fixed inset-0 z-[70] bg-black/30"></div>`);
    const panel = el(`<aside role="dialog" aria-modal="true" aria-label="${esc(o.title)}" class="sd-panel easm-drawer fixed z-[75] top-0 right-0 bottom-0 flex flex-col bg-surface border-l border-border shadow-2xl" style="width:min(${o.width || 720}px,100vw)">
      <div class="px-5 pt-4 pb-3 border-b border-border shrink-0"><div class="flex items-start gap-2"><div class="min-w-0 flex-1">
        <div class="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-accent">${ph(o.icon || "crosshair", "text-[13px]")}${esc(o.eyebrow || "")}</div>
        <div class="text-[19px] font-semibold text-fg truncate mt-0.5" title="${esc(o.title)}">${esc(o.title)}</div>${o.sub ? `<div class="text-[12.5px] text-muted mt-0.5 truncate">${o.sub}</div>` : ""}</div>
        <button data-px class="size-9 grid place-items-center rounded-md text-muted hover:bg-surface2 shrink-0" aria-label="Close">${ph("x", "text-[18px]")}</button></div></div>
      <div data-pbody class="flex-1 overflow-y-auto"></div>${o.foot ? `<div data-pfoot class="shrink-0 border-t border-border px-5 py-3">${o.foot}</div>` : ""}</aside>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); if (o.onClose) o.onClose(); };
    back.onclick = close; panel.querySelector("[data-px]").onclick = close; escClose(panel, close);
    panel.querySelector("[data-pbody]").innerHTML = o.body || "";
    return { panel, close, body: panel.querySelector("[data-pbody]") };
  }

  /* ------------------------------------------------------------------ assets inside one seed */
  function openSeedAssets(t) {
    const st = { page: 1, size: 25, q: "", sort: "risk" };
    const p = sidePanel({ eyebrow: `${t.type || "Seed"} seed`, icon: "crosshair", title: t.value, width: 820,
      sub: `${esc(t.label && t.label !== t.value ? t.label + " · " : "")}${t.status === "blocked" || !t.enabled ? "Blocked" : "Allowed"}${t.owner ? " · owner " + esc(t.owner) : ""}`, body: "" });
    const tile = (label, val, sub) => `<div class="rounded-xl border border-border px-3.5 py-2.5 min-w-0"><div class="text-[11.5px] text-muted">${label}</div><div class="text-[18px] font-semibold tnum text-fg truncate">${val}</div>${sub ? `<div class="text-[11px] text-muted truncate">${sub}</div>` : ""}</div>`;
    p.body.innerHTML = `<div class="px-5 py-4 space-y-4">
      <div id="sa-tiles" class="grid grid-cols-2 sm:grid-cols-4 gap-2.5">${tile("Live assets", "…")}${tile("Open ports", "…")}${tile("Addresses in scope", fmt(t.scope_size || 0))}${tile("Last discovery", t.last_discovery ? rel(t.last_discovery) : "Never")}</div>
      <div class="flex flex-wrap items-center gap-2 rounded-xl border border-border px-3.5 py-2">${ph("sliders-horizontal", "text-[15px] text-accent")}<span class="text-[12.5px] text-fg2">Scan profile</span>
        ${isAdmin() ? profSelect(t, "h-8 max-w-[260px]", false) : `<span class="text-[12.5px] font-medium text-fg">${esc(profName(profOf(t)))}</span>`}
        <a href="#policies" class="ml-auto text-[12px] text-accent hover:underline">Edit profiles</a></div>
      <div class="flex flex-wrap items-center gap-2">
        ${isAdmin() && t.enabled ? `<button data-sa="scan" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5">${ph("play", "text-[13px]")}Run discovery now</button>` : ""}
        <a id="sa-open" href="#assets" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("arrow-square-out", "text-[14px]")}Open in Assets</a>
        ${isAdmin() ? `<button data-sa="edit" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("pencil-simple", "text-[14px]")}Edit</button>` : ""}
        <button data-sa="csv" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("download-simple", "text-[14px]")}Export CSV</button></div>
      <div class="flex flex-wrap items-center gap-2"><div class="relative flex-1 min-w-[200px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="sa-q" type="search" placeholder="Filter by IP, host name, port or service" class="h-9 w-full rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></div>
        <select id="sa-sort" class="h-9 rounded-lg border border-border bg-surface px-2 text-[12.5px]"><option value="risk">Riskiest first</option><option value="ports">Most ports</option><option value="ip">IP address</option><option value="last_seen">Last seen</option></select></div>
      <div class="rounded-xl border border-border overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[12.5px] min-w-[560px]"><thead><tr class="text-left border-b border-border"><th class="pl-3.5 pr-2 py-2">Asset</th><th class="px-2 py-2">Open ports</th><th class="px-2 py-2 text-right">Findings</th><th class="pl-2 pr-3.5 py-2">Last seen</th></tr></thead>
        <tbody id="sa-rows"><tr><td colspan="4" class="px-3.5 py-8 text-center text-muted">${ph("circle-notch", "spin text-accent mr-1.5")}Loading assets…</td></tr></tbody></table></div>
        <div id="sa-foot" class="flex items-center justify-between gap-2 px-3.5 py-2.5 border-t border-border text-[12px] text-fg2"></div></div>
      <div id="sa-subs"></div></div>`;
    const B = p.panel;
    bindProf(B, [t]);
    let seq = 0, last = null;
    const portChip = (x) => `<span class="inline-flex items-center gap-1 rounded-md border ${(x.risk || 0) >= 70 ? "border-crit/40 text-crit bg-crit/5" : "border-border text-fg2"} px-1.5 py-px text-[11.5px] font-mono whitespace-nowrap" title="${esc((x.service || "unknown service") + " · " + (x.proto || "tcp"))}">${x.port}<span class="text-muted">/${esc(x.proto || "tcp")}</span>${x.service ? `<span class="font-sans text-[11px] text-muted">${esc(x.service)}</span>` : ""}</span>`;
    const load = async () => {
      const my = ++seq;
      const qs = new URLSearchParams({ page: st.page, size: st.size, sort: st.sort, ...(st.q ? { q: st.q } : {}) });
      let d;
      try { d = await api(`/discovery/seeds/${t.id}/assets?${qs}`); }
      catch (e) { if (my === seq) $("#sa-rows", B).innerHTML = `<tr><td colspan="4" class="px-3.5 py-8 text-center text-crit">${esc(e.message)}</td></tr>`; return; }
      if (my !== seq || !B.isConnected) return;
      last = d;
      $("#sa-tiles", B).innerHTML = tile("Live assets", fmt(d.total), st.q ? "matching the filter" : "") + tile("Open ports", fmt(d.ports)) + tile("Addresses in scope", fmt(t.scope_size || (d.seed || {}).scope_size || 0)) + tile("Last discovery", t.last_discovery ? rel(t.last_discovery) : "Never", t.last_discovery ? dform(t.last_discovery) : "");
      $("#sa-open", B).href = d.assets_link || "#assets";
      $("#sa-rows", B).innerHTML = (d.rows || []).length ? d.rows.map((r) => {
        const ports = r.ports || [];
        return `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/50 align-top">
          <td class="pl-3.5 pr-2 py-2.5"><button data-saip="${esc(r.ip)}" class="font-mono text-[12.5px] text-fg hover:text-accent">${esc(r.ip)}</button>${r.hostname ? `<div class="text-[11px] text-muted truncate max-w-[220px]" title="${esc(r.hostname)}">${esc(r.hostname)}</div>` : ""}${r.asn ? `<div class="text-[11px] text-muted">${esc(r.asn)}${r.country ? " · " + esc(r.country) : ""}</div>` : ""}</td>
          <td class="px-2 py-2.5 whitespace-normal"><div class="flex flex-wrap gap-1 max-w-[380px]">${ports.slice(0, 10).map(portChip).join("")}${ports.length > 10 ? `<span class="text-[11px] text-muted self-center">+${ports.length - 10} more</span>` : ""}${ports.length ? "" : '<span class="text-muted">none open</span>'}</div></td>
          <td class="px-2 py-2.5 text-right tnum">${r.vulns ? `<span class="font-semibold ${r.vulns_critical ? "text-crit" : r.vulns_high ? "text-serious" : "text-fg"}">${fmt(r.vulns)}</span>${r.vulns_critical ? `<div class="text-[10.5px] text-crit">${fmt(r.vulns_critical)} critical</div>` : ""}` : '<span class="text-muted">0</span>'}</td>
          <td class="pl-2 pr-3.5 py-2.5 text-fg2 whitespace-nowrap">${rel(r.last_seen)}</td></tr>`;
      }).join("") : `<tr><td colspan="4" class="px-3.5 py-10 text-center text-muted">${st.q ? "No assets in this seed match the filter." : t.last_discovery ? "No live assets were found in this seed." : "This seed has not been scanned yet — run discovery to find its assets."}</td></tr>`;
      const pages = Math.max(1, Math.ceil((d.total || 0) / st.size)), from = d.total ? (st.page - 1) * st.size + 1 : 0, to = Math.min(d.total || 0, st.page * st.size);
      $("#sa-foot", B).innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(d.total || 0)} assets</span><div class="flex items-center gap-1.5"><button data-sapg="${st.page - 1}" ${st.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">${fmt(st.page)} / ${fmt(pages)}</span><button data-sapg="${st.page + 1}" ${st.page >= pages ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#sa-foot", B).querySelectorAll("[data-sapg]").forEach((x) => x.onclick = () => { st.page = +x.dataset.sapg; load(); });
      $("#sa-rows", B).querySelectorAll("[data-saip]").forEach((x) => x.onclick = () => { p.close(); if (typeof openHost === "function") openHost(x.dataset.saip); });
      const subs = d.subdomains || [];
      $("#sa-subs", B).innerHTML = subs.length ? `<div class="text-[13px] font-semibold text-fg mb-2">Sub-domains <span class="text-muted font-normal tnum">${fmt(subs.length)}</span></div>
        <div class="rounded-xl border border-border overflow-hidden"><table data-native-filters="1" class="w-full text-[12.5px]"><thead><tr class="text-left border-b border-border"><th class="pl-3.5 pr-2 py-2">Name</th><th class="px-2 py-2">Resolves to</th><th class="px-2 py-2">Source</th><th class="pl-2 pr-3.5 py-2">First seen</th></tr></thead><tbody>
        ${subs.slice(0, 200).map((s) => `<tr class="border-b border-border/60 last:border-0"><td class="pl-3.5 pr-2 py-2 font-mono text-[12px] text-fg">${esc(s.host)}</td><td class="px-2 py-2 font-mono text-[11.5px] text-fg2 truncate max-w-[220px]">${(s.ips || []).map(esc).join(", ") || "—"}</td><td class="px-2 py-2 text-fg2">${esc(s.source || "—")}</td><td class="pl-2 pr-3.5 py-2 text-fg2">${dshort(s.first_seen)}</td></tr>`).join("")}</tbody></table></div>` : "";
    };
    let tm; $("#sa-q", B).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { st.q = e.target.value.trim(); st.page = 1; load(); }, 250); };
    $("#sa-sort", B).onchange = (e) => { st.sort = e.target.value; st.page = 1; load(); };
    B.querySelectorAll("[data-sa]").forEach((x) => x.onclick = () => { const a = x.dataset.sa; if (a === "scan") { p.close(); runDiscovery(t); } else if (a === "edit") { p.close(); editSeed(t); } else if (a === "csv") {
      // the same hosts the panel lists (?target = the seed rule); the old cidr / domain / ips choice missed a domain's
      // resolved addresses and exported every host for a seed of any other type
      download(`/explore/hosts?${new URLSearchParams({ target: t.id, format: "csv" })}`, `assets in ${t.value}`); } });
    load();
  }

  /* ------------------------------------------------------------------ + Seeds side panel */
  function openAddPanel(onDone) {
    const inp = "mt-1 h-9 w-full rounded-lg border border-border bg-surface px-3 text-[13px] outline-none focus:border-borderStrong";
    const p = sidePanel({ eyebrow: "Discovery seeds", icon: "plus-circle", title: "Add seeds", width: 640,
      sub: "Domains, sub-domains, IP addresses, CIDRs, a-b ranges and ASNs",
      foot: `<div class="flex flex-wrap items-center gap-2"><span id="ad-sum" class="text-[12.5px] text-muted tnum"></span><div class="ml-auto flex gap-2"><button data-acancel class="btn btn-ghost h-9 px-4">Cancel</button><button id="ad-go" disabled class="btn btn-accent h-9 px-4 inline-flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed">${ph("plus", "text-[14px]")}<span>Add seeds</span></button></div></div>` });
    p.body.innerHTML = `<div class="px-5 py-4 space-y-4">
      <label class="block"><span class="text-[12.5px] font-medium text-fg">Seeds</span><span class="block text-[11.5px] text-muted mb-1.5">One per line, or separated by commas or spaces. Each entry is checked as you type.</span>
        <textarea id="ad-txt" rows="6" spellcheck="false" placeholder="example.com&#10;shop.example.com&#10;203.0.113.0/24&#10;198.51.100.10-198.51.100.50&#10;192.0.2.7&#10;AS64500" class="w-full rounded-xl border border-border bg-surface px-3 py-2.5 text-[13px] font-mono outline-none focus:border-borderStrong resize-y"></textarea></label>
      <div id="ad-check" class="space-y-1.5"></div>
      <details class="rounded-xl border border-border px-4 py-2.5" open><summary class="cursor-pointer select-none text-[12.5px] font-medium text-fg">Details for these seeds</summary>
        <div class="grid sm:grid-cols-2 gap-3 mt-3">
          <label class="block"><span class="text-[12px] text-fg2">Description</span><input data-o="note" placeholder="What these seeds are" class="${inp}"/></label>
          <label class="block"><span class="text-[12px] text-fg2">Tags</span><input data-o="tags" placeholder="comma separated" class="${inp}"/></label>
          <label class="block"><span class="text-[12px] text-fg2">Owner</span><input data-o="owner" placeholder="Team or business unit" class="${inp}"/></label>
          <label class="block"><span class="text-[12px] text-fg2">Max addresses scanned per seed</span><input data-o="max_ips" type="number" min="1" max="1048576" value="1024" class="${inp} tnum"/></label></div>
        <label class="mt-3 flex items-start gap-2.5 text-[12.5px] text-fg2"><input data-o="autoscan" type="checkbox" checked class="size-4 mt-0.5 accent-[rgb(var(--c-accent))]"/><span><span class="font-medium text-fg">Run discovery when added</span><span class="block text-[11.5px] text-muted">Starts the on-demand scan for each new seed. Untick to add them now and scan later (Run discovery now on the row).</span></span></label></details></div>`;
    const B = p.panel;
    B.querySelector("[data-acancel]").onclick = p.close;
    let res = null, seq = 0, fixes = {};
    const maxIps = () => Math.max(1, +B.querySelector('[data-o="max_ips"]').value || 1024);
    const levelIcon = { ok: ["check-circle", "text-good"], info: ["info", "text-accent"], warn: ["warning", "text-warn"], error: ["x-circle", "text-crit"] };
    const entries = () => [...new Set(($("#ad-txt", B).value || "").split(/[\n,;\s]+/).map((s) => s.trim()).filter(Boolean))];
    const drawCheck = () => {
      const rows = (res && res.rows) || [];
      $("#ad-check", B).innerHTML = rows.length ? `<div class="rounded-xl border border-border divide-y divide-border/70">
        ${rows.map((r, i) => { const [ic, tone] = levelIcon[r.level] || levelIcon.ok; const fixed = fixes[r.input];
          return `<div class="flex items-start gap-2.5 px-3 py-2">${ph(ic, `${tone} text-[16px] mt-0.5 shrink-0`)}
            <div class="min-w-0 flex-1"><div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5"><span class="font-mono text-[12.5px] text-fg break-all">${esc(fixed || r.input)}</span>
              <span class="inline-flex rounded-md bg-surface2 px-1.5 py-px text-[11px] text-fg2">${esc(r.type)}</span>${r.addresses > 1 ? `<span class="text-[11px] text-muted tnum">${plural(r.addresses, "address", "addresses")}</span>` : ""}</div>
              ${r.issues.length ? r.issues.map((x) => `<div class="text-[12px] mt-0.5 ${x.level === "error" ? "text-crit" : x.level === "warn" ? "text-warn" : "text-fg2"}">${esc(x.text)}</div>`).join("") : '<div class="text-[12px] text-good mt-0.5">Ready to add</div>'}
              ${r.suggested && !fixed ? `<button data-fix="${i}" class="mt-1 inline-flex items-center gap-1 h-6 px-2 rounded-md border border-border text-[11.5px] text-accent hover:border-accent">${ph("magic-wand", "text-[12px]")}Replace with ${esc(r.suggested)}</button>` : ""}</div></div>`; }).join("")}</div>` : "";
      $("#ad-check", B).querySelectorAll("[data-fix]").forEach((x) => x.onclick = () => { const r = rows[+x.dataset.fix]; fixes[r.input] = r.suggested;
        const ta = $("#ad-txt", B); ta.value = ta.value.split(/\n/).map((ln) => ln.split(/([,;\s]+)/).map((tok) => tok.trim() === r.input ? r.suggested : tok).join("")).join("\n"); drawCheck(); });
      const ok = rows.filter((r) => r.level !== "error"), c = (res && res.counts) || {};
      $("#ad-sum", B).textContent = rows.length ? `${plural(ok.length, "seed")} ready${c.warn ? ` · ${plural(c.warn, "warning")}` : ""}${c.error ? ` · ${fmt(c.error)} not addable` : ""}` : "";
      const go = $("#ad-go", B); go.disabled = !ok.length; go.querySelector("span").textContent = ok.length ? `Add ${plural(ok.length, "seed")}` : "Add seeds";
    };
    const check = async () => {
      const list = entries(), my = ++seq;
      if (!list.length) { res = null; drawCheck(); return; }
      try { const d = await api(`/discovery/validate?${new URLSearchParams({ values: list.join("\n"), max_ips: maxIps() })}`); if (my === seq && B.isConnected) { res = d; drawCheck(); } }
      catch (e) { if (my === seq) $("#ad-check", B).innerHTML = `<div class="text-[12.5px] text-crit">${esc(e.message)}</div>`; }
    };
    let tm; $("#ad-txt", B).oninput = () => { clearTimeout(tm); tm = setTimeout(check, 300); };
    B.querySelector('[data-o="max_ips"]').oninput = () => { clearTimeout(tm); tm = setTimeout(check, 300); };
    setTimeout(() => $("#ad-txt", B)?.focus(), 0);
    $("#ad-go", B).onclick = async () => {
      const rows = ((res && res.rows) || []).filter((r) => r.level !== "error");
      if (!rows.length) return;
      const go = $("#ad-go", B); go.disabled = true;
      const o = {}; B.querySelectorAll("[data-o]").forEach((x) => { o[x.dataset.o] = x.type === "checkbox" ? x.checked : x.type === "number" ? +x.value : x.value.trim(); });
      let added = 0, scans = 0; const errs = [];
      for (const r of rows) {
        const value = fixes[r.input] || r.value || r.input;   // the canonical form: a CIDR's network address, a lower-case name
        const body = { value, label: value, owner: o.owner, tags: o.tags, note: o.note, max_ips: o.max_ips || 1024, autoscan: !!o.autoscan, surface: "external" };
        $("#ad-sum", B).textContent = `Adding ${value}…`;
        try {
          let out;
          try { out = await api("/targets", { method: "POST", body }); }
          catch (e) {
            if (!/^Overlaps existing seeds/.test(e.message || "")) throw e;
            const yes = await askConfirm({ title: `${value} overlaps seeds you already added`, body: e.message.replace(/^Overlaps existing seeds: /, "") + "\n\nAdd it anyway? The smaller seeds stay as they are.", verb: "Add anyway" });
            if (!yes) { errs.push(`${value}: not added — overlaps existing seeds`); continue; }
            out = await api("/targets", { method: "POST", body: { ...body, confirm_overlap: true } });
          }
          if (out.choose) {
            const pick = typeof openAsnChooser === "function" ? await openAsnChooser(out) : null;
            if (!pick) { errs.push(`${value}: no subnets chosen`); continue; }
            out = await api("/targets", { method: "POST", body: { ...body, cidrs: pick.cidrs, scan: o.autoscan ? pick.scan : [] } });
            added += out.cidrs || 0; scans += out.scans_started || 0;
          } else { added++; if (out.scan_started) scans++; }
        } catch (e) { errs.push(`${value}: ${e.message}`); }
      }
      if (o.tags && typeof regTags === "function") regTags(o.tags);
      if (added) { toast(`${plural(added, "seed")} added${scans ? ` · ${plural(scans, "discovery scan")} started` : ""}`); if (onDone) onDone(); }
      if (errs.length) { $("#ad-check", B).insertAdjacentHTML("afterbegin", `<div class="rounded-xl border border-crit/30 bg-crit/5 px-3.5 py-2.5 text-[12.5px] text-crit">${errs.map(esc).join("<br/>")}</div>`); go.disabled = false; $("#ad-sum", B).textContent = `${plural(added, "seed")} added`; }
      else p.close();
    };
  }

  /* ------------------------------------------------------------------ Dynamic Seed Queries */
  async function queriesTab(b) {
    b.innerHTML = `<div class="card overflow-hidden">
      <div class="flex flex-wrap items-center gap-2 px-4 py-3"><button id="dq-filter" class="inline-flex items-center gap-1 h-8 px-3 rounded-lg border border-border text-[12.5px] font-medium text-fg2 hover:border-borderStrong hover:text-fg">${ph("plus", "text-[12px]")}Filter</button><span id="dq-chips" class="flex flex-wrap gap-1.5"></span>
        <span class="ml-auto text-[12px] text-muted hidden md:inline">Seed sources this console derives from its own data. Inactive queries are kept but marked as not to be used for discovery.</span></div>
      <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px] min-w-[1000px]"><thead><tr class="border-y border-border text-left">
        <th class="pl-4 pr-2 py-2.5"><button data-dqs="name" class="inline-flex items-center gap-1 hover:text-fg">Seed Query<span data-dqa="name"></span></button></th><th class="px-2 py-2.5">Source</th><th class="px-2 py-2.5"><button data-dqs="type" class="inline-flex items-center gap-1 hover:text-fg">Type<span data-dqa="type"></span></button></th>
        <th class="px-2 py-2.5 text-right"><button data-dqs="count" class="inline-flex items-center gap-1 hover:text-fg">Count<span data-dqa="count"></span></button></th><th class="px-2 py-2.5">Description</th><th class="px-2 py-2.5">Status</th><th class="px-2 py-2.5 text-center">Download</th><th class="pl-2 pr-4 py-2.5 w-10"></th></tr></thead>
        <tbody id="dq-rows"><tr><td colspan="8" class="px-4 py-10 text-center text-muted">${ph("circle-notch", "spin text-accent mr-1.5")}Loading…</td></tr></tbody></table></div>
      <div id="dq-foot" class="px-4 py-3 border-t border-border text-[12.5px] text-fg2 tnum"></div></div>`;
    let d;
    try { d = await api("/discovery/queries"); } catch (e) { if (!viewStale(b)) $("#dq-rows", b).innerHTML = `<tr><td colspan="8" class="px-4 py-10 text-center text-crit">${esc(e.message)}</td></tr>`; return; }
    if (viewStale(b)) return;
    const all = d.rows || [];
    const flt = (S.dqFilters = S.dqFilters || []);
    const draw = () => {
      let rows = all.filter((r) => flt.every((f) => (f.key === "type" ? r.type : f.key === "status" ? (r.active ? "Active" : "Inactive") : r.source) === f.value));
      const k = S.qSort, dir = S.qDir === "asc" ? 1 : -1;
      rows = rows.slice().sort((a, c) => (k === "count" ? (a.count - c.count) : String(a[k]).localeCompare(String(c[k]))) * dir);
      b.querySelectorAll("[data-dqa]").forEach((x) => { x.innerHTML = x.dataset.dqa === k ? ph(S.qDir === "asc" ? "arrow-up" : "arrow-down", "text-[12px] text-fg") : ""; });
      $("#dq-chips", b).innerHTML = flt.map((f, i) => `<span class="inline-flex items-center gap-1 h-7 pl-2.5 pr-1 rounded-md bg-accent/10 text-accent text-[12px]">${esc(f.key === "type" ? "Type" : f.key === "status" ? "Status" : "Source")}: <b class="font-semibold">${esc(f.value)}</b><button data-dqx="${i}" class="size-5 grid place-items-center rounded hover:bg-accent/15" aria-label="Remove filter">${ph("x", "text-[11px]")}</button></span>`).join("");
      $("#dq-chips", b).querySelectorAll("[data-dqx]").forEach((x) => x.onclick = () => { flt.splice(+x.dataset.dqx, 1); draw(); });
      $("#dq-rows", b).innerHTML = rows.length ? rows.map((r) => `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/50 group">
        <td class="pl-4 pr-2 py-2.5 text-fg font-medium">${esc(r.name)}</td>
        <td class="px-2 py-2.5"><span class="inline-flex items-center gap-2 text-fg"><span class="size-6 rounded-full grid place-items-center bg-accent/10 text-accent shrink-0">${ph(r.icon || "database", "text-[13px]")}</span><span class="truncate max-w-[200px]" title="${esc(r.source)}">${esc(r.source)}</span></span></td>
        <td class="px-2 py-2.5 text-fg2">${esc(r.type)}</td>
        <td class="px-2 py-2.5 text-right"><button data-dqview="${esc(r.key)}" class="inline-flex items-center gap-1.5 tnum font-semibold text-fg hover:text-accent" title="Show the values">${ph("arrows-out-simple", "text-[13px] text-muted opacity-0 group-hover:opacity-100 transition-opacity")}${fmt(r.count)}</button></td>
        <td class="px-2 py-2.5 text-fg2"><span class="block truncate max-w-[300px]" title="${esc(r.description)}">${esc(r.description)}</span></td>
        <td class="px-2 py-2.5">${isAdmin() ? `<button data-dqtoggle="${esc(r.key)}" title="${r.active ? "Click to mark Inactive" : "Click to mark Active"}">${r.active ? pill("Active", "good") : pill("Inactive", "bad")}</button>` : (r.active ? pill("Active", "good") : pill("Inactive", "bad"))}</td>
        <td class="px-2 py-2.5 text-center"><button data-dqdl="${esc(r.key)}" class="size-8 inline-grid place-items-center rounded-md text-fg2 hover:bg-surface2 hover:text-accent" aria-label="Download ${esc(r.name)}">${ph("download-simple", "text-[17px]")}</button></td>
        <td class="pl-2 pr-4 py-2.5 text-right"><button data-dqmenu="${esc(r.key)}" class="size-8 inline-grid place-items-center rounded-md text-fg2 hover:bg-surface2" aria-label="Actions">${ph("dots-three-vertical", "text-[18px]")}</button></td></tr>`).join("")
        : `<tr><td colspan="8" class="px-4 py-10 text-center text-muted">No seed queries match these filters.</td></tr>`;
      $("#dq-foot", b).textContent = rows.length ? `1 – ${fmt(rows.length)} of ${fmt(rows.length)}` : "0 of 0";
      const byKey = (k2) => all.find((x) => x.key === k2);
      $("#dq-rows", b).querySelectorAll("[data-dqdl]").forEach((x) => x.onclick = () => download(`/discovery/queries/${x.dataset.dqdl}/download`, byKey(x.dataset.dqdl).name));
      $("#dq-rows", b).querySelectorAll("[data-dqview]").forEach((x) => x.onclick = () => openQueryValues(byKey(x.dataset.dqview)));
      $("#dq-rows", b).querySelectorAll("[data-dqtoggle]").forEach((x) => x.onclick = () => setActive_(byKey(x.dataset.dqtoggle)));
      $("#dq-rows", b).querySelectorAll("[data-dqmenu]").forEach((x) => x.onclick = (e) => {
        const r = byKey(x.dataset.dqmenu);
        const pop = qsMenu(e.currentTarget, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold truncate">${esc(r.name)}</div>
          <button data-a="view" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("list-magnifying-glass", "text-[15px]")}View values</button>
          <button data-a="dl" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("download-simple", "text-[15px]")}Download CSV</button>
          ${isAdmin() ? `<button data-a="tog" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph(r.active ? "pause-circle" : "play-circle", "text-[15px]")}Mark ${r.active ? "Inactive" : "Active"}</button>` : ""}`);
        pop.querySelectorAll("[data-a]").forEach((y) => y.onclick = () => { pop.remove(); if (y.dataset.a === "view") openQueryValues(r); else if (y.dataset.a === "dl") download(`/discovery/queries/${r.key}/download`, r.name); else setActive_(r); });
      });
    };
    const setActive_ = async (r) => {
      try { await api(`/discovery/queries/${r.key}`, { method: "PUT", body: { active: !r.active } }); r.active = !r.active; toast(`${r.name}: ${r.active ? "Active" : "Inactive"}`); draw(); }
      catch (e) { toast(e.message, true); }
    };
    b.querySelectorAll("[data-dqs]").forEach((x) => x.onclick = () => { const k = x.dataset.dqs; if (S.qSort === k) S.qDir = S.qDir === "asc" ? "desc" : "asc"; else { S.qSort = k; S.qDir = k === "count" ? "desc" : "asc"; } draw(); });
    $("#dq-filter", b).onclick = (e) => {
      const opts = [["type", "Type", [...new Set(all.map((r) => r.type))]], ["source", "Source", [...new Set(all.map((r) => r.source))]], ["status", "Status", ["Active", "Inactive"]]];
      const pop = qsMenu(e.currentTarget, opts.map(([k, l, vals]) => `<div class="px-2 pt-2 pb-1 text-[11px] uppercase tracking-wide text-muted font-semibold">${l}</div>` + vals.map((val) => `<button data-fk="${k}" data-fv="${esc(val)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(val)}</button>`).join("")).join(""));
      pop.style.maxHeight = "60vh"; pop.style.overflowY = "auto";
      pop.querySelectorAll("[data-fk]").forEach((x) => x.onclick = () => { pop.remove(); const i = flt.findIndex((f) => f.key === x.dataset.fk); if (i >= 0) flt.splice(i, 1); flt.push({ key: x.dataset.fk, value: x.dataset.fv }); draw(); });
    };
    draw();
  }
  async function openQueryValues(r) {
    const p = sidePanel({ eyebrow: "Dynamic seed query", icon: r.icon || "database", title: r.name, sub: `${esc(r.source)} · ${esc(r.type)} · ${plural(r.count, "value")}`, width: 560, body: `<div class="px-5 py-6 text-muted text-[13px]">${ph("circle-notch", "spin text-accent mr-1.5")}Loading…</div>` });
    try {
      const resp = await fetch(`/api/easm/discovery/queries/${encodeURIComponent(r.key)}/download`, { credentials: "same-origin" });
      if (!resp.ok) throw new Error(resp.statusText);
      const vals = (await resp.text()).split("\n").slice(1).map((ln) => ln.split(",")[0].replace(/^'/, "")).filter(Boolean);
      if (!p.panel.isConnected) return;
      p.body.innerHTML = `<div class="px-5 py-4 space-y-3"><p class="text-[12.5px] text-fg2">${esc(r.description)}.</p>
        <input data-vq type="search" placeholder="Filter values" class="h-9 w-full rounded-lg border border-border bg-surface px-3 text-[12.5px] outline-none focus:border-borderStrong"/>
        <div data-vl class="rounded-xl border border-border divide-y divide-border/60 max-h-[70vh] overflow-y-auto"></div></div>`;
      const list = p.body.querySelector("[data-vl]");
      const paint = (q) => { const shown = vals.filter((x) => !q || x.toLowerCase().includes(q)).slice(0, 1000);
        list.innerHTML = shown.length ? shown.map((x) => `<div class="px-3.5 py-1.5 font-mono text-[12px] text-fg">${esc(x)}</div>`).join("") : `<div class="px-3.5 py-6 text-center text-muted text-[12.5px]">No values.</div>`; };
      p.body.querySelector("[data-vq]").oninput = (e) => paint(e.target.value.trim().toLowerCase());
      paint("");
    } catch (e) { p.body.innerHTML = `<div class="px-5 py-6 text-crit text-[13px]">${esc(e.message)}</div>`; }
  }

  /* ------------------------------------------------------------------ External Discoveries */
  async function discoveriesTab(b) {
    const F = S.dF;
    const sel = (id, label, opts) => `<label class="block min-w-0"><span class="block text-[12.5px] text-fg mb-1">${label}</span><select id="${id}" class="h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[12.5px] text-fg2 outline-none focus:border-borderStrong cursor-pointer"><option value="">${label}</option>${opts.map(([k, l]) => `<option value="${k}" ${F[id] === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>`;
    const rangeLabel = (id) => { const a = F[id + "-from"], z = F[id + "-to"]; if (!a && !z) return ""; const f = (x) => x ? new Date(x + "T00:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "…"; return `${f(a)} – ${f(z)}`; };
    const range = (id, label) => `<div class="min-w-0"><span class="block text-[12.5px] text-fg mb-1">${label}</span><button id="${id}" type="button" data-range="${id}" class="h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[12.5px] text-left flex items-center gap-2 outline-none focus:border-borderStrong hover:border-borderStrong">
      <span class="flex-1 truncate ${rangeLabel(id) ? "text-fg" : "text-muted"}">${esc(rangeLabel(id) || "Select Range")}</span>${ph("calendar-blank", "text-[15px] text-muted")}</button></div>`;
    b.innerHTML = `<div class="space-y-4">
      <div id="dd-kpis" class="card grid grid-cols-3 xl:grid-cols-6"><div class="skel h-[84px] col-span-full m-3"></div></div>
      <div class="grid grid-cols-2 lg:grid-cols-[repeat(5,minmax(0,1fr))_auto] gap-3 items-end">
        ${sel("dd-type", "Type", [["ip", "IP Address"], ["domain", "Domain"]])}
        ${sel("dd-sev", "Severity", [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["unspecified", "Unspecified"]])}
        ${sel("dd-status", "Status", [["not_reviewed", "Not Reviewed"], ["accepted", "Accepted"], ["rejected", "Rejected"]])}
        ${range("dd-first", "Date Discovered")}${range("dd-last", "Last Discovered")}
        <div class="flex items-center gap-2 h-9"><button id="dd-clear" class="text-[13px] font-medium text-accent hover:underline px-1">Clear All</button><button id="dd-apply" class="h-9 px-4 rounded-lg border border-accent text-accent text-[13px] font-medium hover:bg-accent/10">Apply</button></div></div>
      <div class="card overflow-hidden">
        <div class="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-border">
          <div class="text-[15px] font-semibold text-fg mr-2"><span id="dd-count" class="tnum">—</span> External Discoveries</div>
          <div id="dd-bulk" class="hidden items-center gap-1.5"><span id="dd-seln" class="text-[12.5px] text-fg2 tnum mr-1"></span>
            ${isAdmin() ? `<button data-bulk="accepted" class="h-8 px-3 rounded-lg border border-good/40 text-good text-[12.5px] font-medium hover:bg-good/10 inline-flex items-center gap-1.5">${ph("check", "text-[13px]")}Accept</button>
            <button data-bulk="rejected" class="h-8 px-3 rounded-lg border border-crit/40 text-crit text-[12.5px] font-medium hover:bg-crit/10 inline-flex items-center gap-1.5">${ph("x", "text-[13px]")}Reject</button>
            <button data-bulk="not_reviewed" class="h-8 px-3 rounded-lg border border-border text-fg2 text-[12.5px] hover:border-borderStrong">Reset</button>` : `<span class="text-[12px] text-muted">An admin can accept or reject</span>`}
            <button id="dd-selclear" class="text-[12px] text-muted hover:text-fg ml-1">Clear selection</button></div>
          <div class="ml-auto flex flex-wrap items-center gap-2">
            <div class="relative w-full sm:w-[240px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="dd-q" type="search" value="${esc(S.dQ)}" placeholder="Search" class="h-9 w-full rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] outline-none focus:border-borderStrong"/></div>
            <button id="dd-refresh" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("arrows-clockwise", "text-[14px]")}Refresh</button>
            <button id="dd-export" class="btn btn-ghost h-9 px-3 inline-flex items-center gap-1.5">${ph("share-fat", "text-[14px]")}Export${ph("caret-down", "text-[11px]")}</button></div></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px] min-w-[1080px]"><thead><tr class="border-b border-border text-left">
          <th class="pl-4 pr-2 py-2.5 w-9"><input id="dd-all" type="checkbox" aria-label="Select page"/></th>
          ${[["name", "Name"], ["type", "Type"], ["severity", "Severity"], ["status", "Status"], ["first_seen", "Date Discovered"], ["last_seen", "Last Discovered"], ["owner", "Owner"]].map(([k, l]) => `<th class="px-2 py-2.5"><button data-dds="${k}" class="inline-flex items-center gap-1.5 hover:text-fg">${l}<span data-dda="${k}" class="text-muted">${ph("arrow-down", "text-[12px] opacity-40")}</span></button></th>`).join("")}
          <th class="pl-2 pr-4 py-2.5">Found via</th></tr></thead><tbody id="dd-rows"></tbody></table></div>
        <div id="dd-foot" class="flex flex-wrap items-center justify-center gap-3 px-4 py-3 border-t border-border text-[12.5px] text-fg2"></div></div></div>`;
    let data = { rows: [], total: 0 }, seq = 0;
    const params = () => ({ type: F["dd-type"] || "", severity: F["dd-sev"] || "", status: F["dd-status"] || "", recent: F.recent ? "1" : "",
      first_from: F["dd-first-from"] || "", first_to: F["dd-first-to"] || "", last_from: F["dd-last-from"] || "", last_to: F["dd-last-to"] || "",
      q: S.dQ, sort: S.dSort, dir: S.dDir });
    const qs = (o) => new URLSearchParams(Object.fromEntries(Object.entries(o).filter(([, val]) => val !== "" && val != null))).toString();
    const kpis = (k) => {
      const tile = (key, n, label, on, apply) => `<button data-kpi="${key}" class="text-center px-2 sm:px-3 py-3 sm:py-4 hover:bg-surface2/60 transition-colors ${on ? "bg-accent/5" : ""}" title="Filter: ${esc(label)}" data-apply='${esc(JSON.stringify(apply))}'><div class="text-[22px] sm:text-[28px] leading-none font-light tnum text-accent">${fmt(n)}</div><div class="text-[11.5px] sm:text-[13px] text-fg mt-1.5 sm:mt-2 leading-tight">${label}</div></button>`;
      $("#dd-kpis", b).innerHTML = tile("nr", k.not_reviewed, "Not Reviewed", F["dd-status"] === "not_reviewed", { "dd-status": "not_reviewed" }) + tile("crit", k.critical, "Critical Severity", F["dd-sev"] === "critical", { "dd-sev": "critical" })
        + tile("high", k.high, "High Severity", F["dd-sev"] === "high", { "dd-sev": "high" }) + tile("dom", k.domains, "Domains", F["dd-type"] === "domain", { "dd-type": "domain" })
        + tile("ip", k.ips, "IP Addresses", F["dd-type"] === "ip", { "dd-type": "ip" }) + tile("rec", k.recent, "Discovered within 30 days", !!F.recent, { recent: true });
      $("#dd-kpis", b).querySelectorAll("[data-kpi]").forEach((x) => x.onclick = () => { const a = JSON.parse(x.dataset.apply); Object.keys(F).forEach((key) => delete F[key]); Object.assign(F, a); S.dPage = 1; discoveriesTab(b); });
    };
    const draw = () => {
      const rows = data.rows || [], total = data.total || 0, pages = Math.max(1, Math.ceil(total / S.dSize));
      $("#dd-count", b).textContent = fmt(total);
      b.querySelectorAll("[data-dda]").forEach((x) => { x.innerHTML = ph(x.dataset.dda === S.dSort ? (S.dDir === "asc" ? "arrow-up" : "arrow-down") : "arrow-down", `text-[12px] ${x.dataset.dda === S.dSort ? "text-fg" : "opacity-40"}`); });
      $("#dd-rows", b).innerHTML = rows.length ? rows.map((r) => `<tr class="border-b border-border/60 last:border-0 hover:bg-surface2/50">
        <td class="pl-4 pr-2 py-2.5"><input type="checkbox" data-ddsel="${esc(r.key)}" ${S.dSel.includes(r.key) ? "checked" : ""} aria-label="Select ${esc(r.name)}"/></td>
        <td class="px-2 py-2.5"><button data-ddopen="${esc(r.key)}" class="text-accent hover:underline ${r.kind === "ip" ? "font-mono text-[12.5px]" : ""} text-left truncate max-w-[280px]" title="${esc(r.name)}">${esc(r.name)}</button>${r.hostname ? `<div class="text-[11px] text-muted truncate max-w-[280px]">${esc(r.hostname)}</div>` : ""}</td>
        <td class="px-2 py-2.5 text-fg2">${esc(r.type)}</td>
        <td class="px-2 py-2.5">${sevMark(r.severity)}</td>
        <td class="px-2 py-2.5">${reviewPill(r.status)}</td>
        <td class="px-2 py-2.5 text-fg2 tnum">${dform(r.first_seen)}</td>
        <td class="px-2 py-2.5 text-fg2 tnum">${dform(r.last_seen)}</td>
        <td class="px-2 py-2.5 text-fg2"><span class="block truncate max-w-[150px]" title="${esc(r.owner || "")}">${esc(r.owner || "—")}</span></td>
        <td class="pl-2 pr-4 py-2.5 text-fg2"><span class="block truncate max-w-[220px]" title="${esc(r.via + (r.seed ? " · seed " + r.seed : ""))}">${esc(r.via || "—")}</span></td></tr>`).join("")
        : `<tr><td colspan="9" class="px-4 py-12 text-center text-muted">${data.kpis && data.kpis.total ? "No discoveries match these filters." : "Nothing discovered outside your seeds yet. Domain seeds, certificates and the attribution engine add discoveries here after a scan."}</td></tr>`;
      const from = total ? (S.dPage - 1) * S.dSize + 1 : 0, to = Math.min(total, S.dPage * S.dSize);
      const nums = []; for (let i = 1; i <= pages; i++) if (i === 1 || i === pages || Math.abs(i - S.dPage) <= 1) nums.push(i); else if (nums[nums.length - 1] !== "…") nums.push("…");
      $("#dd-foot", b).innerHTML = `<span class="tnum">${fmt(from)} to ${fmt(to)} of ${fmt(total)} entries.</span>
        <button data-ddpg="${S.dPage - 1}" ${S.dPage <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Prev</button>
        <span class="flex items-center gap-1">${nums.map((n) => n === "…" ? `<span class="text-muted px-0.5">…</span>` : `<button data-ddpg="${n}" class="min-w-7 h-7 px-1.5 rounded-full tnum ${n === S.dPage ? "bg-accent/15 text-accent font-semibold" : "text-accent hover:bg-surface2"}">${n}</button>`).join("")}</span>
        <button data-ddpg="${S.dPage + 1}" ${S.dPage >= pages ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button>
        <span class="w-px h-5 bg-border mx-1 hidden sm:block"></span><label class="inline-flex items-center gap-1.5">Jump to page:<input id="dd-jump" inputmode="numeric" placeholder="#" class="h-8 w-14 rounded-md border border-border bg-surface px-2 text-center tnum"/></label><button id="dd-go" class="btn btn-ghost h-8 px-3">Go</button>`;
      $("#dd-foot", b).querySelectorAll("[data-ddpg]").forEach((x) => x.onclick = () => { S.dPage = +x.dataset.ddpg; load(); });
      $("#dd-go", b).onclick = () => { const n = parseInt($("#dd-jump", b).value, 10); if (n >= 1 && n <= pages) { S.dPage = n; load(); } };
      $("#dd-rows", b).querySelectorAll("[data-ddsel]").forEach((x) => x.onchange = () => { const k = x.dataset.ddsel; S.dSel = x.checked ? [...new Set([...S.dSel, k])] : S.dSel.filter((y) => y !== k); syncSel(); });
      $("#dd-rows", b).querySelectorAll("[data-ddopen]").forEach((x) => x.onclick = () => { const [kind, ...rest] = x.dataset.ddopen.split(":"); const name = rest.join(":");
        if (kind === "ip" && typeof openHost === "function") openHost(name); else location.hash = `#assets?domain=${encodeURIComponent(name)}`; });
      syncSel();
    };
    const syncSel = () => {
      const n = S.dSel.length, bar = $("#dd-bulk", b);
      bar.classList.toggle("hidden", !n); bar.classList.toggle("flex", !!n);
      $("#dd-seln", b).textContent = `${fmt(n)} selected`;
      const keys = (data.rows || []).map((r) => r.key), all = $("#dd-all", b);
      all.checked = keys.length > 0 && keys.every((k) => S.dSel.includes(k)); all.indeterminate = !all.checked && keys.some((k) => S.dSel.includes(k));
    };
    const load = async () => {
      const my = ++seq;
      $("#dd-rows", b).style.opacity = data.rows.length ? ".55" : "";
      if (!data.rows.length) $("#dd-rows", b).innerHTML = `<tr><td colspan="9" class="px-4 py-10 text-center text-muted">${ph("circle-notch", "spin text-accent mr-1.5")}Loading…</td></tr>`;
      let d;
      try { d = await api(`/discovery/discoveries?${qs({ ...params(), page: S.dPage, size: S.dSize })}`); }
      catch (e) { if (my === seq && !viewStale(b)) $("#dd-rows", b).innerHTML = `<tr><td colspan="9" class="px-4 py-10 text-center text-crit">${esc(e.message)}</td></tr>`; return; }
      if (my !== seq || viewStale(b)) return;
      $("#dd-rows", b).style.opacity = "";
      data = d; kpis(d.kpis || {});
      const pages = Math.max(1, Math.ceil((d.total || 0) / S.dSize)); if (S.dPage > pages) { S.dPage = pages; return load(); }
      draw();
    };
    const readFilters = () => { ["dd-type", "dd-sev", "dd-status"].forEach((id) => { const x = $("#" + id, b); if (x.value) F[id] = x.value; else delete F[id]; }); };
    b.querySelectorAll("[data-range]").forEach((btn) => btn.onclick = (e) => {
      const id = btn.dataset.range, iso = (d) => d.toISOString().slice(0, 10), today = new Date();
      const pop = qsMenu(e.currentTarget, `<div class="p-1.5 space-y-2.5"><div class="grid grid-cols-2 gap-2">
          <label class="block text-[11.5px] text-muted">From<input data-rf type="date" value="${esc(F[id + "-from"] || "")}" class="mt-1 h-8 w-full rounded-md border border-border bg-surface px-1.5 text-[12px] text-fg"/></label>
          <label class="block text-[11.5px] text-muted">To<input data-rt type="date" value="${esc(F[id + "-to"] || "")}" class="mt-1 h-8 w-full rounded-md border border-border bg-surface px-1.5 text-[12px] text-fg"/></label></div>
        <div class="flex flex-wrap gap-1">${[[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]].map(([n, l]) => `<button data-rq="${n}" class="h-7 px-2 rounded-md border border-border text-[11.5px] text-fg2 hover:border-accent hover:text-accent">${l}</button>`).join("")}</div>
        <div class="flex justify-between pt-1"><button data-rc class="text-[12px] text-accent hover:underline">Clear</button><button data-ra class="h-7 px-3 rounded-md bg-accent text-white text-[12px] font-medium">Set range</button></div></div>`);
      const set = (a, z) => { if (a) F[id + "-from"] = a; else delete F[id + "-from"]; if (z) F[id + "-to"] = z; else delete F[id + "-to"]; pop.remove(); readFilters(); S.dPage = 1; discoveriesTab(b); };
      pop.querySelectorAll("[data-rq]").forEach((x) => x.onclick = () => set(iso(new Date(today - (+x.dataset.rq) * 86400000)), iso(today)));
      pop.querySelector("[data-rc]").onclick = () => set("", "");
      pop.querySelector("[data-ra]").onclick = () => set(pop.querySelector("[data-rf]").value, pop.querySelector("[data-rt]").value);
    });
    $("#dd-apply", b).onclick = () => { readFilters(); S.dPage = 1; discoveriesTab(b); };
    $("#dd-clear", b).onclick = () => { Object.keys(F).forEach((k) => delete F[k]); S.dQ = ""; S.dPage = 1; discoveriesTab(b); };
    ["dd-type", "dd-sev", "dd-status"].forEach((id) => { $("#" + id, b).onchange = () => { readFilters(); S.dPage = 1; load(); }; });
    let tm; $("#dd-q", b).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.dQ = e.target.value.trim(); S.dPage = 1; load(); }, 250); };
    $("#dd-refresh", b).onclick = () => load();
    $("#dd-export", b).onclick = (e) => {
      const pop = qsMenu(e.currentTarget, `<button data-x="csv" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph("file-csv", "text-[15px]")}All matching discoveries (CSV)</button>
        <button data-x="sel" ${S.dSel.length ? "" : "disabled"} class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2 disabled:opacity-40">${ph("check-square", "text-[15px]")}Selected only (${fmt(S.dSel.length)})</button>`);
      pop.querySelectorAll("[data-x]").forEach((x) => x.onclick = () => { pop.remove();
        if (x.dataset.x === "csv") download(`/discovery/discoveries?${qs({ ...params(), format: "csv" })}`, "external discoveries");
        else saveCsv("external-discoveries-selected.csv", ["Key"], S.dSel.map((k) => [k])); });
    };
    $("#dd-all", b).onchange = (e) => { const keys = (data.rows || []).map((r) => r.key); S.dSel = e.target.checked ? [...new Set([...S.dSel, ...keys])] : S.dSel.filter((k) => !keys.includes(k)); draw(); };
    $("#dd-selclear", b).onclick = () => { S.dSel = []; draw(); };
    b.querySelectorAll("[data-dds]").forEach((x) => x.onclick = () => { const k = x.dataset.dds; if (S.dSort === k) S.dDir = S.dDir === "asc" ? "desc" : "asc"; else { S.dSort = k; S.dDir = k === "name" || k === "owner" ? "asc" : "desc"; } S.dPage = 1; load(); });
    b.querySelectorAll("[data-bulk]").forEach((x) => x.onclick = async () => {
      const status = x.dataset.bulk, n = S.dSel.length; if (!n) return;
      const word = status === "accepted" ? "Accept" : status === "rejected" ? "Reject" : "Reset";
      if (n > 1 && !(await askConfirm({ title: `${word} ${plural(n, "discovery", "discoveries")}?`, body: status === "rejected" ? "They are marked Rejected here. Nothing is deleted and scans are not changed." : status === "accepted" ? "They are marked Accepted as yours. No seed is added and nothing is scanned by this." : "Their review status goes back to Not Reviewed.", verb: word }))) return;
      try { const r = await api("/discovery/discoveries/review", { method: "POST", body: { keys: S.dSel, status } }); toast(`${plural(r.updated, "discovery", "discoveries")} ${status === "not_reviewed" ? "reset" : status}`); S.dSel = []; load(); }
      catch (e) { toast(e.message, true); }
    });
    await load();
  }

  VIEWS.seeds = seedsView;
  window.openSeedAssets = openSeedAssets;
  // the old Assets → Seeds tab is this page now
  if (VIEWS.assets) {
    const prev = VIEWS.assets;
    VIEWS.assets = (v) => { const rq = state.routeQuery || {};
      if (rq.tab === "seeds") { location.replace("#seeds"); return; }
      return prev(v); };
  }
  try { if (state.route === "seeds") render(); } catch (_e) { /* first paint only */ }
})();
