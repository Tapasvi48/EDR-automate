/* Active / Passive / All — which findings every findings page shows and counts (server: easm/ui_active.py).

   Active  = proved by an engine of ours (a probe saw the weakness, or a vulnerability scanner reported it).
   Passive = no active proof: version-to-CVE matches, third-party intelligence, discovery-only rows and findings with
             no engine recorded.
   All     = both.

   The choice is per page: remembered in localStorage (easm.fmode.<route>) and carried in the URL (?mode=passive|all;
   no parameter = the remembered choice, active by default). Every GET the page makes through api() carries it
   (fmodePath, called by app.js api()), so the server-side numbers, charts and lists follow it. The switch sits in the
   page title row (fmodeHead, called on every route change) with the open-finding count of each mode, so a total
   always shows how many of them are active. Pages that draw the switch inside their own filter bar list themselves in
   INLINE. */
(function () {
  const MODES = [
    ["active", "Active", "Proved by an engine of ours: a probe saw the weakness, or a vulnerability scanner reported it."],
    ["passive", "Passive", "Not proved by an active check: version-to-CVE matches, third-party intelligence and findings with no engine recorded."],
    ["all", "All", "Every finding, active and passive."],
  ];
  // routes whose page shows or counts findings
  const ROUTES = new Set(["overview", "exposure", "dashboards", "assets", "qips", "qservices", "host", "graph", "vulns", "risks",
    "remediation", "scans", "workspace", "savedqueries", "widgets", "reports"]);
  const INLINE = new Set(["vulns"]);
  const norm = (m) => (m === "active" || m === "passive" || m === "all" ? m : null);
  const skey = (r) => `easm.fmode.${r}`;

  function get(route) {
    const r = route || state.route;
    const q = (!route || route === state.route) ? (state.routeQuery || {}) : {};
    let m = norm(String(q.mode || "").toLowerCase());
    // older links: #vulns?evidence=all|active|passive
    if (!m && q.evidence != null) m = q.evidence === "active" ? "active" : (q.evidence === "passive" || q.evidence === "unverified") ? "passive" : "all";
    if (m) { if (store.get(skey(r), null) !== m) store.set(skey(r), m); return m; }
    return norm(store.get(skey(r), null)) || "active";
  }

  /* the hash with mode=<m> (dropped for active, the default) and the older evidence= removed */
  function hashWith(m) {
    const raw = location.hash.slice(1); const i = raw.indexOf("?");
    const route = i < 0 ? raw : raw.slice(0, i);
    const p = new URLSearchParams(i < 0 ? "" : raw.slice(i + 1));
    p.delete("evidence"); p.delete("page");
    if (m === "active") p.delete("mode"); else p.set("mode", m);
    const qs = p.toString().replace(/%7C/gi, "|");
    return `#${route || state.route}${qs ? "?" + qs : ""}`;
  }

  function set(m, opts) {
    m = norm(m) || "active";
    const r = state.route;
    store.set(skey(r), m);
    const q = Object.assign({}, state.routeQuery || {}); delete q.evidence; delete q.page;
    if (m === "active") delete q.mode; else q.mode = m;
    state.routeQuery = q;
    history.replaceState(null, "", hashWith(m));
    if (!opts || opts.render !== false) render();
  }

  /* app.js api(): every GET of a findings page carries the page's mode unless the caller set one */
  function path(p, opts) {
    if (opts && opts.method && String(opts.method).toUpperCase() !== "GET") return p;
    if (!ROUTES.has(state.route) || /[?&]mode=/.test(p)) return p;
    return p + (p.includes("?") ? "&" : "?") + "mode=" + get();
  }

  /* open-finding counts per mode, for the switch; refreshed at most every 15 s */
  let cache = { at: 0, d: null, p: null };
  function counts() {
    if (cache.d && Date.now() - cache.at < 15000) return Promise.resolve(cache.d);
    if (cache.p) return cache.p;
    cache.p = api("/findings/modes?mode=active").then((d) => { cache = { at: Date.now(), d, p: null }; return d; })
      .catch(() => { cache.p = null; return null; });
    return cache.p;
  }

  /* the segmented control; n = {active, passive, all} or null. `attr` names the data attribute the buttons carry. */
  function seg(cur, n, attr = "data-fm", size = "h-8") {
    return `<div class="fm-seg inline-flex ${size} rounded-lg border border-border bg-surface2/60 p-0.5" role="radiogroup" aria-label="Findings shown">${MODES.map(([k, l, tip]) => {
      const on = cur === k, num = n && n[k] != null ? n[k] : null;
      return `<button type="button" role="radio" aria-checked="${on}" ${attr}="${k}" title="${esc(tip)}" class="px-2.5 rounded-md text-[12.5px] font-medium whitespace-nowrap transition-colors ${on ? "bg-surface text-fg shadow-sm" : "text-muted hover:text-fg"}">${l}${num != null ? `<span class="ml-1.5 tnum text-[11px] ${on ? "text-muted" : "text-muted/70"}">${fmt(num)}</span>` : ""}</button>`;
    }).join("")}</div>`;
  }

  /* "42 active · 118 total" — the active number first, the total as secondary */
  function line(n, noun = "findings") {
    if (!n) return "";
    return `<span class="tnum"><b class="font-semibold text-fg">${fmt(n.active || 0)}</b> active ${esc(noun)}</span><span class="text-muted"> · ${fmt(n.all || 0)} total</span>`;
  }

  function slot() {
    let s = document.getElementById("page-fmode");
    const meta = document.getElementById("page-meta");
    if (!s && meta && meta.parentElement) {
      s = document.createElement("div"); s.id = "page-fmode"; s.className = "flex items-center gap-2";
      meta.parentElement.insertBefore(s, meta);
    }
    return s;
  }

  // a page that shows one slice (one asset) gives its own counts with FMODE.local(n, caption); a route change clears them
  let scoped = null;
  function paintHead(s, n) {
    const cur = get();
    const sc = scoped && scoped.route === state.route ? scoped : null;
    s.innerHTML = `<span class="hidden md:inline text-[11.5px] text-muted">${esc(sc ? sc.caption : "Findings")}</span>${seg(cur, sc ? sc.n : n)}`;
    s.querySelectorAll("[data-fm]").forEach((b) => b.onclick = () => { if (b.dataset.fm !== get()) set(b.dataset.fm); });
  }

  function head() {
    const s = slot(); if (!s) return;
    if (!ROUTES.has(state.route) || INLINE.has(state.route)) { s.innerHTML = ""; s.classList.add("hidden"); return; }
    s.classList.remove("hidden");
    // a stored choice that is not the default is written into the URL, so the address always says what is shown
    const m = get(); if (m !== "active" && !(state.routeQuery || {}).mode) history.replaceState(null, "", hashWith(m));
    const route = state.route;
    scoped = null;   // the page sets its own counts again when it paints
    paintHead(s, cache.d);
    counts().then((d) => { if (d && state.route === route) paintHead(s, d); });
  }

  /* a link from one findings page to another carries this page's mode, so the list opened holds the rows counted */
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a || !ROUTES.has(state.route) || e.defaultPrevented || e.metaKey || e.ctrlKey) return;
    const href = a.getAttribute("href"), route = href.slice(1).split("?")[0];
    if (!ROUTES.has(route) || /[?&](mode|evidence)=/.test(href)) return;
    const m = get(); if (m === "active" && norm(store.get(skey(route), null)) !== "passive" && norm(store.get(skey(route), null)) !== "all") return;
    a.setAttribute("href", href + (href.includes("?") ? "&" : "?") + "mode=" + m);
  }, true);

  function local(n, caption) {
    scoped = n ? { route: state.route, n, caption: caption || "Findings here" } : null;
    const s = document.getElementById("page-fmode");
    if (s && !s.classList.contains("hidden")) paintHead(s, cache.d);
  }

  window.FMODE = { get, set, path, seg, line, counts, local, MODES, ROUTES };
  window.fmodePath = path;
  window.fmodeHead = head;
})();
