/* Active / Passive / All — which findings every findings page shows and counts.

   The classifier is the server's easm/vulnview.py, and every endpoint reads the choice from `?evidence=active|passive|all`
   (default active). Endpoints whose own `evidence` filters ports / web rows / events by the engine that saw them
   (/ports, /web, /events, /explore/services) take the finding kind as `?vuln_evidence=` instead (VULN_KEY_PATHS).

   Active  = measured on the asset by an engine of ours (or an imported scanner report), or rated confirmed / likely.
   Passive = not measured by us: a third-party database's claim, or a finding no engine we can name reported.
   All     = both.

   The choice is per page: remembered in localStorage (easm.fmode.<route>) and carried in the URL (#route?evidence=
   passive|all, or vuln_evidence= on pages whose `evidence` is a port filter; no parameter = the remembered choice,
   active by default). Every GET the page makes through api() carries it (fmodePath, called by app.js api()), so the
   numbers, charts and lists follow it. The switch sits in the page title row (fmodeHead, called on every route change)
   with the open-finding count of each choice from /api/easm/findings/modes, so a total always shows how many of them are
   active. Pages that draw the switch inside their own filter bar list themselves in INLINE. */
(function () {
  const MODES = [
    ["active", "Active", "Measured on the asset by an engine of ours (or an imported scanner report), or rated confirmed / likely."],
    ["passive", "Passive", "Not measured by us: a third-party database's claim, or a finding no engine we can name reported."],
    ["all", "All", "Every open finding, active and passive."],
  ];
  // routes whose page shows or counts findings
  const ROUTES = new Set(["overview", "exposure", "dashboards", "assets", "qips", "qservices", "host", "graph", "vulns", "risks",
    "scans", "workspace", "savedqueries", "widgets", "reports"]);
  const INLINE = new Set(["vulns"]);
  // pages whose own `evidence` URL parameter filters ports by engine: the finding kind rides on vuln_evidence there
  const VULN_KEY_ROUTES = new Set(["qservices", "ports", "web"]);
  // API paths whose `evidence` filters ports / web rows / events by engine (server.py _evidence_clause, ui_explorer _evidence)
  const VULN_KEY_PATHS = /^\/(ports|web|events|explore\/services)(\?|\/|$)/;
  const norm = (m) => (m === "active" || m === "passive" || m === "all" ? m : m === "unverified" ? "passive" : null);
  const skey = (r) => `easm.fmode.${r}`;
  const ukey = (r) => (VULN_KEY_ROUTES.has(r) ? "vuln_evidence" : "evidence");

  function get(route) {
    const r = route || state.route;
    const q = (!route || route === state.route) ? (state.routeQuery || {}) : {};
    const m = norm(String(q[ukey(r)] || "").toLowerCase());
    if (m) { if (store.get(skey(r), null) !== m) store.set(skey(r), m); return m; }
    return norm(store.get(skey(r), null)) || "active";
  }

  /* the hash with evidence=<m> (dropped for active, the default) */
  function hashWith(m) {
    const raw = location.hash.slice(1); const i = raw.indexOf("?");
    const route = i < 0 ? raw : raw.slice(0, i);
    const p = new URLSearchParams(i < 0 ? "" : raw.slice(i + 1)), k = ukey(route || state.route);
    p.delete("page");
    if (m === "active") p.delete(k); else p.set(k, m);
    const qs = p.toString().replace(/%7C/gi, "|");
    return `#${route || state.route}${qs ? "?" + qs : ""}`;
  }

  function set(m, opts) {
    m = norm(m) || "active";
    const r = state.route, k = ukey(r);
    store.set(skey(r), m);
    const q = Object.assign({}, state.routeQuery || {}); delete q.page;
    if (m === "active") delete q[k]; else q[k] = m;
    state.routeQuery = q;
    history.replaceState(null, "", hashWith(m));
    if (!opts || opts.render !== false) render();
  }

  /* app.js api(): every GET of a findings page carries the page's choice unless the caller set the finding kind */
  function path(p, opts) {
    if (opts && opts.method && String(opts.method).toUpperCase() !== "GET") return p;
    if (!ROUTES.has(state.route) || /[?&]vuln_evidence=/.test(p)) return p;
    const engineEv = VULN_KEY_PATHS.test(p);
    if (!engineEv && /[?&]evidence=/.test(p)) return p;
    return p + (p.includes("?") ? "&" : "?") + (engineEv ? "vuln_evidence=" : "evidence=") + get();
  }

  /* open-finding counts per choice, for the switch; refreshed at most every 15 s */
  let cache = { at: 0, d: null, p: null };
  function counts() {
    if (cache.d && Date.now() - cache.at < 15000) return Promise.resolve(cache.d);
    if (cache.p) return cache.p;
    cache.p = api("/findings/modes?evidence=active").then((d) => { cache = { at: Date.now(), d, p: null }; return d; })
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
    const m = get(); if (m !== "active" && !(state.routeQuery || {})[ukey(state.route)]) history.replaceState(null, "", hashWith(m));
    const route = state.route;
    scoped = null;   // the page sets its own counts again when it paints
    paintHead(s, cache.d);
    counts().then((d) => { if (d && state.route === route) paintHead(s, d); });
  }

  /* a link from one findings page to another carries this page's choice, so the list opened holds the rows counted */
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a || !ROUTES.has(state.route) || e.defaultPrevented || e.metaKey || e.ctrlKey) return;
    const href = a.getAttribute("href"), route = href.slice(1).split("?")[0], k = ukey(route);
    if (!ROUTES.has(route) || new RegExp(`[?&]${k}=`).test(href)) return;
    const m = get(); if (m === "active" && !["passive", "all"].includes(norm(store.get(skey(route), null)))) return;
    a.setAttribute("href", href + (href.includes("?") ? "&" : "?") + k + "=" + m);
  }, true);

  function local(n, caption) {
    scoped = n ? { route: state.route, n, caption: caption || "Findings here" } : null;
    const s = document.getElementById("page-fmode");
    if (s && !s.classList.contains("hidden")) paintHead(s, cache.d);
  }

  /* {active, passive, all} from a response that gives two of them under <prefix>_active / <prefix>_all (vulnview) */
  function split(d, prefix) {
    if (!d) return null;
    const a = d[prefix + "_active"], t = d[prefix + "_all"];
    if (a == null || t == null) return null;
    return { active: +a || 0, passive: d[prefix + "_passive"] != null ? +d[prefix + "_passive"] : Math.max(0, t - a), all: +t || 0 };
  }

  /* query parameter object for a link that keeps this page's choice ({} for active, the default) */
  function link(route) { const m = get(); return m === "active" ? {} : { [ukey(route || "vulns")]: m }; }

  window.FMODE = { get, set, path, seg, line, counts, local, split, link, key: ukey, MODES, ROUTES };
  window.fmodePath = path;
  window.fmodeHead = head;
})();
