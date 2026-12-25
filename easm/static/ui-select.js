/* ui-select.js — one dropdown component for the whole console, in the shadcn/ui "Select" style.
   Every native <select> is enhanced in place: the select stays in the DOM (forms, `.value`, `change` listeners and
   role guards keep working untouched) and is visually replaced by a trigger button + a popover list with a check on
   the chosen option, keyboard navigation and a filter box for long lists. A select opts out with data-native-select.
   Loaded before app.js; it only touches the DOM, never the app's state. */
(function () {
  if (window.__uiSelect) return;
  window.__uiSelect = true;
  const css = document.createElement("style");
  css.id = "ui-select-css";
  css.textContent = `
    /* the hidden native select sits fixed at 0,0: absolutely positioned it escaped the table's scroll box and widened a
       phone page to 700-825 px, which pushed every side panel off the screen */
    .ui-sel-native{position:fixed!important;left:0!important;top:0!important;width:1px!important;height:1px!important;opacity:0!important;pointer-events:none!important;overflow:hidden!important;margin:0!important;padding:0!important;border:0!important}
    .ui-sel-btn{display:inline-flex!important;align-items:center;justify-content:space-between;gap:.5rem;text-align:left;cursor:pointer;min-width:0;background-image:none!important;transition:border-color .15s,box-shadow .15s}
    .ui-sel-btn:focus-visible{outline:none;box-shadow:0 0 0 3px rgba(47,107,237,.18);border-color:#2f6bed!important}
    .ui-sel-btn[disabled]{cursor:not-allowed;opacity:.55}
    .ui-sel-btn[aria-expanded="true"]{border-color:#2f6bed!important;box-shadow:0 0 0 3px rgba(47,107,237,.14)}
    .ui-sel-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
    .ui-sel-chev{flex:none;opacity:.55}
    .ui-sel-pop{position:fixed;z-index:120;background:#fff;border:1px solid #e4e6eb;border-radius:10px;box-shadow:0 12px 32px -8px rgba(16,24,40,.22),0 2px 6px rgba(16,24,40,.06);padding:4px;font-size:13px;color:#17181c;animation:uiSelIn .12s ease-out}
    @keyframes uiSelIn{from{opacity:0;transform:translateY(-3px) scale(.98)}to{opacity:1;transform:none}}
    .ui-sel-search{width:100%;height:32px;border:0;border-bottom:1px solid #eef0f3;padding:0 8px 0 30px;font-size:12.5px;outline:none;margin-bottom:4px;background:transparent}
    .ui-sel-list{max-height:300px;overflow-y:auto;outline:none}
    .ui-sel-opt{display:flex;align-items:center;gap:8px;padding:7px 8px 7px 28px;border-radius:6px;cursor:pointer;position:relative;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .ui-sel-opt[data-active="1"]{background:#f1f4f9}
    .ui-sel-opt[aria-selected="true"]{font-weight:500}
    .ui-sel-opt[aria-disabled="true"]{opacity:.45;cursor:not-allowed}
    .ui-sel-opt .ui-sel-check{position:absolute;left:8px;top:50%;transform:translateY(-50%);color:#2f6bed}
    .ui-sel-group{padding:8px 8px 4px;font-size:11px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:#8a919c}
    .ui-sel-empty{padding:10px 8px;color:#8a919c;font-size:12.5px}`;
  document.head.appendChild(css);

  const esc_ = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const CHEV = `<svg class="ui-sel-chev" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m7 15 5 5 5-5"/><path d="m7 9 5-5 5 5"/></svg>`;
  const CHECK = `<svg class="ui-sel-check" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`;
  const SEARCH = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#8a919c" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="position:absolute;left:10px;top:9px" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>`;
  let openPop = null;

  function close(focusBtn) {
    if (!openPop) return;
    const { pop, btn, off } = openPop;
    pop.remove();
    document.removeEventListener("mousedown", off, true);
    window.removeEventListener("resize", openPop.reposition);
    window.removeEventListener("scroll", openPop.reposition, true);
    btn.setAttribute("aria-expanded", "false");
    openPop = null;
    if (focusBtn && btn.isConnected) btn.focus();
  }

  function choose(sel, value) {
    if (sel.value !== value) {
      sel.value = value;
      sel.dispatchEvent(new Event("input", { bubbles: true }));
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }

  function open(sel, btn) {
    close();
    const items = [];
    for (const node of sel.children) {
      if (node.tagName === "OPTGROUP") {
        items.push({ group: node.label });
        for (const o of node.children) items.push({ o });
      } else if (node.tagName === "OPTION") items.push({ o: node });
    }
    const opts = items.filter((x) => x.o && !x.o.hidden);
    const searchable = opts.length > 8;
    const pop = document.createElement("div");
    pop.className = "ui-sel-pop";
    pop.innerHTML = `${searchable ? `<div style="position:relative">${SEARCH}<input class="ui-sel-search" placeholder="Search…" aria-label="Filter options"/></div>` : ""}<div class="ui-sel-list" role="listbox" tabindex="-1"></div>`;
    document.body.appendChild(pop);
    const list = pop.querySelector(".ui-sel-list"), input = pop.querySelector(".ui-sel-search");
    let active = -1, shown = [];
    const paint = (q) => {
      const needle = (q || "").trim().toLowerCase();
      shown = [];
      let html = "", lastGroup = null;
      items.forEach((x) => {
        if (x.group != null) { lastGroup = x.group; return; }
        if (!x.o || x.o.hidden) return;
        if (needle && !x.o.text.toLowerCase().includes(needle)) return;
        if (lastGroup) { html += `<div class="ui-sel-group">${esc_(lastGroup)}</div>`; lastGroup = null; }
        const i = shown.length; shown.push(x.o);
        const sel_ = x.o.value === sel.value && x.o.index === sel.selectedIndex;
        html += `<div class="ui-sel-opt" role="option" data-i="${i}" aria-selected="${sel_}" aria-disabled="${x.o.disabled}" title="${esc_(x.o.text)}">${sel_ ? CHECK : ""}${esc_(x.o.text)}</div>`;
      });
      list.innerHTML = html || `<div class="ui-sel-empty">No match</div>`;
      active = Math.max(0, shown.findIndex((o) => o.index === sel.selectedIndex));
      mark();
    };
    const mark = () => {
      list.querySelectorAll(".ui-sel-opt").forEach((el) => el.dataset.active = +el.dataset.i === active ? "1" : "0");
      const a = list.querySelector('.ui-sel-opt[data-active="1"]'); if (a) a.scrollIntoView({ block: "nearest" });
    };
    const pick = (i) => { const o = shown[i]; if (!o || o.disabled) return; close(true); choose(sel, o.value); };
    list.onmousedown = (e) => e.preventDefault();
    list.onclick = (e) => { const el = e.target.closest(".ui-sel-opt"); if (el) pick(+el.dataset.i); };
    list.onmousemove = (e) => { const el = e.target.closest(".ui-sel-opt"); if (el && +el.dataset.i !== active) { active = +el.dataset.i; mark(); } };
    const onKey = (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); active = Math.min(shown.length - 1, active + 1); mark(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); active = Math.max(0, active - 1); mark(); }
      else if (e.key === "Home") { e.preventDefault(); active = 0; mark(); }
      else if (e.key === "End") { e.preventDefault(); active = shown.length - 1; mark(); }
      else if (e.key === "Enter") { e.preventDefault(); pick(active); }
      else if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); e.stopPropagation(); close(true); }
    };
    pop.addEventListener("keydown", onKey);
    if (input) input.oninput = () => paint(input.value);
    paint("");
    const reposition = () => {
      if (!btn.isConnected) { close(); return; }
      const r = btn.getBoundingClientRect();
      const w = Math.max(r.width, Math.min(320, Math.max(180, r.width)));
      pop.style.minWidth = w + "px"; pop.style.maxWidth = Math.max(w, 360) + "px";
      const h = pop.offsetHeight, below = r.bottom + 4, above = r.top - h - 4;
      pop.style.top = (below + h > window.innerHeight - 8 && above > 8 ? above : Math.min(below, window.innerHeight - h - 8)) + "px";
      pop.style.left = Math.max(8, Math.min(r.left, window.innerWidth - pop.offsetWidth - 8)) + "px";
    };
    reposition();
    const off = (e) => { if (!pop.contains(e.target) && !btn.contains(e.target)) close(); };
    document.addEventListener("mousedown", off, true);
    window.addEventListener("resize", reposition);
    window.addEventListener("scroll", reposition, true);
    btn.setAttribute("aria-expanded", "true");
    openPop = { pop, btn, off, reposition };
    (input || list).focus();
  }

  /* keep the button's label in step with the select, however its value changes (user, code, re-rendered options) */
  const proto = HTMLSelectElement.prototype;
  for (const prop of ["value", "selectedIndex"]) {
    const d = Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) continue;
    Object.defineProperty(proto, prop, { configurable: true, enumerable: d.enumerable, get: d.get,
      set(v) { d.set.call(this, v); if (this.__uiPaint) this.__uiPaint(); } });
  }

  function enhance(sel) {
    if (sel.__uiPaint || sel.multiple || sel.size > 1 || sel.hasAttribute("data-native-select") || sel.closest("[data-native-select]")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = (sel.getAttribute("class") || "") + " ui-sel-btn";
    const st = sel.getAttribute("style"); if (st) btn.setAttribute("style", st);
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (sel.getAttribute("aria-label")) btn.setAttribute("aria-label", sel.getAttribute("aria-label"));
    if (sel.title) btn.title = sel.title;
    if (sel.id && !sel.getAttribute("aria-label")) btn.setAttribute("aria-label", sel.id);
    sel.__uiPaint = () => {
      const o = sel.options[sel.selectedIndex];
      btn.innerHTML = `<span class="ui-sel-label">${esc_(o ? o.text : "")}</span>${CHEV}`;
      btn.disabled = sel.disabled;
      const cls = (sel.getAttribute("class") || "").replace(/\bui-sel-native\b/g, "").trim();
      if (btn.dataset.cls !== cls) { btn.className = cls + " ui-sel-btn"; btn.dataset.cls = cls; }
      const s2 = sel.getAttribute("style"); if (s2 !== btn.getAttribute("style")) { if (s2) btn.setAttribute("style", s2); else btn.removeAttribute("style"); }
    };
    sel.__uiPaint();
    sel.classList.add("ui-sel-native");
    sel.setAttribute("tabindex", "-1");
    sel.setAttribute("aria-hidden", "true");
    sel.after(btn);
    sel.addEventListener("change", () => sel.__uiPaint());
    new MutationObserver(() => sel.__uiPaint()).observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "style", "class", "selected"], characterData: true });
    btn.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); if (openPop && openPop.btn === btn) close(); else if (!btn.disabled) open(sel, btn); });
    btn.addEventListener("keydown", (e) => {
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { e.preventDefault(); if (!btn.disabled) open(sel, btn); }
    });
    // the select can be removed (a table re-render): drop its button with it
    sel.__uiBtn = btn;
  }

  function scan(root) {
    (root || document).querySelectorAll("select").forEach(enhance);
    document.querySelectorAll(".ui-sel-btn").forEach((b) => { const s = b.previousElementSibling; if (!s || s.tagName !== "SELECT") b.remove(); });
  }
  let pending = false;
  // a timer, not requestAnimationFrame: animation frames are paused in a background tab, which left pages opened
  // there with plain selects until the tab was looked at
  new MutationObserver(() => { if (pending) return; pending = true; setTimeout(() => { pending = false; scan(document); }, 0); })
    .observe(document.documentElement, { childList: true, subtree: true });
  window.uiSelectIsOpen = () => !!openPop;
  window.uiSelectClose = () => close();
  if (document.readyState !== "loading") scan(document); else document.addEventListener("DOMContentLoaded", () => scan(document));
})();
