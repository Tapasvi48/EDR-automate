/* overflow.js — no text overflows anywhere in the console (loads after every other view file).

   Shared helpers every module can use (globals, like esc() and ph()):
     clip(text, {max, lines, mono, cls, title, empty})  one line with "…" (max = px or CSS length), or a 2–3 line
                                                        clamp with a "Show more" toggle (lines: 2|3). The full text
                                                        is always in the tooltip.
     clipList(items, {show, title, mono, max})          the first `show` values as chips, then "+N more" that opens
                                                        a popover with every value.
     OV.pop(anchor, {title, text, items})               the small "see more" popover (copyable, wraps anything).
     OV.refresh()                                       re-fit every table now (also runs by itself on DOM changes).

   And one automatic pass over every table in the app (no page has to opt in):
     - columns are capped so a table fits its card (water-filling the widest text columns down to a floor, never
       below the header label); a text column is never wider than 460 px either;
     - a cell whose text is cut gets an ellipsis, the full text as its tooltip and a small expand button (row hover,
       always visible on touch screens) that opens the popover — a click there never opens the row's side panel;
     - a cut cell holding a list of chips shows the chips that fit, then "+N more";
     - any `.truncate` / `.clip-1` element that is cut gets its full text as a tooltip;
     - `[data-clamp]` blocks that are clamped get a "Show more" / "Show less" toggle.
   Opt out per table with data-ovf="off", per cell with data-ovf="keep" (or class cell-wrap). */
(function () {
  "use strict";
  const OV = (window.OV = window.OV || {});
  const HARD = 460;          // widest a text column may grow
  const FLOOR = 72;          // narrowest a capped column may get (never below its header label)
  const e_ = (s) => (typeof esc === "function" ? esc(s) : String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]));
  const icon = (n, c) => (typeof ph === "function" ? ph(n, c) : `<i class="ph ph-${n} ${c || ""}"></i>`);
  const norm = (s) => String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  const tip = (s) => { s = norm(s); return s.length > 1200 ? s.slice(0, 1199) + "…" : s; };

  /* ------------------------------------------------------------------ string helpers for modules */
  const len = (m) => (m == null ? "" : typeof m === "number" ? m + "px" : String(m));
  window.clip = function clip(text, o) {
    o = typeof o === "number" ? { max: o } : (o || {});
    const s = text == null ? "" : String(text);
    if (!s.trim()) return o.empty != null ? o.empty : `<span class="text-muted">—</span>`;
    const t = e_(s), ti = e_(tip(o.title != null ? o.title : s));
    const cls = (o.mono ? " font-mono" : "") + (o.cls ? " " + o.cls : "");
    if (o.lines && o.lines > 1) {
      return `<span class="clip-n${cls}" data-clamp="${+o.lines}" style="-webkit-line-clamp:${+o.lines};${o.max ? "max-width:" + len(o.max) : ""}" title="${ti}">${t}</span>`;
    }
    return `<span class="clip-1${cls}"${o.max ? ` style="max-width:${len(o.max)}"` : ""} title="${ti}">${t}</span>`;
  };
  window.clipList = function clipList(items, o) {
    o = o || {};
    const a = [...new Set((items || []).map((x) => norm(x && typeof x === "object" ? x.name || x.value || x.label || "" : x)).filter(Boolean))];
    if (!a.length) return o.empty != null ? o.empty : `<span class="text-muted">—</span>`;
    const show = Math.max(1, o.show || 3);
    const chip = (x) => `<span class="ovf-chip${o.mono ? " font-mono" : ""}"${o.max ? ` style="max-width:${len(o.max)}"` : ""} title="${e_(x)}">${e_(x)}</span>`;
    const rest = a.length - show;
    return `<span class="clip-list">${a.slice(0, show).map(chip).join("")}${rest > 0 ? `<button type="button" class="ovf-plus" data-ovf-list="${e_(JSON.stringify(a))}" data-ovf-title="${e_(o.title || "")}" title="${e_(tip(a.slice(show).join(", ")))}" aria-label="Show all ${a.length} values">+${rest} more</button>` : ""}</span>`;
  };
  OV.clip = window.clip; OV.clipList = window.clipList;

  /* ------------------------------------------------------------------ the "see more" popover */
  OV.pop = function (anchor, o) {
    document.querySelectorAll(".ovf-pop").forEach((m) => m.remove());
    const items = o.items && o.items.length > 1 ? o.items : null;
    const text = norm(o.text);
    const pop = document.createElement("div");
    pop.className = "ovf-pop"; pop.setAttribute("role", "dialog"); pop.setAttribute("aria-label", o.title || "Full text");
    pop.innerHTML = `<div class="flex items-center gap-2 px-3 pt-2.5 pb-1.5">
        <div class="flex-1 min-w-0 truncate text-[11px] uppercase tracking-wide font-semibold text-muted">${e_(o.title || (items ? `${items.length} values` : "Full text"))}</div>
        <button type="button" data-ovc class="ovf-pbtn" title="Copy" aria-label="Copy">${icon("copy", "text-[14px]")}</button>
        <button type="button" data-ovx class="ovf-pbtn" title="Close" aria-label="Close">${icon("x", "text-[14px]")}</button></div>
      <div class="ovf-pbody">${items ? `<ul>${items.map((x) => `<li>${e_(x)}</li>`).join("")}</ul>` : `<div class="ovf-ptext">${e_(text)}</div>`}</div>
      ${o.open ? `<div class="border-t border-border px-3 py-2"><button type="button" data-ovo class="text-[12.5px] font-medium text-accent hover:underline inline-flex items-center gap-1">${icon("arrow-square-out", "text-[13px]")}Open details</button></div>` : ""}`;
    document.body.appendChild(pop);
    const r = anchor.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight;
    const below = r.bottom + 6 + h <= window.innerHeight - 8;
    pop.style.top = Math.max(8, below ? r.bottom + 6 : r.top - h - 6) + "px";
    pop.style.left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + "px";
    const close = () => { pop.remove(); document.removeEventListener("mousedown", off, true); document.removeEventListener("keydown", key, true); window.removeEventListener("scroll", onScroll, true); };
    const off = (ev) => { if (!pop.contains(ev.target) && !anchor.contains(ev.target)) close(); };
    const key = (ev) => { if (ev.key === "Escape") { ev.stopPropagation(); close(); if (anchor.isConnected) anchor.focus(); } };
    const onScroll = (ev) => { if (!pop.contains(ev.target)) close(); };
    setTimeout(() => { document.addEventListener("mousedown", off, true); document.addEventListener("keydown", key, true); window.addEventListener("scroll", onScroll, true); }, 0);
    pop.querySelector("[data-ovx]").onclick = close;
    pop.querySelector("[data-ovc]").onclick = async () => {
      const s = items ? items.join("\n") : text;
      try { await navigator.clipboard.writeText(s); if (typeof toast === "function") toast("Copied"); } catch (_e) { if (typeof toast === "function") toast("Copy is not allowed here — select the text instead", true); }
    };
    const ob = pop.querySelector("[data-ovo]"); if (ob) ob.onclick = () => { close(); o.open(); };
    setTimeout(() => pop.querySelector("[data-ovx]").focus(), 0);
    return pop;
  };

  /* the readable text of a cell: no buttons, menus, option lists or our own controls */
  const cellText = (td) => {
    const c = td.cloneNode(true);
    c.querySelectorAll("button,select,option,script,style,input,[data-qmpop],.ovf-more,.ovf-plus,[hidden]").forEach((n) => n.remove());
    c.querySelectorAll(".ovf-hid").forEach((n) => n.classList.remove("ovf-hid"));
    return norm(c.textContent);
  };
  const headOf = (td) => {
    const t = td.closest("table"); if (!t) return "";
    const ths = t.querySelectorAll("thead tr:last-child th"); const idx = colIndex(td);
    return ths[idx] ? norm(ths[idx].textContent) : "";
  };
  const colIndex = (td) => { let i = 0; for (let c = td.previousElementSibling; c; c = c.previousElementSibling) i += c.colSpan || 1; return i; };

  /* clicks on our controls: never reach the row underneath (which would open its side panel) */
  document.addEventListener("click", (ev) => {
    const more = ev.target.closest && ev.target.closest(".ovf-more");
    const list = ev.target.closest && ev.target.closest("[data-ovf-list]");
    const tog = ev.target.closest && ev.target.closest(".ovf-toggle");
    if (!more && !list && !tog) return;
    ev.preventDefault(); ev.stopPropagation();
    if (tog) {
      const box = tog.previousElementSibling; if (!box) return;
      const on = !box.classList.contains("ovf-open"); box.classList.toggle("ovf-open", on);
      tog.textContent = on ? "Show less" : "Show more"; tog.setAttribute("aria-expanded", on); return;
    }
    if (list) {
      let items = []; try { items = JSON.parse(list.dataset.ovfList || "[]"); } catch (_e) { items = []; }
      const td = list.closest("td");
      OV.pop(list, { title: list.dataset.ovfTitle || (td ? headOf(td) : ""), items, text: items.join(", ") }); return;
    }
    const host = more.closest("td") || more.parentElement;
    const tr = host.closest("tr");
    const opener = tr && (tr.querySelector("[data-qrow]") || (tr.dataset.host && typeof openHost === "function" ? tr : null));
    const items = host._ovfItems || null;
    const full = host._ovfFull || cellText(host);
    const parts = !items && /,\s/.test(full) && full.split(/,\s+/).length >= 4 ? full.split(/,\s+/) : null;
    OV.pop(more, { title: host.tagName === "TD" ? headOf(host) : "", text: full, items: items || parts,
      open: opener ? () => { const a = tr.querySelector("[data-qrow]"); if (a) a.click(); else tr.click(); } : null });
  }, true);

  /* ------------------------------------------------------------------ table fitting */
  const scrollBox = (t) => {
    for (let s = t.parentElement; s && s !== document.body; s = s.parentElement) {
      const ox = getComputedStyle(s).overflowX;
      if (ox === "auto" || ox === "scroll" || ox === "hidden" || ox === "clip") return s;
    }
    return t.parentElement;
  };
  const isTextCol = (cells) => !cells.some((td) => td.dataset.ovf === "keep" || td.classList.contains("cell-wrap")
    || td.querySelector("select,textarea,input:not([type=checkbox]):not([type=radio]),canvas,svg.chart,[data-ovf=keep]")
    || td.querySelectorAll("button,a.btn,.btn").length > 1);
  const labelW = (th) => {
    if (!th) return 0;
    const r = document.createRange(); r.selectNodeContents(th);
    const cs = getComputedStyle(th);
    return Math.ceil(r.getBoundingClientRect().width + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight) + 2);
  };
  /* the narrowest a header gets when its label may wrap: its longest word plus its icons and padding */
  let ctx2d = null;
  const thMin = (th) => {
    if (!th) return 0;
    const label = norm(th.textContent);
    if (!label) return labelW(th);
    const cs = getComputedStyle(th);
    ctx2d = ctx2d || document.createElement("canvas").getContext("2d");
    ctx2d.font = cs.font;
    const word = Math.max(...label.split(/\s+/).map((w) => ctx2d.measureText(w).width));
    let extra = 0;
    th.querySelectorAll("button, input, .srt").forEach((x) => {
      if (x.parentElement.closest("button")) return;
      const xs = getComputedStyle(x); if (xs.position === "absolute" || xs.display === "none") return;
      extra += x.getBoundingClientRect().width + 4;
    });
    return Math.ceil(word + extra + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight) + 4);
  };

  /* the natural width of what a cell shows: its text runs and inline boxes (chips, icons, buttons), not the block
     boxes around them (a `block max-w-[240px]` span holding "—" is 240 px wide, its text is 10) */
  const ATOM = new Set(["inline-block", "inline-flex", "inline-grid"]);
  function contentW(td, rng) {
    let L = Infinity, R = -Infinity;
    const add = (r) => { if (r.width > 0) { if (r.left < L) L = r.left; if (r.right > R) R = r.right; } };
    const tw = document.createTreeWalker(td, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = tw.nextNode(); n; n = tw.nextNode()) {
      if (n.nodeType === 3) { if (!n.textContent.trim()) continue; rng.selectNodeContents(n); for (const r of rng.getClientRects()) add(r); continue; }
      if (n.classList && (n.classList.contains("ovf-more") || n.hasAttribute("data-qmpop"))) { tw.nextSibling(); continue; }
      const tag = n.tagName;
      if (tag === "IMG" || tag === "svg" || tag === "INPUT" || tag === "SELECT" || tag === "CANVAS" || (n.classList && n.classList.contains("ph"))) { add(n.getBoundingClientRect()); continue; }
      const d = getComputedStyle(n).display;
      if (d === "none") { tw.nextSibling(); continue; }
      if (ATOM.has(d) || tag === "BUTTON") add(n.getBoundingClientRect());
    }
    const cs = getComputedStyle(td);
    return R > L ? Math.ceil(R - L + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight) + 1) : 0;
  }

  function rowsOf(t) {
    const out = [];
    t.querySelectorAll(":scope > tbody > tr, :scope > tr").forEach((tr) => {
      if (tr.hidden || tr.style.display === "none") return;
      const cells = [...tr.children].filter((c) => c.tagName === "TD");
      if (!cells.length) return;
      let i = 0; const row = [];
      cells.forEach((td) => { const span = td.colSpan || 1; if (span === 1) row.push([i, td]); i += span; });
      out.push(row);
    });
    return out;
  }

  function fitTable(t) {
    if (t.dataset.ovf === "off" || t.closest("[data-ovf=off]")) return;
    const tw = t.offsetWidth; if (!tw) return;
    const box = scrollBox(t); const bw = box ? box.clientWidth : window.innerWidth;
    const rows = rowsOf(t);
    const sig = `${rows.length}:${(t.tBodies[0] || t).textContent.length}:${bw}:${window.innerWidth}:${[...t.querySelectorAll("thead th")].filter((h) => h.offsetWidth).length}`;
    const ths0 = t.querySelector("thead th"), td0 = t.querySelector("tbody td"), tdN = t.querySelector("tbody tr:last-child td:last-child");
    // the same text can come back in new elements (a refresh, a header repaint): those need the pass again
    const fresh = (ths0 && !ths0._ovf) || (td0 && !td0._ovf) || (tdN && !tdN._ovf);
    if (t._ovfSig === sig && !fresh) return;
    // start from the natural layout: drop the caps of an earlier pass
    t.querySelectorAll("td[data-ovf-cap]").forEach((td) => { td.style.maxWidth = ""; td.removeAttribute("data-ovf-cap"); });
    t.querySelectorAll("th.ovf-thwrap").forEach((h) => h.classList.remove("ovf-thwrap"));
    unCut(t);
    const resized = !!t.querySelector("colgroup[data-resize]");
    const fixed = resized || getComputedStyle(t).tableLayout === "fixed";
    const wide = bw >= 720;
    // min-w-[…] on a table is a phone-scroll guard; on a desktop card a few px short of it, it only adds a scrollbar
    if (wide && !resized && rows.length) { const mw = parseFloat(getComputedStyle(t).minWidth) || 0; if (mw > bw && mw - bw <= 160) t.style.minWidth = "0px"; }
    if (!fixed && rows.length) {
      const avail = wide ? bw : Math.max(bw, parseFloat(getComputedStyle(t).minWidth) || 0);
      const cols = {};
      rows.forEach((row) => row.forEach(([i, td]) => { (cols[i] = cols[i] || []).push(td); }));
      const ths = [...t.querySelectorAll("thead tr:last-child th")];
      const idx = Object.keys(cols).map(Number);
      // W: the column's natural width; MED: the median width of what its cells show (cells share the column width)
      const rng = document.createRange();
      const cw = (td) => contentW(td, rng);
      const W = {}, MED = {};
      idx.forEach((i) => { W[i] = cols[i][0].getBoundingClientRect().width; const ws = cols[i].map(cw).sort((a, b) => a - b); MED[i] = Math.min(W[i], ws[Math.floor(ws.length / 2)]); });
      const text = idx.filter((i) => isTextCol(cols[i]));
      const caps = {};
      text.forEach((i) => { if (W[i] > HARD) caps[i] = HARD; });
      const total = Math.max(t.getBoundingClientRect().width, t.scrollWidth) - text.reduce((a, i) => a + (caps[i] ? W[i] - caps[i] : 0), 0);
      let excess = total - avail;
      if (excess > 1) {
        // too wide for its card: long header labels may wrap onto a second line, then one level L is lowered over
        // the widest text columns (water-filling) until the excess is gone; no column goes below its header
        ths.forEach((h) => h.classList.add("ovf-thwrap"));
        // a column whose usual value is short (addresses, dates) keeps that value whole; only the long tail is cut.
        // When that is still too wide (a dozen columns), a second pass keeps only values up to ~132 px (an IPv4 address with its status dot) whole.
        const level = (keep) => {
          const floor = {}; text.forEach((i) => { floor[i] = Math.max(FLOOR, thMin(ths[i]), Math.min(MED[i], keep)); });
          const out = Object.assign({}, caps);
          const w = text.map((i) => ({ i, w: Math.min(W[i], caps[i] || W[i]) })).filter((x) => x.w > floor[x.i]).sort((a, b) => b.w - a.w);
          let L = null, sum = 0;
          for (let k = 0; k < w.length; k++) {
            sum += w[k].w;
            const cand = (sum - excess) / (k + 1);
            const next = k + 1 < w.length ? w[k + 1].w : 0;
            if (cand >= next) { L = cand; break; }
          }
          if (L == null) L = 0;
          let left = excess;
          w.forEach((x) => { if (x.w > L) { out[x.i] = Math.max(floor[x.i], Math.floor(L)); left -= x.w - out[x.i]; } });
          return { out, left };
        };
        let r = level(220);
        if (r.left > 1) r = level(132);
        if (r.left > 1 && !wide) r = level(0);       // a small card (a widget, a panel): cut values rather than scroll
        Object.assign(caps, r.out);
      }
      t._ovfDbg = { W, MED, text, caps, excess, avail };
      Object.entries(caps).forEach(([i, cap]) => cols[i].forEach((td) => { td.style.maxWidth = cap + "px"; td.dataset.ovfCap = "1"; }));
    }
    t.querySelectorAll("th").forEach((h) => { if (h.offsetWidth && h.scrollWidth > h.clientWidth + 1) h.classList.add("ovf-thwrap"); });
    markCut(t);
    t.querySelectorAll("th, td").forEach((c) => { c._ovf = 1; });
    t._ovfSig = sig;
  }

  function unCut(root) {
    root.querySelectorAll(".ovf-more").forEach((b) => b.remove());
    root.querySelectorAll(".ovf-plus[data-ovf-auto]").forEach((b) => b.remove());
    root.querySelectorAll(".ovf-hid").forEach((n) => n.classList.remove("ovf-hid"));
    root.querySelectorAll("td.ovf-cut").forEach((td) => { td.classList.remove("ovf-cut"); if (td.dataset.ovfTitle) { td.removeAttribute("title"); td.removeAttribute("data-ovf-title"); } td._ovfItems = null; td._ovfFull = null; });
  }

  const clear = (c) => !c || c === "transparent" || /rgba\([^)]*,\s*0\)$/.test(c);
  const chipLook = (k) => { const cs = getComputedStyle(k); return parseFloat(cs.borderTopWidth) > 0 || !clear(cs.backgroundColor); };
  /* the element in a cell that lists several values (chips, tags, ports): the one with the most short children */
  function chipBox(td) {
    let best = null;
    [td, ...td.querySelectorAll("div,span,p")].forEach((el) => {
      const kids = [...el.children].filter((k) => !k.matches(".ph,i,svg,br,.ovf-more,.ovf-plus"));
      if (kids.length < 3) return;
      if ([...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.replace(/[\s,·|]+/g, ""))) return;
      if (!kids.every((k) => { const s = norm(k.textContent); return s && s.length <= 80 && !k.querySelector("div,table,select,input") && chipLook(k); })) return;
      if (!best || kids.length > best.kids.length) best = { el, kids };
    });
    return best;
  }

  function markCut(t) {
    t.querySelectorAll(":scope > tbody > tr > td, :scope > tr > td").forEach((td) => {
      if (td.dataset.ovf === "keep" || td.classList.contains("cell-wrap") || !td.offsetWidth) return;
      let cut = td.scrollWidth > td.clientWidth + 1;
      if (!cut) {
        // an inner truncate that is cut (it already shows "…"), or a chip whose label runs out of it, counts too
        cut = [...td.querySelectorAll(".truncate,.clip-1,.flex,.inline-flex")].some((x) => x.scrollWidth > x.clientWidth + 1);
      }
      if (!cut) return;
      const full = cellText(td); if (!full) return;
      td.classList.add("ovf-cut");
      td._ovfFull = full;
      if (!td.title && !td.querySelector("[title]")) { td.title = tip(full); td.dataset.ovfTitle = "1"; }
      if (getComputedStyle(td).position === "static") td.style.position = "relative";
      const cb = chipBox(td);
      if (cb) {
        td._ovfItems = cb.kids.map((k) => norm(k.textContent));
        const right = td.getBoundingClientRect().right - parseFloat(getComputedStyle(td).paddingRight) - 64;
        let hid = 0;
        cb.kids.forEach((k, n) => { if (n > 0 && (hid || k.getBoundingClientRect().right > right)) { k.classList.add("ovf-hid"); hid++; } });
        if (hid) {
          const b = document.createElement("button"); b.type = "button"; b.className = "ovf-plus"; b.dataset.ovfAuto = "1";
          b.dataset.ovfList = JSON.stringify(td._ovfItems); b.dataset.ovfTitle = headOf(td); b.textContent = `+${hid} more`;
          b.setAttribute("aria-label", `Show all ${td._ovfItems.length} values`);
          cb.el.appendChild(b);
          if (td.scrollWidth <= td.clientWidth + 1) return;   // the chips that are left fit: no expand button needed
        }
      }
      const b = document.createElement("button"); b.type = "button"; b.className = "ovf-more";
      b.title = "Show the full text"; b.setAttribute("aria-label", "Show the full text");
      b.innerHTML = icon("arrows-out-simple", "text-[12px]");
      td.appendChild(b);
    });
  }

  /* ------------------------------------------------------------------ outside tables: tooltips + clamp toggles */
  function markLoose(root) {
    root.querySelectorAll(".truncate,.clip-1").forEach((x) => {
      if (x.closest("td.ovf-cut") || x.title || x.closest("[title]") && x.closest("[title]") !== document.body) return;
      if (x.scrollWidth > x.clientWidth + 1) { x.title = tip(x.textContent); }
    });
    root.querySelectorAll("[data-clamp]").forEach((x) => {
      const next = x.nextElementSibling;
      const has = next && next.classList.contains("ovf-toggle");
      if (x.classList.contains("ovf-open")) return;
      const over = x.scrollHeight > x.clientHeight + 1;
      if (over && !has) {
        const b = document.createElement("button"); b.type = "button"; b.className = "ovf-toggle"; b.textContent = "Show more"; b.setAttribute("aria-expanded", "false");
        x.after(b);
      } else if (!over && has) next.remove();
    });
  }

  /* ------------------------------------------------------------------ the scheduler */
  let timer = null, busy = false;
  const roots = () => [document.getElementById("app"), ...document.querySelectorAll("body > .easm-drawer, body > [role=dialog], body > .assetpage, body > div.fixed")].filter(Boolean);
  OV.refresh = function (force) {
    if (busy) return;
    busy = true;
    try {
      const seen = new Set();
      roots().forEach((r) => r.querySelectorAll("table").forEach((t) => {
        if (seen.has(t)) return; seen.add(t);
        if (force) t._ovfSig = null;
        try { fitTable(t); } catch (err) { /* one odd table must not stop the rest */ }
      }));
      roots().forEach((r) => { try { markLoose(r); } catch (err) { /* ignore */ } });
    } finally {
      if (obs) obs.takeRecords();   // our own changes are not news
      busy = false;
    }
  };
  const schedule = () => { if (timer) return; timer = setTimeout(() => { timer = null; requestAnimationFrame(() => OV.refresh()); }, 90); };
  const obs = new MutationObserver((recs) => {
    if (busy) return;
    if (recs.every((r) => r.type === "attributes" ? r.target.closest && r.target.closest(".ovf-pop") : [...r.addedNodes, ...r.removedNodes].every((n) => n.nodeType !== 1 || (n.classList && (n.classList.contains("ovf-more") || n.classList.contains("ovf-plus") || n.classList.contains("ovf-pop") || n.classList.contains("ovf-toggle")))))) return;
    schedule();
  });
  obs.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "hidden"] });
  let rz = null;
  window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => OV.refresh(true), 150); });
  schedule();
})();
