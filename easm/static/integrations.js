/* integrations.js — outside integrations + attribution review (loads after app.js / r7views.js / aifcviews.js).
   * window.aetherTicketPanel(host, refKind, item): the "Ticket" block in the finding and event drawers.
   * VIEWS.attribution: the attribution review queue (Inventory → Attribution Review).
   Backend: easm/integrations.py and easm/attribution.py. */
(function () {
  "use strict";

  /* ---------------------------------------------------------------- ticket block (finding / alert drawers) */
  async function ticketPanel(host, refKind, item) {
    if (!host || !item || !item.id) return;
    const paint = async () => {
      let d;
      try { d = await api(`/tickets?ref_kind=${refKind}&ref_id=${encodeURIComponent(item.id)}`); }
      catch (e) { host.innerHTML = ""; return; }
      const systems = d.systems || [];
      const live = (d.rows || []).filter((t) => t.ticket_key);
      const failed = (d.rows || []).filter((t) => !t.ticket_key && t.error);
      const name = (s) => (s === "servicenow" ? "ServiceNow" : "Jira");
      const rows = live.map((t) => `<div class="flex items-center gap-2.5 py-1.5 text-[13px]">
          <span class="inline-flex items-center rounded-md px-2 py-0.5 text-[11.5px] font-medium bg-[#eef1f6] text-[#3c4048]">${name(t.system)}</span>
          <a href="${esc(t.url || "#")}" target="_blank" rel="noopener" class="font-mono text-accent hover:underline">${esc(t.ticket_key)}</a>
          <span class="text-[#3c4048]">${esc(t.status || "—")}</span>
          <span class="text-[11.5px] text-muted ml-auto">${t.synced_at ? "synced " + esc(rel(t.synced_at)) : ""}${t.auto ? " · auto-rule" : ""}</span>
          <button data-tk-sync="${t.id}" class="btn btn-ghost h-7 px-2 text-[12px] inline-flex items-center gap-1" title="Pull the current status from ${name(t.system)}">${ph("arrows-clockwise", "text-[12px]")}Sync</button></div>`).join("");
      const errs = failed.map((t) => `<div class="text-[12px] text-crit py-1">${name(t.system)}: ${esc(t.error)}</div>`).join("");
      const open = systems.filter((s) => !live.some((t) => t.system === s));
      const buttons = open.map((s) => `<button data-tk-new="${s}" class="btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("ticket", "text-[14px]")}Create ${name(s)} ticket</button>`).join("");
      host.innerHTML = `<div><div class="text-[13px] font-semibold mb-2">Ticket</div><div class="card p-3.5">
          ${rows || errs || (systems.length ? "" : `<div class="text-[12.5px] text-muted">No ticketing system is turned on. Connect Jira or ServiceNow on the <a href="#connectors" class="text-accent hover:underline">Connectors</a> page.</div>`)}
          ${rows && errs ? errs : ""}
          ${!rows && systems.length ? `<div class="text-[12.5px] text-muted mb-2">No ticket yet.</div>` : ""}
          ${buttons ? `<div class="flex items-center gap-2 flex-wrap ${rows ? "mt-2" : ""}">${buttons}</div>` : ""}</div></div>`;
      host.querySelectorAll("[data-tk-new]").forEach((b) => b.onclick = async () => {
        b.disabled = true;
        try {
          const r = await api("/tickets", { method: "POST", body: { ref_kind: refKind, ref_id: item.id, system: b.dataset.tkNew } });
          if (r.ok) toast(`Ticket ${r.ticket.ticket_key} ${r.existing ? "already exists" : "created"}`);
          else toast(`Ticket not created: ${r.detail || "error"}`, true);
        } catch (e) { toast(`Ticket not created: ${e.message}`, true); }
        paint();
      });
      host.querySelectorAll("[data-tk-sync]").forEach((b) => b.onclick = async () => {
        b.disabled = true;
        try { const r = await api("/tickets/sync", { method: "POST", body: { id: Number(b.dataset.tkSync) } }); toast(r.failed ? `Sync failed: ${(r.errors || [])[0] || ""}` : "Status synced", !!r.failed); }
        catch (e) { toast(e.message, true); }
        paint();
      });
    };
    paint();
  }
  window.aetherTicketPanel = ticketPanel;

  /* ---------------------------------------------------------------- attribution review queue */
  const PIVOT_ICON = { cert_san: "certificate", cert_san_shared: "certificate", cert_org: "certificate", rdap_org: "identification-card",
    rdap_email: "envelope-simple", rdap_email_domain: "envelope-simple", ns: "hard-drives", ns_self: "hard-drives", mx: "envelope",
    mx_self: "envelope", rdns: "arrows-left-right", rdns_seed_ip: "arrows-left-right", favicon: "image-square", favicon_cdn: "image-square",
    dns_resolution: "tree-structure", email_domain: "at", brand: "tag" };
  const CONF = { high: ["#dcefe4", "#1e7f4f"], medium: ["#fdf1e7", "#9a5b00"], low: ["#f1f2f4", "#5a6273"] };
  const STATUS_LABEL = { pending: "Pending review", owned: "Owned", "third-party": "Third-party", "out-of-scope": "Out of scope", all: "All" };
  const st = { status: "pending", seed: "", kind: "", open: new Set() };

  async function attributionView(v) {
    const [q, tg] = await Promise.all([
      api(`/attribution/candidates?status=${st.status}${st.seed ? "&seed_id=" + st.seed : ""}${st.kind ? "&kind=" + st.kind : ""}`),
      api("/targets").catch(() => ({ rows: [] })),
    ]);
    if (typeof viewStale === "function" && viewStale(v)) return;
    const seeds = tg.rows || [];
    const counts = q.counts || {};
    const pill = (c) => { const k = CONF[c.confidence] || CONF.low; return `<span class="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[12px] font-medium tnum" style="background:${k[0]};color:${k[1]}">${c.score}<span class="capitalize">· ${esc(c.confidence)}</span></span>`; };
    const reasonList = (c) => (c.reasons || []).map((r) => `<li class="flex items-start gap-2 py-1"><span class="text-muted mt-0.5">${ph(PIVOT_ICON[r.pivot] || "dot", "text-[13px]")}</span>
        <span class="min-w-0"><span class="font-medium text-[#17181c]">${esc(r.label)}</span> <span class="text-[11.5px] text-muted tnum">+${Math.round(r.weight * 100)}</span><br><span class="text-[12.5px] text-[#3c4048]">${esc(r.detail)}</span></span></li>`).join("");
    const actions = (c) => c.status === "pending"
      ? `<div class="flex items-center gap-1.5 justify-end flex-wrap">
          <button data-at-own="${c.id}" class="h-8 px-3 rounded-md text-[12.5px] font-medium text-white inline-flex items-center gap-1.5" style="background:#2b4bf2">${ph("seal-check", "text-[13px]")}Owned</button>
          <button data-at-set="third-party" data-id="${c.id}" class="btn btn-ghost h-8 px-2.5 text-[12.5px]">Third-party</button>
          <button data-at-set="out-of-scope" data-id="${c.id}" class="btn btn-ghost h-8 px-2.5 text-[12.5px]">Out of scope</button></div>`
      : `<div class="flex items-center gap-1.5 justify-end flex-wrap"><span class="text-[12px] text-muted">${esc(STATUS_LABEL[c.status] || c.status)}${c.reviewed_by ? " by " + esc(c.reviewed_by) : ""}</span>
          ${c.created_target_id ? `<span class="inline-flex items-center rounded-md px-2 py-0.5 text-[11.5px] font-medium bg-[#dcefe4] text-[#1e7f4f]">Seed #${c.created_target_id}</span>`
            : c.status === "owned" ? `<button data-at-seed="${c.id}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1">${ph("plus", "text-[12px]")}Add as seed</button>` : ""}
          <button data-at-set="pending" data-id="${c.id}" class="btn btn-ghost h-8 px-2.5 text-[12.5px]" title="Move back to the review queue">Undo</button></div>`;
    const rows = (q.rows || []).map((c) => {
      const open = st.open.has(c.id);
      return `<tr class="border-b border-border/50 align-top">
        <td class="pl-5 pr-2 py-3"><button data-at-toggle="${c.id}" class="text-left"><span class="font-mono text-[13px] text-[#17181c]">${esc(c.value)}</span>
          <span class="block text-[11.5px] text-muted mt-0.5">${(c.reasons || []).length} reason${(c.reasons || []).length === 1 ? "" : "s"} · ${open ? "hide" : "show"}</span></button>
          ${open ? `<ul class="mt-2 max-w-[640px]">${reasonList(c)}</ul>` : ""}</td>
        <td class="px-2 py-3 text-fg2 capitalize">${c.kind === "ip" ? "IP address" : "Domain"}</td>
        <td class="px-2 py-3 font-mono text-[12.5px] text-fg2">${esc(c.seed_value || "#" + c.seed_id)}</td>
        <td class="px-2 py-3">${pill(c)}</td>
        <td class="px-2 py-3 text-fg2">${(c.reasons || []).slice(0, 3).map((r) => `<span class="inline-flex items-center rounded-md px-1.5 py-0.5 text-[11px] bg-[#eef1f6] text-[#3c4048] mr-1 mb-1">${esc(r.label)}</span>`).join("")}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap">${dshort(c.last_seen)}</td>
        <td class="pl-2 pr-5 py-3">${actions(c)}</td></tr>`;
    }).join("");
    const tabs = ["pending", "owned", "third-party", "out-of-scope", "all"].map((k) => {
      const n = k === "all" ? Object.values(counts).reduce((a, b) => a + b, 0) : counts[k] || 0;
      return `<button data-at-tab="${k}" class="r7tab !text-[13.5px] !px-1 shrink-0 ${st.status === k ? "on" : ""}">${STATUS_LABEL[k]} <span class="tnum text-muted">${n}</span></button>`;
    }).join("");
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="card p-5"><div class="flex items-start gap-3 flex-wrap">
        <div class="min-w-0 flex-1"><div class="text-[17px] font-semibold text-[#17181c]">Attribution review</div>
          <p class="text-[13px] text-muted mt-1 max-w-[95ch]">Assets that probably belong to the same organisation as a seed, proposed from its certificates (SANs and organisation), registrant data, shared self-managed name and mail servers, reverse DNS, favicon hash and DNS resolution. Nothing here is scanned. Accepting a candidate as owned adds it as a seed only when you choose “Add as seed”, and that seed has no repeat schedule.</p></div>
        <div class="flex items-center gap-2 flex-wrap">
          <select id="at-seed" class="h-9 rounded-lg border border-border bg-white px-2.5 text-[13px]"><option value="">All seeds</option>${seeds.map((s) => `<option value="${s.id}" ${String(st.seed) === String(s.id) ? "selected" : ""}>${esc(s.value)}</option>`).join("")}</select>
          <select id="at-kind" class="h-9 rounded-lg border border-border bg-white px-2.5 text-[13px]"><option value="">Domains and IPs</option><option value="domain" ${st.kind === "domain" ? "selected" : ""}>Domains</option><option value="ip" ${st.kind === "ip" ? "selected" : ""}>IP addresses</option></select>
          <label class="inline-flex items-center gap-1.5 text-[12.5px] text-fg2" title="Also ask the RDAP registry and reverse DNS. These lookups are passive and send nothing to the candidate's own servers."><input id="at-lookup" type="checkbox"/>Registry lookups</label>
          <button id="at-run" class="h-9 px-4 rounded-md text-[13.5px] font-medium text-white inline-flex items-center gap-2" style="background:#2b4bf2">${ph("magnifying-glass-plus", "text-[14px]")}Find candidates</button></div></div>
        <div class="flex gap-6 mt-4 -mb-5 border-t border-border/60 pt-2 overflow-x-auto">${tabs}</div></div>
      <div class="card !p-0 overflow-x-auto"><table class="w-full text-[13px]"><thead><tr class="text-left text-[12px] text-muted border-b border-border">
        <th class="pl-5 pr-2 py-2.5 font-medium">Candidate</th><th class="px-2 py-2.5 font-medium">Type</th><th class="px-2 py-2.5 font-medium">Related seed</th>
        <th class="px-2 py-2.5 font-medium">Confidence</th><th class="px-2 py-2.5 font-medium">Top reasons</th><th class="px-2 py-2.5 font-medium">Last proposed</th><th class="pl-2 pr-5 py-2.5"></th></tr></thead>
        <tbody>${rows || emptyRow(7, st.status === "pending" ? "No candidates waiting. Run “Find candidates” after a seed has been scanned." : "Nothing in this list.")}</tbody></table></div></div>`;

    const reload = () => attributionView(v);
    $("#at-seed", v).onchange = (e) => { st.seed = e.target.value; reload(); };
    $("#at-kind", v).onchange = (e) => { st.kind = e.target.value; reload(); };
    v.querySelectorAll("[data-at-tab]").forEach((b) => b.onclick = () => { st.status = b.dataset.atTab; reload(); });
    v.querySelectorAll("[data-at-toggle]").forEach((b) => b.onclick = () => { const id = Number(b.dataset.atToggle); st.open.has(id) ? st.open.delete(id) : st.open.add(id); reload(); });
    $("#at-run", v).onclick = async (e) => {
      const btn = e.currentTarget; btn.disabled = true;
      try {
        const r = await api("/attribution/run", { method: "POST", body: { seed_id: st.seed ? Number(st.seed) : undefined, lookup: $("#at-lookup", v).checked } });
        toast(`${fmt(r.proposed)} candidates from ${fmt(r.seeds)} seed${r.seeds === 1 ? "" : "s"} (${fmt(r.new)} new)`);
      } catch (x) { toast(x.message, true); }
      reload();
    };
    const decide = async (id, status, createSeed) => {
      try {
        const r = await api(`/attribution/candidates/${id}`, { method: "POST", body: createSeed ? { status, create_seed: true, confirm: true } : { status } });
        toast(r.seed_created ? `Added as seed #${r.target_id}. No scan was started.` : `Marked ${STATUS_LABEL[status] || status}`);
      } catch (x) { toast(x.message, true); }
      reload();
    };
    const find = (id) => (q.rows || []).find((c) => String(c.id) === String(id)) || {};
    v.querySelectorAll("[data-at-own]").forEach((b) => b.onclick = () => decide(b.dataset.atOwn, "owned", false));
    v.querySelectorAll("[data-at-seed]").forEach((b) => b.onclick = async () => {
      const c = find(b.dataset.atSeed);
      if (await askConfirm({ title: `Add ${c.value} as a seed?`, verb: "Add as authorised seed", icon: "seal-check",
        body: `Confirm that you are authorised to scan ${c.value}. It is added with no repeat schedule and no scan is started.` })) decide(b.dataset.atSeed, "owned", true);
    });
    v.querySelectorAll("[data-at-set]").forEach((b) => b.onclick = () => decide(b.dataset.id, b.dataset.atSet, false));
  }

  Object.assign(VIEWS, { attribution: attributionView });
})();
