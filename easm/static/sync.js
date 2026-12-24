/* sync.js — Administration → Central console sync (loads after app.js).
   For a console run on a laptop (GUI + scanner in one container): send each finished scan to the central console on
   the VM, over the VPN. The central console makes a scanner entry for this laptop (Scanners → Add scanner); its id
   and token go here, with the VM's URL and, when its HTTPS certificate is internal, the CA that signed it.
   Backend: GET/PUT /sync/config, POST /sync/test, POST /sync/run, GET /sync/status (easm/server.py over easm/sync.py). */
(function () {
  async function syncView(v) {
    let cfg, st;
    try { [cfg, st] = await Promise.all([api("/sync/config"), api("/sync/status")]); }
    catch (e) { v.innerHTML = typeof viewError === "function" ? viewError(e) : `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (typeof viewStale === "function" && viewStale(v)) return;
    const isAdmin = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const locked = !!cfg.env_locked, dis = locked || !isAdmin;
    const inp = "w-full bg-white border border-border rounded-lg px-3 py-2 text-[13px] focus:border-[#2f6bed] focus:outline-none";
    const lbl = (t, hint) => `<div class="text-[12.5px] font-medium text-fg2">${t}</div>${hint ? `<div class="text-[11.5px] text-muted mt-0.5 mb-1.5 leading-snug">${hint}</div>` : `<div class="mb-1.5"></div>`}`;
    const on = cfg.enabled && st.configured;
    const pill = on ? ["On", "#1e7f4f", "#dcefe4"] : cfg.enabled ? ["Not set up yet", "#9a6200", "#fff3dc"] : ["Off", "#6b7280", "#eef0f3"];
    const tile = (label, value, sub, tone = "text-fg") => `<div class="rounded-lg bg-surface2 px-4 py-3 min-w-[150px]"><div class="text-[11.5px] text-muted">${label}</div><div class="text-[16px] font-semibold tnum ${tone}">${value}</div>${sub ? `<div class="text-[11.5px] text-muted">${sub}</div>` : ""}</div>`;
    const recent = (st.recent || []).map((r) => `<tr class="border-b border-border/40 last:border-0">
        <td class="pl-4 pr-2 py-2 tnum"><a href="#artifacts?scan=${r.scan_id}" class="text-accent hover:underline">#${r.scan_id}</a></td>
        <td class="px-2 py-2 tnum">${r.remote_scan_id ? "#" + r.remote_scan_id : "—"}</td>
        <td class="px-2 py-2"><span class="inline-flex rounded px-1.5 py-px text-[11px] font-medium" style="${r.status === "pushed" ? "color:#1e7f4f;background:#dcefe4" : r.status === "refused" ? "color:#6b7280;background:#eef0f3" : "color:#9a6200;background:#fff3dc"}">${esc(r.status === "pushed" ? "sent" : r.status === "refused" ? "not applied" : "will retry")}</span></td>
        <td class="px-2 py-2 text-[12px] text-muted truncate max-w-[420px]" title="${esc(r.message || "")}">${esc(r.message || "")}</td>
        <td class="pl-2 pr-4 py-2 text-[12px] text-muted whitespace-nowrap text-right">${r.updated_at ? rel(r.updated_at) : ""}</td></tr>`).join("");

    v.innerHTML = `<div class="space-y-4 anim max-w-[1100px]">
      <section class="card p-5">
        <div class="flex flex-wrap items-start gap-3">
          <span class="size-10 rounded-xl grid place-items-center bg-[#eef3fb] text-[#2f6bed] shrink-0">${ph("arrows-left-right", "text-[20px]")}</span>
          <div class="min-w-0 flex-1"><div class="flex items-center gap-2"><h2 class="text-[16px] font-semibold">Central console sync</h2>
              <span class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium" style="color:${pill[1]};background:${pill[2]}">${pill[0]}</span></div>
            <p class="text-[12.5px] text-muted mt-1 leading-relaxed max-w-[90ch]">This console scans with its own tools. With the sync on, every scan that finishes here is also sent to the central console (for example the one on the VM, reached over the VPN). There it is added like a remote scanner's result: once, oldest first, with its own change detection and alerts. Nothing on the central console is replaced and nothing comes back here.</p></div></div>
        <div class="mt-4 flex flex-wrap gap-2.5">
          ${tile("Waiting to be sent", String(st.pending ?? 0), st.since ? `finished since ${esc(dshortSafe(st.since))}` : "")}
          ${tile("Sent", String(st.pushed ?? 0))}
          ${tile("Last round", st.last_round ? rel(st.last_round) : "—", st.last_error ? "" : "every minute")}
          ${st.last_error ? tile("Last problem", "Will retry", esc(String(st.last_error).slice(0, 90)), "text-[#9a6200]") : ""}
        </div>
      </section>

      ${locked ? `<div class="card px-4 py-3 text-[12.5px] flex items-center gap-2 border-[#f3d48a] bg-[#fffbeb]">${ph("lock-simple", "text-[15px] text-[#b7791f]")}<span>The sync is set by <span class="font-mono">EASM_SYNC_*</span> environment variables on this console, so it is shown here but changed there.</span></div>` : ""}

      <section class="card p-5">
        <div class="text-[14px] font-semibold mb-1">Connection</div>
        <p class="text-[12px] text-muted mb-4">On the central console: <b>Scanners → Add scanner</b> (for example “Tapasvi laptop”). Copy its id and token from the env file it shows (<span class="font-mono">EASM_NODE_ID</span>, <span class="font-mono">EASM_NODE_TOKEN</span>).</p>
        <label class="flex items-center gap-3 rounded-xl border border-border/70 px-4 py-3 mb-4">
          <input id="sy-enabled" type="checkbox" ${cfg.enabled ? "checked" : ""} ${dis ? "disabled" : ""} class="size-4 accent-[#2f6bed]"/>
          <span><span class="text-[13px] font-medium">Send finished scans to the central console</span><span class="block text-[11.5px] text-muted">Scans that finished before you switch this on are not sent unless you use “Send earlier scans too”.</span></span></label>
        <div class="grid md:grid-cols-[minmax(0,1fr)_140px] gap-4">
          <div>${lbl("Central console URL", "The address this laptop reaches over the VPN, e.g. https://10.20.30.40 or https://easm-vm.corp.example")}
            <input id="sy-url" class="${inp} font-mono" placeholder="https://10.20.30.40" value="${esc(cfg.url || "")}" ${dis ? "disabled" : ""}/></div>
          <div>${lbl("Scanner id", "EASM_NODE_ID")}<input id="sy-node" class="${inp} font-mono" inputmode="numeric" placeholder="3" value="${esc(cfg.node_id || "")}" ${dis ? "disabled" : ""}/></div>
        </div>
        <div class="mt-4">${lbl("Scanner token", cfg.token_set ? "A token is saved. Leave this empty to keep it." : "EASM_NODE_TOKEN — shown once when the scanner is made; Rotate token there gives a new one.")}
          <input id="sy-token" type="password" autocomplete="new-password" class="${inp} font-mono" placeholder="${cfg.token_set ? "•••••••• saved" : "paste the token"}" ${dis ? "disabled" : ""}/></div>
        <div class="mt-4">${lbl("Central console's CA certificate", "Only when its HTTPS certificate is internal or self-signed. A .crt, .cer or .pem file; a Windows certificate export works too.")}
          <div class="flex flex-wrap items-center gap-2">
            ${(cfg.ca || []).length ? (cfg.ca || []).map((c) => `<span class="inline-flex items-center gap-1.5 rounded-lg bg-surface2 px-2.5 py-1.5 text-[12px]">${ph("certificate", "text-[13px] text-[#2f6bed]")}<span class="font-mono truncate max-w-[420px]" title="${esc(c.issuer)}">${esc(c.subject)}</span></span>`).join("")
              : `<span class="text-[12px] text-muted">${cfg.ca_file ? `From <span class="font-mono">${esc(cfg.ca_file)}</span>` : "None — the system's trusted CAs are used"}</span>`}
            ${dis ? "" : `<label class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 cursor-pointer">${ph("upload-simple", "text-[13px]")}Choose file<input id="sy-ca" type="file" accept=".crt,.cer,.pem,.der,.ca-bundle" class="hidden"/></label>
              ${(cfg.ca || []).length ? `<button id="sy-ca-clear" type="button" class="btn btn-ghost h-8 px-3 text-crit">Remove</button>` : ""}`}</div></div>
        <label class="mt-4 flex items-center gap-2 text-[12.5px] text-fg2"><input id="sy-insecure" type="checkbox" ${cfg.insecure ? "checked" : ""} ${dis ? "disabled" : ""} class="size-4 accent-[#2f6bed]"/>Do not verify the central console's certificate <span class="text-muted">(first test only)</span></label>
        <div class="mt-5 flex flex-wrap items-center gap-2 border-t border-border/60 pt-4">
          ${dis ? "" : `<button id="sy-save" class="btn btn-accent h-9 px-4">Save</button>`}
          <button id="sy-test" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5">${ph("plugs-connected", "text-[14px]")}Test connection</button>
          ${isAdmin ? `<button id="sy-run" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5" ${on ? "" : "disabled"}>${ph("paper-plane-tilt", "text-[14px]")}Sync now</button>
          <button id="sy-all" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5" ${on ? "" : "disabled"}>${ph("clock-counter-clockwise", "text-[14px]")}Send earlier scans too</button>` : ""}
          <span id="sy-msg" class="text-[12.5px] ml-1"></span></div>
      </section>

      <section class="card overflow-hidden">
        <div class="px-4 py-3 border-b border-border text-[13px] font-semibold">Recently sent</div>
        <table data-native-filters="1" class="w-full text-[12.5px]"><thead><tr class="text-left text-[11.5px] text-muted bg-[#fafbfc] border-b border-border">
          <th class="pl-4 pr-2 py-2 font-medium">Scan here</th><th class="px-2 py-2 font-medium">On the central console</th><th class="px-2 py-2 font-medium">Status</th><th class="px-2 py-2 font-medium">Detail</th><th class="pl-2 pr-4 py-2 font-medium text-right">When</th></tr></thead>
          <tbody>${recent || `<tr><td colspan="5" class="px-4 py-8 text-center text-muted">Nothing sent yet.</td></tr>`}</tbody></table></section>
    </div>`;

    const msg = (text, tone) => { const m = $("#sy-msg", v); if (m) { m.textContent = text; m.style.color = tone === "bad" ? "#b3261e" : tone === "good" ? "#1e7f4f" : "#6b7280"; } };
    const body = () => {
      const b = { enabled: $("#sy-enabled", v).checked, url: $("#sy-url", v).value.trim(), node_id: $("#sy-node", v).value.trim(),
                  insecure: $("#sy-insecure", v).checked };
      const t = $("#sy-token", v).value.trim(); if (t) b.token = t;
      return b;
    };
    const save = async (extra = {}) => api("/sync/config", { method: "PUT", body: { ...body(), ...extra } });
    const sv = $("#sy-save", v);
    if (sv) sv.onclick = async () => { sv.disabled = true; try { await save(); toast("Sync settings saved"); syncView(v); } catch (e) { msg(e.message, "bad"); sv.disabled = false; } };
    const ca = $("#sy-ca", v);
    if (ca) ca.onchange = async () => {
      const f = ca.files && ca.files[0]; if (!f) return;
      const buf = new Uint8Array(await f.arrayBuffer()); let bin = ""; buf.forEach((x) => { bin += String.fromCharCode(x); });
      try { await save({ ca_b64: btoa(bin) }); toast("Certificate saved"); syncView(v); } catch (e) { msg(e.message, "bad"); }
    };
    const cc = $("#sy-ca-clear", v);
    if (cc) cc.onclick = async () => { try { await save({ ca_pem: "" }); toast("Certificate removed"); syncView(v); } catch (e) { msg(e.message, "bad"); } };
    $("#sy-test", v).onclick = async () => {
      msg("Testing…");
      try { if (!dis) await save(); const r = await api("/sync/test", { method: "POST", body: {} }); msg(r.message, r.ok ? "good" : "bad"); }
      catch (e) { msg(e.message, "bad"); }
    };
    const run = $("#sy-run", v);
    if (run) run.onclick = async () => { try { const r = await api("/sync/run", { method: "POST", body: {} }); msg(`Sending ${plural(r.pending || 0, "scan")} now`, "good"); setTimeout(() => { if (state.route === "sync") syncView(v); }, 4000); } catch (e) { msg(e.message, "bad"); } };
    const all = $("#sy-all", v);
    if (all) all.onclick = async () => {
      if (typeof askConfirm === "function" && !(await askConfirm({ title: "Send earlier scans too?", body: "Every finished scan on this console, oldest first, also the ones from before the sync was switched on. The central console refuses any scan older than one it already has for the same seed.", verb: "Send them", icon: "paper-plane-tilt" }))) return;
      try { const r = await api("/sync/run", { method: "POST", body: { all: true } }); msg(`Sending ${plural(r.pending || 0, "scan")}`, "good"); } catch (e) { msg(e.message, "bad"); }
    };
  }
  // a short date that never throws on an odd value
  function dshortSafe(t) { try { return typeof dshort === "function" ? dshort(t) : new Date(t).toLocaleString(); } catch (_e) { return String(t); } }

  Object.assign(VIEWS, { sync: syncView });
})();
