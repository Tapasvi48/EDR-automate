/* prio.js — vulnerability prioritisation on / off (loads last).
   The owner keeps vulnerability prioritisation in their VulnManagement product (Dec 24), so the console shows none of
   it unless an admin turns on the setting vuln_priority_enabled (Settings → Advanced). The server reports the switch
   as `vuln_priority` on /api/easm/auth/me and answers the prioritisation endpoints with 404 while it is off.
   Off hides: Remediation Hub (#remediation), Risk configuration (#riskconfig), the Vulnerabilities risk-score header,
   funnel and Unified / Prioritized / Remediation plans tabs (remed.js), and the AI Center's ranked remediation queue.
   An old link to a hidden route lands on the plain Vulnerabilities list. */
(function () {
  "use strict";
  const ROUTES = ["remediation", "riskconfig"];
  const linkId = (l) => (Array.isArray(l) ? l[0] : l);

  window.prioOn = () => !!(typeof AUTH !== "undefined" && AUTH.user && AUTH.user.vuln_priority);

  /* called once after sign-in (auth.js authBoot), before the shell is drawn */
  window.prioGate = function (on) {
    document.body.dataset.prio = on ? "1" : "0";
    if (on) return;
    for (let i = NAV.length - 1; i >= 0; i--) if (ROUTES.includes(NAV[i][0])) NAV.splice(i, 1);
    AREAS.forEach((a) => a.groups.forEach((g) => { g.links = g.links.filter((l) => !ROUTES.includes(linkId(l))); }));
    ROUTES.forEach((r) => { delete VIEWS[r]; ROUTE_ALIASES[r] = "vulns"; });
    const n = NAV.find((x) => x[0] === "vulns");
    if (n) n[4] = "Findings from passive and active scans — severity, CVSS, EPSS, KEV, status and owner.";
    const ai = NAV.find((x) => x[0] === "ai");
    if (ai) ai[4] = "ML risk assessment, insights and anomaly signal for the whole surface.";
  };

  /* Settings → Advanced: the admin's switch (saved at once, then the console reloads so navigation follows) */
  function advancedSection(on) {
    return `<section id="st-prio" class="card p-5 scroll-mt-24">
      <div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("sliders", "text-[18px]")}</span>
        <div><div class="text-[15px] font-semibold text-fg">Advanced</div><div class="text-[12px] text-muted mt-0.5 leading-snug">Optional modules. Admins only.</div></div></div>
      <div class="flex items-center gap-4 rounded-xl border border-border/70 px-4 py-3.5">
        <div class="min-w-0 flex-1"><div class="text-[13px] font-medium text-fg">Vulnerability prioritisation <span class="ml-1.5 align-middle font-mono text-[10.5px] font-normal text-muted">vuln_priority_enabled</span></div>
          <div class="text-[11.5px] text-muted mt-0.5 leading-snug">Risk scores, the Remediation Hub, the Prioritized tab, remediation plans and risk configuration. Off by default: prioritisation is done in your vulnerability management product. Severity, CVSS, EPSS, KEV, status, owner and SLA always show.</div></div>
        <label class="relative inline-flex items-center cursor-pointer shrink-0"><input type="checkbox" data-prio-toggle ${on ? "checked" : ""} class="sr-only peer" aria-label="Vulnerability prioritisation"/>
          <span class="block w-9 h-5 rounded-full bg-border peer-checked:bg-accent transition-colors"></span><span class="absolute left-0.5 top-0.5 size-4 rounded-full bg-surface shadow transition-transform peer-checked:translate-x-4"></span></label></div></section>`;
  }

  function addAdvanced(v) {
    if (state.route !== "settings" || v.querySelector("#st-prio")) return;
    if (typeof AUTH !== "undefined" && AUTH.user && AUTH.user.role && AUTH.user.role !== "admin") return;
    const anchor = v.querySelector("#st-sec-all") || (v.querySelector("#st-wipe") || {}).closest?.("section");
    const html = advancedSection(prioOn());
    if (anchor) anchor.insertAdjacentHTML("beforebegin", html);
    else { const box = v.querySelector(".space-y-5"); if (!box) return; box.insertAdjacentHTML("beforeend", html); }
    const jumpAll = v.querySelector('#st-tools [data-sjump="st-sec-all"]');   // policies.js toolbar: one more jump link
    if (jumpAll) {
      jumpAll.insertAdjacentHTML("beforebegin", `<a href="#settings" data-sjump="st-prio" class="${esc(jumpAll.className)}">Advanced</a>`);
      jumpAll.previousElementSibling.onclick = (e) => { e.preventDefault(); v.querySelector("#st-prio")?.scrollIntoView({ behavior: "smooth", block: "start" }); };
    }
    const t = v.querySelector("[data-prio-toggle]");
    t.onchange = async (e) => {
      e.stopPropagation();
      const want = t.checked;
      const ok = await askConfirm({ title: want ? "Turn on vulnerability prioritisation?" : "Turn off vulnerability prioritisation?", icon: "sliders",
        verb: want ? "Turn on" : "Turn off",
        body: want ? "Risk scores, the Remediation Hub, the Prioritized tab, remediation plans and risk configuration come back. Stored priorities are recomputed in the background. The console reloads."
          : "Risk scores, the Remediation Hub, the Prioritized tab, remediation plans and risk configuration are hidden. Nothing is deleted. The console reloads." });
      if (!ok) { t.checked = !want; return; }
      t.disabled = true;
      try {
        await api("/settings", { method: "PUT", body: { vuln_priority_enabled: want ? "1" : "0" } });
        toast(want ? "Vulnerability prioritisation is on" : "Vulnerability prioritisation is off");
        setTimeout(() => location.reload(), 400);
      } catch (err) { t.checked = !want; t.disabled = false; toast(err.message, true); }
    };
    t.oninput = (e) => e.stopPropagation();
  }

  if (typeof VIEWS !== "undefined" && VIEWS.settings) {
    const original = VIEWS.settings;
    VIEWS.settings = async function (v) {
      await original.call(this, v);
      if (typeof viewStale === "function" && viewStale(v)) return;
      addAdvanced(v);
    };
  }
})();
