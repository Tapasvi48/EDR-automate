/* Aether — sign-in, the signed-in user in the top bar, role-aware controls, and the Users and Audit log pages.
   Loaded before app.js; everything here that touches app.js helpers ($, el, esc, ph, api, toast, NAV, VIEWS, state,
   tableView, dialogShell, askConfirm, AETHER_LOGO) runs only after app.js has loaded and calls authBoot().
   The server enforces every rule on its own (easm/auth.py) — hiding a control here is a convenience, not a control. */
const AUTH = { user: null, lost: false };

function csrfCookie() { const m = document.cookie.match(/(?:^|;\s*)easm_csrf=([^;]+)/); return m ? decodeURIComponent(m[1]) : ""; }
/* double-submit CSRF: every API call echoes the csrf cookie in a header (the server ignores it on GETs) */
function authHeaders() { const t = csrfCookie(); return t ? { "X-CSRF-Token": t } : {}; }
/* the session ended (expired, signed out elsewhere, user disabled) — start again at the sign-in page */
function onAuthLost() { if (AUTH.lost || !AUTH.user) return; AUTH.lost = true; location.reload(); }

async function authCall(path, method = "GET", body) {
  const r = await fetch("/api/easm/auth" + path, { method, credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...authHeaders() }, body: body ? JSON.stringify(body) : undefined });
  return { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
}

const ROLE_INFO = {
  viewer: ["Viewer", "eye", "Read-only: every inventory, finding, event and report. Cannot scan or change anything."],
  admin: ["Admin", "shield-check", "Full access: scans, triage, seeds, settings, connectors, users and the audit log."],
};
const rolePill = (r) => { const c = { admin: "background:#e8f1ff;color:#1e50c9;border-color:#c9dcff", viewer: "background:#f1f4f9;color:#3f4b5a;border-color:#dfe4ec" }[r] || "";
  return `<span class="inline-flex items-center rounded-full border px-2 py-0.5 text-[11.5px] font-medium leading-none" style="${c}">${esc((ROLE_INFO[r] || [r])[0])}</span>`; };

/* ------------------------------------------------------------------ boot */
async function authBoot(start) {
  let r;
  try { r = await authCall("/me"); } catch (e) { r = { ok: false, status: 0, data: {} }; }
  if (r.status === 401) return renderLogin();
  if (!r.ok) return renderAuthDown(r);
  AUTH.user = r.data;
  if (AUTH.user.must_change) return renderPasswordScreen(true);
  document.body.dataset.role = AUTH.user.role || "";
  if (typeof hideModules === "function") hideModules(AUTH.user.hidden_modules);
  addAdminPages();
  start();
  paintUserMenu();
  installRoleGuard();
}

function authPage(inner) {
  $("#app").innerHTML = "";
  const page = el(`<main class="min-h-[100dvh] grid place-items-center px-4 py-10" style="background:radial-gradient(1200px 520px at 50% -10%, #e4ecfb 0%, rgba(244,246,250,0) 70%), #f4f6fa">
    <div class="w-full max-w-[400px] anim">
      <div class="flex items-center justify-center gap-2.5 mb-6">${AETHER_LOGO(34)}<span class="brandword">AETHER<span class="bw-dot">·</span>ASM</span></div>
      ${inner}
      <p class="text-[11.5px] text-muted text-center mt-6">© 2026. Aether — Continuous Attack Surface Assessment</p>
    </div></main>`);
  $("#app").append(page);
  return page;
}
const authInput = "w-full h-10 rounded-lg border border-border bg-white px-3 text-[13.5px] outline-none placeholder:text-muted focus:border-[#2f6bed] transition-colors mt-1.5";
const authField = (name, label, type = "text", ac = "", extra = "") => `<label class="block"><span class="text-[12.5px] font-medium text-fg2">${label}</span>
  <input name="${name}" type="${type}" autocomplete="${ac}" required class="${authInput}" ${extra}/></label>`;

function renderLogin() {
  const ssoErr = takeSsoError();
  const page = authPage(`<form id="login-form" class="card p-7 space-y-4" novalidate>
      <div><h1 class="text-[20px] font-semibold tracking-[-0.02em]">Sign in</h1>
        <p data-sub class="text-[13px] text-muted mt-1">Use the account your Aether administrator gave you.</p></div>
      <div id="sso-door" class="hidden"></div>
      ${authField("username", "User name", "text", "username", 'autocapitalize="none" spellcheck="false" maxlength="64"')}
      ${authField("password", "Password", "password", "current-password", 'maxlength="256"')}
      <p data-err role="alert" class="hidden text-[12.5px] text-crit leading-snug"></p>
      <button type="submit" class="btn btn-accent w-full h-10 inline-flex items-center justify-center gap-2">${ph("sign-in", "text-[15px]")}<span>Sign in</span></button>
    </form>
    <p class="text-[12px] text-muted text-center mt-4 leading-relaxed">First run? The admin's one-time password is printed in the container log
      (<span class="font-mono text-[11.5px]">docker logs aether-easm</span>).</p>`);
  const f = $("#login-form", page), err = $("[data-err]", f), btn = $("button[type=submit]", f);
  if (ssoErr) { err.textContent = ssoErr; err.classList.remove("hidden"); }   // the reason the directory sent us back
  setTimeout(() => f.username.focus(), 0);
  showSsoDoor(page);
  f.onsubmit = async (e) => {
    e.preventDefault();
    const username = f.username.value.trim(), password = f.password.value;
    if (!username || !password) { err.textContent = "Enter your user name and password."; err.classList.remove("hidden"); return; }
    btn.disabled = true; err.classList.add("hidden");
    try {
      const r = await authCall("/login", "POST", { username, password });
      if (r.ok) { location.reload(); return; }
      err.textContent = r.data.detail || "Sign-in failed."; err.classList.remove("hidden");
      f.password.value = ""; f.password.focus();
    } catch (x) { err.textContent = "The EASM service did not answer. Check that it is running."; err.classList.remove("hidden"); }
    btn.disabled = false;
  };
}

/* the reason a single sign-on attempt came back here — read once, then dropped from the address bar so a refresh
   (or a bookmark) does not keep showing a stale refusal */
function takeSsoError() {
  const q = new URLSearchParams(location.search);
  const m = q.get("sso_error");
  if (!m) return "";
  q.delete("sso_error");
  history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q.toString() : ""));
  return m;
}

/* Local passwords stay available beside the directory: the button is an extra door, never the only one.
   A half-configured connector shows nothing at all — a button that only bounces the user back is worse than none. */
async function showSsoDoor(page) {
  let r;
  try { r = await authCall("/sso/status"); } catch (e) { return; }
  const st = r.data || {};
  if (!r.ok || !st.enabled || !st.ready) return;
  const door = $("#sso-door", page);
  door.className = "flex flex-col gap-3";
  door.innerHTML = `<button type="button" data-sso-go class="btn btn-ghost w-full h-10 inline-flex items-center justify-center gap-2 !text-[#1e50c9] !border-[#c9dcff] hover:!bg-[#e8f1ff]">
      ${ph("identification-card", "text-[15px]")}<span>Sign in with ${esc(st.label)}</span></button>
    <div class="flex items-center gap-3 text-[11px] uppercase tracking-wide text-muted">
      <span class="h-px flex-1 bg-[#e5e8ee]"></span>or use a password<span class="h-px flex-1 bg-[#e5e8ee]"></span></div>`;
  const gate = [st.allowed_groups ? `a ${st.allowed_groups}-group gate` : "", st.allowed_domains ? `a ${st.allowed_domains}-domain gate` : ""]
    .filter(Boolean).join(" and ");
  $("[data-sub]", page).textContent = `${st.label} for company accounts`
    + (gate ? ` (${gate})` : "") + `, passwords for the accounts created here.`;
  /* next = where to land after the directory answers; only a path on this app is accepted server-side */
  $("[data-sso-go]", door).onclick = () => { location.href = "/api/easm/auth/sso/start?next=" + encodeURIComponent(location.pathname || "/"); };
}

function renderAuthDown(r) {
  const page = authPage(`<div class="card p-7 text-center"><span class="grid place-items-center size-11 rounded-2xl bg-crit/10 text-crit mx-auto mb-3">${ph("plugs", "text-[22px]")}</span>
    <div class="text-[15px] font-semibold">The EASM service is not answering</div>
    <p class="text-[13px] text-muted mt-1.5">${esc(r.data?.detail || (r.status ? `HTTP ${r.status}` : "No response"))} — check that the service is running, then try again.</p>
    <button id="auth-retry" class="btn btn-accent h-9 px-4 mt-4">Try again</button></div>`);
  $("#auth-retry", page).onclick = () => location.reload();
}

const pwFields = (withCurrent = true) => `${withCurrent ? authField("current", "Current password", "password", "current-password") : ""}
  ${authField("new", "New password", "password", "new-password", 'minlength="10" maxlength="256"')}
  ${authField("confirm", "Repeat the new password", "password", "new-password", 'maxlength="256"')}
  <p class="text-[12px] text-muted">At least 10 characters, and not your user name.</p>`;
function checkNewPw(f, err) {
  const bad = (m) => { err.textContent = m; err.classList.remove("hidden"); return false; };
  if (f.new.value.length < 10) return bad("The new password needs at least 10 characters.");
  if (f.new.value !== f.confirm.value) return bad("The two new passwords do not match.");
  return true;
}

/* forced (first sign-in / after an admin reset) or voluntary password change */
function renderPasswordScreen(forced) {
  const page = authPage(`<form id="pw-form" class="card p-7 space-y-4" novalidate>
      <div><h1 class="text-[20px] font-semibold tracking-[-0.02em]">Choose a new password</h1>
        <p class="text-[13px] text-muted mt-1">${forced ? `Signed in as <b class="text-fg">${esc(AUTH.user.username)}</b> with a temporary password. Set your own to continue.` : ""}</p></div>
      ${pwFields(true)}
      <p data-err role="alert" class="hidden text-[12.5px] text-crit leading-snug"></p>
      <button type="submit" class="btn btn-accent w-full h-10">Save and continue</button>
      <button type="button" id="pw-out" class="btn btn-ghost w-full h-10">Sign out</button>
    </form>`);
  const f = $("#pw-form", page), err = $("[data-err]", f);
  setTimeout(() => f.current.focus(), 0);
  $("#pw-out", page).onclick = signOut;
  f.onsubmit = async (e) => {
    e.preventDefault(); err.classList.add("hidden");
    if (!checkNewPw(f, err)) return;
    const r = await authCall("/password", "POST", { current: f.current.value, new: f.new.value }).catch(() => ({ ok: false, data: {} }));
    if (r.ok) { location.reload(); return; }
    err.textContent = r.data.detail || "Could not change the password."; err.classList.remove("hidden");
  };
}

function openPasswordDialog() {
  const d = dialogShell({ title: "Change your password", verb: "Change password", icon: "key", onCancel: () => {}, body: pwFields(true) });
  const f = d.form, err = $("[data-err]", f);
  setTimeout(() => f.current.focus(), 0);
  f.onsubmit = async (e) => {
    e.preventDefault(); err.classList.add("hidden");
    if (!checkNewPw(f, err)) return;
    try { await api("/auth/password", { method: "POST", body: { current: f.current.value, new: f.new.value } }); d.close(); toast("Password changed — your other sessions were signed out"); }
    catch (x) { err.textContent = x.message; err.classList.remove("hidden"); }
  };
}

async function signOut() {
  AUTH.lost = true;
  await authCall("/logout", "POST").catch(() => {});
  location.hash = ""; location.reload();
}

/* ------------------------------------------------------------------ top bar: who is signed in */
function paintUserMenu() {
  const host = $("#user-menu"); if (!host || !AUTH.user) return;
  const u = AUTH.user, name = u.username || "user";
  host.innerHTML = `<div class="relative">
    <button id="um-btn" class="flex items-center gap-2 h-9 pl-0.5 pr-1.5 rounded-lg hover:bg-surface2 transition-colors" aria-haspopup="menu" aria-expanded="false" title="Signed in as ${esc(name)} (${esc(u.role)})">
      <span class="size-8 rounded-full grid place-items-center text-[13px] font-semibold shrink-0 uppercase" style="background:#2f6bed;color:#fff" aria-hidden="true">${esc(name.slice(0, 1))}</span>
      <span class="hidden md:flex flex-col items-start leading-tight"><span class="text-[12.5px] font-semibold text-fg max-w-[140px] truncate">${esc(name)}</span><span class="text-[11px] text-muted capitalize">${esc(u.role)}</span></span>
      ${ph("caret-down", "text-[12px] text-muted")}</button>
    <div id="um-pop" role="menu" class="hidden absolute right-0 top-[calc(100%+8px)] w-[240px] card shadow-lg p-1.5 z-[70]">
      <div class="px-3 py-2.5 border-b border-border mb-1"><div class="text-[13px] font-semibold truncate">${esc(name)}</div>
        <div class="mt-1.5">${rolePill(u.role)}</div>${u.via === "token" ? `<div class="text-[11.5px] text-muted mt-1.5">Signed in with the API token</div>` : ""}
        ${u.source === "sso" ? `<div class="text-[11.5px] text-muted mt-1.5 truncate" title="${esc(u.email || u.display_name || "")}">Directory account${u.email ? ` · ${esc(u.email)}` : ""}</div>` : ""}</div>
      ${u.via === "session" && u.has_password !== false ? `<button role="menuitem" data-um="pw" class="w-full flex items-center gap-2.5 h-9 px-3 rounded-md text-[13px] text-fg2 hover:bg-surface2">${ph("key", "text-[15px]")}Change password</button>` : ""}
      ${u.role === "admin" ? `<a role="menuitem" href="#audit" data-um="nav" class="w-full flex items-center gap-2.5 h-9 px-3 rounded-md text-[13px] text-fg2 hover:bg-surface2">${ph("scroll", "text-[15px]")}Audit log</a>` : ""}
      <button role="menuitem" data-um="out" class="w-full flex items-center gap-2.5 h-9 px-3 rounded-md text-[13px] text-crit hover:bg-crit/5">${ph("sign-out", "text-[15px]")}Sign out</button>
    </div></div>`;
  const btn = $("#um-btn", host), pop = $("#um-pop", host);
  const close = () => { pop.classList.add("hidden"); btn.setAttribute("aria-expanded", "false"); };
  btn.onclick = (e) => { e.stopPropagation(); const open = pop.classList.contains("hidden"); pop.classList.toggle("hidden", !open); btn.setAttribute("aria-expanded", String(open)); if (open && typeof escClose === "function") escClose(pop, close); };
  document.addEventListener("click", (e) => { if (!host.contains(e.target)) close(); });
  pop.onclick = (e) => { const it = e.target.closest("[data-um]"); if (!it) return; close();
    if (it.dataset.um === "pw") openPasswordDialog(); else if (it.dataset.um === "out") signOut(); };
}

/* ------------------------------------------------------------------ role-aware controls (convenience only) */
const ADMIN_ROUTES = new Set(["settings", "connectors", "importfeeds"]);
const WRITE_VERB = /^(scan|rescan|re-scan|run|start|stop|cancel scan|delete|remove|save|add|new|create|accept|ack|acknowledge|close (alert|event|finding|with|all)|reopen|re-open|resolve|import|upload|retry|test|mark|assign|apply|bulk|edit|claim|dismiss|launch|deep scan|full scan|set |change|tag|untag|discard|enable|disable|connect|configure|validate|confirm|verify|update|reset|restore|clear all)/i;
function roDisable(b, why) {
  if (b.dataset.roGuard) return;
  b.dataset.roGuard = "1"; b.disabled = true; b.setAttribute("aria-disabled", "true"); b.classList.add("ro-guard"); b.title = why;
}
function applyRoleGuard() {
  const role = AUTH.user?.role; if (!role || role === "admin") return;
  const why = `Read-only for the ${role} role`;
  const label = (b) => ((b.textContent || "").trim() || b.getAttribute("aria-label") || b.title || "").replace(/\s+/g, " ");
  document.querySelectorAll("[data-seed-del]").forEach((b) => roDisable(b, "Only an admin can delete a seed"));
  const view = document.getElementById("view");
  if (view && ADMIN_ROUTES.has(state.route)) {
    view.querySelectorAll("[data-set], #st-save, #st-discard").forEach((b) => roDisable(b, "Only an admin can change settings and connectors"));
    view.querySelectorAll("button").forEach((b) => { if (WRITE_VERB.test(label(b))) roDisable(b, "Only an admin can change settings and connectors"); });
    if (!view.querySelector("#ro-banner")) view.prepend(el(`<div id="ro-banner" class="card px-4 py-3 mb-4 flex items-center gap-2.5 text-[13px] text-fg2" style="background:#f7f9fc">${ph("lock-simple", "text-[16px] text-muted")}You can view this page; only an admin can change it.</div>`));
  }
  if (role !== "viewer") return;
  const rb = document.getElementById("rescan-btn"); if (rb) roDisable(rb, why);
  document.querySelectorAll("#view button, .easm-drawer button, .evdrawer button, .assetpage button, #qs-bulk button, .qs-menu-pop button, [role=dialog] button[type=submit]")
    .forEach((b) => { if (b.closest("#um-pop")) return; if (WRITE_VERB.test(label(b)) || b.matches("[data-seed-scan],[type=submit]")) roDisable(b, why); });
}
function installRoleGuard() {
  if (!AUTH.user || AUTH.user.role === "admin") return;
  document.head.append(el(`<style>.ro-guard{opacity:.45!important;cursor:not-allowed!important;pointer-events:auto}</style>`));
  let queued = false;
  new MutationObserver(() => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; applyRoleGuard(); }); })
    .observe(document.body, { childList: true, subtree: true });
  applyRoleGuard();
}

/* ------------------------------------------------------------------ admin pages: Users, Audit log */
function addAdminPages() {
  if (AUTH.user?.role !== "admin") return;
  const at = NAV.findIndex((n) => n[0] === "settings");
  NAV.splice(at < 0 ? NAV.length : at + 1, 0,
    ["users", "Users", "Administration", "user-gear", "Who can sign in to Aether, and what each role may do."],
    ["sso", "Single sign-on", "Administration", "identification-card", "Sign in with Microsoft Entra ID or another OpenID Connect directory."],
    ["audit", "Audit log", "Administration", "scroll", "Every change made in the console — who, what, on which object, when and from where."]);
  VIEWS.sso = ssoView;
  VIEWS.users = usersView;
  VIEWS.audit = auditView;
}

function showOneTimePassword(username, pw) {
  const d = dialogShell({ title: `Temporary password for ${username}`, verb: "Done", icon: "key", onCancel: () => {},
    body: `<p class="text-[13px] text-fg2 leading-relaxed">Give this to <b>${esc(username)}</b> over a trusted channel. It is shown once and must be changed at first sign-in.</p>
      <div class="flex items-center gap-2"><input readonly value="${esc(pw)}" class="${authInput} font-mono mt-0" data-otp/>
        <button type="button" data-copy class="btn btn-ghost h-10 px-3 shrink-0">${ph("copy", "text-[14px]")}</button></div>` });
  $("[data-copy]", d.panel).onclick = async () => { try { await navigator.clipboard.writeText(pw); toast("Copied"); } catch (e) { $("[data-otp]", d.panel).select(); } };
  d.form.onsubmit = (e) => { e.preventDefault(); d.close(); };
}

async function usersView(v) {
  const data = await api("/auth/users");
  if (typeof viewStale === "function" && viewStale(v)) return;
  const sso = (await authCall("/sso/status").catch(() => ({}))).data || {};
  if (typeof viewStale === "function" && viewStale(v)) return;
  const ssoOn = !!sso.enabled;
  const meName = AUTH.user.username;
  const sel = "h-9 rounded-lg border border-border bg-white px-2.5 text-[13px] outline-none focus:border-[#2f6bed]";
  const status = (u) => u.disabled ? `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-muted"><span class="size-2 rounded-full bg-[#a3aab5]"></span>Disabled</span>`
    : u.must_change ? `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-warn"><span class="size-2 rounded-full bg-warn"></span>Must change password</span>`
    : `<span class="inline-flex items-center gap-1.5 text-[12.5px] text-good"><span class="size-2 rounded-full bg-good"></span>Active</span>`;
  /* how the account proves who you are. A directory account has no password here — only an admin handing it one
     (Reset password) makes local sign-in possible, and that is what the line says. */
  const pill = (txt, bg, fg, bd) => `<span class="inline-flex items-center gap-1.5 text-[12px] font-medium rounded-full px-2 py-0.5 whitespace-nowrap" style="background:${bg};color:${fg};border:1px solid ${bd}">${txt}</span>`;
  const door = (u) => u.sso_subject
    ? pill(`${ph("identification-card", "text-[12.5px]")}Directory`, "#e8f1ff", "#1e50c9", "#c9dcff")
      + (u.has_password ? ` <span class="text-[11.5px] text-muted whitespace-nowrap">+ password</span>` : "")
    : pill(`${ph("key", "text-[12.5px]")}Password`, "#f1f4f9", "#3f4b5a", "#dfe4ec");
  const iconBtn = (attr, icon, tip, extra = "") => `<button ${attr} title="${esc(tip)}" aria-label="${esc(tip)}" class="btn btn-ghost h-7 w-7 p-0 inline-grid place-items-center ${extra}">${ph(icon, "text-[14px]")}</button>`;
  const isMe = (u) => u.username.toLowerCase() === String(meName).toLowerCase();
  const subOf = (u) => u.display_name || u.email ? `${u.display_name || ""}${u.email ? `${u.display_name ? " · " : ""}${u.email}` : ""}`
    : u.created_by === "sso" ? "Provisioned by the directory" : `Added ${dform(u.created_at)} by ${u.created_by || "—"}`;
  const stateOf = (u) => u.disabled ? "disabled" : u.must_change ? "must_change" : "active";
  const actions = (u) => isMe(u) ? `<span class="text-[12px] text-muted">Top-bar menu</span>` : `<div class="inline-flex items-center gap-1">
        ${ssoOn ? iconBtn(`data-link="${u.id}"`, "identification-card", u.sso_subject ? "View directory identity" : "Link a directory identity") : ""}
        ${iconBtn(`data-reset="${u.id}"`, "key", u.sso_subject && !u.has_password ? "Set a local password" : "Reset password")}
        ${iconBtn(`data-toggle="${u.id}"`, u.disabled ? "check-circle" : "prohibit", u.disabled ? "Enable account" : "Disable account")}
        ${iconBtn(`data-del="${u.id}"`, "trash", "Delete user", "text-crit hover:bg-crit/5")}</div>`;
  const USER_COLS = [
    { field: "username", title: "User", filter: "text", widthGrow: 3, minWidth: 220, tooltip: (u) => `${u.username} — ${subOf(u)}`,
      render: (u) => `<span class="inline-flex items-center gap-2 min-w-0 max-w-full"><span class="size-6 rounded-full grid place-items-center text-[11px] font-semibold uppercase shrink-0" style="background:#eef3fb;color:#2f6bed">${esc(u.username.slice(0, 1))}</span>
        <span class="font-medium text-fg shrink-0">${esc(u.username)}${isMe(u) ? ` <span class="text-[11px] text-muted font-normal">(you)</span>` : ""}</span><span class="text-[11.5px] text-muted truncate min-w-0">${esc(subOf(u))}</span></span>` },
    { field: "role", title: "Role", width: 150, labels: Object.fromEntries(Object.entries(ROLE_INFO).map(([k, x]) => [k, x[0]])), csv: (u) => (ROLE_INFO[u.role] || [u.role])[0],
      render: (u) => isMe(u) ? rolePill(u.role) : `<select data-role="${u.id}" class="h-7 rounded-md border border-border bg-white px-2 text-[12.5px] outline-none focus:border-[#2f6bed] w-full max-w-[130px]" aria-label="Role of ${esc(u.username)}">${data.roles.map((r) => `<option value="${r}" ${r === u.role ? "selected" : ""}>${esc(ROLE_INFO[r][0])}</option>`).join("")}</select>` },
    { field: "door", title: "Signs in with", width: 170, value: (u) => (u.sso_subject ? "directory" : "password"), labels: { directory: "Directory", password: "Password" },
      csv: (u) => (u.sso_subject ? "Directory" + (u.has_password ? " + password" : "") : "Password"), render: door },
    { field: "status", title: "Status", width: 190, value: stateOf, labels: { active: "Active", disabled: "Disabled", must_change: "Must change password" }, render: status },
    { field: "sessions", title: "Sessions", filter: "number", width: 110, align: "center", value: (u) => u.sessions || 0, render: (u) => `<span class="tnum text-fg2">${u.sessions || 0}</span>` },
    { field: "last_login_at", title: "Last sign-in", filter: "date", width: 140, tooltip: (u) => u.last_login_at || "Never",
      render: (u) => u.last_login_at ? `<span class="text-fg2">${rel(u.last_login_at)}</span>` : `<span class="text-muted">Never</span>` },
    { field: "created_at", title: "Added", filter: "date", width: 130, hidden: true, render: (u) => `<span class="text-fg2">${dform(u.created_at)}</span>` },
    { field: "email", title: "E-mail", filter: "text", width: 200, hidden: true },
    { field: "act", title: "Actions", filter: false, sortable: false, csv: false, width: 150, align: "right", render: actions },
  ];
  v.innerHTML = `<div class="space-y-4 anim">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="text-[13px] text-fg2">Two roles: <b>Admin</b> runs and changes everything, <b>Viewer</b> reads only.</div>
      <div class="flex items-center gap-2">
        <span class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-[#eefaf3] text-good text-[12px] font-medium"><span class="size-1.5 rounded-full bg-good"></span>${data.rows.filter((u) => !u.disabled).length} active</span>
        <span class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface2 text-muted text-[12px] font-medium"><span class="size-1.5 rounded-full bg-[#a3aab5]"></span>${data.rows.filter((u) => u.disabled).length} disabled</span>
        <a href="#audit" class="btn btn-ghost h-8 px-3 text-[12px] inline-flex items-center gap-1.5">${ph("scroll", "text-[13px]")}Audit log</a></div></div>
    <div class="grid gap-3 md:grid-cols-2">${Object.entries(ROLE_INFO).map(([k, [l, icon, d]]) => `<div class="card p-4 flex items-start gap-3">
      <span class="size-9 rounded-xl grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph(icon, "text-[18px]")}</span>
      <div><div class="text-[13.5px] font-semibold">${l} <span class="text-muted font-normal text-[12px]">· ${data.rows.filter((u) => u.role === k && !u.disabled).length} active</span></div><div class="text-[12.5px] text-muted mt-0.5 leading-snug">${esc(d)}</div></div></div>`).join("")}</div>
    <form id="u-add" class="card p-5" novalidate>
      <div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-[#eef3fb] text-[#2f6bed]">${ph("user-plus", "text-[18px]")}</span>
        <div><div class="text-[14px] font-semibold">Add a user</div><div class="text-[12px] text-muted mt-0.5">They choose their own password at first sign-in. Leave the password blank to generate a temporary one.</div></div></div>
      <div class="grid sm:grid-cols-[minmax(0,1fr)_150px_minmax(0,1fr)_auto] gap-3 items-end">
        <label class="block min-w-0"><span class="text-[12px] font-medium text-fg2">User name</span><input name="username" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="e.g. j.doe" class="${authInput} w-full"/></label>
        <label class="block"><span class="text-[12px] font-medium text-fg2">Role</span><select name="role" class="${sel} mt-1.5 h-10 w-full block">${data.roles.map((r) => `<option value="${r}" ${r === "viewer" ? "selected" : ""}>${esc(ROLE_INFO[r][0])}</option>`).join("")}</select></label>
        <label class="block min-w-0"><span class="text-[12px] font-medium text-fg2">Temporary password <span class="text-muted font-normal">(optional)</span></span><input name="password" type="password" autocomplete="new-password" maxlength="256" class="${authInput} w-full"/></label>
        <button type="submit" class="btn btn-accent h-10 px-4 inline-flex items-center gap-2">${ph("user-plus", "text-[15px]")}Add user</button></div>
    </form>
    <div class="card overflow-hidden">
      <div class="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-border">
        <span class="text-[13.5px] font-semibold">Users</span><span class="text-[12px] text-muted" id="u-count"></span>
        <span class="ml-auto inline-flex items-center gap-1.5 text-[12px] text-muted"><span class="size-2 rounded-full bg-good"></span>${data.rows.filter((u) => !u.disabled).length} active</span>
        <span class="inline-flex items-center gap-1.5 text-[12px] text-muted"><span class="size-2 rounded-full bg-[#a3aab5]"></span>${data.rows.filter((u) => u.disabled).length} disabled</span>
        ${ssoOn ? `<span class="inline-flex items-center gap-1.5 text-[12px] text-muted">${ph("identification-card", "text-[13px]")}${data.rows.filter((u) => u.sso_subject).length} directory-linked</span>` : ""}</div>
      <div id="u-table"></div></div></div>`;
  const uc = $("#u-count", v);
  let ut = null;
  ut = easmTable($("#u-table", v), {
    key: "users", data: data.rows, columns: USER_COLS, exportName: "users", searchPlaceholder: "Search users, e-mail or role",
    searchText: (u) => [u.username, u.display_name, u.email, u.role, (ROLE_INFO[u.role] || [""])[0], u.sso_subject ? "directory" : "password", u.disabled ? "disabled" : "active"].filter(Boolean).join(" "),
    empty: "No users yet.", maxHeight: "calc(100vh - 280px)",
    onRender: (root) => { bindRows(root); uc.textContent = ut && ut.total() !== data.rows.length ? `${ut.total()} of ${data.rows.length} shown` : `${data.rows.length} user${data.rows.length === 1 ? "" : "s"}`; },
  });
  const find = (id) => data.rows.find((u) => String(u.id) === String(id));
  const f = $("#u-add", v);
  f.onsubmit = async (e) => {
    e.preventDefault();
    const body = { username: f.username.value.trim(), role: f.role.value };
    if (f.password.value) body.password = f.password.value;
    if (!body.username) { toast("Enter a user name", true); return; }
    try { const r = await api("/auth/users", { method: "POST", body }); toast(`User ${r.username} added`); if (r.password) showOneTimePassword(r.username, r.password); usersView(v); }
    catch (x) { toast(x.message, true); }
  };
  function bindRows(root) {
  root.querySelectorAll("[data-role]").forEach((s) => s.onchange = async () => {
    const u = find(s.dataset.role);
    try { await api(`/auth/users/${u.id}`, { method: "PUT", body: { role: s.value } }); toast(`${u.username} is now ${ROLE_INFO[s.value][0].toLowerCase()}`); usersView(v); }
    catch (x) { toast(x.message, true); s.value = u.role; }
  });
  root.querySelectorAll("[data-link]").forEach((b) => b.onclick = async () => {
    const u = find(b.dataset.link);
    const subject = await askText({ title: `${u.username} — directory identity`, icon: "identification-card",
      verb: u.sso_subject ? "Save" : "Link", required: false, value: u.sso_subject || "",
      label: "Directory object id (the sub claim)", placeholder: "e.g. 8f2c4b1e-0000-4000-8000-0123456789ab",
      hint: `Identity of the directory account this console account should be. Issuer ${u.sso_issuer || sso.issuer || "the configured one"}. A refused sign-in prints the subject in the audit log. Empty unlinks it.` });
    if (subject === null) return;
    if (!subject && u.sso_subject && !(await askConfirm({ title: `Unlink ${u.username}'s directory identity?`, danger: true, verb: "Unlink",
      body: "After that the account can only sign in with a password. If it has no password of its own it is disabled, because nothing could sign in as it any more." }))) return;
    try {
      const r = await api("/auth/sso/link", { method: "POST", body: { username: u.username, subject } });
      toast(r.detail || (subject ? `${u.username} is linked to that directory identity` : "Directory identity unlinked"));
      usersView(v);
    } catch (x) { toast(x.message, true); }
  });
  root.querySelectorAll("[data-reset]").forEach((b) => b.onclick = async () => {
    const u = find(b.dataset.reset);
    const local = u.sso_subject && !u.has_password;
    if (!(await askConfirm({ title: `${local ? "Set" : "Reset"} ${u.username}'s password?`, icon: "key", verb: local ? "Set password" : "Reset password",
      body: local ? `This account signs in through ${u.sso_issuer || "the directory"} and has no password of its own. A temporary one lets it sign in with a password as well — and they must replace it at the next sign-in, whichever door they use, so their directory sign-in will ask for a new password too.`
        : "A new temporary password is generated and shown once. Their current sessions are signed out and they must choose a new password at next sign-in." }))) return;
    try { const r = await api(`/auth/users/${u.id}`, { method: "PUT", body: { reset_password: true } }); showOneTimePassword(u.username, r.password); usersView(v); }
    catch (x) { toast(x.message, true); }
  });
  root.querySelectorAll("[data-toggle]").forEach((b) => b.onclick = async () => {
    const u = find(b.dataset.toggle), dis = !u.disabled;
    if (dis && !(await askConfirm({ title: `Disable ${u.username}?`, icon: "prohibit", verb: "Disable", danger: true,
      body: "They are signed out now and cannot sign in until an admin enables the account again." }))) return;
    try { await api(`/auth/users/${u.id}`, { method: "PUT", body: { disabled: dis } }); toast(`${u.username} ${dis ? "disabled" : "enabled"}`); usersView(v); }
    catch (x) { toast(x.message, true); }
  });
  root.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
    const u = find(b.dataset.del);
    if (!(await askConfirm({ title: `Delete ${u.username}?`, danger: true, verb: "Delete user",
      body: "The account and its sessions are removed. Their past actions stay in the audit log." }))) return;
    try { await api(`/auth/users/${u.id}`, { method: "DELETE" }); toast(`${u.username} deleted`); usersView(v); }
    catch (x) { toast(x.message, true); }
  });
  }
}

/* Single sign-on has its own admin page: pick the directory (Entra ID, AD FS, Okta, Keycloak, any OIDC), fill in only
   what that directory needs, follow its setup steps, test, and see the accounts bound to directory identities.
   Every provider rides the same OpenID Connect flow (authorization code + PKCE, signature-checked ID tokens) in sso.py;
   the provider only changes the form, the help text and two derived defaults (AD FS: /adfs issuer, allatclaims scope). */
const SSO_PROVIDERS = {
  entra: { name: "Microsoft Entra ID", short: "Entra ID", icon: "microsoft-outlook-logo",
    issuer: ["Directory address", "contoso.onmicrosoft.com · 4b1cae92-… · https://login.microsoftonline.com/<tenant-id>/v2.0",
      "Any one of those three works — the verified domain from Entra → Properties, the Directory (tenant) ID, or the issuer URL from Endpoints. The https issuer and its discovery URL are derived for you."],
    client: ["Application (client) ID", "App registrations → your app → Overview."],
    secret: "Certificates & secrets → New client secret.",
    groups: "Group object IDs. Add the “groups” optional claim (Token configuration) so the ID token carries them.",
    steps: ["App registrations → New registration (single tenant).", "Authentication → Add a platform → Web → paste the redirect URI below.",
      "Certificates & secrets → New client secret → copy the value.", "Token configuration → Add groups claim (Security groups) if you gate by group.",
      "Copy the tenant domain, the Directory (tenant) ID or the Endpoints URL into Directory address below, and the Application (client) ID with the secret."] },
  adfs: { name: "AD FS (Active Directory)", short: "AD FS", icon: "buildings",
    issuer: ["AD FS server URL", "https://adfs.corp.example.com", "The address users sign in at. The /adfs issuer path and discovery URL are derived for you."],
    client: ["Client identifier", "AD FS → Application Groups → your group → Server application → Client Identifier."],
    secret: "Server application → Configure application credentials → Generate a shared secret.",
    groups: "AD group names as AD FS sends them (Token-Groups – Unqualified Names), e.g. EASM-Admins.",
    ca: true,
    steps: ["AD FS Management → Application Groups → Add Application Group → “Server application accessing a web API”.",
      "Server application: copy the Client Identifier, add the redirect URI below, then generate a shared secret.",
      "Web API: use the same Client Identifier as its identifier and pick an access control policy (e.g. permit one AD group).",
      "Application permissions: openid, profile, email and allatclaims.",
      "Web API → Issuance Transform Rules → Send LDAP Attributes as Claims: User-Principal-Name → UPN, E-Mail-Addresses → E-Mail Address, Token-Groups – Unqualified Names → Group.",
      "If the AD FS TLS certificate comes from your internal CA, upload that CA certificate below."] },
  okta: { name: "Okta", short: "Okta", icon: "circle-half",
    issuer: ["Authorization server issuer", "https://<org>.okta.com/oauth2/default", "Security → API → Authorization Servers → Issuer URI."],
    client: ["Client ID", "Applications → your OIDC web app → General → Client ID."], secret: "Same page → Client secret.",
    groups: "Okta group names (add a “groups” claim to the authorization server).",
    steps: ["Applications → Create App Integration → OIDC → Web Application.", "Sign-in redirect URI: paste the redirect URI below.",
      "Assign the people or groups who may use the console.", "Copy the Client ID and Client secret below."] },
  keycloak: { name: "Keycloak", short: "Keycloak", icon: "key",
    issuer: ["Realm issuer URL", "https://keycloak.example.com/realms/<realm>", "Realm settings → OpenID Endpoint Configuration, without /.well-known/…"],
    client: ["Client ID", "Clients → your client → Settings."], secret: "Clients → your client → Credentials → Client secret.",
    groups: "Group names (add a “groups” mapper to the client's dedicated scope).",
    steps: ["Clients → Create client → OpenID Connect, Client authentication on.", "Valid redirect URIs: paste the redirect URI below.",
      "Credentials → copy the client secret.", "Client scopes → dedicated → Add mapper → Group Membership (claim name “groups”)."] },
  oidc: { name: "Other OpenID Connect", short: "SSO", icon: "identification-card",
    issuer: ["Issuer URL", "https://idp.example.com", "The issuer; its /.well-known/openid-configuration must be reachable from this server."],
    client: ["Client ID", ""], secret: "The client secret for a confidential web client.",
    groups: "Values of the groups / group / roles claim.", steps: ["Register a confidential web client with the authorization-code flow.", "Add the redirect URI below.", "Copy the client ID and secret below."] },
};
/** Mirror of sso.normalise_issuer(): the preview the form shows must be the issuer the server will actually use.
 *  Short forms are what an AD admin has to hand — a tenant domain, a tenant GUID, a bare farm host. */
function deriveIssuer(provider, raw) {
  let u = String(raw || "").trim().replace(/\/+$/, "");
  if (!u) return "";
  if (/\/\.well-known\/openid-configuration$/i.test(u)) u = u.replace(/\/\.well-known\/openid-configuration$/i, "").replace(/\/+$/, "");
  if (provider === "adfs") {
    u = u.replace(/\/federationmetadata\/2007-06\/federationmetadata\.xml$/i, "").replace(/\/+$/, "");
    return /\/adfs$/i.test(u) ? u : u + "/adfs";
  }
  if (/:\/\//.test(u)) return u;
  if (provider === "entra") return "https://login.microsoftonline.com/" + encodeURIComponent(u) + "/v2.0";
  return "https://" + u;
}
async function ssoView(v) {
  const [s, st, users] = await Promise.all([api("/settings").catch(() => ({})), authCall("/sso/status").then((r) => r.data || {}).catch(() => ({})),
    api("/auth/users").catch(() => ({ users: [] }))]);
  if (typeof viewStale === "function" && viewStale(v)) return;
  const redirect = location.origin + "/api/easm/auth/sso/callback";
  const linked = (users.users || users.rows || users || []).filter?.((u) => u.sso_subject || u.source === "sso") || [];
  // the working copy of the form: switching provider keeps what was typed
  const f = { sso_provider: SSO_PROVIDERS[s.sso_provider] ? s.sso_provider : "entra" };
  ["sso_label", "sso_issuer", "sso_client_id", "sso_client_secret", "sso_scopes", "sso_allowed_domains", "sso_allowed_groups",
    "sso_admin_groups", "sso_default_role", "sso_auto_provision", "sso_verify_tls", "sso_ca_pem"].forEach((k) => { f[k] = s[k] ?? ""; });
  if (!f.sso_default_role) f.sso_default_role = "viewer";
  const inp = "w-full h-10 rounded-lg border border-border bg-white px-3 text-[13.5px] outline-none placeholder:text-muted focus:border-[#2f6bed] mt-1.5";
  const lab = (t) => `<span class="text-[12.5px] font-medium text-fg2">${esc(t)}</span>`;
  const hint = (t) => t ? `<span class="block text-[11.5px] text-muted mt-1 leading-snug">${esc(t)}</span>` : "";
  const text = (k, label, ph_, h, type = "text") => `<label class="block">${lab(label)}<input name="${k}" type="${type}" value="${esc(f[k] || "")}" placeholder="${esc(ph_)}" autocomplete="off" class="${inp}"/>${hint(h)}</label>`;
  const certInfo = (pem) => { const n = (String(pem).match(/-----BEGIN CERTIFICATE-----/g) || []).length; return n ? `${n} certificate${n > 1 ? "s" : ""} loaded` : ""; };

  function paint() {
    const P = SSO_PROVIDERS[f.sso_provider];
    const state = !st.enabled ? ["Switched off", "text-muted", "bg-[#a3aab5]", "The sign-in page shows only the password form."]
      : (st.problems || []).length ? ["Needs setup", "text-warn", "bg-warn", st.problems.join(" ")]
      : ["Ready", "text-good", "bg-good", `Users see “Sign in with ${esc(st.label || P.short)}” on the sign-in page.`];
    const typed = (f.sso_issuer || "").trim().replace(/\/+$/, "");
    const used = deriveIssuer(f.sso_provider, f.sso_issuer);
    const derived = used && used !== typed ? used : "";
    const who = [
      [f.sso_allowed_domains && `only accounts at ${f.sso_allowed_domains}`, f.sso_allowed_groups && `only members of ${String(f.sso_allowed_groups).split(/[,\s]+/).filter(Boolean).length} group(s)`].filter(Boolean).join(" and ")
        || "anyone your directory authenticates",
      f.sso_auto_provision === "1"
        ? `a first sign-in creates the account as ${(ROLE_INFO[f.sso_default_role] || ["viewer"])[0]}`
        : "an administrator must add each account before it can sign in",
      f.sso_verify_tls === "0" ? "the provider's TLS certificate is not checked" : null,
    ].filter(Boolean);
    const filled = who.length > 2 || !!(f.sso_allowed_groups || f.sso_allowed_domains || f.sso_admin_groups 
      || f.sso_verify_tls === "0" || (f.sso_scopes && f.sso_scopes !== "openid profile email"));
    v.innerHTML = `<div class="max-w-[1040px] space-y-5">
      <section class="card p-5 flex flex-wrap items-start gap-4">
        <div class="size-11 rounded-xl grid place-items-center shrink-0" style="background:#e8f1ff;color:#1e50c9">${ph(P.icon, "text-[22px]")}</div>
        <div class="flex-1 min-w-[260px]"><div class="flex items-center gap-2 flex-wrap"><h2 class="text-[15px] font-semibold">Single sign-on · ${esc(P.name)}</h2>
          <span class="inline-flex items-center gap-1.5 text-[12.5px] ${state[1]}"><span class="size-2 rounded-full ${state[2]}"></span>${state[0]}</span></div>
          <p class="text-[13px] text-fg2 mt-1 leading-relaxed">${state[3]}</p>
          <p class="text-[12px] text-muted mt-1">OpenID Connect · authorization code + PKCE · signed ID tokens checked against the directory's keys. Local passwords keep working beside it.</p></div>
        <label class="flex items-center gap-2 text-[13px] font-medium cursor-pointer select-none"><input type="checkbox" id="sso-on" ${st.enabled ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>Single sign-on on</label>
      </section>
      <section class="card p-5">
        <div class="text-[12.5px] font-medium text-fg2 mb-2">Your directory</div>
        <div class="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">${Object.entries(SSO_PROVIDERS).map(([k, p]) => `<button type="button" data-prov="${k}" class="flex items-center gap-2 rounded-lg border px-3 py-2.5 text-left text-[13px] transition-colors ${k === f.sso_provider ? "border-[#2f6bed] bg-[#eef3fb] text-[#1e50c9] font-medium" : "border-border hover:border-borderStrong text-fg2"}">${ph(p.icon, "text-[16px] shrink-0")}<span class="leading-tight">${esc(p.name)}</span></button>`).join("")}</div>
      </section>
      <div class="grid gap-5 lg:grid-cols-[1fr_1.15fr] items-start">
        <section class="card p-5">
          <h3 class="text-[13.5px] font-semibold">Set up ${esc(P.short)}</h3>
          <ol class="mt-3 space-y-2.5 text-[12.5px] text-fg2 leading-snug">${P.steps.map((t, i) => `<li class="flex gap-2.5"><span class="size-5 shrink-0 grid place-items-center rounded-full bg-[#eef3fb] text-[#2f6bed] text-[11px] font-bold">${i + 1}</span><span>${esc(t)}</span></li>`).join("")}</ol>
          <div class="mt-4 text-[12px] font-medium text-fg2">Redirect URI to register</div>
          <div class="flex items-center gap-2 mt-1.5"><input readonly value="${esc(redirect)}" class="${inp} font-mono text-[12.5px] mt-0" id="sso-redirect"/>
            <button type="button" id="sso-copy" class="btn btn-ghost h-10 px-3 shrink-0 inline-flex items-center gap-1.5">${ph("copy", "text-[14px]")}Copy</button></div>
          <p class="text-[11.5px] text-muted mt-2">Behind a reverse proxy, set <span class="font-mono">EASM_PUBLIC_URL</span> to the address users open, so this URI matches.</p>
        </section>
        <form id="sso-form" class="card p-5 space-y-4">
          <h3 class="text-[13.5px] font-semibold">Connection</h3>
          ${text("sso_issuer", P.issuer[0], P.issuer[1], P.issuer[2])}
          ${derived ? `<div class="-mt-2 text-[11.5px] text-muted">Issuer used: <span class="font-mono text-fg2">${esc(derived)}</span>${f.sso_provider === "adfs" ? " · scope <span class=\"font-mono\">allatclaims</span> added automatically" : ""}</div>` : ""}
          <div class="grid sm:grid-cols-2 gap-4">${text("sso_client_id", P.client[0], "", P.client[1])}${text("sso_client_secret", "Client secret", "", P.secret + " Stored encrypted; shown as a mask.", "password")}</div>
          <div class="rounded-xl border ${P.ca ? "border-[#cfe0fb] bg-[#f7faff]" : "border-border"} p-3.5">
            <div class="flex items-center justify-between gap-2"><div>${lab(P.ca ? "Internal CA certificate" : "Custom CA certificate (optional)")}
              <span class="block text-[11.5px] text-muted mt-0.5">${P.ca ? "Needed when the AD FS TLS certificate is issued by your own CA. Paste the Base-64 (PEM) root / issuing CA, or upload the .cer / .pem." : "Only if the identity provider's TLS certificate is issued by a private CA."}</span></div>
              <label class="btn btn-ghost h-9 px-3 shrink-0 inline-flex items-center gap-1.5 cursor-pointer">${ph("upload-simple", "text-[14px]")}Upload<input type="file" id="sso-ca-file" accept=".cer,.crt,.pem" class="hidden"/></label></div>
            <textarea name="sso_ca_pem" rows="${f.sso_ca_pem ? 5 : 3}" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" class="w-full mt-2 rounded-lg border border-border bg-white px-3 py-2 font-mono text-[11.5px] outline-none focus:border-[#2f6bed]">${esc(f.sso_ca_pem || "")}</textarea>
            <div class="flex items-center justify-between mt-1"><span id="sso-ca-info" class="text-[11.5px] text-good">${certInfo(f.sso_ca_pem)}</span>${f.sso_ca_pem ? `<button type="button" id="sso-ca-clear" class="text-[11.5px] text-muted hover:text-crit">Remove</button>` : ""}</div>
          </div>
          <p class="text-[11.5px] text-muted leading-snug">${esc(who.map((w, i) => (i === 0 ? "Who may sign in: " + w : w)).join(" · "))}${filled ? " — set on the Advanced controls below." : " — all defaults; group and role rules are under Advanced."}</p>
          <details class="rounded-lg border border-border/70 px-3 py-2"${filled ? " open" : ""}><summary class="cursor-pointer text-[12.5px] font-medium text-fg2">Advanced · who may sign in, roles, scopes, TLS</summary>
            <div class="grid sm:grid-cols-2 gap-4 mt-3 pb-1">
              ${text("sso_allowed_groups", "Groups allowed to sign in", "", P.groups + " Empty = no group gate.")}
              ${text("sso_allowed_domains", "Allowed e-mail domains", "corp.example.com", "Empty allows any domain the directory vouches for.")}
              ${text("sso_admin_groups", "Groups that get the admin role", "", "")}
              <label class="block">${lab("Role for a new account")}<select name="sso_default_role" class="${inp}">${["viewer", "admin"].map((r) => `<option value="${r}" ${r === f.sso_default_role ? "selected" : ""}>${(ROLE_INFO[r] || [r])[0]}</option>`).join("")}</select></label>
              <label class="flex items-center gap-2 text-[13px] self-end pb-2.5"><input type="checkbox" name="sso_auto_provision" ${f.sso_auto_provision === "1" ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>Create the account on first sign-in</label>
            </div>
            <div class="grid sm:grid-cols-2 gap-4 mt-4 pb-1">
              ${text("sso_label", "Sign-in button label", P.short, "Shown as “Sign in with …”.")}
              ${text("sso_scopes", "Scopes", "openid profile email", f.sso_provider === "adfs" ? "allatclaims is always added for AD FS." : "")}
              <label class="flex items-center gap-2 text-[13px] sm:col-span-2"><input type="checkbox" name="sso_verify_tls" ${f.sso_verify_tls !== "0" ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>Verify the identity provider's TLS certificate (turn off only for a lab)</label>
            </div></details>
          <div class="flex flex-wrap items-center gap-2 pt-2 border-t border-border">
            <button type="submit" class="btn btn-accent h-9 px-4">Save changes</button>
            <button type="button" id="sso-test" class="btn btn-ghost h-9 px-4 inline-flex items-center gap-1.5">${ph("plugs-connected", "text-[14px]")}Test connection</button>
            <span id="sso-msg" class="text-[12.5px] text-muted ml-1"></span></div>
          <div id="sso-checks" class="hidden"></div>
        </form>
      </div>
      <section class="card p-5">
        <div class="flex items-center justify-between"><h3 class="text-[13.5px] font-semibold">Directory accounts</h3><a href="#users" class="text-[12.5px] text-[#1e50c9] hover:underline">Manage users</a></div>
        ${linked.length ? `<ul class="mt-3 divide-y divide-border">${linked.map((u) => `<li class="py-2.5 flex items-center gap-3 text-[13px]">
            <span class="font-medium">${esc(u.username)}</span>${rolePill(u.role)}<span class="text-muted truncate">${esc(u.email || u.sso_subject || "")}</span>
            ${u.disabled ? `<span class="ml-auto text-[12px] text-muted">Disabled</span>` : ""}</li>`).join("")}</ul>`
          : `<p class="text-[13px] text-fg2 mt-2">No account signs in through the directory yet. With “create the account on first sign-in” on, the first allowed sign-in creates one; otherwise link an identity on the Users page.</p>`}
      </section></div>`;
    bind();
  }

  const form = () => $("#sso-form", v);
  const collect = () => { const el = form().elements;
    ["sso_issuer", "sso_client_id", "sso_client_secret", "sso_allowed_groups", "sso_allowed_domains", "sso_admin_groups", "sso_label", "sso_scopes"].forEach((k) => { if (el[k]) f[k] = el[k].value.trim(); });
    f.sso_ca_pem = el.sso_ca_pem.value.trim();
    f.sso_default_role = el.sso_default_role.value;
    f.sso_auto_provision = el.sso_auto_provision.checked ? "1" : "0";
    f.sso_verify_tls = el.sso_verify_tls.checked ? "1" : "0"; };
  const body = () => { collect(); const b = { ...f };
    if (!b.sso_label) b.sso_label = SSO_PROVIDERS[f.sso_provider].short;
    if (!b.sso_scopes) b.sso_scopes = "openid profile email";
    return b; };

  function bind() {
    v.querySelectorAll("[data-prov]").forEach((b) => b.onclick = () => {
      collect();
      const prev = SSO_PROVIDERS[f.sso_provider].short;
      f.sso_provider = b.dataset.prov;
      if (!f.sso_label || f.sso_label === prev || Object.values(SSO_PROVIDERS).some((p) => p.short === f.sso_label)) f.sso_label = SSO_PROVIDERS[f.sso_provider].short;
      paint();
    });
    $("#sso-copy", v).onclick = async () => { try { await navigator.clipboard.writeText(redirect); toast("Redirect URI copied"); } catch (e) { $("#sso-redirect", v).select(); } };
    $("#sso-ca-file", v).onchange = async (e) => {
      const file = e.target.files[0]; if (!file) return;
      const buf = new Uint8Array(await file.arrayBuffer());
      let txt = new TextDecoder().decode(buf);
      if (!txt.includes("-----BEGIN CERTIFICATE-----")) {   // DER-encoded .cer: wrap it as PEM
        let bin = ""; buf.forEach((x) => { bin += String.fromCharCode(x); });
        txt = "-----BEGIN CERTIFICATE-----\n" + btoa(bin).match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----";
      }
      collect(); f.sso_ca_pem = (f.sso_ca_pem ? f.sso_ca_pem.trim() + "\n" : "") + txt.trim(); paint(); toast(`${file.name} added — save to apply`);
    };
    const clr = $("#sso-ca-clear", v); if (clr) clr.onclick = () => { collect(); f.sso_ca_pem = ""; paint(); };
    $("#sso-on", v).onchange = async (e) => {
      try { await api("/settings", { method: "PUT", body: { sso_enabled: e.target.checked ? "1" : "0" } }); toast(e.target.checked ? "Single sign-on switched on" : "Single sign-on switched off"); render(); }
      catch (err) { e.target.checked = !e.target.checked; toast(`Could not change single sign-on: ${err.message}`, true); } };
    const msg = $("#sso-msg", v);
    form().onsubmit = async (e) => { e.preventDefault(); const btn = form().querySelector("[type=submit]"); btn.disabled = true;
      try { await api("/settings", { method: "PUT", body: body() }); toast("Single sign-on settings saved"); render(); }
      catch (err) { msg.textContent = `Not saved: ${err.message}`; msg.className = "text-[12.5px] text-crit ml-1"; btn.disabled = false; } };
    $("#sso-test", v).onclick = async (e) => { const b = e.currentTarget; b.disabled = true; msg.textContent = "Testing…"; msg.className = "text-[12.5px] text-muted ml-1";
      try {
        const r = await api("/auth/sso/test", { method: "POST", body: body() });
        msg.textContent = r.ok ? "The identity provider answered and the setup is complete." : "Not ready — see the checks below.";
        msg.className = `text-[12.5px] ml-1 ${r.ok ? "text-good" : "text-warn"}`;
        const box = $("#sso-checks", v); box.className = "mt-2 rounded-lg border border-border p-3 space-y-1.5";
        box.innerHTML = (r.checks || []).map((c) => `<div class="flex items-start gap-2 text-[12.5px]">${ph(c.ok ? "check-circle" : "warning-circle", `text-[15px] shrink-0 ${c.ok ? "text-good" : "text-warn"}`)}<span class="text-fg2">${esc(c.detail)}</span></div>`).join("")
          || `<div class="text-[12.5px] text-fg2">${esc(r.detail || "No details returned.")}</div>`;
      } catch (err) { msg.textContent = `Test failed: ${err.message}`; msg.className = "text-[12.5px] text-crit ml-1"; }
      b.disabled = false; };
  }
  paint();
}

async function auditView(v) {
  /* which door the action came through — a password, the directory, or the machine API token */
  const DOOR = { token: "API token", sso: "single sign-on", password: "password" };
  const when = (iso) => { const d = typeof tsDate === "function" ? tsDate(iso) : new Date(iso); return isNaN(d) ? "—" : `<span title="${esc(iso)}" class="tnum">${d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })} ${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>`; };
  const methodPill = (m) => { const c = { POST: "#2f6bed", PUT: "#c77700", PATCH: "#c77700", DELETE: "#dc2626" }[m] || "#77828f";
    return m ? `<span class="inline-flex items-center rounded px-1.5 py-0.5 text-[10.5px] font-semibold font-mono mr-1.5" style="background:${c}1a;color:${c}">${esc(m)}</span>` : ""; };
  const result = (s) => s == null ? "—" : `<span class="inline-flex items-center gap-1.5 text-[12.5px] ${s < 400 ? "text-good" : s === 403 || s === 401 || s === 429 ? "text-crit" : "text-warn"}"><span class="size-2 rounded-full ${s < 400 ? "bg-good" : s === 403 || s === 401 || s === 429 ? "bg-crit" : "bg-warn"}"></span>${s < 400 ? "OK" : s === 403 ? "Refused" : s === 401 ? "Bad sign-in" : s === 429 ? "Locked out" : "Failed"} <span class="text-muted font-mono text-[11px]">${s}</span></span>`;
  const detail = (d) => { if (!d) return ""; const o = jparse(d, null); const t = o && typeof o === "object" ? Object.entries(o).map(([k, x]) => `${k}: ${typeof x === "object" ? JSON.stringify(x) : x}`).join(" · ") : d;
    return `<span class="text-[12px] text-muted inline-block max-w-[260px] truncate align-bottom" title="${esc(t)}">${esc(t)}</span>`; };
  const DOORS = { password: "Password", sso: "Single sign-on", token: "API token" };
  const COLS = [
    { field: "at", title: "When", filter: "date", width: 190, render: (r) => when(r.at), tooltip: (r) => r.at || "" },
    { field: "actor", title: "Who", width: 200, render: (r) => `<span class="font-medium text-fg">${esc(r.actor || "—")}</span>${r.role ? ` <span class="text-[11.5px] text-muted capitalize">${esc(r.role)}</span>` : ""}${DOOR[r.via] ? `<span class="text-[11px] text-muted"> · ${DOOR[r.via]}</span>` : ""}` },
    { field: "role", title: "Role", width: 110, hidden: true, labels: { admin: "Admin", viewer: "Viewer" } },
    { field: "via", title: "Signed in with", width: 140, hidden: true, labels: DOORS, render: (r) => esc(DOORS[r.via] || r.via || "—") },
    { field: "method", title: "Method", width: 110, render: (r) => methodPill(r.method) || `<span class="text-muted">—</span>` },
    { field: "action", title: "Action", filter: "text", widthGrow: 2, minWidth: 220, value: (r) => String(r.action || "").replace(/^(GET|POST|PUT|PATCH|DELETE) /, ""),
      render: (r) => `<span class="font-mono text-[12px] text-fg2">${esc(String(r.action || "").replace(/^(GET|POST|PUT|PATCH|DELETE) /, ""))}</span>` },
    { field: "target", title: "Target", filter: "text", width: 200, render: (r) => r.target ? `<span class="font-mono text-[12px]">${esc(r.target)}</span>` : `<span class="text-muted">—</span>` },
    { field: "outcome", title: "Result", width: 150, filterParam: "status", labels: { ok: "Succeeded", denied: "Refused or failed" },
      value: (r) => (r.status == null ? "" : r.status < 400 ? "ok" : "denied"), render: (r) => result(r.status), csv: (r) => r.status },
    { field: "status", title: "Status code", filter: "number", width: 120, hidden: true, render: (r) => `<span class="font-mono text-[12px]">${esc(r.status ?? "—")}</span>` },
    { field: "ip", title: "IP", width: 140, render: (r) => `<span class="font-mono text-[12px] text-fg2">${esc(r.ip || "—")}</span>` },
    { field: "detail", title: "Detail", filter: "text", widthGrow: 2, minWidth: 200, sortable: false, render: (r) => detail(r.detail), tooltip: (r) => { const o = jparse(r.detail, null); return o && typeof o === "object" ? Object.entries(o).map(([k, x]) => `${k}: ${typeof x === "object" ? JSON.stringify(x) : x}`).join(" · ") : (r.detail || ""); } },
  ];
  v.innerHTML = `<div class="anim"><div class="card overflow-hidden"><div id="audit-table"></div></div></div>`;
  const rq = state.routeQuery || {};
  const initial = easmTable.fromParams(rq, COLS);
  if (rq.actor && !initial.filters.actor) initial.filters.actor = { values: [rq.actor] };   // an older link: #audit?actor=<name>
  easmTable($("#audit-table", v), {
    key: "audit", mode: "remote", url: "/api/easm/audit", columns: COLS, initial, exportButton: false,
    title: "Audit log", searchPlaceholder: "Search who, action, target, IP or detail", empty: "No changes recorded yet.",
    // the filters live in the URL, so a reload or a shared link shows the same rows
    onChange: (_s, p) => { if (state.route !== "audit") return; const qs = new URLSearchParams(Object.entries(p).filter(([, x]) => x != null && x !== "")).toString(); history.replaceState(null, "", "#audit" + (qs ? "?" + qs : "")); },
  });
}
