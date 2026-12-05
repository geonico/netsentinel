"use strict";

/* ------------------------------------------------------------ helpers -- */
const $view = document.getElementById("view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let META = { platforms: [], roles: [], sites: [], demo: false };
const platformLabel = (p) => (META.platforms.find((x) => x.id === p) || { label: p }).label;

class ApiError extends Error {
  constructor(msg, status) { super(msg); this.status = status; }
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && !path.endsWith("/login")) {
    showLogin();
    throw new ApiError("Sign in required", 401);
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : (j.detail?.[0]?.msg || msg);
    } catch (_) {}
    throw new ApiError(msg, res.status);
  }
  const type = res.headers.get("content-type") || "";
  return type.includes("json") ? res.json() : res.text();
}

function ago(iso) {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const fullTime = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const timeEl = (iso) => `<span title="${esc(fullTime(iso))}">${esc(ago(iso))}</span>`;
const fmtNum = (n) => (n == null ? "—" : Number(n).toLocaleString());

let toastTimer;
function toast(msg, kind = "") {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = `show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = ""), kind === "error" ? 7000 : 4200);
}

const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const SEVS = ["critical", "high", "medium", "low"];
const sev = (s) => `<span class="sev ${s}">${SEV_LABEL[s]}</span>`;
const STATUS_LABEL = { up: "Up", unreachable: "Unreachable", error: "Error", unknown: "Not backed up" };
const statusPill = (s, title = "") =>
  `<span class="pill ${esc(s)}" title="${esc(title)}">${STATUS_LABEL[s] || esc(s)}</span>`;
const resultPill = (s) => `<span class="pill ${s}">${{ pass: "Pass", fail: "Fail", na: "N/A" }[s]}</span>`;
const score = (n, what = "applicable rules pass") => n == null ? `<span class="muted">—</span>` :
  `<span class="score ${n === 100 ? "full" : ""}" title="${n}% · ${what}">
     <span class="meter"><i style="width:${n}%"></i></span>${n}%</span>`;
const deviceLink = (id, label, q = "") => `<a href="#/device/${encodeURIComponent(id)}${q}">${esc(label || id)}</a>`;
const sevBars = (counts, href) => {
  const max = Math.max(1, ...Object.values(counts));
  return `<div class="bars">${SEVS.map((k) => `
    <a class="bar-row" href="${href(k)}" title="${counts[k]} ${SEV_LABEL[k].toLowerCase()} — view">
      ${sev(k)}
      <div class="bar-track"><div class="bar-fill ${k}" style="width:${(counts[k] / max) * 100}%"></div></div>
      <div class="num"><b>${counts[k]}</b></div>
    </a>`).join("")}</div>`;
};

/* --------------------------------------------------------------- dialogs -- */
const dlg = document.getElementById("dlg");

function formDialog({ title, body, submit = "Save", onSubmit, danger = false }) {
  dlg.innerHTML = `<form method="dialog" class="dlg-form">
      <h2>${esc(title)}</h2>
      <div class="form">${body}</div>
      <div class="form-error" id="dlg-error"></div>
      <div class="form-actions">
        <button type="button" class="btn" id="dlg-cancel">Cancel</button>
        <button type="submit" class="btn ${danger ? "danger" : "primary"}" id="dlg-ok">${esc(submit)}</button>
      </div></form>`;
  const form = dlg.querySelector("form");
  dlg.querySelector("#dlg-cancel").onclick = () => dlg.close();
  form.onsubmit = async (e) => {
    e.preventDefault();
    const ok = dlg.querySelector("#dlg-ok");
    ok.disabled = true;
    try {
      const data = Object.fromEntries(new FormData(form).entries());
      form.querySelectorAll("input[type=checkbox]").forEach((c) => (data[c.name] = c.checked));
      await onSubmit(data, form);
      dlg.close();
    } catch (err) {
      if (err.status !== 401) dlg.querySelector("#dlg-error").textContent = err.message;
    } finally {
      ok.disabled = false;
    }
  };
  dlg.showModal();
  const first = form.querySelector("input:not([type=checkbox]), select");
  if (first) first.focus();
  return form;
}

function confirmDialog(title, text, action, label = "Delete") {
  formDialog({ title, body: `<p class="full" style="margin:0;color:var(--text)">${text}</p>`,
               submit: label, danger: true, onSubmit: action });
}

/* --------------------------------------------------------------- session -- */
function showLogin() {
  document.body.classList.add("signed-out");
  const box = document.getElementById("login");
  box.hidden = false;
  box.querySelector("input[name=username]").focus();
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.currentTarget;
  const err = document.getElementById("login-error");
  err.textContent = "";
  try {
    await api("/api/login", { method: "POST",
      body: { username: f.elements.username.value, password: f.elements.password.value } });
    f.elements.password.value = "";
    document.getElementById("login").hidden = true;
    await boot();
  } catch (ex) {
    err.textContent = ex.message;
  }
});

document.getElementById("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  showLogin();
});

async function boot() {
  const me = await api("/api/me");
  META = await api("/api/meta");
  document.getElementById("who").textContent = me.username;
  document.getElementById("mode-note").textContent = META.demo ? "Demo mode · simulated devices" : `v${META.version}`;
  document.body.classList.remove("signed-out");
  document.getElementById("login").hidden = true;
  route();
}

/* ---------------------------------------------------------------- router -- */
const routes = [
  [/^\/?$/, "dashboard", renderDashboard],
  [/^\/inventory$/, "inventory", renderInventory],
  [/^\/device\/([^/?]+)$/, "inventory", renderDevice],
  [/^\/compliance$/, "compliance", renderCompliance],
  [/^\/firewall$/, "firewall", renderFirewall],
  [/^\/discovery$/, "discovery", renderDiscovery],
  [/^\/activity$/, "activity", renderActivity],
  [/^\/settings$/, "settings", renderSettings],
];
let pollTimer = null;

async function route() {
  clearInterval(pollTimer);
  pollTimer = null;
  const [path, query] = location.hash.slice(1).split("?");
  const params = new URLSearchParams(query || "");
  for (const [rx, nav, fn] of routes) {
    const m = (path || "/").match(rx);
    if (!m) continue;
    document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === nav));
    try {
      await (m[1] ? fn(decodeURIComponent(m[1]), params) : fn(params));
    } catch (err) {
      if (err.status !== 401)
        $view.innerHTML = `<div class="panel empty">${esc(err.message)}</div>`;
    }
    $view.focus({ preventScroll: true });
    return;
  }
  location.hash = "#/";
}
window.addEventListener("hashchange", route);

const demoBanner = () => META.demo
  ? `<div class="banner">Demo mode: the seeded devices are simulated. Devices you add with real addresses and credentials are contacted over SSH.</div>` : "";

/* ------------------------------------------------------------- dashboard -- */
async function renderDashboard() {
  const s = await api("/api/summary");
  const sevTotal = Object.values(s.violations_by_severity).reduce((a, b) => a + b, 0);
  if (!s.devices) {
    $view.innerHTML = `${demoBanner()}<h1>Network overview</h1>
      <div class="panel empty" style="margin-top:20px">
        <p>No devices yet.</p>
        <p><a href="#/settings">Add a credential profile</a>, then <a href="#/inventory">add devices</a>
        or <a href="#/discovery">discover a subnet</a>.</p></div>`;
    return;
  }
  const fw = s.firewall;
  const fwTotal = Object.values(fw.by_severity).reduce((a, b) => a + b, 0);
  $view.innerHTML = `
    ${demoBanner()}
    <h1>Network overview</h1>
    <p class="subtitle">Configuration backups, change tracking, policy compliance and firewall policy risk across ${s.sites.length} site${s.sites.length === 1 ? "" : "s"}.</p>
    <div class="grid kpis">
      <div class="panel kpi"><div class="label">Managed devices</div>
        <div class="value">${s.devices}</div>
        <div class="note">${s.up} up · ${s.unreachable} failing${s.never_backed_up ? ` · ${s.never_backed_up} not backed up` : ""}</div></div>
      <div class="panel kpi"><div class="label">Fully compliant</div>
        <div class="value">${s.compliant_devices}<small> / ${s.devices - s.never_backed_up}</small></div>
        <div class="note">Average score ${s.avg_score ?? "—"}%</div></div>
      <div class="panel kpi"><div class="label">Open violations</div>
        <div class="value">${sevTotal}</div>
        <div class="note">${s.violations_by_severity.critical} critical · ${s.violations_by_severity.high} high</div></div>
      <div class="panel kpi"><div class="label">Firewall policy score</div>
        <div class="value">${fw.avg_score ?? "—"}${fw.avg_score != null ? "<small>%</small>" : ""}</div>
        <div class="note">${fw.count} firewall${fw.count === 1 ? "" : "s"} · ${fwTotal} findings</div></div>
      <div class="panel kpi"><div class="label">Config changes</div>
        <div class="value">${s.changes_7d}</div>
        <div class="note">Last 7 days</div></div>
    </div>
    <div class="grid cols-2">
      <div class="panel"><h2>Compliance violations by severity</h2>
        ${sevBars(s.violations_by_severity, (k) => `#/compliance?sev=${k}`)}</div>
      <div class="panel"><h2>Fully compliant devices by site</h2>
        <div class="bars">${s.sites.map((x) => `
          <a class="bar-row" href="#/inventory?site=${encodeURIComponent(x.site)}"
             title="${esc(x.site)}: ${x.compliant} of ${x.devices} devices pass every rule">
            <span>${esc(x.site)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${(x.compliant / x.devices) * 100}%"></div></div>
            <div class="num"><b>${x.compliant}</b>/${x.devices}</div>
          </a>`).join("")}</div></div>
    </div>
    ${fw.count ? `<div class="grid cols-2">
      <div class="panel"><h2>Firewall policy findings by severity</h2>
        ${sevBars(fw.by_severity, (k) => `#/firewall?sev=${k}`)}</div>
      <div class="panel flush"><h2>Firewalls by policy score</h2>
        <table><tbody>${fw.worst.map((f) => `
          <tr class="clickable" data-href="#/device/${encodeURIComponent(f.id)}?tab=policy">
            <td>${deviceLink(f.id, f.hostname, "?tab=policy")}<div class="muted">${esc(f.vendor)} · ${esc(f.site)}</div></td>
            <td>${score(f.score, "policy score")}</td>
            <td class="num">${f.by_severity.critical ? `<span class="sev critical">${f.by_severity.critical}</span> ` : ""}
              ${f.by_severity.high ? `<span class="sev high">${f.by_severity.high}</span>` : ""}
              <span class="muted">${f.findings} findings</span></td>
          </tr>`).join("")}</tbody></table></div>
    </div>` : ""}
    <div class="panel flush">
      <h2>Recent configuration changes</h2>
      <table>
        <thead><tr><th>When</th><th>Device</th><th>Change</th><th>By / source</th><th class="num">Lines</th><th></th></tr></thead>
        <tbody>${s.recent_changes.length ? s.recent_changes.map((c) => `
          <tr>
            <td class="muted">${timeEl(c.timestamp)}</td>
            <td>${deviceLink(c.device, c.hostname)}</td>
            <td>${esc(c.summary)}</td>
            <td class="muted">${esc(c.user || c.source || "—")}</td>
            <td class="num"><span class="delta-add">+${c.added}</span> <span class="delta-del">−${c.removed}</span></td>
            <td><a href="#/device/${encodeURIComponent(c.device)}?a=${c.version - 1}&b=${c.version}">View diff</a></td>
          </tr>`).join("") : `<tr><td colspan="6" class="empty">No changes recorded yet.</td></tr>`}
        </tbody>
      </table>
    </div>`;
  $view.querySelectorAll("tr[data-href]").forEach((tr) => tr.addEventListener("click", (e) => {
    if (!e.target.closest("a")) location.hash = tr.dataset.href;
  }));
}

/* ------------------------------------------------------- device dialogs -- */
async function deviceDialog(existing) {
  const creds = await api("/api/credentials");
  const d = existing || { role: "router", site: "", platform: "ios" };
  formDialog({
    title: existing ? `Edit ${existing.hostname}` : "Add device",
    submit: existing ? "Save" : "Add device",
    body: `
      <label>Hostname<input type="text" name="hostname" value="${esc(d.hostname || "")}" required maxlength="100"></label>
      <label>Management IP<input type="text" name="ip" value="${esc(d.ip || "")}" required placeholder="10.0.0.1"></label>
      <label>Platform<select name="platform">${META.platforms.map((p) =>
        `<option value="${p.id}" ${p.id === d.platform ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</select></label>
      <label>Role<select name="role">${META.roles.map((r) =>
        `<option ${r === d.role ? "selected" : ""}>${r}</option>`).join("")}</select></label>
      <label>Site<input type="text" name="site" value="${esc(d.site || "")}" list="site-list" maxlength="60">
        <datalist id="site-list">${META.sites.map((s) => `<option value="${esc(s)}">`).join("")}</datalist></label>
      <label>Credential profile<select name="credential_id"><option value="">— none —</option>${creds.map((c) =>
        `<option value="${c.id}" ${c.id === d.credential_id ? "selected" : ""}>${esc(c.name)} (${esc(c.username)})</option>`).join("")}</select></label>
      ${creds.length ? "" : `<div class="hint">No credential profiles yet: <a href="#/settings">add one in Settings</a> so NetSentinel can log in.</div>`}
      ${existing ? "" : `<label class="check full"><input type="checkbox" name="backup_now" checked> Back up now after adding</label>`}`,
    onSubmit: async (data) => {
      const backupNow = data.backup_now;
      delete data.backup_now;
      if (existing) {
        await api(`/api/devices/${encodeURIComponent(existing.id)}`, { method: "PUT", body: data });
        toast("Device updated.", "good");
        route();
        return;
      }
      const dev = await api("/api/devices", { method: "POST", body: data });
      META = await api("/api/meta");
      location.hash = `#/device/${encodeURIComponent(dev.id)}`;
      if (backupNow) setTimeout(() => document.getElementById("backup")?.click(), 300);
    },
  });
}

function pollJob(jobId, onDone) {
  const t = setInterval(async () => {
    try {
      const j = await api(`/api/jobs/${jobId}`);
      if (j.status === "running") {
        toast(`Backing up: ${j.done} of ${j.total} devices…`);
        return;
      }
      clearInterval(t);
      toast(j.message, j.status === "ok" ? "good" : "error");
      onDone && onDone(j);
    } catch (_) { clearInterval(t); }
  }, 1500);
}

/* ------------------------------------------------------------- inventory -- */
async function renderInventory(params) {
  const filters = { q: params.get("q") || "", site: params.get("site") || "",
                    platform: params.get("platform") || "", status: params.get("status") || "" };
  const all = await api("/api/devices");
  const sites = [...new Set(all.map((d) => d.site))].sort();
  const platforms = [...new Set(all.map((d) => d.platform))].sort();
  const opt = (vals, cur, label, fmt = (v) => v) =>
    `<option value="">${label}</option>` +
    vals.map((v) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(fmt(v))}</option>`).join("");
  $view.innerHTML = `
    ${demoBanner()}
    <div class="page-head">
      <div><h1>Inventory</h1>
        <p class="subtitle">${all.length} device${all.length === 1 ? "" : "s"} under management. Select a device for its config history, compliance and policy audit.</p></div>
      <div class="toolbar"><button class="btn" id="backup-all" ${all.length ? "" : "disabled"}>Back up all</button>
        <button class="btn primary" id="add-device">Add device</button></div>
    </div>
    <div class="toolbar">
      <input type="search" id="f-q" placeholder="Search hostname, IP, model, OS…" value="${esc(filters.q)}">
      <select id="f-site">${opt(sites, filters.site, "All sites")}</select>
      <select id="f-platform">${opt(platforms, filters.platform, "All platforms", platformLabel)}</select>
      <select id="f-status">${opt(["up", "unreachable", "error", "unknown"], filters.status, "Any status", (s) => STATUS_LABEL[s])}</select>
      <span class="muted" id="f-count"></span>
    </div>
    <div class="panel flush"><table>
      <thead><tr><th>Hostname</th><th>Mgmt IP</th><th>Platform / model</th><th>OS</th><th>Site</th>
        <th>Status</th><th>Last backup</th><th>Compliance</th><th>Policy</th></tr></thead>
      <tbody id="inv-body"></tbody>
    </table></div>`;
  const draw = () => {
    const q = filters.q.toLowerCase();
    const rows = all.filter((d) =>
      (!q || `${d.hostname} ${d.ip} ${d.model || ""} ${d.os || ""}`.toLowerCase().includes(q)) &&
      (!filters.site || d.site === filters.site) &&
      (!filters.platform || d.platform === filters.platform) &&
      (!filters.status || d.status === filters.status));
    document.getElementById("f-count").textContent = `${rows.length} shown`;
    document.getElementById("inv-body").innerHTML = rows.length ? rows.map((d) => `
      <tr class="clickable" data-id="${esc(d.id)}">
        <td>${deviceLink(d.id, d.hostname)}${d.added_via === "discovery" ? ` <span class="pill new">New</span>` : ""}</td>
        <td class="mono">${esc(d.ip)}</td>
        <td>${esc(d.vendor || "")} <span class="muted">${esc(d.model || platformLabel(d.platform))}</span></td>
        <td class="mono">${esc(d.os || "—")}</td>
        <td>${esc(d.site)}</td>
        <td>${statusPill(d.status, d.last_error || "")}</td>
        <td class="muted">${timeEl(d.last_backup)}</td>
        <td>${score(d.compliance_score)}${d.violations ? ` <span class="muted">· ${d.violations} open</span>` : ""}</td>
        <td>${d.is_firewall ? score(d.policy_score, "policy score") : `<span class="muted">—</span>`}</td>
      </tr>`).join("") : `<tr><td colspan="9" class="empty">${all.length ? "No devices match these filters." :
        `No devices yet. Use <b>Add device</b> or <a href="#/discovery">Discovery</a>.`}</td></tr>`;
  };
  const sync = () => {
    const p = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
    history.replaceState(null, "", `#/inventory${p.toString() ? "?" + p : ""}`);
    draw();
  };
  for (const k of Object.keys(filters)) {
    const el = document.getElementById(`f-${k}`);
    el.addEventListener("input", () => { filters[k] = el.value; sync(); });
  }
  document.getElementById("inv-body").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-id]");
    if (tr && !e.target.closest("a")) location.hash = `#/device/${encodeURIComponent(tr.dataset.id)}`;
  });
  document.getElementById("add-device").onclick = () => deviceDialog(null);
  document.getElementById("backup-all").onclick = async (e) => {
    e.currentTarget.disabled = true;
    try {
      const { job } = await api("/api/backups/run", { method: "POST" });
      toast("Backup of all devices started…");
      pollJob(job, () => location.hash.startsWith("#/inventory") && route());
    } catch (err) {
      toast(err.message, "error");
      e.currentTarget.disabled = false;
    }
  };
  draw();
}

/* ---------------------------------------------------------------- device -- */
async function renderDevice(id, params) {
  const [d, versions] = await Promise.all([
    api(`/api/devices/${encodeURIComponent(id)}`),
    api(`/api/devices/${encodeURIComponent(id)}/configs`),
  ]);
  const latest = versions.length ? versions[versions.length - 1].version : 0;
  const state = {
    tab: params.get("tab") || "configs",
    b: Number(params.get("b")) || latest,
    a: params.has("a") ? Number(params.get("a")) : Math.max(1, latest - 1),
    mode: params.get("mode") || (latest > 1 ? "diff" : "view"),
  };
  if (state.tab === "policy" && !d.is_firewall) state.tab = "configs";
  $view.innerHTML = `
    <div class="crumbs"><a href="#/inventory">Inventory</a> / ${esc(d.site)}</div>
    <div class="page-head">
      <div>
        <h1>${esc(d.hostname)} ${statusPill(d.status, d.last_error || "")}</h1>
        <div class="muted">${esc(d.vendor || "")} ${esc(d.model || "")} · ${esc(platformLabel(d.platform))} · ${esc(d.role)}</div>
        ${d.last_error ? `<div class="error-text" style="margin-top:6px">Last attempt ${timeEl(d.last_attempt)}: ${esc(d.last_error)}</div>` : ""}
      </div>
      <div class="toolbar">
        <button class="btn" id="edit">Edit</button>
        <button class="btn danger" id="delete">Delete</button>
        <button class="btn primary" id="backup">Back up now</button>
      </div>
    </div>
    <div class="meta">
      <div><span>Management IP</span><span class="mono">${esc(d.ip)}</span></div>
      <div><span>OS version</span><span class="mono">${esc(d.os || "—")}</span></div>
      <div><span>Site</span>${esc(d.site)}</div>
      <div><span>Serial</span><span class="mono">${esc(d.serial || "—")}</span></div>
      <div><span>Uptime</span>${esc(d.uptime || "—")}</div>
      <div><span>Credential</span>${d.credential_name ? esc(d.credential_name) : `<span class="error-text">none</span>`}</div>
      <div><span>Last backup</span>${timeEl(d.last_backup)}</div>
      <div><span>Compliance</span>${score(d.compliance_score)}</div>
      ${d.is_firewall ? `<div><span>Policy score</span>${score(d.policy_score, "policy score")}</div>` : ""}
    </div>
    <div class="tabs" role="tablist">
      <button data-tab="configs">Configuration history (${versions.length})</button>
      <button data-tab="compliance">Compliance${d.violations ? ` (${d.violations} open)` : ""}</button>
      ${d.is_firewall ? `<button data-tab="policy">Policy audit (${d.policy_findings} findings)</button>` : ""}
    </div>
    <div id="tab-body"></div>`;
  const syncUrl = () => {
    const p = new URLSearchParams({ tab: state.tab, a: state.a, b: state.b, mode: state.mode });
    history.replaceState(null, "", `#/device/${encodeURIComponent(id)}?${p}`);
  };
  const drawTab = () => {
    $view.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === state.tab));
    syncUrl();
    if (state.tab === "compliance") drawCompliance();
    else if (state.tab === "policy") drawPolicy();
    else drawConfigs();
  };
  const body = () => document.getElementById("tab-body");

  function drawCompliance() {
    if (!d.compliance.length) {
      body().innerHTML = `<div class="panel empty">No backup yet, so nothing to check. Click <b>Back up now</b>.</div>`;
      return;
    }
    body().innerHTML = `
      <div class="panel flush"><table>
        <thead><tr><th>Rule</th><th>Severity</th><th>Result</th><th>Evidence</th></tr></thead>
        <tbody>${d.compliance.map((r) => `
          <tr>
            <td><div>${esc(r.name)}</div><div class="muted mono">${esc(r.rule_id)} · ${esc(r.category)}</div></td>
            <td>${sev(r.severity)}</td>
            <td>${resultPill(r.status)}</td>
            <td>${r.status === "na" ? `<span class="muted">Not applicable to ${esc(platformLabel(d.platform))}</span>`
                : `<span class="mono">${esc(r.evidence)}</span>`}
              ${r.remediation ? `<details><summary>Suggested fix</summary><pre class="remed">${esc(r.remediation)}</pre></details>` : ""}
            </td>
          </tr>`).join("")}
        </tbody></table></div>`;
  }

  async function drawPolicy() {
    body().innerHTML = `<div class="panel empty">Analysing rulebase…</div>`;
    const p = await api(`/api/devices/${encodeURIComponent(id)}/policy`);
    const counts = Object.fromEntries(SEVS.map((s) => [s, p.findings.filter((f) => f.severity === s).length]));
    const objs = (detail) => Object.entries(detail).map(([n, v]) =>
      `<span title="${esc(v.join(", "))}">${esc(n)}</span>`).join("");
    const svcs = (detail) => Object.entries(detail).map(([n, v]) =>
      `<span title="${esc(v)}">${esc(n)}</span>`).join("");
    const table = (rules) => `<table class="rules">
        <thead><tr><th class="num">#</th><th>Rule</th><th>From → To</th><th>Source</th><th>Destination</th>
          <th>Service</th><th>Action</th><th>Log</th><th class="num">Hits</th><th>Findings</th></tr></thead>
        <tbody>${rules.map((r) => {
          const crit = r.findings.some((f) => f.severity === "critical" || f.severity === "high");
          return `<tr class="${r.findings.length ? "flag" : ""} ${crit ? "crit" : ""} ${r.enabled ? "" : "dim"}">
            <td class="num muted">${r.position}</td>
            <td><div>${esc(r.name)}${r.enabled ? "" : ` <span class="tag">disabled</span>`}${r.expires ? ` <span class="tag">expires ${esc(r.expires)}</span>` : ""}</div>
              ${r.comment ? `<div class="muted" style="font-size:12px">${esc(r.comment)}</div>` : ""}</td>
            <td class="mono">${esc(r.src_zones.join(", "))} → ${esc(r.dst_zones.join(", "))}</td>
            <td class="mono objs">${objs(r.src_detail)}</td>
            <td class="mono objs">${objs(r.dst_detail)}</td>
            <td class="mono objs">${svcs(r.svc_detail)}</td>
            <td><span class="pill ${r.action}">${r.action === "allow" ? "Allow" : "Deny"}</span></td>
            <td>${r.log ? "✓" : `<span class="muted">—</span>`}</td>
            <td class="num" title="${r.last_hit ? "Last hit " + esc(fullTime(r.last_hit)) : ""}">${fmtNum(r.hits)}</td>
            <td>${r.findings.map((f) => `<span class="tag" title="${esc(f.check_id)}">${sev(f.severity)} ${esc(f.name)}</span>`).join("")}</td>
          </tr>`; }).join("")}</tbody></table>`;
    body().innerHTML = `
      <div class="grid kpis">
        <div class="panel kpi"><div class="label">Policy score</div><div class="value">${p.score}<small>%</small></div>
          <div class="note">From config version v${p.version}</div></div>
        <div class="panel kpi"><div class="label">Rules analysed</div><div class="value">${p.rules.length}</div>
          <div class="note">${p.rules.filter((r) => !r.enabled).length} disabled · ${p.sections.length} section${p.sections.length === 1 ? "" : "s"}</div></div>
        <div class="panel kpi"><div class="label">Findings</div><div class="value">${p.findings.length}</div>
          <div class="note">${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low</div></div>
      </div>
      ${p.hits_known ? "" : `<div class="banner">Rule hit counters aren't available for this device, so the unused-rule check (FW-010) is skipped.</div>`}
      <div class="panel flush" style="margin-bottom:16px">${p.sections.map((s) => `
        ${p.sections.length > 1 ? `<div class="section-title">${esc(s)}</div>` : ""}
        ${table(p.rules.filter((r) => r.section === s))}`).join("")}
      </div>
      <div class="panel flush"><h2>Findings</h2><table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Detail</th></tr></thead>
        <tbody>${p.findings.length ? p.findings.map((f) => `<tr>
          <td>${sev(f.severity)}</td>
          <td>${f.rule_name ? `#${f.position} ${esc(f.rule_name)}` : `<span class="muted">${esc(f.section)} (policy)</span>`}</td>
          <td>${esc(f.name)}<div class="muted mono">${esc(f.check_id)}</div></td>
          <td>${esc(f.detail)}<details><summary>Recommendation</summary><pre class="remed">${esc(f.recommendation)}</pre></details></td>
        </tr>`).join("") : `<tr><td colspan="4" class="empty">No findings. This rulebase passes every check.</td></tr>`}</tbody></table></div>`;
  }

  function drawConfigs() {
    if (!versions.length) {
      body().innerHTML = `<div class="panel empty">No configuration stored yet. Click <b>Back up now</b> to pull the running config.</div>`;
      return;
    }
    const rows = [...versions].reverse();
    body().innerHTML = `
      <div class="history">
        <div class="panel flush">
          <table class="versions">
            <thead><tr><th title="Base version">A</th><th title="Compare version">B</th><th>Version</th></tr></thead>
            <tbody>${rows.map((v) => `
              <tr class="clickable ${v.version === state.b ? "selected" : ""}" data-v="${v.version}">
                <td><input type="radio" name="va" value="${v.version}" aria-label="Base v${v.version}" ${v.version === state.a ? "checked" : ""}></td>
                <td><input type="radio" name="vb" value="${v.version}" aria-label="Compare v${v.version}" ${v.version === state.b ? "checked" : ""}></td>
                <td>
                  <div><span class="vnum">v${v.version}</span>
                    <span class="muted"> · ${timeEl(v.timestamp)} · ${esc(v.user || v.source)}</span>
                    ${v.version > 1 ? `<span style="float:right"><span class="delta-add">+${v.added}</span> <span class="delta-del">−${v.removed}</span></span>` : ""}
                  </div>
                  <div class="sum">${esc(v.summary)}</div>
                </td>
              </tr>`).join("")}
            </tbody>
          </table>
        </div>
        <div class="panel flush">
          <div class="viewer-head">
            <div id="viewer-title"></div>
            <div class="seg">
              <button data-mode="diff">Diff</button>
              <button data-mode="view">Full config</button>
            </div>
          </div>
          <div id="viewer" class="code"></div>
        </div>
      </div>`;
    const b = body();
    b.querySelectorAll("input[name=va]").forEach((r) =>
      r.addEventListener("change", () => { state.a = Number(r.value); state.mode = "diff"; drawConfigs(); syncUrl(); }));
    b.querySelectorAll("input[name=vb]").forEach((r) =>
      r.addEventListener("change", () => { state.b = Number(r.value); drawConfigs(); syncUrl(); }));
    b.querySelector(".versions tbody").addEventListener("click", (e) => {
      if (e.target.closest("input")) return;
      const tr = e.target.closest("tr[data-v]");
      if (!tr) return;
      state.b = Number(tr.dataset.v);
      if (state.mode === "diff" && state.a >= state.b) state.a = Math.max(1, state.b - 1);
      drawConfigs(); syncUrl();
    });
    b.querySelectorAll(".seg button").forEach((btn) => {
      btn.classList.toggle("on", btn.dataset.mode === state.mode);
      btn.addEventListener("click", () => { state.mode = btn.dataset.mode; drawConfigs(); syncUrl(); });
    });
    loadViewer();
  }

  async function loadViewer() {
    const title = document.getElementById("viewer-title");
    const viewer = document.getElementById("viewer");
    if (state.mode === "view") {
      viewer.className = "code plain";
      title.innerHTML = `<b>v${state.b}</b> <span class="muted">running config</span>`;
      const text = await api(`/api/devices/${encodeURIComponent(id)}/configs/${state.b}`);
      viewer.innerHTML = text.replace(/\n$/, "").split("\n").map((l, i) =>
        `<div class="ln"><span class="n">${i + 1}</span><span>${esc(l)}</span></div>`).join("");
      return;
    }
    viewer.className = "code";
    title.innerHTML = `Comparing <b>v${state.a}</b> → <b>v${state.b}</b>`;
    if (state.a === state.b) {
      viewer.innerHTML = `<div class="empty">Pick two different versions to compare.</div>`;
      return;
    }
    const diff = await api(`/api/devices/${encodeURIComponent(id)}/diff?a=${state.a}&b=${state.b}`);
    const adds = diff.lines.filter((l) => l.type === "add").length;
    const dels = diff.lines.filter((l) => l.type === "del").length;
    title.innerHTML += ` <span class="delta-add">+${adds}</span> <span class="delta-del">−${dels}</span>`;
    viewer.innerHTML = diff.lines.length ? diff.lines.map((l) => {
      if (l.type === "hunk") return `<div class="hunk">${esc(l.text)}</div>`;
      const sign = { add: "+", del: "−", ctx: " " }[l.type];
      return `<div class="ln ${l.type}"><span class="n">${l.old ?? ""}</span><span class="n">${l.new ?? ""}</span><span class="sign">${sign}</span><span>${esc(l.text)}</span></div>`;
    }).join("") : `<div class="empty">No differences between these versions.</div>`;
  }

  $view.querySelectorAll(".tabs button").forEach((b) =>
    b.addEventListener("click", () => { state.tab = b.dataset.tab; drawTab(); }));
  document.getElementById("edit").onclick = () => deviceDialog(d);
  document.getElementById("delete").onclick = () => confirmDialog(`Delete ${d.hostname}?`,
    `This removes the device and all ${versions.length} stored config versions. It does not touch the device itself.`,
    async () => {
      await api(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast(`${d.hostname} deleted.`, "good");
      location.hash = "#/inventory";
    });
  document.getElementById("backup").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "Connecting via SSH…";
    try {
      const res = await api(`/api/devices/${encodeURIComponent(id)}/backup`, { method: "POST" });
      toast(res.message, "good");
      const p = new URLSearchParams({ tab: state.tab === "policy" ? "policy" : "configs" });
      if (res.changed && res.version > 1) { p.set("a", res.version - 1); p.set("b", res.version); p.set("mode", "diff"); }
      const target = `#/device/${encodeURIComponent(id)}?${p}`;
      if (location.hash === target) route();
      else location.hash = target;
    } catch (err) {
      toast(err.message, "error");
      if (err.status !== 401) route();
    }
  });
  drawTab();
}

/* ------------------------------------------------------------ compliance -- */
async function renderCompliance(params) {
  const data = await api("/api/compliance");
  let sevFilter = params.get("sev") || "";
  $view.innerHTML = `
    <h1>Compliance</h1>
    <p class="subtitle">${data.rules.length} policy rules evaluated against each device's latest backed-up config.</p>
    <div class="panel flush" style="margin-bottom:16px">
      <h2>Policy rules</h2>
      <table>
        <thead><tr><th>Rule</th><th>Severity</th><th>Applies to</th><th>Devices passing</th><th class="num">Failing</th></tr></thead>
        <tbody>${data.rules.map((r) => {
          const applicable = r.pass + r.fail;
          const pct = applicable ? Math.round((r.pass / applicable) * 100) : null;
          return `<tr>
            <td><div>${esc(r.name)}</div><div class="muted">${esc(r.id)} · ${esc(r.description)}</div></td>
            <td>${sev(r.severity)}</td>
            <td class="muted" style="max-width:260px">${r.families.map(platformLabel).map(esc).join(", ")}</td>
            <td>${score(pct)} <span class="muted">${r.pass}/${applicable}</span></td>
            <td class="num">${r.fail ? `<b>${r.fail}</b>` : `<span class="muted">0</span>`}</td>
          </tr>`; }).join("")}
        </tbody>
      </table>
    </div>
    <div class="toolbar">
      <b style="margin-right:6px">Open violations</b>
      ${["", ...SEVS].map((s) => `<button class="chip" data-sev="${s}">${s ? SEV_LABEL[s] : "All"}</button>`).join("")}
    </div>
    <div class="panel flush"><table>
      <thead><tr><th>Severity</th><th>Device</th><th>Rule</th><th>Evidence</th></tr></thead>
      <tbody id="viol-body"></tbody>
    </table></div>`;
  const draw = () => {
    $view.querySelectorAll(".chip").forEach((c) => c.classList.toggle("on", c.dataset.sev === sevFilter));
    const rows = data.violations.filter((v) => !sevFilter || v.severity === sevFilter);
    document.getElementById("viol-body").innerHTML = rows.length ? rows.map((v) => `
      <tr>
        <td>${sev(v.severity)}</td>
        <td>${deviceLink(v.device, v.hostname, "?tab=compliance")}<div class="muted">${esc(v.site)} · ${esc(v.vendor)}</div></td>
        <td>${esc(v.name)}<div class="muted mono">${esc(v.rule_id)}</div></td>
        <td><span class="mono">${esc(v.evidence)}</span>
          ${v.remediation ? `<details><summary>Suggested fix</summary><pre class="remed">${esc(v.remediation)}</pre></details>` : ""}</td>
      </tr>`).join("") : `<tr><td colspan="4" class="empty">No open violations at this severity.</td></tr>`;
  };
  $view.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
    sevFilter = c.dataset.sev;
    history.replaceState(null, "", `#/compliance${sevFilter ? "?sev=" + sevFilter : ""}`);
    draw();
  }));
  draw();
}

/* -------------------------------------------------------- firewall audit -- */
async function renderFirewall(params) {
  const data = await api("/api/firewall");
  const f = { sev: params.get("sev") || "", fw: params.get("fw") || "", check: params.get("check") || "" };
  const total = data.findings.length;
  $view.innerHTML = `
    <div class="page-head">
      <div><h1>Firewall policy audit</h1>
        <p class="subtitle">Security rulebases parsed from each firewall's latest backup and checked against ${data.checks.length} audit checks.</p></div>
      <div class="toolbar"><a class="btn" href="/api/firewall/findings.csv" download>Export CSV</a></div>
    </div>
    ${data.firewalls.length ? "" : `<div class="panel empty">No firewalls with a backed-up policy yet. Add a Palo Alto, FortiGate, Cisco ASA or Juniper SRX device and back it up.</div>`}
    <div class="grid kpis">
      <div class="panel kpi"><div class="label">Firewalls audited</div><div class="value">${data.firewalls.length}</div></div>
      <div class="panel kpi"><div class="label">Rules analysed</div><div class="value">${fmtNum(data.rules_total)}</div></div>
      <div class="panel kpi"><div class="label">Findings</div><div class="value">${total}</div>
        <div class="note">${data.by_severity.critical} critical · ${data.by_severity.high} high</div></div>
      <div class="panel kpi"><div class="label">Average policy score</div>
        <div class="value">${data.avg_score ?? "—"}${data.avg_score != null ? "<small>%</small>" : ""}</div></div>
    </div>
    <div class="panel flush" style="margin-bottom:16px"><h2>Firewalls</h2><table>
      <thead><tr><th>Firewall</th><th>Platform</th><th>Site</th><th class="num">Rules</th><th>Findings</th><th>Policy score</th><th>Last backup</th></tr></thead>
      <tbody>${data.firewalls.map((x) => `
        <tr class="clickable" data-href="#/device/${encodeURIComponent(x.id)}?tab=policy">
          <td>${deviceLink(x.id, x.hostname, "?tab=policy")}</td>
          <td>${esc(x.vendor)} <span class="muted">${esc(x.model || "")}</span></td>
          <td>${esc(x.site)}</td>
          <td class="num">${x.enabled_rules}<span class="muted">/${x.rules}</span></td>
          <td>${SEVS.filter((s) => x.by_severity[s]).map((s) => `<span class="tag">${sev(s)} ${x.by_severity[s]}</span>`).join("") || `<span class="muted">none</span>`}</td>
          <td>${score(x.score, "policy score")}</td>
          <td class="muted">${timeEl(x.last_backup)}</td>
        </tr>`).join("")}</tbody></table></div>
    <div class="panel flush" style="margin-bottom:16px"><h2>Audit checks</h2><table>
      <thead><tr><th>Check</th><th>Severity</th><th>What it finds</th><th class="num">Findings</th></tr></thead>
      <tbody>${data.checks.map((c) => `
        <tr class="clickable" data-check="${c.id}">
          <td>${esc(c.name)}<div class="muted mono">${c.id}</div></td>
          <td>${sev(c.severity)}</td>
          <td class="muted">${esc(c.description)}</td>
          <td class="num">${c.count ? `<b>${c.count}</b>` : `<span class="muted">0</span>`}</td>
        </tr>`).join("")}</tbody></table>
      <div class="muted" style="font-size:12.5px;padding:10px 14px;border-top:1px solid var(--border)">
        Internet-facing zones/interfaces: <span class="mono">${esc(data.internet_zones.join(", "))}</span> · <a href="#/settings">change</a>.
        Expiry dates are read from rule descriptions, e.g. <span class="mono">expires 2026-12-31</span>.</div></div>
    <div class="toolbar">
      <b style="margin-right:6px">Findings</b>
      ${["", ...SEVS].map((s) => `<button class="chip" data-sev="${s}">${s ? SEV_LABEL[s] : "All"}</button>`).join("")}
      <select id="f-fw"><option value="">All firewalls</option>${data.firewalls.map((x) =>
        `<option value="${esc(x.id)}">${esc(x.hostname)}</option>`).join("")}</select>
      <select id="f-check"><option value="">All checks</option>${data.checks.map((c) =>
        `<option value="${c.id}">${c.id} ${esc(c.name)}</option>`).join("")}</select>
      <span class="muted" id="f-count"></span>
    </div>
    <div class="panel flush"><table>
      <thead><tr><th>Severity</th><th>Firewall</th><th>Rule</th><th>Finding</th><th>Detail</th></tr></thead>
      <tbody id="find-body"></tbody></table></div>`;
  const draw = () => {
    $view.querySelectorAll(".chip").forEach((c) => c.classList.toggle("on", c.dataset.sev === f.sev));
    document.getElementById("f-fw").value = f.fw;
    document.getElementById("f-check").value = f.check;
    const rows = data.findings.filter((x) => (!f.sev || x.severity === f.sev) && (!f.fw || x.device === f.fw) &&
                                             (!f.check || x.check_id === f.check));
    document.getElementById("f-count").textContent = `${rows.length} shown`;
    document.getElementById("find-body").innerHTML = rows.length ? rows.map((x) => `<tr>
        <td>${sev(x.severity)}</td>
        <td>${deviceLink(x.device, x.hostname, "?tab=policy")}<div class="muted">${esc(x.vendor)} · ${esc(x.site)}</div></td>
        <td>${x.rule_name ? `#${x.position} ${esc(x.rule_name)}` : `<span class="muted">${esc(x.section)} (policy)</span>`}</td>
        <td>${esc(x.name)}<div class="muted mono">${esc(x.check_id)}</div></td>
        <td>${esc(x.detail)}<details><summary>Recommendation</summary><pre class="remed">${esc(x.recommendation)}</pre></details></td>
      </tr>`).join("") : `<tr><td colspan="5" class="empty">No findings match these filters.</td></tr>`;
    const p = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
    history.replaceState(null, "", `#/firewall${p.toString() ? "?" + p : ""}`);
  };
  $view.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { f.sev = c.dataset.sev; draw(); }));
  document.getElementById("f-fw").addEventListener("input", (e) => { f.fw = e.target.value; draw(); });
  document.getElementById("f-check").addEventListener("input", (e) => { f.check = e.target.value; draw(); });
  $view.querySelectorAll("tr[data-check]").forEach((tr) => tr.addEventListener("click", () => {
    f.check = tr.dataset.check; f.sev = ""; draw();
    document.getElementById("find-body").scrollIntoView({ behavior: "smooth", block: "start" });
  }));
  $view.querySelectorAll("tr[data-href]").forEach((tr) => tr.addEventListener("click", (e) => {
    if (!e.target.closest("a")) location.hash = tr.dataset.href;
  }));
  draw();
}

/* ------------------------------------------------------------- discovery -- */
async function renderDiscovery() {
  const creds = await api("/api/credentials");
  const snmpCount = creds.filter((c) => c.has_snmp).length;
  const presets = META.demo ? ["10.10.0.0/24", "10.20.0.0/24", "10.30.0.0/24", "10.40.0.0/24"] : [];
  $view.innerHTML = `
    ${demoBanner()}
    <h1>Discovery</h1>
    <p class="subtitle">Sweep a range with ping and TCP probes, identify devices over SNMP and SSH, and add the ones you want to manage.</p>
    <div class="panel" style="margin-bottom:16px">
      <form class="toolbar" id="scan-form" style="margin-bottom:6px">
        <input type="text" id="cidr" value="${esc(presets[0] || "")}" placeholder="10.0.0.0/24" aria-label="Range in CIDR notation" style="width:200px" class="mono" required>
        <button class="btn primary" id="scan-btn">Start scan</button>
        ${presets.length ? `<span class="muted">Try:</span>${presets.map((p) => `<button type="button" class="chip" data-p="${p}">${p}</button>`).join("")}` : ""}
      </form>
      <div class="muted" style="font-size:12.5px">SNMP v2c communities from ${snmpCount} credential profile${snmpCount === 1 ? "" : "s"}
        ${snmpCount ? "" : `(<a href="#/settings">add one</a> to identify vendors)`} · max /20 per scan
        ${META.demo ? " · demo ranges 10.10–10.40.x.x are simulated" : ""}</div>
    </div>
    <div id="scan-out"></div>`;
  const form = document.getElementById("scan-form");
  form.querySelectorAll(".chip").forEach((c) =>
    c.addEventListener("click", () => { document.getElementById("cidr").value = c.dataset.p; }));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const cidr = document.getElementById("cidr").value.trim();
    const btn = document.getElementById("scan-btn");
    const out = document.getElementById("scan-out");
    btn.disabled = true;
    const t0 = Date.now();
    out.innerHTML = `<div class="panel"><div class="scan-log" id="log">Sweeping ${esc(cidr)}…</div>
      <div class="progress"><i id="bar" style="width:100%;opacity:.35"></i></div></div>`;
    const timer = setInterval(() => {
      const el = document.getElementById("log");
      if (el) el.textContent = `Sweeping ${cidr}: ping, TCP 22/443/23, SNMP, SSH banner… ${Math.round((Date.now() - t0) / 1000)}s`;
    }, 500);
    try {
      const res = await api("/api/discovery/scan", { method: "POST", body: { cidr } });
      drawResults(res);
    } catch (err) {
      out.innerHTML = `<div class="panel empty">${esc(err.message)}</div>`;
    } finally {
      clearInterval(timer);
      btn.disabled = false;
    }
  });

  function drawResults(res) {
    const out = document.getElementById("scan-out");
    const label = { known: "Managed", new: "New", "ping-only": "No ID" };
    out.innerHTML = `
      <div class="grid kpis">
        <div class="panel kpi"><div class="label">Addresses scanned</div><div class="value">${res.scanned}</div><div class="note mono">${esc(res.cidr)}${res.simulated ? " · simulated" : ""}</div></div>
        <div class="panel kpi"><div class="label">Already managed</div><div class="value">${res.counts.known}</div></div>
        <div class="panel kpi"><div class="label">New devices</div><div class="value">${res.counts.new}</div><div class="note">Answered SNMP or SSH, not in inventory</div></div>
        <div class="panel kpi"><div class="label">Reachable, unidentified</div><div class="value">${res.counts["ping-only"]}</div><div class="note">No SNMP or SSH answer</div></div>
      </div>
      <div class="panel flush"><table>
        <thead><tr><th>IP</th><th>State</th><th>Name</th><th>Vendor / model</th><th>OS / description</th><th></th></tr></thead>
        <tbody>${res.results.length ? res.results.map((r, i) => `
          <tr>
            <td class="mono">${esc(r.ip)}</td>
            <td><span class="pill ${r.state}">${label[r.state]}</span></td>
            <td>${r.state === "known" ? deviceLink(r.device, r.hostname) : esc(r.hostname || "—")}</td>
            <td>${r.vendor ? `${esc(r.vendor)} <span class="muted">${esc(r.model || "")}</span>` : `<span class="muted">Unknown</span>`}</td>
            <td class="mono" style="max-width:340px">${esc(r.os || r.sysdescr || r.ssh_banner || "—")}</td>
            <td>${r.state !== "known" ? `<button class="btn small" data-i="${i}">Add…</button>` : ""}</td>
          </tr>`).join("") : `<tr><td colspan="6" class="empty">Nothing responded in this range.</td></tr>`}
        </tbody></table></div>`;
    out.querySelectorAll("[data-i]").forEach((b) => b.addEventListener("click", () => addDialog(res.results[b.dataset.i], b)));
  }

  function addDialog(r, button) {
    formDialog({
      title: `Add ${r.ip} to inventory`, submit: "Add and back up",
      body: `
        <label>Hostname<input type="text" name="hostname" value="${esc(r.hostname || r.ip)}" required></label>
        <label>Platform<select name="platform">${META.platforms.map((p) =>
          `<option value="${p.id}" ${p.id === r.platform ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</select></label>
        <label>Role<select name="role">${META.roles.map((x) => `<option ${x === (r.role || "other") ? "selected" : ""}>${x}</option>`).join("")}</select></label>
        <label>Site<input type="text" name="site" value="${esc(r.site || "")}" list="site-list2">
          <datalist id="site-list2">${META.sites.map((s) => `<option value="${esc(s)}">`).join("")}</datalist></label>
        <label class="full">Credential profile<select name="credential_id"><option value="">— none —</option>${creds.map((c) =>
          `<option value="${c.id}">${esc(c.name)} (${esc(c.username)})</option>`).join("")}</select></label>
        ${r.platform ? "" : `<div class="hint">The platform couldn't be identified; pick it so the right commands are used.</div>`}`,
      onSubmit: async (data) => {
        const res = await api("/api/discovery/add", { method: "POST", body: { ...data, ip: r.ip } });
        const tr = button.closest("tr");
        tr.children[1].innerHTML = `<span class="pill known">Managed</span>`;
        tr.children[2].innerHTML = deviceLink(res.device.id, res.device.hostname);
        button.replaceWith(Object.assign(document.createElement("span"), { className: "muted",
          textContent: res.backup.ok ? `Added · ${res.device.compliance_score ?? "—"}% compliant` : "Added · backup failed" }));
        toast(res.backup.ok ? `${res.device.hostname} added and backed up.` : `${res.device.hostname} added, but ${res.backup.message}`,
              res.backup.ok ? "good" : "error");
        META = await api("/api/meta");
      },
    });
  }
}

/* -------------------------------------------------------------- activity -- */
async function renderActivity() {
  const draw = async () => {
    const jobs = await api("/api/jobs?limit=200");
    const KIND = { "backup": "Backup", "backup-all": "Backup all", "discovery": "Discovery scan",
                   "add-device": "Device added", "delete-device": "Device deleted" };
    $view.innerHTML = `
      <h1>Activity</h1>
      <p class="subtitle">Backups, scans and inventory changes, newest first. Scheduled backups show no user.</p>
      <div class="panel flush"><table>
        <thead><tr><th>Started</th><th>Activity</th><th>Target</th><th>Status</th><th>User</th><th>Result</th></tr></thead>
        <tbody>${jobs.length ? jobs.map((j) => `<tr>
          <td class="muted">${timeEl(j.started)}</td>
          <td>${esc(KIND[j.kind] || j.kind)}</td>
          <td>${j.kind === "backup" ? deviceLink(j.target) : esc(j.target || "")}</td>
          <td><span class="pill ${esc(j.status)}">${esc(j.status === "running" ? `running ${j.done}/${j.total}` : j.status)}</span></td>
          <td class="muted">${esc(j.user || "scheduler")}</td>
          <td style="max-width:520px">${esc(j.message || "")}</td>
        </tr>`).join("") : `<tr><td colspan="6" class="empty">No activity yet.</td></tr>`}</tbody></table></div>`;
    return jobs.some((j) => j.status === "running");
  };
  if (await draw()) pollTimer = setInterval(async () => { if (!(await draw())) clearInterval(pollTimer); }, 2500);
}

/* -------------------------------------------------------------- settings -- */
async function renderSettings() {
  const [cfg, creds, users, me] = await Promise.all([
    api("/api/settings"), api("/api/credentials"), api("/api/users"), api("/api/me")]);
  $view.innerHTML = `
    <h1>Settings</h1>
    <p class="subtitle">Device credentials, backup schedule, audit options and user accounts.</p>

    <div class="panel flush" style="margin-bottom:16px">
      <div class="viewer-head"><h2 style="margin:0">Credential profiles</h2><button class="btn small primary" id="add-cred">Add profile</button></div>
      <table><thead><tr><th>Name</th><th>Username</th><th>Secrets stored</th><th class="num">SSH port</th><th class="num">Devices</th><th></th></tr></thead>
      <tbody>${creds.length ? creds.map((c) => `<tr>
        <td>${esc(c.name)}</td><td class="mono">${esc(c.username)}</td>
        <td class="muted">${[c.has_password && "password", c.has_enable && "enable", c.has_snmp && "SNMP community"].filter(Boolean).join(", ") || "none"}</td>
        <td class="num">${c.port}</td><td class="num">${c.devices}</td>
        <td style="text-align:right"><button class="btn small" data-edit="${c.id}">Edit</button>
          <button class="btn small danger" data-del="${c.id}">Delete</button></td></tr>`).join("")
        : `<tr><td colspan="6" class="empty">No credential profiles. Add one so NetSentinel can log in to devices over SSH.</td></tr>`}</tbody></table>
      <div class="muted" style="font-size:12.5px;padding:10px 14px;border-top:1px solid var(--border)">
        Secrets are encrypted at rest with the key in <span class="mono">data/secret.key</span> and are never shown again.
        Use a read-only account: NetSentinel only runs show commands.</div>
    </div>

    <div class="grid cols-2">
      <div class="panel"><h2>Scheduled backups</h2>
        <form class="form" id="sched-form">
          <label class="check full"><input type="checkbox" name="backup_enabled" ${cfg.backup_enabled ? "checked" : ""}> Back up all devices daily</label>
          <label>Time (server local time)<input type="time" name="backup_time" value="${esc(cfg.backup_time)}" required></label>
          <label>Last scheduled run<input type="text" value="${esc(cfg.last_scheduled_run || "never")}" disabled></label>
          <div class="form-actions full" style="margin-top:4px"><button class="btn primary">Save schedule</button></div>
        </form></div>
      <div class="panel"><h2>Firewall audit</h2>
        <form class="form" id="audit-form">
          <label class="full">Internet-facing zones / interfaces (comma separated)
            <input type="text" name="internet_zones" value="${esc(cfg.internet_zones)}" required></label>
          <div class="hint">Used by FW-002 to spot risky services open to the internet. Match your zone names (PAN-OS, SRX), interfaces (FortiGate) or nameifs (ASA).</div>
          <div class="form-actions full" style="margin-top:4px"><button class="btn primary">Save</button></div>
        </form></div>
    </div>

    <div class="panel flush">
      <div class="viewer-head"><h2 style="margin:0">Users</h2>
        <div><button class="btn small" id="chg-pw">Change my password</button> <button class="btn small primary" id="add-user">Add user</button></div></div>
      <table><thead><tr><th>Username</th><th>Created</th><th></th></tr></thead>
      <tbody>${users.map((u) => `<tr><td>${esc(u.username)}${u.id === me.id ? ` <span class="muted">(you)</span>` : ""}</td>
        <td class="muted">${timeEl(u.created)}</td>
        <td style="text-align:right">${u.id === me.id ? "" : `<button class="btn small danger" data-deluser="${u.id}" data-name="${esc(u.username)}">Delete</button>`}</td></tr>`).join("")}
      </tbody></table></div>`;

  const credDialog = (c) => formDialog({
    title: c ? `Edit ${c.name}` : "Add credential profile",
    body: `
      <label>Profile name<input type="text" name="name" value="${esc(c?.name || "")}" required maxlength="60"></label>
      <label>SSH username<input type="text" name="username" value="${esc(c?.username || "")}" autocomplete="off"></label>
      <label>SSH password<input type="password" name="password" autocomplete="new-password" placeholder="${c?.has_password ? "unchanged" : ""}"></label>
      <label>Enable secret <span class="muted">(Cisco, optional)</span><input type="password" name="enable" autocomplete="new-password" placeholder="${c?.has_enable ? "unchanged" : ""}"></label>
      <label>SNMP v2c community <span class="muted">(discovery)</span><input type="password" name="snmp" autocomplete="off" placeholder="${c?.has_snmp ? "unchanged" : ""}"></label>
      <label>SSH port<input type="number" name="port" min="1" max="65535" value="${c?.port || 22}"></label>
      ${c ? `<label class="check"><input type="checkbox" name="clear_enable"> Remove enable secret</label>
             <label class="check"><input type="checkbox" name="clear_snmp"> Remove SNMP community</label>` : ""}
      <div class="hint">Leave a secret blank to keep the stored value.</div>`,
    onSubmit: async (data) => {
      await api(c ? `/api/credentials/${c.id}` : "/api/credentials", { method: c ? "PUT" : "POST", body: data });
      toast("Credential profile saved.", "good");
      renderSettings();
    },
  });
  document.getElementById("add-cred").onclick = () => credDialog(null);
  $view.querySelectorAll("[data-edit]").forEach((b) =>
    b.onclick = () => credDialog(creds.find((c) => c.id === Number(b.dataset.edit))));
  $view.querySelectorAll("[data-del]").forEach((b) => b.onclick = () => {
    const c = creds.find((x) => x.id === Number(b.dataset.del));
    confirmDialog(`Delete ${c.name}?`, `${c.devices} device(s) use this profile and will have no credential until you assign another.`,
      async () => { await api(`/api/credentials/${c.id}`, { method: "DELETE" }); renderSettings(); });
  });
  document.getElementById("sched-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    try {
      await api("/api/settings", { method: "PUT", body: { backup_enabled: f.backup_enabled.checked, backup_time: f.backup_time.value } });
      toast("Schedule saved.", "good");
    } catch (err) { toast(err.message, "error"); }
  };
  document.getElementById("audit-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/api/settings", { method: "PUT", body: { internet_zones: e.currentTarget.internet_zones.value } });
      toast("Audit settings saved. Findings are recalculated.", "good");
    } catch (err) { toast(err.message, "error"); }
  };
  document.getElementById("add-user").onclick = () => formDialog({
    title: "Add user", submit: "Add user",
    body: `<label>Username<input type="text" name="username" required autocomplete="off"></label>
           <label>Password<input type="password" name="password" required minlength="10" autocomplete="new-password"></label>
           <div class="hint">At least 10 characters. All users have full access.</div>`,
    onSubmit: async (data) => { await api("/api/users", { method: "POST", body: data }); toast("User added.", "good"); renderSettings(); },
  });
  document.getElementById("chg-pw").onclick = () => formDialog({
    title: "Change my password", submit: "Change password",
    body: `<label class="full">Current password<input type="password" name="current" required autocomplete="current-password"></label>
           <label class="full">New password<input type="password" name="new" required minlength="10" autocomplete="new-password"></label>`,
    onSubmit: async (data) => {
      await api("/api/me/password", { method: "POST", body: data });
      toast("Password changed. Please sign in again.", "good");
      showLogin();
    },
  });
  $view.querySelectorAll("[data-deluser]").forEach((b) => b.onclick = () =>
    confirmDialog(`Delete user ${b.dataset.name}?`, "They will be signed out and can no longer sign in.",
      async () => { await api(`/api/users/${b.dataset.deluser}`, { method: "DELETE" }); renderSettings(); }));
}

/* ------------------------------------------------------------------ start -- */
boot().catch((err) => { if (err.status !== 401) $view.innerHTML = `<div class="panel empty">${esc(err.message)}</div>`; });
