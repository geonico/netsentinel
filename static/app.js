"use strict";

/* ------------------------------------------------------------ helpers -- */
const $view = document.getElementById("view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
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

let toastTimer;
function toast(msg, kind = "") {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = `show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = ""), 3800);
}

const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const sev = (s) => `<span class="sev ${s}">${SEV_LABEL[s]}</span>`;
const statusPill = (s) => `<span class="pill ${s}">${s === "up" ? "Up" : "Unreachable"}</span>`;
const resultPill = (s) => `<span class="pill ${s}">${{ pass: "Pass", fail: "Fail", na: "N/A" }[s]}</span>`;
const score = (n) =>
  `<span class="score ${n === 100 ? "full" : ""}" title="${n}% of applicable rules pass">
     <span class="meter"><i style="width:${n}%"></i></span>${n}%</span>`;
const deviceLink = (id) => `<a href="#/device/${encodeURIComponent(id)}">${esc(id)}</a>`;

/* ------------------------------------------------------------- router -- */
const routes = [
  [/^\/?$/, "dashboard", renderDashboard],
  [/^\/inventory$/, "inventory", renderInventory],
  [/^\/device\/([^/?]+)$/, "inventory", renderDevice],
  [/^\/compliance$/, "compliance", renderCompliance],
  [/^\/discovery$/, "discovery", renderDiscovery],
];

async function route() {
  const [path, query] = location.hash.slice(1).split("?");
  const params = new URLSearchParams(query || "");
  for (const [rx, nav, fn] of routes) {
    const m = (path || "/").match(rx);
    if (!m) continue;
    document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === nav));
    $view.innerHTML = `<div class="muted">Loading…</div>`;
    try {
      await fn(...m.slice(1).map(decodeURIComponent), params);
    } catch (e) {
      $view.innerHTML = `<div class="panel empty">Could not load this page: ${esc(e.message)}</div>`;
    }
    $view.focus({ preventScroll: true });
    return;
  }
  location.hash = "#/";
}
window.addEventListener("hashchange", route);
route();

/* ---------------------------------------------------------- dashboard -- */
async function renderDashboard() {
  const s = await api("/api/summary");
  const sevTotal = Object.values(s.violations_by_severity).reduce((a, b) => a + b, 0);
  const sevMax = Math.max(1, ...Object.values(s.violations_by_severity));

  $view.innerHTML = `
    <h1>Network overview</h1>
    <p class="subtitle">Configuration backups, change tracking and policy compliance across ${s.sites.length} sites.</p>

    <div class="grid kpis">
      <div class="panel kpi"><div class="label">Managed devices</div>
        <div class="value">${s.devices}</div>
        <div class="note">${s.up} up · ${s.unreachable} unreachable</div></div>
      <div class="panel kpi"><div class="label">Fully compliant</div>
        <div class="value">${s.compliant_devices}<small> / ${s.devices}</small></div>
        <div class="note">Average score ${s.avg_score}%</div></div>
      <div class="panel kpi"><div class="label">Open violations</div>
        <div class="value">${sevTotal}</div>
        <div class="note">${s.violations_by_severity.critical} critical · ${s.violations_by_severity.high} high</div></div>
      <div class="panel kpi"><div class="label">Config changes</div>
        <div class="value">${s.changes_7d}</div>
        <div class="note">Last 7 days</div></div>
    </div>

    <div class="grid cols-2">
      <div class="panel">
        <h2>Open violations by severity</h2>
        <div class="bars">
          ${Object.entries(s.violations_by_severity).map(([k, n]) => `
            <a class="bar-row" href="#/compliance?sev=${k}" title="${n} ${SEV_LABEL[k].toLowerCase()} violation(s) — view">
              ${sev(k)}
              <div class="bar-track"><div class="bar-fill ${k}" style="width:${(n / sevMax) * 100}%"></div></div>
              <div class="num"><b>${n}</b></div>
            </a>`).join("")}
        </div>
      </div>
      <div class="panel">
        <h2>Fully compliant devices by site</h2>
        <div class="bars">
          ${s.sites.map((x) => `
            <a class="bar-row" href="#/inventory?site=${encodeURIComponent(x.site)}"
               title="${esc(x.site)}: ${x.compliant} of ${x.devices} devices pass every rule">
              <span>${esc(x.site)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(x.compliant / x.devices) * 100}%"></div></div>
              <div class="num"><b>${x.compliant}</b>/${x.devices}</div>
            </a>`).join("")}
        </div>
      </div>
    </div>

    <div class="panel flush">
      <h2>Recent configuration changes</h2>
      <table>
        <thead><tr><th>When</th><th>Device</th><th>Change</th><th>By</th><th class="num">Lines</th><th></th></tr></thead>
        <tbody>
          ${s.recent_changes.map((c) => `
            <tr>
              <td class="muted">${timeEl(c.timestamp)}</td>
              <td>${deviceLink(c.device)}</td>
              <td>${esc(c.summary)}</td>
              <td class="muted">${esc(c.user || "—")}</td>
              <td class="num"><span class="delta-add">+${c.added}</span> <span class="delta-del">−${c.removed}</span></td>
              <td><a href="#/device/${encodeURIComponent(c.device)}?a=${c.version - 1}&b=${c.version}">View diff</a></td>
            </tr>`).join("")}
        </tbody>
      </table>
    </div>`;
}

/* ---------------------------------------------------------- inventory -- */
async function renderInventory(params) {
  const filters = { q: params.get("q") || "", site: params.get("site") || "",
                    vendor: params.get("vendor") || "", status: params.get("status") || "" };
  const all = await api("/api/devices");
  const sites = [...new Set(all.map((d) => d.site))].sort();
  const vendors = [...new Set(all.map((d) => d.vendor))].sort();
  const opt = (vals, cur, label) =>
    `<option value="">${label}</option>` +
    vals.map((v) => `<option ${v === cur ? "selected" : ""}>${esc(v)}</option>`).join("");

  $view.innerHTML = `
    <h1>Inventory</h1>
    <p class="subtitle">${all.length} devices under management. Select a device for its config history and compliance detail.</p>
    <div class="toolbar">
      <input type="search" id="f-q" placeholder="Search hostname, IP, model, OS…" value="${esc(filters.q)}">
      <select id="f-site">${opt(sites, filters.site, "All sites")}</select>
      <select id="f-vendor">${opt(vendors, filters.vendor, "All vendors")}</select>
      <select id="f-status">${opt(["up", "unreachable"], filters.status, "Any status")}</select>
      <span class="muted" id="f-count"></span>
    </div>
    <div class="panel flush"><table>
      <thead><tr><th>Hostname</th><th>Mgmt IP</th><th>Vendor / model</th><th>OS</th><th>Site</th>
        <th>Status</th><th>Last backup</th><th>Compliance</th></tr></thead>
      <tbody id="inv-body"></tbody>
    </table></div>`;

  const draw = () => {
    const q = filters.q.toLowerCase();
    const rows = all.filter((d) =>
      (!q || `${d.hostname} ${d.ip} ${d.model} ${d.os}`.toLowerCase().includes(q)) &&
      (!filters.site || d.site === filters.site) &&
      (!filters.vendor || d.vendor === filters.vendor) &&
      (!filters.status || d.status === filters.status));
    document.getElementById("f-count").textContent = `${rows.length} shown`;
    document.getElementById("inv-body").innerHTML = rows.length ? rows.map((d) => `
      <tr class="clickable" data-id="${esc(d.id)}">
        <td>${deviceLink(d.id)}${d.discovered_via === "discovery" ? ` <span class="pill new">New</span>` : ""}</td>
        <td class="mono">${esc(d.ip)}</td>
        <td>${esc(d.vendor)} <span class="muted">${esc(d.model)}</span></td>
        <td class="mono">${esc(d.os)}</td>
        <td>${esc(d.site)}</td>
        <td>${statusPill(d.status)}</td>
        <td class="muted">${timeEl(d.last_backup)}</td>
        <td>${score(d.compliance_score)}${d.violations ? ` <span class="muted">· ${d.violations} open</span>` : ""}</td>
      </tr>`).join("") : `<tr><td colspan="8" class="empty">No devices match these filters.</td></tr>`;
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
  draw();
}

/* ------------------------------------------------------------- device -- */
async function renderDevice(id, params) {
  const [d, versions] = await Promise.all([
    api(`/api/devices/${encodeURIComponent(id)}`),
    api(`/api/devices/${encodeURIComponent(id)}/configs`),
  ]);
  const latest = versions[versions.length - 1].version;
  const state = {
    tab: params.get("tab") || "configs",
    b: Number(params.get("b")) || latest,
    a: params.has("a") ? Number(params.get("a")) : Math.max(1, latest - 1),
    mode: params.get("mode") || (latest > 1 ? "diff" : "view"),
  };

  $view.innerHTML = `
    <div class="crumbs"><a href="#/inventory">Inventory</a> / ${esc(d.site)}</div>
    <div class="page-head">
      <div>
        <h1>${esc(d.hostname)} ${statusPill(d.status)}</h1>
        <div class="muted">${esc(d.vendor)} ${esc(d.model)} · ${esc(d.role)}</div>
      </div>
      <button class="btn primary" id="backup">Back up now</button>
    </div>
    <div class="meta">
      <div><span>Management IP</span><span class="mono">${esc(d.ip)}</span></div>
      <div><span>OS version</span><span class="mono">${esc(d.os)}</span></div>
      <div><span>Site</span>${esc(d.site)} · ${esc(d.city)}</div>
      <div><span>Serial</span><span class="mono">${esc(d.serial)}</span></div>
      <div><span>Uptime</span>${d.status === "up" ? `${d.uptime_days} days` : "—"}</div>
      <div><span>Last seen</span>${timeEl(d.last_seen)}</div>
      <div><span>Last backup</span>${timeEl(d.last_backup)}</div>
      <div><span>Compliance</span>${score(d.compliance_score)}</div>
    </div>
    <div class="tabs" role="tablist">
      <button data-tab="configs">Configuration history (${versions.length})</button>
      <button data-tab="compliance">Compliance${d.violations ? ` (${d.violations} open)` : ""}</button>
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
    else drawConfigs();
  };

  function drawCompliance() {
    document.getElementById("tab-body").innerHTML = `
      <div class="panel flush"><table>
        <thead><tr><th>Rule</th><th>Severity</th><th>Result</th><th>Evidence</th></tr></thead>
        <tbody>${d.compliance.map((r) => `
          <tr>
            <td><div>${esc(r.name)}</div><div class="muted mono">${esc(r.rule_id)} · ${esc(r.category)}</div></td>
            <td>${sev(r.severity)}</td>
            <td>${resultPill(r.status)}</td>
            <td>${r.status === "na" ? `<span class="muted">Not applicable to ${esc(d.vendor)}</span>`
                : `<span class="mono">${esc(r.evidence)}</span>`}
              ${r.remediation ? `<details><summary>Suggested fix</summary><pre class="remed">${esc(r.remediation)}</pre></details>` : ""}
            </td>
          </tr>`).join("")}
        </tbody></table></div>`;
  }

  function drawConfigs() {
    const rows = [...versions].reverse();
    document.getElementById("tab-body").innerHTML = `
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

    const body = document.getElementById("tab-body");
    body.querySelectorAll("input[name=va]").forEach((r) =>
      r.addEventListener("change", () => { state.a = Number(r.value); state.mode = "diff"; drawConfigs(); syncUrl(); }));
    body.querySelectorAll("input[name=vb]").forEach((r) =>
      r.addEventListener("change", () => { state.b = Number(r.value); drawConfigs(); syncUrl(); }));
    body.querySelector(".versions tbody").addEventListener("click", (e) => {
      if (e.target.closest("input")) return;
      const tr = e.target.closest("tr[data-v]");
      if (!tr) return;
      state.b = Number(tr.dataset.v);
      if (state.mode === "diff" && state.a >= state.b) state.a = Math.max(1, state.b - 1);
      drawConfigs(); syncUrl();
    });
    body.querySelectorAll(".seg button").forEach((b) => {
      b.classList.toggle("on", b.dataset.mode === state.mode);
      b.addEventListener("click", () => { state.mode = b.dataset.mode; drawConfigs(); syncUrl(); });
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

  document.getElementById("backup").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "Connecting via SSH…";
    await new Promise((r) => setTimeout(r, 900));
    try {
      const res = await api(`/api/devices/${encodeURIComponent(id)}/backup`, { method: "POST" });
      toast(res.message, res.changed ? "" : "good");
      const p = new URLSearchParams({ tab: "configs" });
      if (res.changed) { p.set("a", res.version - 1); p.set("b", res.version); p.set("mode", "diff"); }
      const target = `#/device/${encodeURIComponent(id)}?${p}`;
      if (location.hash === target) route();
      else location.hash = target;
    } catch (err) {
      toast(err.message, "error");
      btn.disabled = false;
      btn.textContent = "Back up now";
    }
  });

  drawTab();
}

/* --------------------------------------------------------- compliance -- */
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
          const pct = applicable ? Math.round((r.pass / applicable) * 100) : 100;
          return `<tr>
            <td><div>${esc(r.name)}</div><div class="muted">${esc(r.rule_id || r.id)} · ${esc(r.description)}</div></td>
            <td>${sev(r.severity)}</td>
            <td class="muted">${r.families.map((f) => ({ ios: "Cisco", eos: "Arista", junos: "Juniper" }[f])).join(", ")}</td>
            <td>${score(pct)} <span class="muted">${r.pass}/${applicable}</span></td>
            <td class="num">${r.fail ? `<b>${r.fail}</b>` : `<span class="muted">0</span>`}</td>
          </tr>`; }).join("")}
        </tbody>
      </table>
    </div>
    <div class="toolbar">
      <b style="margin-right:6px">Open violations</b>
      ${["", "critical", "high", "medium", "low"].map((s) =>
        `<button class="chip" data-sev="${s}">${s ? SEV_LABEL[s] : "All"}</button>`).join("")}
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
        <td>${deviceLink(v.device)}<div class="muted">${esc(v.site)} · ${esc(v.vendor)}</div></td>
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

/* ---------------------------------------------------------- discovery -- */
function renderDiscovery() {
  const presets = ["10.10.0.0/24", "10.20.0.0/24", "10.30.0.0/24", "10.40.0.0/24"];
  $view.innerHTML = `
    <h1>Discovery</h1>
    <p class="subtitle">Sweep a range with ICMP + SNMP to find devices that are not yet under management.</p>
    <div class="panel" style="margin-bottom:16px">
      <form class="toolbar" id="scan-form" style="margin-bottom:6px">
        <input type="text" id="cidr" value="${presets[0]}" aria-label="Range in CIDR notation" style="width:200px" class="mono">
        <button class="btn primary" id="scan-btn">Start scan</button>
        <span class="muted">Try:</span>
        ${presets.map((p) => `<button type="button" class="chip" data-p="${p}">${p}</button>`).join("")}
      </form>
      <div class="muted" style="font-size:12.5px">SNMP v2c credential set: <span class="mono">corp-ro</span> · max /22 in this prototype</div>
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
    out.innerHTML = `<div class="panel"><div class="scan-log" id="log">Starting sweep of ${esc(cidr)}…</div>
      <div class="progress"><i id="bar"></i></div></div>`;
    const steps = ["ICMP echo sweep", "Probing SNMP sysDescr / sysObjectID", "Matching against inventory", "Classifying vendors"];
    let pct = 0;
    const timer = setInterval(() => {
      pct = Math.min(95, pct + 7);
      document.getElementById("bar").style.width = pct + "%";
      document.getElementById("log").textContent = `${steps[Math.min(steps.length - 1, Math.floor(pct / 25))]}…`;
    }, 120);
    try {
      const [res] = await Promise.all([
        api("/api/discovery/scan", { method: "POST", body: { cidr } }),
        new Promise((r) => setTimeout(r, 1600)),
      ]);
      clearInterval(timer);
      drawResults(res);
    } catch (err) {
      clearInterval(timer);
      out.innerHTML = `<div class="panel empty">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  });

  function drawResults(res) {
    const out = document.getElementById("scan-out");
    const label = { known: "Managed", new: "New", "ping-only": "No SNMP" };
    out.innerHTML = `
      <div class="grid kpis">
        <div class="panel kpi"><div class="label">Addresses scanned</div><div class="value">${res.scanned}</div><div class="note mono">${esc(res.cidr)}</div></div>
        <div class="panel kpi"><div class="label">Already managed</div><div class="value">${res.counts.known}</div></div>
        <div class="panel kpi"><div class="label">New devices</div><div class="value">${res.counts.new}</div><div class="note">SNMP responded, not in inventory</div></div>
        <div class="panel kpi"><div class="label">Ping only</div><div class="value">${res.counts["ping-only"]}</div><div class="note">No SNMP response</div></div>
      </div>
      <div class="panel flush"><table>
        <thead><tr><th>IP</th><th>State</th><th>sysName</th><th>Vendor / model</th><th>OS</th><th>Site</th><th></th></tr></thead>
        <tbody>${res.results.length ? res.results.map((r) => `
          <tr data-ip="${esc(r.ip)}">
            <td class="mono">${esc(r.ip)}</td>
            <td><span class="pill ${r.state}">${label[r.state]}</span></td>
            <td>${r.state === "known" ? deviceLink(r.hostname) : esc(r.hostname || "—")}</td>
            <td>${r.vendor ? `${esc(r.vendor)} <span class="muted">${esc(r.model)}</span>` : `<span class="muted">Unknown</span>`}</td>
            <td class="mono">${esc(r.os || "—")}</td>
            <td>${esc(r.site || "")}</td>
            <td>${r.state === "new" ? `<button class="btn small" data-add="${esc(r.ip)}">Add to inventory</button>` : ""}</td>
          </tr>`).join("") : `<tr><td colspan="7" class="empty">Nothing responded in this range.</td></tr>`}
        </tbody></table></div>`;
    out.querySelectorAll("[data-add]").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true;
      b.textContent = "Taking first backup…";
      try {
        const d = await api("/api/discovery/add", { method: "POST", body: { ip: b.dataset.add } });
        const tr = b.closest("tr");
        tr.children[1].innerHTML = `<span class="pill known">Managed</span>`;
        tr.children[2].innerHTML = deviceLink(d.id);
        b.replaceWith(Object.assign(document.createElement("span"), {
          className: "muted", textContent: `Added · ${d.compliance_score}% compliant` }));
        toast(`${d.hostname} added and backed up (${d.violations} violation${d.violations === 1 ? "" : "s"} found).`, "good");
      } catch (err) {
        toast(err.message, "error");
        b.disabled = false;
        b.textContent = "Add to inventory";
      }
    }));
  }
}
