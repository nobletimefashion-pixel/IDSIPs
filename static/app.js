/* SentinelNet dashboard - plain JS, no build step.
   All values coming from the API are rendered with textContent (never innerHTML):
   IPs, signatures and hostnames come from the network and are untrusted. */
"use strict";

/* ------------------------------------------------------------------ utils */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const SVG_NS = "http://www.w3.org/2000/svg";
const SVG_TAGS = new Set(["svg", "path", "circle", "rect", "line", "polyline",
  "polygon", "g", "ellipse", "text", "defs", "linearGradient"]);

function h(tag, props = {}, ...children) {
  const el = SVG_TAGS.has(tag)
    ? document.createElementNS(SVG_NS, tag)
    : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined) continue;
    if (k === "class") {
      if (el instanceof SVGElement) el.setAttribute("class", v);
      else el.className = v;
    }
    else if (k === "text") el.textContent = v;
    else if (k === "style") el.setAttribute("style", v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else el.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  }
  return el;
}

const state = {
  route: "dashboard",
  range: "24h",
  search: "",
  health: null,
  thresholds: { alert: 0.6, isolate: 0.85 },
  demo: false,
  lastUpdated: null,
  showBackground: false,
  siteFilter: "",
  siteBackground: false,
  tables: {},
  unreadIncidents: 0,
  paletteIndex: [],
};

const fmtBytes = (mb) => {
  if (mb === null || mb === undefined) return "–";
  const v = Number(mb);
  if (Math.abs(v) >= 1024) return (v / 1024).toFixed(1) + " GB";
  return v.toFixed(2) + " MB";
};
const fmtInt = (n) => {
  if (n === null || n === undefined) return "–";
  const v = Number(n);
  if (Math.abs(v) >= 1e6) return (v / 1e6).toFixed(2) + "M";
  if (Math.abs(v) >= 1e5) return Math.round(v / 1000) + "k";
  return v.toLocaleString();
};
const fmtScore = (n) => (n === null || n === undefined ? "–" : Number(n).toFixed(2));
const fmtClock = (ts) =>
  new Date((ts || Date.now() / 1000) * 1000).toLocaleTimeString("en-GB", { hour12: false });
const fmtHM = (ts) =>
  new Date(ts * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
const fmtDateTime = (ts) =>
  ts ? new Date(ts * 1000).toLocaleString("en-GB", { hour12: false }) : "–";
const fmtSeconds = (s) => (s === null || s === undefined ? "–" : s < 1 ? (s * 1000).toFixed(0) + "ms" : s.toFixed(1) + "s");

async function api(path) {
  let res;
  try {
    res = await fetch(path, { headers: { Accept: "application/json" } });
  } catch (e) {
    throw new Error("backend unreachable (" + e.message + ")");
  }
  if (!res.ok) {
    let msg = res.status + " " + res.statusText;
    try {
      const body = await res.json();
      if (body && body.detail) msg = String(body.detail);
    } catch (_) { /* ignore */ }
    throw new Error(msg);
  }
  return res.json();
}

async function apiSend(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = res.status + " " + res.statusText;
    try {
      const b = await res.json();
      if (b && b.detail) msg = String(b.detail);
    } catch (_) { /* ignore */ }
    throw new Error(msg);
  }
  return res.json();
}

/* ---------------------------------------------------------------- banner */
function showBanner(text, kind) {
  const b = $("#banner");
  b.classList.remove("hidden");
  b.classList.toggle("warn", kind === "warn");
  $("#bannerTitle").textContent = kind === "warn" ? "Warning" : "Connection problem";
  $("#bannerText").textContent = text;
}
function hideBanner() { $("#banner").classList.add("hidden"); }
$("#bannerRetry").addEventListener("click", () => { hideBanner(); render(); });

/* ---------------------------------------------------------------- toasts */
let toastTimer = null;
function toast(msg, isErr) {
  $$(".toast").forEach((t) => t.remove());
  const t = h("div", { class: "toast" + (isErr ? " err" : ""), text: msg,
    role: "status", "aria-live": "polite" });
  document.body.appendChild(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), 4000);
}

/* ---------------------------------------------------------------- charts */
const charts = {};
function setChart(id, config) {
  const canvas = document.getElementById(id);
  if (!canvas || typeof Chart === "undefined") return;
  // canvas is opaque to assistive tech - expose a text name from the card title
  const card = canvas.closest(".card");
  const title = card && card.querySelector("h3");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label",
    (title ? title.textContent.trim() : "chart") + " (chart)");
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(canvas.getContext("2d"), config);
}
function destroyCharts() {
  for (const id of Object.keys(charts)) { charts[id].destroy(); delete charts[id]; }
}
const CHART_FONT = 'Inter,"Segoe UI",system-ui,Arial,sans-serif';
const NOGRID = { display: false };
/* palette follows the active theme (CSS variables); refreshPalette() re-reads
   them so every chart repaints in the right colors after a theme switch */
let GRID = { color: "#eef1f7" };
let BLUE = "#1d6bf3", RED = "#e5484d", AMB = "#f5a524", GRN = "#12a594", VIO = "#7c5cfc";
let BLUE_SOFT = "#9db8f5", CARD_COL = "#ffffff";
let BLUE_FILL = "rgba(29,107,243,.12)", BLUE_FILL2 = "rgba(29,107,243,.15)",
    GREEN_FILL = "rgba(18,165,148,.12)";
let KPI_BG = { blue: "#e5eeff", amber: "#fff3dc", red: "#fdecec", violet: "#ece7ff", green: "#dff5f1" };
function refreshPalette() {
  const cs = getComputedStyle(document.documentElement);
  const v = (n, d) => (cs.getPropertyValue(n) || "").trim() || d;
  BLUE = v("--blue", BLUE); RED = v("--red", RED); AMB = v("--amber", AMB);
  GRN = v("--green", GRN); VIO = v("--violet", VIO);
  GRID = { color: v("--chart-grid", "#eef1f7") };
  BLUE_SOFT = v("--blue-soft", BLUE_SOFT); CARD_COL = v("--card", CARD_COL);
  BLUE_FILL = v("--blue-fill", BLUE_FILL); BLUE_FILL2 = v("--blue-fill-2", BLUE_FILL2);
  GREEN_FILL = v("--green-fill", GREEN_FILL);
  KPI_BG = {
    blue: v("--ico-blue-bg", KPI_BG.blue), amber: v("--ico-amber-bg", KPI_BG.amber),
    red: v("--ico-red-bg", KPI_BG.red), violet: v("--ico-violet-bg", KPI_BG.violet),
    green: v("--ico-green-bg", KPI_BG.green),
  };
}
function baseOptions() {
  return {
    responsive: true, maintainAspectRatio: false, animation: false,
    plugins: { legend: { labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } } },
  };
}

/* ------------------------------------------------------------------ theme */
const THEME_KEY = "sentinelnet-theme";
function currentTheme() {
  return document.documentElement.dataset.theme === "hacker" ? "hacker" : "light";
}
function applyTheme(t, saveLocal) {
  const theme = t === "hacker" ? "hacker" : "light";
  document.documentElement.dataset.theme = theme;
  refreshPalette();
  if (saveLocal !== false) {
    try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* private mode */ }
  }
}
async function setTheme(t) {
  applyTheme(t);
  try {
    await apiSend("PUT", "/api/settings", { ui: { theme: currentTheme() } });
  } catch (_) { /* theme still applies locally even if save fails */ }
  destroyCharts();
  if (typeof render === "function" && !rendering) render();
}
$("#themeBtn").addEventListener("click", () => {
  setTheme(currentTheme() === "hacker" ? "light" : "hacker");
});
refreshPalette();

/* ------------------------------------------------------------ DOM helpers */
function skeletonCard(cols) {
  return h("div", { class: "card" },
    h("div", { class: "skeleton sk-line", style: "width:45%" }),
    h("div", { class: "skeleton sk-val" }),
    h("div", { class: "skeleton sk-line", style: "width:70%" }));
}
function skeletonChart(tall) {
  return h("div", { class: "card" },
    h("div", { class: "skeleton sk-line", style: "width:40%" }),
    h("div", { class: "skeleton " + (tall ? "sk-chart" : "sk-chart"), style: tall ? "height:250px" : "" }));
}
function emptyState(text) {
  return h("div", { class: "empty" },
    h("svg", { viewBox: "0 0 24 24" }, h("circle", { cx: "12", cy: "12", r: "9" }),
      h("path", { d: "M8 12h8" })),
    h("div", { text }));
}
function card(title, small, child, extraSub) {
  return h("div", { class: "card" },
    h("h3", {}, h("span", { text: title }), small ? h("small", { text: small }) : null),
    extraSub ? h("div", { class: "sub", text: extraSub }) : null,
    child);
}
function miniKpi(label, value) {
  return h("div", { class: "card" },
    h("div", { class: "kpi" },
      h("div", { class: "lab", text: label }),
      h("div", { class: "val", text: value })));
}

/* ============================================ sortable + paginated tables */
const tableRefresh = {};
function refreshTable(id) {
  const fn = tableRefresh[id];
  const host = document.getElementById(id + "Host");
  if (fn && host) { host.innerHTML = ""; host.appendChild(fn()); }
}
function compareRows(a, b, col, dir) {
  const va = col.value ? col.value(a) : a[col.key];
  const vb = col.value ? col.value(b) : b[col.key];
  if (va === vb) return 0;
  if (va === null || va === undefined || va === "") return 1;
  if (vb === null || vb === undefined || vb === "") return -1;
  const r = (typeof va === "number" && typeof vb === "number")
    ? va - vb : String(va).localeCompare(String(vb), undefined, { numeric: true });
  return dir === "asc" ? r : -r;
}
/* columns: [{key,label,cls?,render?,value?,sortable?}] */
function dataTable({ id, columns, rows = [], pageSize = 25, emptyText = "No data" }) {
  const build = () => {
    state.tables = state.tables || {};
    const st = state.tables[id] || (state.tables[id] = { sort: null, page: 0 });
    const col = st.sort ? columns.find((c) => c.key === st.sort.key) : null;
    const sorted = st.sort && col
      ? rows.slice().sort((a, b) => compareRows(a, b, col, st.sort.dir)) : rows;
    const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
    if (st.page > pages - 1) st.page = pages - 1;
    if (st.page < 0) st.page = 0;
    const start = st.page * pageSize;
    const view = sorted.slice(start, start + pageSize);

    const headRow = h("tr", {}, columns.map((c) => {
      const active = !!st.sort && st.sort.key === c.key;
      const sortable = c.sortable !== false;
      return h("th", {
        "aria-sort": active ? (st.sort.dir === "asc" ? "ascending" : "descending") : "none",
        class: (c.cls || "") + (sortable ? " sortable" : ""),
        onclick: sortable ? () => {
          st.sort = { key: c.key, dir: active && st.sort.dir === "asc" ? "desc" : "asc" };
          st.page = 0;
          refreshTable(id);
        } : null,
        text: c.label + (active ? (st.sort.dir === "asc" ? " ▲" : " ▼") : ""),
      });
    }));

    const bodyRows = view.length
      ? view.map((r) => h("tr", { dataset: { search: r.__search || "" } },
          columns.map((c) => h("td", { class: c.cls || "" },
            c.render ? c.render(r) : (r[c.key] ?? "–")))))
      : [h("tr", {}, h("td", { colspan: columns.length }, emptyState(emptyText)))];

    const table = h("table", { id },
      h("thead", {}, headRow), h("tbody", {}, bodyRows));

    const pager = pages > 1
      ? h("div", { class: "pager" },
          h("span", { class: "flat",
            text: `Showing ${start + 1}–${Math.min(start + pageSize, sorted.length)} of ${sorted.length}` }),
          h("div", { class: "row-actions" },
            h("button", { class: "btn mini", text: "Prev",
              disabled: st.page === 0 ? true : null,
              onclick: () => { st.page--; refreshTable(id); } }),
            h("button", { class: "btn mini", text: "Next",
              disabled: st.page >= pages - 1 ? true : null,
              onclick: () => { st.page++; refreshTable(id); } })))
      : null;

    return h("div", { id: id + "Host" }, h("div", { class: "table-wrap" }, table), pager);
  };
  tableRefresh[id] = build;
  return build();
}

/* ================================================== command palette (⌘K) */
const PALETTE_KEY = "sentinelnet.palette";
function paletteItems() {
  const pages = Object.entries(pageMeta).map(([k, v]) => ({
    kind: "page", label: v.title, hint: v.sub, go: () => { location.hash = "#/" + k; },
  }));
  const extra = (state.paletteIndex || []).map((e) => ({
    kind: e.kind, label: e.label, hint: e.hint, go: e.go,
  }));
  return [...pages, ...extra];
}
function openPalette() {
  let host = $("#palette");
  if (!host) {
    host = h("div", { id: "palette", class: "palette hidden", role: "dialog",
      "aria-modal": "true", "aria-label": "Command palette" });
    document.body.appendChild(host);
  }
  const input = h("input", { type: "search", placeholder: "Search pages, clients, domains…",
    "aria-label": "Command palette search", autocomplete: "off" });
  const list = h("div", { class: "palette-list", role: "listbox" });
  const renderList = () => {
    const q = input.value.trim().toLowerCase();
    const items = paletteItems().filter((i) => !q
      || (i.label + " " + (i.hint || "")).toLowerCase().includes(q)).slice(0, 12);
    list.innerHTML = "";
    if (!items.length) { list.appendChild(emptyState("No matches")); return; }
    items.forEach((it, i) => {
      list.appendChild(h("button", { class: "palette-item", role: "option",
        onclick: () => { closePalette(); it.go(); } },
        h("span", { class: "tag t-blu", text: it.kind }),
        h("span", { text: it.label }),
        it.hint ? h("span", { class: "flat", text: it.hint }) : null));
    });
    list.firstChild && list.firstChild.focus();
  };
  input.addEventListener("input", renderList);
  host.innerHTML = "";
  host.appendChild(h("div", { class: "palette-box" },
    h("div", { class: "palette-head" },
      h("strong", { text: "Jump to…" }),
      h("button", { class: "btn mini", text: "Esc", onclick: closePalette })),
    input, list));
  host.classList.remove("hidden");
  input.focus();
  renderList();
  host.onkeydown = (e) => { if (e.key === "Escape") closePalette(); };
}
function closePalette() { const p = $("#palette"); if (p) p.classList.add("hidden"); }
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault(); openPalette();
  } else if (e.key === "Escape") {
    closePalette();
  }
});

/* =============================================== live incident bell + strip */
function refreshBell() {
  const bell = $("#bellBtn");
  if (!bell) return;
  const n = Number(state.unreadIncidents || 0);
  bell.classList.toggle("has", n > 0);
  const b = $("#bellBadge");
  if (b) { b.textContent = n > 99 ? "99+" : String(n); b.classList.toggle("hidden", n === 0); }
}
function attentionStrip(incidents) {
  const awaiting = incidents.filter((i) => i.status === "awaiting_approval").length;
  const isolated = incidents.filter((i) => i.status === "isolated").length;
  if (!awaiting && !isolated) return null;
  const parts = [];
  if (awaiting) parts.push(`${awaiting} awaiting approval`);
  if (isolated) parts.push(`${isolated} isolated`);
  return h("div", { class: "attention", id: "attentionStrip" },
    h("span", { class: "dot down" }),
    h("strong", { text: "Needs attention: " }),
    h("span", { text: parts.join(" · ") }),
    h("button", { class: "btn mini", text: "Review",
      onclick: () => { location.hash = "#/dashboard"; } }));
}

/* A wide table must live in a horizontal scroll container, otherwise it
   forces the whole page sideways on narrow screens. Idempotent: tables that
   are already wrapped (or built via sitesTable/blocksBody) are left alone. */
function wrapTables(root) {
  if (!root) return;
  for (const t of root.querySelectorAll("table")) {
    const p = t.parentElement;
    if (p && p.classList && p.classList.contains("table-wrap")) continue;
    const wrap = h("div", { class: "table-wrap" });
    t.parentNode.insertBefore(wrap, t);
    wrap.appendChild(t);
  }
}
function tagForStatus(status) {
  const map = {
    isolated: ["t-red", "Isolated"], awaiting_approval: ["t-amb", "Awaiting approval"],
    logged: ["t-grn", "Logged"], released: ["t-blu", "Released"], denied: ["t-gry", "Denied"],
    active: ["t-grn", "Active"],
  };
  const [cls, label] = map[status] || ["t-gry", status || "–"];
  return h("span", { class: "tag " + cls, text: label });
}
function scoreBar(score) {
  const s = Number(score || 0);
  const color = s >= state.thresholds.isolate ? RED : s >= state.thresholds.alert ? AMB : GRN;
  return h("span", {},
    h("span", { class: "bar" }, h("b", { style: `width:${Math.round(s * 100)}%;background:${color}` })),
    h("span", { text: fmtScore(s) }));
}
function deltaSpan(delta, opts) {
  // opts: {invert: true} => up is bad (red); {unit:'%'} vs abs; {suffix}
  const o = opts || {};
  if (delta === null || delta === undefined) return h("span", { class: "flat", text: "– no prior data" });
  const up = delta > 0, same = delta === 0;
  const val = Math.abs(delta);
  const text = o.unit === "s"
    ? `${up ? "▲" : "▼"} ${val < 0.1 ? val.toFixed(2) : val.toFixed(1)}s`
    : `${up ? "▲" : "▼"} ${val.toFixed(1)}%`;
  let good = up;
  if (o.invert) good = !up;             // more is worse => down is good
  if (o.neutral) good = true;
  if (same) good = true;
  const cls = same ? "flat" : good ? "up" : "down";
  const note = o.unit === "s"
    ? (same ? "unchanged" : delta < 0 ? "faster" : "slower")
    : (o.note || "vs previous period");
  return h("span", { class: cls }, text + " ", h("span", { text: note }));
}
function skeletonKpi(label) {
  return h("div", { class: "card kpi" },
    h("div", { class: "lab" }, h("span", { text: label })),
    h("div", { class: "skeleton sk-val" }),
    h("div", { class: "skeleton sk-line", style: "width:55%" }));
}

/* -------------------------------------------------------------- sidebar */
function updateStatusBox(health) {
  state.health = health;
  const dot = $("#statusDot");
  const title = $("#statusTitle");
  const detail = $("#statusDetail");
  const iso = $("#statusIso");
  if (!health) return;
  dot.className = "dot " + (health.status === "ok" ? "" : health.status);
  title.textContent =
    health.status === "ok" ? "Pipeline healthy" :
    health.status === "degraded" ? "Pipeline degraded" : "Pipeline down";
  const short = ["tshark", "suricata", "model", "database"]
    .map((k) => {
      const c = (health.components || {})[k];
      if (!c) return null;
      const name = k === "tshark" ? "TShark" : k === "model" ? "Model" : k[0].toUpperCase() + k.slice(1);
      return name + (c.status === "ok" ? " ok" : " " + c.status);
    })
    .filter(Boolean).join(" · ");
  detail.textContent = short || "–";
  const bad = Object.entries(health.components || {}).filter(([, c]) => c.status !== "ok");
  if (bad.length) {
    const r = String(bad[0][1].reason || "");
    detail.appendChild(h("span", {
      class: "reason",
      text: r.length > 92 ? r.slice(0, 90).trimEnd() + "…" : r,
      title: r,
    }));
  }
  iso.innerHTML = "";
  const resp = (health.components || {}).response;
  iso.appendChild(document.createTextNode("Isolation mode: "));
  iso.appendChild(h("span", {
    style: health.dry_run ? "" : "color:var(--red);font-weight:700",
    text: health.dry_run ? "dry-run" : "LIVE",
  }));
  // honest advisory flag: a LIVE adapter that cannot actually cut the client off
  if (resp && resp.inline_effective === false && !health.dry_run) {
    iso.appendChild(h("span", {
      class: "reason",
      style: "color:var(--amber);font-weight:600",
      text: " · advisory only (client not cut off)",
      title: resp.reason || "",
    }));
  }
  state.demo = !!health.demo;
  $("#demoBadge").classList.toggle("hidden", !state.demo);
  const live = $("#liveBadge");
  if (live) live.classList.toggle("hidden", !!health.dry_run);
}

/* ------------------------------------------------------------ header bits */
function touchUpdated(ts) {
  state.lastUpdated = ts || Date.now() / 1000;
  const sub = $("#pageSub");
  const base = pageMeta[state.route] ? pageMeta[state.route].sub : "";
  sub.textContent = `${base} · Last updated ${fmtClock(state.lastUpdated)}`;
}
const pageMeta = {
  dashboard: { title: "Security Overview", sub: "Live network anomaly detection" },
  reports: { title: "Reports", sub: "Period summaries and CSV export" },
  users: { title: "Users", sub: "Active Directory users, risk and status" },
  traffic: { title: "Traffic", sub: "Network contacts are not verified website visits" },
  simulate: { title: "Simulation", sub: "Safe simulated-attack testing (self-cleaning)" },
  ad: { title: "Active Directory", sub: "Authentication events tied to flagged hosts" },
  settings: { title: "Settings", sub: "Thresholds, policy and isolation behaviour" },
};

/* ================================================================ PAGES */
const view = () => $("#view");

async function pageDashboard() {
  const root = view();
  root.innerHTML = "";
  hideBanner();

  /* --- KPI row --- */
  const kpiRow = h("section", { class: "kpis" },
    ["Flows scored", "Anomalies detected", "Hosts isolated", "Suricata alerts", "Avg. detection time"]
      .map(skeletonKpi));
  root.appendChild(kpiRow);

  /* --- chart cards --- */
  const anomalyCard = card("Anomaly score over time", "threshold A / B shown",
    h("div", { class: "chart tall" }, h("canvas", { id: "cScore" })),
    "Model attack score per 5-minute window (max and average)");
  const legend = h("div", { class: "legend" });
  const addLeg = (color, text) => legend.appendChild(
    h("span", {}, h("i", { style: `background:${color}` }), text));
  addLeg(BLUE, "Max score"); addLeg(BLUE_SOFT, "Avg score");
  addLeg(AMB, `Alert (A = ${state.thresholds.alert.toFixed(2)})`);
  addLeg(RED, `Auto-isolate (B = ${state.thresholds.isolate.toFixed(2)})`);
  anomalyCard.insertBefore(legend, anomalyCard.querySelector(".chart"));

  const donutCard = card("Attack types detected", null,
    h("div", { class: "chart tall" }, h("canvas", { id: "cType" })),
    "Share of anomalous flows in range");
  root.appendChild(h("section", { class: "grid g1" }, anomalyCard, donutCard));

  root.appendChild(h("section", { class: "grid g2" },
    card("Network traffic", "Mbps", h("div", { class: "chart" }, h("canvas", { id: "cTraffic" })),
      "Inbound vs outbound throughput"),
    card("Top source IPs by anomalies", null,
      h("div", { class: "chart" }, h("canvas", { id: "cIps" })),
      "Hosts generating the most flagged flows"),
    card("Alerts by hour", null, h("div", { class: "chart" }, h("canvas", { id: "cHour" })),
      "ML model vs Suricata signatures")));

  const incidentsBody = h("div", { id: "incidentsBody" },
    h("div", { class: "skeleton sk-line" }),
    h("div", { class: "skeleton sk-line" }),
    h("div", { class: "skeleton sk-line" }));
  const incidentsCard = card("Recent incidents", "auto-response policy", incidentsBody);
  const adCard = card("Active Directory activity", "in range",
    h("div", { class: "chart", style: "height:200px" }, h("canvas", { id: "cAD" })),
    "Authentication events tied to flagged hosts");
  root.appendChild(h("section", { class: "grid g3" }, incidentsCard, adCard));
  root.appendChild(h("div", { class: "foot", text: "SentinelNet AI-NIDS & SOAR" }));

  /* --- load data in parallel --- */
  const R = state.range;
  const results = await Promise.allSettled([
    api(`/api/summary?range=${R}`),
    api(`/api/anomaly-series?range=${R}`),
    api(`/api/attack-types?range=${R}`),
    api(`/api/traffic?range=${R}`),
    api(`/api/top-sources?range=${R}`),
    api(`/api/alerts-by-hour?range=${R}`),
    api(`/api/incidents?range=${R}&limit=12`),
    api(`/api/ad/activity?range=${R}`),
  ]);
  const [summary, anomaly, types, traffic, topSrc, hours, incidents, ad] = results;
  const failed = results.filter((r) => r.status === "rejected");
  if (failed.length) showBanner(failed[0].reason.message || String(failed[0].reason));

  if (summary.status === "fulfilled") renderKpis(kpiRow, summary.value);
  if (anomaly.status === "fulfilled") renderAnomaly(anomaly.value);
  if (types.status === "fulfilled") renderDonut(types.value);
  if (traffic.status === "fulfilled") renderTraffic("cTraffic", traffic.value);
  if (topSrc.status === "fulfilled") renderTopIps(topSrc.value);
  if (hours.status === "fulfilled") renderHours(hours.value);
  if (incidents.status === "fulfilled") renderIncidents(incidentsBody, incidents.value.items || []);
  else incidentsBody.replaceWith(emptyState("Incidents unavailable"));
  if (ad.status === "fulfilled") renderAd("cAD", ad.value);

  // live incident bell + "needs attention" strip
  const incItems = incidents.status === "fulfilled" ? (incidents.value.items || []) : [];
  const unread = incItems.filter((i) => i.status === "awaiting_approval").length;
  state.unreadIncidents = unread;
  refreshBell();
  const strip = attentionStrip(incItems);
  if (strip) {
    const existing = $("#attentionStrip");
    if (existing) existing.replaceWith(strip);
    else $("#view").prepend(strip);
  } else {
    const existing = $("#attentionStrip");
    if (existing) existing.remove();
  }
  indexPalette(incItems.map((i) => ({
    kind: "incident", label: `${i.src_ip} · ${i.pattern || "incident"}`,
    hint: i.status, go: () => { location.hash = "#/dashboard"; },
  })));
  touchUpdated();
}

function renderKpis(row, s) {
  const cards = [
    {
      label: "Flows scored", value: fmtInt(s.flows_scored.value),
      delta: deltaSpan(s.flows_scored.delta_pct, { neutral: true, note: "vs previous period" }),
      bg: KPI_BG.blue, color: BLUE, icon: "M3 12h4l3-8 4 16 3-8h4",
    },
    {
      label: "Anomalies detected", value: fmtInt(s.anomalies.value),
      delta: deltaSpan(s.anomalies.delta_pct, { invert: true }),
      bg: KPI_BG.amber, color: AMB, icon: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z",
    },
    {
      label: "Hosts isolated", value: fmtInt(s.hosts_isolated.value),
      delta: h("span", {},
        h("span", { style: "color:#1553c4;font-weight:700", text: String(s.hosts_isolated.awaiting_approval ?? 0) }),
        " ", h("span", { text: "awaiting approval" })),
      bg: KPI_BG.red, color: RED, icon: "M12 3a9 9 0 100 18 9 9 0 000-18zM5.6 5.6l12.8 12.8",
    },
    {
      label: "Suricata alerts", value: fmtInt(s.suricata_alerts.value),
      delta: deltaSpan(s.suricata_alerts.delta_pct, { invert: true }),
      bg: KPI_BG.violet, color: VIO, icon: "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3z",
    },
    {
      label: "Avg. detection time", value: fmtSeconds(s.avg_detection_time.value),
      delta: deltaSpan(s.avg_detection_time.delta_abs, { unit: "s", invert: true }),
      bg: KPI_BG.green, color: GRN, icon: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2",
    },
  ];
  row.innerHTML = "";
  for (const c of cards) {
    row.appendChild(h("div", { class: "card kpi" },
      h("div", { class: "lab" },
        h("span", { text: c.label }),
        h("span", { class: "ico", style: `background:${c.bg};color:${c.color}` },
          h("svg", { viewBox: "0 0 24 24" }, h("path", { d: c.icon })))),
      h("div", { class: "val", text: c.value }),
      h("div", { class: "delta" }, c.delta)));
  }
}

function renderAnomaly(data) {
  const b = data.bucket_s || 300;
  const labels = (data.buckets || []).map((x) => fmtHM(x.ts));
  const A = (data.thresholds && data.thresholds.alert) ?? 0.6;
  const B = (data.thresholds && data.thresholds.isolate) ?? 0.85;
  state.thresholds = { alert: A, isolate: B };
  const n = labels.length;
  const mk = (v) => new Array(n).fill(v);
  setChart("cScore", {
    type: "line",
    data: {
      labels,
      datasets: [
        { label: "Max", data: (data.buckets || []).map((x) => x.max), borderColor: BLUE,
          backgroundColor: BLUE_FILL, fill: true, borderWidth: 2, pointRadius: 0, tension: .3 },
        { label: "Avg", data: (data.buckets || []).map((x) => x.avg), borderColor: BLUE_SOFT,
          borderWidth: 1.5, pointRadius: 0, tension: .3 },
        { label: `Alert (A = ${A.toFixed(2)})`, data: mk(A), borderColor: AMB, borderDash: [6, 5],
          borderWidth: 1.5, pointRadius: 0 },
        { label: `Auto-isolate (B = ${B.toFixed(2)})`, data: mk(B), borderColor: RED, borderDash: [6, 5],
          borderWidth: 1.5, pointRadius: 0 },
      ],
    },
    options: {
      ...baseOptions(),
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: NOGRID, ticks: { maxTicksLimit: 9, maxRotation: 0, font: { family: CHART_FONT } } },
        y: { min: 0, max: 1, grid: GRID, ticks: { font: { family: CHART_FONT } } },
      },
    },
  });
}

function renderDonut(data) {
  const items = data.items || [];
  const el = document.getElementById("cType");
  if (!items.length) { if (el) el.replaceWith(emptyState("No anomalies in this range")); return; }
  setChart("cType", {
    type: "doughnut",
    data: {
      labels: items.map((i) => i.label),
      datasets: [{
        data: items.map((i) => i.count),
        backgroundColor: [BLUE, VIO, RED, AMB, GRN, BLUE_SOFT, "#3b8bff", "#f7636b"],
        borderWidth: 3, borderColor: CARD_COL,
      }],
    },
    options: {
      ...baseOptions(), cutout: "66%",
      plugins: { legend: { position: "right", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true, padding: 12 } } },
    },
  });
}

function renderTraffic(id, data) {
  const buckets = data.buckets || [];
  if (!buckets.length) {
    const c = document.getElementById(id); if (c) c.replaceWith(emptyState("No traffic yet"));
    return;
  }
  setChart(id, {
    type: "line",
    data: {
      labels: buckets.map((b) => fmtHM(b.ts)),
      datasets: [
        { label: "Inbound", data: buckets.map((b) => b.inbound), borderColor: BLUE,
          backgroundColor: BLUE_FILL2, fill: true, borderWidth: 2, pointRadius: 0, tension: .35 },
        { label: "Outbound", data: buckets.map((b) => b.outbound), borderColor: GRN,
          backgroundColor: GREEN_FILL, fill: true, borderWidth: 2, pointRadius: 0, tension: .35 },
      ],
    },
    options: {
      ...baseOptions(),
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { position: "top", align: "end", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } },
        tooltip: { callbacks: { label: (c) => ` ${c.dataset.label}: ${c.parsed.y.toFixed(2)} Mbps` } },
      },
      scales: {
        x: { grid: NOGRID, ticks: { maxTicksLimit: 7, maxRotation: 0 } },
        y: { grid: GRID, beginAtZero: true, title: { display: true, text: data.unit || "Mbps" } },
      },
    },
  });
}

function renderTopIps(data) {
  const items = (data.items || []).slice(0, 8);
  const el = document.getElementById("cIps");
  if (!items.length) { if (el) el.replaceWith(emptyState("No flagged sources yet")); return; }
  const colors = items.map((_, i) => i < 2 ? RED : i < 4 ? AMB : BLUE);
  setChart("cIps", {
    type: "bar",
    data: { labels: items.map((i) => i.ip), datasets: [{ data: items.map((i) => i.count),
      backgroundColor: colors, borderRadius: 6, barThickness: 16 }] },
    options: {
      ...baseOptions(), indexAxis: "y",
      plugins: { legend: { display: false } },
      scales: { x: { grid: GRID }, y: { grid: NOGRID } },
    },
  });
}

function renderHours(data, id) {
  id = id || "cHour";
  const b = data.buckets || [];
  if (!b.length) { const el = document.getElementById(id); if (el) el.replaceWith(emptyState("No alerts yet")); return; }
  setChart(id, {
    type: "bar",
    data: {
      labels: b.map((x) => fmtHM(x.ts)),
      datasets: [
        { label: "ML anomalies", data: b.map((x) => x.ml), backgroundColor: BLUE, borderRadius: 3, stack: "a" },
        { label: "Suricata", data: b.map((x) => x.suricata), backgroundColor: VIO, borderRadius: 3, stack: "a" },
      ],
    },
    options: {
      ...baseOptions(),
      plugins: { legend: { position: "top", align: "end", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } } },
      scales: {
        x: { stacked: true, grid: NOGRID, ticks: { maxTicksLimit: 7, maxRotation: 0 } },
        y: { stacked: true, grid: GRID, beginAtZero: true },
      },
    },
  });
}

function renderAd(id, data) {
  const b = data.buckets || [];
  const canvas = document.getElementById(id);
  if (!b.length) { if (canvas) canvas.replaceWith(emptyState("No AD events yet")); return; }
  setChart(id, {
    type: "bar",
    data: {
      labels: b.map((x) => fmtHM(x.ts)),
      datasets: [
        { label: "Successful", data: b.map((x) => x.success), backgroundColor: GRN, borderRadius: 3, stack: "a" },
        { label: "Failed", data: b.map((x) => x.failure), backgroundColor: AMB, borderRadius: 3, stack: "a" },
        { label: "Locked out", data: b.map((x) => x.lockout), backgroundColor: RED, borderRadius: 3, stack: "a" },
      ],
    },
    options: {
      ...baseOptions(),
      plugins: { legend: { display: false } },
      scales: { x: { stacked: true, grid: NOGRID }, y: { stacked: true, grid: GRID, beginAtZero: true } },
    },
  });
}

function renderIncidents(container, items) {
  container.innerHTML = "";
  if (!items.length) { container.appendChild(emptyState("No incidents in this range")); return; }
  const rows = items.map((inc) => {
    const actions = h("div", { class: "row-actions" });
    if (inc.status === "awaiting_approval") {
      actions.appendChild(h("button", { class: "btn primary", text: "Approve",
        onclick: (e) => decideIncident(inc.id, "approve", e.target) }));
      actions.appendChild(h("button", { class: "btn danger", text: "Deny",
        onclick: (e) => decideIncident(inc.id, "deny", e.target) }));
    } else if (inc.status === "isolated") {
      actions.appendChild(h("button", { class: "btn", text: "Release",
        onclick: (e) => releaseHost(inc.src_ip, e.target) }));
    }
    // related network-contact domains (surfaced, never auto-blocked) - each
    // gets a Block button so the analyst can act on them
    const domCell = h("div", { class: "dom-tags" });
    for (const d of (inc.related_domains || [])) {
      domCell.appendChild(h("span", { class: "tag t-blu", text: d }));
      domCell.appendChild(h("button", { class: "btn mini", text: "Block",
        onclick: (e) => blockDomain(d, "all", e.target) }));
    }
    if (!(inc.related_domains || []).length) domCell.appendChild(h("span", { class: "flat", text: "–" }));
    return {
      __search: [inc.src_ip, inc.pattern, inc.status, (inc.related_domains || []).join(" ")].join(" ").toLowerCase(),
      ts: inc.ts, src_ip: inc.src_ip, pattern: inc.pattern || "–",
      max_score: inc.max_score, status: inc.status, domCell, actions,
    };
  });
  container.appendChild(dataTable({
    id: "incidentsTable", rows, pageSize: 12, emptyText: "No incidents in this range",
    columns: [
      { key: "ts", label: "Time", cls: "mono", value: (r) => r.ts, render: (r) => fmtClock(r.ts) },
      { key: "src_ip", label: "Source", cls: "mono", value: (r) => r.src_ip, render: (r) => copyable(r.src_ip) },
      { key: "pattern", label: "Pattern", value: (r) => r.pattern },
      { key: "dom", label: "Related domains", sortable: false, render: (r) => r.domCell },
      { key: "max_score", label: "Score", value: (r) => Number(r.max_score) || 0, render: (r) => scoreBar(r.max_score) },
      { key: "status", label: "Status", value: (r) => r.status, render: (r) => tagForStatus(r.status) },
      { key: "actions", label: "Action", sortable: false, render: (r) => r.actions },
    ],
  }));
  applySearch();
}

async function decideIncident(id, action, btn) {
  btn.disabled = true;
  try {
    const out = await apiSend("POST", `/api/incidents/${id}/${action}`, { analyst: "FE" });
    toast((action === "approve" ? "Approved: " : "Denied: ") + out.detail);
    render();
  } catch (e) {
    toast(e.message, true);
    btn.disabled = false;
  }
}
async function releaseHost(ip, btn) {
  btn.disabled = true;
  try {
    const out = await apiSend("POST", `/api/hosts/${ip}/release`, { analyst: "FE" });
    toast("Released: " + out.detail);
    render();
  } catch (e) {
    toast(e.message, true);
    btn.disabled = false;
  }
}

/* ------------------------------------------- blocklist actions (domain block) */
async function blockDomain(domain, scope, btn) {
  if (btn) btn.disabled = true;
  try {
    await apiSend("POST", "/api/blocklist", { domain, scope, reason: "analyst block" });
    toast("Blocked: " + domain + (scope === "all" ? " (all clients)" : " for " + scope));
    render();
  } catch (e) {
    toast(e.message, true);
    if (btn) btn.disabled = false;
  }
}
async function unblockDomain(domain, scope, btn) {
  if (btn) btn.disabled = true;
  try {
    await apiSend("DELETE", `/api/blocklist?domain=${encodeURIComponent(domain)}&scope=${encodeURIComponent(scope)}`);
    toast("Unblocked: " + domain);
    render();
  } catch (e) {
    toast(e.message, true);
    if (btn) btn.disabled = false;
  }
}
async function isolateClient(ip, btn) {
  if (btn) btn.disabled = true;
  try {
    const s = await api("/api/settings").catch(() => null);
    const live = s && s.response && s.response.dry_run === false;
    const msg = live
      ? `LIVE isolation is ON: isolating ${ip} will actually cut it off via the firewall. Continue?`
      : `Isolate ${ip}? (dry-run: state + audit only, nothing is blocked)`;
    if (!window.confirm(msg)) { if (btn) btn.disabled = false; return; }
    const out = await apiSend("POST", `/api/hosts/${encodeURIComponent(ip)}/isolate`, { reason: "manual isolation from dashboard" });
    toast("Isolated: " + out.detail);
    render();
  } catch (e) {
    toast(e.message, true);
    if (btn) btn.disabled = false;
  }
}

/* ------------------------------------------------------------- reports */
async function pageReports() {
  const root = view();
  root.innerHTML = "";
  const grid = h("section", { class: "page-grid" });
  grid.appendChild(skeletonCard());
  root.appendChild(grid);

  const s = await api(`/api/reports/summary?range=${state.range}`);
  root.innerHTML = "";

  const mini = h("div", { class: "kpi-mini" },
    ...[
      ["Flows scored", fmtInt(s.flows_scored)],
      ["Anomalies", fmtInt(s.anomalies)],
      ["Suricata alerts", fmtInt(s.suricata_alerts)],
      ["Incidents", fmtInt(s.incidents)],
    ].map(([label, value]) => h("div", { class: "card" },
      h("div", { class: "lab" }, h("span", { text: label })),
      h("div", { class: "val", text: value }))));
  root.appendChild(mini);

  const dlFlows = h("a", { class: "btn", href: `/api/reports/export.csv?range=${state.range}&what=flows`,
    text: "Export flows CSV", download: "" });
  const dlInc = h("a", { class: "btn", href: `/api/reports/export.csv?range=${state.range}&what=incidents`,
    text: "Export incidents CSV", download: "" });
  const head = h("div", { class: "card", style: "margin-top:16px;display:flex;gap:12px;align-items:center;flex-wrap:wrap" },
    h("h3", {}, h("span", { text: `Summary · last ${state.range}` })),
    h("div", { style: "margin-left:auto;display:flex;gap:8px" }, dlFlows, dlInc));
  root.appendChild(head);

  const breakdown = s.attack_breakdown || [];
  const rows = breakdown.length ? breakdown.map((a) => h("tr", {},
    h("td", { text: a.label }), h("td", { text: fmtInt(a.count) }),
    h("td", { text: fmtScore(a.max_score) }), h("td", { text: fmtScore(a.avg_score) })))
    : [h("tr", {}, h("td", { colspan: "4" }, emptyState("No anomalies in this period")))];
  const table = h("table", {},
    h("thead", {}, h("tr", {}, ["Attack type", "Count", "Max score", "Avg score"].map((t) => h("th", { text: t })))),
    h("tbody", {}, rows));

  const talkers = (s.top_sources || []).map((t) => h("tr", {},
    h("td", { class: "mono", text: t.ip }), h("td", { text: fmtInt(t.count) })));
  const tTable = h("table", {},
    h("thead", {}, h("tr", {}, ["Source IP", "Flagged flows"].map((t) => h("th", { text: t })))),
    h("tbody", {}, talkers.length ? talkers : [h("tr", {}, h("td", { colspan: "2" }, emptyState("No data")))]));

  root.appendChild(h("section", { class: "page-grid cols-2", style: "margin-top:16px" },
    card("Attack breakdown", null, table),
    card("Top sources", null, tTable)));
  touchUpdated();
}

/* ---------------------------------------------------------------- users */
async function pageUsers() {
  const root = view();
  root.innerHTML = "";
  root.appendChild(skeletonCard());
  const data = await api(`/api/users?range=${state.range}&background=${state.showBackground ? 1 : 0}`);
  root.innerHTML = "";

  const items = data.users || [];
  const adConnected = !!data.ad_connected;
  const netClients = !!data.network_clients;

  // The MAC vendor is the only OS signal available without passive
  // fingerprinting; map it to a friendly OS family label.
  const OS_LABEL = {
    Apple: "Apple (iOS / macOS)", Microsoft: "Windows",
    "Microsoft (virtual)": "Windows (VM)", Google: "Android / ChromeOS",
    Intel: "Windows / Linux (Intel)", VMware: "VMware VM",
    VirtualBox: "VirtualBox VM", "QEMU/KVM": "QEMU/KVM VM",
    Parallels: "Parallels VM",
  };

  const rows = items.map((u) => {
    const act = h("div", { class: "row-actions" });
    if (u.status === "isolated") {
      act.appendChild(h("button", { class: "btn", text: "Release",
        onclick: (e) => releaseHost(u.ip, e.target) }));
    } else {
      act.appendChild(h("button", { class: "btn danger", text: "Isolate client",
        onclick: (e) => isolateClient(u.ip, e.target) }));
    }
    const os = u.device ? (OS_LABEL[u.device] || u.device) : "Unknown";
    return {
      __search: [u.user, u.ip, u.hostname, os].filter(Boolean).join(" ").toLowerCase(),
      user: u.user || "–", ip: u.ip || "–", os, device: u.device, act,
    };
  });

  const table = dataTable({
    id: "usersTable", rows, pageSize: 25, emptyText: "No users connected",
    columns: [
      { key: "user", label: "User", value: (r) => r.user },
      { key: "ip", label: "IP address", cls: "mono", value: (r) => r.ip,
        render: (r) => copyable(r.ip) },
      { key: "os", label: "Detected OS", value: (r) => r.os,
        render: (r) => h("span", { class: r.device ? "tag t-blu" : "tag t-gry", text: r.os }) },
      { key: "act", label: "Action", sortable: false, render: (r) => r.act },
    ],
  });

  const subtitle = adConnected
    ? `${items.length} connected directory user${items.length === 1 ? "" : "s"}`
    : (netClients
        ? `${items.length} client${items.length === 1 ? "" : "s"} connected to the monitored network`
        : "Only the account running this service is connected");
  const liveWarn = (state.health && state.health.dry_run === false)
    ? h("div", { class: "warn-box" },
        h("strong", { text: "LIVE isolation is enabled. " }),
        h("span", { text: "Isolating a client actually blocks it through the "
          + "firewall adapter. Only isolate devices on networks you own." }))
    : null;
  root.appendChild(card("Connected users", null,
    h("div", {}, liveWarn, table), subtitle));
  indexPalette(items.map((u) => ({
    kind: "client", label: u.ip, hint: u.user || u.hostname || "",
    go: () => { state.siteFilter = u.ip; location.hash = "#/traffic"; },
  })));
  applySearch();
  touchUpdated();
}

/* -------------------------------------------------------------- traffic */
async function pageTraffic() {
  const root = view();
  root.innerHTML = "";
  root.appendChild(h("section", { class: "grid g1" },
    skeletonChart(true),
    skeletonChart(true)));
  const [traffic, proto, talkers, hours, domains, visits, sites, blocks,
         lockouts, failures] = await Promise.allSettled([
    api(`/api/traffic?range=${state.range}`),
    api(`/api/protocol-split?range=${state.range}`),
    api(`/api/top-talkers?range=${state.range}`),
    api(`/api/alerts-by-hour?range=${state.range}`),
    api(`/api/domains?range=${state.range}&limit=100&background=${state.showBackground ? 1 : 0}`),
    api(`/api/visited-sites?range=${state.range}&limit=100`),
    api(`/api/traffic/sites?range=${state.range}&limit=300&background=${state.siteBackground ? 1 : 0}`),
    api("/api/blocklist"),
    api(`/api/ad/lockouts?range=${state.range}`),
    api(`/api/ad/failures?range=${state.range}`),
  ]);
  root.innerHTML = "";

  /* 1 ── throughput (top) */
  if (traffic.status === "fulfilled") {
    root.appendChild(card("Network traffic", traffic.value.unit || "Mbps",
      h("div", { class: "chart big" }, h("canvas", { id: "cTrafficBig" })),
      "Inbound vs outbound throughput"));
    renderTraffic("cTrafficBig", traffic.value);
  } else {
    root.appendChild(card("Network traffic", null, emptyState("Traffic data unavailable")));
  }

  /* 2 ── websites visited by clients */
  const siteItems = sites.status === "fulfilled" ? (sites.value.items || []) : [];
  const blockItems = blocks.status === "fulfilled" ? (blocks.value.items || []) : [];
  const sitesCard = card("Websites visited by clients", null,
    h("div", { id: "sitesSlot" }, sitesBody(siteItems, state.siteFilter || "")),
    "Sites grouped from DNS/TLS SNI - domain names only; not verified visits");
  const blocksCard = card("Blocklist", null,
    h("div", { id: "blocklistSlot" }, blocksBody(blockItems, clientsFrom(siteItems))),
    "Blocking example.com also blocks every subdomain (a.example.com).");
  root.appendChild(h("h2", { class: "section-title", text: "Websites" }));
  root.appendChild(h("section", { class: "page-grid cols-2" }, sitesCard, blocksCard));

  /* 3 ── authentication traffic */
  const lockItems = lockouts.status === "fulfilled" ? (lockouts.value.items || []) : [];
  const failItems = failures.status === "fulfilled" ? (failures.value.items || []) : [];
  const lockTotal = lockouts.status === "fulfilled"
    ? (lockouts.value.total ?? lockItems.length) : 0;
  const failTotal = failItems.reduce((a, e) => a + (Number(e.count) || 0), 0);
  const authHosts = new Set(failItems.map((e) => e.src_ip).filter(Boolean)).size;
  const lockRows = lockItems.length
    ? lockItems.map((e) => h("tr", {
        dataset: { search: [e.account, e.host, e.src_ip].join(" ").toLowerCase() },
      },
        h("td", { class: "mono", text: fmtClock(e.ts) }),
        h("td", { text: e.account || "–" }),
        h("td", { text: e.host || "–" }),
        h("td", { class: "mono", text: e.src_ip || "–" })))
    : [h("tr", {}, h("td", { colspan: "4" }, emptyState("No lockouts in this range")))];
  const lockTable = h("table", {},
    h("thead", {}, h("tr", {}, ["Time", "Account", "Host", "Source IP"].map((t) => h("th", { text: t })))),
    h("tbody", {}, lockRows));
  const failRows = failItems.length
    ? failItems.map((e) => h("tr", {},
        h("td", { class: "mono", text: e.src_ip || "–" }),
        h("td", { text: fmtInt(e.count) }),
        h("td", { text: fmtClock(e.last_seen) })))
    : [h("tr", {}, h("td", { colspan: "3" }, emptyState("No failed logons")))];
  const failTable = h("table", {},
    h("thead", {}, h("tr", {}, ["Source IP", "Failures", "Last seen"].map((t) => h("th", { text: t })))),
    h("tbody", {}, failRows));
  root.appendChild(h("h2", { class: "section-title", text: "Authentication" }));
  root.appendChild(h("div", { class: "kpi-mini", style: "margin-bottom:16px;grid-template-columns:repeat(3,1fr)" },
    miniKpi("Lockouts", fmtInt(lockTotal)),
    miniKpi("Failed logons", fmtInt(failTotal)),
    miniKpi("Source hosts", fmtInt(authHosts))));
  root.appendChild(h("section", { class: "page-grid cols-2" },
    card("Lockouts", null, lockTable, "Accounts locked out · Windows event 4740"),
    card("Failed-logon sources", null, failTable, "Hosts producing failed authentications")));

  /* 4 ── everything else */
  const donutCard = card("Protocol split", "bytes",
    h("div", { class: "chart", style: "max-width:620px;margin:0 auto" },
      h("canvas", { id: "cProto" })), "Share of transferred bytes");
  if (proto.status === "fulfilled") {
    const pitems = proto.value.items || [];
    if (pitems.length) {
      setChart("cProto", {
        type: "doughnut",
        data: { labels: pitems.map((i) => i.label),
          datasets: [{ data: pitems.map((i) => i.count),
            backgroundColor: [BLUE, VIO, GRN, AMB, RED, BLUE_SOFT], borderWidth: 3, borderColor: CARD_COL }] },
        options: { ...baseOptions(), cutout: "66%",
          plugins: { legend: { position: "right", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } } } },
      });
    } else donutCard.querySelector(".chart").replaceWith(emptyState("No traffic yet"));
  }

  /* Packet-derived data is explicitly network contact; only the browser-backed API can populate visits. */
  const domainsCard = domains.status === "fulfilled"
    ? card("Network contacts", `${fmtInt(domains.value.tracked ?? 0)} observed`,
        h("div", {}, itemsTable(domains.value.items || [])),
        "DNS, TLS SNI, HTTP Host, and Suricata evidence. This does not prove a user visited a site.")
    : card("Network contacts", null, emptyState("Network contact data unavailable"));
  const visitItems = visits.status === "fulfilled" ? (visits.value.items || []) : [];
  const visitTable = visitItems.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["Verified site", "Browser", "Foreground time", "Media", "First seen", "Last seen"].map(x=>h("th",{text:x})))),
    h("tbody", {}, visitItems.map(v=>h("tr",{},
      h("td",{text:`${v.domain} · ${v.status || "inactive"}`}), h("td",{text:v.browser || "unknown"}),
      h("td",{text:`${Math.round(v.active_seconds || 0)}s`}),
      h("td",{text:(v.playback_seconds || 0)>=10 ? `Video playback active · ${Math.floor(v.playback_seconds)}s${v.provider_domain ? ` · ${v.provider_domain}`:""}`:"No verified media"}),
      h("td",{text:fmtDateTime(v.first_seen)}), h("td",{text:fmtDateTime(v.last_seen)})))))
    : emptyState("Install and pair the browser extension to verify active website visits. Network contacts alone cannot establish a visit.");
  const visitsCard = card("Verified website visits", null, visitTable,
    "Source: paired browser activity telemetry only. A visit does not prove human attention.");

  root.appendChild(h("h2", { class: "section-title", text: "More" }));
  root.appendChild(h("section", { class: "page-grid cols-2", style: "margin-bottom:16px" },
    donutCard,
    card("Alerts by hour", null, h("div", { class: "chart" }, h("canvas", { id: "cHour2" })),
      "ML model vs Suricata signatures")));
  if (hours.status === "fulfilled") renderHours(hours.value, "cHour2");
  root.appendChild(h("section", { class: "page-grid cols-2", style: "margin-bottom:16px" },
    card("Top talkers", "by volume", h("div", {},
      talkersTable(talkers.status === "fulfilled" ? talkers.value.items : [])),
      "Hosts moving the most bytes"),
    visitsCard));
  root.appendChild(h("section", { class: "page-grid cols-2" },
    domainsCard,
    card("Top anomaly sources", null, h("div", { id: "topSrcSlot" }), "Flagged hosts in range")));
  startTrafficRefresh();

  try {
    const ts = await api(`/api/top-sources?range=${state.range}`);
    const slot = $("#topSrcSlot");
    if (slot) {
      const items = ts.items || [];
      if (!items.length) slot.appendChild(emptyState("No flagged sources yet"));
      else {
        const t = h("table", {}, h("thead", {}, h("tr", {}, ["IP", "Flagged"].map((x) => h("th", { text: x })))),
          h("tbody", {}, items.map((i) => h("tr", {},
            h("td", { class: "mono", text: i.ip }), h("td", { text: fmtInt(i.count) })))));
        slot.appendChild(t);
        wrapTables(slot);
      }
    }
  } catch (_) { /* non-fatal */ }
  touchUpdated();
}

function clientsFrom(items) {
  return Array.from(new Set(items.map((i) => i.src_ip))).sort();
}

/* Body of the "Websites visited by clients" card (re-rendered on refresh). */
function sitesBody(items, filter) {
  const clients = clientsFrom(items);
  const filterSel = h("select", { class: "pill", "aria-label": "Filter by client" },
    h("option", { value: "", text: "All clients" }),
    ...clients.map((c) => h("option", { value: c, text: c })));
  filterSel.value = filter || "";
  filterSel.addEventListener("change", () => {
    state.siteFilter = filterSel.value;
    const slot = $("#sitesSlot");
    if (slot) {
      slot.innerHTML = "";
      slot.appendChild(sitesBody(items, filterSel.value));
    }
  });
  const bgToggle = h("input", { type: "checkbox", "aria-label": "Show background domains" });
  bgToggle.checked = !!state.siteBackground;
  bgToggle.addEventListener("change", () => {
    state.siteBackground = bgToggle.checked;
    savePrefs();
    refreshTrafficSlots();
  });
  const wrap = h("div", {},
    h("div", { class: "sub", style: "margin-bottom:10px;font-weight:600",
      text: "Sites grouped from DNS/TLS SNI/HTTP Host - domain names only; not verified visits" }),
    h("div", { class: "row-actions", style: "margin-bottom:10px;flex-wrap:wrap" },
      filterSel,
      h("label", { class: "pill", style: "display:inline-flex;align-items:center;gap:6px;cursor:pointer" },
        bgToggle, h("span", { text: "Show background (OS/CDN/tracking)" }))),
    sitesTable(items, filter || ""));
  return wrap;
}

const EVIDENCE_LABEL = { http: "HTTP Host", sni: "TLS SNI", dns: "DNS", suricata: "DNS", packet: "Packet" };
const EVIDENCE_TAG = { http: "t-grn", sni: "t-blu", dns: "t-gry", suricata: "t-gry", packet: "t-gry" };

function sitesTable(items, filter) {
  const visible = filter ? items.filter((s) => s.src_ip === filter) : items;
  if (!visible.length) return emptyState("No sites captured yet");
  const rows = visible.map((s) => {
    const status = h("div", { class: "row-actions" });
    if (s.verified) status.appendChild(h("span", { class: "tag t-grn", text: "Verified" }));
    if (s.blocked) {
      status.appendChild(h("span", { class: "tag t-red", text: "Blocked" }));
      status.appendChild(h("button", { class: "btn mini", text: "Unblock",
        onclick: (e) => unblockDomain(s.domain, "all", e.target) }));
    } else {
      status.appendChild(h("span", { class: "tag t-grn", text: "Allowed" }));
      status.appendChild(h("button", { class: "btn mini", text: "Block",
        onclick: (e) => blockDomain(s.domain, "all", e.target) }));
      status.appendChild(h("button", { class: "btn mini", text: "Block for client",
        onclick: (e) => blockDomain(s.domain, s.src_ip, e.target) }));
    }
    const subs = s.subdomains || [];
    const siteCell = h("div", {},
      h("div", { class: "mono", text: s.domain }),
      subs.length > 1
        ? h("details", { class: "sub-dom" },
            h("summary", { text: `+${subs.length - 1} subdomain${subs.length - 1 === 1 ? "" : "s"}` }),
            h("div", { class: "sub-dom-list" },
              subs.map((d) => h("span", { class: "tag t-gry", text: d }))))
        : null);
    const clientCell = h("div", {},
      h("div", { class: "mono", text: s.src_ip }),
      s.mac ? h("div", { class: "flat", style: "font-size:11.5px", text: s.mac }) : null);
    const evidenceCell = h("span", { class: "tag " + (EVIDENCE_TAG[s.source] || "t-gry"),
      text: EVIDENCE_LABEL[s.source] || s.source || "packet" });
    return {
      __search: [s.src_ip, s.mac, s.domain, s.source, ...(subs || [])].filter(Boolean).join(" ").toLowerCase(),
      domain: s.domain, src_ip: s.src_ip, mac: s.mac, source: s.source,
      hits: s.hits, last_seen: s.last_seen, siteCell, clientCell, evidenceCell, status,
    };
  });
  return dataTable({
    id: "sitesTable", rows, pageSize: 25, emptyText: "No sites captured yet",
    columns: [
      { key: "domain", label: "Site", value: (r) => r.domain, render: (r) => r.siteCell },
      { key: "src_ip", label: "Client", value: (r) => r.src_ip, render: (r) => r.clientCell },
      { key: "source", label: "Evidence", value: (r) => r.source, render: (r) => r.evidenceCell },
      { key: "hits", label: "Hits", value: (r) => Number(r.hits) || 0, render: (r) => fmtInt(r.hits) },
      { key: "last_seen", label: "Last seen", value: (r) => r.last_seen || 0, render: (r) => fmtDateTime(r.last_seen) },
      { key: "status", label: "Status", sortable: false, render: (r) => r.status },
    ],
  });
}

/* Body of the Blocklist card: add form + entries with delete buttons. */
function blocksBody(items, clients) {
  const domainIn = h("input", { type: "text", placeholder: "example.com",
    "aria-label": "Domain to block" });
  const scopeSel = h("select", { "aria-label": "Block scope" },
    h("option", { value: "all", text: "All clients" }),
    ...clients.map((c) => h("option", { value: c, text: "Client " + c })));
  const addBtn = h("button", { class: "btn primary", text: "Add block",
    onclick: async () => {
      const domain = domainIn.value.trim();
      if (!domain) { toast("Enter a domain to block", true); return; }
      addBtn.disabled = true;
      try {
        await apiSend("POST", "/api/blocklist",
          { domain, scope: scopeSel.value, reason: "analyst block" });
        toast("Blocked: " + domain);
        refreshTrafficSlots();
      } catch (e) { toast(e.message, true); addBtn.disabled = false; }
    } });
  domainIn.addEventListener("keydown", (e) => { if (e.key === "Enter") addBtn.click(); });

  const rows = items.length
    ? items.map((b) => h("tr", {},
        h("td", { class: "mono", text: b.domain }),
        h("td", { text: b.scope === "all" ? "All clients" : b.scope }),
        h("td", { text: b.added_by || "–" }),
        h("td", { text: fmtDateTime(b.ts) }),
        h("td", {}, h("button", { class: "btn mini", text: "Delete",
          onclick: (e) => unblockDomain(b.domain, b.scope, e.target) }))))
    : [h("tr", {}, h("td", { colspan: "5" }, emptyState("No domains blocked")))];
  const table = h("table", {},
    h("thead", {}, h("tr", {}, ["Domain", "Scope", "Added by", "Added", "Action"]
      .map((t) => h("th", { text: t })))),
    h("tbody", {}, rows));
  return h("div", {},
    h("div", { class: "blocklist-form" }, domainIn, scopeSel, addBtn),
    h("div", { class: "table-wrap" }, table));
}

/* 5-second auto-refresh of the two traffic-page cards (same idea as the
   dashboard's softRefresh: only the slots are re-rendered, not the page). */
let trafficTimer = null;
function startTrafficRefresh() {
  clearInterval(trafficTimer);
  trafficTimer = setInterval(() => {
    if (state.route === "traffic" && !rendering) refreshTrafficSlots();
  }, 5000);
}
async function refreshTrafficSlots() {
  try {
    const [sites, blocks] = await Promise.all([
      api(`/api/traffic/sites?range=${state.range}&limit=300&background=${state.siteBackground ? 1 : 0}`),
      api("/api/blocklist"),
    ]);
    const siteItems = sites.items || [];
    const slot = $("#sitesSlot");
    if (slot) {
      slot.innerHTML = "";
      slot.appendChild(sitesBody(siteItems, state.siteFilter || ""));
    }
    const bslot = $("#blocklistSlot");
    if (bslot) {
      bslot.innerHTML = "";
      bslot.appendChild(blocksBody(blocks.items || [], clientsFrom(siteItems)));
    }
    touchUpdated();
  } catch (_) { /* transient - keep the last render */ }
}

function itemsTable(items) {
  if (!items.length) return emptyState("No domains captured yet");
  const rows = items.map((d) => h("tr", {
    dataset: { search: [d.domain, ...(d.clients || [])].join(" ").toLowerCase() },
  },
    h("td", { class: "mono", text: d.domain }),
    h("td", {}, h("span", { class: "tag t-blu", text: d.source || "packet" })),
    h("td", { text: fmtInt(d.count) }),
    h("td", { class: "mono", text: (d.clients || []).slice(0, 3).join(", ") || "–" }),
    h("td", { text: fmtDateTime(d.last_seen) })));
  return h("table", {},
    h("thead", {}, h("tr", {}, ["Domain", "Source", "Count", "Clients", "Last seen"]
      .map((t) => h("th", { text: t })))),
    h("tbody", {}, rows));
}

function talkersTable(items) {
  if (!items.length) return emptyState("No traffic yet");
  return h("table", {},
    h("thead", {}, h("tr", {}, ["Host", "Inbound MB", "Outbound MB", "Flows"].map((t) => h("th", { text: t })))),
    h("tbody", {}, items.map((t) => h("tr", {
      dataset: { search: String(t.ip).toLowerCase() },
      title: "Filter websites by this client",
      onclick: () => { state.siteFilter = String(t.ip); location.hash = "#/traffic"; },
    },
      h("td", { class: "mono", text: t.ip }),
      h("td", { text: (t.inbound_mb ?? 0).toFixed(1) }),
      h("td", { text: (t.outbound_mb ?? 0).toFixed(1) }),
      h("td", { text: fmtInt(t.flows) })))));
}

/* ----------------------------------------------------------- simulation */
const SIM_SCENARIOS = [
  ["all", "Full battery", "Benign + Suricata alert + port scan + web attack + DoS burst + DNS anomaly (140 flows)"],
  ["benign", "Benign browsing", "Normal HTTP / DNS / TLS patterns - expect no incident"],
  ["port_scan", "Port scan", "TCP connect sweep across 40 ports"],
  ["web_attack", "Web attack", "SQLi / XSS / traversal probe requests"],
  ["dos_burst", "DoS burst", "Rapid connect / close burst to one port"],
  ["dns_anomaly", "DNS anomaly", "High-rate DNS queries (tunnel / exfil signature)"],
  ["suricata_alert", "Suricata alert", "Injects one SIMULATE-prefixed eve.json alert"],
];

function simSafetyNote(topo) {
  const bits = [
    "Traffic uses RFC 5737 TEST-NET-1 (192.0.2.x) only - never a real address.",
    "dry-run is forced - no firewall is ever touched from the dashboard.",
    "Every run verifies its checks, then purges all test rows and releases test rules.",
  ];
  if (topo && topo.inline_effective === false && topo.dry_run === false) {
    bits.unshift("Isolation is LIVE but advisory here: " + (topo.note || ""));
  }
  return bits;
}

function checkRow(c) {
  const ok = !!c.ok;
  return h("div", { class: "sim-check" + (ok ? " ok" : " fail") },
    h("span", { class: "sim-mark", text: ok ? "PASS" : "FAIL" }),
    h("span", { class: "sim-name", text: c.name }),
    h("span", { class: "sim-detail", text: c.detail || "" }));
}

function simResultRows(results) {
  if (!results.length) return null;
  return h("div", { class: "sim-results" }, results.map((r) => {
    const inc = r.incident;
    return h("div", { class: "sim-result" },
      h("span", { class: "sim-scen", text: r.scenario }),
      h("span", { class: "sim-stat", text: `flows ${r.flows}` }),
      h("span", { class: "sim-stat", text: `pkts ${r.packets}` }),
      inc ? h("span", { class: "sim-stat", text: `incident #${inc.id} ${inc.status}` })
          : h("span", { class: "sim-stat dim", text: "no incident" }),
      r.host_status ? h("span", { class: "tag " + (r.host_status === "isolated" ? "t-red" : "t-blu"),
        text: r.host_status }) : null,
      r.note ? h("span", { class: "sim-note", text: r.note }) : null);
  }));
}

function renderSimReport(body, rep) {
  body.innerHTML = "";
  const ok = rep.ok;
  const head = h("div", { class: "sim-head" + (ok ? " ok" : " fail") },
    h("span", { class: "sim-head-mark", text: ok ? "ALL CHECKS PASSED" : "CHECKS FAILED" }),
    h("span", { class: "sim-head-meta mono",
      text: `${rep.elapsed_s}s · ${rep.used_model ? "live model" : "forced scores"} · `
           + `${(rep.results || []).reduce((n, r) => n + r.flows, 0)} flows` }));
  body.appendChild(head);
  body.appendChild(simResultRows(rep.results || []) || h("div", { class: "sub", text: "no scenario results" }));

  const checks = (rep.checks || []).map(checkRow);
  body.appendChild(card("Verification checks", null, h("div", { class: "sim-checks" }, checks)));

  const cl = rep.cleanup || {};
  const purged = cl.purged_rows || {};
  const purgedTxt = Object.entries(purged)
    .filter(([, n]) => n > 0).map(([t, n]) => `${t} ${n}`).join(", ") || "none";
  const residualTxt = (cl.residual_after || []).length
    ? cl.residual_after.join(", ") : "none";
  const cleanupRows = [
    h("div", { class: "sim-clean-row" }, h("b", { text: "purged rows" }),
      h("span", { class: "mono", text: purgedTxt })),
    cl.released && cl.released.length
      ? h("div", { class: "sim-clean-row" }, h("b", { text: "released" }),
          h("span", { class: "mono", text: cl.released.join(" · ") }))
      : null,
    h("div", { class: "sim-clean-row" }, h("b", { text: "adapter" }),
      h("span", { text: cl.adapter_cleanup || "n/a" })),
    h("div", { class: "sim-clean-row" }, h("b", { text: "residual rules" }),
      h("span", { class: "mono", text: residualTxt })),
  ];
  const cleanupCard = card("Cleanup", "guaranteed", h("div", { class: "sim-cleanup" }, cleanupRows));
  body.appendChild(cleanupCard);
}

async function pageSimulate() {
  const root = view();
  root.innerHTML = "";

  let topo = null;
  try { topo = await api("/api/topology"); } catch (_) { /* non-fatal */ }

  const safety = h("div", { class: "sim-safety" },
    h("svg", { viewBox: "0 0 24 24" },
      h("path", { d: "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3z" })),
    h("div", {}, h("b", { text: "Safe by design" }),
      simSafetyNote(topo).map((t) => h("div", { text: t }))));
  root.appendChild(safety);

  /* ---- controls ---- */
  let chosen = "all";
  const scenarioCards = h("div", { class: "sim-scenarios" },
    SIM_SCENARIOS.map(([id, label, desc]) =>
      h("button", { type: "button", class: "sim-scen-card" + (id === chosen ? " sel" : ""),
        dataset: { id },
        onclick: (e) => {
          chosen = id;
          $$(".sim-scen-card").forEach((c) =>
            c.classList.toggle("sel", c.dataset.id === id));
        } },
        h("span", { class: "sim-scen-name", text: label }),
        h("span", { class: "sim-scen-desc", text: desc }))));
  root.appendChild(scenarioCards);

  const scoreIn = h("input", { type: "number", class: "sim-score",
    min: "0", max: "1", step: "0.05", placeholder: "model",
    title: "Optional: force this attack score on every simulated flow" });
  const runBtn = h("button", { class: "btn primary", type: "button", text: "Run simulation" });
  const cleanBtn = h("button", { class: "btn danger", type: "button", text: "Clean up leftovers" });

  const controls = card("Run a scenario", "POST /api/simulate/run", h("div", { class: "sim-controls" },
    h("div", { class: "form-row" },
      h("label", {}, h("span", { text: "Forced score" }),
        h("span", { class: "hint",
          text: "Blank = score with the live ML model (needs the model). A number 0..1 forces the policy path deterministically - e.g. 0.9 isolates, 0.7 awaits approval, 0.3 logs only." })),
      scoreIn),
    h("div", { class: "row-actions" }, runBtn, cleanBtn)));
  root.appendChild(controls);

  const reportBody = h("div", { id: "simReport" });
  root.appendChild(reportBody);
  touchUpdated();

  async function doRun() {
    runBtn.disabled = true;
    runBtn.textContent = "Running…";
    scoreIn.disabled = true;
    try {
      const score = scoreIn.value === "" ? null : parseFloat(scoreIn.value);
      const rep = await apiSend("POST", "/api/simulate/run",
        { scenario: chosen, score });
      renderSimReport(reportBody, rep);
      toast(rep.ok ? "Simulation passed - all checks green"
                   : "Simulation finished with failing checks", !rep.ok);
    } catch (e) {
      reportBody.innerHTML = "";
      reportBody.appendChild(h("div", { class: "danger-box",
        text: e.message || String(e) }));
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Run simulation";
      scoreIn.disabled = false;
      touchUpdated();
    }
  }

  async function doClean() {
    cleanBtn.disabled = true;
    try {
      const out = await apiSend("POST", "/api/simulate/cleanup", {});
      const purged = Object.entries(out.purged_rows || {})
        .filter(([, n]) => n > 0).map(([t, n]) => `${t} ${n}`).join(", ") || "none";
      toast(`Cleanup done - purged: ${purged} · residual test rules: `
        + ((out.residual_test_after || []).length || "none"));
      // refresh any visible report
      if ($("#simReport").children.length) doRun();
    } catch (e) {
      toast("Cleanup failed: " + e.message, true);
    } finally {
      cleanBtn.disabled = false;
    }
  }

  runBtn.addEventListener("click", doRun);
  cleanBtn.addEventListener("click", doClean);
}

/* ---------------------------------------------------------- AD page */
async function pageAd() {
  const root = view();
  root.innerHTML = "";
  root.appendChild(skeletonChart(true));
  const [activity, lockouts, failures] = await Promise.allSettled([
    api(`/api/ad/activity?range=${state.range}`),
    api(`/api/ad/lockouts?range=${state.range}`),
    api(`/api/ad/failures?range=${state.range}`),
  ]);
  root.innerHTML = "";
  const act = activity.status === "fulfilled" ? activity.value : null;

  root.appendChild(card("AD activity", null,
    h("div", { class: "chart big" }, h("canvas", { id: "cADBig" })),
    (act && act.demo ? "Successful, failed and locked-out authentications · mock provider"
                     : "Successful, failed and locked-out authentications")));

  const lockItems = lockouts.status === "fulfilled" ? (lockouts.value.items || []) : [];
  const lockRows = lockItems.length
    ? lockItems.map((e) => h("tr", {
        dataset: { search: [e.account, e.host, e.src_ip].join(" ").toLowerCase() },
      },
        h("td", { class: "mono", text: fmtClock(e.ts) }),
        h("td", { text: e.account || "–" }),
        h("td", { text: e.host || "–" }),
        h("td", { class: "mono", text: e.src_ip || "–" })))
    : [h("tr", {}, h("td", { colspan: "4" }, emptyState("No lockouts in this range")))];
  const lockTable = h("table", {},
    h("thead", {}, h("tr", {}, ["Time", "Account", "Host", "Source IP"].map((t) => h("th", { text: t })))),
    h("tbody", {}, lockRows));

  const failItems = failures.status === "fulfilled" ? (failures.value.items || []) : [];
  const failRows = failItems.length
    ? failItems.map((e) => h("tr", {},
        h("td", { class: "mono", text: e.src_ip || "–" }),
        h("td", { text: fmtInt(e.count) }),
        h("td", { text: fmtClock(e.last_seen) })))
    : [h("tr", {}, h("td", { colspan: "3" }, emptyState("No failed logons")))];
  const failTable = h("table", {},
    h("thead", {}, h("tr", {}, ["Source IP", "Failures", "Last seen"].map((t) => h("th", { text: t })))),
    h("tbody", {}, failRows));

  const lockTotal = lockouts.status === "fulfilled"
    ? (lockouts.value.total ?? lockItems.length) : null;
  root.appendChild(h("section", { class: "page-grid cols-2", style: "margin-top:16px" },
    card("Lockouts", lockTotal === null ? null : fmtInt(lockTotal), lockTable,
      "Accounts locked out in this range · Windows event 4740"),
    card("Failed-logon sources", null, failTable, "Hosts producing failed authentications")));

  if (act) renderAd("cADBig", act);
  applySearch();
  touchUpdated();
}

/* ------------------------------------------------------------ settings */
async function pageSettings() {
  const root = view();
  root.innerHTML = "";
  root.appendChild(skeletonCard());
  const [sett, topoRes, browserRes] = await Promise.allSettled([
    api("/api/settings"),
    api("/api/topology"),
    api("/api/browser/status"),
  ]);
  root.innerHTML = "";
  const s = sett.value;
  const topo = topoRes.status === "fulfilled" ? topoRes.value : null;
  const browserStatus = browserRes.status === "fulfilled" ? browserRes.value : { status: "disconnected" };

  const num = (id, value, step, min, max) => h("input", {
    type: "number", id, value: String(value), step: String(step),
    min: min !== undefined ? String(min) : null, max: max !== undefined ? String(max) : null,
  });
  const row = (label, hint, control) => h("div", { class: "form-row" },
    h("label", {}, h("span", { text: label }), hint ? h("span", { class: "hint", text: hint }) : null),
    control);

  const alertIn = num("setAlert", s.thresholds.alert, 0.01, 0, 1);
  const isolateIn = num("setIsolate", s.thresholds.isolate, 0.01, 0, 1);
  const minFlows = num("setMinFlows", s.policy.min_flagged_flows, 1, 1, 100);
  const windowIn = num("setWindow", s.policy.window_s, 1, 5, 3600);
  const ttlIn = num("setTtl", s.response.isolation_ttl_min, 1, 1, 1440);
  const whitelist = h("input", { type: "text", id: "setWhitelist",
    value: (s.response.whitelist || []).join(", "), placeholder: "10.0.0.1, 10.0.0.2" });
  const dryRun = h("input", { type: "checkbox", id: "setDryRun" });
  dryRun.checked = !!s.response.dry_run;
  const webhook = h("input", { type: "password", id: "setWebhook", placeholder:
    s.notifications.webhook_configured ? "(configured - type to replace)" : "https://hooks.slack.com/…" });
  const iface = h("input", { type: "text", id: "setIface", value: s.capture.interface });
  const subnet = h("input", { type: "text", id: "setSubnet", value: s.capture.monitored_subnet });
  const adapter = h("select", { id: "setAdapter" },
    ...["noop", "linux_nft", "windows_firewall"].map((a) =>
      h("option", { value: a, text: a + (s.response.adapter === a ? " (current)" : "") })));
  adapter.value = s.response.adapter;

  const dryWarn = h("div", { class: "warn-box hidden", id: "dryWarn" });
  const renderDryWarn = () => {
    if (dryRun.checked) { dryWarn.classList.add("hidden"); return; }
    dryWarn.classList.remove("hidden");
    dryWarn.textContent = "";
    dryWarn.appendChild(h("strong", { text: "Live isolation enabled. " }));
    dryWarn.appendChild(document.createTextNode(
      "SentinelNet will actually block hosts via " + s.response.adapter +
      " when a flow scores above B. Only enable this on networks you own or are authorised to test."));
  };
  dryRun.addEventListener("change", renderDryWarn);

  const thresholdCard = card("Detection thresholds", null, h("div", {},
    row("Alert threshold (A)", "Medium confidence: create an incident awaiting analyst approval.", alertIn),
    row("Isolate threshold (B)", "High confidence: auto-isolate unless whitelisted or in dry-run.", isolateIn),
    dryWarn));

  const policyCard = card("Response policy", null, h("div", {},
    row("Flagged flows required", "Do not act on a single flow - require N flagged flows from one source…", minFlows),
    row("…within window (seconds)", "…inside this time window before escalating.", windowIn),
    row("Isolation TTL (minutes)", "Isolation auto-expires after this long.", ttlIn),
    row("Whitelist", "IPs never auto-isolated (gateway, DC, DNS, the monitor itself).", whitelist),
    row("Response adapter", "Where the block is applied. noop logs only.", adapter),
    row("Dry run", "Default ON. Logs what it would do without touching a firewall.", h("div", { class: "switch" }, dryRun, h("span"))),
    h("div", { class: "row-actions", style: "padding-top:12px" },
      h("button", { class: "btn primary", text: "Save settings", onclick: saveSettings }))));

  const notifyCard = card("Notifications", null, h("div", {},
    row("Webhook URL", "Slack/Discord webhook for isolation and approval events. Stored in config/env, never displayed.", webhook),
    h("div", { class: "row-actions" },
      h("button", { class: "btn", text: "Save webhook", onclick: saveSettings }))));

  const captureCard = card("Capture", null, h("div", {},
    row("Interface", "tshark -D on the monitor host lists valid names (\\Device\\NPF_{GUID} on Windows).", iface),
    row("Monitored subnet", "Used to classify inbound vs outbound traffic.", subnet),
    row("Platform", null, h("span", { class: "chip", text: s.platform })),
    row("Directory provider", null, h("span", { class: "chip", text: s.directory.provider })),
    h("div", { class: "row-actions", style: "padding-top:12px" },
      h("button", { class: "btn", text: "Save capture", onclick: saveSettings }))));

  const pairingStatus = h("div", { class: "sub", text: browserStatus.status === "connected"
    ? `Extension connected · ${browserStatus.last_message_utc || ""}`
    : "Extension disconnected. Only paired browser telemetry creates verified visits." });
  const browserCard = card("Browser-verified visits", null, h("div", {},
    h("p", { class: "sub", text: "Install the user-controlled SentinelNet connector. It sends domain-level active-tab/focus/visibility and measured media state; not URL paths, titles, page content, forms, or credentials." }),
    pairingStatus,
    h("div", { class: "row-actions", style: "padding-top:10px" }, h("button", { class: "btn", text: "Create one-time extension pairing code", onclick: async () => {
      try { const result = await apiSend("POST", "/api/browser/pair-code", {}); pairingStatus.textContent = `Pair in extension options: ${result.pairing_code} (expires in 5 minutes; single use)`; }
      catch (e) { pairingStatus.textContent = `Pairing code unavailable: ${e.message}`; }
    } }), h("button", {class:"btn",text:"Disconnect extension",onclick:async()=>{
      try { await apiSend("POST","/api/browser/disconnect",{}); pairingStatus.textContent="Extension disconnected."; }
      catch(e){pairingStatus.textContent=`Disconnect failed: ${e.message}`;}
    }}))));

  /* topology / isolation reachability - honest about where a block applies */
  const t = topo || {
    platform: s.platform, adapter: s.response.adapter, dry_run: s.response.dry_run,
    topology: s.response.topology, inline_effective: false,
    note: "topology unavailable", interface: s.capture.interface,
    monitored_subnet: s.capture.monitored_subnet,
  };
  const eff = !!t.inline_effective;
  const live = !t.dry_run;
  const advisory = live && !eff;
  const reach = eff
    ? h("span", { class: "tag t-grn", text: "Blocks the client (inline)" })
    : (live
        ? h("span", { class: "tag t-amb", text: "Advisory only - client not cut off" })
        : h("span", { class: "tag t-gry", text: "Dry-run - nothing blocked" }));
  const modeChip = live
    ? h("span", { class: "chip live", text: "LIVE" })
    : h("span", { class: "chip", text: "dry-run" });
  const topoWarn = advisory
    ? h("div", { class: "warn-box" },
        h("strong", { text: "Isolation is advisory only here. " }),
        h("span", { text: t.note ||
          "This monitor is not in the client's traffic path, so a firewall rule "
            + "changes state/audit but does not cut the client off. Set "
            + "response.topology: inline only if this host carries the client's traffic." }))
    : null;
  const topologyCard = card("Topology & isolation reach", null, h("div", {},
    row("Monitor platform", null, h("span", { class: "chip", text: t.platform || "–" })),
    row("Response adapter", null, h("div", { class: "row-actions", style: "gap:8px" },
      h("span", { class: "chip", text: t.adapter || "–" }), modeChip)),
    row("Monitor position", "auto = let the adapter decide · passive = mirror/SPAN · inline = this host is the client's gateway.",
      h("div", { class: "row-actions", style: "gap:8px" },
        h("span", { class: "chip", text: t.topology || "auto" }), reach)),
    row("Capture interface", null, h("span", { class: "chip", text: t.interface || "–" })),
    row("Monitored subnet", null, h("span", { class: "chip", text: t.monitored_subnet || "–" })),
    h("div", { class: "sub", style: "margin-top:10px" },
      h("span", { class: "mono", text: t.note || "–" })),
    topoWarn));

  /* appearance: theme toggle (applies instantly, saved to config.yaml) */
  const themeSel = h("select", { id: "setTheme" },
    h("option", { value: "light", text: "Light" }),
    h("option", { value: "hacker", text: "Hacker (dark + neon green)" }));
  themeSel.value = (s.ui && s.ui.theme) || currentTheme();
  themeSel.addEventListener("change", () => {
    setTheme(themeSel.value);
    toast(themeSel.value === "hacker" ? "Theme: hacker" : "Theme: light");
  });
  const themeRow = row("Dashboard theme",
    "Dark neon-green terminal look. Applied instantly and persisted to config.yaml (ui.theme).",
    themeSel);
  /* native window: persisted now, but only takes effect on the next start */
  const winChk = h("input", { type: "checkbox", id: "setNativeWin" });
  winChk.checked = !(s.ui && s.ui.native_window === false);
  winChk.addEventListener("change", async () => {
    try {
      await apiSend("PUT", "/api/settings", { ui: { native_window: winChk.checked } });
      toast(winChk.checked
        ? "Native window ON - applies on next start"
        : "Browser tab mode - applies on next start");
    } catch (e) {
      winChk.checked = !winChk.checked;
      toast("Save failed: " + e.message, true);
    }
  });
  const winRow = row("Native window",
    "Open the dashboard in its own OS window, no browser chrome. Applies on next start (config.yaml ui.native_window).",
    h("div", { class: "switch" }, winChk, h("span")));
  const themeCard = card("Appearance", null, h("div", {}, themeRow, winRow));

  root.appendChild(h("section", { class: "page-grid" }, themeCard, thresholdCard, policyCard,
    notifyCard, captureCard, topologyCard, browserCard));
  renderDryWarn();
  touchUpdated();

  async function saveSettings() {
    const payload = {
      thresholds: { alert: parseFloat(alertIn.value), isolate: parseFloat(isolateIn.value) },
      policy: { min_flagged_flows: parseInt(minFlows.value, 10), window_s: parseFloat(windowIn.value) },
      response: {
        whitelist: whitelist.value.split(",").map((x) => x.trim()).filter(Boolean),
        dry_run: dryRun.checked,
        isolation_ttl_min: parseInt(ttlIn.value, 10),
        adapter: adapter.value,
      },
      capture: { interface: iface.value.trim(), monitored_subnet: subnet.value.trim() },
    };
    const wh = webhook.value.trim();
    if (wh) payload.notifications = { webhook_url: wh };
    try {
      await apiSend("PUT", "/api/settings", payload);
      toast("Settings saved to config.yaml");
      render();
    } catch (e) {
      toast("Save failed: " + e.message, true);
    }
  }
}

/* --------------------------------------------------------------- router */
const routes = {
  dashboard: pageDashboard, reports: pageReports, users: pageUsers,
  traffic: pageTraffic, simulate: pageSimulate, ad: pageAd, settings: pageSettings,
};
const TITLES = pageMeta;

let rendering = false;
async function render() {
  const route = (location.hash.replace(/^#\/?/, "") || "dashboard").split("?")[0];
  state.route = routes[route] ? route : "dashboard";
  $$("#nav a.item, aside a.item").forEach((a) =>
    a.classList.toggle("active", a.dataset.route === state.route));
  const meta = TITLES[state.route];
  $("#pageTitle").textContent = meta.title;
  $("#pageSub").textContent = meta.sub;
  destroyCharts();
  rendering = true;
  try {
    await routes[state.route]();
    hideBanner();
  } catch (e) {
    showBanner(e.message || String(e));
  } finally {
    wrapTables(view());
    rendering = false;
  }
}
window.addEventListener("hashchange", render);

/* --------------------------------------------------------------- search */
function applySearch() {
  const q = state.search.trim().toLowerCase();
  $$("tr[data-search]").forEach((tr) => {
    tr.style.display = !q || tr.dataset.search.includes(q) ? "" : "none";
  });
}
$("#search").addEventListener("input", (e) => {
  state.search = e.target.value;
  applySearch();
});
$("#bellBtn").addEventListener("click", () => { location.hash = "#/dashboard"; });

/* build the command-palette index from whatever the current page loaded */
function indexPalette(entries) {
  state.paletteIndex = entries
    .filter((e) => e && e.label)
    .map((e) => ({ kind: e.kind || "item", label: String(e.label),
      hint: e.hint || "", go: e.go || (() => {}) }));
}

/* copy an IP / domain to the clipboard when its cell is clicked */
function copyable(text) {
  return h("span", { class: "copyable mono", title: "Click to copy",
    onclick: () => {
      navigator.clipboard && navigator.clipboard.writeText(text)
        .then(() => toast("Copied: " + text)).catch(() => {});
    }, text });
}

/* ---------------------------------------------------- sidebar collapse */
const SIDEBAR_KEY = "sentinelnet-sidebar";
function applySidebar(collapsed, save) {
  document.documentElement.classList.toggle("sidebar-collapsed", collapsed);
  const b = $("#sidebarToggle");
  if (b) {
    const label = collapsed ? "Expand sidebar" : "Collapse sidebar";
    b.setAttribute("aria-expanded", String(!collapsed));
    b.setAttribute("aria-label", label);
    b.title = label;
  }
  if (save) {
    try { localStorage.setItem(SIDEBAR_KEY, collapsed ? "collapsed" : "expanded"); }
    catch (_) { /* private mode */ }
  }
}
$("#sidebarToggle").addEventListener("click", () => {
  applySidebar(!document.documentElement.classList.contains("sidebar-collapsed"), true);
});
/* sync the button state with the pre-paint class (set in index.html) */
applySidebar(document.documentElement.classList.contains("sidebar-collapsed"), false);

/* ------------------------------------------------------- range selector */
const PREFS_KEY = "sentinelnet.prefs";
function savePrefs() {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify({
      range: state.range, siteFilter: state.siteFilter,
      siteBackground: state.siteBackground, showBackground: state.showBackground,
    }));
  } catch (_) { /* private mode */ }
}
function loadPrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(PREFS_KEY) || "{}");
    if (["1h", "6h", "24h", "7d"].includes(p.range)) state.range = p.range;
    if (typeof p.siteFilter === "string") state.siteFilter = p.siteFilter;
    if (typeof p.siteBackground === "boolean") state.siteBackground = p.siteBackground;
    if (typeof p.showBackground === "boolean") state.showBackground = p.showBackground;
    $("#rangeSel").value = state.range;
    $("#bgToggle").checked = state.showBackground;
  } catch (_) { /* ignore */ }
}
loadPrefs();
/* icon-only sidebar (<1279px) still needs an accessible name */
$$("aside a.item").forEach((a) => {
  const label = a.querySelector("span");
  if (label) {
    const t = label.textContent.trim();
    a.setAttribute("aria-label", t);
    a.title = t;
  }
});
$("#rangeSel").addEventListener("change", (e) => {
  state.range = e.target.value;
  savePrefs();
  render();
});
$("#refreshBtn").addEventListener("click", () => render());
$("#bgToggle").addEventListener("change", (e) => {
  state.showBackground = e.target.checked;
  savePrefs();
  render();
});

/* ----------------------------------------------------------- websocket */
let ws = null, wsRetry = 1000, kpiTimer = null;
function connectWs() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  try {
    ws = new WebSocket(`${proto}://${location.host}/ws/live`);
  } catch (e) {
    setTimeout(connectWs, 3000);
    return;
  }
  ws.onopen = () => { wsRetry = 1000; };
  ws.onclose = () => { setTimeout(connectWs, Math.min(wsRetry, 15000)); wsRetry *= 2; };
  ws.onerror = () => { try { ws.close(); } catch (_) {} };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (e) { return; }
    handleLive(msg);
  };
}

function handleLive(msg) {
  switch (msg.type) {
    case "hello":
      if (msg.data.health) updateStatusBox(msg.data.health);
      if (msg.data.thresholds) state.thresholds = msg.data.thresholds;
      state.demo = !!msg.data.demo;
      $("#demoBadge").classList.toggle("hidden", !state.demo);
      touchUpdated();
      break;
    case "health":
      updateStatusBox(msg.data);
      break;
    case "kpi":
      touchUpdated(msg.data.ts);
      // refresh dashboard numbers without a full re-render
      if (state.route === "dashboard" && !rendering) {
        clearTimeout(kpiTimer);
        kpiTimer = setTimeout(softRefresh, 1200);
      }
      break;
    case "incident":
      // surface an advisory-only isolation honestly (LIVE rule that cannot cut
      // the client off, e.g. a passive mirror/SPAN monitor)
      {
        const inc = msg.data || {};
        if (inc.inline_effective === false && inc.src_ip) {
          toast(`Isolation of ${inc.src_ip} is ADVISORY ONLY - ${inc.topology_note || "monitor is not in the client's traffic path"}`);
        }
      }
      if (state.route === "dashboard" && !rendering) {
        clearTimeout(kpiTimer);
        kpiTimer = setTimeout(softRefresh, 800);
      }
      break;
    case "settings":
      if (msg.data && msg.data.ui && msg.data.ui.theme) {
        applyTheme(msg.data.ui.theme);
        destroyCharts();
        if (!rendering) render();
      }
      break;
    default:
      touchUpdated();
  }
}

async function softRefresh() {
  if (state.route !== "dashboard") return;
  try {
    const s = await api(`/api/summary?range=${state.range}`);
    const row = $(".kpis");
    if (row) renderKpis(row, s);
    const inc = await api(`/api/incidents?range=${state.range}&limit=12`);
    const body = document.getElementById("incidentsBody");
    if (body) {
      body.innerHTML = "";
      renderIncidents(body, inc.items || []);
    }
    touchUpdated();
  } catch (e) { /* transient */ }
}

/* ---------------------------------------------------------------- boot */
async function boot() {
  try {
    const health = await api("/api/health");
    updateStatusBox(health);
    hideBanner();
  } catch (e) {
    showBanner("Backend not reachable: " + e.message);
    updateStatusBox({ status: "down", components: {}, dry_run: true, demo: false });
  }
  /* server-side theme (config.yaml) wins over the localStorage guess */
  try {
    const s = await api("/api/settings");
    if (s.ui && s.ui.theme) applyTheme(s.ui.theme);
  } catch (_) { /* keep whatever the inline script applied */ }
  await render();
  connectWs();
  setInterval(async () => {
    try {
      const health = await api("/api/health");
      updateStatusBox(health);
      hideBanner();
    } catch (e) {
      showBanner("Backend not reachable: " + e.message);
    }
  }, 30000);
}
boot();
