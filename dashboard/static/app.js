// Chokidaar admin dashboard.
//
// Everything shown here that comes from the request log (paths, queries, IPs,
// reasons, rule patterns) is attacker-controlled. It is only ever put on the
// page with textContent or setAttribute on safe attributes, never as markup.
"use strict";

const TOKEN_KEY = "chokidaar-admin-token";
const THEME_KEY = "chokidaar-theme";
const REFRESH_MS = 5000;
const PAGE_SIZE = 100;
const RECENT_SIZE = 8;
const RISK_STEP = 25;
const LONG_TEXT = 2000;
const SVG_NS = "http://www.w3.org/2000/svg";

// Only these become class names or labels; anything else is shown as plain text.
const DECISIONS = {
  allow: { label: "Allowed", glyph: "●", cls: "allow" },
  block: { label: "Blocked", glyph: "■", cls: "block" },
  flagged: { label: "Flagged", glyph: "▲", cls: "flagged" },
  rate_limited: { label: "Rate-limited", glyph: "◆", cls: "rate_limited" },
};
const STATUSES = { pending: "Pending", approved: "Approved", rejected: "Rejected" };
const ATTACKS = {
  sqli: "SQL injection", xss: "Cross-site scripting",
  traversal: "Path traversal", cmdi: "Command injection",
};
const PAGES = {
  overview: ["01 — Monitor", "Overview"],
  requests: ["02 — Investigate", "Requests"],
  risk: ["02 — Investigate", "Risk analysis"],
  rules: ["03 — Improve", "Rule suggestions"],
};

const state = {
  page: "overview",
  riskTab: "ip",
  paused: false,
  recentIp: "",
  filters: { q: "", decision: "", ip: "" },
  pages: [],            // "before" ids of the older pages walked through
  rows: [],             // the request rows on screen
  selected: null,       // the row open in the details panel
  riskLimit: RISK_STEP,
  riskSort: { key: "risk", down: true },
  riskData: null,
  suggestions: [],
  status: "pending",
  openPreview: null,
  previews: new Map(),  // proposal id -> preview, "loading" or {error}
  suggestEnabled: null,
  generating: false,
  rules: null,          // rule id -> rule
  lastGood: null,
};

let memoryToken = null;
let refreshTimer = null;
let refreshing = false;
let refreshAgain = false;

// ---- small helpers ----

const $ = (id) => document.getElementById(id);

// Create an element; `text` is always set as plain text.
function el(tag, { cls, text, attrs, on } = {}, children = []) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  if (on) for (const [k, v] of Object.entries(on)) node.addEventListener(k, v);
  for (const child of children) if (child) node.append(child);
  return node;
}

function svg(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  for (const child of children) node.append(child);
  return node;
}

function svgText(attrs, text) {
  const node = svg("text", attrs);
  node.textContent = String(text);
  return node;
}

// Replace a node's children only when what they show has changed, so a refresh
// does not steal focus or restart animations. Returns true if it replaced them.
function show(node, signature, build) {
  const key = JSON.stringify(signature);
  if (node.dataset.key === key) return false;
  node.dataset.key = key;
  node.replaceChildren(...build());
  return true;
}

function replay(node, cls) {
  node.classList.remove(cls);
  void node.getBoundingClientRect();
  node.classList.add(cls);
}

const fmtInt = (n) => Number(n || 0).toLocaleString();
const percent = (part, total) => (total ? (100 * part) / total : 0);
const fmtScore = (v) => (v === null || v === undefined ? "—" : Number(v).toFixed(2));
const lookup = (table, key) => (Object.prototype.hasOwnProperty.call(table, key) ? table[key] : null);
const attackName = (type) => lookup(ATTACKS, type) || String(type);

function clip(text) {
  const s = String(text);
  return s.length > LONG_TEXT ? `${s.slice(0, LONG_TEXT)}… ${fmtInt(s.length - LONG_TEXT)} more characters` : s;
}

function fmtWhen(ts) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  return d.toDateString() === new Date().toDateString()
    ? time : `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

function fmtAgo(ts) {
  const seconds = (Date.now() - new Date(ts).getTime()) / 1000;
  if (!ts || Number.isNaN(seconds)) return "";
  if (seconds < 90) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} d ago`;
}

const fmtHour = (d) => d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const tierOf = (score) => (score >= 80 ? "critical" : score >= 60 ? "high" : score >= 40 ? "medium" : "low");

function badge(decision) {
  const known = lookup(DECISIONS, decision);
  return el("span", { cls: `badge ${known ? known.cls : ""}` }, [
    known ? el("i", { text: known.glyph, attrs: { "aria-hidden": "true" } }) : null,
    el("span", { text: known ? known.label : decision }),
  ]);
}

// ---- token and API ----

function storage(kind) {
  try { return window[kind]; } catch { return null; }
}

function readStored(kind, key) {
  try { return storage(kind).getItem(key); } catch { return null; }
}

function writeStored(kind, key, value) {
  try {
    if (value) storage(kind).setItem(key, value);
    else storage(kind).removeItem(key);
  } catch { /* storage blocked: the value lives only for this page load */ }
}

function setToken(token) {
  memoryToken = token;
  writeStored("sessionStorage", TOKEN_KEY, token);
}

class Unauthorized extends Error {}

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { Authorization: `Bearer ${memoryToken}`, Accept: "application/json" },
    cache: "no-store",
  });
  if (response.status === 401) throw new Unauthorized();
  if (!response.ok) {
    let detail = "";
    try { detail = (await response.json()).detail; } catch { /* not JSON */ }
    throw new ApiError(response.status,
      typeof detail === "string" && detail ? detail : `${response.status} ${response.statusText}`);
  }
  return response;
}

async function api(path, options) {
  return (await request(path, options)).json();
}

function expireSession() {
  if (!memoryToken) return;
  setToken(null);
  stopRefresh();
  if ($("approve").open) $("approve").close();
  if (!$("expired").open) $("expired").showModal();
}

// ---- theme ----

function currentTheme() {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $("theme").querySelector("use").setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
  $("theme").setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
}

function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  const root = document.documentElement;
  root.classList.add("theming");
  applyTheme(next);
  writeStored("localStorage", THEME_KEY, next);
  setTimeout(() => root.classList.remove("theming"), 320);
}

// ---- sign in ----

function showLogin() {
  stopRefresh();
  closeDrawer(false);
  hideToast();
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = "";
  $("token").value = "";
  $("token").removeAttribute("aria-invalid");
  $("token").focus();
}

async function showApp() {
  $("login").hidden = true;
  $("app").hidden = false;
  route();
  startRefresh();
  try {
    const config = await api("/api/config");
    state.suggestEnabled = Boolean(config.suggest_enabled);
    $("model-state").textContent = state.suggestEnabled ? "Configured" : "Not configured";
    $("generate").hidden = !state.suggestEnabled;
    $("no-model").hidden = state.suggestEnabled;
    if (state.suggestEnabled && !$("gen-result").childElementCount) renderRun({ kind: "idle" });
  } catch (err) {
    if (err instanceof Unauthorized) expireSession();
  }
}

async function signIn(event) {
  event.preventDefault();
  const token = $("token").value.trim();
  if (!token) return;
  memoryToken = token;
  $("login-submit").disabled = true;
  $("login-label").textContent = "Checking…";
  $("login-error").textContent = "";
  try {
    await api("/api/summary");
    setToken(token);
    $("token").value = "";
    await showApp();
  } catch (err) {
    memoryToken = null;
    $("token").setAttribute("aria-invalid", "true");
    $("login-error").textContent = err instanceof Unauthorized
      ? "That token is not right. Check for extra spaces and try again."
      : `Could not reach the dashboard: ${err.message}`;
    $("token").focus();
  } finally {
    $("login-submit").disabled = false;
    $("login-label").textContent = "Sign in";
  }
}

function signOut() {
  setToken(null);
  showLogin();
}

// ---- routing ----

function route() {
  const [first, second] = location.hash.replace(/^#/, "").split("/");
  const page = lookup(PAGES, first) ? first : "overview";
  const tab = second === "endpoints" ? "endpoints" : "ip";
  const changed = page !== state.page;
  if (page === "risk" && tab !== state.riskTab) {
    state.riskLimit = RISK_STEP;
    state.riskData = null;
    $("risk-rows").replaceChildren();
    delete $("risk-rows").dataset.key;
  }
  state.page = page;
  state.riskTab = tab;
  if (page !== "requests") closeDrawer(false);
  for (const name of Object.keys(PAGES)) $(`view-${name}`).hidden = name !== page;
  if (changed) replay($(`view-${page}`), "enter");
  $("page-eyebrow").textContent = PAGES[page][0];
  $("page-title").textContent = PAGES[page][1];
  $("export-box").hidden = page !== "requests";
  $("risk-tabs").hidden = page !== "risk";
  for (const a of document.querySelectorAll("[data-nav]")) {
    const here = a.dataset.nav === page || a.dataset.nav === `${page}/${tab}`;
    if (here) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  for (const a of $("risk-tabs").querySelectorAll("a")) {
    a.setAttribute("aria-selected", String(a.dataset.risk === tab));
  }
  $("tip").hidden = true;
  if (memoryToken) refresh();
}

// ---- overview ----

function setMetric(id, value) {
  const node = $(id);
  if (node.textContent === value) return;
  const first = node.textContent === "—";
  node.textContent = value;
  if (!first) replay(node, "pulse");
}

function renderSummary(s) {
  const c = s.counts, total = s.total;
  setMetric("c-total", fmtInt(total));
  setMetric("c-allow", fmtInt(c.allow));
  setMetric("c-block", fmtInt(c.block));
  setMetric("c-flagged", fmtInt(c.flagged));
  setMetric("c-rate", fmtInt(c.rate_limited));
  setMetric("c-share", `${(Number(s.blocked_share) * 100).toFixed(1)}%`);
  const shares = { allow: c.allow, block: c.block, flagged: c.flagged, rate: c.rate_limited, share: c.block };
  for (const [name, n] of Object.entries(shares)) $(`m-${name}`).setAttribute("width", `${percent(n, total)}%`);
  for (const [name, n] of [["allow", c.allow], ["block", c.block], ["rate", c.rate_limited]]) {
    $(`s-${name}`).textContent = `${percent(n, total).toFixed(1)}% of traffic`;
  }
  let x = 0;
  $("mix-bar").replaceChildren(...Object.keys(DECISIONS).filter((d) => c[d] > 0).map((d) => {
    const width = percent(c[d], total);
    const rect = svg("rect", { class: `seg-${d}`, x: `${x}%`, y: 0, width: `${width}%`, height: "100%" });
    x += width;
    return rect;
  }));
  $("mix-legend").replaceChildren(...Object.entries(DECISIONS).map(([key, d]) =>
    el("span", {}, [
      el("i", { cls: d.cls === "rate_limited" ? "rate" : d.cls, text: d.glyph }),
      el("span", { text: d.label }),
      el("b", { text: `${percent(c[key], total).toFixed(1)}%` }),
    ])));
}

function niceMax(value) {
  const step = 10 ** Math.floor(Math.log10(Math.max(1, value)));
  for (const m of [1, 2, 4, 5, 10]) if (m * step >= value) return Math.max(2, m * step);
  return value;
}

function showTip(target, lines, warning) {
  const tip = $("tip");
  tip.replaceChildren(el("span", { cls: "eyebrow", text: lines[0] }),
    ...lines.slice(1).map(([k, v]) => el("div", {}, [el("span", { cls: "muted", text: k }), el("span", { text: v })])),
    ...(warning ? [el("div", { cls: "warn", text: warning })] : []));
  tip.hidden = false;
  const box = target.getBoundingClientRect(), own = tip.getBoundingClientRect();
  const left = Math.min(window.innerWidth - own.width - 8, Math.max(8, box.left + box.width / 2 - own.width / 2));
  tip.style.left = `${left}px`;
  tip.style.top = `${Math.max(8, box.top - own.height - 6)}px`;
}

function renderTimeline(hours) {
  const H = 268, top = 14, bottom = 26, plot = H - top - bottom;
  const peak = Math.max(0, ...hours.map((h) => h.requests));
  const max = niceMax(peak);
  const average = hours.reduce((sum, h) => sum + h.blocks, 0) / Math.max(1, hours.length);
  const unusual = (h) => average > 0 && h.blocks > 3 * average;
  const y = (v) => top + plot - (v / max) * plot;
  const range = (h) => {
    const from = new Date(h.hour);
    return `${fmtHour(from)}–${fmtHour(new Date(from.getTime() + 3600000))}`;
  };

  const first = !$("timeline").childElementCount;
  const changed = show($("timeline"), hours, () => {
    const slot = 94 / Math.max(1, hours.length);
    const nodes = [0, 0.5, 1].map((f) => svg("line", {
      class: f ? "gridline" : "baseline", x1: 0, x2: "94%", y1: y(f * max), y2: y(f * max),
    }));
    for (const f of [0, 0.5, 1]) {
      nodes.push(svgText({ x: "100%", y: y(f * max) + 4, "text-anchor": "end" }, fmtInt(f * max)));
    }
    hours.forEach((h, i) => {
      const x = i * slot, bar = { x: `${x + slot * 0.21}%`, width: `${slot * 0.58}%` };
      const group = svg("g", {
        class: "slot", tabindex: 0, role: "img",
        "aria-label": `${range(h)}: ${h.requests} requests, ${h.blocks} blocked`,
      });
      group.append(svg("rect", { class: "hit", x: `${x}%`, y: top, width: `${slot}%`, height: plot }));
      if (h.requests) group.append(svg("rect", { class: "bar-requests", ...bar, y: y(h.requests), height: top + plot - y(h.requests), rx: 2 }));
      if (h.blocks) group.append(svg("rect", { class: "bar-blocks", ...bar, y: y(h.blocks), height: top + plot - y(h.blocks) }));
      if (unusual(h)) group.append(svg("rect", { class: "anomaly", ...bar, y: y(h.requests) - 8, height: 3 }));
      if (i % 4 === 0) group.append(svgText({ x: `${x + slot / 2}%`, y: H - 6, "text-anchor": "middle" }, fmtHour(new Date(h.hour))));
      const details = [range(h), ["Requests", fmtInt(h.requests)],
        ["Blocked", `${fmtInt(h.blocks)} · ${Math.round(percent(h.blocks, h.requests))}%`]];
      const note = unusual(h) ? `▲ ${(h.blocks / average).toFixed(1)}× the usual blocks` : "";
      const open = () => showTip(group, details, note);
      for (const name of ["mouseenter", "focus", "click"]) group.addEventListener(name, open);
      for (const name of ["mouseleave", "blur"]) group.addEventListener(name, () => { $("tip").hidden = true; });
      nodes.push(group);
    });
    return [svg("svg", { height: H, class: first ? "grow" : "", "aria-label": "Requests and blocked requests per hour, last 24 hours" }, nodes)];
  });
  if (!changed) return;

  const busiest = hours.reduce((a, b) => (b.requests > a.requests ? b : a), hours[0]);
  const worst = hours.reduce((a, b) => (b.blocks > a.blocks ? b : a), hours[0]);
  const count = hours.filter(unusual).length;
  const facts = [
    ["Peak blocks", fmtInt(worst.blocks), worst.blocks ? `${range(worst)} · ${Math.round(percent(worst.blocks, worst.requests))}% of that hour` : "nothing blocked", "block"],
    ["Busiest hour", fmtInt(busiest.requests), busiest.requests ? `${range(busiest)} · requests` : "no requests", ""],
    ["Hourly avg, blocked", average.toFixed(average < 10 ? 1 : 0), "baseline for anomalies", ""],
    ["Anomalous hours", fmtInt(count), "over 3× the hourly average", count ? "flagged" : ""],
  ];
  $("facts").replaceChildren(...facts.map(([k, v, s, cls]) => el("div", { cls: "fact" }, [
    el("span", { cls: "eyebrow", text: k }), el("strong", { cls, text: v }), el("small", { text: s }),
  ])));
}

function scoreCell(score) {
  const tier = tierOf(score);
  const bars = svg("svg", { "aria-hidden": "true" });
  for (let i = 0; i < 10; i += 1) {
    bars.append(svg("rect", { x: i * 6, y: 0, width: 3, height: 12, class: i < Math.round(score / 10) ? "on" : "" }));
  }
  return el("span", { cls: `score ${tier}` }, [
    el("strong", { text: score }), bars, el("span", { cls: "tier", text: tier }),
  ]);
}

function renderTopIps(rows, risk) {
  const scores = new Map(risk.rows.map((r) => [r.key, r.risk]));
  const max = Math.max(1, ...rows.map((r) => r.blocks));
  const data = rows.slice(0, 6).map((r) => ({ ...r, risk: scores.has(r.ip) ? scores.get(r.ip) : null }));
  show($("top-ips"), [data, state.recentIp], () => {
    if (!data.length) return [el("li", { cls: "placeholder", text: "No blocked requests yet" })];
    return data.map((r, i) => {
      const button = el("button", {
        attrs: { type: "button", "aria-pressed": state.recentIp === r.ip, title: "Show only this IP's recent requests" },
        on: { click: () => { state.recentIp = state.recentIp === r.ip ? "" : r.ip; refresh(); } },
      }, [
        el("span", { cls: "mono note", text: String(i + 1).padStart(2, "0") }),
        el("span", { cls: "who" }, [el("span", { text: r.ip }),
          svg("svg", { "aria-hidden": "true" }, [svg("rect", { width: `${percent(r.blocks, max)}%`, height: 2 })])]),
        el("span", { cls: "mono num", text: fmtInt(r.blocks), attrs: { title: "Blocked requests, all logged" } }),
        el("span", {
          cls: `mono num ${r.risk === null ? "muted" : tierOf(r.risk)}`, text: r.risk === null ? "—" : r.risk,
          attrs: { title: r.risk === null ? "No requests in the last 24 hours" : "Risk, last 24 hours" },
        }),
      ]);
      return el("li", {}, [button]);
    });
  });
}

function renderQueue(pending) {
  $("queue-count").textContent = `· ${pending.length} pending`;
  const newest = pending.slice(-3).reverse();
  show($("queue"), newest, () => {
    if (!newest.length) return [el("p", { cls: "placeholder", text: "Nothing waiting for review" })];
    return newest.map((p) => el("a", { cls: "queue-item", attrs: { href: "#rules" } }, [
      el("span", { cls: "mono note", text: `#${p.id}` }),
      el("span", {}, [el("span", { cls: "row spread-row" }, [el("strong", { text: attackName(p.attack_type) }), el("small", { text: fmtAgo(p.created_at) })]),
        el("code", { text: p.pattern })]),
    ]));
  });
}

// ---- request tables ----

function requestRow(r) {
  const target = r.query ? `${r.path}?${r.query}` : r.path;
  const bad = r.ml_score !== null && r.ml_score >= 0.5;
  return el("tr", { attrs: { "data-id": r.id } }, [
    el("td", { cls: "when", text: fmtWhen(r.ts) }),
    el("td", { cls: "source", text: r.ip ?? "—" }),
    el("td", { cls: "target", attrs: { title: clip(target) } }, [el("i", { text: r.method }), el("span", { text: clip(target) })]),
    el("td", { cls: "verdict-cell" }, [badge(r.decision)]),
    el("td", { cls: "rule", text: r.rule_id ?? "—" }),
    el("td", { cls: `num mlcell${bad ? " bad" : ""}`, text: fmtScore(r.ml_score) }),
    el("td", { cls: "reason", text: r.reason || "—", attrs: { title: r.reason || "" } }),
  ]);
}

function emptyRow(message) {
  return el("tr", { cls: "empty-row" }, [el("td", { cls: "placeholder", text: message, attrs: { colspan: 7 } })]);
}

function renderRecent(rows) {
  const chip = $("recent-ip");
  chip.hidden = !state.recentIp;
  chip.textContent = `IP ${state.recentIp}  ✕`;
  show($("recent"), [rows.map((r) => r.id), state.recentIp], () => {
    if (!rows.length) return [emptyRow(state.recentIp ? "No recent requests from this IP" : "No requests logged yet")];
    return rows.map(requestRow);
  });
}

function filterParams() {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(state.filters)) if (value) params.set(key, value);
  return params;
}

function requestsUrl() {
  const params = filterParams();
  // One row more than a page shows, to know whether there is an older page.
  params.set("limit", PAGE_SIZE + 1);
  if (state.pages.length) params.set("before", state.pages[state.pages.length - 1]);
  return `/api/requests?${params}`;
}

function renderRequests(result) {
  const rows = result.slice(0, PAGE_SIZE);
  state.rows = rows;
  const filtered = Object.values(state.filters).some(Boolean);
  const body = $("requests");
  const changed = show(body, rows.map((r) => r.id), () => rows.map((r) => {
    const tr = requestRow(r);
    tr.tabIndex = 0;
    tr.addEventListener("click", () => openDrawer(r));
    return tr;
  }));
  if (changed && body.dataset.fresh !== "no") { replay(body, "enter"); body.dataset.fresh = "no"; }
  else if (changed) body.classList.remove("enter");
  markSelected();
  $("older").disabled = result.length <= PAGE_SIZE;
  $("newest").disabled = !state.pages.length;
  $("clear").hidden = !filtered;
  $("search-note").hidden = !filtered;
  $("no-requests").hidden = rows.length > 0;
  $("no-requests-title").textContent = filtered ? "Nothing matches these filters." : "No requests logged yet";
  $("no-requests-text").textContent = filtered
    ? "Nothing in the whole log matches. Try another decision, search or IP."
    : "Requests appear here within a few seconds of arriving at the proxy.";
  $("clear-empty").hidden = !filtered;
}

function filtersChanged() {
  state.pages = [];
  $("requests").dataset.fresh = "yes";
  $("ip").value = state.filters.ip;
  $("search").value = state.filters.q;
  for (const b of $("decision").querySelectorAll("button")) {
    b.setAttribute("aria-pressed", String(b.dataset.value === state.filters.decision));
  }
  closeDrawer(false);
  refresh();
}

function clearFilters() {
  state.filters = { q: "", decision: "", ip: "" };
  filtersChanged();
}

function showRequestsFor(filters) {
  state.filters = { q: "", decision: "", ip: "", ...filters };
  if (state.page === "requests") filtersChanged();
  else { filtersChanged(); location.hash = "#requests"; }
}

async function exportCsv() {
  const button = $("export");
  button.disabled = true;
  try {
    const blob = await (await request(`/api/requests.csv?${filterParams()}`)).blob();
    const url = URL.createObjectURL(blob);
    const link = el("a", { attrs: { href: url, download: "chokidaar-requests.csv" } });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    if (err instanceof Unauthorized) expireSession();
    else toast(`Could not export: ${err.message}`, "bad");
  } finally {
    button.disabled = false;
  }
}

// ---- request details ----

function markSelected() {
  for (const tr of $("requests").querySelectorAll("tr")) {
    tr.setAttribute("aria-selected", String(Boolean(state.selected) && tr.dataset.id === String(state.selected.id)));
  }
}

function pairs(entries, cls) {
  const list = el("dl", { cls });
  for (const [k, v, extra] of entries) {
    list.append(el("dt", { text: k }), el("dd", { text: v, cls: extra }));
  }
  return list;
}

function ruler(score, decisionHasRule) {
  const parts = [
    svg("rect", { class: "benign", x: 0, y: 12, width: "50%", height: 4 }),
    svg("rect", { class: "malicious", x: "50%", y: 12, width: "50%", height: 4 }),
    svg("rect", { class: "mark", x: "50%", y: 6, width: 1, height: 16 }),
    svgText({ x: "25%", y: 38, "text-anchor": "middle" }, "BENIGN"),
    svgText({ x: "50%", y: 38, "text-anchor": "middle" }, "THRESHOLD 0.50"),
    svgText({ x: "75%", y: 38, "text-anchor": "middle" }, "MALICIOUS"),
  ];
  if (score !== null) {
    const at = Math.max(0, Math.min(100, score * 100));
    parts.push(svg("rect", { class: "mark", x: `${at}%`, y: 0, width: 3, height: 10 }));
  }
  const word = score === null ? "no score" : decisionHasRule ? "signature rule hit" : score >= 0.5 ? "malicious" : "benign";
  return [el("div", { cls: "score-line" }, [
    el("span", { cls: `metric${score !== null && score >= 0.5 ? " block" : ""}`, text: fmtScore(score) }),
    el("span", { cls: "sub", text: word }),
  ]), svg("svg", { class: "ruler", "aria-hidden": "true" }, parts)];
}

function sectionHead(title, note) {
  return el("div", { cls: "section-head" }, [el("span", { cls: "eyebrow", text: title }), note ? el("small", { text: note }) : null]);
}

function drawerContent(r) {
  const known = lookup(DECISIONS, r.decision);
  const tone = known ? (known.cls === "rate_limited" ? "rate" : known.cls) : "";
  const params = [...new URLSearchParams(r.query)];
  const risk = el("span", { cls: "metric", text: "…" });
  const stats = el("span", { cls: "mono note", text: "Loading the last 24 hours…" });
  const pattern = el("dd", { text: r.rule_id ? "…" : "—" });
  const detection = el("dl", { cls: "kv" }, [el("dt", { text: "Rule" }), el("dd", { text: r.rule_id ?? "—" }), el("dt", { text: "Pattern" }), pattern]);

  const sections = [
    el("section", { cls: "verdict" }, [
      el("span", { cls: `eyebrow ${tone}`, text: `${known ? known.glyph : ""} Verdict` }),
      el("h2", { cls: tone, text: `${known ? known.label : r.decision}.` }),
      el("p", { text: r.reason || "No reason was recorded." }),
      el("span", { cls: "mono note", text: `${new Date(r.ts).toLocaleString()} · your local time` }),
    ]),
    el("section", {}, [
      sectionHead("I. Request", "Headers and bodies are never stored"),
      pairs([["Method", r.method], ["Path", clip(r.path)], ["Query", r.query ? clip(r.query) : "—"]], "kv well"),
      params.length ? el("dl", { cls: "params" }, params.slice(0, 100).map(([k, v]) =>
        el("div", {}, [el("dt", { text: clip(k) }), el("dd", { text: clip(v) })]))) : null,
      params.length ? el("span", { cls: "mono note", text: "Decoded · shown as plain text, never rendered" }) : null,
    ]),
    el("section", {}, [
      sectionHead("II. Origin"),
      el("div", { cls: "origin" }, [el("span", { cls: "mono", text: r.ip ?? "unknown" }),
        el("span", {}, [risk, el("span", { cls: "mono note", text: " /100 risk" })])]),
      stats,
      r.ip ? el("div", { cls: "row" }, [
        el("button", { cls: "btn", text: "Show only this IP", attrs: { type: "button" }, on: { click: () => showRequestsFor({ ip: r.ip }) } }),
        el("a", { cls: "btn", text: "View IP risk →", attrs: { href: "#risk/ip" } }),
      ]) : null,
    ]),
    el("section", {}, [sectionHead("III. Detection"), detection, ...ruler(r.ml_score, Boolean(r.rule_id))]),
  ];

  loadOrigin(r, risk, stats);
  if (r.rule_id) loadPattern(r.rule_id, pattern);
  return sections;
}

async function loadOrigin(r, risk, stats) {
  if (!r.ip) { risk.textContent = "—"; stats.textContent = ""; return; }
  try {
    const [row] = (await api(`/api/risk/ips?limit=1&ip=${encodeURIComponent(r.ip)}`)).rows;
    risk.textContent = row ? row.risk : "—";
    if (row) risk.classList.add(tierOf(row.risk));
    stats.textContent = row
      ? `Last 24 h · ${fmtInt(row.requests)} requests · ${fmtInt(row.blocks)} blocked`
      : "No requests in the last 24 hours";
  } catch (err) {
    if (err instanceof Unauthorized) { expireSession(); return; }
    risk.textContent = "—";
    stats.textContent = `Could not load: ${err.message}`;
  }
}

async function loadPattern(ruleId, node) {
  try {
    if (!state.rules || !state.rules.has(ruleId)) {
      state.rules = new Map((await api("/api/rules")).map((rule) => [rule.id, rule]));
    }
    const rule = state.rules.get(ruleId);
    if (rule) node.replaceChildren(el("code", { text: rule.pattern }));
    else node.textContent = "This rule is no longer active";
  } catch (err) {
    if (err instanceof Unauthorized) expireSession();
    else node.textContent = `Could not load: ${err.message}`;
  }
}

function openDrawer(row) {
  state.selected = row;
  const drawer = $("drawer");
  drawer.classList.remove("leaving");
  drawer.hidden = false;
  $("drawer-backdrop").hidden = false;
  $("d-title").textContent = `Case file · #${row.id}`;
  $("d-body").replaceChildren(...drawerContent(row));
  $("d-body").scrollTop = 0;
  const at = state.rows.findIndex((r) => r.id === row.id);
  $("d-newer").disabled = at <= 0;
  $("d-older").disabled = at < 0 || at >= state.rows.length - 1;
  markSelected();
  updateStatus();
}

function closeDrawer(animate = true) {
  if (!state.selected) return;
  const id = state.selected.id;
  state.selected = null;
  const drawer = $("drawer");
  $("drawer-backdrop").hidden = true;
  const done = () => { if (!state.selected) drawer.hidden = true; drawer.classList.remove("leaving"); };
  if (animate) {
    drawer.classList.add("leaving");
    setTimeout(done, 200);
    const row = $("requests").querySelector(`tr[data-id="${Number(id)}"]`);
    if (row) row.focus();
  } else done();
  markSelected();
  updateStatus();
}

function step(by) {
  if (!state.rows.length) return;
  const at = state.selected ? state.rows.findIndex((r) => r.id === state.selected.id) : -1;
  const next = state.rows[Math.max(0, Math.min(state.rows.length - 1, at + by))];
  openDrawer(next);
  const row = $("requests").querySelector(`tr[data-id="${Number(next.id)}"]`);
  if (row) row.scrollIntoView({ block: "nearest" });
}

// ---- risk ----

function renderRisk() {
  const data = state.riskData;
  if (!data) return;
  const byIp = state.riskTab === "ip";
  $("risk-title").textContent = byIp ? "IP addresses" : "Endpoints";
  $("risk-eyebrow").textContent = `Table ${byIp ? "01" : "02"} — Ranked by score`;
  $("risk-key-head").textContent = byIp ? "IP address" : "Endpoint (numbers shown as {n})";

  const lead = data.rows[0];
  $("view-risk").querySelector(".lead").classList.toggle("hot", Boolean(lead) && lead.risk >= 60);
  $("lead-label").textContent = lead && lead.risk >= 60 ? "■ Highest risk now" : "Highest risk now";
  $("lead-score").textContent = lead ? lead.risk : "—";
  $("lead-key").textContent = lead ? clip(lead.key) : "No traffic in the last 24 hours";
  $("lead-note").textContent = lead ? `${fmtInt(lead.requests)} requests · ${fmtInt(lead.blocks)} blocked` : "";

  const tiers = [["critical", "Critical", "80–100"], ["high", "High", "60–79"], ["medium", "Medium", "40–59"], ["low", "Low", "0–39"]];
  $("tiers").replaceChildren(...tiers.map(([key, label, span]) => el("div", {}, [
    el("span", { cls: `eyebrow ${key}`, text: label }), el("strong", { text: fmtInt(data.tiers[key]) }),
    el("span", { cls: "mono note", text: `Score ${span}` }),
  ])));
  let x = 0;
  $("tier-bar").replaceChildren(...tiers.filter(([key]) => data.tiers[key]).map(([key]) => {
    const width = percent(data.tiers[key], data.total);
    const rect = svg("rect", { class: `tier-${key}`, x: `${x}%`, y: 0, width: `${width}%`, height: "100%" });
    x += width;
    return rect;
  }));

  const { key, down } = state.riskSort;
  for (const b of $("risk-head").querySelectorAll("button")) {
    if (b.dataset.sort === key) b.parentElement.setAttribute("aria-sort", down ? "descending" : "ascending");
    else b.parentElement.removeAttribute("aria-sort");
  }
  // The server ranks by risk; other columns reorder the rows already shown.
  const rank = new Map(data.rows.map((r, i) => [r.key, i + 1]));
  const sorted = [...data.rows].sort((a, b) => {
    const order = key === "key" ? String(a.key).localeCompare(String(b.key)) : (a[key] ?? -1) - (b[key] ?? -1);
    return (down ? -order : order) || rank.get(a.key) - rank.get(b.key);
  });

  show($("risk-rows"), [state.riskTab, sorted], () => {
    if (!sorted.length) return [emptyRow("No requests in the last 24 hours")];
    return sorted.map((r) => {
      const meter = svg("svg", { "aria-hidden": "true" }, [
        svg("rect", { class: "track", x: 0, y: 3, width: 72, height: 2 }),
        svg("rect", { class: "value", x: 0, y: 3, width: 72 * (r.mean_ml ?? 0), height: 2 }),
        svg("rect", { class: "half", x: 36, y: 0, width: 1, height: 8 }),
      ]);
      const open = () => showRequestsFor(byIp ? { ip: r.key } : { q: r.key.split("{n}")[0].slice(0, 200) });
      return el("tr", {}, [
        el("td", { cls: "rank", text: String(rank.get(r.key)).padStart(2, "0") }),
        el("td", { cls: "key-cell" }, [el("button", { text: clip(r.key), attrs: { type: "button", title: "Show matching requests" }, on: { click: open } })]),
        el("td", { cls: "num", text: fmtInt(r.requests) }),
        el("td", { cls: "num" }, [el("span", { text: fmtInt(r.blocks) }), el("span", { cls: "muted", text: `  ${Math.round(percent(r.blocks, r.requests))}%` })]),
        el("td", { cls: "num", text: fmtInt(r.flagged) }),
        el("td", {}, [el("span", { cls: "ml" }, [el("span", { text: fmtScore(r.mean_ml) }), meter])]),
        el("td", {}, [scoreCell(r.risk)]),
      ]);
    });
  });
  $("risk-foot").textContent = `Showing the ${fmtInt(data.rows.length)} highest of ${fmtInt(data.total)}`;
  $("risk-more").hidden = data.rows.length >= data.total || state.riskLimit >= 500;
}

// ---- rule suggestions ----

function renderPendingCount(all) {
  const n = all.filter((p) => p.status === "pending").length;
  $("nav-pending").hidden = !n;
  $("nav-pending").textContent = n;
}

function previewBlock(id) {
  const pv = state.previews.get(id);
  if (!pv || pv === "loading") return el("div", { cls: "preview alert wait", text: "Checking the log and the clean samples…" });
  if (pv.error) return el("div", { cls: "preview alert bad", text: `Preview failed: ${pv.error}` });
  const stat = (label, value, cls) => el("div", {}, [el("span", { cls: "eyebrow", text: label }), el("strong", { cls, text: fmtInt(value) })]);
  return el("div", { cls: "preview" }, [
    el("div", { cls: "preview-stats" }, [
      stat("Matches in logged requests", pv.matches),
      stat("Of those, not blocked", pv.not_blocked, pv.not_blocked ? "flagged" : ""),
      stat("Hits on built-in clean samples", pv.clean_hits, pv.clean_hits ? "flagged" : "allow"),
    ]),
    el("div", { cls: "samples" }, [
      el("span", { cls: "eyebrow", text: "Sample matches · up to 3" }),
      ...(pv.samples.length ? pv.samples.map((s) => el("span", { cls: "mono", text: `→ ${s}`, attrs: { title: s } }))
        : [el("span", { cls: "muted", text: "No sample matches" })]),
      el("small", { text: `Checks paths and queries only (newest ${fmtInt(pv.scanned)} requests): headers and bodies are not stored.` }),
    ]),
  ]);
}

function suggestionCard(p) {
  const pv = state.previews.get(p.id);
  const known = lookup(STATUSES, p.status);
  const open = state.openPreview === p.id;
  const evidence = pv && pv.matches !== undefined ? `${fmtInt(pv.matches)} ${pv.matches === 1 ? "match" : "matches"} in log` : "";
  const body = el("div", { cls: "card-body" }, [
    el("div", { cls: "card-title" }, [
      el("h3", { text: attackName(p.attack_type) }),
      p.created_at ? el("span", { cls: "eyebrow", text: `Created ${fmtAgo(p.created_at)}`, attrs: { title: new Date(p.created_at).toLocaleString() } }) : null,
      el("span", { cls: "mono note evidence", text: evidence }),
    ]),
    el("span", { cls: "eyebrow", text: "Pattern · case-insensitive regex, checked against every part of a request" }),
    el("code", { cls: "pattern", text: p.pattern }),
    p.rationale ? el("p", { cls: "rationale", text: p.rationale }) : null,
    open ? previewBlock(p.id) : null,
  ]);
  const toggle = el("button", {
    cls: "btn first", attrs: { type: "button", "aria-expanded": open, "data-focus": `preview-${p.id}` },
    text: open ? "Hide preview" : "Preview",
    on: { click: () => { state.openPreview = open ? null : p.id; if (!open) loadPreview(p.id, true); renderSuggestions(); } },
  });
  const actions = [toggle];
  if (p.status === "pending") {
    actions.push(
      el("button", { cls: "btn danger", text: "Reject", attrs: { type: "button" }, on: { click: (e) => reject(p, e.currentTarget) } }),
      el("button", { cls: "btn primary", text: "Approve…", attrs: { type: "button" }, on: { click: () => askApproval(p) } }));
  }
  body.append(el("div", { cls: "card-actions" }, actions));
  if (p.status === "approved") body.append(el("span", { cls: "eyebrow decided", text: `Approved · runs as custom-${p.id}` }));
  if (p.status === "rejected") {
    body.append(el("div", { cls: "row decided" }, [el("span", { cls: "eyebrow grow", text: "Rejected · kept for reference" }),
      el("button", { cls: "link", text: "Back to pending", attrs: { type: "button" }, on: { click: () => changeStatus(p.id, "reset") } })]));
  }
  return el("li", { cls: "card" }, [
    el("div", { cls: "card-no" }, [el("span", { cls: "eyebrow", text: "No." }), el("strong", { text: p.id }),
      el("span", { cls: `eyebrow ${known ? p.status : ""}`, text: known || p.status })]),
    body,
  ]);
}

function renderSuggestions() {
  const all = state.suggestions;
  renderPendingCount(all);
  for (const b of $("suggestion-status").querySelectorAll("button")) {
    b.setAttribute("aria-selected", String(b.dataset.value === state.status));
    b.querySelector("b").textContent = all.filter((p) => !b.dataset.value || p.status === b.dataset.value).length;
  }
  const active = all.filter((p) => p.status === "approved");
  $("active-count").textContent = active.length;
  $("active-ids").textContent = active.length ? active.map((p) => `custom-${p.id}`).join(" · ") : "none yet";

  const items = all.filter((p) => !state.status || p.status === state.status).reverse();
  const signature = [state.status, state.openPreview, items.map((p) => [p, state.previews.get(p.id) || null])];
  const focus = document.activeElement && document.activeElement.dataset.focus;
  if (show($("suggestions"), signature, () => items.map(suggestionCard)) && focus) {
    const again = $("suggestions").querySelector(`[data-focus="${CSS.escape(focus)}"]`);
    if (again) again.focus();
  }
  $("no-suggestions").hidden = items.length > 0;
  $("no-suggestions-title").textContent = state.status === "pending" ? "Nothing waiting for review." : "Nothing here yet.";
  // "Matches in log" on each card comes from its preview, fetched one at a time.
  const missing = items.find((p) => !state.previews.has(p.id));
  if (missing && ![...state.previews.values()].includes("loading")) loadPreview(missing.id, false);
}

async function loadPreview(id, again) {
  const old = state.previews.get(id);
  if (old === "loading") return;
  if (old && !again) return;
  state.previews.set(id, "loading");
  try {
    state.previews.set(id, await api(`/api/suggestions/${Number(id)}/preview`));
  } catch (err) {
    state.previews.delete(id);
    if (err instanceof Unauthorized) { expireSession(); return; }
    state.previews.set(id, { error: err.message });
  }
  if (state.page === "rules") renderSuggestions();
}

async function changeStatus(id, action) {
  try {
    await api(`/api/suggestions/${Number(id)}/${action}`, { method: "POST" });
    state.rules = null;
    await refresh();
    return true;
  } catch (err) {
    if (err instanceof Unauthorized) expireSession();
    else toast(`Could not ${action} suggestion #${id}: ${err.message}. Nothing was changed.`, "bad");
    return false;
  }
}

async function reject(p, button) {
  button.disabled = true;
  if (await changeStatus(p.id, "reject")) {
    toast(`Suggestion #${p.id} rejected.`, "neutral", "Undo", () => changeStatus(p.id, "reset"));
  } else button.disabled = false;
}

let approving = null;

function askApproval(p) {
  approving = p.id;
  $("approve-title").textContent = `Approve rule No. ${p.id}?`;
  $("approve-text").textContent = `Within a few seconds it becomes rule custom-${p.id}, and every request matching this pattern will be blocked for all clients (flagged instead while the proxy is in monitor mode).`;
  $("approve-pattern").textContent = p.pattern;
  $("approve-type").textContent = attackName(p.attack_type);
  $("approve-ack").checked = false;
  $("approve-confirm").disabled = true;
  const summary = () => {
    const pv = state.previews.get(p.id);
    if (!pv || pv === "loading") return "checking…";
    return pv.error ? "not available" : `${fmtInt(pv.matches)} in log · ${fmtInt(pv.clean_hits)} clean hits`;
  };
  $("approve-preview").textContent = summary();
  $("approve").showModal();
  loadPreview(p.id, false).then(() => {
    const wait = () => {
      if (approving !== p.id || !$("approve").open) return;
      $("approve-preview").textContent = summary();
      if (state.previews.get(p.id) === "loading") setTimeout(wait, 300);
    };
    wait();
  });
}

async function confirmApproval() {
  const id = approving;
  $("approve-confirm").disabled = true;
  $("approve").close();
  if (await changeStatus(id, "approve")) {
    toast(`Rule No. ${id} approved. It becomes active as custom-${id} within a few seconds.`, "good");
  }
}

// ---- generating suggestions ----

let runClock = null;

function renderRun(run) {
  const box = $("gen-result");
  clearInterval(runClock);
  $("gen-preview").disabled = $("gen-save").disabled = run.kind === "running";
  const head = (text, cls) => el("span", { cls: `eyebrow ${cls || ""}`, text });
  if (run.kind === "idle") {
    box.replaceChildren(head("Last run"), el("span", { cls: "headline", text: "No run yet in this session." }));
  } else if (run.kind === "running") {
    const clock = el("span", { cls: "mono", text: "0:00" });
    const began = Date.now();
    runClock = setInterval(() => {
      const s = Math.floor((Date.now() - began) / 1000);
      clock.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
    }, 1000);
    box.replaceChildren(head(`${run.save ? "Run and save" : "Preview run"} · running`), el("span", { cls: "headline" }, [clock]),
      el("span", { cls: "sub", text: "Reading logged requests, grouping them and asking the model for patterns. This can take up to 2 minutes." }));
  } else if (run.kind === "failed") {
    box.replaceChildren(el("div", { cls: "alert bad", attrs: { role: "alert" } }, [el("strong", { cls: "block", text: "The run failed." }), el("span", { text: `${run.message} Nothing was saved.` })]));
  } else if (run.kind === "busy") {
    box.replaceChildren(el("div", { cls: "alert wait" }, [el("strong", { cls: "info", text: "Another run is in progress." }), el("span", { text: "Only one run can happen at a time. Try again when it finishes." })]));
  } else {
    const r = run.result, found = r.saved.length;
    const stat = (k, v) => el("div", {}, [el("small", { text: k }), el("strong", { text: fmtInt(v) })]);
    const lines = [
      ...r.saved.map((p) => el("li", {}, [el("span", { text: `${attackName(p.attack_type)}${p.id ? ` · saved as #${p.id}` : ""}` }), el("code", { text: p.pattern })])),
      ...r.rejected.map((p) => el("li", {}, [el("span", { cls: "flagged", text: `Invalid, not saved: ${p.reason}` }), el("code", { text: clip(p.pattern) })])),
    ];
    const title = r.dry_run ? "Preview run · finished · nothing saved" : found ? "Run and save · finished" : "Run and save · nothing new";
    let note = "";
    if (!r.rows) note = "There are no blocked or flagged requests to learn from yet.";
    else if (!found) note = "No new suggestion came out of this run.";
    else if (r.dry_run) note = "These were not saved. Use Run and save to add suggestions to Pending; a new run may return different ones.";
    box.replaceChildren(head(title, found ? "allow" : ""),
      el("div", { cls: "stats" }, [stat("Requests read", r.rows), stat("Groups", r.groups), stat("New suggestions", found), stat("Duplicates skipped", r.duplicates)]),
      ...(lines.length ? [el("ul", { cls: "proposed" }, lines)] : []),
      ...(note ? [el("span", { cls: "sub", text: note })] : []));
  }
}

async function generate(save) {
  if (state.generating) return;
  state.generating = true;
  renderRun({ kind: "running", save });
  try {
    const result = await api(`/api/suggestions/run?dry_run=${!save}`, { method: "POST" });
    renderRun({ kind: "done", result });
    refresh();
  } catch (err) {
    if (err instanceof Unauthorized) { renderRun({ kind: "idle" }); expireSession(); }
    else renderRun(err.status === 409 ? { kind: "busy" } : { kind: "failed", message: `${err.message.replace(/\.$/, "")}.` });
  } finally {
    state.generating = false;
  }
}

// ---- toast ----

let toastTimer = null;
let toastRun = null;

function toast(text, tone, actionLabel, action) {
  clearTimeout(toastTimer);
  const box = $("toast");
  box.className = `toast ${tone === "good" ? "" : tone}`;
  $("toast-text").textContent = text;
  toastRun = action || null;
  $("toast-action").hidden = !action;
  $("toast-action").textContent = actionLabel || "";
  box.hidden = true;
  void box.offsetWidth;
  box.hidden = false;
  if (tone !== "bad") toastTimer = setTimeout(hideToast, 6000);
}

function hideToast() {
  clearTimeout(toastTimer);
  $("toast").hidden = true;
  toastRun = null;
}

// ---- refresh loop ----

// What each page needs, and how it is drawn.
function load() {
  const suggestions = api("/api/suggestions");
  if (state.page === "overview") {
    const ip = state.recentIp ? `&ip=${encodeURIComponent(state.recentIp)}` : "";
    return Promise.all([api("/api/summary"), api("/api/timeline"), api("/api/top-ips?limit=6"),
      api("/api/risk/ips?limit=500"), api(`/api/requests?limit=${RECENT_SIZE}${ip}`), suggestions])
      .then(([summary, timeline, topIps, risk, recent, all]) => () => {
        renderSummary(summary);
        renderTimeline(timeline);
        renderTopIps(topIps, risk);
        renderRecent(recent);
        state.suggestions = all;
        renderPendingCount(all);
        renderQueue(all.filter((p) => p.status === "pending"));
      });
  }
  if (state.page === "requests") {
    return Promise.all([api(requestsUrl()), suggestions]).then(([rows, all]) => () => {
      renderRequests(rows);
      renderPendingCount(all);
    });
  }
  if (state.page === "risk") {
    const path = state.riskTab === "ip" ? "ips" : "endpoints";
    return Promise.all([api(`/api/risk/${path}?limit=${state.riskLimit}`), suggestions]).then(([data, all]) => () => {
      state.riskData = data;
      renderRisk();
      renderPendingCount(all);
    });
  }
  return suggestions.then((all) => () => {
    state.suggestions = all;
    renderSuggestions();
  });
}

function updateStatus() {
  const status = $("status");
  const held = state.paused || Boolean(state.selected);
  status.classList.toggle("paused", held);
  const time = state.lastGood ? state.lastGood.toLocaleTimeString([], { hourCycle: "h23" }) : "";
  const stale = !$("banner").hidden;
  status.classList.toggle("stale", stale);
  $("status-text").textContent = stale ? (time ? `Stale · last update ${time}` : "Not connected")
    : state.selected ? "Paused while inspecting" : state.paused ? "Paused" : time ? `Live · ${time}` : "Loading…";
  $("resume").hidden = !held;
  $("pause").setAttribute("aria-pressed", String(state.paused));
  $("pause").setAttribute("aria-label", state.paused ? "Resume auto-refresh" : "Pause auto-refresh");
  $("pause").querySelector("use").setAttribute("href", state.paused ? "#i-play" : "#i-pause");
}

async function refresh() {
  if (!memoryToken) return;
  if (refreshing) { refreshAgain = true; return; }
  refreshing = true;
  const where = () => JSON.stringify([state.page, state.riskTab, state.riskLimit, state.recentIp, state.filters, state.pages]);
  const asked = where();
  try {
    const draw = await load();
    // The page or a filter may have changed while waiting; then draw the next answer instead.
    if (!memoryToken) return;
    if (where() === asked) {
      draw();
      state.lastGood = new Date();
      $("banner").hidden = true;
      $("app").classList.remove("stale-data", "loading");
    } else refreshAgain = true;
  } catch (err) {
    if (err instanceof Unauthorized) { expireSession(); return; }
    $("banner-text").textContent = `Update failed: ${err.message}. Retrying in 5 s.`;
    $("banner").hidden = false;
    $("app").classList.remove("loading");
    $("app").classList.toggle("stale-data", Boolean(state.lastGood));
  } finally {
    refreshing = false;
    updateStatus();
    if (refreshAgain) { refreshAgain = false; refresh(); }
  }
}

function tick() {
  if (!state.paused && !state.selected && !document.hidden) refresh();
}

function startRefresh() {
  stopRefresh();
  if (!state.lastGood) $("app").classList.add("loading");
  refreshTimer = setInterval(tick, REFRESH_MS);
}

function stopRefresh() {
  clearInterval(refreshTimer);
  refreshTimer = null;
}

function resume() {
  state.paused = false;
  closeDrawer();
  updateStatus();
  refresh();
}

// ---- keyboard ----

function onKey(event) {
  if (state.page !== "requests" || $("app").hidden || $("expired").open || $("approve").open) return;
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
  if (event.key === "Escape" && state.selected) { closeDrawer(); return; }
  if (typing) return;
  if (event.key === "/") { event.preventDefault(); $("search").focus(); }
  else if (event.key === "j" || event.key === "J") step(1);
  else if (event.key === "k" || event.key === "K") step(-1);
  else if (event.key === "Enter" && document.activeElement.dataset.id) {
    const row = state.rows.find((r) => String(r.id) === document.activeElement.dataset.id);
    if (row) { openDrawer(row); $("drawer").focus(); }
  }
}

// ---- start ----

function typed(input, key) {
  let timer;
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => { state.filters[key] = input.value.trim(); filtersChanged(); }, 400);
  });
}

function init() {
  const stored = readStored("localStorage", THEME_KEY);
  const light = window.matchMedia("(prefers-color-scheme: light)").matches;
  applyTheme(stored === "light" || stored === "dark" ? stored : light ? "light" : "dark");
  memoryToken = readStored("sessionStorage", TOKEN_KEY);

  $("login-form").addEventListener("submit", signIn);
  $("token-show").addEventListener("click", () => {
    const hidden = $("token").type === "password";
    $("token").type = hidden ? "text" : "password";
    $("token-show").setAttribute("aria-pressed", String(hidden));
    $("token-show").setAttribute("aria-label", hidden ? "Hide token" : "Show token");
  });
  $("logout").addEventListener("click", signOut);
  $("logout-small").addEventListener("click", signOut);
  $("theme").addEventListener("click", toggleTheme);
  $("pause").addEventListener("click", () => { if (state.paused) resume(); else { state.paused = true; updateStatus(); } });
  $("resume").addEventListener("click", resume);
  $("retry").addEventListener("click", refresh);
  $("recent-ip").addEventListener("click", () => { state.recentIp = ""; refresh(); });

  typed($("search"), "q");
  typed($("ip"), "ip");
  for (const b of $("decision").querySelectorAll("button")) {
    b.addEventListener("click", () => { state.filters.decision = b.dataset.value; filtersChanged(); });
  }
  $("clear").addEventListener("click", clearFilters);
  $("clear-empty").addEventListener("click", clearFilters);
  $("older").addEventListener("click", () => {
    const last = state.rows[state.rows.length - 1];
    if (!last) return;
    $("older").disabled = true;
    state.pages.push(last.id);
    $("requests").dataset.fresh = "yes";
    closeDrawer(false);
    refresh();
  });
  $("newest").addEventListener("click", filtersChanged);
  $("export").addEventListener("click", exportCsv);
  $("d-close").addEventListener("click", () => closeDrawer());
  $("drawer-backdrop").addEventListener("click", () => closeDrawer());
  $("d-newer").addEventListener("click", () => step(-1));
  $("d-older").addEventListener("click", () => step(1));

  for (const b of $("risk-head").querySelectorAll("button")) {
    b.addEventListener("click", () => {
      const key = b.dataset.sort;
      state.riskSort = { key, down: state.riskSort.key === key ? !state.riskSort.down : key !== "key" };
      renderRisk();
    });
  }
  $("risk-more").addEventListener("click", () => { state.riskLimit = Math.min(500, state.riskLimit + RISK_STEP); refresh(); });

  for (const b of $("suggestion-status").querySelectorAll("button")) {
    b.addEventListener("click", () => { state.status = b.dataset.value; state.openPreview = null; renderSuggestions(); });
  }
  $("gen-preview").addEventListener("click", () => generate(false));
  $("gen-save").addEventListener("click", () => generate(true));
  $("approve-ack").addEventListener("change", () => { $("approve-confirm").disabled = !$("approve-ack").checked; });
  $("approve-cancel").addEventListener("click", () => $("approve").close());
  $("approve-confirm").addEventListener("click", confirmApproval);
  $("expired").addEventListener("close", showLogin);
  $("expired-ok").addEventListener("click", () => $("expired").close());
  $("toast-close").addEventListener("click", hideToast);
  $("toast-action").addEventListener("click", () => { const run = toastRun; hideToast(); if (run) run(); });

  window.addEventListener("hashchange", () => { if (!$("app").hidden) route(); });
  window.addEventListener("scroll", () => { $("tip").hidden = true; }, { passive: true });
  document.addEventListener("keydown", onKey);

  if (memoryToken) showApp(); else showLogin();
}

document.addEventListener("DOMContentLoaded", init);
