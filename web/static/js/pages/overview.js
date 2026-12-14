import { $, h, icon } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { fmtNum, fmtTime, relTime, riskClass, trimDot } from "../core/format.js";
import { clientTable, sevBadge, riskBadge } from "../core/table.js";
import { ThemedChart, baseOptions, alpha } from "../core/charts.js";

const charts = {};
const NA = "n/a";

function setStat(id, value, sub, subId) {
  const el = $("#" + id);
  el.textContent = value === null || value === undefined ? NA : value;
  el.classList.toggle("na", value === null || value === undefined);
  if (subId !== undefined) {
    const s = $("#" + subId);
    s.replaceChildren(...(Array.isArray(sub) ? sub : [sub]));
  }
}

function delta(cur, prev) {
  if (prev === 0 && cur === 0) return h("span", { class: "chip flat", text: "no change" });
  if (prev === 0) return h("span", { class: "chip up", text: `▲ ${cur} new` });
  const pct = Math.round(((cur - prev) / prev) * 100);
  return h("span", { class: "chip " + (pct === 0 ? "flat" : pct > 0 ? "up" : "flat"), text: `${pct > 0 ? "▲" : pct < 0 ? "▼" : "•"} ${Math.abs(pct)}%` });
}

async function loadStats() {
  const s = await api.get("/api/v1/stats");
  setStat("s-monitored", fmtNum(s.monitored_domains), `${s.active_monitors} active profile(s)`, "s-monitored-sub");
  setStat("s-inv", fmtNum(s.investigations), `${fmtNum(s.total_findings)} findings stored`, "s-inv-sub");
  setStat("s-new", fmtNum(s.new_results_7d));
  if (s.avg_risk === null) setStat("s-risk", null, "No scored investigation yet", "s-risk-sub");
  else setStat("s-risk", s.avg_risk.toFixed(1), `across ${s.avg_risk_domains} domain(s) · 0 = best, 10 = worst`, "s-risk-sub");
  setStat("s-look", fmtNum(s.monthly_lookups), [delta(s.monthly_lookups, s.previous_monthly_lookups), h("span", { text: "vs previous 30 days" })], "s-look-sub");
  setStat("s-alerts", fmtNum(s.active_alerts), `${fmtNum(s.total_alerts)} total, ${fmtNum(s.total_changes)} changes`, "s-alerts-sub");
}

function showEmpty(key, empty, msg) {
  const e = $("#e-" + key);
  e.hidden = !empty;
  if (empty) e.textContent = msg;
  $("#c-" + key).hidden = empty;
}

function chart(key, build) {
  if (charts[key]) charts[key].setBuild(build);
  else charts[key] = new ThemedChart($("#c-" + key), build);
}

async function loadRisk() {
  const days = $("#risk-days").value;
  const d = await api.get("/api/v1/analytics/risk-trend", { days, domains: 5 });
  showEmpty("risk", d.series.length === 0, "No scored investigations in this period. Run a security analysis from the Security Findings page.");
  if (d.series.length === 0) return;
  chart("risk", (c) => {
    const o = baseOptions(c);
    o.scales.y.max = 10;
    o.scales.y.ticks.precision = 0;
    o.plugins.tooltip.callbacks = { label: (i) => `${i.dataset.label}: ${i.parsed.y} / 10` };
    return {
      type: "line",
      data: { labels: d.labels, datasets: d.series.map((s, i) => ({
        label: s.domain, data: s.points, spanGaps: true, tension: .35, fill: true, borderWidth: 2, pointRadius: 3,
        borderColor: c.series[i % 6], backgroundColor: alpha(c.series[i % 6], .12), pointBackgroundColor: c.series[i % 6],
      })) },
      options: o,
    };
  });
}

async function loadSeverity() {
  const d = await api.get("/api/v1/analytics/findings-severity");
  const total = d.reduce((a, x) => a + x.count, 0);
  showEmpty("sev", total === 0, "No security findings yet.");
  if (!total) return;
  chart("sev", (c) => {
    const col = { CRITICAL: c.crit, WARNING: c.warn, INFO: c.info, UNKNOWN: c.unk };
    const o = baseOptions(c);
    delete o.scales; o.interaction = { mode: "nearest", intersect: true }; o.cutout = "62%";
    return { type: "doughnut", data: { labels: d.map((x) => x.label), datasets: [{ data: d.map((x) => x.count), backgroundColor: d.map((x) => col[x.label]), borderColor: c.surface, borderWidth: 2 }] }, options: o };
  });
}

async function loadActivity() {
  const d = await api.get("/api/v1/analytics/activity", { days: $("#act-days").value });
  const total = d.investigations.reduce((a, b) => a + b, 0) + d.lookups.reduce((a, b) => a + b, 0);
  showEmpty("act", total === 0, "No activity in this period yet.");
  if (!total) return;
  chart("act", (c) => {
    const o = baseOptions(c);
    return { type: "bar", data: { labels: d.labels, datasets: [
      { label: "Investigations", data: d.investigations, backgroundColor: c.series[0], borderRadius: 4, stack: "a" },
      { label: "DNS lookups", data: d.lookups, backgroundColor: alpha(c.series[1], .75), borderRadius: 4, stack: "b" },
    ] }, options: o };
  });
}

async function loadDist() {
  const d = await api.get("/api/v1/analytics/record-distribution", { days: 30 });
  showEmpty("dist", d.length === 0, "No lookups in the last 30 days.");
  if (!d.length) return;
  chart("dist", (c) => {
    const o = baseOptions(c);
    delete o.scales; o.interaction = { mode: "nearest", intersect: true }; o.cutout = "58%";
    return { type: "doughnut", data: { labels: d.map((x) => x.label), datasets: [{ data: d.map((x) => x.count), backgroundColor: d.map((_, i) => c.series[i % 6]), borderColor: c.surface, borderWidth: 2 }] }, options: o };
  });
}

async function loadMon() {
  const d = await api.get("/api/v1/analytics/monitoring", { days: 14 });
  const total = d.checks.reduce((a, b) => a + b, 0) + d.changes.reduce((a, b) => a + b, 0);
  showEmpty("mon", total === 0, "No monitoring activity yet. Add a domain on the DNS Monitoring page.");
  if (!total) return;
  chart("mon", (c) => {
    const o = baseOptions(c);
    return { type: "bar", data: { labels: d.labels, datasets: [
      { type: "bar", label: "Checks", data: d.checks, backgroundColor: alpha(c.series[1], .7), borderRadius: 4, order: 2 },
      { type: "line", label: "Changes detected", data: d.changes, borderColor: c.warn, backgroundColor: c.warn, tension: .3, pointRadius: 3, order: 1 },
    ] }, options: o };
  });
}

async function loadRiskTable() {
  const rows = await api.get("/api/v1/analytics/high-risk", { limit: 25 });
  clientTable($("#t-risk"), {
    pageSize: 5, sort: { key: "latest_risk", dir: "desc" }, rows,
    empty: { title: "No scored domains", text: "Run a security analysis to see risk scores here." },
    columns: [
      { key: "domain", label: "Domain", sortable: true, render: (r) => h("a", { href: `/investigations?open=${r.latest_id}`, text: r.domain }) },
      { key: "latest_risk", label: "Latest risk", sortable: true, class: "num", render: (r) => riskBadge(r.latest_risk, riskClass(r.latest_risk)) },
      { key: "max_risk", label: "Max risk", sortable: true, class: "num", render: (r) => riskBadge(r.max_risk, riskClass(r.max_risk)) },
      { key: "investigations", label: "Runs", sortable: true, class: "num" },
    ],
  });
}

async function loadInv() {
  const r = await api.get("/api/v1/investigations", { limit: 25 });
  clientTable($("#t-inv"), {
    pageSize: 5, rows: r.items, sort: { key: "created_at", dir: "desc" },
    empty: { title: "No investigations yet", text: "Use “Investigate” in the top bar to start one." },
    columns: [
      { key: "domain", label: "Domain", sortable: true, render: (i) => h("a", { href: `/investigations?open=${i.id}`, text: i.domain }) },
      { key: "kind", label: "Kind", sortable: true },
      { key: "score", label: "Risk", sortable: true, class: "num", sortValue: (i) => i.risk, render: (i) => (i.risk === null ? h("span", { class: "muted", text: "n/a" }) : riskBadge(i.risk, riskClass(i.risk))) },
      { key: "created_at", label: "When", sortable: true, class: "nowrap", render: (i) => h("span", { title: fmtTime(i.created_at), text: relTime(i.created_at) }) },
    ],
  });
}

async function loadFindings() {
  const r = await api.get("/api/v1/findings", { limit: 50, severity: $("#f-sev").value, sort: "created_at" });
  clientTable($("#t-find"), {
    pageSize: 5, rows: r.items,
    empty: { title: "No findings", text: "Findings appear after a security analysis." },
    columns: [
      { key: "severity", label: "Severity", render: (f) => sevBadge(f.severity), sortable: true },
      { key: "domain", label: "Domain", sortable: true },
      { key: "category", label: "Check", sortable: true },
      { key: "description", label: "Finding", class: "wrap" },
    ],
  });
}

async function loadChanges() {
  const r = await api.get("/api/v1/changes", { limit: 25 });
  clientTable($("#t-chg"), {
    pageSize: 5, rows: r.items,
    empty: { title: "No DNS changes detected", text: "Changes are recorded when monitored records differ between checks." },
    columns: [
      { key: "domain", label: "Domain", sortable: true },
      { key: "type", label: "Type", sortable: true },
      { key: "change_type", label: "Change", sortable: true, render: (c) => h("span", { class: "badge " + (c.change_type === "REMOVED" ? "warn" : "info"), text: c.change_type }) },
      { key: "detected_at", label: "Detected", sortable: true, render: (c) => h("span", { title: fmtTime(c.detected_at), text: relTime(c.detected_at) }) },
    ],
  });
}

async function loadAlerts() {
  const { items } = await api.list("/api/v1/alerts", { limit: 50, open: 1 });
  clientTable($("#t-alerts"), {
    pageSize: 6, rows: items,
    empty: { title: "No active alerts", text: "Unacknowledged alerts from monitoring appear here." },
    columns: [
      { key: "severity", label: "Severity", sortable: true, render: (a) => sevBadge(a.severity) },
      { key: "domain", label: "Domain", sortable: true },
      { key: "message", label: "Message", class: "wrap" },
      { key: "created_at", label: "When", sortable: true, render: (a) => h("span", { title: fmtTime(a.created_at), text: relTime(a.created_at) }) },
      { key: "ack", label: "", render: (a) => h("button", { class: "btn sm", type: "button", onclick: async () => { try { await api.post(`/api/v1/alerts/${a.id}/ack`); loadAll(); } catch (e) { notify.error(e); } } }, icon("check", "sm"), "Acknowledge") },
    ],
  });
}

function guard(fn) { return fn().catch((e) => notify.error(e)); }

function loadAll() {
  return Promise.all([loadStats, loadRisk, loadSeverity, loadActivity, loadDist, loadMon, loadRiskTable, loadInv, loadFindings, loadChanges, loadAlerts].map(guard));
}

$("#refresh").addEventListener("click", () => loadAll().then(() => notify.ok("Dashboard refreshed")));
$("#risk-days").addEventListener("change", () => guard(loadRisk));
$("#act-days").addEventListener("change", () => guard(loadActivity));
$("#f-sev").addEventListener("change", () => guard(loadFindings));
$("#ack-all").addEventListener("click", () => guard(async () => { const r = await api.post("/api/v1/alerts/ack"); notify.ok(`${r.acknowledged} alert(s) acknowledged`); await loadAll(); }));
loadAll();
setInterval(() => { if (!document.hidden) loadAll(); }, 60000);
