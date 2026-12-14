import { $, h, icon, setBusy, debounce } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { getConfig } from "../core/config.js";
import { fmtInterval, fmtTime, relTime } from "../core/format.js";
import { validateDomain, setFieldError } from "../core/validate.js";
import { renderTable, renderPager, sevBadge } from "../core/table.js";
import { resolverControl } from "../core/views.js";

const cfg = await getConfig();
const resolver = resolverControl(cfg, "m-resolver");
$("#m-resolver-slot").append(resolver.el);
$("#m-type").append(...cfg.record_types.map((t) => h("option", { value: t, text: t })));
$("#m-interval").append(...cfg.intervals.map((s) => h("option", { value: s, text: "Every " + fmtInterval(s), selected: s === 300 })));

const dom = $("#m-domain");
$("#add-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const d = validateDomain(dom.value);
  setFieldError(dom, d.error || "");
  if (d.error) return dom.focus();
  const r = resolver.value();
  if (r.error) return notify.warn(r.error);
  const btn = $("#m-add");
  setBusy(btn, true);
  try {
    const p = await api.post("/api/v1/monitors", { domain: d.value, type: $("#m-type").value, server: r.value, interval_seconds: Number($("#m-interval").value) });
    notify.ok(`Now monitoring ${p.domain} (${p.type})`);
    dom.value = "";
    loadProfiles();
  } catch (err) { notify.error(err); } finally { setBusy(btn, false); }
});
dom.addEventListener("input", () => setFieldError(dom, ""));

async function act(btn, fn, okMsg) {
  setBusy(btn, true);
  try { await fn(); if (okMsg) notify.ok(okMsg); await Promise.all([loadProfiles(), loadChanges(), loadAlerts()]); } catch (e) { notify.error(e); } finally { setBusy(btn, false); }
}

async function loadProfiles() {
  try {
    const { items } = await api.list("/api/v1/monitors");
    const hl = await api.get("/api/v1/health");
    const b = $("#engine-badge");
    b.className = "badge " + (hl.monitoring.scheduler_running ? "ok" : "warn");
    b.textContent = hl.monitoring.scheduler_running ? `Scheduler running · ${hl.monitoring.workers} workers` : "Scheduler off (start the server without --no-monitor)";
    renderTable($("#profiles"), {
      rows: items,
      empty: { title: "No monitoring profiles", text: "Add a domain above to start tracking its DNS records." },
      columns: [
        { key: "domain", label: "Domain", render: (p) => h("strong", { text: p.domain }) },
        { key: "type", label: "Type" },
        { key: "server", label: "Resolver", render: (p) => h("span", { class: "mono", text: p.server }) },
        { key: "interval_seconds", label: "Interval", render: (p) => fmtInterval(p.interval_seconds) },
        { key: "is_active", label: "Status", render: (p) => h("span", { class: "badge " + (p.is_active ? "ok" : "unk"), text: p.is_active ? "ACTIVE" : "PAUSED" }) },
        { key: "last", label: "Last check", render: (p) => p.last_checked_at
            ? h("div", null, h("span", { title: fmtTime(p.last_checked_at), text: relTime(p.last_checked_at) }),
                h("div", { class: "cell-sub" }, p.last_error ? h("span", { class: "badge crit", text: "ERROR" }) : h("span", { class: "badge " + (p.last_status === "NOERROR" ? "ok" : "warn"), text: p.last_status }), p.last_latency_ms !== null ? ` ${p.last_latency_ms} ms` : ""),
                p.last_error ? h("div", { class: "cell-sub", text: p.last_error }) : null)
            : h("span", { class: "muted", text: "not yet checked" }) },
        { key: "actions", label: "Actions", render: (p) => h("div", { class: "row" },
            h("button", { class: "btn sm", type: "button", title: "Run this check now", onclick: (e) => act(e.currentTarget, () => api.post(`/api/v1/monitors/${p.id}/check`), `Checked ${p.domain}`) }, icon("refresh", "sm"), "Check now"),
            h("button", { class: "btn sm", type: "button", onclick: (e) => act(e.currentTarget, () => api.patch(`/api/v1/monitors/${p.id}`, { is_active: !p.is_active }), p.is_active ? "Monitoring paused" : "Monitoring resumed") }, icon(p.is_active ? "pause" : "play", "sm"), p.is_active ? "Pause" : "Resume"),
            h("button", { class: "btn sm danger", type: "button", "aria-label": `Remove ${p.domain} ${p.type}`, onclick: (e) => { if (confirm(`Remove monitoring for ${p.domain} (${p.type})? History is kept.`)) act(e.currentTarget, () => api.del(`/api/v1/monitors/${p.id}`), "Profile removed"); } }, icon("trash", "sm"))) },
      ],
    });
  } catch (e) { notify.error(e); }
}

const cs = { offset: 0, limit: 8 };
async function loadChanges() {
  try {
    const r = await api.get("/api/v1/changes", { q: $("#c-domain").value.trim().toLowerCase(), limit: cs.limit, offset: cs.offset });
    renderTable($("#changes"), {
      rows: r.items,
      empty: { title: "No DNS changes", text: "A change is recorded when two consecutive checks return different records." },
      columns: [
        { key: "detected_at", label: "When", class: "nowrap", render: (c) => fmtTime(c.detected_at) },
        { key: "domain", label: "Domain" },
        { key: "type", label: "Type" },
        { key: "change_type", label: "Change", render: (c) => h("span", { class: "badge " + (c.change_type === "REMOVED" ? "warn" : "info"), text: c.change_type }) },
        { key: "new_records", label: "Now", class: "wrap", render: (c) => h("span", { class: "mono", text: (c.new_records || "(none)").split(" | ").join("\n") }) },
      ],
    });
    renderPager($("#changes-pager"), { total: r.total, limit: cs.limit, offset: cs.offset, onPage: (o) => { cs.offset = o; loadChanges(); } });
  } catch (e) { notify.error(e); }
}

const as = { offset: 0, limit: 8 };
async function loadAlerts() {
  try {
    const { items, total } = await api.list("/api/v1/alerts", { open: $("#a-open").checked ? 1 : "", limit: as.limit, offset: as.offset });
    renderTable($("#alerts"), {
      rows: items,
      empty: { title: "No alerts", text: $("#a-open").checked ? "No unacknowledged alerts." : "No alerts recorded." },
      columns: [
        { key: "severity", label: "Severity", render: (a) => sevBadge(a.severity) },
        { key: "message", label: "Alert", class: "wrap", render: (a) => h("div", null, h("div", { text: a.message }), h("div", { class: "cell-sub", text: fmtTime(a.created_at) })) },
        { key: "ack", label: "", render: (a) => a.acknowledged ? h("span", { class: "muted small", text: "acknowledged" }) : h("button", { class: "btn sm", type: "button", onclick: (e) => act(e.currentTarget, () => api.post(`/api/v1/alerts/${a.id}/ack`)) }, icon("check", "sm"), "Ack") },
      ],
    });
    renderPager($("#alerts-pager"), { total, limit: as.limit, offset: as.offset, onPage: (o) => { as.offset = o; loadAlerts(); } });
  } catch (e) { notify.error(e); }
}

$("#p-refresh").addEventListener("click", loadProfiles);
$("#c-domain").addEventListener("input", debounce(() => { cs.offset = 0; loadChanges(); }));
$("#a-open").addEventListener("change", () => { as.offset = 0; loadAlerts(); });
$("#a-ack").addEventListener("click", (e) => act(e.currentTarget, () => api.post("/api/v1/alerts/ack"), "All alerts acknowledged"));
loadProfiles(); loadChanges(); loadAlerts();
setInterval(() => { if (!document.hidden) { loadProfiles(); loadAlerts(); } }, 20000);
