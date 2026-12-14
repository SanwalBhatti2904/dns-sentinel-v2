import { $, h, setBusy } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { preference, setPreference } from "../core/theme.js";
import { validateResolver } from "../core/validate.js";

const pref = preference();
document.querySelectorAll('input[name="theme"]').forEach((r) => {
  r.checked = r.value === pref;
  r.addEventListener("change", () => setPreference(r.value));
});

async function load() {
  const s = await api.get("/api/v1/settings");
  $("#s-res").value = s.default_resolver;
  $("#s-timeout").value = s.timeout_ms;
  $("#s-retries").value = s.retries;
  $("#s-prop").value = s.propagation_resolvers.join("\n");
  $("#w-on").checked = s.webhook_enabled;
  $("#w-url").value = s.webhook_url;
  $("#w-sev").value = s.webhook_min_severity;
  const sys = s.system;
  const kv = (k, v) => h("div", { class: "list-item" }, h("span", { class: "spacer muted", text: k }), h("strong", { text: v }));
  $("#sys").replaceChildren(h("div", { class: "card-body flush" },
    kv("Version", sys.version), kv("Database schema", "v" + sys.schema_version),
    kv("Monitoring scheduler", sys.monitoring.scheduler_running ? `running (${sys.monitoring.workers} workers)` : "off"),
    kv("PCAP worker", sys.pcap_worker ? "available" : "not built (make build-rust)")));
  const m = await api.get("/api/v1/scoring");
  $("#method").replaceChildren(h("ul", null,
    h("li", { text: `Start at ${m.start}. CRITICAL: −${m.deductions.CRITICAL}, WARNING: −${m.deductions.WARNING}, INFO and UNKNOWN: 0.` }),
    h("li", { text: `Categories: ${m.categories.join(", ")}. Coverage is the share of categories with at least one non-UNKNOWN finding.` }),
    h("li", { text: `Risk (0–10) = ${m.risk}. Grades: ${Object.entries(m.grades).map(([g, v]) => `${g} ≥ ${v}`).join(", ").replace("F ≥ 0", "otherwise F")}.` }),
    ...m.notes.map((n) => h("li", { text: n }))));
}

$("#dns-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = validateResolver($("#s-res").value);
  if (r.error) return notify.warn(r.error);
  const btn = $("#dns-save");
  setBusy(btn, true);
  try {
    await api.put("/api/v1/settings", { default_resolver: r.value, timeout_ms: Number($("#s-timeout").value), retries: Number($("#s-retries").value),
      propagation_resolvers: $("#s-prop").value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) });
    notify.ok("DNS settings saved");
    load();
  } catch (err) { notify.error(err); } finally { setBusy(btn, false); }
});

$("#hook-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#hook-save");
  setBusy(btn, true);
  try {
    await api.put("/api/v1/settings", { webhook_url: $("#w-url").value.trim(), webhook_min_severity: $("#w-sev").value, webhook_enabled: $("#w-on").checked });
    notify.ok("Notification settings saved");
    load();
  } catch (err) { notify.error(err); } finally { setBusy(btn, false); }
});
$("#hook-test").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  setBusy(btn, true);
  try { await api.post("/api/v1/settings/webhook-test", { url: $("#w-url").value.trim() }); notify.ok("Test notification delivered"); } catch (err) { notify.error(err); } finally { setBusy(btn, false); }
});
load().catch((e) => notify.error(e));
