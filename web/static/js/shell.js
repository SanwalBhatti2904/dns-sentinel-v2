import { $, h, setBusy } from "./core/dom.js";
import { api, ApiError } from "./core/api.js";
import { initTheme } from "./core/theme.js";
import { validateDomain } from "./core/validate.js";

initTheme();

// ---- sidebar ----
const root = document.documentElement;
const app = $("#app");
const toggle = $("#sidebar-toggle");
const scrim = $("#scrim");
const mobile = () => window.matchMedia("(max-width: 860px)").matches;

function setDrawer(open) {
  app.classList.toggle("drawer-open", open);
  scrim.hidden = !open;
  toggle.setAttribute("aria-expanded", String(open));
}
function syncExpanded() {
  toggle.setAttribute("aria-expanded", String(mobile() ? app.classList.contains("drawer-open") : root.getAttribute("data-sidebar") !== "collapsed"));
}
toggle.addEventListener("click", () => {
  if (mobile()) return setDrawer(!app.classList.contains("drawer-open"));
  const collapsed = root.getAttribute("data-sidebar") === "collapsed";
  if (collapsed) root.removeAttribute("data-sidebar");
  else root.setAttribute("data-sidebar", "collapsed");
  try { localStorage.setItem("dns-sentinel-sidebar", collapsed ? "expanded" : "collapsed"); } catch (e) { /* ignore */ }
  syncExpanded();
  window.dispatchEvent(new Event("resize")); // let charts re-measure
});
scrim.addEventListener("click", () => setDrawer(false));
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && app.classList.contains("drawer-open")) setDrawer(false); });
window.addEventListener("resize", () => { if (!mobile()) setDrawer(false); syncExpanded(); });
syncExpanded();

// ---- engine status ----
const engine = $("#engine-status");
async function pollHealth() {
  try {
    const hl = await api.get("/api/v1/health", null, { timeout: 8000 });
    engine.className = "engine " + (hl.status === "ok" ? "ok" : "down");
    $(".engine-text", engine).textContent = hl.status === "ok" ? `Engine online · v${hl.version}` : "Engine degraded";
    const m = hl.monitoring || {};
    engine.title = `Schema v${hl.schema_version} · monitoring scheduler ${m.scheduler_running ? "running (" + m.workers + " workers)" : "off"} · PCAP worker ${hl.pcap_worker ? "available" : "not built"}`;
  } catch (e) {
    engine.className = "engine down";
    $(".engine-text", engine).textContent = "Engine unreachable";
    engine.title = e instanceof ApiError ? e.message : "";
  }
}
pollHealth();
setInterval(pollHealth, 30000);

// ---- quick investigation ----
const dlg = $("#quick-dialog");
const form = $("#quick-form");
const input = $("#quick-domain");
const errBox = $("#quick-error");
const runBtn = $("#quick-run");
$("#quick-open").addEventListener("click", () => {
  errBox.hidden = true;
  dlg.showModal();
  input.focus();
});
dlg.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => dlg.close()));
dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const v = validateDomain(input.value);
  if (v.error) { errBox.textContent = v.error; errBox.hidden = false; input.setAttribute("aria-invalid", "true"); return; }
  input.removeAttribute("aria-invalid");
  errBox.hidden = true;
  setBusy(runBtn, true);
  try {
    const inv = await api.post("/api/v1/investigations", { domain: v.value, include_security: $("#quick-security").checked });
    location.href = `/investigations?open=${inv.id}`;
  } catch (err) {
    errBox.textContent = err.message;
    errBox.hidden = false;
    setBusy(runBtn, false);
  }
});

// Expose a hook for pages that want to know the shell is ready.
document.body.dataset.shell = "ready";
export { h };
