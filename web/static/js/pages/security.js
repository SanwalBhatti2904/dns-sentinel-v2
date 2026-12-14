import { $, h, clear, setBusy, debounce } from "../core/dom.js";
import { api, qs } from "../core/api.js";
import { notify } from "../core/notify.js";
import { getConfig } from "../core/config.js";
import { fmtTime } from "../core/format.js";
import { validateDomain, setFieldError } from "../core/validate.js";
import { renderTable, renderPager, sevBadge } from "../core/table.js";
import { resolverControl, scoreCard, findingsView, metaLine, exportButtons } from "../core/views.js";

const cfg = await getConfig();
const resolver = resolverControl(cfg, "s-resolver");
$("#s-resolver-slot").append(resolver.el);
const dom = $("#s-domain");

$("#an-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const d = validateDomain(dom.value);
  setFieldError(dom, d.error || "");
  if (d.error) return dom.focus();
  const sel = $("#s-selector").value.trim();
  if (sel && !/^[A-Za-z0-9._-]{1,63}$/.test(sel)) return notify.warn("A DKIM selector may only contain letters, digits, '.', '-' and '_'.");
  const r = resolver.value();
  if (r.error) return notify.warn(r.error);
  const btn = $("#s-go");
  setBusy(btn, true);
  const box = $("#s-result");
  clear(box).append(h("div", { class: "notice", text: "Running checks…" }));
  try {
    const inv = await api.post("/api/v1/security/analyze", { domain: d.value, dkim_selector: sel, resolver: r.value });
    const unknownOnly = inv.score === null;
    clear(box).append(
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("h2", { text: `Analysis of ${inv.domain}` }), metaLine(inv)),
        h("div", { class: "controls" }, exportButtons(inv.id), h("a", { class: "btn sm", href: `/reports?id=${inv.id}`, text: "Open report" })))),
      scoreCard(inv),
      unknownOnly ? h("div", { class: "notice warn", text: "None of the checks could be completed, so no score is shown. See the UNKNOWN findings below for the reason." }) : null,
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: "Findings" })), h("div", { class: "card-body" }, findingsView(inv.findings))));
    loadFindings();
  } catch (err) {
    clear(box).append(h("div", { class: "notice error", role: "alert", text: err.message }));
  } finally { setBusy(btn, false); }
});
dom.addEventListener("input", () => setFieldError(dom, ""));

const st = { sort: { key: "created_at", dir: "desc" }, offset: 0, limit: 15 };
const fparams = () => ({ q: $("#ff-q").value.trim().toLowerCase(), severity: $("#ff-sev").value, category: $("#ff-cat").value, from: $("#ff-from").value, to: $("#ff-to").value });

async function loadFindings() {
  const f = fparams();
  $("#x-csv").href = "/api/v1/findings/export" + qs({ ...f, format: "csv" });
  $("#x-json").href = "/api/v1/findings/export" + qs({ ...f, format: "json" });
  try {
    const r = await api.get("/api/v1/findings", { ...f, sort: st.sort.key, order: st.sort.dir, limit: st.limit, offset: st.offset });
    renderTable($("#f-table"), {
      rows: r.items, sort: st.sort,
      empty: { title: "No findings match", text: "Run an analysis above, or adjust the filters." },
      onSort: (key) => { st.sort = st.sort.key === key && st.sort.dir === "desc" ? { key, dir: "asc" } : { key, dir: "desc" }; st.offset = 0; loadFindings(); },
      columns: [
        { key: "severity", label: "Severity", sortable: true, render: (x) => sevBadge(x.severity) },
        { key: "domain", label: "Domain", sortable: true, render: (x) => h("a", { href: `/investigations?open=${x.investigation_id}`, text: x.domain }) },
        { key: "category", label: "Check", sortable: true },
        { key: "description", label: "Finding", class: "wrap", render: (x) => h("div", null, h("div", { text: x.description }), x.evidence ? h("div", { class: "cell-sub mono", text: x.evidence.length > 160 ? x.evidence.slice(0, 160) + "…" : x.evidence }) : null) },
        { key: "created_at", label: "Found", sortable: true, class: "nowrap", render: (x) => fmtTime(x.created_at) },
      ],
    });
    renderPager($("#f-pager"), { total: r.total, limit: st.limit, offset: st.offset, onPage: (o) => { st.offset = o; loadFindings(); } });
  } catch (e) { notify.error(e); }
}
$("#ff").addEventListener("submit", (e) => e.preventDefault());
for (const id of ["ff-q"]) $("#" + id).addEventListener("input", debounce(() => { st.offset = 0; loadFindings(); }));
for (const id of ["ff-sev", "ff-cat", "ff-from", "ff-to"]) $("#" + id).addEventListener("change", () => { st.offset = 0; loadFindings(); });
$("#ff-reset").addEventListener("click", () => { for (const id of ["ff-q", "ff-sev", "ff-cat", "ff-from", "ff-to"]) $("#" + id).value = ""; st.offset = 0; loadFindings(); });
loadFindings();
