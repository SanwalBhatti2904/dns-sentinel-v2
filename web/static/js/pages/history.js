import { $, h, clear, debounce } from "../core/dom.js";
import { api, qs } from "../core/api.js";
import { notify } from "../core/notify.js";
import { getConfig } from "../core/config.js";
import { fmtTime, trimDot } from "../core/format.js";
import { validateDomain } from "../core/validate.js";
import { renderTable, renderPager } from "../core/table.js";

const cfg = await getConfig();
$("#h-type").append(...cfg.record_types.map((t) => h("option", { value: t, text: t })));

const st = { sort: { key: "scanned_at", dir: "desc" }, offset: 0, limit: 25 };
const fields = ["h-q", "h-type", "h-rcode", "h-source", "h-server", "h-from", "h-to"];
const filt = () => ({ q: $("#h-q").value.trim(), type: $("#h-type").value, rcode: $("#h-rcode").value, source: $("#h-source").value, server: $("#h-server").value.trim(), from: $("#h-from").value, to: $("#h-to").value });

async function load() {
  const f = filt();
  $("#h-csv").href = "/api/v1/history/export" + qs({ ...f, format: "csv", sort: st.sort.key, order: st.sort.dir });
  $("#h-json").href = "/api/v1/history/export" + qs({ ...f, format: "json", sort: st.sort.key, order: st.sort.dir });
  try {
    const { items, total } = await api.list("/api/v1/history", { ...f, sort: st.sort.key, order: st.sort.dir, limit: st.limit, offset: st.offset });
    $("#h-count").textContent = `${total.toLocaleString()} matching quer${total === 1 ? "y" : "ies"} (exports are capped at 5,000 rows)`;
    renderTable($("#h-table"), {
      rows: items, sort: st.sort,
      empty: { title: "No history matches", text: "Lookups from the dashboard, CLI and monitoring appear here." },
      onSort: (key) => { st.sort = st.sort.key === key && st.sort.dir === "desc" ? { key, dir: "asc" } : { key, dir: "desc" }; st.offset = 0; load(); },
      columns: [
        { key: "scanned_at", label: "Time", sortable: true, class: "nowrap", render: (r) => fmtTime(r.scanned_at) },
        { key: "domain", label: "Domain", sortable: true, render: (r) => h("strong", { text: r.domain }) },
        { key: "type", label: "Type", sortable: true },
        { key: "server", label: "Resolver", sortable: true, render: (r) => h("span", { class: "mono", text: r.server }) },
        { key: "rcode", label: "Response", sortable: true, render: (r) => h("span", { class: "badge " + (r.rcode === "NOERROR" ? "ok" : "warn"), text: r.rcode }) },
        { key: "latency", label: "Latency", sortable: true, class: "num", render: (r) => `${r.latency_ms} ms` },
        { key: "source", label: "Source", render: (r) => h("span", { class: "tag", text: r.source }) },
      ],
    });
    renderPager($("#h-pager"), { total, limit: st.limit, offset: st.offset, onPage: (o) => { st.offset = o; load(); } });
  } catch (e) { notify.error(e); }
}

$("#hf").addEventListener("submit", (e) => e.preventDefault());
for (const id of fields) {
  const el = $("#" + id);
  el.addEventListener(el.tagName === "INPUT" && el.type !== "date" ? "input" : "change", debounce(() => { st.offset = 0; load(); }, 250));
}
$("#h-reset").addEventListener("click", () => { fields.forEach((i) => ($("#" + i).value = "")); st.offset = 0; load(); });

// ---- tabs ----
const tabs = [["tab-q", "panel-q"], ["tab-t", "panel-t"]];
function select(i) {
  tabs.forEach(([t, p], idx) => {
    $("#" + t).setAttribute("aria-selected", String(idx === i));
    $("#" + t).tabIndex = idx === i ? 0 : -1;
    $("#" + p).hidden = idx !== i;
  });
  $("#" + tabs[i][0]).focus();
}
tabs.forEach(([t], i) => {
  $("#" + t).addEventListener("click", () => select(i));
  $("#" + t).addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight") select((i + 1) % tabs.length);
    if (e.key === "ArrowLeft") select((i + tabs.length - 1) % tabs.length);
  });
});

$("#tf").addEventListener("submit", async (e) => {
  e.preventDefault();
  const d = validateDomain($("#t-domain").value);
  const box = $("#t-result");
  if (d.error) return clear(box).append(h("div", { class: "notice error", role: "alert", text: d.error }));
  try {
    const items = await api.get("/api/v1/timeline", { domain: d.value, limit: 100 });
    clear(box).append(items.length === 0
      ? h("div", { class: "empty" }, h("strong", { text: "No history for this domain" }), "No DNS changes or investigations are stored for it yet.")
      : h("ul", { class: "timeline mt" }, items.map((t) => h("li", { class: t.kind },
          h("div", { class: "when", text: fmtTime(t.time) }), h("strong", { text: t.title }),
          t.kind === "investigation" ? h("span", null, " · ", h("a", { href: `/investigations?open=${t.ref}`, text: `#${t.ref}` })) : null,
          t.detail ? h("div", { class: "codeblock mt", text: trimDot(t.detail) }) : null))));
  } catch (err) { clear(box).append(h("div", { class: "notice error", role: "alert", text: err.message })); }
});
const pre = new URLSearchParams(location.search).get("domain");
if (pre) { $("#t-domain").value = pre; $("#h-q").value = pre; }
load();
