import { $, h, icon, clear, debounce, setBusy } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { fmtTime, riskClass } from "../core/format.js";
import { renderTable, renderPager, riskBadge } from "../core/table.js";
import { recordBlocks, findingsView, scoreCard, exportButtons, metaLine } from "../core/views.js";

const state = { sort: { key: "created_at", dir: "desc" }, offset: 0, limit: 15, selected: new Map() };
const ids = ["f-q", "f-sev", "f-kind", "f-tag", "f-from", "f-to"];

function params() {
  return {
    q: $("#f-q").value.trim(), severity: $("#f-sev").value, source: $("#f-kind").value, tag: $("#f-tag").value.trim().toLowerCase(),
    from: $("#f-from").value, to: $("#f-to").value, sort: state.sort.key, order: state.sort.dir, limit: state.limit, offset: state.offset,
  };
}

function updateCompare() {
  const n = state.selected.size;
  const b = $("#compare-btn");
  b.textContent = `Compare selected (${n}/2)`;
  b.disabled = n !== 2;
}

async function load() {
  try {
    const r = await api.get("/api/v1/investigations", params());
    renderTable($("#table"), {
      rows: r.items, sort: state.sort,
      empty: { title: "No investigations match", text: "Adjust the filters, or start one with the Investigate button." },
      onSort: (key) => { state.sort = state.sort.key === key && state.sort.dir === "desc" ? { key, dir: "asc" } : { key, dir: "desc" }; state.offset = 0; load(); },
      onRowClick: (row) => openDetail(row.id),
      columns: [
        { key: "sel", label: "", render: (i) => h("input", { type: "checkbox", "aria-label": `Select investigation ${i.id} for comparison`, checked: state.selected.has(i.id), onchange: (e) => {
            if (e.target.checked) { if (state.selected.size >= 2) { e.target.checked = false; return notify.warn("Select at most two investigations."); } state.selected.set(i.id, i); }
            else state.selected.delete(i.id);
            updateCompare(); } }) },
        { key: "id", label: "#", sortable: true, class: "num" },
        { key: "domain", label: "Domain", sortable: true, render: (i) => h("strong", { text: i.domain }) },
        { key: "kind", label: "Kind" },
        { key: "score", label: "Risk", sortable: true, class: "num", render: (i) => (i.risk === null ? h("span", { class: "muted", text: "n/a" }) : riskBadge(i.risk, riskClass(i.risk))) },
        { key: "critical", label: "Findings", sortable: true, render: (i) => h("span", { class: "row" },
            i.critical_count ? h("span", { class: "badge CRITICAL", text: i.critical_count }) : null, i.warning_count ? h("span", { class: "badge WARNING", text: i.warning_count }) : null,
            i.info_count ? h("span", { class: "badge INFO", text: i.info_count }) : null, i.unknown_count ? h("span", { class: "badge UNKNOWN", text: i.unknown_count }) : null) },
        { key: "tags", label: "Tags", render: (i) => i.tags.map((t) => h("span", { class: "tag", text: t })) },
        { key: "created_at", label: "Run", sortable: true, class: "nowrap", render: (i) => fmtTime(i.created_at) },
      ],
    });
    renderPager($("#pager"), { total: r.total, limit: state.limit, offset: state.offset, onPage: (o) => { state.offset = o; load(); } });
  } catch (e) { notify.error(e); }
}

function tagEditor(inv, refresh) {
  const input = h("input", { type: "text", id: "tag-input", value: inv.tags.join(", "), placeholder: "comma-separated, e.g. client-a, prod", "aria-label": "Tags" });
  const notes = h("textarea", { id: "notes-input", rows: 3, "aria-label": "Notes", text: inv.notes });
  const save = h("button", { class: "btn sm", type: "button", onclick: async () => {
    setBusy(save, true);
    try {
      await api.patch(`/api/v1/investigations/${inv.id}`, { tags: input.value.split(",").map((s) => s.trim()).filter(Boolean), notes: notes.value });
      notify.ok("Tags and notes saved");
      refresh();
    } catch (e) { notify.error(e); } finally { setBusy(save, false); }
  } }, icon("tag", "sm"), "Save tags & notes");
  return h("div", { class: "stack" }, h("label", { class: "field" }, h("span", { text: "Tags" }), input), h("label", { class: "field" }, h("span", { text: "Notes" }), notes), h("div", null, save));
}

async function openDetail(id) {
  const dlg = $("#detail");
  const body = $("#detail-body");
  try {
    const inv = await api.get(`/api/v1/investigations/${id}`);
    const del = h("button", { class: "btn sm danger", type: "button", onclick: async () => {
      if (!confirm(`Delete investigation #${inv.id} for ${inv.domain}? Its findings are deleted too.`)) return;
      try { await api.del(`/api/v1/investigations/${inv.id}`); state.selected.delete(inv.id); updateCompare(); dlg.close(); notify.ok("Investigation deleted"); load(); } catch (e) { notify.error(e); }
    } }, icon("trash", "sm"), "Delete");
    const tl = h("div", { id: "timeline-slot" });
    const tlBtn = h("button", { class: "btn sm", type: "button", onclick: async () => {
      try {
        const items = await api.get("/api/v1/timeline", { domain: inv.domain, limit: 50 });
        clear(tl).append(items.length ? h("ul", { class: "timeline" }, items.map((t) => h("li", { class: t.kind }, h("div", { class: "when", text: fmtTime(t.time) }), h("strong", { text: t.title }), t.detail ? h("div", { class: "codeblock", text: t.detail }) : null))) : h("div", { class: "empty", text: "No history for this domain yet." }));
      } catch (e) { notify.error(e); }
    } }, icon("clock", "sm"), "Show domain timeline");
    clear(body).append(
      h("div", { class: "dialog-head" }, h("div", null, h("h2", { id: "detail-title", text: `Investigation #${inv.id}: ${inv.domain}` }), metaLine(inv)),
        h("button", { class: "icon-btn", type: "button", "aria-label": "Close", onclick: () => dlg.close() }, icon("x"))),
      h("div", { class: "row" }, exportButtons(inv.id), tlBtn, h("span", { class: "spacer" }), del),
      inv.kind === "lookup" ? null : scoreCard(inv),
      inv.kind === "lookup" ? null : h("div", null, h("h3", { text: "Security findings" }), h("div", { class: "mt" }, findingsView(inv.findings))),
      inv.records.length ? h("div", null, h("h3", { text: "DNS records" }), h("div", { class: "mt" }, recordBlocks(inv.records))) : null,
      h("div", null, h("h3", { text: "Tags & notes" }), h("div", { class: "mt" }, tagEditor(inv, () => { openDetail(id); load(); }))),
      tl);
    if (!dlg.open) dlg.showModal();
  } catch (e) { notify.error(e); }
}

async function openCompare() {
  const [a, b] = Array.from(state.selected.keys()).sort((x, y) => x - y);
  const dlg = $("#compare");
  try {
    const c = await api.get("/api/v1/investigations/compare", { a, b });
    const list = (arr, cls, sign) => arr.map((s) => h("div", { class: "codeblock " + cls, text: `${sign} ${s}` }));
    clear($("#compare-body")).append(
      h("div", { class: "dialog-head" }, h("h2", { id: "cmp-title", text: `Compare #${c.a.id} → #${c.b.id}` }), h("button", { class: "icon-btn", type: "button", "aria-label": "Close", onclick: () => dlg.close() }, icon("x"))),
      h("div", { class: "kv" }, h("span", null, h("b", { text: `#${c.a.id} ` }), `${c.a.domain} · ${fmtTime(c.a.created_at)}`), h("span", null, h("b", { text: `#${c.b.id} ` }), `${c.b.domain} · ${fmtTime(c.b.created_at)}`),
        c.score_delta !== null ? h("span", null, h("b", { text: "Score change " }), `${c.score_delta > 0 ? "+" : ""}${c.score_delta}`) : null),
      c.same_domain ? null : h("div", { class: "notice warn", text: "These investigations are for different domains." }),
      h("div", { class: "notice", text: c.note }),
      h("h3", { text: "Record changes" }),
      c.records.length === 0 ? h("div", { class: "empty", text: "No record types were queried in both investigations." }) :
        c.records.map((r) => h("div", { class: "result-block" }, h("div", { class: "result-head" }, h("span", { class: "type", text: r.type }), h("span", { class: "kv" }, `${r.added.length} added, ${r.removed.length} removed, ${r.unchanged} unchanged`)),
          r.added.length || r.removed.length ? h("div", { class: "card-body stack" }, list(r.added, "", "+"), list(r.removed, "", "−")) : h("div", { class: "empty", text: "Identical (TTL ignored)." }))),
      h("h3", { text: "Findings" }),
      h("div", { class: "grid cols-2" },
        h("div", null, h("strong", { text: `New in #${c.b.id} (${c.findings_new.length})` }), c.findings_new.length ? c.findings_new.map((f) => h("div", { class: "codeblock mt", text: f.replaceAll("|", " · ") })) : h("p", { class: "muted", text: "None" })),
        h("div", null, h("strong", { text: `Resolved since #${c.a.id} (${c.findings_resolved.length})` }), c.findings_resolved.length ? c.findings_resolved.map((f) => h("div", { class: "codeblock mt", text: f.replaceAll("|", " · ") })) : h("p", { class: "muted", text: "None" }))));
    dlg.showModal();
  } catch (e) { notify.error(e); }
}

for (const id of ids) {
  const el = $("#" + id);
  el.addEventListener(el.tagName === "INPUT" && el.type !== "date" ? "input" : "change", debounce(() => { state.offset = 0; load(); }, 250));
}
$("#filters").addEventListener("submit", (e) => e.preventDefault());
$("#f-reset").addEventListener("click", () => { ids.forEach((i) => ($("#" + i).value = "")); state.offset = 0; load(); });
$("#compare-btn").addEventListener("click", openCompare);
for (const d of ["detail", "compare"]) $("#" + d).addEventListener("click", (e) => { if (e.target === e.currentTarget) e.currentTarget.close(); });

const open = new URLSearchParams(location.search).get("open");
await load();
if (open && /^\d+$/.test(open)) openDetail(Number(open));
