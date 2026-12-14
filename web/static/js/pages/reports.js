import { $, h, icon, clear, debounce, setBusy } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { fmtTime, riskClass } from "../core/format.js";
import { validateDomain } from "../core/validate.js";
import { renderPager, riskBadge } from "../core/table.js";

const st = { offset: 0, limit: 8, selected: null };

function preview(inv) {
  st.selected = inv.id;
  $("#rp-title").textContent = `Report: ${inv.domain} (#${inv.id})`;
  $("#rp-sub").textContent = `Investigated ${fmtTime(inv.created_at)} via ${inv.resolver}`;
  const acts = clear($("#rp-actions"));
  for (const f of ["html", "json", "csv"]) acts.append(h("a", { class: "btn sm", href: `/api/v1/investigations/${inv.id}/export?format=${f}`, download: "" }, icon("download", "sm"), f.toUpperCase()));
  acts.append(h("a", { class: "btn sm", href: `/api/v1/investigations/${inv.id}/export?format=html&inline=1`, target: "_blank", rel: "noopener" }, icon("external", "sm"), "Open"));
  clear($("#rp-body")).append(h("iframe", { class: "report-frame", title: `Report for ${inv.domain}`, src: `/api/v1/investigations/${inv.id}/export?format=html&inline=1`, sandbox: "" }));
  history.replaceState(null, "", `/reports?id=${inv.id}`);
  loadList();
}

async function loadList() {
  try {
    const r = await api.get("/api/v1/investigations", { q: $("#r-q").value.trim(), limit: st.limit, offset: st.offset, sort: "created_at", order: "desc" });
    const box = clear($("#r-list"));
    if (r.items.length === 0) box.append(h("div", { class: "empty" }, h("strong", { text: "No investigations" }), "Create a report to start."));
    for (const i of r.items) {
      box.append(h("div", { class: "list-item selectable" + (i.id === st.selected ? " selected" : ""), role: "button", tabindex: 0,
        onclick: () => preview(i), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); preview(i); } } },
        h("div", { class: "spacer" }, h("strong", { text: i.domain }), h("div", { class: "cell-sub", text: `#${i.id} · ${i.kind} · ${fmtTime(i.created_at)}` })),
        i.risk === null ? h("span", { class: "muted small", text: "no score" }) : riskBadge(i.risk, riskClass(i.risk))));
    }
    renderPager($("#r-pager"), { total: r.total, limit: st.limit, offset: st.offset, onPage: (o) => { st.offset = o; loadList(); } });
  } catch (e) { notify.error(e); }
}

$("#gen").addEventListener("submit", async (e) => {
  e.preventDefault();
  const d = validateDomain($("#g-domain").value);
  if (d.error) return notify.warn(d.error);
  const sel = $("#g-selector").value.trim();
  if (sel && !/^[A-Za-z0-9._-]{1,63}$/.test(sel)) return notify.warn("Invalid DKIM selector.");
  const btn = $("#g-go");
  setBusy(btn, true);
  try { const inv = await api.post("/api/v1/investigations", { domain: d.value, dkim_selector: sel }); notify.ok(`Investigation #${inv.id} created`); preview(inv); } catch (err) { notify.error(err); } finally { setBusy(btn, false); }
});
$("#r-q").addEventListener("input", debounce(() => { st.offset = 0; loadList(); }));

const id = new URLSearchParams(location.search).get("id");
if (id && /^\d+$/.test(id)) { try { preview(await api.get(`/api/v1/investigations/${id}`)); } catch (e) { notify.error(e); loadList(); } } else loadList();
