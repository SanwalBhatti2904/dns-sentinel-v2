import { $, h, icon, clear, setBusy } from "../core/dom.js";
import { api } from "../core/api.js";
import { notify } from "../core/notify.js";
import { getConfig } from "../core/config.js";
import { validateDomain, setFieldError } from "../core/validate.js";
import { typeChooser, resolverControl, recordBlocks, scoreCard, findingsView, metaLine } from "../core/views.js";
import { sevBadge } from "../core/table.js";

const cfg = await getConfig();
const settings = await api.get("/api/v1/settings");
const types = typeChooser(cfg.record_types, cfg.default_types);
const resolver = resolverControl(cfg);
$("#types-slot").append(types.el);
$("#resolver-slot").append(resolver.el);
const domainInput = $("#domain");

$("#prop-type").append(...cfg.record_types.map((t) => h("option", { value: t, text: t })));
$("#prop-resolvers").value = settings.propagation_resolvers.join("\n");

function readForm() {
  const d = validateDomain(domainInput.value);
  setFieldError(domainInput, d.error || "");
  if (d.error) {
    // PTR accepts an IP address; let the server decide in that case.
    const sel = types.value();
    if (!(sel.length === 1 && sel[0] === "PTR" && /^[0-9a-f:.]+$/i.test(domainInput.value.trim()))) return null;
    return { domain: domainInput.value.trim(), types: sel, resolver: resolver.value() };
  }
  return { domain: d.value, types: types.value(), resolver: resolver.value() };
}

function resultsHeader(title, kv) {
  return h("div", { class: "card-head" }, h("div", null, h("h2", { text: title }), h("div", { class: "kv" }, kv)));
}

async function runLookup(e) {
  e.preventDefault();
  const f = readForm();
  if (!f) return;
  if (f.types.length === 0) return notify.warn("Select at least one record type.");
  if (f.resolver.error) return notify.warn(f.resolver.error);
  const btn = $("#go");
  setBusy(btn, true);
  const box = $("#results");
  try {
    const r = await api.post("/api/v1/lookup", { domain: f.domain, types: f.types, resolver: f.resolver.value, save: $("#save").checked });
    const total = r.results.reduce((n, rs) => n + rs.answers.length, 0);
    clear(box).append(h("div", { class: "card" },
      resultsHeader(`Results for ${f.domain}`, [h("span", null, h("b", { text: "Resolver " }), r.resolver), h("span", null, h("b", { text: String(total) }), " record(s) across ", h("b", { text: String(r.results.length) }), " type(s)")]),
      h("div", { class: "card-body" }, recordBlocks(r.results),
        r.investigation_id ? h("p", { class: "mt muted" }, "Saved as ", h("a", { href: `/investigations?open=${r.investigation_id}`, text: `investigation #${r.investigation_id}` }), ".") : null)));
    $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    clear(box).append(h("div", { class: "notice error", role: "alert", text: err.message }));
  } finally { setBusy(btn, false); }
}

async function runFull() {
  const f = readForm();
  if (!f) return;
  if (f.resolver.error) return notify.warn(f.resolver.error);
  const btn = $("#full");
  setBusy(btn, true);
  const box = $("#results");
  clear(box).append(h("div", { class: "notice", text: "Running lookups and security analysis…" }));
  try {
    const inv = await api.post("/api/v1/investigations", { domain: f.domain, types: f.types, resolver: f.resolver.value, include_security: true });
    clear(box).append(h("div", { class: "stack" },
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("h2", { text: `Investigation #${inv.id}: ${inv.domain}` }), metaLine(inv)), h("a", { class: "btn sm", href: `/investigations?open=${inv.id}`, text: "Open in Investigations" }))),
      scoreCard(inv),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: "Security findings" })), h("div", { class: "card-body" }, findingsView(inv.findings))),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: "DNS records" })), h("div", { class: "card-body" }, recordBlocks(inv.records)))));
    notify.ok(`Investigation #${inv.id} saved`);
  } catch (err) {
    clear(box).append(h("div", { class: "notice error", role: "alert", text: err.message }));
  } finally { setBusy(btn, false); }
}

async function runPropagation(e) {
  e.preventDefault();
  const d = validateDomain(domainInput.value);
  setFieldError(domainInput, d.error || "");
  if (d.error) return domainInput.focus();
  const list = $("#prop-resolvers").value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  if (list.length < 2 || list.length > 8) return notify.warn("Enter between 2 and 8 resolvers.");
  const btn = $("#prop-go");
  setBusy(btn, true);
  const box = $("#prop-results");
  try {
    const r = await api.post("/api/v1/propagation", { domain: d.value, type: $("#prop-type").value, resolvers: list });
    const palette = ["ok", "info", "warn", "crit", "unk"];
    clear(box).append(h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", null, h("h2", { text: `Propagation: ${r.domain} ${r.type}` }),
        h("div", { class: "kv" }, h("span", null, h("b", { text: "Wall time " }), `${r.wall_ms} ms`), h("span", null, h("b", { text: "Sum of latencies " }), `${r.sum_latency_ms} ms`), h("span", null, `${r.answered} answered, ${r.failed} failed`)))),
      h("div", { class: "card-body stack" },
        h("div", { class: "notice " + (r.consistent ? "" : "warn"), text: r.note }),
        h("div", { class: "table-wrap" }, h("table", { class: "data" },
          h("thead", null, h("tr", null, ["Resolver", "Result", "Latency", "Answer set"].map((c) => h("th", { scope: "col", text: c })))),
          h("tbody", null, r.outcomes.map((o) => h("tr", null,
            h("td", null, h("span", { class: "mono", text: o.resolver })),
            h("td", null, !o.ok ? h("span", { class: "badge crit", text: "FAILED" }) : h("span", { class: "badge " + palette[o.group % palette.length] }, `${o.rcode} · group ${o.group + 1}`)),
            h("td", { class: "num", text: `${o.latency_ms} ms` }),
            h("td", { class: "wrap" }, !o.ok ? h("span", { class: "muted", text: o.error }) : o.values.length ? o.values.map((v) => h("div", { class: "mono", text: v })) : h("span", { class: "muted", text: "(no records)" }))))))))));
  } catch (err) {
    clear(box).append(h("div", { class: "notice error", role: "alert", text: err.message }));
  } finally { setBusy(btn, false); }
}

$("#lookup-form").addEventListener("submit", runLookup);
$("#full").addEventListener("click", runFull);
$("#prop-form").addEventListener("submit", runPropagation);
domainInput.addEventListener("input", () => setFieldError(domainInput, ""));

const preset = new URLSearchParams(location.search).get("d");
if (preset) { domainInput.value = preset; }
export { sevBadge, icon };
