// Reusable view fragments shared by several pages.
import { h, icon, clear } from "./dom.js";
import { sevBadge } from "./table.js";
import { fmtTime, trimDot } from "./format.js";
import { validateResolver } from "./validate.js";

/** Record-type checkboxes styled as pills. */
export function typeChooser(types, selected) {
  const sel = new Set(selected);
  const boxes = types.map((t) => h("label", { class: "type-pill" }, h("input", { type: "checkbox", name: "rtype", value: t, checked: sel.has(t) }), h("span", { text: t })));
  const set = (list) => boxes.forEach((b) => { const i = b.querySelector("input"); i.checked = list.includes(i.value); });
  const el = h("div", null,
    h("div", { class: "type-grid", role: "group", "aria-label": "Record types" }, boxes),
    h("div", { class: "row mt" },
      h("button", { class: "btn sm ghost", type: "button", onclick: () => set(types) }, "All"),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => set([]) }, "None"),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => set(["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"]) }, "Common"),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => set(["DNSKEY", "DS", "RRSIG", "NSEC", "NSEC3"]) }, "DNSSEC")));
  return { el, value: () => boxes.map((b) => b.querySelector("input")).filter((i) => i.checked).map((i) => i.value), set };
}

/** Resolver picker: stored default, presets, or a custom address. */
export function resolverControl(cfg, id = "resolver") {
  const sel = h("select", { id }, 
    h("option", { value: "", text: `Default (${cfg.default_resolver})` }),
    cfg.resolver_presets.map((p) => h("option", { value: p.address, text: `${p.name} (${p.address})` })),
    h("option", { value: "__custom", text: "Custom…" }));
  const custom = h("input", { type: "text", id: id + "-custom", placeholder: "e.g. 9.9.9.9 or 10.0.0.2:5353", autocomplete: "off", spellcheck: "false", hidden: true, "aria-label": "Custom resolver address" });
  sel.addEventListener("change", () => { custom.hidden = sel.value !== "__custom"; if (!custom.hidden) custom.focus(); });
  return {
    el: h("div", { class: "field" }, h("label", { for: id, text: "Resolver" }), sel, custom),
    select: sel, custom,
    value() {
      if (sel.value !== "__custom") return { value: sel.value };
      const r = validateResolver(custom.value);
      return r.error ? { error: r.error } : { value: r.value };
    },
  };
}

function ttlText(ttl) { return ttl === undefined || ttl === null ? "—" : String(ttl); }

/** One block per record type with a table of its answers. */
export function recordBlocks(recordSets) {
  if (!recordSets || recordSets.length === 0) return h("div", { class: "empty" }, h("strong", { text: "No record queries" }), "This investigation did not query any record types.");
  return h("div", null, recordSets.map((rs) => {
    const body = rs.error
      ? h("div", { class: "notice error", text: `Query failed: ${rs.error}` })
      : rs.answers.length === 0
        ? h("div", { class: "empty" }, h("strong", { text: "No records" }), rs.rcode === "NXDOMAIN" ? "The name does not exist (NXDOMAIN)." : `The resolver answered ${rs.rcode || "no data"} with no ${rs.type} records.`)
        : h("div", { class: "table-wrap" }, h("table", { class: "data" },
            h("thead", null, h("tr", null, ["Name", "Type", "TTL", "Value"].map((c) => h("th", { scope: "col", class: c === "TTL" ? "num" : "", text: c })))),
            h("tbody", null, rs.answers.map((a) => h("tr", null,
              h("td", { class: "wrap" }, h("span", { class: "mono", text: trimDot(a.name) })),
              h("td", { text: a.type }),
              h("td", { class: "num", text: ttlText(a.ttl) }),
              h("td", { class: "wrap" }, h("span", { class: "mono", text: a.value })))))));
    return h("section", { class: "result-block", "aria-label": `${rs.type} records` },
      h("div", { class: "result-head" },
        h("span", { class: "type", text: rs.type }),
        rs.error ? h("span", { class: "badge crit", text: "ERROR" }) : h("span", { class: "badge " + (rs.rcode === "NOERROR" ? "ok" : "warn"), text: rs.rcode }),
        h("span", { class: "kv" }, h("span", null, h("b", { text: String(rs.answers.length) }), " record(s)"), rs.error ? null : h("span", null, h("b", { text: `${rs.latency_ms} ms` }), " latency"))),
      body);
  }));
}

export function scoreGauge(inv) {
  const s = inv.score;
  const pct = s === null || s === undefined ? 0 : s;
  const color = s === null || s === undefined ? "var(--unk)" : s >= 80 ? "var(--ok)" : s >= 60 ? "var(--warn)" : "var(--crit)";
  const g = h("div", { class: "gauge", role: "img", "aria-label": s === null || s === undefined ? "No score available" : `Posture score ${s} out of 100, grade ${inv.grade}` },
    h("div", { class: "gauge-inner" }, h("span", { text: s === null || s === undefined ? "n/a" : String(s) }), h("small", { text: s === null || s === undefined ? "" : "Grade " + inv.grade })));
  g.style.setProperty("--pct", String(pct));
  g.style.setProperty("--gauge-color", color);
  return g;
}

export function sevCounts(inv) {
  return h("div", { class: "sev-counts" },
    [["CRITICAL", inv.critical_count], ["WARNING", inv.warning_count], ["INFO", inv.info_count], ["UNKNOWN", inv.unknown_count]]
      .map(([s, n]) => h("span", { class: "badge " + s, text: `${n} ${s}` })));
}

/** Score + counts + coverage disclosure for an investigation. */
export function scoreCard(inv) {
  const partial = inv.coverage !== null && inv.coverage !== undefined && inv.coverage < 100;
  return h("div", { class: "card score-card" },
    scoreGauge(inv),
    h("div", null,
      h("h3", { text: inv.score === null || inv.score === undefined ? "No posture score" : "Security posture score" }),
      sevCounts(inv),
      inv.score === null || inv.score === undefined
        ? h("p", { class: "muted", text: "No category could be evaluated, so no score is reported. This avoids implying a result that was not measured." })
        : h("p", { class: "muted small", text: `Coverage ${inv.coverage}% of checks evaluated${partial ? " — UNKNOWN checks are excluded from the score, so it is partial." : "."} Risk ${(inv.risk ?? 0).toFixed(1)} / 10.` }),
      h("details", { class: "method" }, h("summary", { text: "How is this calculated?" }),
        h("ul", null,
          h("li", { text: "Start at 100. Each CRITICAL finding deducts 20, each WARNING deducts 7; INFO and UNKNOWN deduct nothing." }),
          h("li", { text: "UNKNOWN (unverifiable) checks are never rewarded; they lower coverage instead." }),
          h("li", { text: "Risk = (100 − score) / 10. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, otherwise F." }),
          h("li", { text: "It is a heuristic of DNS-visible email and DNS hygiene, not a vulnerability assessment. A record being present does not prove a domain is secure." })))));
}

const ORDER = ["CRITICAL", "WARNING", "INFO", "UNKNOWN"];

export function findingsView(findings) {
  if (!findings || findings.length === 0) return h("div", { class: "empty" }, h("strong", { text: "No findings" }), "Run a security analysis to generate findings.");
  const sorted = findings.slice().sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  return h("div", null, sorted.map((f) => h("article", { class: "finding " + f.severity },
    h("div", { class: "f-head" }, sevBadge(f.severity), h("strong", { text: f.category })),
    h("div", { text: f.description }),
    f.evidence ? [h("div", { class: "f-label", text: "Evidence" }), h("div", { class: "codeblock", text: f.evidence })] : null,
    f.remediation ? [h("div", { class: "f-label", text: "Recommended remediation" }), h("div", { text: f.remediation })] : null)));
}

export function exportButtons(id) {
  return ["json", "csv", "html"].map((fmt) => h("a", { class: "btn sm", href: `/api/v1/investigations/${id}/export?format=${fmt}`, download: "" }, icon("download", "sm"), fmt.toUpperCase()));
}

export function metaLine(inv) {
  return h("div", { class: "kv" },
    h("span", null, h("b", { text: "Domain " }), inv.domain),
    h("span", null, h("b", { text: "Resolver " }), inv.resolver),
    h("span", null, h("b", { text: "Run " }), fmtTime(inv.created_at)),
    h("span", null, h("b", { text: "Type " }), inv.kind));
}

export { clear };
