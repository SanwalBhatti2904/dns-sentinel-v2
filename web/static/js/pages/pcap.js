import { $, h, icon, clear, debounce } from "../core/dom.js";
import { api, qs } from "../core/api.js";
import { notify } from "../core/notify.js";
import { fmtBytes, fmtNum, fmtTime, trimDot } from "../core/format.js";
import { renderTable, renderPager } from "../core/table.js";

const MAX = 50 * 1024 * 1024;
let current = null; // analysis meta
let xhr = null;
const es = { offset: 0, limit: 50 };

const drop = $("#drop"), fileIn = $("#file");
$("#choose").addEventListener("click", () => fileIn.click());
fileIn.addEventListener("change", () => fileIn.files[0] && upload(fileIn.files[0]));
for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("drag"); });
for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("drag"); });
drop.addEventListener("drop", (e) => e.dataTransfer.files[0] && upload(e.dataTransfer.files[0]));
$("#up-cancel").addEventListener("click", () => xhr && xhr.abort());

function showError(msg) { const e = $("#up-error"); e.textContent = msg; e.hidden = !msg; }

function upload(file) {
  showError("");
  if (file.size === 0) return showError("The selected file is empty.");
  if (file.size > MAX) return showError(`The file is ${fmtBytes(file.size)}; the limit is 50 MB.`);
  const fd = new FormData();
  fd.append("file", file);
  xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/v1/pcap");
  $("#upload-state").hidden = false;
  $("#up-name").textContent = `${file.name} (${fmtBytes(file.size)})`;
  const setPct = (p, label) => { $("#up-fill").style.width = p + "%"; $("#up-bar").setAttribute("aria-valuenow", String(Math.round(p))); $("#up-pct").textContent = label; };
  setPct(0, "Uploading…");
  xhr.upload.onprogress = (e) => { if (e.lengthComputable) { const p = (e.loaded / e.total) * 100; setPct(p, p >= 100 ? "Analyzing…" : `${Math.round(p)}%`); } };
  xhr.onload = () => {
    $("#upload-state").hidden = true;
    let data = null;
    try { data = JSON.parse(xhr.responseText); } catch (e) { /* non-JSON */ }
    if (xhr.status === 200 && data && data.analysis) { fileIn.value = ""; show(data.analysis); loadHistory(); notify.ok("Analysis complete"); }
    else showError((data && data.error) || `Upload failed (HTTP ${xhr.status}).`);
  };
  xhr.onerror = () => { $("#upload-state").hidden = true; showError("The upload failed: the server could not be reached."); };
  xhr.onabort = () => { $("#upload-state").hidden = true; showError("Upload cancelled."); };
  xhr.send(fd);
}

function statCard(label, value, sub) {
  return h("div", { class: "card stat" }, h("span", { class: "label", text: label }), h("span", { class: "value", text: value }), sub ? h("span", { class: "sub", text: sub }) : null);
}

function bars(title, items) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: title })),
    h("div", { class: "card-body" }, items.length === 0 ? h("span", { class: "muted", text: "No data" }) :
      h("div", { class: "bars" }, items.map((i) => { const fill = h("i"); fill.style.width = (i.count / max) * 100 + "%";
        return h("div", { class: "bar-row" }, h("span", { class: "name", title: i.label, text: trimDot(i.label) }), h("span", { class: "track" }, fill), h("span", { class: "muted", text: fmtNum(i.count) })); }))));
}

function show(meta) {
  current = meta;
  es.offset = 0;
  $("#analysis").hidden = false;
  $("#a-file").textContent = `${meta.file} · ${fmtBytes(meta.size_bytes)} · analyzed ${fmtTime(meta.created_at)}`;
  clear($("#a-stats")).append(
    statCard("Packets seen", fmtNum(meta.packets_seen)), statCard("DNS messages", fmtNum(meta.dns_messages)),
    statCard("Queries", fmtNum(meta.queries)), statCard("Responses", fmtNum(meta.responses)),
    statCard("Parse errors", fmtNum(meta.parse_errors), meta.parse_errors ? "see 'Parse errors' filter" : "none"),
    statCard("Events stored", fmtNum(meta.stored_events), meta.events_trimmed ? "trimmed at the storage cap" : "all events kept"));
  clear($("#a-breakdowns")).append(bars("Top queried names", meta.top_names), bars("Query types", meta.qtypes), bars("Response codes", meta.rcodes));
  $("#exp-csv").href = exportUrl("csv");
  $("#exp-json").href = exportUrl("json");
  loadEvents();
}

const filters = () => ({ q: $("#e-q").value.trim(), event: $("#e-event").value, qtype: $("#e-qtype").value.trim(), rcode: $("#e-rcode").value.trim(), transport: $("#e-transport").value });
const exportUrl = (fmt) => `/api/v1/pcap/analyses/${current.id}/export${qs({ format: fmt, ...filters() })}`;

async function loadEvents() {
  if (!current) return;
  $("#exp-csv").href = exportUrl("csv");
  $("#exp-json").href = exportUrl("json");
  try {
    const r = await api.get(`/api/v1/pcap/analyses/${current.id}/events`, { ...filters(), limit: es.limit, offset: es.offset });
    renderTable($("#events"), {
      rows: r.items,
      empty: { title: "No events match", text: "Clear the filters to see all events." },
      columns: [
        { key: "timestamp_us", label: "Time (UTC)", class: "nowrap", render: (e) => e.timestamp_us ? new Date(e.timestamp_us / 1000).toISOString().replace("T", " ").replace("Z", "") : null },
        { key: "event", label: "Event", render: (e) => h("span", { class: "badge " + (e.event === "parse_error" ? "crit" : e.event === "dns_response" ? "info" : "ok"), text: e.event.replace("dns_", "") }) },
        { key: "flow", label: "Flow", class: "nowrap", render: (e) => e.src_ip ? h("span", { class: "mono", text: `${e.src_ip}:${e.src_port} → ${e.dst_ip}:${e.dst_port}` }) : null },
        { key: "transport", label: "Proto", render: (e) => (e.transport || "").toUpperCase() },
        { key: "dns_id", label: "ID", class: "num" },
        { key: "qname", label: "Name", class: "wrap", render: (e) => e.qname ? h("span", { class: "mono", text: trimDot(e.qname) }) : (e.error ? h("span", { class: "muted", text: e.error }) : null) },
        { key: "qtype", label: "Type" },
        { key: "rcode", label: "Rcode", render: (e) => e.rcode ? h("span", { class: "badge " + (e.rcode === "NOERROR" ? "ok" : "warn"), text: e.rcode }) : null },
        { key: "answer_count", label: "Ans", class: "num" },
      ],
    });
    renderPager($("#ev-pager"), { total: r.total, limit: es.limit, offset: es.offset, onPage: (o) => { es.offset = o; loadEvents(); } });
  } catch (e) { notify.error(e); }
}

async function loadHistory() {
  try {
    const list = await api.get("/api/v1/pcap/analyses");
    renderTable($("#history"), {
      rows: list,
      empty: { title: "No analyses yet", text: "Uploaded captures appear here after analysis." },
      columns: [
        { key: "file", label: "File", render: (m) => h("strong", { text: m.file }) },
        { key: "created_at", label: "Analyzed", render: (m) => fmtTime(m.created_at) },
        { key: "dns_messages", label: "DNS msgs", class: "num", render: (m) => fmtNum(m.dns_messages) },
        { key: "parse_errors", label: "Errors", class: "num" },
        { key: "a", label: "", render: (m) => h("div", { class: "row" },
            h("button", { class: "btn sm", type: "button", onclick: () => { show(m); window.scrollTo({ top: 0, behavior: "smooth" }); } }, "Open"),
            h("button", { class: "btn sm danger", type: "button", "aria-label": `Delete analysis of ${m.file}`, onclick: async () => { try { await api.del(`/api/v1/pcap/analyses/${m.id}`); if (current && current.id === m.id) { current = null; $("#analysis").hidden = true; } loadHistory(); } catch (e) { notify.error(e); } } }, icon("trash", "sm"))) },
      ],
    });
  } catch (e) { notify.error(e); }
}

$("#ev-filters").addEventListener("submit", (e) => e.preventDefault());
for (const id of ["e-q", "e-qtype", "e-rcode"]) $("#" + id).addEventListener("input", debounce(() => { es.offset = 0; loadEvents(); }, 300));
for (const id of ["e-event", "e-transport"]) $("#" + id).addEventListener("change", () => { es.offset = 0; loadEvents(); });
loadHistory();
