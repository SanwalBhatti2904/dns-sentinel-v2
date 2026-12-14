import { h, icon, clear } from "./dom.js";

/**
 * Render a data table into `container`.
 * spec: { columns:[{key,label,sortable,class,render(row)}], rows, sort:{key,dir},
 *         onSort(key), empty:{title,text}, onRowClick(row), caption }
 * Cell content comes from render() as DOM nodes / plain strings (never HTML).
 */
export function renderTable(container, spec) {
  clear(container);
  const { columns, rows } = spec;
  if (!rows || rows.length === 0) {
    const e = spec.empty || {};
    container.append(h("div", { class: "empty" }, h("strong", { text: e.title || "Nothing to show" }), e.text || ""));
    return;
  }
  const head = h("tr", null, columns.map((c) => {
    const th = h("th", { scope: "col", class: c.class || "" });
    if (c.sortable && spec.onSort) {
      const active = spec.sort && spec.sort.key === c.key;
      th.setAttribute("aria-sort", active ? (spec.sort.dir === "asc" ? "ascending" : "descending") : "none");
      th.append(h("button", { class: "sort-btn", type: "button", onclick: () => spec.onSort(c.key) },
        c.label, h("span", { class: "sort-ind", "aria-hidden": "true", text: active ? (spec.sort.dir === "asc" ? "▲" : "▼") : "" })));
    } else th.append(c.label);
    return th;
  }));
  const body = h("tbody", null, rows.map((row) => {
    const tr = h("tr", { class: spec.onRowClick ? "clickable" : "" }, columns.map((c) => {
      const v = c.render ? c.render(row) : row[c.key];
      return h("td", { class: c.class || "" }, v === null || v === undefined || v === "" ? h("span", { class: "muted", text: "—" }) : v);
    }));
    if (spec.onRowClick) {
      tr.tabIndex = 0;
      tr.addEventListener("click", (e) => { if (!e.target.closest("button, a, input, select, label")) spec.onRowClick(row); });
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === tr) spec.onRowClick(row); });
    }
    return tr;
  }));
  container.append(h("div", { class: "table-wrap" }, h("table", { class: "data" },
    spec.caption ? h("caption", { class: "sr-only", text: spec.caption }) : null, h("thead", null, head), body)));
}

export function renderPager(container, { total, limit, offset, onPage }) {
  clear(container);
  if (total <= limit && offset === 0) {
    container.hidden = true;
    return;
  }
  container.hidden = false;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  container.append(
    h("span", { text: `${from.toLocaleString()}–${to.toLocaleString()} of ${total.toLocaleString()}` }),
    h("div", { class: "btns" },
      h("button", { class: "btn sm", type: "button", disabled: offset === 0, "aria-label": "Previous page", onclick: () => onPage(Math.max(0, offset - limit)) }, icon("chevron-left", "sm"), "Prev"),
      h("button", { class: "btn sm", type: "button", disabled: offset + limit >= total, "aria-label": "Next page", onclick: () => onPage(offset + limit) }, "Next", icon("chevron-right", "sm"))));
}

/** Table that sorts and pages in the browser (for already-fetched, bounded data). */
export function clientTable(container, { columns, rows, pageSize = 5, sort, empty, onRowClick, caption }) {
  const body = h("div");
  const pager = h("div", { class: "pager", hidden: true });
  container.replaceChildren(body, pager);
  const state = { sort: sort || null, offset: 0 };
  const draw = () => {
    let data = rows.slice();
    if (state.sort) {
      const { key, dir } = state.sort;
      const col = columns.find((c) => c.key === key);
      const val = (r) => (col && col.sortValue ? col.sortValue(r) : r[key]);
      data.sort((a, b) => {
        const x = val(a), y = val(b);
        if (x === y) return 0;
        if (x === null || x === undefined) return 1;
        if (y === null || y === undefined) return -1;
        const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
        return dir === "asc" ? c : -c;
      });
    }
    const page = data.slice(state.offset, state.offset + pageSize);
    renderTable(body, {
      columns, rows: page, sort: state.sort, empty, onRowClick, caption,
      onSort: (key) => {
        state.sort = state.sort && state.sort.key === key && state.sort.dir === "desc" ? { key, dir: "asc" } : { key, dir: "desc" };
        state.offset = 0;
        draw();
      },
    });
    renderPager(pager, { total: data.length, limit: pageSize, offset: state.offset, onPage: (o) => { state.offset = o; draw(); } });
  };
  draw();
}

export const sevBadge = (sev) => h("span", { class: "badge " + sev }, h("span", { class: "dot" }), sev);
export const riskBadge = (risk, cls) => h("span", { class: "risk " + cls, text: Number(risk).toFixed(1) });
