import { h, icon } from "./dom.js";

export function toast(type, message, ms) {
  const box = document.getElementById("toasts");
  if (!box) return;
  const el = h("div", { class: "toast " + type, role: type === "error" ? "alert" : "status" },
    h("div", { class: "msg", text: message }),
    h("button", { class: "icon-btn sm", type: "button", "aria-label": "Dismiss", onclick: () => el.remove() }, icon("x", "sm")));
  box.append(el);
  setTimeout(() => el.remove(), ms || (type === "error" ? 9000 : 4500));
}

export const notify = {
  ok: (m) => toast("success", m),
  info: (m) => toast("info", m),
  warn: (m) => toast("warn", m),
  error: (e) => toast("error", e instanceof Error ? e.message : String(e)),
};
