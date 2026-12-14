const KEY = "dns-sentinel-theme";
const root = document.documentElement;

export function preference() {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch (e) { return "system"; }
}

export function systemTheme() {
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function current() { return root.getAttribute("data-theme") === "dark" ? "dark" : "light"; }

function apply(theme, animate) {
  if (animate) {
    root.classList.add("theme-transition");
    setTimeout(() => root.classList.remove("theme-transition"), 350);
  }
  root.setAttribute("data-theme", theme);
  syncToggle();
  window.dispatchEvent(new CustomEvent("themechange", { detail: { theme } }));
}

/** pref: "light" | "dark" | "system" */
export function setPreference(pref, animate = true) {
  try {
    if (pref === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, pref);
  } catch (e) { /* storage unavailable: theme still applies for this page */ }
  apply(pref === "system" ? systemTheme() : pref, animate);
}

function syncToggle() {
  const btn = document.getElementById("theme-toggle");
  if (!btn) return;
  const next = current() === "dark" ? "light" : "dark";
  btn.setAttribute("aria-label", `Switch to ${next} theme`);
  btn.setAttribute("title", `Switch to ${next} theme`);
}

export function initTheme() {
  const btn = document.getElementById("theme-toggle");
  syncToggle();
  if (btn) btn.addEventListener("click", () => setPreference(current() === "dark" ? "light" : "dark"));
  // Follow the OS only while the user has not chosen explicitly.
  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => { if (preference() === "system") apply(systemTheme(), true); };
    if (mq.addEventListener) mq.addEventListener("change", onChange);
  }
  // Keep multiple open tabs in sync.
  window.addEventListener("storage", (e) => {
    if (e.key === KEY) apply(preference() === "system" ? systemTheme() : preference(), false);
  });
}
