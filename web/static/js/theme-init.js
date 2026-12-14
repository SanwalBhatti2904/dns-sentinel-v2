/* Runs synchronously in <head> so the correct theme is applied before first paint. */
(function () {
  var KEY = "dns-sentinel-theme";
  var pref = null;
  try { pref = localStorage.getItem(KEY); } catch (e) { /* storage unavailable */ }
  var theme = pref === "light" || pref === "dark"
    ? pref
    : (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  document.documentElement.setAttribute("data-theme", theme);
  try {
    if (localStorage.getItem("dns-sentinel-sidebar") === "collapsed") {
      document.documentElement.setAttribute("data-sidebar", "collapsed");
    }
  } catch (e) { /* ignore */ }
})();
