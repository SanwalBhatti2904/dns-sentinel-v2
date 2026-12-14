// Theme-aware Chart.js wrapper. Charts are rebuilt from design tokens when the
// theme changes so colours always come from the active palette.
export function colors() {
  const cs = getComputedStyle(document.documentElement);
  const v = (n) => cs.getPropertyValue(n).trim();
  return {
    text: v("--text-2"), muted: v("--muted"), grid: v("--grid"), surface: v("--surface"), border: v("--border"),
    series: [v("--chart-1"), v("--chart-2"), v("--chart-3"), v("--chart-4"), v("--chart-5"), v("--chart-6")],
    crit: v("--crit"), warn: v("--warn"), info: v("--info"), unk: v("--unk"), ok: v("--ok"), accent: v("--accent"),
  };
}

export function alpha(hex, a) {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return hex;
  const n = parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

export function baseOptions(c) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    resizeDelay: 120,
    animation: { duration: 250 },
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { position: "bottom", labels: { color: c.text, boxWidth: 10, boxHeight: 10, usePointStyle: true, padding: 14 } },
      tooltip: { backgroundColor: c.surface, titleColor: c.text, bodyColor: c.text, borderColor: c.border, borderWidth: 1, padding: 10 },
    },
    scales: {
      x: { grid: { display: false }, ticks: { color: c.muted, maxRotation: 0, autoSkip: true, maxTicksLimit: 8 }, border: { color: c.border } },
      y: { beginAtZero: true, grid: { color: c.grid }, ticks: { color: c.muted, precision: 0 }, border: { display: false } },
    },
  };
}

const live = new Set();

export class ThemedChart {
  /** build(colors) must return a full Chart.js config. */
  constructor(canvas, build) {
    this.canvas = canvas;
    this.build = build;
    this.chart = null;
    this.render();
    live.add(this);
  }
  render() {
    if (typeof Chart === "undefined") return;
    if (this.chart) this.chart.destroy();
    this.chart = new Chart(this.canvas, this.build(colors()));
  }
  setBuild(build) {
    this.build = build;
    this.render();
  }
}

window.addEventListener("themechange", () => {
  // Wait one frame so the new CSS variables are in effect.
  requestAnimationFrame(() => live.forEach((c) => c.render()));
});
