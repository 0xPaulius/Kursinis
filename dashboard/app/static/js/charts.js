// Grafikų spalvos pagal temą (css/theme.css kintamieji); perjungus temą kviečiama applyTheme().

const live = new Set();

export function token(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

// Temos spalvos grafikams yra #RRGGBB, todėl permatomumą pridedame rgba() forma.
export function withAlpha(hex, alpha) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

export function themeOptions() {
  return {
    text: token("--text-muted"),
    grid: token("--line-weak"),
    tooltipBg: token("--panel"),
    tooltipText: token("--text"),
    tooltipBorder: token("--line"),
    font: { family: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", size: 10.5 },
  };
}

// Ašys, tinklelis ir patarimo langas — bendri visiems linijiniams grafikams.
export function applyAxes(chart, o = themeOptions()) {
  for (const axis of Object.values(chart.options.scales || {})) {
    axis.grid = { ...(axis.grid || {}), color: o.grid };
    axis.border = { ...(axis.border || {}), color: o.grid };
    axis.ticks = { ...(axis.ticks || {}), color: o.text, font: o.font };
  }
  Object.assign(chart.options.plugins.tooltip, {
    backgroundColor: o.tooltipBg,
    titleColor: o.tooltipText,
    bodyColor: o.tooltipText,
    borderColor: o.tooltipBorder,
    borderWidth: 1,
  });
}

// Ilgesniems nei paros laikotarpiams būtina ir data.
export function timeLabels(points, lang) {
  const options = { hour: "2-digit", minute: "2-digit" };
  if (Date.parse(points.at(-1).time) - Date.parse(points[0].time) >= 86400000) {
    Object.assign(options, { month: "2-digit", day: "2-digit" });
  }
  const format = new Intl.DateTimeFormat(lang === "lt" ? "lt-LT" : "en-GB", options);
  return points.map(p => format.format(new Date(p.time)));
}

export function track(chart, restyle) {
  live.add({ chart, restyle });
  return chart;
}

export function forget(chart) {
  for (const item of live) if (item.chart === chart) live.delete(item);
}

export function applyTheme() {
  const o = themeOptions();
  for (const { chart, restyle } of live) {
    restyle(chart, o);
    chart.update("none");
  }
}

// max — skalės viršus (numatyta: didžiausia reikšmė; procentams — 100).
export function sparkline(svg, values, color, max = Math.max(...values) || 1) {
  const NS = "http://www.w3.org/2000/svg";
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  if (values.length < 2) return;
  const [, , w, h] = svg.getAttribute("viewBox").split(" ").map(Number);
  const pts = values.map((v, i) => `${(i * w / (values.length - 1)).toFixed(1)},${(h - h * v / max).toFixed(1)}`);
  const area = document.createElementNS(NS, "polygon");
  area.setAttribute("points", `0,${h} ${pts.join(" ")} ${w},${h}`);
  area.setAttribute("fill", withAlpha(color, 0.18));
  const line = document.createElementNS(NS, "polyline");
  line.setAttribute("points", pts.join(" "));
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", color);
  line.setAttribute("stroke-width", "1.5");
  line.setAttribute("vector-effect", "non-scaling-stroke");
  svg.append(area, line);
}
