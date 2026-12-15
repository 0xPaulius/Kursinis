// Anomalijų puslapis: srauto grafikas, įspėjimai pagal tipą, chronologija, raw logai.

import { el, setText } from "../dom.js";
import { state } from "../state.js";
import { alertExpl, alertTitle, t } from "../i18n.js";
import { alertRow, sevBadge } from "../alert-dialog.js";
import { alertsPerInterval, alertMatchesDevice, worstSeverity } from "../alert-window.js";
import { filteredAlerts, updateSearchUI } from "../shell.js";
import { applyAxes, timeLabels, forget, themeOptions, token, track } from "../charts.js";
import { logLineClass, numFmt } from "../format.js";

// main.js duomenų įkėlimo funkcijos (puslapiai main.js neimportuoja).
let ctx = {};

export function renderAnomaliesPage() {
  updateSearchUI();
  renderPulseChart();
  renderAlertTypes();
  renderChronology();
  populateLogsHostSelect();
  renderRawLogs();
}

export function renderPulseChart() {
  const canvas  = el("pulse-chart");
  const emptyEl = el("pulse-empty");
  if (!canvas) return;

  const pts = state.history;
  canvas.parentElement.classList.toggle("hidden", !pts.length);
  if (!pts.length) {
    setText("pulse-scope", "");
    if (state.pulseChart) { forget(state.pulseChart); state.pulseChart.destroy(); state.pulseChart = null; }
    canvas.classList.add("hidden");
    if (emptyEl) { emptyEl.classList.remove("hidden"); emptyEl.textContent = t("no_events"); }
    return;
  }
  canvas.classList.remove("hidden");
  if (emptyEl) emptyEl.classList.add("hidden");

  const host = state.trafficHost;
  const device = state.devices.find(d => d.hostname === host);
  const alerts = filteredAlerts().filter(a => !host || alertMatchesDevice(a, device || { hostname: host }));
  const alertCounts = alertsPerInterval(pts, state.stepSeconds, alerts);
  const labels = timeLabels(pts, state.lang);
  const scope = [device?.name || host || t("dev_all"), t("chart_step")(state.stepSeconds / 60)];
  setText("pulse-scope", scope.join(", "));
  const values = pts.map(p => p.count);
  const pointRadii  = alertCounts.map(c => (c > 0 ? 5 : 0));

  if (state.pulseChart) {
    const ch = state.pulseChart;
    ch.data.labels = labels;
    ch.data.datasets[0].data = values;
    ch.data.datasets[0].pointRadius = pointRadii;
    ch._alertCounts = alertCounts;
    restylePulseChart(ch, themeOptions());
    ch.update("none");
    return;
  }

  state.pulseChart = new Chart(canvas, {
    type: "line",
    data: {
      labels,
      datasets: [{
        data: values,
        tension: 0,
        borderWidth: 1.5,
        pointRadius: pointRadii,
        pointHoverRadius: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { intersect: false, mode: "index" },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            // Antra eilutė — tik intervalui, kuriame buvo įspėjimų.
            label: (ctx) => {
              const ac = (state.pulseChart && state.pulseChart._alertCounts) || [];
              const n = ac[ctx.dataIndex] || 0;
              const logs = t("pulse_tip_logs")(numFmt(ctx.parsed.y));
              return n > 0 ? [logs, t("pulse_tip_alerts")(n)] : logs;
            },
          },
        },
      },
      scales: {
        x: { ticks: { maxTicksLimit: 8 } },
        y: { beginAtZero: true },
      },
    },
  });
  state.pulseChart._alertCounts = alertCounts;
  restylePulseChart(state.pulseChart, themeOptions());
  state.pulseChart.update("none");
  track(state.pulseChart, restylePulseChart);
}

// Taškas raudonas, kai tame intervale buvo alertas; spalvos — iš temos.
function restylePulseChart(chart, o) {
  const ok = token("--ok");
  const crit = token("--crit");
  const colors = (chart._alertCounts || []).map(c => (c > 0 ? crit : ok));
  Object.assign(chart.data.datasets[0], { borderColor: ok, pointBackgroundColor: colors, pointBorderColor: colors });
  applyAxes(chart, o);
}

// Įspėjimų tipai pagal dažnumą: kiek kartų tipas pasikartojo tarp rodomų įspėjimų ir aukščiausias
// tikrasis tų įspėjimų lygis (ne fiksuota tipo „rizika", kuri prieštaravo eilutėms žemiau).
function renderAlertTypes() {
  const tbody = el("alert-types-table");
  if (!tbody) return;
  tbody.textContent = "";

  const alerts = filteredAlerts();
  setText("alert-types-scope", alerts.length ? t("cards_scope")(alerts.length) : "");
  const byType = {};
  for (const a of alerts) (byType[a.alert_type] = byType[a.alert_type] || []).push(a);
  const types = Object.entries(byType).sort((a, b) => b[1].length - a[1].length);

  if (!types.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 3;
    td.className = "empty";
    td.textContent = t("no_events");
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  types.forEach(([type, list]) => {
    const sample = list[0];   // naujausias: jo backend tekstai (LT) — kai žodyne tipo nėra
    const worst = worstSeverity(list);
    const tr = document.createElement("tr");
    tr.title = alertExpl(type) || sample.explanation || "";
    const name = document.createElement("td");
    name.textContent = alertTitle(type, sample.title);
    const sev = document.createElement("td");
    if (worst) sev.appendChild(sevBadge(worst));
    const count = document.createElement("td");
    count.className = "text-right tabular-nums";
    count.textContent = numFmt(list.length);
    tr.append(name, sev, count);
    tbody.appendChild(tr);
  });
}

function renderChronology() {
  const tbody = el("chronology-table");
  if (!tbody) return;
  tbody.textContent = "";
  el("view-all-chrono").classList.toggle("hidden", !state.showAllAlerts && state.windowAlerts.length <= state.alerts.length);
  setText("view-all-chrono", state.showAllAlerts ? t("show_less") : t("view_all_chrono"));

  const alerts = filteredAlerts();
  if (!alerts.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty";
    td.textContent = t("no_events");
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  alerts.forEach(a => tbody.appendChild(alertRow(a)));
}

function toggleShowAllAlerts() {
  state.showAllAlerts = !state.showAllAlerts;
  renderAnomaliesPage();
}

function onLogsHostChange() {
  const sel = el("logs-host-select");
  state.logsHost = sel ? sel.value : "";
  ctx.loadRawLogs();
}

export function populateLogsHostSelect() {
  const sel = el("logs-host-select");
  if (!sel) return;
  const cur = state.logsHost;
  sel.textContent = "";
  const optAll = document.createElement("option");
  optAll.value = "";
  optAll.textContent = t("dev_all");
  sel.appendChild(optAll);
  state.devices.forEach(d => {
    const o = document.createElement("option");
    o.value = d.hostname;
    o.textContent = d.ip ? `${d.name} (${d.ip})` : d.name;
    sel.appendChild(o);
  });
  sel.value = cur;
  if (sel.value !== cur) { state.logsHost = ""; sel.value = ""; }
}

function logMatchesQuery(l, q) {
  if (!q) return true;
  return [l.line, l.host, l.program, l.severity]
    .some(f => String(f || "").toLowerCase().includes(q));
}

export function renderRawLogs() {
  const listEl = el("logs-list");
  const emptyEl = el("logs-empty");
  if (!listEl) return;
  listEl.textContent = "";

  const q = state.search;
  const logs = q ? state.rawLogs.filter(l => logMatchesQuery(l, q)) : state.rawLogs;

  if (!logs.length) {
    if (emptyEl) { emptyEl.classList.remove("hidden"); emptyEl.textContent = t("logs_empty"); }
    return;
  }
  if (emptyEl) emptyEl.classList.add("hidden");

  logs.forEach(l => {
    const row = document.createElement("div");
    row.className = logLineClass(l.severity);
    row.textContent = l.line || "";
    listEl.appendChild(row);
  });
}

export function init(context) {
  ctx = context;
  el("view-all-chrono")?.addEventListener("click", toggleShowAllAlerts);
  el("logs-host-select")?.addEventListener("change", onLogsHostChange);
  el("logs-refresh-btn")?.addEventListener("click", () => ctx.loadRawLogs());
}

export const render = renderAnomaliesPage;
