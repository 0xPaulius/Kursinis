// Įėjimo modulis: duomenų įkėlimas, gyvi atnaujinimai, kalbos perjungimas, puslapių sujungimas.

import { el, setPlaceholder, setText } from "./dom.js";
import { state } from "./state.js";
import { fetchJSON, logout, openStream, requireAuth } from "./api.js";
import { applyLabels, t } from "./i18n.js";
import { initNavigation, initShortcuts, initTheme, navigate, refreshFrameLabels, renderHealth, setLive, setNavCount,
         showBanner, updateSearchUI } from "./shell.js";
import { initAlertDialog } from "./alert-dialog.js";
import { recentThreats } from "./alert-window.js";
import { trailingThrottle } from "./throttle.js";
import { init as initAnomalies, populateLogsHostSelect, renderAnomaliesPage, renderPulseChart, renderRawLogs } from "./pages/anomalies.js";
import { renderAttackCoverage } from "./pages/attack.js";
import { enterDevicesPage, init as initDevices, renderDevicesPage } from "./pages/devices.js";
import { init as initDeviceDetail, loadDeviceDetail, maybeRefreshDeviceDetail } from "./pages/device-detail.js";
import { init as initNotifications, load as loadNotificationSettings } from "./pages/notifications.js";
import { closeRangeMenu, init as initOverview, populateTrafficDeviceSelect, renderAlertPanels, renderMetrics, renderRangeMenu,
         renderTrafficChart, renderTrafficDeviceStats } from "./pages/overview.js";

function applyHealth(data) {
  state.health = data;
  renderHealth();
}

async function loadHealth() {
  try {
    applyHealth(await fetchJSON("/api/health/status"));
  } catch (e) {
    loadFailed("Health:", e);
  }
}

function applyTrafficCurrent(data) {
  state.current = data;
  renderMetrics();
}

async function loadTrafficCurrent() {
  try {
    applyTrafficCurrent(await fetchJSON("/api/traffic/current"));
  } catch (e) {
    loadFailed("Traffic current:", e);
  }
}

async function loadTrafficHistory() {
  try {
    const q = state.trafficHost ? `&host=${encodeURIComponent(state.trafficHost)}` : "";
    const data = await fetchJSON(`/api/traffic/history?hours=${state.rangeHours}${q}`);
    state.history = data.points || [];
    renderTrafficChart();
    if (state.page === "anomalies") renderPulseChart();
  } catch (e) {
    loadFailed("Traffic history:", e);
  }
}

// Nepavykęs įkėlimas: konsolėje — detalės, vartotojui — juosta su „Bandyti dar kartą".
function loadFailed(what, e) {
  console.error(what, e);
  showBanner("error", t("load_failed"), retryAll);
}

async function retryAll() {
  const detail = state.page === "devices" && state.deviceKey ? loadDeviceDetail() : null;
  await Promise.allSettled([loadHealth(), loadTrafficCurrent(), loadTrafficHistory(), loadAlerts(), loadDevices(), detail]);
}

function applyAlerts(data) {
  // Paskutinės valandos langas — iš visų gautų (iki 100), lentelės ir kortelės — 20 naujausių.
  state.windowAlerts = data.alerts || [];
  state.alerts = state.windowAlerts.slice(0, RECENT_TABLE_SIZE);
  renderAlertPanels();
  setNavCount(recentThreats(state.windowAlerts).length);
  if (state.page === "devices") renderDevicesPage();   // žemėlapio ir įrenginio spalva — pagal naujus įspėjimus
  if (state.page === "attack") attackCoverageRefresh.request();
  if (state.page === "anomalies") {
    // Išplėstame rodinyje atnaujiname ir visą istoriją, kad sąrašas liktų gyvas.
    if (state.showAllAlerts) loadAllAlerts().then(() => renderAnomaliesPage());
    else renderAnomaliesPage();
  }
}

const ALERT_WINDOW_REFRESH_MS = 30 * 1000;
const ALERT_WINDOW_SIZE = 100;   // kaip serverio SSE (routers/stream.py ALERT_WINDOW_LIMIT)
const RECENT_TABLE_SIZE = 20;

function refreshAlertWindows() {
  renderAlertPanels();
  setNavCount(recentThreats(state.windowAlerts).length);
  if (state.page === "devices" && !state.deviceKey) renderDevicesPage();
}

async function loadAlerts() {
  try {
    applyAlerts(await fetchJSON(`/api/alerts/recent?limit=${ALERT_WINDOW_SIZE}`));
  } catch (e) {
    loadFailed("Alerts:", e);
  }
}

// Užkrauna visą įspėjimų istoriją (naudojama „Žiūrėti viską" rodinyje).
async function loadAllAlerts() {
  try {
    const data = await fetchJSON("/api/alerts/history?page=1&size=100");
    state.allAlerts = data.alerts || [];
  } catch (e) {
    loadFailed("All alerts:", e);
  }
}

let attackCoverageSeq = 0;   // rodomas tik naujausios užklausos atsakymas

async function loadAttackCoverage() {
  const seq = ++attackCoverageSeq;
  try {
    const data = await fetchJSON("/api/attack/coverage");
    if (seq !== attackCoverageSeq) return;
    state.attackCoverage = data;
  } catch (e) {
    if (seq !== attackCoverageSeq) return;
    loadFailed("ATT&CK:", e);   // paskutiniai gauti duomenys lieka rodomi
  }
  renderAttackCoverage();
}

// Aprėptis keičiasi tik atėjus naujiems įspėjimams. SSE „alerts" siunčiamas tik jiems pasikeitus,
// todėl lango viduje gautas įvykis ne atmetamas, o atidedamas iki lango pabaigos: naujas aptikimas
// matomas per ≤ 5 s (SSE pulsas) + 10 s.
const ATTACK_REFRESH_MS = 10 * 1000;
const attackCoverageRefresh = trailingThrottle(() => {
  if (state.page === "attack") loadAttackCoverage();
}, ATTACK_REFRESH_MS);

function applyDevices(data) {
  state.devices = data.devices || [];
  state.collector = data.collector || null;
  state.devicesLoaded = true;
  populateTrafficDeviceSelect();
  populateLogsHostSelect();
  renderTrafficDeviceStats();
  if (state.page === "devices") { renderDevicesPage(); maybeRefreshDeviceDetail(); if (state.search) updateSearchUI(); }
}

async function loadDevices() {
  try {
    applyDevices(await fetchJSON("/api/devices/map"));
  } catch (e) {
    loadFailed("Devices:", e);
  }
}

function applyRawLogs(lines) {
  state.rawLogs = lines || [];
  renderRawLogs();
}

async function loadRawLogs() {
  try {
    const q = state.logsHost ? `&host=${encodeURIComponent(state.logsHost)}` : "";
    const data = await fetchJSON(`/api/traffic/logs?limit=200${q}`);
    applyRawLogs(data.lines || []);
  } catch (e) {
    loadFailed("Raw logs:", e);
  }
}

function applyI18n() {
  applyLabels();
  setText("sidebar-title",          t("title"));
  setText("nav-label-dashboard",    t("nav_dashboard"));
  setText("nav-label-anomalies",    t("nav_anomalies"));
  setText("nav-label-devices",      t("nav_devices"));
  setText("nav-label-attack",       t("nav_attack"));
  setText("nav-label-messages",     t("nav_messages"));
  setText("attack-page-title",      t("attack_page_title"));
  setText("attack-desc",            t("attack_desc"));
  if (state.page === "attack") renderAttackCoverage();
  setText("lang-btn",               t("lang_switch"));
  setPlaceholder("search-input",    t("search_placeholder"));
  setText("hero-threats-label",     t("hero_threats"));
  setText("hero-threats-sub",        t("metric_threats_sub"));
  setText("metric-logs-label",      t("metric_logs"));
  setText("metric-errors-label",    t("metric_errors"));
  setText("metric-rate-label",      t("metric_rate"));
  setText("key-events-title",       t("key_events"));
  setText("view-all-label",         t("view_all"));
  setText("network-activity-title", t("network_activity"));
  renderRangeMenu();   // nustato range-label ir last-24h-label pagal pasirinktą intervalą
  setText("total-label",            t("total"));
  setText("peak-label",             t("peak"));
  setText("tds-status-label",       t("info_status_label"));
  setText("tds-logs5m-label",       t("info_logs5m_label"));
  setText("tds-lastseen-label",     t("info_lastseen_label"));
  setText("tds-alerts-label",       t("info_alerts_label"));
  setText("pulse-monitor-label",    t("pulse_monitor"));
  setText("pulse-title",            t("pulse_title"));
  setText("pulse-normal-label",     t("pulse_normal"));
  setText("pulse-deviation-label",  t("pulse_deviation"));
  setText("chronology-title",       t("chronology"));
  setText("view-all-chrono",        state.showAllAlerts ? t("show_less") : t("view_all_chrono"));
  setText("alert-info-ip-label",     t("info_ip_label"));
  setText("alert-info-host-label",   t("info_hostname_label"));
  setText("alert-info-method-label", t("ad_method"));
  setText("alert-info-expl-label",   t("ad_explanation"));
  setText("alert-info-rec-label",    t("ad_recommendation"));
  setText("alert-info-details-label",t("ad_details"));
  setText("alert-info-raw-label",    t("ad_raw_lines"));
  setText("logs-title",              t("logs_title"));
  setText("logs-subtitle",           t("logs_subtitle"));
  const logsRefreshBtn = el("logs-refresh-btn");
  if (logsRefreshBtn) logsRefreshBtn.title = t("logs_refresh");
  setText("devices-total-label",    t("map_total"));
  setText("devices-online-label",   t("map_online"));
  setText("map-title",              t("map_title"));
  setText("map-legend-online",      t("map_legend_online"));
  setText("map-legend-offline",     t("map_legend_offline"));
  setText("map-legend-alert",       t("map_legend_alert"));
  setText("th-name",                t("th_name"));
  setText("th-os",                  t("th_os"));
  setText("th-ip",                  t("th_ip"));
  setText("th-status",              t("th_status"));
  setText("th-logs",                t("th_logs"));
  setText("th-lastseen",            t("th_lastseen"));
  setText("th-actions",             t("th_actions"));
  setText("devices-add-btn-label",  t("dev_add_btn"));
  setText("devices-connect-btn-label", t("dev_connect_btn"));
  setText("device-modal-title",     t("dev_modal_title"));
  setText("dev-name-label",         t("dev_name_field"));
  setText("dev-ip-label",           t("dev_ip_field"));
  setText("dev-os-label",           t("dev_os_field"));
  setText("dev-os-macos",           t("dev_os_macos"));
  setText("dev-os-windows",         t("dev_os_windows"));
  setText("dev-cancel-btn",         t("dev_cancel"));
  setText("dev-save-btn",           t("dev_save"));
  setText("dev-done-btn",           t("dev_done"));
  setText("device-tut-title-text",  t("dev_tut_heading"));
  setText("device-tut-code-label",  t("dev_tut_code_label"));
  setText("device-tut-os-label",    t("dev_os_field"));
  setPlaceholder("dev-name",        t("dev_name_ph"));
  setPlaceholder("dev-ip",          t("dev_ip_ph"));
  setText("messages-page-title",     t("messages_page"));
  setText("messages-desc",           t("messages_desc"));
  setText("notify-enabled-label",    t("notify_enabled_label"));
  setText("notify-enabled-hint",     t("notify_enabled_hint"));
  setText("notify-webhook-label",    t("notify_webhook_label"));
  setText("notify-severity-label",   t("notify_severity_label"));
  setText("notify-sev-low",          t("sev_low"));
  setText("notify-sev-medium",       t("sev_medium"));
  setText("notify-sev-high",         t("sev_high"));
  setText("notify-sev-critical",     t("sev_critical"));
  setText("notify-save-btn",         t("notify_save"));
  setText("notify-test-btn",         t("notify_test"));
  setPlaceholder("notify-webhook",   t("notify_webhook_ph"));
  refreshFrameLabels();
  document.documentElement.lang = state.lang;
}

function toggleLang() {
  state.lang = state.lang === "lt" ? "en" : "lt";
  localStorage.setItem("lang", state.lang);
  applyI18n();
  renderHealth();
  renderMetrics();
  renderAlertPanels();
  renderTrafficChart();
  populateTrafficDeviceSelect();
  renderTrafficDeviceStats();
  if (state.page === "anomalies") renderAnomaliesPage();
  if (state.page === "devices")   renderDevicesPage();
}

function maybeRefreshHistory() {
  // Grafiko srautas priklauso nuo kliento intervalo/įrenginio, tad jį atnaujina
  // pats klientas (throttle ~12s), kai serveris atsiunčia naują srauto įvykį.
  const now = Date.now();
  if (now - state._lastHistory > 12000) {
    state._lastHistory = now;
    loadTrafficHistory();
    if (state.page === "anomalies") loadRawLogs();
  }
}

// Ką padaryti atidarius puslapį (anksčiau — navigate()).
function enterPage(page) {
  if (page === "anomalies") { renderAnomaliesPage(); loadRawLogs(); }
  if (page === "devices")   enterDevicesPage();
  if (page === "attack")    attackCoverageRefresh.run();
  if (page === "messages")  loadNotificationSettings();
}

const streamHandlers = {
  health:  applyHealth,
  alerts:  applyAlerts,
  devices: applyDevices,
  traffic: data => { applyTrafficCurrent(data); maybeRefreshHistory(); },
};

// Gyvų atnaujinimų jungtis; jos būsena rodoma viršutinėje juostoje.
function connectStream() {
  const es = openStream(streamHandlers);
  if (!es) return;
  es.addEventListener("open", () => setLive(true));
  es.addEventListener("error", () => setLive(false));
}

function clearSearch() {
  state.search = "";
  const searchInput = el("search-input");
  if (searchInput) searchInput.value = "";
  updateSearchUI();
  if (state.page === "anomalies") renderAnomaliesPage();
  else if (state.page === "devices") renderDevicesPage();
}

async function init() {
  if (!requireAuth()) return;

  applyI18n();
  setText("user-name", sessionStorage.getItem("auth_user") || "");
  setLive(false);
  // Sparklines ir įrenginių žemėlapis piešiami konkrečiomis spalvomis — perpiešiame.
  initTheme(() => { renderMetrics(); if (state.page === "devices") renderDevicesPage(); });
  initShortcuts(clearSearch);

  const ctx = { loadTrafficHistory, loadTrafficCurrent, loadAlerts, loadAllAlerts, loadRawLogs, loadDevices, loadFailed };
  initOverview(ctx);
  initAnomalies(ctx);
  initDevices(ctx);
  initDeviceDetail(ctx);
  initNotifications();
  initAlertDialog();
  el("lang-btn")?.addEventListener("click", toggleLang);
  el("logout-btn")?.addEventListener("click", logout);
  initNavigation(enterPage);

  // Search
  const searchInput = el("search-input");
  const clearBtn    = el("search-clear");

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      state.search = searchInput.value.trim().toLowerCase();
      updateSearchUI();
      if (state.search && state.page === "dashboard") {
        navigate("anomalies");
      } else if (state.page === "anomalies") {
        renderAnomaliesPage();
      } else if (state.page === "devices") {
        if (state.deviceKey) navigate("devices");   // paieška — įrenginių sąraše
        else renderDevicesPage();
      }
    });
  }

  if (clearBtn) clearBtn.addEventListener("click", clearSearch);

  // Laiko intervalo meniu uždaromas paspaudus kitur
  document.addEventListener("click", (ev) => {
    const btn = el("range-btn");
    const menu = el("range-menu");
    if (menu && !menu.classList.contains("hidden") &&
        btn && !btn.contains(ev.target) && !menu.contains(ev.target)) {
      closeRangeMenu();
    }
  });

  await Promise.allSettled([
    loadHealth(),
    loadTrafficCurrent(),
    loadTrafficHistory(),
    loadAlerts(),
    loadDevices(),
  ]);

  // Gyvi atnaujinimai per SSE — serveris pushina pokyčius viena jungtimi
  // (vietoj periodinio pollinimo).
  connectStream();
  // Valandos langas „sensta" ir be naujų įvykių: plytelė, meniu skaičius ir žemėlapis perskaičiuojami.
  setInterval(refreshAlertWindows, ALERT_WINDOW_REFRESH_MS);

  // Grįžus į matomą tabą — atnaujiname grafiką ir, jei reikia, atkuriame srautą.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") return;
    loadTrafficHistory();
    if (state.page === "devices" && state.deviceKey) loadDeviceDetail();
    if (!state.stream || state.stream.readyState === 2) connectStream();
  });
}

init();
