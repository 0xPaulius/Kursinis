// Įspėjimų lentelės eilutė ir detalių langas (naudoja apžvalgos, anomalijų ir įrenginio puslapiai).

import { closeDialog, el, openDialog, setText } from "./dom.js";
import { alertExpl, alertRec, alertTitle, detailLabel, methodLabel, sevLabel, t } from "./i18n.js";
import { formatDetailValue, fullTime, shortTime } from "./format.js";

export function sevBadge(severity) {
  const badge = document.createElement("span");
  badge.className = `sev-badge sev-${severity}`;
  const dot = document.createElement("i");
  dot.className = `bg-sev-${severity}`;
  const label = document.createElement("span");
  label.textContent = sevLabel(severity);
  badge.append(dot, label);
  return badge;
}

// Lentelės eilutė: laikas, lygis, įvykis, šaltinis, įrenginys, ATT&CK; paspaudus — detalės.
export function alertRow(a) {
  const tr = document.createElement("tr");
  tr.className = "is-click";
  tr.addEventListener("click", () => openAlertInfo(a));
  const cell = (text, cls) => {
    const td = document.createElement("td");
    if (cls) td.className = cls;
    td.textContent = text;
    tr.appendChild(td);
  };
  cell(shortTime(a.timestamp), "mono text-muted whitespace-nowrap");
  const sevTd = document.createElement("td");
  sevTd.appendChild(sevBadge(a.severity));
  tr.appendChild(sevTd);
  const eventTd = document.createElement("td");
  const button = document.createElement("button");
  button.type = "button";
  button.setAttribute("aria-haspopup", "dialog");
  button.textContent = alertTitle(a.alert_type, a.title);
  eventTd.appendChild(button);
  tr.appendChild(eventTd);
  cell(knownIp(a.source_ip) || "—", "mono text-muted");
  cell(a.source_host || "—");
  cell((a.attack_techniques || []).join(", ") || "—", "mono text-accent whitespace-nowrap");
  return tr;
}

// Windows SSH nesėkmingiems prisijungimams šaltinio adreso neįrašo („-") — tai ne adresas.
function knownIp(ip) {
  return ip && ip !== "-" ? ip : "";
}

// Įvykio tipo ikona detalių lange (lygis rodomas iš paties įspėjimo, ne iš tipo).
export const ANOMALY_CARD_CFG = {
  ssh_bruteforce:              { icon: "login" },
  invalid_user_scan:           { icon: "person_off" },
  firewall_spike:              { icon: "shield" },
  high_error_rate:             { icon: "error_outline" },
  log_volume_spike:            { icon: "bar_chart" },
  win_failed_logon_bruteforce: { icon: "password" },
  win_password_spray:          { icon: "groups" },
  win_account_lockout:         { icon: "lock" },
  win_account_created:         { icon: "person_add" },
  win_admin_group_add:         { icon: "admin_panel_settings" },
  win_audit_log_cleared:       { icon: "delete_sweep" },
  win_suspicious_powershell:   { icon: "terminal" },
  win_discovery_burst:         { icon: "travel_explore" },
  win_lolbin_network:          { icon: "public" },
  win_startup_persistence:     { icon: "restart_alt" },
  win_autostart_registry:      { icon: "restart_alt" },
  win_download_tool:           { icon: "download" },
  win_powershell_download:     { icon: "download" },
  win_account_renamed:         { icon: "badge" },
  linux_sudo_auth_failure:     { icon: "password" },
  linux_account_created:       { icon: "person_add" },
  linux_suspicious_execve:     { icon: "terminal" },
  linux_discovery_burst:       { icon: "travel_explore" },
};

// Parodo/paslepia eilutę informacijos lange (ir įrašo reikšmę).
function setAlertRow(rowId, valId, val) {
  const row = el(rowId);
  if (!row) return;
  if (val) { row.className = "flex justify-between gap-4"; setText(valId, val); }
  else { row.className = "hidden"; }
}

function renderAlertDetails(details) {
  const wrap = el("alert-info-details-wrap");
  const dl = el("alert-info-details");
  if (!wrap || !dl) return;
  dl.textContent = "";
  const entries = (details && typeof details === "object") ? Object.entries(details) : [];
  if (!entries.length) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");
  entries.forEach(([k, v]) => {
    const row = document.createElement("div");
    row.className = "flex justify-between gap-4";
    const dt = document.createElement("dt");
    dt.textContent = detailLabel(k);
    const dd = document.createElement("dd");
    dd.className = "break-all";
    dd.textContent = formatDetailValue(v);
    row.appendChild(dt);
    row.appendChild(dd);
    dl.appendChild(row);
  });
}

export function openAlertInfo(a) {
  if (!a) return;
  if (!el("alert-info-modal")) return;

  const icon = el("alert-info-icon");
  if (icon) {
    icon.className = `material-symbols-outlined text-[20px] shrink-0 sev-${a.severity}`;
    icon.textContent = (ANOMALY_CARD_CFG[a.alert_type] || { icon: "warning" }).icon;
  }

  setText("alert-info-title", alertTitle(a.alert_type, a.title));

  el("alert-info-severity")?.replaceChildren(sevBadge(a.severity));
  setText("alert-info-time", fullTime(a.timestamp));

  setAlertRow("alert-info-ip-row", "alert-info-ip", knownIp(a.source_ip));
  setAlertRow("alert-info-host-row", "alert-info-host", a.source_host);
  setText("alert-info-method", methodLabel(a.detection_method));

  // ATT&CK technikos (jei yra) — ženkliukai
  const techs = Array.isArray(a.attack_techniques) ? a.attack_techniques : [];
  const techRow = el("alert-info-attack-row");
  const techWrap = el("alert-info-attack");
  setText("alert-info-attack-label", t("alert_techniques"));
  if (techRow && techWrap) {
    techWrap.textContent = "";
    if (techs.length) {
      techRow.classList.remove("hidden");
      techs.forEach(tid => {
        const chip = document.createElement("span");
        chip.className = "mono text-[11.5px] px-1.5 py-0.5 rounded bg-hover text-accent";
        chip.textContent = tid;
        techWrap.appendChild(chip);
      });
    } else {
      techRow.classList.add("hidden");
    }
  }

  setText("alert-info-expl", alertExpl(a.alert_type) || a.explanation || "");

  const rec = alertRec(a.alert_type) || a.recommendation || "";
  el("alert-info-rec-wrap")?.classList.toggle("hidden", !rec);
  setText("alert-info-rec", rec);

  renderAlertDetails(a.details);

  // Raw log įrašai, sukėlę įspėjimą
  const rawWrap = el("alert-info-raw-wrap");
  const rawPre = el("alert-info-raw");
  const lines = Array.isArray(a.sample_lines) ? a.sample_lines : [];
  if (rawWrap && rawPre) {
    if (lines.length) {
      rawWrap.classList.remove("hidden");
      rawPre.textContent = lines.join("\n");
    } else {
      rawWrap.classList.add("hidden");
    }
  }

  openDialog("alert-info-modal");
}

function closeAlertInfo() {
  closeDialog("alert-info-modal");
}

function onAlertInfoBackdrop(event) {
  if (event.target === el("alert-info-modal")) closeAlertInfo();
}

export function initAlertDialog() {
  el("alert-info-modal")?.addEventListener("click", onAlertInfoBackdrop);
  document.querySelectorAll('[data-close="alert-info-modal"]').forEach(btn =>
    btn.addEventListener("click", closeAlertInfo));
}
