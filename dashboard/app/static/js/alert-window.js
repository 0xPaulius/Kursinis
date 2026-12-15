// Įspėjimų „dabarties" langas: grėsmių plytelė, meniu skaičius ir žemėlapio spalva skaičiuojami tik
// iš paskutinės valandos, kad sena istorija (laboratoriniai paleidimai, seni demonstraciniai įrašai)
// nedažytų ekrano raudonai ir nauja ataka būtų iškart matoma.

export const RECENT_MS = 60 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;   // detektoriaus ir naršyklės laikrodžių skirtumas
const SEV_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

function rank(severity) {
  return Object.hasOwn(SEV_RANK, severity) ? SEV_RANK[severity] : -1;
}

export function isRecent(alert, now = Date.now()) {
  const ts = Date.parse(alert && alert.timestamp);
  return Number.isFinite(ts) && ts >= now - RECENT_MS && ts <= now + CLOCK_SKEW_MS;
}

// Grėsmės — taisyklių įspėjimai (ne statistiniai srauto šuoliai) nuo vidutinio lygio per paskutinę valandą.
export function recentThreats(alerts, now = Date.now()) {
  return (alerts || []).filter(a => a && a.detection_method === "rule"
    && rank(a.severity) >= SEV_RANK.medium && isRecent(a, now));
}

// Aukščiausias sąrašo lygis; "" — tuščias sąrašas arba tik nežinomi lygiai.
export function worstSeverity(alerts) {
  let worst = "";
  for (const a of alerts || []) {
    const s = a && a.severity;
    if (rank(s) > rank(worst)) worst = s;
  }
  return worst;
}

// Kaip device_monitor._matches: tas pats IP arba tikslus hostname kableliais atskirtame source_host.
export function alertMatchesDevice(alert, device) {
  if (!alert || !device) return false;
  const hosts = String(alert.source_host || "").split(",").map(h => h.trim()).filter(Boolean);
  return Boolean((device.ip && alert.source_ip === device.ip)
    || (device.hostname && hosts.includes(device.hostname)));
}

export function recentAlertsForDevice(alerts, device, now = Date.now()) {
  return (alerts || []).filter(a => isRecent(a, now) && alertMatchesDevice(a, device));
}

// Loki skaičiuoja įrašus intervale (t - žingsnis, t]. Taškas žymi intervalo pabaigą.
export function alertsPerInterval(points, stepSeconds, alerts) {
  const times = alerts.map(a => Date.parse(a.timestamp));
  return points.map(p => {
    const end = Date.parse(p.time);
    const start = end - stepSeconds * 1000;
    return times.filter(ts => ts > start && ts <= end).length;
  });
}
