"""
Frontend logika, kurios statiniai testai nepatikrina: paskutinės valandos įspėjimų langas
(grėsmių plytelė, meniu skaičius, žemėlapio spalva), įrenginio atitikimas kaip backend
_matches, ir LT tekstų atsarga iš backend. Paleidžiama per Node (be naršyklės); be Node — praleidžiama.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "app" / "static"
NODE = shutil.which("node")

SCRIPT = r"""
import assert from "node:assert/strict";
globalThis.localStorage = { getItem: () => null, setItem: () => {} };
const w = await import("./js/alert-window.js");
const { I18N, alertTitle, serverText, serviceLabel, t } = await import("./js/i18n.js");
const { state } = await import("./js/state.js");

const now = Date.parse("2026-11-03T10:30:00Z");
const at = min => new Date(now + min * 60000).toISOString();
const rule = (sev, min, extra = {}) => ({ detection_method: "rule", severity: sev, timestamp: at(min), ...extra });

// Valandos langas (su nedideliu laikrodžių skirtumu į priekį)
assert.equal(w.isRecent(rule("high", -59), now), true);
assert.equal(w.isRecent(rule("high", -61), now), false);
assert.equal(w.isRecent(rule("high", 0.5), now), true);
assert.equal(w.isRecent(rule("high", 5), now), false);
assert.equal(w.isRecent({ timestamp: "nonsense" }, now), false);
assert.equal(w.isRecent(null, now), false);

// Intervale (pradžia, pabaiga] ribinis įspėjimas turi būti įskaitytas tik kartą.
const points = [{time: at(-2)}, {time: at(0)}];
const events = [-4, -2, -1, 0, 1].map(m => rule("high", m));
assert.deepEqual(w.alertsPerInterval(points, 120, events), [1, 2]);

// Grėsmės: taisyklių įspėjimai nuo vidutinio lygio per valandą; statistiniai šuoliai ir „low" — ne
const alerts = [rule("medium", -5), rule("critical", -10), rule("low", -1), rule("high", -90),
                { ...rule("critical", -2), detection_method: "statistical" }, rule("toString", -1)];
assert.deepEqual(w.recentThreats(alerts, now).map(a => a.severity), ["medium", "critical"]);
assert.deepEqual(w.recentThreats(undefined, now), []);
assert.equal(w.worstSeverity(alerts.slice(0, 3)), "critical");
assert.equal(w.worstSeverity([rule("medium", 0), rule("high", 0)]), "high");
assert.equal(w.worstSeverity([]), "");
assert.equal(w.worstSeverity([{ severity: "toString" }]), "");

// Įrenginio atitikimas — kaip device_monitor._matches
const vm = { hostname: "DESKTOP-2PBNCEJ", ip: "192.168.122.67" };
assert.equal(w.alertMatchesDevice({ source_host: "web-1, DESKTOP-2PBNCEJ" }, vm), true);
assert.equal(w.alertMatchesDevice({ source_host: "DESKTOP-2PBNCEJ2" }, vm), false);
assert.equal(w.alertMatchesDevice({ source_ip: "192.168.122.67" }, vm), true);
assert.equal(w.alertMatchesDevice({ source_host: "", source_ip: "" }, { hostname: "", ip: "" }), false);
const forVm = w.recentAlertsForDevice([rule("medium", -3, { source_host: "DESKTOP-2PBNCEJ" }),
                                       rule("high", -70, { source_host: "DESKTOP-2PBNCEJ" }),
                                       rule("high", -3, { source_host: "router-01" })], vm, now);
assert.equal(forVm.length, 1);

// LT: įspėjimų tekstai iš backend (žodyne jų nėra), EN — iš žodyno
state.lang = "lt";
assert.equal(alertTitle("win_suspicious_powershell", "Windows: įtartinas PowerShell scenarijus"),
             "Windows: įtartinas PowerShell scenarijus");
assert.equal(t("health_ok"), "Sistema veikia");
assert.equal(t("cards_scope")(20), "iš 20 naujausių");
assert.equal(t("cards_scope")(1), "iš 1 naujausio");
assert.equal(t("cards_scope")(21), "iš 21 naujausio");
assert.equal(t("cards_scope")(11), "iš 11 naujausių");
// Serverio tekstai (sveikatos juosta, API klaidos): LT — kaip atėjo, EN — išversti, nežinomi — kaip yra
const loki = { name: "loki", label: "Žurnalų saugykla (Loki)" };
assert.equal(serverText("Veikia normaliai"), "Veikia normaliai");
assert.equal(serviceLabel(loki), "Žurnalų saugykla (Loki)");
state.lang = "en";
assert.equal(serverText("Veikia normaliai"), "Running normally");
assert.equal(serverText("Neteisingas IPv4 adresas"), "Invalid IPv4 address");
assert.equal(serverText("Netikėtas atsakymas (503)"), "Unexpected response (503)");
assert.equal(serverText("Telemetrijos negaunama — paskutinė gauta prieš 40 min"), "No telemetry — last received 40 min ago");
assert.equal(serverText("Telemetrijos negaunama — paskutinė gauta prieš 3 val."), "No telemetry — last received 3 h ago");
assert.equal(serverText("Telemetrijos negaunama — paskutinė gauta prieš 2 d."), "No telemetry — last received 2 d ago");
assert.equal(serverText("Neatsako — paskutinis gyvybės signalas prieš 7 min"), "Not responding — last heartbeat 7 min ago");
assert.equal(serverText("Nepavyko išsiųsti: timed out"), "Failed to send: timed out");
for (const raw of ["HTTP 500", "", "constructor", "toString", "__proto__"]) assert.equal(serverText(raw), raw);
assert.equal(serviceLabel(loki), "Log storage (Loki)");
assert.equal(serviceLabel({ name: "constructor", label: "Nauja paslauga" }), "Nauja paslauga");
assert.equal(alertTitle("win_suspicious_powershell", "LT backend"), "Windows: Suspicious PowerShell Script");
assert.match(t("map_node_title")("PC", "Online", "16", 2), /Alerts in the last hour: 2/);
for (const lang of ["lt", "en"]) {
  for (const k of ["health_title", "health_ok", "health_warning", "health_critical", "health_unknown",
                   "threats_hint", "cards_scope", "map_node_title"]) {
    assert.ok(I18N[lang][k] !== undefined, `${lang}.${k}`);
  }
}
// Įrenginių tvarka nesikeičia nuo gyvo logų skaičiaus: šis PC, tada realūs, tada demonstraciniai (pagal vardą)
globalThis.document = { documentElement: { dataset: {} }, querySelectorAll: () => [], getElementById: () => null };
globalThis.window = globalThis;
const { visibleDevices } = await import("./js/shell.js");
const devs = [
  { name: "Web serveris", source: "registered", online: true, hostname: "web-server-01", logs_5m: 900 },
  { name: "Šis serveris", source: "self", online: true, hostname: "pc", logs_5m: 10 },
  { name: "MacBook", source: "registered", online: false, hostname: "mac", logs_5m: 0 },
  { name: "DESKTOP-2PBNCEJ", source: "discovered", online: true, hostname: "DESKTOP-2PBNCEJ", logs_5m: 40 },
  { name: "Maršrutizatorius", source: "registered", online: true, hostname: "router-01", logs_5m: 5 },
];
state.showOfflineDevices = false;
assert.deepEqual(visibleDevices(devs).map(d => d.name), ["Šis serveris", "DESKTOP-2PBNCEJ", "Maršrutizatorius", "Web serveris"]);
state.showOfflineDevices = true;
assert.equal(visibleDevices(devs).at(-1).name, "Web serveris");
assert.equal(visibleDevices(devs).length, 5);

const { renderMetrics } = await import("./js/pages/overview.js");
const fields = {};
document.getElementById = id => fields[id] ??= {};
state.current = {total: 32, logs_per_minute: 6.4, by_severity: {err: 3, crit: 1, warning: 2}};
state.history = [{count: 800}];
renderMetrics();
assert.equal(fields["metric-rate-value"].textContent, "6.4");
assert.equal(fields["metric-errors-value"].textContent, "4");
assert.equal(fields["metric-errors-pct"].textContent, "12.5 %");
state.current = null;
renderMetrics();
assert.equal(fields["metric-rate-value"].textContent, "—");
assert.equal(fields["metric-errors-pct"].textContent, "");
console.log("OK");
"""


THROTTLE_SCRIPT = r"""
import assert from "node:assert/strict";
const { trailingThrottle } = await import("./js/throttle.js");

// Netikras laikrodis: laikmačiai paleidžiami tik runDue() metu.
let now = 0;
const timers = new Map();
let nextId = 1;
const clock = {
  now: () => now,
  setTimer: (fn, ms) => { timers.set(nextId, { fn, at: now + ms }); return nextId++; },
  clearTimer: id => { timers.delete(id); },
};
const runDue = () => { for (const [id, tm] of [...timers]) if (tm.at <= now) { timers.delete(id); tm.fn(); } };

const calls = [];
const refresh = trailingThrottle(() => calls.push(now), 10000, clock);

refresh.request();                          // pirmas įvykis — iš karto
assert.deepEqual(calls, [0]);
now = 3000; refresh.request(); refresh.request();
assert.deepEqual(calls, [0]);               // lango viduje — neatmetamas, o atidedamas (vieną kartą)
now = 9999; runDue(); assert.deepEqual(calls, [0]);
now = 10000; runDue(); assert.deepEqual(calls, [0, 10000]);
now = 25000; refresh.request();             // po lango — vėl iš karto
assert.deepEqual(calls, [0, 10000, 25000]);
now = 26000; refresh.request();             // atidėtas iki 35 s...
now = 27000; refresh.run();                 // ...bet run() (puslapio atidarymas) jį pakeičia
assert.deepEqual(calls, [0, 10000, 25000, 27000]);
now = 40000; runDue(); assert.deepEqual(calls, [0, 10000, 25000, 27000]);
now = 41000; refresh.request(); assert.deepEqual(calls.at(-1), 41000);
assert.equal(timers.size, 0);

// Numatytas laikrodis (Date.now / setTimeout) — tikras atidėjimas.
const real = [];
const fast = trailingThrottle(() => real.push(Date.now()), 50);
fast.request(); fast.request();
await new Promise(r => setTimeout(r, 120));
assert.equal(real.length, 2);
assert.ok(real[1] - real[0] >= 45, `${real[1] - real[0]} ms`);
console.log("OK");
"""


def _run_node(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([NODE, "--input-type=module", "-e", script], cwd=STATIC,
                          capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.skipif(NODE is None, reason="Node nėra — frontend logikos testas praleidžiamas")
def test_alert_window_and_i18n_fallbacks():
    proc = _run_node(SCRIPT)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert proc.stdout.strip().endswith("OK")


@pytest.mark.skipif(NODE is None, reason="Node nėra — frontend logikos testas praleidžiamas")
def test_trailing_throttle_keeps_the_last_request():
    # ATT&CK aprėptis perkraunama SSE „alerts" įvykiu ne dažniau kaip kas 10 s; „alerts"
    # siunčiamas tik pasikeitus, tad lango viduje gautas įvykis turi būti atidėtas, ne prarastas.
    proc = _run_node(THROTTLE_SCRIPT)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert proc.stdout.strip().endswith("OK")
