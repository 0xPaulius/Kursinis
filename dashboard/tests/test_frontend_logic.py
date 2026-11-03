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
const { I18N, alertTitle, t } = await import("./js/i18n.js");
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
assert.match(t("dev_demo_sent")(["Web serveris", "Maršrutizatorius"]), /prieš įrenginius „Web serveris“ ir „Maršrutizatorius“/);
assert.match(t("dev_demo_sent")(["Web serveris"]), /prieš įrenginį „Web serveris“/);
state.lang = "en";
assert.equal(alertTitle("win_suspicious_powershell", "LT backend"), "Windows: Suspicious PowerShell Script");
assert.match(t("map_node_title")("PC", "Online", "16", 2), /Alerts in the last hour: 2/);
for (const lang of ["lt", "en"]) {
  for (const k of ["health_title", "health_ok", "health_warning", "health_critical", "health_unknown",
                   "threats_hint", "cards_scope", "dev_demo_view_alerts", "map_node_title"]) {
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
console.log("OK");
"""


@pytest.mark.skipif(NODE is None, reason="Node nėra — frontend logikos testas praleidžiamas")
def test_alert_window_and_i18n_fallbacks():
    proc = subprocess.run([NODE, "--input-type=module", "-e", SCRIPT], cwd=STATIC,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert proc.stdout.strip().endswith("OK")
