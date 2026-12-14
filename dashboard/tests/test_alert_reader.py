"""
alert_reader: taisyklių įspėjimai be source_host gauna užpultą įrenginį iš pavyzdinių eilučių
(eilutės — nepatikimos, statistiniams tipams niekada), lietuviški tekstai be „Rekomenduojama:"
prefikso ir žargono, o kiekvienas backend tipas turi EN tekstus i18n.js (LT — tik iš backend).
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from app.services.alert_reader import _TRANSLATIONS, _alert_id, _make_alert_item

I18N = Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "i18n.js"
CATALOG_PY = Path(__file__).resolve().parents[2] / "anomaly-detector" / "attack_catalog.py"


def _win_line(computer, **extra) -> str:
    return json.dumps({"source": "Microsoft-Windows-Security-Auditing", "channel": "Security",
                       "computer": computer, "event_id": 4625, **extra})


def _syslog_line(host: str, msg: str = "Invalid user admin from 203.0.113.84 port 61777") -> str:
    return f"2026-11-03T08:00:00+00:00 {host} auth.info sshd[]: {msg}"


def _raw(alert_type: str, samples: list, method: str = "rule", **extra) -> dict:
    return {"timestamp": "2026-11-03T08:00:05+00:00", "alert_type": alert_type, "severity": "medium",
            "source_ip": "-", "source_host": "", "detection_method": method, "details": {},
            "sample_lines": samples, **extra}


@pytest.mark.parametrize("alert_type", ["win_failed_logon_bruteforce", "win_password_spray"])
def test_windows_logon_alert_names_the_attacked_computer(alert_type):
    item = _make_alert_item(_raw(alert_type, [_win_line("DESKTOP-2PBNCEJ"), _win_line("DESKTOP-2PBNCEJ")]))
    assert item.source_host == "DESKTOP-2PBNCEJ"


def test_distinct_computers_keep_their_order_and_are_capped():
    lines = [_win_line(f"PC-{i}") for i in range(5)] + [_win_line("PC-0")]
    assert _make_alert_item(_raw("win_password_spray", lines)).source_host == "PC-0, PC-1, PC-2"


@pytest.mark.parametrize("alert_type, host", [("invalid_user_scan", "web-server-01"), ("firewall_spike", "router-01")])
def test_syslog_rule_alert_takes_the_host_token(alert_type, host):
    assert _make_alert_item(_raw(alert_type, [_syslog_line(host)] * 3)).source_host == host


def test_statistical_alert_never_gets_a_host_from_samples():
    # Statistinių alertų eilutės dažniausiai iš šio PC: šuolis būtų priskirtas jam ir parodytų jo vardą.
    item = _make_alert_item(_raw("log_volume_spike", [_syslog_line("Bombiteris")], method="statistical"))
    assert item.source_host == ""


def test_detector_host_is_kept_and_other_types_are_left_alone():
    kept = _make_alert_item(_raw("invalid_user_scan", [_syslog_line("web-1")], source_host="web-2"))
    assert kept.source_host == "web-2"
    assert _make_alert_item(_raw("win_suspicious_powershell", [_win_line("PC-9")])).source_host == ""


@pytest.mark.parametrize("samples", [
    ["not json"], [_win_line('evil"host')], [_win_line("a b")], [_win_line(5)],
    [json.dumps([1, 2])], [], None,
], ids=["not-json", "quote", "space", "not-str", "json-list", "empty", "none"])
def test_bad_or_hostile_windows_samples_give_no_host(samples):
    assert _make_alert_item(_raw("win_failed_logon_bruteforce", samples)).source_host == ""


def test_hostile_syslog_host_token_is_rejected():
    line = '2026-11-03T08:00:00+00:00 {job="x"} kern.warning firewall[]: DROP'
    assert _make_alert_item(_raw("firewall_spike", [line, "single-token"])).source_host == ""


def test_alert_id_is_computed_from_the_stored_record():
    raw = _raw("win_failed_logon_bruteforce", [_win_line("DESKTOP-2PBNCEJ")])
    assert _make_alert_item(raw).id == _alert_id(raw) and raw["source_host"] == ""


def test_lithuanian_texts_have_no_prefix_and_plain_wording():
    for alert_type, texts in _TRANSLATIONS.items():
        assert not texts["recommendation"].startswith("Rekomenduojama"), alert_type
        assert texts["recommendation"][:1].isupper(), alert_type
    assert _TRANSLATIONS["log_volume_spike"]["title"] == "Neįprastai daug sistemos logų"
    joined = " ".join(" ".join(t.values()) for t in _TRANSLATIONS.values())
    for jargon in ("eskalavim", "traktuokite", "izoliuokite", "Legitimus", "autorizuotas", "apkrovimą",
                   "nurodyta IP priklausanti", "užrakinimo politiką"):
        assert jargon not in joined, jargon


def test_every_detector_rule_alert_type_has_lithuanian_texts():
    # Detektoriaus katalogas — alertų tipų sąrašas; tipas be tekstų skydelyje gautų bendrą pavadinimą.
    tree = ast.parse(CATALOG_PY.read_text(encoding="utf-8"))
    catalog = next(ast.literal_eval(node.value) for node in tree.body
                   if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "CATALOG")
    assert sorted(set(catalog) - {"ml_anomaly"} - set(_TRANSLATIONS)) == []   # ML gyvai išjungtas


def _js_map(block: str, name: str) -> set[str]:
    body = re.search(name + r": \{\n(.*?)\n    \},", block, re.DOTALL)
    return set(re.findall(r"^\s+(\w+):", body.group(1), re.MULTILINE)) if body else set()


def test_english_covers_every_backend_type_and_lithuanian_comes_from_the_backend():
    text = I18N.read_text(encoding="utf-8")
    lt, en = text[text.index("  lt: {"):text.index("  en: {")], text[text.index("  en: {"):]
    for name in ("alert_titles", "alert_explanations", "alert_recommendations"):
        assert set(_TRANSLATIONS) <= _js_map(en, name), name
        assert not _js_map(lt, name), f"LT {name} would override the backend texts"


def test_firewall_spike_is_attributed_only_when_all_samples_agree():
    # Visos sistemos DROP suma: pavyzdžiuose gali būti ir pašalinių (pvz. šio PC) eilučių.
    mixed = [_syslog_line("router-01", "DROP")] * 3 + [_syslog_line("Bombiteris", "DROP")]
    assert _make_alert_item(_raw("firewall_spike", mixed)).source_host == ""
    assert _make_alert_item(_raw("firewall_spike", [_syslog_line("router-01", "DROP")] * 4)).source_host == "router-01"


def test_rewritten_advice_does_not_repeat_itself_or_ask_for_a_missing_ip():
    sudo = _TRANSLATIONS["linux_sudo_auth_failure"]["explanation"]
    assert sudo.count("administratoriaus teis") == 1
    for alert_type in ("win_failed_logon_bruteforce", "win_password_spray"):
        assert "Jei šaltinio IP adresas nurodytas" in _TRANSLATIONS[alert_type]["recommendation"], alert_type
