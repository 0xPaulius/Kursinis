"""
lab/collect_ground_truth.py ir lab/export_run.py: per-test intervalai, scenarijų technikų
sąrašai, Defender aptikimų priskyrimas ir Windows PowerShell 5.1 UTF-8 BOM.
"""
from __future__ import annotations

import datetime
import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

LAB = Path(__file__).resolve().parents[2] / "lab"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"lab_{name}", LAB / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collect = _load("collect_ground_truth")
export_run = _load("export_run")


def _write_bom_json(path: Path, data) -> Path:
    # Windows PowerShell 5.1 `Set-Content -Encoding UTF8` rašo BOM.
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(data).encode())
    return path


def test_reads_powershell_bom_json(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1136.001", "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z",
         "host": "WIN-LAB"}])
    result = collect.merge([gt])
    assert [iv["techniques"] for iv in result["intervals"]] == [["T1136.001"]]


def test_keeps_scenario_technique_list_and_test_metadata(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1087.001", "techniques": ["T1087.001", "T1033"],
         "name": "discovery-phase (T1087.001+T1033)", "prereqs": "met",
         "start": "2026-11-02T10:10:00Z", "end": "2026-11-02T10:14:00Z", "host": "WIN-LAB"},
        {"technique": "T1059.001", "techniques": ["T1059.001"], "name": "T1059.001 #3: x",
         "test_number": 3, "test_guid": "abc", "test_name": "x", "prereqs": "not_met",
         "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z", "host": "WIN-LAB"},
    ])
    result = collect.merge([gt])
    first, second = result["intervals"]
    assert first["test_guid"] == "abc" and first["prereqs"] == "not_met"
    assert second["techniques"] == ["T1087.001", "T1033"]
    assert result["techniques"] == ["T1033", "T1059.001", "T1087.001"]


def test_unwraps_powershell_51_array_wrapper(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"techniques": {"value": ["T1087.001", "T1033"], "Count": 2},
         "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z"}])
    assert collect.merge([gt])["intervals"][0]["techniques"] == ["T1087.001", "T1033"]


def test_defender_detection_is_attached_to_the_test_running_at_that_time(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1003.001", "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z"},
        {"technique": "T1105", "start": "2026-11-02T10:02:00Z", "end": "2026-11-02T10:03:00Z"},
    ])
    defender = _write_bom_json(tmp_path / "defender.json", [
        # paruošimo fazėje (prieš visus testus) — nepriskiriama
        {"detection_time": "2026-11-02T09:40:00Z", "threat": "HackTool:Win32/Mimikatz"},
        # pirmo testo metu ir per 60 s malonės laiką po jo pabaigos
        {"detection_time": "2026-11-02T10:00:30Z", "threat": "HackTool:Win32/Mimikatz"},
        {"detection_time": "2026-11-02T10:01:40Z", "threat": "Trojan:Win32/Ceprolad.A"},
    ])
    result = collect.merge([gt, defender])
    lsass, transfer = result["intervals"]
    assert lsass["defender_detections"] == 2
    assert lsass["defender_threats"] == ["HackTool:Win32/Mimikatz", "Trojan:Win32/Ceprolad.A"]
    assert transfer["defender_detections"] == 0
    assert result["defender_unattributed"] == 1


def test_defender_detection_after_grace_and_before_next_test_is_unattributed(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1105", "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z"}])
    defender = _write_bom_json(tmp_path / "defender.json", [
        {"detection_time": "2026-11-02T10:05:00Z", "threat": "x"}])
    result = collect.merge([gt, defender])
    assert result["intervals"][0]["defender_detections"] == 0
    assert result["defender_unattributed"] == 1


def test_defender_detection_skips_later_interval_on_another_host(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1105", "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z",
         "host": "WIN10-LAB"}])
    kali = tmp_path / "ground_truth.jsonl"
    kali.write_text(json.dumps({"technique": "T1110.001", "start": "2026-11-02T10:00:20Z",
                                "end": "2026-11-02T10:05:00Z", "host": "192.168.122.50"}) + "\n")
    defender = _write_bom_json(tmp_path / "defender.json", [
        {"detection_time": "2026-11-02T10:00:40Z", "threat": "Trojan:Win32/Ceprolad.A",
         "host": "WIN10-LAB"}])
    windows, linux = collect.merge([gt, kali, defender])["intervals"]
    assert windows["defender_detections"] == 1
    assert linux["defender_detections"] == 0


def test_defender_detection_is_not_attached_to_another_named_host(tmp_path):
    gt = _write_bom_json(tmp_path / "gt.json", [
        {"technique": "T1105", "start": "2026-11-02T10:00:00Z", "end": "2026-11-02T10:01:00Z",
         "host": "WIN11-LAB"}])
    defender = _write_bom_json(tmp_path / "defender.json", [
        {"detection_time": "2026-11-02T10:00:30Z", "threat": "x", "host": "win10-lab"}])
    result = collect.merge([gt, defender])
    assert result["intervals"][0]["defender_detections"] == 0
    assert result["defender_unattributed"] == 1


def test_export_run_passes_techniques_and_classification_fields():
    intervals = [
        {"technique": "T1087.001", "techniques": ["T1087.001", "T1033"], "name": "discovery-phase",
         "start": "2026-11-02T10:00:00+00:00", "end": "2026-11-02T10:04:00+00:00",
         "prereqs": "met", "defender_detections": 0},
        {"technique": "T1105", "name": "T1105 #7: certutil",
         "start": "2026-11-02T10:10:00+00:00", "end": "2026-11-02T10:11:00+00:00",
         "test_guid": "g", "prereqs": "not_met", "defender_detections": 1},
    ]
    scenario, single = export_run.build_attack_intervals(intervals)
    assert scenario["techniques"] == ["T1087.001", "T1033"] and scenario["prereqs"] == "met"
    assert single["techniques"] == ["T1105"]
    assert single["defender_detections"] == 1 and single["test_guid"] == "g"



# -- export_run.py: laiko langas --------------------------------------------------

W0 = datetime.datetime(2026, 10, 1, 8, 0, tzinfo=datetime.timezone.utc)   # praeityje
WINDOW = ["--start", "2026-10-01T08:00:00Z", "--end", "2026-10-01T09:00:00+00:00"]


def _ns(minutes: float) -> int:
    return int((W0 + datetime.timedelta(minutes=minutes)).timestamp() * 10**9)


def _fake_fetch(seen: dict, rows: list | None = None):
    def fetch(loki, start, end, **kwargs):
        seen["window"] = (start.isoformat(), end.isoformat())
        if rows is None:
            return [(_ns(1), {"job": "windows", "host": "WIN10-LAB"}, "{}")]
        return list(rows)
    return fetch


def _run(tmp_path: Path, *argv: str) -> int:
    # --no-verify: šie testai apie langą ir meta.json; sutikrinimas su Loki skaičiumi —
    # tests/test_lab_export_loki.py.
    return export_run.main(["--dataset", "lab-benign", "--no-push", "--no-verify", "--results", str(tmp_path / "res"),
                            "--datasets", str(tmp_path / "ds"), *argv])


def _meta(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "res" / "lab-benign" / "meta.json").read_text())


def _ground_truth(tmp_path: Path, start: str, end: str) -> str:
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps({"intervals": [{"technique": "T1136.001", "start": start, "end": end}]}))
    return str(gt)


def test_export_run_explicit_window_without_ground_truth(tmp_path, monkeypatch):
    # Be atakų langas (FPR): intervalų nėra, langą nurodo --start/--end (be pad).
    seen: dict = {}
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch(seen))
    assert _run(tmp_path, *WINDOW) == 0
    assert seen["window"] == ("2026-10-01T08:00:00+00:00", "2026-10-01T09:00:00+00:00")
    meta = _meta(tmp_path)
    assert meta["attack_intervals"] == [] and meta["attack_event_times"] == []
    assert (meta["start"], meta["end"]) == seen["window"] and meta["events"] == 1
    assert (tmp_path / "ds" / "lab" / "lab-benign" / "events.jsonl").exists()


def test_export_run_explicit_window_wins_and_keeps_ground_truth_intervals(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch(seen))
    gt = _ground_truth(tmp_path, "2026-10-01T08:10:00Z", "2026-10-01T08:11:00Z")
    assert _run(tmp_path, "--ground-truth", gt, *WINDOW) == 0
    assert seen["window"] == ("2026-10-01T08:00:00+00:00", "2026-10-01T09:00:00+00:00")
    assert [i["techniques"] for i in _meta(tmp_path)["attack_intervals"]] == [["T1136.001"]]


@pytest.mark.parametrize(("argv", "message"), [
    (["--start", "2026-10-01T08:00:00Z"], "kartu"),
    (["--start", "2026-10-01T09:00:00Z", "--end", "2026-10-01T08:00:00Z"], "anksčiau"),
    # Be zonos: host'e (Europe/Vilnius) ir evaluator konteineryje (UTC) tai skirtingi momentai.
    (["--start", "2026-10-01T08:00:00", "--end", "2026-10-01T09:00:00Z"], "zon"),
    (["--start", "vakar", "--end", "2026-10-01T09:00:00Z"], "ISO 8601"),
    (["--pad-minutes", "90", *WINDOW], "--pad-minutes"),
])
def test_export_run_rejects_bad_window(argv, message, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path, *argv)
    assert exc.value.code == 2 and message in capsys.readouterr().err


def test_export_run_rejects_interval_outside_explicit_window(tmp_path, capsys):
    gt = _ground_truth(tmp_path, "2026-10-01T08:50:00Z", "2026-10-01T09:10:00Z")
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path, "--ground-truth", gt, *WINDOW)
    assert exc.value.code == 2 and "už lango" in capsys.readouterr().err


def test_export_run_needs_intervals_or_window(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch(seen))
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps({"intervals": []}))
    assert _run(tmp_path, "--ground-truth", str(gt)) == 1
    assert _run(tmp_path) == 1
    assert "window" not in seen


def test_export_run_fails_on_empty_export(tmp_path, monkeypatch):
    # Tuščias eksportas negali sukelti alertų — be atakų lange atrodytų kaip tobulas FPR.
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch({}, rows=[]))
    assert _run(tmp_path, *WINDOW) == 1
    assert not (tmp_path / "res" / "lab-benign" / "meta.json").exists()


def test_export_run_refuses_window_that_ends_in_the_future(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch(seen))
    assert _run(tmp_path, "--start", "2026-10-01T08:00:00Z", "--end", "2099-01-01T00:00:00Z") == 1
    assert "window" not in seen


def test_export_run_reports_coverage_gaps_per_job(tmp_path, monkeypatch):
    # Agentas nutilo 08:21–08:50: pertrauka matoma meta.json, ne tik bendras įrašų skaičius.
    rows = [(_ns(m), {"job": "windows", "host": "WIN10-LAB"}, "{}") for m in (1, 2, 21, 50, 59)]
    rows.append((_ns(30), {"job": "syslog", "host": "srv"}, "x"))
    monkeypatch.setattr(export_run, "fetch_window", _fake_fetch({}, rows=sorted(rows, key=lambda r: r[0])))
    assert _run(tmp_path, *WINDOW) == 0
    coverage = _meta(tmp_path)["coverage"]
    assert coverage["windows"] == {"events": 5, "max_gap_s": 29 * 60}
    assert coverage["syslog"] == {"events": 1, "max_gap_s": 30 * 60}   # lango kraštai skaičiuojami
