"""
RQ2 per-technika recall: alertų epizodai, priskyrimas vienam intervalui, tikslus /
dalinis technikos atitikimas, neįvertinami testai ir Clopper–Pearson intervalai.
"""
from __future__ import annotations

import datetime

import pytest

from evaluation import metrics, report

T0 = datetime.datetime(2026, 11, 2, 10, 0, tzinfo=datetime.timezone.utc)


def _at(minute: float) -> str:
    return (T0 + datetime.timedelta(minutes=minute)).isoformat()


def _interval(techs, start: float, end: float, **extra) -> dict:
    techs = [techs] if isinstance(techs, str) else list(techs)
    return {"name": "+".join(techs), "start": _at(start), "end": _at(end),
            "techniques": techs, **extra}


def _alert(techs, alert_type="win_account_created", key=None, sample=None,
           ip="", host="WIN-LAB", details=None) -> dict:
    data = dict(details or {})
    if key is not None:
        data["key"] = key
    return {"detection_method": "rule", "alert_type": alert_type, "source_ip": ip,
            "source_host": host, "details": data,
            "sample_lines": [sample] if sample else [], "attack_techniques": list(techs)}


def _ticks(minutes: int, schedule: dict[int, list[dict]]) -> list[dict]:
    """Vienas ciklas per minutę; schedule: minutė -> tame cikle esantys (raw) alertai."""
    return [{"t": _at(m), "raw": schedule.get(m, []), "new": []} for m in range(minutes)]


def _row(result: dict, tech: str) -> dict:
    return {r["technique"]: r for r in result["techniques"]}[tech]


def test_repeated_raw_alert_is_credited_only_where_its_episode_starts():
    # Detektorius kas ciklą perskaito 5 min langą, tad vienas 4732 įvykis duoda tą patį
    # raw alertą 5 ciklus iš eilės. Jis neturi įskaityti vėlesnio tos pačios technikos testo.
    alert = _alert(["T1098"], "win_admin_group_add", key="S-1-5-21-1001", sample="ev-a")
    ticks = _ticks(20, {m: [alert] for m in range(1, 6)})
    result = metrics.technique_recall(
        [_interval("T1098", 0, 1), _interval("T1098", 3, 4)], ticks, window_s=300)
    row = _row(result, "T1098")
    assert row["intervals"] == 2 and row["detected_mapped"] == 1
    assert [t["match"] for t in row["tests"]] == ["exact", None]


def test_tail_after_interval_end_stops_at_next_interval_start():
    # Antro testo alertas (m=3) patenka į pirmo testo +5 min uodegą, bet priklauso antrajam.
    alert = _alert(["T1136.001"], key="AtomicUser2", sample="ev-b")
    ticks = _ticks(20, {m: [alert] for m in range(3, 8)})
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 2), _interval("T1136.001", 3, 4)], ticks, window_s=300)
    row = _row(result, "T1136.001")
    assert row["detected_mapped"] == 1
    assert [t["match"] for t in row["tests"]] == [None, "exact"]


def test_late_alert_inside_tail_is_still_credited_when_no_test_follows():
    alert = _alert(["T1136.001"], key="u", sample="ev")
    ticks = _ticks(20, {m: [alert] for m in range(4, 9)})
    result = metrics.technique_recall([_interval("T1136.001", 0, 1)], ticks, window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 1


def test_new_event_with_same_key_starts_a_new_episode():
    # Du testai sukuria tą pačią paskyrą: details.key sutampa, bet įvykio eilutė kita.
    first = _alert(["T1136.001"], key="AtomicUser", sample="ev-1")
    second = _alert(["T1136.001"], key="AtomicUser", sample="ev-2")
    schedule = {m: [first] for m in range(1, 6)}
    for m in range(3, 8):
        schedule[m] = schedule.get(m, []) + [second]
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 1), _interval("T1136.001", 3, 4)],
        _ticks(20, schedule), window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 2


def test_aggregation_alert_with_growing_count_is_one_episode():
    # Agregacinio alerto details (attempts) auga kas ciklą — tai vis tiek tas pats epizodas.
    schedule = {m: [_alert(["T1110.001"], "win_failed_logon_bruteforce", ip="-",
                           details={"attempts": 5 + m})] for m in range(1, 7)}
    result = metrics.technique_recall(
        [_interval("T1110.001", 0, 1), _interval("T1110.001", 4, 5)],
        _ticks(20, schedule), window_s=300)
    row = _row(result, "T1110.001")
    assert row["detected_mapped"] == 1
    assert [t["match"] for t in row["tests"]] == ["exact", None]


def test_alert_reappearing_after_a_gap_is_a_new_episode():
    alert = _alert(["T1110.001"], "win_failed_logon_bruteforce", ip="-")
    schedule = {m: [alert] for m in [*range(1, 4), *range(12, 15)]}
    result = metrics.technique_recall(
        [_interval("T1110.001", 0, 1), _interval("T1110.001", 11, 12)],
        _ticks(30, schedule), window_s=300)
    assert _row(result, "T1110.001")["detected_mapped"] == 2


def test_overlapping_intervals_credit_one_episode_only_once():
    alert = _alert(["T1136.001"], key="u", sample="ev")
    ticks = _ticks(20, {m: [alert] for m in range(3, 6)})
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 4), _interval("T1136.001", 2, 5)], ticks, window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 1


def test_overlap_prefers_interval_on_the_alerts_host_then_matching_technique():
    # Kali intervalas (host = taikinio IP, t. y. nežinomas) persidengia su Windows testu.
    alert = _alert(["T1136.001"], key="u", sample="ev", host="win10-lab.lab.local")
    ticks = _ticks(30, {m: [alert] for m in range(7, 10)})
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 10, host="WIN10-LAB"),
         _interval("T1110.001", 5, 15, host="192.168.122.50")], ticks, window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 1
    assert _row(result, "T1110.001")["detected"] is False


def test_interval_on_another_host_does_not_cut_the_tail():
    alert = _alert(["T1136.001"], key="u", sample="ev", host="WIN10-LAB")
    ticks = _ticks(30, {m: [alert] for m in range(4, 7)})
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 2, host="WIN10-LAB"),
         _interval("T1110.001", 3, 10, host="192.168.122.50")], ticks, window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 1


def test_ip_host_interval_accepts_alerts_from_named_hosts():
    alert = _alert(["T1110.001"], "ssh_bruteforce", ip="192.168.122.10", host="linux-target")
    ticks = _ticks(20, {m: [alert] for m in range(1, 4)})
    result = metrics.technique_recall(
        [_interval("T1110.001", 0, 2, host="192.168.122.50")], ticks, window_s=300)
    assert _row(result, "T1110.001")["detected_mapped"] == 1


def test_alert_from_a_different_named_host_is_not_credited():
    alert = _alert(["T1136.001"], key="u", sample="ev", host="OTHER-PC")
    ticks = _ticks(20, {m: [alert] for m in range(1, 4)})
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 2, host="WIN10-LAB")], ticks, window_s=300)
    assert _row(result, "T1136.001")["detected_mapped"] == 0


def test_parent_alert_for_sub_technique_is_partial_not_a_hit():
    ticks = _ticks(60, {2: [_alert(["T1110"], "win_account_lockout", key="u", sample="s")],
                        22: [_alert(["T1110.001"], "win_failed_logon_bruteforce", ip="x")],
                        42: [_alert(["T1059.003"], "x", key="k", sample="s2")]})
    result = metrics.technique_recall(
        [_interval("T1110.003", 0, 1), _interval("T1110", 20, 21), _interval("T1059.001", 40, 41)],
        ticks, window_s=300)
    spray, brute, ps = (_row(result, t) for t in ("T1110.003", "T1110", "T1059.001"))
    assert spray["detected_mapped"] == 0 and spray["detected_partial"] == 1
    assert brute["detected_mapped"] == 1          # alertas tikslesnis už ground truth
    assert ps["detected_mapped"] == 0 and ps["detected_partial"] == 0 and ps["detected"]


def test_unmet_prereqs_and_defender_misses_are_excluded_but_hits_count():
    hit = _alert(["T1059.001"], "win_suspicious_powershell", key="IEX", sample="ev")
    ticks = _ticks(80, {32: [hit]})
    intervals = [
        _interval("T1059.001", 0, 1, prereqs="not_met"),
        _interval("T1059.001", 10, 11, defender_detections=2),
        _interval("T1059.001", 30, 31, defender_detections=1),
        _interval("T1059.001", 50, 51, prereqs="met"),
    ]
    row = _row(metrics.technique_recall(intervals, ticks, window_s=300), "T1059.001")
    assert row["intervals"] == 4 and row["excluded"] == 2 and row["evaluable"] == 2
    assert row["detected_mapped"] == 1 and row["recall"] == pytest.approx(0.5)
    assert [t["excluded"] for t in row["tests"]] == ["prereqs", "defender", None, None]


def test_scenario_interval_credits_each_of_its_techniques():
    burst = _alert(["T1087.001", "T1033"], "win_discovery_burst", details={"process_count": 6})
    ticks = _ticks(20, {m: [burst] for m in range(2, 7)})
    result = metrics.technique_recall([_interval(["T1087.001", "T1033"], 0, 3)], ticks, 300)
    assert _row(result, "T1087.001")["detected_mapped"] == 1
    assert _row(result, "T1033")["detected_mapped"] == 1


def test_rule_covered_aggregate_micro_macro_and_exact_ci():
    def hit(tech, minute):
        return {minute: [_alert([tech], key=f"{tech}-{minute}", sample=f"s{minute}")]}

    schedule = {**hit("T1136.001", 1), **hit("T1136.001", 11), **hit("T1059.001", 21)}
    intervals = [_interval("T1136.001", 0, 1), _interval("T1136.001", 10, 11),
                 _interval("T1059.001", 20, 21), _interval("T1059.001", 30, 31),
                 _interval("T1059.001", 40, 41), _interval("T1003.001", 60, 61)]
    result = metrics.technique_recall(intervals, _ticks(80, schedule), window_s=300)
    agg = result["rule_covered"]
    assert agg["techniques"] == 2 and agg["tests"] == 5 and agg["hits"] == 3
    assert agg["micro_recall"] == pytest.approx(0.6)
    assert agg["macro_recall"] == pytest.approx((1.0 + 1 / 3) / 2)
    lo, hi = agg["micro_ci95"]
    assert lo == pytest.approx(0.1466, abs=1e-3) and hi == pytest.approx(0.9473, abs=1e-3)
    assert _row(result, "T1003.001")["has_rule"] is False
    assert _row(result, "T1136.001")["ci95"][1] == pytest.approx(1.0)


def test_technique_table_renders_hits_over_evaluable_and_aggregate():
    alert = _alert(["T1136.001"], key="u", sample="s")
    result = metrics.technique_recall(
        [_interval("T1136.001", 0, 1), _interval("T1136.001", 10, 11, prereqs="not_met")],
        _ticks(30, {1: [alert]}), window_s=300)
    table = report.technique_table({"technique_recall": result}, "RQ2", "tab:rq2")
    assert "T1136.001 & taip & 1/1 & 0 & 1" in table
    assert "mikro" in table and "makro" in table
