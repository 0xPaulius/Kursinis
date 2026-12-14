"""
lab/export_run.py ir Loki: eksportas iš gyvo Loki turi grąžinti kiekvieną lango įrašą, o į
loki-eval tas pats pavadinimas keliamas tik kartą.

Du atvejai, kai įrašai dingdavo tyliai:
  - ta pati eilutė tuo pačiu laiku dviejuose srautuose (syslog-ng rašo ją į all-*.log ir į
    errors-*.log, Alloy siunčia kaip job="syslog" ir job="errors") — detektorius skaito abu;
  - žingsnis, kurio atsakymą Loki nukirpo ties `limit`: nukirptas atsakymas nėra pirmieji N įrašų
    pagal laiką tarp visų srautų (2026-11-19 gyvame Loki 3.4: 5000 įrašų atsakyme trūko 153
    Security įrašų, senesnių už naujausią atsakymo laiką).
"""
from __future__ import annotations

import datetime
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

LAB = Path(__file__).resolve().parents[2] / "lab"
UTC = datetime.timezone.utc
START = datetime.datetime(2026, 10, 1, 8, 0, tzinfo=UTC)
END = START + datetime.timedelta(minutes=10)

Row = tuple[int, dict, str]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"lab_loki_{name}", LAB / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


export_run = _load("export_run")


def _ns(seconds: float) -> int:
    return int((START + datetime.timedelta(seconds=seconds)).timestamp() * 10**9)


class _Reply:
    def __init__(self, result: list[dict]) -> None:
        self._result = result

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"data": {"result": self._result}}


class _FakeLoki:
    """Loki atmintyje: grąžina [start, end) įrašus; per didelį atsakymą kerpa po srautą iš eilės,
    todėl nukirptame atsakyme vieno srauto įrašai siekia vėlesnį laiką nei kito."""

    def __init__(self, rows: list[Row]) -> None:
        self._rows = rows
        self.requests = 0

    def get(self, url: str, params: dict, timeout: int) -> _Reply:
        self.requests += 1
        start, end, left = int(params["start"]), int(params["end"]), int(params["limit"])
        streams: dict[tuple, list[list[str]]] = {}
        for ts, labels, line in self._rows:
            if start <= ts < end:
                streams.setdefault(tuple(sorted(labels.items())), []).append([str(ts), line])
        result = []
        for key, values in streams.items():
            taken = values[:left]
            left -= len(taken)
            if taken:
                result.append({"stream": dict(key), "values": taken})
        return _Reply(result)


def _fetch(monkeypatch: pytest.MonkeyPatch, rows: list[Row], limit: int = 5000) -> list[Row]:
    loki = _FakeLoki(rows)
    monkeypatch.setattr(export_run.requests, "Session", lambda: loki)
    return export_run.fetch_window("http://loki:3100", START, END, limit=limit)


def test_fetch_keeps_the_same_line_under_two_jobs(monkeypatch):
    line = "2026-10-01T08:01:00+00:00 pc daemon.err ddcutil[1]: Error in ioctl() read"
    rows = [(_ns(60), {"job": "syslog", "host": "pc"}, line),
            (_ns(60), {"job": "errors", "host": "pc"}, line)]

    fetched = _fetch(monkeypatch, rows)

    assert sorted(labels["job"] for _, labels, _ in fetched) == ["errors", "syslog"]


def test_fetch_returns_one_copy_of_a_row(monkeypatch):
    rows = [(_ns(60), {"job": "windows", "channel": "Security"}, '{"eventRecordID":1}')]

    assert _fetch(monkeypatch, rows) == rows


def test_fetch_loses_nothing_when_a_slice_is_cut_at_the_limit(monkeypatch):
    sysmon = [(_ns(second), {"job": "windows", "channel": "Sysmon"}, f"sysmon {second}")
              for second in range(0, 60, 10)]                                  # 6 įrašai: 0..50 s
    security = [(_ns(second), {"job": "windows", "channel": "Security"}, f"security {second}")
                for second in (15, 25, 35)]                                    # senesni už 50 s

    fetched = _fetch(monkeypatch, sysmon + security, limit=6)

    assert sorted(line for _, _, line in fetched) == sorted(line for _, _, line in sysmon + security)
    assert [ts for ts, _, _ in fetched] == sorted(ts for ts, _, _ in fetched)


def test_fetch_returns_rows_on_slice_boundaries_once_and_stops_before_the_end(monkeypatch):
    labels = {"job": "syslog", "host": "pc"}
    rows = [(_ns(0), labels, "at the start"), (_ns(300), labels, "between two 5 min slices"),
            (_ns(600), labels, "at the end")]

    fetched = _fetch(monkeypatch, rows)

    assert [line for _, _, line in fetched] == ["at the start", "between two 5 min slices"]


def test_fetch_asks_for_the_exact_nanosecond_of_a_fractional_start(monkeypatch):
    asked: list[int] = []

    class _Recorder(_FakeLoki):
        def get(self, url: str, params: dict, timeout: int) -> _Reply:
            asked.append(int(params["start"]))
            return super().get(url, params, timeout)

    monkeypatch.setattr(export_run.requests, "Session", lambda: _Recorder([]))
    start = START.replace(microsecond=123457)

    export_run.fetch_window("http://loki:3100", start, END)

    assert asked[0] == _ns(0) + 123_457_000      # float sandauga čia klysta keliasdešimt ns


def test_fetch_fails_when_one_instant_holds_more_rows_than_the_limit(monkeypatch):
    rows = [(_ns(60), {"job": "windows", "channel": "Sysmon"}, f"event {number}") for number in range(4)]

    with pytest.raises(RuntimeError, match="limit"):
        _fetch(monkeypatch, rows, limit=3)


# -- antras eksportas tuo pačiu pavadinimu ---------------------------------------
# loki-eval senų laiko žymų į jau esamą srautą nebepriima („entry too far behind"), tad antras
# eksportas tuo pačiu pavadinimu perrašytų events.jsonl ir nulūžtų neatnaujinęs meta.json.

WINDOW = ["--start", "2026-10-01T08:00:00Z", "--end", "2026-10-01T08:10:00Z"]
ONE_ROW = [(_ns(60), {"job": "windows", "host": "WIN10-LAB"}, "{}")]


class _Labels:
    def __init__(self, values: list[str]) -> None:
        self._values = values

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"status": "success", "data": self._values}


def test_dataset_exists_looks_for_the_name_over_all_time(monkeypatch):
    # Kitas langas tuo pačiu pavadinimu patektų į tuos pačius srautus: ankstesnį atmestų loki-eval,
    # vėlesnis sumaišytų du langus viename rinkinyje. Todėl ieškoma pagal pavadinimą, ne pagal langą.
    asked: dict = {}

    def fake_get(url: str, params: dict, timeout: int) -> _Labels:
        asked.update(url=url, **params)
        return _Labels(["lab-win", "lab-benign"])

    monkeypatch.setattr(export_run.requests, "get", fake_get)
    now_ns = int(datetime.datetime.now(UTC).timestamp()) * 10**9

    assert export_run.dataset_exists("http://loki-eval:3100/", "lab-benign") is True
    assert export_run.dataset_exists("http://loki-eval:3100/", "lab-new") is False
    assert asked["url"] == "http://loki-eval:3100/loki/api/v1/label/dataset/values"
    assert asked["start"] == 0 and asked["end"] >= now_ns


def _export(tmp_path: Path, *extra: str) -> int:
    return export_run.main(["--dataset", "lab-benign", "--results", str(tmp_path / "res"),
                            "--datasets", str(tmp_path / "ds"), *WINDOW, *extra])


@pytest.fixture
def counts_match(monkeypatch):
    monkeypatch.setattr(export_run, "count_by_job", lambda *args: {"windows": 1})


def test_export_refuses_a_dataset_name_loki_eval_already_holds(tmp_path, monkeypatch, capsys, counts_match):
    pushed: list = []
    monkeypatch.setattr(export_run, "dataset_exists", lambda *args: True)
    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(ONE_ROW))
    monkeypatch.setattr(export_run, "push", lambda *args, **kwargs: pushed.append(args) or 1)

    assert _export(tmp_path) == 1

    assert pushed == []
    assert not (tmp_path / "ds").exists() and not (tmp_path / "res").exists()
    assert "lab-benign" in capsys.readouterr().err


def test_export_pushes_a_new_dataset_name(tmp_path, monkeypatch, counts_match):
    pushed: list = []
    monkeypatch.setattr(export_run, "dataset_exists", lambda *args: False)
    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(ONE_ROW))
    monkeypatch.setattr(export_run, "push", lambda *args, **kwargs: pushed.append(args) or 1)

    assert _export(tmp_path) == 0

    assert len(pushed) == 1
    assert (tmp_path / "res" / "lab-benign" / "meta.json").exists()


def test_export_without_push_does_not_ask_loki_eval(tmp_path, monkeypatch, counts_match):
    def unreachable(*args):
        raise AssertionError("loki-eval neturi būti klausiamas su --no-push")

    monkeypatch.setattr(export_run, "dataset_exists", unreachable)
    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(ONE_ROW))

    assert _export(tmp_path, "--no-push") == 0


# -- sutikrinimas su paties Loki skaičiumi ----------------------------------------
# Atsakymas, trumpesnis už `limit`, laikomas pilnu; ar jis tikrai pilnas, parodo tik nepriklausomas
# skaičius: count_over_time per tą patį langą (taip 2026-11-19 ir rasta, kad trūko 153 įrašų).

class _Metric:
    def __init__(self, counts: dict[str, int]) -> None:
        self._counts = counts

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"data": {"result": [{"metric": {"job": job}, "value": [0, str(count)]}
                                    for job, count in self._counts.items()]}}


def test_count_by_job_counts_exactly_the_exported_interval(monkeypatch):
    asked: dict = {}

    def fake_get(url: str, params: dict, timeout: int) -> _Metric:
        asked.update(url=url, **params)
        return _Metric({"syslog": 10887, "windows": 5560})

    monkeypatch.setattr(export_run.requests, "get", fake_get)

    counts = export_run.count_by_job("http://loki:3100/", START, END)

    assert counts == {"syslog": 10887, "windows": 5560}
    assert asked["url"] == "http://loki:3100/loki/api/v1/query"
    # Loki intervalas yra (t - trukmė, t]: su t = pabaiga - 1 ns gaunamas [pradžia, pabaiga).
    assert asked["time"] == _ns(600) - 1
    assert "[600000ms]" in asked["query"] and "sum by (job)" in asked["query"]


def test_count_mismatches_names_the_job_and_both_numbers():
    rows = [(_ns(1), {"job": "windows"}, "a"), (_ns(2), {"job": "syslog"}, "b")]

    assert export_run.count_mismatches(rows, {"windows": 1, "syslog": 1}) == []
    assert export_run.count_mismatches(rows, {"windows": 3, "syslog": 1}) == ["windows: eksportuota 1, Loki skaičiuoja 3"]
    assert export_run.count_mismatches(rows, {"windows": 1, "syslog": 1, "errors": 2}) == ["errors: eksportuota 0, Loki skaičiuoja 2"]


def test_export_fails_before_writing_when_loki_counts_more_rows(tmp_path, monkeypatch, capsys):
    pushed: list = []
    monkeypatch.setattr(export_run, "dataset_exists", lambda *args: False)
    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(ONE_ROW))
    monkeypatch.setattr(export_run, "count_by_job", lambda *args: {"windows": 154})
    monkeypatch.setattr(export_run, "push", lambda *args, **kwargs: pushed.append(args) or 1)

    assert _export(tmp_path) == 1

    assert pushed == []
    assert not (tmp_path / "ds").exists() and not (tmp_path / "res").exists()
    assert "windows: eksportuota 1, Loki skaičiuoja 154" in capsys.readouterr().err


def test_export_can_skip_the_count_check(tmp_path, monkeypatch):
    def unreachable(*args):
        raise AssertionError("su --no-verify Loki skaičiaus neklausiama")

    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(ONE_ROW))
    monkeypatch.setattr(export_run, "count_by_job", unreachable)

    assert _export(tmp_path, "--no-push", "--no-verify") == 0


def test_count_check_skips_the_part_of_a_millisecond_loki_cannot_count(tmp_path, monkeypatch):
    # LogQL trukmė nurodoma ms: kai langas nėra sveikas ms skaičius, Loki suskaičiuoja tik
    # [since_ns, end), o eilutė prieš since_ns eksportuojama, bet su skaičiumi nelyginama.
    start = START.replace(microsecond=123457)
    since_ns, span_ms = export_run._counted_interval(start, END)
    assert (since_ns, span_ms) == (_ns(600) - 599_876 * 10**6, 599_876)
    rows = [(since_ns - 1, {"job": "windows"}, "before the counted interval"),
            (since_ns, {"job": "windows"}, "first counted nanosecond")]

    assert export_run.count_mismatches(rows, {"windows": 1}, since_ns) == []
    assert export_run.count_mismatches(rows, {"windows": 1}) == ["windows: eksportuota 2, Loki skaičiuoja 1"]

    monkeypatch.setattr(export_run, "fetch_window", lambda *args, **kwargs: list(rows))
    monkeypatch.setattr(export_run, "count_by_job", lambda *args: {"windows": 1})
    argv = ["--dataset", "lab-benign", "--no-push", "--results", str(tmp_path / "res"), "--datasets", str(tmp_path / "ds"),
            "--start", "2026-10-01T08:00:00.123457Z", "--end", "2026-10-01T08:10:00Z"]
    assert export_run.main(argv) == 0


def test_count_by_job_has_nothing_to_count_in_a_window_under_one_millisecond(monkeypatch):
    def unreachable(*args, **kwargs):
        raise AssertionError("[0ms] būtų neteisinga LogQL užklausa")

    monkeypatch.setattr(export_run.requests, "get", unreachable)

    assert export_run.count_by_job("http://loki:3100", END - datetime.timedelta(microseconds=500), END) == {}
