"""
Aptikimo kokybės metrikos iš runner.py ticks.jsonl ir ingest meta.json.

Vienetas — detektoriaus ciklas (tick) laiko momentu t. Tick'as yra teigiamas
(ataka), jei lange (t - window, t] yra bent viena atakos žyma pažymėta eilutė;
prognozė teigiama, jei tame cikle sluoksnis iškėlė bent vieną alertą (prieš cooldown).

Kadangi gretimi tick'ai koreliuoti (persidengiantys langai), pasikliautinieji
intervalai skaičiuojami blokiniu bootstrap (blokas = 1 val., tick'ais pagal replay'aus
žingsnį — `tick_block`). ML sluoksnis veikia tik
kas N-tą ciklą, todėl sluoksniai lyginami nepersidengiančiuose `window` dydžio languose
(`layers_windowed` ir McNemar; langas teigiamas, jei teigiamas bent vienas jo tick'as).
"""
from __future__ import annotations

import bisect
import datetime
import ipaddress
import json
from pathlib import Path

import numpy as np
from scipy.stats import binomtest

import attack_catalog

LAYERS: dict[str, set[str]] = {
    "rule": {"rule"},
    "statistical": {"statistical"},
    "ml": {"ml"},
    "combined": {"rule", "statistical", "ml"},
}


def load_ticks(path: Path) -> list[dict]:
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def tick_truth(ticks: list[dict], attack_times: list[float], window_s: float) -> np.ndarray:
    """True, jei (t - window, t] yra bent viena atakos eilutė."""
    truth = np.zeros(len(ticks), dtype=bool)
    for i, tick in enumerate(ticks):
        t = datetime.datetime.fromisoformat(tick["t"]).timestamp()
        lo = bisect.bisect_right(attack_times, t - window_s)
        hi = bisect.bisect_right(attack_times, t)
        truth[i] = hi > lo
    return truth


def layer_predictions(ticks: list[dict], methods: set[str]) -> np.ndarray:
    return np.array([any(a["detection_method"] in methods for a in tick["raw"]) for tick in ticks])


def window_index(ticks: list[dict], window_s: float) -> np.ndarray:
    """Nepersidengiančio `window_s` lango numeris kiekvienam tick'ui."""
    times = np.array([datetime.datetime.fromisoformat(t["t"]).timestamp() for t in ticks])
    if not len(times):
        return np.zeros(0, dtype=int)
    return ((times - times[0]) // window_s).astype(int)


def pool(values: np.ndarray, index: np.ndarray) -> np.ndarray:
    """Langas teigiamas, jei teigiamas bent vienas jo tick'as."""
    out = np.zeros(int(index.max()) + 1 if len(index) else 0, dtype=bool)
    np.logical_or.at(out, index, values)
    return out


def confusion(pred: np.ndarray, truth: np.ndarray) -> dict:
    tp = int(np.sum(pred & truth))
    fp = int(np.sum(pred & ~truth))
    fn = int(np.sum(~pred & truth))
    tn = int(np.sum(~pred & ~truth))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision,
            "recall": recall, "f1": f1, "fpr": fpr}


def tick_block(ticks: list[dict], seconds: float = 3600) -> int:
    """Bootstrap bloko ilgis tick'ais: `seconds` / mediana tarp gretimų tick'ų (runner --step)."""
    if len(ticks) < 2:
        return 1
    times = np.array([datetime.datetime.fromisoformat(t["t"]).timestamp() for t in ticks])
    step = float(np.median(np.diff(times)))
    return max(1, round(seconds / step)) if step > 0 else 1


def block_bootstrap_ci(pred: np.ndarray, truth: np.ndarray, metric: str, block: int = 60,
                       n_boot: int = 1000, seed: int = 42) -> tuple[float, float]:
    """95 % CI blokiniu bootstrap (persidengiantys langai => tick'ai nėra nepriklausomi)."""
    n = len(pred)
    if n == 0:
        return (0.0, 0.0)
    block = max(1, min(block, n))
    starts = np.arange(0, n - block + 1)
    rng = np.random.default_rng(seed)
    n_blocks = int(np.ceil(n / block))
    values = []
    for _ in range(n_boot):
        idx = np.concatenate([np.arange(s, s + block) for s in rng.choice(starts, n_blocks)])[:n]
        values.append(confusion(pred[idx], truth[idx])[metric])
    lo, hi = np.percentile(values, [2.5, 97.5])
    return (float(lo), float(hi))


def mcnemar(pred_a: np.ndarray, pred_b: np.ndarray, truth: np.ndarray) -> dict:
    """Tikslus McNemar testas (binominis) poriniams teisingumams."""
    a_ok, b_ok = pred_a == truth, pred_b == truth
    b = int(np.sum(a_ok & ~b_ok))
    c = int(np.sum(~a_ok & b_ok))
    p = binomtest(min(b, c), b + c, 0.5).pvalue if b + c else 1.0
    return {"a_only_correct": b, "b_only_correct": c, "p_value": float(p)}


def per_attack(intervals: list[dict], ticks: list[dict], window_s: float) -> list[dict]:
    """Kiekvienai atakos fazei: ar aptikta (kuris sluoksnis) ir aptikimo vėlinimas."""
    times = [datetime.datetime.fromisoformat(t["t"]).timestamp() for t in ticks]
    rows = []
    for iv in intervals:
        start = datetime.datetime.fromisoformat(iv["start"]).timestamp()
        end = datetime.datetime.fromisoformat(iv["end"]).timestamp() + window_s
        lo, hi = bisect.bisect_left(times, start), bisect.bisect_right(times, end)
        row = {"name": iv["name"], "start": iv["start"], "end": iv["end"],
               "techniques": iv.get("techniques", [])}
        for layer, methods in LAYERS.items():
            hits = [times[i] for i in range(lo, hi)
                    if any(a["detection_method"] in methods for a in ticks[i]["raw"])]
            row[layer] = {"detected": bool(hits),
                          "latency_s": round(hits[0] - start, 1) if hits else None}
        rows.append(row)
    return rows


_HALF_OPEN_EPSILON_S = 1e-3  # ciklų laikai — sveikos sekundės, tad 1 ms atskiria ribą


def _ts(iso: str) -> float:
    return datetime.datetime.fromisoformat(iso).timestamp()


def _match_level(truth: str, alert_technique: str) -> str | None:
    """
    "exact" — alertas įvardija ground truth techniką bent jau taip pat tiksliai
    (T1110.001 alertas T1110 intervalui irgi tikslus); "partial" — alertas nurodo tik
    tėvinę techniką (T1110 alertas T1110.003 intervalui); kitaip None.
    """
    if alert_technique == truth or alert_technique.startswith(truth + "."):
        return "exact"
    if truth.startswith(alert_technique + "."):
        return "partial"
    return None


def _alert_identity(alert: dict) -> tuple:
    """
    Alerto tapatybė epizodams (atitinka cooldown raktą type:ip:host:details.key).
    Per-event taisyklių alertams (yra details.key) pridedama sukėlusio įvykio eilutė, kad
    du skirtingi įvykiai su tuo pačiu raktu būtų du epizodai; agregacinių alertų details
    (pvz. attempts) kinta kas ciklą, tad į tapatybę neįeina.
    """
    key = (alert.get("details") or {}).get("key")
    sample = (alert.get("sample_lines") or [None])[0] if key is not None else None
    return (alert.get("alert_type"), alert.get("source_ip", ""), alert.get("source_host", ""),
            None if key is None else str(key), sample)


def alert_episodes(ticks: list[dict]) -> list[tuple[float, dict]]:
    """
    Alertų epizodų pradžios (laikas, alertas). Detektorius kas ciklą perskaito 5 min langą,
    tad vienas įvykis duoda tą patį raw alertą kelis ciklus iš eilės; epizodas — ištisinė
    ciklų seka su ta pačia tapatybe, ir jis įskaitomas tik ten, kur prasideda.
    """
    episodes: list[tuple[float, dict]] = []
    previous: set[tuple] = set()
    for tick in ticks:
        t = _ts(tick["t"])
        current: set[tuple] = set()
        for alert in tick["raw"]:
            identity = _alert_identity(alert)
            if identity not in previous and identity not in current:
                episodes.append((t, alert))
            current.add(identity)
        previous = current
    return episodes


def _norm_host(host: str | None) -> str:
    """
    Host palyginimui: mažosios raidės, be DNS domeno (WIN10-LAB ~ win10-lab.lab.local).
    IP adresas (Kali ground truth host = taikinio IP) ar tuščias -> "" (nežinomas).
    """
    name = (host or "").strip().lower()
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        return name.split(".")[0]


def _hosts_compatible(a: str, b: str) -> bool:
    return not a or not b or a == b


def _attribution_windows(intervals: list[dict], slack_s: float) -> list[tuple[float, float]]:
    """
    Intervalo priskyrimo langas [start, end + slack]; „uodega" po end nukerpama ties kito to
    paties host'o intervalo pradžia, kad vieno testo alertas neįskaitytų ir ankstesniojo
    (kito host'o intervalas — pvz. lygiagreti Kali ataka — uodegos nekerpa). Nukirsta uodega
    pusiau atvira: alertas lygiai kito intervalo pradžioje priklauso tik kitam intervalui.
    """
    hosts = [_norm_host(iv.get("host")) for iv in intervals]
    starts = [_ts(iv["start"]) for iv in intervals]
    windows = []
    for i, iv in enumerate(intervals):
        end = _ts(iv["end"])
        cuts = [s - _HALF_OPEN_EPSILON_S for s, h in zip(starts, hosts) if s > end and h == hosts[i]]
        windows.append((starts[i], max(end, min([end + slack_s, *cuts]))))
    return windows


_LEVEL_RANK = {"exact": 2, "partial": 1, None: 0}


def _best_level(interval: dict, alert: dict) -> str | None:
    levels = {_match_level(tech, at) for tech in interval.get("techniques", [])
              for at in alert.get("attack_techniques", [])}
    return "exact" if "exact" in levels else ("partial" if "partial" in levels else None)


def _assign_episodes(intervals: list[dict], windows: list[tuple[float, float]],
                     episodes: list[tuple[float, dict]]) -> list[list[tuple[float, dict]]]:
    """
    Kiekvienas epizodas priskiriamas daugiausia VIENAM intervalui, kurio langas jį apima ir
    kurio host'as suderinamas su alerto host'u. Persidengiant pirmenybė: tas pats (žinomas)
    host'as, tada geriausias technikos atitikimas, tada vėliausiai prasidėjęs intervalas.
    """
    hosts = [_norm_host(iv.get("host")) for iv in intervals]
    assigned: list[list[tuple[float, dict]]] = [[] for _ in intervals]
    for t, alert in episodes:
        alert_host = _norm_host(alert.get("source_host"))
        candidates = [i for i, (lo, hi) in enumerate(windows)
                      if lo <= t <= hi and _hosts_compatible(alert_host, hosts[i])]
        if not candidates:
            continue
        best = max(candidates, key=lambda i: (bool(alert_host) and alert_host == hosts[i],
                                              _LEVEL_RANK[_best_level(intervals[i], alert)],
                                              windows[i][0]))
        assigned[best].append((t, alert))
    return assigned


def _exclusion(interval: dict) -> str | None:
    """Kodėl nepataikytas testas neįtraukiamas į recall vardiklį (None — įtraukiamas)."""
    if interval.get("prereqs") == "not_met":
        return "prereqs"
    if interval.get("defender_detections", 0) > 0:
        return "defender"
    return None


def clopper_pearson(hits: int, n: int) -> list[float] | None:
    """Tikslus (Clopper–Pearson) 95 % pasikliautinasis intervalas proporcijai."""
    if n == 0:
        return None
    ci = binomtest(hits, n).proportion_ci(confidence_level=0.95, method="exact")
    return [float(ci.low), float(ci.high)]


def _interval_result(interval: dict, tech: str, hits: list[tuple[float, dict]]) -> dict:
    levels = [(t, _match_level(tech, at)) for t, a in hits for at in a.get("attack_techniques", [])]
    exact = [t for t, level in levels if level == "exact"]
    match = "exact" if exact else ("partial" if any(lv == "partial" for _, lv in levels) else None)
    return {
        "name": interval.get("name", tech), "start": interval["start"], "match": match,
        "excluded": None if exact else _exclusion(interval),
        "latency_s": round(min(exact) - _ts(interval["start"]), 1) if exact else None,
        "alert_types": {a["alert_type"] for _, a in hits},
    }


def _technique_row(tech: str, tests: list[dict], rule_techniques: list[str]) -> dict:
    hits = sum(t["match"] == "exact" for t in tests)
    excluded = sum(t["excluded"] is not None for t in tests)
    evaluable = len(tests) - excluded
    alert_types = set().union(*(t["alert_types"] for t in tests))
    return {
        "technique": tech, "intervals": len(tests), "detected": bool(alert_types),
        "detected_mapped": hits, "detected_partial": sum(t["match"] == "partial" for t in tests),
        "excluded": excluded, "evaluable": evaluable,
        "recall": hits / evaluable if evaluable else None, "ci95": clopper_pearson(hits, evaluable),
        "alert_types": sorted(alert_types),
        "tests": [{k: v for k, v in t.items() if k != "alert_types"} for t in tests],
        "has_rule": any(_match_level(tech, t) == "exact" for t in rule_techniques),
    }


def technique_recall(intervals: list[dict], ticks: list[dict], window_s: float) -> dict:
    """
    Per-technika aptikimas (RQ2). Vienetas — ground truth intervalas (lab: vienas atomic
    testas arba scenarijus). Kiekvienas alerto epizodas įskaitomas tik kartą — jo pradžioje
    (`alert_episodes`) — ir tik vienam intervalui, kurio langas [start, end + window_s] jį
    apima (`_attribution_windows`, `_assign_episodes`: host'ų suderinamumas, persidengimai).

    Eilutės laukai: `detected_mapped` — intervalai su tiksliai atitinkančiu alertu
    (antraštinis skaičius); `detected_partial` — tik tėvinės technikos alertas;
    `excluded` — nepataikyti intervalai su neįvykdytais prerekvizitais arba Defender
    aptikimu (į vardiklį neįeina); `recall` = detected_mapped / evaluable su Clopper–Pearson
    95 % CI; `detected` — intervale buvo bet koks alertas. `rule_covered` — mikro (per
    testą) ir makro (per techniką) recall tik technikoms, kurioms yra taisyklė.
    """
    rule_techniques = attack_catalog.covered_techniques()
    windows = _attribution_windows(intervals, window_s)
    assigned = _assign_episodes(intervals, windows, alert_episodes(ticks))
    per_tech: dict[str, list[dict]] = {}
    for interval, hits in zip(intervals, assigned):
        for tech in interval.get("techniques", []):
            per_tech.setdefault(tech, []).append(_interval_result(interval, tech, hits))
    rows = sorted((_technique_row(tech, tests, rule_techniques) for tech, tests in per_tech.items()),
                  key=lambda r: r["technique"])

    covered = [r for r in rows if r["has_rule"] and r["evaluable"]]
    hits, n = sum(r["detected_mapped"] for r in covered), sum(r["evaluable"] for r in covered)
    return {
        "techniques": rows, "total": len(rows),
        "detected": sum(r["detected"] for r in rows),
        "detected_mapped": sum(r["detected_mapped"] > 0 for r in rows),
        "with_rule": sum(r["has_rule"] for r in rows),
        "rule_covered": {
            "techniques": len(covered), "tests": n, "hits": hits,
            "micro_recall": hits / n if n else None, "micro_ci95": clopper_pearson(hits, n),
            "macro_recall": (sum(r["recall"] for r in covered) / len(covered)) if covered else None,
        },
    }


def alert_counts(ticks: list[dict]) -> dict:
    """Alertų kiekiai prieš ir po cooldown — operatoriaus apkrovai (alert fatigue)."""
    raw: dict[str, int] = {}
    new: dict[str, int] = {}
    for tick in ticks:
        for a in tick["raw"]:
            raw[a["alert_type"]] = raw.get(a["alert_type"], 0) + 1
        for a in tick["new"]:
            new[a["alert_type"]] = new.get(a["alert_type"], 0) + 1
    return {"raw": raw, "after_cooldown": new}


def score(ticks_path: Path, meta_path: Path, window_minutes: int = 5,
          bootstrap: int = 1000) -> dict:
    ticks = load_ticks(ticks_path)
    meta = json.loads(Path(meta_path).read_text())
    window_s = window_minutes * 60
    truth = tick_truth(ticks, sorted(meta["attack_event_times"]), window_s)

    block = tick_block(ticks)
    layers = {}
    preds = {}
    for layer, methods in LAYERS.items():
        pred = layer_predictions(ticks, methods)
        preds[layer] = pred
        result = confusion(pred, truth)
        result["f1_ci95"] = block_bootstrap_ci(pred, truth, "f1", block=block, n_boot=bootstrap)
        result["fpr_ci95"] = block_bootstrap_ci(pred, truth, "fpr", block=block, n_boot=bootstrap)
        layers[layer] = result

    idx = window_index(ticks, window_s)
    w_truth = pool(truth, idx)
    w_preds = {layer: pool(pred, idx) for layer, pred in preds.items()}
    w_block = max(1, round(3600 / window_s))
    layers_windowed = {}
    for layer, w_pred in w_preds.items():
        result = confusion(w_pred, w_truth)
        result["f1_ci95"] = block_bootstrap_ci(w_pred, w_truth, "f1", block=w_block, n_boot=bootstrap)
        result["fpr_ci95"] = block_bootstrap_ci(w_pred, w_truth, "fpr", block=w_block, n_boot=bootstrap)
        layers_windowed[layer] = result

    return {
        "dataset": meta["dataset"],
        "ticks": len(ticks),
        "attack_ticks": int(truth.sum()),
        "window_minutes": window_minutes,
        "bootstrap_block_ticks": block,
        "windows": len(w_truth),
        "layers": layers,
        "layers_windowed": layers_windowed,
        "mcnemar_ml_vs_statistical": mcnemar(w_preds["ml"], w_preds["statistical"], w_truth),
        "mcnemar_rule_vs_statistical": mcnemar(w_preds["rule"], w_preds["statistical"], w_truth),
        "per_attack": per_attack(meta["attack_intervals"], ticks, window_s),
        "technique_recall": technique_recall(meta["attack_intervals"], ticks, window_s),
        "alert_counts": alert_counts(ticks),
    }
