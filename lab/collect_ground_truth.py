#!/usr/bin/env python3
"""
Sujungia laboratorijos etaloninio žymėjimo (ground truth) failus į vieną ground_truth.json.

Šaltiniai (bet kuris kiekis, bet kuria tvarka):
  - Windows run-atomics.ps1  -> ground_truth-<runId>.json (JSON masyvas; vienas įrašas =
                                vienas atomic testas arba scenarijus su `techniques` sąrašu)
  - Windows run-atomics.ps1  -> defender-<runId>.json (Defender aptikimai, `detection_time`)
  - Kali attacks.sh          -> ground_truth.jsonl (JSON eilutės)
  - rankiniai intervalai     -> toks pat {technique,name,start,end,host} formatas

  lab/collect_ground_truth.py OUT.json FILE1 [FILE2 ...]

Defender aptikimas priskiriamas to paties host'o testui, kuris tuo metu vyko (paskutinis
intervalas su start <= laikas, iki end + DEFENDER_GRACE_SECONDS); paruošimo fazės aptikimai lieka
nepriskirti (`defender_unattributed`). Testas su Defender aptikimu, kurio detektorius
nepagavo, RQ2 vertinime laikomas sustabdytu, o ne praleistu (evaluation/metrics.py).

Rezultatas: {"intervals": [...], "start": ISO, "end": ISO, "techniques": [...],
"defender_unattributed": N}, kurį naudoja lab/export_run.py (RQ1/RQ2 per loki-eval).
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import sys
from pathlib import Path

UTC = datetime.timezone.utc
DEFENDER_GRACE_SECONDS = 60  # karantinas gali būti užfiksuotas kiek po testo pabaigos
PASSTHROUGH = ("test_number", "test_guid", "test_name", "test_guids", "prereqs")


def _parse(value: str) -> datetime.datetime:
    """Laiko žyma -> UTC datetime (priima 'Z', poslinkį arba be juostos)."""
    dt = datetime.datetime.fromisoformat(value.strip())
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _iso(value: str) -> str:
    """Normalizuoja laiko žymą į ISO UTC."""
    return _parse(value).isoformat()


def _records(path: Path) -> list[dict]:
    """Nuskaito JSON masyvą/objektą arba JSON eilutes (jsonl). `utf-8-sig` — PS 5.1 rašo BOM."""
    text = path.read_text(encoding="utf-8-sig", errors="replace").strip()
    if not text:
        return []
    if text[0] in "[{":
        try:
            data = json.loads(text)
            return data if isinstance(data, list) else [data]
        except json.JSONDecodeError:
            if text[0] == "[":
                raise
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _techniques(rec: dict) -> list[str]:
    """`techniques` sąrašas (PS 5.1 kartais apgaubia {"value": [...]}) arba `technique`."""
    techs = rec.get("techniques")
    if isinstance(techs, dict):
        techs = techs.get("value", [])
    if isinstance(techs, str):
        techs = [techs]
    if not techs:
        techs = [rec.get("technique", "")]
    return [t for t in techs if t]


def _interval(rec: dict) -> dict:
    techs = _techniques(rec)
    primary = techs[0] if techs else ""
    return {
        "technique": primary,
        "techniques": techs,
        "name": rec.get("name") or primary,
        "start": _iso(rec["start"]),
        "end": _iso(rec["end"]),
        "host": rec.get("host", ""),
        **{key: rec[key] for key in PASSTHROUGH if key in rec},
    }


def _norm_host(host: str | None) -> str:
    """Mažosios raidės, be DNS domeno; IP (Kali host = taikinio IP) ar tuščias -> "" (nežinomas)."""
    name = (host or "").strip().lower()
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        return name.split(".")[0]


def _attach_defender(intervals: list[dict], detections: list[dict]) -> tuple[list[dict], int]:
    """
    Kiekvienam intervalui — Defender aptikimų skaičius ir grėsmių pavadinimai. Aptikimas
    priskiriamas jau prasidėjusiam suderinamo host'o intervalui: pirmenybė tam pačiam
    (žinomam) host'ui, tada vėliausiai prasidėjusiam — lygiagretus Kali intervalas
    Windows testo aptikimo nepasiima.
    """
    starts = [_parse(iv["start"]) for iv in intervals]
    hosts = [_norm_host(iv.get("host")) for iv in intervals]
    threats: list[list[str]] = [[] for _ in intervals]
    unattributed = 0
    grace = datetime.timedelta(seconds=DEFENDER_GRACE_SECONDS)
    for det in detections:
        when, det_host = _parse(det["detection_time"]), _norm_host(det.get("host"))
        candidates = [i for i, start in enumerate(starts)
                      if start <= when and (not det_host or not hosts[i] or det_host == hosts[i])]
        idx = max(candidates, key=lambda i: (bool(det_host) and det_host == hosts[i], starts[i]),
                  default=None)
        if idx is not None and when <= _parse(intervals[idx]["end"]) + grace:
            threats[idx].append(str(det.get("threat") or det.get("threat_id") or "?"))
        else:
            unattributed += 1
    annotated = [{**iv, "defender_detections": len(names), "defender_threats": sorted(names)}
                 for iv, names in zip(intervals, threats)]
    return annotated, unattributed


def merge(files: list[Path]) -> dict:
    intervals: list[dict] = []
    detections: list[dict] = []
    for path in files:
        for rec in _records(path):
            if "detection_time" in rec:
                detections.append(rec)
            elif "start" in rec and "end" in rec:
                intervals.append(_interval(rec))
    intervals.sort(key=lambda r: r["start"])
    intervals, unattributed = _attach_defender(intervals, detections)
    return {
        "intervals": intervals,
        "techniques": sorted({t for r in intervals for t in r["techniques"]}),
        "start": intervals[0]["start"] if intervals else None,
        "end": max((r["end"] for r in intervals), default=None),
        "defender_unattributed": unattributed,
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        return 1
    out, files = Path(args[0]), [Path(p) for p in args[1:]]
    missing = [str(p) for p in files if not p.is_file()]
    if missing:
        sys.exit(f"Nerasti failai: {', '.join(missing)}")
    result = merge(files)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False))
    prevented = sum(r["defender_detections"] > 0 for r in result["intervals"])
    not_met = sum(r.get("prereqs") == "not_met" for r in result["intervals"])
    print(f"{len(result['intervals'])} intervalai, {len(result['techniques'])} technikos "
          f"({result['start']} .. {result['end']}) -> {out}")
    print(f"Defender: {prevented} testai su aptikimu, {result['defender_unattributed']} nepriskirti; "
          f"prerekvizitai neįvykdyti: {not_met}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
