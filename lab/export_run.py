#!/usr/bin/env python3
"""
Eksportuoja gyvo lab paleidimo laiko langą iš veikiančio Loki ir paruošia jį
atkartojamam vertinimui per loki-eval (atkartojamas RQ1/RQ2 scoringas be VM).

Žingsniai:
  1. perskaito ground_truth.json (lab/collect_ground_truth.py);
  2. iš gyvo Loki ištraukia visus {job=~"syslog|security|errors|windows|linux_endpoint"}
     įrašus lange [min(start)-pad, max(end)+pad] (žingsniuojant, kad apeitų 5000 ribą);
  3. įrašo datasets/lab/<dataset>/events.jsonl (ts_ns, labels, line) — archyvui;
  4. įkelia juos į loki-eval su dataset="<dataset>" etikete;
  5. parašo eval meta.json (attack_intervals + attack_event_times iš intervalų),
     tad `python -m evaluation run/score --dataset <dataset>` veikia iš karto.

Loki pasiekiamas tik Docker tinkle, todėl skriptas leidžiamas evaluator konteineryje
(numatytieji --live-loki/--eval-loki/--results/--datasets tinka jam):

  docker compose --profile eval run --rm -v "$PWD/lab:/lab:ro" --entrypoint python evaluator \
      /lab/export_run.py --dataset lab-win --ground-truth /results/lab-win/raw-<laikas>/ground_truth.json

Be atakų (FPR) langas neturi intervalų — langą nurodykite tiesiogiai, su zona (be pad):

  ... /lab/export_run.py --dataset lab-benign --start 2026-11-03T08:00:00Z --end 2026-11-04T09:00:00Z

Eksportas nepavyksta (kodas 1), jei langas baigiasi ateityje arba jame nėra įrašų; kiekvienam
job'ui išvedamas įrašų skaičius ir didžiausia pertrauka (meta.json `coverage`).

Pastaba: lab duomenys neturi eilučių lygmens žymių, tad „tiesa" cikle yra
intervalo persidengimas — attack_event_times gaunami tolygiai imant intervalą.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import time
from pathlib import Path

import requests

UTC = datetime.timezone.utc
JOBS = '{job=~"syslog|security|errors|windows|linux_endpoint"}'
DEFAULT_PAD_MINUTES = 30
GAP_WARN_S = 600   # ilgesnė pertrauka viename job'e — tikėtina, agentas ar siuntimas buvo sustojęs


def _parse(ts: str) -> datetime.datetime:
    """Failo laiko žyma -> UTC (be zonos = UTC, kaip collect_ground_truth.py)."""
    dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _window_time(ts: str) -> datetime.datetime:
    """--start/--end: ISO 8601 su zona. Laikas be zonos host'e (Europe/Vilnius) ir evaluator
    konteineryje (UTC) reikštų skirtingus momentus, todėl atmetamas."""
    try:
        dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"ne ISO 8601 laikas: {ts}") from None
    if dt.tzinfo is None:
        raise argparse.ArgumentTypeError(f"nurodykite laiko zoną (Z arba +02:00): {ts}")
    return dt.astimezone(UTC)


def fetch_window(loki: str, start: datetime.datetime, end: datetime.datetime,
                 step_minutes: int = 5, limit: int = 5000) -> list[tuple[int, dict, str]]:
    """
    Ištraukia visus įrašus [start,end] žingsniuojant po `step_minutes`. Jei žingsnis grąžino
    `limit` įrašų (atsakymas nukirptas), tęsiama nuo naujausio gauto laiko — dublikatus
    pašalina `seen`.
    """
    session = requests.Session()
    url = loki.rstrip("/") + "/loki/api/v1/query_range"
    out: list[tuple[int, dict, str]] = []
    seen: set[tuple[int, str]] = set()
    cur_ns = int(start.timestamp() * 1e9)
    end_ns = int(end.timestamp() * 1e9)
    step_ns = step_minutes * 60 * 10**9
    while cur_ns < end_ns:
        upper_ns = min(cur_ns + step_ns, end_ns)
        resp = session.get(url, params={
            "query": JOBS, "start": cur_ns, "end": upper_ns,
            "limit": limit, "direction": "forward",
        }, timeout=60)
        resp.raise_for_status()
        returned, newest = 0, cur_ns
        for stream in resp.json().get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            for ts_ns, line in stream.get("values", []):
                returned += 1
                newest = max(newest, int(ts_ns))
                key = (int(ts_ns), line)
                if key not in seen:
                    seen.add(key)
                    out.append((int(ts_ns), labels, line))
        # Nukirptas atsakymas: tęsti nuo naujausio laiko (jei jis nepasistūmėjo — +1 ns).
        cur_ns = (max(newest, cur_ns + 1) if returned >= limit else upper_ns)
    out.sort(key=lambda r: r[0])
    return out


def push(eval_loki: str, rows: list[tuple[int, dict, str]], dataset: str,
         batch: int = 2000) -> int:
    url = eval_loki.rstrip("/") + "/loki/api/v1/push"
    session = requests.Session()
    by_stream: dict[tuple, list[list[str]]] = {}
    for ts_ns, labels, line in rows:
        key = tuple(sorted({**labels, "dataset": dataset}.items()))
        by_stream.setdefault(key, []).append([str(ts_ns), line])
    sent = 0
    for key, values in by_stream.items():
        labels = dict(key)
        for i in range(0, len(values), batch):
            chunk = values[i:i + batch]
            for attempt in range(5):
                r = session.post(url, json={"streams": [{"stream": labels, "values": chunk}]}, timeout=120)
                if r.status_code in (200, 204):
                    break
                if r.status_code in (429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(2 ** attempt)
                    continue
                raise RuntimeError(f"loki-eval push {r.status_code}: {r.text[:200]}")
            sent += len(chunk)
    return sent


def sample_times(intervals: list[dict], every_seconds: int = 30) -> list[float]:
    """Intervalus paverčia atskiromis „atakos" laiko žymomis (tick tiesai metrics.py)."""
    times: list[float] = []
    for iv in intervals:
        start, end = _parse(iv["start"]).timestamp(), _parse(iv["end"]).timestamp()
        t = start
        while t < end:
            times.append(t)
            t += every_seconds
        times.append(end)
    return sorted(set(times))


CLASSIFICATION_FIELDS = ("prereqs", "defender_detections", "test_guid", "test_number")


def build_attack_intervals(intervals: list[dict]) -> list[dict]:
    """
    ground_truth.json intervalai -> meta.json `attack_intervals`. Scenarijus turi kelias
    technikas (`techniques`); `prereqs` / `defender_detections` naudoja metrics.technique_recall
    neįvertinamiems testams atskirti.
    """
    result = []
    for iv in intervals:
        techs = iv.get("techniques") or ([iv["technique"]] if iv.get("technique") else [])
        result.append({
            "name": iv.get("name") or iv.get("technique", "?"),
            "start": _parse(iv["start"]).isoformat(), "end": _parse(iv["end"]).isoformat(),
            "techniques": list(techs),
            **{key: iv[key] for key in CLASSIFICATION_FIELDS if key in iv},
        })
    return result


def coverage(rows: list[tuple[int, dict, str]], start: datetime.datetime,
             end: datetime.datetime) -> dict[str, dict]:
    """
    Kiekvienam job'ui — įrašų skaičius ir didžiausia pertrauka sekundėmis, įskaitant lango
    kraštus: be atakų lange nutilęs agentas kitaip atrodytų kaip „nėra klaidingų alertų".
    """
    times: dict[str, list[int]] = {}
    for ts_ns, labels, _ in rows:
        times.setdefault(labels.get("job", "?"), []).append(ts_ns)
    edges = (int(start.timestamp() * 10**9), int(end.timestamp() * 10**9))
    result = {}
    for job, values in sorted(times.items()):
        points = [edges[0], *sorted(values), edges[1]]
        gap_ns = max(b - a for a, b in zip(points, points[1:]))
        result[job] = {"events": len(values), "max_gap_s": round(gap_ns / 10**9)}
    return result


def _resolve_window(ap: argparse.ArgumentParser, args: argparse.Namespace,
                    intervals: list[dict]) -> tuple[datetime.datetime, datetime.datetime] | None:
    """Eksporto langas: --start/--end (be pad) arba intervalai ± pad; None — klaida jau išvesta."""
    if (args.start is None) != (args.end is None):
        ap.error("--start ir --end nurodomi kartu")
    if args.start is not None:
        if args.start >= args.end:
            ap.error("--start turi būti anksčiau už --end")
        if args.pad_minutes is not None:
            ap.error("--pad-minutes netaikomas, kai langas nurodytas --start/--end")
        outside = [str(i.get("name") or i.get("technique")) for i in intervals
                   if _parse(i["start"]) < args.start or _parse(i["end"]) > args.end]
        if outside:
            ap.error("intervalai už lango ribų: " + ", ".join(outside))
        start, end = args.start, args.end
    elif intervals:
        pad = datetime.timedelta(minutes=DEFAULT_PAD_MINUTES if args.pad_minutes is None
                                 else args.pad_minutes)
        start = min(_parse(i["start"]) for i in intervals) - pad
        end = max(_parse(i["end"]) for i in intervals) + pad
    else:
        print("Nėra lango: nurodykite --ground-truth su intervalais arba --start/--end", file=sys.stderr)
        return None
    now = datetime.datetime.now(UTC)
    if end > now:
        print(f"Langas baigiasi ateityje ({end.isoformat()}, dabar {now.isoformat(timespec='seconds')}): "
              "palaukite arba sumažinkite --pad-minutes", file=sys.stderr)
        return None
    return start, end


def _build_meta(args: argparse.Namespace, start: datetime.datetime, end: datetime.datetime,
                rows: list[tuple[int, dict, str]], intervals: list[dict], sent: int) -> dict:
    return {
        "dataset": args.dataset,
        "source_name": f"lab live export ({args.ground_truth or 'be atakų langas'})",
        "start": start.isoformat(), "end": end.isoformat(),
        "sources": ["live-loki-export"], "dataset_hash": "live-export",
        "events": len(rows), "attack_events": len(sample_times(intervals)),
        "loki_entries": sent,
        "hosts": sorted({lbl.get("host", "") for _, lbl, _ in rows}),
        "coverage": coverage(rows, start, end),
        "attack_intervals": build_attack_intervals(intervals),
        "attack_event_times": sample_times(intervals),
        "ingested_at": datetime.datetime.now(UTC).isoformat(),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--ground-truth", help="lab/collect_ground_truth.py išvestis (atakų intervalai)")
    ap.add_argument("--start", type=_window_time,
                    help="lango pradžia, ISO 8601 su zona (Z arba +02:00); kartu su --end pakeičia "
                         "langą iš intervalų (be pad), pvz. be atakų (FPR) langui")
    ap.add_argument("--end", type=_window_time, help="lango pabaiga, ISO 8601 su zona")
    ap.add_argument("--live-loki", default=os.getenv("LIVE_LOKI", "http://loki:3100"))
    ap.add_argument("--eval-loki", default=os.getenv("LOKI_URL", "http://loki-eval:3100"))
    ap.add_argument("--results", default=os.getenv("EVAL_RESULTS", "eval-results"))
    ap.add_argument("--datasets", default=os.getenv("EVAL_DATASETS", "datasets"))
    ap.add_argument("--pad-minutes", type=int,
                    help=f"paraštė apie intervalus, min (numatyta {DEFAULT_PAD_MINUTES}; ne su --start/--end)")
    ap.add_argument("--no-push", action="store_true", help="tik eksportuoti JSONL, neįkelti į loki-eval")
    args = ap.parse_args(argv)

    gt = json.loads(Path(args.ground_truth).read_text()) if args.ground_truth else {}
    intervals = gt.get("intervals", [])
    window = _resolve_window(ap, args, intervals)
    if window is None:
        return 1
    start, end = window

    rows = fetch_window(args.live_loki, start, end)
    if not rows:
        print(f"Lange {start.isoformat()} – {end.isoformat()} nėra įrašų: patikrinkite laiką, "
              "Loki retenciją ir ar agentai siuntė duomenis", file=sys.stderr)
        return 1
    ds_dir = Path(args.datasets) / "lab" / args.dataset
    ds_dir.mkdir(parents=True, exist_ok=True)
    with open(ds_dir / "events.jsonl", "w") as fh:
        for ts_ns, labels, line in rows:
            fh.write(json.dumps({"ts": ts_ns, "labels": labels, "line": line}, ensure_ascii=False) + "\n")

    sent = 0 if args.no_push else push(args.eval_loki, rows, args.dataset)
    meta = _build_meta(args, start, end, rows, intervals, sent)
    out_dir = Path(args.results) / args.dataset
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=1))
    print(f"{args.dataset}: {len(rows)} įrašų ({sent} į loki-eval), {len(intervals)} intervalai -> "
          f"{out_dir / 'meta.json'}")
    for job, cov in meta["coverage"].items():
        warn = "  <- ilga pertrauka: patikrinkite agentą" if cov["max_gap_s"] > GAP_WARN_S else ""
        print(f"  {job}: {cov['events']} įrašų, didžiausia pertrauka {cov['max_gap_s'] / 60:.1f} min{warn}")
    print(f"Toliau: docker compose --profile eval run --rm evaluator run --dataset {args.dataset} "
          f"--run-id lab --step 5, po to ... score --dataset {args.dataset} --run-id lab")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
