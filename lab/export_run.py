#!/usr/bin/env python3
"""
Eksportuoja gyvo lab paleidimo laiko langą iš veikiančio Loki ir paruošia jį
atkartojamam vertinimui per loki-eval (atkartojamas RQ1/RQ2 scoringas be VM).

Žingsniai:
  1. perskaito ground_truth.json (lab/collect_ground_truth.py);
  2. iš gyvo Loki ištraukia visus {job=~"syslog|security|errors|windows|linux_endpoint"}
     įrašus lange [min(start)-pad, max(end)+pad] (žingsniuojant, kad apeitų 5000 ribą);
  3. įrašo datasets/lab/<dataset>/events.jsonl (ts, labels, line) — archyvui;
  4. įkelia juos į loki-eval su dataset="<dataset>" etikete;
  5. parašo eval meta.json (attack_intervals + attack_event_times iš intervalų),
     tad `python -m evaluation run/score --dataset <dataset>` veikia iš karto.

Loki pasiekiamas tik Docker tinkle, todėl skriptas leidžiamas evaluator konteineryje
(numatytieji --live-loki/--eval-loki/--results/--datasets tinka jam):

  docker compose --profile eval run --rm -v "$PWD/lab:/lab:ro" --entrypoint python evaluator \
      /lab/export_run.py --dataset lab-win --ground-truth /results/lab-win/raw-<laikas>/ground_truth.json

Be atakų (FPR) langas neturi intervalų — langą nurodykite tiesiogiai, su zona (be pad):

  ... /lab/export_run.py --dataset lab-benign --start 2026-11-03T08:00:00Z --end 2026-11-04T09:00:00Z

Eksportas nepavyksta (kodas 1) nieko neįrašęs, jei langas baigiasi ateityje, jame nėra įrašų,
loki-eval jau turi tokį dataset pavadinimą (tas pats pavadinimas keliamas tik kartą) arba
eksportuotų įrašų skaičius pagal job nesutampa su paties Loki `count_over_time` (--no-verify
šį patikrinimą išjungia). Kiekvienam job'ui išvedamas įrašų skaičius ir didžiausia pertrauka
(meta.json `coverage`).

Pastaba: lab duomenys neturi eilučių lygmens žymių, tad „tiesa" cikle yra
intervalo persidengimas — attack_event_times gaunami tolygiai imant intervalą.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import sys
import time
from pathlib import Path

import requests

UTC = datetime.timezone.utc
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=UTC)
JOBS = '{job=~"syslog|security|errors|windows|linux_endpoint"}'
DEFAULT_PAD_MINUTES = 30
GAP_WARN_S = 600   # ilgesnė pertrauka viename job'e — tikėtina, agentas ar siuntimas buvo sustojęs


def _parse(ts: str) -> datetime.datetime:
    """Failo laiko žyma -> UTC (be zonos = UTC, kaip collect_ground_truth.py)."""
    dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _to_ns(moment: datetime.datetime) -> int:
    """Laikas -> ns nuo epochos sveikaisiais skaičiais (`timestamp() * 1e9` klysta dešimtimis ns)."""
    return (moment - EPOCH) // datetime.timedelta(microseconds=1) * 1000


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


def _query_slice(session: requests.Session, url: str, lo_ns: int, hi_ns: int,
                 limit: int) -> list[tuple[int, dict, str]]:
    """Vienos laiko atkarpos [lo_ns, hi_ns) įrašai, ne daugiau kaip `limit`."""
    resp = session.get(url, params={
        "query": JOBS, "start": lo_ns, "end": hi_ns,
        "limit": limit, "direction": "forward",
    }, timeout=60)
    resp.raise_for_status()
    return [(int(ts_ns), stream.get("stream", {}), line)
            for stream in resp.json().get("data", {}).get("result", [])
            for ts_ns, line in stream.get("values", [])]


def fetch_window(loki: str, start: datetime.datetime, end: datetime.datetime,
                 step_minutes: int = 5, limit: int = 5000) -> list[tuple[int, dict, str]]:
    """
    Ištraukia visus įrašus [start,end) žingsniuojant po `step_minutes`.

    Atsakymas su `limit` įrašų yra nukirptas, o nukirptas atsakymas nėra pirmieji N įrašų pagal
    laiką tarp visų srautų (2026-11-19 gyvame Loki 3.4 jame trūko 153 Security įrašų, senesnių
    už naujausią atsakymo laiką), todėl nuo jo netęsiama: atkarpa dalijama pusiau, kol telpa.
    Ta pati eilutė tuo pačiu laiku skirtinguose srautuose (job="syslog" ir job="errors") yra
    du įrašai — detektorius skaito abu.
    """
    session = requests.Session()
    url = loki.rstrip("/") + "/loki/api/v1/query_range"
    start_ns, end_ns = _to_ns(start), _to_ns(end)
    step_ns = step_minutes * 60 * 10**9
    # Dėklas: viršuje ankstyviausia atkarpa, tad įrašai renkami laiko tvarka.
    pending = [(lo_ns, min(lo_ns + step_ns, end_ns)) for lo_ns in range(start_ns, end_ns, step_ns)][::-1]
    out: list[tuple[int, dict, str]] = []
    seen: set[tuple[int, tuple, str]] = set()
    while pending:
        lo_ns, hi_ns = pending.pop()
        rows = _query_slice(session, url, lo_ns, hi_ns, limit)
        if len(rows) >= limit:
            if hi_ns - lo_ns <= 1:
                raise RuntimeError(f"daugiau nei limit={limit} įrašų vienu laiko momentu ({lo_ns} ns): "
                                   "padidinkite limit")
            mid_ns = (lo_ns + hi_ns) // 2
            pending.extend([(mid_ns, hi_ns), (lo_ns, mid_ns)])
            continue
        for ts_ns, labels, line in rows:
            key = (ts_ns, tuple(sorted(labels.items())), line)
            if key not in seen:
                seen.add(key)
                out.append((ts_ns, labels, line))
    out.sort(key=lambda r: r[0])
    return out


def dataset_exists(eval_loki: str, dataset: str) -> bool:
    """
    Ar loki-eval jau turi įrašų su dataset="<dataset>" etikete — bet kuriuo laiku: kitas langas
    tuo pačiu pavadinimu patektų į tuos pačius srautus (ankstesnį Loki atmestų kaip per seną,
    vėlesnis sumaišytų du langus viename rinkinyje).
    """
    resp = requests.get(eval_loki.rstrip("/") + "/loki/api/v1/label/dataset/values", params={
        "start": 0, "end": _to_ns(datetime.datetime.now(UTC)) + 1,
    }, timeout=60)
    resp.raise_for_status()
    return dataset in (resp.json().get("data") or [])


def _counted_interval(start: datetime.datetime, end: datetime.datetime) -> tuple[int, int]:
    """(nuo_ns, trukmė_ms): intervalas [nuo_ns, end), kurį suskaičiuoja `count_by_job` — LogQL
    trukmė nurodoma ms, tad kai langas nėra sveikas ms skaičius, pradžia pasislenka < 1 ms."""
    end_ns = _to_ns(end)
    span_ms = (end_ns - _to_ns(start)) // 10**6
    return end_ns - span_ms * 10**6, span_ms


def count_by_job(loki: str, start: datetime.datetime, end: datetime.datetime) -> dict[str, int]:
    """
    Paties Loki suskaičiuoti lango įrašai pagal job (momentinė metrikos užklausa, be eilučių ribos).
    `count_over_time(...[d])` laiku t apima (t - d, t] (patikrinta su Loki 3.4), todėl
    t = pabaiga - 1 ns duoda tą patį [pradžia, pabaiga), kurį eksportuoja `fetch_window`.
    """
    _, span_ms = _counted_interval(start, end)
    if span_ms == 0:                 # langas < 1 ms: `[0ms]` nėra LogQL trukmė, lyginti nėra ko
        return {}
    resp = requests.get(loki.rstrip("/") + "/loki/api/v1/query", params={
        "query": f"sum by (job) (count_over_time({JOBS}[{span_ms}ms]))", "time": _to_ns(end) - 1,
    }, timeout=180)
    resp.raise_for_status()
    return {row["metric"].get("job", "?"): int(float(row["value"][1]))
            for row in resp.json().get("data", {}).get("result", [])}


def count_mismatches(rows: list[tuple[int, dict, str]], counted: dict[str, int],
                     since_ns: int = 0) -> list[str]:
    """Job'ai, kurių eksportuotų įrašų (nuo `since_ns`) skaičius skiriasi nuo Loki suskaičiuoto."""
    fetched = collections.Counter(labels.get("job", "?") for ts_ns, labels, _ in rows if ts_ns >= since_ns)
    return [f"{job}: eksportuota {fetched.get(job, 0)}, Loki skaičiuoja {counted.get(job, 0)}"
            for job in sorted(set(fetched) | set(counted)) if fetched.get(job, 0) != counted.get(job, 0)]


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
    edges = (_to_ns(start), _to_ns(end))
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


def _parse_args(ap: argparse.ArgumentParser, argv: list[str] | None) -> argparse.Namespace:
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
    ap.add_argument("--no-verify", action="store_true",
                    help="nelyginti eksportuotų įrašų skaičiaus su gyvo Loki count_over_time")
    return ap.parse_args(argv)


def _fetch_checked(args: argparse.Namespace, start: datetime.datetime,
                   end: datetime.datetime) -> list[tuple[int, dict, str]] | None:
    """Lango įrašai, jei eksportą galima tęsti; None — priežastis jau išvesta, nieko neįrašyta."""
    if not args.no_push and dataset_exists(args.eval_loki, args.dataset):
        print(f'loki-eval jau turi dataset="{args.dataset}", o senų laiko žymų į esamą srautą jis '
              "nebepriima: eksportuokite kitu --dataset pavadinimu arba su --no-push "
              "(perrašo tik events.jsonl ir meta.json)", file=sys.stderr)
        return None
    rows = fetch_window(args.live_loki, start, end)
    if not rows:
        print(f"Lange {start.isoformat()} – {end.isoformat()} nėra įrašų: patikrinkite laiką, "
              "Loki retenciją ir ar agentai siuntė duomenis", file=sys.stderr)
        return None
    if not args.no_verify:
        since_ns, _ = _counted_interval(start, end)
        mismatches = count_mismatches(rows, count_by_job(args.live_loki, start, end), since_ns)
        if mismatches:
            print("Eksportas nesutampa su paties Loki skaičiumi (dar plaukia įrašai arba atsakymas "
                  "nepilnas) — pakartokite; nieko neįrašyta:\n  " + "\n  ".join(mismatches), file=sys.stderr)
            return None
    return rows


def _write_outputs(args: argparse.Namespace, start: datetime.datetime, end: datetime.datetime,
                   rows: list[tuple[int, dict, str]], intervals: list[dict]) -> None:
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args = _parse_args(ap, argv)
    gt = json.loads(Path(args.ground_truth).read_text()) if args.ground_truth else {}
    intervals = gt.get("intervals", [])
    window = _resolve_window(ap, args, intervals)
    if window is None:
        return 1
    start, end = window
    rows = _fetch_checked(args, start, end)
    if rows is None:
        return 1
    _write_outputs(args, start, end, rows, intervals)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
