"""
Žurnalų srauto API maršrutai.
"""
from __future__ import annotations

import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.dependencies import get_loki, require_auth
from app.log_selectors import logs_selector, valid_host
from app.models.schemas import (
    LogLine,
    LogLines,
    TrafficCurrent,
    TrafficHistory,
    TrafficPoint,
)
from app.services.loki_client import AsyncLokiClient

router = APIRouter(prefix="/api/traffic", tags=["traffic"], dependencies=[Depends(require_auth)])


def _ns_to_iso(ts_ns: str | int) -> str:
    """Loki įrašo laiką (nanosekundėmis) verčia į ISO formatą."""
    try:
        sec = int(ts_ns) / 1e9
        return datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc).isoformat()
    except (ValueError, TypeError, OSError):
        return ""


def _step_minutes(hours: int) -> int:
    """Parenka vienodo ilgio intervalus, tiksliai apimančius pasirinktą laikotarpį."""
    if hours <= 1:
        return 2
    if hours <= 6:
        return 10
    if hours <= 12:
        return 30
    if hours > 48 and hours % 6 == 0:
        return 360
    if hours > 24 and hours % 2 == 0:
        return 120
    return 60


@router.get("/current", response_model=TrafficCurrent)
async def get_traffic_current(
    loki: Annotated[AsyncLokiClient, Depends(get_loki)],
) -> TrafficCurrent:
    """Dabartinis žurnalų srautas per paskutines 5 minutes."""
    # Kiekius skaičiuoja Loki (metric query) — eilučių atsisiuntimas apribotas 5000.
    series = await loki.query_instant(
        f'sum by (job, severity) (count_over_time({logs_selector()}[5m]))')

    by_severity: dict[str, int] = {}
    by_job: dict[str, int] = {}

    for item in series:
        labels = item.get("metric", {})
        try:
            count = int(float(item["value"][1]))
        except (KeyError, IndexError, ValueError, TypeError):
            continue
        sev = labels.get("severity", "unknown")
        job = labels.get("job", "unknown")
        by_severity[sev] = by_severity.get(sev, 0) + count
        by_job[job] = by_job.get(job, 0) + count

    total = sum(by_job.values())
    lpm = round(total / 5.0, 1)

    return TrafficCurrent(
        total=total,
        logs_per_minute=lpm,
        by_severity=by_severity,
        by_job=by_job,
    )


@router.get("/history", response_model=TrafficHistory)
async def get_traffic_history(
    loki: Annotated[AsyncLokiClient, Depends(get_loki)],
    hours: Annotated[int, Query(ge=1, le=168)] = 24,
    host: Annotated[str | None, Query(max_length=255)] = None,
) -> TrafficHistory:
    """Įrašų skaičiai per pasirinktą laikotarpį. Taško laikas žymi intervalo pabaigą."""
    end = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    minutes = _step_minutes(hours)
    step = datetime.timedelta(minutes=minutes)
    start = end - datetime.timedelta(hours=hours)
    selector = logs_selector(host if valid_host(host) else None)
    # Loki lygiuoja užklausos ribas pagal žingsnį. Perkeliame jas iki kitos
    # ribos, o „offset“ grąžina matavimo langą į pasirinktą laikotarpį.
    delay = -int(end.timestamp()) % (minutes * 60)
    shift = datetime.timedelta(seconds=delay)
    offset = f" offset {delay}s" if delay else ""
    results = await loki.query_metric(
        f"sum(count_over_time({selector}[{minutes}m]{offset})) or vector(0)",
        start=start + step + shift,
        end=end + shift,
        step=f"{minutes}m",
    )

    points = []
    for stream in results:
        for timestamp, value in stream.get("values", []):
            try:
                at = datetime.datetime.fromtimestamp(float(timestamp), datetime.timezone.utc) - shift
                count = int(float(value))
            except (TypeError, ValueError, OverflowError, OSError):
                continue
            if start < at <= end:
                points.append(TrafficPoint(time=at.isoformat(), count=count))
    points.sort(key=lambda point: point.time)
    return TrafficHistory(step_seconds=minutes * 60, points=points)


@router.get("/logs", response_model=LogLines)
async def get_traffic_logs(
    loki: Annotated[AsyncLokiClient, Depends(get_loki)],
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    host: Annotated[str | None, Query(max_length=255)] = None,
    hours: Annotated[int, Query(ge=1, le=168)] = 24,
) -> LogLines:
    """
    Naujausios žalios žurnalo eilutės (visi aptikti logai). Pateikus `host`
    parametrą — tik nurodyto įrenginio logai. Naudojama „Visi logai" rodiniui.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    start = now - datetime.timedelta(hours=hours)

    selector = logs_selector(host if valid_host(host) else None)

    entries = await loki.query_range(selector, start=start, end=now, limit=limit)

    # query_range grąžina naujausius pirmus (direction=backward).
    lines = [
        LogLine(
            time=_ns_to_iso(e.get("timestamp", "")),
            host=e.get("labels", {}).get("host", ""),
            program=e.get("labels", {}).get("program", ""),
            severity=e.get("labels", {}).get("severity", ""),
            line=e.get("line", ""),
        )
        for e in entries[:limit]
    ]
    return LogLines(lines=lines, total=len(lines))
