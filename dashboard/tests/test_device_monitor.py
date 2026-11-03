"""
Įrenginių žemėlapio kiekiai: logs_5m / logs_1h imami instant užklausomis. query_range su
align_queries_with_step nukerta naujausią žingsnį, todėl naujas įrenginys iki 5 min atrodytų
neprisijungęs — o Įrenginių skiltis rodo tik prisijungusius.
"""
from __future__ import annotations

import asyncio

from app.services.device_monitor import DeviceMonitor


class FakeLoki:
    def __init__(self) -> None:
        self.instant: list[str] = []

    async def query_instant(self, query, at=None):
        self.instant.append(query)
        count = "3" if "[5m]" in query else "40"
        return [{"metric": {"host": "new-pc"}, "value": [0, count]}]

    async def query_metric(self, query, start=None, end=None, step="60"):
        assert "[1m]" in query, "5 min ir 1 val. kiekiai turi būti instant užklausos"
        return [{"metric": {"host": "new-pc"}, "values": [[1793650000, "3"]]}]


def test_per_host_counts_come_from_instant_queries():
    loki = FakeLoki()
    monitor = DeviceMonitor(loki, registry=None, alert_reader=None, host_info=None)
    stats = asyncio.run(monitor._per_host_stats())
    assert stats["new-pc"]["logs_5m"] == 3 and stats["new-pc"]["logs_1h"] == 40
    assert len(loki.instant) == 2
    assert stats["new-pc"]["last_seen"].startswith("2026-")


class _QuietMinuteLoki(FakeLoki):
    async def query_metric(self, query, start=None, end=None, step="60"):
        return []   # logai tik dabartinėje (dar nesibaigusioje) minutėje: pilnų 1 min intervalų nėra


def test_online_host_without_a_complete_minute_still_has_last_seen():
    stats = asyncio.run(DeviceMonitor(_QuietMinuteLoki(), registry=None, alert_reader=None,
                                      host_info=None)._per_host_stats())
    assert stats["new-pc"]["logs_5m"] == 3 and stats["new-pc"]["last_seen"]
