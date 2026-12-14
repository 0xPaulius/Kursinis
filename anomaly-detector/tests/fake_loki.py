"""
Loki pakaitalas Windows taisyklių testams. Kaip tikras `query_range`, taiko užklausos eilutės
filtrą (|~ `...`), `event_id` filtrą ir eilučių ribą (naujausios eilutės pirmos — čia sąrašo
pradžia), todėl testai pastebi ir užklausos klaidas, ne vien taisyklių.
"""
from __future__ import annotations

import json
import re


# Loki filtrai rašomi RE2 sintakse: be „lookaround", atgalinių nuorodų, atominių grupių, savininkiškų
# kartotinių ir \Z, kuriuos Python `re` priima.
_NOT_RE2 = re.compile(r"\(\?<?[=!]|\(\?>|\\[1-9]|[*+?}]\+|\\Z")


class FakeLoki:
    def __init__(self, lines: list[str], cap: int = 5000):
        self._lines = lines
        self._cap = cap
        self.queries: list[str] = []

    def query_range(self, query, start=None, end=None, limit=5000):
        self.queries.append(query)
        line_filter = re.search(r"\|~ `([^`]+)`", query)
        if line_filter and _NOT_RE2.search(line_filter.group(1)):
            raise ValueError(f"Loki (RE2) tokio filtro nepriimtų: {line_filter.group(1)}")
        ids = event_ids(query)
        matched = [ln for ln in self._lines
                   if _event_id(ln) in ids and (not line_filter or re.search(line_filter.group(1), ln))]
        return [{"timestamp": "0", "line": ln, "labels": {"job": "windows"}}
                for ln in matched[:min(limit, self._cap)]]


def event_ids(query: str) -> set[str]:
    """Užklausos `event_id=~"a|b"` filtro reikšmės."""
    return set(re.search(r'event_id=~"([^"]+)"', query).group(1).split("|"))


def _event_id(line: str) -> str:
    try:
        return str(json.loads(line).get("event_id", ""))
    except (ValueError, AttributeError):
        return ""
