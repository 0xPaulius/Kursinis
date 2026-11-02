"""
Gerybinio lango (FPR) generatorius: lab/windows/benign.ps1 neturi sukelti taisyklių savo
paties tekstu. Script Block Logging (4104) įrašo visą scenarijų kartu su komentarais,
tad žodis komentare (pvz. „IEX") virstų klaidingai teigiamu alertu kiekvieno paleidimo metu.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from xml.sax.saxutils import escape

from windows_rules import WindowsRuleDetector

BENIGN_PS1 = Path(__file__).resolve().parents[2] / "lab" / "windows" / "benign.ps1"
T0 = datetime.datetime(2026, 11, 3, 8, 0, tzinfo=datetime.timezone.utc)


class FakeLoki:
    def __init__(self, lines: list[str]):
        self._lines = [{"timestamp": "0", "line": ln, "labels": {"job": "windows"}} for ln in lines]

    def query_range(self, query, start=None, end=None, limit=5000):
        return self._lines[:limit]


def _scriptblock_4104(text: str) -> str:
    # Alloy windowsevent pateikia EventData kaip XML, tad scenarijaus tekstas ekranuotas.
    return json.dumps({"event_id": 4104, "channel": "Microsoft-Windows-PowerShell/Operational",
                       "computer": "WIN10-LAB",
                       "event_data": f'<Data Name="ScriptBlockText">{escape(text)}</Data>'})


def test_benign_script_text_does_not_trigger_windows_rules():
    text = BENIGN_PS1.read_text(encoding="utf-8")
    assert WindowsRuleDetector(FakeLoki([_scriptblock_4104(text)])).check(now=T0) == []


def test_scriptblock_fixture_reaches_the_powershell_rule():
    # Kontrolė: tas pats įvykio formatas su įtartinu tekstu alertą sukelia.
    alerts = WindowsRuleDetector(FakeLoki([_scriptblock_4104("IEX (New-Object Net.WebClient)")]))
    assert [a.alert_type for a in alerts.check(now=T0)] == ["win_suspicious_powershell"]
