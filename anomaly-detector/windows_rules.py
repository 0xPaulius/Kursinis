"""
Windows endpoint telemetrijos taisyklės (job="windows"): Security, Sysmon ir
PowerShell įvykiai, susieti su MITRE ATT&CK.

Įvykiai ateina kaip Alloy `loki.source.windowsevent` JSON eilutės (žr.
tests/fixtures/windows/windows_golden.json). `event_data` / `user_data` yra
`<EventData>` / `<UserData>` InnerXML — iš jo išgaunami pavadinti laukai.

Taisyklės skaito tik `event_id` ir laukus (ne lokalizuotą `message`), todėl veikia
nepriklausomai nuo Windows kalbos.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

import attack_catalog
from common import SAMPLE_LINE_LIMIT, Alert, LokiClient, Selectors, utcnow

# <Data Name="K">V</Data> (EventData) ir <K>V</K> (UserData, pvz. 1102).
# Alloy v1.20.1 atributus pateikia su viengubomis kabutėmis (<Data Name='K'>),
# EVTX/XML — su dvigubomis; priimame abi formas, kad realūs endpoint įrašai pasiektų taisykles.
_DATA_RE = re.compile(r"""<Data Name=["']([^"']+)["']>(.*?)</Data>""", re.DOTALL)
_USERDATA_RE = re.compile(r"<(\w+)>([^<]*)</\1>")

_PRIVATE_IP = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1|fe80:|f[cd])")
_DISCOVERY_PROCS = {"whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe",
                    "nltest.exe", "quser.exe", "tasklist.exe", "hostname.exe", "arp.exe",
                    "route.exe", "netstat.exe", "wmic.exe"}
_LOLBINS = {"rundll32.exe", "regsvr32.exe", "mshta.exe", "powershell.exe", "pwsh.exe",
            "certutil.exe", "bitsadmin.exe", "cscript.exe", "wscript.exe", "msiexec.exe"}
# PowerShell parsiuntimo požymiai atskirti nuo kitų įtartinų: parsiuntimas siejamas ir su T1105
# (MITRE T1105 aprašas mini Net.WebClient ir Invoke-WebRequest; iwr — pastarojo sinonimas).
_PS_DOWNLOAD = re.compile(
    r"(?i)(DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|(?<![\w$-])iwr(?![\w-])"
    r"|Start-BitsTransfer)")
# „hidden" tik kaip atskiras žodis (-WindowStyle Hidden, ::Hidden, 'Hidden'): vardo dalis, pvz.,
# Windows NetAdapter modulio parametras IncludeHidden, kėlė klaidingus įspėjimus paleidus
# Test-NetConnection ar Get-NetAdapter.
_SUSPICIOUS_PS = re.compile(
    r"(?i)(IEX|Invoke-Expression|FromBase64String|-enc\b|-encodedcommand|"
    r"Reflection\.Assembly|-nop\b|-w\s+hidden|\bhidden\b)")
_ADMIN_GROUP_SIDS = {"S-1-5-32-544"}  # Administrators (lokalizacijai atsparu)

# Automatinės paleisties registro vietos pagal MITRE ATT&CK T1547.001 aprašą (v2.1): Run* raktai,
# Policies\Explorer\Run, paleisties aplanko kelias (Shell Folders), Windows\Load ir BootExecute.
# Winlogon (Userinit, Shell) priklauso T1547.004 ir čia neįtrauktas.
_CURRENT_VERSION = r"\\Software\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\"
_AUTOSTART_KEY = re.compile(
    r"(?i)" + _CURRENT_VERSION
    + r"(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|Policies\\Explorer\\Run)\\"
    r"|\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\Load$"
    r"|\\System\\CurrentControlSet\\Control\\Session Manager\\BootExecute$")
_STARTUP_FOLDER_VALUE = re.compile(
    r"(?i)" + _CURRENT_VERSION + r"Explorer\\(?:User Shell Folders|Shell Folders)\\(?:Common )?Startup$")
# Tų pačių vietų grubus LogQL eilutės filtras (JSON eilutėje kelio skyriklis yra \\\\, todėl .{1,4}):
# registro įvykių gali būti labai daug, tad taisyklė gauna atskirą, iš anksto susiaurintą užklausą.
_AUTOSTART_LINE_FILTER = (r"(?i)CurrentVersion.{1,4}Run|Policies.{1,4}Explorer.{1,4}Run|Shell Folders"
                          r"|CurrentVersion.{1,4}Windows.{1,4}Load|Session Manager.{1,4}BootExecute")
# Numatytosios paleisties aplanko vietos (Sysmon aplinkos kintamųjų % ženklus dvigubina); kitas kelias,
# net ir su ta pačia pabaiga, yra peradresavimas.
_STARTUP_TAIL = r"\\microsoft\\windows\\start menu\\programs\\startup\\?$"
_DEFAULT_STARTUP_FOLDER = re.compile(   # % tiksliai po vieną arba po du: %X%%\... jau būtų kitas aplankas
    r"(?i)^(?:(?:%userprofile%|%%userprofile%%)\\appdata\\roaming|%appdata%|%%appdata%%"
    r"|%programdata%|%%programdata%%|c:\\programdata)" + _STARTUP_TAIL)
# Išskleistas kelias numatytasis tik rašančio naudotojo aplanke (vardas iš įvykio User lauko): kitas
# C:\Users\... vietas (Public, „..", All Users) gali susikurti bet kuris naudotojas.
_PROFILE_STARTUP_FOLDER = re.compile(r"(?i)^c:\\users\\([^\\]+)\\appdata\\roaming" + _STARTUP_TAIL)
# Išimtys — tik rašančios programos vietose, kur failą padėti gali tik administratorius: tikslūs
# keliai iš Sigma taisyklės „CurrentVersion Autorun Keys Modification" pagrindinių filtrų (Edge ir
# Defender įrašai matyti ir laboratorijos duomenyse). Naudotojo aplanke esančioms programoms (Teams,
# OneDrive, Spotify…) išimčių nėra: tokį kelią ir failo vardą gali susikurti bet kuri naudotojo
# teisėmis veikianti programa, tad nei rašytojo kelias, nei „savo failo" įrašas nieko neįrodo.
# Reikšmė „(Empty)" irgi praneša: Sysmon tuščios reikšmės neatskiria nuo tokio teksto.
_ADMIN_PATH_AUTOSTART_WRITER = re.compile(
    r"(?i)^c:\\(?:windows\\system32\\(?:devicecensus|winsat)\.exe"
    r"|programdata\\microsoft\\windows defender\\platform\\[^\\]+\\msmpeng\.exe"
    r"|program files(?: \(x86\))?\\(?:windows defender\\msmpeng\.exe"
    r"|microsoft\\edge\\application\\msedge\.exe|microsoft\\edgeupdate\\install\\.+"
    r"|microsoft\\edgewebview\\.+|microsoft onedrive\\(?:standaloneupdater|update)\\onedrivesetup\.exe"
    r"|microsoft office\\root\\integration\\(?:addons\\onedrivesetup|integrator)\.exe"
    r"|keepass password safe 2\\shinstutil\.exe|everything\\everything\.exe))$")
_USERINIT = "c:\\windows\\system32\\userinit.exe"   # prisijungiant įrašo tik ctfmon.exe /n

# Failus parsiųsti galinčios Windows programos: LOLBAS katalogo (lolbas-project.github.io, 98a39d5,
# 2026-11-17) „Download" funkcijos OS programos pagal katalogo komandos formą ({REMOTEURL} arba
# {PATH_SMB}), finger ir curl (MITRE T1105). Neįtrauktos programos, kurioms tinklo adresas yra
# įprastas darbas (naršyklė, Office, winget, cmd, findstr, rundll32).
_URL_DOWNLOAD_TOOLS = ("bitsadmin.exe", "certoc.exe", "certreq.exe", "certutil.exe",
                       "configsecuritypolicy.exe", "desktopimgdownldr.exe", "hh.exe", "ieexec.exe",
                       "imewdbld.exe", "installutil.exe", "mpcmdrun.exe", "mshta.exe", "ngen.exe",
                       "presentationhost.exe", "xwizard.exe")
_UNC_DOWNLOAD_TOOLS = ("diantz.exe", "esentutl.exe", "expand.exe", "extrac32.exe", "makecab.exe",
                       "printbrm.exe", "replace.exe")
_REMOTE_URL = re.compile(r"(?i)\b(?:https?|ftp)://")
# \\serveris\... (ir \\?\UNC\serveris\..., WebDAV \\serveris@SSL\...), taip pat iškart po jungiklio
# (-f:\\srv\..., /s\\srv\...), arba //serveris/... žodžio pradžioje. Dvigubas skyriklis vietiniame
# kelyje (C:\\a, C:/a//b) ir URL nėra UNC.
_UNC_PATH = re.compile(
    r"""(?i)(?:^|[\s"'=,]|[-/][a-z]{1,10}:?)\\\\(?:\?\\UNC\\)?[a-z0-9][\w.$@-]*\\"""
    r"""|(?:^|[\s"'=,])//[a-z0-9][\w.$@-]*/""")
# curl trumposios vėliavėlės su reikšme (curl 8 `--help all`, be -o): likusi žodžio dalis arba kitas
# žodis yra jų reikšmė, todėl -XPOST ar -HContent-Type nėra -o.
_CURL_VALUE_FLAGS = frozenset("ACDEFHKPQTUXYbcdehmrtuwxyz")
# Windows curl „/dev/null" nepažįsta (tai būtų failas \dev\null), todėl jo čia nėra.
_NULL_OUTPUTS = frozenset({"nul", "nul:", "\\\\.\\nul", "-"})
_ESCAPED_QUOTE = re.compile(r'(?<!\\)((?:\\\\)*)\\"')   # \" yra tikra kabutė, ne žodžio riba
_COMMAND_WORD = re.compile(r'(?:[^\s"]|"[^"]*")+')   # komandos eilutės žodis; tarpai kabutėse jo neskaido


def _word_after(words: list[str], position: int) -> tuple[str, int]:
    return (words[position], position + 1) if position < len(words) else ("", position)


def _curl_saves_file(command_line: str) -> bool:
    """curl išsaugo failą: -o/--output ne į NUL ar išvestį (būklės patikros) arba -O/--remote-name."""
    unescaped = _ESCAPED_QUOTE.sub(lambda m: m.group(1) + "\x00", command_line)
    words = [word.replace('"', "") for word in _COMMAND_WORD.findall(unescaped)]
    position = 0
    while position < len(words):
        word = words[position]
        position += 1
        output = ""   # -o/--output reikšmė, jei šis žodis ją nurodo
        if word in ("--remote-name", "--remote-name-all"):
            return True
        if word.startswith("--output="):
            output = word[len("--output="):]
        elif word == "--output":
            output, position = _word_after(words, position)
        elif word.startswith("-") and not word.startswith("--"):
            for rest_at, flag in enumerate(word[1:], start=2):
                if flag == "O":
                    return True
                if flag == "o" or flag in _CURL_VALUE_FLAGS:
                    value = word[rest_at:]
                    if not value:
                        value, position = _word_after(words, position)
                    if flag == "o":
                        output = value
                    break
        if output and output.lower() not in _NULL_OUTPUTS:
            return True
    return False


# Programa -> komandos eilutės patikra, ar failas imamas iš tinklo.
_DOWNLOAD_EVIDENCE: dict[str, Callable[[str], object]] = {
    **{tool: _REMOTE_URL.search for tool in _URL_DOWNLOAD_TOOLS},
    **{tool: _UNC_PATH.search for tool in _UNC_DOWNLOAD_TOOLS},
    "curl.exe": _curl_saves_file,
    "finger.exe": re.compile(r"@").search,
}


@dataclass
class WinEvent:
    event_id: int
    channel: str
    computer: str
    data: dict[str, str]
    message: str = ""
    level_text: str = ""
    raw: str = ""

    def image_name(self, key: str = "Image") -> str:
        return self.data.get(key, "").rsplit("\\", 1)[-1].lower()


def parse_event(line: str) -> Optional[WinEvent]:
    """Alloy windowsevent JSON eilutė -> WinEvent (arba None, jei ne JSON / be event_id)."""
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if "event_id" not in obj:
        return None
    data: dict[str, str] = {}
    for key, value in _DATA_RE.findall(obj.get("event_data", "") or ""):
        data[key] = value.strip()
    for key, value in _USERDATA_RE.findall(obj.get("user_data", "") or ""):
        data.setdefault(key, value.strip())
    return WinEvent(
        event_id=int(obj["event_id"]),
        channel=obj.get("channel", ""),
        computer=obj.get("computer", "") or obj.get("host", ""),
        data=data,
        message=obj.get("message", ""),
        level_text=obj.get("levelText", ""),
        raw=line,
    )


# ---------------------------------------------------------------------------
# Taisyklės
# ---------------------------------------------------------------------------

@dataclass
class PerEventRule:
    """Taisyklė, vertinanti vieną įvykį. `match` grąžina (raktas, aprašas) arba None."""
    event_ids: set[int]
    alert_type: str
    severity: str
    match: Callable[[WinEvent], Optional[tuple[str, str]]]
    key_as: str = "detail"   # kur dėti `raktą`: "ip" (source_ip), "host" (source_host) ar "detail"
    line_filter: str = ""    # LogQL |~ šablonas: taisyklės įvykiai imami atskira užklausa


def _rule_account_created(ev: WinEvent):
    user = ev.data.get("TargetUserName", "?")
    return (user, f"Sukurta nauja Windows paskyra '{user}' (sukūrė {ev.data.get('SubjectUserName','?')})")


def _rule_account_lockout(ev: WinEvent):
    user = ev.data.get("TargetUserName", "?")
    return (user, f"Windows paskyra '{user}' užrakinta (galimas slaptažodžių spėjimas)")


def _rule_admin_group_add(ev: WinEvent):
    if ev.data.get("TargetSid") not in _ADMIN_GROUP_SIDS:
        return None  # ne administratorių grupė
    member = ev.data.get("MemberSid", ev.data.get("MemberName", "?"))
    return (member, f"Narys {member} įtrauktas į administratorių grupę "
                    f"({ev.data.get('TargetUserName','Administrators')})")


def _rule_audit_cleared(ev: WinEvent):
    who = ev.data.get("SubjectUserName", "?")
    return (who, f"Išvalytas Windows saugumo audito žurnalas (vartotojas {who}) — galimas pėdsakų slėpimas")


def _rule_powershell_download(ev: WinEvent):
    script = ev.data.get("ScriptBlockText", "")
    if not _PS_DOWNLOAD.search(script):
        return None
    snippet = script[:160]
    # 4104 įrašo scenarijaus tekstą, ne tinklo veiklą, todėl teigiama tik tai, kas matyta.
    return (snippet, f"PowerShell scenarijuje yra atsisiuntimo iš tinklo komanda: {snippet}")


def _rule_suspicious_powershell(ev: WinEvent):
    script = ev.data.get("ScriptBlockText", "")
    if _PS_DOWNLOAD.search(script) or not _SUSPICIOUS_PS.search(script):
        return None  # parsiuntimą praneša win_powershell_download: vienas blokas — vienas alertas
    snippet = script[:160]
    return (snippet, f"Įtartinas PowerShell scenarijus: {snippet}")


def _rule_account_renamed(ev: WinEvent):
    old = ev.data.get("OldTargetUserName", "?")
    new = ev.data.get("NewTargetUserName", "?")
    return (f"{old}>{new}", f"Windows paskyra '{old}' pervadinta į '{new}' "
                            f"(pervadino {ev.data.get('SubjectUserName', '?')})")


def _is_default_startup_folder(details: str, user: str) -> bool:
    if _DEFAULT_STARTUP_FOLDER.match(details):
        return True
    profile = _PROFILE_STARTUP_FOLDER.match(details)
    account = user.rsplit("\\", 1)[-1].lower()
    return bool(profile) and bool(account) and profile.group(1).lower() == account


def _is_trusted_autostart_write(image: str, details: str) -> bool:
    if _ADMIN_PATH_AUTOSTART_WRITER.match(image):
        return True
    return image.lower() == _USERINIT and details.lower() == "ctfmon.exe /n"


def _key_text(text: str, limit: int) -> str:
    """Rakto dalis: ilgas tekstas trumpinamas, bet su santrauka, kad skirtingi įvykiai liktų skirtingi."""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}#{hashlib.sha1(text.encode('utf-8', 'replace')).hexdigest()[:8]}"


def _rule_autostart_registry(ev: WinEvent):
    target = ev.data.get("TargetObject", "")
    details = ev.data.get("Details", "")
    if _STARTUP_FOLDER_VALUE.search(target):
        if _is_default_startup_folder(details, ev.data.get("User", "")):
            return None  # numatytoji vieta; failus joje stebi win_startup_persistence
    elif not _AUTOSTART_KEY.search(target):
        return None
    if _is_trusted_autostart_write(ev.data.get("Image", ""), details):
        return None
    # Raktas su įrašytu turiniu: kitas turinys tame pačiame įraše yra atskiras įvykis.
    return (f"{target}={_key_text(details, 80)}",
            f"Pakeistas automatinės paleisties registro įrašas {target}: {details[:160]} "
            f"(procesas {ev.image_name()}) — užsitvirtinimas")


def _rule_download_tool(ev: WinEvent):
    image = ev.image_name()
    command_line = ev.data.get("CommandLine", "")
    # OriginalFileName (iš failo antraštės) išduoda pervadintą programą, pvz. curl.exe kitu vardu.
    for tool in (image, ev.data.get("OriginalFileName", "").lower()):
        evidence = _DOWNLOAD_EVIDENCE.get(tool)
        if evidence is not None and evidence(command_line):
            name = tool if tool == image else f"{tool} (pervadinta į {image})"
            snippet = command_line[:160]
            return (snippet, f"Programa {name} siunčiasi failą iš tinklo: {snippet}")
    return None


def _rule_startup_persistence(ev: WinEvent):
    target = ev.data.get("TargetFilename", "")
    if "\\Start Menu\\Programs\\Startup\\" not in target and "\\Startup\\" not in target:
        return None
    return (target, f"Failas įrašytas į paleisties (Startup) aplanką: {target} "
                    f"(procesas {ev.image_name()}) — užsitvirtinimas")


def _rule_lolbin_network(ev: WinEvent):
    if ev.image_name() not in _LOLBINS:
        return None
    dest = ev.data.get("DestinationIp", "")
    if not dest or _PRIVATE_IP.match(dest):
        return None  # vidinis / tuščias adresas — ne eksfiltracija
    return (dest, f"LOLBin {ev.image_name()} jungiasi į išorinį {dest}:"
                  f"{ev.data.get('DestinationPort','?')} — galimas įrankio parsiuntimas")


_PER_EVENT_RULES = [
    PerEventRule({4720}, "win_account_created", "medium", _rule_account_created),
    PerEventRule({4740}, "win_account_lockout", "medium", _rule_account_lockout),
    PerEventRule({4732}, "win_admin_group_add", "high", _rule_admin_group_add),
    PerEventRule({1102}, "win_audit_log_cleared", "high", _rule_audit_cleared),
    PerEventRule({4781}, "win_account_renamed", "medium", _rule_account_renamed),
    PerEventRule({4104}, "win_powershell_download", "high", _rule_powershell_download),
    PerEventRule({4104}, "win_suspicious_powershell", "high", _rule_suspicious_powershell),
    PerEventRule({11}, "win_startup_persistence", "high", _rule_startup_persistence),
    PerEventRule({13}, "win_autostart_registry", "medium", _rule_autostart_registry,
                 line_filter=_AUTOSTART_LINE_FILTER),
    PerEventRule({3}, "win_lolbin_network", "medium", _rule_lolbin_network, key_as="ip"),
    PerEventRule({1}, "win_download_tool", "medium", _rule_download_tool),
]

# Užklausa grąžina tik taisyklių event ID (1 ir 4625 — agregacijos taisyklės): tankus Sysmon
# srautas kitaip viršija query_range 5000 eilučių ribą ir dalis įvykių taisyklių nepasiekia.
# Taisyklės su eilutės filtru (tankūs registro įvykiai) klausiamos atskirai, kad neužimtų šios ribos.
RULE_EVENT_IDS = sorted({eid for rule in _PER_EVENT_RULES if not rule.line_filter
                         for eid in rule.event_ids} | {1, 4625})


def _event_query(selector: str, event_ids: Iterable[int], line_filter: str = "") -> str:
    # Eilutės filtras eina po event_id sąlygos: taip Loki reguliariąją išraišką taiko tik taisyklės
    # įvykiams, ne kiekvienai lango eilutei (išmatuota OTRF duomenyse: vid. 41 ms vietoje 1,07 s).
    ids = "|".join(map(str, sorted(event_ids)))
    postfilter = f" |~ `{line_filter}`" if line_filter else ""
    return f'{selector} | json event_id="event_id" | event_id=~"{ids}"{postfilter}'

# Agregacijos slenksčiai
FAILED_LOGON_THRESHOLD = 5     # 4625 iš to paties IP
SPRAY_DISTINCT_USERS = 5       # 4625: skirtingi vartotojai iš to paties IP
DISCOVERY_BURST_THRESHOLD = 4  # Sysmon 1 discovery procesai per host


class WindowsRuleDetector:
    """Taisyklėmis pagrįstas aptikimas Windows endpoint telemetrijai (job="windows")."""

    def __init__(self, loki: LokiClient, selectors: Optional[Selectors] = None):
        self.loki = loki
        self.sel = selectors or Selectors()

    def _alert(self, now, alert_type, severity, description, host="", ip="", details=None, sample=""):
        return Alert(
            timestamp=now.isoformat(),
            severity=severity,
            detection_method="rule",
            alert_type=alert_type,
            description=description,
            source_host=host,
            source_ip=ip,
            details=details or {},
            sample_lines=[sample] if sample else [],
            attack_techniques=attack_catalog.techniques_for(alert_type),
        )

    def check(self, window_minutes: int = 5, now: Optional[datetime.datetime] = None) -> list[Alert]:
        now = now or utcnow()
        start = now - datetime.timedelta(minutes=window_minutes)
        lines = self.loki.query_range(_event_query(self.sel.windows, RULE_EVENT_IDS), start=start, end=now)
        for rule in _PER_EVENT_RULES:
            if rule.line_filter:
                lines = lines + self.loki.query_range(
                    _event_query(self.sel.windows, rule.event_ids, rule.line_filter), start=start, end=now)
        events = [ev for ev in (parse_event(e["line"]) for e in lines) if ev]
        if not events:
            return []

        alerts: list[Alert] = []
        alerts += self._failed_logons(events, now, window_minutes)
        alerts += self._discovery_burst(events, now, window_minutes)

        for ev in events:
            for rule in _PER_EVENT_RULES:
                if ev.event_id not in rule.event_ids:
                    continue
                result = rule.match(ev)
                if result:
                    key, description = result
                    alerts.append(self._alert(
                        now, rule.alert_type, rule.severity, description,
                        host=key if rule.key_as == "host" else ev.computer,
                        ip=key if rule.key_as == "ip" else "",
                        details={"event_id": ev.event_id, "key": key},
                        sample=ev.raw))
        return alerts

    def _failed_logons(self, events, now, window_minutes) -> list[Alert]:
        by_ip_count: Counter = Counter()
        by_ip_users: dict[str, set[str]] = defaultdict(set)
        sample: dict[str, str] = {}
        for ev in events:
            if ev.event_id != 4625:
                continue
            ip = ev.data.get("IpAddress", "").strip() or "unknown"
            by_ip_count[ip] += 1
            by_ip_users[ip].add(ev.data.get("TargetUserName", "?"))
            sample.setdefault(ip, ev.raw)

        alerts = []
        for ip, count in by_ip_count.items():
            users = by_ip_users[ip]
            if len(users) >= SPRAY_DISTINCT_USERS:
                alerts.append(self._alert(
                    now, "win_password_spray", "high",
                    f"Windows slaptažodžių purškimas: {len(users)} skirtingų vartotojų iš {ip} "
                    f"({count} nesėkmingų prisijungimų per {window_minutes} min)",
                    ip=ip, details={"distinct_users": len(users), "attempts": count},
                    sample=sample[ip]))
            elif count >= FAILED_LOGON_THRESHOLD:
                alerts.append(self._alert(
                    now, "win_failed_logon_bruteforce",
                    "high" if count >= FAILED_LOGON_THRESHOLD * 3 else "medium",
                    f"Windows prisijungimo ataka: {count} nesėkmingų bandymų iš {ip} "
                    f"per {window_minutes} min",
                    ip=ip, details={"attempts": count, "users": sorted(users)[:SAMPLE_LINE_LIMIT]},
                    sample=sample[ip]))
        return alerts

    def _discovery_burst(self, events, now, window_minutes) -> list[Alert]:
        by_host: dict[str, list[str]] = defaultdict(list)
        sample: dict[str, str] = {}
        for ev in events:
            if ev.event_id == 1 and ev.image_name() in _DISCOVERY_PROCS:
                by_host[ev.computer].append(ev.image_name())
                sample.setdefault(ev.computer, ev.raw)

        alerts = []
        for host, procs in by_host.items():
            if len(procs) >= DISCOVERY_BURST_THRESHOLD:
                alerts.append(self._alert(
                    now, "win_discovery_burst", "medium",
                    f"Žvalgybos komandų serija host'e {host}: {len(procs)} procesų "
                    f"({', '.join(sorted(set(procs)))}) per {window_minutes} min",
                    host=host, details={"process_count": len(procs),
                                        "processes": sorted(set(procs))},
                    sample=sample[host]))
        return alerts
