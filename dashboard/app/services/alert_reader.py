"""
Alertų istorijos skaitymas iš anomaly-detector išvesties failo.
Verčia techninius alert tipus į paprastą lietuvių kalbą.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Any

from app.log_selectors import valid_host
from app.models.schemas import AlertItem

logger = logging.getLogger(__name__)

ANOMALY_DB_PATH = os.getenv("ANOMALY_DB_PATH", "/data/anomaly_history.json")

# Alert tipai, kurių nerodome vartotojui. `ml_anomaly` (ML „neįprastas elgesys")
# išjungtas — kėlė per daug klaidingų teigiamų ir buvo per dažnas, kad būtų naudingas.
_EXCLUDED_ALERT_TYPES = {"ml_anomaly"}

# ---------------------------------------------------------------------------
# Vertimų žodynas: techninis tipas → vartotojui suprantama informacija
# ---------------------------------------------------------------------------

_TRANSLATIONS: dict[str, dict[str, str]] = {
    "ssh_bruteforce": {
        "title": "Bandymas įsilaužti per SSH",
        "explanation": (
            "Aptikta daug nesėkmingų bandymų prisijungti prie serverio. "
            "Tai gali būti bandymas atspėti slaptažodį."
        ),
        "recommendation": (
            "Patikrinkite, ar prisijungimas iš nurodyto IP adreso yra leistinas. "
            "Jei ne — užblokuokite jį ugniasienėje ir pakeiskite slaptažodžius."
        ),
    },
    "invalid_user_scan": {
        "title": "Nežinomi vartotojai bando jungtis",
        "explanation": (
            "Aptikti bandymai prisijungti su neegzistuojančiais vartotojų vardais. "
            "Tai gali reikšti, kad kas nors ieško silpnų vietų jūsų sistemoje."
        ),
        "recommendation": (
            "Patikrinkite, ar nurodytas IP adresas priklauso jūsų organizacijai. "
            "Jei ne — užblokuokite jį ir informuokite IT specialistą."
        ),
    },
    "firewall_spike": {
        "title": "Padidėjęs blokuojamų jungčių kiekis",
        "explanation": (
            "Ugniasienė blokavo neįprastai daug jungčių. "
            "Gali būti tinklo ataka arba konfigūracijos problema."
        ),
        "recommendation": (
            "Informuokite IT specialistą. "
            "Jei sistema dirba lėtai — tai gali būti susiję."
        ),
    },
    "log_volume_spike": {
        "title": "Neįprastai daug sistemos logų",
        "explanation": (
            "Sistema generuoja žymiai daugiau logų nei įprastai. "
            "Tai gali reikšti problemą arba padidėjusią apkrovą."
        ),
        "recommendation": (
            "Patikrinkite, ar sistema veikia normaliai. "
            "Jei lėta ar kyla klaidų — kreipkitės į IT specialistą."
        ),
    },
    "high_error_rate": {
        "title": "Daug sistemos klaidų",
        "explanation": (
            "Klaidų kiekis viršija normalų lygį. "
            "Kai kurios paslaugos gali veikti netinkamai."
        ),
        "recommendation": (
            "Patikrinkite, ar visos programos ir paslaugos veikia. "
            "Esant problemoms — kreipkitės į IT specialistą."
        ),
    },
    # --- Windows galinių įrenginių (endpoint) įspėjimai ---
    "win_failed_logon_bruteforce": {
        "title": "Windows: slaptažodžių spėjimo ataka",
        "explanation": (
            "Iš vieno adreso daug nesėkmingų Windows prisijungimų (įvykis 4625). "
            "Tai gali būti bandymas atspėti slaptažodį."
        ),
        "recommendation": (
            "Pakeiskite atakuotų paskyrų slaptažodžius, jei jie silpni. Jei šaltinio IP adresas "
            "nurodytas ir nepatikimas — užblokuokite jį."
        ),
    },
    "win_password_spray": {
        "title": "Windows: slaptažodžių purškimas",
        "explanation": (
            "Iš vieno adreso bandyta jungtis prie daugelio skirtingų paskyrų. "
            "Būdinga slaptažodžių purškimo (password spraying) atakai."
        ),
        "recommendation": (
            "Nustatykite, kad paskyros būtų užrakinamos po kelių nesėkmingų bandymų. "
            "Jei šaltinio IP adresas nurodytas — užblokuokite jį."
        ),
    },
    "win_account_lockout": {
        "title": "Windows: paskyra užrakinta",
        "explanation": (
            "Windows paskyra užrakinta dėl daugkartinių nesėkmingų bandymų (įvykis 4740)."
        ),
        "recommendation": (
            "Išsiaiškinkite, ar tai teisėtas vartotojas, ar ataka."
        ),
    },
    "win_account_created": {
        "title": "Windows: sukurta nauja paskyra",
        "explanation": (
            "Sukurta nauja vietinė Windows paskyra (įvykis 4720). "
            "Jei to nedarė administratorius — gali būti įsilaužimo pėdsakas."
        ),
        "recommendation": (
            "Patikrinkite, ar paskyrą sukūrė administratorius."
        ),
    },
    "win_admin_group_add": {
        "title": "Windows: narys įtrauktas į administratorius",
        "explanation": (
            "Vartotojas įtrauktas į lokalių administratorių grupę (įvykis 4732). "
            "Tai gali reikšti, kad kažkas bando gauti administratoriaus teises."
        ),
        "recommendation": (
            "Skubiai išsiaiškinkite, ar šį pakeitimą atliko administratorius."
        ),
    },
    "win_audit_log_cleared": {
        "title": "Windows: išvalytas saugumo žurnalas",
        "explanation": (
            "Išvalytas Windows saugumo audito žurnalas (įvykis 1102). "
            "Užpuolikai taip slepia pėdsakus."
        ),
        "recommendation": (
            "Laikykite tai galimu įsilaužimu: atjunkite kompiuterį nuo tinklo "
            "ir kreipkitės į IT specialistą."
        ),
    },
    "win_suspicious_powershell": {
        "title": "Windows: įtartinas PowerShell scenarijus",
        "explanation": (
            "Įvykdytas PowerShell scenarijus su įtartinais požymiais (įvykis 4104), "
            "pvz. užmaskuotas kodas ar paslėptas langas."
        ),
        "recommendation": (
            "Peržiūrėkite scenarijų ir, jei jo neatpažįstate, atjunkite kompiuterį nuo tinklo "
            "bei kreipkitės į IT specialistą."
        ),
    },
    "win_discovery_burst": {
        "title": "Windows: žvalgybos komandų serija",
        "explanation": (
            "Per trumpą laiką paleista daug sistemos žvalgybos komandų "
            "(whoami, net, ipconfig ir pan.) — būdinga po įsilaužimo."
        ),
        "recommendation": (
            "Patikrinkite, kas vykdė komandas šiame įrenginyje."
        ),
    },
    "win_lolbin_network": {
        "title": "Windows: sistemos įrankis jungiasi į internetą",
        "explanation": (
            "Integruotas Windows įrankis (pvz. rundll32, certutil) jungėsi į išorinį adresą. "
            "Taip dažnai parsiunčiamos kenkėjiškos programos."
        ),
        "recommendation": (
            "Patikrinkite, į kokį adresą jungtasi ir kuri programa tai darė."
        ),
    },
    "win_startup_persistence": {
        "title": "Windows: failas įrašytas į paleisties aplanką",
        "explanation": (
            "Į automatinės paleisties (Startup) aplanką įrašytas failas — "
            "taip kenkėjiška programa užsitikrina paleidimą po perkrovimo."
        ),
        "recommendation": (
            "Patikrinkite failą ir pašalinkite jį, jei neatpažįstate."
        ),
    },
    "win_autostart_registry": {
        "title": "Windows: pakeistas automatinės paleisties įrašas registre",
        "explanation": (
            "Registre pakeistas įrašas, pagal kurį programa paleidžiama įjungus kompiuterį ar "
            "prisijungus (pvz. Run, RunOnce). Taip kenkėjiška programa užsitikrina paleidimą "
            "po perkrovimo; tokį įrašą palieka ir kai kurios diegiamos programos."
        ),
        "recommendation": (
            "Patikrinkite, kokia programa įrašyta ir ar ją diegėte. "
            "Jei jos neatpažįstate, pašalinkite įrašą."
        ),
    },
    "win_download_tool": {
        "title": "Windows: sistemos programa siunčiasi failą",
        "explanation": (
            "Windows programa (pvz. bitsadmin, certutil, curl) paleista su tinklo adresu "
            "ir siunčiasi failą. Užpuolikai taip parsisiunčia savo įrankius."
        ),
        "recommendation": (
            "Patikrinkite, kas paleido komandą ir iš kokio adreso siųstas failas."
        ),
    },
    "win_powershell_download": {
        "title": "Windows: PowerShell scenarijus su atsisiuntimo komanda",
        "explanation": (
            "PowerShell scenarijuje yra komanda, kuri siunčiasi failą ar kodą iš tinklo (įvykis 4104). "
            "Užpuolikai taip parsisiunčia savo įrankius; tokių komandų būna ir administravimo scenarijuose."
        ),
        "recommendation": (
            "Peržiūrėkite scenarijų ir adresą. Jei jų neatpažįstate, atjunkite kompiuterį nuo tinklo "
            "ir kreipkitės į IT specialistą."
        ),
    },
    "win_account_renamed": {
        "title": "Windows: paskyra pervadinta",
        "explanation": (
            "Pakeistas Windows paskyros vardas (įvykis 4781). "
            "Užpuolikai taip slepia savo naudojamą paskyrą."
        ),
        "recommendation": (
            "Patikrinkite, ar paskyrą pervadino administratorius."
        ),
    },
    # --- Linux galinių įrenginių (auditd) įspėjimai ---
    "linux_sudo_auth_failure": {
        "title": "Linux: nesėkmingi sudo bandymai",
        "explanation": (
            "Kelis kartus nepavyko gauti administratoriaus teisių (sudo/su). "
            "Gali būti, kad kažkas bando atspėti slaptažodį."
        ),
        "recommendation": (
            "Patikrinkite, ar tai darė pats vartotojas."
        ),
    },
    "linux_account_created": {
        "title": "Linux: sukurta nauja paskyra",
        "explanation": (
            "Serveryje sukurta nauja vietinė paskyra. "
            "Jei to nedarė administratorius — gali būti įsilaužimo pėdsakas."
        ),
        "recommendation": (
            "Patikrinkite, ar paskyrą sukūrė administratorius."
        ),
    },
    "linux_suspicious_execve": {
        "title": "Linux: įtartina komanda",
        "explanation": (
            "Paleista komanda, būdinga nuotoliniam valdymui (pvz. interaktyvus shell "
            "ar nc -e) — dažnas įsilaužėlio žingsnis."
        ),
        "recommendation": (
            "Peržiūrėkite komandą ir, jei jos neatpažįstate, atjunkite serverį nuo tinklo "
            "bei kreipkitės į IT specialistą."
        ),
    },
    "linux_discovery_burst": {
        "title": "Linux: žvalgybos komandų serija",
        "explanation": (
            "Per trumpą laiką paleista daug sistemos žvalgybos komandų "
            "(whoami, id, uname ir pan.) — būdinga po įsilaužimo."
        ),
        "recommendation": (
            "Patikrinkite, kas vykdė komandas šiame serveryje."
        ),
    },
}

_DEFAULT_TRANSLATION = {
    "title": "Sistemos įspėjimas",
    "explanation": "Aptikta neįprasta sistemos veikla.",
    "recommendation": "Kreipkitės į IT specialistą dėl papildomo patikrinimo.",
}


def _translate(alert_type: str) -> tuple[str, str, str]:
    t = _TRANSLATIONS.get(alert_type, _DEFAULT_TRANSLATION)
    return t["title"], t["explanation"], t["recommendation"]


def _alert_id(raw: dict[str, Any]) -> str:
    """
    Deterministinis ID iš pagrindinių laukų — leidžia klientui sekti "matytus"
    įspėjimus, nesikeičia tarp užklausų.
    """
    parts = [
        str(raw.get("timestamp", "")),
        str(raw.get("alert_type", "")),
        str(raw.get("source_ip", "")),
        str(raw.get("source_host", "")),
    ]
    # Vieno įvykio tapatybė (pvz. paskyra): keli to paties tipo įvykiai tame pačiame cikle.
    # Pridedama tik esant — kitų alertų ID nesikeičia.
    event_key = (raw.get("details") or {}).get("key")
    if event_key:
        parts.append(str(event_key))
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]


# Taisyklių tipai, kuriems detektorius nenurodo source_host: užpultas įrenginys yra pavyzdinėse
# eilutėse — Windows JSON lauke "computer" (lygus Loki host etiketei), syslog šablono 2-ame žodyje
# (${HOST}). Statistiniams tipams niekada: jų eilutės dažniausiai iš šio PC, tad visos sistemos
# šuolis būtų priskirtas jam (ir parodytų tikrą jo vardą, kurį UI slepia).
_HOST_FROM_WINDOWS_SAMPLES = frozenset({"win_failed_logon_bruteforce", "win_password_spray"})
_HOST_FROM_SYSLOG_SAMPLES = frozenset({"invalid_user_scan", "firewall_spike"})
_MAX_SAMPLE_HOSTS = 3


def _sample_host(alert_type: str, line: str) -> str:
    if alert_type in _HOST_FROM_WINDOWS_SAMPLES:
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return ""
        host = obj.get("computer") if isinstance(obj, dict) else None
        return host if isinstance(host, str) else ""
    parts = line.split(maxsplit=2)
    return parts[1] if len(parts) >= 2 else ""


def _derived_host(raw: dict[str, Any]) -> str:
    """Užpultas įrenginys iš pavyzdinių eilučių; eilutės nepatikimos, tad tik valid_host() vardai."""
    alert_type = raw.get("alert_type")
    if alert_type not in _HOST_FROM_WINDOWS_SAMPLES and alert_type not in _HOST_FROM_SYSLOG_SAMPLES:
        return ""
    hosts: list[str] = []
    for line in raw.get("sample_lines") or []:
        host = _sample_host(alert_type, line) if isinstance(line, str) else ""
        if host and valid_host(host) and host not in hosts:
            hosts.append(host)
            if len(hosts) > _MAX_SAMPLE_HOSTS:
                break
    if alert_type == "firewall_spike":
        # Visos sistemos DROP suma: pavyzdžiai gali būti ir iš pašalinių host'ų — tik vienbalsiai.
        return hosts[0] if len(hosts) == 1 else ""
    return ", ".join(hosts[:_MAX_SAMPLE_HOSTS])


def _make_alert_item(raw: dict[str, Any]) -> AlertItem:
    alert_type = raw.get("alert_type", "unknown")
    title, explanation, recommendation = _translate(alert_type)
    return AlertItem(
        id=_alert_id(raw),
        timestamp=raw.get("timestamp", ""),
        severity=raw.get("severity", "low"),
        alert_type=alert_type,
        title=title,
        explanation=explanation,
        recommendation=recommendation,
        source_ip=raw.get("source_ip", ""),
        # ID skaičiuojamas iš išsaugoto įrašo (raw nekeičiamas), tad nuo išvesto host nepriklauso.
        source_host=raw.get("source_host") or _derived_host(raw),
        detection_method=raw.get("detection_method", ""),
        details=raw.get("details", {}),
        sample_lines=raw.get("sample_lines", []) or [],
        attack_techniques=raw.get("attack_techniques", []) or [],
    )


class AlertReader:
    """
    Skaito alertų istoriją iš /data/anomaly_history.json.
    Failas tvarkomas anomaly-detector, montuojamas per Docker volume.

    Kešavimas pagal mtime: dashboard'as pollina /api/alerts/recent kas 15s.
    Pakartotinai neparsuojame failo, jei jis nepasikeitė.
    """

    def __init__(self) -> None:
        self._cached: list[AlertItem] | None = None
        self._cached_mtime: float | None = None

    def _load(self) -> list[AlertItem]:
        """Grąžina alertus iš failo arba kešo (jei mtime nepasikeitė)."""
        if not os.path.exists(ANOMALY_DB_PATH):
            self._cached = []
            self._cached_mtime = None
            return self._cached

        try:
            mtime = os.path.getmtime(ANOMALY_DB_PATH)
        except OSError as exc:
            logger.warning("Alertų failo mtime klaida: %s", exc)
            return self._cached or []

        if self._cached is not None and self._cached_mtime == mtime:
            return self._cached

        try:
            with open(ANOMALY_DB_PATH, "r", encoding="utf-8") as fh:
                raw_list: list[dict] = json.load(fh)
            # Naujesni pirmi; išfiltruojame išjungtus alert tipus (pvz. ml_anomaly).
            self._cached = [
                _make_alert_item(r)
                for r in reversed(raw_list)
                if r.get("alert_type") not in _EXCLUDED_ALERT_TYPES
            ]
            self._cached_mtime = mtime
            return self._cached
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Alertų failo skaitymo klaida: %s", exc)
            return []

    def read_all(self) -> list[AlertItem]:
        """Grąžina visus alertus (naujesni pirmi). Klaidos atveju — tuščias sąrašas."""
        return list(self._load())

    def read_recent(self, limit: int = 20) -> list[AlertItem]:
        return self._load()[:limit]

    def read_page(self, page: int, size: int = 50) -> tuple[list[AlertItem], int]:
        """Grąžina (puslapis, visas_kiekis)."""
        all_alerts = self._load()
        total = len(all_alerts)
        start = (page - 1) * size
        end = start + size
        return all_alerts[start:end], total
