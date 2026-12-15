"""Demonstracinės sistemos patikra iš valdymo skydelio konteinerio."""
import os
import time

import httpx


def check() -> None:
    credentials = {
        "username": os.environ["DASHBOARD_ADMIN_USER"],
        "password": os.environ["DASHBOARD_ADMIN_PASSWORD"],
    }
    with httpx.Client(base_url="http://127.0.0.1:8080/api/", timeout=10) as api:
        token = api.post("auth/login", json=credentials).raise_for_status().json()["token"]
        api.headers["Authorization"] = f"Bearer {token}"
        print("Prisijungta. Laukiama demonstracinių įvykių…", flush=True)
        deadline = time.monotonic() + 90
        while True:
            health = api.get("health/status").raise_for_status().json()
            traffic = api.get("traffic/current").raise_for_status().json()
            history = api.get("traffic/history?hours=24").raise_for_status().json()
            alerts = api.get("alerts/recent").raise_for_status().json()["alerts"]
            coverage = api.get("attack/coverage").raise_for_status().json()
            missing = [s["name"] for s in health["services"] if s["status"] != "ok"]
            if not health.get("demo_mode"):
                missing.append("demonstracinis režimas")
            if len(history["points"]) != 24 or not any(p["count"] for p in history["points"]):
                missing.append("24 valandų srauto diagrama")
            if not traffic["total"]:
                missing.append("žurnalų srautas")
            if not any(a["detection_method"] == "rule" and a["sample_lines"] for a in alerts):
                missing.append("taisyklės įspėjimas su žurnalo eilutėmis")
            if not coverage["available"] or not coverage["detected"]:
                missing.append("ATT&CK aptikimai")
            if not missing:
                break
            if time.monotonic() >= deadline:
                raise SystemExit("Nepavyko patikrinti šių elementų – " + ", ".join(missing))
            time.sleep(3)

        devices = api.get("devices").raise_for_status().json()["total"]
        print(f"Įrenginių – {devices}. Įrašų per 5 min. – {traffic['total']}.")
        print(f"Naujausių įspėjimų – {len(alerts)}. Aptiktų ATT&CK technikų – {coverage['detected']}.")

    # Atskirai tikrinama, ar „Grafana“ įkėlė parengtą skydelį.
    with httpx.Client(base_url="http://grafana:3000", timeout=10,
                      auth=(credentials["username"], credentials["password"])) as grafana:
        panel = grafana.get("/api/dashboards/uid/log-analysis-overview").raise_for_status()
        print(f"Grafana – {panel.json()['dashboard']['title']}")
    print("Patikra sėkminga.")


if __name__ == "__main__":
    try:
        check()
    except httpx.HTTPError as error:
        raise SystemExit(f"Ryšio arba prisijungimo klaida – {error}") from None
