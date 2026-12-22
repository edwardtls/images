"""Read the public metadata snapshot, without access to certificate keys."""
import json
import math
import time
from datetime import datetime, timezone

from . import kube

DAY = 86400


def stamp(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%d %b %Y · %H:%M") if value else "—"


def dashboard():
    try:
        cm = kube.api("GET", kube.ns_path("configmaps", "cluster-factory-public-certificates"))
        return summarize(json.loads(cm["data"]["inventory.json"]), int(time.time()))
    except (kube.KubeError, OSError, TypeError, KeyError, ValueError, AttributeError, OverflowError):
        return None


def summarize(data, now):
    rows = data["rows"]
    managed = [r for r in rows if r["managed"]]
    timer_ok = data["timer"] == "active" and data["result"] == "success" and data["upcoming"]
    for row in rows:
        end, trigger = row.get("end"), row.get("trigger")
        days = math.ceil((end - now) / DAY) if end else None
        row["days"] = days
        if end and end <= now:
            state = "Expired"
        elif not row["managed"]:
            state = "Unmanaged"
        elif row.get("problem"):
            state = row["problem"]
        elif not end or not trigger:
            state = "Check dates"
        elif row["owner"] == "Certbot" and not timer_ok:
            state = "Check timer"
        elif days <= 7:
            state = "Expires soon"
        elif trigger <= now:
            state = "Review renewal" if now - trigger > DAY else "Window open"
        else:
            state = "Scheduled"
        row["state"] = state
        row["attention"] = state not in ("Scheduled", "Window open", "Issuing")
    rows.sort(key=lambda r: (not r["managed"], not r["attention"], r.get("trigger") or 0, r["location"]))
    upcoming = [r for r in managed if (r.get("trigger") or 0) > now]
    return dict(data, stale=not 0 <= now - data["observed"] < 3600, managed=len(managed),
                timer_ok=bool(timer_ok), unmanaged=len(rows)-len(managed),
                attention=sum(r["attention"] for r in managed),
                soon=sum(now < (r.get("end") or 0) <= now + 30*DAY for r in managed),
                next_row=min(upcoming, key=lambda r: r["trigger"], default=None),
                authorities=sorted({r["authority"] for r in rows}))
