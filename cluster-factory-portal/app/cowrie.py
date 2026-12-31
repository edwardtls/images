"""Read-only Cowrie evidence. Never persist credentials or send them in the list."""
import datetime as dt
import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

from . import security_store

WEEK = 7 * 86400
LIMIT = 5000
MAX_BYTES = 12 * 1024 * 1024
SID = re.compile("[a-f0-9]{12,32}")
HOST = re.compile("[a-z0-9.-]{1,63}")


def query(selector, start, end):
    base = os.environ["LOKI_QUERY_URL"]
    if base != "https://loki.d00s.org/loki/api/v1/query_range":
        raise ValueError("Invalid Loki endpoint")
    params = urllib.parse.urlencode(dict(query=selector, start=int(start*1e9),
                                         end=int(end*1e9), limit=LIMIT))
    with urllib.request.urlopen(base + "?" + params, timeout=9) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Response too large")
    result = json.loads(raw)
    if result["status"] != "success":
        raise ValueError("Loki error")
    rows = []
    for stream in result["data"]["result"]:
        host = stream["stream"]["host"]
        for ns, line in stream["values"]:
            item = json.loads(line)
            if HOST.fullmatch(host) and SID.fullmatch(item.get("session", "")):
                rows.append((host, int(ns)/1e9, item))
    if sum(len(s["values"]) for s in result["data"]["result"]) >= LIMIT:
        raise ValueError("Evidence limit reached")
    return rows


def locations(addresses):
    if not addresses:
        return {}
    with security_store._connect() as db:
        return dict(db.execute("""SELECT DISTINCT ON (address) address,country
            FROM edge_findings WHERE service='SSH' AND country ~ '^[A-Z]{2}$'
            AND address=ANY(%s) ORDER BY address,event_at DESC""", (list(addresses),)))


def stamp(row):
    # Some sensors label wall time as UTC. Use it only for relative offsets.
    return dt.datetime.fromisoformat(row[2]["timestamp"])


def clean(value):
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]',
                  lambda m: ascii(m[0])[1:-1], str(value))


def summarize(rows, countries):
    rows = sorted(rows, key=stamp)
    host, _, first = rows[0]
    start = next((r for r in rows if r[2]["eventid"] == "cowrie.session.connect"), rows[0])
    events = [r[2] for r in rows]
    last = {e["eventid"]: e for e in events}
    addr = ipaddress.ip_address(first["src_ip"])
    location = countries.get(str(addr), "Unknown") if addr.is_global else "Private"
    size = last["cowrie.client.size"]
    end = last.get("cowrie.session.closed")
    seconds = (stamp(rows[-1])-stamp(start)).total_seconds()
    if end and "duration_ms" in end:
        seconds = float(end["duration_ms"]) / 1000
    commands = []
    logins = []
    evidence = []
    for row in rows:
        event = row[2]
        kind = event["eventid"].removeprefix("cowrie.")
        offset = round((stamp(row)-stamp(start)).total_seconds(), 3)
        if kind == "command.input":
            commands.append((offset, clean(event.get("input", ""))))
        elif kind in ("login.success", "login.failed"):
            logins.append(dict(offset=offset, user=clean(event.get("username", "")),
                               outcome=kind.split(".")[1], available="password" in event))
        elif kind.startswith(("session.file_", "direct-tcpip.", "virustotal.")):
            evidence.append((offset, kind, clean(event.get("shasum") or event.get("dst_ip") or "")))
    return dict(host=host, sid=first["session"], ip=str(addr), country=location,
                port=first.get("src_port"), closed=bool(end), seconds=round(seconds, 3),
                date=dt.datetime.fromtimestamp(start[1], ZoneInfo("Europe/Amsterdam")),
                terminal=f'{size.get("width")} × {size.get("height")}',
                client=clean(last.get("cowrie.client.version", {}).get("version", "Unknown")),
                commands=commands, logins=logins, evidence=evidence,
                user=clean(last.get("cowrie.login.success", {}).get("username", "—")))


def sessions(start, end, now):
    terminals = query('{job="cowrie"} |= "cowrie.client.size"', start, end)
    groups = {(h, r["session"]): [] for h, _, r in terminals
              if r["eventid"] == "cowrie.client.size" and r.get("protocol") == "ssh"}
    ids = sorted({sid for _, sid in groups})
    for i in range(0, len(ids), 40):
        pattern = "|".join(ids[i:i+40])
        for row in query('{job="cowrie"} |~ "' + pattern + '"', start-86400, min(now, end+86400)):
            key = row[0], row[2]["session"]
            if key in groups:
                groups[key].append(row)
    addresses = {r["src_ip"] for _, _, r in terminals}
    try:
        countries = locations(addresses)
    except Exception:
        countries = {}
    results = [summarize(rows, countries) for rows in groups.values()
               if any(r[2]["eventid"] == "cowrie.client.size" for r in rows)]
    return sorted(results, key=lambda s: s["date"], reverse=True)


def password(host, sid, index, start, end):
    if not HOST.fullmatch(host) or not SID.fullmatch(sid) or index < 0:
        return None
    rows = query('{job="cowrie",host="' + host + '"} |= "' + sid + '"', start, end)
    events = [r for h, _, r in sorted(rows, key=stamp)
              if h == host and r["session"] == sid]
    if not any(r["eventid"] == "cowrie.client.size" for r in events):
        return None
    attempts = [r for r in events if r["eventid"] in ("cowrie.login.failed", "cowrie.login.success")]
    if index < len(attempts):
        return attempts[index].get("password")
