"""Read bounded PS5 network reports through the forced Atlantis command."""

from __future__ import annotations

import json
from . import channel
import re
import subprocess
from datetime import date

from . import documentation, edge_security

REPORT_DATE = re.compile(r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]$")
MAX_REPORT_BYTES = 262_144


class NotFound(RuntimeError):
    pass


def _valid_date(value: str) -> bool:
    if not REPORT_DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def execute(command, **kwargs):
    if not channel.WEB:
        return subprocess.run(command,**kwargs)
    return subprocess.CompletedProcess([],0,json.dumps(channel.call("edge",parts=command[command.index("ps5"):])))


def available() -> list[str]:
    result = execute(
        edge_security.ssh_command("ps5", "list"),
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    document = json.loads(result.stdout)
    dates = document.get("dates") if isinstance(document, dict) else None
    if (not isinstance(dates, list) or len(dates) > 366
            or any(not isinstance(value, str) or not _valid_date(value) for value in dates)):
        raise RuntimeError("Atlantis returned an invalid PS5 report list")
    return sorted(set(dates), reverse=True)


def generate(requested: str) -> None:
    if not _valid_date(requested):
        raise ValueError("invalid report date")
    result = execute(
        edge_security.ssh_command("ps5", "generate", requested),
        check=True,
        capture_output=True,
        text=True,
        timeout=130,
    )
    document = json.loads(result.stdout)
    if document != {"date": requested, "generated": True}:
        raise RuntimeError("Atlantis returned an invalid PS5 generation response")


def report(requested: str = "latest") -> dict:
    if requested != "latest" and not _valid_date(requested):
        raise ValueError("invalid report date")
    result = execute(
        edge_security.ssh_command("ps5", "report", requested),
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    document = json.loads(result.stdout)
    if document == {"error": "not_found"}:
        raise NotFound("report not found")
    if (not isinstance(document, dict)
            or not REPORT_DATE.fullmatch(str(document.get("date", "")))
            or not isinstance(document.get("markdown"), str)
            or len(document["markdown"].encode("utf-8")) > MAX_REPORT_BYTES):
        raise RuntimeError("Atlantis returned an invalid PS5 report")
    return {
        "date": document["date"],
        "html": documentation.render_markdown(document["markdown"]),
    }
