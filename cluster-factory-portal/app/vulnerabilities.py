"""The vulnerability report that the Atlantis scan writes twice a day.

The security collector copies each new report into the security database in
one transaction, and the pages read it from there.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import threading

from psycopg.types.json import Jsonb

from . import edge_security, security_store

KINDS = {"system", "vulnerability", "image"}
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,120}$")
EXPORT_SECONDS = 150  # within the collector job's 240 s deadline

SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln_history (
  scanned_at timestamptz PRIMARY KEY,
  counts jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS vuln_documents (
  kind text NOT NULL,
  id text NOT NULL,
  payload jsonb NOT NULL,
  PRIMARY KEY (kind, id)
);
"""


class NotFound(LookupError):
    pass


def _imported(connection) -> str | None:
    row = connection.execute(
        "SELECT payload->>'generated_at' FROM security_state WHERE name='vulnerabilities'").fetchone()
    return row[0] if row else None


def _export():
    """Yield (kind, id, document) from the dispatcher, then check the closing line."""
    process = subprocess.Popen(edge_security.ssh_command("vulns", "export"), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    timer = threading.Timer(EXPORT_SECONDS, process.kill)
    timer.start()
    try:
        generated, finished = None, False
        for line in process.stdout:
            item = json.loads(line)
            kind = item.get("kind")
            if kind == "end":
                if not generated or item.get("generated_at") != generated:
                    raise RuntimeError("the report changed or failed while it was exported")
                finished = True
                break
            if kind == "overview" and generated is None:
                generated = item["document"]["generated_at"]
                yield kind, "", item["document"]
            elif kind in KINDS and generated and IDENTIFIER.fullmatch(str(item.get("id", ""))):
                yield kind, item["id"], item["document"]
            else:
                raise RuntimeError(f"unexpected export line: {str(kind)[:40]}")
        if not finished:
            raise RuntimeError("the report export ended early")
    finally:
        timer.cancel()
        process.kill()
        process.wait()


def _counts(report: dict) -> dict:
    systems = report["systems"]
    items = report["vulnerabilities"]
    active = [v for v in items if not v.get("not_applicable")]
    return {
        "total": len(items), "systems": len(systems),
        "failed": sum(s.get("status") != "ok" for s in systems),
        "active": len(active),
        "urgent": sum(v.get("severity") in ("Critical", "High") for v in active),
        "kev": sum(bool(v.get("kev")) for v in active),
        "fixable": sum(bool(v.get("fixable")) for v in active),
    }


def _record(connection, report: dict):
    connection.execute(
        """INSERT INTO vuln_history(scanned_at, counts) VALUES (%s, %s)
           ON CONFLICT(scanned_at) DO UPDATE SET counts=excluded.counts""",
        (report["generated_at"], Jsonb(_counts(report))))


def collect() -> dict:
    """Import the latest report if it is newer than the one in the database."""
    latest = edge_security._command("vulns", "latest").get("generated_at")
    with security_store._connect() as connection:
        connection.execute(security_store.SCHEMA)
        connection.execute(SCHEMA)
        # Seed the last imported snapshot even when the scanner hasn't run again.
        if not connection.execute("SELECT 1 FROM vuln_history LIMIT 1").fetchone():
            current = connection.execute(
                "SELECT payload FROM vuln_documents WHERE kind='overview' AND id=''").fetchone()
            if current:
                _record(connection, current[0])
        if not latest or latest == _imported(connection):
            return {"vulnerabilities": "unchanged"}
        connection.execute("DELETE FROM vuln_documents")
        imported, generated = 0, None
        with connection.cursor().copy("COPY vuln_documents (kind, id, payload) FROM STDIN") as copy:
            for kind, identifier, document in _export():
                if kind == "overview":
                    snapshot = document
                    generated = document["generated_at"]
                copy.write_row((kind, identifier, json.dumps(document, separators=(",", ":"))))
                imported += 1
        _record(connection, snapshot)
        connection.execute(
            """INSERT INTO security_state(name,observed_at,payload) VALUES('vulnerabilities',now(),%s)
               ON CONFLICT(name) DO UPDATE SET observed_at=EXCLUDED.observed_at, payload=EXCLUDED.payload""",
            (Jsonb({"generated_at": generated, "documents": imported}),))
        connection.execute("NOTIFY factory_vulnerabilities")
    return {"vulnerabilities": imported}


def status() -> dict:
    with security_store._connect() as connection:
        row = connection.execute(
            "SELECT payload, observed_at FROM security_state WHERE name='vulnerabilities'").fetchone()
    if not row:
        raise NotFound("no report imported yet")
    imported_at = row[1].astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    return {"generated_at": row[0].get("generated_at"), "imported_at": imported_at}


def _document(kind: str, identifier: str) -> str:
    with security_store._connect() as connection:
        # Serve times and counts with the same snapshot as the overview.
        # Older collectors may not yet have created the table during a rollout.
        if kind == "overview" and connection.execute(
                "SELECT to_regclass('vuln_history')").fetchone()[0]:
            row = connection.execute("""
                SELECT (payload || jsonb_build_object('history', (
                    SELECT jsonb_agg(counts || jsonb_build_object('at', scanned_at) ORDER BY scanned_at)
                    FROM vuln_history WHERE scanned_at <= (payload->>'generated_at')::timestamptz
                )))::text FROM vuln_documents WHERE kind='overview' AND id=''""").fetchone()
            if not row:
                raise NotFound("overview not found")
            return row[0]
        row = connection.execute("SELECT payload::text FROM vuln_documents WHERE kind=%s AND id=%s",
                                 (kind, identifier)).fetchone()
    if not row:
        raise NotFound(f"{kind} not found")
    return row[0]


def overview() -> str:
    return _document("overview", "")


def detail(kind: str, identifier: str) -> str:
    if kind not in KINDS or not IDENTIFIER.fullmatch(identifier):
        raise ValueError("invalid vulnerability report identifier")
    return _document(kind, identifier)
