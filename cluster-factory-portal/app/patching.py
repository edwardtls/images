"""Factory's patch ledger. Atlantis polls a bounded queue, never a shell command."""
import json
import sys
import time
from psycopg.types.json import Jsonb
from .security_store import _connect

DDL = """
CREATE SCHEMA IF NOT EXISTS patching;
CREATE TABLE IF NOT EXISTS patching.hosts(
 name text PRIMARY KEY, attempt bigint NOT NULL, error text NOT NULL, report jsonb NOT NULL, automatic boolean NOT NULL);
CREATE TABLE IF NOT EXISTS patching.events(
 host text, at bigint, package text, previous text, installed text, via text,
 PRIMARY KEY(host,at,package,previous,installed));
CREATE INDEX IF NOT EXISTS patch_event_time ON patching.events(at DESC);
CREATE TABLE IF NOT EXISTS patching.jobs(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 created bigint NOT NULL, kind text NOT NULL, host text NOT NULL, actor text NOT NULL,
 reason text NOT NULL, plan text, packages jsonb, status text NOT NULL,
 started bigint, finished bigint, detail text, acknowledged text);
CREATE INDEX IF NOT EXISTS patch_job_time ON patching.jobs(created DESC);
"""
ACTIVE = "status IN ('queued','running')"


def init(db):
    db.execute("SELECT pg_advisory_xact_lock(7221903)")
    db.execute(DDL)


def group(host):
    for prefix,label in (("config","Control planes"),("worker","Workers"),("pve","Proxmox"),("wifi-","Wi-Fi gateways")):
        if host.startswith(prefix):
            return label
    return {"atlantis":"Atlantis","uni-controller1":"UniFi"}.get(host,"Remote edges")


def eligible(report, error, now):
    return bool(not error and report.get("managed") and not report.get("unattended") and report.get("staged") and report.get("packages")
                and not report.get("block") and not report.get("reboot")
                and 0 <= now-report.get("refresh",0) < 4500)


def enqueue(db, form, actor, now):
    kind,host = form.get("kind"),form.get("host","")
    if kind not in ("check","install","ack","policy"):
        raise ValueError("Invalid action")
    if kind=="ack":
        if not form.get("id","").isdigit():
            raise ValueError("Invalid job")
        db.execute("""UPDATE patching.jobs SET acknowledged=%s WHERE id=%s
                      AND status='blocked' AND acknowledged IS NULL""",(actor,int(form["id"])))
        return
    if db.execute("SELECT 1 FROM patching.jobs WHERE "+ACTIVE).fetchone():
        raise ValueError("Another operation is in progress. Refresh to see its status.")
    if kind=="policy":
        setting=form.get("mode")
        scope=form.get("scope")
        if setting not in ("on","off") or not scope or form.get("confirm")!=scope:
            raise ValueError("Confirm the exact group or host name")
        names=[n for n, in db.execute("SELECT name FROM patching.hosts") if scope in (group(n),n)]
        if not names:
            raise ValueError("Unknown group or host")
        db.execute("UPDATE patching.hosts SET automatic=%s WHERE name=ANY(%s)",(setting=="on",names))
        db.execute("""INSERT INTO patching.jobs(created,kind,host,actor,reason,status,finished,detail)
                      VALUES (%s,'policy',%s,%s,%s,'complete',%s,%s)""",
                   (now,scope,actor,"Unattended "+setting,now,", ".join(sorted(names))))
        return
    if host:
        row=db.execute("SELECT report,error FROM patching.hosts WHERE name=%s",(host,)).fetchone()
        if not row:
            raise ValueError("Unknown host")
    reason="Manual refresh"
    plan=packages=None
    if kind=="install":
        if not host or form.get("confirm")!=host:
            raise ValueError("Type the host name to confirm")
        report,error=row
        reason=form.get("reason","").strip()
        if not 4<=len(reason)<=240:
            raise ValueError("Provide a short maintenance reason")
        if not eligible(report,error,now) or report["plan"]!=form.get("plan"):
            raise ValueError("Plan expired, blocked or changed. Check again.")
        if db.execute("SELECT 1 FROM patching.jobs WHERE status='blocked' AND acknowledged IS NULL").fetchone():
            raise ValueError("Investigate and acknowledge the previous failure first")
        plan,packages=report["plan"],Jsonb(report["packages"])
    db.execute("""INSERT INTO patching.jobs(created,kind,host,actor,reason,plan,packages,status)
                  VALUES (%s,%s,%s,%s,%s,%s,%s,'queued')""",(now,kind,host,actor,reason,plan,packages))


def automatic_job(db,now):
    if db.execute("SELECT 1 FROM patching.jobs WHERE status='blocked' AND acknowledged IS NULL").fetchone():
        return None
    if db.execute("SELECT 1 FROM patching.jobs WHERE kind='install' AND finished>%s",(now-300,)).fetchone():
        return None
    hosts=overview(db,now)
    if len(hosts)!=20 or any(not h["fresh"] or not h["r"].get("managed") or h["r"].get("unattended")
                             for h in hosts):
        return None
    for h in hosts:
        if h["automatic"] and h["eligible"] and h["r"].get("safe"):
            return db.execute("""INSERT INTO patching.jobs(created,kind,host,actor,reason,plan,packages,status)
               VALUES (%s,'install',%s,'Factory timer','Eligible Debian updates under rolling policy',%s,%s,'queued')
               RETURNING id""",(now,h["name"],h["r"]["plan"],Jsonb(h["r"]["packages"]))).fetchone()
    return None


def claim(db,now):
    # The runner has a single systemd instance and file lock. Never replay a lost installation.
    interrupted = db.execute("""UPDATE patching.jobs SET status='blocked',finished=%s,detail='Worker interrupted. Verify the host before resuming.'
                  WHERE status='running' AND started<%s""",(now,now-3000))
    expired = db.execute("""UPDATE patching.jobs SET status='blocked',finished=%s,detail='Approval expired'
                  WHERE status='queued' AND kind='install' AND created<%s""",(now,now-900))
    if interrupted.rowcount or expired.rowcount:
        db.execute("NOTIFY factory_patches")
    if db.execute("SELECT 1 FROM patching.jobs WHERE status='running'").fetchone():
        return None
    row=db.execute("SELECT id FROM patching.jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
    if not row:
        last=db.execute("SELECT max(created) FROM patching.jobs WHERE kind='check' AND host=''").fetchone()[0]
        if last and now-last<3600:
            row=automatic_job(db,now)
            if not row:
                return None
        else:
            row=db.execute("""INSERT INTO patching.jobs(created,kind,host,actor,reason,status)
                          VALUES (%s,'check','','Atlantis','Hourly refresh','queued') RETURNING id""",(now,)).fetchone()
    return db.execute("""UPDATE patching.jobs SET started=%s,status='running' WHERE id=%s
                         RETURNING id,kind,host,plan,created,actor""",(now,row[0])).fetchone()


def retain_history(old, report, now):
    """Preserve window boundaries and flag observations as the host logs rotate."""
    cutoff = now - 365*86400
    spans = {**old.get("windows", {}), **report.get("windows", {})}
    report["windows"] = {s:e for s,e in spans.items() if e >= cutoff}
    flags = {s:v for s,v in old.get("flags", {}).items() if s in report["windows"]}
    boot = report.get("boot")
    if boot:
        boots = set(old.get("boots", [])) | set(report.get("boots", []))
        previous = old.get("boot")
        if previous and previous < boot-3 and not any(abs(previous-b)<60 for b in boots):
            boots.add(previous)
        report["boots"] = sorted(b for b in boots if cutoff <= b < boot-3)
        for start,end in report["windows"].items():
            if boot <= int(start) <= report.get("flag_at", 0) <= end:
                flags[start] = "Reboot required"
        # Only the last completed transaction can be observed at the next scan.
        if report["windows"] and old.get("checked"):
            start = max(report["windows"], key=report["windows"].get)
            if max(old["checked"], boot) <= int(start) and start not in flags:
                flags[start] = "Reboot pending at check" if report["reboot"] else "No reboot flag at check"
    report["flags"] = flags


def timeline(report, events):
    spans = sorted(((int(s),e) for s,e in report.get("windows", {}).items()), reverse=True)
    windows = {}
    for _,at,pkg,old,new,via in events:
        start,end = next(((s,e) for s,e in spans if s <= at <= e), (at,None))
        window = windows.setdefault(start, dict(at=start, end=end, packages=[],
            flag=report.get("flags", {}).get(str(start), "Reboot requirement unknown")))
        window["packages"].append((pkg,old,new,via))
    rows = list(windows.values())
    if report.get("boot"):
        rows.append(dict(at=report["boot"], boot="Current boot"))
    rows.extend(dict(at=t, boot="Earlier boot · approximate") for t in report.get("boots", []))
    return sorted(rows, key=lambda row:row["at"], reverse=True)


def finish(db,data,now):
    job=db.execute("""SELECT kind,host FROM patching.jobs WHERE id=%s AND status='running'
                      FOR UPDATE""",(data["id"],)).fetchone()
    if not job:
        raise ValueError("No matching job")
    errors=[]
    for host,r in data["rows"].items():
        if job[1] and job[1]!=host:
            raise ValueError("Host mismatch")
        events=r.pop("history",[])
        error=r.pop("error","")
        if error:
            errors.append(host+" · "+error)
        elif "windows" in r:
            prev=db.execute("SELECT report FROM patching.hosts WHERE name=%s",(host,)).fetchone()
            retain_history(prev[0] if prev else {}, r, now)
        db.execute("""INSERT INTO patching.hosts VALUES (%s,%s,%s,%s,%s)
          ON CONFLICT(name) DO UPDATE SET attempt=excluded.attempt,error=excluded.error,
          report=CASE WHEN excluded.error='' THEN excluded.report ELSE patching.hosts.report END""",
          (host,r["attempt"],error,Jsonb(r if not error else {}),bool(r.get("unattended"))))
        with db.cursor() as cur:
            cur.executemany("INSERT INTO patching.events VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                            [(host,*e) for e in events])
    detail=data.get("failure") or ", ".join(errors)
    result=("blocked" if job[0]=="install" else "partial") if detail else "complete"
    db.execute("UPDATE patching.jobs SET finished=%s,status=%s,detail=%s WHERE id=%s",
               (now,result,detail or "Checks passed",data["id"]))
    db.execute("DELETE FROM patching.jobs WHERE kind='check' AND finished<%s",(now-90*86400,))
    db.execute("DELETE FROM patching.events WHERE at<%s",(now-365*86400,))


def overview(db,now):
    hosts=[]
    for name,attempt,error,r,automatic,last in db.execute("""SELECT name,attempt,error,report,automatic,
        (SELECT max(at) FROM patching.events WHERE host=name) FROM patching.hosts ORDER BY name"""):
        age=now-r.get("refresh",0)
        fresh=not error and 0<=age<4500
        packages=r.get("packages",[])
        state=error or ("Stale" if not fresh else r.get("block") or (
            "Reboot pending" if r.get("reboot") else "Staged" if packages and r.get("staged")
            else "Not staged" if packages else "Current"))
        hosts.append(dict(name=name,automatic=automatic,group=group(name),attempt=attempt,error=error,r=r,last=last,fresh=fresh,state=state,
                          security=sum(p["security"] for p in packages),
                          other=sum(not p["security"] for p in packages),eligible=eligible(r,error,now)))
    return hosts


def dashboard(host,action,actor):
    now=int(time.time())
    with _connect() as db:
        if action is not None:
            db.execute("SELECT pg_advisory_xact_lock(7221903)")
            if not db.execute("SELECT to_regclass('patching.hosts')").fetchone()[0]:
                raise ValueError("Waiting for the first scheduled check")
            enqueue(db,action,actor,now)
            db.execute("NOTIFY factory_patches")
            return
        if not db.execute("SELECT to_regclass('patching.hosts')").fetchone()[0]:
            return None
        hosts=overview(db,now)
        selected=next((h for h in hosts if h["name"]==host),None)
        events=db.execute("""SELECT e.host,e.at,e.package,e.previous,e.installed,
                             CASE WHEN via='Factory' THEN coalesce((
                               SELECT actor || ' · ' || reason FROM patching.jobs j
                               WHERE j.kind='install' AND j.host=e.host AND e.at BETWEEN j.started-30 AND j.finished+30
                               ORDER BY id DESC LIMIT 1),via) ELSE via END
                             FROM patching.events e WHERE (%s='' OR host=%s)
                             ORDER BY at DESC,host,package LIMIT %s""",(host,host,None if selected else 250)).fetchall()
        jobs=db.execute("""SELECT id,created,kind,host,actor,reason,status,detail,acknowledged,packages
                           FROM patching.jobs WHERE (status IN ('queued','running','blocked')
                           OR (%s='' OR host=%s OR host='')) ORDER BY
                           (status='blocked' AND acknowledged IS NULL) DESC,id DESC LIMIT 30""",(host,host)).fetchall()
        last=db.execute("SELECT max(created) FROM patching.jobs WHERE host='' AND kind='check'").fetchone()[0]
        return dict(groups=sorted({h["group"] for h in hosts}),hosts=hosts,selected=selected,timeline=timeline(selected["r"],events) if selected else [],events=events,jobs=jobs,next=(last or now)+3600,
                    busy=any(j[6] in ("queued","running") for j in jobs),
                    paused=any(j[6]=="blocked" and not j[8] for j in jobs))


def worker(data):
    now=int(time.time())
    with _connect() as db:
        if not db.execute("SELECT to_regclass('patching.hosts')").fetchone()[0]:
            init(db)
        db.execute("SELECT pg_advisory_xact_lock(7221903)")
        job=None
        if "id" in data:
            finish(db,data,now)
        else:
            job=claim(db,now)
        if job or "id" in data:
            db.execute("NOTIFY factory_patches")
        blocked=db.execute("SELECT count(*) FROM patching.jobs WHERE status='blocked' AND acknowledged IS NULL").fetchone()[0]
        return dict(job=job,blocked=blocked,hosts=[
            [h["name"],h["r"].get("refresh",0),int(bool(h["error"] or not h["fresh"] or h["r"].get("block") or (h["automatic"] and h["r"].get("packages") and not h["r"].get("safe")) or not h["r"].get("managed") or h["r"].get("unattended"))),
             h["security"],h["other"],int(h["r"].get("reboot",False))] for h in overview(db,now)])


if __name__=="__main__":
    print(json.dumps(worker(json.load(sys.stdin))))
