"""Append-only version history. The collector supplies observations, never vulnerability scores."""
import datetime as dt
import json
import sys
import psycopg
from psycopg.types.json import Jsonb
from .security_store import _connect

DDL = """
CREATE TABLE IF NOT EXISTS software_snapshots(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 observed timestamptz NOT NULL UNIQUE,
 issues jsonb NOT NULL,
 sources_at text,
 count integer NOT NULL
);
CREATE TABLE IF NOT EXISTS software_versions(
 snapshot bigint NOT NULL REFERENCES software_snapshots(id) ON DELETE CASCADE,
 kind text NOT NULL, location text NOT NULL, component text NOT NULL,
 version text NOT NULL, reference text NOT NULL,
 PRIMARY KEY (snapshot,kind,location,component,version,reference)
);
"""

# Keep old snapshots intact but give every date the same inventory scope.
OS_TYPES = ("deb", "rpm", "apk")
LEGACY_LISTS = ("Debian package", "RPM", "APK", "Proxmox")
VISIBLE = """kind <> ALL(%s) AND
    (kind NOT IN ('Image package','Host component') OR lower(reference) <> ALL(%s))"""

def visible(row):
    return row[0] not in LEGACY_LISTS and (
        row[0] not in ("Image package", "Host component") or row[4].lower() not in OS_TYPES
    )

def publish(data):
    at = dt.datetime.fromisoformat(data["at"])
    rows = {tuple(r) for r in data["rows"] if visible(r)}
    assert rows and all(len(r) == 5 and all(isinstance(s, str) and len(s)<=1024 for s in r) for r in rows)
    refs = {r[4] for r in rows if r[0] in ('Running','Init') and '@sha256:' in r[4]}
    issues = data['errors']
    with _connect() as db:
        db.execute(DDL)
        db.execute("SELECT pg_advisory_xact_lock(7221901)")
        # Read only software fields from the existing package inventory, matching exact image IDs.
        stamp = db.execute("SELECT payload->>'generated_at' FROM vuln_documents WHERE kind='overview'").fetchone()
        covered=set()
        for ref, packages in db.execute("SELECT payload->>'ref', payload->'software' FROM vuln_documents WHERE kind='image' AND payload->>'ref'=ANY(%s)",(sorted(refs),)):
            if not packages:
                continue
            covered.add(ref)
            for pkg in packages:
                if (pkg.get("type") or "").lower() not in OS_TYPES and pkg.get("name") and pkg.get("version"):
                    rows.add(("Image package",ref,str(pkg['name'])[:300],str(pkg['version'])[:300],str(pkg.get('type',''))[:100]))
        if refs-covered:
            missing=sorted(refs-covered)
            issues.append(f"{len(missing)} image digests without package data")
            for ref in missing:
                rows.add(("Package coverage",ref,"Image packages","No matching package data",""))
        for host,packages in db.execute("SELECT payload->>'name',payload->'software' FROM vuln_documents WHERE kind='system' AND payload->>'kind' IN ('host','Proxmox host','Proxmox VM')"):
            for pkg in packages or []:
                if (pkg.get('type') or '').lower() not in OS_TYPES and pkg.get('version') and pkg.get('name'):
                    rows.add(('Host component',host,str(pkg['name'])[:300],str(pkg['version'])[:300],str(pkg.get('type',''))[:100]))
        sid = db.execute("INSERT INTO software_snapshots(observed,issues,sources_at,count) VALUES(%s,%s,%s,%s) RETURNING id",
                         (at,Jsonb(issues),stamp[0] if stamp else None,len(rows))).fetchone()[0]
        with db.cursor().copy("COPY software_versions FROM STDIN") as copy:
            for row in rows:
                copy.write_row((sid,*row))
        db.execute("NOTIFY factory_software")
    print('Saved snapshot',sid,len(rows),'versions',issues)

def dashboard(args):
    with _connect() as db:
        db.execute("SET TRANSACTION READ ONLY")
        db.execute("SET LOCAL statement_timeout='5s'")
        try:
            snaps=db.execute("SELECT id,observed,issues,sources_at,count FROM software_snapshots ORDER BY observed DESC").fetchall()
        except psycopg.errors.UndefinedTable:
            return None
        if not snaps:
            return None
        n=next((i for i,r in enumerate(snaps) if str(r[0])==args.get('snapshot')),0)
        sid,at,issues,source_at,_=snaps[n]
        prior=snaps[n+1] if n+1<len(snaps) else None
        scope=[sid,list(LEGACY_LISTS),list(OS_TYPES)]
        kinds=dict(db.execute("SELECT kind,count(*) FROM software_versions WHERE snapshot=%s AND "
                              + VISIBLE + " GROUP BY kind ORDER BY kind",scope).fetchall())
        total=sum(kinds.values())
        query=args.get('q','').strip()[:150]
        kind=args.get('kind','')
        page=max(1,min(100000,args.get('page',1,type=int)))
        changed=bool(prior and args.get('changes')=='1')
        where=["v.snapshot=%s",VISIBLE]
        params=scope.copy()
        if kind in kinds:
            where.append("v.kind=%s")
            params.append(kind)
        if query:
            where.append("strpos(lower(concat_ws(' ',v.kind,v.location,v.component,v.version,v.reference)),lower(%s))>0")
            params.append(query)
        if changed:
            where.append("""NOT EXISTS (SELECT 1 FROM software_versions p WHERE p.snapshot=%s
                AND (p.kind,p.location,p.component,p.version,p.reference)=(v.kind,v.location,v.component,v.version,v.reference))""")
            params.append(prior[0])
        base=" FROM software_versions v WHERE "+" AND ".join(where)
        matches=db.execute("SELECT count(*)"+base,params).fetchone()[0]
        pages=max(1,(matches+74)//75)
        page=min(page,pages)
        rows=db.execute("""SELECT v.kind,v.location,v.component,v.version,v.reference"""+base+"""
             ORDER BY CASE v.kind WHEN 'Running' THEN 0 WHEN 'Service' THEN 1 WHEN 'Kernel' THEN 2 ELSE 3 END,
             v.kind,v.location,v.component,v.version,v.reference LIMIT 75 OFFSET %s""",params+[(page-1)*75]).fetchall()
        return dict(snaps=snaps,sid=sid,at=at,issues=issues,source_at=source_at,total=total,kinds=kinds,
                    prior=prior,query=query,kind=kind,page=page,pages=pages,changed=changed,rows=rows,matches=matches,
                    stale=dt.datetime.now(dt.timezone.utc)-at>dt.timedelta(hours=30))

if __name__=="__main__":
    publish(json.load(sys.stdin))
