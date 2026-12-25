"""Typed operations for the controller. No shell, manifest or arbitrary API endpoints."""
import datetime as dt
import json
import os
import re
import ssl
import threading
import time
import urllib.request
import uuid
from authlib.jose import JsonWebToken
from itsdangerous import URLSafeTimedSerializer, BadSignature
from . import ai_control, ai_scheduler, ai_worker, kube, security

ISSUER = "https://kc.apps.d00s.org/realms/d00s"
LOCK = threading.RLock()
GRANTS = URLSafeTimedSerializer(os.environ.get("GRANT_KEY", os.urandom(48)), salt="factory-operations-v1")
JOB = r"factory-(?:create|ttl|delete)-[a-f0-9]{12}"
POD = JOB + r"-[a-z0-9]{5}"


def check(ok):
    if not ok:
        raise PermissionError()


def login(token, source_ip):
    with urllib.request.urlopen(ISSUER + "/protocol/openid-connect/certs", timeout=10,
                                context=ssl.create_default_context()) as response:
        keys = json.load(response)
    claims = JsonWebToken(["RS256"]).decode(token, keys, claims_options={
        "iss":{"essential":True,"value":ISSUER}, "exp":{"essential":True},
        "aud":{"essential":True,"value":"cluster-factory-portal"}, "sub":{"essential":True},
        "nonce":{"essential":True}})
    claims.validate(leeway=30)
    check(claims.get("azp") == "cluster-factory-portal" and claims.get("typ") == "ID")
    user = {k:claims.get(k) for k in ("sub","preferred_username","groups","email")}
    access = {}
    if not security.is_admin(user):
        access = kube.ensure_access_request(user, source_ip, legacy_user="factory-users" in security.groups(user))
        if not access.get("approved"):
            return {"access":access}
    user.pop("email", None)
    return {"access":access, "grant":GRANTS.dumps(user)}


def identity(grant):
    try:
        user = GRANTS.loads(grant, max_age=86400)
    except BadSignature:
        raise PermissionError() from None
    if not security.is_admin(user):
        user["access"] = kube.access_record(user["sub"]) or {}
        check(user["access"].get("approved"))
    return user


def hours(ttl):
    check(kube.TTL_RE.fullmatch(ttl))
    return int(ttl[:-1]) * {"h":1,"d":24,"w":168}[ttl[-1]]


def submit(user, action, data, source_ip):
    admin = security.is_admin(user)
    check(security.can_manage_clusters(user) and action in ("create","delete","ttl"))
    profile = data["profile"]
    check(profile in kube.visible_profiles(admin))
    records = {r["profile"]:r for r in kube.cluster_records()}
    record = records.get(profile)
    if action != "create":
        check(admin or (record and record["owner_sub"] == user["sub"]))
        if action == "delete":
            check(record or profile in kube.inventory().get("clusters",{}))
            retain = data.get("retain_data") is True
            check(admin or not retain)
            data = dict(record["request"]) if record else kube.deletion_request(profile)
            data["retain_data"] = retain
        else:
            check(record)
            ttl = data["lifecycle"]["ttl"]
            data = record["request"]
            data["lifecycle"]["ttl"] = ttl
    else:
        check(not record and profile not in kube.inventory().get("clusters",{}))
        if not admin:
            owned = sum(r.get("owner_sub")==user["sub"] for r in records.values())
            pending = sum(j["metadata"]["labels"].get("factory.d00s.org/owner")==security.owner_id(user)
                          for j in kube.active_jobs())
            check(owned+pending < kube.quota_for(user))
        mapping = {"kubernetes":"kubernetes_version","calico":"calico_version",
                   "containerd":"containerd_version","argocd_chart":"argo_chart_version"}
        check(set(data)=={"name","profile","portal_owner","versions","addons","topology","storage",
                          "lifecycle","failure_policy",*mapping.values()} and data["name"]==profile)
        platform = kube.profiles()[profile].get("platform")
        cp,workers = data["topology"]["control_planes"],data["topology"]["workers"]
        check(type(cp) is int and type(workers) is int and cp in (1,3,5) and 1<=workers<=6)
        mode = data["storage"]["mode"]
        check(mode in ("nfs","ceph","both"))
        addons = data["addons"]
        check(set(addons)=={"test_nginx","metrics_server","monitoring"} and all(type(x) is bool for x in addons.values()))
        check(data["failure_policy"]=="rollback" and set(data["lifecycle"])=={"ttl","retain_data_on_expiry"}
              and data["lifecycle"]["retain_data_on_expiry"] is False)
        data.update(portal_owner=user["preferred_username"],storage={"mode":mode},topology={"control_planes":cp,"workers":workers})
        choices=kube.versions()
        for key in ("openshift","rke2","rancher_chart"):
            if (key=="openshift" and platform!="openshift") or (key!="openshift" and platform!="rke2"):
                choices.pop(key,None)
        check(set(data["versions"]) == set(choices)-set(mapping))
        for key,allowed in choices.items():
            value = data[mapping[key]] if key in mapping else data["versions"][key]
            if key=="kubernetes" and platform=="rke2":
                check(value==data["versions"]["rke2"].lstrip("v").split("+")[0])
            else:
                check(value in {c["value"] for c in allowed})
        if platform=="openshift":
            check(not kube.openshift_request_error(cp,workers,mode,hours(data["lifecycle"]["ttl"])))
        if platform=="rke2":
            check(not kube.rke2_request_error(cp,workers))
    if action!="delete":
        ttl_hours=hours(data["lifecycle"]["ttl"])
        check(admin or ttl_hours<=hours(kube.policy().get("max_ttl_regular","7d")))
        if kube.profiles()[profile].get("platform")=="openshift":
            check(ttl_hours<=kube.OPENSHIFT_MAX_TTL_HOURS)
    return kube.submit(action,data,user,source_ip)


def read(path, query, grant):
    # No pass-through URLs. Rebuild paths from a fixed set of resources.
    query=query or {}
    selector=query.get("labelSelector","")
    if path == kube.ns_path("configmaps"):
        check(selector in {"factory.d00s.org/type="+key for key in ("request","cluster-record","access-record","audit")})
        if selector.endswith(("access-record","audit")):
            check(security.is_admin(identity(grant)))
        return {"items":kube.labels(selector)}
    if path.startswith(kube.ns_path("configmaps")+"/"):
        name=path.split("/")[-1]
        check(path==kube.ns_path("configmaps",name))
        check(name in {"cluster-factory-"+suffix for suffix in ("portal-config","public-certificates",
              "portal-policy","portal-inventory","version-catalog","version-candidates","docs","security-status")}
              or kube.ACCESS_RESOURCE_RE.fullmatch(name) or re.fullmatch("factory-request-[a-f0-9]{12}",name))
        return kube.api("GET",kube.ns_path("configmaps",name))
    if path==kube.ns_path("jobs",group="apis/batch/v1"):
        check(selector=="app.kubernetes.io/name=cluster-factory-job" or re.fullmatch("factory.d00s.org/job-id=[a-f0-9]{12}",selector))
    elif path==kube.ns_path("pods"):
        check(re.fullmatch("job-name="+JOB,selector))
    else:
        raise PermissionError()
    items=kube.api("GET",path,query={"labelSelector":selector})["items"]
    for entry in items:
        entry.pop("spec",None)
        entry["metadata"].pop("managedFields",None)
    return {"items":items}


def operations(client, op, args, grant):
    if client=="factory-scheduler":
        with LOCK:
            return {"daily-start":ai_scheduler.daily_start, "hard-stop":ai_scheduler.hard_stop,
                    "enforce":ai_scheduler.enforce}[op]()
    if client=="factory-remediator":
        if op=="scan-complete":
            with LOCK:
                report = args["last_run"]
                check(isinstance(report,dict) and report.get("state") in ("completed","failed"))
                changes = {"last_run":report, "current_job":None}
                if ai_control._state().get("mode")=="scan":
                    ai_control._scale(0)
                    changes.update(mode="off", deadline=None)
                ai_control._write_state(changes)
                return None
        check(op=="review-backups")
        with LOCK:
            return ai_worker._backup_actions()
    check(client=="factory-web")
    if op=="login":
        return login(**args)
    if op=="read":
        return read(grant=grant,**args)
    user=identity(grant)
    if op=="log":
        name=args["name"]
        check(re.fullmatch(POD,name))
        job=kube.job_for(name.split("-")[2])
        check(security.is_admin(user) or (security.can_manage_clusters(user) and
              job["metadata"]["labels"]["factory.d00s.org/owner"]==security.owner_id(user)))
        return kube.pod_log(name)
    if op=="submit":
        with LOCK:
            return submit(user,**args)
    check(security.is_admin(user))
    if op=="edge":
        req=urllib.request.Request("http://127.0.0.1:9081/execute",data=json.dumps(args["parts"]).encode())
        with urllib.request.urlopen(req,timeout=135) as response:
            return json.load(response)
    if op=="ai":
        with LOCK:
            return ai_control.command(args["action"])
    if op=="access":
        check(all(type(args[key]) is bool for key in ("approved","clusters","security")))
        changed=kube.update_access_record(administrator=user,**args)
        identifier=uuid.uuid4().hex[:12]
        kube.audit(identifier, dict(schema=1, job_id=identifier,action="access-update",profile="identity",
             owner_sub=user["sub"],owner=user["preferred_username"],target_sub=changed["subject"],
             target_user=changed["username"],submitted_at=dt.datetime.now(dt.timezone.utc).isoformat(),
             status="succeeded",entitlements={k:changed[k] for k in ("approved","clusters","security")}))
        return changed
    if op=="quota":
        data=args['policy']
        old=kube.policy()
        check(all(type(v) is int and 1<=v<=10 for v in [data['default_user_cluster_limit'],*data.get('user_overrides',{}).values()]))
        old.update(default_user_cluster_limit=data['default_user_cluster_limit'],user_overrides=data.get('user_overrides',{}))
        return kube.update_policy(old)
    raise PermissionError()
