from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

import yaml
from . import channel
import base64
EXECUTION=os.getenv("FACTORY_EXECUTION","factory")

NAMESPACE = os.getenv("POD_NAMESPACE", "factory")
WORKER_IMAGE = os.environ["WORKER_IMAGE"]
SSH_SECRET = os.getenv("SSH_SECRET", "cluster-factory-portal-ssh")
SSH_CONFIG = os.getenv("SSH_CONFIG", "cluster-factory-expiry-ssh")
TTL_RE = re.compile(r"^[1-9][0-9]*[hdw]$")
OPENSHIFT_MAX_TTL_HOURS = 672
JOB_ID_RE = re.compile(r"^[a-f0-9]{12}$")
ACCESS_RESOURCE_RE = re.compile(r"^factory-access-[a-f0-9]{20}$")
API = f"https://{os.environ.get('KUBERNETES_SERVICE_HOST', 'kubernetes.default.svc')}:{os.environ.get('KUBERNETES_SERVICE_PORT_HTTPS', '443')}"
TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"


class KubeError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def api(method: str, path: str, payload: Any = None, query: dict | None = None,
        content_type="application/json") -> Any:
    if channel.WEB:
        if method!="GET":
            raise PermissionError("web cannot modify Kubernetes")
        return channel.call("read",path=path,query=query)
    if query:
        path += "?" + urllib.parse.urlencode(query)
    data = json.dumps(payload).encode() if payload is not None else None
    token = open(TOKEN_PATH, encoding="utf-8").read().strip()
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=45, context=ssl.create_default_context(cafile=CA_PATH)) as response:
            body = response.read()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        raise KubeError(exc.code, exc.read().decode(errors="replace")) from exc


def ns_path(resource: str, name: str | None = None, group="api/v1") -> str:
    ns = EXECUTION if resource in ("jobs","pods") else NAMESPACE
    path = f"/{group}/namespaces/{urllib.parse.quote(ns)}/{resource}"
    return path + (f"/{urllib.parse.quote(name)}" if name else "")


def labels(selector: str) -> list[dict]:
    return api("GET", ns_path("configmaps"), query={"labelSelector": selector}).get("items", [])


def read_json_configmap(name: str, key: str, fallback: Any) -> Any:
    try:
        return json.loads(api("GET", ns_path("configmaps", name)).get("data", {}).get(key, ""))
    except (KubeError, json.JSONDecodeError):
        return fallback


def policy() -> dict:
    return read_json_configmap("cluster-factory-portal-policy", "policy.json", {
        "default_user_cluster_limit": 1, "user_overrides": {}, "max_ttl_regular": "7d"})


def inventory() -> dict:
    return read_json_configmap("cluster-factory-portal-inventory", "inventory.json", {
        "updated_at": None, "clusters": {}, "proxmox": {"status": "awaiting-observer"}})


def versions() -> dict:
    catalog = yaml.safe_load(api("GET", ns_path("configmaps", "cluster-factory-version-catalog"))["data"]["catalog.yml"])
    candidates = json.loads(api("GET", ns_path("configmaps", "cluster-factory-version-candidates"))["data"]["candidates.json"])
    result = {}
    for name, stable in catalog["components"].items():
        values = [{"value": str(stable["stable"]), "tested": bool(stable.get("tested"))}]
        candidate = candidates.get("components", {}).get(name, {}).get("candidate")
        if candidate and str(candidate) != values[0]["value"]:
            values.append({"value": str(candidate), "tested": False})
        result[name] = values
    return result


def profiles() -> dict:
    return json.loads(api("GET", ns_path("configmaps", "cluster-factory-portal-config"))["data"]["profiles.json"])


def visible_profiles(admin: bool) -> dict:
    return {name: config for name, config in profiles().items() if admin or not config.get("admin_only")}


def openshift_request_error(control_planes: int, workers: int, storage: str, ttl_hours: int) -> str | None:
    if not ((control_planes == 3 and 2 <= workers <= 6) or (control_planes, workers) == (1, 2)):
        return "OpenShift requires 3 control planes and 2 to 6 workers, or 1 control plane and 2 workers"
    if storage != "ceph":
        return "OpenShift requires Ceph storage"
    if ttl_hours > OPENSHIFT_MAX_TTL_HOURS:
        return "OpenShift TTL is limited to 4 weeks"
    return None


def rke2_request_error(control_planes: int, workers: int) -> str | None:
    if control_planes not in {1, 3, 5} or workers not in {3, 4, 5, 6}:
        return "Rancher/RKE2 requires 1, 3 or 5 control planes and 3 to 6 workers"
    return None


def terminal(job: dict) -> bool:
    status = job.get("status", {})
    return bool(status.get("completionTime") or status.get("failed"))


def active_jobs(include_finished=False) -> list[dict]:
    jobs = api("GET", ns_path("jobs", group="apis/batch/v1"),
               query={"labelSelector": "app.kubernetes.io/name=cluster-factory-job"}).get("items", [])
    active = [job for job in jobs if include_finished or not terminal(job)]
    known = {job["metadata"]["labels"]["factory.d00s.org/job-id"] for job in jobs}
    for request_cm in labels("factory.d00s.org/type=request"):
        job_id = request_cm["metadata"]["labels"].get("factory.d00s.org/job-id")
        if job_id and job_id not in known:
            active.append(pending_operation(request_cm))
    return active


def cluster_records() -> list[dict]:
    records = []
    for configmap in labels("factory.d00s.org/type=cluster-record"):
        try:
            record = json.loads(configmap["data"]["record.json"])
            record["resource_name"] = configmap["metadata"]["name"]
            records.append(record)
        except (KeyError, json.JSONDecodeError):
            continue
    return records


def access_resource_name(subject: str) -> str:
    if not subject:
        raise ValueError("Keycloak subject is required")
    return "factory-access-" + hashlib.sha256(subject.encode()).hexdigest()[:20]


def validated_access_record(configmap: dict, expected_subject: str | None = None) -> dict | None:
    try:
        record = json.loads(configmap["data"]["record.json"])
        subject = record["subject"]
        resource_name = configmap["metadata"]["name"]
        if (record.get("schema") != 1 or not isinstance(subject, str) or not subject
                or resource_name != access_resource_name(subject)
                or (expected_subject is not None and subject != expected_subject)
                or any(not isinstance(record.get(key), bool)
                       for key in ("approved", "clusters", "security"))):
            return None
        record["resource_name"] = resource_name
        return record
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def access_record(subject: str) -> dict | None:
    try:
        configmap = api("GET", ns_path("configmaps", access_resource_name(subject)))
        return validated_access_record(configmap, subject)
    except KubeError as exc:
        if exc.status == 404:
            return None
        raise


def access_records() -> list[dict]:
    records = []
    for configmap in labels("factory.d00s.org/type=access-record"):
        record = validated_access_record(configmap)
        if record:
            records.append(record)
    return sorted(records, key=lambda item: (
        bool(item.get("approved")), str(item.get("requested_at", "")),
        str(item.get("username", "")).lower()))


def ensure_access_request(user: dict, source_ip: str, *, legacy_user: bool = False) -> dict:
    existing = access_record(user["sub"])
    if existing:
        return existing
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    record = {
        "schema": 1,
        "subject": user["sub"],
        "username": user.get("preferred_username") or "unknown",
        "email": user.get("email") or "",
        "source_ip": source_ip,
        "requested_at": now,
        "approved": legacy_user,
        "clusters": legacy_user,
        "security": legacy_user,
        "updated_at": now if legacy_user else None,
        "updated_by": "legacy-group-migration" if legacy_user else None,
    }
    name = access_resource_name(user["sub"])
    body = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {
                "factory.d00s.org/type": "access-record",
                "factory.d00s.org/status": "approved" if legacy_user else "pending",
            },
        },
        "data": {"record.json": json.dumps(record, sort_keys=True)},
    }
    try:
        api("POST", ns_path("configmaps"), body)
    except KubeError as exc:
        if exc.status != 409:
            raise
        return access_record(user["sub"]) or record
    record["resource_name"] = name
    return record


def update_access_record(resource_name: str, *, approved: bool, clusters: bool,
                         security: bool, administrator: dict) -> dict:
    if channel.WEB:
        return channel.call("access", resource_name=resource_name,approved=approved,clusters=clusters,security=security)
    if not ACCESS_RESOURCE_RE.fullmatch(resource_name):
        raise ValueError("Invalid access record identifier")
    configmap = api("GET", ns_path("configmaps", resource_name))
    record = validated_access_record(configmap)
    if not record or record["resource_name"] != resource_name:
        raise ValueError("Invalid access record")
    if not approved:
        clusters = False
        security = False
    record.update({
        "approved": approved,
        "clusters": approved and clusters,
        "security": approved and security,
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "updated_by": administrator.get("preferred_username") or "factory-admin",
    })
    api("PATCH", ns_path("configmaps", resource_name), {
        "metadata": {"labels": {
            "factory.d00s.org/status": "approved" if approved else "pending",
        }},
        "data": {"record.json": json.dumps(record, sort_keys=True)},
    }, content_type="application/merge-patch+json")
    record["resource_name"] = resource_name
    return record


def quota_for(user: dict) -> int:
    current = policy()
    return int(current.get("user_overrides", {}).get(user["sub"], current.get("default_user_cluster_limit", 1)))


def deletion_request(profile: str) -> dict:
    """Build a validated teardown request for an imported factory cluster."""
    selected = {component: choices[0]["value"] for component, choices in versions().items()}
    return {
        "name": profile, "profile": profile,
        "portal_owner": "factory-system",
        "kubernetes_version": selected.pop("kubernetes"),
        "calico_version": selected.pop("calico"),
        "containerd_version": selected.pop("containerd"),
        "argo_chart_version": selected.pop("argocd_chart"),
        "topology": {"control_planes": 1, "workers": 0},
        "storage": {"mode": "both"},
        "addons": {"monitoring": False, "metrics_server": False, "test_nginx": False},
        "lifecycle": {"ttl": "24h", "retain_data_on_expiry": False},
        "versions": selected, "failure_policy": "rollback",
    }


def claim_profile(profile: str, holder: str) -> None:
    body = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
            "metadata": {"name": f"factory-profile-{profile}", "namespace": NAMESPACE,
                         "labels": {"app.kubernetes.io/name": "cluster-factory-lock"}},
            "spec": {"holderIdentity": holder, "acquireTime": dt.datetime.now(dt.timezone.utc).isoformat(),
                     "leaseDurationSeconds": 10800}}
    try:
        api("POST", ns_path("leases", group="apis/coordination.k8s.io/v1"), body)
    except KubeError as exc:
        if exc.status == 409:
            raise ValueError(f"Profile {profile} is already claimed by another job") from exc
        raise


def release_profile(profile: str) -> None:
    try:
        api("DELETE", ns_path("leases", f"factory-profile-{profile}", group="apis/coordination.k8s.io/v1"),
            {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
    except KubeError as exc:
        if exc.status != 404:
            raise


def audit(job_id: str, record: dict) -> None:
    body = {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": f"factory-audit-{job_id}", "namespace": NAMESPACE,
                         "labels": {"factory.d00s.org/type": "audit", "factory.d00s.org/action": record["action"]}},
            "data": {"record.json": json.dumps(record, sort_keys=True)}}
    api("POST", ns_path("configmaps"), body)


def patch_audit(job_id: str, changes: dict) -> None:
    name = f"factory-audit-{job_id}"
    configmap = api("GET", ns_path("configmaps", name))
    record = json.loads(configmap["data"]["record.json"]); record.update(changes)
    api("PATCH", ns_path("configmaps", name), {"data": {"record.json": json.dumps(record, sort_keys=True)}},
        content_type="application/merge-patch+json")


def submit(action: str, request_data: dict, user: dict, source_ip: str) -> str:
    if channel.WEB:
        return channel.call("submit",action=action,data=request_data,source_ip=source_ip)
    profile = request_data["profile"]; job_id = uuid.uuid4().hex[:12]; claim_profile(profile, job_id)
    try:
        spec_name = f"factory-request-{job_id}"; owner = hashlib.sha256(user["sub"].encode()).hexdigest()[:20]
        job_name = f"factory-{action}-{job_id}"
        audit(job_id, {"schema": 1, "job_id": job_id, "job_name": job_name, "action": action,
                       "profile": profile, "owner_sub": user["sub"], "owner": user.get("preferred_username"),
                       "source_ip": source_ip, "submitted_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                       "status": "submitted", "request": request_data})
        labels_map = {"factory.d00s.org/type": "request", "factory.d00s.org/action": action,
                      "factory.d00s.org/profile": profile, "factory.d00s.org/owner": owner,
                      "factory.d00s.org/job-id": job_id}
        api("POST", ns_path("configmaps"), {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": spec_name, "namespace": NAMESPACE, "labels": labels_map,
                         "annotations": {"factory.d00s.org/owner-name": user.get("preferred_username", "unknown")}},
            "data": {"request.yaml": yaml.safe_dump({"cluster_request": request_data}, sort_keys=False)}})
        return job_id
    except Exception:
        release_profile(profile); raise


def pending_operation(configmap: dict) -> dict:
    labels_map = dict(configmap["metadata"].get("labels", {}))
    labels_map["app.kubernetes.io/name"] = "cluster-factory-job"
    return {"apiVersion": "factory.d00s.org/v1", "kind": "PendingFactoryRequest",
            "metadata": {"name": configmap["metadata"]["name"], "labels": labels_map}, "status": {}}


def config_bytes(request_data):
    return yaml.safe_dump({"cluster_request":request_data},sort_keys=False).encode()


def dispatch_pending() -> None:
    running_deletion = any(
        job.get("metadata", {}).get("labels", {}).get("factory.d00s.org/action") == "delete"
        for job in api("GET", ns_path("jobs", group="apis/batch/v1"),
                       query={"labelSelector": "app.kubernetes.io/name=cluster-factory-job"}).get("items", [])
        if not terminal(job))
    for request_cm in labels("factory.d00s.org/type=request"):
        metadata = request_cm["metadata"]
        if metadata.get("annotations", {}).get("factory.d00s.org/dispatched-at"):
            continue
        labels_map = metadata.get("labels", {})
        job_id = labels_map.get("factory.d00s.org/job-id", "")
        action = labels_map.get("factory.d00s.org/action", "")
        profile = labels_map.get("factory.d00s.org/profile", "")
        if action == "delete" and running_deletion:
            continue
        try:
            if (not JOB_ID_RE.fullmatch(job_id)
                    or action not in {"create", "delete", "ttl"}
                    or profile not in profiles()):
                raise ValueError("unsafe request metadata")
            document = yaml.safe_load(request_cm["data"]["request.yaml"])
            request_data = document["cluster_request"]
            if request_data.get("profile") != profile or request_data.get("name") != profile:
                raise ValueError("request profile mismatch")
            job_labels = {"app.kubernetes.io/name": "cluster-factory-job",
                          "factory.d00s.org/action": action, "factory.d00s.org/profile": profile,
                          "factory.d00s.org/owner": labels_map["factory.d00s.org/owner"],
                          "factory.d00s.org/job-id": job_id}
            container = {"name": "runner", "image": WORKER_IMAGE, "imagePullPolicy": "IfNotPresent",
            "command": ["python3", "-m", "app.job_runner"],
            "env": [{"name": "FACTORY_ACTION", "value": action}, {"name": "FACTORY_JOB_ID", "value": job_id},
                    {"name": "FACTORY_PROFILE", "value": profile},
                    {"name": "FACTORY_RETAIN_DATA", "value": str(request_data.get("retain_data", False)).lower()}],
            "resources": {"requests": {"cpu": "20m", "memory": "32Mi"},
                          "limits": {"cpu": "500m", "memory": "256Mi"}},
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": [{"name": "request", "mountPath": "/request", "readOnly": True},
                             {"name": "ssh-key", "mountPath": "/ssh", "readOnly": True},
                             {"name": "ssh-config", "mountPath": "/ssh-config", "readOnly": True},
                             {"name": "tmp", "mountPath": "/tmp"}]}
            pod_spec = {"serviceAccountName": "cluster-factory-runner", "automountServiceAccountToken": False,
            "restartPolicy": "Never", "imagePullSecrets": [{"name": "cluster-factory-portal-harbor"}],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
                                "seccompProfile": {"type": "RuntimeDefault"}}, "containers": [container],
            "volumes": [{"name": "request", "configMap": {"name": metadata["name"], "defaultMode": 256}},
                        {"name": "ssh-key", "secret": {"secretName": SSH_SECRET, "defaultMode": 288}},
                        {"name": "ssh-config", "configMap": {"name": SSH_CONFIG, "defaultMode": 292}},
                        {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]}
            job = {"apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": f"factory-{action}-{job_id}", "namespace": EXECUTION, "labels": job_labels,
                         "annotations": {"factory.d00s.org/owner-name": metadata.get("annotations", {}).get(
                             "factory.d00s.org/owner-name", "unknown")}},
            "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 10800, "ttlSecondsAfterFinished": 604800,
                     "template": {"metadata": {"labels": job_labels}, "spec": pod_spec}}}
            if EXECUTION != NAMESPACE:
                # The execution namespace has no access to the request store.
                # Transfer only the validated non-secret cluster specification.
                container["env"].append({"name":"FACTORY_SPEC","value":base64.b64encode(
                    config_bytes(request_data)).decode("ascii")})
                container["volumeMounts"] = [v for v in container["volumeMounts"] if v["name"]!="request"]
                pod_spec["volumes"] = [v for v in pod_spec["volumes"] if v["name"]!="request"]
            try:
                api("POST", ns_path("jobs", group="apis/batch/v1"), job)
            except KubeError as exc:
                if exc.status != 409:
                    raise
            api("PATCH", ns_path("configmaps", metadata["name"]),
                {"metadata": {"annotations": {"factory.d00s.org/dispatched-at":
                    dt.datetime.now(dt.timezone.utc).isoformat()}}}, content_type="application/merge-patch+json")
            if action == "delete":
                running_deletion = True
        except (KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
            api("PATCH", ns_path("configmaps", metadata["name"]),
                {"metadata": {"annotations": {"factory.d00s.org/dispatch-error": str(exc)[:200]}}},
                content_type="application/merge-patch+json")
            release_profile(profile)
            if JOB_ID_RE.fullmatch(job_id):
                try:
                    patch_audit(job_id, {"status": "rejected", "reconciled": True,
                                         "completed_at": dt.datetime.now(dt.timezone.utc).isoformat()})
                except KubeError:
                    pass
            api("DELETE", ns_path("configmaps", metadata["name"]),
                {"apiVersion": "v1", "kind": "DeleteOptions"})


def job_for(job_id: str) -> dict:
    items = api("GET", ns_path("jobs", group="apis/batch/v1"),
                query={"labelSelector": f"factory.d00s.org/job-id={job_id}"}).get("items", [])
    if not items:
        raise KeyError(job_id)
    return items[0]


def operation_for(job_id: str) -> dict:
    try:
        return job_for(job_id)
    except KeyError:
        try:
            return pending_operation(api("GET", ns_path("configmaps", f"factory-request-{job_id}")))
        except KubeError as exc:
            if exc.status == 404:
                raise KeyError(job_id) from exc
            raise


def pods_for_job(name: str) -> list[dict]:
    return api("GET", ns_path("pods"), query={"labelSelector": f"job-name={name}"}).get("items", [])


def pod_log_request(name: str):
    path = ns_path("pods", name) + "/log?" + urllib.parse.urlencode({"timestamps": "true"})
    token = open(TOKEN_PATH, encoding="utf-8").read().strip()
    # The Kubernetes log subresource returns text/plain, but its API handler
    # rejects an explicit text/plain Accept header with HTTP 406. Let the
    # client send its default */* negotiation instead.
    return urllib.request.Request(API + path, headers={"Authorization": f"Bearer {token}"})


def pod_log(name: str) -> str:
    if channel.WEB:
        return channel.call("log",name=name)
    req = pod_log_request(name)
    with urllib.request.urlopen(req, timeout=45, context=ssl.create_default_context(cafile=CA_PATH)) as response:
        return response.read().decode(errors="replace")


def pod_log_chunks(name: str, chunk_size: int = 65536):
    if channel.WEB:
        yield pod_log(name).encode()
        return
    req = pod_log_request(name)
    with urllib.request.urlopen(req, timeout=45, context=ssl.create_default_context(cafile=CA_PATH)) as response:
        while chunk := response.read(chunk_size):
            yield chunk


def reconcile() -> None:
    jobs = api("GET", ns_path("jobs", group="apis/batch/v1"),
               query={"labelSelector": "app.kubernetes.io/name=cluster-factory-job"}).get("items", [])
    for job in jobs:
        if not terminal(job): continue
        labels_map = job["metadata"]["labels"]
        job_id = labels_map["factory.d00s.org/job-id"]; profile = labels_map["factory.d00s.org/profile"]
        action = labels_map["factory.d00s.org/action"]; succeeded = bool(job.get("status", {}).get("succeeded"))
        try:
            existing = json.loads(api("GET", ns_path("configmaps", f"factory-audit-{job_id}"))["data"]["record.json"])
            if existing.get("reconciled"): continue
            patch_audit(job_id, {"status": "succeeded" if succeeded else "failed",
                                 "completed_at": dt.datetime.now(dt.timezone.utc).isoformat()})
        except KubeError:
            release_profile(profile); continue
        if succeeded:
            record = json.loads(api("GET", ns_path("configmaps", f"factory-audit-{job_id}"))["data"]["record.json"])
            cluster_name = f"factory-cluster-{profile}"
            if action == "create":
                ttl = record["request"]["lifecycle"]["ttl"]; amount, unit = int(ttl[:-1]), ttl[-1]
                delta = {"h": dt.timedelta(hours=amount), "d": dt.timedelta(days=amount),
                         "w": dt.timedelta(weeks=amount)}[unit]
                profile_config = profiles()[profile]
                test_url = (f"https://test.apps.{profile_config['domain']}"
                            if profile_config.get("platform") == "openshift"
                            else profile_config["url"])
                cluster = {"profile": profile, "owner_sub": record["owner_sub"], "owner": record["owner"],
                    "created_at": record["completed_at"],
                    "expires_at": (dt.datetime.now(dt.timezone.utc) + delta).isoformat(),
                    "url": profile_config["url"], "test_url": test_url,
                    "argocd_url": profile_config.get("argocd_url", f"https://argo.apps.{profile_config['domain']}"),
                    **({} if profile_config.get("platform") == "openshift"
                       else {"forgejo_url": f"https://git.apps.d00s.org/factory/{profile}"}),
                    "request": record["request"], "managed_by_portal": True}
                body = {"apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": cluster_name, "namespace": NAMESPACE,
                                     "labels": {"factory.d00s.org/type": "cluster-record"}},
                        "data": {"record.json": json.dumps(cluster, sort_keys=True)}}
                try: api("POST", ns_path("configmaps"), body)
                except KubeError as exc:
                    if exc.status == 409:
                        api("PATCH", ns_path("configmaps", cluster_name), {"data": body["data"]},
                            content_type="application/merge-patch+json")
                    else: raise
            elif action == "delete":
                try: api("DELETE", ns_path("configmaps", cluster_name), {"apiVersion": "v1", "kind": "DeleteOptions"})
                except KubeError as exc:
                    if exc.status != 404: raise
            else:
                configmap = api("GET", ns_path("configmaps", cluster_name))
                cluster = json.loads(configmap["data"]["record.json"])
                ttl = record["request"]["lifecycle"]["ttl"]
                amount, unit = int(ttl[:-1]), ttl[-1]
                delta = {"h": dt.timedelta(hours=amount), "d": dt.timedelta(days=amount),
                         "w": dt.timedelta(weeks=amount)}[unit]
                cluster["request"]["lifecycle"]["ttl"] = ttl
                cluster["expires_at"] = (
                    dt.datetime.fromisoformat(record["completed_at"]).astimezone(dt.timezone.utc) + delta
                ).isoformat()
                api("PATCH", ns_path("configmaps", cluster_name),
                    {"data": {"record.json": json.dumps(cluster, sort_keys=True)}},
                    content_type="application/merge-patch+json")
        release_profile(profile); patch_audit(job_id, {"reconciled": True})
        try:
            api("DELETE", ns_path("configmaps", f"factory-request-{job_id}"),
                {"apiVersion": "v1", "kind": "DeleteOptions"})
        except KubeError as exc:
            if exc.status != 404:
                raise


def update_policy(payload: dict) -> None:
    if channel.WEB:
        return channel.call("quota",policy=payload)
    api("PATCH", ns_path("configmaps", "cluster-factory-portal-policy"),
        {"data": {"policy.json": json.dumps(payload, sort_keys=True)}}, content_type="application/merge-patch+json")
