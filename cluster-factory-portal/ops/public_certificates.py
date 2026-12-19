"""Publish certificate metadata only. Never fetch TLS Secrets or private keys."""
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509

ROOT = Path("/etc/letsencrypt")
CM = "cluster-factory-public-certificates"
KUBE = ["/usr/local/bin/kubectl", "--context=d00s-admin@d00s", "--request-timeout=25s"]


def run(*args, data=None):
    return subprocess.check_output(args, input=data, text=True).strip()


def get(*args):
    return json.loads(run(*KUBE, "get", *args, "-o", "json"))


def epoch(value):
    return int(datetime.fromisoformat(value).timestamp()) if value else None


def timer_value(key, unit="certbot.timer"):
    return run("systemctl", "show", unit, "-p", key, "--value")


def timer_date(key):
    value = timer_value(key)
    return int(run("date", "-d", value, "+%s")) if value and value != "n/a" else None


def edge():
    configs = {p.stem: p for p in (ROOT / "renewal").glob("*.conf")}
    names = set(configs) | {p.name for p in (ROOT / "live").iterdir() if p.is_dir()}
    for name in sorted(names):
        settings = {}
        if name in configs:
            for line in configs[name].read_text().splitlines():
                key, _, value = line.partition("=")
                settings[key.strip()] = value.strip()
        path = ROOT / "live" / name / "cert.pem"
        row = dict(owner="Certbot", location="Atlantis / " + name, names=[name],
                   managed=name in configs, authority=urlsplit(settings.get("server", "")).hostname or "Unknown",
                   method=settings.get("authenticator", "No configuration"), history=[])
        if not path.exists():
            yield dict(row, problem="Missing certificate")
            continue
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        start = int(cert.not_valid_before_utc.timestamp())
        end = int(cert.not_valid_after_utc.timestamp())
        issuer = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        if issuer:
            row["authority"] = issuer[0].value
        row.update(start=start, end=end, names=cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) or [name])
        if name in configs and "renew_before_expiry" not in settings:
            lifetime = end - start
            row["trigger"] = end - lifetime // (2 if lifetime < 864000 else 3)
        if "renew_before_expiry" in settings:
            row["override"] = settings["renew_before_expiry"]
        if row["method"] == "webroot":
            row["method"] = "HTTP-01 via webroot"
        if settings.get("manual_auth_hook", "").endswith("/auth_hook.sh"):
            row["method"] = "DNS-01 via hook"
        for old in (ROOT / "archive" / name).glob("cert[0-9]*.pem"):
            leaf = x509.load_pem_x509_certificate(old.read_bytes())
            issued = int(leaf.not_valid_before_utc.timestamp())
            if issued < start:
                row["history"].append(issued)
        yield row


def cluster():
    issuers = {}
    for obj in get("clusterissuers,issuers", "-A")["items"]:
        acme = obj["spec"].get("acme")
        if acme:
            host = urlsplit(acme["server"]).hostname
            meta = obj["metadata"]
            issuers[meta.get("namespace"), meta["name"]] = host
    for obj in get("certificates.cert-manager.io", "-A")["items"]:
        spec, meta, status = obj["spec"], obj["metadata"], obj.get("status", {})
        ns, ref = meta["namespace"], spec["issuerRef"]
        host = issuers.get((None if ref.get("kind") == "ClusterIssuer" else ns, ref["name"]))
        if not host:
            continue
        conditions = {c["type"]: c["status"] for c in status.get("conditions", [])}
        problem = ""
        if conditions.get("Issuing") == "True":
            problem = "Issuing"
        elif conditions.get("Ready") != "True" or status.get("lastFailureTime"):
            problem = "Check issuer"
        yield dict(owner="cert-manager", location=ns + " / " + meta["name"], managed=True,
                   names=spec.get("dnsNames") or [spec.get("commonName") or meta["name"]],
                   authority="Let's Encrypt" if host == "acme-v02.api.letsencrypt.org" else host,
                   method=ref["name"], revision=status.get("revision"), problem=problem,
                   start=epoch(status.get("notBefore")), end=epoch(status.get("notAfter")),
                   trigger=epoch(status.get("renewalTime")), history=[])


def main():
    if get("ns", "kube-system")["metadata"]["uid"] != "e5462259-19b2-47d7-9e38-c6f5c95e0e34":
        raise RuntimeError("Unexpected cluster")
    rows = list(edge()) + list(cluster())
    old = run(*KUBE, "-n", "factory", "get", "cm", CM, "--ignore-not-found", "-o", "json")
    previous = json.loads(json.loads(old)["data"]["inventory.json"])["rows"] if old else []
    lookup = {(r["owner"], r["location"]): r for r in previous}
    for row in rows:
        prior = lookup.get((row["owner"], row["location"]), {})
        dates = set(row["history"] + prior.get("history", []))
        if prior.get("start") and prior["start"] != row.get("start"):
            dates.add(prior["start"])
        row["history"] = sorted(dates - {row.get("start")}, reverse=True)[:12]
    snapshot = dict(rows=rows, observed=int(time.time()), timer=timer_value("ActiveState"),
                    result=timer_value("Result", "certbot.service"),
                    last=timer_date("LastTriggerUSec"), upcoming=timer_date("NextElapseUSecRealtime"))
    if sys.argv[1:] == ["--preview"]:
        print(json.dumps(snapshot))
        return
    obj = dict(apiVersion="v1", kind="ConfigMap", metadata=dict(namespace="factory", name=CM),
               data={"inventory.json": json.dumps(snapshot)})
    run(*KUBE, "apply", "--server-side", "--field-manager=factory-pki", "-f", "-", data=json.dumps(obj))


if __name__ == "__main__":
    main()
