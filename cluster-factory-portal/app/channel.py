"""Private mTLS transport. Only the controller talks to Kubernetes for the web process."""
import http.client
import json
import os
import ssl
from flask import has_request_context, session

ENABLED = bool(os.getenv("FACTORY_CHANNEL"))
WEB = os.getenv("FACTORY_CHANNEL") == "web"
HOST = "controller.factory-control.svc"


def context(server=False):
    mode = ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH
    ctx = ssl.create_default_context(mode, cafile="/peer/ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain("/channel/tls.crt", "/channel/tls.key")
    return ctx


def call(operation, **fields):
    from .kube import KubeError
    grant = session.get("grant", "") if has_request_context() else ""
    client = http.client.HTTPSConnection(HOST, 9443, timeout=145, context=context())
    try:
        client.request("POST", "/operation", json.dumps(dict(op=operation, grant=grant, args=fields)),
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        data = response.read()
        if response.status == 409:
            raise ValueError("Request rejected by the controller")
        if response.status != 200:
            raise KubeError(response.status, "Factory controller rejected " + operation)
        return json.loads(data)
    finally:
        client.close()
