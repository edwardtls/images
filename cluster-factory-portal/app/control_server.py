"""Small private controller API with rotating workload certificates."""
import json
import ssl
import logging
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from . import channel, kube, operations


class Handler(BaseHTTPRequestHandler):
    def handle(self):
        self.connection.settimeout(150)
        super().handle()

    def log_message(self, *args):
        pass

    def do_POST(self):
        client,op="unknown","unknown"
        try:
            client=dict(a for part in self.connection.getpeercert()["subject"] for a in part)["commonName"]
            n=int(self.headers["Content-Length"])
            if self.path!="/operation" or not 1<=n<=65536:
                raise PermissionError()
            payload=json.loads(self.rfile.read(n))
            op=payload["op"]
            result=operations.operations(client,op,payload["args"],payload["grant"])
            body=json.dumps(result).encode()
            status=200
        except kube.KubeError as e:
            status=e.status
        except (ValueError,TypeError,KeyError):
            status=409
        except PermissionError:
            status=403
        except Exception as e:
            logging.error("controller failure: %s",type(e).__name__)
            status=502
        if status!=200 or op not in ("read","log"):
            logging.info("workload=%s operation=%r status=%s",client,str(op)[:32],status)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        if status==200:
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    request_queue_size=64

    def finish_request(self,request,address):
        request.settimeout(8)
        try:
            conn=channel.context(server=True).wrap_socket(request,server_side=True)
        except (ssl.SSLError, ConnectionError, TimeoutError):
            return  # Includes TCP readiness probes.
        with conn:
            Handler(conn,address,self)


def run():
    Server(("0.0.0.0",9443),Handler).serve_forever()
