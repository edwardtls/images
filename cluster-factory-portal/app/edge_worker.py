"""Loopback-only worker. The control process has neither this key nor an SSH mount."""
import ipaddress
import json
import re
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .edge_security import ssh_command


def allowed(parts):
    if parts in (["egress", "status"], ["ps5", "list"]):
        return True
    if len(parts) == 3 and parts[:2] == ["security", "delete"]:
        try:
            return "%" not in parts[2] and str(ipaddress.ip_address(parts[2])) == parts[2]
        except ValueError:
            return False
    if len(parts) == 4 and parts[:2] == ["egress", "set"]:
        return bool(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", parts[2])) and parts[3] in ("on","off")
    if len(parts) == 3 and parts[0] == "ps5" and parts[1] in ("report", "generate"):
        return bool(re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}",parts[2])) or parts[1:] == ["report","latest"]
    return False


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers["Content-Length"])
            if self.path != "/execute" or not 1 <= length <= 512:
                raise ValueError()
            parts = json.loads(self.rfile.read(length))
            if not isinstance(parts, list) or not all(isinstance(s,str) for s in parts) or not allowed(parts):
                raise ValueError()
            data = subprocess.run(ssh_command(*parts), check=True, capture_output=True, timeout=130).stdout
            json.loads(data)
        except Exception:
            self.send_error(400)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9081), Handler).serve_forever()
