"""Relay Lateo POC: directory prekey e code unidirezionali opache.

Solo stdlib, stato in memoria e bind su loopback. Il relay non possiede chiavi
private e non interpreta il contenuto dei blob. Non è un relay Internet-ready:
mancano anti-spam, limiti evoluti, persistenza e autorizzazione della directory.
"""
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .serialization import relay_json_dumps, relay_json_loads

MAX_BODY = 8 * 1024 * 1024


class State:
    def __init__(self):
        self.bundles = {}   # channel -> {"static": dict, "opks": list}
        self.queues = {}    # qid -> {"write", "read", "msgs": [blob]}
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    state: State = None

    def _send(self, code: int, obj):
        body = relay_json_dumps(obj)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self) -> dict:
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > MAX_BODY:
            raise ValueError("dimensione richiesta non valida")
        obj = relay_json_loads(self.rfile.read(n))
        if not isinstance(obj, dict):
            raise ValueError("body JSON non valido")
        return obj

    def log_message(self, *args):
        pass

    @staticmethod
    def _token_equal(expected: str, supplied: str | None) -> bool:
        return supplied is not None and hmac.compare_digest(expected, supplied)

    def do_PUT(self):
        try:
            path = urlsplit(self.path).path
            body = self._json_body()
            if path.startswith("/b/"):
                channel = path[3:]
                if not channel or set(body) != {"static", "opks"}:
                    return self._send(400, {"err": "bundle non valido"})
                with self.state.lock:
                    self.state.bundles[channel] = body
                self._send(200, {"ok": True})
            elif path.startswith("/q/"):
                qid = path[3:]
                if not qid or set(body) != {"write", "read"}:
                    return self._send(400, {"err": "coda non valida"})
                with self.state.lock:
                    if qid in self.state.queues:
                        return self._send(409, {"err": "coda già esistente"})
                    self.state.queues[qid] = {
                        "write": body["write"], "read": body["read"], "msgs": []
                    }
                self._send(200, {"ok": True})
            else:
                self._send(404, {"err": "not found"})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send(400, {"err": str(exc)})

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path.startswith("/b/"):
            channel = parsed.path[3:]
            consume = parse_qs(parsed.query).get("opk", ["1"])[0] != "0"
            with self.state.lock:
                bundle = self.state.bundles.get(channel)
                if not bundle:
                    return self._send(404, {"err": "bundle sconosciuto"})
                opk = None
                if consume and bundle["opks"]:
                    opk = bundle["opks"].pop(0)
                out = {"static": bundle["static"], "opk": opk}
            self._send(200, out)
        elif parsed.path.startswith("/q/"):
            qid = parsed.path[3:]
            with self.state.lock:
                queue = self.state.queues.get(qid)
                if not queue or not self._token_equal(
                    queue["read"], self.headers.get("X-Token")
                ):
                    return self._send(403, {"err": "token non valido"})
                msgs, queue["msgs"] = queue["msgs"], []
            self._send(200, {"msgs": msgs})
        else:
            self._send(404, {"err": "not found"})

    def do_POST(self):
        try:
            path = urlsplit(self.path).path
            body = self._json_body()
            if not path.startswith("/q/"):
                return self._send(404, {"err": "not found"})
            qid = path[3:]
            if set(body) != {"blob"} or not isinstance(body["blob"], str):
                return self._send(400, {"err": "blob non valido"})
            with self.state.lock:
                queue = self.state.queues.get(qid)
                if not queue or not self._token_equal(
                    queue["write"], self.headers.get("X-Token")
                ):
                    return self._send(403, {"err": "token non valido"})
                queue["msgs"].append(body["blob"])
            self._send(200, {"ok": True})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send(400, {"err": str(exc)})


class RelayServer(ThreadingHTTPServer):
    daemon_threads = True


def start(port: int = 8787) -> RelayServer:
    state = State()
    handler = type("H", (Handler,), {"state": state})
    srv = RelayServer(("127.0.0.1", port), handler)
    srv.state = state
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    print("Relay Lateo POC su http://127.0.0.1:8787 (CTRL+C per uscire)")
    try:
        start()
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
