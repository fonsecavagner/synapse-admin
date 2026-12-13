"""Minimal, privacy-preserving health endpoints for Synapse Admin."""
from __future__ import annotations
import hmac, json, logging, os, socket, sqlite3, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

REQUIRED_TABLES = {"users", "audit_logs", "clients", "machines", "accesses"}
MAX_RESPONSE = 256

def is_loopback(bind):
    try: return bind.lower() == "localhost" or __import__("ipaddress").ip_address(bind).is_loopback
    except ValueError: return False

def readiness(database_path, streamlit_port=8501, connect_timeout=0.5):
    """Return generic ready/unready result; never expose DB or network details."""
    try:
        path = Path(database_path).resolve()
        uri = "file:" + path.as_posix() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=1) as conn:
            check = conn.execute("PRAGMA quick_check").fetchone()
            if not check or check[0] != "ok": return False
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not REQUIRED_TABLES.issubset(tables): return False
        with socket.create_connection(("127.0.0.1", int(streamlit_port)), timeout=connect_timeout): pass
        return True
    except Exception: return False

class HealthHTTPServer(HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    def __init__(self, server_address, handler, database_path, streamlit_port, token):
        self.database_path = database_path
        self.streamlit_port = int(streamlit_port)
        self.token = token or ""
        super().__init__(server_address, handler)

class HealthHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""
    def log_message(self, format, *args):
        # Deliberately omit request path/query, headers, client IP and exception detail.
        logging.getLogger("synapse_health").info(json.dumps({"event":"http_request","status":int(args[1]) if len(args)>1 and str(args[1]).isdigit() else 0}))
    def _respond(self, status, body):
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_RESPONSE: encoded = b'{"status":"error"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try: self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError): pass
    def _route(self):
        if self.command != "GET":
            self._respond(405, {"status":"error"}); return
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment or parsed.path not in ("/health/live", "/health/ready"):
            self._respond(404, {"status":"error"}); return
        token = self.server.token
        if token:
            supplied = self.headers.get("Authorization", "")
            expected = "Bearer " + token
            if not hmac.compare_digest(supplied, expected):
                self._respond(401, {"status":"unauthorized"}); return
        if parsed.path == "/health/live":
            self._respond(200, {"status":"live"}); return
        ok = readiness(self.server.database_path, self.server.streamlit_port)
        self._respond(200 if ok else 503, {"status":"ready" if ok else "unready"})
    do_GET = _route
    def do_HEAD(self): self._respond(405, {"status":"error"})
    def do_POST(self): self._respond(405, {"status":"error"})
    def do_PUT(self): self._respond(405, {"status":"error"})
    def do_DELETE(self): self._respond(405, {"status":"error"})

def create_server(database_path=None, bind=None, port=None, token=None, streamlit_port=None):
    database_path = database_path if database_path is not None else os.environ.get("DATABASE_PATH", "")
    bind = bind if bind is not None else os.environ.get("SYNAPSE_HEALTH_BIND", "127.0.0.1")
    port = int(port if port is not None else os.environ.get("SYNAPSE_HEALTH_PORT", "8765"))
    token = token if token is not None else os.environ.get("SYNAPSE_HEALTH_TOKEN", "")
    streamlit_port = int(streamlit_port if streamlit_port is not None else os.environ.get("PORT", "8501"))
    if not database_path: raise ValueError("DATABASE_PATH is required")
    if not 0 <= port <= 65535 or not 1 <= streamlit_port <= 65535: raise ValueError("invalid port")
    if not is_loopback(bind) and not token: raise ValueError("non-loopback bind requires token")
    return HealthHTTPServer((bind, port), HealthHandler, database_path, streamlit_port, token)

def main():
    if load_dotenv is not None:
        load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
    if not os.environ.get("DATABASE_PATH"):
        os.environ["DATABASE_PATH"] = str(Path(__file__).resolve().parent / "dados_clientes.sqlite3")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    server = create_server()
    logging.getLogger("synapse_health").info(json.dumps({"event":"health_server_started"}))
    try: server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__ == "__main__": main()
