# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Narrow bridge for issuing HttpOnly session cookies and tracking user activity.

The caller owns server construction, binding and TLS. This module never starts a
listener implicitly; activity updates only touch the matching active auth session.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from http.cookies import SimpleCookie
from database import connect, Error, default_database_target
from session_logging import configure_session_logger, log_session_event
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections.abc import Callable
from urllib.parse import parse_qs, quote, urlsplit

AUTH_COOKIE_NAME = "synapse_admin_session_v2"
DASHBOARD_VIEWER_COOKIE_AGE = 365 * 24 * 60 * 60
MAX_BODY_BYTES = 4096
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,256}$")
_TAB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
TAB_LEASE_SECONDS = 180
CONNECTION_TIMEOUT_SECONDS = 10
MAX_CONCURRENT_CONNECTIONS = 32
# Defesa ativa: limite de requisições POST por IP (janela de 60 s). O cliente
# legítimo envia ~1 /activity por aba a cada ~30 s e 1 /tab a cada 60 s.
DEFAULT_MAX_REQUESTS_PER_MINUTE = 120


class _PerIpRateLimiter:
    """Janela fixa de 60 s por IP, em memória do processo do gateway."""

    def __init__(self, limit: int, window_seconds: float = 60.0):
        self.limit = max(0, int(limit))
        self.window = float(window_seconds)
        self._lock = threading.Lock()
        self._state: dict[str, tuple[float, int]] = {}

    def allow(self, ip: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            start, count = self._state.get(ip, (now, 0))
            if now - start >= self.window:
                start, count = now, 0
            count += 1
            self._state[ip] = (start, count)
            if len(self._state) > 4096:
                stale = [k for k, (st, _c) in self._state.items() if now - st >= self.window]
                for k in stale:
                    self._state.pop(k, None)
            return count <= self.limit


def session_cookie_header(token: str, max_age: int | None, secure: bool = True,
                          cookie_name: str = AUTH_COOKIE_NAME) -> str:
    """Build a safe browser-session cookie; optional Max-Age is supported for legacy callers."""
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise ValueError("invalid session token")
    if not isinstance(cookie_name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", cookie_name):
        raise ValueError("invalid cookie name")
    if max_age is not None and (isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0):
        raise ValueError("invalid cookie age")
    pieces = [f"{cookie_name}={quote(token, safe='-_')}", "Path=/"]
    if max_age is not None:
        pieces.append(f"Max-Age={max_age}")
    pieces.extend(("HttpOnly", "SameSite=Strict"))
    if secure:
        pieces.append("Secure")
    return "; ".join(pieces)


def expired_cookie_header(secure: bool = True, cookie_name: str = AUTH_COOKIE_NAME) -> str:
    if not isinstance(cookie_name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", cookie_name):
        raise ValueError("invalid cookie name")
    pieces = [f"{cookie_name}=", "Path=/", "Max-Age=0", "HttpOnly", "SameSite=Strict"]
    if secure:
        pieces.append("Secure")
    return "; ".join(pieces)


def session_cookie_max_age(idle_timeout_minutes: int, dashboard_viewer: bool = False,
                           no_idle_expiration: bool = False) -> int:
    """Return a bounded cookie age matching the app's idle-session policy."""
    if dashboard_viewer and no_idle_expiration:
        return DASHBOARD_VIEWER_COOKIE_AGE
    try:
        minutes = int(idle_timeout_minutes)
    except (TypeError, ValueError):
        minutes = 15
    return max(60, min(35 * 60, minutes * 60))


def validate_session(database_path: str, token: str, now: float | None = None) -> int | None:
    """Return cookie Max-Age for a valid active session, else None. Never writes."""
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    try:
        conn = connect(database_path or default_database_target(), timeout=2, schema="app")
        try:
            row = conn.execute(
                    "SELECT s.last_activity,u.active,u.idle_timeout_minutes,"
                    "u.dashboard_viewer,u.dashboard_viewer_no_idle_expiration "
                    "FROM app.auth_sessions s JOIN app.users u ON u.id=s.user_id WHERE s.session_hash=%s",
                    (digest,),
                ).fetchone()
        finally:
            conn.close()
    except (Error, OSError, ValueError, RuntimeError) as exc:
        log_session_event("session_db", "error", reason="validate_session", error_type=type(exc).__name__, throttle_seconds=60)
        return None
    if not row or not row["active"]:
        return None
    try:
        last_activity = float(row["last_activity"])
    except (TypeError, ValueError):
        return None
    no_idle = bool(row["dashboard_viewer"] and row["dashboard_viewer_no_idle_expiration"])
    age = session_cookie_max_age(row["idle_timeout_minutes"], bool(row["dashboard_viewer"]), no_idle)
    if not no_idle and (time.time() if now is None else now) - last_activity >= age:
        return None
    return age


def touch_session_activity(database_path: str, token: str, now: float | None = None) -> int | None:
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    stamp = time.time() if now is None else float(now)
    try:
        conn = connect(database_path or default_database_target(), timeout=2, schema="app")
        try:
            row = conn.execute("SELECT s.last_activity,u.active,u.idle_timeout_minutes,u.dashboard_viewer,u.dashboard_viewer_no_idle_expiration FROM app.auth_sessions s JOIN app.users u ON u.id=s.user_id WHERE s.session_hash=%s", (digest,)).fetchone()
            if not row or not row["active"]:
                return None
            try:
                last_activity = float(row["last_activity"])
            except (TypeError, ValueError):
                return None
            no_idle = bool(row["dashboard_viewer"] and row["dashboard_viewer_no_idle_expiration"])
            age = session_cookie_max_age(row["idle_timeout_minutes"], bool(row["dashboard_viewer"]), no_idle)
            if not no_idle and stamp - last_activity >= age:
                return None
            conn.execute("UPDATE app.auth_sessions SET last_activity=%s WHERE session_hash=%s", (stamp, digest))
            conn.commit()
            return age
        finally:
            conn.close()
    except (Error, OSError, ValueError, RuntimeError) as exc:
        log_session_event("session_db", "error", reason="touch_activity", error_type=type(exc).__name__, throttle_seconds=60)
        return None


def initialize_tab_lease_schema(database_path: str) -> None:
    """Create the lease table once during gateway startup, never in request/reaper loops."""
    conn = connect(database_path or default_database_target(), timeout=2, schema="app")
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS app.auth_session_tabs (session_hash TEXT NOT NULL, tab_hash TEXT NOT NULL, lease_until DOUBLE PRECISION NOT NULL, PRIMARY KEY(session_hash,tab_hash))")
        conn.commit()
    finally:
        conn.close()


def record_tab_lease(database_path: str, token: str, tab_id: str, *, now: float | None = None, lease_seconds: int = TAB_LEASE_SECONDS) -> bool:
    if not isinstance(tab_id, str) or not _TAB_ID_RE.fullmatch(tab_id) or validate_session(database_path, token, now=now) is None:
        return False
    session_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    tab_hash = hashlib.sha256(tab_id.encode("ascii")).hexdigest()
    stamp = time.time() if now is None else float(now)
    expiry = stamp + max(60, min(600, int(lease_seconds)))
    try:
        conn = connect(database_path or default_database_target(), timeout=2, schema="app")
        try:
            conn.execute("INSERT INTO app.auth_session_tabs(session_hash,tab_hash,lease_until) VALUES(%s,%s,%s) ON CONFLICT(session_hash,tab_hash) DO UPDATE SET lease_until=EXCLUDED.lease_until", (session_hash, tab_hash, expiry))
            conn.commit()
            return True
        finally:
            conn.close()
    except (Error, OSError, ValueError, RuntimeError) as exc:
        log_session_event("session_db", "error", reason="record_tab_lease", error_type=type(exc).__name__, throttle_seconds=60)
        return False


def revoke_sessions_without_live_tabs(database_path: str, *, now: float | None = None) -> int:
    stamp = time.time() if now is None else float(now)
    try:
        conn = connect(database_path or default_database_target(), timeout=2, schema="app")
        try:
            cur = conn.execute("DELETE FROM app.auth_sessions s WHERE EXISTS (SELECT 1 FROM app.auth_session_tabs t WHERE t.session_hash=s.session_hash GROUP BY t.session_hash HAVING MAX(t.lease_until) < %s)", (stamp,))
            conn.execute("DELETE FROM app.auth_session_tabs WHERE lease_until < %s", (stamp - 86400,))
            removed = max(0, cur.rowcount)
            conn.commit()
            return removed
        finally:
            conn.close()
    except (Error, OSError, ValueError, RuntimeError) as exc:
        log_session_event("session_db", "error", reason="reap_sessions", error_type=type(exc).__name__, throttle_seconds=60)
        return 0

def start_tab_lease_reaper(database_path: str, *, interval_seconds: int = 15):
    """Start a daemon thread that expires sessions after the final tab lease ends."""
    stop_event = threading.Event()

    def reap():
        while not stop_event.wait(max(5, int(interval_seconds))):
            revoke_sessions_without_live_tabs(database_path)

    thread = threading.Thread(target=reap, name="synapse-session-tab-reaper", daemon=True)
    thread.start()
    return stop_event, thread


def make_handler(database_path: str, allowed_origin: str, *, secure: bool = True,
                 cookie_name: str = AUTH_COOKIE_NAME, max_body_bytes: int = MAX_BODY_BYTES,
                 clock: Callable[[], float] = time.time):
    """Create a configured handler class. Caller controls server and bind address."""
    if not isinstance(allowed_origin, str) or not allowed_origin or allowed_origin == "*":
        raise ValueError("a single exact allowed origin is required")
    parsed_origin = urlsplit(allowed_origin)
    if (parsed_origin.scheme not in {"http", "https"} or not parsed_origin.netloc
            or parsed_origin.path not in {"", "/"} or parsed_origin.query or parsed_origin.fragment
            or parsed_origin.username or parsed_origin.password):
        raise ValueError("allowed_origin must be an exact HTTP(S) origin without path, query, or credentials")
    if max_body_bytes <= 0 or max_body_bytes > 65536:
        raise ValueError("max_body_bytes must be between 1 and 65536")

    class SessionCookieHandler(BaseHTTPRequestHandler):
        server_version = "Synapse"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Default logging includes request data; do not emit tokens or bodies.
            return

        def setup(self):
            self.request.settimeout(self.server.connection_timeout)
            super().setup()

        def handle_one_request(self):
            self._session_request_started = time.monotonic()
            return super().handle_one_request()

        def _log_session_response(self, status: int, payload: dict | None = None):
            path = urlsplit(self.path).path
            endpoint = path if path in {"/session", "/session-browser", "/activity", "/tab"} else "other"
            method = self.command if self.command in {"POST", "DELETE", "OPTIONS", "HEAD", "PUT", "GET"} else "OTHER"
            reason = payload.get("error") if isinstance(payload, dict) else None
            duration = int((time.monotonic() - getattr(self, "_session_request_started", time.monotonic())) * 1000)
            frequent_success = endpoint in {"/activity", "/tab"} and status < 400
            log_session_event(
                "session_http", "ok" if status < 400 else "denied",
                endpoint=endpoint, method=method, status=status, reason=reason,
                duration_ms=duration, throttle_seconds=300 if frequent_success else (30 if status >= 400 else 0),
            )

        def _rate_limited(self) -> bool:
            limiter = getattr(self.server, "rate_limiter", None)
            if limiter is None:
                return False
            if limiter.allow(self.client_address[0]):
                return False
            self._send(429, {"error": "rate_limited"})
            return True

        def _send(self, status: int, payload: dict | None = None, *, cors: bool = False,
                  cookie: str | None = None):
            body = json.dumps(payload or {}, separators=(",", ":")).encode("utf-8")
            self._log_session_response(status, payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if getattr(self.server, "secure_transport", False):
                self.send_header("Strict-Transport-Security", "max-age=15552000; includeSubDomains")
            if status == 429:
                self.send_header("Retry-After", "30")
            if cors:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _origin_ok(self):
            return self.headers.get("Origin") == allowed_origin

        def do_OPTIONS(self):
            if not self._origin_ok():
                self._send(403, {"error": "forbidden"})
                return
            self.send_response(204)
            self._log_session_response(204)
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            if self._rate_limited():
                return
            if self.path == "/session-browser":
                # Firefox privacy settings can reject Set-Cookie from an
                # embedded cross-origin fetch. A top-level form POST makes
                # issuance first-party while retaining exact-Origin checking
                # and keeping the bearer token out of URLs and access logs.
                if not self._origin_ok():
                    self._send(403, {"error": "forbidden"})
                    return
                if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    self._send(415, {"error": "unsupported_media_type"})
                    return
                raw_length = self.headers.get("Content-Length")
                if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
                    self._send(400, {"error": "invalid_request"})
                    return
                length = int(raw_length)
                if length > max_body_bytes:
                    self._send(413, {"error": "payload_too_large"})
                    return
                try:
                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        raise ValueError
                    fields = parse_qs(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=True)
                except (UnicodeDecodeError, ValueError):
                    self._send(400, {"error": "invalid_request"})
                    return
                if set(fields) != {"token"} or len(fields["token"]) != 1:
                    self._send(400, {"error": "invalid_request"})
                    return
                token = fields["token"][0]
                age = validate_session(database_path, token, now=clock())
                if age is None:
                    self._send(401, {"error": "invalid_session"})
                    return
                self._log_session_response(303)
                self.send_response(303)
                self.send_header("Location", allowed_origin + "/")
                # Keep the credential for this browser session only. The
                # database idle timer remains authoritative and is extended by
                # authenticated activity; reloads do not require a new login.
                self.send_header("Set-Cookie", session_cookie_header(token, None, secure, cookie_name))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/activity":
                if not self._origin_ok():
                    self._send(403, {"error": "forbidden"})
                    return
                cookie = SimpleCookie()
                try:
                    cookie.load(self.headers.get("Cookie", ""))
                    token = cookie[cookie_name].value if cookie_name in cookie else ""
                except (KeyError, TypeError, ValueError):
                    token = ""
                age = touch_session_activity(database_path, token, now=clock())
                if age is None:
                    self._send(401, {"error": "invalid_session"}, cors=True)
                    return
                self._send(200, {"ok": True}, cors=True,
                           cookie=session_cookie_header(token, None, secure, cookie_name))
                return
            if self.path == "/tab":
                if not self._origin_ok():
                    self._send(403, {"error": "forbidden"})
                    return
                if self.headers.get_content_type() != "application/json":
                    self._send(415, {"error": "unsupported_media_type"}, cors=True)
                    return
                raw_length = self.headers.get("Content-Length")
                if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
                    self._send(400, {"error": "invalid_request"}, cors=True)
                    return
                length = int(raw_length)
                if length > max_body_bytes:
                    self._send(413, {"error": "payload_too_large"}, cors=True)
                    return
                try:
                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        raise ValueError
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    self._send(400, {"error": "invalid_request"}, cors=True)
                    return
                cookie = SimpleCookie()
                try:
                    cookie.load(self.headers.get("Cookie", ""))
                    token = cookie[cookie_name].value if cookie_name in cookie else ""
                except (KeyError, TypeError, ValueError):
                    token = ""
                if not isinstance(data, dict) or set(data) != {"tab_id"} or not record_tab_lease(
                    database_path, token, data.get("tab_id"), now=clock()
                ):
                    self._send(401, {"error": "invalid_session"}, cors=True)
                    return
                self._send(200, {"ok": True}, cors=True)
                return
            if self.path != "/session":
                self._send(404, {"error": "not_found"})
                return
            if not self._origin_ok():
                self._send(403, {"error": "forbidden"})
                return
            if self.headers.get_content_type() != "application/json":
                self._send(415, {"error": "unsupported_media_type"})
                return
            raw_length = self.headers.get("Content-Length")
            if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
                self._send(400, {"error": "invalid_request"})
                return
            length = int(raw_length)
            if length > max_body_bytes:
                self._send(413, {"error": "payload_too_large"})
                return
            try:
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._send(400, {"error": "invalid_request"})
                return
            if not isinstance(data, dict) or set(data) != {"token"}:
                self._send(400, {"error": "invalid_request"})
                return
            token = data["token"]
            age = validate_session(database_path, token, now=clock())
            if age is None:
                self._send(401, {"error": "invalid_session"})
                return
            # Session lifetime is enforced by the server-side row. Keeping the
            # browser cookie non-persistent allows browser close to end login.
            cookie = session_cookie_header(token, None, secure, cookie_name)
            self._send(200, {"ok": True}, cors=True, cookie=cookie)

        def do_DELETE(self):
            if self._rate_limited():
                return
            if self.path != "/session":
                self._send(404, {"error": "not_found"})
                return
            if not self._origin_ok():
                self._send(403, {"error": "forbidden"})
                return
            self._send(200, {"ok": True}, cors=True,
                       cookie=expired_cookie_header(secure, cookie_name))

        def do_GET(self):
            self._send(405, {"error": "method_not_allowed"})

        def do_HEAD(self):
            self._send(405, {"error": "method_not_allowed"})

        def do_PUT(self):
            self._send(405, {"error": "method_not_allowed"})

    return SessionCookieHandler


def create_server(address, database_path: str, allowed_origin: str, *, secure: bool = True,
                  cookie_name: str = AUTH_COOKIE_NAME, max_body_bytes: int = MAX_BODY_BYTES,
                  clock: Callable[[], float] = time.time,
                  max_concurrent_connections: int = MAX_CONCURRENT_CONNECTIONS,
                  connection_timeout: float = CONNECTION_TIMEOUT_SECONDS,
                  max_requests_per_minute: int = DEFAULT_MAX_REQUESTS_PER_MINUTE) -> ThreadingHTTPServer:
    """Construct (but do not start) a server on exactly the caller-supplied address."""
    handler = make_handler(database_path, allowed_origin, secure=secure,
                           cookie_name=cookie_name, max_body_bytes=max_body_bytes, clock=clock)
    if isinstance(max_concurrent_connections, bool) or max_concurrent_connections < 1:
        raise ValueError("max_concurrent_connections must be positive")
    if connection_timeout <= 0:
        raise ValueError("connection_timeout must be positive")

    class BoundedThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = True

        def __init__(self, *args, **kwargs):
            self.connection_timeout = connection_timeout
            self.secure_transport = bool(secure)
            self.rate_limiter = _PerIpRateLimiter(max_requests_per_minute)
            self._connection_slots = threading.BoundedSemaphore(max_concurrent_connections)
            super().__init__(*args, **kwargs)

        def process_request(self, request, client_address):
            if not self._connection_slots.acquire(blocking=False):
                try:
                    request.settimeout(self.connection_timeout)
                    request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._connection_slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._connection_slots.release()

    return BoundedThreadingHTTPServer(address, handler)


def main(argv=None):
    """Run the explicitly configured gateway; no listener starts on module import."""
    import argparse
    import os
    import ssl

    parser = argparse.ArgumentParser(description="Synapse Admin HttpOnly session cookie gateway")
    parser.add_argument("--database", default=os.getenv("DATABASE_URL", default_database_target()))
    parser.add_argument("--bind", default=os.getenv("SESSION_COOKIE_GATEWAY_BIND", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("SESSION_COOKIE_GATEWAY_PORT", "8767")))
    parser.add_argument("--origin", default=os.getenv("SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN", ""))
    parser.add_argument("--cert", default=os.getenv("TLS_CERT_PATH", ""))
    parser.add_argument("--key", default=os.getenv("TLS_KEY_PATH", ""))
    args = parser.parse_args(argv)
    if not args.origin or args.origin == "*":
        parser.error("SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN must be an exact origin")
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    secure = bool(args.cert and args.key)
    if bool(args.cert) != bool(args.key):
        parser.error("both TLS certificate and private key are required")
    parsed_origin = urlsplit(args.origin)
    if secure and parsed_origin.scheme != "https":
        parser.error("TLS gateway requires an https:// allowed origin")
    if not secure and parsed_origin.scheme != "http":
        parser.error("gateway without TLS requires an http:// allowed origin")
    initialize_tab_lease_schema(args.database)
    server = create_server((args.bind, args.port), args.database, args.origin, secure=secure)
    reaper_stop, reaper_thread = start_tab_lease_reaper(args.database)
    configure_session_logger()
    log_session_event("gateway", "started", reason="listener_started")
    if secure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.options |= ssl.OP_NO_COMPRESSION
        try:
            context.set_ciphers(
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
            )
        except ssl.SSLError:
            pass
        context.load_cert_chain(args.cert, args.key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    elif args.bind not in {"127.0.0.1", "::1", "localhost"}:
        server.server_close()
        parser.error("gateway without TLS may bind only to loopback")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        reaper_stop.set()
        reaper_thread.join(timeout=2)
        server.shutdown()
        server.server_close()
        log_session_event("gateway", "stopped", reason="listener_stopped")


if __name__ == "__main__":
    main()
