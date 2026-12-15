"""Dedicated HTTP/HTTPS ingestion and asymmetric enrollment API for Synapse Go agents."""
from __future__ import annotations

import json
import ipaddress
import logging
import os
import sqlite3
import ssl
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

from monitoring_notifications import dispatch_monitoring_alerts
from telemetry import (
    DEFAULT_RETENTION_DAYS,
    enroll_agent,
    ensure_monitoring_schema,
    ingest_encrypted_telemetry,
    open_telemetry_db,
    utc_now_iso,
)

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
RATE_WINDOW_SECONDS = 60
RATE_MAX_ENROLL_PER_IP = 30
RATE_MAX_INGEST_PER_IP = 300


class _RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = defaultdict(list)

    def allow(self, key: str, limit: int, window: int = RATE_WINDOW_SECONDS) -> bool:
        now_t = time.monotonic()
        cutoff = now_t - window
        with self._lock:
            bucket = [t for t in self._hits[key] if t >= cutoff]
            if len(bucket) >= limit:
                self._hits[key] = bucket
                return False
            bucket.append(now_t)
            self._hits[key] = bucket
            return True


class AgentHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        handler,
        database_path: str | Path,
        encryption_key: str,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ):
        self.database_path = str(Path(database_path).resolve())
        self.fernet = Fernet(encryption_key.strip().encode("utf-8"))
        self.retention_days = max(1, int(retention_days))
        self.rate_limiter = _RateLimiter()
        super().__init__(server_address, handler)


def _open_main_db(database_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(database_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    ensure_monitoring_schema(conn)
    return conn


def _record_audit(conn: sqlite3.Connection, action: str, entity_id: Any, details: dict) -> None:
    try:
        conn.execute(
            "INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(NULL,'synapse-agent',?,?,?,?,?)",
            (action, "agent", str(entity_id), json.dumps(details, separators=(",", ":")), utc_now_iso()),
        )
    except sqlite3.OperationalError:
        pass


def _create_monitoring_alert_if_needed(
    conn: sqlite3.Connection,
    machine_id: int,
    client_id: int,
    previous_status: str,
    new_status: str,
) -> None:
    if new_status not in ("WARN", "CRIT") or previous_status == new_status:
        return
    try:
        machine = conn.execute(
            "SELECT m.name, COALESCE(NULLIF(c.company,''), c.name) AS client_label FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.id=?",
            (machine_id,),
        ).fetchone()
        if not machine:
            return
        stamp = utc_now_iso()
        dedupe_key = f"monitoring:{machine_id}:{new_status}:{stamp[:13]}"
        level_label = "CRÍTICO" if new_status == "CRIT" else "ATENÇÃO"
        title = f"Monitoramento ({level_label}): {machine['name']}"
        body = f"{machine['client_label']} · Máquina {machine['name']} mudou para estado {level_label}."
        for account in conn.execute("SELECT id,role,module_permissions,restrict_clients FROM users WHERE active=1"):
            allowed = account["role"] == "admin"
            if not allowed:
                try:
                    perms = json.loads(account["module_permissions"] or "{}")
                except (TypeError, json.JSONDecodeError):
                    perms = {}
                allowed = isinstance(perms, dict) and perms.get("monitoring") in ("view", "edit")
            if allowed and account["role"] != "admin" and account["restrict_clients"]:
                scoped = conn.execute(
                    "SELECT 1 FROM user_client_scopes WHERE user_id=? AND client_id=?",
                    (account["id"], client_id),
                ).fetchone()
                allowed = bool(scoped)
            if allowed:
                conn.execute(
                    "INSERT OR IGNORE INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(?,?,?,?, 'Monitoramento',?,?)",
                    (account["id"], dedupe_key, title[:200], body[:1000], stamp, stamp[:10]),
                )
    except sqlite3.OperationalError:
        pass


def _dispatch_external_alerts_async(database_path: str, fernet: Fernet, result: dict) -> None:
    has_machine_change = result.get("previous_status") != result.get("overall_status")
    snmp_changes = result.get("snmp_transitions") or []
    if not has_machine_change and not snmp_changes:
        return

    def _worker() -> None:
        conn = None
        try:
            conn = _open_main_db(database_path)
            row = conn.execute(
                "SELECT m.name AS machine_name, COALESCE(NULLIF(c.company,''), c.name) AS client_label "
                "FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.id=?",
                (int(result["machine_id"]),),
            ).fetchone()
            if not row:
                return
            with open_telemetry_db(database_path) as tconn:
                if has_machine_change:
                    dispatch_monitoring_alerts(
                        conn, tconn, fernet,
                        machine_id=int(result["machine_id"]),
                        client_id=int(result["client_id"]),
                        client_label=str(row["client_label"]),
                        target_name=str(row["machine_name"]),
                        previous_status=str(result.get("previous_status") or ""),
                        new_status=str(result["overall_status"]),
                        alerts=result.get("alerts") or [],
                        summary=result.get("summary") or {},
                        target_kind="machine",
                    )
                for st_change in snmp_changes:
                    s_alerts = (
                        [{"severity": st_change["new_status"], "message": st_change["error"] or f"Status SNMP alterado para {st_change['new_status']}."}]
                        if st_change["new_status"] != "OK"
                        else []
                    )
                    dispatch_monitoring_alerts(
                        conn, tconn, fernet,
                        machine_id=int(result["machine_id"]),
                        client_id=int(result["client_id"]),
                        client_label=str(row["client_label"]),
                        target_name=f"{st_change['target_name']} ({st_change['target_host']})",
                        previous_status=str(st_change.get("previous_status") or ""),
                        new_status=str(st_change["new_status"]),
                        alerts=s_alerts,
                        target_kind="snmp",
                    )
                tconn.commit()
        except Exception:
            pass
        finally:
            if conn is not None:
                conn.close()

    threading.Thread(target=_worker, daemon=True).start()


class AgentHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, format, *args):
        logging.getLogger("synapse_agent_api").info(
            json.dumps(
                {
                    "event": "agent_http_request",
                    "status": int(args[1]) if len(args) > 1 and str(args[1]).isdigit() else 0,
                }
            )
        )

    def _respond(self, status: int, body: dict) -> None:
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json_body(self) -> dict | None:
        raw_len = self.headers.get("Content-Length", "")
        try:
            length = int(raw_len)
        except ValueError:
            self._respond(411, {"error": "content_length_required"})
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self._respond(413, {"error": "payload_too_large"})
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            self._respond(400, {"error": "invalid_json"})
            return None
        if not isinstance(parsed, dict):
            self._respond(400, {"error": "invalid_json_object"})
            return None
        return parsed

    def do_GET(self):
        self._respond(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urlsplit(self.path)
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if parsed.query or parsed.fragment:
            self._respond(404, {"error": "not_found"})
            return
        if parsed.path == "/api/agent/v1/enroll":
            if not self.server.rate_limiter.allow(f"enroll:{client_ip}", RATE_MAX_ENROLL_PER_IP):
                self._respond(429, {"error": "rate_limited"})
                return
            body = self._read_json_body()
            if body is None:
                return
            conn = _open_main_db(self.server.database_path)
            try:
                result = enroll_agent(conn, self.server.fernet, body)
                _record_audit(
                    conn,
                    "AGENT_ENROLL",
                    result["machine_id"],
                    {
                        "agent_uuid": result["agent_uuid"],
                        "key_generation": result["key_generation"],
                        "key_fingerprint": result["key_fingerprint"],
                    },
                )
                conn.commit()
                public_response = {
                    "agent_uuid": result["agent_uuid"],
                    "key_generation": result["key_generation"],
                    "server_x25519_pub": result["server_x25519_pub"],
                    "server_ed25519_pub": result["server_ed25519_pub"],
                    "hkdf_salt": result["hkdf_salt"],
                    "interval_seconds": result["interval_seconds"],
                    "key_fingerprint": result["key_fingerprint"],
                    "signature": result["signature"],
                }
                self._respond(200, public_response)
            except PermissionError as exc:
                conn.rollback()
                self._respond(403, {"error": str(exc)})
            except ValueError as exc:
                conn.rollback()
                self._respond(400, {"error": str(exc)})
            except Exception:
                conn.rollback()
                self._respond(500, {"error": "internal_error"})
            finally:
                conn.close()
            return

        if parsed.path == "/api/agent/v1/ingest":
            if not self.server.rate_limiter.allow(f"ingest:{client_ip}", RATE_MAX_INGEST_PER_IP):
                self._respond(429, {"error": "rate_limited"})
                return
            body = self._read_json_body()
            if body is None:
                return
            conn = _open_main_db(self.server.database_path)
            try:
                with open_telemetry_db(self.server.database_path) as tconn:
                    result = ingest_encrypted_telemetry(
                        conn,
                        tconn,
                        self.server.fernet,
                        body,
                        retention_days=self.server.retention_days,
                    )
                _create_monitoring_alert_if_needed(
                    conn,
                    result["machine_id"],
                    result["client_id"],
                    result["previous_status"],
                    result["overall_status"],
                )
                conn.commit()
                _dispatch_external_alerts_async(self.server.database_path, self.server.fernet, result)
                self._respond(
                    200,
                    {
                        "status": "ok",
                        "nonce": result["nonce"],
                        "ciphertext": result["ciphertext"],
                        "server_signature": result.get("server_signature", ""),
                    },
                )
            except PermissionError as exc:
                conn.rollback()
                code = str(exc)
                status = 403 if code in ("agent_revoked", "agent_not_enrolled", "key_generation_mismatch") else 401
                self._respond(status, {"error": code})
            except ValueError as exc:
                conn.rollback()
                self._respond(400, {"error": str(exc)})
            except Exception:
                conn.rollback()
                self._respond(500, {"error": "internal_error"})
            finally:
                conn.close()
            return

        self._respond(404, {"error": "not_found"})

    def do_HEAD(self):
        self._respond(405, {"error": "method_not_allowed"})

    def do_PUT(self):
        self._respond(405, {"error": "method_not_allowed"})

    def do_DELETE(self):
        self._respond(405, {"error": "method_not_allowed"})


def create_agent_server(
    database_path: str | Path | None = None,
    encryption_key: str | None = None,
    bind: str | None = None,
    port: int | None = None,
    retention_days: int | None = None,
    cert_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> AgentHTTPServer:
    database_path = database_path if database_path is not None else os.environ.get("DATABASE_PATH", "")
    encryption_key = encryption_key if encryption_key is not None else os.environ.get("APP_ENCRYPTION_KEY", "")
    bind = bind if bind is not None else os.environ.get("SYNAPSE_AGENT_API_BIND", "127.0.0.1")
    port = int(port if port is not None else os.environ.get("SYNAPSE_AGENT_API_PORT", "8766"))
    retention_days = int(
        retention_days if retention_days is not None else os.environ.get("SYNAPSE_TELEMETRY_RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS))
    )
    if not database_path:
        raise ValueError("DATABASE_PATH is required")
    if not encryption_key.strip():
        raise ValueError("APP_ENCRYPTION_KEY is required")
    if not 0 <= port <= 65535:
        raise ValueError("invalid port")

    try:
        is_loopback = ipaddress.ip_address(bind).is_loopback
    except ValueError:
        is_loopback = bind.strip().lower() == "localhost"
    cert_exists = bool(cert_path and Path(cert_path).is_file())
    key_exists = bool(key_path and Path(key_path).is_file())
    if cert_exists != key_exists:
        raise ValueError("Both TLS certificate and private key must be provided and readable")
    if not is_loopback and not (cert_exists and key_exists):
        raise ValueError("TLS certificate and private key are required when the agent API binds to a non-loopback address")

    server = AgentHTTPServer((bind, port), AgentHandler, database_path, encryption_key, retention_days=retention_days)
    if cert_exists and key_exists:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    if load_dotenv is not None:
        load_dotenv(base_dir / ".env", override=False)
    if not os.environ.get("DATABASE_PATH"):
        os.environ["DATABASE_PATH"] = str(base_dir / "dados_clientes.sqlite3")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    use_tls = os.environ.get("SYNAPSE_AGENT_API_TLS", "1").strip() != "0"
    cert = os.environ.get("TLS_CERT_PATH", str(base_dir / "tls" / "server.crt")) if use_tls else None
    key = os.environ.get("TLS_KEY_PATH", str(base_dir / "tls" / "server.key")) if use_tls else None
    server = create_agent_server(cert_path=cert, key_path=key)
    logging.getLogger("synapse_agent_api").info(json.dumps({"event": "agent_api_started"}))
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
