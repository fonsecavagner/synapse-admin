# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Dedicated HTTP/HTTPS ingestion and asymmetric enrollment API for Synapse Go agents."""
from __future__ import annotations

import json
import hashlib
import secrets
import tempfile
import traceback
import ipaddress
import logging
import os

from collections import OrderedDict
from database import OperationalError, connect, default_database_target
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

from cryptography.fernet import Fernet

from agent_release import find_agent_release_asset, load_agent_release
from monitoring_notifications import dispatch_monitoring_alerts, flush_pending_monitoring_notifications
from monitoring_ticket_bridge import apply_monitoring_transition
from telemetry import (
    DEFAULT_RETENTION_DAYS,
    configured_telemetry_retention_days,
    enroll_agent,
    ensure_monitoring_schema,
    ingest_encrypted_telemetry,
    mark_monitoring_schema_ready,
    open_telemetry_db,
    utc_now_iso,
)
import log_paths

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_JSON_DEPTH = _env_int("SYNAPSE_AGENT_JSON_MAX_DEPTH", 24)
MAX_JSON_ITEMS = _env_int("SYNAPSE_AGENT_JSON_MAX_ITEMS", 20000)


def _json_within_limits(value, max_depth: int, max_items: int) -> bool:
    """Limita profundidade e número total de valores do JSON, sem recursão."""
    budget = max_items
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        for child in children:
            budget -= 1
            if budget < 0:
                return False
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))
    return True


RATE_WINDOW_SECONDS = 60
# Limites por IP por minuto; ajustáveis quando muitos agentes saem pelo mesmo IP
# (NAT corporativo, coletor compartilhado, testes de carga).
RATE_MAX_ENROLL_PER_IP = _env_int("SYNAPSE_AGENT_ENROLL_PER_IP_MIN", 30)
RATE_MAX_INGEST_PER_IP = _env_int("SYNAPSE_AGENT_INGEST_PER_IP_MIN", 300)
RATE_LIMITER_MAX_KEYS = 10_000
REQUEST_SOCKET_TIMEOUT_SECONDS = 15
REQUEST_BODY_TIMEOUT_SECONDS = 20
MAX_REQUEST_WORKERS = _env_int("SYNAPSE_AGENT_API_WORKERS", 32)
REQUEST_OVERLOAD_RETRY_AFTER_SECONDS = 2
MAX_ALERT_WORKERS = 8
INGEST_MAX_ATTEMPTS = 4
try:  # PostgreSQL
    from psycopg.errors import DeadlockDetected, SerializationFailure
    INGEST_RETRYABLE_ERRORS: tuple[type[BaseException], ...] = (DeadlockDetected, SerializationFailure)
except Exception:  # pragma: no cover
    INGEST_RETRYABLE_ERRORS = (type('_Never', (Exception,), {}),)
_alert_worker_slots = threading.BoundedSemaphore(MAX_ALERT_WORKERS)


class _RateLimiter:
    """Fixed-window limiter with bounded LRU shards and no global scans."""
    def __init__(self, max_keys: int = RATE_LIMITER_MAX_KEYS):
        self._shard_count = 16
        self._shards = [(threading.Lock(), OrderedDict()) for _ in range(self._shard_count)]
        self._max_per_shard = max(1, (max(1, int(max_keys)) + self._shard_count - 1) // self._shard_count)

    def allow(self, key: str, limit: int, window: int = RATE_WINDOW_SECONDS) -> bool:
        now = time.monotonic()
        idx = hash(key) % self._shard_count
        lock, entries = self._shards[idx]
        window_id = int(now // max(1, window))
        with lock:
            entry = entries.get(key)
            count = entry[1] if entry and entry[0] == window_id else 0
            if count >= limit:
                entries.move_to_end(key)
                return False
            entries[key] = (window_id, count + 1)
            entries.move_to_end(key)
            if len(entries) > self._max_per_shard:
                entries.popitem(last=False)
            return True


def _request_client_ip(handler) -> str:
    """Honor XFF only when the socket peer is explicitly trusted."""
    try:
        peer = ipaddress.ip_address(handler.client_address[0])
    except (ValueError, TypeError, IndexError):
        return "unknown"
    trusted = []
    for item in os.environ.get("SYNAPSE_AGENT_TRUSTED_PROXIES", "").split(","):
        try:
            if item.strip():
                trusted.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            logging.getLogger("synapse_agent_api").warning("invalid_trusted_proxy_network")
    if not any(peer in network for network in trusted):
        return str(peer)
    try:
        chain = [ipaddress.ip_address(x.strip()) for x in handler.headers.get("X-Forwarded-For", "").split(",")]
    except ValueError:
        return str(peer)
    for address in reversed(chain + [peer]):
        if not any(address in network for network in trusted):
            return str(address)
    return str(chain[0]) if chain else str(peer)


class _IngestExhausted(Exception):
    """Transação repetida sem sucesso por deadlock/serialização."""


def _ingest_with_retry(server, body):
    """Executa a ingestão com novas tentativas em deadlocks do PostgreSQL.

    A ingestão é idempotente (assinatura + sequência do agente), então repetir
    a transação inteira é seguro. Devolve (resultado, conexão aberta já
    commitada) para que a resposta seja enviada fora da transação.
    """
    last_exc: Exception | None = None
    for attempt in range(1, INGEST_MAX_ATTEMPTS + 1):
        conn = _open_main_db(server.database_path)
        try:
            with open_telemetry_db(server.database_path) as tconn:
                result = ingest_encrypted_telemetry(
                    conn, tconn, server.fernet, body, retention_days=server.retention_days,
                )
            if not result.get("snmp_test_only"):
                _create_monitoring_alert_if_needed(
                    conn, result["machine_id"], result["client_id"],
                    result["previous_status"], result["overall_status"],
                )
            conn.commit()
            return result, conn
        except INGEST_RETRYABLE_ERRORS as exc:
            last_exc = exc
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()
            time.sleep(0.05 * (2 ** attempt))
        except (PermissionError, ValueError) as exc:
            # O chamador decide como responder e fecha a conexão.
            try:
                exc._ingest_conn = conn  # type: ignore[attr-defined]
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                exc._ingest_conn = conn  # type: ignore[attr-defined]
            except Exception:
                pass
            raise
    logging.getLogger("synapse_agent_api").warning(
        json.dumps({"event": "agent_ingest_deadlock_exhausted", "attempts": INGEST_MAX_ATTEMPTS,
                    "error": type(last_exc).__name__ if last_exc else ""}, separators=(",", ":")))
    raise _IngestExhausted from last_exc


class AgentHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # A fila padrão do Python é 5: com dezenas de agentes simultâneos o kernel
    # descartava SYN e o handshake TLS estourava. 512 conexões pendentes.
    request_queue_size = _env_int("SYNAPSE_AGENT_API_BACKLOG", 512)

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    + f"Retry-After: {REQUEST_OVERLOAD_RETRY_AFTER_SECONDS}\r\n".encode("ascii")
                    + b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    tls_context = None  # definido por create_agent_server quando há TLS
    _conn_slots = threading.BoundedSemaphore(_env_int("SYNAPSE_AGENT_API_MAX_CONNECTIONS", 256))

    def get_request(self):
        """Aceita a conexão crua; o handshake TLS é feito na thread da requisição.

        O handshake no thread principal (comportamento padrão do SSLSocket)
        serializava todos os handshakes e derrubava centenas de agentes com
        "TLS handshake timeout" quando muitos reconectavam ao mesmo tempo.
        """
        sock, addr = self.socket.accept()
        if not self._conn_slots.acquire(blocking=False):
            # Conexões simultâneas acima do teto: fecha imediatamente para não
            # esgotar threads/processos; o agente tenta de novo com backoff.
            try:
                sock.close()
            except OSError:
                pass
            raise OSError("too many connections")
        if self.tls_context is not None:
            try:
                sock = self.tls_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            except OSError:
                try:
                    sock.close()
                except OSError:
                    pass
                raise
        return sock, addr

    def process_request_thread(self, request, client_address):
        try:
            if self.tls_context is not None:
                try:
                    request.settimeout(REQUEST_SOCKET_TIMEOUT_SECONDS)
                    request.do_handshake()
                except (ssl.SSLError, OSError):
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

    def close_request(self, request):
        try:
            super().close_request(request)
        finally:
            try:
                self._conn_slots.release()
            except ValueError:
                pass

    def __init__(
        self,
        server_address,
        handler,
        database_path: str | Path,
        encryption_key: str,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ):
        self.database_path = str(database_path)
        self.fernet = Fernet(encryption_key.strip().encode("utf-8"))
        self.retention_days = max(1, int(retention_days))
        self._request_slots = threading.BoundedSemaphore(MAX_REQUEST_WORKERS)
        self.agent_dist_dir = Path(os.environ.get("SYNAPSE_AGENT_UPDATE_DIR", Path(__file__).resolve().parent / "synapse-agent" / "dist")).resolve()
        self.rate_limiter = _RateLimiter()
        super().__init__(server_address, handler)


def _open_main_db(database_path: str):
    # The database adapter selects PostgreSQL and configures the app schema/search_path.
    conn = connect(database_path, timeout=15, schema="app")
    try:
        ensure_monitoring_schema(conn)
        conn.commit()
        mark_monitoring_schema_ready(conn)
        return conn
    except Exception:
        conn.close()
        raise



_INGEST_ERROR_LOG_LOCK = threading.Lock()
_INGEST_ERROR_LOG_MAX_BYTES = 2 * 1024 * 1024
_ingest_error_log_path_cache: Path | None = None


def ingest_error_log_path() -> Path:
    """Arquivo de diagnóstico da ingestão (traceback + erro do PostgreSQL)."""
    global _ingest_error_log_path_cache
    with _INGEST_ERROR_LOG_LOCK:
        if _ingest_error_log_path_cache is not None:
            return _ingest_error_log_path_cache
        candidates = []
        if os.environ.get("SYNAPSE_LOG_DIR"):
            candidates.append(Path(os.environ["SYNAPSE_LOG_DIR"]).expanduser())
        candidates.append(log_paths.log_dir())  # /var/log/synapse-admin (ou fallback)
        candidates.append(Path(__file__).resolve().parent / "logs")
        candidates.append(Path(tempfile.gettempdir()) / "synapse-admin-logs")
        for directory in candidates:
            try:
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                path = directory / "agent_ingest_errors.log"
                if path.exists():
                    os.chmod(path, 0o600)
                _ingest_error_log_path_cache = path
                return path
            except OSError:
                continue
        _ingest_error_log_path_cache = Path(tempfile.gettempdir()) / "agent_ingest_errors.log"
        return _ingest_error_log_path_cache


def _rotate_ingest_error_log(path: Path) -> None:
    try:
        if path.exists() and path.stat().st_size > _INGEST_ERROR_LOG_MAX_BYTES:
            for index in (2, 1):
                older = path.with_suffix(path.suffix + f".{index}")
                if older.exists():
                    older.replace(path.with_suffix(path.suffix + f".{index + 1}"))
            path.replace(path.with_suffix(path.suffix + ".1"))
    except OSError:
        pass


def log_ingest_failure(exc: BaseException, *, agent_uuid: str = "", seq: Any = None,
                       agent_os: str = "", agent_version: str = "", client_ip: str = "") -> str:
    """Registra a falha detalhada da ingestão e devolve uma referência curta (ref).

    A referência aparece na mensagem do agente ("internal_error (ref=...)") e
    identifica a entrada correspondente neste arquivo de log.
    """
    ref = secrets.token_hex(4)
    diag = getattr(exc, "diag", None)
    detail = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ref": ref,
        "error_type": type(exc).__name__,
        "error": str(exc)[:400],
    }
    if diag is not None:
        for key in ("sqlstate", "message_primary", "table_name", "column_name", "datatype_name", "constraint_name"):
            value = getattr(diag, key, "") or ""
            if value:
                detail[key] = str(value)[:200]
    if agent_uuid:
        detail["agent_uuid"] = str(agent_uuid)[:64]
    if seq is not None:
        detail["seq"] = seq
    if agent_os:
        detail["agent_os"] = str(agent_os)[:32]
    if agent_version:
        detail["agent_version"] = str(agent_version)[:32]
    if client_ip:
        detail["client_ip_hash"] = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:16]
    path = ingest_error_log_path()
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-6000:]
    try:
        with _INGEST_ERROR_LOG_LOCK:
            _rotate_ingest_error_log(path)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(detail, ensure_ascii=False, separators=(",", ":")) + "\n" + tb + "\n")
    except OSError:
        pass
    logging.getLogger("synapse_agent_api").error("agent_ingest_failed ref=%s %s", ref, json.dumps(detail, ensure_ascii=False))
    return ref


def _log_security_event(event: str, client_ip: str, **details) -> None:
    """Registra o IP de origem para o fail2ban; nunca interrompe a requisição."""
    try:
        from security_events import log_security_event
        log_security_event(event, client_ip, **details)
    except Exception:
        pass


def build_ingest_rejection_body(exc: PermissionError) -> dict:
    """Public rejection body for /api/agent/v1/ingest.

    Only non-secret diagnostics are attached: the server clock and the last
    sequence already accepted for this agent UUID, so a desynchronised agent
    can explain the failure and recover instead of retrying forever.
    """
    body: dict = {"error": str(exc)}
    server_last_seq = getattr(exc, "server_last_seq", None)
    if isinstance(server_last_seq, int) and server_last_seq >= 0:
        body["server_last_seq"] = server_last_seq
    server_time = getattr(exc, "server_time", None)
    agent_time = getattr(exc, "agent_time", None)
    tolerance = getattr(exc, "tolerance_seconds", None)
    if isinstance(server_time, int) and isinstance(agent_time, int):
        body["server_time"] = server_time
        body["agent_time"] = agent_time
        if isinstance(tolerance, int):
            body["tolerance_seconds"] = tolerance
    return body


def _record_audit(conn, action: str, entity_id, details: dict) -> None:
    try:
        conn.execute(
            "INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(NULL,'synapse-agent',%s,%s,%s,%s,%s)",
            (action, "agent", str(entity_id), json.dumps(details, separators=(",", ":")), utc_now_iso()),
        )
    except OperationalError:
        pass


def _create_monitoring_alert_if_needed(
    conn,
    machine_id: int,
    client_id: int,
    previous_status: str,
    new_status: str,
) -> None:
    if new_status not in ("WARN", "CRIT") or previous_status == new_status:
        return
    try:
        machine = conn.execute(
            "SELECT m.name, COALESCE(NULLIF(c.company,''), c.name) AS client_label FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.id=%s",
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
                    "SELECT 1 FROM user_client_scopes WHERE user_id=%s AND client_id=%s",
                    (account["id"], client_id),
                ).fetchone()
                allowed = bool(scoped)
            if allowed:
                conn.execute(
                    "INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(%s,%s,%s,%s,'Monitoramento',%s,%s) ON CONFLICT DO NOTHING",
                    (account["id"], dedupe_key, title[:200], body[:1000], stamp, stamp[:10]),
                )
    except OperationalError:
        pass


def _has_external_alert_transition(result: dict) -> bool:
    """Alert delivery is driven by transition records, never by persistent alerts in a sample."""
    return bool(
        result.get("previous_status") != result.get("overall_status")
        or result.get("snmp_transitions")
        or result.get("service_transitions")
        or result.get("security_events")
    )


def _external_alert_plan(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Traduz as transições de UM ciclo de telemetria em entregas de notificação.

    Eventos de segurança originados das avaliações SCA/VULN carregam ``item_name``
    (ex.: ``SCA [perfil]: ...`` ou ``VULN ...``) e são entregues como a transição daquele
    item monitorado, seguindo as mesmas regras de notificação e agrupamento dos
    demais itens. Quando o item já tem transição neste ciclo, o evento não gera
    uma segunda mensagem. Somente eventos sem item (Logs de Segurança do SO)
    mantêm o formato próprio por evento.
    """
    plan: list[dict[str, Any]] = []
    if result.get("previous_status") != result.get("overall_status"):
        plan.append({
            "kind": "machine", "target_kind": "machine", "target_name": "",
            "previous_status": str(result.get("previous_status") or ""),
            "new_status": str(result.get("overall_status") or ""),
            "alerts": result.get("alerts") or [], "summary": result.get("summary") or {},
        })
    for st_change in result.get("snmp_transitions") or []:
        s_alerts = (
            [{"severity": st_change["new_status"], "message": st_change["error"] or f"Status SNMP alterado para {st_change['new_status']}."}]
            if st_change["new_status"] != "OK"
            else []
        )
        plan.append({
            "kind": "snmp", "target_kind": "snmp",
            "target_name": f"{st_change['target_name']} ({st_change['target_host']})",
            "previous_status": str(st_change.get("previous_status") or ""),
            "new_status": str(st_change["new_status"]), "alerts": s_alerts,
            "snmp_target_name": str(st_change.get("target_name") or ""),
            "notification_host_id": int(st_change.get("target_machine_id") or result["machine_id"]),
        })
    transitioned_items: set[str] = set()
    for svc_change in result.get("service_transitions") or []:
        status = str(svc_change.get("new_status") or "UNKNOWN")
        service_name = str(svc_change.get("service_name") or "")
        transitioned_items.add(service_name)
        svc_alerts = ([{
            "severity": status,
            "level": status,
            "message": str(svc_change.get("message") or f"Estado do serviço alterado para {status}."),
            "code": f"service_transition:{service_name}",
        }] if status != "OK" else [])
        plan.append({
            "kind": "service", "target_kind": "service", "target_name": service_name or "Serviço",
            "service_name": service_name, "previous_status": str(svc_change.get("previous_status") or ""),
            "new_status": status, "alerts": svc_alerts,
        })
    for sec_event in result.get("security_events") or []:
        sec_status = str(sec_event.get("status") or "WARN").upper()
        if sec_status not in ("WARN", "CRIT"):
            continue
        event_id = int(sec_event.get("id") or 0)
        item_name = str(sec_event.get("item_name") or "")
        if item_name:
            if item_name in transitioned_items:
                continue  # já entregue como transição do item (mesmas regras/agrupamento)
            plan.append({
                "kind": "service", "target_kind": "service", "target_name": item_name,
                "service_name": item_name, "previous_status": "",
                "new_status": sec_status, "alerts": [{
                    "code": f"security_event:{event_id}",
                    "severity": sec_status,
                    "message": str(sec_event.get("summary") or "Novo evento de segurança reportado."),
                }],
            })
            continue
        plan.append({
            "kind": "security", "target_kind": "security",
            "target_name": f"· Logs de Segurança · Evento #{event_id}",
            "previous_status": "OK", "new_status": sec_status, "alerts": [{
                "code": f"security_event:{event_id}",
                "severity": sec_status,
                "message": str(sec_event.get("summary") or "Novo evento de segurança reportado."),
            }],
        })
    return plan


def _dispatch_external_alerts_async(database_path: str, fernet: Fernet, result: dict) -> None:
    if not _has_external_alert_transition(result):
        return
    plan = _external_alert_plan(result)
    if not plan:
        return
    if not _alert_worker_slots.acquire(blocking=False):
        logging.getLogger("synapse_agent_api").warning(
            json.dumps({"event": "external_alert_worker_capacity_reached"})
        )
        return

    def _worker() -> None:
        conn = None
        try:
            conn = _open_main_db(database_path)
            bridge_policy = _load_monitoring_ticket_bridge_policy(conn, fernet)
            row = conn.execute(
                "SELECT m.name AS machine_name, COALESCE(NULLIF(c.company,''), c.name) AS client_label "
                "FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.id=%s",
                (int(result["machine_id"]),),
            ).fetchone()
            if not row:
                return
            with open_telemetry_db(database_path) as tconn:
                def dispatch_and_link(**kwargs):
                    outcome = dispatch_monitoring_alerts(conn, tconn, fernet, **kwargs)
                    details = json.dumps({"alerts": kwargs.get("alerts") or [], "summary": kwargs.get("summary") or {}}, ensure_ascii=False, default=str)[:4000]
                    eligible = bool(outcome.get("queued") or outcome.get("sent_telegram") or outcome.get("sent_email"))
                    target_kind = str(kwargs.get("target_kind") or "machine")
                    rule_allows_ticket = bool(
                        bridge_policy.get("enabled")
                        and outcome.get("behavior_ticket_allowed", True) is not False
                        and outcome.get("auto_ticket")
                        and target_kind in set(bridge_policy.get("target_kinds") or [])
                    )
                    ticket_id = None
                    try:
                        ticket_id = apply_monitoring_transition(
                            conn,
                            machine_id=int(kwargs["machine_id"]),
                            claimed_client_id=int(kwargs["client_id"]),
                            target_kind=target_kind,
                            target_name=str(kwargs.get("target_name") or ""),
                            previous_status=str(kwargs.get("previous_status") or ""),
                            new_status=str(kwargs.get("new_status") or ""),
                            notification_rule_id=str(outcome.get("notification_rule_id") or "default"),
                            notification_eligible=eligible and rule_allows_ticket,
                            transition_id=str(result.get("transition_id") or ""),
                            details=details,
                            auto_open_target_kinds=set(bridge_policy["target_kinds"]),
                            auto_open_states=set(bridge_policy["open_states"]),
                            auto_open_only_from_ok=bool(bridge_policy.get("only_from_ok")),
                            manage_tickets=rule_allows_ticket,
                            close_on_ok=bool(bridge_policy.get("close_on_ok", True)),
                        )
                    except Exception as exc:
                        # A ticket failure must never roll back an already delivered
                        # notification; only the ticket part of this transition is lost.
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        logging.getLogger("synapse_agent_api").warning(json.dumps({
                            "event": "monitoring_ticket_transition_failed", "error_type": type(exc).__name__,
                        }))
                    if ticket_id is not None:
                        outcome["ticket_id"] = ticket_id
                    # Persist delivery markers before the next transition is processed.
                    for persist_conn in (tconn, conn):
                        try:
                            persist_conn.commit()
                        except Exception:
                            pass
                    return outcome

                for entry in plan:
                    delivery = dict(entry)
                    kind = str(delivery.pop("kind"))
                    if kind == "machine":
                        delivery["target_name"] = str(row["machine_name"])
                    elif kind == "security":
                        # target_name do plano já começa com "· Logs de Segurança ..."
                        delivery["target_name"] = f"{row['machine_name']} {delivery['target_name']}"
                    dispatch_and_link(
                        machine_id=int(result["machine_id"]),
                        client_id=int(result["client_id"]),
                        client_label=str(row["client_label"]),
                        **delivery,
                    )
                flush_pending_monitoring_notifications(conn, tconn, fernet)
                tconn.commit()
                conn.commit()
        except Exception as exc:
            logging.getLogger("synapse_agent_api").error(
                json.dumps({"event": "monitoring_ticket_bridge_failed", "error_type": type(exc).__name__})
            )
        finally:
            if conn is not None:
                conn.close()
            _alert_worker_slots.release()

    try:
        threading.Thread(target=_worker, daemon=True, name="synapse-external-alert").start()
    except Exception:
        _alert_worker_slots.release()
        raise


def _load_monitoring_ticket_bridge_policy(conn, fernet: Fernet) -> dict:
    """Read the admin-controlled auto-ticket policy; malformed/missing config disables openings."""
    default = {"enabled": False, "target_kinds": [], "open_states": [], "only_from_ok": True, "close_on_ok": True}
    try:
        row = conn.execute(
            "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
            ("monitoring_ticket_bridge_policy",),
        ).fetchone()
        if not row:
            return default
        raw = json.loads(fernet.decrypt(bytes(row["value_encrypted"])).decode("utf-8"))
        if not isinstance(raw, dict) or raw.get("enabled") is not True:
            return default
        kinds = [value for value in raw.get("target_kinds", []) if value in {"machine", "service", "snmp", "security"}]
        states = [value for value in raw.get("open_states", []) if value in {"WARN", "CRIT"}]
        return {"enabled": True, "target_kinds": kinds, "open_states": states, "only_from_ok": bool(raw.get("only_from_ok", True)), "close_on_ok": bool(raw.get("close_on_ok", True))}
    except Exception:
        logging.getLogger("synapse_agent_api").warning("monitoring_ticket_bridge_policy_invalid")
        return default


class AgentHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_SOCKET_TIMEOUT_SECONDS)
        self._started_at = time.monotonic()

    def log_message(self, format, *args):
        logging.getLogger("synapse_agent_api").info(
            json.dumps(
                {
                    "event": "agent_http_request",
                    "status": int(args[1]) if len(args) > 1 and str(args[1]).isdigit() else 0,
                    # Duração para diagnóstico de desempenho (não contém dados).
                    "duration_ms": int((time.monotonic() - getattr(self, "_started_at", time.monotonic())) * 1000),
                },
                separators=(",", ":"),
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
        deadline = time.monotonic() + REQUEST_BODY_TIMEOUT_SECONDS
        chunks = bytearray()
        try:
            while len(chunks) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.connection.settimeout(min(REQUEST_SOCKET_TIMEOUT_SECONDS, remaining))
                chunk = self.rfile.read1(min(65536, length - len(chunks)))
                if not chunk:
                    raise TimeoutError
                chunks.extend(chunk)
            raw = bytes(chunks)
        except (TimeoutError, OSError):
            self.close_connection = True
            self._respond(408, {"error": "request_body_timeout"})
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            self._respond(400, {"error": "invalid_json"})
            return None
        if not isinstance(parsed, dict):
            self._respond(400, {"error": "invalid_json_object"})
            return None
        if not _json_within_limits(parsed, MAX_JSON_DEPTH, MAX_JSON_ITEMS):
            self._respond(400, {"error": "json_too_complex"})
            return None
        return parsed

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment:
            self._respond(404, {"error": "not_found"})
            return
        if parsed.path == "/api/agent/v1/health":
            # Saúde da API para nginx/systemd e scripts/tune_for_agents.sh --bench.
            # Não toca no banco e não expõe dados (só "ok" e a contagem de threads
            # livres). Chega até aqui só quem completou o TLS.
            self._respond(200, {
                "status": "ok",
                "service": "agent_api",
                "free_slots": getattr(self.server._request_slots, "_value", 0),
            })
            return
        parts = parsed.path.strip("/").split("/")
        if len(parts) != 7 or parts[:4] != ["api", "agent", "v1", "releases"]:
            self._respond(404, {"error": "not_found"})
            return
        client_ip = _request_client_ip(self)
        if not self.server.rate_limiter.allow(f"release:{client_ip}", 10, window=60):
            self._respond(429, {"error": "rate_limited"})
            return
        version, goos, arch = parts[4], parts[5], parts[6]
        release = load_agent_release(self.server.agent_dist_dir)
        if not release.get("available") or version != release.get("version"):
            self._respond(404, {"error": "release_not_found"})
            return
        asset = find_agent_release_asset(goos, arch, self.server.agent_dist_dir)
        if not asset:
            self._respond(404, {"error": "release_asset_not_found"})
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(int(asset["size"])))
            self.send_header("Content-Disposition", f'attachment; filename="{asset["name"]}"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            with asset["path"].open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError:
            logging.getLogger("synapse_agent_api").exception("agent_release_read_failed")

    def do_POST(self):
        parsed = urlsplit(self.path)
        client_ip = _request_client_ip(self)
        if parsed.query or parsed.fragment:
            self._respond(404, {"error": "not_found"})
            return
        if parsed.path == "/api/agent/v1/enroll":
            if not self.server.rate_limiter.allow(f"enroll:{client_ip}", RATE_MAX_ENROLL_PER_IP):
                _log_security_event("agent_rate_limited", client_ip, detail="enroll")
                self._respond(429, {"error": "rate_limited"})
                return
            body = self._read_json_body()
            if body is None:
                return
            conn = None
            try:
                conn = _open_main_db(self.server.database_path)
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
                if conn is None:
                    self._respond(503, {"error": "internal_error"})
                    return
                conn.rollback()
                try:
                    pending_count = conn.execute(
                        "SELECT COUNT(*) FROM agent_registrations "
                        "WHERE status='pending_enrollment' AND enrollment_token_hash<>''"
                    ).fetchone()[0]
                except Exception:
                    pending_count = None
                database_name = None
                try:
                    database_name = conn.execute("SELECT current_database()").fetchone()[0]
                except Exception:
                    pass
                logging.getLogger("synapse_agent_api").warning(
                    json.dumps({
                        "event": "agent_enrollment_rejected",
                        "reason": "expired" if "expirado" in str(exc).lower() else "invalid_or_unmatched",
                        "database_backend": "postgresql",
                        "database_name": database_name,
                        "pending_hashed_enrollments": pending_count,
                    }, separators=(",", ":"))
                )
                _log_security_event("agent_auth_failure", client_ip, detail="enroll")
                self._respond(403, {"error": str(exc)})
            except ValueError as exc:
                if conn is None:
                    self._respond(503, {"error": "internal_error"})
                    return
                conn.rollback()
                self._respond(400, {"error": str(exc)})
            except Exception as exc:
                if conn is None:
                    logging.getLogger("synapse_agent_api").exception("Agent API database unavailable")
                    self._respond(503, {"error": "internal_error"})
                    return
                conn.rollback()
                # The request body may contain a bearer token: never log it.
                # Record the traceback only to diagnose backend/schema failures.
                logging.exception("Agent enrollment failed (%s)", type(exc).__name__)
                self._respond(500, {"error": "internal_error"})
            finally:
                if conn is not None:
                    conn.close()
            return

        if parsed.path == "/api/agent/v1/ingest":
            if not self.server.rate_limiter.allow(f"ingest:{client_ip}", RATE_MAX_INGEST_PER_IP):
                _log_security_event("agent_rate_limited", client_ip, detail="ingest")
                self._respond(429, {"error": "rate_limited"})
                return
            body = self._read_json_body()
            if body is None:
                return
            conn = None
            try:
                result, conn = _ingest_with_retry(self.server, body)
            except PermissionError as exc:
                conn = getattr(exc, "_ingest_conn", None)
                if conn is None:
                    self._respond(503, {"error": "internal_error"})
                    return
                try:
                    conn.rollback()
                except Exception:
                    pass
                conn.close()
                code = str(exc)
                status = 403 if code in ("agent_revoked", "agent_not_enrolled", "key_generation_mismatch") else 401
                reject_body = build_ingest_rejection_body(exc)
                logging.getLogger("synapse_agent_api").warning(
                    json.dumps(
                        {"event": "agent_ingest_rejected", "reason": code[:80], "client_ip_hash": hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:16]},
                        separators=(",", ":"),
                    )
                )
                if code in ("invalid_signature", "replay_detected", "agent_not_enrolled", "key_generation_mismatch",
                            "clock_skew", "sequence_jump_too_large", "invalid_envelope", "decrypt_failed"):
                    _log_security_event("agent_auth_failure", client_ip, detail="ingest", reason=code[:32])
                self._respond(status, reject_body)
                return
            except ValueError as exc:
                conn = getattr(exc, "_ingest_conn", None)
                if conn is not None:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                    conn.close()
                self._respond(400, {"error": str(exc)[:200] or "invalid_request"})
                return
            except _IngestExhausted:
                self._respond(503, {"error": "temporarily_unavailable"})
                return
            except ssl.SSLError:
                self.close_connection = True
                return
            except Exception:
                conn = getattr(sys.exc_info()[1], "_ingest_conn", None)
                if conn is None:
                    logging.getLogger("synapse_agent_api").exception("Agent API database unavailable")
                    self._respond(503, {"error": "internal_error"})
                    return
                try:
                    conn.rollback()
                except Exception:
                    pass
                conn.close()
                logging.exception("Agent telemetry ingestion failed")
                exc = sys.exc_info()[1]
                ref = log_ingest_failure(
                    exc if exc is not None else RuntimeError("unknown"),
                    agent_uuid=str(body.get("agent_uuid", "") or "") if isinstance(body, dict) else "",
                    seq=body.get("seq") if isinstance(body, dict) else None,
                    client_ip=client_ip,
                )
                self._respond(500, {"error": "internal_error", "ref": ref,
                                    "hint": "Detalhes em logs/agent_ingest_errors.log no servidor (ref)."})
                return
            if conn is not None:
                conn.close()
                conn = None
            response_body = {
                "status": "ok",
                "nonce": result["nonce"],
                "ciphertext": result["ciphertext"],
                "server_signature": result.get("server_signature", ""),
            }
            if result.get("snmp_test_only"):
                response_body.update({
                    "snmp_test_only": True,
                    "snmp_test_id": result["snmp_test_id"],
                    "snmp_test_success": bool(result.get("snmp_test_success")),
                })
            else:
                try:
                    _dispatch_external_alerts_async(self.server.database_path, self.server.fernet, result)
                except Exception:
                    logging.getLogger("synapse_agent_api").exception("alert dispatch failed")
            try:
                self._respond(200, response_body)
            except ssl.SSLError:
                # Agente desconectou antes de ler a resposta: nada a fazer.
                self.close_connection = True
            return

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
    database_path = database_path if database_path is not None else default_database_target()
    encryption_key = encryption_key if encryption_key is not None else os.environ.get("APP_ENCRYPTION_KEY", "")
    bind = bind if bind is not None else os.environ.get("SYNAPSE_AGENT_API_BIND", "127.0.0.1")
    port = int(port if port is not None else os.environ.get("SYNAPSE_AGENT_API_PORT", "8766"))
    retention_days = configured_telemetry_retention_days(
        retention_days if retention_days is not None else os.environ.get("SYNAPSE_TELEMETRY_RETENTION_DAYS"),
        default=DEFAULT_RETENTION_DAYS,
    )
    if not database_path:
        raise ValueError("DATABASE_URL (PostgreSQL local) é obrigatório")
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
        server.tls_context = ctx
    return server


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    if load_dotenv is not None:
        load_dotenv(base_dir / ".env", override=False)
    if not os.environ.get("DATABASE_URL"):
        os.environ["DATABASE_URL"] = "host=/var/run/postgresql dbname=synapse_admin"
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    use_tls = os.environ.get("SYNAPSE_AGENT_API_TLS", "1").strip() != "0"
    cert = os.environ.get("TLS_CERT_PATH", str(base_dir / "tls" / "server.crt")) if use_tls else None
    key = os.environ.get("TLS_KEY_PATH", str(base_dir / "tls" / "server.key")) if use_tls else None
    server = create_agent_server(cert_path=cert, key_path=key)
    stop_queue_worker = threading.Event()

    def flush_loop() -> None:
        while not stop_queue_worker.wait(10):
            main_conn = None
            try:
                main_conn = _open_main_db(server.database_path)
                with open_telemetry_db(server.database_path) as telemetry_conn:
                    flush_pending_monitoring_notifications(main_conn, telemetry_conn, server.fernet)
                    telemetry_conn.commit()
            except Exception as exc:
                logging.getLogger("synapse_agent_api").warning("notification_queue_flush_failed: %s", exc)
            finally:
                if main_conn is not None:
                    main_conn.close()

    queue_worker = threading.Thread(target=flush_loop, daemon=True, name="notification-queue-flush")
    queue_worker.start()
    stop_catalog_worker = threading.Event()

    def catalog_loop() -> None:
        """Catálogo SCA: perfis embutidos (novo pacote) + feed HTTPS de bundles assinados."""
        stop_catalog_worker.wait(45)
        while not stop_catalog_worker.wait(1800):
            main_conn = None
            try:
                import sca_catalog_store
                main_conn = _open_main_db(server.database_path)
                sca_catalog_store.maintenance_tick(main_conn, server.fernet)
            except Exception as exc:
                logging.getLogger("synapse_agent_api").warning("sca_catalog_sync_failed: %s", exc)
            finally:
                if main_conn is not None:
                    main_conn.close()

    catalog_worker = threading.Thread(target=catalog_loop, daemon=True, name="sca-catalog-sync")
    catalog_worker.start()
    logging.getLogger("synapse_agent_api").info(json.dumps({"event": "agent_api_started"}))
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_queue_worker.set()
        stop_catalog_worker.set()
        queue_worker.join(timeout=2)
        server.server_close()


if __name__ == "__main__":
    main()
