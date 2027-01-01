# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Asymmetric per-agent key negotiation, revocation, telemetry storage, and health evaluation."""
from __future__ import annotations

from db_batch import executemany

import ast
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import shutil
from database import connect, default_database_target
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, UTC
from pathlib import Path
from collections.abc import Callable, Iterable
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from agent_release import find_agent_release_asset, load_agent_release
from monitoring_check_templates import normalize_rest_api_checks
import telemetry_alerts
from telemetry_alerts import (
    build_health_alert,
    describe_state_changes,
    format_bytes_short as _format_bytes_short,
    state_changes_summary,
    _plugin_broken_metrics,
    _service_fix_hint,
)


DEFAULT_THRESHOLDS = {
    "cpu_warn": 80.0,
    "cpu_crit": 95.0,
    "ram_warn": 80.0,
    "ram_crit": 95.0,
    "disk_warn": 80.0,
    "disk_crit": 90.0,
    "tcp_warn": 5000,
    "tcp_crit": 15000,
}
AGENT_INTERVAL_OPTIONS = (60, 120, 180, 300)
AGENT_INTERVAL_LABELS = {
    60: "1 minuto (padrão)",
    120: "2 minutos",
    180: "3 minutos",
    300: "5 minutos",
}
DEFAULT_INTERVAL_SECONDS = 60
DEFAULT_OFFLINE_AFTER_SECONDS = 300
DEFAULT_RETENTION_DAYS = 30
TELEMETRY_RETENTION_OPTIONS = (30, 60, 120, 365, 730)
DEFAULT_SECURITY_EVENT_RETENTION_DAYS = 90
MAX_CLOCK_SKEW_SECONDS = 300
_TELEMETRY_SCHEMA_LOCK = threading.Lock()
_TELEMETRY_SCHEMA_READY: set[str] = set()
_MONITORING_SCHEMA_CACHE_LOCK = threading.Lock()
_MONITORING_SCHEMA_READY: set[tuple[str, int, str, str]] = set()
MAX_DASHBOARD_BG_BYTES = 4 * 1024 * 1024
ALLOWED_BG_MIMES = {"image/png", "image/jpeg", "image/webp"}
SNMP_VERSIONS = ("v1", "v2c", "v3")
SNMP_V3_SECURITY_LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")
SNMP_V3_AUTH_PROTOCOLS = ("MD5", "SHA", "SHA256", "SHA512")
SNMP_V3_PRIV_PROTOCOLS = ("DES", "AES", "AES192", "AES256")
PROTOCOL_INFO_PREFIX = "synapse-agent-v1"
MONITORING_MODES = ("none", "agent", "snmp")
MONITORING_MODE_LABELS = {
    "none": "Não monitorada",
    "agent": "Monitorada via Agente Synapse (Go)",
    "snmp": "Monitorada via SNMP (via Agente Coletor)",
}
RULE_SEVERITIES = ("CRIT", "WARN", "INFO")
CUSTOM_CHART_STYLES = {
    "gauge": "Gauge (Velocímetro)",
    "line": "Linear (Histórico)",
    "bar": "Barras",
    "bar_gauge": "Bar gauge (Indicadores comparáveis)",
    "traffic_light": "Semáforo (Status)",
    "kpi": "Indicador Numérico (KPI)",
    "stat": "Stat (Valor principal)",
    "pie": "Pizza / Distribuição",
    "histogram": "Histograma (Distribuição temporal)",
    "heatmap": "Heatmap (Intensidade ao longo do tempo)",
}
SYSTEM_METRIC_CATALOG = {
    "cpu_percent": {"label": "CPU (%)", "unit": "%", "max": 100.0},
    "cpu_load_1m": {"label": "Load Average (1m)", "unit": "", "max": 0.0},
    "ram_percent": {"label": "Memória RAM (%)", "unit": "%", "max": 100.0},
    "swap_percent": {"label": "Swap (%)", "unit": "%", "max": 100.0},
    "disk_max_percent": {"label": "Maior uso de Disco (%)", "unit": "%", "max": 100.0},
    "net_rx_bps": {"label": "Rede RX (KB/s)", "unit": "KB/s", "max": 0.0, "scale": 1.0 / 1000.0},
    "net_tx_bps": {"label": "Rede TX (KB/s)", "unit": "KB/s", "max": 0.0, "scale": 1.0 / 1000.0},
    "tcp_established": {"label": "TCP ESTABLISHED", "unit": "conexões", "max": 0.0},
    "tcp_listen": {"label": "TCP LISTEN", "unit": "portas", "max": 0.0},
    "tcp_time_wait": {"label": "TCP TIME_WAIT", "unit": "conexões", "max": 0.0},
    "tcp_close_wait": {"label": "TCP CLOSE_WAIT", "unit": "conexões", "max": 0.0},
    "tcp_total": {"label": "Total de Conexões TCP", "unit": "conexões", "max": 0.0},
    "process_count": {"label": "Total de Processos", "unit": "processos", "max": 0.0},
    "services_failed": {"label": "Serviços com Falha", "unit": "serviços", "max": 0.0},
    "uptime_seconds": {"label": "Uptime (horas)", "unit": "h", "max": 0.0, "scale": 1.0 / 3600.0},
}


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_snmp_test_payload(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Validate a single diagnostic result; web-originated tests carry no measurements."""
    allowed = {"snmp_test_only", "snmp_test_id", "snmp_test_success", "snmp_results", "agent_version", "os", "arch", "collected_at"}
    results = payload.get("snmp_results")
    test_id = str(payload.get("snmp_test_id") or "").strip()
    if payload.get("snmp_test_only") is not True or set(payload) - allowed or not test_id or len(test_id) > 100:
        raise ValueError("invalid_snmp_test_payload")
    if isinstance(payload.get("snmp_test_success"), bool) and results is None:
        return test_id, {"status": "OK" if payload["snmp_test_success"] else "CRIT"}
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise ValueError("invalid_snmp_test_result")
    tested = results[0]
    if not str(tested.get("name") or "").strip() or not str(tested.get("host") or "").strip():
        raise ValueError("invalid_snmp_test_target")
    if str(tested.get("status") or "").upper() not in ("OK", "WARN", "CRIT"):
        raise ValueError("invalid_snmp_test_status")
    return test_id, tested


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            return datetime.fromisoformat(raw[:-1] + "+00:00")
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: str, *, expected_len: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(str(text).strip().encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Codificação base64 inválida.") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Tamanho inválido de chave/campo binário (esperado {expected_len} bytes).")
    return raw


def hash_enrollment_token(token: str) -> str:
    return hashlib.sha256(str(token).strip().encode("utf-8")).hexdigest()


def format_fingerprint(agent_ed25519_pub_raw: bytes, agent_x25519_pub_raw: bytes) -> str:
    digest = hashlib.sha256(agent_ed25519_pub_raw + agent_x25519_pub_raw).hexdigest()[:24].upper()
    return "-".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def derive_session_key(
    shared_secret: bytes,
    salt: bytes,
    agent_uuid: str,
    key_generation: int,
) -> bytes:
    info = f"{PROTOCOL_INFO_PREFIX}|{agent_uuid}|{int(key_generation)}".encode()
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hkdf.derive(shared_secret)


def validate_performance_thresholds(raw: dict[str, Any] | str | None, *, fallback: dict[str, Any] | None = None) -> dict[str, float]:
    """Validate server-side thresholds atomically; invalid values preserve prior/default."""
    data = raw
    if isinstance(raw, str):
        try: data = json.loads(raw or "{}")
        except (TypeError, ValueError): data = None
    base = dict(DEFAULT_THRESHOLDS if fallback is None else fallback)
    if not isinstance(data, dict):
        logging.error("Thresholds inválidos; mantendo configuração anterior/default.")
        return {k: float(v) for k, v in base.items()}
    result = dict(base)
    try:
        if set(data) - set(DEFAULT_THRESHOLDS): raise ValueError("campo não permitido")
        for key, val in data.items():
            if isinstance(val, bool): raise ValueError("boolean não é número")
            num = float(val)
            if not math.isfinite(num): raise ValueError("valor não finito")
            lo, hi = ((1.0, 100.0) if key.startswith(("cpu_", "ram_", "disk_")) else (1.0, 1_000_000.0))
            if not lo <= num <= hi: raise ValueError("valor fora dos limites")
            result[key] = num
        for metric in ("cpu", "ram", "disk", "tcp"):
            if result[f"{metric}_warn"] >= result[f"{metric}_crit"]: raise ValueError(f"ordem inválida para {metric}")
    except (TypeError, ValueError, OverflowError) as exc:
        logging.error("Thresholds inválidos (%s); mantendo configuração anterior/default.", exc)
        return {k: float(v) for k, v in base.items()}
    return result


def normalize_thresholds(raw: dict[str, Any] | str | None) -> dict[str, float]:
    return validate_performance_thresholds(raw)


@contextmanager
def open_telemetry_db(main_db_path: str | Path):
    target = str(main_db_path or default_database_target()).strip()
    conn = connect(target, timeout=15, schema="telemetry")
    try:
        with _TELEMETRY_SCHEMA_LOCK:
            if target not in _TELEMETRY_SCHEMA_READY:
                ensure_telemetry_schema(conn)
                conn.commit()
                _TELEMETRY_SCHEMA_READY.add(target)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def execute_ddl_script(conn: Any, script: str) -> None:
    """Execute a static semicolon-delimited PostgreSQL DDL script."""
    for statement in script.split(";"):
        statement = statement.strip()
        if statement:
            conn.execute(statement)


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_json_text(value: Any, _depth: int = 0) -> Any:
    """Remove caracteres de controle (NUL etc.) que o PostgreSQL recusa em TEXT.

    Strings vindas do agente (WMI/PowerShell/smartctl/systemctl) podem trazer bytes
    de controle indecodificados. Sem isso, um único byte 0x00 aborta a transação
    inteira e a telemetria inteira responde HTTP 500.
    """
    if _depth > 40:
        return value
    if isinstance(value, str):
        return _CONTROL_CHARS_RE.sub("", value) if _CONTROL_CHARS_RE.search(value) else value
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            new_key = sanitize_json_text(key, _depth + 1) if isinstance(key, str) else key
            cleaned[new_key] = sanitize_json_text(item, _depth + 1)
        return cleaned
    if isinstance(value, list):
        return [sanitize_json_text(item, _depth + 1) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _coerce_int(value: Any, default: int = 0, maximum: int = 2**63 - 1) -> int:
    """Converte para inteiro com limites; nunca levanta por dado do agente."""
    try:
        if value is None or value == "":
            return int(default)
        num = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return int(default)
    return max(0, min(num, int(maximum)))


class _OptionalStepFailed(Exception):
    """Falha em processamento opcional (SCA, VULN, inventário...). Já registrada no log."""


def _optional_db_step(conns: Iterable[Any], label: str, func: Callable[[], Any]) -> Any:
    """Executa um bloco opcional em savepoints: se falhar, desfaz só ele.

    Sem savepoint, qualquer erro em um bloco opcional deixava a transação
    'abortada' e o INSERT principal (telemetria) respondia HTTP 500 mesmo que a
    falha não tivesse relação com a coleta.
    """
    conns = [c for c in dict.fromkeys(conns) if c is not None]
    with ExitStack() as stack:
        for conn in conns:
            stack.enter_context(conn.transaction())
        try:
            return func()
        except Exception:
            logging.getLogger("synapse_telemetry").exception("optional_step_failed: %s", label)
            raise _OptionalStepFailed(label) from None



def _load_monitoring_service_statuses(conn: Any, machine_id: int) -> dict[str, str]:
    """Fetch the previous states in one round-trip before processing a sample."""
    rows = conn.execute(
        "SELECT service_name, status FROM monitoring_service_latest WHERE machine_id=%s",
        (machine_id,),
    ).fetchall()
    return {str(row["service_name"]): str(row["status"]) for row in rows}


# Itens geridos pelas avaliações de segurança (SCA CIS e inventário de CVE).
# A poda por telemetria os ignora; a remoção é feita só pelos próprios módulos.
_SECURITY_SCAN_SERVICE_FILTER = "service_name NOT LIKE %s AND service_name NOT LIKE %s"
_SECURITY_SCAN_SERVICE_ARGS = ("SCA%", "VULN%")


def _is_security_scan_service(service_name: Any) -> bool:
    name = str(service_name or "")
    return name.startswith(("SCA", "VULN"))


def _prune_monitoring_service_statuses(
    conn: Any, machine_id: int, service_states: dict[str, str], *, current_is_newer: bool
) -> None:
    """Remove missing services only when this sample is the newest for its host.

    Os itens ``SCA: ...`` / ``SCA [perfil]: ...`` e ``VULN ...`` são mantidos: eles vêm de avaliações que
    rodam uma vez ao dia (ou a cada janela configurada) e são repostos depois desta
    poda. Apagá-los aqui fazia cada ciclo gerar uma "transição" vazia → WARN/CRIT
    e uma notificação repetida por item a cada telemetria.
    """
    if not current_is_newer:
        return
    keep_security_scan = " AND " + _SECURITY_SCAN_SERVICE_FILTER
    if not service_states:
        conn.execute(
            f"DELETE FROM monitoring_service_latest WHERE machine_id=%s{keep_security_scan}",
            (machine_id, *_SECURITY_SCAN_SERVICE_ARGS),
        )
        return
    names = list(service_states)
    placeholders = ",".join("%s" for _ in names)
    conn.execute(
        f"DELETE FROM monitoring_service_latest WHERE machine_id=%s AND service_name NOT IN ({placeholders})"
        f"{keep_security_scan}",
        [machine_id, *names, *_SECURITY_SCAN_SERVICE_ARGS],
    )


def _monitoring_schema_cache_key(conn) -> tuple[str, int, str, str] | None:
    info = getattr(conn, "info", None)
    if info is None:
        return None
    try:
        return (str(info.host or ""), int(info.port or 0), str(info.dbname or ""), str(info.user or ""))
    except (AttributeError, TypeError, ValueError):
        return None


def mark_monitoring_schema_ready(conn) -> None:
    """Cache schema readiness only after the caller has committed initialization."""
    key = _monitoring_schema_cache_key(conn)
    if key is not None:
        with _MONITORING_SCHEMA_CACHE_LOCK:
            _MONITORING_SCHEMA_READY.add(key)


def clear_monitoring_schema_cache() -> None:
    """Invalidate readiness after an explicit schema reset/reinitialization."""
    with _MONITORING_SCHEMA_CACHE_LOCK:
        _MONITORING_SCHEMA_READY.clear()


def ensure_monitoring_schema(conn: Any) -> None:
    """Create the complete current monitoring and key-registry schema."""
    key = _monitoring_schema_cache_key(conn)
    if key is not None:
        with _MONITORING_SCHEMA_CACHE_LOCK:
            if key in _MONITORING_SCHEMA_READY:
                return
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_registrations (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL UNIQUE,
            client_id INTEGER NOT NULL,
            agent_uuid TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending_enrollment'
                CHECK(status IN ('pending_enrollment','active','revoked')),
            key_generation INTEGER NOT NULL DEFAULT 1,
            enrollment_token_hash TEXT NOT NULL DEFAULT '',
            enrollment_expires_at TEXT NOT NULL DEFAULT '',
            server_x25519_priv_encrypted BYTEA,
            server_x25519_pub_b64 TEXT NOT NULL DEFAULT '',
            server_ed25519_priv_encrypted BYTEA,
            server_ed25519_pub_b64 TEXT NOT NULL DEFAULT '',
            agent_x25519_pub_b64 TEXT NOT NULL DEFAULT '',
            agent_ed25519_pub_b64 TEXT NOT NULL DEFAULT '',
            session_key_encrypted BYTEA,
            key_fingerprint TEXT NOT NULL DEFAULT '',
            last_seq INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT NOT NULL DEFAULT '',
            agent_version TEXT NOT NULL DEFAULT '',
            agent_os TEXT NOT NULL DEFAULT '',
            agent_arch TEXT NOT NULL DEFAULT '',
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            offline_after_seconds INTEGER NOT NULL DEFAULT 300,
            thresholds_json TEXT NOT NULL DEFAULT '{}',
            monitoring_rules_json TEXT NOT NULL DEFAULT '{}',
            monitored_services_json TEXT NOT NULL DEFAULT '[]',
            monitored_processes_json TEXT NOT NULL DEFAULT '[]',
            snmp_enabled INTEGER NOT NULL DEFAULT 0 CHECK(snmp_enabled IN (0,1)),
            snmp_targets_encrypted BYTEA,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            revoked_at TEXT NOT NULL DEFAULT '',
            revoked_by TEXT NOT NULL DEFAULT '',
            revoke_reason TEXT NOT NULL DEFAULT '',
            update_requested_version TEXT NOT NULL DEFAULT '',
            update_requested_at TEXT NOT NULL DEFAULT '',
            update_requested_by TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (machine_id) REFERENCES app.machines(id) ON DELETE CASCADE,
            FOREIGN KEY (client_id) REFERENCES app.clients(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_reg_client ON agent_registrations(client_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_reg_status ON agent_registrations(status)")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS snmp_test_requests (
            id TEXT PRIMARY KEY,
            machine_id INTEGER NOT NULL REFERENCES app.machines(id) ON DELETE CASCADE,
            requested_by TEXT NOT NULL DEFAULT '',
            target_encrypted BYTEA NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','succeeded','failed','expired')),
            result_success BOOLEAN,
            requested_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            completed_at TEXT NOT NULL DEFAULT ''
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_snmp_test_requests_machine_status ON snmp_test_requests(machine_id,status,requested_at DESC)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS monitoring_dashboards (
            id BIGSERIAL PRIMARY KEY,
            client_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            page_order INTEGER NOT NULL DEFAULT 0,
            dashboard_type TEXT NOT NULL DEFAULT 'grid' CHECK(dashboard_type IN ('grid','map')),
            layout_json TEXT NOT NULL DEFAULT '[]',
            rotation_enabled INTEGER NOT NULL DEFAULT 1 CHECK(rotation_enabled IN (0,1)),
            rotation_seconds INTEGER NOT NULL DEFAULT 30,
            fullscreen_aspect_ratio TEXT NOT NULL DEFAULT '16:9',
            background_image_b64 TEXT NOT NULL DEFAULT '',
            background_image_mime TEXT NOT NULL DEFAULT '',
            markers_json TEXT NOT NULL DEFAULT '[]',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (client_id) REFERENCES app.clients(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_mon_dashboards_client ON monitoring_dashboards(client_id, page_order, id)"
    )
    # Persist only SHA-256 session-token hashes; dashboard deletion cascades.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.client_dashboard_edit_locks (
            dashboard_id BIGINT PRIMARY KEY REFERENCES app.monitoring_dashboards(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL,
            owner TEXT NOT NULL,
            expires_at DOUBLE PRECISION NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.client_dashboard_drafts (
            dashboard_id BIGINT PRIMARY KEY REFERENCES app.monitoring_dashboards(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL,
            payload JSONB NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snmp_mib_profiles (
            id BIGSERIAL PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            vendor TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            mib_filename TEXT NOT NULL DEFAULT '',
            mib_content TEXT NOT NULL DEFAULT '',
            oids_json TEXT NOT NULL DEFAULT '[]',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_snmp_mib_vendor ON snmp_mib_profiles(vendor, name)")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_plugins (
            id BIGSERIAL PRIMARY KEY,
            plugin_uid TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            source_type TEXT NOT NULL DEFAULT 'custom_script'
                CHECK(source_type IN ('builtin_synapse','custom_script')),
            target_os TEXT NOT NULL DEFAULT 'linux'
                CHECK(target_os IN ('any','linux','windows','darwin')),
            filename TEXT NOT NULL,
            interpreter TEXT NOT NULL DEFAULT 'auto',
            script_content TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            timeout_seconds INTEGER NOT NULL DEFAULT 10,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_plugins_os ON agent_plugins(target_os, enabled)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS machine_agent_plugins (
            machine_id INTEGER NOT NULL,
            plugin_id INTEGER NOT NULL,
            assigned_by TEXT NOT NULL DEFAULT '',
            assigned_at TEXT NOT NULL,
            PRIMARY KEY (machine_id, plugin_id),
            FOREIGN KEY (machine_id) REFERENCES app.machines(id) ON DELETE CASCADE,
            FOREIGN KEY (plugin_id) REFERENCES agent_plugins(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_map_plugin ON machine_agent_plugins(plugin_id)")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_plugin_scan_rules (
            rule_key TEXT PRIMARY KEY,
            pattern TEXT NOT NULL,
            sample_code TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            source_name TEXT NOT NULL DEFAULT '',
            source_url TEXT NOT NULL DEFAULT '',
            source_license TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'high',
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_plugin_scan_events (
            id BIGSERIAL PRIMARY KEY,
            plugin_id BIGINT,
            plugin_name TEXT NOT NULL DEFAULT '',
            script_sha256 TEXT NOT NULL,
            phase TEXT NOT NULL,
            result TEXT NOT NULL CHECK(result IN ('blocked','error','clean')),
            rule_key TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            source_url TEXT NOT NULL DEFAULT '',
            engine TEXT NOT NULL DEFAULT '',
            actor_username TEXT NOT NULL DEFAULT '',
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            occurrences INTEGER NOT NULL DEFAULT 1,
            UNIQUE(script_sha256, phase, result, rule_key)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_plugin_scan_events_recent ON agent_plugin_scan_events(result,last_seen_at DESC)")
    from plugin_security import BUILTIN_SCRIPT_SCAN_RULES
    for rule in BUILTIN_SCRIPT_SCAN_RULES:
        conn.execute(
            """INSERT INTO agent_plugin_scan_rules
                   (rule_key,pattern,sample_code,description,source_name,source_url,source_license,severity,enabled,updated_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,%s)
               ON CONFLICT(rule_key) DO UPDATE SET
                   pattern=excluded.pattern,sample_code=excluded.sample_code,
                   description=excluded.description,source_name=excluded.source_name,
                   source_url=excluded.source_url,source_license=excluded.source_license,
                   severity=excluded.severity,enabled=1,updated_at=excluded.updated_at""",
            (
                rule["rule_key"], rule["pattern"], rule.get("sample_code", ""),
                rule["description"], rule["source_name"], rule["source_url"],
                rule["source_license"], rule["severity"], utc_now_iso(),
            ),
        )

    conn.execute("""
        CREATE TABLE IF NOT EXISTS discovered_entities (
            id BIGSERIAL PRIMARY KEY, client_id INTEGER NOT NULL, machine_id INTEGER NOT NULL,
            kind TEXT NOT NULL, identity TEXT NOT NULL, payload JSONB NOT NULL DEFAULT '{}'::jsonb,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','orphaned','retained')),
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
            approved_at TEXT NOT NULL DEFAULT '', rejected_at TEXT NOT NULL DEFAULT '',
            orphaned_at TEXT NOT NULL DEFAULT '', retained_at TEXT NOT NULL DEFAULT '',
            UNIQUE(client_id,machine_id,kind,identity),
            FOREIGN KEY (machine_id) REFERENCES app.machines(id) ON DELETE CASCADE,
            FOREIGN KEY (client_id) REFERENCES app.clients(id) ON DELETE CASCADE
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_discovered_entities_state ON discovered_entities(client_id,status,last_seen_at)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_machines_snmp_collector_active "
        "ON app.machines (snmp_collector_machine_id) "
        "WHERE monitoring_mode='snmp' AND snmp_collector_machine_id IS NOT NULL"
    )

_MAX_DASHBOARD_DRAFT_BYTES = 6 * 1_048_576


def _dashboard_edit_inputs(dashboard_id: Any, token: Any) -> tuple[int, str, str]:
    """Validate identifiers and return id, token, and its SHA-256 digest."""
    try:
        did = int(dashboard_id)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("dashboard_id inválido.") from exc
    if did <= 0 or isinstance(dashboard_id, bool):
        raise ValueError("dashboard_id inválido.")
    if not isinstance(token, str) or not token or len(token) > 4096 or token.strip() != token:
        raise ValueError("token inválido.")
    return did, token, hashlib.sha256(token.encode("utf-8")).hexdigest()


def acquire_client_dashboard_edit_lock(
    conn: Any, dashboard_id: Any, token: str, owner: str, lease_seconds: int = 600
) -> bool:
    """Acquire or renew a lease; an unexpired lease held by another token wins."""
    did, _, token_hash = _dashboard_edit_inputs(dashboard_id, token)
    if not isinstance(owner, str) or not owner.strip() or len(owner) > 200:
        raise ValueError("owner inválido.")
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or not 1 <= lease_seconds <= 86400:
        raise ValueError("lease_seconds deve estar entre 1 e 86400.")
    now = time.time()
    updated = datetime.now(UTC).isoformat()
    cur = conn.execute(
        """INSERT INTO app.client_dashboard_edit_locks
           (dashboard_id, token_hash, owner, expires_at, updated_at) VALUES (%s,%s,%s,%s,%s)
           ON CONFLICT (dashboard_id) DO UPDATE SET token_hash=excluded.token_hash,
             owner=excluded.owner, expires_at=excluded.expires_at, updated_at=excluded.updated_at
           WHERE app.client_dashboard_edit_locks.token_hash=excluded.token_hash
              OR app.client_dashboard_edit_locks.expires_at <= %s""",
        (did, token_hash, owner.strip(), now + float(lease_seconds), updated, now),
    )
    return cur.rowcount > 0


def get_client_dashboard_edit_lock(conn: Any, dashboard_id: Any) -> dict[str, Any] | None:
    """Return lock metadata without exposing the token hash."""
    try:
        did = int(dashboard_id)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("dashboard_id inválido.") from exc
    if did <= 0 or isinstance(dashboard_id, bool):
        raise ValueError("dashboard_id inválido.")
    row = conn.execute(
        "SELECT dashboard_id, owner, expires_at, updated_at FROM app.client_dashboard_edit_locks WHERE dashboard_id=%s",
        (did,),
    ).fetchone()
    return dict(row) if row else None


def save_client_dashboard_draft(
    conn: Any, dashboard_id: Any, token: str, payload: Any, lease_seconds: int = 600
) -> None:
    """Save a JSON draft only when the caller owns a live lock; extend that lease."""
    did, _, token_hash = _dashboard_edit_inputs(dashboard_id, token)
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or not 1 <= lease_seconds <= 86400:
        raise ValueError("lease_seconds deve estar entre 1 e 86400.")
    try:
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("payload deve ser JSON válido.") from exc
    if len(serialized.encode("utf-8")) > _MAX_DASHBOARD_DRAFT_BYTES:
        raise ValueError("payload excede 6 MiB.")
    now = time.time()
    updated = datetime.now(UTC).isoformat()
    cur = conn.execute(
        """UPDATE app.client_dashboard_edit_locks SET expires_at=%s, updated_at=%s
           WHERE dashboard_id=%s AND token_hash=%s AND expires_at>%s""",
        (now + float(lease_seconds), updated, did, token_hash, now),
    )
    if cur.rowcount == 0:
        raise ValueError("Lock ausente, expirado ou pertencente a outra sessão.")
    conn.execute(
        """INSERT INTO app.client_dashboard_drafts (dashboard_id, token_hash, payload, updated_at)
           VALUES (%s,%s,%s::jsonb,%s) ON CONFLICT (dashboard_id) DO UPDATE SET
           token_hash=excluded.token_hash, payload=excluded.payload, updated_at=excluded.updated_at""",
        (did, token_hash, serialized, updated),
    )


def load_client_dashboard_draft(conn: Any, dashboard_id: Any, token: str) -> Any | None:
    """Return a saved draft only to the session-token owner."""
    did, _, token_hash = _dashboard_edit_inputs(dashboard_id, token)
    row = conn.execute(
        "SELECT payload FROM app.client_dashboard_drafts WHERE dashboard_id=%s AND token_hash=%s",
        (did, token_hash),
    ).fetchone()
    if not row:
        return None
    value = row["payload"]
    return json.loads(value) if isinstance(value, str) else value


def release_client_dashboard_edit_lock(
    conn: Any, dashboard_id: Any, token: str, discard_draft: bool = True
) -> bool:
    """Release only this token's lock, optionally deleting its draft too."""
    did, _, token_hash = _dashboard_edit_inputs(dashboard_id, token)
    cur = conn.execute(
        "DELETE FROM app.client_dashboard_edit_locks WHERE dashboard_id=%s AND token_hash=%s",
        (did, token_hash),
    )
    if cur.rowcount == 0:
        return False
    if discard_draft:
        conn.execute(
            "DELETE FROM app.client_dashboard_drafts WHERE dashboard_id=%s AND token_hash=%s",
            (did, token_hash),
        )
    return True



def ensure_telemetry_schema(tconn: Any) -> None:
    """Create telemetry tables for time-series, snapshots, inventory and SNMP."""
    execute_ddl_script(tconn,
        """
        CREATE TABLE IF NOT EXISTS telemetry_samples (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            collected_at TEXT NOT NULL,
            overall_status TEXT NOT NULL DEFAULT 'OK',
            cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            cpu_load_1m DOUBLE PRECISION NOT NULL DEFAULT 0,
            ram_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            ram_used_bytes BIGINT NOT NULL DEFAULT 0,
            ram_total_bytes BIGINT NOT NULL DEFAULT 0,
            swap_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            disk_max_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            net_rx_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
            net_tx_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
            tcp_established BIGINT NOT NULL DEFAULT 0,
            tcp_listen BIGINT NOT NULL DEFAULT 0,
            tcp_time_wait BIGINT NOT NULL DEFAULT 0,
            tcp_close_wait BIGINT NOT NULL DEFAULT 0,
            tcp_total BIGINT NOT NULL DEFAULT 0,
            process_count BIGINT NOT NULL DEFAULT 0,
            services_failed BIGINT NOT NULL DEFAULT 0,
            uptime_seconds BIGINT NOT NULL DEFAULT 0,
            alerts_json TEXT NOT NULL DEFAULT '[]',
            network_interfaces_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_samples_machine_time
            ON telemetry_samples(machine_id, collected_at DESC);
        CREATE INDEX IF NOT EXISTS idx_telemetry_samples_client_time
            ON telemetry_samples(client_id, collected_at DESC);

        CREATE TABLE IF NOT EXISTS telemetry_latest (
            machine_id INTEGER PRIMARY KEY,
            client_id INTEGER NOT NULL,
            agent_uuid TEXT NOT NULL DEFAULT '',
            collected_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            overall_status TEXT NOT NULL DEFAULT 'OK',
            cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            cpu_load_1m DOUBLE PRECISION NOT NULL DEFAULT 0,
            ram_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            ram_used_bytes BIGINT NOT NULL DEFAULT 0,
            ram_total_bytes BIGINT NOT NULL DEFAULT 0,
            swap_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            disk_max_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
            net_rx_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
            net_tx_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
            tcp_established BIGINT NOT NULL DEFAULT 0,
            tcp_listen BIGINT NOT NULL DEFAULT 0,
            tcp_time_wait BIGINT NOT NULL DEFAULT 0,
            tcp_close_wait BIGINT NOT NULL DEFAULT 0,
            tcp_total BIGINT NOT NULL DEFAULT 0,
            process_count BIGINT NOT NULL DEFAULT 0,
            services_failed BIGINT NOT NULL DEFAULT 0,
            uptime_seconds BIGINT NOT NULL DEFAULT 0,
            alerts_json TEXT NOT NULL DEFAULT '[]',
            payload_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_latest_client ON telemetry_latest(client_id);

        CREATE TABLE IF NOT EXISTS agent_ingest_receipts (
            agent_uuid TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            overall_status TEXT NOT NULL DEFAULT 'OK',
            collected_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            PRIMARY KEY(agent_uuid, sample_id)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_ingest_receipts_received
            ON agent_ingest_receipts(received_at);

        CREATE TABLE IF NOT EXISTS hardware_inventory (
            machine_id INTEGER PRIMARY KEY,
            client_id INTEGER NOT NULL,
            hostname TEXT NOT NULL DEFAULT '',
            manufacturer TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            serial_number TEXT NOT NULL DEFAULT '',
            bios_version TEXT NOT NULL DEFAULT '',
            cpu_model TEXT NOT NULL DEFAULT '',
            cpu_cores INTEGER NOT NULL DEFAULT 0,
            cpu_threads INTEGER NOT NULL DEFAULT 0,
            architecture TEXT NOT NULL DEFAULT '',
            ram_total_bytes BIGINT NOT NULL DEFAULT 0,
            os_name TEXT NOT NULL DEFAULT '',
            os_version TEXT NOT NULL DEFAULT '',
            kernel_version TEXT NOT NULL DEFAULT '',
            virtualization_system TEXT NOT NULL DEFAULT '',
            virtualization_role TEXT NOT NULL DEFAULT '',
            disks_json TEXT NOT NULL DEFAULT '[]',
            nics_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_hw_inventory_client ON hardware_inventory(client_id);

        CREATE TABLE IF NOT EXISTS snmp_latest (
            id BIGSERIAL PRIMARY KEY,
            collector_machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            target_machine_id INTEGER,
            target_name TEXT NOT NULL,
            target_host TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OK',
            error_message TEXT NOT NULL DEFAULT '',
            sys_name TEXT NOT NULL DEFAULT '',
            sys_descr TEXT NOT NULL DEFAULT '',
            sys_uptime_seconds BIGINT NOT NULL DEFAULT 0,
            cpu_percent DOUBLE PRECISION,
            ram_percent DOUBLE PRECISION,
            interfaces_up BIGINT NOT NULL DEFAULT 0,
            interfaces_down BIGINT NOT NULL DEFAULT 0,
            interfaces_json TEXT NOT NULL DEFAULT '[]',
            extra_oids_json TEXT NOT NULL DEFAULT '{}',
            collected_at TEXT NOT NULL,
            UNIQUE(collector_machine_id, target_name)
        );
        CREATE INDEX IF NOT EXISTS idx_snmp_latest_client ON snmp_latest(client_id);

        CREATE TABLE IF NOT EXISTS snmp_samples (
            id BIGSERIAL PRIMARY KEY,
            collector_machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            target_machine_id INTEGER,
            target_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OK',
            sys_uptime_seconds BIGINT NOT NULL DEFAULT 0,
            cpu_percent DOUBLE PRECISION,
            ram_percent DOUBLE PRECISION,
            interfaces_up BIGINT NOT NULL DEFAULT 0,
            interfaces_down BIGINT NOT NULL DEFAULT 0,
            interfaces_json TEXT NOT NULL DEFAULT '[]',
            collected_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_snmp_samples_target_time
            ON snmp_samples(collector_machine_id, target_name, collected_at DESC);

        CREATE TABLE IF NOT EXISTS snmp_dashboard_preferences (
            client_id INTEGER NOT NULL,
            collector_machine_id INTEGER NOT NULL,
            target_name TEXT NOT NULL,
            device_type TEXT NOT NULL DEFAULT 'other',
            visible_fields_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL,
            PRIMARY KEY(collector_machine_id, target_name)
        );

        CREATE TABLE IF NOT EXISTS monitoring_client_dashboard_preferences (
            client_id INTEGER PRIMARY KEY,
            layout_json TEXT NOT NULL DEFAULT '[]',
            time_window_hours INTEGER NOT NULL DEFAULT 24,
            refresh_seconds INTEGER NOT NULL DEFAULT 60,
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitoring_client_dashboard_fullscreen_preferences (
            client_id INTEGER PRIMARY KEY,
            aspect_ratio TEXT NOT NULL DEFAULT '16:9',
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS telemetry_events (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            previous_status TEXT NOT NULL DEFAULT '',
            new_status TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            changes_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_events_machine_time
            ON telemetry_events(machine_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_telemetry_events_client_time
            ON telemetry_events(client_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS monitoring_service_count_samples (
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            collected_at TEXT NOT NULL,
            ok_count INTEGER NOT NULL DEFAULT 0,
            warn_count INTEGER NOT NULL DEFAULT 0,
            crit_count INTEGER NOT NULL DEFAULT 0,
            unknown_count INTEGER NOT NULL DEFAULT 0,
            total_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(machine_id, collected_at)
        );
        CREATE INDEX IF NOT EXISTS idx_service_count_samples_client_time
            ON monitoring_service_count_samples(client_id, collected_at DESC);

        CREATE TABLE IF NOT EXISTS security_alert_events (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            event_fingerprint TEXT NOT NULL,
            status TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            metrics_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            acknowledgement TEXT NOT NULL DEFAULT '',
            acknowledged_by TEXT NOT NULL DEFAULT '',
            acknowledged_at TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_security_alert_events_machine_time
            ON security_alert_events(machine_id, created_at DESC);
        """
    )
    tconn.execute("CREATE INDEX IF NOT EXISTS idx_snmp_latest_target_machine ON snmp_latest(target_machine_id)")
    tconn.execute("""
        CREATE TABLE IF NOT EXISTS machine_dashboard_preferences (
            machine_id INTEGER PRIMARY KEY,
            visible_fields_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL
        )
    """)
    # Itens monitorados por host (criadas aqui para a instalação limpa já ter as estruturas).
    tconn.execute("""
        CREATE TABLE IF NOT EXISTS monitoring_service_latest (
            machine_id INTEGER NOT NULL, service_name TEXT NOT NULL, status TEXT NOT NULL,
            updated_at TEXT NOT NULL, PRIMARY KEY(machine_id,service_name)
        )
    """)
    tconn.execute("""
        CREATE TABLE IF NOT EXISTS monitoring_service_events (
            id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
            service_name TEXT NOT NULL, previous_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
        )
    """)
    tconn.execute("CREATE INDEX IF NOT EXISTS idx_monitoring_service_events_target ON monitoring_service_events(machine_id,service_name,created_at)")
    tconn.execute("CREATE INDEX IF NOT EXISTS idx_monitoring_service_events_client_time ON monitoring_service_events(client_id,created_at DESC)")
    # Índices por data de corte: a retenção (prune_old_telemetry) apaga por
    # collected_at/created_at; sem eles cada limpeza varria a tabela inteira.
    for statement in (
        "CREATE INDEX IF NOT EXISTS idx_telemetry_samples_time ON telemetry_samples(collected_at)",
        "CREATE INDEX IF NOT EXISTS idx_snmp_samples_time ON snmp_samples(collected_at)",
        "CREATE INDEX IF NOT EXISTS idx_telemetry_events_time ON telemetry_events(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_security_alert_events_time ON security_alert_events(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_service_count_samples_time ON monitoring_service_count_samples(collected_at)",
        "CREATE INDEX IF NOT EXISTS idx_monitoring_service_events_time ON monitoring_service_events(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_monitoring_service_events_machine_time ON monitoring_service_events(machine_id, created_at)",
    ):
        tconn.execute(statement)
    # Última escolha do filtro global de cliente por usuário (Monitoração e relatórios).
    tconn.execute("""
        CREATE TABLE IF NOT EXISTS monitoring_user_preferences (
            username TEXT PRIMARY KEY,
            client_filter TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    # Colunas que crescem sem limite (bytes de RAM, uptime, contadores) são
    # BIGINT desde a criação: INTEGER estourava com 32 GB de RAM (HTTP 500).
    _ensure_telemetry_columns(tconn)
    _ensure_timescale(tconn)


def _ensure_timescale(tconn: Any) -> None:
    """Integração opcional com o TimescaleDB; nunca impede a inicialização."""
    try:
        from telemetry_timescale import ensure_timescale
        ensure_timescale(tconn)
    except Exception:
        try:
            tconn.rollback()
        except Exception:
            pass
        logging.getLogger("synapse_telemetry").exception("timescaledb_ensure_failed")


def reset_telemetry_schema_state() -> None:
    """Após restauração de backup, o próximo uso revalida colunas e hypertables."""
    _TELEMETRY_SCHEMA_READY.clear()
    try:
        from telemetry_timescale import reset_state
        reset_state()
    except Exception:
        pass


# Colunas criadas depois da primeira versão de cada tabela. Bancos criados por
# versões antigas recebem as colunas aqui (CREATE TABLE IF NOT EXISTS não altera
# tabelas existentes); sem isso, a telemetria respondia HTTP 500 (internal_error).
_TELEMETRY_REQUIRED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("telemetry_samples", "agent_uuid", "TEXT NOT NULL DEFAULT ''"),
    ("telemetry_samples", "cpu_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "cpu_load_1m", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "ram_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "swap_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "disk_max_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "net_rx_bps", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "net_tx_bps", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_samples", "network_interfaces_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("telemetry_latest", "agent_uuid", "TEXT NOT NULL DEFAULT ''"),
    ("telemetry_latest", "cpu_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "cpu_load_1m", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "ram_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "swap_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "disk_max_percent", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "net_rx_bps", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "net_tx_bps", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    ("telemetry_latest", "payload_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("telemetry_events", "changes_json", "TEXT NOT NULL DEFAULT '[]'"),
    # Coluna de tempo nativa usada como eixo dos hypertables opcionais (TimescaleDB).
    ("telemetry_samples", "collected_ts", "TIMESTAMPTZ"),
    ("telemetry_events", "created_ts", "TIMESTAMPTZ"),
    ("snmp_latest", "target_machine_id", "INTEGER"),
    ("snmp_latest", "extra_oids_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("hardware_inventory", "nics_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("hardware_inventory", "disks_json", "TEXT NOT NULL DEFAULT '[]'"),
)

# Contadores que crescem sem limite: versões antigas os criaram como INTEGER
# (máquinas com mais de 2 GiB de RAM ou disco respondiam HTTP 500).
_TELEMETRY_BIGINT_COLUMNS: tuple[tuple[str, str], ...] = tuple(
    (table, column)
    for table in ("telemetry_samples", "telemetry_latest")
    for column in ("ram_used_bytes", "ram_total_bytes", "tcp_established", "tcp_listen", "tcp_time_wait",
                   "tcp_close_wait", "tcp_total", "process_count", "uptime_seconds")
) + (("hardware_inventory", "ram_total_bytes"), ("snmp_latest", "sys_uptime_seconds"), ("snmp_samples", "sys_uptime_seconds"))


def _ensure_telemetry_columns(tconn: Any) -> None:
    """Idempotente: adiciona colunas ausentes e corrige contadores INTEGER→BIGINT."""
    _ensure_dashboard_type_values(tconn)
    for table, column, ddl in _TELEMETRY_REQUIRED_COLUMNS:
        tconn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {ddl}")
    wanted = set(_TELEMETRY_BIGINT_COLUMNS)
    rows = tconn.execute(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema=current_schema() AND data_type IN ('integer','smallint') "
        "AND table_name IN ('telemetry_samples','telemetry_latest','hardware_inventory','snmp_latest','snmp_samples')"
    ).fetchall()
    for row in rows:
        if hasattr(row, "keys"):
            table, column = str(row["table_name"]), str(row["column_name"])
        else:
            table, column = str(row[0]), str(row[1])
        if (table, column) in wanted:
            tconn.execute(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE BIGINT")


def _ensure_dashboard_type_values(tconn: Any) -> None:
    """Migra o tipo de dashboard legado de mapa para o valor atual ('map') e
    garante a restrição CHECK com os valores grid/map."""
    try:
        rows = tconn.execute(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid = to_regclass(current_schema() || '.monitoring_dashboards') AND contype = 'c'"
        ).fetchall()
    except Exception:
        return
    for row in rows:
        name, ddl = str(row[0]), str(row[1])
        if "dashboard_type" in ddl and "'map'" not in ddl:
            quoted = '"' + name.replace('"', '""') + '"'
            tconn.execute(f"ALTER TABLE monitoring_dashboards DROP CONSTRAINT {quoted}")
            tconn.execute("UPDATE monitoring_dashboards SET dashboard_type='map' WHERE dashboard_type NOT IN ('grid','map')")
            tconn.execute("ALTER TABLE monitoring_dashboards ADD CONSTRAINT monitoring_dashboards_type_chk "
                          "CHECK (dashboard_type IN ('grid','map'))")


def telemetry_retention_days(value: int | str | None, *, default: int) -> int:
    """Return a bounded retention period; zero explicitly disables pruning."""
    try:
        days = int(default if value is None else value)
    except (TypeError, ValueError):
        days = int(default)
    return max(0, min(3650, days))


def configured_telemetry_retention_days(value: int | str | None, *, default: int = DEFAULT_RETENTION_DAYS) -> int:
    """Restrict the system-wide telemetry history policy to supported durations."""
    try:
        selected = int(default if value is None else value)
    except (TypeError, ValueError):
        selected = int(default)
    if selected not in TELEMETRY_RETENTION_OPTIONS:
        return default if default in TELEMETRY_RETENTION_OPTIONS else DEFAULT_RETENTION_DAYS
    return selected


def _latest_payload_for_storage(payload: dict[str, Any]) -> dict[str, Any]:
    """Drop fields already normalized elsewhere or carrying needless raw detail."""
    stored = dict(payload)
    # Hardware is persisted in hardware_inventory; interfaces are retained in
    # telemetry_samples.network_interfaces_json for historical monitoring views.
    stored.pop("hardware", None)
    network = stored.get("network")
    if isinstance(network, dict) and "interfaces" in network:
        network = dict(network)
        network.pop("interfaces", None)
        stored["network"] = network
    return stored


def security_alert_fingerprint(status: str, summary: str, metrics: list[dict[str, Any]] | None = None) -> str:
    """Stable fingerprint for an aggregate security alert snapshot (no raw log data is stored)."""
    normalized = {
        "status": str(status or "UNKNOWN").upper(),
        "summary": str(summary or "").strip()[:500],
        "metrics": sorted(
            [
                {"name": str(m.get("name") or "")[:120], "value": str(m.get("value") or ""), "unit": str(m.get("unit") or "")[:40]}
                for m in (metrics or []) if isinstance(m, dict)
            ],
            key=lambda m: (m["name"].casefold(), m["value"], m["unit"]),
        ),
    }
    return hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _apply_resolved_security_status(
    current_security: dict[str, Any],
    previous_security: dict[str, Any] | None,
    *,
    has_resolved_event: bool,
) -> bool:
    """Keep a resolved security item OK until a monitored count increases again."""
    if not has_resolved_event or previous_security is None:
        return False
    if str(current_security.get("status") or "OK").upper() not in ("WARN", "CRIT"):
        return False
    old_metrics = {
        str(metric.get("name") or "").casefold(): metric.get("value")
        for metric in (previous_security.get("metrics") or []) if isinstance(metric, dict)
    }
    for metric in (current_security.get("metrics") or []):
        if not isinstance(metric, dict):
            continue
        try:
            current_value = float(metric.get("value") or 0)
            old_value = float(old_metrics.get(str(metric.get("name") or "").casefold()) or 0)
        except (TypeError, ValueError):
            continue
        if current_value > old_value:
            return False
    current_security["status"] = "OK"
    current_security["summary"] = "Evento de segurança resolvido. Sem novas ocorrências desde a resolução."
    return True


def list_security_alert_events(telemetry_conn: Any, machine_id: int, limit: int = 50) -> list[dict[str, Any]]:
    ensure_telemetry_schema(telemetry_conn)
    rows = telemetry_conn.execute(
        "SELECT * FROM security_alert_events WHERE machine_id=%s ORDER BY id DESC LIMIT %s",
        (int(machine_id), max(1, min(200, int(limit)))),
    ).fetchall()
    return [dict(row) for row in rows]


def acknowledge_security_alert_event(
    telemetry_conn: Any, event_id: int, *, acknowledgement: str, actor_username: str
) -> bool:
    """Acknowledge exactly one security event; later events remain independently alertable."""
    value = str(acknowledgement or "").strip().lower()
    if value not in {"confirmed", "acknowledged", "resolved"}:
        raise ValueError("Ação inválida para reconhecimento do evento de segurança.")
    ensure_telemetry_schema(telemetry_conn)
    cur = telemetry_conn.execute(
        "UPDATE security_alert_events SET acknowledgement=%s, acknowledged_by=%s, acknowledged_at=%s, status=CASE WHEN %s='resolved' THEN 'OK' ELSE status END WHERE id=%s",
        (value, str(actor_username or "")[:100], utc_now_iso(), value, int(event_id)),
    )
    if cur.rowcount > 0 and value == "resolved":
        event = telemetry_conn.execute("SELECT machine_id FROM security_alert_events WHERE id=%s", (int(event_id),)).fetchone()
        if event:
            mid = int(event["machine_id"])
            row = telemetry_conn.execute("SELECT payload_json FROM telemetry_latest WHERE machine_id=%s", (mid,)).fetchone()
            if row:
                try:
                    payload = json.loads(row["payload_json"] or "{}")
                except (TypeError, json.JSONDecodeError):
                    payload = {}
                plugins = payload.get("local_plugins") if isinstance(payload, dict) else None
                if isinstance(plugins, list):
                    for plugin in plugins:
                        if isinstance(plugin, dict) and str(plugin.get("name") or "").casefold() == "synapse: security logs":
                            plugin["status"] = "OK"
                            plugin["summary"] = f"Evento de segurança resolvido por {actor_username or 'usuário'}. Novas ocorrências serão registradas separadamente."
                    telemetry_conn.execute("UPDATE telemetry_latest SET payload_json=%s WHERE machine_id=%s", (json.dumps(payload, ensure_ascii=False, separators=(",", ":")), mid))
            telemetry_conn.execute("UPDATE monitoring_service_latest SET status='OK',updated_at=%s WHERE machine_id=%s AND lower(service_name)=lower(%s)", (utc_now_iso(), mid, "Synapse: Security Logs"))
    return cur.rowcount > 0


MACHINE_DASHBOARD_FIELDS = (
    "status", "cpu", "ram", "disk", "uptime", "load", "network", "tcp",
    "services", "processes", "swap",
)
MACHINE_DASHBOARD_DEFAULT_FIELDS = ("status", "cpu", "ram", "disk", "uptime", "network", "tcp")


def get_machine_dashboard_preferences(telemetry_conn: Any, machine_id: int) -> list[str] | None:
    row = telemetry_conn.execute(
        "SELECT visible_fields_json FROM machine_dashboard_preferences WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if not row:
        return None
    try:
        fields = json.loads(row["visible_fields_json"] or "[]")
    except (TypeError, ValueError, KeyError):
        fields = []
    return [field for field in fields if field in MACHINE_DASHBOARD_FIELDS] if isinstance(fields, list) else []


def save_machine_dashboard_preferences(
    telemetry_conn: Any, machine_id: int, visible_fields: list[str]
) -> None:
    safe_fields = list(dict.fromkeys(field for field in visible_fields if field in MACHINE_DASHBOARD_FIELDS))
    telemetry_conn.execute(
        """INSERT INTO machine_dashboard_preferences(machine_id, visible_fields_json, updated_at)
        VALUES(%s,%s,%s) ON CONFLICT(machine_id) DO UPDATE SET
        visible_fields_json=excluded.visible_fields_json, updated_at=excluded.updated_at""",
        (int(machine_id), json.dumps(safe_fields, separators=(",", ":")), datetime.now(UTC).isoformat()),
    )


SNMP_DEVICE_TYPES = ("machine", "switch", "wifi_router", "router", "printer", "other")
SNMP_DASHBOARD_FIELDS = (
    "status", "sys_name", "sys_descr", "sys_uptime", "cpu_percent", "ram_percent",
    "interfaces_summary", "interfaces_table", "extra_oids",
)
SNMP_DEVICE_DASHBOARD_PRESETS = {
    "machine": ("status", "cpu_percent", "ram_percent", "sys_uptime", "interfaces_summary", "interfaces_table"),
    "switch": ("status", "sys_name", "sys_uptime", "cpu_percent", "interfaces_summary", "interfaces_table"),
    "wifi_router": ("status", "sys_name", "sys_uptime", "cpu_percent", "ram_percent", "interfaces_summary", "interfaces_table", "extra_oids"),
    "router": ("status", "sys_name", "sys_uptime", "cpu_percent", "ram_percent", "interfaces_summary", "interfaces_table"),
    "printer": ("status", "sys_name", "sys_descr", "sys_uptime", "extra_oids"),
    "other": ("status", "sys_name", "sys_uptime", "interfaces_summary", "interfaces_table", "extra_oids"),
}


def get_snmp_dashboard_preferences(
    telemetry_conn: Any, client_id: int, collector_machine_id: int, target_name: str
) -> dict[str, Any] | None:
    row = telemetry_conn.execute(
        "SELECT device_type, visible_fields_json FROM snmp_dashboard_preferences WHERE client_id=%s AND collector_machine_id=%s AND target_name=%s",
        (int(client_id), int(collector_machine_id), str(target_name)[:100]),
    ).fetchone()
    if not row:
        return None
    try:
        fields = json.loads(row["visible_fields_json"] or "[]")
    except (TypeError, ValueError, KeyError):
        fields = []
    return {
        "device_type": row["device_type"] if row["device_type"] in SNMP_DEVICE_TYPES else "other",
        "visible_fields": [field for field in fields if field in SNMP_DASHBOARD_FIELDS] if isinstance(fields, list) else [],
    }


def save_snmp_dashboard_preferences(
    telemetry_conn: Any,
    client_id: int,
    collector_machine_id: int,
    target_name: str,
    device_type: str,
    visible_fields: list[str],
) -> None:
    safe_type = device_type if device_type in SNMP_DEVICE_TYPES else "other"
    safe_fields = [field for field in visible_fields if field in SNMP_DASHBOARD_FIELDS]
    telemetry_conn.execute(
        """
        INSERT INTO snmp_dashboard_preferences(client_id, collector_machine_id, target_name, device_type, visible_fields_json, updated_at)
        VALUES(%s,%s,%s,%s,%s,%s)
        ON CONFLICT(collector_machine_id, target_name) DO UPDATE SET
            client_id=excluded.client_id,
            device_type=excluded.device_type,
            visible_fields_json=excluded.visible_fields_json,
            updated_at=excluded.updated_at
        """,
        (int(client_id), int(collector_machine_id), str(target_name)[:100], safe_type,
         json.dumps(safe_fields, separators=(",", ":")), datetime.now(UTC).isoformat()),
    )


def normalize_snmp_monitoring_policy(raw: dict[str, Any] | str | None) -> dict[str, Any]:
    """Validate per-target SNMP item enablement and numeric thresholds."""
    data: Any = raw
    if isinstance(raw, str):
        try:
            data = json.loads(raw or "{}")
        except (TypeError, ValueError):
            data = {}
    if not isinstance(data, dict):
        data = {}
    raw_items = data.get("items") if isinstance(data.get("items"), dict) else {}
    items: dict[str, dict[str, Any]] = {}
    for raw_key, raw_value in list(raw_items.items())[:512]:
        key = str(raw_key or "").strip()[:300]
        if not key or not isinstance(raw_value, dict):
            continue
        entry: dict[str, Any] = {"enabled": bool(raw_value.get("enabled", True))}
        try:
            warn = float(raw_value["warn"]) if raw_value.get("warn") is not None else None
            crit = float(raw_value["crit"]) if raw_value.get("crit") is not None else None
            if warn is not None and (not math.isfinite(warn) or warn < 0 or warn > 1e15):
                warn = None
            if crit is not None and (not math.isfinite(crit) or crit < 0 or crit > 1e15):
                crit = None
            if warn is not None and crit is not None and warn >= crit:
                warn = crit = None
            if warn is not None:
                entry["warn"] = warn
            if crit is not None:
                entry["crit"] = crit
        except (TypeError, ValueError, OverflowError):
            pass
        items[key] = entry
    return {"items": items}


def snmp_enabled_monitoring_items(result: dict[str, Any], raw_policy: dict[str, Any] | str | None) -> list[dict[str, str]]:
    """List countable SNMP item states, excluding every administratively disabled item."""
    rules = normalize_snmp_monitoring_policy(raw_policy)["items"]
    output: list[dict[str, str]] = []

    def add(key: str, label: str, raw_state: Any, cause: str = "") -> None:
        if rules.get(key, {}).get("enabled", True) is False:
            return
        state = str(raw_state or "UNKNOWN").strip().upper()
        if state in {"UP", "ONLINE", "RUNNING", "ACTIVE", "1"}:
            state = "OK"
        elif state in {"DOWN", "FAILED", "ERROR", "2", "0"}:
            state = "CRIT"
        elif state not in ("OK", "WARN", "CRIT"):
            state = "UNKNOWN"
        output.append({"key": key, "label": label, "status": state, "cause": str(cause or "")[:500]})

    target_name = str(result.get("name") or result.get("target_name") or "Alvo SNMP")
    add("snmp_metric:status", f"Estado do alvo SNMP · {target_name}", result.get("status"), result.get("error") or result.get("error_message") or "")

    def numeric_item(key: str, label: str, value: Any, cause_prefix: str, fallback_key: str | None = None) -> None:
        own_rule = rules.get(key, {})
        parent_rule = rules.get(fallback_key, {}) if fallback_key else {}
        if value is None or own_rule.get("enabled", True) is False or parent_rule.get("enabled", True) is False:
            return
        try:
            number = float(value)
            if not math.isfinite(number):
                return
        except (TypeError, ValueError, OverflowError):
            return
        rule = {**parent_rule, **own_rule}
        status = "CRIT" if rule.get("crit") is not None and number >= float(rule["crit"]) else (
            "WARN" if rule.get("warn") is not None and number >= float(rule["warn"]) else "OK"
        )
        add(key, label, status, f"{cause_prefix}: {number:g}.")

    numeric_item("snmp_metric:cpu_percent", "CPU SNMP", result.get("cpu_percent"), "CPU SNMP")
    numeric_item("snmp_metric:ram_percent", "RAM SNMP", result.get("ram_percent"), "RAM SNMP")
    numeric_item("snmp_metric:sys_uptime_seconds", "Uptime SNMP", result.get("sys_uptime_seconds"), "Uptime em segundos")

    interfaces = result.get("interfaces") if isinstance(result.get("interfaces"), list) else []
    enabled_down = 0
    enabled_interface_count = 0
    for iface in interfaces[:256]:
        if not isinstance(iface, dict):
            continue
        name = str(iface.get("name") or iface.get("if_name") or iface.get("if_descr") or f"if{iface.get('index') or ''}").strip()
        if not name:
            continue
        status_key = f"snmp_interface:{name}|status"
        oper = str(iface.get("status") or iface.get("oper_status") or iface.get("admin_status") or "UNKNOWN").strip()
        if rules.get(status_key, {}).get("enabled", True):
            enabled_interface_count += 1
            if oper.casefold() not in ("up", "1", "running", "ok", "active"):
                enabled_down += 1
            add(status_key, f"Interface · {name}", oper, f"Estado operacional: {oper}")
        for suffix, value_key, octets_key in (("in_mb", "in_mb", "in_octets"), ("out_mb", "out_mb", "out_octets")):
            value = iface.get(value_key)
            if value is None and iface.get(octets_key) is not None:
                try:
                    value = float(iface[octets_key]) / (1024 * 1024)
                except (TypeError, ValueError, OverflowError):
                    value = None
            numeric_item(f"snmp_interface:{name}|{suffix}", f"Interface · {name} · {'RX' if suffix == 'in_mb' else 'TX'}", value, suffix.upper())

    for key, label, raw_count in (
        ("snmp_metric:interfaces_up", "Interfaces SNMP UP", result.get("interfaces_up")),
        ("snmp_metric:interfaces_down", "Interfaces SNMP DOWN", result.get("interfaces_down")),
    ):
        if raw_count is None:
            continue
        if key.endswith("interfaces_up") and interfaces:
            count = enabled_interface_count
        elif key.endswith("interfaces_down") and interfaces:
            count = enabled_down
        else:
            try:
                count = max(0, int(raw_count or 0))
            except (TypeError, ValueError, OverflowError):
                continue
        rule = rules.get(key, {})
        status = "CRIT" if rule.get("crit") is not None and count >= float(rule["crit"]) else (
            "WARN" if rule.get("warn") is not None and count >= float(rule["warn"]) else "OK"
        )
        add(key, label, status, f"Contagem: {count}.")

    extras = result.get("extra_oids") if isinstance(result.get("extra_oids"), dict) else {}
    for label, raw in list(extras.items())[:512]:
        values = raw.get("values") if isinstance(raw, dict) and isinstance(raw.get("values"), dict) else None
        if values is not None:
            for suffix, value in list(values.items())[:64]:
                numeric_item(f"snmp_oid:{label}::{suffix}", f"SNMP OID · {label} · {suffix}", value, "Valor", fallback_key=f"snmp_oid:{label}")
        else:
            value = raw.get("value") if isinstance(raw, dict) else raw
            numeric_item(f"snmp_oid:{label}", f"SNMP OID · {label}", value, "Valor")
    return output


def evaluate_snmp_target_policy(result: dict[str, Any], raw_policy: dict[str, Any] | str | None) -> dict[str, Any]:
    """Apply server-side item enablement/thresholds without trusting agent policy fields."""
    target = dict(result)
    policy = normalize_snmp_monitoring_policy(raw_policy)
    item_rules = policy["items"]
    severity = {"OK": 0, "WARN": 1, "CRIT": 2}
    base_status = str(target.get("status") or "OK").upper()
    if base_status not in severity:
        base_status = "WARN"
    state = base_status if item_rules.get("snmp_metric:status", {}).get("enabled", True) else "OK"
    messages = [str(target.get("error") or "")[:300]] if state != "OK" and target.get("error") else []

    def check_numeric(key: str, value: Any, label: str, fallback_key: str | None = None) -> None:
        nonlocal state
        fallback_rule = item_rules.get(fallback_key, {}) if fallback_key else {}
        if fallback_rule.get("enabled") is False:
            return
        rule = dict(fallback_rule)
        rule.update(item_rules.get(key, {}))
        if not rule.get("enabled", True) or value is None:
            return
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            return
        if not math.isfinite(number):
            return
        level = "CRIT" if rule.get("crit") is not None and number >= float(rule["crit"]) else (
            "WARN" if rule.get("warn") is not None and number >= float(rule["warn"]) else "OK"
        )
        if severity[level] > severity[state]:
            state = level
        if level != "OK":
            limit = rule.get("crit") if level == "CRIT" else rule.get("warn")
            messages.append(f"{label}: {number:g} (limiar {limit:g})")

    check_numeric("snmp_metric:cpu_percent", target.get("cpu_percent"), "CPU SNMP")
    check_numeric("snmp_metric:ram_percent", target.get("ram_percent"), "RAM SNMP")
    interfaces = target.get("interfaces") if isinstance(target.get("interfaces"), list) else []
    enabled_interface_count = 0
    enabled_interfaces_down = 0
    for iface in interfaces[:256]:
        if not isinstance(iface, dict):
            continue
        if_name = str(iface.get("name") or f"if{iface.get('index') or ''}").strip()
        if not if_name:
            continue
        key = f"snmp_interface:{if_name}|status"
        if item_rules.get(key, {}).get("enabled", True):
            enabled_interface_count += 1
            oper = str(iface.get("oper_status") or "unknown").casefold()
            if oper not in ("up", "1", "running"):
                enabled_interfaces_down += 1
                if severity["CRIT"] > severity[state]:
                    state = "CRIT"
                messages.append(f"Interface {if_name}: {oper or 'indisponível'}")
        check_numeric(f"snmp_interface:{if_name}|in_mb", iface.get("in_mb"), f"Interface {if_name} RX")
        check_numeric(f"snmp_interface:{if_name}|out_mb", iface.get("out_mb"), f"Interface {if_name} TX")
    # Do not let an aggregate include interfaces that the administrator has
    # explicitly disabled. The aggregate rule remains independently switchable.
    down_value = enabled_interfaces_down if interfaces else target.get("interfaces_down")
    up_value = enabled_interface_count if interfaces else target.get("interfaces_up")
    check_numeric("snmp_metric:interfaces_up", up_value, "Interfaces SNMP UP")
    check_numeric("snmp_metric:interfaces_down", down_value, "Interfaces SNMP DOWN")
    extras = target.get("extra_oids") if isinstance(target.get("extra_oids"), dict) else {}
    for label, raw in list(extras.items())[:512]:
        if isinstance(raw, dict) and isinstance(raw.get("values"), dict):
            for suffix, value in list(raw["values"].items())[:64]:
                check_numeric(
                    f"snmp_oid:{label}::{suffix}", value,
                    f"SNMP {label}[{suffix}]", fallback_key=f"snmp_oid:{label}",
                )
        else:
            value = raw.get("value") if isinstance(raw, dict) else raw
            check_numeric(f"snmp_oid:{label}", value, f"SNMP {label}")
    target["status"] = state
    target["error"] = "; ".join(dict.fromkeys(message for message in messages if message))[:400]
    return target


def encrypt_snmp_targets(fernet: Fernet, targets: list[dict[str, Any]]) -> bytes:
    cleaned = []
    for item in targets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "") or "").strip()[:100]
        host = str(item.get("host", "") or "").strip()[:255]
        if not name or not host:
            continue
        version = str(item.get("version", "v2c") or "v2c").strip().lower()
        if version not in SNMP_VERSIONS:
            version = "v2c"
        sec_level = str(item.get("v3_security_level", "authPriv") or "authPriv").strip()
        if sec_level not in SNMP_V3_SECURITY_LEVELS:
            sec_level = "authPriv"
        auth_proto = str(item.get("v3_auth_protocol", "SHA256") or "SHA256").strip().upper()
        if auth_proto not in SNMP_V3_AUTH_PROTOCOLS:
            auth_proto = "SHA256"
        priv_proto = str(item.get("v3_priv_protocol", "AES") or "AES").strip().upper()
        if priv_proto not in SNMP_V3_PRIV_PROTOCOLS:
            priv_proto = "AES"
        entry = {
            "name": name,
            "host": host,
            "port": max(1, min(65535, int(item.get("port") or 161))),
            "version": version,
            # Preserve this optional value encrypted for administrative editing.
            # SNMPv3 does not consume it; it is stripped before the agent policy is sent.
            "community": str(item.get("community", "") or "").strip()[:128],
            "v3_username": str(item.get("v3_username", "") or "").strip()[:128] if version == "v3" else "",
            "v3_security_level": sec_level if version == "v3" else "",
            "v3_auth_protocol": auth_proto if version == "v3" and sec_level != "noAuthNoPriv" else "",
            "v3_auth_password": str(item.get("v3_auth_password", "") or "").strip()[:128] if version == "v3" and sec_level != "noAuthNoPriv" else "",
            "v3_priv_protocol": priv_proto if version == "v3" and sec_level == "authPriv" else "",
            "v3_priv_password": str(item.get("v3_priv_password", "") or "").strip()[:128] if version == "v3" and sec_level == "authPriv" else "",
            "extra_oids": item.get("extra_oids") if isinstance(item.get("extra_oids"), dict) else {},
            "mib_profile_ids": sorted({int(pid) for pid in (item.get("mib_profile_ids") or []) if str(pid).isdigit()}),
            "target_machine_id": int(item["target_machine_id"]) if item.get("target_machine_id") not in (None, "", 0) else None,
            "monitoring_policy": normalize_snmp_monitoring_policy(item.get("monitoring_policy")),
        }
        cleaned.append(entry)
    return fernet.encrypt(json.dumps(cleaned, separators=(",", ":")).encode("utf-8"))


def decrypt_snmp_targets(fernet: Fernet, blob: bytes | None) -> list[dict[str, Any]]:
    if not blob:
        return []
    try:
        data = json.loads(fernet.decrypt(blob).decode("utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def sanitize_snmp_targets_for_agent(targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Avoid transmitting the administrative community field on SNMPv3 targets."""
    sanitized: list[dict[str, Any]] = []
    for target in targets:
        if not isinstance(target, dict):
            continue
        item = dict(target)
        # This policy is server-side only; the agent always returns raw SNMP observations.
        item.pop("monitoring_policy", None)
        if str(item.get("version") or "").strip().lower() == "v3":
            item["community"] = ""
        sanitized.append(item)
    return sanitized


MAX_SMART_DEVICES = 64
_SMART_DEVICE_RE = re.compile(r"^\{?[A-Za-z0-9][A-Za-z0-9._:#-]{0,127}\}?$")
SMART_DEFAULT_TEMP_WARN = 50.0
SMART_DEFAULT_TEMP_CRIT = 60.0
SMART_WEAR_WARN = 90.0
SMART_WEAR_CRIT = 95.0
_SMART_STATE_RANK = {"OK": 0, "UNKNOWN": 0, "WARN": 1, "CRIT": 2}


def valid_smart_device_id(value: Any) -> str:
    """Identificador de disco aceito (sda, nvme0n1, UniqueId do Windows); nunca caminhos."""
    text = " ".join(str(value or "").split())
    return text if _SMART_DEVICE_RE.match(text) else ""


def normalize_smart_device_ids(raw: Any, limit: int = MAX_SMART_DEVICES) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw[: limit * 2]:
        dev = valid_smart_device_id(item)
        key = dev.casefold()
        if dev and key not in seen:
            seen.add(key)
            out.append(dev)
        if len(out) >= limit:
            break
    return out


def smart_temperature_thresholds(raw_warn: Any, raw_crit: Any) -> tuple[float, float]:
    """Temperatura °C: WARN padrão 50 (30–85), CRIT padrão 60 (sempre acima do WARN, até 95)."""
    try:
        warn = float(raw_warn)
    except (TypeError, ValueError):
        warn = SMART_DEFAULT_TEMP_WARN
    if not math.isfinite(warn):
        warn = SMART_DEFAULT_TEMP_WARN
    warn = max(30.0, min(85.0, warn))
    try:
        crit = float(raw_crit)
    except (TypeError, ValueError):
        crit = SMART_DEFAULT_TEMP_CRIT
    if not math.isfinite(crit):
        crit = SMART_DEFAULT_TEMP_CRIT
    crit = max(31.0, min(95.0, crit))
    if crit <= warn:
        crit = min(95.0, warn + 5.0)
    return warn, crit


def _smart_number(value: Any, low: float = -1e9, high: float = 1e12) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or num < low or num > high:
        return None
    return num


def _smart_label(device_id: str) -> str:
    if len(device_id) <= 24:
        return device_id
    return device_id[:16] + "…" + device_id[-6:]


def smart_item_name(device_id: Any) -> str:
    """Nome do item monitorado de um disco SMART (ex.: "SMART [sda]")."""
    dev = valid_smart_device_id(device_id) or str(device_id or "")[:40]
    return f"SMART [{_smart_label(dev)}]"[:200]


def sanitize_smart_results(raw: Any) -> list[dict[str, Any]]:
    """Valida e limita os resultados SMART enviados pelo agente (payload nunca é confiável)."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[: MAX_SMART_DEVICES * 2]:
        if not isinstance(item, dict):
            continue
        dev = valid_smart_device_id(item.get("id"))
        if not dev:
            continue
        health = str(item.get("health") or "UNKNOWN").upper()
        if health not in ("PASSED", "FAILED", "UNKNOWN"):
            health = "UNKNOWN"
        try:
            exit_status = max(0, min(65535, int(item.get("exit_status") or 0)))
        except (TypeError, ValueError):
            exit_status = 0
        out.append({
            "id": dev,
            "name": " ".join(str(item.get("name") or dev).split())[:120],
            "model": " ".join(str(item.get("model") or "").split())[:120],
            "serial": " ".join(str(item.get("serial") or "").split())[:120],
            "health": health,
            "exit_status": exit_status,
            "temperature_c": _smart_number(item.get("temperature_c"), -50, 200),
            "reallocated_sectors": _smart_number(item.get("reallocated_sectors"), 0, 1e12),
            "pending_sectors": _smart_number(item.get("pending_sectors"), 0, 1e12),
            "uncorrectable_sectors": _smart_number(item.get("uncorrectable_sectors"), 0, 1e12),
            "wear_percent": _smart_number(item.get("wear_percent"), 0, 100),
            "power_on_hours": _smart_number(item.get("power_on_hours"), 0, 1e8),
            "critical_warning": _smart_number(item.get("critical_warning"), 0, 65535),
            "available": bool(item.get("available", True)),
            "message": " ".join(str(item.get("message") or "").split())[:300],
            "checked_at": str(item.get("checked_at") or "")[:40],
        })
        if len(out) >= MAX_SMART_DEVICES:
            break
    return out


def sanitize_block_devices(raw: Any) -> list[dict[str, Any]]:
    """Lista de discos físicos reportada pelo agente (somente para a tela de seleção do SMART)."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw[: MAX_SMART_DEVICES * 2]:
        if not isinstance(item, dict):
            continue
        dev = valid_smart_device_id(item.get("id"))
        if not dev or dev.casefold() in seen:
            continue
        seen.add(dev.casefold())
        size = _smart_number(item.get("size_bytes"), 0, 1e18)
        dev_type = str(item.get("type") or "").lower()
        out.append({
            "id": dev,
            "name": " ".join(str(item.get("name") or dev).split())[:120],
            "model": " ".join(str(item.get("model") or "").split())[:120],
            "serial": " ".join(str(item.get("serial") or "").split())[:120],
            "size_bytes": int(size or 0),
            "rotational": bool(item.get("rotational")),
            "removable": bool(item.get("removable")),
            "type": dev_type if dev_type in ("hdd", "ssd", "nvme", "raid", "mmc") else "unknown",
            "smart_supported": bool(item.get("smart_supported", True)),
        })
        if len(out) >= MAX_SMART_DEVICES:
            break
    return out


def derive_smart_disk_states(
    raw: Any, monitoring_rules: dict[str, Any] | None
) -> tuple[dict[str, str], dict[str, str], str, list[dict[str, Any]]]:
    """Itens "SMART [disco]" a partir da telemetria do agente.

    Retorna (estados, mensagens por item, pior estado, resultados saneados). Discos que não estão
    na seleção do administrador ("smart_devices") são ignorados.
    """
    results = sanitize_smart_results(raw)
    rules = monitoring_rules or {}
    selected = {dev.casefold() for dev in (rules.get("smart_devices") or [])}
    if not selected:
        # Nenhum disco escolhido pelo administrador: o agente não coleta e nada é monitorado.
        return {}, {}, "OK", []
    warn_c, crit_c = smart_temperature_thresholds(rules.get("smart_temp_warn"), rules.get("smart_temp_crit"))
    states: dict[str, str] = {}
    messages: dict[str, str] = {}
    kept: list[dict[str, Any]] = []
    worst = "OK"
    for res in results:
        if selected and res["id"].casefold() not in selected:
            continue
        item = smart_item_name(res["id"])
        reasons: list[str] = []
        level = "OK"
        if res["health"] == "FAILED":
            level = "CRIT"
            reasons.append("disco reportou falha na autoavaliação SMART")
        if res["critical_warning"]:
            level = "CRIT"
            reasons.append(f"aviso crítico NVMe ({int(res['critical_warning'])})")
        temp = res["temperature_c"]
        if temp is not None and temp >= crit_c:
            level = "CRIT"
            reasons.append(f"temperatura {temp:.0f} °C (limite {crit_c:.0f} °C)")
        elif temp is not None and temp >= warn_c and level != "CRIT":
            level = "WARN"
            reasons.append(f"temperatura {temp:.0f} °C (limite {warn_c:.0f} °C)")
        pending = res["pending_sectors"] or 0
        if pending > 0 and level != "CRIT":
            level = "WARN"
            reasons.append(f"{int(pending)} setor(es) pendente(s)")
        uncorr = res["uncorrectable_sectors"] or 0
        if uncorr > 0 and level != "CRIT":
            level = "WARN"
            reasons.append(f"{int(uncorr)} setor(es) não corrigível(is)")
        realloc = res["reallocated_sectors"] or 0
        if realloc > 0 and level != "CRIT":
            level = "WARN"
            reasons.append(f"{int(realloc)} setor(es) realocado(s)")
        wear = res["wear_percent"]
        if wear is not None and wear >= SMART_WEAR_CRIT:
            level = "CRIT"
            reasons.append(f"desgaste {wear:.0f}%")
        elif wear is not None and wear >= SMART_WEAR_WARN and level != "CRIT":
            level = "WARN"
            reasons.append(f"desgaste {wear:.0f}%")
        if level == "OK" and (not res["available"] or res["health"] == "UNKNOWN"):
            level = "UNKNOWN"
            reasons.append(res["message"] or "SMART não pôde ser lido neste ciclo")
        detail = [res["model"] or res["name"]]
        if temp is not None:
            detail.append(f"{temp:.0f} °C")
        if res["power_on_hours"]:
            detail.append(f"{int(res['power_on_hours'])} h ligado")
        if wear is not None:
            detail.append(f"desgaste {wear:.0f}%")
        summary = (" · ".join(reasons) + " · " if reasons else "SMART PASSED · ") + " · ".join(detail)
        states[item] = level
        messages[item] = summary[:300]
        kept.append(res)
        if _SMART_STATE_RANK[level] > _SMART_STATE_RANK[worst]:
            worst = level
    return states, messages, worst, kept


AGENT_SYSTEM_ITEM_KEYS = ("system:cpu", "system:ram", "system:tcp", "system:swap")
AGENT_ITEM_RULE_PREFIXES = ("system:", "plugin:", "plugin_metric:")
MAX_AGENT_ITEM_RULES = 2000
MAX_ITEM_RULE_LIMIT = 1e15
DEFAULT_SWAP_WARN = 50.0
DEFAULT_SWAP_CRIT = 80.0


def _item_rule_limit(value: Any) -> float | None:
    """Número finito para limiar; ``None`` quando ausente/inválido (limiar do check)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(num) or abs(num) > MAX_ITEM_RULE_LIMIT:
        return None
    return num


def normalize_agent_item_rules(raw: Any) -> dict[str, dict[str, Any]]:
    """Regras por item do agente: ``system:<cpu|ram|tcp|swap>``, ``plugin:<nome>`` e
    ``plugin_metric:<plugin>::<métrica>`` com ``enabled``, ``warn`` e ``crit``."""
    data = raw
    if isinstance(data, str):
        try:
            data = json.loads(data or "{}")
        except (TypeError, ValueError):
            return {}
    if not isinstance(data, dict):
        return {}
    rules: dict[str, dict[str, Any]] = {}
    for raw_key, raw_rule in list(data.items())[:MAX_AGENT_ITEM_RULES]:
        key = " ".join(str(raw_key or "").split())[:260]
        if not key or not key.startswith(AGENT_ITEM_RULE_PREFIXES) or not isinstance(raw_rule, dict):
            continue
        if key.startswith("system:") and key not in AGENT_SYSTEM_ITEM_KEYS:
            continue
        rule: dict[str, Any] = {"enabled": bool(raw_rule.get("enabled", True))}
        for field in ("warn", "crit"):
            if field not in raw_rule:
                continue
            limit = _item_rule_limit(raw_rule.get(field))
            # ``null`` explícito = sem limite (o administrador apagou o limiar do check).
            if limit is not None or raw_rule.get(field) is None:
                rule[field] = limit
        # Só as regras globais de limiar definem a direção do limiar da métrica.
        direction = str(raw_rule.get("dir") or "").strip().lower()
        if direction in ("min", "max"):
            rule["dir"] = direction
        rules[key] = rule
    return rules


def metric_direction(metric: dict[str, Any]) -> str:
    """Direção dos limiares (fonte única: ``telemetry_alerts.metric_direction``)."""
    return telemetry_alerts.metric_direction(metric)


def limit_breached(value: float, limit: float | None, direction: str) -> bool:
    """``True`` quando ``value`` viola ``limit`` na direção informada."""
    if limit is None:
        return False
    return value <= limit if direction == "min" else value >= limit


def plugin_metric_level(metric: dict[str, Any]) -> int:
    """0=OK, 1=WARN, 2=CRIT para uma métrica de plugin, respeitando a direção dos limiares."""
    if not isinstance(metric, dict):
        return 0
    try:
        value = float(metric.get("value"))
    except (TypeError, ValueError, OverflowError):
        return 0
    if not math.isfinite(value):
        return 0
    warn = _item_rule_limit(metric.get("warn"))
    crit = _item_rule_limit(metric.get("crit"))
    direction = metric_direction(metric)
    if limit_breached(value, crit, direction):
        return 2
    if limit_breached(value, warn, direction):
        return 1
    return 0


_plugin_metric_level = plugin_metric_level  # nome anterior, mantido para compatibilidade


def _is_legacy_zero_limit(field: str, limit: float, rule: dict[str, Any], metric: dict[str, Any]) -> bool:
    """Detecta limiar ``0`` gravado por engano pela tabela antiga da interface.

    A tabela mostrava ``0`` nas células de métricas que não tinham limiar; ao salvar a
    configuração, esses zeros viravam regras e marcavam como CRIT qualquer valor
    (``updates_pending=0`` com ``crit=0`` → "crítico ≤ 0"; ``reboot_required=0`` com
    ``warn=0/crit=0`` → "≥ 0").

    Regra: um limiar ``0`` que difere do limiar real do check, com o outro limiar
    mantido igual ao do check, só pode ter vindo da tabela antiga (ninguém escolhe
    "crítico quando o valor ≥ 0"). Uma configuração intencional de limiar mínimo
    (ex.: ``warn=10, crit=0``) altera os dois limiares e é preservada, assim como
    métricas cujo check já define ``0`` (``av_enabled=1;~0;~0``)."""
    if limit != 0:
        return False
    if field == "warn" and "crit" not in rule:
        return False  # "warn=0" isolado é um limiar aceito explicitamente
    if _item_rule_limit(metric.get(field)) == 0:
        return False
    rule_warn = _item_rule_limit(rule.get("warn")) if "warn" in rule else _item_rule_limit(metric.get("warn"))
    rule_crit = _item_rule_limit(rule.get("crit")) if "crit" in rule else _item_rule_limit(metric.get("crit"))
    if rule_warn is not None and rule_crit is not None and rule_crit < rule_warn:
        # par de limiar mínimo (crit < warn): intencional só se a regra também trocou o Warn
        # por um valor positivo; senão é o "crit=0" da tabela antiga ao lado do Warn do check.
        new_warn = _item_rule_limit(rule.get("warn")) if "warn" in rule else None
        if new_warn is not None and new_warn > 0 and _limit_changed(new_warn, _item_rule_limit(metric.get("warn"))):
            return False
    return True


def _limit_changed(new: float | None, original: float | None) -> bool:
    """``True`` quando a regra muda de fato o limiar do check (``0`` equivale a ausente)."""
    if new is None:
        return original is not None
    if original is None:
        return new != 0
    return new != original


def apply_metric_rule(metric: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    """Aplica ``warn``/``crit`` da regra por item sobre a métrica (``None`` remove o limiar)."""
    adjusted = dict(metric)
    for field in ("warn", "crit"):
        if field not in rule:
            continue
        limit = rule.get(field)
        if limit is None:
            adjusted.pop(field, None)
            continue
        if _is_legacy_zero_limit(field, float(limit), rule, metric):
            continue
        adjusted[field] = limit
    return adjusted


def apply_agent_item_rules(payload: dict[str, Any], rules: dict[str, Any] | None) -> dict[str, Any]:
    """Aplica as regras por item ao payload do agente antes de calcular o estado.

    - plugin desabilitado (lista ou ``plugin:<nome>``) sai do payload;
    - métrica desabilitada é removida do plugin;
    - ``warn``/``crit`` substituem os limiares do check; quando o plugin tem alguma
      métrica ajustada, o estado do plugin é recalculado a partir das métricas.
    """
    if not isinstance(payload, dict) or not isinstance(rules, dict):
        return payload
    item_rules = normalize_agent_item_rules(rules.get("item_rules", {}))
    disabled_names = {
        " ".join(str(n or "").split()).casefold()
        for n in (rules.get("disabled_plugin_names") or []) if str(n or "").strip()
    }
    plugins = payload.get("local_plugins")
    if not item_rules and not disabled_names:
        return payload
    if not isinstance(plugins, list):
        return payload
    level_label = {0: "OK", 1: "WARN", 2: "CRIT"}
    changed = False
    new_plugins: list[Any] = []
    for plugin in plugins:
        if not isinstance(plugin, dict):
            new_plugins.append(plugin)
            continue
        name = " ".join(str(plugin.get("name") or "").split())[:120]
        folded = name.casefold()
        if folded in disabled_names or item_rules.get(f"plugin:{name}", {}).get("enabled") is False:
            changed = True
            continue
        metrics = plugin.get("metrics")
        if not isinstance(metrics, list):
            new_plugins.append(plugin)
            continue
        overridden = False
        removed = False
        new_metrics: list[Any] = []
        for metric in metrics:
            if not isinstance(metric, dict):
                new_metrics.append(metric)
                continue
            rule = item_rules.get(f"plugin_metric:{name}::{str(metric.get('name') or '').strip()}")
            if not rule:
                new_metrics.append(metric)
                continue
            overridden = True
            if rule.get("enabled") is False:
                removed = True
                continue
            adjusted_metric = apply_metric_rule(metric, rule)
            if rule.get("dir") in ("min", "max") and (adjusted_metric.get("warn") is not None or adjusted_metric.get("crit") is not None):
                adjusted_metric["dir"] = rule["dir"]
            new_metrics.append(adjusted_metric)
        if not overridden:
            new_plugins.append(plugin)
            continue
        has_limits = any(
            _item_rule_limit(m.get("warn")) is not None or _item_rule_limit(m.get("crit")) is not None
            for m in new_metrics if isinstance(m, dict)
        )
        if not has_limits and not removed:
            # Nenhum limiar em jogo: vale a avaliação do próprio check (ex.: reboot pendente).
            new_plugins.append(plugin)
            continue
        updated = dict(plugin)
        updated["metrics"] = new_metrics
        computed = level_label[max((_plugin_metric_level(m) for m in new_metrics if isinstance(m, dict)), default=0)]
        original = str(plugin.get("status") or "").upper()
        unlimited = any(
            isinstance(m, dict) and _item_rule_limit(m.get("warn")) is None and _item_rule_limit(m.get("crit")) is None
            for m in new_metrics
        )
        if computed == "OK" and unlimited and original in ("WARN", "CRIT"):
            # Métricas sem limiar (ex.: reboot pendente em agentes antigos) refletem a lógica do
            # próprio check, que não pode ser recalculada aqui: o estado do check é preservado.
            computed = original
        if original in ("UNKNOWN", "") and computed == "OK":
            computed = original or "UNKNOWN"
        updated["status"] = computed
        new_plugins.append(updated)
        changed = True
    if not changed:
        return payload
    result = dict(payload)
    result["local_plugins"] = new_plugins
    return result


_OVERALL_RANK = {"OK": 0, "INFO": 0, "UNKNOWN": 1, "WARN": 2, "CRIT": 3, "OFFLINE": 4}

AGENT_METRIC_SWITCH_DEFAULTS: dict[str, bool] = {
    "cpu": True,
    "ram": True,
    "disks": True,
    "tcp": True,
    "network": True,
    "services": True,
    "processes": True,
    "uptime": True,
    "load": True,
}
MAX_DISABLED_ITEMS = 500


def normalize_disabled_item_names(raw: Any) -> list[str]:
    """Nomes de itens monitorados desligados pelo administrador (qualquer tipo de item)."""
    if not isinstance(raw, list):
        return []
    names: list[str] = []
    seen: set[str] = set()
    for raw_name in raw[:MAX_DISABLED_ITEMS * 2]:
        name = " ".join(str(raw_name or "").split())[:200]
        key = name.casefold()
        if name and key not in seen:
            names.append(name)
            seen.add(key)
        if len(names) >= MAX_DISABLED_ITEMS:
            break
    return names


def alert_disabled_by_item(alert: dict[str, Any], disabled: set[str]) -> bool:
    """``True`` quando o alerta pertence a um item desligado em 'Habilitar ou desabilitar itens'."""
    if not disabled or not isinstance(alert, dict):
        return False
    code = str(alert.get("code") or "").casefold()
    for prefix in ("svc_down:", "svc_missing:", "proc_down:"):
        if code.startswith(prefix) and code[len(prefix):].strip() in disabled:
            return True
    item = str(alert.get("item") or "").casefold()
    if not item:
        return False
    if item in disabled:
        return True
    for name in disabled:
        title = name
        if title.startswith("sca"):
            # "SCA [perfil]: título" -> "título"; o alerta usa "título (id, severidade)".
            sep = "]: " if "]: " in title else ": "
            if sep in title:
                title = title.split(sep, 1)[1]
        if title and title != name and item.startswith(title):
            return True
    return False


def filter_disabled_items(
    service_states: dict[str, str], alerts: list[dict[str, Any]], monitoring_rules: dict[str, Any],
) -> tuple[dict[str, str], list[dict[str, Any]], set[str]]:
    """Remove dos estados e alertas os itens desligados em 'Habilitar ou desabilitar itens'.

    Devolve ``(estados, alertas, chaves desligadas)``; com nada desligado, devolve os mesmos objetos."""
    disabled = {str(n).casefold() for n in (monitoring_rules.get("disabled_items") or []) if str(n).strip()}
    if not disabled:
        return service_states, alerts, disabled
    states = {n: st for n, st in service_states.items() if str(n).casefold() not in disabled}
    kept = [a for a in alerts if not alert_disabled_by_item(a, disabled)]
    return states, kept, disabled


def normalize_monitoring_rules(raw: dict[str, Any] | str | None) -> dict[str, Any]:
    data: dict[str, Any] = {}
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw or "{}")
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = {}
    elif isinstance(raw, dict):
        data = raw

    default_metrics = dict(AGENT_METRIC_SWITCH_DEFAULTS)
    raw_metrics = data.get("metrics") if isinstance(data.get("metrics"), dict) else {}
    metrics = {k: bool(raw_metrics.get(k, v)) for k, v in default_metrics.items()}

    service_rules: list[dict[str, Any]] = []
    seen_svc: set[str] = set()
    for item in (data.get("service_rules") or [])[:150]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "") or "").strip()[:120]
        if not name or name.casefold() in seen_svc:
            continue
        seen_svc.add(name.casefold())
        sev = str(item.get("severity", "CRIT") or "CRIT").upper()
        if sev not in RULE_SEVERITIES:
            sev = "CRIT"
        service_rules.append({"name": name, "severity": sev, "enabled": bool(item.get("enabled", True))})

    disk_rules: list[dict[str, Any]] = []
    seen_disk: set[str] = set()
    for item in (data.get("disk_rules") or [])[:80]:
        if not isinstance(item, dict):
            continue
        mp = str(item.get("mountpoint", "") or "").strip()[:160]
        if not mp or mp in seen_disk:
            continue
        seen_disk.add(mp)
        try:
            w = max(1.0, min(100.0, float(item.get("warn", 80.0))))
            c = max(w, min(100.0, float(item.get("crit", 90.0))))
        except (TypeError, ValueError):
            w, c = 80.0, 90.0
        sev = str(item.get("severity", "CRIT") or "CRIT").upper()
        if sev not in RULE_SEVERITIES:
            sev = "CRIT"
        disk_rules.append({"mountpoint": mp, "warn": w, "crit": c, "severity": sev, "enabled": bool(item.get("enabled", True))})

    process_rules: list[dict[str, Any]] = []
    seen_proc: set[str] = set()
    for item in (data.get("process_rules") or [])[:80]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "") or "").strip()[:120]
        if not name or name.casefold() in seen_proc:
            continue
        seen_proc.add(name.casefold())
        sev = str(item.get("severity", "CRIT") or "CRIT").upper()
        if sev not in RULE_SEVERITIES:
            sev = "CRIT"
        process_rules.append({"name": name, "severity": sev, "enabled": bool(item.get("enabled", True))})

    critical_disk_mount = str(data.get("critical_disk_mount", "") or "").strip()[:160]

    raw_tl = data.get("traffic_light_item") if isinstance(data.get("traffic_light_item"), dict) else {}
    tl_kind = str(raw_tl.get("source_kind", "overall") or "overall").strip()
    if tl_kind not in (
        "overall",
        "system_metric",
        "disk",
        "service",
        "process",
        "net_interface",
        "local_plugin",
        "local_plugin_metric",
        "snmp_metric",
        "snmp_interface",
        "snmp_oid",
    ):
        tl_kind = "overall"
    traffic_light_item = {
        "source_kind": tl_kind,
        "source_key": str(raw_tl.get("source_key", "") or "").strip()[:160],
        "snmp_target_name": str(raw_tl.get("snmp_target_name", "") or "").strip()[:100],
        "label": str(raw_tl.get("label", "") or "").strip()[:160],
    }
    traffic_light_items: list[dict[str, str]] = []
    seen_tl_items: set[tuple[str, str, str]] = set()
    for raw_item in (data.get("traffic_light_items") or [])[:3]:
        if not isinstance(raw_item, dict):
            continue
        item_kind = str(raw_item.get("source_kind", "") or "").strip()
        if item_kind not in ("system_metric", "disk", "service", "process", "net_interface", "local_plugin", "local_plugin_metric", "snmp_metric", "snmp_interface", "snmp_oid"):
            continue
        item = {
            "source_kind": item_kind,
            "source_key": str(raw_item.get("source_key", "") or "").strip()[:160],
            "snmp_target_name": str(raw_item.get("snmp_target_name", "") or "").strip()[:100],
            "label": str(raw_item.get("label", "") or "").strip()[:160],
        }
        identity = (item["source_kind"], item["source_key"], item["snmp_target_name"])
        if identity in seen_tl_items or not item["source_key"]:
            continue
        seen_tl_items.add(identity)
        traffic_light_items.append(item)

    raw_rest = data.get("rest_api_checks") if isinstance(data.get("rest_api_checks"), list) else []
    rest_enabled = {
        str(item.get("name") or "").casefold(): bool(item.get("enabled", True))
        for item in raw_rest if isinstance(item, dict)
    }
    rest_api_checks: list[dict[str, Any]] = []
    for api_check in normalize_rest_api_checks(data.get("rest_api_checks")):
        api_check["enabled"] = rest_enabled.get(str(api_check.get("name") or "").casefold(), True)
        rest_api_checks.append(api_check)

    disabled_plugin_names: list[str] = []
    seen_disabled_plugins: set[str] = set()
    raw_disabled_plugins = data.get("disabled_plugin_names")
    if isinstance(raw_disabled_plugins, list):
        for raw_name in raw_disabled_plugins[:128]:
            name = " ".join(str(raw_name or "").split())[:120]
            key = name.casefold()
            if name and key not in seen_disabled_plugins:
                disabled_plugin_names.append(name)
                seen_disabled_plugins.add(key)

    item_rules = normalize_agent_item_rules(data.get("item_rules"))
    disabled_items = normalize_disabled_item_names(data.get("disabled_items"))
    disk_thresholds: dict[str, dict[str, float]] = {}
    raw_disk_thresholds = data.get("disk_thresholds") if isinstance(data.get("disk_thresholds"), dict) else {}
    for mount, limits in list(raw_disk_thresholds.items())[:80]:
        mount_text = " ".join(str(mount or "").split())[:160]
        if not mount_text or not isinstance(limits, dict):
            continue
        clean_limits: dict[str, float] = {}
        for field in ("warn", "crit"):
            num = _item_rule_limit(limits.get(field))
            if num is not None:
                clean_limits[field] = max(0.0, min(100.0, num))
        if clean_limits:
            disk_thresholds[mount_text] = clean_limits

    smart_devices = normalize_smart_device_ids(data.get("smart_devices"))
    smart_temp_warn, smart_temp_crit = smart_temperature_thresholds(
        data.get("smart_temp_warn"), data.get("smart_temp_crit"))

    return {
        "metrics": metrics,
        "service_rules": service_rules,
        "disk_rules": disk_rules,
        "process_rules": process_rules,
        "smart_devices": smart_devices,
        "smart_temp_warn": smart_temp_warn,
        "smart_temp_crit": smart_temp_crit,
        "critical_disk_mount": critical_disk_mount,
        "traffic_light_item": traffic_light_item,
        "traffic_light_items": traffic_light_items,
        "rest_api_checks": rest_api_checks,
        "disabled_plugin_names": disabled_plugin_names,
        "item_rules": item_rules,
        "disabled_items": disabled_items,
        # Regras de limiar globais aplicadas ao host (montadas no ingest, não salvas na máquina).
        "disk_thresholds": disk_thresholds,
    }


def apply_global_threshold_rules(
    telemetry_conn: Any, main_conn: Any, payload: dict[str, Any], monitoring_rules: dict[str, Any],
    machine_id: int, client_id: int,
) -> dict[str, Any]:
    """Sobrepõe as regras da máquina com as **Regras de limiar** que casam com o host.

    A regra global vence o limiar padrão e o da máquina (padrão < máquina < regra) e
    só alcança itens numéricos que o host realmente reporta (CPU, RAM, swap, TCP,
    discos e métricas numéricas de plugins/scripts); hosts sem o item ficam
    intactos. Nunca levanta: sem regras (ou em falha) devolve ``monitoring_rules``."""
    try:
        from monitoring_operations import threshold_rule_overrides
        # Sem regras cadastradas a função sai após uma consulta leve (sem DDL/commit).
        overrides = threshold_rule_overrides(
            telemetry_conn, payload, client_id=int(client_id), main_conn=main_conn, machine_id=int(machine_id),
        )
    except Exception:  # noqa: BLE001 — regra de limiar nunca derruba a telemetria
        logging.getLogger("synapse_telemetry").warning("global_threshold_rules_failed", exc_info=True)
        return monitoring_rules
    if not overrides or not (overrides.get("item_rules") or overrides.get("disk_thresholds")):
        return monitoring_rules
    rules = dict(monitoring_rules or {})
    item_rules = normalize_agent_item_rules(rules.get("item_rules"))
    for key, limits in overrides.get("item_rules", {}).items():
        base = item_rules.get(key) if isinstance(item_rules.get(key), dict) else {}
        merged = dict(base)
        merged.update(limits)
        item_rules[key] = merged
    rules["item_rules"] = item_rules
    if overrides.get("disk_thresholds"):
        rules["disk_thresholds"] = {**dict(rules.get("disk_thresholds") or {}), **overrides["disk_thresholds"]}
    return rules


def format_bytes_human(num_bytes: int | float | str | None) -> str:
    """Format byte counts into human-readable multiples (B, KB, MB, GB, TB, PB)."""
    if isinstance(num_bytes, str):
        txt = num_bytes.strip()
        if any(txt.upper().endswith(u) for u in ("KB", "MB", "GB", "TB", "PB")):
            return txt
    try:
        val = float(num_bytes or 0)
    except (TypeError, ValueError):
        return "0 B"
    if val < 1024.0:
        return f"{int(round(val))} B"
    for unit in ("KB", "MB", "GB", "TB", "PB"):
        val /= 1024.0
        if abs(val) < 1024.0 or unit == "PB":
            decimals = 2 if unit in ("GB", "TB", "PB") else 1
            return f"{val:.{decimals}f} {unit}"
    return f"{val:.2f} PB"


def format_hardware_disks_display(hw_disks: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Return hardware disk inventory rows with total_bytes always formatted in KB/MB/GB/TB multiples."""
    formatted: list[dict[str, Any]] = []
    for d in (hw_disks or []):
        if not isinstance(d, dict):
            continue
        row = dict(d)
        row["total_bytes"] = format_bytes_human(d.get("total_bytes", 0))
        formatted.append(row)
    return formatted


def resolve_critical_disk(
    latest: dict[str, Any] | None,
    monitoring_rules: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    """Resolve the configured critical disk for a machine, or fallback to the highest-usage partition."""
    rules = normalize_monitoring_rules(monitoring_rules)
    preferred = rules.get("critical_disk_mount", "").strip()
    payload: dict[str, Any] = {}
    if isinstance(latest, dict):
        raw_p = latest.get("payload_json")
        if isinstance(raw_p, str) and raw_p:
            try:
                parsed = json.loads(raw_p)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}
        elif isinstance(latest.get("disks"), list):
            payload = latest
    disabled = {str(r.get("mountpoint") or "").casefold() for r in rules["disk_rules"] if not r.get("enabled", True)}
    disks = [d for d in (payload.get("disks") or []) if isinstance(d, dict) and str(d.get("mountpoint") or d.get("device") or "").casefold() not in disabled]

    chosen: dict[str, Any] | None = None
    is_configured = False
    if preferred and disks:
        def _norm_mount(val: str) -> str:
            s = str(val or "").strip()
            if len(s) > 1:
                s = s.rstrip("/\\")
            return s.casefold()

        pref_norm = _norm_mount(preferred)
        for d in disks:
            mp = str(d.get("mountpoint") or "").strip()
            dev = str(d.get("device") or "").strip()
            if (
                mp == preferred
                or dev == preferred
                or mp.casefold() == preferred.casefold()
                or (pref_norm and (_norm_mount(mp) == pref_norm or _norm_mount(dev) == pref_norm))
            ):
                chosen = d
                is_configured = True
                break
    if chosen is None and disks:
        chosen = max(disks, key=lambda d: float(d.get("percent") or 0.0))

    if chosen is not None:
        mp = str(chosen.get("mountpoint") or chosen.get("device") or "%s").strip()
        dev = str(chosen.get("device") or "").strip()
        pct = round(float(chosen.get("percent") or 0.0), 1)
        used_b = int(chosen.get("used_bytes") or 0)
        total_b = int(chosen.get("total_bytes") or 0)
        return {
            "mountpoint": mp,
            "device": dev,
            "percent": pct,
            "used_bytes": used_b,
            "total_bytes": total_b,
            "is_configured": is_configured,
            "label": f"{mp} ({format_bytes_human(used_b)} / {format_bytes_human(total_b)})" if total_b > 0 else mp,
        }

    fallback_pct = round(float((latest or {}).get("disk_max_percent") or 0.0), 1) if isinstance(latest, dict) else 0.0
    fallback_mp = preferred or "N/D"
    return {
        "mountpoint": fallback_mp,
        "device": "",
        "percent": fallback_pct,
        "used_bytes": 0,
        "total_bytes": 0,
        "is_configured": bool(preferred),
        "label": fallback_mp,
    }


def update_machine_monitoring_preferences(
    conn: Any,
    machine_id: int,
    *,
    critical_disk_mount: str | None = None,
    traffic_light_item: dict[str, Any] | None = None,
    traffic_light_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Update per-machine UI/monitoring preferences inside monitoring_rules_json without touching keys."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if not row:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    rules = normalize_monitoring_rules(row["monitoring_rules_json"])
    if critical_disk_mount is not None:
        rules["critical_disk_mount"] = str(critical_disk_mount).strip()[:160]
    if traffic_light_item is not None:
        rules["traffic_light_item"] = traffic_light_item
    if traffic_light_items is not None:
        rules["traffic_light_items"] = traffic_light_items[:3]
    rules = normalize_monitoring_rules(rules)
    conn.execute(
        "UPDATE agent_registrations SET monitoring_rules_json=%s, updated_at=%s WHERE machine_id=%s",
        (json.dumps(rules, separators=(",", ":")), utc_now_iso(), int(machine_id)),
    )
    return rules


def provision_agent_registration(
    conn: Any,
    machine_id: int,
    *,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    offline_after_seconds: int = DEFAULT_OFFLINE_AFTER_SECONDS,
    thresholds: dict[str, Any] | None = None,
    monitored_services: list[str] | None = None,
    monitored_processes: list[str] | None = None,
    snmp_enabled: bool = False,
    snmp_targets: list[dict[str, Any]] | None = None,
    fernet: Fernet | None = None,
    token_ttl_hours: int = 24,
) -> dict[str, Any]:
    """Create an agent registration for a machine and return a one-time enrollment token."""
    ensure_monitoring_schema(conn)
    machine = conn.execute(
        "SELECT id, client_id, name FROM app.machines WHERE id=%s",
        (int(machine_id),),
    ).fetchone()
    if not machine:
        raise ValueError("Máquina não encontrada.")
    existing = conn.execute(
        "SELECT * FROM agent_registrations WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if existing:
        raise ValueError("Esta máquina já possui registro de agente. Use a opção de revogar e reemitir chave.")
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_enrollment_token(raw_token)
    stamp = utc_now_iso()
    expires_at = (
        datetime.now(UTC) + timedelta(hours=max(1, min(168, int(token_ttl_hours))))
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    agent_uuid = str(uuid.uuid4())
    interval_clean = max(60, min(3600, int(interval_seconds)))
    offline_clean = max(60, min(86400, int(offline_after_seconds)))
    thresholds_clean = normalize_thresholds(thresholds)
    services_clean = sorted({str(s).strip() for s in (monitored_services or []) if str(s).strip()})
    processes_clean = sorted({str(p).strip() for p in (monitored_processes or []) if str(p).strip()})
    snmp_blob = encrypt_snmp_targets(fernet, snmp_targets or []) if fernet and snmp_targets else None

    conn.execute(
        """
        INSERT INTO agent_registrations (
            machine_id, client_id, agent_uuid, status, key_generation,
            enrollment_token_hash, enrollment_expires_at,
            interval_seconds, offline_after_seconds, thresholds_json,
            monitored_services_json, monitored_processes_json,
            snmp_enabled, snmp_targets_encrypted, created_at, updated_at
        ) VALUES (%s,%s,%s,'pending_enrollment',1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """,
        (
            int(machine["id"]),
            int(machine["client_id"]),
            agent_uuid,
            token_hash,
            expires_at,
            interval_clean,
            offline_clean,
            json.dumps(thresholds_clean, separators=(",", ":")),
            json.dumps(services_clean, separators=(",", ":")),
            json.dumps(processes_clean, separators=(",", ":")),
            int(bool(snmp_enabled)),
            snmp_blob,
            stamp,
            stamp,
        ),
    )
    conn.execute("UPDATE app.machines SET monitoring_mode='agent', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE id=%s", (int(machine["id"]),))
    return {
        "machine_id": int(machine["id"]),
        "client_id": int(machine["client_id"]),
        "agent_uuid": agent_uuid,
        "key_generation": 1,
        "enrollment_token": raw_token,
        "enrollment_expires_at": expires_at,
    }


def update_agent_policy(
    conn: Any,
    machine_id: int,
    *,
    interval_seconds: int,
    offline_after_seconds: int,
    thresholds: dict[str, Any],
    monitored_services: list[str],
    monitored_processes: list[str],
    snmp_enabled: bool,
    snmp_targets: list[dict[str, Any]],
    fernet: Fernet,
    monitoring_rules: dict[str, Any] | None = None,
) -> None:
    """Update monitoring thresholds, services, processes and SNMP targets without changing keys."""
    ensure_monitoring_schema(conn)
    interval_clean = max(60, min(3600, int(interval_seconds)))
    offline_clean = max(60, min(86400, int(offline_after_seconds)))
    thresholds_clean = normalize_thresholds(thresholds)
    services_clean = sorted({str(s).strip() for s in monitored_services if str(s).strip()})
    processes_clean = sorted({str(p).strip() for p in monitored_processes if str(p).strip()})
    snmp_blob = encrypt_snmp_targets(fernet, snmp_targets) if snmp_targets else None
    if monitoring_rules is not None:
        # Preserve per-machine UI preferences (critical_disk_mount and traffic lights)
        # unless explicitly passed in monitoring_rules.
        existing_row = conn.execute(
            "SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=%s",
            (int(machine_id),),
        ).fetchone()
        existing_rules = normalize_monitoring_rules(existing_row["monitoring_rules_json"] if existing_row else "{}")
        merged_input = dict(monitoring_rules) if isinstance(monitoring_rules, dict) else {}
        if "critical_disk_mount" not in merged_input and existing_rules.get("critical_disk_mount"):
            merged_input["critical_disk_mount"] = existing_rules["critical_disk_mount"]
        if "traffic_light_item" not in merged_input and existing_rules.get("traffic_light_item"):
            merged_input["traffic_light_item"] = existing_rules["traffic_light_item"]
        if "traffic_light_items" not in merged_input and existing_rules.get("traffic_light_items"):
            merged_input["traffic_light_items"] = existing_rules["traffic_light_items"]
        rules_norm = normalize_monitoring_rules(merged_input)
        for sr in rules_norm["service_rules"]:
            if sr["enabled"] and sr["name"] not in services_clean:
                services_clean.append(sr["name"])
        for pr in rules_norm["process_rules"]:
            if pr["enabled"] and pr["name"] not in processes_clean:
                processes_clean.append(pr["name"])
        services_clean = sorted(set(services_clean))
        processes_clean = sorted(set(processes_clean))
        cur = conn.execute(
            """
            UPDATE agent_registrations
            SET interval_seconds=%s, offline_after_seconds=%s, thresholds_json=%s,
                monitored_services_json=%s, monitored_processes_json=%s,
                snmp_enabled=%s, snmp_targets_encrypted=%s, monitoring_rules_json=%s, updated_at=%s
            WHERE machine_id=%s
            """,
            (
                interval_clean,
                offline_clean,
                json.dumps(thresholds_clean, separators=(",", ":")),
                json.dumps(services_clean, separators=(",", ":")),
                json.dumps(processes_clean, separators=(",", ":")),
                int(bool(snmp_enabled)),
                snmp_blob,
                json.dumps(rules_norm, separators=(",", ":")),
                utc_now_iso(),
                int(machine_id),
            ),
        )
    else:
        cur = conn.execute(
            """
            UPDATE agent_registrations
            SET interval_seconds=%s, offline_after_seconds=%s, thresholds_json=%s,
                monitored_services_json=%s, monitored_processes_json=%s,
                snmp_enabled=%s, snmp_targets_encrypted=%s, updated_at=%s
            WHERE machine_id=%s
            """,
            (
                interval_clean,
                offline_clean,
                json.dumps(thresholds_clean, separators=(",", ":")),
                json.dumps(services_clean, separators=(",", ":")),
                json.dumps(processes_clean, separators=(",", ":")),
                int(bool(snmp_enabled)),
                snmp_blob,
                utc_now_iso(),
                int(machine_id),
            ),
        )
    if cur.rowcount == 0:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    if not snmp_enabled:
        _unmonitor_snmp_dependents(conn, int(machine_id))


def _unmonitor_snmp_dependents(conn: Any, collector_machine_id: int) -> int:
    """Clear active SNMP configuration without deleting machines or telemetry history."""
    cur = conn.execute(
        "UPDATE app.machines SET monitoring_mode='none', snmp_collector_machine_id=NULL, "
        "snmp_config_encrypted=NULL WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=%s",
        (int(collector_machine_id),),
    )
    return int(cur.rowcount or 0)


def deactivate_orphan_snmp_targets(
    conn: Any, *, allowed_client_ids: list[int] | None = None
) -> int:
    """Deactivate SNMP configurations with no valid same-client enabled collector.

    This only clears monitoring fields on machine inventory rows. It does not
    delete machines, collectors, or any telemetry/history records.
    """
    ensure_monitoring_schema(conn)
    query = """
        UPDATE app.machines
        SET monitoring_mode='none', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL
        WHERE monitoring_mode='snmp' AND (
            snmp_collector_machine_id IS NULL OR snmp_config_encrypted IS NULL OR NOT EXISTS (
                SELECT 1 FROM agent_registrations cr
                WHERE cr.machine_id=app.machines.snmp_collector_machine_id
                  AND cr.client_id=app.machines.client_id
                  AND cr.snmp_enabled=1
                  AND cr.status IN ('active','pending_enrollment')
            )
        )
    """
    params: list[int] = []
    if allowed_client_ids is not None:
        ids = sorted({int(cid) for cid in allowed_client_ids})
        if not ids:
            return 0
        query += " AND client_id IN (" + ",".join("%s" for _ in ids) + ")"
        params.extend(ids)
    return int(conn.execute(query, params).rowcount or 0)


def list_machines_requiring_agent_pairing(
    conn: Any,
    *,
    allowed_client_ids: list[int] | None = None,
) -> list[dict[str, Any]]:
    """List unmonitored inventory plus flagged-but-broken agent/SNMP configurations."""
    ensure_monitoring_schema(conn)
    # Expirations use normalized UTC ISO-8601 strings (YYYY-MM-DDTHH:MM:SSZ),
    # whose lexical ordering matches chronological ordering in PostgreSQL and
    # PostgreSQL. This avoids database-specific date functions.
    now_iso = utc_now_iso()
    query = """
        SELECT m.id, m.name, m.client_machine_number, m.client_id,
               COALESCE(NULLIF(c.company,''), c.name) AS client_label,
               COALESCE(m.monitoring_mode,'none') AS monitoring_mode,
               ar.id AS agent_registration_id, ar.status AS agent_status,
               ar.enrollment_expires_at, m.ip_address,
               m.snmp_collector_machine_id, m.snmp_config_encrypted,
               CASE
                 WHEN COALESCE(m.monitoring_mode,'none')='agent' AND ar.id IS NULL THEN 'Agente sem registro'
                 WHEN COALESCE(m.monitoring_mode,'none')='agent' AND ar.status='revoked' THEN 'Agente revogado'
                 WHEN COALESCE(m.monitoring_mode,'none')='agent' AND ar.status='pending_enrollment'
                      AND (ar.enrollment_expires_at='' OR ar.enrollment_expires_at < %s) THEN 'Convite expirado'
                 WHEN COALESCE(m.monitoring_mode,'none')='snmp' THEN 'Configuração SNMP incompleta ou coletor inativo'
                 ELSE 'Não monitorada'
               END AS repair_reason
        FROM app.machines m
        JOIN app.clients c ON c.id = m.client_id
        LEFT JOIN agent_registrations ar ON ar.machine_id = m.id
        WHERE (
          (COALESCE(m.monitoring_mode,'none')='none' AND ar.id IS NULL)
          OR (COALESCE(m.monitoring_mode,'none')='agent' AND (
                ar.id IS NULL OR ar.status='revoked'
                OR (ar.status='pending_enrollment' AND (ar.enrollment_expires_at='' OR ar.enrollment_expires_at < %s))
          ))
          OR (COALESCE(m.monitoring_mode,'none')='snmp' AND (
                m.snmp_collector_machine_id IS NULL OR m.snmp_config_encrypted IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM agent_registrations cr
                    WHERE cr.machine_id=m.snmp_collector_machine_id AND cr.client_id=m.client_id
                      AND cr.status IN ('active','pending_enrollment') AND cr.snmp_enabled=1
                )
          ))
        )
    """
    params: list[Any] = [now_iso, now_iso]
    if allowed_client_ids is not None:
        client_ids = sorted({int(client_id) for client_id in allowed_client_ids})
        if not client_ids:
            return []
        placeholders = ",".join("%s" for _ in client_ids)
        query += f" AND m.client_id IN ({placeholders})"
        params.extend(client_ids)
    query += " ORDER BY client_label , m.name "
    return [dict(row) for row in conn.execute(query, params).fetchall()]


def scan_machines_with_monitoring_flags(
    conn: Any, *, allowed_client_ids: list[int] | None = None
) -> list[dict[str, Any]]:
    """Find only explicitly flagged agent/SNMP machines lacking a functional monitoring path."""
    candidates = list_machines_requiring_agent_pairing(conn, allowed_client_ids=allowed_client_ids)
    return [row for row in candidates if row.get("monitoring_mode") in ("agent", "snmp")]


def list_monitored_machines(
    conn: Any,
    *,
    allowed_client_ids: list[int] | None = None,
) -> list[dict[str, Any]]:
    """List enrolled agent hosts and explicitly configured SNMP targets without deleting inventory rows."""
    ensure_monitoring_schema(conn)
    query = """
        SELECT m.id AS machine_id, m.client_id, m.name AS machine_name,
               m.client_machine_number, m.monitoring_mode,
               COALESCE(m.monitoring_panels_visible, 1) AS monitoring_panels_visible,
               m.snmp_collector_machine_id, COALESCE(NULLIF(c.company,''), c.name) AS client_label,
               ar.status AS agent_status, ar.agent_version, ar.agent_os, ar.agent_arch,
               ar.last_seen_at, ar.update_requested_version
        FROM app.machines m
        JOIN app.clients c ON c.id=m.client_id
        LEFT JOIN agent_registrations ar ON ar.machine_id=m.id
        WHERE m.monitoring_mode IN ('agent','snmp')
    """
    params: list[Any] = []
    if allowed_client_ids is not None:
        ids = sorted({int(client_id) for client_id in allowed_client_ids})
        if not ids:
            return []
        query += " AND m.client_id IN (" + ",".join("%s" for _ in ids) + ")"
        params.extend(ids)
    query += " ORDER BY client_label , m.name "
    return [dict(row) for row in conn.execute(query, params).fetchall()]


def set_machine_monitoring_panels_visible(
    conn: Any,
    machine_id: int,
    *,
    visible: bool,
) -> dict[str, Any]:
    """Hide/show a monitored machine in monitoring panels without changing its collection configuration."""
    ensure_monitoring_schema(conn)
    cur = conn.execute(
        "UPDATE app.machines SET monitoring_panels_visible=%s WHERE id=%s",
        (int(bool(visible)), int(machine_id)),
    )
    if cur.rowcount != 1:
        raise ValueError("Máquina não encontrada.")
    return {"machine_id": int(machine_id), "monitoring_panels_visible": bool(visible)}


def _agent_version_tuple(value: str) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?", str(value or "").strip())
    return tuple(int(part) for part in match.groups()) if match else None


def request_agent_update(
    conn: Any,
    machine_id: int,
    *,
    target_version: str,
    actor_username: str,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Queue a fixed signed release for an active agent that has checked in recently."""
    ensure_monitoring_schema(conn)
    target_version = str(target_version or "").strip()
    target_tuple = _agent_version_tuple(target_version)
    if target_tuple is None:
        raise ValueError("Versão de atualização inválida.")
    row = conn.execute(
        "SELECT status, agent_version, last_seen_at, offline_after_seconds FROM agent_registrations WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if not row or row["status"] != "active":
        raise ValueError("Somente um agente ativo pode receber atualização.")
    last_seen = parse_iso_utc(row["last_seen_at"])
    ref = now_dt or datetime.now(UTC)
    if not last_seen or (ref - last_seen).total_seconds() > max(60, int(row["offline_after_seconds"] or DEFAULT_OFFLINE_AFTER_SECONDS)):
        raise ValueError("O agente não está conectado recentemente; atualizações só podem ser solicitadas a agentes conectados.")
    current_tuple = _agent_version_tuple(row["agent_version"])
    if current_tuple is None:
        raise ValueError("A versão atual do agente não é conhecida; atualize localmente antes de usar a atualização pelo painel.")
    if target_tuple <= current_tuple:
        raise ValueError("A versão disponível não é mais nova que a instalada.")
    stamp = utc_now_iso()
    conn.execute(
        "UPDATE agent_registrations SET update_requested_version=%s, update_requested_at=%s, update_requested_by=%s, updated_at=%s WHERE machine_id=%s",
        (target_version, stamp, str(actor_username or "admin")[:100], stamp, int(machine_id)),
    )
    return {"machine_id": int(machine_id), "current_version": str(row["agent_version"]), "target_version": target_version, "requested_at": stamp}


def cancel_agent_update_request(conn: Any, machine_id: int) -> bool:
    ensure_monitoring_schema(conn)
    cur = conn.execute(
        "UPDATE agent_registrations SET update_requested_version='', update_requested_at='', update_requested_by='', updated_at=%s WHERE machine_id=%s AND update_requested_version<>''",
        (utc_now_iso(), int(machine_id)),
    )
    return cur.rowcount > 0


MAX_BULK_AGENT_UPDATES = 2000


def plan_agent_update_targets(
    candidates: Iterable[dict[str, Any]],
    target_version: str,
    asset_available: Callable[[str, str], bool],
) -> dict[str, list[dict[str, Any]]]:
    """Split agent rows into bulk-update targets and skipped rows with the reason.

    Only pre-filters what the inventory already exposes (status, version, pending
    request and platform binary). The authoritative checks still run inside
    ``request_agent_update`` for every selected machine.
    """
    target_tuple = _agent_version_tuple(target_version)
    if target_tuple is None:
        raise ValueError("Versão de atualização inválida.")
    eligible: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for machine in candidates:
        try:
            mid = int(machine.get("machine_id") or 0)
        except (TypeError, ValueError):
            continue
        if mid <= 0:
            continue
        name = str(machine.get("machine_name") or machine.get("name") or mid)

        def _skip(reason: str, _mid: int = mid, _name: str = name) -> None:
            skipped.append({"machine_id": _mid, "machine_name": _name, "reason": reason})

        if str(machine.get("status") or "") != "active":
            _skip("agente inativo")
            continue
        if str(machine.get("effective_status") or "").upper() == "OFFLINE":
            _skip("agente offline")
            continue
        current_tuple = _agent_version_tuple(machine.get("agent_version"))
        if current_tuple is None:
            _skip("versão instalada desconhecida")
            continue
        if current_tuple >= target_tuple:
            _skip("já está na versão publicada")
            continue
        if str(machine.get("update_requested_version") or "").strip():
            _skip("já existe pedido de atualização pendente")
            continue
        goos = str(machine.get("agent_os") or "").strip()
        arch = str(machine.get("agent_arch") or "").strip()
        if not asset_available(goos, arch):
            _skip(f"sem binário para {goos or '?'}/{arch or '?'}")
            continue
        if len(eligible) >= MAX_BULK_AGENT_UPDATES:
            _skip(f"limite de {MAX_BULK_AGENT_UPDATES} agentes por lote atingido; repita a operação")
            continue
        eligible.append({"machine_id": mid, "machine_name": name, "current_version": str(machine.get("agent_version"))})
    return {"eligible": eligible, "skipped": skipped}


def bulk_request_agent_updates(
    conn: Any,
    targets: Iterable[dict[str, Any]],
    *,
    target_version: str,
    actor_username: str,
    now_dt: datetime | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Queue the same release for several agents; per-machine failures never abort the batch."""
    ensure_monitoring_schema(conn)
    requested: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for target in targets:
        mid = int(target.get("machine_id") or 0)
        name = str(target.get("machine_name") or mid)
        try:
            requested.append(request_agent_update(
                conn, mid, target_version=target_version, actor_username=actor_username, now_dt=now_dt,
            ))
        except ValueError as exc:
            failed.append({"machine_id": mid, "machine_name": name, "reason": str(exc)})
    return {"requested": requested, "failed": failed}


def list_snmp_collector_agents(
    conn: Any,
    *,
    client_id: int | None = None,
    exclude_machine_id: int | None = None,
) -> list[dict[str, Any]]:
    """List machines with an agent enabled as SNMP collector, including linked SNMP machine counts."""
    ensure_monitoring_schema(conn)
    query = """
        SELECT ar.machine_id, ar.client_id, ar.status, ar.agent_uuid, ar.last_seen_at,
               m.name AS machine_name, m.client_machine_number, m.ip_address,
               COALESCE(NULLIF(c.company,''), c.name) AS client_label,
               (SELECT COUNT(*) FROM app.machines sm WHERE sm.monitoring_mode='snmp' AND sm.snmp_collector_machine_id=ar.machine_id) AS snmp_machines_count
        FROM agent_registrations ar
        JOIN app.machines m ON m.id = ar.machine_id
        JOIN app.clients c ON c.id = ar.client_id
        WHERE ar.snmp_enabled = 1 AND ar.status <> 'revoked'
    """
    params: list[Any] = []
    if client_id is not None:
        query += " AND ar.client_id = %s"
        params.append(int(client_id))
    if exclude_machine_id is not None:
        query += " AND ar.machine_id <> %s"
        params.append(int(exclude_machine_id))
    query += " ORDER BY client_label , m.name "
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def decrypt_machine_snmp_config(fernet: Fernet, blob: bytes | None) -> dict[str, Any]:
    items = decrypt_snmp_targets(fernet, blob)
    return items[0] if items else {}


def configure_machine_monitoring(
    conn: Any,
    machine_id: int,
    *,
    monitoring_mode: str,
    fernet: Fernet,
    is_snmp_collector: bool = False,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    snmp_collector_machine_id: int | None = None,
    snmp_config: dict[str, Any] | None = None,
    actor_username: str = "",
) -> dict[str, Any]:
    """Configure how a machine is monitored ('none', 'agent', or 'snmp' via an SNMP collector agent)."""
    ensure_monitoring_schema(conn)
    mode = str(monitoring_mode or "none").strip().lower()
    if mode not in MONITORING_MODES:
        raise ValueError("Modo de monitoramento inválido. Use none, agent ou snmp.")
    machine = conn.execute(
        "SELECT id, client_id, name, ip_address FROM app.machines WHERE id=%s",
        (int(machine_id),),
    ).fetchone()
    if not machine:
        raise ValueError("Máquina não encontrada.")

    result: dict[str, Any] = {"machine_id": int(machine_id), "monitoring_mode": mode}
    if mode == "none":
        dependents = conn.execute(
            "SELECT id FROM app.machines WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=%s",
            (int(machine_id),),
        ).fetchall()
        if dependents:
            conn.execute(
                "UPDATE app.machines SET monitoring_mode='none', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=%s",
                (int(machine_id),),
            )
        conn.execute(
            "UPDATE app.machines SET monitoring_mode='none', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE id=%s",
            (int(machine_id),),
        )
        existing = conn.execute("SELECT id, status FROM agent_registrations WHERE machine_id=%s", (int(machine_id),)).fetchone()
        if existing and existing["status"] != "revoked":
            revoke_agent_keys(conn, int(machine_id), actor_username=actor_username or "system", reason="Monitoramento desativado no cadastro da máquina")
        result["dependent_snmp_machines_unmonitored"] = len(dependents)
        return result

    if mode == "agent":
        conn.execute(
            "UPDATE app.machines SET monitoring_mode='agent', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE id=%s",
            (int(machine_id),),
        )
        existing = conn.execute("SELECT id FROM agent_registrations WHERE machine_id=%s", (int(machine_id),)).fetchone()
        if not existing:
            prov = provision_agent_registration(
                conn,
                int(machine_id),
                interval_seconds=interval_seconds,
                snmp_enabled=bool(is_snmp_collector),
                fernet=fernet,
            )
            result["provisioned"] = prov
        else:
            conn.execute(
                "UPDATE agent_registrations SET snmp_enabled=%s, updated_at=%s WHERE machine_id=%s",
                (int(bool(is_snmp_collector)), utc_now_iso(), int(machine_id)),
            )
            if not is_snmp_collector:
                _unmonitor_snmp_dependents(conn, int(machine_id))
        return result

    # mode == 'snmp'
    if not snmp_collector_machine_id:
        raise ValueError("Selecione qual agente coletor SNMP fará a coleta desta máquina.")
    if int(snmp_collector_machine_id) == int(machine_id):
        raise ValueError("Uma máquina monitorada apenas por SNMP não pode ser coletor de si mesma.")
    collector = conn.execute(
        "SELECT machine_id, client_id, snmp_enabled, status FROM agent_registrations WHERE machine_id=%s",
        (int(snmp_collector_machine_id),),
    ).fetchone()
    if not collector or not collector["snmp_enabled"] or collector["status"] == "revoked":
        raise ValueError("O agente coletor SNMP selecionado não está ativo ou não tem coleta SNMP habilitada.")
    if int(collector["client_id"]) != int(machine["client_id"]):
        raise ValueError("Por segurança, o agente coletor SNMP deve pertencer ao mesmo cliente da máquina monitorada.")

    cfg_in = dict(snmp_config or {})
    cfg_in["name"] = str(cfg_in.get("name") or machine["name"]).strip()[:100]
    cfg_in["host"] = str(cfg_in.get("host") or machine["ip_address"] or "").strip()[:255]
    cfg_in["target_machine_id"] = int(machine["id"])
    if not cfg_in["host"]:
        raise ValueError("Informe o endereço IP ou hostname SNMP da máquina.")
    ver = str(cfg_in.get("version", "v2c") or "v2c").strip().lower()
    if ver in ("v1", "v2c") and not str(cfg_in.get("community", "") or "").strip():
        raise ValueError("Informe a community SNMP para versão v1/v2c.")
    if ver == "v3" and not str(cfg_in.get("v3_username", "") or "").strip():
        raise ValueError("Informe o usuário para SNMP v3.")
    blob = encrypt_snmp_targets(fernet, [cfg_in])
    conn.execute(
        "UPDATE app.machines SET monitoring_mode='snmp', snmp_collector_machine_id=%s, snmp_config_encrypted=%s WHERE id=%s",
        (int(snmp_collector_machine_id), blob, int(machine_id)),
    )
    result["snmp_collector_machine_id"] = int(snmp_collector_machine_id)
    return result


def resolve_effective_collector_snmp_targets(
    conn: Any,
    fernet: Fernet,
    collector_machine_id: int,
) -> list[dict[str, Any]]:
    """Build full SNMP targets list pushed to an agent collector: manual targets + all SNMP machines assigned to it."""
    ensure_monitoring_schema(conn)
    reg = conn.execute(
        "SELECT client_id, snmp_enabled, snmp_targets_encrypted FROM agent_registrations WHERE machine_id=%s",
        (int(collector_machine_id),),
    ).fetchone()
    if not reg or not reg["snmp_enabled"]:
        return []
    combined: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    # 1. Machines assigned to this collector via machines.monitoring_mode = 'snmp'
    assigned_rows = conn.execute(
        """
        SELECT id, name, ip_address, snmp_config_encrypted
        FROM app.machines
        WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=%s AND client_id=%s
        ORDER BY name , id
        """,
        (int(collector_machine_id), int(reg["client_id"])),
    ).fetchall()
    for mrow in assigned_rows:
        cfg = decrypt_machine_snmp_config(fernet, mrow["snmp_config_encrypted"])
        if not cfg:
            continue
        cfg["name"] = str(cfg.get("name") or mrow["name"]).strip()[:100]
        cfg["host"] = str(cfg.get("host") or mrow["ip_address"] or "").strip()[:255]
        cfg["target_machine_id"] = int(mrow["id"])
        if cfg["name"] and cfg["host"]:
            seen_names.add(cfg["name"].casefold())
            combined.append(cfg)

    # 2. Additional SNMP targets configured directly on the collector agent
    for manual in decrypt_snmp_targets(fernet, reg["snmp_targets_encrypted"]):
        mname = str(manual.get("name", "") or "").strip()
        if not mname or mname.casefold() in seen_names:
            continue
        seen_names.add(mname.casefold())
        combined.append(manual)

    return resolve_snmp_targets_with_mibs(conn, combined)


def resolve_effective_collector_snmp_targets_batch(
    conn: Any,
    fernet: Fernet,
    collector_machine_ids: list[int] | set[int],
) -> dict[int, list[dict[str, Any]]]:
    """Resolve effective SNMP targets for many collectors using bounded SQL queries."""
    ids = sorted({int(mid) for mid in collector_machine_ids if int(mid) > 0})
    if not ids:
        return {}
    ensure_monitoring_schema(conn)
    placeholders = ",".join("%s" for _ in ids)
    registrations = conn.execute(
        f"SELECT machine_id,client_id,snmp_enabled,snmp_targets_encrypted FROM agent_registrations WHERE machine_id IN ({placeholders})",
        ids,
    ).fetchall()
    regs = {
        int(row["machine_id"]): row for row in registrations
        if bool(row["snmp_enabled"])
    }
    grouped: dict[int, list[dict[str, Any]]] = {mid: [] for mid in regs}
    if not regs:
        return {mid: [] for mid in ids}

    reg_ids = sorted(regs)
    reg_placeholders = ",".join("%s" for _ in reg_ids)
    assigned = conn.execute(
        f"""SELECT m.snmp_collector_machine_id AS collector_machine_id,
                   m.id,m.name,m.ip_address,m.snmp_config_encrypted
            FROM app.machines m
            JOIN agent_registrations ar ON ar.machine_id=m.snmp_collector_machine_id
            WHERE m.monitoring_mode='snmp' AND m.snmp_collector_machine_id IN ({reg_placeholders})
              AND ar.snmp_enabled=1 AND m.client_id=ar.client_id
            ORDER BY m.snmp_collector_machine_id,m.name ,m.id""",
        reg_ids,
    ).fetchall()
    seen: dict[int, set[str]] = {mid: set() for mid in regs}
    for row in assigned:
        mid = int(row["collector_machine_id"])
        cfg = decrypt_machine_snmp_config(fernet, row["snmp_config_encrypted"])
        if not cfg:
            continue
        cfg["name"] = str(cfg.get("name") or row["name"]).strip()[:100]
        cfg["host"] = str(cfg.get("host") or row["ip_address"] or "").strip()[:255]
        cfg["target_machine_id"] = int(row["id"])
        if cfg["name"] and cfg["host"]:
            seen[mid].add(cfg["name"].casefold())
            grouped[mid].append(cfg)

    for mid, reg in regs.items():
        for manual in decrypt_snmp_targets(fernet, reg["snmp_targets_encrypted"]):
            name = str(manual.get("name") or "").strip()
            if name and name.casefold() not in seen[mid]:
                seen[mid].add(name.casefold())
                grouped[mid].append(manual)

    profiles_by_id = {int(profile["id"]): profile for profile in list_mib_profiles(conn)}
    return {
        mid: resolve_snmp_targets_with_mibs(conn, targets, profiles_by_id=profiles_by_id)
        for mid, targets in grouped.items()
    } | {mid: [] for mid in ids if mid not in grouped}


def remove_inactive_snmp_messages(
    main_conn: Any,
    telemetry_conn: Any,
    fernet: Fernet,
    collector_machine_id: int,
) -> dict[str, int]:
    """Remove stale SNMP alerts from the current detail view, preserving history."""
    machine_id = int(collector_machine_id)
    active_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id)
    active_by_name = {
        str(target.get("name") or "").strip().casefold(): target
        for target in active_targets if str(target.get("name") or "").strip()
    }
    row = telemetry_conn.execute(
        "SELECT alerts_json,payload_json FROM telemetry_latest WHERE machine_id=%s", (machine_id,)
    ).fetchone()
    removed_alerts = 0
    removed_results = 0
    if row:
        try:
            alerts = json.loads(row["alerts_json"] or "[]")
            if not isinstance(alerts, list):
                alerts = []
        except (TypeError, json.JSONDecodeError):
            alerts = []
        try:
            payload = json.loads(row["payload_json"] or "{}")
            if not isinstance(payload, dict):
                payload = {}
        except (TypeError, json.JSONDecodeError):
            payload = {}

        stale_names: set[str] = set()
        snmp_results = payload.get("snmp_results")
        if isinstance(snmp_results, list):
            kept_results = []
            for result in snmp_results:
                if not isinstance(result, dict):
                    kept_results.append(result)
                    continue
                name = str(result.get("name") or "").strip()
                target = active_by_name.get(name.casefold())
                host_matches = bool(target) and str(target.get("host") or "").strip().casefold() == str(result.get("host") or "").strip().casefold()
                expected_mid = target.get("target_machine_id") if target else None
                machine_matches = expected_mid in (None, "", 0) or str(expected_mid) == str(result.get("target_machine_id") or "")
                if not target or not host_matches or not machine_matches:
                    if name:
                        stale_names.add(name.casefold())
                    removed_results += 1
                else:
                    kept_results.append(result)
            payload["snmp_results"] = kept_results

        kept_alerts = []
        for alert in alerts:
            if not isinstance(alert, dict):
                kept_alerts.append(alert)
                continue
            code = str(alert.get("code") or "")
            prefix = next((p for p in ("snmp_crit:", "snmp_warn:") if code.casefold().startswith(p)), "")
            alert_name = code[len(prefix):].strip().casefold() if prefix else ""
            if prefix and (alert_name in stale_names or alert_name not in active_by_name):
                removed_alerts += 1
            else:
                kept_alerts.append(alert)

        if removed_alerts or removed_results:
            telemetry_conn.execute(
                "UPDATE telemetry_latest SET alerts_json=%s,payload_json=%s WHERE machine_id=%s",
                (json.dumps(kept_alerts, ensure_ascii=False, separators=(",", ":")),
                 json.dumps(payload, ensure_ascii=False, separators=(",", ":")), machine_id),
            )

    # The live SNMP panel must not retain an inactive device row either. Its
    # historical snmp_samples are intentionally left untouched.
    active_names = [str(target.get("name") or "").strip() for target in active_targets if str(target.get("name") or "").strip()]
    if active_names:
        placeholders = ",".join("%s" for _ in active_names)
        cur = telemetry_conn.execute(
            f"DELETE FROM snmp_latest WHERE collector_machine_id=%s AND target_name NOT IN ({placeholders})",
            [machine_id, *active_names],
        )
    else:
        cur = telemetry_conn.execute("DELETE FROM snmp_latest WHERE collector_machine_id=%s", (machine_id,))
    return {"alerts_removed": removed_alerts, "results_removed": removed_results, "latest_rows_removed": max(0, int(cur.rowcount or 0))}


def revoke_agent_keys(
    conn: Any,
    machine_id: int,
    *,
    actor_username: str,
    reason: str = "",
) -> dict[str, Any]:
    """Immediately revoke an agent's asymmetric and session keys."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT id, agent_uuid, key_generation, status FROM agent_registrations WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if not row:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    stamp = utc_now_iso()
    conn.execute(
        """
        UPDATE agent_registrations
        SET status='revoked',
            enrollment_token_hash='',
            enrollment_expires_at='',
            server_x25519_priv_encrypted=NULL,
            server_x25519_pub_b64='',
            server_ed25519_priv_encrypted=NULL,
            server_ed25519_pub_b64='',
            agent_x25519_pub_b64='',
            agent_ed25519_pub_b64='',
            session_key_encrypted=NULL,
            key_fingerprint='',
            revoked_at=%s,
            revoked_by=%s,
            revoke_reason=%s,
            updated_at=%s
        WHERE machine_id=%s
        """,
        (stamp, str(actor_username)[:100], str(reason or "Revogação manual pelo administrador")[:300], stamp, int(machine_id)),
    )
    _unmonitor_snmp_dependents(conn, int(machine_id))
    return {
        "machine_id": int(machine_id),
        "agent_uuid": row["agent_uuid"],
        "key_generation": int(row["key_generation"]),
        "status": "revoked",
    }


def reissue_agent_enrollment(
    conn: Any,
    machine_id: int,
    *,
    actor_username: str,
    reason: str = "Reinstalação da máquina / rotação de chaves",
    token_ttl_hours: int = 24,
) -> dict[str, Any]:
    """Revoke old keys, bump key_generation, and issue a fresh one-time enrollment token."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT id, client_id, agent_uuid, key_generation FROM agent_registrations WHERE machine_id=%s",
        (int(machine_id),),
    ).fetchone()
    if not row:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    new_generation = int(row["key_generation"]) + 1
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_enrollment_token(raw_token)
    stamp = utc_now_iso()
    expires_at = (
        datetime.now(UTC) + timedelta(hours=max(1, min(168, int(token_ttl_hours))))
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        """
        UPDATE agent_registrations
        SET status='pending_enrollment',
            key_generation=%s,
            enrollment_token_hash=%s,
            enrollment_expires_at=%s,
            server_x25519_priv_encrypted=NULL,
            server_x25519_pub_b64='',
            server_ed25519_priv_encrypted=NULL,
            server_ed25519_pub_b64='',
            agent_x25519_pub_b64='',
            agent_ed25519_pub_b64='',
            session_key_encrypted=NULL,
            key_fingerprint='',
            last_seq=0,
            revoked_at=%s,
            revoked_by=%s,
            revoke_reason=%s,
            updated_at=%s
        WHERE machine_id=%s
        """,
        (
            new_generation,
            token_hash,
            expires_at,
            stamp,
            str(actor_username)[:100],
            str(reason or "Reemissão pelo administrador")[:300],
            stamp,
            int(machine_id),
        ),
    )
    return {
        "machine_id": int(machine_id),
        "client_id": int(row["client_id"]),
        "agent_uuid": row["agent_uuid"],
        "key_generation": new_generation,
        "enrollment_token": raw_token,
        "enrollment_expires_at": expires_at,
    }


def enroll_agent(
    conn: Any,
    fernet: Fernet,
    request_body: dict[str, Any],
) -> dict[str, Any]:
    """Perform first-connection asymmetric X25519+Ed25519 negotiation for a single agent."""
    ensure_monitoring_schema(conn)
    token = str(request_body.get("enrollment_token", "") or "").strip()
    if len(token) < 16 or len(token) > 128:
        raise PermissionError("Token de pareamento ausente ou inválido.")
    token_hash = hash_enrollment_token(token)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    candidates = conn.execute(
        "SELECT * FROM agent_registrations WHERE status='pending_enrollment' AND enrollment_token_hash<>'' "
        "AND (enrollment_expires_at IS NULL OR enrollment_expires_at='' OR enrollment_expires_at > %s)",
        (now_iso,),
    ).fetchall()
    matched = None
    for row in candidates:
        if hmac.compare_digest(str(row["enrollment_token_hash"]), token_hash):
            matched = row
            break
    if not matched:
        raise PermissionError("Token de pareamento inválido, já utilizado ou revogado.")
    expires_dt = parse_iso_utc(matched["enrollment_expires_at"])
    if not expires_dt or datetime.now(UTC) > expires_dt:
        raise PermissionError("Token de pareamento expirado. Solicite nova emissão ao administrador.")

    agent_x25519_raw = _b64decode(request_body.get("agent_x25519_pub", ""), expected_len=32)
    agent_ed25519_raw = _b64decode(request_body.get("agent_ed25519_pub", ""), expected_len=32)
    agent_x25519_pub = X25519PublicKey.from_public_bytes(agent_x25519_raw)
    Ed25519PublicKey.from_public_bytes(agent_ed25519_raw)

    server_x25519_priv = X25519PrivateKey.generate()
    server_x25519_pub_raw = server_x25519_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    server_x25519_priv_raw = server_x25519_priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )

    server_ed25519_priv = Ed25519PrivateKey.generate()
    server_ed25519_pub_raw = server_ed25519_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    server_ed25519_priv_raw = server_ed25519_priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )

    agent_uuid = str(matched["agent_uuid"])
    key_generation = int(matched["key_generation"])
    salt = hashlib.sha256(f"{token_hash}|{key_generation}".encode()).digest()
    shared_secret = server_x25519_priv.exchange(agent_x25519_pub)
    session_key = derive_session_key(shared_secret, salt, agent_uuid, key_generation)
    fingerprint = format_fingerprint(agent_ed25519_raw, agent_x25519_raw)

    server_x25519_pub_b64 = _b64encode(server_x25519_pub_raw)
    server_ed25519_pub_b64 = _b64encode(server_ed25519_pub_raw)
    salt_b64 = _b64encode(salt)
    interval_seconds = int(matched["interval_seconds"] or DEFAULT_INTERVAL_SECONDS)
    requested_interval = request_body.get("interval_seconds")
    if requested_interval is not None:
        try:
            req_val = int(requested_interval)
            if req_val in AGENT_INTERVAL_OPTIONS:
                interval_seconds = req_val
        except (TypeError, ValueError):
            pass

    sign_payload = f"enroll|{agent_uuid}|{key_generation}|{server_x25519_pub_b64}|{salt_b64}|{interval_seconds}".encode()
    signature_b64 = _b64encode(server_ed25519_priv.sign(sign_payload))

    stamp = utc_now_iso()
    conn.execute(
        """
        UPDATE agent_registrations
        SET status='active',
            enrollment_token_hash='',
            enrollment_expires_at='',
            server_x25519_priv_encrypted=%s,
            server_x25519_pub_b64=%s,
            server_ed25519_priv_encrypted=%s,
            server_ed25519_pub_b64=%s,
            agent_x25519_pub_b64=%s,
            agent_ed25519_pub_b64=%s,
            session_key_encrypted=%s,
            key_fingerprint=%s,
            interval_seconds=%s,
            last_seq=0,
            last_seen_at=%s,
            agent_version=%s,
            agent_os=%s,
            agent_arch=%s,
            updated_at=%s
        WHERE id=%s
        """,
        (
            fernet.encrypt(server_x25519_priv_raw),
            server_x25519_pub_b64,
            fernet.encrypt(server_ed25519_priv_raw),
            server_ed25519_pub_b64,
            _b64encode(agent_x25519_raw),
            _b64encode(agent_ed25519_raw),
            fernet.encrypt(session_key),
            fingerprint,
            interval_seconds,
            stamp,
            str(request_body.get("agent_version", "") or "")[:40],
            str(request_body.get("os", "") or "")[:40],
            str(request_body.get("arch", "") or "")[:40],
            stamp,
            int(matched["id"]),
        ),
    )

    return {
        "agent_uuid": agent_uuid,
        "key_generation": key_generation,
        "server_x25519_pub": server_x25519_pub_b64,
        "server_ed25519_pub": server_ed25519_pub_b64,
        "hkdf_salt": salt_b64,
        "interval_seconds": interval_seconds,
        "key_fingerprint": fingerprint,
        "signature": signature_b64,
        "machine_id": int(matched["machine_id"]),
        "client_id": int(matched["client_id"]),
    }


def evaluate_telemetry_health(
    payload: dict[str, Any],
    thresholds: dict[str, float],
    monitored_services: list[str],
    monitored_processes: list[str],
    monitoring_rules: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    """Compute overall OK/WARN/CRIT status, structured alerts and summary metrics."""
    alerts: list[dict[str, str]] = []
    severity_rank = {"OK": 0, "WARN": 1, "CRIT": 2}
    overall = "OK"
    rules = normalize_monitoring_rules(monitoring_rules)
    payload = apply_agent_item_rules(payload, rules)
    enabled_metrics = rules["metrics"]
    item_rules = rules["item_rules"]

    agent_os = str(payload.get("os") or "").strip().lower()

    def raise_level(
        level: str,
        code: str,
        message: str,
        *,
        category: str = "Geral",
        item: str = "",
        detail: str = "",
        suggestion: str = "",
    ):
        nonlocal overall
        alerts.append(build_health_alert(
            level, code, message, category=category, item=item, detail=detail, suggestion=suggestion
        ))
        if severity_rank[level] > severity_rank[overall]:
            overall = level

    cpu = payload.get("cpu") if isinstance(payload.get("cpu"), dict) else {}
    memory = payload.get("memory") if isinstance(payload.get("memory"), dict) else {}
    disks = payload.get("disks") if isinstance(payload.get("disks"), list) else []
    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    tcp = payload.get("tcp_connections") if isinstance(payload.get("tcp_connections"), dict) else {}
    services = payload.get("services") if isinstance(payload.get("services"), list) else []
    processes = payload.get("processes") if isinstance(payload.get("processes"), dict) else {}

    cpu_pct = float(cpu.get("percent", 0) or 0)
    load_1m = float(cpu.get("load_1m", 0) or 0)
    ram_pct = float(memory.get("percent", 0) or 0)
    ram_used = int(memory.get("used_bytes", 0) or 0)
    ram_total = int(memory.get("total_bytes", 0) or 0)
    swap_pct = float(memory.get("swap_percent", 0) or 0)
    disk_rule_map = {dr["mountpoint"]: dr for dr in rules["disk_rules"]}
    disks = [d for d in disks if isinstance(d, dict) and not (disk_rule_map.get(str(d.get("mountpoint", d.get("device", "%s")) or "%s")) and not disk_rule_map[str(d.get("mountpoint", d.get("device", "%s")) or "%s")].get("enabled", True))]
    crit_disk_pref = rules.get("critical_disk_mount", "").strip()
    crit_disk_pct: float | None = None
    if crit_disk_pref:
        for d in disks:
            if not isinstance(d, dict):
                continue
            mp = str(d.get("mountpoint") or "").strip()
            dev = str(d.get("device") or "").strip()
            if mp == crit_disk_pref or dev == crit_disk_pref or mp.casefold() == crit_disk_pref.casefold():
                crit_disk_pct = float(d.get("percent", 0) or 0)
                break
    disk_max = (
        crit_disk_pct
        if crit_disk_pct is not None
        else max((float(d.get("percent", 0) or 0) for d in disks if isinstance(d, dict)), default=0.0)
    )
    net_rx = float(network.get("rx_bytes_per_sec", 0) or 0)
    net_tx = float(network.get("tx_bytes_per_sec", 0) or 0)
    tcp_est = int(tcp.get("established", 0) or 0)
    tcp_listen = int(tcp.get("listen", 0) or 0)
    tcp_tw = int(tcp.get("time_wait", 0) or 0)
    tcp_cw = int(tcp.get("close_wait", 0) or 0)
    tcp_total = int(tcp.get("total", tcp_est + tcp_listen + tcp_tw + tcp_cw) or 0)
    process_count = int(processes.get("total_count", 0) or 0)
    uptime_seconds = int(payload.get("uptime_seconds", 0) or 0)

    cpu_rule = item_rules.get("system:cpu", {})
    if enabled_metrics.get("cpu", True) and cpu_rule.get("enabled", True):
        cpu_warn_t = float(cpu_rule.get("warn", thresholds["cpu_warn"]))
        cpu_crit_t = float(cpu_rule.get("crit", thresholds["cpu_crit"]))
        if cpu_crit_t < cpu_warn_t:
            if cpu_pct <= cpu_crit_t:
                raise_level("CRIT", "cpu_low", f"CPU abaixo do limite crítico ({cpu_pct:.1f}% ≤ {cpu_crit_t:.0f}%).",
                            category="CPU", item="CPU (uso total)", detail=f"{cpu_pct:.1f}% ≤ limite crítico {cpu_crit_t:.0f}%",
                            suggestion="Regra de limiar mínimo configurada para CPU em 'Habilitar ou desabilitar itens'.")
            elif cpu_pct <= cpu_warn_t:
                raise_level("WARN", "cpu_low_warn", f"CPU abaixo do limite de alerta ({cpu_pct:.1f}% ≤ {cpu_warn_t:.0f}%).",
                            category="CPU", item="CPU (uso total)", detail=f"{cpu_pct:.1f}% ≤ limite de alerta {cpu_warn_t:.0f}%",
                            suggestion="Regra de limiar mínimo configurada para CPU em 'Habilitar ou desabilitar itens'.")
        elif cpu_pct >= cpu_crit_t:
            raise_level("CRIT", "cpu_high", f"CPU crítica em {cpu_pct:.1f}% (>= {cpu_crit_t:.0f}%).",
                        category="CPU", item="CPU (uso total)", detail=f"{cpu_pct:.1f}% ≥ limite crítico {cpu_crit_t:.0f}%",
                        suggestion="Identificar o processo com maior consumo de CPU (aba Processos) e avaliar se a carga é esperada; se for legítima, ajustar o limite em Monitoração › Administração › 'Agentes, chaves e SNMP' › Habilitar ou desabilitar itens.")
        elif cpu_pct >= cpu_warn_t:
            raise_level("WARN", "cpu_warn", f"CPU elevada em {cpu_pct:.1f}% (>= {cpu_warn_t:.0f}%).",
                        category="CPU", item="CPU (uso total)", detail=f"{cpu_pct:.1f}% ≥ limite de alerta {cpu_warn_t:.0f}%",
                        suggestion="Verificar os processos com maior consumo de CPU (aba Processos) e acompanhar se o uso continua crescente.")

    ram_rule = item_rules.get("system:ram", {})
    if enabled_metrics.get("ram", True) and ram_rule.get("enabled", True):
        ram_warn_t = float(ram_rule.get("warn", thresholds["ram_warn"]))
        ram_crit_t = float(ram_rule.get("crit", thresholds["ram_crit"]))
        if ram_pct >= ram_crit_t:
            raise_level("CRIT", "ram_high", f"Memória RAM crítica em {ram_pct:.1f}% (>= {ram_crit_t:.0f}%).",
                        category="Memória", item="Memória RAM", detail=f"{ram_pct:.1f}% ({_format_bytes_short(ram_used)} de {_format_bytes_short(ram_total)}) ≥ limite crítico {ram_crit_t:.0f}%",
                        suggestion="Verificar os processos com maior memória (aba Processos), avaliar reinício do serviço que consome mais ou ampliação de memória.")
        elif ram_pct >= ram_warn_t:
            raise_level("WARN", "ram_warn", f"Memória RAM elevada em {ram_pct:.1f}% (>= {ram_warn_t:.0f}%).",
                        category="Memória", item="Memória RAM", detail=f"{ram_pct:.1f}% ({_format_bytes_short(ram_used)} de {_format_bytes_short(ram_total)}) ≥ limite de alerta {ram_warn_t:.0f}%",
                        suggestion="Acompanhar o consumo de memória por processo (aba Processos) e planejar mais memória ou reinício do serviço mais pesado.")

    swap_rule = item_rules.get("system:swap", {})
    swap_total = int(memory.get("swap_total_bytes", 0) or 0)
    if swap_rule.get("enabled"):
        swap_warn_t = float(swap_rule.get("warn", DEFAULT_SWAP_WARN))
        swap_crit_t = float(swap_rule.get("crit", DEFAULT_SWAP_CRIT))
        swap_detail = f"{swap_pct:.1f}% de swap em uso" + (f" ({_format_bytes_short(swap_total)})" if swap_total else "")
        if swap_pct >= swap_crit_t:
            raise_level("CRIT", "swap_high", f"Swap crítica em {swap_pct:.1f}% (>= {swap_crit_t:.0f}%).",
                        category="Memória", item="Swap", detail=f"{swap_detail} ≥ limite crítico {swap_crit_t:.0f}%",
                        suggestion="Verificar consumo de memória dos processos; avaliar reinício do serviço mais pesado e o tamanho da swap.")
        elif swap_pct >= swap_warn_t:
            raise_level("WARN", "swap_warn", f"Swap elevada em {swap_pct:.1f}% (>= {swap_warn_t:.0f}%).",
                        category="Memória", item="Swap", detail=f"{swap_detail} ≥ limite de alerta {swap_warn_t:.0f}%",
                        suggestion="Acompanhar o uso de swap; memória insuficiente tende a degradar o desempenho.")

    if enabled_metrics.get("disks", True):
        disk_overrides = rules.get("disk_thresholds") or {}
        for disk in disks:
            if not isinstance(disk, dict):
                continue
            dpct = float(disk.get("percent", 0) or 0)
            mount = str(disk.get("mountpoint", disk.get("device", "%s")) or "%s")
            drule = disk_rule_map.get(mount)
            if drule and not drule["enabled"]:
                continue
            d_warn = drule["warn"] if drule else thresholds["disk_warn"]
            d_crit = drule["crit"] if drule else thresholds["disk_crit"]
            d_override = disk_overrides.get(mount) if isinstance(disk_overrides, dict) else None
            if isinstance(d_override, dict):
                # Regra de limiar global vence o padrão e o limiar da máquina (padrão < máquina < regra).
                d_warn = float(d_override.get("warn", d_warn)) if d_override.get("warn") is not None else d_warn
                d_crit = float(d_override.get("crit", d_crit)) if d_override.get("crit") is not None else d_crit
            d_sev = drule["severity"] if drule else "CRIT"
            if d_sev == "INFO":
                continue
            d_device = str(disk.get("device") or "").strip()
            d_label = f"{mount}" + (f" ({d_device})" if d_device and d_device != mount else "")
            if dpct >= d_crit:
                raise_level("WARN" if d_sev == "WARN" else "CRIT", f"disk_high:{mount}", f"Disco {mount} crítico em {dpct:.1f}% (>= {d_crit:.0f}%).",
                            category="Disco", item=f"Partição {d_label}", detail=f"{dpct:.1f}% usado ≥ limite crítico {d_crit:.0f}%",
                            suggestion=f"Liberar espaço em {mount}: limpar logs antigos, temporários e lixeira, ou verificar rotatividade de logs; avaliar ampliação do volume.")
            elif dpct >= d_warn:
                raise_level("WARN", f"disk_warn:{mount}", f"Disco {mount} elevado em {dpct:.1f}% (>= {d_warn:.0f}%).",
                            category="Disco", item=f"Partição {d_label}", detail=f"{dpct:.1f}% usado ≥ limite de alerta {d_warn:.0f}%",
                            suggestion=f"Verificar o crescimento do uso de {mount} e programar a limpeza antes de atingir o limite crítico.")

    tcp_rule = item_rules.get("system:tcp", {})
    if enabled_metrics.get("tcp", True) and tcp_rule.get("enabled", True):
        tcp_warn_t = int(round(float(tcp_rule.get("warn", thresholds["tcp_warn"]))))
        tcp_crit_t = int(round(float(tcp_rule.get("crit", thresholds["tcp_crit"]))))
        tcp_detail = f"ESTABLISHED {tcp_est} · LISTEN {tcp_listen} · TIME_WAIT {tcp_tw} · CLOSE_WAIT {tcp_cw}"
        if tcp_total >= tcp_crit_t:
            raise_level("CRIT", "tcp_high", f"Conexões TCP críticas: {tcp_total} (>= {tcp_crit_t}).",
                        category="Rede", item=f"Conexões TCP ({tcp_total})", detail=f"{tcp_detail} ≥ limite crítico {tcp_crit_t}",
                        suggestion="Verificar na aba Conexões TCP o estado predominante (CLOSE_WAIT/TIME_WAIT) e os processos/endereços de origem.")
        elif tcp_total >= tcp_warn_t:
            raise_level("WARN", "tcp_warn", f"Conexões TCP elevadas: {tcp_total} (>= {tcp_warn_t}).",
                        category="Rede", item=f"Conexões TCP ({tcp_total})", detail=f"{tcp_detail} ≥ limite de alerta {tcp_warn_t}",
                        suggestion="Acompanhar na aba Conexões TCP os processos que acumulam conexões.")

    service_lookup = {}
    failed_services = 0
    for svc in services:
        if not isinstance(svc, dict):
            continue
        name = str(svc.get("name", "") or "").strip()
        state = str(svc.get("status", "") or "").strip().lower()
        if name:
            service_lookup[name.casefold()] = (name, state)
        if state in ("failed", "error"):
            failed_services += 1

    svc_rule_map = {sr["name"].casefold(): sr for sr in rules["service_rules"]}
    effective_svc_checks: dict[str, tuple[str, str]] = {}
    for req_svc in monitored_services:
        clean = str(req_svc).strip()
        if clean:
            effective_svc_checks[clean.casefold()] = (clean, "CRIT")
    for k, sr in svc_rule_map.items():
        if sr["enabled"]:
            effective_svc_checks[k] = (sr["name"], sr["severity"])
        else:
            effective_svc_checks.pop(k, None)

    if enabled_metrics.get("services", True):
        for key, (req_svc, sev) in effective_svc_checks.items():
            found = service_lookup.get(key)
            if not found:
                if sev != "INFO":
                    failed_services += 1
                    raise_level(sev, f"svc_missing:{req_svc}", f"Serviço monitorado '{req_svc}' não encontrado.",
                                category="Serviço", item=f"Serviço '{req_svc}'", detail="não foi encontrado na lista de serviços do agente",
                                suggestion=_service_fix_hint(req_svc, agent_os, missing=True))
            elif found[1] not in ("running", "active", "ok"):
                if sev != "INFO":
                    failed_services += 1
                    raise_level(sev, f"svc_down:{found[0]}", f"Serviço monitorado '{found[0]}' está {found[1] or 'inativo'}.",
                                category="Serviço", item=f"Serviço '{found[0]}'", detail=f"estado informado: {found[1] or 'inativo'}",
                                suggestion=_service_fix_hint(found[0], agent_os))

    running_names = set()
    for group_key in ("top_cpu", "top_memory", "matched"):
        for proc in processes.get(group_key) or []:
            if isinstance(proc, dict) and proc.get("name"):
                running_names.add(str(proc["name"]).strip().casefold())
    for proc_name in processes.get("running_names") or []:
        running_names.add(str(proc_name).strip().casefold())
    proc_rule_map = {pr["name"].casefold(): pr for pr in rules["process_rules"]}
    effective_proc_checks: dict[str, tuple[str, str]] = {}
    for req_proc in monitored_processes:
        clean = str(req_proc).strip()
        if clean:
            effective_proc_checks[clean.casefold()] = (clean, "CRIT")
    for k, pr in proc_rule_map.items():
        if pr["enabled"]:
            effective_proc_checks[k] = (pr["name"], pr["severity"])
        else:
            effective_proc_checks.pop(k, None)
    if enabled_metrics.get("processes", True):
        for key, (req_proc, sev) in effective_proc_checks.items():
            if key not in running_names and sev != "INFO":
                raise_level(sev, f"proc_down:{req_proc}", f"Processo obrigatório '{req_proc}' não está em execução.",
                            category="Processo", item=f"Processo '{req_proc}'", detail="processo não está em execução",
                            suggestion=f"Verificar se o programa '{req_proc}' foi encerrado por erro, iniciar o serviço responsável por ele e conferir os logs do sistema.")

    for pl in payload.get("local_plugins") or []:
        if not isinstance(pl, dict):
            continue
        pl_name = str(pl.get("name", "") or "").strip()
        if not pl_name:
            continue
        pl_status = str(pl.get("status", "OK") or "OK").upper()
        pl_summary = str(pl.get("summary", "") or "").strip()[:240]
        if pl_status in ("CRIT", "WARN"):
            broken_metrics = _plugin_broken_metrics(pl, pl_status)
            detail_parts = [pl_summary or ("estado crítico" if pl_status == "CRIT" else "alerta")]
            if broken_metrics:
                detail_parts.append("métricas fora do limite: " + ", ".join(broken_metrics))
            raise_level(pl_status, f"plugin_{pl_status.lower()}:{pl_name}", f"Plugin '{pl_name}': {pl_summary or ('estado crítico' if pl_status == 'CRIT' else 'alerta')}.",
                        category="Plugin", item=pl_name, detail=" · ".join(detail_parts)[:400],
                        suggestion=f"Seguir a instrução indicada pelo check '{pl_name}'; os resultados completos deste plugin estão na máquina, em Resultados por plugin.")

    summary = {
        "cpu_percent": round(cpu_pct, 2),
        "cpu_load_1m": round(load_1m, 2),
        "ram_percent": round(ram_pct, 2),
        "ram_used_bytes": ram_used,
        "ram_total_bytes": ram_total,
        "swap_percent": round(swap_pct, 2),
        "disk_max_percent": round(disk_max, 2),
        "net_rx_bps": round(net_rx, 2),
        "net_tx_bps": round(net_tx, 2),
        "tcp_established": tcp_est,
        "tcp_listen": tcp_listen,
        "tcp_time_wait": tcp_tw,
        "tcp_close_wait": tcp_cw,
        "tcp_total": tcp_total,
        "process_count": process_count,
        "services_failed": failed_services,
        "uptime_seconds": uptime_seconds,
    }
    return overall, alerts, summary


def derive_monitored_service_states(
    payload: dict[str, Any], monitored_services: list[str], monitoring_rules: dict[str, Any],
    alerts: list[dict[str, str]],
) -> dict[str, str]:
    """Return a stable state for each configured service, including OK recovery states."""
    rules = normalize_monitoring_rules(monitoring_rules)
    configured: dict[str, tuple[str, str]] = {}
    if rules["metrics"].get("services", True):
        for service in monitored_services:
            name = str(service or "").strip()
            if name:
                configured[name.casefold()] = (name, "CRIT")
        for service_rule in rules["service_rules"]:
            key = str(service_rule.get("name", "")).strip().casefold()
            if not key:
                continue
            if service_rule.get("enabled"):
                configured[key] = (str(service_rule["name"]).strip(), str(service_rule.get("severity") or "CRIT"))
            else:
                configured.pop(key, None)
    rest_api_check_names: set[str] = set()
    for api_check in rules.get("rest_api_checks") or []:
        if not api_check.get("enabled", True):
            continue
        for item in api_check.get("items", []) if isinstance(api_check, dict) else []:
            name = f"API REST: {str(item.get('name') or '').strip()}" if isinstance(item, dict) else ""
            if name.strip() != "API REST:":
                rest_api_check_names.add(name.casefold())
                configured[name.casefold()] = (name, "CRIT")
    observed: dict[str, str] = {}
    for service in payload.get("services") or []:
        if isinstance(service, dict) and str(service.get("name") or "").strip():
            observed[str(service["name"]).strip().casefold()] = str(service.get("status") or "").strip().casefold()
    for plugin in (payload.get("local_plugins") or [])[:64] if isinstance(payload.get("local_plugins"), list) else []:
        if isinstance(plugin, dict) and str(plugin.get("name") or "").strip():
            observed[str(plugin["name"]).strip().casefold()] = str(plugin.get("status") or "CRIT").strip().casefold()
    alert_levels = {str(item.get("code") or "").casefold(): str(item.get("level") or "CRIT").upper() for item in alerts}
    result: dict[str, str] = {}
    for key, (name, severity) in configured.items():
        state = observed.get(key)
        if state in ("running", "active", "ok"):
            result[name] = "OK"
        elif key in rest_api_check_names and state in ("warn", "crit"):
            result[name] = state.upper()
        elif state is None:
            result[name] = severity if severity in ("WARN", "CRIT") else "INFO"
        else:
            result[name] = alert_levels.get(f"svc_down:{name}".casefold(), severity if severity in ("WARN", "CRIT") else "INFO")
    return result


def _validate_rest_api_plugin_results(payload: dict[str, Any], monitoring_rules: dict[str, Any]) -> None:
    """Discard forged/unconfigured REST result names and validate each configured result."""
    configured: dict[str, dict[str, Any]] = {}
    for group in monitoring_rules.get("rest_api_checks", []):
        if not isinstance(group, dict) or not group.get("enabled", True):
            continue
        for item in group.get("items", []):
            if isinstance(item, dict):
                configured[f"API REST: {str(item.get('name') or '').strip()}".casefold()] = item
    raw_plugins = payload.get("local_plugins")
    if not isinstance(raw_plugins, list):
        return
    sanitized: list[dict[str, Any]] = []
    for raw in raw_plugins[:64]:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        if not name.casefold().startswith("api rest:"):
            sanitized.append(raw)
            continue
        spec = configured.get(name.casefold())
        if spec is None or str(raw.get("source") or "") != "builtin_synapse_api":
            continue
        status = str(raw.get("status") or "").strip().upper()
        if status not in {"OK", "WARN", "CRIT"}:
            continue
        result = {
            "name": f"API REST: {spec['name']}",
            "status": status,
            "source": "builtin_synapse_api",
            "summary": "Estado avaliado conforme a política REST configurada.",
        }
        if spec.get("mode") == "number":
            metrics = raw.get("metrics")
            if not isinstance(metrics, list) or len(metrics) != 1 or not isinstance(metrics[0], dict):
                continue
            metric = metrics[0]
            if metric.get("name") != "value" or isinstance(metric.get("value"), bool):
                continue
            try:
                value = float(metric["value"])
                warn, crit = float(spec["warn"]), float(spec["crit"])
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(value):
                continue
            direction = spec.get("direction")
            if direction == "lower_is_worse":
                status = "CRIT" if value <= crit else "WARN" if value <= warn else "OK"
            else:
                status = "CRIT" if value >= crit else "WARN" if value >= warn else "OK"
            result["status"] = status
            result["summary"] = "Métrica numérica avaliada no servidor contra os limiares configurados."
            result["metrics"] = [{
                "name": "value", "value": value, "unit": str(spec.get("unit") or "")[:16],
                "warn": warn, "crit": crit,
                "dir": "min" if direction == "lower_is_worse" else "max",
            }]
        elif raw.get("metrics") not in (None, []):
            continue
        sanitized.append(result)
    payload["local_plugins"] = sanitized


def _native_checks_policy(machine_id: int, telemetry_conn: Any | None) -> dict[str, list[dict[str, Any]]]:
    """Checks nativos configuráveis (backup, certificados, ping, listas de serviços)."""
    from monitoring_operations import native_checks_for_policy
    if telemetry_conn is None:
        return native_checks_for_policy([])
    try:
        rows = telemetry_conn.execute(
            "SELECT kind,spec_json,enabled FROM monitoring_native_checks WHERE machine_id=%s AND enabled=1 ORDER BY kind,id",
            (int(machine_id),),
        ).fetchall()
        checks = []
        for row in rows:
            try:
                spec = json.loads(row["spec_json"] or "{}")
            except (TypeError, ValueError):
                continue
            checks.append({"kind": row["kind"], "spec": spec, "enabled": True})
        return native_checks_for_policy(checks)
    except Exception:
        return native_checks_for_policy([])


def _record_ingest_problems(
    telemetry_conn: Any, main_conn: Any, machine_id: int, client_id: int,
    alerts: list[dict[str, Any]], payload: dict[str, Any], now_iso: str,
) -> None:
    """Mantém monitoring_problems atualizado a cada telemetria (dependências e tela)."""
    try:
        from monitoring_operations import (apply_threshold_rules, item_problem, item_problem_key, list_threshold_rules, map_alert_code,
                                           plugin_problem, problem_value, upsert_problems)
        problems: list[dict[str, Any]] = []
        seen: set[str] = set()
        # Nome e rótulos do host: necessários para as regras de limiar por host/rótulo
        # e para as regras de comportamento, que rodam na mesma ingestão.
        from monitoring_behavior_rules import host_context
        _host = host_context(main_conn, machine_id, client_id)
        _host_label = str(_host.get("host_name") or "")
        _host_tags = list(_host.get("tags") or [])
        for alert in alerts or []:
            level = str(alert.get("level") or "").upper()
            if level not in ("WARN", "CRIT", "UNKNOWN"):
                continue
            mapped = map_alert_code(alert.get("code"))
            if not mapped:
                continue
            if item_problem_key(machine_id, mapped[0]) in seen:
                continue
            seen.add(item_problem_key(machine_id, mapped[0]))
            problems.append(item_problem(
                machine_id, client_id, mapped[0], mapped[1], level, alert.get("code"),
                alert.get("detail") or alert.get("message"), alert.get("suggestion"),
                host_label=_host_label, tags=_host_tags,
                value=problem_value(alert.get("code"), alert.get("detail") or alert.get("message")),
                stamp=now_iso,
            ))
        for plugin in (payload.get("local_plugins") or [])[:64]:
            if not isinstance(plugin, dict):
                continue
            pstatus = str(plugin.get("status") or "").upper()
            name = str(plugin.get("name") or "").strip()[:120]
            if pstatus in ("WARN", "CRIT") and name and item_problem_key(machine_id, f"plugin|{name}") not in seen:
                seen.add(item_problem_key(machine_id, f"plugin|{name}"))
                problems.append(plugin_problem(
                    machine_id, client_id, name, pstatus, plugin.get("summary"), host_label=_host_label,
                    tags=_host_tags, stamp=now_iso, metrics=plugin.get("metrics"),
                ))
        rules = list_threshold_rules(telemetry_conn)
        problems = apply_threshold_rules(problems, rules)
        problems = _apply_behavior_to_problems(telemetry_conn, main_conn, machine_id, client_id, problems)
        upsert_problems(telemetry_conn, problems, now_iso)
    except Exception:
        logging.getLogger("synapse_telemetry").warning(json.dumps({"event": "record_ingest_problems_failed"}))


def _apply_behavior_to_problems(
    telemetry_conn: Any, main_conn: Any | None, machine_id: int, client_id: int,
    problems: list[dict[str, Any]], *, target_kind: str = "machine", rules: list[dict[str, Any]] | None = None,
    snmp_target: str = "",
) -> list[dict[str, Any]]:
    """Regras de comportamento sobre a severidade dos problemas gravados.

    Um item rebaixado para OK sai da lista (o próximo upsert o resolve)."""
    from monitoring_behavior_rules import apply_to_alerts, host_context, load_behavior_rules
    if rules is None:
        rules = load_behavior_rules(telemetry_conn)
    if not rules or not problems:
        return problems
    ctx = host_context(main_conn, machine_id, client_id)
    ctx["target_kind"] = target_kind
    if snmp_target:
        from monitoring_behavior_rules import snmp_target_key
        ctx["snmp_target"] = snmp_target_key(machine_id, snmp_target)
    out: list[dict[str, Any]] = []
    applied = False
    for problem in problems:
        alert = {"code": problem.get("code"), "item": problem.get("item_name") or problem.get("label"),
                 "level": problem.get("severity")}
        adjusted, summary = apply_to_alerts([alert], rules, ctx)
        if not summary.get("applied"):
            out.append(problem)
            continue
        applied = True
        if not adjusted or str(adjusted[0].get("level") or "").upper() in ("OK", "INFO"):
            continue
        result = dict(problem, severity=str(adjusted[0]["level"]).upper())
        if adjusted[0].get("behavior_rule"):
            result["behavior_rule"] = adjusted[0]["behavior_rule"]
        out.append(result)
    return out if applied else problems


def _record_snmp_problems(telemetry_conn: Any, machine_id: int, client_id: int, results: list[dict[str, Any]], now_iso: str,
                          main_conn: Any | None = None) -> None:
    try:
        from monitoring_operations import snmp_problem_key, snmp_target_problem, upsert_or_resolve
        try:
            from monitoring_behavior_rules import host_context as _host_ctx
            _collector = _host_ctx(main_conn, machine_id, client_id)
        except Exception:
            _collector = {}
        try:
            from monitoring_behavior_rules import load_behavior_rules as _load_br
            _behavior_rules = _load_br(telemetry_conn)
        except Exception:
            _behavior_rules = []
        for result in results or []:
            tname = str(result.get("name") or "").strip()
            if not tname:
                continue
            status = str(result.get("status") or "OK").upper()
            key = snmp_problem_key(machine_id, tname)
            entry = None
            if status in ("WARN", "CRIT"):
                entry = snmp_target_problem(
                    machine_id, client_id, tname, status, result.get("error_message"), stamp=now_iso,
                    tags=list(_collector.get("tags") or []),
                )
                if _behavior_rules:
                    adjusted = _apply_behavior_to_problems(
                        telemetry_conn, None, machine_id, client_id, [entry], target_kind="snmp",
                        rules=_behavior_rules, snmp_target=tname)
                    entry = adjusted[0] if adjusted else None
            upsert_or_resolve(telemetry_conn, key, entry, now_iso)
    except Exception:
        logging.getLogger("synapse_telemetry").warning(json.dumps({"event": "record_snmp_problems_failed", "machine_id": int(machine_id)}))


def _build_agent_policy_reply(
    main_conn: Any,
    fernet: Fernet,
    reg: Any,
    agent_uuid: str,
    key_generation: int,
    seq: int,
    session_key: bytes,
    overall_status: str,
    server_time: str,
    telemetry_conn: Any | None = None,
) -> dict[str, str]:
    """Return an authenticated current policy for both fresh and duplicate samples."""
    machine_id = int(reg["machine_id"])
    machine_rules = normalize_monitoring_rules(reg["monitoring_rules_json"])
    snmp_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id) if reg["snmp_enabled"] else []
    disabled_plugins = {name.casefold() for name in machine_rules.get("disabled_plugin_names", [])}
    remote_plugins = [plugin for plugin in resolve_machine_remote_plugins(main_conn, machine_id)
                      if str(plugin.get("name") or "").casefold() not in disabled_plugins]
    rest_api_checks: list[dict[str, Any]] = []
    for check in machine_rules.get("rest_api_checks", []):
        if not check.get("enabled", True):
            continue
        delivered = {key: value for key, value in check.items() if key != "credential_encrypted"}
        if check.get("auth_type") != "none":
            try:
                credential = json.loads(fernet.decrypt(str(check["credential_encrypted"]).encode("ascii")).decode("utf-8"))
                expected_keys = {"token"} if check.get("auth_type") == "bearer" else {"username", "password"}
                if not isinstance(credential, dict) or set(credential) != expected_keys or any(not isinstance(value, str) for value in credential.values()):
                    continue
                delivered.update(credential)
            except Exception:
                # Invalid encrypted credentials are fail-closed; no plaintext fallback.
                continue
        rest_api_checks.append(delivered)
    snmp_test_request = None
    # Expire abandoned one-shot diagnostics before selecting a new request.
    main_conn.execute(
        "UPDATE snmp_test_requests SET status='expired',target_encrypted=%s,completed_at=%s "
        "WHERE machine_id=%s AND status IN ('pending','sent') AND expires_at<=%s",
        (b"", server_time, machine_id, server_time),
    )
    pending_test = main_conn.execute(
        "SELECT id,target_encrypted,expires_at FROM snmp_test_requests WHERE machine_id=%s AND status='pending' AND expires_at>%s ORDER BY requested_at,id LIMIT 1 FOR UPDATE",
        (machine_id, server_time),
    ).fetchone()
    if pending_test:
        try:
            raw_target = fernet.decrypt(bytes(pending_test["target_encrypted"]))
            target = json.loads(raw_target.decode("utf-8"))
            if not isinstance(target, dict) or not str(target.get("host") or "").strip():
                raise ValueError("invalid target")
            snmp_test_request = {"id": str(pending_test["id"]), "target": target}
            main_conn.execute("UPDATE snmp_test_requests SET status='sent',target_encrypted=%s WHERE id=%s AND status='pending'", (b"", str(pending_test["id"])))
        except Exception:
            main_conn.execute("UPDATE snmp_test_requests SET status='failed',target_encrypted=%s,completed_at=%s WHERE id=%s AND status='pending'", (b"", server_time, str(pending_test["id"])))
    reply_plain = {
        "accepted": True,
        "overall_status": overall_status,
        "server_time": server_time,
        "config": {
            "interval_seconds": int(reg["interval_seconds"] or DEFAULT_INTERVAL_SECONDS),
            "monitored_services": json.loads(reg["monitored_services_json"] or "[]"),
            "monitored_processes": json.loads(reg["monitored_processes_json"] or "[]"),
            "snmp_enabled": bool(reg["snmp_enabled"]),
            "snmp_targets": snmp_targets,
            "remote_plugins": remote_plugins,
            "disabled_plugin_names": machine_rules.get("disabled_plugin_names", []),
            "rest_api_checks": rest_api_checks,
            "native_checks": _native_checks_policy(machine_id, telemetry_conn),
            "snmp_test_request": snmp_test_request,
            "agent_update": None,
            "sca": _build_sca_reply(main_conn, fernet, reg),
        },
    }
    reply_nonce = os.urandom(12)
    reply_aad = f"reply|{agent_uuid}|{key_generation}|{seq}".encode()
    reply_ct = AESGCM(session_key).encrypt(reply_nonce, json.dumps(reply_plain, separators=(",", ":")).encode("utf-8"), reply_aad)
    reply_nonce_b64 = _b64encode(reply_nonce)
    reply_ct_b64 = _b64encode(reply_ct)
    server_sig_b64 = ""
    if reg["server_ed25519_priv_encrypted"]:
        server_ed_priv = Ed25519PrivateKey.from_private_bytes(fernet.decrypt(reg["server_ed25519_priv_encrypted"]))
        reply_sign_msg = f"reply|{agent_uuid}|{key_generation}|{seq}|{reply_nonce_b64}|{reply_ct_b64}".encode()
        server_sig_b64 = _b64encode(server_ed_priv.sign(reply_sign_msg))
    return {"nonce": reply_nonce_b64, "ciphertext": reply_ct_b64, "server_signature": server_sig_b64}


_DISCOVERY_MAX_ITEMS = 512
_DISCOVERY_MAX_PAYLOAD_BYTES = 4096
_DISCOVERY_RETENTION_DEFAULT_DAYS = 30
_DISCOVERY_RETENTION_MIN_DAYS = 1
_DISCOVERY_RETENTION_MAX_DAYS = 3650


def _safe_discovered_payload(value: Any) -> dict[str, Any]:
    allowed = {"name", "device", "mountpoint", "filesystem", "size_bytes", "model", "vendor", "oper_status", "mac", "address", "service", "status", "version", "plugin_uid", "target_name", "host", "sys_name", "if_index"}
    if not isinstance(value, dict): value = {"name": str(value)}
    clean = {}
    for key in allowed:
        val = value.get(key)
        if isinstance(val, (str, int, float, bool)) and (not isinstance(val, float) or math.isfinite(val)):
            clean[key] = str(val)[:240] if isinstance(val, str) else val
    encoded = json.dumps(clean, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return clean if len(encoded.encode("utf-8")) <= _DISCOVERY_MAX_PAYLOAD_BYTES else {}


def extract_discovered_entities(payload: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    def add(kind: str, identity: Any, item: Any) -> None:
        ident = str(identity or "").strip()[:240]
        if ident: found[(kind, ident)] = _safe_discovered_payload(item)
    hw = payload.get("hardware") if isinstance(payload.get("hardware"), dict) else {}
    for d in (payload.get("disks") or [])[:128] if isinstance(payload.get("disks"), list) else []:
        if isinstance(d, dict): add("disk", d.get("mountpoint") or d.get("device") or d.get("name"), d)
    for d in (hw.get("disks") or [])[:128] if isinstance(hw.get("disks"), list) else []:
        if isinstance(d, dict): add("disk", d.get("mountpoint") or d.get("device") or d.get("name"), d)
    net = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    for i in (net.get("interfaces") or [])[:128] if isinstance(net.get("interfaces"), list) else []:
        if isinstance(i, dict): add("interface", i.get("name") or i.get("mac"), i)
    for i in (hw.get("nics") or [])[:128] if isinstance(hw.get("nics"), list) else []:
        if isinstance(i, dict): add("interface", i.get("name") or i.get("mac"), i)
    for svc in (payload.get("services") or [])[:128] if isinstance(payload.get("services"), list) else []:
        add("service", svc.get("name") if isinstance(svc, dict) else svc, svc)
    for sn in (payload.get("snmp_results") or [])[:64] if isinstance(payload.get("snmp_results"), list) else []:
        if isinstance(sn, dict):
            add("snmp_target", sn.get("name") or sn.get("host"), sn)
            for it in (sn.get("interfaces") or [])[:32] if isinstance(sn.get("interfaces"), list) else []:
                if isinstance(it, dict): add("interface", f"{sn.get('name','')}:{it.get('if_index') or it.get('name') or it.get('mac','')}", it)
    for pl in (payload.get("local_plugins") or [])[:64] if isinstance(payload.get("local_plugins"), list) else []:
        if isinstance(pl, dict): add("plugin", pl.get("plugin_uid") or pl.get("name"), pl)
    return [(k, i, v) for (k, i), v in list(found.items())[:_DISCOVERY_MAX_ITEMS]]


def ingest_discovered_entities(conn: Any, client_id: int, machine_id: int, entities: list[tuple[str, str, dict[str, Any]]], *, now: str | None = None) -> int:
    stamp = now or utc_now_iso()
    entities = entities[:_DISCOVERY_MAX_ITEMS]
    executemany(conn, """INSERT INTO discovered_entities(client_id,machine_id,kind,identity,payload,status,first_seen_at,last_seen_at)
          VALUES(%s,%s,%s,%s,%s::jsonb,'pending',%s,%s) ON CONFLICT(client_id,machine_id,kind,identity) DO UPDATE SET
          payload=excluded.payload,last_seen_at=excluded.last_seen_at,
          status=CASE WHEN discovered_entities.status='orphaned' THEN 'pending' ELSE discovered_entities.status END,
          orphaned_at=CASE WHEN discovered_entities.status='orphaned' THEN '' ELSE discovered_entities.orphaned_at END""",
          [(int(client_id), int(machine_id), kind, identity[:240], json.dumps(_safe_discovered_payload(safe), ensure_ascii=False, separators=(",", ":")), stamp, stamp)
           for kind, identity, safe in entities])
    conn.execute("UPDATE discovered_entities SET status='orphaned',orphaned_at=%s WHERE client_id=%s AND machine_id=%s AND status IN ('pending','approved') AND last_seen_at<%s", (stamp, int(client_id), int(machine_id), stamp))
    # Retention only changes lifecycle state; historical payload and IDs remain.
    prune_discovered_entities(conn, retention_days=_DISCOVERY_RETENTION_DEFAULT_DAYS)
    return len(entities)


def list_discovered_entities(conn: Any, client_id: int, *, status: str | None = None, machine_id: int | None = None, limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:
    if status is not None and status not in ('pending','approved','orphaned','retained'): raise ValueError("status inválido")
    params: list[Any] = [int(client_id)]
    clause = "client_id=%s"
    if status: clause += " AND status=%s"; params.append(status)
    if machine_id is not None: clause += " AND machine_id=%s"; params.append(int(machine_id))
    params.append(max(1,min(500,int(limit))))
    params.append(max(0, min(2_147_483_647, int(offset))))
    rows=conn.execute(f"SELECT * FROM discovered_entities WHERE {clause} ORDER BY last_seen_at DESC,id DESC LIMIT %s OFFSET %s",params).fetchall()
    return [dict(r) for r in rows]


def set_discovered_entity_status(conn: Any, entity_id: int, client_id: int, status: str) -> bool:
    if status not in ("approved","orphaned"): raise ValueError("status inválido")
    stamp=utc_now_iso()
    cur=conn.execute("UPDATE discovered_entities SET status=%s,approved_at=CASE WHEN %s='approved' THEN %s ELSE approved_at END,rejected_at=CASE WHEN %s='orphaned' THEN %s ELSE rejected_at END WHERE id=%s AND client_id=%s AND status<>'retained'",(status,status,stamp,status,stamp,int(entity_id),int(client_id)))
    return cur.rowcount > 0


def prune_discovered_entities(conn: Any, *, retention_days: Any = _DISCOVERY_RETENTION_DEFAULT_DAYS, now: datetime | None = None) -> int:
    try: days=int(retention_days)
    except (TypeError,ValueError,OverflowError): days=_DISCOVERY_RETENTION_DEFAULT_DAYS
    days=max(_DISCOVERY_RETENTION_MIN_DAYS,min(_DISCOVERY_RETENTION_MAX_DAYS,days))
    cutoff=((now or datetime.now(UTC))-timedelta(days=days)).isoformat()
    cur=conn.execute("UPDATE discovered_entities SET status='retained',retained_at=%s WHERE status='orphaned' AND COALESCE(NULLIF(orphaned_at,''),last_seen_at)<%s",(utc_now_iso(),cutoff))
    return cur.rowcount


MAX_SEQ_JUMP = 10000  # Saltos de sequência maiores são rejeitados (proteção contra abuso).

def _process_vuln_payload(
    telemetry_conn: Any, main_conn: Any, machine_id: int, client_id: int, vuln_payload: dict[str, Any],
    received_at: str, sca_settings: dict[str, Any], *, current_is_newer: bool,
) -> dict[str, Any]:
    """Processa o inventário só quando ele muda; nos demais ciclos reaproveita o resultado."""
    import sca_vuln as _vuln
    collected_at = str(vuln_payload.get("collected_at") or "")[:40]
    if collected_at and current_is_newer:
        _vuln.ensure_vuln_schema(telemetry_conn)
        last = telemetry_conn.execute(
            "SELECT collected_at FROM vuln_runs WHERE machine_id=%s ORDER BY received_at DESC, id DESC LIMIT 1",
            (int(machine_id),),
        ).fetchone()
        if last and str(last["collected_at"] or "") == collected_at:
            states = _vuln.vuln_previous_states(telemetry_conn, machine_id, now=received_at)
            overall = "CRIT" if any(v == "CRIT" for v in states.values()) else ("WARN" if states else "OK")
            return {"states": states, "alerts": [], "security_events": [], "overall": overall}
    return _vuln.process_vuln_inventory(
        telemetry_conn, main_conn, machine_id, client_id, vuln_payload, received_at,
        settings=sca_settings, current_is_newer=current_is_newer,
    )


def _build_sca_reply(
    main_conn: Any, fernet: Any, reg: Any, sca_payload: Any = None, *, agent_supports_platform_scope: bool = False
) -> dict[str, Any] | None:
    """Política SCA para o agente, ou None quando desligada.

    Quando a telemetria trouxe o último resultado SCA com o mesmo hash de regras
    e o agente anuncia ``supports_delta``, a resposta leva só o hash (as regras já
    estão aplicadas no agente), reduzindo a banda da telemetria.
    """
    try:
        import security_sca as _sca
        payload = sca_payload if isinstance(sca_payload, dict) else {}
        return _sca.build_sca_policy(
            main_conn, reg, _sca.load_sca_settings(main_conn, fernet),
            agent_policy_hash=str(payload.get("policy_hash") or "")[:64],
            agent_supports_delta=bool(payload.get("supports_delta")),
            agent_supports_platform_scope=agent_supports_platform_scope,
        )
    except Exception:
        logging.getLogger("synapse_sca").warning("sca_policy_build_failed", exc_info=True)
        return None


def ingest_encrypted_telemetry(
    main_conn: Any,
    telemetry_conn: Any,
    fernet: Fernet,
    envelope: dict[str, Any],
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Authenticate Ed25519 signature, decrypt per-agent AES-256-GCM payload, store telemetry, and return encrypted config reply."""
    agent_uuid = str(envelope.get("agent_uuid", "") or "").strip()
    if not agent_uuid:
        raise PermissionError("agent_uuid ausente.")
    try:
        key_generation = int(envelope.get("key_generation"))
        seq = int(envelope.get("seq"))
        ts = int(envelope.get("timestamp"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Metadados numéricos do envelope inválidos.") from exc

    nonce_b64 = str(envelope.get("nonce", "") or "").strip()
    ciphertext_b64 = str(envelope.get("ciphertext", "") or "").strip()
    signature_b64 = str(envelope.get("signature", "") or "").strip()

    reg = main_conn.execute(
        "SELECT * FROM agent_registrations WHERE agent_uuid=%s",
        (agent_uuid,),
    ).fetchone()
    if not reg:
        raise PermissionError("Agente desconhecido.")
    if reg["status"] == "revoked":
        raise PermissionError("agent_revoked")
    if reg["status"] != "active":
        raise PermissionError("agent_not_enrolled")
    if int(reg["key_generation"]) != key_generation:
        raise PermissionError("key_generation_mismatch")

    current_ts = int(time.time()) if now_unix is None else int(now_unix)
    if abs(current_ts - ts) > MAX_CLOCK_SKEW_SECONDS:
        exc = PermissionError("timestamp_out_of_window")
        # Unauthenticated diagnostics only: lets the agent explain the rejection
        # (clock offset) without weakening the signed telemetry protocol.
        exc.server_time = current_ts
        exc.agent_time = int(ts)
        exc.tolerance_seconds = MAX_CLOCK_SKEW_SECONDS
        raise exc
    agent_ed25519_pub = Ed25519PublicKey.from_public_bytes(_b64decode(reg["agent_ed25519_pub_b64"], expected_len=32))
    signature = _b64decode(signature_b64, expected_len=64)
    sign_msg = f"{agent_uuid}|{key_generation}|{seq}|{ts}|{nonce_b64}|{ciphertext_b64}".encode()
    try:
        agent_ed25519_pub.verify(signature, sign_msg)
    except InvalidSignature as exc:
        raise PermissionError("invalid_signature") from exc

    session_key = fernet.decrypt(reg["session_key_encrypted"])
    nonce = _b64decode(nonce_b64, expected_len=12)
    ciphertext = _b64decode(ciphertext_b64)
    aad = f"{agent_uuid}|{key_generation}|{seq}|{ts}".encode()
    try:
        plaintext = AESGCM(session_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise PermissionError("decryption_failed") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Payload JSON inválido.") from exc
    if not isinstance(payload, dict):
        raise ValueError("Payload deve ser um objeto JSON.")
    # NUL e outros caracteres de controle (comum em saídas WMI/PowerShell do
    # Windows) são recusados pelo PostgreSQL em colunas TEXT.
    payload = sanitize_json_text(payload)

    # A diagnostic uses the existing authenticated envelope, but is not a
    # telemetry sample: it must not touch latest/sample tables, alerts or discovery.
    if payload.get("snmp_test_only") is True:
        test_id, tested = validate_snmp_test_payload(payload)
        received_at = utc_now_iso()
        success = str(tested.get("status") or "").upper() == "OK"
        main_conn.execute(
            "UPDATE snmp_test_requests SET status='expired',target_encrypted=%s,completed_at=%s "
            "WHERE id=%s AND machine_id=%s AND status IN ('pending','sent') AND expires_at<=%s",
            (b"", received_at, test_id, int(reg["machine_id"]), received_at),
        )
        main_conn.execute(
            "UPDATE snmp_test_requests SET status=%s,result_success=%s,target_encrypted=%s,completed_at=%s WHERE id=%s AND machine_id=%s AND status='sent' AND expires_at>%s",
            ("succeeded" if success else "failed", success, b"", received_at, test_id, int(reg["machine_id"]), received_at),
        )
        main_conn.execute(
            "UPDATE agent_registrations SET last_seq=%s,last_seen_at=%s,updated_at=%s WHERE id=%s",
            (seq, received_at, received_at, int(reg["id"])),
        )
        reply = _build_agent_policy_reply(
            main_conn, fernet, reg, agent_uuid, key_generation, seq, session_key, "SNMP_TEST_ONLY", received_at,
            telemetry_conn,
        )
        return {
            "status": "ok", "snmp_test_only": True, "snmp_test_id": test_id,
            "snmp_test_success": success, "machine_id": int(reg["machine_id"]),
            "client_id": int(reg["client_id"]), "overall_status": "SNMP_TEST_ONLY",
            "previous_status": "SNMP_TEST_ONLY", "alerts_count": 0, "alerts": [],
            "summary": {}, "snmp_transitions": [], "service_transitions": [],
            "security_events": [], **reply,
        }

    sample_id = str(payload.get("sample_id", "") or "").strip()
    payload_sha256 = hashlib.sha256(plaintext).hexdigest()
    # Older installed agents do not emit sample_id yet. The authenticated
    # plaintext hash gives their exact retry an idempotency key without
    # requiring a disruptive re-enrollment or rejecting their next heartbeat.
    if not sample_id:
        sample_id = f"legacy-{payload_sha256}"
    if len(sample_id) > 128:
        raise ValueError("sample_id inválido.")
    receipt = telemetry_conn.execute(
        "SELECT payload_sha256, overall_status FROM agent_ingest_receipts WHERE agent_uuid=%s AND sample_id=%s",
        (agent_uuid, sample_id),
    ).fetchone()
    received_at = utc_now_iso()
    if receipt:
        if not hmac.compare_digest(str(receipt["payload_sha256"]), payload_sha256):
            raise PermissionError("sample_id_payload_mismatch")
        main_conn.execute(
            "UPDATE agent_registrations SET last_seq=CASE WHEN last_seq<%s THEN %s ELSE last_seq END, last_seen_at=%s, updated_at=%s WHERE id=%s",
            (seq, seq, received_at, received_at, int(reg["id"])),
        )
        reply = _build_agent_policy_reply(main_conn, fernet, reg, agent_uuid, key_generation, seq, session_key,
                                          str(receipt["overall_status"]), received_at, telemetry_conn)
        duplicate_status = str(receipt["overall_status"])
        return {
            "status": "ok", "duplicate": True,
            "machine_id": int(reg["machine_id"]), "client_id": int(reg["client_id"]),
            "overall_status": duplicate_status, "previous_status": duplicate_status,
            "alerts_count": 0, "alerts": [], "summary": {},
            "snmp_transitions": [], "service_transitions": [], "security_events": [],
            **reply,
        }
    # Limita saltos de sequência: um agente legítimo offline incrementa pouco
    # por ciclo; saltos enormes ampliam trabalho de manutenção/notificação.
    if seq > int(reg["last_seq"]) + MAX_SEQ_JUMP:
        raise PermissionError("sequence_jump_too_large")
    if seq <= int(reg["last_seq"]):
        exc = PermissionError("replay_detected")
        # The envelope is authenticated (signature verified above), so telling the
        # agent the server-side counter lets it resynchronise instead of looping.
        exc.server_last_seq = int(reg["last_seq"])
        raise exc

    legacy_management_fields = (
        "terminal_poll", "terminal_session_id", "terminal_state",
        "terminal_output_frames", "management_results",
    )
    if any(field in payload for field in legacy_management_fields):
        raise PermissionError("remote_management_removed")

    thresholds = normalize_thresholds(reg["thresholds_json"])
    monitored_services = json.loads(reg["monitored_services_json"] or "[]")
    monitored_processes = json.loads(reg["monitored_processes_json"] or "[]")
    monitoring_rules = normalize_monitoring_rules(reg["monitoring_rules_json"] or "{}")
    # Regras de limiar globais (itens numéricos do sistema, de plugins e scripts) antes do cálculo de estado.
    monitoring_rules = apply_global_threshold_rules(
        telemetry_conn, main_conn, payload, monitoring_rules, int(reg["machine_id"]), int(reg["client_id"])
    )
    _validate_rest_api_plugin_results(payload, monitoring_rules)
    # Regras por item (habilitado/desabilitado, warn/crit): o payload já segue filtrado
    # para o cálculo de estado, estatísticas e inventário armazenado.
    payload = apply_agent_item_rules(payload, monitoring_rules)
    machine_id = int(reg["machine_id"])
    current_snmp_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id)
    active_snmp_by_name = {
        str(target.get("name") or "").strip().casefold(): target
        for target in current_snmp_targets if str(target.get("name") or "").strip()
    }
    valid_snmp_results = []
    for snmp_result in payload.get("snmp_results") or []:
        if not isinstance(snmp_result, dict):
            continue
        target = active_snmp_by_name.get(str(snmp_result.get("name") or "").strip().casefold())
        if not target or str(target.get("host") or "").strip().casefold() != str(snmp_result.get("host") or "").strip().casefold():
            continue
        expected_mid = target.get("target_machine_id")
        if expected_mid not in (None, "", 0) and str(expected_mid) != str(snmp_result.get("target_machine_id") or ""):
            continue
        valid_snmp_results.append(evaluate_snmp_target_policy(snmp_result, target.get("monitoring_policy")))
    payload["snmp_results"] = valid_snmp_results
    overall_status, alerts, summary = evaluate_telemetry_health(
        payload, thresholds, monitored_services, monitored_processes, monitoring_rules=monitoring_rules
    )
    service_states = derive_monitored_service_states(payload, monitored_services, monitoring_rules, alerts)
    _record_ingest_problems(telemetry_conn, main_conn, int(reg["machine_id"]), int(reg["client_id"]), alerts, payload, received_at)
    _record_snmp_problems(telemetry_conn, int(reg["machine_id"]), int(reg["client_id"]), payload.get("snmp_results") or [],
                          received_at, main_conn)
    smart_messages: dict[str, str] = {}
    if isinstance(payload.get("block_devices"), list):
        payload["block_devices"] = sanitize_block_devices(payload.get("block_devices"))
    if isinstance(payload.get("smart"), list):
        smart_states, smart_messages, smart_overall, smart_kept = derive_smart_disk_states(
            payload.get("smart"), monitoring_rules)
        payload["smart"] = smart_kept
        item_messages_pre: dict[str, str] = dict(smart_messages)
        if smart_states:
            service_states.update(smart_states)
            if _SMART_STATE_RANK.get(smart_overall, 0) > _SMART_STATE_RANK.get(overall_status, 0):
                overall_status = smart_overall
                smart_names = ", ".join(name for name, state in smart_states.items() if state == smart_overall)
                alerts.append(build_health_alert(
                    smart_overall, "smart_disk", "Disco com problema SMART: " + smart_names,
                    category="Disco (SMART)", item="Disco(s): " + smart_names,
                    detail=" · ".join(item_messages_pre.get(name, "") for name in smart_states
                                      if smart_states.get(name) == smart_overall and item_messages_pre.get(name))[:300]
                    or "atributo SMART fora do aceitável",
                    suggestion="Fazer backup imediato dos dados e planejar a substituição do disco.",
                ))

    collected_at = str(payload.get("collected_at", "") or "").strip()
    if not parse_iso_utc(collected_at):
        collected_at = received_at

    client_id = int(reg["client_id"])
    ingest_discovered_entities(main_conn, client_id, machine_id, extract_discovered_entities(payload), now=received_at)
    latest_collected_row = telemetry_conn.execute(
        "SELECT collected_at FROM telemetry_latest WHERE machine_id=%s", (machine_id,)
    ).fetchone()
    current_is_newer = not latest_collected_row or (parse_iso_utc(collected_at) or datetime.min.replace(tzinfo=UTC)) >= (parse_iso_utc(latest_collected_row["collected_at"]) or datetime.min.replace(tzinfo=UTC))

    # As tabelas de itens monitorados são criadas no bootstrap (ensure_telemetry_schema);
    # nenhum DDL é executado a cada telemetria recebida.
    service_transitions: list[dict[str, str]] = []
    _prune_monitoring_service_statuses(
        telemetry_conn, machine_id, service_states, current_is_newer=current_is_newer
    )
    sca_payload = payload.get("sca") if isinstance(payload.get("sca"), dict) else None
    sca_result: dict[str, Any] = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}
    vuln_result: dict[str, Any] = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}
    sca_settings: dict[str, Any] = {}
    sca_counts_for_host = True  # flag por host (app.sca_host_settings); lida junto das configurações SCA

    def _sca_block() -> tuple[dict[str, Any], bool, dict[str, Any], dict[str, str], list[dict[str, Any]], str]:
        import security_sca as _sca
        settings = _sca.load_sca_settings(main_conn, fernet)
        # Por host: o administrador pode manter o SCA monitorado sem ele contar na saúde do host.
        counts_for_host = not _sca.host_excludes_sca_overall(main_conn, machine_id)
        result = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}
        states: dict[str, str] = {}
        new_alerts: list[dict[str, Any]] = []
        status = overall_status
        if sca_payload is not None:
            result = _sca.process_sca_run(
                telemetry_conn, machine_id, client_id, sca_payload, received_at,
                settings=settings, current_is_newer=current_is_newer,
            )
            if result.get("states"):
                states = dict(result["states"])
                new_alerts = list(result["alerts"])
                if settings.get("elevate_overall") and counts_for_host:
                    status = _sca.worst_status(status, str(result.get("overall") or "OK"))
        elif current_is_newer and settings.get("enabled"):
            # Sem resultado SCA nesta telemetria: mantém os itens SCA já avaliados.
            restored, stale_warning = _sca.sca_previous_states(
                telemetry_conn, machine_id, received_at, stale_hours=int(settings["stale_hours"])
            )
            if restored:
                states = dict(restored)
            if stale_warning and settings.get("enabled") and settings.get("notify"):
                new_alerts.append(build_health_alert("WARN", "sca_stale", stale_warning, category="SCA",
                                                     item="Varredura SCA sem coleta recente", detail=stale_warning,
                                                     suggestion="Verificar o agendamento e a janela de horas da varredura SCA na configuração do agente."))
                if settings.get("elevate_overall") and counts_for_host:
                    status = _sca.worst_status(status, "WARN")
        elif current_is_newer:
            # SCA desligado: remove os itens SCA desta máquina também sem payload.
            _sca._prune_sca_states(telemetry_conn, machine_id, [])
            telemetry_conn.execute("DELETE FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),))
        return settings, counts_for_host, result, states, new_alerts, status

    try:
        sca_settings, sca_counts_for_host, sca_result, _sca_states, _sca_alerts, overall_status = _optional_db_step(
            (main_conn, telemetry_conn), "sca", _sca_block
        )
        service_states.update(_sca_states)
        alerts.extend(_sca_alerts)
    except _OptionalStepFailed:
        sca_settings = {}
        sca_result = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}

    def _vuln_block() -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]], str, dict[str, Any]]:
        import sca_vuln as _vuln
        import security_sca as _sca_mod
        settings = sca_settings or _sca_mod.load_sca_settings(main_conn, fernet)
        result = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}
        states: dict[str, str] = {}
        new_alerts: list[dict[str, Any]] = []
        status = overall_status
        vuln_payload = payload.get("vuln") if isinstance(payload.get("vuln"), dict) else None
        if vuln_payload is not None:
            result = _process_vuln_payload(
                telemetry_conn, main_conn, machine_id, client_id, vuln_payload, received_at,
                settings, current_is_newer=current_is_newer,
            )
            if result.get("states"):
                states = dict(result["states"])
                new_alerts = list(result["alerts"])
                if settings.get("elevate_overall") and sca_counts_for_host:
                    status = _sca_mod.worst_status(status, str(result.get("overall") or "OK"))
        elif current_is_newer and settings.get("vuln_enabled"):
            states = dict(_vuln.vuln_previous_states(telemetry_conn, machine_id, now=received_at))
        elif current_is_newer:
            _vuln.prune_machine(telemetry_conn, machine_id)
        return result, states, new_alerts, status, settings

    try:
        vuln_result, _vuln_states, _vuln_alerts, overall_status, sca_settings = _optional_db_step(
            (main_conn, telemetry_conn), "vuln", _vuln_block
        )
        service_states.update(_vuln_states)
        alerts.extend(_vuln_alerts)
    except _OptionalStepFailed:
        vuln_result = {"states": {}, "alerts": [], "security_events": [], "overall": "OK"}
    # Itens desligados pelo administrador: saem das estatísticas, do inventário, das
    # transições (notificações/chamados) e dos problemas, qualquer que seja a origem.
    service_states, alerts, disabled_item_keys = filter_disabled_items(service_states, alerts, monitoring_rules)
    # Regras de comportamento (condições → ações): severidade, saúde do host e
    # permissões de notificação/chamado gravadas em cada alerta.
    try:
        from monitoring_behavior_rules import apply_to_alerts, host_context, load_behavior_rules
        _behavior_rules = load_behavior_rules(telemetry_conn)
        if _behavior_rules and alerts:
            _host_ctx = host_context(main_conn, machine_id, client_id)
            alerts, _behavior_summary = apply_to_alerts(alerts, _behavior_rules, _host_ctx)
            if _behavior_summary.get("applied") and overall_status not in ("OFFLINE",):
                _new_overall = str(_behavior_summary.get("overall") or "OK").upper()
                if _OVERALL_RANK.get(_new_overall, 0) < _OVERALL_RANK.get(overall_status, 0):
                    overall_status = _new_overall
    except Exception:
        pass
    if disabled_item_keys:
        if current_is_newer:
            telemetry_conn.execute(
                "DELETE FROM monitoring_service_latest WHERE machine_id=%s AND lower(service_name) = ANY(%s)",
                (machine_id, list(disabled_item_keys)),
            )
    previous_service_statuses = (
        _load_monitoring_service_statuses(telemetry_conn, machine_id)
        if service_states and current_is_newer else {}
    )
    # Mensagem explicativa por item SCA/VULN (códigos de alerta não carregam o nome do item).
    item_messages: dict[str, str] = dict(smart_messages)
    for scan_result in (sca_result, vuln_result):
        for item_name, message in (scan_result.get("messages") or {}).items():
            if message:
                item_messages[str(item_name)] = str(message)
    for service_name, service_status in (service_states.items() if current_is_newer else []):
        old_status = previous_service_statuses.get(service_name, "")
        if old_status != service_status:
            note = next(
                (str(item.get("message") or "") for item in alerts
                 if str(item.get("code", "")).casefold() in {f"svc_down:{service_name}".casefold(), f"svc_missing:{service_name}".casefold()}),
                "",
            ) or item_messages.get(service_name, "")
            telemetry_conn.execute(
                "INSERT INTO monitoring_service_events(machine_id,client_id,service_name,previous_status,new_status,summary,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                (machine_id, client_id, service_name[:200], old_status, service_status, note[:500], received_at),
            )
            if old_status or service_status not in ("OK", "INFO"):
                service_transitions.append({
                    "service_name": service_name, "previous_status": old_status,
                    "new_status": service_status, "message": note,
                })
            telemetry_conn.execute(
                """INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,%s,%s,%s)
                   ON CONFLICT(machine_id,service_name) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at""",
                (machine_id, service_name[:200], service_status, received_at),
            )

    counts = {"OK": 0, "WARN": 0, "CRIT": 0, "UNKNOWN": 0}
    def add_snapshot_state(state: Any) -> None:
        normalized = str(state or "UNKNOWN").strip().upper()
        bucket = normalized if normalized in counts else ("OK" if normalized in {"INFO", "UP", "ONLINE", "RUNNING", "ACTIVE"} else "UNKNOWN")
        counts[bucket] += 1
    for state in service_states.values():
        add_snapshot_state(state)
    for snmp_result in valid_snmp_results:
        target_name = str(snmp_result.get("name") or "").strip()
        target_policy = active_snmp_by_name.get(target_name.casefold(), {}).get("monitoring_policy")
        for item in snmp_enabled_monitoring_items(snmp_result, target_policy):
            add_snapshot_state(item["status"])
    telemetry_conn.execute(
        """INSERT INTO monitoring_service_count_samples
           (machine_id,client_id,collected_at,ok_count,warn_count,crit_count,unknown_count,total_count)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(machine_id,collected_at) DO NOTHING""",
        (machine_id, client_id, collected_at, counts["OK"], counts["WARN"], counts["CRIT"],
         counts["UNKNOWN"], sum(counts.values())),
    )
    prev_row = telemetry_conn.execute(
        "SELECT overall_status, payload_json, alerts_json FROM telemetry_latest WHERE machine_id=%s",
        (machine_id,),
    ).fetchone()
    previous_status = str(prev_row["overall_status"]) if prev_row else ""
    previous_payload: dict[str, Any] = {}
    if prev_row:
        try:
            previous_payload = json.loads(prev_row["payload_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            previous_payload = {}
    previous_security = next(
        (p for p in (previous_payload.get("local_plugins") or []) if isinstance(p, dict)
         and str(p.get("name") or "").casefold() == "synapse: security logs"),
        None,
    )
    current_security = next(
        (p for p in (payload.get("local_plugins") or []) if isinstance(p, dict)
         and str(p.get("name") or "").casefold() == "synapse: security logs"),
        None,
    )
    new_security_events: list[dict[str, Any]] = []
    if vuln_result.get("security_events"):
        new_security_events.extend(vuln_result["security_events"])
    if sca_result.get("security_events"):
        new_security_events.extend(sca_result["security_events"])
    def _security_logs_block() -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        if current_security and current_is_newer:
            sec_status = str(current_security.get("status") or "OK").upper()
            sec_summary = str(current_security.get("summary") or "").strip()[:500]
            sec_metrics = [m for m in (current_security.get("metrics") or []) if isinstance(m, dict)]
            if sec_status in ("WARN", "CRIT"):
                previous_sec_status = str((previous_security or {}).get("status") or "OK").upper()
                latest_resolved = telemetry_conn.execute(
                    "SELECT id FROM security_alert_events WHERE machine_id=%s AND acknowledgement='resolved' ORDER BY id DESC LIMIT 1",
                    (machine_id,),
                ).fetchone()
                resolved_unchanged = _apply_resolved_security_status(
                    current_security, previous_security, has_resolved_event=bool(latest_resolved)
                )
                if resolved_unchanged:
                    sec_status = "OK"
                    sec_summary = str(current_security.get("summary") or "")[:500]
                    telemetry_conn.execute(
                        "INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,%s,'OK',%s) "
                        "ON CONFLICT(machine_id,service_name) DO UPDATE SET status='OK',updated_at=excluded.updated_at",
                        (machine_id, "Synapse: Security Logs", received_at),
                    )
                else:
                    old_metrics = {
                        str(m.get("name") or "").casefold(): m.get("value")
                        for m in ((previous_security or {}).get("metrics") or []) if isinstance(m, dict)
                    }
                    increased = False
                    for metric in sec_metrics:
                        try:
                            if float(metric.get("value") or 0) > float(old_metrics.get(str(metric.get("name") or "").casefold()) or 0):
                                increased = True
                                break
                        except (TypeError, ValueError):
                            continue
                if not resolved_unchanged and (previous_security is None or previous_sec_status not in ("WARN", "CRIT") or increased):
                    fingerprint = security_alert_fingerprint(sec_status, sec_summary, sec_metrics)
                    cur_security = telemetry_conn.execute(
                        "INSERT INTO security_alert_events(machine_id,client_id,event_fingerprint,status,summary,metrics_json,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                        (machine_id, client_id, fingerprint, sec_status, sec_summary,
                         json.dumps(sec_metrics, ensure_ascii=False, separators=(",", ":")), received_at),
                    )
                    events.append({
                        "id": int(cur_security.fetchone()["id"]), "status": sec_status,
                        "summary": sec_summary, "fingerprint": fingerprint,
                    })

        return events

    try:
        new_security_events.extend(_optional_db_step((telemetry_conn,), "security_logs", _security_logs_block))
    except _OptionalStepFailed:
        pass
    if current_is_newer and previous_status != overall_status:
        try:
            previous_alerts = json.loads((prev_row or {}).get("alerts_json") or "[]")
        except (TypeError, ValueError, AttributeError):
            previous_alerts = []
        state_changes = describe_state_changes(previous_alerts, alerts)
        event_summary = (state_changes_summary(state_changes)
                         or "Todos os indicadores dentro dos limites.")[:2000]
        telemetry_conn.execute(
            "INSERT INTO telemetry_events(machine_id, client_id, previous_status, new_status, summary, changes_json, created_at, created_ts) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
            (machine_id, client_id, previous_status, overall_status, event_summary,
             json.dumps(state_changes, ensure_ascii=False, separators=(",", ":")), received_at,
             parse_iso_utc(received_at)),
        )

    alerts_json = json.dumps(alerts, separators=(",", ":"))
    network_obj = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    network_interfaces = network_obj.get("interfaces") if isinstance(network_obj.get("interfaces"), list) else []
    telemetry_conn.execute(
        """
        INSERT INTO telemetry_samples (
            machine_id, client_id, collected_at, overall_status,
            cpu_percent, cpu_load_1m, ram_percent, ram_used_bytes, ram_total_bytes, swap_percent,
            disk_max_percent, net_rx_bps, net_tx_bps,
            tcp_established, tcp_listen, tcp_time_wait, tcp_close_wait, tcp_total,
            process_count, services_failed, uptime_seconds, alerts_json, network_interfaces_json,
            collected_ts
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """,
        (
            machine_id, client_id, collected_at, overall_status,
            summary["cpu_percent"], summary["cpu_load_1m"], summary["ram_percent"],
            summary["ram_used_bytes"], summary["ram_total_bytes"], summary["swap_percent"],
            summary["disk_max_percent"], summary["net_rx_bps"], summary["net_tx_bps"],
            summary["tcp_established"], summary["tcp_listen"], summary["tcp_time_wait"],
            summary["tcp_close_wait"], summary["tcp_total"], summary["process_count"],
            summary["services_failed"], summary["uptime_seconds"], alerts_json,
            json.dumps(network_interfaces[:256], separators=(",", ":")),
            parse_iso_utc(collected_at) or parse_iso_utc(received_at),
        ),
    )
    telemetry_conn.execute(
        "INSERT INTO agent_ingest_receipts(agent_uuid,sample_id,payload_sha256,overall_status,collected_at,received_at) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(agent_uuid,sample_id) DO NOTHING",
        (agent_uuid, sample_id, payload_sha256, overall_status, collected_at, received_at),
    )

    telemetry_conn.execute(
        """
        INSERT INTO telemetry_latest (
            machine_id, client_id, agent_uuid, collected_at, received_at, overall_status,
            cpu_percent, cpu_load_1m, ram_percent, ram_used_bytes, ram_total_bytes, swap_percent,
            disk_max_percent, net_rx_bps, net_tx_bps,
            tcp_established, tcp_listen, tcp_time_wait, tcp_close_wait, tcp_total,
            process_count, services_failed, uptime_seconds, alerts_json, payload_json
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT(machine_id) DO UPDATE SET
            client_id=excluded.client_id,
            agent_uuid=excluded.agent_uuid,
            collected_at=excluded.collected_at,
            received_at=excluded.received_at,
            overall_status=excluded.overall_status,
            cpu_percent=excluded.cpu_percent,
            cpu_load_1m=excluded.cpu_load_1m,
            ram_percent=excluded.ram_percent,
            ram_used_bytes=excluded.ram_used_bytes,
            ram_total_bytes=excluded.ram_total_bytes,
            swap_percent=excluded.swap_percent,
            disk_max_percent=excluded.disk_max_percent,
            net_rx_bps=excluded.net_rx_bps,
            net_tx_bps=excluded.net_tx_bps,
            tcp_established=excluded.tcp_established,
            tcp_listen=excluded.tcp_listen,
            tcp_time_wait=excluded.tcp_time_wait,
            tcp_close_wait=excluded.tcp_close_wait,
            tcp_total=excluded.tcp_total,
            process_count=excluded.process_count,
            services_failed=excluded.services_failed,
            uptime_seconds=excluded.uptime_seconds,
            alerts_json=excluded.alerts_json,
            payload_json=excluded.payload_json
        WHERE excluded.collected_at >= telemetry_latest.collected_at
        """,
        (
            machine_id, client_id, agent_uuid, collected_at, received_at, overall_status,
            summary["cpu_percent"], summary["cpu_load_1m"], summary["ram_percent"],
            summary["ram_used_bytes"], summary["ram_total_bytes"], summary["swap_percent"],
            summary["disk_max_percent"], summary["net_rx_bps"], summary["net_tx_bps"],
            summary["tcp_established"], summary["tcp_listen"], summary["tcp_time_wait"],
            summary["tcp_close_wait"], summary["tcp_total"], summary["process_count"],
            summary["services_failed"], summary["uptime_seconds"], alerts_json,
            json.dumps(_latest_payload_for_storage(payload), separators=(",", ":")),
        ),
    )

    def _hardware_block() -> None:
        hw = payload.get("hardware")
        if not (isinstance(hw, dict) and hw and current_is_newer):
            return
        telemetry_conn.execute(
            """
            INSERT INTO hardware_inventory (
                machine_id, client_id, hostname, manufacturer, model, serial_number, bios_version,
                cpu_model, cpu_cores, cpu_threads, architecture, ram_total_bytes,
                os_name, os_version, kernel_version, virtualization_system, virtualization_role,
                disks_json, nics_json, updated_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT(machine_id) DO UPDATE SET
                client_id=excluded.client_id,
                hostname=excluded.hostname,
                manufacturer=excluded.manufacturer,
                model=excluded.model,
                serial_number=excluded.serial_number,
                bios_version=excluded.bios_version,
                cpu_model=excluded.cpu_model,
                cpu_cores=excluded.cpu_cores,
                cpu_threads=excluded.cpu_threads,
                architecture=excluded.architecture,
                ram_total_bytes=excluded.ram_total_bytes,
                os_name=excluded.os_name,
                os_version=excluded.os_version,
                kernel_version=excluded.kernel_version,
                virtualization_system=excluded.virtualization_system,
                virtualization_role=excluded.virtualization_role,
                disks_json=excluded.disks_json,
                nics_json=excluded.nics_json,
                updated_at=excluded.updated_at
            """,
            (
                machine_id,
                client_id,
                str(hw.get("hostname", "") or "")[:200],
                str(hw.get("manufacturer", "") or "")[:200],
                str(hw.get("model", "") or "")[:200],
                str(hw.get("serial_number", "") or "")[:200],
                str(hw.get("bios_version", "") or "")[:200],
                str(hw.get("cpu_model", "") or "")[:200],
                _coerce_int(hw.get("cpu_cores", 0), 0, 4096),
                _coerce_int(hw.get("cpu_threads", 0), 0, 65536),
                str(hw.get("architecture", "") or "")[:60],
                _coerce_int(hw.get("ram_total_bytes", summary["ram_total_bytes"]), summary["ram_total_bytes"]),
                str(hw.get("os_name", "") or "")[:120],
                str(hw.get("os_version", "") or "")[:120],
                str(hw.get("kernel_version", "") or "")[:120],
                str(hw.get("virtualization_system", "") or "")[:80],
                str(hw.get("virtualization_role", "") or "")[:80],
                json.dumps(hw.get("disks") if isinstance(hw.get("disks"), list) else [], separators=(",", ":")),
                json.dumps(hw.get("nics") if isinstance(hw.get("nics"), list) else [], separators=(",", ":")),
                received_at,
            ),
        )



    try:
        _optional_db_step((telemetry_conn,), "hardware_inventory", _hardware_block)
    except _OptionalStepFailed:
        pass

    def _snmp_results_block() -> list[dict[str, Any]]:
        transitions: list[dict[str, Any]] = []
        # The server-side policy is authoritative: remove stale live rows even when
        # the collector is offline or an older agent omits snmp_results when empty.
        active_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id)
        active_by_name = {str(t.get("name", "")).strip().casefold(): t for t in active_targets if str(t.get("name", "")).strip()}
        active_names = [str(t.get("name", "")).strip() for t in active_targets if str(t.get("name", "")).strip()]
        if active_names:
            placeholders = ",".join("%s" for _ in active_names)
            telemetry_conn.execute(
                f"DELETE FROM snmp_latest WHERE collector_machine_id=%s AND target_name NOT IN ({placeholders})",
                [machine_id, *active_names],
            )
        else:
            telemetry_conn.execute("DELETE FROM snmp_latest WHERE collector_machine_id=%s", (machine_id,))

        for snmp in payload.get("snmp_results") or []:
            if not isinstance(snmp, dict):
                continue
            t_name = str(snmp.get("name", "") or "").strip()[:100]
            t_host = str(snmp.get("host", "") or "").strip()[:255]
            if not t_name or not t_host:
                continue
            configured = active_by_name.get(t_name.casefold())
            # Reject forged/stale results for removed targets and mismatched hosts.
            if not configured or str(configured.get("host", "")).strip().casefold() != t_host.casefold():
                continue
            expected_mid = configured.get("target_machine_id")
            if expected_mid not in (None, "", 0) and str(expected_mid) != str(snmp.get("target_machine_id") or ""):
                continue
            t_status = str(snmp.get("status", "OK") or "OK").upper()
            if t_status not in ("OK", "WARN", "CRIT"):
                t_status = "WARN"
            # The configured target record, not the agent payload, owns machine identity.
            try:
                target_mid_int = int(expected_mid) if expected_mid not in (None, "", 0) else None
            except (TypeError, ValueError):
                target_mid_int = None
            prev_snmp = telemetry_conn.execute(
                "SELECT status FROM snmp_latest WHERE collector_machine_id=%s AND target_name=%s",
                (machine_id, t_name),
            ).fetchone()
            prev_snmp_status = str(prev_snmp["status"]) if prev_snmp else ""
            if current_is_newer and prev_snmp_status != t_status:
                transitions.append({
                    "target_name": t_name,
                    "target_host": t_host,
                    "target_machine_id": target_mid_int,
                    "previous_status": prev_snmp_status,
                    "new_status": t_status,
                    "error": str(snmp.get("error", "") or "")[:300],
                })
            ifaces = snmp.get("interfaces") if isinstance(snmp.get("interfaces"), list) else []
            if_up = sum(1 for i in ifaces if isinstance(i, dict) and str(i.get("oper_status", "")).lower() == "up")
            if_down = sum(1 for i in ifaces if isinstance(i, dict) and str(i.get("oper_status", "")).lower() != "up")
            cpu_s = snmp.get("cpu_percent")
            ram_s = snmp.get("ram_percent")
            telemetry_conn.execute(
                """
                INSERT INTO snmp_latest (
                    collector_machine_id, client_id, target_machine_id, target_name, target_host, status, error_message,
                    sys_name, sys_descr, sys_uptime_seconds, cpu_percent, ram_percent,
                    interfaces_up, interfaces_down, interfaces_json, extra_oids_json, collected_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(collector_machine_id, target_name) DO UPDATE SET
                    client_id=excluded.client_id,
                    target_machine_id=COALESCE(excluded.target_machine_id, snmp_latest.target_machine_id),
                    target_host=excluded.target_host,
                    status=excluded.status,
                    error_message=excluded.error_message,
                    sys_name=excluded.sys_name,
                    sys_descr=excluded.sys_descr,
                    sys_uptime_seconds=excluded.sys_uptime_seconds,
                    cpu_percent=excluded.cpu_percent,
                    ram_percent=excluded.ram_percent,
                    interfaces_up=excluded.interfaces_up,
                    interfaces_down=excluded.interfaces_down,
                    interfaces_json=excluded.interfaces_json,
                    extra_oids_json=excluded.extra_oids_json,
                    collected_at=excluded.collected_at
                WHERE excluded.collected_at >= snmp_latest.collected_at
                """,
                (
                    machine_id, client_id, target_mid_int, t_name, t_host, t_status,
                    str(snmp.get("error", "") or "")[:400],
                    str(snmp.get("sys_name", "") or "")[:200],
                    str(snmp.get("sys_descr", "") or "")[:500],
                    _coerce_int(snmp.get("sys_uptime_seconds", 0)),
                    float(cpu_s) if cpu_s is not None else None,
                    float(ram_s) if ram_s is not None else None,
                    if_up, if_down,
                    json.dumps(ifaces, separators=(",", ":")),
                    json.dumps(snmp.get("extra_oids") if isinstance(snmp.get("extra_oids"), dict) else {}, separators=(",", ":")),
                    collected_at,
                ),
            )
            telemetry_conn.execute(
                """
                INSERT INTO snmp_samples (
                    collector_machine_id, client_id, target_machine_id, target_name, status,
                    sys_uptime_seconds, cpu_percent, ram_percent,
                    interfaces_up, interfaces_down, interfaces_json, collected_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    machine_id, client_id, target_mid_int, t_name, t_status,
                    _coerce_int(snmp.get("sys_uptime_seconds", 0)),
                    float(cpu_s) if cpu_s is not None else None,
                    float(ram_s) if ram_s is not None else None,
                    if_up, if_down, json.dumps(ifaces[:256], separators=(",", ":")), collected_at,
                ),
            )
        return transitions

    snmp_transitions: list[dict[str, Any]] = []
    try:
        snmp_transitions = _optional_db_step((main_conn, telemetry_conn), "snmp_results", _snmp_results_block)
    except _OptionalStepFailed:
        pass

    if seq % 20 == 0 and retention_days > 0:
        try:
            _optional_db_step((telemetry_conn,), "retention_prune",
                              lambda: prune_old_telemetry(telemetry_conn, retention_days=retention_days))
        except _OptionalStepFailed:
            pass

    reported_agent_version = str(payload.get("agent_version", "") or "")[:40]
    requested_update_version = str(reg["update_requested_version"] or "")
    if requested_update_version and reported_agent_version == requested_update_version:
        main_conn.execute(
            "UPDATE agent_registrations SET update_requested_version='', update_requested_at='', update_requested_by='' WHERE id=%s",
            (int(reg["id"]),),
        )
        requested_update_version = ""

    main_conn.execute(
        """
        UPDATE agent_registrations
        SET last_seq=%s, last_seen_at=%s, agent_version=COALESCE(NULLIF(%s,''), agent_version),
            agent_os=COALESCE(NULLIF(%s,''), agent_os),
            agent_arch=COALESCE(NULLIF(%s,''), agent_arch),
            updated_at=%s
        WHERE id=%s
        """,
        (
            seq,
            received_at,
            reported_agent_version,
            str(payload.get("os", "") or "")[:40],
            str(payload.get("arch", "") or "")[:40],
            received_at,
            int(reg["id"]),
        ),
    )

    # Historical backlog is still appended to the time series, but must never
    # be interpreted by the API's alert dispatcher as a current state change.
    if not current_is_newer:
        previous_status = overall_status

    snmp_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id) if reg["snmp_enabled"] else []
    snmp_targets = sanitize_snmp_targets_for_agent(snmp_targets)
    disabled_plugins = {name.casefold() for name in monitoring_rules.get("disabled_plugin_names", [])}
    remote_plugins = [plugin for plugin in resolve_machine_remote_plugins(main_conn, machine_id)
                      if str(plugin.get("name") or "").casefold() not in disabled_plugins]
    agent_update = None
    if requested_update_version:
        release = load_agent_release()
        goos = str(payload.get("os", "") or "").strip().lower()
        arch = str(payload.get("arch", "") or "").strip().lower()
        asset = find_agent_release_asset(goos, arch) if release.get("version") == requested_update_version else None
        if asset:
            agent_update = {
                "version": requested_update_version,
                "artifact_path": f"/api/agent/v1/releases/{requested_update_version}/{goos}/{arch}",
                "sha256": asset["sha256"],
                "size": asset["size"],
            }
    reply_plain = {
        "accepted": True,
        "overall_status": overall_status,
        "server_time": received_at,
        "config": {
            "interval_seconds": int(reg["interval_seconds"] or DEFAULT_INTERVAL_SECONDS),
            "monitored_services": monitored_services,
            "monitored_processes": monitored_processes,
            "smart_devices": monitoring_rules.get("smart_devices", []),
            "snmp_enabled": bool(reg["snmp_enabled"]),
            "snmp_targets": snmp_targets,
            "remote_plugins": remote_plugins,
            "disabled_plugin_names": monitoring_rules.get("disabled_plugin_names", []),
            "agent_update": agent_update,
            "sca": _build_sca_reply(
                main_conn, fernet, reg, payload.get("sca"),
                agent_supports_platform_scope=bool(payload.get("sca_platform_scope")),
            ),
            "native_checks": _native_checks_policy(int(reg["machine_id"]), telemetry_conn),
        },
    }
    reply_nonce = os.urandom(12)
    reply_aad = f"reply|{agent_uuid}|{key_generation}|{seq}".encode()
    reply_ct = AESGCM(session_key).encrypt(
        reply_nonce,
        json.dumps(reply_plain, separators=(",", ":")).encode("utf-8"),
        reply_aad,
    )
    reply_nonce_b64 = _b64encode(reply_nonce)
    reply_ct_b64 = _b64encode(reply_ct)
    server_sig_b64 = ""
    if reg["server_ed25519_priv_encrypted"]:
        server_ed_priv = Ed25519PrivateKey.from_private_bytes(fernet.decrypt(reg["server_ed25519_priv_encrypted"]))
        reply_sign_msg = f"reply|{agent_uuid}|{key_generation}|{seq}|{reply_nonce_b64}|{reply_ct_b64}".encode()
        server_sig_b64 = _b64encode(server_ed_priv.sign(reply_sign_msg))
    return {
        "status": "ok",
        "overall_status": overall_status,
        "machine_id": machine_id,
        "client_id": client_id,
        "transition_id": f"{agent_uuid}:{key_generation}:{seq}",
        "previous_status": previous_status,
        "alerts_count": len(alerts),
        "alerts": alerts,
        "summary": summary,
        "snmp_transitions": snmp_transitions,
        "service_transitions": service_transitions,
        "security_events": new_security_events,
        "nonce": reply_nonce_b64,
        "ciphertext": reply_ct_b64,
        "server_signature": server_sig_b64,
    }


def prune_old_telemetry(
    telemetry_conn: Any,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    security_event_retention_days: int | None = None,
) -> int:
    """Prune bounded time-series and event history; latest monitoring state is untouched."""
    days = telemetry_retention_days(retention_days, default=DEFAULT_RETENTION_DAYS)
    if days == 0:
        return 0
    cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    deleted = 0
    # Hypertables (TimescaleDB) comprimidas não aceitam DELETE em massa: o chunk vencido é descartado inteiro.
    hypertable_retention = False
    try:
        from telemetry_timescale import drop_expired_chunks
        hypertable_retention = drop_expired_chunks(telemetry_conn, days)
    except Exception:
        hypertable_retention = False
    # Apaga em lotes: transações curtas, sem bloquear a ingestão nem inflar o WAL.
    prune_tables = [t for t in ("telemetry_samples", "snmp_samples", "telemetry_events")
                    if not (hypertable_retention and t in ("telemetry_samples", "telemetry_events"))]
    for table in prune_tables:
        deleted += _delete_before(telemetry_conn, table, "collected_at" if table != "telemetry_events" else "created_at", cutoff)
    deleted += _delete_before(telemetry_conn, "monitoring_service_count_samples", "collected_at", cutoff, chunked=False)
    security_days = telemetry_retention_days(
        os.environ.get("SYNAPSE_SECURITY_EVENT_RETENTION_DAYS") if security_event_retention_days is None else security_event_retention_days,
        default=DEFAULT_SECURITY_EVENT_RETENTION_DAYS,
    )
    if security_days > 0:
        security_cutoff = (datetime.now(UTC) - timedelta(days=security_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        deleted += _delete_before(telemetry_conn, "security_alert_events", "created_at", security_cutoff)
    deleted += _delete_before(telemetry_conn, "monitoring_service_events", "created_at", cutoff)
    deleted += _delete_before(telemetry_conn, "monitoring_notification_transitions", "created_at", cutoff)
    queue_exists = telemetry_conn.execute("SELECT to_regclass('monitoring_notification_queue') AS reg").fetchone()
    if queue_exists and (queue_exists["reg"] if hasattr(queue_exists, "keys") else queue_exists[0]):
        deleted += telemetry_conn.execute(
            "DELETE FROM monitoring_notification_queue WHERE status IN ('sent','skipped') AND created_at < %s", (cutoff,)
        ).rowcount
    return deleted


PRUNE_CHUNK_ROWS = 50_000
_PRUNE_TABLES = {"telemetry_samples", "snmp_samples", "telemetry_events", "security_alert_events",
                 "monitoring_service_events", "monitoring_notification_transitions"}


def _delete_before(conn: Any, table: str, column: str, cutoff: str, *, chunked: bool = True) -> int:
    """Apaga linhas com ``column < cutoff``; tabelas com ``id`` em lotes de ``PRUNE_CHUNK_ROWS``."""
    if (table not in _PRUNE_TABLES and not (not chunked and table == "monitoring_service_count_samples")) \
            or column not in ("collected_at", "created_at"):
        raise ValueError("tabela/coluna não permitidas na retenção")
    exists = conn.execute("SELECT to_regclass(%s) AS reg", (table,)).fetchone()
    if exists is None or (exists["reg"] if hasattr(exists, "keys") else exists[0]) is None:
        return 0  # instalação nova: a tabela ainda não foi criada
    if not chunked:
        return conn.execute(f"DELETE FROM {table} WHERE {column} < %s", (cutoff,)).rowcount
    total = 0
    for _ in range(200):  # limite por execução: 10 milhões de linhas
        removed = conn.execute(
            f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} WHERE {column} < %s LIMIT %s)",
            (cutoff, PRUNE_CHUNK_ROWS),
        ).rowcount
        total += removed
        if removed < PRUNE_CHUNK_ROWS:
            break
    return total


def recompute_latest_overall_status(telemetry_conn: Any, reg: dict[str, Any], *, now: str | None = None) -> tuple[str, str]:
    """Recalcula o estado geral armazenado sem SCA/CVE (ao marcar 'Não considerar resultados SCA').

    Usa o último payload recebido e as regras/thresholds da máquina; grava ``telemetry_latest`` e um
    evento em ``telemetry_events`` quando o estado muda. Nunca levanta. Retorna (anterior, novo).
    """
    try:
        machine_id = int(reg["machine_id"])
        row = telemetry_conn.execute(
            "SELECT overall_status, payload_json FROM telemetry_latest WHERE machine_id=%s", (machine_id,)
        ).fetchone()
        if not row:
            return ("", "")
        previous = str(row["overall_status"] or "")
        payload = json.loads(row["payload_json"] or "{}")
        if not isinstance(payload, dict):
            return (previous, previous)
        payload = {key: value for key, value in payload.items() if key not in ("sca", "vuln")}
        rules = normalize_monitoring_rules(reg.get("monitoring_rules_json") or "{}")
        rules = apply_global_threshold_rules(
            telemetry_conn, None, payload, rules, machine_id, _coerce_int(reg.get("client_id"))
        )
        overall, alerts, _summary = evaluate_telemetry_health(
            payload,
            normalize_thresholds(reg.get("thresholds_json")),
            json.loads(reg.get("monitored_services_json") or "[]"),
            json.loads(reg.get("monitored_processes_json") or "[]"),
            monitoring_rules=rules,
        )
    except Exception:
        logging.getLogger("synapse_telemetry").exception("recompute_overall_failed")
        return ("", "")
    if overall == previous:
        return (previous, overall)
    stamp = now or datetime.now(UTC).isoformat()
    try:
        telemetry_conn.execute(
            "UPDATE telemetry_latest SET overall_status=%s, alerts_json=%s WHERE machine_id=%s",
            (overall, json.dumps(alerts, separators=(",", ":")), machine_id),
        )
        recalculated = [
            build_health_alert("WARN" if a.get("level") not in ("CRIT", "WARN") else str(a.get("level")).upper(),
                               "sca_excluded:" + str(a.get("code") or ""),
                               "Resultado SCA excluído da saúde: " + str(a.get("item") or a.get("code") or ""),
                               category="SCA", item=str(a.get("item") or a.get("code") or "Item SCA"),
                               detail=str(a.get("detail") or a.get("message") or "")[:300],
                               suggestion="Configuração alterada pelo administrador: o SCA deixou de contar na saúde deste host.")
            for a in alerts if isinstance(a, dict) and str(a.get("level") or "").upper() in ("WARN", "CRIT")
        ]
        telemetry_conn.execute(
            "INSERT INTO telemetry_events(machine_id, client_id, previous_status, new_status, summary, changes_json, created_at, created_ts) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
            (machine_id, int(reg.get("client_id") or 0), previous, overall,
             ("Resultados SCA deixaram de contar na saúde deste host. "
              + (state_changes_summary(recalculated) or "Todos os indicadores dentro dos limites."))[:2000],
             json.dumps(recalculated, ensure_ascii=False, separators=(",", ":")), stamp, parse_iso_utc(stamp)),
        )
    except Exception:
        logging.getLogger("synapse_telemetry").exception("recompute_overall_write_failed")
    return (previous, overall)


def effective_machine_status(
    reg: dict[str, Any],
    latest: dict[str, Any] | None,
    *,
    now_dt: datetime | None = None,
) -> str:
    """Compute effective dashboard traffic-light status (OK, WARN, CRIT, OFFLINE, PENDING, REVOKED)."""
    status = str(reg.get("status", ""))
    if status == "revoked":
        return "REVOKED"
    if status == "pending_enrollment":
        return "PENDING"
    # An accepted encrypted ingest updates the registration heartbeat in the
    # primary database. A lagging/misconfigured telemetry store must not label
    # a communicating agent offline merely because its latest metrics row is
    # temporarily absent. Prefer the freshest parseable server-side timestamp.
    candidates = [
        parse_iso_utc(reg.get("last_seen_at")),
        parse_iso_utc((latest or {}).get("received_at")),
    ]
    valid_candidates = [stamp for stamp in candidates if stamp is not None]
    if not valid_candidates:
        return "OFFLINE"
    last_seen = max(valid_candidates)
    ref = now_dt or datetime.now(UTC)
    offline_after = max(60, int(reg.get("offline_after_seconds") or DEFAULT_OFFLINE_AFTER_SECONDS))
    if (ref - last_seen).total_seconds() > offline_after:
        return "OFFLINE"
    if not latest:
        return "OK"
    overall = str(latest.get("overall_status", "OK") or "OK").upper()
    return overall if overall in ("OK", "WARN", "CRIT") else "OK"


# ---------------------------------------------------------------------------
# Configurable dashboards (estilo Grade grid & Mapa-style background maps)
# ---------------------------------------------------------------------------

WIDGET_TYPES = {
    "custom_metric": "Personalizado — Qualquer item monitorado (Gauge/Linear/Barra/Stat/Pizza/Histograma/Heatmap/Semáforo)",
    "gauge_cpu": "Gauge — CPU (%)",
    "gauge_ram": "Gauge — Memória RAM (%)",
    "gauge_disk": "Gauge — Disco crítico (%)",
    "line_resources": "Linear — Histórico CPU/RAM/Disco",
    "line_tcp": "Linear — Conexões TCP por estado",
    "line_network": "Linear — Tráfego de Rede (RX/TX)",
    "bar_disks": "Barras — Uso por partição de disco",
    "bar_top_processes": "Barras — Top processos por RAM",
    "traffic_light_client": "Semáforo — Todas as máquinas do cliente",
    "traffic_light_machine": "Semáforo — Status da máquina",
    "availability_machine": "Disponibilidade — Máquina online (OK) / offline (CRIT)",
    "traffic_light_services": "Semáforo — Serviços críticos da máquina",
    "table_services_status": "Tabela — Status dos serviços da máquina",
    "traffic_light_snmp": "Semáforo — Dispositivos SNMP do cliente",
    "snmp_status_target": "SNMP — Status principal do dispositivo",
    "snmp_interfaces_table": "SNMP — Interfaces, status e tráfego RX/TX",
    "status_table_client": "Tabela — Hosts e status do cliente",
    "hosts_status_lights": "Semáforo — Status de todos os hosts do cliente (agentes e SNMP, escolhidos)",
    "hosts_status_table": "Tabela — Status de todos os hosts do cliente (agentes e SNMP, escolhidos)",
    "status_distribution_client": "Pizza — Distribuição dos status do cliente",
    "state_history_machine": "Histórico de estados — Máquina",
    "xy_cpu_ram_machine": "XY — Correlação CPU × RAM da máquina",
    "security_logs_machine": "Logs — Eventos de segurança da máquina",
    "hardware_card": "Inventário — Resumo de hardware",
}


def validate_background_image(raw_bytes: bytes) -> tuple[str, str]:
    """Validate PNG/JPEG/WebP image bytes safely (no SVG/scripts) and return (mime, base64)."""
    if not raw_bytes or len(raw_bytes) > MAX_DASHBOARD_BG_BYTES:
        raise ValueError("A imagem de fundo deve ter entre 1 byte e 4 MB.")
    mime = ""
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        mime = "image/png"
    elif raw_bytes.startswith(b"\xff\xd8\xff"):
        mime = "image/jpeg"
    elif raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        mime = "image/webp"
    if mime not in ALLOWED_BG_MIMES:
        raise ValueError("Formato inválido. Envie apenas imagem PNG, JPEG ou WebP.")
    return mime, base64.b64encode(raw_bytes).decode("ascii")


def _normalize_widget_host_filter(value: Any) -> list[str]:
    """Seleção de hosts (agente ou SNMP) de um painel pronto de status.

    Chaves aceitas: "machine:<id>" (agente) e "snmp:<nome casefold>" (alvo SNMP
    coletado por qualquer agente do cliente). Lista vazia = todos os hosts.
    """
    if isinstance(value, str):
        try:
            value = json.loads(value or "[]")
        except json.JSONDecodeError:
            value = []
    if not isinstance(value, (list, tuple)):
        return []
    result: list[str] = []
    for entry in list(value)[:400]:
        key = str(entry or "").strip().lower()[:160]
        if not key.startswith(("machine:", "snmp:")):
            continue
        if key.startswith("machine:"):
            try:
                key = f"machine:{int(key.split(':', 1)[1])}"
            except (TypeError, ValueError):
                continue
        if key not in result:
            result.append(key)
    return result


def normalize_dashboard_layout(raw_layout: list[dict[str, Any]] | str | None) -> list[dict[str, Any]]:
    items = raw_layout
    if isinstance(items, str):
        try:
            items = json.loads(items or "[]")
        except json.JSONDecodeError:
            items = []
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(items[:60]):
        if not isinstance(item, dict):
            continue
        wid = str(item.get("id") or f"w_{idx + 1}").strip()[:48]
        if wid in seen_ids:
            wid = f"{wid}_{idx}"
        seen_ids.add(wid)
        wtype = str(item.get("type") or "traffic_light_client").strip()
        if wtype not in WIDGET_TYPES:
            wtype = "traffic_light_client"
        w = max(2, min(12, int(item.get("w") or 4)))
        h = max(1, min(8, int(item.get("h") or 2)))
        x = max(0, min(12 - w, int(item.get("x") or 0)))
        y = max(0, min(100, int(item.get("y") or 0)))
        mid = item.get("machine_id")
        try:
            mid_int = int(mid) if mid not in (None, "", 0) else None
        except (TypeError, ValueError):
            mid_int = None
        cleaned.append(
            {
                "id": wid,
                "type": wtype,
                "title": str(item.get("title") or WIDGET_TYPES[wtype]).strip()[:100],
                "machine_id": mid_int,
                "window_hours": max(1, min(24 * 365, int(item.get("window_hours") or 24))),
                "x": x,
                "y": y,
                "w": w,
                "h": h,
                "chart_style": str(item.get("chart_style") or "gauge").strip() if str(item.get("chart_style") or "gauge").strip() in CUSTOM_CHART_STYLES else "gauge",
                "source_kind": str(item.get("source_kind") or "system_metric").strip()[:40],
                "source_key": str(item.get("source_key") or "").strip()[:200],
                "snmp_target_name": str(item.get("snmp_target_name") or "").strip()[:120],
                "unit": str(item.get("unit") or "").strip()[:24],
                "warn_threshold": float(item["warn_threshold"]) if item.get("warn_threshold") not in (None, "") else None,
                "crit_threshold": float(item["crit_threshold"]) if item.get("crit_threshold") not in (None, "") else None,
                "host_filter": _normalize_widget_host_filter(item.get("host_filter")),
            }
        )
    return cleaned


def _safe_float(val: Any) -> float | None:
    if isinstance(val, bool):
        return 1.0 if val else 0.0
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        raw = val.strip().replace(",", ".")
        num_chars: list[str] = []
        for ch in raw:
            if ch.isdigit() or ch in ".-":
                num_chars.append(ch)
            elif num_chars:
                break
        if num_chars and "".join(num_chars) not in ("-", ".", "-."):
            try:
                return float("".join(num_chars))
            except ValueError:
                return None
    return None


def _fmt_bytes_short(num: Any) -> str:
    try:
        val = float(num or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def discover_client_monitoring_items(
    client_machines: list[dict[str, Any]],
    client_snmp: list[dict[str, Any]],
    *,
    main_conn: Any | None = None,
    fernet: Fernet | None = None,
) -> list[dict[str, Any]]:
    """Build a live catalog of all items actually discovered by agents (machines + standard/custom SNMP)."""
    items: list[dict[str, Any]] = []
    seen_uids: set[str] = set()

    def _add(entry: dict[str, Any]) -> None:
        uid = str(entry["uid"])
        if uid in seen_uids:
            return
        seen_uids.add(uid)
        items.append(entry)

    # 1. Machine agent telemetry (system metrics, disks, Linux/Windows services, processes, NICs, local plugins)
    for m in client_machines:
        mid = int(m["machine_id"])
        mnum = int(m.get("client_machine_number") or 0)
        mname = str(m.get("machine_name") or f"Máquina {mid}")
        target_lbl = f"ID{mnum:04d} · {mname} (Agente)"
        latest = m.get("latest")
        if not latest:
            continue

        # 1a. System metrics actually present in latest snapshot
        for key, meta in SYSTEM_METRIC_CATALOG.items():
            raw = latest.get(key)
            if raw is None:
                continue
            scale = float(meta.get("scale", 1.0))
            val = round(float(raw or 0) * scale, 2)
            unit = str(meta.get("unit", ""))
            disp = f"{val:.1f}%" if unit == "%" else (f"{val:.1f} {unit}".strip() if not float(val).is_integer() else f"{int(val)} {unit}".strip())
            suggested_style = "gauge" if unit == "%" else ("line" if key.startswith(("net_", "tcp_")) else "kpi")
            _add({
                "uid": f"m:{mid}:sys:{key}",
                "category": "system_metric",
                "category_label": "Máquina · Sistema",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "system_metric",
                "source_key": key,
                "item_name": meta["label"],
                "unit": unit,
                "current_display": disp,
                "current_value": val,
                "suggested_title": f"{mname} · {meta['label']}",
                "suggested_style": suggested_style,
                "discovered": True,
                "detail": f"Coletado em {latest.get('collected_at', '')}",
            })

        try:
            payload = json.loads(latest.get("payload_json") or "{}")
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}

        # 1b. Discovered disks / partitions
        machine_rules = normalize_monitoring_rules(m.get("monitoring_rules_json"))
        disabled_mounts = {str(r.get("mountpoint") or "").casefold() for r in machine_rules["disk_rules"] if not r.get("enabled", True)}
        for d in (payload.get("disks") or []):
            if not isinstance(d, dict):
                continue
            mp = str(d.get("mountpoint") or d.get("device") or "").strip()
            if not mp:
                continue
            if mp.casefold() in disabled_mounts:
                continue
            pct = round(float(d.get("percent") or 0), 1)
            fstype = str(d.get("fstype") or "").strip()
            used_s = _fmt_bytes_short(d.get("used_bytes", 0))
            tot_s = _fmt_bytes_short(d.get("total_bytes", 0))
            _add({
                "uid": f"m:{mid}:disk:{mp}",
                "category": "disk",
                "category_label": "Máquina · Disco",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "disk",
                "source_key": mp,
                "item_name": f"Disco {mp}" + (f" ({fstype})" if fstype else ""),
                "unit": "%",
                "current_display": f"{pct:.1f}% ({used_s}/{tot_s})",
                "current_value": pct,
                "suggested_title": f"{mname} · Disco {mp}",
                "suggested_style": "gauge",
                "discovered": True,
                "detail": f"{d.get('device') or mp} {fstype}".strip(),
            })

        # 1c. Discovered Linux/Windows services (known & critical first)
        svcs = [s for s in (payload.get("services") or []) if isinstance(s, dict) and s.get("name")]
        svcs.sort(key=lambda s: (0 if s.get("known") else 1, 0 if str(s.get("status", "")).lower() not in ("running", "active", "ok") else 1, str(s.get("name", "")).casefold()))
        for s in svcs:
            sname = str(s.get("name")).strip()
            st_txt = str(s.get("status") or "unknown").lower()
            cat = str(s.get("category") or "").strip()
            dname = str(s.get("display_name") or "").strip()
            label_extra = f" [{cat}]" if cat else ""
            if dname and dname.casefold() != sname.casefold():
                label_extra += f" · {dname[:40]}"
            _add({
                "uid": f"m:{mid}:svc:{sname.casefold()}",
                "category": "service",
                "category_label": "Máquina · Serviço",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "service",
                "source_key": sname,
                "item_name": f"{sname}{label_extra}",
                "unit": "",
                "current_display": st_txt.upper(),
                "current_value": 100.0 if st_txt in ("running", "active", "ok") else 0.0,
                "suggested_title": f"{mname} · Serviço {sname}",
                "suggested_style": "traffic_light",
                "discovered": True,
                "detail": f"Categoria: {cat or 'SO'} · Conhecido: {'Sim' if s.get('known') else 'Não'}",
            })

        # 1d. Discovered processes (top CPU & top Memory)
        procs_obj = payload.get("processes") if isinstance(payload.get("processes"), dict) else {}
        seen_proc: dict[str, dict[str, Any]] = {}
        for p in list(procs_obj.get("top_cpu") or []) + list(procs_obj.get("top_memory") or []):
            if not isinstance(p, dict) or not p.get("name"):
                continue
            pname = str(p.get("name")).strip()
            pk = pname.casefold()
            cpu_p = float(p.get("cpu_percent") or 0)
            mem_p = float(p.get("mem_percent") or p.get("memory_percent") or 0)
            cur = seen_proc.get(pk)
            if not cur or (cpu_p + mem_p) > (cur["cpu"] + cur["mem"]):
                seen_proc[pk] = {"name": pname, "cpu": cpu_p, "mem": mem_p, "pid": p.get("pid")}
        for pinfo in sorted(seen_proc.values(), key=lambda x: -(x["cpu"] + x["mem"]))[:20]:
            pname = pinfo["name"]
            _add({
                "uid": f"m:{mid}:proc:{pname.casefold()}:cpu",
                "category": "process",
                "category_label": "Máquina · Processo",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "process",
                "source_key": f"{pname}|cpu",
                "item_name": f"Processo {pname} — CPU (%)",
                "unit": "%",
                "current_display": f"CPU {pinfo['cpu']:.1f}% · RAM {pinfo['mem']:.1f}%",
                "current_value": round(pinfo["cpu"], 2),
                "suggested_title": f"{mname} · Processo {pname} (CPU)",
                "suggested_style": "bar",
                "discovered": True,
                "detail": f"PID {pinfo.get('pid') or '-'}",
            })
            _add({
                "uid": f"m:{mid}:proc:{pname.casefold()}:mem",
                "category": "process",
                "category_label": "Máquina · Processo",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "process",
                "source_key": f"{pname}|mem",
                "item_name": f"Processo {pname} — Memória (%)",
                "unit": "%",
                "current_display": f"RAM {pinfo['mem']:.1f}% · CPU {pinfo['cpu']:.1f}%",
                "current_value": round(pinfo["mem"], 2),
                "suggested_title": f"{mname} · Processo {pname} (RAM)",
                "suggested_style": "bar",
                "discovered": True,
                "detail": f"PID {pinfo.get('pid') or '-'}",
            })

        # 1e. Discovered machine network interfaces
        net_obj = payload.get("network") if isinstance(payload.get("network"), dict) else {}
        for nif in (net_obj.get("interfaces") or []):
            if not isinstance(nif, dict) or not nif.get("name"):
                continue
            ifname = str(nif.get("name")).strip()
            rx_mb = round(float(nif.get("bytes_recv") or 0) / (1024 * 1024), 2)
            tx_mb = round(float(nif.get("bytes_sent") or 0) / (1024 * 1024), 2)
            errs = int(nif.get("errin") or 0) + int(nif.get("errout") or 0)
            _add({
                "uid": f"m:{mid}:netif:{ifname}:rx",
                "category": "net_interface",
                "category_label": "Máquina · Interface de Rede",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "net_interface",
                "source_key": f"{ifname}|bytes_recv",
                "item_name": f"Interface {ifname} — RX acumulado (MiB)",
                "unit": "MiB",
                "current_display": f"{rx_mb:.1f} MiB (TX {tx_mb:.1f} MiB · Erros {errs})",
                "current_value": rx_mb,
                "suggested_title": f"{mname} · {ifname} RX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Interface {ifname}",
            })
            _add({
                "uid": f"m:{mid}:netif:{ifname}:tx",
                "category": "net_interface",
                "category_label": "Máquina · Interface de Rede",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "net_interface",
                "source_key": f"{ifname}|bytes_sent",
                "item_name": f"Interface {ifname} — TX acumulado (MiB)",
                "unit": "MiB",
                "current_display": f"{tx_mb:.1f} MiB (RX {rx_mb:.1f} MiB · Erros {errs})",
                "current_value": tx_mb,
                "suggested_title": f"{mname} · {ifname} TX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Interface {ifname}",
            })
            _add({
                "uid": f"m:{mid}:netif:{ifname}:rx_tx",
                "category": "net_interface",
                "category_label": "Máquina · Interface de Rede",
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "net_interface_traffic",
                "source_key": ifname,
                "item_name": f"Interface {ifname} — RX + TX (taxa)",
                "unit": "B/s",
                "current_display": f"RX acumulado {rx_mb:.1f} MB · TX acumulado {tx_mb:.1f} MB",
                "current_value": None,
                "suggested_title": f"{mname} · {ifname} RX/TX",
                "suggested_style": "line",
                "discovered": True,
                "detail": "Uma série linear com RX e TX separados",
            })

        # 1f. Local plugins reported by the agent
        for pl in (payload.get("local_plugins") or []):
            if not isinstance(pl, dict) or not pl.get("name"):
                continue
            pl_name = str(pl.get("name")).strip()
            pl_st = str(pl.get("status") or "OK").upper()
            pl_src = str(pl.get("source") or "local").strip()
            cat_lbl = (
                "Máquina · Plugin Synapse (Nativo)"
                if pl_src.startswith("builtin_")
                else ("Máquina · Plugin Remoto" if pl_src.startswith("remote") else "Máquina · Plugin Local")
            )
            _add({
                "uid": f"m:{mid}:plugin:{pl_name}",
                "category": "local_plugin",
                "category_label": cat_lbl,
                "target_label": target_lbl,
                "machine_id": mid,
                "snmp_target_name": "",
                "source_kind": "local_plugin",
                "source_key": pl_name,
                "item_name": f"Plugin {pl_name}",
                "unit": "",
                "current_display": f"{pl_st} · {str(pl.get('summary') or '')[:48]}".strip(" ·"),
                "current_value": 100.0 if pl_st == "OK" else (50.0 if pl_st == "WARN" else 0.0),
                "suggested_title": f"{mname} · {pl_name}",
                "suggested_style": "traffic_light",
                "discovered": True,
                "detail": str(pl.get("summary") or ""),
            })
            for pm in (pl.get("metrics") or []):
                if not isinstance(pm, dict) or not pm.get("name"):
                    continue
                pm_name = str(pm.get("name")).strip()
                pm_val = _safe_float(pm.get("value"))
                if pm_val is None:
                    continue
                pm_unit = str(pm.get("unit") or "").strip()[:16]
                disp_pm = f"{pm_val:.2f} {pm_unit}".strip() if not float(pm_val).is_integer() else f"{int(pm_val)} {pm_unit}".strip()
                _add({
                    "uid": f"m:{mid}:plugin_metric:{pl_name}::{pm_name}",
                    "category": "local_plugin_metric",
                    "category_label": f"{cat_lbl} · Métrica",
                    "target_label": target_lbl,
                    "machine_id": mid,
                    "snmp_target_name": "",
                    "source_kind": "local_plugin_metric",
                    "source_key": f"{pl_name}::{pm_name}",
                    "item_name": f"{pl_name} → {pm_name}" + (f" ({pm_unit})" if pm_unit else ""),
                    "unit": pm_unit,
                    "current_display": disp_pm,
                    "current_value": pm_val,
                    "warn_threshold": _safe_float(pm.get("warn")),
                    "crit_threshold": _safe_float(pm.get("crit")),
                    "suggested_title": f"{mname} · {pm_name}",
                    "suggested_style": "gauge" if pm_unit == "%" else "kpi",
                    "discovered": True,
                    "detail": f"Métrica de plugin '{pl_name}'",
                })

    # 2. Standard & Custom SNMP scan results actually collected by agents (snmp_latest)
    collected_snmp_keys: dict[str, set[str]] = {}
    for s in client_snmp:
        tname = str(s.get("target_name") or "").strip()
        if not tname:
            continue
        thost = str(s.get("target_host") or "").strip()
        target_lbl = f"SNMP · {tname} ({thost})" if thost else f"SNMP · {tname}"
        st_code = str(s.get("status") or "OK").upper()
        collected_snmp_keys.setdefault(tname.casefold(), set())

        # 2a. Standard SNMP metrics discovered
        std_metrics: list[tuple[str, str, str, Any, str]] = [
            ("status", "Status SNMP (OK/WARN/CRIT)", "", st_code, "traffic_light"),
            ("interfaces_up", "Interfaces SNMP UP", "if", s.get("interfaces_up"), "kpi"),
            ("interfaces_down", "Interfaces SNMP DOWN", "if", s.get("interfaces_down"), "kpi"),
            ("sys_uptime_seconds", "Uptime SNMP (horas)", "h", round(float(s.get("sys_uptime_seconds") or 0) / 3600.0, 2), "kpi"),
        ]
        if s.get("cpu_percent") is not None:
            std_metrics.insert(1, ("cpu_percent", "CPU SNMP (%)", "%", round(float(s["cpu_percent"]), 1), "gauge"))
        if s.get("ram_percent") is not None:
            std_metrics.insert(2, ("ram_percent", "RAM SNMP (%)", "%", round(float(s["ram_percent"]), 1), "gauge"))
        for mkey, mlabel, munit, mval, mstyle in std_metrics:
            if mkey == "status":
                disp = st_code
                num_v = 100.0 if st_code == "OK" else (50.0 if st_code == "WARN" else 0.0)
            else:
                num_v = float(mval or 0)
                disp = f"{num_v:.1f}%" if munit == "%" else (f"{int(num_v)} {munit}".strip() if float(num_v).is_integer() else f"{num_v:.1f} {munit}".strip())
            _add({
                "uid": f"snmp:{tname.casefold()}:std:{mkey}",
                "category": "snmp_metric",
                "category_label": "SNMP Padrão · Sistema",
                "target_label": target_lbl,
                "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                "snmp_target_name": tname,
                "source_kind": "snmp_metric",
                "source_key": mkey,
                "item_name": mlabel,
                "unit": munit,
                "current_display": disp,
                "current_value": num_v,
                "suggested_title": f"{tname} · {mlabel}",
                "suggested_style": mstyle,
                "discovered": True,
                "detail": str(s.get("sys_name") or thost),
            })

        # 2b. Standard SNMP discovered interfaces (IF-MIB)
        try:
            ifaces = json.loads(s.get("interfaces_json") or "[]")
        except Exception:
            ifaces = []
        for idx_i, iface in enumerate(ifaces if isinstance(ifaces, list) else []):
            if not isinstance(iface, dict):
                continue
            if_name = str(iface.get("name") or f"if{iface.get('index', idx_i + 1)}").strip()
            oper = str(iface.get("oper_status") or "unknown").lower()
            speed = int(iface.get("speed_mbps") or 0)
            in_mb = round(float(iface.get("in_octets") or 0) / (1024 * 1024), 2)
            out_mb = round(float(iface.get("out_octets") or 0) / (1024 * 1024), 2)
            _add({
                "uid": f"snmp:{tname.casefold()}:if:{if_name}:status",
                "category": "snmp_interface",
                "category_label": "SNMP Padrão · Interface",
                "target_label": target_lbl,
                "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                "snmp_target_name": tname,
                "source_kind": "snmp_interface",
                "source_key": f"{if_name}|status",
                "item_name": f"Interface {if_name} — Status",
                "unit": "",
                "current_display": f"{oper.upper()}" + (f" ({speed} Mbps)" if speed else ""),
                "current_value": 100.0 if oper == "up" else 0.0,
                "suggested_title": f"{tname} · {if_name} (Status)",
                "suggested_style": "traffic_light",
                "discovered": True,
                "detail": f"Índice {iface.get('index', idx_i + 1)} · RX {in_mb:.1f} MiB acumulados / TX {out_mb:.1f} MiB acumulados",
            })
            _add({
                "uid": f"snmp:{tname.casefold()}:if:{if_name}:in_mb",
                "category": "snmp_interface",
                "category_label": "SNMP Padrão · Interface",
                "target_label": target_lbl,
                "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                "snmp_target_name": tname,
                "source_kind": "snmp_interface",
                "source_key": f"{if_name}|in_mb",
                "item_name": f"Interface {if_name} — RX acumulado (MiB)",
                "unit": "MiB",
                "current_display": f"{in_mb:.1f} MiB acumulados ({oper.upper()})",
                "current_value": in_mb,
                "suggested_title": f"{tname} · {if_name} RX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Speed {speed} Mbps",
            })
            _add({
                "uid": f"snmp:{tname.casefold()}:if:{if_name}:out_mb",
                "category": "snmp_interface",
                "category_label": "SNMP Padrão · Interface",
                "target_label": target_lbl,
                "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                "snmp_target_name": tname,
                "source_kind": "snmp_interface",
                "source_key": f"{if_name}|out_mb",
                "item_name": f"Interface {if_name} — TX acumulado (MiB)",
                "unit": "MiB",
                "current_display": f"{out_mb:.1f} MiB acumulados ({oper.upper()})",
                "current_value": out_mb,
                "suggested_title": f"{tname} · {if_name} TX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Speed {speed} Mbps",
            })
            _add({
                "uid": f"snmp:{tname.casefold()}:if:{if_name}:ifIndex={int(iface.get('index') or idx_i + 1)}:rx_tx",
                "category": "snmp_interface",
                "category_label": "SNMP Padrão · Interface",
                "target_label": target_lbl,
                "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                "snmp_target_name": tname,
                "source_kind": "snmp_interface_traffic",
                "source_key": f"{if_name}|ifIndex={int(iface.get('index') or idx_i + 1)}",
                "item_name": f"Interface {if_name} — RX + TX (taxa)",
                "unit": "B/s",
                "current_display": f"RX acumulado {in_mb:.1f} MiB · TX acumulado {out_mb:.1f} MiB",
                "current_value": None,
                "suggested_title": f"{tname} · {if_name} RX/TX",
                "suggested_style": "line",
                "discovered": True,
                "detail": "Uma série linear com RX e TX separados",
            })

        # 2c. Custom SNMP scan results (extra OIDs & MIB profiles GET/WALK)
        try:
            extra_vals = json.loads(s.get("extra_oids_json") or "{}")
        except Exception:
            extra_vals = {}
        if isinstance(extra_vals, dict):
            for okey, oval in extra_vals.items():
                okey_s = str(okey).strip()
                if not okey_s:
                    continue
                collected_snmp_keys[tname.casefold()].add(okey_s.casefold())
                if isinstance(oval, dict) and isinstance(oval.get("values"), dict):
                    u_walk = str(oval.get("unit") or "").strip()
                    prof = str(oval.get("profile") or "").strip()
                    walk_vals = oval["values"]
                    _add({
                        "uid": f"snmp:{tname.casefold()}:oid:{okey_s}",
                        "category": "snmp_oid",
                        "category_label": "SNMP Personalizado / MIB",
                        "target_label": target_lbl,
                        "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                        "snmp_target_name": tname,
                        "source_kind": "snmp_oid",
                        "source_key": okey_s,
                        "item_name": f"{okey_s} (tabela WALK completa)" + (f" [{prof}]" if prof else ""),
                        "unit": u_walk,
                        "current_display": f"{len(walk_vals)} itens coletados",
                        "current_value": float(len(walk_vals)),
                        "suggested_title": f"{tname} · {okey_s}",
                        "suggested_style": "bar",
                        "discovered": True,
                        "detail": f"OID {oval.get('oid', '')} · {prof}".strip(" ·"),
                    })
                    # Individual WALK rows so user can plot any single sensor/toner/storage/slot!
                    for wk, wv in list(walk_vals.items())[:24]:
                        wk_s = str(wk).strip()
                        num_w = _safe_float(wv)
                        disp_w = f"{wv} {u_walk}".strip()
                        _add({
                            "uid": f"snmp:{tname.casefold()}:oid:{okey_s}::{wk_s}",
                            "category": "snmp_oid",
                            "category_label": "SNMP Personalizado / MIB",
                            "target_label": target_lbl,
                            "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                            "snmp_target_name": tname,
                            "source_kind": "snmp_oid",
                            "source_key": f"{okey_s}::{wk_s}",
                            "item_name": f"{okey_s} [{wk_s}]" + (f" [{prof}]" if prof else ""),
                            "unit": u_walk,
                            "current_display": disp_w,
                            "current_value": num_w,
                            "suggested_title": f"{tname} · {okey_s} [{wk_s}]",
                            "suggested_style": "gauge" if u_walk == "%" else ("kpi" if num_w is not None else "traffic_light"),
                            "discovered": True,
                            "detail": f"OID {oval.get('oid', '')}.{wk_s} · {prof}".strip(" ·"),
                        })
                else:
                    raw_v = oval.get("value") if isinstance(oval, dict) else oval
                    u_get = str(oval.get("unit") or "").strip() if isinstance(oval, dict) else ""
                    prof = str(oval.get("profile") or "").strip() if isinstance(oval, dict) else ""
                    oid_str = str(oval.get("oid") or "").strip() if isinstance(oval, dict) else ""
                    num_v = _safe_float(raw_v)
                    disp_v = f"{raw_v} {u_get}".strip()
                    _add({
                        "uid": f"snmp:{tname.casefold()}:oid:{okey_s}",
                        "category": "snmp_oid",
                        "category_label": "SNMP Personalizado / MIB",
                        "target_label": target_lbl,
                        "machine_id": int(s["collector_machine_id"]) if s.get("collector_machine_id") else None,
                        "snmp_target_name": tname,
                        "source_kind": "snmp_oid",
                        "source_key": okey_s,
                        "item_name": f"{okey_s}" + (f" [{prof}]" if prof else ""),
                        "unit": u_get,
                        "current_display": disp_v,
                        "current_value": num_v,
                        "suggested_title": f"{tname} · {okey_s}",
                        "suggested_style": "gauge" if u_get == "%" else ("kpi" if num_v is not None else "traffic_light"),
                        "discovered": True,
                        "detail": f"OID {oid_str} · {prof}".strip(" ·"),
                    })

    # 3. Also include configured SNMP targets & custom MIB/OIDs not yet collected (clearly marked)
    if main_conn is not None and fernet is not None:
        for m in client_machines:
            if not m.get("snmp_enabled"):
                continue
            try:
                eff_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, int(m["machine_id"]))
            except Exception:
                eff_targets = []
            for t in eff_targets:
                tname = str(t.get("name") or "").strip()
                thost = str(t.get("host") or "").strip()
                if not tname:
                    continue
                target_lbl = f"SNMP · {tname} ({thost})" if thost else f"SNMP · {tname}"
                seen_keys = collected_snmp_keys.get(tname.casefold(), set())
                for mib_spec in (t.get("mib_oids") or []):
                    lbl = str(mib_spec.get("label") or mib_spec.get("oid") or "").strip()
                    if not lbl or lbl.casefold() in seen_keys:
                        continue
                    prof = str(mib_spec.get("profile") or "").strip()
                    u = str(mib_spec.get("unit") or "").strip()
                    _add({
                        "uid": f"snmp:{tname.casefold()}:oid:{lbl}",
                        "category": "snmp_oid",
                        "category_label": "SNMP Personalizado / MIB",
                        "target_label": target_lbl,
                        "machine_id": int(m["machine_id"]),
                        "snmp_target_name": tname,
                        "source_kind": "snmp_oid",
                        "source_key": lbl,
                        "item_name": f"{lbl}" + (f" [{prof}]" if prof else ""),
                        "unit": u,
                        "current_display": "aguardando coleta",
                        "current_value": None,
                        "suggested_title": f"{tname} · {lbl}",
                        "suggested_style": "bar" if str(mib_spec.get("mode", "")).lower() == "walk" else ("gauge" if u == "%" else "kpi"),
                        "discovered": False,
                        "detail": f"OID {mib_spec.get('oid', '')} · configurado no coletor",
                    })
                for okey, oid_val in (t.get("extra_oids") or {}).items():
                    lbl = str(okey).strip()
                    if not lbl or lbl.casefold() in seen_keys:
                        continue
                    _add({
                        "uid": f"snmp:{tname.casefold()}:oid:{lbl}",
                        "category": "snmp_oid",
                        "category_label": "SNMP Personalizado / MIB",
                        "target_label": target_lbl,
                        "machine_id": int(m["machine_id"]),
                        "snmp_target_name": tname,
                        "source_kind": "snmp_oid",
                        "source_key": lbl,
                        "item_name": lbl,
                        "unit": "",
                        "current_display": "aguardando coleta",
                        "current_value": None,
                        "suggested_title": f"{tname} · {lbl}",
                        "suggested_style": "kpi",
                        "discovered": False,
                        "detail": f"OID {oid_val} · configurado no coletor",
                    })

    snmp_policy_by_target = {
        (int(target.get("collector_machine_id") or 0), str(target.get("target_name") or "").casefold()):
            normalize_snmp_monitoring_policy(target.get("monitoring_policy"))
        for target in client_snmp
        if target.get("collector_machine_id") and str(target.get("target_name") or "").strip()
    }
    filtered_items: list[dict[str, Any]] = []
    for entry in items:
        if not str(entry.get("category") or "").startswith("snmp_"):
            filtered_items.append(entry)
            continue
        policy = snmp_policy_by_target.get(
            (int(entry.get("machine_id") or 0), str(entry.get("snmp_target_name") or "").casefold())
        )
        item_key = f"{entry.get('source_kind') or ''}:{entry.get('source_key') or ''}"
        if policy and not policy["items"].get(item_key, {}).get("enabled", True):
            continue
        filtered_items.append(entry)
    return filtered_items


def normalize_map_markers(raw_markers: list[dict[str, Any]] | str | None) -> list[dict[str, Any]]:
    items = raw_markers
    if isinstance(items, str):
        try:
            items = json.loads(items or "[]")
        except json.JSONDecodeError:
            items = []
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, item in enumerate(items[:150]):
        if not isinstance(item, dict):
            continue
        mid_key = str(item.get("id") or f"m_{idx + 1}").strip()[:48]
        if mid_key in seen:
            mid_key = f"{mid_key}_{idx}"
        seen.add(mid_key)
        kind = str(item.get("kind") or "machine").strip().lower()
        if kind not in ("machine", "service", "snmp", "item"):
            kind = "machine"
        try:
            x_pct = max(2.0, min(98.0, float(item.get("x_pct", 50.0))))
            y_pct = max(2.0, min(98.0, float(item.get("y_pct", 50.0))))
        except (TypeError, ValueError):
            x_pct, y_pct = 50.0, 50.0
        target_mid = item.get("machine_id")
        try:
            target_mid_int = int(target_mid) if target_mid not in (None, "", 0) else None
        except (TypeError, ValueError):
            target_mid_int = None
        cleaned.append(
            {
                "id": mid_key,
                "kind": kind,
                "label": str(item.get("label") or "Item").strip()[:80],
                "machine_id": target_mid_int,
                "service_name": str(item.get("service_name") or "").strip()[:120],
                "snmp_target_name": str(item.get("snmp_target_name") or "").strip()[:120],
                "source_kind": str(item.get("source_kind") or "").strip()[:40],
                "source_key": str(item.get("source_key") or "").strip()[:200],
                "unit": str(item.get("unit") or "").strip()[:24],
                "x_pct": round(x_pct, 2),
                "y_pct": round(y_pct, 2),
            }
        )
    return cleaned


def build_default_grid_layout(first_machine_id: int | None = None) -> list[dict[str, Any]]:
    widgets = [
        {"id": "w_tl_client", "type": "traffic_light_client", "title": "Semáforo do Cliente", "machine_id": None, "window_hours": 24, "x": 0, "y": 0, "w": 6, "h": 2},
        {"id": "w_tl_snmp", "type": "traffic_light_snmp", "title": "Dispositivos SNMP", "machine_id": None, "window_hours": 24, "x": 6, "y": 0, "w": 6, "h": 2},
    ]
    if first_machine_id is not None:
        widgets.extend(
            [
                {"id": "w_g_cpu", "type": "gauge_cpu", "title": "CPU (%)", "machine_id": first_machine_id, "window_hours": 24, "x": 0, "y": 2, "w": 4, "h": 2},
                {"id": "w_g_ram", "type": "gauge_ram", "title": "Memória RAM (%)", "machine_id": first_machine_id, "window_hours": 24, "x": 4, "y": 2, "w": 4, "h": 2},
                {"id": "w_g_dsk", "type": "gauge_disk", "title": "Disco Crítico (%)", "machine_id": first_machine_id, "window_hours": 24, "x": 8, "y": 2, "w": 4, "h": 2},
                {"id": "w_l_res", "type": "line_resources", "title": "Histórico CPU/RAM/Disco", "machine_id": first_machine_id, "window_hours": 24, "x": 0, "y": 4, "w": 6, "h": 3},
                {"id": "w_l_tcp", "type": "line_tcp", "title": "Conexões TCP", "machine_id": first_machine_id, "window_hours": 24, "x": 6, "y": 4, "w": 6, "h": 3},
            ]
        )
    return widgets


def list_client_dashboards(conn: Any, client_id: int) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT * FROM monitoring_dashboards WHERE client_id=%s ORDER BY page_order ASC, id ASC",
        (int(client_id),),
    ).fetchall()
    return [dict(r) for r in rows]


def create_client_dashboard(
    conn: Any,
    client_id: int,
    name: str,
    *,
    dashboard_type: str = "grid",
    rotation_enabled: bool = True,
    rotation_seconds: int = 30,
    layout: list[dict[str, Any]] | None = None,
    markers: list[dict[str, Any]] | None = None,
    background_image_mime: str = "",
    background_image_b64: str = "",
    created_by: str = "",
) -> int:
    ensure_monitoring_schema(conn)
    clean_name = str(name or "").strip()[:100]
    if not clean_name:
        raise ValueError("Informe um nome para a página de dashboard.")
    dtype = "map" if dashboard_type == "map" else "grid"
    rot_sec = max(5, min(3600, int(rotation_seconds or 30)))
    next_order = conn.execute(
        "SELECT COALESCE(MAX(page_order), -1) + 1 FROM monitoring_dashboards WHERE client_id=%s",
        (int(client_id),),
    ).fetchone()[0]
    stamp = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO monitoring_dashboards (
            client_id, name, page_order, dashboard_type, layout_json,
            rotation_enabled, rotation_seconds, background_image_b64, background_image_mime,
            markers_json, created_by, created_at, updated_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
        """,
        (
            int(client_id),
            clean_name,
            int(next_order),
            dtype,
            json.dumps(normalize_dashboard_layout(layout or []), separators=(",", ":")),
            int(bool(rotation_enabled)),
            rot_sec,
            background_image_b64,
            background_image_mime,
            json.dumps(normalize_map_markers(markers or []), separators=(",", ":")),
            str(created_by)[:100],
            stamp,
            stamp,
        ),
    )
    return int(cur.fetchone()["id"])


def update_client_dashboard(
    conn: Any,
    dashboard_id: int,
    *,
    name: str | None = None,
    page_order: int | None = None,
    rotation_enabled: bool | None = None,
    rotation_seconds: int | None = None,
    layout: list[dict[str, Any]] | None = None,
    markers: list[dict[str, Any]] | None = None,
    background_image_mime: str | None = None,
    background_image_b64: str | None = None,
    fullscreen_aspect_ratio: str | None = None,
) -> None:
    ensure_monitoring_schema(conn)
    row = conn.execute("SELECT * FROM monitoring_dashboards WHERE id=%s", (int(dashboard_id),)).fetchone()
    if not row:
        raise ValueError("Dashboard não encontrado.")
    new_name = str(name).strip()[:100] if name is not None else row["name"]
    if not new_name:
        raise ValueError("O nome do dashboard não pode ficar vazio.")
    new_order = int(page_order) if page_order is not None else int(row["page_order"])
    new_rot_en = int(bool(rotation_enabled)) if rotation_enabled is not None else int(row["rotation_enabled"])
    new_rot_sec = max(5, min(3600, int(rotation_seconds))) if rotation_seconds is not None else int(row["rotation_seconds"])
    new_layout = json.dumps(normalize_dashboard_layout(layout), separators=(",", ":")) if layout is not None else row["layout_json"]
    new_markers = json.dumps(normalize_map_markers(markers), separators=(",", ":")) if markers is not None else row["markers_json"]
    new_mime = background_image_mime if background_image_mime is not None else row["background_image_mime"]
    new_b64 = background_image_b64 if background_image_b64 is not None else row["background_image_b64"]
    valid_aspect_ratios = {"16:9", "16:10", "21:9", "Full"}
    stored_aspect_ratio = str(row["fullscreen_aspect_ratio"] or "16:9")
    if fullscreen_aspect_ratio is not None:
        new_aspect_ratio = str(fullscreen_aspect_ratio).strip()
        if new_aspect_ratio not in valid_aspect_ratios:
            raise ValueError("Formato de tela cheia inválido.")
    else:
        new_aspect_ratio = stored_aspect_ratio if stored_aspect_ratio in valid_aspect_ratios else "16:9"
    conn.execute(
        """
        UPDATE monitoring_dashboards
        SET name=%s, page_order=%s, rotation_enabled=%s, rotation_seconds=%s,
            layout_json=%s, markers_json=%s, background_image_mime=%s, background_image_b64=%s,
            fullscreen_aspect_ratio=%s, updated_at=%s
        WHERE id=%s
        """,
        (new_name, new_order, new_rot_en, new_rot_sec, new_layout, new_markers, new_mime, new_b64, new_aspect_ratio, utc_now_iso(), int(dashboard_id)),
    )


def delete_client_dashboard(conn: Any, dashboard_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM monitoring_dashboards WHERE id=%s", (int(dashboard_id),))


# ---------------------------------------------------------------------------
# Equipment-specific SNMP MIB profiles pushed to agents
# ---------------------------------------------------------------------------

BUILTIN_MIB_TEMPLATES: dict[str, dict[str, Any]] = {
    "MikroTik RouterOS": {
        "vendor": "MikroTik",
        "description": "Temperatura, tensão, firmware, CPU e licenciamento de roteadores/switches MikroTik (MIKROTIK-MIB).",
        "oids": [
            {"label": "routeros_version", "oid": ".1.3.6.1.4.1.14988.1.1.4.4.0", "mode": "get", "unit": ""},
            {"label": "board_temp_decic", "oid": ".1.3.6.1.4.1.14988.1.1.3.10.0", "mode": "get", "unit": "0.1°C"},
            {"label": "voltage_deciv", "oid": ".1.3.6.1.4.1.14988.1.1.3.8.0", "mode": "get", "unit": "0.1V"},
            {"label": "active_fans", "oid": ".1.3.6.1.4.1.14988.1.1.3.9.0", "mode": "get", "unit": ""},
            {"label": "license_level", "oid": ".1.3.6.1.4.1.14988.1.1.4.3.0", "mode": "get", "unit": ""},
        ],
    },
    "Cisco IOS / Catalyst": {
        "vendor": "Cisco",
        "description": "CPU 1m/5m, memória livre/usada e sensores de temperatura Cisco (CISCO-PROCESS/MEMORY/ENVMON-MIB).",
        "oids": [
            {"label": "cisco_cpu_1m", "oid": ".1.3.6.1.4.1.9.9.109.1.1.1.1.7.1", "mode": "get", "unit": "%"},
            {"label": "cisco_cpu_5m", "oid": ".1.3.6.1.4.1.9.9.109.1.1.1.1.8.1", "mode": "get", "unit": "%"},
            {"label": "cisco_mem_used", "oid": ".1.3.6.1.4.1.9.9.48.1.1.1.5.1", "mode": "get", "unit": "bytes"},
            {"label": "cisco_mem_free", "oid": ".1.3.6.1.4.1.9.9.48.1.1.1.6.1", "mode": "get", "unit": "bytes"},
            {"label": "cisco_temp_values", "oid": ".1.3.6.1.4.1.9.9.13.1.3.1.3", "mode": "walk", "unit": "°C"},
        ],
    },
    "Fortinet FortiGate": {
        "vendor": "Fortinet",
        "description": "CPU, memória, sessões ativas, versão FortiOS e número de série (FORTINET-FORTIGATE-MIB).",
        "oids": [
            {"label": "fg_version", "oid": ".1.3.6.1.4.1.12356.101.4.1.1.0", "mode": "get", "unit": ""},
            {"label": "fg_cpu_pct", "oid": ".1.3.6.1.4.1.12356.101.4.1.3.0", "mode": "get", "unit": "%"},
            {"label": "fg_mem_pct", "oid": ".1.3.6.1.4.1.12356.101.4.1.4.0", "mode": "get", "unit": "%"},
            {"label": "fg_sessions", "oid": ".1.3.6.1.4.1.12356.101.4.1.8.0", "mode": "get", "unit": "sessões"},
            {"label": "fg_serial", "oid": ".1.3.6.1.4.1.12356.100.1.1.1.0", "mode": "get", "unit": ""},
        ],
    },
    "Nobreak APC / PowerNet UPS": {
        "vendor": "APC / Schneider",
        "description": "Status da bateria, carga (%), tensão de entrada/saída, autonomia e temperatura (PowerNet-MIB).",
        "oids": [
            {"label": "ups_model", "oid": ".1.3.6.1.4.1.318.1.1.1.1.1.1.0", "mode": "get", "unit": ""},
            {"label": "ups_battery_status", "oid": ".1.3.6.1.4.1.318.1.1.1.2.1.1.0", "mode": "get", "unit": ""},
            {"label": "ups_battery_capacity", "oid": ".1.3.6.1.4.1.318.1.1.1.2.2.1.0", "mode": "get", "unit": "%"},
            {"label": "ups_battery_temp", "oid": ".1.3.6.1.4.1.318.1.1.1.2.2.2.0", "mode": "get", "unit": "°C"},
            {"label": "ups_input_voltage", "oid": ".1.3.6.1.4.1.318.1.1.1.3.2.1.0", "mode": "get", "unit": "V"},
            {"label": "ups_output_load", "oid": ".1.3.6.1.4.1.318.1.1.1.4.2.3.0", "mode": "get", "unit": "%"},
        ],
    },
    "Juniper JunOS Hardware e BGP4": {
        "vendor": "Juniper Networks / IETF",
        "description": "Estado, temperatura e CPU dos módulos Juniper via JUNIPER-MIB e estado dos peers BGP via BGP4-MIB. Perfil de leitura; escalas/unidades dependem do modelo e firmware.",
        "oids": [
            {"label": "jnx_operating_descr", "oid": ".1.3.6.1.4.1.2636.3.1.13.1.5", "mode": "walk", "unit": ""},
            {"label": "jnx_operating_state", "oid": ".1.3.6.1.4.1.2636.3.1.13.1.6", "mode": "walk", "unit": "enum"},
            {"label": "jnx_operating_temp", "oid": ".1.3.6.1.4.1.2636.3.1.13.1.7", "mode": "walk", "unit": "°C"},
            {"label": "jnx_operating_cpu_pct", "oid": ".1.3.6.1.4.1.2636.3.1.13.1.8", "mode": "walk", "unit": "%"},
            {"label": "bgp_peer_state", "oid": ".1.3.6.1.2.1.15.3.1.2", "mode": "walk", "unit": "enum"},
        ],
    },
    "Nobreak SNMP padrão (UPS-MIB RFC 1628)": {
        "vendor": "Genérico (RFC 1628)",
        "description": "Perfil interoperável para UPS que implementam UPS-MIB: fabricante/modelo, status/carga/temperatura/autonomia da bateria e carga de saída. APC PowerNet permanece disponível como perfil específico.",
        "oids": [
            {"label": "ups_manufacturer", "oid": ".1.3.6.1.2.1.33.1.1.1.0", "mode": "get", "unit": ""},
            {"label": "ups_model", "oid": ".1.3.6.1.2.1.33.1.1.2.0", "mode": "get", "unit": ""},
            {"label": "ups_battery_status", "oid": ".1.3.6.1.2.1.33.1.2.1.0", "mode": "get", "unit": "enum"},
            {"label": "ups_battery_minutes", "oid": ".1.3.6.1.2.1.33.1.2.3.0", "mode": "get", "unit": "min"},
            {"label": "ups_battery_capacity", "oid": ".1.3.6.1.2.1.33.1.2.4.0", "mode": "get", "unit": "%"},
            {"label": "ups_battery_temp", "oid": ".1.3.6.1.2.1.33.1.2.7.0", "mode": "get", "unit": "°C"},
            {"label": "ups_output_load", "oid": ".1.3.6.1.2.1.33.1.4.4.1.0", "mode": "get", "unit": "%"},
        ],
    },
    "Impressoras (Printer-MIB RFC 3805)": {
        "vendor": "Genérico (RFC 3805)",
        "description": "Contador total de páginas, níveis de suprimentos/toner e alertas de impressoras em rede.",
        "oids": [
            {"label": "printer_page_count", "oid": ".1.3.6.1.2.1.43.10.2.1.4.1.1", "mode": "get", "unit": "páginas"},
            {"label": "supply_descriptions", "oid": ".1.3.6.1.2.1.43.11.1.1.6.1", "mode": "walk", "unit": ""},
            {"label": "supply_levels", "oid": ".1.3.6.1.2.1.43.11.1.1.9.1", "mode": "walk", "unit": ""},
            {"label": "supply_max_capacity", "oid": ".1.3.6.1.2.1.43.11.1.1.8.1", "mode": "walk", "unit": ""},
        ],
    },
    "Servidor HPE ProLiant / iLO (CPQHLTH-MIB)": {
        "vendor": "HPE",
        "description": "Saúde térmica, sensores de temperatura e ventiladores em ProLiant/iLO. Usa CPQHLTH-MIB; disponibilidade e índices dependem do modelo, geração, firmware e MIB habilitada. Consultas somente GET/WALK.",
        "oids": [
            {"label": "hpe_thermal_condition", "oid": ".1.3.6.1.4.1.232.6.2.6.1.0", "mode": "get", "unit": "enum"},
            {"label": "hpe_temperature_status", "oid": ".1.3.6.1.4.1.232.6.2.6.3.0", "mode": "get", "unit": "enum"},
            {"label": "hpe_system_fan_status", "oid": ".1.3.6.1.4.1.232.6.2.6.4.0", "mode": "get", "unit": "enum"},
            {"label": "hpe_cpu_fan_status", "oid": ".1.3.6.1.4.1.232.6.2.6.5.0", "mode": "get", "unit": "enum"},
            {"label": "hpe_fan_status_table", "oid": ".1.3.6.1.4.1.232.6.2.6.6.1.5", "mode": "walk", "unit": "enum"},
            {"label": "hpe_fan_speed_table", "oid": ".1.3.6.1.4.1.232.6.2.6.6.1.7", "mode": "walk", "unit": "RPM (conforme firmware)"},
            {"label": "hpe_temperature_celsius_table", "oid": ".1.3.6.1.4.1.232.6.2.6.8.1.4", "mode": "walk", "unit": "°C"},
            {"label": "hpe_temperature_condition_table", "oid": ".1.3.6.1.4.1.232.6.2.6.8.1.6", "mode": "walk", "unit": "enum"},
        ],
    },
    "Servidor Dell PowerEdge / iDRAC (iDRAC-MIB)": {
        "vendor": "Dell",
        "description": "Estado consolidado do servidor e storage, energia, uptime e estado das fontes. O suporte a tabelas detalhadas varia por geração/iDRAC e pode exigir SNMPv3; apenas consultas de leitura.",
        "oids": [
            {"label": "dell_global_system_status", "oid": ".1.3.6.1.4.1.674.10892.5.2.1.0", "mode": "get", "unit": "enum"},
            {"label": "dell_system_lcd_status", "oid": ".1.3.6.1.4.1.674.10892.5.2.2.0", "mode": "get", "unit": "enum"},
            {"label": "dell_global_storage_status", "oid": ".1.3.6.1.4.1.674.10892.5.2.3.0", "mode": "get", "unit": "enum"},
            {"label": "dell_system_power_state", "oid": ".1.3.6.1.4.1.674.10892.5.2.4.0", "mode": "get", "unit": "enum"},
            {"label": "dell_system_powerup_seconds", "oid": ".1.3.6.1.4.1.674.10892.5.2.5.0", "mode": "get", "unit": "s"},
            {"label": "dell_power_supply_status_table", "oid": ".1.3.6.1.4.1.674.10892.5.4.600.12.1.5", "mode": "walk", "unit": "enum"},
        ],
    },
    "NAS Synology (SYNOLOGY-DISK/RAID-MIB)": {
        "vendor": "Synology",
        "description": "Uso de CPU/memória, temperatura e saúde de discos e estado/capacidade RAID. As tabelas de disco/RAID e alguns objetos variam com DSM; healthStatus requer DSM 7.1 ou superior. OIDs obtidos no guia oficial Synology.",
        "oids": [
            {"label": "syno_cpu_user_pct", "oid": ".1.3.6.1.4.1.2021.11.9.0", "mode": "get", "unit": "%"},
            {"label": "syno_cpu_system_pct", "oid": ".1.3.6.1.4.1.2021.11.10.0", "mode": "get", "unit": "%"},
            {"label": "syno_cpu_idle_pct", "oid": ".1.3.6.1.4.1.2021.11.11.0", "mode": "get", "unit": "%"},
            {"label": "syno_memory_total_kb", "oid": ".1.3.6.1.4.1.2021.4.5.0", "mode": "get", "unit": "KB"},
            {"label": "syno_memory_available_kb", "oid": ".1.3.6.1.4.1.2021.4.6.0", "mode": "get", "unit": "KB"},
            {"label": "syno_disk_status_table", "oid": ".1.3.6.1.4.1.6574.2.1.1.5", "mode": "walk", "unit": "enum"},
            {"label": "syno_disk_temperature_table", "oid": ".1.3.6.1.4.1.6574.2.1.1.6", "mode": "walk", "unit": "°C"},
            {"label": "syno_disk_health_status_table", "oid": ".1.3.6.1.4.1.6574.2.1.1.13", "mode": "walk", "unit": "enum"},
            {"label": "syno_raid_status_table", "oid": ".1.3.6.1.4.1.6574.3.1.1.3", "mode": "walk", "unit": "enum"},
            {"label": "syno_raid_free_size_table", "oid": ".1.3.6.1.4.1.6574.3.1.1.4", "mode": "walk", "unit": "bytes"},
            {"label": "syno_raid_total_size_table", "oid": ".1.3.6.1.4.1.6574.3.1.1.5", "mode": "walk", "unit": "bytes"},
        ],
    },
    "NAS QNAP (NAS-MIB)": {
        "vendor": "QNAP",
        "description": "CPU, memória, temperaturas de sistema/discos, status/capacidade de discos e volumes. Use SNMP habilitado no QTS; confirme os objetos suportados no NAS.mib baixado do próprio equipamento. A QNAP alerta que tabelas antigas de volume podem ser estáticas; o perfil usa o objeto dinâmico documentado. Consultas somente leitura.",
        "oids": [
            {"label": "qnap_cpu_usage_pct", "oid": ".1.3.6.1.4.1.24681.1.3.1.0", "mode": "get", "unit": "%"},
            {"label": "qnap_memory_total_bytes", "oid": ".1.3.6.1.4.1.24681.1.3.2.0", "mode": "get", "unit": "bytes"},
            {"label": "qnap_memory_free_bytes", "oid": ".1.3.6.1.4.1.24681.1.3.3.0", "mode": "get", "unit": "bytes"},
            {"label": "qnap_cpu_temperature", "oid": ".1.3.6.1.4.1.24681.1.3.5.0", "mode": "get", "unit": "°C"},
            {"label": "qnap_system_temperature", "oid": ".1.3.6.1.4.1.24681.1.3.6.0", "mode": "get", "unit": "°C"},
            {"label": "qnap_disk_temperature_table", "oid": ".1.3.6.1.4.1.24681.1.3.11.1.3", "mode": "walk", "unit": "°C"},
            {"label": "qnap_disk_status_table", "oid": ".1.3.6.1.4.1.24681.1.3.11.1.4", "mode": "walk", "unit": "enum"},
            {"label": "qnap_disk_capacity_table", "oid": ".1.3.6.1.4.1.24681.1.3.11.1.6", "mode": "walk", "unit": "bytes"},
            {"label": "qnap_dynamic_volume_status_table", "oid": ".1.3.6.1.4.1.24681.1.4.1.1.1.2.3", "mode": "walk", "unit": "enum/texto"},
        ],
    },
    "Switches L2/L3 (BRIDGE, Q-BRIDGE e LLDP)": {
        "vendor": "Padrões IETF/IEEE",
        "description": "Perfil genérico para switches que exponham os MIBs padrão: relação porta-bridge/ifIndex, estado STP, quantidade e status de VLANs e vizinhos LLDP. Pode servir para Cisco, Aruba, Juniper, TP-Link e UniFi quando esses protocolos/MIBs estiverem habilitados; descoberta e limites variam por equipamento. Walks somente leitura, limitados pelo agente.",
        "oids": [
            {"label": "switch_bridge_port_ifindex", "oid": ".1.3.6.1.2.1.17.1.4.1.2", "mode": "walk", "unit": "ifIndex"},
            {"label": "switch_stp_port_state", "oid": ".1.3.6.1.2.1.17.2.15.1.3", "mode": "walk", "unit": "enum"},
            {"label": "switch_vlan_count", "oid": ".1.3.6.1.2.1.17.7.1.1.4.0", "mode": "get", "unit": "VLANs"},
            {"label": "switch_vlan_current_status", "oid": ".1.3.6.1.2.1.17.7.1.4.2.1.6", "mode": "walk", "unit": "enum"},
            {"label": "switch_lldp_neighbor_chassis_id", "oid": ".1.0.8802.1.1.2.1.4.1.1.5", "mode": "walk", "unit": ""},
            {"label": "switch_lldp_neighbor_port_id", "oid": ".1.0.8802.1.1.2.1.4.1.1.7", "mode": "walk", "unit": ""},
            {"label": "switch_lldp_neighbor_system_name", "oid": ".1.0.8802.1.1.2.1.4.1.1.9", "mode": "walk", "unit": ""},
        ],
    },
    "Sensores e componentes físicos (ENTITY-MIB / ENTITY-SENSOR-MIB)": {
        "vendor": "Padrões IETF",
        "description": "Perfil portátil para switches, roteadores, storages e chassis que implementem os RFCs 4133/3433: inventário físico, leituras de sensores, estado e unidades. O valor do sensor deve ser interpretado junto com tipo, escala e precisão; não compare valores brutos sem essa conversão. Apenas leitura.",
        "oids": [
            {"label": "entity_physical_description", "oid": ".1.3.6.1.2.1.47.1.1.1.1.2", "mode": "walk", "unit": ""},
            {"label": "entity_physical_name", "oid": ".1.3.6.1.2.1.47.1.1.1.1.7", "mode": "walk", "unit": ""},
            {"label": "entity_physical_class", "oid": ".1.3.6.1.2.1.47.1.1.1.1.5", "mode": "walk", "unit": "enum"},
            {"label": "entity_sensor_value", "oid": ".1.3.6.1.2.1.99.1.1.1.4", "mode": "walk", "unit": "interpretar com type/scale/precision"},
            {"label": "entity_sensor_oper_status", "oid": ".1.3.6.1.2.1.99.1.1.1.5", "mode": "walk", "unit": "enum"},
            {"label": "entity_sensor_units_display", "oid": ".1.3.6.1.2.1.99.1.1.1.6", "mode": "walk", "unit": ""},
        ],
    },
    "Switch Aruba ProVision / PVOS (HPE)": {
        "vendor": "Aruba / HPE",
        "description": "CPU, memória livre/total e estado de ventiladores, fontes e temperatura em switches ArubaOS/PVOS conforme OIDs publicados pelo suporte HPE. OIDs específicos não são universais para ArubaOS-CX; para CX prefira o perfil ENTITY-MIB/ENTITY-SENSOR-MIB ou o perfil genérico de switch.",
        "oids": [
            {"label": "aruba_pvos_cpu", "oid": ".1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0", "mode": "get", "unit": "%/valor do agente"},
            {"label": "aruba_pvos_memory_total", "oid": ".1.3.6.1.4.1.11.2.14.11.5.1.1.2.2.1.1.5", "mode": "walk", "unit": "conforme MIB"},
            {"label": "aruba_pvos_memory_free", "oid": ".1.3.6.1.4.1.11.2.14.11.5.1.1.2.2.1.1.6", "mode": "walk", "unit": "conforme MIB"},
            {"label": "aruba_pvos_fan_status", "oid": ".1.3.6.1.4.1.11.2.14.11.5.1.54.2.1.1.4", "mode": "walk", "unit": "enum"},
            {"label": "aruba_pvos_power_status", "oid": ".1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1.2", "mode": "walk", "unit": "enum"},
            {"label": "aruba_pvos_temperature", "oid": ".1.3.6.1.4.1.11.2.14.11.1.2.8.1", "mode": "walk", "unit": "conforme MIB"},
        ],
    },
}

_MIB_KNOWN_ROOTS: dict[str, str] = {
    "iso": ".1",
    "org": ".1.3",
    "dod": ".1.3.6",
    "internet": ".1.3.6.1",
    "directory": ".1.3.6.1.1",
    "mgmt": ".1.3.6.1.2",
    "mib-2": ".1.3.6.1.2.1",
    "system": ".1.3.6.1.2.1.1",
    "interfaces": ".1.3.6.1.2.1.2",
    "experimental": ".1.3.6.1.3",
    "private": ".1.3.6.1.4",
    "enterprises": ".1.3.6.1.4.1",
    "snmpV2": ".1.3.6.1.6",
    "snmpModules": ".1.3.6.1.6.3",
}

_OID_NUMERIC_RE = re.compile(r"^\.?[0-9]+(\.[0-9]+)+$")
_MIB_ASSIGN_RE = re.compile(
    r"^\s*([a-zA-Z][a-zA-Z0-9_-]*)\s+(?:OBJECT\s+IDENTIFIER|MODULE-IDENTITY|OBJECT-IDENTITY|OBJECT-TYPE)\b.*?::=\s*\{\s*([^}]+)\}",
    re.MULTILINE | re.DOTALL,
)
_MIB_OBJTYPE_NAMES_RE = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9_-]*)\s+OBJECT-TYPE\b", re.MULTILINE)
_MIB_SYNTAX_SEQ_RE = re.compile(
    r"^\s*([a-zA-Z][a-zA-Z0-9_-]*)\s+OBJECT-TYPE\b(?:(?!::=).)*?\bSYNTAX\s+SEQUENCE\b",
    re.MULTILINE | re.DOTALL,
)


def parse_mib_file(content: str) -> list[dict[str, str]]:
    """Safely parse SMIv1/SMIv2 .mib/.my text and resolve numeric OIDs for OBJECT-TYPE definitions."""
    if not content or len(content) > 2 * 1024 * 1024:
        return []
    # Strip ASN.1 comments (-- ...)
    cleaned_lines = [re.sub(r"--.*$", "", line) for line in content.splitlines()]
    text = "\n".join(cleaned_lines)

    symbols: dict[str, str] = dict(_MIB_KNOWN_ROOTS)
    unresolved: list[tuple[str, list[str]]] = []
    obj_types = set(_MIB_OBJTYPE_NAMES_RE.findall(text))
    seq_tables = set(_MIB_SYNTAX_SEQ_RE.findall(text))

    for match in _MIB_ASSIGN_RE.finditer(text):
        sym = match.group(1).strip()
        tokens = re.findall(r"[a-zA-Z][a-zA-Z0-9_-]*|[0-9]+", match.group(2))
        if not tokens:
            continue
        unresolved.append((sym, tokens))

    # Iteratively resolve symbolic OID references
    for _ in range(12):
        progress = False
        still_pending: list[tuple[str, list[str]]] = []
        for sym, tokens in unresolved:
            first = tokens[0]
            rest = tokens[1:]
            if first.isdigit() and all(t.isdigit() for t in rest):
                symbols[sym] = "." + ".".join(tokens)
                progress = True
            elif first in symbols and all(t.isdigit() for t in rest):
                base = symbols[first]
                symbols[sym] = base + ("." + ".".join(rest) if rest else "")
                progress = True
            else:
                still_pending.append((sym, tokens))
        unresolved = still_pending
        if not progress:
            break

    extracted: list[dict[str, str]] = []
    seen_oids: set[str] = set()
    for sym, oid in symbols.items():
        if sym in _MIB_KNOWN_ROOTS or sym not in obj_types:
            continue
        if oid in seen_oids or not _OID_NUMERIC_RE.match(oid):
            continue
        seen_oids.add(oid)
        mode = "walk" if sym in seq_tables or sym.endswith(("Table", "Entry")) else "get"
        final_oid = oid if mode == "walk" else (oid if oid.endswith(".0") else oid + ".0")
        extracted.append({"label": sym[:60], "oid": final_oid, "mode": mode, "unit": ""})
    return extracted[:120]


def normalize_mib_oids(raw_oids: list[dict[str, Any]] | str | None) -> list[dict[str, str]]:
    items = raw_oids
    if isinstance(items, str):
        try:
            items = json.loads(items or "[]")
        except json.JSONDecodeError:
            items = []
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items[:150]:
        if not isinstance(item, dict):
            continue
        label = str(item.get("label", "") or "").strip()[:60]
        oid = str(item.get("oid", "") or "").strip()[:140]
        if not oid:
            continue
        if not oid.startswith("."):
            oid = "." + oid
        if not _OID_NUMERIC_RE.match(oid):
            continue
        if not label:
            label = oid
        key = f"{label.casefold()}|{oid}"
        if key in seen:
            continue
        seen.add(key)
        mode = str(item.get("mode", "get") or "get").strip().lower()
        if mode not in ("get", "walk"):
            mode = "get"
        cleaned.append(
            {
                "label": label,
                "oid": oid,
                "mode": mode,
                "unit": str(item.get("unit", "") or "").strip()[:24],
            }
        )
    return cleaned


def list_mib_profiles(conn: Any) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT id, name, vendor, description, mib_filename, oids_json, created_by, created_at, updated_at "
        "FROM snmp_mib_profiles ORDER BY vendor , name "
    ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["oids"] = normalize_mib_oids(d.get("oids_json"))
        result.append(d)
    return result


def upsert_mib_profile(
    conn: Any,
    *,
    name: str,
    vendor: str = "",
    description: str = "",
    oids: list[dict[str, Any]],
    mib_filename: str = "",
    mib_content: str = "",
    actor_username: str = "",
) -> int:
    ensure_monitoring_schema(conn)
    clean_name = str(name or "").strip()[:100]
    if not clean_name:
        raise ValueError("Informe um nome para o perfil de MIB.")
    norm_oids = normalize_mib_oids(oids)
    if not norm_oids:
        raise ValueError("Informe ao menos um OID numérico válido (ex.: .1.3.6.1.4.1.14988.1.1.3.10.0).")
    stamp = utc_now_iso()
    existing = conn.execute("SELECT id FROM snmp_mib_profiles WHERE name=%s", (clean_name,)).fetchone()
    oids_json = json.dumps(norm_oids, separators=(",", ":"))
    if existing:
        conn.execute(
            """
            UPDATE snmp_mib_profiles
            SET vendor=%s, description=%s, mib_filename=COALESCE(NULLIF(%s,''), mib_filename),
                mib_content=COALESCE(NULLIF(%s,''), mib_content), oids_json=%s, updated_at=%s
            WHERE id=%s
            """,
            (
                str(vendor or "").strip()[:80],
                str(description or "").strip()[:400],
                str(mib_filename or "").strip()[:160],
                str(mib_content or "")[:200000],
                oids_json,
                stamp,
                int(existing["id"]),
            ),
        )
        return int(existing["id"])
    cur = conn.execute(
        """
        INSERT INTO snmp_mib_profiles (
            name, vendor, description, mib_filename, mib_content, oids_json, created_by, created_at, updated_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
        """,
        (
            clean_name,
            str(vendor or "").strip()[:80],
            str(description or "").strip()[:400],
            str(mib_filename or "").strip()[:160],
            str(mib_content or "")[:200000],
            oids_json,
            str(actor_username or "")[:100],
            stamp,
            stamp,
        ),
    )
    return int(cur.fetchone()["id"])


def delete_mib_profile(conn: Any, profile_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM snmp_mib_profiles WHERE id=%s", (int(profile_id),))


def resolve_snmp_targets_with_mibs(
    conn: Any,
    targets: list[dict[str, Any]],
    *,
    profiles_by_id: dict[int, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attach resolved equipment-specific MIB OIDs to each SNMP target pushed to the agent."""
    if not targets:
        return []
    if profiles_by_id is None:
        profiles_by_id = {int(p["id"]): p for p in list_mib_profiles(conn)}
    enriched: list[dict[str, Any]] = []
    for t in targets:
        if not isinstance(t, dict):
            continue
        item = dict(t)
        mib_oids: list[dict[str, str]] = []
        seen_labels: set[str] = set()
        for pid in item.get("mib_profile_ids") or []:
            try:
                prof = profiles_by_id.get(int(pid))
            except (TypeError, ValueError):
                prof = None
            if not prof:
                continue
            for spec in prof.get("oids") or []:
                lbl = spec["label"]
                if lbl.casefold() in seen_labels:
                    continue
                seen_labels.add(lbl.casefold())
                mib_oids.append(
                    {
                        "label": lbl,
                        "oid": spec["oid"],
                        "mode": spec.get("mode", "get"),
                        "unit": spec.get("unit", ""),
                        "profile": prof["name"],
                    }
                )
        if mib_oids:
            item["mib_oids"] = mib_oids
        enriched.append(item)
    return enriched


# ---------------------------------------------------------------------------
# Synapse Plugin Catalog & Remote Push
# ---------------------------------------------------------------------------

MAX_PLUGIN_SCRIPT_BYTES = 256 * 1024
VALID_PLUGIN_OS = ("any", "linux", "windows", "darwin")
VALID_PLUGIN_INTERPRETERS = ("auto", "sh", "bash", "python3", "powershell", "cmd")

BUILTIN_SYNAPSE_PLUGIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "Synapse: Certificado SSL/TLS Local (Linux)": {
        "description": "Verifica dias restantes de validade de certificados PEM locais (/etc/ssl/certs ou Let's Encrypt) com estado dinâmico P.",
        "target_os": "linux",
        "filename": "synapse_ssl_expiry.sh",
        "interpreter": "sh",
        "interval_seconds": 300,
        "timeout_seconds": 10,
        "script_content": "\n".join([
            "#!/bin/sh",
            "# Synapse Plugin - Validade de certificados SSL/TLS locais",
            'CERT_PATH="${SYNAPSE_SSL_CERT:-/etc/letsencrypt/live}"',
            'if [ -d "$CERT_PATH" ]; then',
            '  CERT_FILE=$(find "$CERT_PATH" -name fullchain.pem 2>/dev/null | head -n 1)',
            "else",
            '  CERT_FILE="$CERT_PATH"',
            "fi",
            'if [ -z "$CERT_FILE" ] || [ ! -f "$CERT_FILE" ]; then',
            "  echo '0 \"SSL Certificate Local\" days_left=365;30;10 Nenhum certificado encontrado em '\"$CERT_PATH\"",
            "  exit 0",
            "fi",
            'END_DATE=$(openssl x509 -enddate -noout -in "$CERT_FILE" 2>/dev/null | cut -d= -f2)',
            'END_EPOCH=$(date -d "$END_DATE" +%s 2>/dev/null || echo 0)',
            "NOW_EPOCH=$(date +%s)",
            "DAYS=$(( (END_EPOCH - NOW_EPOCH) / 86400 ))",
            'if [ "$DAYS" -le 7 ]; then STATE=2; elif [ "$DAYS" -le 21 ]; then STATE=1; else STATE=0; fi',
            'echo "$STATE \\"SSL Certificate Local\\" days_left=${DAYS}d;21;7 Certificado $CERT_FILE expira em ${DAYS} dias"',
        ]) + "\n",
    },
    "Synapse: PostgreSQL Conexões e Saúde (Linux)": {
        "description": "Mede conexões ativas e disponibilidade do banco PostgreSQL.",
        "target_os": "linux",
        "filename": "synapse_postgres_health.sh",
        "interpreter": "sh",
        "interval_seconds": 120,
        "timeout_seconds": 10,
        "script_content": "\n".join([
            "#!/bin/sh",
            "if ! command -v psql >/dev/null 2>&1; then",
            "  echo '0 \"PostgreSQL Health\" pg_connections=0 psql nao instalado neste host'",
            "  exit 0",
            "fi",
            'CONNS=$(su - postgres -c "psql -tAc \'SELECT count(*) FROM pg_stat_activity;\'" 2>/dev/null || psql -U postgres -tAc "SELECT count(*) FROM pg_stat_activity;" 2>/dev/null)',
            'if [ -z "$CONNS" ]; then',
            "  echo '2 \"PostgreSQL Health\" pg_connections=0 Nao foi possivel consultar pg_stat_activity'",
            "  exit 0",
            "fi",
            'echo "P \\"PostgreSQL Health\\" pg_connections=${CONNS};80;120 Conexoes ativas no PostgreSQL: ${CONNS}"',
        ]) + "\n",
    },
    "Synapse: SMART Saúde de Discos (Linux)": {
        "description": "Verifica status SMART e temperatura máxima dos discos SATA/NVMe via smartctl.",
        "target_os": "linux",
        "filename": "synapse_smart_disks.sh",
        "interpreter": "sh",
        "interval_seconds": 300,
        "timeout_seconds": 15,
        "script_content": "\n".join([
            "#!/bin/sh",
            "if ! command -v smartctl >/dev/null 2>&1; then",
            "  echo '0 \"SMART Disk Health\" smart_max_temp_c=0 smartctl nao instalado'",
            "  exit 0",
            "fi",
            "MAX_TEMP=0; FAILED=0; COUNT=0",
            "for DEV in /dev/sd? /dev/nvme?n1; do",
            '  [ -e "$DEV" ] || continue',
            "  COUNT=$((COUNT + 1))",
            '  OUT=$(smartctl -H -A "$DEV" 2>/dev/null)',
            '  echo "$OUT" | grep -qiE "FAILED|BAD" && FAILED=$((FAILED + 1))',
            '  TEMP=$(echo "$OUT" | awk \'/Temperature_Celsius|Temperature:/ {for(i=1;i<=NF;i++) if($i~/^[0-9]+$/ && $i>10 && $i<110){print $i; exit}}\' | head -n 1)',
            '  [ -n "$TEMP" ] && [ "$TEMP" -gt "$MAX_TEMP" ] && MAX_TEMP=$TEMP',
            "done",
            'if [ "$FAILED" -gt 0 ]; then',
            '  echo "2 \\"SMART Disk Health\\" smart_max_temp_c=${MAX_TEMP}C;50;60|smart_failed=${FAILED};1;1 ${FAILED} disco(s) com falha SMART (${COUNT} verificados)"',
            "else",
            '  echo "P \\"SMART Disk Health\\" smart_max_temp_c=${MAX_TEMP}C;50;60|smart_disks=${COUNT} ${COUNT} disco(s) saudaveis · Temp max ${MAX_TEMP}C"',
            "fi",
        ]) + "\n",
    },
    "Synapse: Nginx / HTTP Latência Local (Linux)": {
        "description": "Mede disponibilidade HTTP local (porta 80/443) e tempo de resposta em ms.",
        "target_os": "linux",
        "filename": "synapse_http_local.sh",
        "interpreter": "sh",
        "interval_seconds": 60,
        "timeout_seconds": 8,
        "script_content": "\n".join([
            "#!/bin/sh",
            'URL="${SYNAPSE_HTTP_CHECK_URL:-http://127.0.0.1/}"',
            'RES=$(curl -sk -o /dev/null -w "%{http_code} %{time_total}" --max-time 5 "$URL" 2>/dev/null)',
            'CODE=$(echo "$RES" | awk \'{print $1}\')',
            'SEC=$(echo "$RES" | awk \'{print $2}\')',
            'MS=$(awk "BEGIN {printf \\"%.1f\\", (${SEC:-0}) * 1000}")',
            'if [ -z "$CODE" ] || [ "$CODE" = "000" ] || [ "$CODE" -ge 500 ]; then',
            '  echo "2 \\"HTTP Local Health\\" http_latency_ms=${MS}ms;500;1500 Falha HTTP ${CODE:-000} em $URL"',
            'elif [ "$CODE" -ge 400 ]; then',
            '  echo "1 \\"HTTP Local Health\\" http_latency_ms=${MS}ms;500;1500 HTTP ${CODE} em $URL (${MS} ms)"',
            "else",
            '  echo "P \\"HTTP Local Health\\" http_latency_ms=${MS}ms;500;1500 HTTP ${CODE} em $URL (${MS} ms)"',
            "fi",
        ]) + "\n",
    },
    "Synapse: Windows Update Tracker (PowerShell)": {
        "description": "Conta atualizações pendentes do Windows Update e reinicialização pendente com cache de 5 minutos.",
        "target_os": "windows",
        "filename": "synapse_windows_updates.ps1",
        "interpreter": "powershell",
        "interval_seconds": 300,
        "timeout_seconds": 25,
        "script_content": "\n".join([
            "# Synapse Plugin - Windows Update Tracker",
            "$reboot = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')",
            "$rbVal = if ($reboot) { 1 } else { 0 }",
            "$pending = 0",
            "try {",
            "    $session = New-Object -ComObject Microsoft.Update.Session",
            "    $searcher = $session.CreateUpdateSearcher()",
            '    $res = $searcher.Search("IsInstalled=0 and Type=\'Software\' and IsHidden=0")',
            "    $pending = $res.Updates.Count",
            "} catch {",
            "    $pending = 0",
            "}",
            'Write-Output "P `"Windows Update Tracker`" pending_updates=$pending;5;15|reboot_required=$rbVal;1;2 Pendentes: $pending | Reboot pendente: $reboot"',
        ]) + "\n",
    },
    "Synapse: Windows Event Log Críticos 1h (PowerShell)": {
        "description": "Contabiliza eventos de erro/crítico nos logs System e Application do Windows na última hora.",
        "target_os": "windows",
        "filename": "synapse_windows_eventlog.ps1",
        "interpreter": "powershell",
        "interval_seconds": 120,
        "timeout_seconds": 15,
        "script_content": "\n".join([
            "# Synapse Plugin - Erros criticos Event Log (ultima 1h)",
            "$since = (Get-Date).AddHours(-1)",
            "$sysErr = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=$since} -ErrorAction SilentlyContinue).Count",
            "$appErr = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=$since} -ErrorAction SilentlyContinue).Count",
            "$total = $sysErr + $appErr",
            'Write-Output "P `"Windows EventLog Erros 1h`" eventlog_errors=$total;5;20|system_errors=$sysErr|app_errors=$appErr System: $sysErr | Application: $appErr (ultima 1h)"',
        ]) + "\n",
    },
    "Synapse: Pressão de Swap (Linux)": {
        "description": "Calcula o percentual de swap usado lendo /proc/meminfo, sem alterar configurações do sistema.",
        "target_os": "linux",
        "filename": "synapse_swap_pressure.sh",
        "interpreter": "sh",
        "interval_seconds": 60,
        "timeout_seconds": 5,
        "script_content": "\n".join([
            "#!/bin/sh",
            "TOTAL=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo 2>/dev/null)",
            "FREE=$(awk '/^SwapFree:/ {print $2}' /proc/meminfo 2>/dev/null)",
            'case "$TOTAL:$FREE" in *[!0-9:]*|:*) echo \'3 "Swap Pressure" - Nao foi possivel ler /proc/meminfo\'; exit 0;; esac',
            'if [ "$TOTAL" -eq 0 ]; then echo \'0 "Swap Pressure" swap_used_percent=0%;70;90 Sem swap configurada\'; exit 0; fi',
            'USED=$((TOTAL - FREE)); PCT=$((USED * 100 / TOTAL))',
            'if [ "$PCT" -ge 90 ]; then STATE=2; elif [ "$PCT" -ge 70 ]; then STATE=1; else STATE=0; fi',
            'echo "$STATE \\"Swap Pressure\\" swap_used_percent=${PCT}%;70;90 Uso de swap: ${PCT}%"',
        ]) + "\n",
    },
    "Synapse: Ocupação de Sistemas de Arquivos (Linux)": {
        "description": "Acompanha o maior percentual de ocupação entre sistemas de arquivos locais, sem executar ações corretivas.",
        "target_os": "linux",
        "filename": "synapse_filesystem_pressure.sh",
        "interpreter": "sh",
        "interval_seconds": 60,
        "timeout_seconds": 5,
        "script_content": "\n".join([
            "#!/bin/sh",
            "if ! command -v df >/dev/null 2>&1; then echo '3 \"Filesystem Pressure\" - utilitario df indisponivel'; exit 0; fi",
            "RESULT=$(df -P -x tmpfs -x devtmpfs -x squashfs 2>/dev/null | awk 'NR>1 && $5 ~ /^[0-9]+%$/ {value=$5+0; if(value>max){max=value; mount=$6}} END {print max, mount}')",
            'if [ $? -ne 0 ] || [ -z "$RESULT" ]; then echo \'3 "Filesystem Pressure" - nenhum sistema de arquivos elegivel\'; exit 0; fi',
            'PCT=${RESULT%% *}; MOUNT=${RESULT#* }',
            'if [ "$PCT" -ge 90 ]; then STATE=2; elif [ "$PCT" -ge 80 ]; then STATE=1; else STATE=0; fi',
            'echo "$STATE \\"Filesystem Pressure\\" filesystem_used_percent=${PCT}%;80;90 Maior ocupacao: ${PCT}% em ${MOUNT}"',
        ]) + "\n",
    },
    "Synapse: Conexão TCP Local (Python)": {
        "description": "Mede a resposta de uma porta TCP no próprio host, configurada por SYNAPSE_TCP_PORT; não realiza varredura de rede.",
        "target_os": "any",
        "filename": "synapse_local_tcp.py",
        "interpreter": "python3",
        "interval_seconds": 60,
        "timeout_seconds": 5,
        "script_content": "\n".join([
            "#!/usr/bin/env python3",
            "import os, socket, time",
            "try:",
            "    port = int(os.environ.get('SYNAPSE_TCP_PORT', '22'))",
            "    if not 1 <= port <= 65535: raise ValueError()",
            "except ValueError:",
            "    print('3 \"Local TCP\" - SYNAPSE_TCP_PORT deve estar entre 1 e 65535')",
            "    raise SystemExit(0)",
            "started = time.monotonic()",
            "try:",
            "    with socket.create_connection(('127.0.0.1', port), timeout=2): pass",
            "    ms = (time.monotonic() - started) * 1000",
            "    state = 0 if ms < 500 else 1",
            "    print(f'P \"Local TCP\" connect_ms={ms:.1f}ms;500;1500 Resposta da porta local {port}: {ms:.1f} ms')",
            "except OSError:",
            "    print(f'2 \"Local TCP\" connect_ms=0ms;500;1500 Sem resposta na porta local {port}')",
        ]) + "\n",
    },
}

# Original additions for integrations that are not provided by native agent checks.
from synapse_plugin_templates_ext import BUILTIN_SYNAPSE_PLUGIN_TEMPLATES_EXT

BUILTIN_SYNAPSE_PLUGIN_TEMPLATES.update(BUILTIN_SYNAPSE_PLUGIN_TEMPLATES_EXT)


def apply_builtin_plugin_thresholds(template: dict[str, Any], script_content: str, values: list[int]) -> str:
    """Embed configured thresholds only where a template declares a unique replacement token."""
    fields = template.get("threshold_fields") or []
    if len(fields) != len(values):
        raise ValueError("Quantidade de limiares recebida não corresponde ao modelo.")
    result = str(script_content)
    for field, value in zip(fields, values):
        source = str(field.get("source") or "")
        replacement = str(field.get("replacement") or "")
        if not source or not replacement or result.count(source) != 1:
            raise ValueError(f"Não foi possível validar o padrão do limiar '{field.get('label', 'valor')}'.")
        numeric = int(value)
        if numeric < 0 or numeric > 1_000_000:
            raise ValueError("Valor de limiar fora da faixa permitida.")
        result = result.replace(source, replacement.format(value=numeric), 1)
    return result


def sanitize_plugin_filename(raw: str) -> str:
    base = os.path.basename(str(raw or "").strip())
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not base or base in (".", ".."):
        return ""
    return base[:96]


def _guess_plugin_os_and_interpreter(filename: str, content: str) -> tuple[str, str]:
    low = filename.lower()
    if low.endswith(".ps1"):
        return "windows", "powershell"
    if low.endswith((".bat", ".cmd", ".vbs")):
        return "windows", "cmd"
    if low.endswith(".py"):
        return "any", "python3"
    if low.endswith(".sh"):
        return "linux", "sh"
    first_line = (content.splitlines()[0] if content else "").lower()
    if "python" in first_line:
        return "any", "python3"
    if "bash" in first_line:
        return "linux", "bash"
    if "/sh" in first_line:
        return "linux", "sh"
    return "linux", "auto"


def validate_agent_plugin_script(filename: str, target_os: str, interpreter: str, script_content: str) -> dict[str, Any]:
    """Preflight plugin content without executing third-party code on the web server."""
    issues: list[str] = []
    warnings: list[str] = []
    raw_name = str(filename or "").strip()
    clean_name = sanitize_plugin_filename(raw_name)
    if "/" in raw_name or "\\" in raw_name or raw_name in (".", ".."):
        issues.append("Nome de arquivo não pode conter caminhos ou separadores.")
    raw = str(script_content or "")
    if not clean_name:
        issues.append("Nome de arquivo inválido.")
    if not raw.strip():
        issues.append("O conteúdo do script está vazio.")
    if "\x00" in raw:
        issues.append("O conteúdo contém byte NUL.")
    if len(raw.encode("utf-8")) > MAX_PLUGIN_SCRIPT_BYTES:
        issues.append("O script excede o limite de 256 KB.")
    os_value = str(target_os or "any").strip().lower()
    if os_value not in VALID_PLUGIN_OS:
        issues.append("Sistema operacional de destino inválido.")
    interp = str(interpreter or "auto").strip().lower()
    if interp not in VALID_PLUGIN_INTERPRETERS:
        issues.append("Interpretador não suportado.")
    if issues:
        return {"ok": False, "syntax_checked": False, "issues": issues, "warnings": warnings}

    syntax_checked = False
    effective_interp = interp
    if effective_interp == "auto":
        _, effective_interp = _guess_plugin_os_and_interpreter(clean_name, raw)
    if effective_interp in ("python", "python3") or clean_name.lower().endswith(".py"):
        try:
            ast.parse(raw, filename=clean_name)
            syntax_checked = True
        except SyntaxError as exc:
            issues.append(f"Sintaxe Python inválida na linha {exc.lineno}: {exc.msg}.")
    elif effective_interp in ("sh", "bash") or clean_name.lower().endswith((".sh", ".bash")):
        shell_name = "bash" if effective_interp == "bash" or clean_name.lower().endswith(".bash") else "sh"
        shell_path = shutil.which(shell_name)
        if not shell_path and shell_name == "bash":
            shell_path = shutil.which("sh")
            shell_name = "sh"
        if shell_path:
            try:
                checked = subprocess.run(
                    [shell_path, "-n"], input=raw, text=True, capture_output=True, timeout=3, check=False
                )
                syntax_checked = True
                if checked.returncode:
                    detail = (checked.stderr or checked.stdout or "syntax check failed").strip().splitlines()
                    issues.append(f"Sintaxe {shell_name} inválida: {detail[0][:240]}.")
            except (OSError, subprocess.TimeoutExpired) as exc:
                warnings.append(f"Não foi possível concluir a validação de sintaxe do shell: {exc.__class__.__name__}.")
        else:
            warnings.append("Interpretador de shell não instalado no servidor; sintaxe não verificada.")
    elif effective_interp in ("powershell", "cmd") or clean_name.lower().endswith((".ps1", ".bat", ".cmd", ".vbs")):
        warnings.append("Este interpretador não está disponível para parser seguro neste servidor; valide a sintaxe no SO de destino.")
    else:
        warnings.append("Interpretador automático não identificado; sintaxe não foi verificada.")

    lowered = raw.lower()
    if any(marker in lowered for marker in ("rm -rf", "invoke-expression", "iex ", "downloadstring", "curl ", "wget ", "sudo ", "chmod 777")):
        warnings.append("Há comandos potencialmente sensíveis; revise o conteúdo antes de atribuir a um agente.")
    warnings.append("Pré-teste estático não executa o script e não comprova segurança ou sucesso no host.")
    return {"ok": not issues, "syntax_checked": syntax_checked, "issues": issues, "warnings": warnings}


def list_agent_plugins(conn: Any) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        """
        SELECT p.*,
               (SELECT COUNT(*) FROM machine_agent_plugins m WHERE m.plugin_id = p.id) AS assigned_count
        FROM agent_plugins p
        ORDER BY p.enabled DESC, p.name 
        """
    ).fetchall()
    return [dict(r) for r in rows]


def upsert_agent_plugin(
    conn: Any,
    *,
    name: str,
    filename: str,
    script_content: str,
    description: str = "",
    source_type: str = "custom_script",
    target_os: str = "linux",
    interpreter: str = "auto",
    interval_seconds: int = 60,
    timeout_seconds: int = 10,
    enabled: bool = True,
    actor_username: str = "",
) -> int:
    ensure_monitoring_schema(conn)
    clean_name = str(name or "").strip()[:100]
    if not clean_name:
        raise ValueError("Informe um nome para o plugin.")
    clean_file = sanitize_plugin_filename(filename)
    if not clean_file:
        raise ValueError("Informe um nome de arquivo válido para o script (ex.: synapse_ssl.sh ou check_updates.ps1).")
    raw_text = str(script_content or "").replace("\r\n", "\n")
    if not raw_text.strip():
        raise ValueError("O conteúdo do script do plugin não pode ficar vazio.")
    raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_PLUGIN_SCRIPT_BYTES:
        raise ValueError("O script excede o limite de 256 KB.")
    os_clean = str(target_os or "linux").strip().lower()
    if os_clean not in VALID_PLUGIN_OS:
        os_clean = "linux"
    interp_clean = str(interpreter or "auto").strip().lower()
    if interp_clean not in VALID_PLUGIN_INTERPRETERS:
        interp_clean = "auto"
    src_clean = str(source_type or "custom_script").strip().lower()
    if src_clean.startswith("builtin_"):
        src_clean = "builtin_synapse"
    if src_clean not in ("builtin_synapse", "custom_script"):
        src_clean = "custom_script"
    interval_clean = max(0, min(86400, int(interval_seconds or 0)))
    timeout_clean = max(2, min(30, int(timeout_seconds or 10)))
    digest = hashlib.sha256(raw_bytes).hexdigest()
    if enabled:
        from plugin_security import scan_agent_plugin_content
        scan = scan_agent_plugin_content(
            conn, raw_bytes, plugin_name=clean_name, filename=clean_file,
            phase="activation", actor_username=actor_username,
        )
        if not scan["ok"]:
            findings = "; ".join(match["rule_key"] for match in scan.get("matches", [])) or scan.get("error") or "scanner indisponível"
            raise ValueError(f"Ativação bloqueada pela triagem de scripts: {findings}")
    stamp = utc_now_iso()

    existing = conn.execute("SELECT id FROM agent_plugins WHERE name=%s", (clean_name,)).fetchone()
    if existing:
        conn.execute(
            """
            UPDATE agent_plugins
            SET description=%s, source_type=%s,
                target_os=%s, filename=%s, interpreter=%s, script_content=%s, sha256=%s,
                interval_seconds=%s, timeout_seconds=%s, enabled=%s, updated_at=%s
            WHERE id=%s
            """,
            (
                str(description or "").strip()[:400],
                src_clean,
                os_clean,
                clean_file,
                interp_clean,
                raw_text,
                digest,
                interval_clean,
                timeout_clean,
                int(bool(enabled)),
                stamp,
                int(existing["id"]),
            ),
        )
        return int(existing["id"])

    cur = conn.execute(
        """
        INSERT INTO agent_plugins (
            plugin_uid, name, description, source_type,
            target_os, filename, interpreter, script_content, sha256,
            interval_seconds, timeout_seconds, enabled, created_by, created_at, updated_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
        """,
        (
            str(uuid.uuid4()),
            clean_name,
            str(description or "").strip()[:400],
            src_clean,
            os_clean,
            clean_file,
            interp_clean,
            raw_text,
            digest,
            interval_clean,
            timeout_clean,
            int(bool(enabled)),
            str(actor_username or "")[:100],
            stamp,
            stamp,
        ),
    )
    return int(cur.fetchone()["id"])


def delete_agent_plugin(conn: Any, plugin_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM agent_plugins WHERE id=%s", (int(plugin_id),))


def get_plugin_machine_ids(conn: Any, plugin_id: int) -> list[int]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT machine_id FROM machine_agent_plugins WHERE plugin_id=%s ORDER BY machine_id",
        (int(plugin_id),),
    ).fetchall()
    return [int(r["machine_id"]) for r in rows]


def set_plugin_machines(
    conn: Any,
    plugin_id: int,
    machine_ids: list[int],
    *,
    actor_username: str = "",
) -> None:
    ensure_monitoring_schema(conn)
    clean_ids = sorted({int(m) for m in (machine_ids or []) if int(m) > 0})
    if clean_ids:
        placeholders = ",".join(["%s"] * len(clean_ids))
        eligible_rows = conn.execute(
            f"""SELECT m.id FROM app.machines m
                JOIN agent_registrations ar ON ar.machine_id=m.id AND ar.client_id=m.client_id
                WHERE m.monitoring_mode='agent' AND ar.status='active'
                  AND m.id IN ({placeholders}) ORDER BY m.id""",
            clean_ids,
        ).fetchall()
        eligible_ids = {int(row["id"]) for row in eligible_rows}
        invalid_ids = sorted(set(clean_ids) - eligible_ids)
        if invalid_ids:
            raise ValueError("Plugins remotos só podem ser atribuídos a máquinas do mesmo cliente com agente ativo; dispositivos SNMP são monitorados pelo coletor e não executam scripts locais.")
    conn.execute("DELETE FROM machine_agent_plugins WHERE plugin_id=%s", (int(plugin_id),))
    stamp = utc_now_iso()
    for mid in clean_ids:
        conn.execute(
            "INSERT INTO machine_agent_plugins(machine_id, plugin_id, assigned_by, assigned_at) VALUES(%s,%s,%s,%s)",
            (mid, int(plugin_id), str(actor_username or "")[:100], stamp),
        )


def set_machine_plugins(
    conn: Any,
    machine_id: int,
    plugin_ids: list[int],
    *,
    actor_username: str = "",
) -> None:
    clean_ids = sorted({int(p) for p in (plugin_ids or []) if int(p) > 0})
    ensure_monitoring_schema(conn)
    if clean_ids:
        eligible = conn.execute(
            """SELECT 1 FROM app.machines m
               JOIN agent_registrations ar ON ar.machine_id=m.id AND ar.client_id=m.client_id
               WHERE m.id=%s AND m.monitoring_mode='agent' AND ar.status='active'""",
            (int(machine_id),),
        ).fetchone()
        if not eligible:
            raise ValueError("Plugins remotos só podem ser atribuídos a máquinas do mesmo cliente com agente ativo; dispositivos SNMP são monitorados pelo coletor e não executam scripts locais.")
    conn.execute("DELETE FROM machine_agent_plugins WHERE machine_id=%s", (int(machine_id),))
    stamp = utc_now_iso()
    for pid in clean_ids:
        conn.execute(
            "INSERT INTO machine_agent_plugins(machine_id, plugin_id, assigned_by, assigned_at) VALUES(%s,%s,%s,%s)",
            (int(machine_id), pid, str(actor_username or "")[:100], stamp),
        )


def resolve_machine_remote_plugins(conn: Any, machine_id: int) -> list[dict[str, Any]]:
    """Build the signed-reply remote_plugins array for an agent based on its assigned enabled plugins."""
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        """
        SELECT p.id AS plugin_id, p.plugin_uid, p.name, p.filename, p.target_os, p.interpreter,
               p.script_content, p.sha256, p.interval_seconds, p.timeout_seconds
        FROM agent_plugins p
        JOIN machine_agent_plugins m ON m.plugin_id = p.id
        JOIN app.machines host ON host.id=m.machine_id
        JOIN agent_registrations ar ON ar.machine_id=host.id AND ar.client_id=host.client_id
        WHERE m.machine_id=%s AND p.enabled=1
          AND host.monitoring_mode='agent' AND ar.status='active'
        ORDER BY p.id ASC
        """,
        (int(machine_id),),
    ).fetchall()
    specs: list[dict[str, Any]] = []
    for r in rows:
        content_bytes = str(r["script_content"] or "").encode("utf-8")
        from plugin_security import scan_agent_plugin_content
        scan = scan_agent_plugin_content(
            conn, content_bytes, plugin_id=int(r["plugin_id"]),
            plugin_name=str(r["name"] or ""), filename=str(r["filename"] or "plugin.txt"),
            phase="delivery",
        )
        if not scan["ok"]:
            continue
        specs.append({
            "id": str(r["plugin_uid"]),
            "name": str(r["name"]),
            "filename": str(r["filename"]),
            "target_os": str(r["target_os"] or "linux"),
            "interpreter": str(r["interpreter"] or "auto"),
            "content_b64": base64.b64encode(content_bytes).decode("ascii"),
            "sha256": str(r["sha256"]),
            "interval_seconds": int(r["interval_seconds"] or 0),
            "timeout_seconds": int(r["timeout_seconds"] or 10),
        })
    return specs
