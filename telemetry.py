"""Asymmetric per-agent key negotiation, revocation, telemetry storage, and health evaluation."""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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
AGENT_INTERVAL_OPTIONS = (30, 60, 120, 180, 300)
AGENT_INTERVAL_LABELS = {
    30: "30 segundos",
    60: "1 minuto (padrão)",
    120: "2 minutos",
    180: "3 minutos",
    300: "5 minutos",
}
DEFAULT_INTERVAL_SECONDS = 60
DEFAULT_OFFLINE_AFTER_SECONDS = 300
DEFAULT_RETENTION_DAYS = 30
MAX_CLOCK_SKEW_SECONDS = 300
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
    "traffic_light": "Semáforo (Status)",
    "kpi": "Indicador Numérico (KPI)",
}
SYSTEM_METRIC_CATALOG = {
    "cpu_percent": {"label": "CPU (%)", "unit": "%", "max": 100.0},
    "cpu_load_1m": {"label": "Load Average (1m)", "unit": "", "max": 0.0},
    "ram_percent": {"label": "Memória RAM (%)", "unit": "%", "max": 100.0},
    "swap_percent": {"label": "Swap (%)", "unit": "%", "max": 100.0},
    "disk_max_percent": {"label": "Maior uso de Disco (%)", "unit": "%", "max": 100.0},
    "net_rx_bps": {"label": "Rede RX (KB/s)", "unit": "KB/s", "max": 0.0, "scale": 1.0 / 1024.0},
    "net_tx_bps": {"label": "Rede TX (KB/s)", "unit": "KB/s", "max": 0.0, "scale": 1.0 / 1024.0},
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
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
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
    info = f"{PROTOCOL_INFO_PREFIX}|{agent_uuid}|{int(key_generation)}".encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hkdf.derive(shared_secret)


def normalize_thresholds(raw: dict[str, Any] | str | None) -> dict[str, float]:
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
    result = dict(DEFAULT_THRESHOLDS)
    for key, default_val in DEFAULT_THRESHOLDS.items():
        val = data.get(key, default_val)
        try:
            num = float(val)
        except (TypeError, ValueError):
            num = float(default_val)
        if key.startswith(("cpu_", "ram_", "disk_")):
            num = max(1.0, min(100.0, num))
        else:
            num = max(1.0, min(1_000_000.0, num))
        result[key] = num
    for metric in ("cpu", "ram", "disk", "tcp"):
        if result[f"{metric}_crit"] < result[f"{metric}_warn"]:
            result[f"{metric}_crit"] = result[f"{metric}_warn"]
    return result


def resolve_telemetry_db_path(main_db_path: str | Path) -> Path:
    configured = os.getenv("TELEMETRY_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    main = Path(main_db_path)
    return main.with_name(f"{main.stem}_telemetry.sqlite3")


@contextmanager
def open_telemetry_db(main_db_path: str | Path):
    path = resolve_telemetry_db_path(main_db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        if os.name == "posix":
            for candidate in (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        ensure_telemetry_schema(conn)
        yield conn
        conn.commit()
    finally:
        conn.close()


def ensure_monitoring_schema(conn: sqlite3.Connection) -> None:
    """Create additive monitoring & asymmetric key registry tables in main SQLite."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            machine_id INTEGER NOT NULL UNIQUE,
            client_id INTEGER NOT NULL,
            agent_uuid TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending_enrollment'
                CHECK(status IN ('pending_enrollment','active','revoked')),
            key_generation INTEGER NOT NULL DEFAULT 1,
            enrollment_token_hash TEXT NOT NULL DEFAULT '',
            enrollment_expires_at TEXT NOT NULL DEFAULT '',
            server_x25519_priv_encrypted BLOB,
            server_x25519_pub_b64 TEXT NOT NULL DEFAULT '',
            server_ed25519_priv_encrypted BLOB,
            server_ed25519_pub_b64 TEXT NOT NULL DEFAULT '',
            agent_x25519_pub_b64 TEXT NOT NULL DEFAULT '',
            agent_ed25519_pub_b64 TEXT NOT NULL DEFAULT '',
            session_key_encrypted BLOB,
            key_fingerprint TEXT NOT NULL DEFAULT '',
            last_seq INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT NOT NULL DEFAULT '',
            agent_version TEXT NOT NULL DEFAULT '',
            agent_os TEXT NOT NULL DEFAULT '',
            agent_arch TEXT NOT NULL DEFAULT '',
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            offline_after_seconds INTEGER NOT NULL DEFAULT 300,
            thresholds_json TEXT NOT NULL DEFAULT '{}',
            monitored_services_json TEXT NOT NULL DEFAULT '[]',
            monitored_processes_json TEXT NOT NULL DEFAULT '[]',
            snmp_enabled INTEGER NOT NULL DEFAULT 0 CHECK(snmp_enabled IN (0,1)),
            snmp_targets_encrypted BLOB,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            revoked_at TEXT NOT NULL DEFAULT '',
            revoked_by TEXT NOT NULL DEFAULT '',
            revoke_reason TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE,
            FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_reg_client ON agent_registrations(client_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_reg_status ON agent_registrations(status)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS monitoring_dashboards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            page_order INTEGER NOT NULL DEFAULT 0,
            dashboard_type TEXT NOT NULL DEFAULT 'grid' CHECK(dashboard_type IN ('grid','nagvis')),
            layout_json TEXT NOT NULL DEFAULT '[]',
            rotation_enabled INTEGER NOT NULL DEFAULT 1 CHECK(rotation_enabled IN (0,1)),
            rotation_seconds INTEGER NOT NULL DEFAULT 30,
            background_image_b64 TEXT NOT NULL DEFAULT '',
            background_image_mime TEXT NOT NULL DEFAULT '',
            markers_json TEXT NOT NULL DEFAULT '[]',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_mon_dashboards_client ON monitoring_dashboards(client_id, page_order, id)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snmp_mib_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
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
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plugin_uid TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            source_type TEXT NOT NULL DEFAULT 'custom_script'
                CHECK(source_type IN ('builtin_synapse','mkp_import','custom_script')),
            mkp_package_name TEXT NOT NULL DEFAULT '',
            mkp_version TEXT NOT NULL DEFAULT '',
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
            FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE,
            FOREIGN KEY (plugin_id) REFERENCES agent_plugins(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_map_plugin ON machine_agent_plugins(plugin_id)")

    # Safe migration for existing DBs created before source_type='builtin_synapse'
    ap_ddl_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='agent_plugins'"
    ).fetchone()
    ap_ddl = str(ap_ddl_row[0] if ap_ddl_row else "")
    if ap_ddl and "builtin_synapse" not in ap_ddl:
        fk_state = conn.execute("PRAGMA foreign_keys").fetchone()
        fk_was_on = bool(fk_state and int(fk_state[0]) == 1)
        if fk_was_on:
            conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute(
                """
                CREATE TABLE agent_plugins_v2 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plugin_uid TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL DEFAULT 'custom_script'
                        CHECK(source_type IN ('builtin_synapse','mkp_import','custom_script')),
                    mkp_package_name TEXT NOT NULL DEFAULT '',
                    mkp_version TEXT NOT NULL DEFAULT '',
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
            conn.execute(
                """
                INSERT INTO agent_plugins_v2 (
                    id, plugin_uid, name, description, source_type, mkp_package_name, mkp_version,
                    target_os, filename, interpreter, script_content, sha256,
                    interval_seconds, timeout_seconds, enabled, created_by, created_at, updated_at
                )
                SELECT
                    id, plugin_uid, name, description,
                    CASE
                        WHEN source_type IN ('builtin_synapse','mkp_import','custom_script') THEN source_type
                        WHEN source_type LIKE 'builtin_%' THEN 'builtin_synapse'
                        ELSE 'custom_script'
                    END,
                    mkp_package_name, mkp_version,
                    target_os, filename, interpreter, script_content, sha256,
                    interval_seconds, timeout_seconds, enabled, created_by, created_at, updated_at
                FROM agent_plugins
                """
            )
            conn.execute("DROP TABLE agent_plugins")
            conn.execute("ALTER TABLE agent_plugins_v2 RENAME TO agent_plugins")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_plugins_os ON agent_plugins(target_os, enabled)")
        finally:
            if fk_was_on:
                conn.execute("PRAGMA foreign_keys = ON")

    # Additive columns on agent_registrations and machines (preserving existing operational data)
    ar_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_registrations)").fetchall()}
    if "monitoring_rules_json" not in ar_cols:
        conn.execute("ALTER TABLE agent_registrations ADD COLUMN monitoring_rules_json TEXT NOT NULL DEFAULT '{}'")

    m_cols = {r[1] for r in conn.execute("PRAGMA table_info(machines)").fetchall()}
    if m_cols:
        if "monitoring_mode" not in m_cols:
            conn.execute("ALTER TABLE machines ADD COLUMN monitoring_mode TEXT NOT NULL DEFAULT 'none'")
        if "snmp_collector_machine_id" not in m_cols:
            conn.execute("ALTER TABLE machines ADD COLUMN snmp_collector_machine_id INTEGER")
        if "snmp_config_encrypted" not in m_cols:
            conn.execute("ALTER TABLE machines ADD COLUMN snmp_config_encrypted BLOB")
        conn.execute(
            "UPDATE machines SET monitoring_mode='agent' WHERE monitoring_mode='none' AND id IN (SELECT machine_id FROM agent_registrations)"
        )


def ensure_telemetry_schema(tconn: sqlite3.Connection) -> None:
    """Create separate telemetry SQLite tables for time-series, latest snapshot, hardware inventory and SNMP."""
    tconn.executescript(
        """
        CREATE TABLE IF NOT EXISTS telemetry_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            collected_at TEXT NOT NULL,
            overall_status TEXT NOT NULL DEFAULT 'OK',
            cpu_percent REAL NOT NULL DEFAULT 0,
            cpu_load_1m REAL NOT NULL DEFAULT 0,
            ram_percent REAL NOT NULL DEFAULT 0,
            ram_used_bytes INTEGER NOT NULL DEFAULT 0,
            ram_total_bytes INTEGER NOT NULL DEFAULT 0,
            swap_percent REAL NOT NULL DEFAULT 0,
            disk_max_percent REAL NOT NULL DEFAULT 0,
            net_rx_bps REAL NOT NULL DEFAULT 0,
            net_tx_bps REAL NOT NULL DEFAULT 0,
            tcp_established INTEGER NOT NULL DEFAULT 0,
            tcp_listen INTEGER NOT NULL DEFAULT 0,
            tcp_time_wait INTEGER NOT NULL DEFAULT 0,
            tcp_close_wait INTEGER NOT NULL DEFAULT 0,
            tcp_total INTEGER NOT NULL DEFAULT 0,
            process_count INTEGER NOT NULL DEFAULT 0,
            services_failed INTEGER NOT NULL DEFAULT 0,
            uptime_seconds INTEGER NOT NULL DEFAULT 0,
            alerts_json TEXT NOT NULL DEFAULT '[]'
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
            cpu_percent REAL NOT NULL DEFAULT 0,
            cpu_load_1m REAL NOT NULL DEFAULT 0,
            ram_percent REAL NOT NULL DEFAULT 0,
            ram_used_bytes INTEGER NOT NULL DEFAULT 0,
            ram_total_bytes INTEGER NOT NULL DEFAULT 0,
            swap_percent REAL NOT NULL DEFAULT 0,
            disk_max_percent REAL NOT NULL DEFAULT 0,
            net_rx_bps REAL NOT NULL DEFAULT 0,
            net_tx_bps REAL NOT NULL DEFAULT 0,
            tcp_established INTEGER NOT NULL DEFAULT 0,
            tcp_listen INTEGER NOT NULL DEFAULT 0,
            tcp_time_wait INTEGER NOT NULL DEFAULT 0,
            tcp_close_wait INTEGER NOT NULL DEFAULT 0,
            tcp_total INTEGER NOT NULL DEFAULT 0,
            process_count INTEGER NOT NULL DEFAULT 0,
            services_failed INTEGER NOT NULL DEFAULT 0,
            uptime_seconds INTEGER NOT NULL DEFAULT 0,
            alerts_json TEXT NOT NULL DEFAULT '[]',
            payload_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_latest_client ON telemetry_latest(client_id);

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
            ram_total_bytes INTEGER NOT NULL DEFAULT 0,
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
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            collector_machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            target_name TEXT NOT NULL,
            target_host TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OK',
            error_message TEXT NOT NULL DEFAULT '',
            sys_name TEXT NOT NULL DEFAULT '',
            sys_descr TEXT NOT NULL DEFAULT '',
            sys_uptime_seconds INTEGER NOT NULL DEFAULT 0,
            cpu_percent REAL,
            ram_percent REAL,
            interfaces_up INTEGER NOT NULL DEFAULT 0,
            interfaces_down INTEGER NOT NULL DEFAULT 0,
            interfaces_json TEXT NOT NULL DEFAULT '[]',
            extra_oids_json TEXT NOT NULL DEFAULT '{}',
            collected_at TEXT NOT NULL,
            UNIQUE(collector_machine_id, target_name)
        );
        CREATE INDEX IF NOT EXISTS idx_snmp_latest_client ON snmp_latest(client_id);

        CREATE TABLE IF NOT EXISTS snmp_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            collector_machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            target_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OK',
            sys_uptime_seconds INTEGER NOT NULL DEFAULT 0,
            cpu_percent REAL,
            ram_percent REAL,
            interfaces_up INTEGER NOT NULL DEFAULT 0,
            interfaces_down INTEGER NOT NULL DEFAULT 0,
            collected_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_snmp_samples_target_time
            ON snmp_samples(collector_machine_id, target_name, collected_at DESC);

        CREATE TABLE IF NOT EXISTS telemetry_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            previous_status TEXT NOT NULL DEFAULT '',
            new_status TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_telemetry_events_machine_time
            ON telemetry_events(machine_id, created_at DESC);
        """
    )
    sl_cols = {r[1] for r in tconn.execute("PRAGMA table_info(snmp_latest)").fetchall()}
    if "target_machine_id" not in sl_cols:
        tconn.execute("ALTER TABLE snmp_latest ADD COLUMN target_machine_id INTEGER")
    ss_cols = {r[1] for r in tconn.execute("PRAGMA table_info(snmp_samples)").fetchall()}
    if "target_machine_id" not in ss_cols:
        tconn.execute("ALTER TABLE snmp_samples ADD COLUMN target_machine_id INTEGER")
    tconn.execute("CREATE INDEX IF NOT EXISTS idx_snmp_latest_target_machine ON snmp_latest(target_machine_id)")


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
            "community": str(item.get("community", "") or "").strip()[:128] if version in ("v1", "v2c") else "",
            "v3_username": str(item.get("v3_username", "") or "").strip()[:128] if version == "v3" else "",
            "v3_security_level": sec_level if version == "v3" else "",
            "v3_auth_protocol": auth_proto if version == "v3" and sec_level != "noAuthNoPriv" else "",
            "v3_auth_password": str(item.get("v3_auth_password", "") or "").strip()[:128] if version == "v3" and sec_level != "noAuthNoPriv" else "",
            "v3_priv_protocol": priv_proto if version == "v3" and sec_level == "authPriv" else "",
            "v3_priv_password": str(item.get("v3_priv_password", "") or "").strip()[:128] if version == "v3" and sec_level == "authPriv" else "",
            "extra_oids": item.get("extra_oids") if isinstance(item.get("extra_oids"), dict) else {},
            "mib_profile_ids": sorted({int(pid) for pid in (item.get("mib_profile_ids") or []) if str(pid).isdigit()}),
            "target_machine_id": int(item["target_machine_id"]) if item.get("target_machine_id") not in (None, "", 0) else None,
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

    default_metrics = {
        "cpu": True,
        "ram": True,
        "disks": True,
        "tcp": True,
        "network": True,
        "services": True,
        "processes": True,
    }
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

    return {
        "metrics": metrics,
        "service_rules": service_rules,
        "disk_rules": disk_rules,
        "process_rules": process_rules,
        "critical_disk_mount": critical_disk_mount,
        "traffic_light_item": traffic_light_item,
    }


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
    disks = [d for d in (payload.get("disks") or []) if isinstance(d, dict)]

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
        mp = str(chosen.get("mountpoint") or chosen.get("device") or "?").strip()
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
    conn: sqlite3.Connection,
    machine_id: int,
    *,
    critical_disk_mount: str | None = None,
    traffic_light_item: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Update per-machine UI/monitoring preferences inside monitoring_rules_json without touching keys."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=?",
        (int(machine_id),),
    ).fetchone()
    if not row:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    rules = normalize_monitoring_rules(row["monitoring_rules_json"])
    if critical_disk_mount is not None:
        rules["critical_disk_mount"] = str(critical_disk_mount).strip()[:160]
    if traffic_light_item is not None:
        rules["traffic_light_item"] = traffic_light_item
    rules = normalize_monitoring_rules(rules)
    conn.execute(
        "UPDATE agent_registrations SET monitoring_rules_json=?, updated_at=? WHERE machine_id=?",
        (json.dumps(rules, separators=(",", ":")), utc_now_iso(), int(machine_id)),
    )
    return rules


def provision_agent_registration(
    conn: sqlite3.Connection,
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
        "SELECT id, client_id, name FROM machines WHERE id=?",
        (int(machine_id),),
    ).fetchone()
    if not machine:
        raise ValueError("Máquina não encontrada.")
    existing = conn.execute(
        "SELECT * FROM agent_registrations WHERE machine_id=?",
        (int(machine_id),),
    ).fetchone()
    if existing:
        raise ValueError("Esta máquina já possui registro de agente. Use a opção de revogar e reemitir chave.")
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_enrollment_token(raw_token)
    stamp = utc_now_iso()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=max(1, min(168, int(token_ttl_hours))))
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    agent_uuid = str(uuid.uuid4())
    interval_clean = max(15, min(3600, int(interval_seconds)))
    offline_clean = max(interval_clean * 2, min(86400, int(offline_after_seconds)))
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
        ) VALUES (?,?,?,'pending_enrollment',1,?,?,?,?,?,?,?,?,?,?,?)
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
    conn.execute("UPDATE machines SET monitoring_mode='agent', snmp_collector_machine_id=NULL WHERE id=?", (int(machine["id"]),))
    return {
        "machine_id": int(machine["id"]),
        "client_id": int(machine["client_id"]),
        "agent_uuid": agent_uuid,
        "key_generation": 1,
        "enrollment_token": raw_token,
        "enrollment_expires_at": expires_at,
    }


def update_agent_policy(
    conn: sqlite3.Connection,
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
    interval_clean = max(15, min(3600, int(interval_seconds)))
    offline_clean = max(interval_clean * 2, min(86400, int(offline_after_seconds)))
    thresholds_clean = normalize_thresholds(thresholds)
    services_clean = sorted({str(s).strip() for s in monitored_services if str(s).strip()})
    processes_clean = sorted({str(p).strip() for p in monitored_processes if str(p).strip()})
    snmp_blob = encrypt_snmp_targets(fernet, snmp_targets) if snmp_targets else None
    if monitoring_rules is not None:
        # Preserve per-machine UI preferences (critical_disk_mount, traffic_light_item)
        # unless explicitly passed in monitoring_rules.
        existing_row = conn.execute(
            "SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=?",
            (int(machine_id),),
        ).fetchone()
        existing_rules = normalize_monitoring_rules(existing_row["monitoring_rules_json"] if existing_row else "{}")
        merged_input = dict(monitoring_rules) if isinstance(monitoring_rules, dict) else {}
        if "critical_disk_mount" not in merged_input and existing_rules.get("critical_disk_mount"):
            merged_input["critical_disk_mount"] = existing_rules["critical_disk_mount"]
        if "traffic_light_item" not in merged_input and existing_rules.get("traffic_light_item"):
            merged_input["traffic_light_item"] = existing_rules["traffic_light_item"]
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
            SET interval_seconds=?, offline_after_seconds=?, thresholds_json=?,
                monitored_services_json=?, monitored_processes_json=?,
                snmp_enabled=?, snmp_targets_encrypted=?, monitoring_rules_json=?, updated_at=?
            WHERE machine_id=?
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
            SET interval_seconds=?, offline_after_seconds=?, thresholds_json=?,
                monitored_services_json=?, monitored_processes_json=?,
                snmp_enabled=?, snmp_targets_encrypted=?, updated_at=?
            WHERE machine_id=?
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


def list_snmp_collector_agents(
    conn: sqlite3.Connection,
    *,
    client_id: int | None = None,
    exclude_machine_id: int | None = None,
) -> list[dict[str, Any]]:
    """List machines with an agent enabled as SNMP collector, including linked SNMP machine counts."""
    ensure_monitoring_schema(conn)
    m_cols = {r[1] for r in conn.execute("PRAGMA table_info(machines)").fetchall()}
    ip_expr = "m.ip_address" if "ip_address" in m_cols else "'' AS ip_address"
    query = f"""
        SELECT ar.machine_id, ar.client_id, ar.status, ar.agent_uuid, ar.last_seen_at,
               m.name AS machine_name, m.client_machine_number, {ip_expr},
               COALESCE(NULLIF(c.company,''), c.name) AS client_label,
               (SELECT COUNT(*) FROM machines sm WHERE sm.monitoring_mode='snmp' AND sm.snmp_collector_machine_id=ar.machine_id) AS snmp_machines_count
        FROM agent_registrations ar
        JOIN machines m ON m.id = ar.machine_id
        JOIN clients c ON c.id = ar.client_id
        WHERE ar.snmp_enabled = 1 AND ar.status <> 'revoked'
    """
    params: list[Any] = []
    if client_id is not None:
        query += " AND ar.client_id = ?"
        params.append(int(client_id))
    if exclude_machine_id is not None:
        query += " AND ar.machine_id <> ?"
        params.append(int(exclude_machine_id))
    query += " ORDER BY client_label COLLATE NOCASE, m.name COLLATE NOCASE"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def decrypt_machine_snmp_config(fernet: Fernet, blob: bytes | None) -> dict[str, Any]:
    items = decrypt_snmp_targets(fernet, blob)
    return items[0] if items else {}


def configure_machine_monitoring(
    conn: sqlite3.Connection,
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
    m_cols = {r[1] for r in conn.execute("PRAGMA table_info(machines)").fetchall()}
    ip_expr = "ip_address" if "ip_address" in m_cols else "'' AS ip_address"
    machine = conn.execute(
        f"SELECT id, client_id, name, {ip_expr} FROM machines WHERE id=?",
        (int(machine_id),),
    ).fetchone()
    if not machine:
        raise ValueError("Máquina não encontrada.")

    result: dict[str, Any] = {"machine_id": int(machine_id), "monitoring_mode": mode}
    if mode == "none":
        conn.execute(
            "UPDATE machines SET monitoring_mode='none', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE id=?",
            (int(machine_id),),
        )
        existing = conn.execute("SELECT id, status FROM agent_registrations WHERE machine_id=?", (int(machine_id),)).fetchone()
        if existing and existing["status"] != "revoked":
            revoke_agent_keys(conn, int(machine_id), actor_username=actor_username or "system", reason="Monitoramento desativado no cadastro da máquina")
        return result

    if mode == "agent":
        conn.execute(
            "UPDATE machines SET monitoring_mode='agent', snmp_collector_machine_id=NULL, snmp_config_encrypted=NULL WHERE id=?",
            (int(machine_id),),
        )
        existing = conn.execute("SELECT id FROM agent_registrations WHERE machine_id=?", (int(machine_id),)).fetchone()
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
                "UPDATE agent_registrations SET snmp_enabled=?, updated_at=? WHERE machine_id=?",
                (int(bool(is_snmp_collector)), utc_now_iso(), int(machine_id)),
            )
        return result

    # mode == 'snmp'
    if not snmp_collector_machine_id:
        raise ValueError("Selecione qual agente coletor SNMP fará a coleta desta máquina.")
    if int(snmp_collector_machine_id) == int(machine_id):
        raise ValueError("Uma máquina monitorada apenas por SNMP não pode ser coletor de si mesma.")
    collector = conn.execute(
        "SELECT machine_id, client_id, snmp_enabled, status FROM agent_registrations WHERE machine_id=?",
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
        "UPDATE machines SET monitoring_mode='snmp', snmp_collector_machine_id=?, snmp_config_encrypted=? WHERE id=?",
        (int(snmp_collector_machine_id), blob, int(machine_id)),
    )
    result["snmp_collector_machine_id"] = int(snmp_collector_machine_id)
    return result


def resolve_effective_collector_snmp_targets(
    conn: sqlite3.Connection,
    fernet: Fernet,
    collector_machine_id: int,
) -> list[dict[str, Any]]:
    """Build full SNMP targets list pushed to an agent collector: manual targets + all SNMP machines assigned to it."""
    ensure_monitoring_schema(conn)
    reg = conn.execute(
        "SELECT client_id, snmp_enabled, snmp_targets_encrypted FROM agent_registrations WHERE machine_id=?",
        (int(collector_machine_id),),
    ).fetchone()
    if not reg or not reg["snmp_enabled"]:
        return []
    combined: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    # 1. Machines assigned to this collector via machines.monitoring_mode = 'snmp'
    m_cols = {r[1] for r in conn.execute("PRAGMA table_info(machines)").fetchall()}
    ip_expr = "ip_address" if "ip_address" in m_cols else "'' AS ip_address"
    assigned_rows = conn.execute(
        f"""
        SELECT id, name, {ip_expr}, snmp_config_encrypted
        FROM machines
        WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=? AND client_id=?
        ORDER BY name COLLATE NOCASE, id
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


def revoke_agent_keys(
    conn: sqlite3.Connection,
    machine_id: int,
    *,
    actor_username: str,
    reason: str = "",
) -> dict[str, Any]:
    """Immediately revoke an agent's asymmetric and session keys."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT id, agent_uuid, key_generation, status FROM agent_registrations WHERE machine_id=?",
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
            revoked_at=?,
            revoked_by=?,
            revoke_reason=?,
            updated_at=?
        WHERE machine_id=?
        """,
        (stamp, str(actor_username)[:100], str(reason or "Revogação manual pelo administrador")[:300], stamp, int(machine_id)),
    )
    return {
        "machine_id": int(machine_id),
        "agent_uuid": row["agent_uuid"],
        "key_generation": int(row["key_generation"]),
        "status": "revoked",
    }


def reissue_agent_enrollment(
    conn: sqlite3.Connection,
    machine_id: int,
    *,
    actor_username: str,
    reason: str = "Reinstalação da máquina / rotação de chaves",
    token_ttl_hours: int = 24,
) -> dict[str, Any]:
    """Revoke old keys, bump key_generation, and issue a fresh one-time enrollment token."""
    ensure_monitoring_schema(conn)
    row = conn.execute(
        "SELECT id, client_id, agent_uuid, key_generation FROM agent_registrations WHERE machine_id=?",
        (int(machine_id),),
    ).fetchone()
    if not row:
        raise ValueError("Registro de agente não encontrado para esta máquina.")
    new_generation = int(row["key_generation"]) + 1
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_enrollment_token(raw_token)
    stamp = utc_now_iso()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=max(1, min(168, int(token_ttl_hours))))
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        """
        UPDATE agent_registrations
        SET status='pending_enrollment',
            key_generation=?,
            enrollment_token_hash=?,
            enrollment_expires_at=?,
            server_x25519_priv_encrypted=NULL,
            server_x25519_pub_b64='',
            server_ed25519_priv_encrypted=NULL,
            server_ed25519_pub_b64='',
            agent_x25519_pub_b64='',
            agent_ed25519_pub_b64='',
            session_key_encrypted=NULL,
            key_fingerprint='',
            last_seq=0,
            revoked_at=?,
            revoked_by=?,
            revoke_reason=?,
            updated_at=?
        WHERE machine_id=?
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
    conn: sqlite3.Connection,
    fernet: Fernet,
    request_body: dict[str, Any],
) -> dict[str, Any]:
    """Perform first-connection asymmetric X25519+Ed25519 negotiation for a single agent."""
    ensure_monitoring_schema(conn)
    token = str(request_body.get("enrollment_token", "") or "").strip()
    if len(token) < 16:
        raise PermissionError("Token de pareamento ausente ou inválido.")
    token_hash = hash_enrollment_token(token)
    candidates = conn.execute(
        "SELECT * FROM agent_registrations WHERE status='pending_enrollment' AND enrollment_token_hash<>''"
    ).fetchall()
    matched = None
    for row in candidates:
        if hmac.compare_digest(str(row["enrollment_token_hash"]), token_hash):
            matched = row
            break
    if not matched:
        raise PermissionError("Token de pareamento inválido, já utilizado ou revogado.")
    expires_dt = parse_iso_utc(matched["enrollment_expires_at"])
    if not expires_dt or datetime.now(timezone.utc) > expires_dt:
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
    salt = hashlib.sha256(f"{token_hash}|{key_generation}".encode("utf-8")).digest()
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

    sign_payload = f"enroll|{agent_uuid}|{key_generation}|{server_x25519_pub_b64}|{salt_b64}|{interval_seconds}".encode("utf-8")
    signature_b64 = _b64encode(server_ed25519_priv.sign(sign_payload))

    stamp = utc_now_iso()
    conn.execute(
        """
        UPDATE agent_registrations
        SET status='active',
            enrollment_token_hash='',
            enrollment_expires_at='',
            server_x25519_priv_encrypted=?,
            server_x25519_pub_b64=?,
            server_ed25519_priv_encrypted=?,
            server_ed25519_pub_b64=?,
            agent_x25519_pub_b64=?,
            agent_ed25519_pub_b64=?,
            session_key_encrypted=?,
            key_fingerprint=?,
            interval_seconds=?,
            last_seq=0,
            last_seen_at=?,
            agent_version=?,
            agent_os=?,
            agent_arch=?,
            updated_at=?
        WHERE id=?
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
    enabled_metrics = rules["metrics"]

    def raise_level(level: str, code: str, message: str):
        nonlocal overall
        alerts.append({"level": level, "code": code, "message": message})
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

    if enabled_metrics.get("cpu", True):
        if cpu_pct >= thresholds["cpu_crit"]:
            raise_level("CRIT", "cpu_high", f"CPU crítica em {cpu_pct:.1f}% (>= {thresholds['cpu_crit']:.0f}%).")
        elif cpu_pct >= thresholds["cpu_warn"]:
            raise_level("WARN", "cpu_warn", f"CPU elevada em {cpu_pct:.1f}% (>= {thresholds['cpu_warn']:.0f}%).")

    if enabled_metrics.get("ram", True):
        if ram_pct >= thresholds["ram_crit"]:
            raise_level("CRIT", "ram_high", f"Memória RAM crítica em {ram_pct:.1f}% (>= {thresholds['ram_crit']:.0f}%).")
        elif ram_pct >= thresholds["ram_warn"]:
            raise_level("WARN", "ram_warn", f"Memória RAM elevada em {ram_pct:.1f}% (>= {thresholds['ram_warn']:.0f}%).")

    disk_rule_map = {dr["mountpoint"]: dr for dr in rules["disk_rules"]}
    if enabled_metrics.get("disks", True):
        for disk in disks:
            if not isinstance(disk, dict):
                continue
            dpct = float(disk.get("percent", 0) or 0)
            mount = str(disk.get("mountpoint", disk.get("device", "?")) or "?")
            drule = disk_rule_map.get(mount)
            if drule and not drule["enabled"]:
                continue
            d_warn = drule["warn"] if drule else thresholds["disk_warn"]
            d_crit = drule["crit"] if drule else thresholds["disk_crit"]
            d_sev = drule["severity"] if drule else "CRIT"
            if d_sev == "INFO":
                continue
            if dpct >= d_crit:
                raise_level("WARN" if d_sev == "WARN" else "CRIT", f"disk_high:{mount}", f"Disco {mount} crítico em {dpct:.1f}% (>= {d_crit:.0f}%).")
            elif dpct >= d_warn:
                raise_level("WARN", f"disk_warn:{mount}", f"Disco {mount} elevado em {dpct:.1f}% (>= {d_warn:.0f}%).")

    if enabled_metrics.get("tcp", True):
        if tcp_total >= thresholds["tcp_crit"]:
            raise_level("CRIT", "tcp_high", f"Conexões TCP críticas: {tcp_total} (>= {int(thresholds['tcp_crit'])}).")
        elif tcp_total >= thresholds["tcp_warn"]:
            raise_level("WARN", "tcp_warn", f"Conexões TCP elevadas: {tcp_total} (>= {int(thresholds['tcp_warn'])}).")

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
                    raise_level(sev, f"svc_missing:{req_svc}", f"Serviço monitorado '{req_svc}' não encontrado.")
            elif found[1] not in ("running", "active", "ok"):
                if sev != "INFO":
                    failed_services += 1
                    raise_level(sev, f"svc_down:{found[0]}", f"Serviço monitorado '{found[0]}' está {found[1] or 'inativo'}.")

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
                raise_level(sev, f"proc_down:{req_proc}", f"Processo obrigatório '{req_proc}' não está em execução.")

    for target in payload.get("snmp_results") or []:
        if not isinstance(target, dict):
            continue
        t_status = str(target.get("status", "OK") or "OK").upper()
        t_name = str(target.get("name", target.get("host", "SNMP")) or "SNMP")
        if t_status == "CRIT":
            raise_level("CRIT", f"snmp_crit:{t_name}", f"Dispositivo SNMP '{t_name}': {target.get('error') or 'falha crítica'}.")
        elif t_status == "WARN":
            raise_level("WARN", f"snmp_warn:{t_name}", f"Dispositivo SNMP '{t_name}': {target.get('error') or 'alerta'}.")

    for pl in payload.get("local_plugins") or []:
        if not isinstance(pl, dict):
            continue
        pl_name = str(pl.get("name", "") or "").strip()
        if not pl_name:
            continue
        pl_status = str(pl.get("status", "OK") or "OK").upper()
        pl_summary = str(pl.get("summary", "") or "").strip()[:240]
        if pl_status == "CRIT":
            raise_level("CRIT", f"plugin_crit:{pl_name}", f"Plugin '{pl_name}': {pl_summary or 'estado crítico'}.")
        elif pl_status == "WARN":
            raise_level("WARN", f"plugin_warn:{pl_name}", f"Plugin '{pl_name}': {pl_summary or 'alerta'}.")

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


def ingest_encrypted_telemetry(
    main_conn: sqlite3.Connection,
    telemetry_conn: sqlite3.Connection,
    fernet: Fernet,
    envelope: dict[str, Any],
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Authenticate Ed25519 signature, decrypt per-agent AES-256-GCM payload, store telemetry, and return encrypted config reply."""
    ensure_monitoring_schema(main_conn)
    ensure_telemetry_schema(telemetry_conn)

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
        "SELECT * FROM agent_registrations WHERE agent_uuid=?",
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
        raise PermissionError("timestamp_out_of_window")
    if seq <= int(reg["last_seq"]):
        raise PermissionError("replay_detected")

    agent_ed25519_pub = Ed25519PublicKey.from_public_bytes(_b64decode(reg["agent_ed25519_pub_b64"], expected_len=32))
    signature = _b64decode(signature_b64, expected_len=64)
    sign_msg = f"{agent_uuid}|{key_generation}|{seq}|{ts}|{nonce_b64}|{ciphertext_b64}".encode("utf-8")
    try:
        agent_ed25519_pub.verify(signature, sign_msg)
    except InvalidSignature as exc:
        raise PermissionError("invalid_signature") from exc

    session_key = fernet.decrypt(reg["session_key_encrypted"])
    nonce = _b64decode(nonce_b64, expected_len=12)
    ciphertext = _b64decode(ciphertext_b64)
    aad = f"{agent_uuid}|{key_generation}|{seq}|{ts}".encode("utf-8")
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

    thresholds = normalize_thresholds(reg["thresholds_json"])
    monitored_services = json.loads(reg["monitored_services_json"] or "[]")
    monitored_processes = json.loads(reg["monitored_processes_json"] or "[]")
    monitoring_rules = normalize_monitoring_rules(reg["monitoring_rules_json"] if "monitoring_rules_json" in reg.keys() else "{}")
    overall_status, alerts, summary = evaluate_telemetry_health(
        payload, thresholds, monitored_services, monitored_processes, monitoring_rules=monitoring_rules
    )

    received_at = utc_now_iso()
    collected_at = str(payload.get("collected_at", "") or "").strip()
    if not parse_iso_utc(collected_at):
        collected_at = received_at

    machine_id = int(reg["machine_id"])
    client_id = int(reg["client_id"])

    prev_row = telemetry_conn.execute(
        "SELECT overall_status FROM telemetry_latest WHERE machine_id=?",
        (machine_id,),
    ).fetchone()
    previous_status = str(prev_row["overall_status"]) if prev_row else ""
    if previous_status != overall_status:
        event_summary = "; ".join(item["message"] for item in alerts[:3]) or "Todos os indicadores dentro dos limites."
        telemetry_conn.execute(
            "INSERT INTO telemetry_events(machine_id, client_id, previous_status, new_status, summary, created_at) VALUES(?,?,?,?,?,?)",
            (machine_id, client_id, previous_status, overall_status, event_summary[:500], received_at),
        )

    alerts_json = json.dumps(alerts, separators=(",", ":"))
    telemetry_conn.execute(
        """
        INSERT INTO telemetry_samples (
            machine_id, client_id, collected_at, overall_status,
            cpu_percent, cpu_load_1m, ram_percent, ram_used_bytes, ram_total_bytes, swap_percent,
            disk_max_percent, net_rx_bps, net_tx_bps,
            tcp_established, tcp_listen, tcp_time_wait, tcp_close_wait, tcp_total,
            process_count, services_failed, uptime_seconds, alerts_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            machine_id, client_id, collected_at, overall_status,
            summary["cpu_percent"], summary["cpu_load_1m"], summary["ram_percent"],
            summary["ram_used_bytes"], summary["ram_total_bytes"], summary["swap_percent"],
            summary["disk_max_percent"], summary["net_rx_bps"], summary["net_tx_bps"],
            summary["tcp_established"], summary["tcp_listen"], summary["tcp_time_wait"],
            summary["tcp_close_wait"], summary["tcp_total"], summary["process_count"],
            summary["services_failed"], summary["uptime_seconds"], alerts_json,
        ),
    )

    telemetry_conn.execute(
        """
        INSERT INTO telemetry_latest (
            machine_id, client_id, agent_uuid, collected_at, received_at, overall_status,
            cpu_percent, cpu_load_1m, ram_percent, ram_used_bytes, ram_total_bytes, swap_percent,
            disk_max_percent, net_rx_bps, net_tx_bps,
            tcp_established, tcp_listen, tcp_time_wait, tcp_close_wait, tcp_total,
            process_count, services_failed, uptime_seconds, alerts_json, payload_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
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
        """,
        (
            machine_id, client_id, agent_uuid, collected_at, received_at, overall_status,
            summary["cpu_percent"], summary["cpu_load_1m"], summary["ram_percent"],
            summary["ram_used_bytes"], summary["ram_total_bytes"], summary["swap_percent"],
            summary["disk_max_percent"], summary["net_rx_bps"], summary["net_tx_bps"],
            summary["tcp_established"], summary["tcp_listen"], summary["tcp_time_wait"],
            summary["tcp_close_wait"], summary["tcp_total"], summary["process_count"],
            summary["services_failed"], summary["uptime_seconds"], alerts_json,
            json.dumps(payload, separators=(",", ":")),
        ),
    )

    hw = payload.get("hardware")
    if isinstance(hw, dict) and hw:
        telemetry_conn.execute(
            """
            INSERT INTO hardware_inventory (
                machine_id, client_id, hostname, manufacturer, model, serial_number, bios_version,
                cpu_model, cpu_cores, cpu_threads, architecture, ram_total_bytes,
                os_name, os_version, kernel_version, virtualization_system, virtualization_role,
                disks_json, nics_json, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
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
                int(hw.get("cpu_cores", 0) or 0),
                int(hw.get("cpu_threads", 0) or 0),
                str(hw.get("architecture", "") or "")[:60],
                int(hw.get("ram_total_bytes", summary["ram_total_bytes"]) or 0),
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

    snmp_transitions: list[dict[str, Any]] = []
    for snmp in payload.get("snmp_results") or []:
        if not isinstance(snmp, dict):
            continue
        t_name = str(snmp.get("name", "") or "").strip()[:100]
        t_host = str(snmp.get("host", "") or "").strip()[:255]
        if not t_name or not t_host:
            continue
        t_status = str(snmp.get("status", "OK") or "OK").upper()
        if t_status not in ("OK", "WARN", "CRIT"):
            t_status = "WARN"
        prev_snmp = telemetry_conn.execute(
            "SELECT status FROM snmp_latest WHERE collector_machine_id=? AND target_name=?",
            (machine_id, t_name),
        ).fetchone()
        prev_snmp_status = str(prev_snmp["status"]) if prev_snmp else ""
        if prev_snmp_status != t_status:
            snmp_transitions.append({
                "target_name": t_name,
                "target_host": t_host,
                "previous_status": prev_snmp_status,
                "new_status": t_status,
                "error": str(snmp.get("error", "") or "")[:300],
            })
        ifaces = snmp.get("interfaces") if isinstance(snmp.get("interfaces"), list) else []
        if_up = sum(1 for i in ifaces if isinstance(i, dict) and str(i.get("oper_status", "")).lower() == "up")
        if_down = sum(1 for i in ifaces if isinstance(i, dict) and str(i.get("oper_status", "")).lower() != "up")
        cpu_s = snmp.get("cpu_percent")
        ram_s = snmp.get("ram_percent")
        target_mid = snmp.get("target_machine_id")
        try:
            target_mid_int = int(target_mid) if target_mid not in (None, "", 0) else None
        except (TypeError, ValueError):
            target_mid_int = None
        telemetry_conn.execute(
            """
            INSERT INTO snmp_latest (
                collector_machine_id, client_id, target_machine_id, target_name, target_host, status, error_message,
                sys_name, sys_descr, sys_uptime_seconds, cpu_percent, ram_percent,
                interfaces_up, interfaces_down, interfaces_json, extra_oids_json, collected_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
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
            """,
            (
                machine_id, client_id, target_mid_int, t_name, t_host, t_status,
                str(snmp.get("error", "") or "")[:400],
                str(snmp.get("sys_name", "") or "")[:200],
                str(snmp.get("sys_descr", "") or "")[:500],
                int(snmp.get("sys_uptime_seconds", 0) or 0),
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
                interfaces_up, interfaces_down, collected_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                machine_id, client_id, target_mid_int, t_name, t_status,
                int(snmp.get("sys_uptime_seconds", 0) or 0),
                float(cpu_s) if cpu_s is not None else None,
                float(ram_s) if ram_s is not None else None,
                if_up, if_down, collected_at,
            ),
        )

    if seq % 20 == 0 and retention_days > 0:
        prune_old_telemetry(telemetry_conn, retention_days=retention_days)

    main_conn.execute(
        """
        UPDATE agent_registrations
        SET last_seq=?, last_seen_at=?, agent_version=COALESCE(NULLIF(?,''), agent_version),
            agent_os=COALESCE(NULLIF(?,''), agent_os),
            agent_arch=COALESCE(NULLIF(?,''), agent_arch),
            updated_at=?
        WHERE id=?
        """,
        (
            seq,
            received_at,
            str(payload.get("agent_version", "") or "")[:40],
            str(payload.get("os", "") or "")[:40],
            str(payload.get("arch", "") or "")[:40],
            received_at,
            int(reg["id"]),
        ),
    )

    snmp_targets = resolve_effective_collector_snmp_targets(main_conn, fernet, machine_id) if reg["snmp_enabled"] else []
    remote_plugins = resolve_machine_remote_plugins(main_conn, machine_id)
    reply_plain = {
        "accepted": True,
        "overall_status": overall_status,
        "server_time": received_at,
        "config": {
            "interval_seconds": int(reg["interval_seconds"] or DEFAULT_INTERVAL_SECONDS),
            "monitored_services": monitored_services,
            "monitored_processes": monitored_processes,
            "snmp_enabled": bool(reg["snmp_enabled"]),
            "snmp_targets": snmp_targets,
            "remote_plugins": remote_plugins,
        },
    }
    reply_nonce = os.urandom(12)
    reply_aad = f"reply|{agent_uuid}|{key_generation}|{seq}".encode("utf-8")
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
        reply_sign_msg = f"reply|{agent_uuid}|{key_generation}|{seq}|{reply_nonce_b64}|{reply_ct_b64}".encode("utf-8")
        server_sig_b64 = _b64encode(server_ed_priv.sign(reply_sign_msg))
    return {
        "status": "ok",
        "overall_status": overall_status,
        "machine_id": machine_id,
        "client_id": client_id,
        "previous_status": previous_status,
        "alerts_count": len(alerts),
        "alerts": alerts,
        "summary": summary,
        "snmp_transitions": snmp_transitions,
        "nonce": reply_nonce_b64,
        "ciphertext": reply_ct_b64,
        "server_signature": server_sig_b64,
    }


def prune_old_telemetry(telemetry_conn: sqlite3.Connection, retention_days: int = DEFAULT_RETENTION_DAYS) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    deleted = 0
    deleted += telemetry_conn.execute("DELETE FROM telemetry_samples WHERE collected_at < ?", (cutoff,)).rowcount
    deleted += telemetry_conn.execute("DELETE FROM snmp_samples WHERE collected_at < ?", (cutoff,)).rowcount
    return deleted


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
    if not latest:
        return "OFFLINE"
    last_seen = parse_iso_utc(reg.get("last_seen_at") or latest.get("received_at"))
    if not last_seen:
        return "OFFLINE"
    ref = now_dt or datetime.now(timezone.utc)
    offline_after = max(30, int(reg.get("offline_after_seconds") or DEFAULT_OFFLINE_AFTER_SECONDS))
    if (ref - last_seen).total_seconds() > offline_after:
        return "OFFLINE"
    overall = str(latest.get("overall_status", "OK") or "OK").upper()
    return overall if overall in ("OK", "WARN", "CRIT") else "OK"


# ---------------------------------------------------------------------------
# Configurable dashboards (Grafana-style grid & NagVis-style background maps)
# ---------------------------------------------------------------------------

WIDGET_TYPES = {
    "custom_metric": "Personalizado — Qualquer item monitorado (Gauge/Linear/Barra/Semáforo/KPI)",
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
    "traffic_light_services": "Semáforo — Serviços críticos da máquina",
    "traffic_light_snmp": "Semáforo — Dispositivos SNMP do cliente",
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
                "window_hours": max(1, min(24 * 30, int(item.get("window_hours") or 24))),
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
    main_conn: sqlite3.Connection | None = None,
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
        for d in (payload.get("disks") or []):
            if not isinstance(d, dict):
                continue
            mp = str(d.get("mountpoint") or d.get("device") or "").strip()
            if not mp:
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
                "item_name": f"Interface {ifname} — RX acumulado (MB)",
                "unit": "MB",
                "current_display": f"{rx_mb:.1f} MB (TX {tx_mb:.1f} MB · Erros {errs})",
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
                "item_name": f"Interface {ifname} — TX acumulado (MB)",
                "unit": "MB",
                "current_display": f"{tx_mb:.1f} MB (RX {rx_mb:.1f} MB · Erros {errs})",
                "current_value": tx_mb,
                "suggested_title": f"{mname} · {ifname} TX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Interface {ifname}",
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
                "detail": f"Índice {iface.get('index', idx_i + 1)} · RX {in_mb:.1f} MB / TX {out_mb:.1f} MB",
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
                "item_name": f"Interface {if_name} — Tráfego RX (MB)",
                "unit": "MB",
                "current_display": f"{in_mb:.1f} MB ({oper.upper()})",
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
                "item_name": f"Interface {if_name} — Tráfego TX (MB)",
                "unit": "MB",
                "current_display": f"{out_mb:.1f} MB ({oper.upper()})",
                "current_value": out_mb,
                "suggested_title": f"{tname} · {if_name} TX",
                "suggested_style": "kpi",
                "discovered": True,
                "detail": f"Speed {speed} Mbps",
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

    return items


def normalize_nagvis_markers(raw_markers: list[dict[str, Any]] | str | None) -> list[dict[str, Any]]:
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
        if kind not in ("machine", "service", "snmp"):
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


def list_client_dashboards(conn: sqlite3.Connection, client_id: int) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT * FROM monitoring_dashboards WHERE client_id=? ORDER BY page_order ASC, id ASC",
        (int(client_id),),
    ).fetchall()
    return [dict(r) for r in rows]


def create_client_dashboard(
    conn: sqlite3.Connection,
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
    dtype = "nagvis" if dashboard_type == "nagvis" else "grid"
    rot_sec = max(5, min(3600, int(rotation_seconds or 30)))
    next_order = conn.execute(
        "SELECT COALESCE(MAX(page_order), -1) + 1 FROM monitoring_dashboards WHERE client_id=?",
        (int(client_id),),
    ).fetchone()[0]
    stamp = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO monitoring_dashboards (
            client_id, name, page_order, dashboard_type, layout_json,
            rotation_enabled, rotation_seconds, background_image_b64, background_image_mime,
            markers_json, created_by, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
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
            json.dumps(normalize_nagvis_markers(markers or []), separators=(",", ":")),
            str(created_by)[:100],
            stamp,
            stamp,
        ),
    )
    return int(cur.lastrowid)


def update_client_dashboard(
    conn: sqlite3.Connection,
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
) -> None:
    ensure_monitoring_schema(conn)
    row = conn.execute("SELECT * FROM monitoring_dashboards WHERE id=?", (int(dashboard_id),)).fetchone()
    if not row:
        raise ValueError("Dashboard não encontrado.")
    new_name = str(name).strip()[:100] if name is not None else row["name"]
    if not new_name:
        raise ValueError("O nome do dashboard não pode ficar vazio.")
    new_order = int(page_order) if page_order is not None else int(row["page_order"])
    new_rot_en = int(bool(rotation_enabled)) if rotation_enabled is not None else int(row["rotation_enabled"])
    new_rot_sec = max(5, min(3600, int(rotation_seconds))) if rotation_seconds is not None else int(row["rotation_seconds"])
    new_layout = json.dumps(normalize_dashboard_layout(layout), separators=(",", ":")) if layout is not None else row["layout_json"]
    new_markers = json.dumps(normalize_nagvis_markers(markers), separators=(",", ":")) if markers is not None else row["markers_json"]
    new_mime = background_image_mime if background_image_mime is not None else row["background_image_mime"]
    new_b64 = background_image_b64 if background_image_b64 is not None else row["background_image_b64"]
    conn.execute(
        """
        UPDATE monitoring_dashboards
        SET name=?, page_order=?, rotation_enabled=?, rotation_seconds=?,
            layout_json=?, markers_json=?, background_image_mime=?, background_image_b64=?, updated_at=?
        WHERE id=?
        """,
        (new_name, new_order, new_rot_en, new_rot_sec, new_layout, new_markers, new_mime, new_b64, utc_now_iso(), int(dashboard_id)),
    )


def delete_client_dashboard(conn: sqlite3.Connection, dashboard_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM monitoring_dashboards WHERE id=?", (int(dashboard_id),))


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


def list_mib_profiles(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT id, name, vendor, description, mib_filename, oids_json, created_by, created_at, updated_at "
        "FROM snmp_mib_profiles ORDER BY vendor COLLATE NOCASE, name COLLATE NOCASE"
    ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["oids"] = normalize_mib_oids(d.get("oids_json"))
        result.append(d)
    return result


def upsert_mib_profile(
    conn: sqlite3.Connection,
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
    existing = conn.execute("SELECT id FROM snmp_mib_profiles WHERE name=?", (clean_name,)).fetchone()
    oids_json = json.dumps(norm_oids, separators=(",", ":"))
    if existing:
        conn.execute(
            """
            UPDATE snmp_mib_profiles
            SET vendor=?, description=?, mib_filename=COALESCE(NULLIF(?,''), mib_filename),
                mib_content=COALESCE(NULLIF(?,''), mib_content), oids_json=?, updated_at=?
            WHERE id=?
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
        ) VALUES (?,?,?,?,?,?,?,?,?)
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
    return int(cur.lastrowid)


def delete_mib_profile(conn: sqlite3.Connection, profile_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM snmp_mib_profiles WHERE id=?", (int(profile_id),))


def resolve_snmp_targets_with_mibs(
    conn: sqlite3.Connection, targets: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Attach resolved equipment-specific MIB OIDs to each SNMP target pushed to the agent."""
    if not targets:
        return []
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
# Synapse Plugin Catalog, External .mkp Importer (exchange.checkmk.com) & Remote Push
# ---------------------------------------------------------------------------

MAX_MKP_BYTES = 5 * 1024 * 1024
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
}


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


def _extract_snmp_trees_from_python(py_source: str, source_file: str) -> list[dict[str, Any]]:
    """Safely extract numeric OIDs from Checkmk SNMPTree(base='...', oids=[...]) declarations via regex."""
    extracted: list[dict[str, Any]] = []
    seen_oids: set[str] = set()
    tree_re = re.compile(
        r"SNMPTree\s*\(\s*base\s*=\s*['\"](\.?1\.3\.6(?:\.\d+)+)['\"].*?oids\s*=\s*\[(.*?)\]",
        re.DOTALL,
    )
    str_re = re.compile(r"['\"](\d+(?:\.\d+)*)['\"]")
    stem = re.sub(r"[^a-zA-Z0-9_]+", "_", os.path.splitext(os.path.basename(source_file))[0]).strip("_") or "cmk"
    for idx, match in enumerate(tree_re.finditer(py_source)):
        base = match.group(1)
        if not base.startswith("."):
            base = "." + base
        oids_block = match.group(2)
        sub_oids = str_re.findall(oids_block)
        if not sub_oids:
            if base not in seen_oids:
                seen_oids.add(base)
                extracted.append({"label": f"{stem}_tree_{idx + 1}", "oid": base, "mode": "walk", "unit": ""})
            continue
        for s_oid in sub_oids[:24]:
            full_oid = f"{base}.{s_oid.lstrip('.')}"
            if full_oid in seen_oids:
                continue
            seen_oids.add(full_oid)
            lbl = f"{stem}_{s_oid.replace('.', '_')}"[:60]
            extracted.append({"label": lbl, "oid": full_oid, "mode": "walk", "unit": ""})
    return extracted


def parse_checkmk_mkp_package(raw_bytes: bytes, uploaded_filename: str = "package.mkp") -> dict[str, Any]:
    """Safely parse a Checkmk Exchange .mkp package (tar.gz), extracting metadata, agent scripts and SNMP OIDs."""
    if not raw_bytes or len(raw_bytes) > MAX_MKP_BYTES:
        raise ValueError("O arquivo .mkp deve ter entre 1 byte e 5 MB.")
    info: dict[str, Any] = {}
    agent_scripts: list[dict[str, Any]] = []
    snmp_oids: list[dict[str, Any]] = []
    other_files: list[str] = []

    def _safe_read_member(tf: tarfile.TarFile, member: tarfile.TarInfo, limit: int = MAX_PLUGIN_SCRIPT_BYTES) -> bytes:
        if not member.isfile() or member.size > limit or member.size < 0:
            return b""
        if ".." in Path(member.name).parts or member.name.startswith("/"):
            return b""
        f = tf.extractfile(member)
        return f.read(limit + 1)[:limit] if f else b""

    try:
        outer = tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*")
    except tarfile.TarError as exc:
        raise ValueError(f"Arquivo .mkp inválido (não é um tar/tar.gz válido): {exc}") from exc

    with outer:
        for member in outer.getmembers()[:80]:
            mname = member.name.lstrip("./")
            if mname == "info.json":
                data = _safe_read_member(outer, member, limit=256 * 1024)
                try:
                    parsed_info = json.loads(data.decode("utf-8", errors="replace"))
                    if isinstance(parsed_info, dict):
                        info.update(parsed_info)
                except Exception:
                    pass
            elif mname == "info":
                data = _safe_read_member(outer, member, limit=256 * 1024)
                try:
                    parsed_info = ast.literal_eval(data.decode("utf-8", errors="replace"))
                    if isinstance(parsed_info, dict) and not info:
                        info.update(parsed_info)
                except Exception:
                    pass
            elif mname.endswith(".tar"):
                inner_bytes = _safe_read_member(outer, member, limit=MAX_MKP_BYTES)
                if not inner_bytes:
                    continue
                try:
                    with tarfile.open(fileobj=io.BytesIO(inner_bytes), mode="r:*") as inner:
                        for im in inner.getmembers()[:120]:
                            iname = im.name.lstrip("./")
                            if not im.isfile():
                                continue
                            content_bytes = _safe_read_member(inner, im, limit=MAX_PLUGIN_SCRIPT_BYTES)
                            if not content_bytes or b"\x00" in content_bytes[:1024]:
                                continue
                            text = content_bytes.decode("utf-8", errors="replace")
                            if mname == "agents.tar" or "/agent" in iname.lower() or iname.startswith(("plugins/", "local/", "windows/")):
                                fname = sanitize_plugin_filename(os.path.basename(iname))
                                if not fname:
                                    continue
                                target_os, interp = _guess_plugin_os_and_interpreter(fname, text)
                                if "windows" in iname.lower() and target_os == "linux":
                                    target_os = "windows"
                                agent_scripts.append({
                                    "path": iname,
                                    "filename": fname,
                                    "target_os": target_os,
                                    "interpreter": interp,
                                    "script_content": text,
                                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                                })
                            elif iname.endswith(".py") and (
                                mname in ("agent_based.tar", "cmk_addons_plugins.tar", "checks.tar")
                                or "agent_based" in iname
                            ):
                                oids_found = _extract_snmp_trees_from_python(text, iname)
                                snmp_oids.extend(oids_found)
                                other_files.append(f"{mname}:{iname}")
                            else:
                                other_files.append(f"{mname}:{iname}")
                except tarfile.TarError:
                    continue

    dedup_oids: list[dict[str, Any]] = []
    seen_o: set[str] = set()
    for item in snmp_oids:
        if item["oid"] not in seen_o:
            seen_o.add(item["oid"])
            dedup_oids.append(item)

    pkg_name = str(info.get("name") or os.path.splitext(os.path.basename(uploaded_filename))[0]).strip()[:80]
    pkg_title = str(info.get("title") or pkg_name).strip()[:100]
    pkg_ver = str(info.get("version") or "1.0").strip()[:32]
    pkg_author = str(info.get("author") or "").strip()[:100]
    pkg_desc = str(info.get("description") or "").strip()[:400]

    return {
        "name": pkg_name,
        "title": pkg_title,
        "version": pkg_ver,
        "author": pkg_author,
        "description": pkg_desc,
        "agent_scripts": agent_scripts,
        "snmp_oids": dedup_oids,
        "other_files": other_files[:40],
    }


def list_agent_plugins(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        """
        SELECT p.*,
               (SELECT COUNT(*) FROM machine_agent_plugins m WHERE m.plugin_id = p.id) AS assigned_count
        FROM agent_plugins p
        ORDER BY p.enabled DESC, p.name COLLATE NOCASE
        """
    ).fetchall()
    return [dict(r) for r in rows]


def upsert_agent_plugin(
    conn: sqlite3.Connection,
    *,
    name: str,
    filename: str,
    script_content: str,
    description: str = "",
    source_type: str = "custom_script",
    mkp_package_name: str = "",
    mkp_version: str = "",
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
    if src_clean not in ("builtin_synapse", "mkp_import", "custom_script"):
        src_clean = "custom_script"
    interval_clean = max(0, min(86400, int(interval_seconds or 0)))
    timeout_clean = max(2, min(30, int(timeout_seconds or 10)))
    digest = hashlib.sha256(raw_bytes).hexdigest()
    stamp = utc_now_iso()

    existing = conn.execute("SELECT id FROM agent_plugins WHERE name=?", (clean_name,)).fetchone()
    if existing:
        conn.execute(
            """
            UPDATE agent_plugins
            SET description=?, source_type=?, mkp_package_name=?, mkp_version=?,
                target_os=?, filename=?, interpreter=?, script_content=?, sha256=?,
                interval_seconds=?, timeout_seconds=?, enabled=?, updated_at=?
            WHERE id=?
            """,
            (
                str(description or "").strip()[:400],
                src_clean,
                str(mkp_package_name or "").strip()[:100],
                str(mkp_version or "").strip()[:32],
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
            plugin_uid, name, description, source_type, mkp_package_name, mkp_version,
            target_os, filename, interpreter, script_content, sha256,
            interval_seconds, timeout_seconds, enabled, created_by, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            str(uuid.uuid4()),
            clean_name,
            str(description or "").strip()[:400],
            src_clean,
            str(mkp_package_name or "").strip()[:100],
            str(mkp_version or "").strip()[:32],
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
    return int(cur.lastrowid)


def delete_agent_plugin(conn: sqlite3.Connection, plugin_id: int) -> None:
    ensure_monitoring_schema(conn)
    conn.execute("DELETE FROM agent_plugins WHERE id=?", (int(plugin_id),))


def get_plugin_machine_ids(conn: sqlite3.Connection, plugin_id: int) -> list[int]:
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        "SELECT machine_id FROM machine_agent_plugins WHERE plugin_id=? ORDER BY machine_id",
        (int(plugin_id),),
    ).fetchall()
    return [int(r["machine_id"]) for r in rows]


def set_plugin_machines(
    conn: sqlite3.Connection,
    plugin_id: int,
    machine_ids: list[int],
    *,
    actor_username: str = "",
) -> None:
    ensure_monitoring_schema(conn)
    clean_ids = sorted({int(m) for m in (machine_ids or []) if int(m) > 0})
    conn.execute("DELETE FROM machine_agent_plugins WHERE plugin_id=?", (int(plugin_id),))
    stamp = utc_now_iso()
    for mid in clean_ids:
        conn.execute(
            "INSERT OR IGNORE INTO machine_agent_plugins(machine_id, plugin_id, assigned_by, assigned_at) VALUES(?,?,?,?)",
            (mid, int(plugin_id), str(actor_username or "")[:100], stamp),
        )


def set_machine_plugins(
    conn: sqlite3.Connection,
    machine_id: int,
    plugin_ids: list[int],
    *,
    actor_username: str = "",
) -> None:
    ensure_monitoring_schema(conn)
    clean_ids = sorted({int(p) for p in (plugin_ids or []) if int(p) > 0})
    conn.execute("DELETE FROM machine_agent_plugins WHERE machine_id=?", (int(machine_id),))
    stamp = utc_now_iso()
    for pid in clean_ids:
        conn.execute(
            "INSERT OR IGNORE INTO machine_agent_plugins(machine_id, plugin_id, assigned_by, assigned_at) VALUES(?,?,?,?)",
            (int(machine_id), pid, str(actor_username or "")[:100], stamp),
        )


def resolve_machine_remote_plugins(conn: sqlite3.Connection, machine_id: int) -> list[dict[str, Any]]:
    """Build the signed-reply remote_plugins array for an agent based on its assigned enabled plugins."""
    ensure_monitoring_schema(conn)
    rows = conn.execute(
        """
        SELECT p.plugin_uid, p.name, p.filename, p.target_os, p.interpreter,
               p.script_content, p.sha256, p.interval_seconds, p.timeout_seconds
        FROM agent_plugins p
        JOIN machine_agent_plugins m ON m.plugin_id = p.id
        WHERE m.machine_id=? AND p.enabled=1
        ORDER BY p.id ASC
        """,
        (int(machine_id),),
    ).fetchall()
    specs: list[dict[str, Any]] = []
    for r in rows:
        content_bytes = str(r["script_content"] or "").encode("utf-8")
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
