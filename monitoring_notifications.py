"""Monitoring alert notifications via configured Telegram bots and SMTP/OAuth2 email."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.fernet import Fernet

from finance_integrations import send_configured_email
from ticket_notifications import send_telegram_message

MONITORING_ALERT_SETTING_KEY = "monitoring_alerts"
DEFAULT_MONITORING_ALERT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "send_telegram": False,
    "telegram_setting_ids": [],
    "send_email": False,
    "email_recipients": [],
    "notify_crit": True,
    "notify_warn": True,
    "notify_recovery": True,
    "notify_offline": True,
    "cooldown_minutes": 15,
}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ensure_integration_settings_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS integration_settings (
            setting_key TEXT PRIMARY KEY,
            value_encrypted BLOB NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


def _read_setting(conn: sqlite3.Connection, fernet: Fernet, key: str) -> dict[str, Any]:
    _ensure_integration_settings_table(conn)
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=?",
        (key,),
    ).fetchone()
    if not row:
        return {}
    try:
        raw = json.loads(fernet.decrypt(bytes(row["value_encrypted"])).decode("utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def parse_email_recipients(raw: str | list[str]) -> list[str]:
    if isinstance(raw, str):
        parts = re.split(r"[,;\n\r]+", raw)
    elif isinstance(raw, list):
        parts = [str(x) for x in raw]
    else:
        parts = []
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        addr = p.strip()
        if not addr:
            continue
        if not _EMAIL_RE.match(addr):
            raise ValueError(f"E-mail destinatário inválido: '{addr}'.")
        low = addr.casefold()
        if low not in seen:
            seen.add(low)
            out.append(addr)
    return out


def normalize_monitoring_alert_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    data = dict(DEFAULT_MONITORING_ALERT_CONFIG)
    if isinstance(raw, dict):
        data["enabled"] = bool(raw.get("enabled", False))
        data["send_telegram"] = bool(raw.get("send_telegram", False))
        data["telegram_setting_ids"] = [
            str(x).strip() for x in (raw.get("telegram_setting_ids") or []) if str(x).strip()
        ]
        data["send_email"] = bool(raw.get("send_email", False))
        try:
            data["email_recipients"] = parse_email_recipients(raw.get("email_recipients") or [])
        except ValueError:
            data["email_recipients"] = []
        data["notify_crit"] = bool(raw.get("notify_crit", True))
        data["notify_warn"] = bool(raw.get("notify_warn", True))
        data["notify_recovery"] = bool(raw.get("notify_recovery", True))
        data["notify_offline"] = bool(raw.get("notify_offline", True))
        try:
            data["cooldown_minutes"] = max(0, min(1440, int(raw.get("cooldown_minutes", 15))))
        except (TypeError, ValueError):
            data["cooldown_minutes"] = 15
    return data


def load_monitoring_alert_config(conn: sqlite3.Connection, fernet: Fernet) -> dict[str, Any]:
    return normalize_monitoring_alert_config(_read_setting(conn, fernet, MONITORING_ALERT_SETTING_KEY))


def save_monitoring_alert_config(conn: sqlite3.Connection, fernet: Fernet, cfg: dict[str, Any]) -> dict[str, Any]:
    _ensure_integration_settings_table(conn)
    clean = normalize_monitoring_alert_config(cfg)
    if isinstance(cfg.get("email_recipients"), (str, list)):
        clean["email_recipients"] = parse_email_recipients(cfg["email_recipients"])
    enc = fernet.encrypt(json.dumps(clean, separators=(",", ":")).encode("utf-8"))
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        """
        INSERT INTO integration_settings(setting_key, value_encrypted, updated_at)
        VALUES(?,?,?)
        ON CONFLICT(setting_key) DO UPDATE SET
            value_encrypted=excluded.value_encrypted,
            updated_at=excluded.updated_at
        """,
        (MONITORING_ALERT_SETTING_KEY, enc, stamp),
    )
    return clean


def list_available_telegram_configs(conn: sqlite3.Connection, fernet: Fernet) -> list[dict[str, Any]]:
    _ensure_integration_settings_table(conn)
    rows = conn.execute(
        "SELECT setting_key FROM integration_settings WHERE setting_key='ticket_telegram' OR setting_key LIKE 'ticket_telegram:%' ORDER BY setting_key"
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        key = r[0]
        cfg = _read_setting(conn, fernet, key)
        if not cfg:
            continue
        cfg["id"] = key
        cfg["name"] = cfg.get("name") or ("Telegram padrão" if key == "ticket_telegram" else key.split(":", 1)[-1])
        out.append(cfg)
    return out


def load_smtp_config(conn: sqlite3.Connection, fernet: Fernet) -> dict[str, Any]:
    return _read_setting(conn, fernet, "smtp")


def format_monitoring_alert_message(
    *,
    client_label: str,
    target_name: str,
    previous_status: str,
    new_status: str,
    alerts: list[dict[str, str]] | None = None,
    summary: dict[str, Any] | None = None,
    target_kind: str = "machine",
    is_test: bool = False,
) -> tuple[str, str]:
    """Return (email_subject, body_text) formatted cleanly in Brazilian Portuguese."""
    if is_test:
        subject = "[Synapse Admin] Teste de alertas de monitoramento"
        body = (
            "Synapse Admin · Teste de Alerta de Monitoramento\n"
            "Os canais configurados para alertas de monitoramento (Telegram / E-mail) estão funcionando corretamente."
        )
        return subject, body

    kind_lbl = "Dispositivo SNMP" if target_kind == "snmp" else "Máquina"
    prev_txt = previous_status or "INICIAL"
    status_tag = {
        "CRIT": "CRÍTICO",
        "WARN": "ATENÇÃO",
        "OK": "RECUPERADO (OK)",
        "OFFLINE": "OFFLINE",
    }.get(new_status, new_status)

    subject = f"[Synapse Monitoramento · {status_tag}] {client_label} — {target_name}"
    lines = [
        f"Synapse Admin · Alerta de Monitoramento ({status_tag})",
        f"Cliente: {client_label}",
        f"{kind_lbl}: {target_name}",
        f"Transição: {prev_txt} -> {new_status}",
    ]
    if summary:
        parts = []
        if summary.get("cpu_percent") is not None:
            parts.append(f"CPU {float(summary['cpu_percent']):.1f}%")
        if summary.get("ram_percent") is not None:
            parts.append(f"RAM {float(summary['ram_percent']):.1f}%")
        if summary.get("disk_max_percent") is not None:
            parts.append(f"Disco máx {float(summary['disk_max_percent']):.1f}%")
        if parts:
            lines.append("Recursos: " + " | ".join(parts))
    if alerts:
        lines.append("Detalhes:")
        for al in alerts[:6]:
            sev = str(al.get("severity") or new_status)
            msg = str(al.get("message") or "").strip()
            if msg:
                lines.append(f"- [{sev}] {msg}")
    elif new_status == "OK":
        lines.append("Detalhes: Todos os indicadores voltaram aos limites normais.")
    lines.append(f"Horário (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}")
    return subject, "\n".join(lines)


def _should_notify_transition(cfg: dict[str, Any], previous_status: str, new_status: str) -> bool:
    if previous_status == new_status:
        return False
    if new_status == "CRIT":
        return bool(cfg.get("notify_crit", True))
    if new_status == "WARN":
        return bool(cfg.get("notify_warn", True))
    if new_status == "OFFLINE":
        return bool(cfg.get("notify_offline", True))
    if new_status == "OK":
        return bool(cfg.get("notify_recovery", True)) and previous_status in ("WARN", "CRIT", "OFFLINE")
    return False


def dispatch_monitoring_alerts(
    main_conn: sqlite3.Connection,
    telemetry_conn: sqlite3.Connection | None,
    fernet: Fernet,
    *,
    machine_id: int,
    client_id: int,
    client_label: str,
    target_name: str,
    previous_status: str,
    new_status: str,
    alerts: list[dict[str, str]] | None = None,
    summary: dict[str, Any] | None = None,
    target_kind: str = "machine",
    force_test: bool = False,
    telegram_sender=send_telegram_message,
    email_sender=send_configured_email,
) -> dict[str, Any]:
    """Send monitoring alerts to configured Telegram bots and/or SMTP email recipients."""
    cfg = load_monitoring_alert_config(main_conn, fernet)
    result: dict[str, Any] = {"sent_telegram": 0, "sent_email": 0, "skipped": False, "errors": []}

    if not force_test:
        if not cfg.get("enabled"):
            result["skipped"] = True
            return result
        if not _should_notify_transition(cfg, previous_status, new_status):
            result["skipped"] = True
            return result
        # Cooldown check using dedicated monitoring_alert_dispatches table when available
        cooldown_min = int(cfg.get("cooldown_minutes") or 0)
        if cooldown_min > 0 and telemetry_conn is not None and new_status in ("CRIT", "WARN", "OFFLINE"):
            telemetry_conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_alert_dispatches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    machine_id INTEGER NOT NULL,
                    client_id INTEGER NOT NULL,
                    dispatch_key TEXT NOT NULL,
                    previous_status TEXT NOT NULL DEFAULT '',
                    new_status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            since = (datetime.now(timezone.utc) - timedelta(minutes=cooldown_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
            evt_code = f"alert_sent:{target_kind}:{target_name}:{new_status}"
            recent = telemetry_conn.execute(
                "SELECT 1 FROM monitoring_alert_dispatches WHERE machine_id=? AND dispatch_key=? AND created_at>=? LIMIT 1",
                (int(machine_id), evt_code, since),
            ).fetchone()
            if recent:
                result["skipped"] = True
                return result

    subject, body = format_monitoring_alert_message(
        client_label=client_label,
        target_name=target_name,
        previous_status=previous_status,
        new_status=new_status,
        alerts=alerts,
        summary=summary,
        target_kind=target_kind,
        is_test=force_test,
    )

    # 1. Telegram (only if enabled in monitoring_alerts AND bot config exists & is enabled)
    if cfg.get("send_telegram"):
        all_tg = list_available_telegram_configs(main_conn, fernet)
        selected_ids = set(cfg.get("telegram_setting_ids") or [])
        targets_tg = [
            t for t in all_tg
            if t.get("enabled") and (not selected_ids or t["id"] in selected_ids)
        ]
        for tg in targets_tg:
            try:
                telegram_sender(tg.get("bot_token", ""), tg.get("chat_id", ""), body)
                result["sent_telegram"] += 1
            except Exception as exc:
                result["errors"].append(f"Telegram ({tg.get('name', tg['id'])}): {exc}")

    # 2. Email (only if enabled in monitoring_alerts AND SMTP config is enabled & recipients exist)
    if cfg.get("send_email") and cfg.get("email_recipients"):
        smtp_cfg = load_smtp_config(main_conn, fernet)
        if smtp_cfg.get("enabled"):
            for recipient in cfg["email_recipients"]:
                try:
                    email_sender(smtp_cfg, recipient, subject, body)
                    result["sent_email"] += 1
                except Exception as exc:
                    result["errors"].append(f"E-mail ({recipient}): {exc}")
        elif force_test:
            result["errors"].append("E-mail habilitado nos alertas, mas a conta SMTP ainda não está ativada em Configurações.")

    if not force_test and telemetry_conn is not None and (result["sent_telegram"] > 0 or result["sent_email"] > 0):
        telemetry_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS monitoring_alert_dispatches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id INTEGER NOT NULL,
                client_id INTEGER NOT NULL,
                dispatch_key TEXT NOT NULL,
                previous_status TEXT NOT NULL DEFAULT '',
                new_status TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        evt_code = f"alert_sent:{target_kind}:{target_name}:{new_status}"
        telemetry_conn.execute(
            """
            INSERT INTO monitoring_alert_dispatches (machine_id, client_id, dispatch_key, previous_status, new_status, summary, created_at)
            VALUES (?,?,?,?,?,?,?)
            """,
            (
                int(machine_id),
                int(client_id),
                evt_code,
                previous_status,
                new_status,
                f"Notificado via Telegram={result['sent_telegram']} / E-mail={result['sent_email']}",
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )
    return result
