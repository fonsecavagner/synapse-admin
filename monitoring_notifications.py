# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Monitoring alert notifications via configured Telegram bots and SMTP/OAuth2 email."""
from __future__ import annotations

import json
import hashlib
import re
import secrets
import threading

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from smtp_settings import normalize_accounts_payload, pick_active_smtp_account

from cryptography.fernet import Fernet

from finance_integrations import send_configured_email
from server_time import format_server_datetime, server_now_iso
from ticket_notifications import send_telegram_message
from telemetry import execute_ddl_script

MONITORING_ALERT_SETTING_KEY = "monitoring_alerts"
DEFAULT_MONITORING_ALERT_CONFIG: dict[str, Any] = {
    "name": "Configuração padrão para todos",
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
    "maintenance_enabled": False,
    "maintenance_start": "",
    "maintenance_end": "",
    "notification_rules": [],
    "client_configs": {},
}
NOTIFICATION_SCOPES = ("host", "item", "snmp")
DELIVERY_MODES = ("immediate", "count", "window", "count_window")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CLIENT_ALERT_FIELDS = (
    "name", "enabled", "send_telegram", "telegram_setting_ids", "send_email", "email_recipients",
    "notify_crit", "notify_warn", "notify_recovery", "notify_offline", "cooldown_minutes",
    "maintenance_enabled", "maintenance_start", "maintenance_end",
)


def snmp_generic_item_rule_key(category: str, item_name: str) -> str:
    """Stable identity for the same named SNMP catalog item across targets."""
    identity = f"{str(category or '').casefold()}|{str(item_name or '').casefold()}"
    return "snmp_item|" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]


def _ensure_integration_settings_table(conn: Any) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS integration_settings (
            setting_key TEXT PRIMARY KEY,
            value_encrypted BLOB NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


def _read_setting(conn: Any, fernet: Fernet, key: str) -> dict[str, Any]:
    _ensure_integration_settings_table(conn)
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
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
        data["name"] = str(raw.get("name") or DEFAULT_MONITORING_ALERT_CONFIG["name"]).strip()[:100] or DEFAULT_MONITORING_ALERT_CONFIG["name"]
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
        data["maintenance_enabled"] = bool(raw.get("maintenance_enabled", False))
        for key in ("maintenance_start", "maintenance_end"):
            value = str(raw.get(key) or "").strip()
            data[key] = value if re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value) else ""
        rules = []
        used_rule_ids: set[str] = set()
        seen_source_ids: set[str] = set()
        duplicate_source_ids: set[str] = set()
        normalized_id_by_source: dict[str, str] = {}
        for source in raw.get("notification_rules", [])[:300] if isinstance(raw.get("notification_rules"), list) else []:
            if not isinstance(source, dict):
                continue
            scope = str(source.get("scope", "host")).strip().lower()
            # Backward compatibility: the previous "service" scope becomes
            # the generic monitored-item scope.
            legacy_service_name = str(source.get("service_name", "") or "").strip()[:200]
            if scope == "service":
                scope = "item"
            mode = str(source.get("delivery_mode", "immediate")).strip().lower()
            try:
                machine_id = max(0, int(source.get("machine_id", 0) or 0))
                batch_count = max(2, min(500, int(source.get("batch_count", 5) or 5)))
                window_seconds = max(5, min(3600, int(source.get("window_seconds", 60) or 60)))
                flap_window = max(30, min(3600, int(source.get("flapping_window_seconds", 300) or 300)))
                flap_min = max(3, min(20, int(source.get("flapping_min_transitions", 4) or 4)))
            except (TypeError, ValueError):
                continue
            if scope not in NOTIFICATION_SCOPES or mode not in DELIVERY_MODES:
                continue
            selected_items = source.get("selected_items")
            if not isinstance(selected_items, list):
                selected_items = []
            selected_items = list(dict.fromkeys(str(value).strip()[:240] for value in selected_items if str(value).strip()))[:100]
            def _int_list(value: Any, maximum: int = 500) -> list[int]:
                if not isinstance(value, list):
                    return []
                clean: list[int] = []
                for raw_id in value[:maximum]:
                    try:
                        item_id = int(raw_id)
                    except (TypeError, ValueError, OverflowError):
                        continue
                    if item_id > 0 and item_id not in clean:
                        clean.append(item_id)
                return clean
            host_ids = _int_list(source.get("host_ids"))
            client_ids = _int_list(source.get("client_ids"))
            scope_client_ids = _int_list(source.get("scope_client_ids"))
            host_tags = list(dict.fromkeys(
                str(value).strip().casefold()[:100]
                for value in (source.get("host_tags") or [])
                if isinstance(value, str) and re.fullmatch(r"[a-z0-9_.-]{1,40}:[a-z0-9_.-]{1,59}", value.strip().casefold())
            ))[:100]
            host_name_regex = str(source.get("host_name_regex") or "").strip()[:120]
            if host_name_regex:
                # Permit common name matching patterns while rejecting constructs
                # that can cause unbounded backtracking during telemetry ingestion.
                unsafe_regex = (
                    "(?" in host_name_regex or re.search(r"\\[1-9]", host_name_regex)
                    or re.search(r"\([^)]*[+*{][^)]*\)[+*{]", host_name_regex)
                    or re.search(r"\([^)]*\|[^)]*\)[+*{]", host_name_regex)
                    or len(re.findall(r"(?<!\\)[+*?{]", host_name_regex)) > 4
                    or re.search(r"(?:\.\*|\.\+)(?:\s*)(?:\.\*|\.\+)", host_name_regex)
                )
                if unsafe_regex:
                    host_name_regex = "(?!)"
                else:
                    try:
                        re.compile(host_name_regex, re.IGNORECASE)
                    except re.error:
                        host_name_regex = "(?!)"
            if scope == "item" and not selected_items and legacy_service_name:
                selected_items = [f"service|{legacy_service_name}"]
            if scope == "item" and not selected_items:
                continue
            rule_id = str(source.get("id") or "").strip()[:64]
            source_rule_id = rule_id
            if rule_id and rule_id in seen_source_ids:
                duplicate_source_ids.add(rule_id)
            if rule_id:
                seen_source_ids.add(rule_id)
            if not re.fullmatch(r"\d{5}", rule_id) or rule_id in used_rule_ids:
                # Deterministic migration of UUID/string legacy IDs prevents
                # labels changing on every page load before the next save.
                seed = int.from_bytes(hashlib.sha256((source_rule_id or str(len(rules))).encode("utf-8")).digest()[:4], "big")
                start = seed % 90000
                for offset in range(90000):
                    candidate = f"{10000 + ((start + offset) % 90000):05d}"
                    if candidate not in used_rule_ids:
                        rule_id = candidate
                        break
                else:
                    raise ValueError("Não foi possível gerar ID único para regra de notificação.")
            if source_rule_id and source_rule_id not in normalized_id_by_source:
                normalized_id_by_source[source_rule_id] = rule_id
            used_rule_ids.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": str(source.get("name") or "Regra de notificação")[:100],
                "enabled": bool(source.get("enabled", True)),
                "auto_ticket": bool(source.get("auto_ticket", False)),
                "scope": scope,
                "machine_id": machine_id,
                "host_ids": host_ids,
                "client_ids": client_ids,
                "scope_client_ids": scope_client_ids,
                "client_labels": list(dict.fromkeys(str(value).strip()[:120] for value in (source.get("client_labels") or []) if str(value).strip()))[:100],
                "host_tags": host_tags,
                "host_name_regex": host_name_regex,
                "selected_items": selected_items,
                "service_name": legacy_service_name,
                "muted": bool(source.get("muted", False)),
                "delivery_mode": mode,
                "batch_count": batch_count,
                "window_seconds": window_seconds,
                "suppress_flapping": bool(source.get("suppress_flapping", False)),
                "flapping_window_seconds": flap_window,
                "flapping_min_transitions": flap_min,
                "depends_on": list(dict.fromkeys(str(value).strip()[:64] for value in source.get("depends_on", []) if str(value).strip()))[:20] if isinstance(source.get("depends_on", []), list) else [],
            })
        for rule in rules:
            rule["depends_on"] = [
                normalized_id_by_source.get(dep, dep)
                for dep in rule["depends_on"]
                if dep not in duplicate_source_ids
            ]
        # Invalid, missing and cyclic dependencies are discarded, never allowed
        # to make an otherwise valid notification rule unusable.
        by_id = {rule["id"]: rule for rule in rules}
        valid_dependencies: dict[str, list[str]] = {}
        for rule in rules:
            valid_dependencies[rule["id"]] = [
                dep for dep in rule["depends_on"]
                if dep in by_id and dep != rule["id"] and dep not in duplicate_source_ids
            ]
        def reaches(start: str, target: str, visited: set[str]) -> bool:
            if start == target:
                return True
            if start in visited:
                return False
            visited.add(start)
            return any(reaches(next_id, target, visited) for next_id in valid_dependencies.get(start, []))
        acyclic_dependencies = {}
        for rule_id, dependencies in valid_dependencies.items():
            acyclic_dependencies[rule_id] = [
                dep for dep in dependencies if not reaches(dep, rule_id, set())
            ]
        valid_dependencies = acyclic_dependencies
        for rule in rules:
            rule["depends_on"] = valid_dependencies[rule["id"]]
        data["notification_rules"] = rules
        client_configs: dict[str, dict[str, Any]] = {}
        raw_client_configs = raw.get("client_configs")
        if isinstance(raw_client_configs, dict):
            for raw_client_id, client_config in list(raw_client_configs.items())[:1000]:
                try:
                    client_id = int(raw_client_id)
                except (TypeError, ValueError, OverflowError):
                    continue
                if client_id <= 0 or not isinstance(client_config, dict):
                    continue
                scoped = normalize_monitoring_alert_config({
                    field: client_config.get(field, DEFAULT_MONITORING_ALERT_CONFIG[field])
                    for field in _CLIENT_ALERT_FIELDS
                })
                client_configs[str(client_id)] = {field: scoped[field] for field in _CLIENT_ALERT_FIELDS}
                if not str(client_config.get("name") or "").strip():
                    client_configs[str(client_id)]["name"] = f"Alertas do cliente {client_id}"
        data["client_configs"] = client_configs
    return data


def load_monitoring_alert_config(conn: Any, fernet: Fernet) -> dict[str, Any]:
    return normalize_monitoring_alert_config(_read_setting(conn, fernet, MONITORING_ALERT_SETTING_KEY))


def resolve_monitoring_alert_config(cfg: dict[str, Any], client_id: int | None) -> dict[str, Any]:
    """Overlay a client's alert-channel preferences on the global all-clients defaults."""
    base = normalize_monitoring_alert_config(cfg)
    try:
        key = str(int(client_id or 0))
    except (TypeError, ValueError, OverflowError):
        key = "0"
    override = base.get("client_configs", {}).get(key)
    if not isinstance(override, dict):
        return base
    effective = dict(base)
    effective.update({field: override[field] for field in _CLIENT_ALERT_FIELDS if field in override})
    # Notification rules remain centrally managed and apply independently of channels.
    effective["notification_rules"] = base["notification_rules"]
    effective["client_configs"] = base["client_configs"]
    return effective


def save_monitoring_alert_config(conn: Any, fernet: Fernet, cfg: dict[str, Any]) -> dict[str, Any]:
    _ensure_integration_settings_table(conn)
    clean = normalize_monitoring_alert_config(cfg)
    if isinstance(cfg.get("email_recipients"), (str, list)):
        clean["email_recipients"] = parse_email_recipients(cfg["email_recipients"])
    enc = fernet.encrypt(json.dumps(clean, separators=(",", ":")).encode("utf-8"))
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        """
        INSERT INTO integration_settings(setting_key, value_encrypted, updated_at)
        VALUES(%s,%s,%s)
        ON CONFLICT(setting_key) DO UPDATE SET
            value_encrypted=excluded.value_encrypted,
            updated_at=excluded.updated_at
        """,
        (MONITORING_ALERT_SETTING_KEY, enc, stamp),
    )
    return clean


def list_available_telegram_configs(conn: Any, fernet: Fernet) -> list[dict[str, Any]]:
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


def load_smtp_config(conn: Any, fernet: Fernet) -> dict[str, Any]:
    """First active named SMTP account (Email do sistema); legacy singleton as fallback."""
    accounts = normalize_accounts_payload(_read_setting(conn, fernet, "smtp_accounts"), _read_setting(conn, fernet, "smtp"))
    return pick_active_smtp_account(accounts)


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

    kind_lbl = {"snmp": "Dispositivo SNMP", "service": "Item monitorado", "item": "Item monitorado"}.get(target_kind, "Máquina")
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
    lines.append(f"Data e hora do sistema: {format_server_datetime(server_now_iso())}")
    return subject, "\n".join(lines)


def _should_notify_transition(cfg: dict[str, Any], previous_status: str, new_status: str, *, allow_repeat: bool = False) -> bool:
    # Grouping controls when real transition events are delivered; it must never
    # turn repeated samples of the same state into new notification events.
    if str(previous_status or "").strip().upper() == str(new_status or "").strip().upper():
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


def _in_maintenance_window(cfg: dict[str, Any], now: datetime | None = None) -> bool:
    """Return whether notifications are muted by the configured daily UTC window."""
    if not cfg.get("maintenance_enabled"):
        return False
    start, end = str(cfg.get("maintenance_start") or ""), str(cfg.get("maintenance_end") or "")
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", start) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", end):
        return False
    now = now or datetime.now(timezone.utc)
    minute = now.hour * 60 + now.minute
    start_min = int(start[:2]) * 60 + int(start[3:])
    end_min = int(end[:2]) * 60 + int(end[3:])
    if start_min == end_min:
        return False
    return start_min <= minute < end_min if start_min < end_min else minute >= start_min or minute < end_min


def resolve_notification_rule(
    cfg: dict[str, Any], *, machine_id: int, target_kind: str, target_name: str,
    service_name: str = "", target_item_key: str = "", target_item_keys: list[str] | None = None,
    host_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if target_kind == "snmp":
        scope = "snmp"
        item_key = target_item_key or f"snmp|{int(machine_id)}|{target_name}"
    elif target_kind in ("service", "item"):
        scope = "item"
        item_key = target_item_key or (service_name if service_name.startswith(("service|", "metric|", "disk|", "process|", "plugin|")) else f"service|{service_name or target_name}")
    else:
        scope = "host"
        item_key = ""
    matched: list[tuple[int, int, dict[str, Any]]] = []
    rules_by_id = {str(item.get("id")): item for item in cfg.get("notification_rules") or []}
    host_context = host_context or {}
    host_context_id = int(host_context.get("machine_id") or machine_id)
    host_context_client = int(host_context.get("client_id") or 0)
    host_context_tags = {str(tag).casefold() for tag in (host_context.get("tags") or [])}
    host_context_names = " ".join(str(host_context.get(key) or "") for key in ("name", "hostname", "category", "operating_system"))
    for order, rule in enumerate(cfg.get("notification_rules") or []):
        is_host_filter_rule = rule.get("scope") == "host" and bool(
            rule.get("host_ids") or rule.get("client_ids") or rule.get("host_tags") or rule.get("host_name_regex")
        )
        if not rule.get("enabled") or (rule.get("scope") != scope and not (target_kind == "snmp" and is_host_filter_rule)):
            continue
        # A dependent rule is effective only while every configured prerequisite
        # still exists, is enabled and is not muted.
        prerequisites = [rules_by_id.get(str(dep)) for dep in rule.get("depends_on") or []]
        if any(not dependency or not dependency.get("enabled") or dependency.get("muted") for dependency in prerequisites):
            continue
        rule_machine = int(rule.get("machine_id") or 0)
        if rule_machine not in (0, int(machine_id)) and not is_host_filter_rule:
            continue
        if is_host_filter_rule:
            scope_client_ids = {int(value) for value in rule.get("scope_client_ids") or []}
            if scope_client_ids and host_context_client not in scope_client_ids:
                continue
            host_ids = {int(value) for value in rule.get("host_ids") or []}
            client_ids = {int(value) for value in rule.get("client_ids") or []}
            selected_tags = {str(value).casefold() for value in rule.get("host_tags") or []}
            name_regex = str(rule.get("host_name_regex") or "")
            any_target_filter = bool(host_ids or client_ids or selected_tags or name_regex)
            target_matches = (
                (bool(host_ids) and host_context_id in host_ids)
                or (bool(client_ids) and host_context_client in client_ids)
                or (bool(selected_tags) and bool(selected_tags & host_context_tags))
            )
            if name_regex:
                try:
                    target_matches = target_matches or bool(re.search(name_regex, host_context_names, re.IGNORECASE))
                except re.error:
                    target_matches = False
            if any_target_filter and not target_matches:
                continue
        selected = [str(value).casefold() for value in rule.get("selected_items") or []]
        machine_qualified_key = f"host|{int(machine_id)}|{item_key}".casefold()
        snmp_item_match = scope == "snmp" and any(
            value.startswith(item_key.casefold() + "::") for value in selected
        )
        generic_snmp_match = scope == "snmp" and bool(
            {str(value).casefold() for value in (target_item_keys or [])} & set(selected)
        )
        if scope in ("item", "snmp") and selected and item_key.casefold() not in selected and machine_qualified_key not in selected and not snmp_item_match and not generic_snmp_match:
            continue
        specificity = (20 if rule_machine else 0) + (10 if selected else 0)
        matched.append((specificity, order, rule))
    if matched:
        return max(matched, key=lambda item: (item[0], item[1]))[2]
    return {
        "id": "default", "name": "Padrão imediato", "muted": False,
        "auto_ticket": False,
        "delivery_mode": "immediate", "batch_count": 5, "window_seconds": 60,
        "suppress_flapping": False, "flapping_window_seconds": 300,
        "flapping_min_transitions": 4,
    }


def _snmp_generic_item_keys(telemetry_conn: Any, machine_id: int, target_name: str) -> list[str]:
    """Resolve generic catalog item identities for an SNMP target at dispatch time."""
    if telemetry_conn is None or not target_name:
        return []
    try:
        row = telemetry_conn.execute(
            "SELECT * FROM snmp_latest WHERE collector_machine_id=%s AND lower(target_name)=lower(%s) LIMIT 1",
            (int(machine_id), str(target_name)),
        ).fetchone()
        if not row:
            return []
        from telemetry import discover_client_monitoring_items

        catalog = discover_client_monitoring_items([], [dict(row)])
        return list(dict.fromkeys(
            snmp_generic_item_rule_key(str(entry.get("category") or ""), str(entry.get("item_name") or ""))
            for entry in catalog if str(entry.get("category") or "").startswith("snmp_")
        ))
    except Exception:
        return []


def _notification_host_context(main_conn: Any, machine_id: int) -> dict[str, Any]:
    """Load minimal host metadata for rule matching; failures never stop alerting."""
    context: dict[str, Any] = {"machine_id": int(machine_id), "client_id": 0, "tags": []}
    try:
        row = main_conn.execute(
            "SELECT m.id AS machine_id,m.client_id,m.name,m.hostname,m.category,m.operating_system,"
            "COALESCE(NULLIF(c.company,''),c.name) AS client_name "
            "FROM machines m LEFT JOIN clients c ON c.id=m.client_id WHERE m.id=%s",
            (int(machine_id),),
        ).fetchone()
        if not row:
            return context
        context.update(dict(row))
        tags = main_conn.execute(
            "SELECT tag FROM monitoring_host_tags WHERE machine_id=%s ORDER BY tag",
            (int(machine_id),),
        ).fetchall()
        context["tags"] = [str(tag["tag"] if hasattr(tag, "keys") else tag[0]) for tag in tags]
    except Exception:
        return context
    return context


def _record_and_check_flapping(
    telemetry_conn: Any, *, machine_id: int, client_id: int, target_kind: str,
    target_name: str, previous_status: str, new_status: str, rule: dict[str, Any], now: datetime,
) -> bool:
    if not previous_status or previous_status == new_status:
        return False
    telemetry_conn.execute(
        """CREATE TABLE IF NOT EXISTS monitoring_notification_transitions (
            id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
            target_kind TEXT NOT NULL, target_name TEXT NOT NULL, previous_status TEXT NOT NULL,
            new_status TEXT NOT NULL, created_at TEXT NOT NULL
        )"""
    )
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    since = (now - timedelta(seconds=int(rule.get("flapping_window_seconds", 300)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    telemetry_conn.execute(
        "INSERT INTO monitoring_notification_transitions(machine_id,client_id,target_kind,target_name,previous_status,new_status,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",
        (int(machine_id), int(client_id), target_kind, target_name[:200], previous_status[:30], new_status[:30], stamp),
    )
    count = telemetry_conn.execute(
        "SELECT COUNT(*) FROM monitoring_notification_transitions WHERE machine_id=%s AND target_kind=%s AND target_name=%s AND created_at>=%s",
        (int(machine_id), target_kind, target_name[:200], since),
    ).fetchone()[0]
    # Bound history growth; only recent transitions are used for flap detection.
    telemetry_conn.execute("DELETE FROM monitoring_notification_transitions WHERE created_at<%s", (since,))
    return bool(rule.get("suppress_flapping")) and int(count) >= int(rule.get("flapping_min_transitions", 4))


def _alert_notification_item(alert: dict[str, Any]) -> tuple[str, str] | None:
    """Map telemetry alert codes to stable keys used by notification rules."""
    code = str(alert.get("code") or "").strip()
    low = code.casefold()
    if low in ("cpu_high", "cpu_warn"):
        return "metric|cpu", "CPU"
    if low in ("ram_high", "ram_warn"):
        return "metric|ram", "Memória RAM"
    if low in ("tcp_high", "tcp_warn"):
        return "metric|tcp", "Conexões TCP"
    for prefix, kind, label in (
        ("disk_high:", "disk", "Disco"), ("disk_warn:", "disk", "Disco"),
        ("svc_down:", "service", "Serviço"), ("svc_missing:", "service", "Serviço"),
        ("proc_down:", "process", "Processo"),
        ("plugin_crit:", "plugin", "Plugin"), ("plugin_warn:", "plugin", "Plugin"),
    ):
        if low.startswith(prefix):
            value = code[len(prefix):].strip()
            return (f"{kind}|{value}", f"{label} · {value}") if value else None
    return None


def _host_event_is_only_muted_services(cfg: dict[str, Any], machine_id: int, alerts: list[dict[str, Any]] | None) -> bool:
    if not alerts or not all(str(item.get("code", "")).startswith(("svc_down:", "svc_missing:")) for item in alerts):
        return False
    names = [str(item.get("code", "")).split(":", 1)[-1] for item in alerts]
    return all(resolve_notification_rule(cfg, machine_id=machine_id, target_kind="service", target_name=name, service_name=name).get("muted") for name in names)


_NOTIFICATION_SCHEMA_READY: set[str] = set()
_NOTIFICATION_SCHEMA_LOCK = threading.Lock()


def _schema_key(conn: Any) -> str:
    """Chave do banco (nomes das tabelas são do search_path da conexão)."""
    try:
        info = conn.info
        return f"{info.host}:{info.port}/{info.dbname}"
    except Exception:  # noqa: BLE001
        return None


def _ensure_notification_tables(conn: Any) -> None:
    """Cria/atualiza as tabelas uma vez por processo e banco (evita DDL a cada envio)."""
    key = _schema_key(conn)
    if key is None:  # conexão sem metadados: cria sempre, sem cache
        _create_notification_tables(conn)
        return
    if key in _NOTIFICATION_SCHEMA_READY:
        return
    with _NOTIFICATION_SCHEMA_LOCK:
        if key in _NOTIFICATION_SCHEMA_READY:
            return
        _create_notification_tables(conn)
        _NOTIFICATION_SCHEMA_READY.add(key)


def _create_notification_tables(conn: Any) -> None:
    execute_ddl_script(conn,
        """
        CREATE TABLE IF NOT EXISTS monitoring_notification_queue (
            id BIGSERIAL PRIMARY KEY, batch_key TEXT NOT NULL,
            machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL, client_label TEXT NOT NULL,
            notification_host_id INTEGER NOT NULL DEFAULT 0,
            target_kind TEXT NOT NULL, target_name TEXT NOT NULL, service_name TEXT NOT NULL DEFAULT '',
            previous_status TEXT NOT NULL, new_status TEXT NOT NULL,
            alerts_json TEXT NOT NULL DEFAULT '[]', summary_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL, due_at TEXT NOT NULL DEFAULT '',
            delivery_mode TEXT NOT NULL, batch_count INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
            occurrence_count INTEGER NOT NULL DEFAULT 1,
            next_attempt_at TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '', sent_at TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_monitoring_notification_queue_pending
            ON monitoring_notification_queue(status,due_at,next_attempt_at,batch_key);
        CREATE INDEX IF NOT EXISTS idx_monitoring_notification_queue_client_time
            ON monitoring_notification_queue(client_id,created_at DESC);
        CREATE TABLE IF NOT EXISTS monitoring_notification_transitions (
            id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
            target_kind TEXT NOT NULL, target_name TEXT NOT NULL, previous_status TEXT NOT NULL,
            new_status TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_monitoring_notification_transitions_target
            ON monitoring_notification_transitions(machine_id,target_kind,target_name,created_at);
        CREATE INDEX IF NOT EXISTS idx_monitoring_notification_transitions_time
            ON monitoring_notification_transitions(created_at);
        CREATE INDEX IF NOT EXISTS idx_monitoring_notification_queue_status_time
            ON monitoring_notification_queue(status,created_at);
        ALTER TABLE monitoring_notification_queue ADD COLUMN IF NOT EXISTS notification_host_id INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE monitoring_notification_queue ADD COLUMN IF NOT EXISTS occurrence_count INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE monitoring_notification_queue ADD COLUMN IF NOT EXISTS claimed_at TEXT NOT NULL DEFAULT '';
        """
    )


NOTIFICATION_SENDING_STALE_MINUTES = 10
NOTIFICATION_DISPATCH_RETENTION_DAYS = 30


def reset_stale_sending_notifications(telemetry_conn: Any, now: datetime) -> int:
    """Return claims to 'pending' only when the claim itself is old.

    The claim time (``claimed_at``) is used, never ``created_at``: a row created long
    ago and claimed a second ago is being delivered right now and must not be
    released, otherwise concurrent flushers would send the same alert twice.
    """
    cutoff = (now - timedelta(minutes=NOTIFICATION_SENDING_STALE_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cursor = telemetry_conn.execute(
        "UPDATE monitoring_notification_queue SET status='pending', claimed_at='' "
        "WHERE status='sending' AND COALESCE(NULLIF(claimed_at,''),%s)<=%s",
        (cutoff, cutoff),
    )
    return int(getattr(cursor, "rowcount", 0) or 0)


def notification_batch_already_delivered(telemetry_conn: Any, batch_key: str) -> bool:
    """True when this exact batch was already delivered to at least one channel.

    The marker is written in the same transaction as the 'sent' status, so it
    survives status changes made by the user (e.g. cleanup) and prevents a
    re-delivery if the status update is lost after the message left the server.
    """
    try:
        _ensure_dispatch_table(telemetry_conn)
        return telemetry_conn.execute(
            "SELECT 1 FROM monitoring_alert_dispatches WHERE dispatch_key=%s LIMIT 1",
            (f"batch:{batch_key}",),
        ).fetchone() is not None
    except Exception:
        return False


def clear_pending_monitoring_notifications(
    telemetry_conn: Any, *, duplicate_only: bool, now: datetime | None = None,
) -> dict[str, int]:
    """Remove pending/sending rows (``duplicate_only`` keeps one per alert identity)."""
    _ensure_notification_tables(telemetry_conn)
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = [dict(row) for row in telemetry_conn.execute(
        "SELECT id,batch_key,machine_id,notification_host_id,target_kind,target_name,service_name,"
        "previous_status,new_status,status FROM monitoring_notification_queue "
        "WHERE status IN ('pending','sending') ORDER BY id"
    ).fetchall()]
    if duplicate_only:
        removable = {int(row_id) for row_id in duplicate_pending_notification_ids(rows)}
    else:
        removable = {int(row["id"]) for row in rows}
    if removable:
        ids = sorted(removable)
        marks = ",".join("%s" for _ in ids)
        telemetry_conn.execute(
            f"UPDATE monitoring_notification_queue SET status='discarded', sent_at=%s, "
            f"last_error=%s WHERE id IN ({marks})",
            [stamp, "Removida pelo administrador" if not duplicate_only else "Duplicata removida pelo administrador", *ids],
        )
        telemetry_conn.commit()
    return {"pending": len(rows), "removed": len(removable), "kept": len(rows) - len(removable)}


def duplicate_pending_notification_ids(rows: list[dict[str, Any]]) -> list[int]:
    """Return redundant rows, keeping the newest one per alert identity and state.

    ``service_name`` is ignored on purpose: for SNMP, hosts and services it is
    empty or redundant, so identical alerts were never grouped before and the
    cleanup removed nothing.
    """
    groups: dict[tuple[str, int, str, str], list[int]] = {}
    for row in rows:
        status = str(row.get("status") or "").casefold()
        if status not in ("pending", "sending"):
            continue
        try:
            notification_host_id = int(row.get("notification_host_id") or 0)
            machine_id = int(row.get("machine_id") or 0)
        except (TypeError, ValueError, OverflowError):
            notification_host_id, machine_id = 0, 0
        key = (
            str(row.get("target_kind") or "").casefold(),
            notification_host_id or machine_id,
            str(row.get("target_name") or "").casefold(),
            str(row.get("new_status") or "").casefold(),
        )
        groups.setdefault(key, []).append(int(row["id"]))
    return [row_id for ids in groups.values() for row_id in sorted(ids)[:-1]]


def _notification_batch_ready(mode: str, count: int, batch_count: int, due_at: str, now_stamp: str) -> bool:
    """Count-window mode releases at threshold or at the window deadline."""
    mode = str(mode or "immediate")
    count_ready = mode in ("count", "count_window") and int(count) >= int(batch_count)
    time_ready = mode in ("window", "count_window") and str(due_at or "") <= str(now_stamp)
    return bool(count_ready or time_ready)


def _coalesce_notification_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse legacy per-event rows into one latest representative per batch."""
    if not events:
        return []
    representative = dict(events[-1])
    # The count controls eligibility; delivery is one representative, not a batch report.
    representative["occurrence_count"] = 1
    return [representative]


def _notification_batch_matches_state(events: list[dict[str, Any]], current_state: str | None) -> bool:
    if current_state is None:
        return False
    return all(str(event.get("new_status") or "").upper() == str(current_state).upper() for event in events)


def _send_event_batch(
    main_conn: Any, fernet: Fernet, cfg: dict[str, Any], events: list[dict[str, Any]],
    *, telegram_sender=send_telegram_message, email_sender=send_configured_email,
) -> dict[str, Any]:
    result: dict[str, Any] = {"sent_telegram": 0, "sent_email": 0, "errors": []}
    if not events:
        return result
    first = events[0]
    kind = {"snmp": "Dispositivo SNMP", "service": "Serviço", "machine": "Máquina"}.get(first["target_kind"], "Alvo")
    subject = f"[Synapse Monitoramento] {first['new_status']} · {first['client_label']} — {first['target_name']}"
    lines = [
        "Synapse Admin · alerta de monitoramento",
        f"Cliente: {first['client_label']}",
        f"{kind}: {first['target_name']}",
        f"Mudança de estado: {first.get('previous_status') or 'desconhecido'} → {first['new_status']}",
        f"Detectado em: {format_server_datetime(first.get('created_at'))}",
    ]
    alert = next((item for item in first.get("alerts") or [] if str(item.get("message") or "").strip()), None)
    if alert:
        lines.append(f"[{alert.get('level') or alert.get('severity') or first['new_status']}] {str(alert['message']).strip()[:300]}")
    body = "\n".join(lines)
    if cfg.get("send_telegram"):
        all_tg = list_available_telegram_configs(main_conn, fernet)
        selected_ids = set(cfg.get("telegram_setting_ids") or [])
        for tg in all_tg:
            if not tg.get("enabled") or (selected_ids and tg["id"] not in selected_ids):
                continue
            try:
                telegram_sender(tg.get("bot_token", ""), tg.get("chat_id", ""), body)
                result["sent_telegram"] += 1
            except Exception as exc:
                result["errors"].append(f"Telegram ({tg.get('name', tg['id'])}): {exc}")
    if cfg.get("send_email") and cfg.get("email_recipients"):
        smtp_cfg = load_smtp_config(main_conn, fernet)
        if smtp_cfg.get("enabled"):
            for recipient in cfg["email_recipients"]:
                try:
                    email_sender(smtp_cfg, recipient, subject, body)
                    result["sent_email"] += 1
                except Exception as exc:
                    result["errors"].append(f"E-mail ({recipient}): {exc}")
    return result


def flush_pending_monitoring_notifications(
    main_conn: Any, telemetry_conn: Any, fernet: Fernet,
    *, now: datetime | None = None, telegram_sender=send_telegram_message,
    email_sender=send_configured_email, limit: int = 25,
) -> int:
    """Send due buffered events. Claims queue rows transactionally and retries failures with backoff."""
    _ensure_notification_tables(telemetry_conn)
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    base_cfg = load_monitoring_alert_config(main_conn, fernet)
    reset_stale_sending_notifications(telemetry_conn, now)
    groups = telemetry_conn.execute(
        """SELECT batch_key, MIN(due_at) AS due_at, MIN(created_at) AS first_at,
                  MAX(batch_count) AS batch_count, MAX(delivery_mode) AS delivery_mode,
                  SUM(COALESCE(occurrence_count,1)) AS n
           FROM monitoring_notification_queue
           WHERE status='pending' AND (next_attempt_at='' OR next_attempt_at<=%s)
           GROUP BY batch_key
           ORDER BY first_at LIMIT %s""",
        (stamp, max(1, min(100, int(limit)))),
    ).fetchall()
    sent_groups = 0
    for group in groups:
        ready = _notification_batch_ready(
            str(group["delivery_mode"]), int(group["n"]), int(group["batch_count"]),
            str(group["due_at"] or ""), stamp,
        )
        if not ready:
            continue
        try:
            # This connection may hold the just-recorded flap transition; commit it before claiming.
            telemetry_conn.commit()
            telemetry_conn.execute("BEGIN")
            rows = telemetry_conn.execute(
                "SELECT * FROM monitoring_notification_queue WHERE batch_key=%s AND status='pending' ORDER BY id",
                (group["batch_key"],),
            ).fetchall()
            if not rows:
                telemetry_conn.rollback()
                continue
            ids = [int(row["id"]) for row in rows]
            placeholders = ",".join("%s" for _ in ids)
            claim = telemetry_conn.execute(
                f"UPDATE monitoring_notification_queue SET status='sending', claimed_at=%s "
                f"WHERE id IN ({placeholders}) AND status='pending'", [stamp, *ids]
            )
            if int(getattr(claim, "rowcount", len(ids))) != len(ids):
                telemetry_conn.rollback()
                continue
            telemetry_conn.commit()
        except Exception:
            telemetry_conn.rollback()
            continue
        events = []
        for row in rows:
            try:
                alerts = json.loads(row["alerts_json"] or "[]")
                summary = json.loads(row["summary_json"] or "{}")
            except json.JSONDecodeError:
                alerts, summary = [], {}
            events.append({**dict(row), "alerts": alerts, "summary": summary})
        # Check the latest persisted state immediately before delivery. A recovery
        # or any other transition invalidates the old pending state, like a delayed
        # notification; transport retries never create a new alert.
        current_state = None
        first_event = events[0] if events else None
        if first_event:
            state_name = str(first_event.get("service_name") or first_event.get("target_name") or "")
            try:
                latest = telemetry_conn.execute(
                    "SELECT new_status FROM monitoring_notification_transitions WHERE machine_id=%s AND target_kind=%s AND target_name=%s ORDER BY id DESC LIMIT 1",
                    (int(first_event["machine_id"]), str(first_event["target_kind"]), state_name),
                ).fetchone()
                current_state = str(latest["new_status"] if hasattr(latest, "keys") else latest[0]) if latest else None
            except Exception:
                current_state = None
        if not _notification_batch_matches_state(events, current_state):
            ids_to_discard = [int(event["id"]) for event in events]
            marks = ",".join("%s" for _ in ids_to_discard)
            telemetry_conn.execute(
                f"UPDATE monitoring_notification_queue SET status='discarded',sent_at=%s,last_error='Estado do alvo mudou antes da entrega' WHERE id IN ({marks})",
                [stamp, *ids_to_discard],
            )
            telemetry_conn.commit()
            sent_groups += 1
            continue
        skipped_ids = []
        deliverable = []
        for event in events:
            event_cfg = resolve_monitoring_alert_config(base_cfg, int(event.get("client_id") or 0))
            policy = resolve_notification_rule(
                event_cfg, machine_id=int(event["machine_id"]), target_kind=str(event["target_kind"]),
                target_name=str(event["target_name"]), service_name=str(event.get("service_name") or ""),
                host_context=_notification_host_context(main_conn, int(event.get("notification_host_id") or event["machine_id"])),
            )
            if policy.get("muted") or _in_maintenance_window(event_cfg, now):
                skipped_ids.append(int(event["id"]))
            else:
                deliverable.append(event)
        if skipped_ids:
            skip_marks = ",".join("%s" for _ in skipped_ids)
            telemetry_conn.execute(
                f"UPDATE monitoring_notification_queue SET status='skipped', sent_at=%s WHERE id IN ({skip_marks})",
                [stamp, *skipped_ids],
            )
        events = deliverable
        ids = [int(event["id"]) for event in events]
        if not ids:
            sent_groups += 1
            continue
        cfg = resolve_monitoring_alert_config(base_cfg, int(events[0].get("client_id") or 0))
        placeholders = ",".join("%s" for _ in ids)
        if notification_batch_already_delivered(telemetry_conn, str(group["batch_key"])):
            # Never deliver the same batch twice, even if its status was lost.
            telemetry_conn.execute(
                f"UPDATE monitoring_notification_queue SET status='sent', sent_at=%s, "
                f"last_error='Já entregue anteriormente; reenvio evitado' WHERE id IN ({placeholders})",
                [stamp, *ids],
            )
            telemetry_conn.commit()
            sent_groups += 1
            continue
        if not cfg.get("enabled") or not (cfg.get("send_telegram") or cfg.get("send_email")):
            telemetry_conn.execute(f"UPDATE monitoring_notification_queue SET status='skipped', sent_at=%s WHERE id IN ({placeholders})", [stamp, *ids])
            telemetry_conn.commit()
            sent_groups += 1
            continue
        cooldown_min = int(cfg.get("cooldown_minutes") or 0)
        if cooldown_min > 0:
            _ensure_dispatch_table(telemetry_conn)
            since = (now - timedelta(minutes=cooldown_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
            recently_sent = False
            for event in events:
                evt_code = f"alert_sent:{event['target_kind']}:{event['target_name']}:{event['new_status']}"
                if telemetry_conn.execute(
                    "SELECT 1 FROM monitoring_alert_dispatches WHERE machine_id=%s AND dispatch_key=%s AND created_at>=%s LIMIT 1",
                    (int(event["machine_id"]), evt_code, since),
                ).fetchone():
                    recently_sent = True
                    break
            if recently_sent:
                telemetry_conn.execute(f"UPDATE monitoring_notification_queue SET status='skipped', sent_at=%s WHERE id IN ({placeholders})", [stamp, *ids])
                telemetry_conn.commit()
                sent_groups += 1
                continue
        # Legacy databases may contain one row per duplicate event. Coalesce
        # them to a single representative payload and report only the count.
        delivery_events = _coalesce_notification_events(events)
        representative = delivery_events[0]
        delivery = _send_event_batch(main_conn, fernet, cfg, delivery_events, telegram_sender=telegram_sender, email_sender=email_sender)
        if delivery["sent_telegram"] or delivery["sent_email"]:
            partial_error = "; ".join(delivery["errors"])[:1000]
            representative_id = int(representative["id"])
            duplicate_ids = [int(event["id"]) for event in events if int(event["id"]) != representative_id]
            if duplicate_ids:
                duplicate_marks = ",".join("%s" for _ in duplicate_ids)
                telemetry_conn.execute(
                    f"UPDATE monitoring_notification_queue SET status='discarded', sent_at=%s, last_error='Duplicata descartada; somente a notificação representativa foi mantida' WHERE id IN ({duplicate_marks})",
                    [stamp, *duplicate_ids],
                )
            telemetry_conn.execute(
                "UPDATE monitoring_notification_queue SET status='sent', sent_at=%s, last_error=%s WHERE id=%s",
                [stamp, partial_error, representative_id],
            )
            _ensure_dispatch_table(telemetry_conn)
            dispatch_keys = {
                (int(representative["machine_id"]), int(representative["client_id"]),
                 f"alert_sent:{representative['target_kind']}:{representative['target_name']}:{representative['new_status']}",
                 str(representative["previous_status"]), str(representative["new_status"]))
            }
            dispatch_keys.add((int(representative["machine_id"]), int(representative["client_id"]), f"batch:{group['batch_key']}", str(representative["previous_status"]), str(representative["new_status"])))
            with telemetry_conn.cursor() as dispatch_cursor:
                dispatch_cursor.executemany(
                    "INSERT INTO monitoring_alert_dispatches(machine_id,client_id,dispatch_key,previous_status,new_status,summary,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                    [(mid, cid, key, prev, new, "Notificação representativa enviada; eventos repetidos descartados", stamp) for mid, cid, key, prev, new in dispatch_keys],
                )
            telemetry_conn.execute(
                "DELETE FROM monitoring_alert_dispatches WHERE created_at<%s",
                ((now - timedelta(days=NOTIFICATION_DISPATCH_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"),),
            )
            # Persist delivery immediately: a later failure in the same connection
            # must never bring a delivered alert back to 'pending'.
            telemetry_conn.commit()
            sent_groups += 1
        else:
            attempts = max(int(row["attempts"]) for row in rows) + 1
            backoff = min(3600, 60 * (2 ** min(attempts - 1, 6)))
            retry_at = (now + timedelta(seconds=backoff)).strftime("%Y-%m-%dT%H:%M:%SZ")
            error_text = "; ".join(delivery["errors"])[:1000] or "Nenhum canal externo aceitou a notificação."
            telemetry_conn.execute(
                f"UPDATE monitoring_notification_queue SET status='pending', attempts=%s, next_attempt_at=%s, last_error=%s WHERE id IN ({placeholders})",
                [attempts, retry_at, error_text, *ids],
            )
    return sent_groups


def _ensure_dispatch_table(conn: Any) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS monitoring_alert_dispatches (
            id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
            dispatch_key TEXT NOT NULL, previous_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
        )"""
    )


def _is_acknowledged_security_alert(
    telemetry_conn: Any, machine_id: int, alert: dict[str, Any]
) -> bool:
    code = str(alert.get("code") or "")
    code_lower = code.casefold()
    if not code_lower.startswith(("plugin_warn:synapse: security logs", "plugin_crit:synapse: security logs")):
        return False
    message = str(alert.get("message") or "")
    prefix = "Plugin 'Synapse: Security Logs': "
    if not message.startswith(prefix):
        return False
    severity = "CRIT" if code_lower.startswith("plugin_crit:") else "WARN"
    summary = message[len(prefix):][:240]
    try:
        return telemetry_conn.execute(
            "SELECT 1 FROM security_alert_events WHERE machine_id=%s AND status=%s AND substring(summary from 1 for 240)=%s AND acknowledgement<>'' LIMIT 1",
            (int(machine_id), severity, summary),
        ).fetchone() is not None
    except Exception:
        return False


def _apply_behavior_to_notification(
    result: dict[str, Any], *, telemetry_conn: Any, main_conn: Any, host_id: int, client_id: Any,
    target_kind: str, target_name: str, service_name: str, new_status: str, alerts: Any, force_test: bool,
) -> bool:
    """Aplica as regras de comportamento ao envio. Retorna ``True`` quando o envio é suprimido.

    Regras com "Não notificar" ou "Não abrir chamado" valem para o alvo/estado atual,
    independentemente da regra de notificação escolhida. Falha nas regras nunca impede
    a notificação (comportamento padrão mantido)."""
    behavior: dict[str, Any] = {}
    if not force_test and telemetry_conn is not None:
        try:
            from monitoring_behavior_rules import host_context, item_kind, load_behavior_rules, resolve_behavior
            behavior_rules = load_behavior_rules(telemetry_conn)
            if behavior_rules:
                snmp_target = ""
                if str(target_kind).casefold() == "snmp" and target_name:
                    from monitoring_behavior_rules import snmp_target_key
                    snmp_target = snmp_target_key(host_id, target_name)
                behavior = resolve_behavior(behavior_rules, {
                    **host_context(main_conn, int(host_id or 0), int(client_id or 0)),
                    "target_kind": str(target_kind),
                    "snmp_target": snmp_target,
                    "item_name": str(service_name or target_name),
                    "item_kind": item_kind("", service_name or target_name, target_kind),
                    "state": str(new_status or "").upper(),
                })
        except Exception:  # noqa: BLE001 - regras nunca impedem a notificação por falha própria
            behavior = {}
    if behavior.get("open_tickets") is False:
        result["behavior_ticket_allowed"] = False
        result["auto_ticket"] = False
    if behavior.get("notify") is False:
        result["skipped"] = True
        result["suppressed_behavior_rule"] = (behavior.get("matched_rules") or [""])[0]
        return True
    flagged = [a for a in (alerts or []) if isinstance(a, dict)]
    if flagged and all(alert.get("behavior_notify") is False for alert in flagged):
        result["skipped"] = True
        result["suppressed_behavior_rule"] = "alerta"
        return True
    return False


def dispatch_monitoring_alerts(
    main_conn: Any,
    telemetry_conn: Any | None,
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
    service_name: str = "",
    target_item_key: str = "",
    snmp_target_name: str = "",
    notification_host_id: int | None = None,
    _split_item_alerts: bool = True,
    force_test: bool = False,
    telegram_sender=send_telegram_message,
    email_sender=send_configured_email,
) -> dict[str, Any]:
    """Send monitoring alerts to configured Telegram bots and/or SMTP email recipients."""
    cfg = resolve_monitoring_alert_config(load_monitoring_alert_config(main_conn, fernet), client_id)
    result: dict[str, Any] = {"sent_telegram": 0, "sent_email": 0, "skipped": False, "errors": []}

    # Acknowledged security events must be removed before host alerts are split
    # into item-specific batches, otherwise they could be re-notified as plugins.
    if not force_test and target_kind in ("machine", "host") and telemetry_conn is not None and alerts:
        original_alerts = alerts
        alerts = [item for item in alerts if not _is_acknowledged_security_alert(telemetry_conn, machine_id, item)]
        if original_alerts and not alerts:
            result["skipped"] = True
            result["suppressed_acknowledged_or_muted"] = True
            return result

    # Split host alert bundles when an item-specific rule exists; each item's
    # queue is isolated so count/window thresholds never mix different items.
    if not force_test and _split_item_alerts and target_kind in ("machine", "host") and alerts:
        grouped: dict[str, dict[str, Any]] = {}
        remaining: list[dict[str, Any]] = []
        for alert in alerts:
            mapped = _alert_notification_item(alert)
            if not mapped or mapped[0].startswith("service|"):
                remaining.append(alert)
                continue
            item_key, item_label = mapped
            item_rule = resolve_notification_rule(
                cfg, machine_id=machine_id, target_kind="item", target_name=item_label,
                service_name=item_key, target_item_key=item_key,
                host_context=_notification_host_context(main_conn, int(notification_host_id or machine_id)),
            )
            if item_rule.get("id") == "default":
                remaining.append(alert)
                continue
            group = grouped.setdefault(item_key, {"label": item_label, "alerts": []})
            group["alerts"].append(alert)
        if grouped:
            parts = []
            for item_key, group in grouped.items():
                levels = [str(a.get("level") or a.get("severity") or "WARN").upper() for a in group["alerts"]]
                parts.append(dispatch_monitoring_alerts(
                    main_conn, telemetry_conn, fernet,
                    machine_id=machine_id, client_id=client_id, client_label=client_label,
                    target_name=group["label"], previous_status=previous_status,
                    new_status="CRIT" if "CRIT" in levels else "WARN", alerts=group["alerts"],
                    summary=summary, target_kind="item", service_name=item_key,
                    target_item_key=item_key, notification_host_id=notification_host_id, _split_item_alerts=False,
                    telegram_sender=telegram_sender, email_sender=email_sender,
                ))
            if remaining:
                parts.append(dispatch_monitoring_alerts(
                    main_conn, telemetry_conn, fernet,
                    machine_id=machine_id, client_id=client_id, client_label=client_label,
                    target_name=target_name, previous_status=previous_status, new_status=new_status,
                    alerts=remaining, summary=summary, target_kind=target_kind,
                    notification_host_id=notification_host_id, _split_item_alerts=False, telegram_sender=telegram_sender, email_sender=email_sender,
                ))
            return {
                "sent_telegram": sum(int(x.get("sent_telegram", 0)) for x in parts),
                "sent_email": sum(int(x.get("sent_email", 0)) for x in parts),
                "queued": any(bool(x.get("queued")) for x in parts),
                "auto_ticket": any(bool(x.get("auto_ticket")) for x in parts),
                "skipped": all(bool(x.get("skipped")) for x in parts),
                "errors": [e for x in parts for e in x.get("errors", [])],
                "notification_rule_id": str(parts[0].get("notification_rule_id", "default")),
                "item_results": parts,
            }

    generic_snmp_keys = (
        _snmp_generic_item_keys(telemetry_conn, machine_id, snmp_target_name)
        if target_kind == "snmp" and not force_test else []
    )
    policy = resolve_notification_rule(
        cfg, machine_id=machine_id,
        target_kind="service" if target_kind == "service" else ("item" if target_kind == "item" else ("snmp" if target_kind == "snmp" else "host")),
        target_name=target_name, service_name=service_name, target_item_key=target_item_key,
        target_item_keys=generic_snmp_keys,
        host_context=_notification_host_context(main_conn, int(notification_host_id or machine_id)),
    )
    result["notification_rule_id"] = str(policy.get("id") or "default")
    result["auto_ticket"] = bool(policy.get("auto_ticket", False))
    # Regras de comportamento (condições → ações): podem silenciar ou bloquear chamados
    # para este alvo/estado, independentemente da regra de notificação escolhida.
    if _apply_behavior_to_notification(
            result, telemetry_conn=telemetry_conn, main_conn=main_conn,
            host_id=int(notification_host_id or machine_id), client_id=client_id, target_kind=target_kind,
            target_name=target_name, service_name=service_name, new_status=new_status,
            alerts=alerts, force_test=force_test):
        return result
    transition_is_flapping = False
    if not force_test:
        if telemetry_conn is not None and previous_status and str(previous_status).upper() != str(new_status).upper():
            # Persist the latest state and invalidate buffered notifications even
            # when this transition is muted, in maintenance, or recovery alerts
            # are disabled. A delayed notification must never describe stale state.
            _ensure_notification_tables(telemetry_conn)
            state_key = str(service_name or target_name)[:200]
            pending_rows = telemetry_conn.execute(
                "SELECT COUNT(*) FROM monitoring_notification_queue WHERE machine_id=%s AND target_kind=%s AND COALESCE(NULLIF(service_name,''),target_name)=%s AND status='pending'",
                (int(machine_id), str(target_kind), state_key),
            ).fetchone()
            cancelled_pending = int(pending_rows[0] if pending_rows else 0)
            telemetry_conn.execute(
                "UPDATE monitoring_notification_queue SET status='discarded',sent_at=%s,last_error='Estado do alvo mudou antes da entrega' WHERE machine_id=%s AND target_kind=%s AND COALESCE(NULLIF(service_name,''),target_name)=%s AND status='pending'",
                (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), int(machine_id), str(target_kind), state_key),
            )
            transition_is_flapping = _record_and_check_flapping(
                telemetry_conn, machine_id=machine_id, client_id=client_id,
                target_kind=str(target_kind), target_name=state_key,
                previous_status=previous_status, new_status=new_status, rule=policy,
                now=datetime.now(timezone.utc),
            )
            if cancelled_pending and str(new_status).upper() == "OK":
                # Atraso de recuperação: não enviar recuperação isolada para um
                # incidente cujas notificações ainda estavam pendentes.
                previously_delivered = False
                try:
                    _ensure_dispatch_table(telemetry_conn)
                    recovered_key = f"alert_sent:{target_kind}:{target_name}:OK"
                    incident_keys = [f"alert_sent:{target_kind}:{target_name}:{status}" for status in ("WARN", "CRIT", "OFFLINE")]
                    previously_delivered = telemetry_conn.execute(
                        "SELECT 1 FROM monitoring_alert_dispatches WHERE machine_id=%s AND dispatch_key IN (%s,%s,%s) AND created_at>COALESCE((SELECT MAX(created_at) FROM monitoring_alert_dispatches WHERE machine_id=%s AND dispatch_key=%s),'') LIMIT 1",
                        (int(machine_id), *incident_keys, int(machine_id), recovered_key),
                    ).fetchone() is not None
                except Exception:
                    previously_delivered = True  # fail open for recovery notification
                if not previously_delivered:
                    result["skipped"] = True
                    result["discarded_pending"] = True
                    return result
        if _in_maintenance_window(cfg):
            result["skipped"] = True
            result["suppressed_maintenance"] = True
            return result
        if not cfg.get("enabled"):
            result["skipped"] = True
            return result
        if target_kind in ("machine", "host") and alerts:
            original_alerts = alerts
            alerts = [
                item for item in alerts
                if not (
                    str(item.get("code", "")).startswith(("svc_down:", "svc_missing:"))
                    and resolve_notification_rule(
                        cfg, machine_id=machine_id, target_kind="service",
                        target_name=str(item.get("code", "")).split(":", 1)[-1],
                        service_name=str(item.get("code", "")).split(":", 1)[-1],
                    ).get("id") != "default"
                )
            ]
            if not alerts and original_alerts:
                result["skipped"] = True
                result["suppressed_acknowledged_or_muted"] = True
                return result
        if policy.get("muted"):
            result["skipped"] = True
            return result
        if transition_is_flapping:
            result["skipped"] = True
            result["suppressed_flapping"] = True
            return result
        # Operações (nova aba "Problemas ativos"): reconhecimento, manutenção
        # programada e dependências pai/filho suprimem o alerta, nunca a coleta.
        try:
            from monitoring_operations import notification_suppression_reason, record_suppressed
            _reason = notification_suppression_reason(
                main_conn, telemetry_conn, machine_id=int(machine_id), client_id=int(client_id),
                target_kind=str(target_kind), target_name=str(target_name), service_name=str(service_name or ""),
                target_item_key=str(target_item_key or ""), snmp_target_name=str(snmp_target_name or ""),
                new_status=str(new_status),
            )
        except Exception:
            _reason = ""
        if _reason:
            result["skipped"] = True
            if _reason == "ack":
                result["suppressed_ack"] = True
            elif _reason == "maintenance":
                result["suppressed_maintenance_schedule"] = True
            else:
                result["suppressed_dependency"] = _reason.split(":", 1)[-1]
            if telemetry_conn is not None:
                record_suppressed(telemetry_conn, machine_id=int(machine_id), client_id=int(client_id),
                                  reason=_reason, detail=str(target_name)[:200])
            return result
        mode = str(policy.get("delivery_mode") or "immediate")
        if not _should_notify_transition(cfg, previous_status, new_status):
            result["skipped"] = True
            return result
        if mode in ("count", "window", "count_window") and telemetry_conn is not None:
            _ensure_notification_tables(telemetry_conn)
            now = datetime.now(timezone.utc)
            stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            state_key = str(service_name or target_name)[:200]
            key_src = "|".join((str(machine_id), str(target_kind), state_key, str(new_status).upper(), str(policy.get("id", "default")), mode, str(policy.get("batch_count")), str(policy.get("window_seconds"))))
            batch_key = hashlib.sha256(key_src.encode("utf-8")).hexdigest()
            if mode in ("window", "count_window"):
                first = telemetry_conn.execute(
                    "SELECT MIN(created_at) FROM monitoring_notification_queue WHERE batch_key=%s AND status='pending'", (batch_key,)
                ).fetchone()[0]
                due = datetime.strptime(first, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if first else now
                due_at = (due + timedelta(seconds=int(policy.get("window_seconds", 60)))).strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                due_at = stamp
            existing_batch = telemetry_conn.execute(
                "SELECT id,occurrence_count FROM monitoring_notification_queue WHERE batch_key=%s AND status='pending' ORDER BY id LIMIT 1",
                (batch_key,),
            ).fetchone()
            if existing_batch:
                existing_id = int(existing_batch["id"] if hasattr(existing_batch, "keys") else existing_batch[0])
                telemetry_conn.execute(
                    "UPDATE monitoring_notification_queue SET occurrence_count=COALESCE(occurrence_count,1)+1,alerts_json=%s,summary_json=%s WHERE id=%s AND status='pending'",
                    (json.dumps(alerts or [], ensure_ascii=False), json.dumps(summary or {}, ensure_ascii=False), existing_id),
                )
            else:
                telemetry_conn.execute(
                    """INSERT INTO monitoring_notification_queue
                   (batch_key,machine_id,client_id,client_label,notification_host_id,target_kind,target_name,service_name,
                    previous_status,new_status,alerts_json,summary_json,created_at,due_at,delivery_mode,batch_count,occurrence_count)
                   VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1)""",
                    (batch_key, int(machine_id), int(client_id), str(client_label), int(notification_host_id or machine_id), str(target_kind), str(target_name)[:200],
                     str(service_name or "")[:200], str(previous_status)[:30], str(new_status)[:30],
                     json.dumps(alerts or [], ensure_ascii=False), json.dumps(summary or {}, ensure_ascii=False),
                     stamp, due_at, mode, max(1, int(policy.get("batch_count", 5)))),
                )
            telemetry_conn.commit()
            result["queued"] = True
            result["queued_count"] = int(telemetry_conn.execute(
                "SELECT COALESCE(SUM(occurrence_count),0) FROM monitoring_notification_queue WHERE batch_key=%s AND status='pending'", (batch_key,)
            ).fetchone()[0])
            if mode == "count" and result["queued_count"] >= max(1, int(policy.get("batch_count", 5))):
                flushed = flush_pending_monitoring_notifications(
                    main_conn, telemetry_conn, fernet, now=now,
                    telegram_sender=telegram_sender, email_sender=email_sender,
                )
                result["flushed_groups"] = flushed
            result["skipped"] = True
            return result
        # Cooldown check using dedicated monitoring_alert_dispatches table when available
        cooldown_min = int(cfg.get("cooldown_minutes") or 0)
        # Applies to every transition, recovery included: concurrent workers that
        # process the same sample must not deliver the same CRIT -> OK twice.
        if cooldown_min > 0 and telemetry_conn is not None and str(previous_status or "") and str(new_status or ""):
            _ensure_dispatch_table(telemetry_conn)
            since = (datetime.now(timezone.utc) - timedelta(minutes=cooldown_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
            evt_code = f"alert_sent:{target_kind}:{target_name}:{new_status}"
            recent = telemetry_conn.execute(
                "SELECT 1 FROM monitoring_alert_dispatches WHERE machine_id=%s AND dispatch_key=%s AND created_at>=%s LIMIT 1",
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
        _ensure_dispatch_table(telemetry_conn)
        evt_code = f"alert_sent:{target_kind}:{target_name}:{new_status}"
        telemetry_conn.execute(
            """
            INSERT INTO monitoring_alert_dispatches (machine_id, client_id, dispatch_key, previous_status, new_status, summary, created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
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
        telemetry_conn.commit()
    return result
