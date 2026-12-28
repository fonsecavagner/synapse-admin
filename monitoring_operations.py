# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Operações de monitoração: problemas ativos, reconhecimento, manutenção,
dependências, regras de limiares, previsão, disponibilidade/SLA, gráficos salvos
e checks nativos configuráveis (catálogo).

Todas as tabelas novas ficam no banco de telemetria (mesmo arquivo do
``telemetry``) e são criadas por ``ensure_operations_schema``. As funções são
puras ou recebem a conexão pronta, para serem testadas sem Streamlit.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timedelta, UTC
from typing import Any
from collections.abc import Iterable

UTC_STAMP = "%Y-%m-%dT%H:%M:%SZ"
SEVERITY_RANK = {"OK": 0, "INFO": 0, "UNKNOWN": 1, "WARN": 2, "CRIT": 3, "OFFLINE": 3}
PROBLEM_SEVERITIES = ("CRIT", "WARN", "UNKNOWN", "OFFLINE")
MAX_TEXT = 300
_NAME_RE = re.compile(r"[^\x00-\x1f\x7f]{1,120}\Z")
_TIME_RE = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d\Z")
_HOST_PATTERN_RE = re.compile(r"[\w\-\.\*\?\s]{0,120}\Z")


def utc_stamp(dt: datetime | None = None) -> str:
    return (dt or datetime.now(UTC)).strftime(UTC_STAMP)


def parse_stamp(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text, UTC_STAMP).replace(tzinfo=UTC)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            return None


def _clean(value: Any, limit: int = MAX_TEXT) -> str:
    return " ".join(str(value or "").split())[:limit]


def _clean_name(value: Any, fallback: str = "") -> str:
    name = _clean(value, 120)
    return name if _NAME_RE.fullmatch(name) else fallback


def _as_int(value: Any, default: int = 0, lo: int = -2_000_000_000, hi: int = 2_000_000_000) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(hi, num))


def _as_float(value: Any, default: float | None = None, lo: float = -1e15, hi: float = 1e15) -> float | None:
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(num):
        return default
    return max(lo, min(hi, num))


# ---------------------------------------------------------------------------
# Chaves estáveis de problema / item
# ---------------------------------------------------------------------------

def map_alert_code(code: Any) -> tuple[str, str] | None:
    """Mapeia o código do alerta do agente para (item_key, rótulo). Mesma regra
    usada pelas regras de notificação (``_alert_notification_item``)."""
    text = str(code or "").strip()
    low = text.casefold()
    if low in ("cpu_high", "cpu_warn", "cpu_low", "cpu_low_warn"):
        return "metric|cpu", "CPU"
    if low in ("ram_high", "ram_warn"):
        return "metric|ram", "Memória RAM"
    if low in ("swap_high", "swap_warn"):
        return "metric|swap", "Swap"
    if low in ("tcp_high", "tcp_warn"):
        return "metric|tcp", "Conexões TCP"
    if low.startswith("agent_offline"):
        return "host|conectividade", "Conectividade"
    for prefix, kind, label in (
        ("disk_high:", "disk", "Disco"),
        ("disk_warn:", "disk", "Disco"),
        ("svc_down:", "service", "Serviço"),
        ("svc_missing:", "service", "Serviço"),
        ("proc_down:", "process", "Processo"),
        ("plugin_crit:", "plugin", "Plugin"),
        ("plugin_warn:", "plugin", "Plugin"),
    ):
        if low.startswith(prefix):
            value = text[len(prefix):].strip()
            return (f"{kind}|{value}", f"{label} · {value}") if value else None
    if text:
        return f"code|{text}", text
    return None


_VALUE_RE = re.compile(r"(-?\d+(?:[.,]\d+)?)\s*%")


def problem_value(code: Any, detail: Any) -> float | None:
    """Valor numérico (%) usado pelas regras de limiar (CPU, RAM, swap, TCP, discos)."""
    low = str(code or "").casefold()
    if not low.startswith(("cpu_", "ram_", "swap_", "tcp_", "disk_")):
        return None
    match = _VALUE_RE.search(str(detail or ""))
    if not match:
        return None
    try:
        return float(match.group(1).replace(",", "."))
    except ValueError:
        return None


MAX_THRESHOLD_ITEM_KEYS = 50
_THRESHOLD_ITEM_KIND_LABELS = {"metric": "Métrica", "disk": "Disco", "service": "Serviço", "process": "Processo", "plugin": "Plugin"}
_THRESHOLD_METRIC_LABELS = {"cpu": "CPU (%)", "ram": "Memória RAM (%)", "swap": "Swap (%)", "tcp": "Conexões TCP (total)"}
_THRESHOLD_WILDCARD_LABELS = {
    "disk": "Todos os discos (qualquer ponto de montagem)", "service": "Qualquer serviço",
    "process": "Qualquer processo", "plugin": "Qualquer plugin", "metric": "Qualquer métrica do sistema",
}
THRESHOLD_FIXED_ITEMS = (
    ("metric|cpu", "CPU (%)"),
    ("metric|ram", "Memória RAM (%)"),
    ("metric|swap", "Swap (%)"),
    ("metric|tcp", "Conexões TCP (total)"),
    ("disk|*", "Todos os discos (qualquer ponto de montagem)"),
)
_THRESHOLD_ITEM_KEY_RE = re.compile(r"([a-z][a-z_]{1,20})\|([^\x00-\x1f\x7f]{1,160})")
_THRESHOLD_NUMERIC_RE = re.compile(r"-?\d+(?:[.,]\d+)?")
PLUGIN_METRIC_SEP = "::"
THRESHOLD_NUMERIC_KINDS = ("metric", "disk", "plugin")


def plugin_metric_item_key(plugin_name: Any, metric_name: Any) -> str:
    """Chave de item numérico de plugin/script: ``plugin|<plugin>::<métrica>``."""
    return f"plugin|{str(plugin_name or '').strip()}{PLUGIN_METRIC_SEP}{str(metric_name or '').strip()}"


def split_plugin_metric_item(key: Any) -> tuple[str, str] | None:
    """``plugin|Ping::ping_loss_percent`` → ``("Ping", "ping_loss_percent")``."""
    kind, _, value = str(key or "").strip().partition("|")
    if kind != "plugin" or PLUGIN_METRIC_SEP not in value:
        return None
    name, _, metric = value.partition(PLUGIN_METRIC_SEP)
    name, metric = name.strip(), metric.strip()
    return (name, metric) if name and metric else None


def _metric_number(value: Any) -> float | None:
    """Número finito de uma métrica; ``None`` para texto, booleano ou ausente."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    else:
        text = str(value).strip()
        if not _THRESHOLD_NUMERIC_RE.fullmatch(text):
            return None
        num = float(text.replace(",", "."))
    return num if math.isfinite(num) else None


def metric_direction_of(metric: dict[str, Any]) -> str:
    """Direção do limiar de uma métrica (``min`` = abaixo é pior)."""
    raw = str(metric.get("dir") or "").strip().lower()
    if raw in ("min", "lower", "<"):
        return "min"
    if raw in ("max", "upper", ">"):
        return "max"
    warn, crit = _metric_number(metric.get("warn")), _metric_number(metric.get("crit"))
    if warn is not None and crit is not None and crit < warn:
        return "min"
    return "max"


def metric_level(metric: dict[str, Any]) -> int:
    """0=OK, 1=WARN, 2=CRIT de uma métrica numérica, respeitando a direção."""
    if not isinstance(metric, dict):
        return 0
    value = _metric_number(metric.get("value"))
    if value is None:
        return 0
    warn, crit = _metric_number(metric.get("warn")), _metric_number(metric.get("crit"))
    direction = metric_direction_of(metric)

    def _breach(limit: float) -> bool:
        return value <= limit if direction == "min" else value >= limit

    if crit is not None and _breach(crit):
        return 2
    if warn is not None and _breach(warn):
        return 1
    return 0


def plugin_numeric_metrics(metrics: Any) -> list[tuple[str, dict[str, Any]]]:
    """Métricas numéricas reportadas por um plugin/script: ``[(nome, métrica)]``."""
    out: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(metrics, list):
        return out
    seen: set[str] = set()
    for metric in metrics[:200]:
        if not isinstance(metric, dict) or _metric_number(metric.get("value")) is None:
            continue
        name = " ".join(str(metric.get("name") or "").split())[:120]
        if not name or name.casefold() in seen:
            continue
        seen.add(name.casefold())
        out.append((name, metric))
    return out


def plugin_driving_metrics(plugin_name: Any, metrics: Any) -> list[tuple[str, float]]:
    """Métricas numéricas em WARN/CRIT (chave e valor), piores primeiro."""
    found: list[tuple[int, str, float]] = []
    for name, metric in plugin_numeric_metrics(metrics):
        level = metric_level(metric)
        if level > 0:
            found.append((level, plugin_metric_item_key(plugin_name, name), float(_metric_number(metric.get("value")) or 0.0)))
    found.sort(key=lambda row: -row[0])
    return [(key, value) for _level, key, value in found]


def parse_threshold_item_keys(raw: Any) -> list[str]:
    """Normaliza ``item_keys`` (lista ou texto com uma chave por linha)."""
    if isinstance(raw, str):
        parts: list[str] = raw.split("\n")
    elif isinstance(raw, (list, tuple, set)):
        parts = [str(part) for part in raw]
    elif raw is None:
        parts = []
    else:
        raise ValueError("Itens monitorados inválidos.")
    out: list[str] = []
    seen: set[str] = set()
    for part in parts:
        key = str(part or "").strip()
        if not key:
            continue
        match = _THRESHOLD_ITEM_KEY_RE.fullmatch(key)
        if not match or match.group(1) not in _THRESHOLD_ITEM_KIND_LABELS:
            raise ValueError(f"Item monitorado inválido: {key[:60]}")
        normalized = f"{match.group(1)}|{match.group(2).strip()}"
        if normalized.casefold() in seen:
            continue
        seen.add(normalized.casefold())
        out.append(normalized)
    if len(out) > MAX_THRESHOLD_ITEM_KEYS:
        raise ValueError(f"Escolha no máximo {MAX_THRESHOLD_ITEM_KEYS} itens por regra.")
    return out


def threshold_item_label(key: Any) -> str:
    kind, _, value = str(key or "").partition("|")
    if value == "*":
        return _THRESHOLD_WILDCARD_LABELS.get(kind, f"Qualquer {_THRESHOLD_ITEM_KIND_LABELS.get(kind, kind).lower()}")
    if kind == "metric":
        return _THRESHOLD_METRIC_LABELS.get(value.casefold(), f"Métrica {value}")
    if kind == "plugin" and PLUGIN_METRIC_SEP in value:
        plugin, _, metric = value.partition(PLUGIN_METRIC_SEP)
        return f"Plugin {plugin.strip()} · {metric.strip()}"
    return f"{_THRESHOLD_ITEM_KIND_LABELS.get(kind, kind)} {value}"


def threshold_rule_item_text(rule: dict[str, Any]) -> str:
    """Descrição do alvo da regra: itens escolhidos ou o regex avançado."""
    try:
        keys = parse_threshold_item_keys(rule.get("item_keys") or "")
    except ValueError:
        keys = []
    if keys:
        return "Itens: " + ", ".join(threshold_item_label(key) for key in keys)
    return "Regex: " + str(rule.get("item_pattern") or ".*")


def item_key_selected(item_key: Any, selected: Iterable[str]) -> bool:
    """True quando ``item_key`` do problema é um dos itens escolhidos (``tipo|*`` casa qualquer valor)."""
    kind, _, value = str(item_key or "").strip().casefold().partition("|")
    if not kind or not value:
        return False
    for item in selected:
        s_kind, _, s_value = str(item or "").strip().casefold().partition("|")
        if s_kind != kind:
            continue
        if s_value == "*" or s_value == value:
            return True
        # Plugin: regra "plugin|Ping" vale para todas as métricas "plugin|Ping::loss"
        if kind == "plugin" and value.startswith(s_value + PLUGIN_METRIC_SEP) and PLUGIN_METRIC_SEP not in s_value:
            return True
    return False


_PLUGIN_METRICS_SQL = """
SELECT DISTINCT p->>'name' AS pname, m->>'name' AS mname,
       m->>'dir' AS mdir, m->>'warn' AS mwarn, m->>'crit' AS mcrit
FROM telemetry_latest t
CROSS JOIN LATERAL (SELECT CASE WHEN jsonb_typeof((t.payload_json::jsonb)->'local_plugins')='array'
                                THEN (t.payload_json::jsonb)->'local_plugins' ELSE '[]'::jsonb END AS pl) x
CROSS JOIN LATERAL jsonb_array_elements(x.pl) p
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(p->'metrics')='array'
                                             THEN p->'metrics' ELSE '[]'::jsonb END) m
WHERE coalesce(t.payload_json,'{}') <> '{}'
  AND jsonb_typeof(m->'value') IN ('number','string')
  AND (m->>'value') ~ '^-?[0-9]+(\\.[0-9]+)?([eE][-+]?[0-9]+)?$'
LIMIT 3000
"""


def _numeric_direction_note(metric: dict[str, Any]) -> str:
    return " · menor é pior" if metric_direction_of(metric) == "min" else ""


def known_threshold_items(tconn: Any, *, limit: int = 500) -> list[tuple[str, str]]:
    """Itens numéricos para o seletor de regras de limiar.

    Só entram itens que trazem um valor comparável: CPU, RAM, swap, TCP, discos
    (%) e **métricas numéricas de plugins e scripts** (nativas ou próprios), lidas
    da última telemetria de cada host — plugin ou script novo aparece sozinho na
    lista a partir do primeiro reporte com métrica numérica."""
    items: dict[str, str] = {key: label for key, label in THRESHOLD_FIXED_ITEMS}

    def _add(key: str, label: str | None = None) -> None:
        key = str(key or "").strip()
        match = _THRESHOLD_ITEM_KEY_RE.fullmatch(key)
        if not match or match.group(1) not in THRESHOLD_NUMERIC_KINDS or key in items:
            return
        folded_seen = key.casefold()
        if any(existing.casefold() == folded_seen for existing in items):
            return
        items[key] = label or threshold_item_label(key)

    try:
        # Savepoint por consulta: tabela ausente não aborta a transação para as demais.
        with tconn.transaction():
            disk_problem_rows = tconn.execute(
                "SELECT DISTINCT item_key FROM monitoring_problems WHERE item_key LIKE 'disk|%' LIMIT 2000"
            ).fetchall()
    except Exception:  # noqa: BLE001 — tabela ainda não existe
        disk_problem_rows = []
    for row in disk_problem_rows:
        _add(row["item_key"] if hasattr(row, "keys") else row[0])
    try:
        with tconn.transaction():
            rows = tconn.execute("SELECT monitoring_rules_json FROM agent_registrations WHERE monitoring_rules_json IS NOT NULL LIMIT %s", (int(limit),)).fetchall()
    except Exception:  # noqa: BLE001
        rows = []
    for row in rows:
        raw = row["monitoring_rules_json"] if hasattr(row, "keys") else row[0]
        try:
            data = json.loads(raw or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        disk_rules = data.get("disk_rules") if isinstance(data.get("disk_rules"), list) else []
        for rule in disk_rules[:200]:
            if isinstance(rule, dict) and str(rule.get("mountpoint") or "").strip():
                _add(f"disk|{str(rule['mountpoint']).strip()[:160]}")
    try:
        with tconn.transaction():
            plugin_rows = tconn.execute(_PLUGIN_METRICS_SQL).fetchall()
    except Exception:  # noqa: BLE001 — telemetria sem tabela/JSON inválido
        plugin_rows = []
    for row in plugin_rows:
        pname = " ".join(str(row["pname"] or "").split())[:120]
        mname = " ".join(str(row["mname"] or "").split())[:120]
        if not pname or not mname:
            continue
        note = _numeric_direction_note({"dir": row["mdir"], "warn": row["mwarn"], "crit": row["mcrit"]})
        key = plugin_metric_item_key(pname, mname)
        _add(key, f"Plugin {pname} · {mname}{note}")
    return sorted(items.items(), key=lambda kv: (kv[0].partition("|")[0], kv[1].casefold()))


def host_problem_key(machine_id: int) -> str:
    return f"m:{int(machine_id)}"


def item_problem_key(machine_id: int, item_key: str) -> str:
    return f"m:{int(machine_id)}|{str(item_key)[:200]}"


def snmp_problem_key(collector_machine_id: int, target_name: str, item_key: str = "") -> str:
    base = f"snmp:{int(collector_machine_id)}|{str(target_name or '').strip().casefold()[:120]}"
    return f"{base}|{item_key}" if item_key else base


def parent_problem_key(kind: str, value: int) -> str:
    return f"m:{int(value)}" if kind == "machine" else f"c:{int(value)}"


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS monitoring_acks (
        id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
        snmp_target_name TEXT NOT NULL DEFAULT '', item_key TEXT NOT NULL DEFAULT '',
        problem_key TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
        acked_by TEXT NOT NULL, acked_at TEXT NOT NULL, until_at TEXT NOT NULL DEFAULT '',
        comment TEXT NOT NULL DEFAULT '', active SMALLINT NOT NULL DEFAULT 1)""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_acks_lookup ON monitoring_acks(machine_id,active)",
    """CREATE TABLE IF NOT EXISTS monitoring_maintenance (
        id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, client_id INTEGER, machine_id INTEGER,
        tag TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'once',
        starts_at TEXT NOT NULL DEFAULT '', ends_at TEXT NOT NULL DEFAULT '',
        weekdays TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7', day_start TEXT NOT NULL DEFAULT '02:00',
        day_end TEXT NOT NULL DEFAULT '03:00', collect_data SMALLINT NOT NULL DEFAULT 1,
        suppress_notifications SMALLINT NOT NULL DEFAULT 1, exclude_sla SMALLINT NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'active', created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, ended_at TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_maintenance_active ON monitoring_maintenance(status)",
    "ALTER TABLE monitoring_maintenance ADD COLUMN IF NOT EXISTS recurrence TEXT NOT NULL DEFAULT 'weekly'",
    "ALTER TABLE monitoring_maintenance ADD COLUMN IF NOT EXISTS month_days TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE monitoring_maintenance ADD COLUMN IF NOT EXISTS snmp_targets TEXT NOT NULL DEFAULT ''",
    # host = legado (host inteiro, inclui alvos SNMP); agent = só itens do agente;
    # collector = agente + todos/alguns alvos SNMP do coletor; snmp_target = um dispositivo SNMP.
    "ALTER TABLE monitoring_maintenance ADD COLUMN IF NOT EXISTS scope_kind TEXT NOT NULL DEFAULT 'host'",
    """CREATE TABLE IF NOT EXISTS monitoring_dependencies (
        id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL,
        parent_kind TEXT NOT NULL DEFAULT 'machine', parent_value INTEGER NOT NULL,
        child_kind TEXT NOT NULL DEFAULT 'tag', child_value TEXT NOT NULL,
        enabled SMALLINT NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS monitoring_threshold_rules (
        id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 100,
        client_id INTEGER, host_pattern TEXT NOT NULL DEFAULT '', tag TEXT NOT NULL DEFAULT '',
        item_pattern TEXT NOT NULL DEFAULT '.*', direction TEXT NOT NULL DEFAULT 'max',
        warn DOUBLE PRECISION, crit DOUBLE PRECISION, enabled SMALLINT NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)""",
    # 1.6.42: itens monitorados escolhidos na lista do sistema (vale em qualquer host que tiver o item).
    "ALTER TABLE monitoring_threshold_rules ADD COLUMN IF NOT EXISTS item_keys TEXT NOT NULL DEFAULT ''",
    """CREATE TABLE IF NOT EXISTS monitoring_saved_graphs (
        id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'host',
        client_id INTEGER, machine_id INTEGER, window_hours INTEGER NOT NULL DEFAULT 24,
        series_json TEXT NOT NULL DEFAULT '[]', created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS monitoring_problems (
        problem_key TEXT PRIMARY KEY, machine_id INTEGER NOT NULL DEFAULT 0, client_id INTEGER NOT NULL DEFAULT 0,
        snmp_target_name TEXT NOT NULL DEFAULT '', item_key TEXT NOT NULL DEFAULT '',
        label TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'OK', code TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '', suggestion TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_problems_open ON monitoring_problems(client_id,resolved_at)",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_problems_machine ON monitoring_problems(machine_id,resolved_at)",
    """CREATE TABLE IF NOT EXISTS monitoring_native_checks (
        id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
        kind TEXT NOT NULL, spec_json TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_native_checks_machine ON monitoring_native_checks(machine_id,enabled)",
    """CREATE TABLE IF NOT EXISTS monitoring_suppressed_events (
        id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
        reason TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)""",
)


def ensure_operations_schema(tconn: Any) -> None:
    for statement in _SCHEMA:
        tconn.execute(statement)
    try:
        tconn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Problemas ativos
# ---------------------------------------------------------------------------

def _decode_alerts(raw: Any) -> list[dict[str, Any]]:
    """Alertas a partir de lista, JSON ou do registro ``latest`` (campo ``alerts_json``)."""
    if isinstance(raw, dict):
        raw = raw.get("alerts_json")
    if isinstance(raw, list):
        return [a for a in raw if isinstance(a, dict)]
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "ignore")
    try:
        parsed = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return [a for a in parsed if isinstance(a, dict)] if isinstance(parsed, list) else []


def item_problem(
    machine_id: int, client_id: int, item_key: str, item_label: str, severity: str, code: str,
    detail: Any, suggestion: Any = "", *, label: str | None = None, host_label: str = "",
    tags: list[str] | None = None, value: Any = None, stamp: str,
) -> dict[str, Any]:
    """Problema de item monitorado (construtor único usado pelo snapshot e pela ingestão)."""
    return {
        "problem_key": item_problem_key(machine_id, item_key), "machine_id": int(machine_id),
        "client_id": int(client_id), "snmp_target_name": "", "item_key": item_key,
        "label": label or item_label, "item_name": item_label, "host_label": host_label,
        "tags": list(tags or []), "severity": str(severity).upper(), "code": str(code or "")[:200],
        "detail": _clean(detail, 300), "suggestion": _clean(suggestion, 400),
        "value": value, "first_seen": stamp, "last_seen": stamp,
    }


def plugin_problem(
    machine_id: int, client_id: int, name: str, status: str, summary: Any, *, label: str | None = None,
    host_label: str = "", tags: list[str] | None = None, stamp: str, metrics: Any = None,
) -> dict[str, Any]:
    """Problema de plugin/script local executado pelo agente.

    As métricas numéricas que estão em WARN/CRIT viram ``metric_keys``/
    ``metric_values`` (chave ``plugin|<plugin>::<métrica>``), para que as regras
    de limiar por itens numéricos também alcancem plugins e scripts."""
    problem = item_problem(
        machine_id, client_id, f"plugin|{name}", name, status, f"plugin_{status.lower()}:{name}",
        summary, "", label=label, host_label=host_label, tags=tags, stamp=stamp,
    )
    driving = plugin_driving_metrics(name, metrics)
    if driving:
        problem["metric_keys"] = [key for key, _value in driving]
        problem["metric_values"] = {key: value for key, value in driving}
        problem["metric_key"] = driving[0][0]
        problem["value"] = driving[0][1]
    return problem


def host_agent_problem(machine_id: int, client_id: int, host_label: str, status: str, *, stamp: str) -> dict[str, Any]:
    """Problema do host sem telemetria (agente OFFLINE/REVOKED)."""
    return {
        "problem_key": host_problem_key(machine_id), "machine_id": int(machine_id), "client_id": int(client_id),
        "snmp_target_name": "", "item_key": "host|agente", "label": f"{host_label} · Agente", "item_name": "Agente",
        "severity": "CRIT", "code": "agent_offline", "detail": f"Sem telemetria (estado {status})",
        "suggestion": "Verificar energia, rede, proxy e o serviço do SynapseAgent na máquina.",
        "first_seen": stamp, "last_seen": stamp, "host_label": host_label,
    }


def snmp_target_problem(
    collector_machine_id: int, client_id: int, target_name: str, status: str, error: Any, *, stamp: str,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Problema do alvo SNMP (coletado por um agente; não afeta a saúde do coletor)."""
    return {
        "problem_key": snmp_problem_key(collector_machine_id, target_name), "machine_id": int(collector_machine_id),
        "client_id": int(client_id), "snmp_target_name": target_name, "item_key": "snmp|status",
        "label": f"SNMP · {target_name}", "item_name": target_name, "host_label": target_name,
        "tags": list(tags or []), "severity": str(status).upper(), "code": "snmp_status",
        "detail": _clean(error or "Alvo SNMP em " + str(status)),
        "suggestion": "Verificar conectividade UDP/161, community/credenciais v3 e o coletor.",
        "first_seen": stamp, "last_seen": stamp,
    }


def compute_snapshot_problems(
    enriched: Iterable[dict[str, Any]],
    snmp_rows: Iterable[dict[str, Any]],
    now_iso: str | None = None,
) -> list[dict[str, Any]]:
    """Deriva os problemas atuais (item e host) do snapshot da monitoração.

    Retorna um problema por item que está em WARN/CRIT/UNKNOWN, mais um por host
    OFFLINE e um por alvo SNMP em falha. Chaves estáveis permitem guardar
    reconhecimento, manutenção e dependências."""
    stamp = now_iso or utc_stamp()
    problems: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(entry: dict[str, Any]) -> None:
        key = str(entry["problem_key"])
        if key in seen:
            return
        seen.add(key)
        problems.append(entry)

    for item in enriched:
        mid = _as_int(item.get("machine_id"))
        cid = _as_int(item.get("client_id"))
        label_host = _clean(item.get("machine_name") or f"Máquina {mid}", 120)
        status = str(item.get("effective_status") or "OK").upper()
        latest = item.get("latest") or {}
        if status in ("OFFLINE", "REVOKED"):
            _add(host_agent_problem(mid, cid, label_host, status, stamp=stamp))
            continue
        for alert in _decode_alerts(latest.get("alerts_json")):
            level = str(alert.get("level") or alert.get("severity") or "").upper()
            if level not in ("WARN", "CRIT", "UNKNOWN"):
                continue
            code = str(alert.get("code") or "")
            if str(code).casefold().startswith("security_event:"):
                continue
            mapped = map_alert_code(code)
            if not mapped:
                continue
            item_key, item_label = mapped
            _add(item_problem(
                mid, cid, item_key, item_label, level, code, alert.get("detail") or alert.get("message"),
                alert.get("suggestion"), label=f"{label_host} · {item_label}", host_label=label_host,
                value=problem_value(code, alert.get("detail") or alert.get("message")), stamp=stamp,
            ))
        for plugin in (json.loads(latest.get("payload_json") or "{}").get("local_plugins") or []) if latest else []:
            if not isinstance(plugin, dict):
                continue
            pstatus = str(plugin.get("status") or "").upper()
            if pstatus not in ("WARN", "CRIT"):
                continue
            name = _clean(plugin.get("name"), 120)
            if not name:
                continue
            _add(plugin_problem(
                mid, cid, name, pstatus, plugin.get("summary"), label=f"{label_host} · {name}",
                host_label=label_host, stamp=stamp, metrics=plugin.get("metrics"),
            ))

    for row in snmp_rows:
        status = str(row.get("status") or "OK").upper()
        if status not in ("WARN", "CRIT"):
            continue
        mid = _as_int(row.get("collector_machine_id"))
        tname = str(row.get("target_name") or "").strip()
        _add(snmp_target_problem(mid, _as_int(row.get("client_id")), tname, status, row.get("error_message"), stamp=stamp))
    return problems


def apply_threshold_rules(problems: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aplica regras de limiar por cliente/host/rótulo à severidade dos problemas.

    A regra pode elevar ou baixar a severidade de um item (ex.: disco em 86% é
    WARN pelo padrão; com regra 70/95 continua WARN). Só atua sobre códigos
    ``disk_*``/``*_high``/``*_warn`` cujo detalhe traz o percentual/valor, e sobre
    métricas numéricas de plugins/scripts (``metric_keys``)."""
    if not rules:
        return problems
    out: list[dict[str, Any]] = []
    for problem in problems:
        match = _best_threshold_rule(problem, rules)
        if match:
            value = _problem_value_for_rule(problem, match)
        else:
            value = None
        if match and value is not None:
            severity = _severity_for_value(match, value)
            if severity:
                problem = dict(problem, severity=severity, threshold_source=str(match.get("name") or ""))
        out.append(problem)
    return out


def _problem_value_for_rule(problem: dict[str, Any], rule: dict[str, Any]) -> float | None:
    """Valor comparado pela regra: a métrica do plugin que casou com a regra ou o valor do item."""
    values = problem.get("metric_values")
    if isinstance(values, dict):
        try:
            selected = parse_threshold_item_keys(rule.get("item_keys") or "")
        except ValueError:
            selected = []
        if selected:
            for key, value in values.items():
                if item_key_selected(key, selected) and value is not None:
                    return float(value)
            return None
    return float(problem["value"]) if problem.get("value") is not None else None


def _severity_for_value(rule: dict[str, Any], value: float) -> str | None:
    warn, crit = rule.get("warn"), rule.get("crit")
    direction = rule.get("direction", "max")
    if warn is None and crit is None:
        return None
    if direction == "min":
        if crit is not None and value <= crit:
            return "CRIT"
        if warn is not None and value <= warn:
            return "WARN"
        return "OK"
    if crit is not None and value >= crit:
        return "CRIT"
    if warn is not None and value >= warn:
        return "WARN"
    return "OK"


def _best_threshold_rule(problem: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any] | None:
    best, best_score = None, (-1, -1)
    client_id = _as_int(problem.get("client_id"))
    host = str(problem.get("host_label") or problem.get("snmp_target_name") or "")
    item_key = str(problem.get("item_key") or "")
    metric_keys = [str(key) for key in (problem.get("metric_keys") or []) if key]
    match_keys = metric_keys or [item_key]
    code = str(problem.get("code") or "")
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        if rule.get("client_id") and _as_int(rule["client_id"]) != client_id:
            continue
        pattern = str(rule.get("host_pattern") or "").strip()
        if pattern and not _wildcard_match(pattern, host):
            continue
        if rule.get("tag"):
            if str(rule["tag"]).casefold() not in {t.casefold() for t in problem.get("tags") or []}:
                continue
        try:
            selected_items = parse_threshold_item_keys(rule.get("item_keys") or "")
        except ValueError:
            selected_items = []
        if selected_items:
            # Itens escolhidos na lista do sistema: vale só para problemas que têm o item
            # (em qualquer host); nos hosts sem o item a regra é simplesmente ignorada.
            if not any(item_key_selected(key, selected_items) for key in match_keys):
                continue
            specific_item = 3 + (1 if len(selected_items) == 1 else 0)
        else:
            try:
                haystack = " ".join([item_key, code, *metric_keys])
                if not re.search(str(rule.get("item_pattern") or ".*"), haystack, re.IGNORECASE):
                    continue
            except re.error:
                continue
            specific_item = 2 if str(rule.get("item_pattern") or "").strip() not in ("", ".*") else 0
        # Especificidade vence prioridade: cliente > host > rótulo > item > prioridade.
        score = ((100 if rule.get("client_id") else 0) + (10 if pattern else 0) + (5 if rule.get("tag") else 0)
                 + specific_item, 1000 - _as_int(rule.get("priority"), 100))
        if score > best_score:
            best, best_score = rule, score
    return best


def _wildcard_match(pattern: str, value: str) -> bool:
    regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    try:
        return bool(re.search(regex, value, re.IGNORECASE))
    except re.error:
        return False


def _numeric_items_in_payload(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Itens numéricos presentes no payload do agente: ``[(item_key, chave da regra de item)]``.

    Plugins e scripts entram por cada métrica numérica (``plugin|<nome>::<métrica>``)."""
    found: list[tuple[str, str]] = []
    if not isinstance(payload, dict):
        return found
    if isinstance(payload.get("cpu"), dict):
        found.append(("metric|cpu", "system:cpu"))
    if isinstance(payload.get("memory"), dict):
        found.append(("metric|ram", "system:ram"))
        found.append(("metric|swap", "system:swap"))
    if isinstance(payload.get("tcp_connections"), dict):
        found.append(("metric|tcp", "system:tcp"))
    disks = payload.get("disks") if isinstance(payload.get("disks"), list) else []
    seen_mounts: set[str] = set()
    for disk in disks[:200]:
        if not isinstance(disk, dict):
            continue
        # Mesmo nome de ponto de montagem usado em evaluate_telemetry_health (disk_high:<mount>).
        mount = str(disk.get("mountpoint", disk.get("device", "%s")) or "%s")
        if mount and mount.casefold() not in seen_mounts and _as_float(disk.get("percent")) is not None:
            seen_mounts.add(mount.casefold())
            found.append((f"disk|{mount}", f"disk:{mount}"))
    plugins = payload.get("local_plugins") if isinstance(payload.get("local_plugins"), list) else []
    for plugin in plugins[:64]:
        if not isinstance(plugin, dict):
            continue
        name = " ".join(str(plugin.get("name") or "").split())[:120]
        if not name:
            continue
        for metric_name, _metric in plugin_numeric_metrics(plugin.get("metrics")):
            found.append((plugin_metric_item_key(name, metric_name), f"plugin_metric:{name}{PLUGIN_METRIC_SEP}{metric_name}"))
    return found


def _rule_limits(rule: dict[str, Any]) -> tuple[float | None, float | None]:
    warn = _as_float(rule.get("warn"), None, -1e15, 1e15)
    crit = _as_float(rule.get("crit"), None, -1e15, 1e15)
    return warn, crit


def threshold_rule_overrides(
    tconn: Any, payload: dict[str, Any], *, client_id: Any, host_label: str = "", tags: Iterable[str] | None = None,
    main_conn: Any = None, machine_id: int = 0,
) -> dict[str, Any]:
    """Limites efetivos trazidos pelas **Regras de limiar** para este host.

    Converte cada regra que casa (cliente, host, rótulo e item) em limites para os
    itens numéricos que o host realmente reporta: CPU/RAM/swap/TCP, discos e
    métricas numéricas de plugins/scripts. Hosts sem o item não recebem nada
    (a regra é ignorada). Sentido ``max`` vale para todos; sentido ``min`` só para
    CPU (com Warn e Crit definidos). Nas métricas de plugin vale a direção do
    próprio check. Regra vence o limiar da máquina (padrão < máquina < regra).

    Retorna ``{"item_rules": {...}, "disk_thresholds": {ponto: {...}}, "sources": [...]}``."""
    out: dict[str, Any] = {"item_rules": {}, "disk_thresholds": {}, "sources": []}
    if not isinstance(payload, dict):
        return out
    try:
        # Leitura leve (sem DDL/commit): roda dentro da transação da telemetria.
        with tconn.transaction():
            rules = [dict(r) for r in tconn.execute(
                "SELECT * FROM monitoring_threshold_rules ORDER BY priority,name"
            ).fetchall()]
    except Exception:  # noqa: BLE001 — tabela ainda não criada
        return out
    rules = [rule for rule in rules if rule.get("enabled", True) and any(_rule_limits(rule)[i] is not None for i in (0, 1))]
    if not rules:
        return out
    items = _numeric_items_in_payload(payload)
    if not items:
        return out
    if main_conn is not None and (not host_label or tags is None):
        # Nome e rótulos do host só são necessários quando há regras a avaliar.
        try:
            from monitoring_behavior_rules import host_context
            ctx = host_context(main_conn, int(machine_id), int(client_id or 0))
            host_label = host_label or str(ctx.get("host_name") or "")
            tags = ctx.get("tags") or []
        except Exception:  # noqa: BLE001
            pass
    rule_ctx = {"client_id": client_id, "host_label": host_label, "tags": list(tags or [])}
    sources: set[str] = set()
    for item_key, rule_key in items:
        rule = _best_threshold_rule({**rule_ctx, "item_key": item_key, "code": rule_key}, rules)
        if not rule:
            continue
        warn, crit = _rule_limits(rule)
        direction = str(rule.get("direction") or "max").lower()
        if item_key.startswith("plugin|"):
            limits: dict[str, Any] = {}
            if warn is not None:
                limits["warn"] = warn
            if crit is not None:
                limits["crit"] = crit
        else:
            is_cpu_min = item_key == "metric|cpu" and direction == "min" and warn is not None and crit is not None and crit < warn
            if direction != "max" and not is_cpu_min:
                continue  # sentido "min" fora da CPU continua só reavaliando alertas já gerados
            limits = {"warn": warn, "crit": crit}
        if item_key.startswith("disk|"):
            out["disk_thresholds"][item_key[len("disk|"):]] = limits
        else:
            out["item_rules"][rule_key] = limits
        sources.add(str(rule.get("name") or ""))
    out["sources"] = sorted(sources)
    return out


def upsert_problems(tconn: Any, problems: list[dict[str, Any]], now_iso: str | None = None) -> dict[str, int]:
    """Grava problemas atuais; marca como resolvidos os que sumiram do snapshot."""
    ensure_operations_schema(tconn)
    stamp = now_iso or utc_stamp()
    active_keys = {str(p["problem_key"]) for p in problems}
    new_count = 0
    for p in problems:
        existing = tconn.execute(
            "SELECT first_seen,severity FROM monitoring_problems WHERE problem_key=%s", (p["problem_key"],)
        ).fetchone()
        if existing is None:
            new_count += 1
            tconn.execute(
                "INSERT INTO monitoring_problems(problem_key,machine_id,client_id,snmp_target_name,item_key,label,severity,code,detail,suggestion,first_seen,last_seen,resolved_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'') ON CONFLICT (problem_key) DO UPDATE SET severity=EXCLUDED.severity,detail=EXCLUDED.detail,last_seen=EXCLUDED.last_seen,resolved_at=''",
                (p["problem_key"], p["machine_id"], p["client_id"], p.get("snmp_target_name", ""), p["item_key"], p["label"][:300],
                 p["severity"], p["code"], p.get("detail", ""), p.get("suggestion", ""), stamp, stamp),
            )
        else:
            tconn.execute(
                "UPDATE monitoring_problems SET severity=%s,detail=%s,last_seen=%s,resolved_at='',label=%s WHERE problem_key=%s",
                (p["severity"], p.get("detail", ""), stamp, p["label"][:300], p["problem_key"]),
            )
    open_rows = tconn.execute("SELECT problem_key FROM monitoring_problems WHERE resolved_at=''").fetchall()
    resolved = 0
    for row in open_rows:
        key = str(row["problem_key"] if hasattr(row, "keys") else row[0])
        if key not in active_keys:
            tconn.execute("UPDATE monitoring_problems SET resolved_at=%s,severity='OK' WHERE problem_key=%s", (stamp, key))
            resolved += 1
    tconn.execute("DELETE FROM monitoring_problems WHERE resolved_at<>'' AND resolved_at<%s",
                  ((datetime.now(UTC) - timedelta(days=30)).strftime(UTC_STAMP),))
    try:
        tconn.commit()
    except Exception:
        pass
    return {"new": new_count, "resolved": resolved, "active": len(problems)}


def upsert_or_resolve(tconn: Any, problem_key: str, entry: dict[str, Any] | None, now_iso: str | None = None) -> str:
    """Grava/atualiza um único problema (``entry``) ou o resolve quando ``entry``
    é ``None``. Usado pelo ingest para itens SNMP, que chegam fora do snapshot
    completo de máquinas. Retorna 'inserted', 'updated', 'resolved' ou 'unchanged'."""
    ensure_operations_schema(tconn)
    stamp = now_iso or utc_stamp()
    existing = tconn.execute(
        "SELECT first_seen,resolved_at FROM monitoring_problems WHERE problem_key=%s", (str(problem_key),)
    ).fetchone()
    if entry is None:
        if existing is not None and not (existing["resolved_at"] if hasattr(existing, "keys") else existing[1]):
            tconn.execute("UPDATE monitoring_problems SET resolved_at=%s,severity='OK',last_seen=%s WHERE problem_key=%s",
                          (stamp, stamp, str(problem_key)))
            try:
                tconn.commit()
            except Exception:
                pass
            return "resolved"
        return "unchanged"
    if existing is None:
        tconn.execute(
            "INSERT INTO monitoring_problems(problem_key,machine_id,client_id,snmp_target_name,item_key,label,severity,code,detail,suggestion,first_seen,last_seen,resolved_at) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'') ON CONFLICT (problem_key) DO UPDATE SET severity=EXCLUDED.severity,detail=EXCLUDED.detail,last_seen=EXCLUDED.last_seen,resolved_at=''",
            (str(problem_key), _as_int(entry.get("machine_id")), _as_int(entry.get("client_id")),
             _clean(entry.get("snmp_target_name"), 120), _clean(entry.get("item_key"), 200), _clean(entry.get("label"), 300),
             str(entry.get("severity") or "WARN")[:10], _clean(entry.get("code"), 200), _clean(entry.get("detail")),
             _clean(entry.get("suggestion"), 400), stamp, stamp),
        )
        outcome = "inserted"
    else:
        tconn.execute(
            "UPDATE monitoring_problems SET severity=%s,detail=%s,last_seen=%s,resolved_at='',label=%s WHERE problem_key=%s",
            (str(entry.get("severity") or "WARN")[:10], _clean(entry.get("detail")), stamp,
             _clean(entry.get("label"), 300), str(problem_key)),
        )
        outcome = "updated"
    try:
        tconn.commit()
    except Exception:
        pass
    return outcome


def load_open_problems(tconn: Any, client_ids: Iterable[int] | None = None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM monitoring_problems WHERE resolved_at=''"
    params: list[Any] = []
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        sql += " AND client_id = ANY(%s)"
        params.append(ids)
    sql += " ORDER BY CASE severity WHEN 'CRIT' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, first_seen"
    rows = tconn.execute(sql, tuple(params)).fetchall()
    return [dict(row) for row in rows]


def annotate_problems(
    problems: list[dict[str, Any]],
    *,
    acks: list[dict[str, Any]] | None = None,
    maintenance: list[dict[str, Any]] | None = None,
    dependencies: list[dict[str, Any]] | None = None,
    host_tags: dict[int, list[str]] | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Adiciona a cada problema os campos ``ack``, ``maintenance`` e
    ``suppressed_by`` (nome da dependência pai em falha)."""
    now = now or datetime.now(UTC)
    open_keys = {str(p["problem_key"]) for p in problems if SEVERITY_RANK.get(str(p.get("severity")).upper(), 0) >= 2}
    {_as_int(p.get("machine_id")) for p in problems if SEVERITY_RANK.get(str(p.get("severity")).upper(), 0) >= 2}
    open_clients = {_as_int(p.get("client_id")) for p in problems if SEVERITY_RANK.get(str(p.get("severity")).upper(), 0) >= 2}
    result = []
    for problem in problems:
        row = dict(problem)
        row["tags"] = list((host_tags or {}).get(_as_int(row.get("machine_id")), []))
        ack = find_ack(acks or [], row)
        row["ack"] = ack
        row["maintenance"] = find_maintenance(maintenance or [], row, now)
        suppressed = ""
        for dep in dependencies or []:
            if not dep.get("enabled", True):
                continue
            if not dependency_matches_child(dep, row):
                continue
            parent_key = parent_problem_key(dep.get("parent_kind", "machine"), dep.get("parent_value"))
            if parent_key == row["problem_key"]:
                continue
            parent_client = _as_int(dep.get("parent_value")) if dep.get("parent_kind") == "client" else None
            if parent_key in open_keys or (parent_client is not None and parent_client in open_clients):
                suppressed = str(dep.get("name") or "dependência")
                break
        row["suppressed_by"] = suppressed
        result.append(row)
    return result


def find_ack(acks: list[dict[str, Any]], problem: dict[str, Any], now: datetime | None = None) -> dict[str, Any] | None:
    now = now or datetime.now(UTC)
    mid = _as_int(problem.get("machine_id"))
    tname = str(problem.get("snmp_target_name") or "").casefold()
    ikey = str(problem.get("item_key") or "")
    severity = str(problem.get("severity") or "").upper()
    for ack in acks:
        if not ack.get("active", True) or _as_int(ack.get("machine_id")) != mid:
            continue
        if str(ack.get("snmp_target_name") or "").casefold() != tname:
            continue
        ack_item = str(ack.get("item_key") or "")
        if ack_item and ack_item != ikey and not ikey.startswith(ack_item):
            continue
        acked_status = str(ack.get("status") or "").upper()
        if acked_status and SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(acked_status, 0):
            continue  # piorou depois do reconhecimento
        until = parse_stamp(ack.get("until_at"))
        if until and until <= now:
            continue
        return ack
    return None


RECURRENCE_KINDS = ("daily", "weekly", "monthly")
LAST_MONTH_DAY = "last"


def maintenance_recurrence(maint: dict[str, Any]) -> str:
    """Tipo de recorrência: ``daily``, ``weekly`` (padrão legado) ou ``monthly``."""
    value = str(maint.get("recurrence") or "weekly").strip().lower()
    return value if value in RECURRENCE_KINDS else "weekly"


def parse_month_days(raw: Any) -> tuple[set[int], bool]:
    """Dias do mês aceitos (1–31 e ``last`` para o último dia)."""
    days: set[int] = set()
    last = False
    for part in str(raw or "").split(","):
        token = part.strip().lower()
        if not token:
            continue
        if token == LAST_MONTH_DAY:
            last = True
            continue
        if token.isdigit() and 1 <= int(token) <= 31:
            days.add(int(token))
    return days, last


def _is_last_day_of_month(day: datetime) -> bool:
    return (day + timedelta(days=1)).month != day.month


def _maintenance_day_matches(maint: dict[str, Any], day: datetime) -> bool:
    recurrence = maintenance_recurrence(maint)
    if recurrence == "daily":
        return True
    if recurrence == "monthly":
        days, last = parse_month_days(maint.get("month_days"))
        return day.day in days or (last and _is_last_day_of_month(day))
    weekdays = {str(w) for w in str(maint.get("weekdays") or "1,2,3,4,5,6,7").split(",") if w.strip()}
    return str(day.isoweekday()) in weekdays


def _maintenance_minutes(maint: dict[str, Any]) -> tuple[int, int]:
    start, end = str(maint.get("day_start") or "02:00"), str(maint.get("day_end") or "03:00")
    return int(start[:2]) * 60 + int(start[3:5]), int(end[:2]) * 60 + int(end[3:5])


def maintenance_active(maint: dict[str, Any], local_now: datetime) -> bool:
    """Janela em andamento agora. Recorrentes usam o horário local do servidor;
    pontuais comparam o instante em UTC. Janela que cruza a meia-noite (ex.: 22:00–02:00)
    continua valendo no dia seguinte quando o dia anterior foi selecionado."""
    if str(maint.get("status") or "active") != "active":
        return False
    if maint.get("kind") == "recurring":
        s, e = _maintenance_minutes(maint)
        minute = local_now.hour * 60 + local_now.minute
        if s < e:
            return s <= minute < e and _maintenance_day_matches(maint, local_now)
        if s <= minute:
            return _maintenance_day_matches(maint, local_now)
        return minute < e and _maintenance_day_matches(maint, local_now - timedelta(days=1))
    start = parse_stamp(maint.get("starts_at"))
    end = parse_stamp(maint.get("ends_at"))
    if not start or not end:
        return False
    utc_now = local_now.astimezone(UTC) if local_now.tzinfo else local_now
    return start <= utc_now < end


def maintenance_occurrences(maint: dict[str, Any], start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Intervalos da janela entre ``start`` e ``end`` (datas locais), usados pelo SLA."""
    if not (int(maint.get("exclude_sla") or 0) == 1) or end <= start:
        return []
    out: list[tuple[datetime, datetime]] = []
    if maint.get("kind") != "recurring":
        s, e = parse_stamp(maint.get("starts_at")), parse_stamp(maint.get("ends_at"))
        if not s or not e:
            return []
        out.append((max(s.astimezone(start.tzinfo), start), min(e.astimezone(start.tzinfo), end)))
        return [(a, b) for a, b in out if b > a]
    tz = start.tzinfo
    local_start, local_end = start.astimezone(), end.astimezone()
    smin, emin = _maintenance_minutes(maint)
    cursor = (local_start - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= local_end:
        if _maintenance_day_matches(maint, cursor):
            s = cursor + timedelta(minutes=smin)
            e = cursor + timedelta(minutes=emin) + (timedelta(days=1) if emin <= smin else timedelta())
            a, b = max(s, local_start), min(e, local_end)
            if b > a:
                out.append((a.astimezone(tz), b.astimezone(tz)))
        cursor += timedelta(days=1)
    return out


ALL_SNMP_TARGETS = "*"
SCOPE_KINDS = ("host", "agent", "collector", "snmp_target")


def parse_maintenance_snmp_targets(raw: Any) -> list[str]:
    """Lista de alvos SNMP da janela. Vazio = janela vale para o host inteiro (itens do agente e
    todos os alvos SNMP). ``["*"]`` = todos os alvos SNMP do coletor. Outros valores = nomes."""
    if not raw:
        return []
    if isinstance(raw, (list, tuple, set)):
        values = [str(v) for v in raw]
    else:
        text = str(raw).strip()
        if not text:
            return []
        try:
            data = json.loads(text)
            values = [str(v) for v in data] if isinstance(data, list) else [text]
        except (ValueError, TypeError):
            values = text.split(",")
    out: list[str] = []
    seen: set[str] = set()
    for v in values:
        v = _clean(v, 120)
        if v and v.casefold() not in seen:
            seen.add(v.casefold())
            out.append(v)
    return out[:200]


def format_maintenance_snmp_targets(values: Iterable[str]) -> str:
    return json.dumps(sorted({str(v) for v in values}), ensure_ascii=False)


def maintenance_applies_to(
    maint: dict[str, Any], *, client_id: int, machine_id: int, tags: Iterable[str] = (), snmp_target_name: str = "",
    snmp_target_machine_id: int = 0,
) -> bool:
    """``machine_id`` é o host do problema (para alvos SNMP, o host coletor).
    ``snmp_target_name``/``snmp_target_machine_id`` identificam o dispositivo SNMP quando o problema vem dele."""
    m_client = maint.get("client_id")
    m_machine = maint.get("machine_id")
    scope_kind = str(maint.get("scope_kind") or "host")
    targets = parse_maintenance_snmp_targets(maint.get("snmp_targets"))
    snmp_name = str(snmp_target_name or "").strip()
    tmid = _as_int(snmp_target_machine_id)
    if scope_kind == "snmp_target":
        if not snmp_name:
            return False  # janela de um dispositivo SNMP não cobre itens do agente do coletor
        if m_machine and tmid and _as_int(m_machine) == tmid:
            return True
        return snmp_name.casefold() in {t.casefold() for t in targets}
    tag = str(maint.get("tag") or "").strip()
    if tag and tag.casefold() not in {str(t).casefold() for t in tags}:
        return False
    if m_machine:
        if _as_int(m_machine) != int(machine_id):
            return False
        if not snmp_name:
            return True
        if scope_kind == "agent":
            return False  # somente itens do agente
        if targets and ALL_SNMP_TARGETS not in targets:
            return snmp_name.casefold() in {t.casefold() for t in targets}
        return True
    if m_client:
        return _as_int(m_client) == int(client_id)
    return not tag


def find_maintenance(maint_list: list[dict[str, Any]], problem: dict[str, Any], local_now: datetime) -> dict[str, Any] | None:
    for maint in maint_list:
        if maintenance_applies_to(
            maint, client_id=_as_int(problem.get("client_id")), machine_id=_as_int(problem.get("machine_id")),
            tags=problem.get("tags") or [], snmp_target_name=str(problem.get("snmp_target_name") or ""),
            snmp_target_machine_id=_as_int(problem.get("snmp_target_machine_id")),
        ) and maintenance_active(maint, local_now):
            return maint
    return None


def dependency_matches_child(dep: dict[str, Any], ctx: dict[str, Any]) -> bool:
    kind = str(dep.get("child_kind") or "tag")
    value = str(dep.get("child_value") or "").strip()
    if not value:
        return False
    if kind == "machine":
        return _as_int(value) == _as_int(ctx.get("machine_id")) and _as_int(ctx.get("machine_id")) > 0
    if kind == "client":
        return _as_int(value) == _as_int(ctx.get("client_id")) and _as_int(ctx.get("client_id")) > 0
    if kind == "tag":
        return value.casefold() in {str(t).casefold() for t in ctx.get("tags") or []}
    return False


# ---------------------------------------------------------------------------
# CRUD: reconhecimentos
# ---------------------------------------------------------------------------

def acknowledge_problem(
    tconn: Any, *, machine_id: int, client_id: int, problem_key: str, item_key: str,
    snmp_target_name: str, status: str, acked_by: str, duration_hours: float = 0,
    comment: str = "", now: datetime | None = None,
) -> int:
    ensure_operations_schema(tconn)
    now = now or datetime.now(UTC)
    until = ""
    if duration_hours and duration_hours > 0:
        until = utc_stamp(now + timedelta(hours=min(24 * 30, float(duration_hours))))
    tconn.execute(
        "UPDATE monitoring_acks SET active=0 WHERE machine_id=%s AND snmp_target_name=%s AND item_key=%s AND active=1",
        (int(machine_id), str(snmp_target_name)[:120], str(item_key)[:200]),
    )
    row = tconn.execute(
        "INSERT INTO monitoring_acks(machine_id,client_id,snmp_target_name,item_key,problem_key,status,acked_by,acked_at,until_at,comment) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (int(machine_id), int(client_id), str(snmp_target_name)[:120], str(item_key)[:200], str(problem_key)[:300],
         str(status or "").upper()[:20], _clean(acked_by, 120), utc_stamp(now), until, _clean(comment, 300)),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def clear_ack(tconn: Any, ack_id: int) -> None:
    tconn.execute("UPDATE monitoring_acks SET active=0 WHERE id=%s", (int(ack_id),))
    tconn.commit()


def list_acks(tconn: Any, client_ids: Iterable[int] | None = None, *, active_only: bool = True) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    sql = "SELECT * FROM monitoring_acks"
    clauses, params = [], []
    if active_only:
        clauses.append("active=1")
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        clauses.append("client_id = ANY(%s)")
        params.append(ids)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY acked_at DESC LIMIT 500"
    return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]


# ---------------------------------------------------------------------------
# CRUD: manutenção
# ---------------------------------------------------------------------------

def normalize_maintenance(raw: dict[str, Any]) -> dict[str, Any]:
    name = _clean_name(raw.get("name"), "")
    if not name:
        raise ValueError("Informe um nome para a manutenção.")
    kind = str(raw.get("kind") or "once")
    if kind not in ("once", "recurring"):
        raise ValueError("Tipo de manutenção inválido.")
    client_id = _as_int(raw.get("client_id")) or None
    machine_id = _as_int(raw.get("machine_id")) or None
    tag = _clean(raw.get("tag"), 100)
    scope_kind = str(raw.get("scope_kind") or "host").strip().lower()
    if scope_kind not in SCOPE_KINDS:
        raise ValueError("Tipo de alvo da janela inválido.")
    snmp_targets = parse_maintenance_snmp_targets(raw.get("snmp_targets")) if machine_id else []
    if scope_kind == "snmp_target" and (not machine_id or not snmp_targets):
        raise ValueError("Escolha o dispositivo SNMP para a janela.")
    if not client_id and not machine_id and not tag:
        raise ValueError("Escolha um cliente, um host ou um rótulo para a manutenção.")
    item = {
        "name": name, "client_id": client_id, "machine_id": machine_id, "tag": tag, "kind": kind,
        "snmp_targets": format_maintenance_snmp_targets(snmp_targets) if snmp_targets else "",
        "scope_kind": scope_kind,
        "collect_data": 1 if raw.get("collect_data", True) else 0,
        "suppress_notifications": 1 if raw.get("suppress_notifications", True) else 0,
        "exclude_sla": 1 if raw.get("exclude_sla", True) else 0,
    }
    if kind == "once":
        start, end = parse_stamp(raw.get("starts_at")), parse_stamp(raw.get("ends_at"))
        if not start or not end:
            raise ValueError("Informe início e fim (data e hora) da manutenção pontual.")
        if end <= start:
            raise ValueError("O fim precisa ser depois do início.")
        if end - start > timedelta(days=90):
            raise ValueError("Manutenção pontual limitada a 90 dias.")
        item.update(starts_at=utc_stamp(start), ends_at=utc_stamp(end))
    else:
        recurrence = str(raw.get("recurrence") or "weekly").strip().lower()
        if recurrence not in RECURRENCE_KINDS:
            raise ValueError("Recorrência inválida (diária, semanal ou mensal).")
        weekdays: list[str] = []
        month_days = ""
        if recurrence == "weekly":
            weekdays = sorted({str(_as_int(w, 0, 0, 7)) for w in str(raw.get("weekdays") or "1,2,3,4,5,6,7").split(",")} - {"0"})
            if not weekdays:
                raise ValueError("Escolha pelo menos um dia da semana.")
        elif recurrence == "monthly":
            days, last = parse_month_days(raw.get("month_days"))
            if not days and not last:
                raise ValueError("Escolha pelo menos um dia do mês (1 a 31 ou o último dia).")
            month_days = ",".join([str(d) for d in sorted(days)] + ([LAST_MONTH_DAY] if last else []))
        else:
            weekdays = ["1", "2", "3", "4", "5", "6", "7"]
        start, end = str(raw.get("day_start") or ""), str(raw.get("day_end") or "")
        if not _TIME_RE.match(start) or not _TIME_RE.match(end):
            raise ValueError("Horários devem estar no formato HH:MM.")
        if start == end:
            raise ValueError("O horário final precisa ser diferente do inicial.")
        item.update(weekdays=",".join(weekdays), day_start=start, day_end=end, recurrence=recurrence,
                    month_days=month_days, starts_at=utc_stamp(), ends_at="")
    return item


def save_maintenance(tconn: Any, raw: dict[str, Any], *, created_by: str, maint_id: int | None = None) -> int:
    ensure_operations_schema(tconn)
    item = normalize_maintenance(raw)
    now = utc_stamp()
    for key, default in (("starts_at", ""), ("ends_at", ""), ("weekdays", "1,2,3,4,5,6,7"),
                         ("day_start", "02:00"), ("day_end", "03:00"), ("recurrence", "weekly"),
                         ("month_days", ""), ("snmp_targets", ""), ("scope_kind", "host")):
        item.setdefault(key, default)
    if maint_id:
        sets = ", ".join(f"{k}=%s" for k in item)
        tconn.execute(f"UPDATE monitoring_maintenance SET {sets} WHERE id=%s", (*item.values(), int(maint_id)))
        tconn.commit()
        return int(maint_id)
    cols = list(item.keys())
    row = tconn.execute(
        f"INSERT INTO monitoring_maintenance({','.join(cols)},status,created_by,created_at) VALUES({','.join(['%s'] * len(cols))},'active',%s,%s) RETURNING id",
        (*item.values(), _clean(created_by, 120), now),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def end_maintenance(tconn: Any, maint_id: int) -> None:
    tconn.execute("UPDATE monitoring_maintenance SET status='ended',ended_at=%s WHERE id=%s AND status='active'", (utc_stamp(), int(maint_id)))
    tconn.commit()


def delete_maintenance(tconn: Any, maint_id: int) -> None:
    tconn.execute("DELETE FROM monitoring_maintenance WHERE id=%s", (int(maint_id),))
    tconn.commit()


def list_maintenance(tconn: Any, client_ids: Iterable[int] | None = None) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    sql = "SELECT * FROM monitoring_maintenance"
    params: list[Any] = []
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        sql += " WHERE client_id IS NULL OR client_id = ANY(%s)"
        params.append(ids)
    sql += " ORDER BY status, COALESCE(starts_at,'')"
    return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]


# ---------------------------------------------------------------------------
# CRUD: dependências
# ---------------------------------------------------------------------------

def normalize_dependency(raw: dict[str, Any]) -> dict[str, Any]:
    name = _clean_name(raw.get("name"), "Dependência")
    parent_kind = str(raw.get("parent_kind") or "machine")
    if parent_kind not in ("machine", "client"):
        raise ValueError("Pai inválido.")
    parent_value = _as_int(raw.get("parent_value"))
    if parent_value <= 0:
        raise ValueError("Escolha o host/cliente pai.")
    child_kind = str(raw.get("child_kind") or "tag")
    if child_kind not in ("machine", "tag", "client"):
        raise ValueError("Tipo de filho inválido.")
    raw_value = str(raw.get("child_value") or "").strip()
    if child_kind == "tag":
        child_value = _clean(raw_value, 100)
        if not child_value or any(c in child_value for c in ",<>"):
            raise ValueError("Informe um rótulo válido.")
    else:
        child_value = str(_as_int(raw_value))
        if child_value == "0":
            raise ValueError("Escolha o host/cliente filho.")
    if parent_kind == child_kind and parent_value == _as_int(child_value):
        raise ValueError("Um host não pode depender de si mesmo.")
    return {"name": name, "parent_kind": parent_kind, "parent_value": parent_value,
            "child_kind": child_kind, "child_value": child_value, "enabled": 1 if raw.get("enabled", True) else 0}


def save_dependency(tconn: Any, raw: dict[str, Any], *, created_by: str, dep_id: int | None = None) -> int:
    ensure_operations_schema(tconn)
    item = normalize_dependency(raw)
    if dep_id:
        tconn.execute(
            "UPDATE monitoring_dependencies SET name=%s,parent_kind=%s,parent_value=%s,child_kind=%s,child_value=%s,enabled=%s WHERE id=%s",
            (item["name"], item["parent_kind"], item["parent_value"], item["child_kind"], item["child_value"], item["enabled"], int(dep_id)),
        )
        tconn.commit()
        return int(dep_id)
    row = tconn.execute(
        "INSERT INTO monitoring_dependencies(name,parent_kind,parent_value,child_kind,child_value,enabled,created_by,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (item["name"], item["parent_kind"], item["parent_value"], item["child_kind"], item["child_value"], item["enabled"], _clean(created_by, 120), utc_stamp()),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def delete_dependency(tconn: Any, dep_id: int) -> None:
    tconn.execute("DELETE FROM monitoring_dependencies WHERE id=%s", (int(dep_id),))
    tconn.commit()


def list_dependencies(tconn: Any) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    return [dict(r) for r in tconn.execute("SELECT * FROM monitoring_dependencies ORDER BY name").fetchall()]


# ---------------------------------------------------------------------------
# CRUD: regras de limiar (padrão < descoberta < regras)
# ---------------------------------------------------------------------------

def normalize_threshold_rule(raw: dict[str, Any]) -> dict[str, Any]:
    name = _clean_name(raw.get("name"), "")
    if not name:
        raise ValueError("Informe um nome para a regra.")
    pattern = str(raw.get("item_pattern") or ".*").strip()
    if len(pattern) > 200:
        raise ValueError("Padrão de item longo demais.")
    item_keys = parse_threshold_item_keys(raw.get("item_keys") or "")
    if item_keys:
        pattern = ".*"  # itens escolhidos substituem o regex
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Expressão do item inválida: {exc}") from exc
    host_pattern = _clean(raw.get("host_pattern"), 120)
    if not _HOST_PATTERN_RE.fullmatch(host_pattern):
        raise ValueError("Padrão de host inválido.")
    direction = "min" if str(raw.get("direction") or "max") == "min" else "max"
    warn = _as_float(raw.get("warn"))
    crit = _as_float(raw.get("crit"))
    if warn is None and crit is None:
        raise ValueError("Informe ao menos WARN ou CRIT.")
    if warn is not None and crit is not None:
        if direction == "max" and crit < warn:
            raise ValueError("CRIT precisa ser maior ou igual a WARN (sentido 'acima é pior').")
        if direction == "min" and crit > warn:
            raise ValueError("CRIT precisa ser menor ou igual a WARN (sentido 'abaixo é pior').")
    return {
        "name": name, "priority": _as_int(raw.get("priority"), 100, 0, 10000),
        "client_id": _as_int(raw.get("client_id")) or None, "host_pattern": host_pattern,
        "tag": _clean(raw.get("tag"), 100), "item_pattern": pattern, "item_keys": "\n".join(item_keys), "direction": direction,
        "warn": warn, "crit": crit, "enabled": 1 if raw.get("enabled", True) else 0,
    }


def save_threshold_rule(tconn: Any, raw: dict[str, Any], *, created_by: str, rule_id: int | None = None) -> int:
    ensure_operations_schema(tconn)
    item = normalize_threshold_rule(raw)
    if rule_id:
        tconn.execute(
            "UPDATE monitoring_threshold_rules SET name=%s,priority=%s,client_id=%s,host_pattern=%s,tag=%s,item_pattern=%s,item_keys=%s,direction=%s,warn=%s,crit=%s,enabled=%s WHERE id=%s",
            (item["name"], item["priority"], item["client_id"], item["host_pattern"], item["tag"], item["item_pattern"], item["item_keys"],
             item["direction"], item["warn"], item["crit"], item["enabled"], int(rule_id)),
        )
        tconn.commit()
        return int(rule_id)
    row = tconn.execute(
        "INSERT INTO monitoring_threshold_rules(name,priority,client_id,host_pattern,tag,item_pattern,item_keys,direction,warn,crit,enabled,created_by,created_at) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (item["name"], item["priority"], item["client_id"], item["host_pattern"], item["tag"], item["item_pattern"], item["item_keys"],
         item["direction"], item["warn"], item["crit"], item["enabled"], _clean(created_by, 120), utc_stamp()),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def delete_threshold_rule(tconn: Any, rule_id: int) -> None:
    tconn.execute("DELETE FROM monitoring_threshold_rules WHERE id=%s", (int(rule_id),))
    tconn.commit()


def list_threshold_rules(tconn: Any) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    return [dict(r) for r in tconn.execute("SELECT * FROM monitoring_threshold_rules ORDER BY priority,name").fetchall()]


# ---------------------------------------------------------------------------
# Gráficos salvos
# ---------------------------------------------------------------------------

SERIES_KINDS = ("system_metric", "disk", "snmp_oid", "snmp_metric", "plugin_metric", "local_plugin_metric")
# Chaves SNMP aceitas como coluna fixa em snmp_samples (nunca texto livre).
SNMP_SERIES_KEYS = frozenset({"cpu_percent", "ram_percent"})


def _valid_series_key(kind: str, key: str) -> bool:
    """Só aceita chaves conhecidas: as colunas viram identificadores SQL ao carregar o gráfico."""
    if not key:
        return False
    if kind == "system_metric":
        from telemetry import SYSTEM_METRIC_CATALOG
        return key in SYSTEM_METRIC_CATALOG
    if kind == "snmp_metric":
        return key in SNMP_SERIES_KEYS
    return bool(key)


def normalize_saved_graph(raw: dict[str, Any]) -> dict[str, Any]:
    name = _clean_name(raw.get("name"), "")
    if not name:
        raise ValueError("Informe um nome para o gráfico.")
    series: list[dict[str, Any]] = []
    for item in (raw.get("series") or [])[:24]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("source_kind") or "system_metric")
        if kind not in SERIES_KINDS:
            continue
        key = _clean(item.get("source_key"), 200)
        if not _valid_series_key(kind, key):
            continue
        series.append({
            "machine_id": _as_int(item.get("machine_id")) or None,
            "source_kind": kind, "source_key": key,
            "snmp_target_name": _clean(item.get("snmp_target_name"), 120),
            "label": _clean(item.get("label"), 80) or key, "axis": "right" if item.get("axis") == "right" else "left",
            "style": "area" if item.get("style") == "area" else "line",
        })
    if not series:
        raise ValueError("Escolha pelo menos uma métrica.")
    scope = str(raw.get("scope") or "host")
    if scope not in ("host", "client", "group"):
        scope = "host"
    return {"name": name, "scope": scope, "client_id": _as_int(raw.get("client_id")) or None,
            "machine_id": _as_int(raw.get("machine_id")) or None, "series": series,
            "window_hours": _as_int(raw.get("window_hours"), 24, 1, 24 * 90)}


def save_saved_graph(tconn: Any, raw: dict[str, Any], *, created_by: str, graph_id: int | None = None) -> int:
    ensure_operations_schema(tconn)
    item = normalize_saved_graph(raw)
    now = utc_stamp()
    if graph_id:
        tconn.execute(
            "UPDATE monitoring_saved_graphs SET name=%s,scope=%s,client_id=%s,machine_id=%s,window_hours=%s,series_json=%s,updated_at=%s WHERE id=%s",
            (item["name"], item["scope"], item["client_id"], item["machine_id"], item["window_hours"],
             json.dumps(item["series"], separators=(",", ":")), now, int(graph_id)),
        )
        tconn.commit()
        return int(graph_id)
    row = tconn.execute(
        "INSERT INTO monitoring_saved_graphs(name,scope,client_id,machine_id,window_hours,series_json,created_by,created_at,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (item["name"], item["scope"], item["client_id"], item["machine_id"], item["window_hours"],
         json.dumps(item["series"], separators=(",", ":")), _clean(created_by, 120), now, now),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def delete_saved_graph(tconn: Any, graph_id: int) -> None:
    tconn.execute("DELETE FROM monitoring_saved_graphs WHERE id=%s", (int(graph_id),))
    tconn.commit()


def list_saved_graphs(tconn: Any, client_ids: Iterable[int] | None = None) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    rows = tconn.execute("SELECT * FROM monitoring_saved_graphs ORDER BY name LIMIT 200").fetchall()
    ids = {int(c) for c in (client_ids or [])} if client_ids is not None else None
    out = []
    for row in rows:
        item = dict(row)
        if ids is not None and item.get("client_id") and int(item["client_id"]) not in ids:
            continue
        try:
            item["series"] = json.loads(item.get("series_json") or "[]")
        except (TypeError, ValueError):
            item["series"] = []
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# Previsão (regressão linear) e previsão de ocupação
# ---------------------------------------------------------------------------

def linear_forecast(points: list[tuple[float, float]]) -> dict[str, float] | None:
    """Regressão linear y = a + b·x. ``x`` em horas relativas. Retorna slope por dia."""
    clean = [(float(x), float(y)) for x, y in points if x is not None and y is not None and math.isfinite(y)]
    if len(clean) < 6:
        return None
    n = len(clean)
    sx = sum(x for x, _ in clean)
    sy = sum(y for _, y in clean)
    sxx = sum(x * x for x, _ in clean)
    sxy = sum(x * y for x, y in clean)
    denom = n * sxx - sx * sx
    if abs(denom) < 1e-9:
        return None
    slope = (n * sxy - sx * sy) / denom
    intercept = (sy - slope * sx) / n
    mean_y = sy / n
    ss_tot = sum((y - mean_y) ** 2 for _, y in clean) or 1e-9
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in clean)
    r2 = max(0.0, min(1.0, 1 - ss_res / ss_tot))
    return {"slope_per_day": slope * 24.0, "intercept": intercept, "r2": r2, "last_y": clean[-1][1]}


def hours_until(value: float, threshold: float | None) -> float | None:
    if threshold is None or value is None:
        return None
    remaining = threshold - value
    return remaining  # com slope_per_day por hora é ajustado pelo chamador


def forecast_from_samples(
    samples: list[tuple[datetime, float]], threshold: float | None, *, now: datetime | None = None,
) -> dict[str, Any] | None:
    """Prevê quando um valor (ex.: uso de disco) atinge o limiar."""
    now = now or datetime.now(UTC)
    points = [((ts - now).total_seconds() / 3600.0, val) for ts, val in samples if ts is not None]
    fit = linear_forecast(points)
    if not fit or fit["r2"] < 0.3:
        return None
    result = {"per_day": fit["slope_per_day"], "r2": fit["r2"], "current": fit["last_y"], "hours_to_threshold": None, "eta": None}
    if threshold is not None and fit["slope_per_day"] > 0.05:
        hours = (threshold - fit["last_y"]) / (fit["slope_per_day"] / 24.0)
        if 0 <= hours <= 24 * 60:
            result["hours_to_threshold"] = hours
            result["eta"] = now + timedelta(hours=hours)
    return result


# ---------------------------------------------------------------------------
# Disponibilidade / SLA
# ---------------------------------------------------------------------------

SLA_STATES = ("OK", "WARN", "CRIT", "UNKNOWN")


def availability_from_events(
    events: list[tuple[datetime, str]], start: datetime, end: datetime,
    *, initial: str = "OK", maintenance: list[tuple[datetime, datetime]] | None = None,
) -> dict[str, Any]:
    """Duração em cada estado a partir das transições (ordenadas) no período."""
    durations = {state: 0.0 for state in SLA_STATES}
    maint_seconds = sum(max(0.0, (min(e, end) - max(s, start)).total_seconds()) for s, e in (maintenance or []))
    current_state = initial if initial in SLA_STATES else "OK"
    cursor = start
    for ts, state in sorted(events, key=lambda item: item[0]):
        if ts <= start:
            current_state = state if state in SLA_STATES else current_state
            continue
        if ts >= end:
            break
        durations[current_state] += (ts - cursor).total_seconds()
        cursor = ts
        current_state = state if state in SLA_STATES else current_state
    durations[current_state] += (end - cursor).total_seconds()
    total = max(1.0, (end - start).total_seconds() - maint_seconds)
    ok = durations["OK"]
    return {
        "seconds": {k: round(v) for k, v in durations.items()},
        "maintenance_seconds": round(maint_seconds),
        "availability": round(100.0 * ok / total, 3),
    }


SQL_IN_CHUNK = 500


def load_item_availability(tconn: Any, machine_id: int, start: datetime, end: datetime) -> list[dict[str, Any]]:
    """Disponibilidade por serviço monitorado da máquina a partir de monitoring_service_events."""
    return load_item_availability_many(tconn, [int(machine_id)], start, end).get(int(machine_id), [])


def load_item_availability_many(
    tconn: Any, machine_ids: list[int], start: datetime, end: datetime,
) -> dict[int, list[dict[str, Any]]]:
    """Mesma regra de ``load_item_availability`` para várias máquinas com 2 consultas."""
    ids = sorted({int(m) for m in machine_ids if m})
    if not ids:
        return {}
    if len(ids) > SQL_IN_CHUNK:
        merged: dict[int, list[dict[str, Any]]] = {}
        for offset in range(0, len(ids), SQL_IN_CHUNK):
            merged.update(load_item_availability_many(tconn, ids[offset:offset + SQL_IN_CHUNK], start, end))
        return merged
    placeholders = ",".join("%s" for _ in ids)
    rows = tconn.execute(
        "SELECT machine_id,service_name,previous_status,new_status,created_at FROM monitoring_service_events "
        f"WHERE machine_id IN ({placeholders}) AND created_at>=%s ORDER BY created_at",
        (*ids, utc_stamp(start - timedelta(days=365))),
    ).fetchall()
    latest_rows = tconn.execute(
        "SELECT machine_id,service_name,status,updated_at FROM monitoring_service_latest "
        f"WHERE machine_id IN ({placeholders})",
        tuple(ids),
    ).fetchall()
    events_by_machine: dict[int, dict[str, list[tuple[datetime, str]]]] = {}
    for row in rows:
        r = dict(row)
        ts = parse_stamp(r["created_at"])
        if ts is None:
            continue
        by_service = events_by_machine.setdefault(int(r["machine_id"]), {})
        by_service.setdefault(str(r["service_name"]), []).append((ts, str(r["new_status"]).upper()))
    results: dict[int, list[dict[str, Any]]] = {mid: [] for mid in ids}
    for row in latest_rows:
        _availability_for_item(dict(row), events_by_machine.get(int(row["machine_id"]), {}), start, end,
                               results[int(row["machine_id"])])
    for items in results.values():
        items.sort(key=lambda item: item["availability"])
    return results


def _availability_for_item(
    r: dict[str, Any], by_service: dict[str, list[tuple[datetime, str]]], start: datetime, end: datetime,
    result: list[dict[str, Any]],
) -> None:
    """Acumula a disponibilidade de um item em ``result`` (ver ``load_item_availability_many``)."""
    name = str(r["service_name"])
    events = by_service.get(name, [])
    if not events:
        last = parse_stamp(r["updated_at"])
        events = [(last, str(r["status"]).upper())] if last else []
    if not events:
        return
    # Só conta o tempo a partir da primeira observação do item no período:
    # itens novos não ganham disponibilidade de OK retroativa.
    eff_start = max(start, events[0][0])
    stats = availability_from_events(events, eff_start, end, initial=events[0][1])
    stats["service_name"] = name
    stats["current"] = str(r["status"]).upper()
    result.append(stats)


def host_availability_from_counts(
    tconn: Any, machine_id: int, start: datetime, end: datetime,
) -> dict[str, Any] | None:
    """Aproximação de disponibilidade do host pelas contagens de itens por coleta:
    host é CRIT se todos os itens estão CRIT, WARN se algum está WARN/CRIT."""
    return host_availability_from_counts_many(tconn, [int(machine_id)], start, end).get(int(machine_id))


def host_availability_from_counts_many(
    tconn: Any, machine_ids: list[int], start: datetime, end: datetime,
) -> dict[int, dict[str, Any]]:
    """``host_availability_from_counts`` para várias máquinas em uma consulta."""
    ids = sorted({int(m) for m in machine_ids if m})
    if not ids:
        return {}
    if len(ids) > SQL_IN_CHUNK:
        merged_avail: dict[int, dict[str, Any]] = {}
        for offset in range(0, len(ids), SQL_IN_CHUNK):
            merged_avail.update(host_availability_from_counts_many(tconn, ids[offset:offset + SQL_IN_CHUNK], start, end))
        return merged_avail
    placeholders = ",".join("%s" for _ in ids)
    rows = tconn.execute(
        "SELECT machine_id,collected_at,ok_count,warn_count,crit_count,unknown_count,total_count "
        f"FROM monitoring_service_count_samples WHERE machine_id IN ({placeholders}) "
        "AND collected_at>=%s AND collected_at<=%s ORDER BY collected_at",
        (*ids, utc_stamp(start), utc_stamp(end)),
    ).fetchall()
    events_by_machine: dict[int, list[tuple[datetime, str]]] = {}
    for row in rows:
        r = dict(row)
        total = max(1, int(r["total_count"] or 0))
        crit, warn = int(r["crit_count"] or 0), int(r["warn_count"] or 0)
        state = "CRIT" if crit >= total else ("WARN" if crit + warn > 0 else "OK")
        ts = parse_stamp(r["collected_at"])
        if ts:
            events_by_machine.setdefault(int(r["machine_id"]), []).append((ts, state))
    results: dict[int, dict[str, Any] | None] = {}
    for mid in ids:
        if events_by_machine.get(mid):
            results[mid] = availability_from_events(events_by_machine[mid], start, end, initial="OK")
        else:
            results[mid] = _host_availability_from_telemetry(tconn, mid, start, end)
    return results


def _host_availability_from_telemetry(
    tconn: Any, machine_id: int, start: datetime, end: datetime,
) -> dict[str, Any] | None:
    """Fallback: estado geral do host pelas amostras de telemetria (overall_status),
    usado quando não há contagens de itens por coleta no período."""
    try:
        rows = tconn.execute(
            "SELECT collected_at,overall_status FROM telemetry_samples "
            "WHERE machine_id=%s AND collected_at>=%s AND collected_at<=%s ORDER BY collected_at",
            (int(machine_id), utc_stamp(start), utc_stamp(end)),
        ).fetchall()
    except Exception:
        return None
    events = []
    for row in rows:
        r = dict(row) if not isinstance(row, dict) else row
        ts = parse_stamp(r.get("collected_at"))
        if ts:
            state = str(r.get("overall_status") or "OK").upper()
            events.append((ts, state if state in ("OK", "WARN", "CRIT") else "OK"))
    if not events:
        return None
    return availability_from_events(events, start, end, initial="OK")


# ---------------------------------------------------------------------------
# Checks nativos configuráveis (catálogo)
# ---------------------------------------------------------------------------

NATIVE_CHECK_KINDS: dict[str, dict[str, Any]] = {
    "backup": {
        "label": "Backup · idade do último backup",
        "os": "win/lin/bsd",
        "description": "A idade do último backup bem-sucedido (unidade systemd/timer, tarefa agendada do Windows, Veeam ou diretório de destino).",
        "fields": ("name", "kind", "target", "path", "warn_hours", "crit_hours"),
    },
    "certificates": {
        "label": "Certificados TLS · dias para expirar",
        "os": "win/lin",
        "description": "Valida a cadeia TLS de um host:porta (ou arquivo .pem) e os dias até expirar o certificado mais próximo.",
        "fields": ("name", "target", "server_name", "warn_days", "crit_days"),
    },
    "ping": {
        "label": "Ping multi-alvo · perda e latência",
        "os": "win/lin",
        "description": "ICMP (ou TCP) para um destino: perda de pacotes, RTT médio e jitter, com limiares de WARN/CRIT.",
        "fields": ("name", "host", "port", "count", "timeout_ms", "warn_loss", "crit_loss", "warn_rtt_ms", "crit_rtt_ms"),
    },
    "service_lists": {
        "label": "Lista de serviços · systemd / Windows",
        "os": "win/lin/bsd",
        "description": "Garante que uma lista de serviços (systemd ou Windows) esteja ativa; CRIT se algum estiver parado ou ausente.",
        "fields": ("name", "os", "services"),
    },
}
NATIVE_LIMITS = {"backup": 16, "certificates": 16, "ping": 16, "service_lists": 16}
_HOST_RE = re.compile(r"[A-Za-z0-9_.\-\[\]:]{1,255}\Z")
_UNIT_RE = re.compile(r"[A-Za-z0-9_.@:\\ \-]{1,160}\Z")


def validate_native_check(kind: str, raw: dict[str, Any]) -> dict[str, Any]:
    spec_kind = NATIVE_CHECK_KINDS.get(kind)
    if not spec_kind:
        raise ValueError("Tipo de check nativo desconhecido.")
    name = _clean_name(raw.get("name"), "")
    if not name:
        raise ValueError("Informe um nome para o check.")
    out: dict[str, Any] = {"name": name}
    if kind == "backup":
        bkind = str(raw.get("kind") or "systemd_unit")
        if bkind not in ("systemd_unit", "windows_task", "veeam", "path"):
            raise ValueError("Tipo de backup inválido.")
        target = str(raw.get("target") or "").strip()
        path = str(raw.get("path") or "").strip()
        if bkind == "path":
            if not path or any(c in path for c in "\x00\r\n"):
                raise ValueError("Informe o diretório de backup.")
        elif not _UNIT_RE.fullmatch(target):
            raise ValueError("Informe a unidade/tarefa/emprego de backup.")
        out.update(kind=bkind, target=target[:160], path=path[:400],
                   warn_hours=_as_float(raw.get("warn_hours"), 26, 1, 24 * 365),
                   crit_hours=_as_float(raw.get("crit_hours"), 48, 2, 24 * 400))
        if out["crit_hours"] < out["warn_hours"]:
            raise ValueError("CRIT (horas) precisa ser maior que WARN.")
    elif kind == "certificates":
        target = str(raw.get("target") or "").strip()
        server_name = str(raw.get("server_name") or "").strip()
        if not _HOST_RE.fullmatch(target):
            raise ValueError("Informe host:porta ou o caminho do arquivo .pem.")
        if server_name and not _HOST_RE.fullmatch(server_name.split(":")[0]):
            raise ValueError("Nome do servidor inválido.")
        out.update(target=target, server_name=server_name[:255],
                   warn_days=_as_float(raw.get("warn_days"), 14, 1, 3650),
                   crit_days=_as_float(raw.get("crit_days"), 7, 0, 3650))
        if out["crit_days"] > out["warn_days"]:
            raise ValueError("CRIT (dias) precisa ser menor que WARN.")
    elif kind == "ping":
        host = str(raw.get("host") or "").strip()
        if not _HOST_RE.fullmatch(host):
            raise ValueError("Destino inválido (hostname ou IP, sem esquema).")
        out.update(
            host=host, port=_as_int(raw.get("port"), 0, 0, 65535), count=_as_int(raw.get("count"), 4, 1, 10),
            timeout_ms=_as_int(raw.get("timeout_ms"), 2000, 200, 10000),
            warn_loss=_as_float(raw.get("warn_loss"), 20, 0, 100), crit_loss=_as_float(raw.get("crit_loss"), 50, 0, 100),
            warn_rtt_ms=_as_float(raw.get("warn_rtt_ms"), 150, 1, 600000), crit_rtt_ms=_as_float(raw.get("crit_rtt_ms"), 400, 1, 600000),
        )
        if out["crit_loss"] < out["warn_loss"] or out["crit_rtt_ms"] < out["warn_rtt_ms"]:
            raise ValueError("Limiares CRIT precisam ser piores que WARN.")
    else:  # service_lists
        services = [str(s).strip() for s in (raw.get("services") or []) if str(s).strip()]
        services = list(dict.fromkeys(s[:120] for s in services))[:40]
        if not services:
            raise ValueError("Informe pelo menos um serviço.")
        if any(not _UNIT_RE.fullmatch(s) for s in services):
            raise ValueError("Nome de serviço inválido.")
        os_name = str(raw.get("os") or "")
        out.update(os=os_name if os_name in ("linux", "windows", "bsd") else "", services=services)
    return out


def native_checks_for_policy(checks: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Agrupa checks habilitados no formato do contrato agente/servidor."""
    payload: dict[str, list[dict[str, Any]]] = {kind: [] for kind in NATIVE_CHECK_KINDS}
    for row in checks:
        kind = str(row.get("kind") or "")
        if kind not in payload or not row.get("enabled", True):
            continue
        try:
            spec = row.get("spec") if isinstance(row.get("spec"), dict) else json.loads(row.get("spec_json") or "{}")
            spec = validate_native_check(kind, spec)
        except (ValueError, TypeError):
            continue
        if len(payload[kind]) < NATIVE_LIMITS[kind]:
            payload[kind].append(spec)
    return payload


def list_native_checks(tconn: Any, machine_id: int | None = None, client_ids: Iterable[int] | None = None) -> list[dict[str, Any]]:
    ensure_operations_schema(tconn)
    sql, params = "SELECT * FROM monitoring_native_checks", []
    clauses = []
    if machine_id:
        clauses.append("machine_id=%s")
        params.append(int(machine_id))
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        clauses.append("client_id = ANY(%s)")
        params.append(ids)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY machine_id, kind, id"
    out = []
    for row in tconn.execute(sql, tuple(params)).fetchall():
        item = dict(row)
        try:
            item["spec"] = json.loads(item.get("spec_json") or "{}")
        except (TypeError, ValueError):
            item["spec"] = {}
        out.append(item)
    return out


def save_native_check(
    tconn: Any, *, machine_id: int, client_id: int, kind: str, spec: dict[str, Any],
    enabled: bool = True, created_by: str = "", check_id: int | None = None,
) -> int:
    ensure_operations_schema(tconn)
    clean = validate_native_check(kind, spec)
    now = utc_stamp()
    if check_id:
        tconn.execute(
            "UPDATE monitoring_native_checks SET kind=%s,spec_json=%s,enabled=%s,updated_at=%s WHERE id=%s AND machine_id=%s",
            (kind, json.dumps(clean, separators=(",", ":")), 1 if enabled else 0, now, int(check_id), int(machine_id)),
        )
        tconn.commit()
        return int(check_id)
    count = tconn.execute(
        "SELECT COUNT(*) FROM monitoring_native_checks WHERE machine_id=%s AND kind=%s AND enabled=1", (int(machine_id), kind)
    ).fetchone()
    count = list(count.values())[0] if hasattr(count, "values") else count[0]
    if int(count) >= NATIVE_LIMITS.get(kind, 16):
        raise ValueError(f"Limite de {NATIVE_LIMITS[kind]} checks '{NATIVE_CHECK_KINDS[kind]['label']}' por host.")
    row = tconn.execute(
        "INSERT INTO monitoring_native_checks(machine_id,client_id,kind,spec_json,enabled,created_by,created_at,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (int(machine_id), int(client_id), kind, json.dumps(clean, separators=(",", ":")), 1 if enabled else 0,
         _clean(created_by, 120), now, now),
    ).fetchone()
    tconn.commit()
    return _as_int(row["id"] if hasattr(row, "keys") else row[0])


def set_native_check_enabled(tconn: Any, check_id: int, enabled: bool) -> None:
    tconn.execute("UPDATE monitoring_native_checks SET enabled=%s,updated_at=%s WHERE id=%s",
                  (1 if enabled else 0, utc_stamp(), int(check_id)))
    tconn.commit()


def delete_native_check(tconn: Any, check_id: int) -> None:
    tconn.execute("DELETE FROM monitoring_native_checks WHERE id=%s", (int(check_id),))
    tconn.commit()


# ---------------------------------------------------------------------------
# Supressão para notificações (chamada pelo despachante)
# ---------------------------------------------------------------------------

def _table_exists(tconn: Any, name: str) -> bool:
    try:
        row = tconn.execute("SELECT to_regclass(%s) AS reg", (name,)).fetchone()
        return (row["reg"] if hasattr(row, "keys") else row[0]) is not None
    except Exception:
        return False


def _load_machine_tags(main_conn: Any | None, machine_id: int) -> list[str]:
    if main_conn is None:
        return []
    try:
        rows = main_conn.execute("SELECT tag FROM monitoring_host_tags WHERE machine_id=%s", (int(machine_id),)).fetchall()
        return [str(r["tag"] if hasattr(r, "keys") else r[0]) for r in rows]
    except Exception:
        return []


def notification_suppression_reason(
    main_conn: Any | None, tconn: Any | None, *, machine_id: int, client_id: int,
    target_kind: str, target_name: str, service_name: str = "", target_item_key: str = "",
    snmp_target_name: str = "", new_status: str = "", now: datetime | None = None,
) -> str:
    """Retorna 'ack', 'maintenance' ou 'dependency:<nome>' quando o alerta deve ser
    suprimido; string vazia quando pode ser notificado. Falhas nunca suprimem."""
    if tconn is None or str(new_status).upper() not in ("WARN", "CRIT", "OFFLINE"):
        return ""
    try:
        if not _table_exists(tconn, "monitoring_problems"):
            return ""
        now = now or datetime.now(UTC)
        item_key = ""
        snmp_name = ""
        if target_kind == "snmp":
            # O nome exibido vem como "Alvo (ip)"; o nome puro do alvo define o escopo da janela.
            snmp_name = str(snmp_target_name or target_name).strip()
            snmp_problem_key(machine_id, target_name)
            item_key = "snmp|status"
        elif target_kind in ("service", "item"):
            item_key = str(target_item_key or (service_name if service_name.startswith(("service|", "metric|", "disk|", "process|", "plugin|")) else f"service|{service_name or target_name}"))
            item_problem_key(machine_id, item_key)
        else:
            host_problem_key(machine_id)
            item_key = "host|agente"
        tags = _load_machine_tags(main_conn, machine_id)
        snmp_tmid = 0
        if snmp_name and _table_exists(tconn, "snmp_latest"):
            row = tconn.execute(
                "SELECT target_machine_id FROM snmp_latest WHERE collector_machine_id=%s AND lower(target_name)=lower(%s) LIMIT 1",
                (int(machine_id), snmp_name),
            ).fetchone()
            if row and row["target_machine_id"]:
                snmp_tmid = _as_int(row["target_machine_id"])
        # 1. Reconhecimento
        if _table_exists(tconn, "monitoring_acks"):
            acks = [dict(r) for r in tconn.execute(
                "SELECT * FROM monitoring_acks WHERE machine_id=%s AND active=1", (int(machine_id),)
            ).fetchall()]
            if find_ack(acks, {"machine_id": machine_id, "snmp_target_name": snmp_name, "item_key": item_key or "host|agente",
                               "severity": str(new_status).upper()}, now):
                return "ack"
        # 2. Manutenção programada
        if _table_exists(tconn, "monitoring_maintenance"):
            maint = [dict(r) for r in tconn.execute("SELECT * FROM monitoring_maintenance WHERE status='active'").fetchall()]
            local_now = (now or datetime.now(UTC)).astimezone()  # horário local do servidor
            mute = [m for m in maint if int(m.get("suppress_notifications") or 0) == 1]
            ctx = {"client_id": client_id, "tags": tags, "snmp_target_name": snmp_name, "snmp_target_machine_id": snmp_tmid}
            if find_maintenance(mute, {**ctx, "machine_id": machine_id}, local_now):
                return "maintenance"
            # Janela cadastrada sobre o próprio dispositivo SNMP (Escopo Host → Dispositivo SNMP).
            if snmp_tmid and snmp_tmid != int(machine_id) and find_maintenance(
                mute, {**ctx, "machine_id": snmp_tmid, "snmp_target_machine_id": 0}, local_now
            ):
                return "maintenance"
        # 3. Dependência pai em falha
        if _table_exists(tconn, "monitoring_dependencies"):
            deps = [dict(r) for r in tconn.execute("SELECT * FROM monitoring_dependencies WHERE enabled=1").fetchall()]
            ctx = {"machine_id": machine_id, "client_id": client_id, "tags": tags}
            for dep in deps:
                if not dependency_matches_child(dep, ctx):
                    continue
                if dep["parent_kind"] == "machine" and int(dep["parent_value"]) == int(machine_id):
                    continue
                parent_key = parent_problem_key(dep["parent_kind"], dep["parent_value"])
                parent_open = tconn.execute(
                    "SELECT 1 FROM monitoring_problems WHERE resolved_at='' AND severity IN ('WARN','CRIT') AND "
                    "(problem_key=%s OR (machine_id=%s AND resolved_at='')) LIMIT 1",
                    (parent_key, int(dep["parent_value"])),
                ).fetchone()
                if parent_open:
                    return f"dependency:{dep.get('name') or 'dependência'}"
        return ""
    except Exception:
        return ""


def record_suppressed(tconn: Any, *, machine_id: int, client_id: int, reason: str, detail: str = "") -> None:
    try:
        ensure_operations_schema(tconn)
        tconn.execute(
            "INSERT INTO monitoring_suppressed_events(machine_id,client_id,reason,detail,created_at) VALUES(%s,%s,%s,%s,%s)",
            (int(machine_id), int(client_id), _clean(reason, 120), _clean(detail, 300), utc_stamp()),
        )
        tconn.execute("DELETE FROM monitoring_suppressed_events WHERE created_at<%s",
                      (utc_stamp(datetime.now(UTC) - timedelta(days=7)),))
        tconn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Descoberta de serviços · aprovação (Monitorados / Não decididos /
# Desaparecidos / Desabilitados) e merge nas regras da máquina
# ---------------------------------------------------------------------------

def classify_discovered_items(
    catalog: Iterable[dict[str, Any]],
    monitoring_rules: dict[str, Any] | None,
    monitored_services: Iterable[str] = (),
) -> dict[str, list[dict[str, Any]]]:
    """Separa o catálogo descoberto (serviços e discos) nas quatro situações
    usadas pela aprovação de itens. ``catalog`` é a saída de
    ``discover_client_monitoring_items`` (campos source_kind/source_key/...)."""
    rules = monitoring_rules if isinstance(monitoring_rules, dict) else {}
    svc_rules = {
        str(r.get("name") or "").strip().casefold(): bool(r.get("enabled", True))
        for r in rules.get("service_rules", []) if isinstance(r, dict) and str(r.get("name") or "").strip()
    }
    disk_rules = {
        str(r.get("mountpoint") or "").strip().casefold(): bool(r.get("enabled", True))
        for r in rules.get("disk_rules", []) if isinstance(r, dict) and str(r.get("mountpoint") or "").strip()
    }
    legacy_services = {str(s).strip().casefold() for s in monitored_services if str(s).strip()}
    result: dict[str, list[dict[str, Any]]] = {"monitored": [], "undecided": [], "disabled": [], "missing": []}
    seen: set[tuple[str, str]] = set()
    for item in catalog:
        kind = str(item.get("source_kind") or "")
        if kind not in ("service", "disk"):
            continue
        name = str(item.get("source_key") or "").strip()
        if not name:
            continue
        key = name.casefold()
        if (kind, key) in seen:
            continue
        seen.add((kind, key))
        entry = {
            "kind": kind, "name": name, "label": _clean(item.get("item_name") or name, 160),
            "current": _clean(item.get("current_display"), 80), "machine_id": _as_int(item.get("machine_id")),
        }
        if kind == "service":
            if key in svc_rules:
                result["monitored" if svc_rules[key] else "disabled"].append(entry)
            elif key in legacy_services:
                result["monitored"].append(entry)
            else:
                result["undecided"].append(entry)
        else:
            if key in disk_rules:
                result["monitored" if disk_rules[key] else "disabled"].append(entry)
            else:
                result["undecided"].append(entry)
    for key, enabled in svc_rules.items():
        if enabled and ("service", key) not in seen:
            result["missing"].append({"kind": "service", "name": key, "label": key})
    for key in legacy_services:
        if ("service", key) not in seen and key not in svc_rules:
            result["missing"].append({"kind": "service", "name": key, "label": key})
    for key, enabled in disk_rules.items():
        if enabled and ("disk", key) not in seen:
            result["missing"].append({"kind": "disk", "name": key, "label": key})
    for bucket in result.values():
        bucket.sort(key=lambda row: str(row["label"]).casefold())
    return result


def merge_item_rules(
    monitoring_rules: dict[str, Any] | None,
    entries: Iterable[tuple[str, str]],
    *,
    enabled: bool,
    severity: str = "CRIT",
) -> dict[str, Any]:
    """Inclui/habilita ou desabilita itens (serviço/disco) em ``monitoring_rules``
    devolvendo uma cópia (sem normalizar; o chamador aplica normalize)."""
    rules = json.loads(json.dumps(monitoring_rules or {}))
    sev = str(severity or "CRIT").upper()
    if sev not in ("CRIT", "WARN", "INFO"):
        sev = "CRIT"
    services = [r for r in rules.get("service_rules", []) if isinstance(r, dict)]
    disks = [r for r in rules.get("disk_rules", []) if isinstance(r, dict)]
    svc_index = {str(r.get("name") or "").casefold(): r for r in services}
    disk_index = {str(r.get("mountpoint") or "").casefold(): r for r in disks}
    for kind, name in entries:
        clean = _clean_name(name, "")
        if not clean:
            continue
        if kind == "service":
            row = svc_index.get(clean.casefold())
            if row is None:
                row = {"name": clean[:120], "severity": sev, "enabled": bool(enabled)}
                services.append(row)
                svc_index[clean.casefold()] = row
            else:
                row["enabled"] = bool(enabled)
        elif kind == "disk":
            row = disk_index.get(clean.casefold())
            if row is None:
                row = {"mountpoint": clean[:160], "warn": 80.0, "crit": 90.0, "severity": sev, "enabled": bool(enabled)}
                disks.append(row)
                disk_index[clean.casefold()] = row
            else:
                row["enabled"] = bool(enabled)
    rules["service_rules"] = services[:150]
    rules["disk_rules"] = disks[:80]
    return rules
