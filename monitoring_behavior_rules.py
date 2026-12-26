# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Regras de comportamento da monitoração (condições → ações).

Cada regra descreve **quem** ela afeta (clientes, hosts, rótulos, categoria, sistema
operacional, nome do host, tipo do item, nome do item e estados) e **o que muda**
(severidade, notificações, abertura de chamados, contagem na saúde do host e no SLA).

As regras são avaliadas em ordem de prioridade (menor número primeiro; empate: a
mais antiga). Para cada ação, a primeira regra que a define vence, de modo que uma
regra mais específica (ex.: um host) pode sobrepor uma regra geral (ex.: o cliente).

A tabela fica no banco de telemetria, como as demais operações de monitoração.
"""
from __future__ import annotations

import json
import re
import threading
import time
from typing import Any

UTC_STAMP = "%Y-%m-%dT%H:%M:%SZ"

ITEM_KINDS = (
    ("cpu", "CPU"), ("ram", "Memória"), ("swap", "Swap"), ("disk", "Disco"), ("network", "Rede"),
    ("tcp", "Conexões TCP"), ("uptime", "Uptime"), ("load", "Load average"),
    ("service", "Serviço"), ("process", "Processo"), ("plugin", "Plugin local"),
    ("sca", "Avaliação de segurança (SCA)"), ("cve", "Vulnerabilidades (CVE)"), ("smart", "Disco SMART"),
    ("snmp", "SNMP"), ("backup", "Backup"), ("certificate", "Certificado"), ("ping", "Ping"),
    ("security", "Logs de segurança"), ("host", "Host"),
)
ITEM_KIND_KEYS = tuple(k for k, _ in ITEM_KINDS)
ITEM_KIND_LABELS = dict(ITEM_KINDS)
STATES = ("WARN", "CRIT", "UNKNOWN", "OFFLINE", "OK")
# Como combinar várias regras que casam: primeira (mais prioritária) vence, a última
# sobrescreve as anteriores ou vale a pior severidade entre elas.
RULE_MODES = (
    ("first", "Primeira regra que casar vence"),
    ("last", "Última regra que casar vence"),
    ("worst", "Pior severidade entre as regras que casarem"),
)
RULE_MODE_KEYS = tuple(k for k, _ in RULE_MODES)
SEVERITY_LEVELS = ("OK", "WARN", "CRIT")
MAX_RULES = 500
_MAX_TEXT = 300
_PATTERN_MAX = 200

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS monitoring_behavior_rules (
        id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
        priority INTEGER NOT NULL DEFAULT 100, enabled SMALLINT NOT NULL DEFAULT 1,
        conditions_json TEXT NOT NULL DEFAULT '{}', actions_json TEXT NOT NULL DEFAULT '{}',
        mode TEXT NOT NULL DEFAULT 'first',
        created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    "ALTER TABLE monitoring_behavior_rules ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'first'",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_behavior_rules_order ON monitoring_behavior_rules(priority,id)",
)


# ---------------------------------------------------------------------------
# Normalização
# ---------------------------------------------------------------------------

def _clean(value: Any, limit: int = _MAX_TEXT) -> str:
    return " ".join(str(value or "").split())[:limit]


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _str_list(raw: Any, limit: int = 200, item_max: int = 120) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for value in raw:
        text = _clean(value, item_max)
        if text and text.casefold() not in seen:
            out.append(text)
            seen.add(text.casefold())
        if len(out) >= limit:
            break
    return out


def _int_list(raw: Any, limit: int = 500) -> list[int]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[int] = []
    for value in raw:
        number = _as_int(value)
        if number is not None and number > 0 and number not in out:
            out.append(number)
        if len(out) >= limit:
            break
    return out


def snmp_target_key(collector_machine_id: Any, target_name: Any) -> str:
    """Chave estável de um alvo SNMP: ``<id do coletor>|<nome do alvo>``."""
    mid = _as_int(collector_machine_id)
    name = _clean(target_name, 200)
    return f"{mid}|{name}" if mid and name and "|" not in name else ""


def _snmp_target_list(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    for value in raw:
        text = _clean(value, 260)
        if "|" in text:
            mid, _, name = text.partition("|")
            text = snmp_target_key(mid, name)
        else:
            text = ""
        if text and text not in out:
            out.append(text)
        if len(out) >= 500:
            break
    return out


def _valid_regex(pattern: str) -> str:
    pattern = pattern[:_PATTERN_MAX]
    if not pattern:
        return ""
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error:
        raise ValueError(f"Expressão regular inválida: {pattern[:60]}") from None
    return pattern


def normalize_conditions(raw: Any) -> dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    return {
        "client_ids": _int_list(data.get("client_ids")),
        "machine_ids": _int_list(data.get("machine_ids")),
        "snmp_targets": _snmp_target_list(data.get("snmp_targets")),
        "host_tags": _str_list(data.get("host_tags")),
        "categories": _str_list(data.get("categories")),
        "os_pattern": _valid_regex(_clean(data.get("os_pattern"))),
        "host_pattern": _valid_regex(_clean(data.get("host_pattern"))),
        "item_pattern": _valid_regex(_clean(data.get("item_pattern"))),
        "item_kinds": [k for k in _str_list(data.get("item_kinds"), item_max=24) if k in ITEM_KIND_KEYS],
        "states": [s.upper() for s in _str_list(data.get("states"), item_max=10) if s.upper() in STATES],
        # Exceções (como "exceto hosts"): a regra não vale para quem casar aqui.
        "except_client_ids": _int_list(data.get("except_client_ids")),
        "except_machine_ids": _int_list(data.get("except_machine_ids")),
        "except_snmp_targets": _snmp_target_list(data.get("except_snmp_targets")),
        "except_host_tags": _str_list(data.get("except_host_tags")),
        "except_host_pattern": _valid_regex(_clean(data.get("except_host_pattern"))),
        "except_item_pattern": _valid_regex(_clean(data.get("except_item_pattern"))),
    }


def normalize_actions(raw: Any) -> dict[str, Any]:
    """Somente as ações explicitamente definidas ficam gravadas (ausente = não mexe)."""
    data = raw if isinstance(raw, dict) else {}
    actions: dict[str, Any] = {}
    severity = str(data.get("severity") or "").upper()
    if severity in SEVERITY_LEVELS:
        actions["severity"] = severity
    for key in ("notify", "open_tickets", "count_in_host_status", "include_in_sla"):
        if key in data and data.get(key) is not None:
            actions[key] = bool(data.get(key))
    return actions


def normalize_rule(raw: Any) -> dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    name = _clean(data.get("name"), 120)
    if not name:
        raise ValueError("Informe um nome para a regra.")
    conditions = normalize_conditions(data.get("conditions", data))
    actions = normalize_actions(data.get("actions", data))
    if not actions:
        raise ValueError("Escolha pelo menos uma ação (severidade, notificações, chamados, saúde ou SLA).")
    priority = _as_int(data.get("priority"))
    return {
        "name": name,
        "description": _clean(data.get("description"), 500),
        "priority": max(0, min(9999, priority if priority is not None else 100)),
        "mode": str(data.get("mode") or "first") if str(data.get("mode") or "first") in RULE_MODE_KEYS else "first",
        "enabled": bool(data.get("enabled", True)),
        "conditions": conditions,
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Classificação do item
# ---------------------------------------------------------------------------

_KIND_BY_PREFIX = (
    ("svc_", "service"), ("proc_", "process"), ("disk_", "disk"), ("cpu", "cpu"), ("ram", "ram"),
    ("swap", "swap"), ("tcp", "tcp"), ("net_", "network"), ("uptime", "uptime"), ("load", "load"),
    ("plugin_", "plugin"), ("sca_", "sca"), ("vuln", "cve"), ("smart", "smart"), ("snmp", "snmp"),
    ("backup", "backup"), ("cert", "certificate"), ("ping", "ping"), ("security", "security"),
)


def item_kind(code: Any = "", label: Any = "", target_kind: Any = "") -> str:
    """Tipo do item a partir do código do alerta, rótulo ou origem do alvo."""
    low_code = str(code or "").strip().casefold()
    if low_code.startswith("check_policy"):
        return "host"
    for prefix, kind in _KIND_BY_PREFIX:
        if low_code.startswith(prefix):
            return kind
    low_label = str(label or "").strip().casefold()
    for prefix, kind in (("sca", "sca"), ("vuln", "cve"), ("smart [", "smart"), ("api rest:", "plugin"),
                         ("synapse: backup", "backup"), ("synapse: certificado", "certificate"),
                         ("synapse: ping", "ping"), ("synapse: security", "security")):
        if low_label.startswith(prefix):
            return kind
    if str(target_kind or "").casefold() == "snmp" or low_label.startswith("snmp"):
        return "snmp"
    named = _kind_by_label(low_label)
    if named:
        return named
    return "host" if str(target_kind or "").casefold() in ("machine", "host") else "plugin"


# Nome exibido do item (sem o código do alerta) → tipo. Usado pelo SLA e pelo
# snapshot, onde só existe o nome do serviço (ex.: "Disco · /", "CPU").
_KIND_BY_NAME = (
    ("smart [", "smart"), ("sca", "sca"), ("vuln", "cve"), ("backup", "backup"),
    ("certificado", "certificate"), ("ping", "ping"), ("security", "security"),
    ("cpu", "cpu"), ("ram", "ram"), ("swap", "swap"), ("conexões tcp", "tcp"), ("tcp", "tcp"),
    ("disco", "disk"), ("rede", "network"), ("uptime", "uptime"), ("carga", "load"),
    ("serviço", "service"), ("servico", "service"), ("processo", "process"),
)


def _kind_by_label(low_label: str) -> str:
    name = str(low_label or "").strip().casefold()
    # Rótulo com prefixo do host ("Desk01 · CPU"): testa o nome e cada trecho da direita.
    candidates = [name] + [part.strip() for part in reversed(name.split(" · ")) if part.strip()]
    for candidate in candidates:
        for prefix, kind in _KIND_BY_NAME:
            if candidate.startswith(prefix):
                return kind
    return ""


# ---------------------------------------------------------------------------
# Avaliação
# ---------------------------------------------------------------------------

def _ctx_conditions(rule: dict[str, Any]) -> dict[str, Any]:
    cond = rule.get("conditions", rule.get("conditions_json"))
    if isinstance(cond, str):
        try:
            cond = json.loads(cond or "{}")
        except (TypeError, ValueError):
            cond = {}
    return cond if isinstance(cond, dict) else {}


def _ctx_actions(rule: dict[str, Any]) -> dict[str, Any]:
    actions = rule.get("actions", rule.get("actions_json"))
    if isinstance(actions, str):
        try:
            actions = json.loads(actions or "{}")
        except (TypeError, ValueError):
            actions = {}
    return actions if isinstance(actions, dict) else {}


def rule_matches(rule: dict[str, Any], ctx: dict[str, Any]) -> bool:
    """``True`` quando o contexto (host/item) satisfaz todas as condições preenchidas."""
    if not rule.get("enabled", True):
        return False
    cond = _ctx_conditions(rule)
    if cond.get("client_ids") and _as_int(ctx.get("client_id")) not in cond["client_ids"]:
        return False
    if cond.get("machine_ids") and _as_int(ctx.get("machine_id")) not in cond["machine_ids"]:
        return False
    if cond.get("snmp_targets") and str(ctx.get("snmp_target") or "") not in cond["snmp_targets"]:
        return False
    if cond.get("host_tags"):
        tags = {str(t).casefold() for t in (ctx.get("tags") or [])}
        if not tags & {t.casefold() for t in cond["host_tags"]}:
            return False
    if cond.get("categories"):
        category = str(ctx.get("category") or "").strip().casefold()
        if not category or category not in {c.casefold() for c in cond["categories"]}:
            return False
    for _field, pattern, value in (
        ("os_pattern", cond.get("os_pattern"), ctx.get("operating_system")),
        ("host_pattern", cond.get("host_pattern"), " ".join(str(ctx.get(k) or "") for k in ("host_name", "hostname"))),
        ("item_pattern", cond.get("item_pattern"), ctx.get("item_name")),
    ):
        if pattern:
            try:
                if not re.search(pattern, str(value or ""), re.IGNORECASE):
                    return False
            except re.error:
                return False
    if cond.get("item_kinds") and str(ctx.get("item_kind") or "host") not in cond["item_kinds"]:
        return False
    if cond.get("states") and str(ctx.get("state") or "").upper() not in cond["states"]:
        return False
    # Exceções: qualquer condição de exceção atendida desqualifica a regra.
    if cond.get("except_client_ids") and _as_int(ctx.get("client_id")) in cond["except_client_ids"]:
        return False
    if cond.get("except_machine_ids") and _as_int(ctx.get("machine_id")) in cond["except_machine_ids"]:
        return False
    if cond.get("except_snmp_targets") and str(ctx.get("snmp_target") or "") in cond["except_snmp_targets"]:
        return False
    if cond.get("except_host_tags"):
        tags = {str(t).casefold() for t in (ctx.get("tags") or [])}
        if tags & {t.casefold() for t in cond["except_host_tags"]}:
            return False
    for pattern, value in ((cond.get("except_host_pattern"), " ".join(str(ctx.get(k) or "") for k in ("host_name", "hostname"))),
                           (cond.get("except_item_pattern"), ctx.get("item_name"))):
        if pattern:
            try:
                if re.search(pattern, str(value or ""), re.IGNORECASE):
                    return False
            except re.error:
                return False
    return True


def _sorted_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((r for r in rules or [] if isinstance(r, dict)),
                  key=lambda r: (_as_int(r.get("priority")) if _as_int(r.get("priority")) is not None else 100,
                                 _as_int(r.get("id")) or 0))


def resolve_behavior(rules: list[dict[str, Any]], ctx: dict[str, Any]) -> dict[str, Any]:
    """Ações efetivas para um contexto.

    Modo ``first``: cada ação vem da primeira regra que a define (padrão).
    Modo ``last``: a última regra que define a ação sobrescreve as anteriores.
    Modo ``worst``: se qualquer regra que define severidade usa esse modo, vale a pior
    severidade entre todas as regras que casam."""
    matched: list[tuple[str, dict[str, Any], str]] = []
    for rule in _sorted_rules(rules):
        if not rule_matches(rule, ctx):
            continue
        matched.append((str(rule.get("name") or rule.get("id") or ""), _ctx_actions(rule),
                        str(rule.get("mode") or "first")))
    actions: dict[str, Any] = {}
    # Para cada ação, vale a regra de menor prioridade (primeira) que a define; se
    # alguma dessas regras usa o modo "última", vale a última que a define.
    keys = list(dict.fromkeys(key for _n, a, _m in matched for key in a))
    for key in keys:
        definers = [a for _n, a, _m in matched if key in a]
        modes = [m for _n, a, m in matched if key in a]
        actions[key] = definers[-1][key] if "last" in modes else definers[0][key]
    severities = [a["severity"] for _n, a, _m in matched if "severity" in a]
    if severities and any(m == "worst" for _n, _a, m in matched if "severity" in _a):
        rank = {"OK": 0, "WARN": 1, "CRIT": 2}
        actions["severity"] = max(severities, key=lambda lv: rank.get(str(lv).upper(), 0))
    actions["matched_rules"] = [m[0] for m in matched]
    return actions


def alert_context(alert: dict[str, Any], host: dict[str, Any]) -> dict[str, Any]:
    code = str(alert.get("code") or "")
    label = str(alert.get("item") or alert.get("label") or "")
    # Itens de alvos SNMP carregam o nome do alvo; a chave usa o host coletor.
    snmp_target = str(host.get("snmp_target") or "")
    if not snmp_target and str(alert.get("snmp_target_name") or "").strip():
        snmp_target = snmp_target_key(host.get("machine_id") or alert.get("machine_id"), alert.get("snmp_target_name"))
    return {
        **host,
        "snmp_target": snmp_target,
        "code": code, "item_name": label,
        "item_kind": item_kind(code, label, host.get("target_kind")),
        "state": str(alert.get("level") or alert.get("severity") or "").upper(),
    }


_HOST_STATUS_RANK = {"OK": 0, "INFO": 0, "UNKNOWN": 1, "WARN": 2, "CRIT": 3, "OFFLINE": 4}


def apply_to_alerts(
    alerts: list[dict[str, Any]], rules: list[dict[str, Any]], host: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Aplica severidade e exclusões da saúde do host aos alertas de uma coleta.

    Retorna ``(alertas, resumo)``. Alertas alterados ganham ``behavior_rule`` e os
    suprimidos da saúde do host ``behavior_exclude_host``. O resumo traz
    ``overall`` (pior nível que ainda conta na saúde) ou ``None`` sem nenhuma regra."""
    if not rules or not alerts:
        return alerts, {"applied": False}
    out: list[dict[str, Any]] = []
    applied: list[str] = []
    worst = "OK"
    for alert in alerts:
        ctx = alert_context(alert, host)
        result = resolve_behavior(rules, ctx)
        if not result["matched_rules"]:
            out.append(alert)
            if _HOST_STATUS_RANK.get(str(alert.get("level") or "OK").upper(), 0) > _HOST_STATUS_RANK[worst]:
                worst = str(alert.get("level") or "OK").upper()
            continue
        changed = dict(alert)
        rule_name = result["matched_rules"][0]
        if "severity" in result:
            changed["level"] = str(result["severity"]).upper()
            changed["behavior_rule"] = rule_name
        if result.get("count_in_host_status") is False:
            changed["behavior_exclude_host"] = True
            changed["behavior_rule"] = rule_name
        if "notify" in result:
            changed["behavior_notify"] = bool(result["notify"])
        if "open_tickets" in result:
            changed["behavior_ticket"] = bool(result["open_tickets"])
        if changed is not alert and changed.get("behavior_rule"):
            applied.append(rule_name)
        level = str(changed.get("level") or "OK").upper()
        if level in ("OK", "INFO") and alert.get("level") != changed.get("level"):
            # Rebaixado para OK: o alerta sai da lista (deixa de ser problema).
            continue
        out.append(changed)
        if not changed.get("behavior_exclude_host") and _HOST_STATUS_RANK.get(level, 0) > _HOST_STATUS_RANK[worst]:
            worst = level
    return out, {"applied": bool(applied), "overall": worst, "rules": list(dict.fromkeys(applied))}


def load_behavior_rules(tconn: Any | None) -> list[dict[str, Any]]:
    """Regras ativas, ordenadas; qualquer falha devolve lista vazia (nunca bloqueia a coleta)."""
    if tconn is None:
        return []
    key = _db_key(tconn)
    now = time.monotonic()
    cached = _CACHE.get(key) if key is not None else None
    if cached and now - cached[0] < RULES_CACHE_SECONDS:
        return cached[1]
    try:
        ensure_schema(tconn)
        rows = tconn.execute(
            "SELECT id,name,priority,enabled,mode,conditions_json,actions_json FROM monitoring_behavior_rules "
            "WHERE enabled=1 ORDER BY priority,id LIMIT %s", (MAX_RULES,),
        ).fetchall()
        rules = [dict(r) for r in rows]
        if key is not None:
            with _LOCK:
                _CACHE[key] = (now, rules)
        return rules
    except Exception:
        return []


def host_context(main_conn: Any, machine_id: int, client_id: int | None = None) -> dict[str, Any]:
    """Dados mínimos do host para avaliar condições (nunca lança exceção)."""
    ctx: dict[str, Any] = {"machine_id": int(machine_id), "client_id": int(client_id or 0),
                           "host_name": "", "hostname": "", "category": "", "operating_system": "", "tags": []}
    if main_conn is None:
        return ctx
    try:
        row = main_conn.execute(
            "SELECT id,client_id,name,hostname,category,operating_system FROM machines WHERE id=%s",
            (int(machine_id),),
        ).fetchone()
        if row:
            ctx.update({k: (str(row[k]) if row[k] is not None else "") for k in
                        ("name", "hostname", "category", "operating_system")})
            ctx["machine_id"] = int(row["id"])
            ctx["client_id"] = int(row["client_id"] or ctx["client_id"] or 0)
        tags = main_conn.execute("SELECT tag FROM monitoring_host_tags WHERE machine_id=%s", (int(machine_id),)).fetchall()
        ctx["tags"] = [str(t["tag"] if hasattr(t, "keys") else t[0]) for t in tags]
    except Exception:
        pass
    return ctx


_SCHEMA_READY: set[str] = set()
_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_LOCK = threading.Lock()
RULES_CACHE_SECONDS = 10.0


def _db_key(tconn: Any) -> str | None:
    """Chave do cache; ``None`` quando não dá para identificar o banco (sem cache)."""
    try:
        info = tconn.info
        return f"{info.host}:{info.port}/{info.dbname}"
    except Exception:
        return None


def invalidate_cache(tconn: Any | None = None) -> None:
    """Descarta as regras em memória (chamado após salvar/ativar/excluir)."""
    with _LOCK:
        key = None if tconn is None else _db_key(tconn)
        if key is None:
            _CACHE.clear()
        else:
            _CACHE.pop(key, None)


def ensure_schema(tconn: Any) -> None:
    """Cria a tabela uma vez por processo e banco (sem DDL a cada leitura)."""
    key = _db_key(tconn)
    if key is not None and key in _SCHEMA_READY:
        return
    with _LOCK:
        if key is not None and key in _SCHEMA_READY:
            return
        for statement in SCHEMA:
            tconn.execute(statement)
        if key is not None:
            _SCHEMA_READY.add(key)


# ---------------------------------------------------------------------------
# Persistência
# ---------------------------------------------------------------------------

def list_rules(tconn: Any, *, include_disabled: bool = True) -> list[dict[str, Any]]:
    ensure_schema(tconn)
    sql = "SELECT * FROM monitoring_behavior_rules"
    if not include_disabled:
        sql += " WHERE enabled=1"
    sql += " ORDER BY priority,id LIMIT %s"
    return [dict(r) for r in tconn.execute(sql, (MAX_RULES,)).fetchall()]


def save_rule(tconn: Any, raw: dict[str, Any], *, created_by: str, rule_id: int | None = None,
              now: str | None = None) -> int:
    from monitoring_operations import utc_stamp

    ensure_schema(tconn)
    item = normalize_rule(raw)
    stamp = now or utc_stamp()
    invalidate_cache(tconn)
    cond_json = json.dumps(item["conditions"], ensure_ascii=False, separators=(",", ":"))
    act_json = json.dumps(item["actions"], ensure_ascii=False, separators=(",", ":"))
    if rule_id:
        tconn.execute(
            "UPDATE monitoring_behavior_rules SET name=%s,description=%s,priority=%s,enabled=%s,mode=%s,"
            "conditions_json=%s,actions_json=%s,updated_at=%s WHERE id=%s",
            (item["name"], item["description"], item["priority"], int(item["enabled"]), item["mode"],
             cond_json, act_json, stamp, int(rule_id)),
        )
        tconn.commit()
        return int(rule_id)
    row = tconn.execute(
        "INSERT INTO monitoring_behavior_rules(name,description,priority,enabled,mode,conditions_json,actions_json,created_by,created_at,updated_at) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (item["name"], item["description"], item["priority"], int(item["enabled"]), item["mode"],
         cond_json, act_json, _clean(created_by, 120), stamp, stamp),
    ).fetchone()
    tconn.commit()
    return int(row["id"] if hasattr(row, "keys") else row[0])


def set_enabled(tconn: Any, rule_id: int, enabled: bool, now: str | None = None) -> None:
    from monitoring_operations import utc_stamp

    ensure_schema(tconn)
    invalidate_cache(tconn)
    tconn.execute("UPDATE monitoring_behavior_rules SET enabled=%s,updated_at=%s WHERE id=%s",
                  (int(bool(enabled)), now or utc_stamp(), int(rule_id)))
    tconn.commit()


def delete_rule(tconn: Any, rule_id: int) -> None:
    ensure_schema(tconn)
    invalidate_cache(tconn)
    tconn.execute("DELETE FROM monitoring_behavior_rules WHERE id=%s", (int(rule_id),))
    tconn.commit()


# ---------------------------------------------------------------------------
# Resumos para a interface
# ---------------------------------------------------------------------------

def summarize_conditions(cond: Any, labeler=None) -> str:
    cond = _ctx_conditions({"conditions": cond})
    parts: list[str] = []
    if cond.get("client_ids"):
        parts.append("Clientes: " + (labeler(cond["client_ids"]) if labeler else f"{len(cond['client_ids'])}"))
    if cond.get("machine_ids"):
        parts.append(f"{len(cond['machine_ids'])} host(s)")
    if cond.get("snmp_targets"):
        names = [key.partition("|")[2] for key in cond["snmp_targets"]]
        parts.append(f"{len(names)} alvo(s) SNMP: " + ", ".join(names[:3]) + ("…" if len(names) > 3 else ""))
    if cond.get("host_tags"):
        parts.append("Rótulos: " + ", ".join(cond["host_tags"][:4]))
    if cond.get("categories"):
        parts.append("Categoria: " + ", ".join(cond["categories"][:4]))
    if cond.get("os_pattern"):
        parts.append(f"SO ≈ {cond['os_pattern']}")
    if cond.get("host_pattern"):
        parts.append(f"Host ≈ {cond['host_pattern']}")
    if cond.get("item_pattern"):
        parts.append(f"Item ≈ {cond['item_pattern']}")
    if cond.get("item_kinds"):
        parts.append("Tipo: " + ", ".join(ITEM_KIND_LABELS.get(k, k) for k in cond["item_kinds"][:4]))
    if cond.get("states"):
        parts.append("Estado: " + "/".join(cond["states"]))
    excepts = []
    if cond.get("except_client_ids"):
        excepts.append(f"{len(cond['except_client_ids'])} cliente(s)")
    if cond.get("except_machine_ids"):
        excepts.append(f"{len(cond['except_machine_ids'])} host(s)")
    if cond.get("except_snmp_targets"):
        excepts.append(f"{len(cond['except_snmp_targets'])} alvo(s) SNMP")
    if cond.get("except_host_tags"):
        excepts.append("rótulos " + ", ".join(cond["except_host_tags"][:3]))
    if cond.get("except_host_pattern"):
        excepts.append(f"host ≈ {cond['except_host_pattern']}")
    if cond.get("except_item_pattern"):
        excepts.append(f"item ≈ {cond['except_item_pattern']}")
    if excepts:
        parts.append("Exceto: " + "; ".join(excepts))
    return " · ".join(parts) or "Todos os hosts e itens"


def summarize_actions(act: Any) -> str:
    act = _ctx_actions({"actions": act})
    parts: list[str] = []
    if act.get("severity"):
        parts.append("Tratar como " + str(act["severity"]))
    if act.get("notify") is False:
        parts.append("Não notificar")
    elif act.get("notify") is True:
        parts.append("Notificar")
    if act.get("open_tickets") is False:
        parts.append("Não abrir chamado")
    elif act.get("open_tickets") is True:
        parts.append("Permitir chamado")
    if act.get("count_in_host_status") is False:
        parts.append("Não contar na saúde do host")
    if act.get("include_in_sla") is False:
        parts.append("Fora do SLA")
    elif act.get("include_in_sla") is True:
        parts.append("No SLA")
    return " · ".join(parts) or "—"
