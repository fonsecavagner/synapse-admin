# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Avaliação de Segurança (SCA · CIS Benchmark Nível 1) — lado servidor.

Responsabilidades:
* configuração do administrador (cifrada em ``integration_settings.sca_settings``);
* política enviada ao agente (somente regras do catálogo, com ajustes por cliente/máquina);
* validação e ingestão do resultado enviado pelo agente no campo ``sca``;
* estados ``SCA: <título>`` no monitoramento (transições, notificações, chamados);
* pontuação por máquina/cliente, exceções manuais e aprendizado de comportamento
  (observações recorrentes viram exceções aprendidas para reduzir falsos positivos).
"""

from __future__ import annotations

from db_batch import executemany

import hashlib
import json
import logging
import re
from typing import Any

from sca_catalog import (
    CATEGORY_KEYS,
    all_profiles,
    category_key,
    load_sca_profile,
    profile_label,
    profile_for_os,
    profile_platform_scope,
    valid_rule_id,
    valid_profile_name,
)
import sca_catalog_store as catalog_store
from datetime import UTC

LOGGER = logging.getLogger("synapse_sca")

SCA_SETTING_KEY = "sca_settings"
STATUS_VALUES = ("OK", "WARN", "CRIT", "UNKNOWN")
SEVERITY_RANK = {"OK": 0, "UNKNOWN": 0, "WARN": 1, "CRIT": 2}
SEVERITY_ON_FAIL = {"high": "CRIT", "medium": "WARN", "low": "WARN"}
NAME_PREFIX = "SCA: "
_MAX_ITEMS = 600
_MAX_OBS = 100
_MAX_LABEL = 160
_MAX_DETAIL = 300
_KEEP_RUNS = 30
_MAX_FEED_URLS = 5
_MAX_POLICY_RULES = 600
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(value: Any, limit: int = _MAX_DETAIL) -> str:
    text = _CTRL_RE.sub(" ", str(value if value is not None else ""))
    return " ".join(text.split())[:limit]


def worst_status(*statuses: str) -> str:
    best = "OK"
    for status in statuses:
        value = str(status or "OK").upper()
        if SEVERITY_RANK.get(value, 0) > SEVERITY_RANK.get(best, 0):
            best = value
    return best


# --------------------------------------------------------------------------- settings

SCA_SETTINGS_DEFAULTS: dict[str, Any] = {
    "enabled": False,              # ativado pelo administrador
    "runs_per_day": 1,             # uma vez, padrão; opções 1/2/3/4/6
    "learning_enabled": True,      # aprendizado de comportamento
    "learning_min_runs": 3,        # execuções consecutivas para virar exceção aprendida
    "learning_max_days": 14,       # idade máxima da observação para ainda ser aprendida
    "stale_hours": 36,             # resultado mais antigo que isso aparece como desatualizado
    "elevate_overall": True,       # falhas SCA elevam o estado geral da máquina
    "os_enabled": {"linux": True, "windows": True},
    "notify": True,                # gera transições/notificações/chamados por item
    # Vazio = comportamento legado (perfil CIS Nível 1 do SO). Preenchido = seleção por perfil/categoria.
    "profiles": {},                # {perfil: {"enabled": bool, "categories": [...]}}
    "auto_approve_builtin": False, # novas versões de perfis embutidos (novo pacote) ativam sem aprovação
    "auto_update_upstream": True, # CIS suportado: atualizar do upstream allowlist e aplicar automaticamente
    "auto_approve_feed": False,    # bundles de feed assinados com a chave da instalação ativam direto
    "feed_urls": [],               # URLs HTTPS de bundles assinados
    "feed_check_hours": 720,       # intervalo de verificação do feed e das fontes upstream (24..2160 h; padrão mensal)
    "last_feed_check": "",         # carimbo da última verificação do feed
    "last_upstream_check": "",     # carimbo da última consulta às fontes oficiais (GitHub)
    "vuln_enabled": False,         # inventário de pacotes + CVEs conhecidas (OSV)
    "vuln_runs_per_day": 1,        # 1/2/3/4/6
    "vuln_max_items": 40,          # CVEs exibidos/monitorados por máquina
    # Janela horária local preferida para a primeira coleta SCA/CVE; recorrências mantêm o intervalo.
    "window_enabled": False,
    "window_start": 1,             # hora de início (0..23)
    "window_end": 5,               # hora de fim, exclusiva (0..23); fim < início = atravessa a meia-noite
}


def _bounded_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        if isinstance(value, bool):
            return default
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _runs_per_day(value: Any, default: int = 1) -> int:
    allowed = (1, 2, 3, 4, 6)
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if number in allowed:
        return number
    return 6 if number > 6 else default


def _normalize_profiles(raw: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not isinstance(raw, dict):
        return result
    for key, value in list(raw.items())[:60]:
        name = valid_profile_name(key)
        if not name:
            continue
        entry = value if isinstance(value, dict) else {}
        categories = [c for c in (entry.get("categories") or []) if c in CATEGORY_KEYS][:8]
        result[name] = {"enabled": bool(entry.get("enabled", True)), "categories": sorted(set(categories))}
    return result


def _normalize_feed_urls(raw: Any) -> list[str]:
    if isinstance(raw, str):
        raw = raw.splitlines()
    urls: list[str] = []
    for item in raw or []:
        text = str(item or "").strip()
        if text and text not in urls:
            urls.append(text[:300])
    return urls[:_MAX_FEED_URLS]


def normalize_sca_settings(raw: Any) -> dict[str, Any]:
    source = raw if isinstance(raw, dict) else {}
    os_raw = source.get("os_enabled") if isinstance(source.get("os_enabled"), dict) else {}
    defaults = SCA_SETTINGS_DEFAULTS
    return {
        "enabled": bool(source.get("enabled", defaults["enabled"])),
        "runs_per_day": _runs_per_day(source.get("runs_per_day"), defaults["runs_per_day"]),
        "learning_enabled": bool(source.get("learning_enabled", defaults["learning_enabled"])),
        "learning_min_runs": _bounded_int(source.get("learning_min_runs"), 2, 10, defaults["learning_min_runs"]),
        "learning_max_days": _bounded_int(source.get("learning_max_days"), 1, 60, defaults["learning_max_days"]),
        "stale_hours": _bounded_int(source.get("stale_hours"), 6, 168, defaults["stale_hours"]),
        "elevate_overall": bool(source.get("elevate_overall", defaults["elevate_overall"])),
        "os_enabled": {
            "linux": bool(os_raw.get("linux", True)),
            "windows": bool(os_raw.get("windows", True)),
        },
        "notify": bool(source.get("notify", defaults["notify"])),
        "profiles": _normalize_profiles(source.get("profiles")),
        "auto_approve_builtin": bool(source.get("auto_approve_builtin", False)),
        "auto_update_upstream": bool(source.get("auto_update_upstream", defaults["auto_update_upstream"])),
        "auto_approve_feed": bool(source.get("auto_approve_feed", False)),
        "feed_urls": _normalize_feed_urls(source.get("feed_urls")),
        "feed_check_hours": _bounded_int(source.get("feed_check_hours"), 24, 2160, defaults["feed_check_hours"]),
        "last_feed_check": str(source.get("last_feed_check") or "")[:40],
        "last_upstream_check": str(source.get("last_upstream_check") or "")[:40],
        "vuln_enabled": bool(source.get("vuln_enabled", False)),
        "vuln_runs_per_day": _runs_per_day(source.get("vuln_runs_per_day"), 1),
        "vuln_max_items": _bounded_int(source.get("vuln_max_items"), 5, 200, defaults["vuln_max_items"]),
        "window_enabled": bool(source.get("window_enabled", defaults["window_enabled"])),
        "window_start": _bounded_int(source.get("window_start"), 0, 23, defaults["window_start"]),
        "window_end": _bounded_int(source.get("window_end"), 0, 23, defaults["window_end"]),
    }


def sca_window(cfg: dict[str, Any]) -> tuple[int, int] | None:
    """Janela horária ativa (início, fim) ou None. Início == fim significa desligada."""
    if not cfg.get("window_enabled"):
        return None
    start = _bounded_int(cfg.get("window_start"), 0, 23, 1)
    end = _bounded_int(cfg.get("window_end"), 0, 23, 5)
    return None if start == end else (start, end)


def window_label(cfg: dict[str, Any]) -> str:
    window = sca_window(cfg)
    if not window:
        return "qualquer horário"
    start, end = window
    return f"{start:02d}:00 às {end:02d}:00" + (" (atravessa a meia-noite)" if end < start else "")


def sca_interval_seconds(runs_per_day: int) -> int:
    runs = _runs_per_day(runs_per_day, 1)
    return int(86400 // runs)


def load_sca_settings(conn: Any, fernet: Any) -> dict[str, Any]:
    """Lê as configurações cifradas; ausência ou erro devolve os padrões (fail-safe: desligado)."""
    try:
        row = conn.execute(
            "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
            (SCA_SETTING_KEY,),
        ).fetchone()
        if not row:
            return normalize_sca_settings({})
        raw = json.loads(fernet.decrypt(bytes(row["value_encrypted"])).decode("utf-8"))
        return normalize_sca_settings(raw)
    except Exception:
        LOGGER.warning("sca_settings_invalid")
        return normalize_sca_settings({})


def store_sca_settings(conn: Any, fernet: Any, settings: dict[str, Any], *, actor: str = "", now: str = "") -> dict[str, Any]:
    """Grava as configurações (cifradas). Devolve a forma normalizada."""
    from datetime import datetime

    normalized = normalize_sca_settings(settings)
    stamp = now or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    encrypted = fernet.encrypt(json.dumps(normalized, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    conn.execute(
        "INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s) "
        "ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,"
        "updated_at=excluded.updated_at,updated_by=excluded.updated_by",
        (SCA_SETTING_KEY, encrypted, stamp, str(actor or "")[:100]),
    )
    return normalized


# --------------------------------------------------------------------------- schema

def _ensure_unique_sca_runs(tconn: Any) -> None:
    """Uma linha por avaliação (máquina + evaluated_at). Reenvios do mesmo resultado não duplicam.

    Instalações antigas podem ter duplicatas gravadas; elas são removidas uma única vez
    (mantendo a linha mais recente) antes de criar o índice único.
    """
    exists = tconn.execute(
        "SELECT 1 FROM pg_class WHERE relname='sca_runs_machine_eval_uq' AND relkind IN ('i','u')"
    ).fetchone()
    if exists:
        return
    try:
        # Savepoint: uma corrida concorrente no primeiro uso não deve abortar a telemetria.
        with tconn.transaction():
            tconn.execute(
                "DELETE FROM sca_runs a USING sca_runs b WHERE a.machine_id=b.machine_id "
                "AND a.evaluated_at=b.evaluated_at AND a.id<b.id"
            )
            tconn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS sca_runs_machine_eval_uq ON sca_runs(machine_id, evaluated_at)"
            )
    except Exception:
        LOGGER.warning("sca_unique_index_failed", exc_info=True)


def ensure_sca_schema(tconn: Any) -> None:
    """Tabelas do SCA (telemetria + configuração no schema app). Idempotente."""
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS sca_runs (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            profile TEXT NOT NULL DEFAULT '',
            policy_hash TEXT NOT NULL DEFAULT '',
            evaluated_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            duration_ms BIGINT NOT NULL DEFAULT 0,
            pass_count INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            unknown_count INTEGER NOT NULL DEFAULT 0,
            score INTEGER NOT NULL DEFAULT 0,
            overall TEXT NOT NULL DEFAULT 'UNKNOWN',
            error TEXT NOT NULL DEFAULT ''
        )
        """
    )
    tconn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sca_runs_machine_time ON sca_runs(machine_id, evaluated_at DESC)"
    )
    tconn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sca_runs_client_time ON sca_runs(client_id, evaluated_at DESC)"
    )
    _ensure_unique_sca_runs(tconn)
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS sca_rule_results (
            machine_id INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            item_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'UNKNOWN',
            raw_status TEXT NOT NULL DEFAULT 'UNKNOWN',
            severity TEXT NOT NULL DEFAULT 'medium',
            summary TEXT NOT NULL DEFAULT '',
            observed_json TEXT NOT NULL DEFAULT '[]',
            acknowledged_by TEXT NOT NULL DEFAULT '',
            acknowledged_at TEXT NOT NULL DEFAULT '',
            ack_summary TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY(machine_id, rule_id)
        )
        """
    )
    tconn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sca_rule_results_status ON sca_rule_results(status, machine_id)"
    )
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS sca_observations (
            machine_id INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            label_key TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            seen_runs INTEGER NOT NULL DEFAULT 0,
            consecutive_runs INTEGER NOT NULL DEFAULT 0,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            PRIMARY KEY(machine_id, rule_id, label_key)
        )
        """
    )
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.sca_overrides (
            scope_type TEXT NOT NULL CHECK(scope_type IN ('client','machine')),
            scope_id INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
            on_fail TEXT NOT NULL DEFAULT '' CHECK(on_fail IN ('','CRIT','WARN')),
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY(scope_type, scope_id, rule_id)
        )
        """
    )
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.sca_exceptions (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            value_key TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual','learned')),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','obsolete')),
            reason TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL DEFAULT '',
            obsolete_at TEXT NOT NULL DEFAULT '',
            UNIQUE(machine_id, rule_id, value_key, source),
            FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
        )
        """
    )
    tconn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sca_exceptions_machine ON app.sca_exceptions(machine_id, status)"
    )
    ensure_sca_host_settings(tconn)


_HOST_SETTINGS_READY: set[tuple[str, str, str]] = set()


def _conn_key(conn: Any) -> tuple[str, str, str]:
    info = getattr(conn, "info", None)
    return (str(getattr(info, "dbname", "") or ""), str(getattr(info, "host", "") or ""), str(getattr(info, "port", "") or ""))


def ensure_sca_host_settings(conn: Any) -> None:
    """Tabela app.sca_host_settings (flag por host). Idempotente e com cache por conexão."""
    key = _conn_key(conn)
    if key != ("", "", "") and key in _HOST_SETTINGS_READY:
        return
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.sca_host_settings (
            machine_id INTEGER PRIMARY KEY,
            exclude_overall INTEGER NOT NULL DEFAULT 0 CHECK(exclude_overall IN (0,1)),
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT ''
        )
        """
    )
    if key != ("", "", ""):
        _HOST_SETTINGS_READY.add(key)


def _optional_fetch(conn: Any, sql: str, params: Any, *, one: bool = False) -> list[Any]:
    """Leitura opcional que nunca deixa a transação do chamador abortada.

    No PostgreSQL um comando com erro interrompe a transação inteira; por isso a consulta
    roda dentro de um savepoint (``conn.transaction()``) que é desfeito se falhar.
    ``one=True`` lê só a primeira linha (sempre devolve lista).
    """
    def _read(cur: Any) -> list[Any]:
        if one:
            row = cur.fetchone()
            return [row] if row else []
        return list(cur.fetchall() or [])

    transaction = getattr(conn, "transaction", None)
    if callable(transaction):
        try:
            with transaction():
                return _read(conn.execute(sql, params))
        except Exception:
            return []
    try:
        conn.execute("SAVEPOINT synapse_optional_read")
        rows = _read(conn.execute(sql, params))
        conn.execute("RELEASE SAVEPOINT synapse_optional_read")
        return rows
    except Exception:
        try:
            conn.execute("ROLLBACK TO SAVEPOINT synapse_optional_read")
        except Exception:
            pass
        return []


def host_excludes_sca_overall(conn: Any, machine_id: Any) -> bool:
    """True quando o administrador marcou 'Não considerar resultados SCA na saúde do host'.

    Nunca levanta e nunca deixa a transação abortada: qualquer erro (tabela ausente,
    sem acesso) conta como desligado.
    """
    try:
        mid = int(machine_id)
    except (TypeError, ValueError):
        return False
    rows = _optional_fetch(
        conn, "SELECT exclude_overall FROM app.sca_host_settings WHERE machine_id=%s", (mid,), one=True
    )
    row = rows[0] if rows else None
    if not row:
        return False
    return bool(row["exclude_overall"] if hasattr(row, "keys") else row[0])


def host_exclude_sca_overall_map(conn: Any, machine_ids: list[int]) -> dict[int, bool]:
    """Flag por máquina (uma consulta). Vazio quando a tabela não existe."""
    ids = [int(mid) for mid in machine_ids if mid is not None][:5000]
    if not ids:
        return {}
    rows = _optional_fetch(
        conn,
        "SELECT machine_id, exclude_overall FROM app.sca_host_settings WHERE machine_id IN ("
        + ",".join("%s" for _ in ids) + ") AND exclude_overall=1",
        ids,
    )
    return {int(r["machine_id"]): True for r in rows}


def set_host_exclude_sca_overall(conn: Any, machine_id: Any, exclude: bool, *, actor: str = "", now: str = "") -> None:
    """Grava (upsert) a flag do host. Não apaga a linha ao desmarcar (mantém o histórico de quem alterou)."""
    mid = int(machine_id)
    ensure_sca_host_settings(conn)
    conn.execute(
        """INSERT INTO app.sca_host_settings(machine_id, exclude_overall, updated_by, updated_at)
           VALUES(%s,%s,%s,%s) ON CONFLICT(machine_id) DO UPDATE SET
           exclude_overall=excluded.exclude_overall, updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
        (mid, 1 if exclude else 0, _clean(actor, 120), str(now or "")),
    )


# --------------------------------------------------------------------------- política

def _load_overrides(conn: Any, client_id: int, machine_id: int) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        "SELECT scope_type, scope_id, rule_id, disabled, on_fail FROM app.sca_overrides "
        "WHERE (scope_type='machine' AND scope_id=%s) OR (scope_type='client' AND scope_id=%s)",
        (int(machine_id), int(client_id)),
    ).fetchall()
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        rule_id = valid_rule_id(row["rule_id"])
        if not rule_id:
            continue
        entry = dict(row)
        if entry["scope_type"] == "machine" or rule_id not in result:
            result[rule_id] = entry
    return result


def _machine_category(conn: Any, machine_id: Any) -> str:
    try:
        row = conn.execute("SELECT category FROM machines WHERE id=%s", (int(machine_id),)).fetchone()
        if row is None:
            return "other"
        return category_key(row["category"] if not isinstance(row, (list, tuple)) else row[0])
    except Exception:
        return "other"


def _profile_applies(profile: dict[str, Any], category: str, selection: dict[str, Any] | None) -> bool:
    categories = list(profile.get("categories") or [])
    if selection and selection.get("categories"):
        return category in selection["categories"]
    if not categories or "other" in categories or len(categories) >= len(CATEGORY_KEYS) - 1:
        return True
    return category in categories


def effective_profiles(conn: Any, cfg: dict[str, Any], os_key: str, category: str) -> list[dict[str, Any]]:
    """Perfis ativos aplicáveis à máquina (SO + categoria).

    Sem seleção explícita (``profiles`` vazio) usa o comportamento legado:
    o perfil CIS Nível 1 do sistema operacional.
    """
    selection = cfg.get("profiles") or {}
    if not selection:
        name = profile_for_os(os_key)
        if not name:
            return []
        profile = catalog_store.resolve_profile(conn, name)
        return [profile] if profile else []
    chosen: list[dict[str, Any]] = []
    for name, entry in sorted(selection.items()):
        if not entry.get("enabled", True):
            continue
        profile = catalog_store.resolve_profile(conn, name)
        if not profile or profile["os"] != os_key:
            continue
        if not _profile_applies(profile, category, entry):
            continue
        chosen.append(profile)
    return chosen


def _rule_item_name(rule: dict[str, Any], label: str, legacy: bool) -> str:
    if legacy:
        return (NAME_PREFIX + rule["title"])[:200]
    return (f"SCA [{label}]: {rule['title']}")[:200]


def _policy_rules(conn: Any, profiles: list[dict[str, Any]], os_key: str) -> list[dict[str, Any]]:
    legacy_name = profile_for_os(os_key)
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for profile in profiles:
        legacy = profile["profile"] == legacy_name
        label = profile_label(profile)
        for rule in profile["rules"]:
            if rule["id"] in seen or len(rules) >= _MAX_POLICY_RULES:
                continue
            seen.add(rule["id"])
            rules.append({
                "id": rule["id"],
                "cis": rule["cis"],
                "title": rule["title"],
                "kind": rule["kind"],
                "severity": rule["severity"],
                "on_fail": rule["on_fail"],
                "learnable": rule["learnable"],
                "remediation": rule["remediation"],
                "args": rule["args"],
                "controls": rule.get("controls") or [],
                "item_name": _rule_item_name(rule, label, legacy),
                "profile": profile["profile"],
                "platforms": [profile_platform_scope(profile)] if profile_platform_scope(profile) else [],
            })
    return rules


def build_sca_policy(
    conn: Any, reg: Any, settings: dict[str, Any] | None, *, agent_policy_hash: str = "",
    agent_supports_delta: bool = False, agent_supports_platform_scope: bool = False,
) -> dict[str, Any] | None:
    """Política SCA para o agente (ou None quando desligado / SO ou categoria sem perfil).

    ``agent_policy_hash``/``agent_supports_delta`` permitem enviar só o hash quando
    o agente já executa exatamente esta política (economia de banda na telemetria).
    """
    cfg = normalize_sca_settings(settings)
    if not cfg["enabled"]:
        return None
    os_key = str(reg["agent_os"] or "").strip().lower()
    if not cfg["os_enabled"].get(os_key, False):
        return None
    machine_id = reg["machine_id"] if "machine_id" in reg.keys() else None
    category = _machine_category(conn, machine_id) if machine_id else "other"
    profiles = effective_profiles(conn, cfg, os_key, category)
    if not agent_supports_platform_scope:
        # Binaries antigos ignoram metadados de plataforma. Não lhes envie SSG/STIG
        # versionados até anunciarem o filtro local; melhor sem coleta que incorreta.
        profiles = [p for p in profiles if not profile_platform_scope(p)]
    if not profiles:
        return None
    rules = _policy_rules(conn, profiles, os_key)
    if not rules:
        return None
    overrides = _load_overrides(conn, int(reg["client_id"]), int(machine_id or 0))
    selected: list[dict[str, Any]] = []
    for rule in rules:
        override = overrides.get(rule["id"]) or {}
        if int(override.get("disabled") or 0):
            continue
        on_fail = str(override.get("on_fail") or rule["on_fail"]).upper()
        item = dict(rule)
        item["on_fail"] = on_fail if on_fail in ("CRIT", "WARN") else rule["on_fail"]
        selected.append(item)
    if not selected:
        return None
    canonical = json.dumps(selected, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    rules_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    names = [profile["profile"] for profile in profiles]
    benchmark = "; ".join(dict.fromkeys(profile["benchmark"] for profile in profiles))[:300]
    vuln = None
    if cfg["vuln_enabled"] and os_key == "linux":
        vuln = {
            "enabled": True,
            "interval_seconds": sca_interval_seconds(cfg["vuln_runs_per_day"]),
        }
    policy: dict[str, Any] = {
        "os": os_key,
        "profile": "+".join(names)[:160],
        "profiles": names[:10],
        "benchmark": benchmark,
        "category": category,
        "rules_hash": rules_hash,
        "interval_seconds": sca_interval_seconds(cfg["runs_per_day"]),
        "learning": bool(cfg["learning_enabled"]),
        "rules": selected,
        "vuln": vuln,
    }
    window = sca_window(cfg)
    if window:
        policy["window_start"], policy["window_end"] = window
    if agent_supports_delta and agent_policy_hash == rules_hash:
        policy["rules"] = []
        policy["unchanged"] = True
    return policy


# --------------------------------------------------------------------------- ingestão

def _sanitize_run(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    profile = _clean(raw.get("profile"), 160)
    profiles: list[str] = []
    raw_profiles = raw.get("profiles")
    if isinstance(raw_profiles, list):
        for item in raw_profiles[:10]:
            name = valid_profile_name(item)
            if name and name not in profiles:
                profiles.append(name)
    if not profiles and valid_profile_name(profile):
        profiles = [valid_profile_name(profile)]
    if not profiles:
        return None
    results = []
    seen: set[str] = set()
    for item in raw.get("results") or []:
        if not isinstance(item, dict) or len(results) >= _MAX_ITEMS:
            continue
        rid = valid_rule_id(item.get("id"))
        if not rid or rid in seen:
            continue
        seen.add(rid)
        status = str(item.get("status") or "UNKNOWN").upper()
        if status not in STATUS_VALUES:
            status = "UNKNOWN"
        observations = []
        for obs in item.get("observations") or []:
            if len(observations) >= _MAX_OBS:
                break
            label = _clean(obs, _MAX_LABEL)
            if label:
                observations.append(label)
        results.append({
            "id": rid,
            "status": status,
            "summary": _clean(item.get("summary"), _MAX_DETAIL),
            "observations": observations,
        })
    return {
        "profile": profile or "+".join(profiles),
        "profiles": profiles,
        "platform": _clean(raw.get("platform"), 100),
        "not_applicable": bool(raw.get("not_applicable", False)),
        "not_applicable_profiles": [
            name for item in (raw.get("not_applicable_profiles") or [])[:10]
            if (name := valid_profile_name(item))
        ] if isinstance(raw.get("not_applicable_profiles"), list) else [],
        "policy_hash": _clean(raw.get("policy_hash"), 64),
        "evaluated_at": _clean(raw.get("evaluated_at"), 40),
        "duration_ms": _bounded_int(raw.get("duration_ms"), 0, 600_000, 0),
        "overall": str(raw.get("overall") or "UNKNOWN").upper(),
        "error": _clean(raw.get("error"), _MAX_DETAIL),
        "results": results,
    }


def _label_key(label: str) -> str:
    return hashlib.sha256(label.casefold().encode("utf-8")).hexdigest()[:32]


def _active_exceptions(tconn: Any, machine_id: int, received_at: str) -> dict[str, dict[str, set[str]]]:
    rows = tconn.execute(
        "SELECT rule_id, value_key FROM app.sca_exceptions WHERE machine_id=%s AND status='active' "
        "AND (expires_at='' OR expires_at>%s)",
        (int(machine_id), received_at),
    ).fetchall()
    result: dict[str, dict[str, set[str]]] = {}
    for row in rows:
        entry = result.setdefault(str(row["rule_id"]), {"all": set(), "values": set()})
        if not str(row["value_key"] or ""):
            entry["all"].add("")
        else:
            entry["values"].add(str(row["value_key"]))
    return result


_LEARNING_UPSERT_SQL = """INSERT INTO sca_observations(machine_id,rule_id,label_key,label,seen_runs,consecutive_runs,first_seen_at,last_seen_at)
           VALUES(%s,%s,%s,%s,1,1,%s,%s)
           ON CONFLICT(machine_id,rule_id,label_key) DO UPDATE SET
             seen_runs=sca_observations.seen_runs+1,
             consecutive_runs=sca_observations.consecutive_runs+1,
             label=excluded.label, last_seen_at=excluded.last_seen_at"""


def _update_learning(
    tconn: Any, machine_id: int, rule_id: str, label: str, received_at: str, settings: dict[str, Any]
) -> None:
    tconn.execute(_LEARNING_UPSERT_SQL, _learning_params(machine_id, rule_id, label, received_at))


def _learning_params(machine_id: int, rule_id: str, label: str, received_at: str) -> tuple[Any, ...]:
    return (int(machine_id), rule_id, _label_key(label), label, received_at, received_at)


def _learn_candidates(
    tconn: Any, machine_id: int, rule_id: str, observed_keys: list[str], received_at: str, settings: dict[str, Any]
) -> None:
    min_runs = int(settings["learning_min_runs"])
    rows = tconn.execute(
        "SELECT label_key, label, consecutive_runs, first_seen_at FROM sca_observations WHERE machine_id=%s AND rule_id=%s",
        (int(machine_id), rule_id),
    ).fetchall()
    observed = set(observed_keys)
    obs_reset: list[tuple[Any, ...]] = []
    obsolesce: list[tuple[Any, ...]] = []
    learned: list[tuple[Any, ...]] = []
    for row in rows:
        key = str(row["label_key"])
        consecutive = int(row["consecutive_runs"] or 0)
        if key not in observed:
            if consecutive:
                obs_reset.append((int(machine_id), rule_id, key))
            # Exceção aprendida que deixou de ser observada vira "obsoleta".
            obsolesce.append((received_at, int(machine_id), rule_id, key))
            continue
        if consecutive < min_runs:
            continue
        learned.append((
            int(machine_id), rule_id, key, _clean(row["label"], _MAX_LABEL),
            f"Observado em {consecutive} execuções consecutivas desde {row['first_seen_at']}",
            received_at, received_at,
        ))
    if obs_reset:
        executemany(tconn, 
            "UPDATE sca_observations SET consecutive_runs=0 WHERE machine_id=%s AND rule_id=%s AND label_key=%s",
            obs_reset,
        )
    if obsolesce:
        executemany(tconn, 
            "UPDATE app.sca_exceptions SET status='obsolete', obsolete_at=%s "
            "WHERE machine_id=%s AND rule_id=%s AND value_key=%s AND source='learned' AND status='active'",
            obsolesce,
        )
    if learned:
        executemany(tconn, 
            """INSERT INTO app.sca_exceptions(machine_id,rule_id,value_key,label,source,status,reason,created_by,created_at,last_seen_at)
               VALUES(%s,%s,%s,%s,'learned','active',%s,'synapse-learning',%s,%s)
               ON CONFLICT(machine_id,rule_id,value_key,source) DO UPDATE SET
                 status='active', obsolete_at='', last_seen_at=excluded.last_seen_at,
                 reason=excluded.reason, label=excluded.label""",
            learned,
        )


def _prune_sca_states(tconn: Any, machine_id: int, keep: list[str]) -> None:
    if keep:
        placeholders = ",".join("%s" for _ in keep)
        tconn.execute(
            f"DELETE FROM monitoring_service_latest WHERE machine_id=%s AND service_name LIKE %s "
            f"AND service_name NOT IN ({placeholders})",
            [int(machine_id), "SCA%", *keep],
        )
    else:
        tconn.execute(
            "DELETE FROM monitoring_service_latest WHERE machine_id=%s AND service_name LIKE %s",
            (int(machine_id), "SCA%"),
        )


def _run_rules(tconn: Any, profiles: list[str]) -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    legacy = {profile_for_os(os_key) for os_key in ("linux", "windows")}
    for name in profiles:
        profile = catalog_store.known_profile(tconn, name)
        if not profile:
            continue
        label = profile_label(profile)
        is_legacy = profile["profile"] in legacy
        for rule in profile["rules"]:
            if rule["id"] in merged:
                continue
            merged[rule["id"]] = {**rule, "item_name": _rule_item_name(rule, label, is_legacy),
                                  "profile": profile["profile"]}
    return merged


def _run_item_name(rule: dict[str, Any]) -> str:
    name = rule.get("item_name")
    return name if isinstance(name, str) and name else (NAME_PREFIX + str(rule.get("title") or rule["id"]))[:200]


def process_sca_run(
    tconn: Any,
    machine_id: int,
    client_id: int,
    raw: Any,
    received_at: str,
    *,
    settings: dict[str, Any] | None,
    current_is_newer: bool = True,
) -> dict[str, Any]:
    """Valida o resultado do agente e devolve estados ``SCA: ...``, alertas e eventos."""
    result: dict[str, Any] = {
        "states": {}, "alerts": [], "overall": "OK", "security_events": [], "messages": {},
        "score": None, "pass": 0, "fail": 0, "unknown": 0, "error": "", "enabled": False,
        "not_applicable": False, "platform": "", "not_applicable_profiles": [],
    }
    cfg = normalize_sca_settings(settings)
    ensure_sca_schema(tconn)
    run = _sanitize_run(raw) if cfg["enabled"] else None
    if run is None:
        if cfg["enabled"] and current_is_newer:
            # Política desligada ou perfil desconhecido: remove itens SCA desta máquina.
            _prune_sca_states(tconn, machine_id, [])
            tconn.execute("DELETE FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),))
        return result
    result["enabled"] = True
    result["error"] = run["error"]
    result["platform"] = run["platform"]
    result["not_applicable"] = run["not_applicable"]
    result["not_applicable_profiles"] = run["not_applicable_profiles"]
    if run["not_applicable_profiles"] and not run["error"]:
        names = ", ".join(run["not_applicable_profiles"])
        result["error"] = (
            f"NÃO APLICÁVEL: perfil(is) {names} não executado(s) na plataforma detectada "
            f"{run['platform'] or 'desconhecida'}. Nenhuma regra incompatível foi aplicada; "
            "se for necessário usar outra versão, confirme isso explicitamente antes de alterar o escopo."
        )[:_MAX_DETAIL]
        run["error"] = result["error"]
    if not run["results"]:
        if run["not_applicable"] and current_is_newer:
            evaluated_at = run["evaluated_at"] or received_at
            already_processed = tconn.execute(
                "SELECT 1 FROM sca_runs WHERE machine_id=%s AND evaluated_at=%s LIMIT 1",
                (int(machine_id), evaluated_at),
            ).fetchone()
            if already_processed:
                return result
            # Baseline versionada incompatível: remove achados antigos em vez de
            # mantê-los como se ainda tivessem sido avaliados nesta máquina.
            _prune_sca_states(tconn, machine_id, [])
            tconn.execute("DELETE FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),))
            tconn.execute(
                "INSERT INTO sca_runs(machine_id,client_id,profile,policy_hash,evaluated_at,received_at,duration_ms,"
                "pass_count,fail_count,unknown_count,score,overall,error) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,0,0,0,0,'UNKNOWN',%s) ON CONFLICT DO NOTHING",
                (int(machine_id), int(client_id), run["profile"], run["policy_hash"],
                 evaluated_at, received_at, run["duration_ms"], result["error"]),
            )
            tconn.execute(
                "DELETE FROM sca_runs WHERE machine_id=%s AND id NOT IN "
                "(SELECT id FROM sca_runs WHERE machine_id=%s ORDER BY evaluated_at DESC, id DESC LIMIT %s)",
                (int(machine_id), int(machine_id), _KEEP_RUNS),
            )
        return result
    evaluated_at = run["evaluated_at"] or received_at
    already_processed = tconn.execute(
        "SELECT 1 FROM sca_runs WHERE machine_id=%s AND evaluated_at=%s LIMIT 1",
        (int(machine_id), evaluated_at),
    ).fetchone() if run["evaluated_at"] else None
    if already_processed:
        # O agente reenvia o último resultado em toda telemetria. Repetir a avaliação
        # geraria eventos/transições falsas a cada ciclo; apenas devolve os itens atuais.
        rows = tconn.execute(
            "SELECT item_name, status FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),)
        ).fetchall()
        states = {str(row["item_name"]): str(row["status"]) for row in rows}
        result["states"] = states
        result["overall"] = worst_status(*states.values()) if states else "OK"
        return result
    result["overall"] = "OK"
    rules = _run_rules(tconn, run["profiles"])
    if current_is_newer and run["not_applicable_profiles"]:
        # Quando a política mistura perfil genérico e baseline versionada, limpa
        # apenas os estados/resultados do perfil que o agente não executou.
        skipped_rules = _run_rules(tconn, run["not_applicable_profiles"])
        for rule_id in skipped_rules:
            tconn.execute(
                "DELETE FROM sca_rule_results WHERE machine_id=%s AND rule_id=%s",
                (int(machine_id), rule_id),
            )
    overrides = _load_overrides(tconn, client_id, machine_id)
    exceptions = _active_exceptions(tconn, machine_id, received_at)
    previous_rows = {
        str(row["rule_id"]): row
        for row in tconn.execute("SELECT * FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),)).fetchall()
    }
    pass_n = fail_n = unknown_n = 0
    states: dict[str, str] = {}
    alerts: list[dict[str, str]] = []
    events: list[dict[str, Any]] = []
    learning_rows: list[tuple[Any, ...]] = []
    rule_rows: list[tuple[Any, ...]] = []
    learning_on = bool(cfg["learning_enabled"])
    for item in run["results"]:
        rule = rules.get(item["id"])
        if not rule:
            continue  # regra fora do catálogo: descartada
        override = overrides.get(item["id"]) or {}
        if int(override.get("disabled") or 0):
            continue
        item_name = _run_item_name(rule)
        raw_status = item["status"]
        status = raw_status
        summary = item["summary"]
        observed = item["observations"] if rule["learnable"] else []
        covered = 0
        ack_matched = False
        if status in ("WARN", "CRIT"):
            exc = exceptions.get(item["id"]) or {"all": set(), "values": set()}
            if exc["all"]:
                covered = len(observed) or 1
            elif observed:
                keys = {_label_key(label) for label in observed}
                covered = len(keys & exc["values"])
                if covered != len(keys):
                    covered = 0
            if covered:
                status = "OK"
                summary = f"Coberto por exceção ({covered} item(ns) aceitos). Detalhe original: {summary}"
            else:
                prev = previous_rows.get(item["id"])
                if prev and prev["acknowledged_by"] and str(prev["ack_summary"] or "") == item["summary"]:
                    ack_matched = True
                    status = "OK"
                    summary = f"Reconhecido por {prev['acknowledged_by']} em {prev['acknowledged_at']}; sem alteração desde então."
        if rule["learnable"] and learning_on and current_is_newer:
            _learn_candidates(tconn, machine_id, item["id"], [_label_key(l) for l in observed], received_at, cfg)
        if learning_on and current_is_newer:
            for label in observed:
                learning_rows.append(_learning_params(machine_id, item["id"], label, received_at))
        on_fail = str(override.get("on_fail") or rule["on_fail"]).upper()
        if on_fail not in ("CRIT", "WARN"):
            on_fail = rule["on_fail"]
        if status == "WARN" and on_fail == "CRIT":
            status = "CRIT"
        if status == "CRIT" and on_fail == "WARN":
            status = "WARN"
        if status == "OK":
            pass_n += 1
        elif status == "UNKNOWN":
            unknown_n += 1
        else:
            fail_n += 1
            message = f"{rule['title']}: {summary or 'fora do perfil avaliado'} (remediação: {rule['remediation'][:160]})"
            alerts.append({
                "level": status,
                "code": f"sca_{status.lower()}:{item['id']}",
                "message": message,
                "category": "SCA (CIS/segurança)",
                "item": f"{rule['title']} ({item['id']}, {rule['severity']})",
                "detail": f"resultado avaliado: {summary or 'fora do perfil avaliado'}",
                "suggestion": str(rule['remediation'] or "")[:500],
            })
            result["messages"][item_name] = message
        states[item_name] = status
        prev = previous_rows.get(item["id"])
        prev_status = str(prev["raw_status"] or "") if prev else ""
        if current_is_newer:
            rule_rows.append(
                (int(machine_id), item["id"], item_name, status, raw_status, rule["severity"],
                 summary, json.dumps(observed[:40], ensure_ascii=False), received_at)
            )
        if not cfg["notify"]:
            continue
        failing_now = raw_status in ("WARN", "CRIT") and not covered and not ack_matched
        was_failing = prev_status in ("WARN", "CRIT") and prev is not None and not (prev["acknowledged_by"] and status == "OK" and ack_matched)
        # Só mudanças de estado geram evento/notificação: alterações apenas no resumo
        # (contagens, listas reordenadas) atualizam o resultado sem gerar mensagem.
        if failing_now and (not was_failing or prev_status != raw_status):
            fingerprint = hashlib.sha256(
                f"sca|{item['id']}|{raw_status}|{item['summary']}".encode()
            ).hexdigest()
            metrics = [
                {"name": "regra_id", "value": item["id"]},
                {"name": "severidade", "value": rule["severity"]},
                {"name": "cis", "value": rule["cis"]},
            ]
            cur = tconn.execute(
                "INSERT INTO security_alert_events(machine_id,client_id,event_fingerprint,status,summary,metrics_json,created_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (int(machine_id), int(client_id), fingerprint, status,
                 f"SCA {rule['cis'] or rule['id']} — {rule['title']}: {summary}"[:500],
                 json.dumps(metrics, separators=(",", ":")), received_at),
            )
            events.append({
                "id": int(cur.fetchone()["id"]), "status": status,
                "summary": f"SCA {rule['cis'] or rule['id']} — {rule['title']}", "fingerprint": fingerprint,
                "item_name": item_name,
            })
    if learning_rows:
        executemany(tconn, _LEARNING_UPSERT_SQL, learning_rows)
    if rule_rows:
        executemany(tconn, 
            """INSERT INTO sca_rule_results(machine_id,rule_id,item_name,status,raw_status,severity,summary,observed_json,
                   acknowledged_by,acknowledged_at,ack_summary,updated_at)
               VALUES(%s,%s,%s,%s,%s,%s,%s,%s,'','','',%s)
               ON CONFLICT(machine_id,rule_id) DO UPDATE SET item_name=excluded.item_name,status=excluded.status,
                 raw_status=excluded.raw_status,severity=excluded.severity,summary=excluded.summary,
                 observed_json=excluded.observed_json,updated_at=excluded.updated_at""",
            rule_rows,
        )
    total = pass_n + fail_n
    result["states"] = states
    result["alerts"] = alerts
    result["security_events"] = events
    result["pass"], result["fail"], result["unknown"] = pass_n, fail_n, unknown_n
    result["score"] = int(round(100.0 * pass_n / total)) if total else None
    result["overall"] = worst_status(*states.values()) if states else "OK"
    if current_is_newer:
        tconn.execute(
            """INSERT INTO sca_runs(machine_id,client_id,profile,policy_hash,evaluated_at,received_at,duration_ms,
                   pass_count,fail_count,unknown_count,score,overall,error)
               VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING""",
            (int(machine_id), int(client_id), run["profile"], run["policy_hash"],
             run["evaluated_at"] or received_at, received_at, run["duration_ms"], pass_n, fail_n, unknown_n,
             result["score"] or 0, result["overall"], run["error"]),
        )
        tconn.execute(
            "DELETE FROM sca_runs WHERE machine_id=%s AND id NOT IN "
            "(SELECT id FROM sca_runs WHERE machine_id=%s ORDER BY evaluated_at DESC, id DESC LIMIT %s)",
            (int(machine_id), int(machine_id), _KEEP_RUNS),
        )
        _prune_sca_states(tconn, machine_id, list(states))
        tconn.execute(
            "DELETE FROM sca_observations WHERE machine_id=%s AND last_seen_at < %s",
            (int(machine_id), _older_than(received_at, int(cfg["learning_max_days"]) * 24)),
        )
    return result


def _older_than(stamp: str, hours: int) -> str:
    from datetime import datetime, timedelta

    try:
        base = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if base.tzinfo is None:
            base = base.replace(tzinfo=UTC)
    except ValueError:
        base = datetime.now(UTC)
    return (base - timedelta(hours=hours)).astimezone(UTC).isoformat()


# --------------------------------------------------------------------------- consultas (UI)

_GUIDANCE_CACHE: dict[str, dict[str, str]] | None = None


def _merge_guidance(found: dict[str, dict[str, str]], rules: Any) -> None:
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        rid = valid_rule_id(rule.get("id"))
        if not rid:
            continue
        found[rid] = {
            "cis": _clean(rule.get("cis") or "", 40),
            "title": _clean(rule.get("title") or rule.get("description") or "", 200),
            "remediation": _clean(rule.get("remediation") or "", 500),
        }


def builtin_rule_guidance() -> dict[str, dict[str, str]]:
    """rule_id → {cis, title, remediation} dos perfis embutidos (cache em memória)."""
    global _GUIDANCE_CACHE
    if _GUIDANCE_CACHE is not None:
        return _GUIDANCE_CACHE
    found: dict[str, dict[str, str]] = {}
    try:
        names = all_profiles()
    except Exception:
        names = []
    for name in names:
        try:
            _merge_guidance(found, load_sca_profile(name).get("rules"))
        except (ValueError, FileNotFoundError, json.JSONDecodeError):
            continue
    _GUIDANCE_CACHE = found
    return found


def sca_rule_guidance(conn: Any | None = None) -> dict[str, dict[str, str]]:
    """Orientação por regra (CIS, título e remediação). Embutidos + perfis ativos do banco (se conn)."""
    found = {rid: dict(meta) for rid, meta in builtin_rule_guidance().items()}
    if conn is not None:
        try:
            rows = conn.execute(
                "SELECT DISTINCT ON (profile) rules_json FROM app.sca_catalog_profiles "
                "WHERE status='active' ORDER BY profile, version DESC"
            ).fetchall()
        except Exception:
            rows = []
        for row in rows:
            try:
                _merge_guidance(found, json.loads((row["rules_json"] if hasattr(row, "keys") else row[0]) or "[]"))
            except (TypeError, ValueError):
                continue
    return found


def rule_recommendation(guide: dict[str, dict[str, str]], rule_id: Any) -> str:
    """Texto de 'Recomendação da solução' para uma regra (vazio quando desconhecida)."""
    meta = guide.get(valid_rule_id(rule_id) or "")
    if not meta:
        return ""
    fix = meta.get("remediation") or ""
    ref = "CIS " + meta["cis"] if meta.get("cis") else ""
    if fix:
        return f"{fix} ({ref})" if ref else fix
    if meta.get("title"):
        return f"Corrigir a configuração: {meta['title']}." + (f" ({ref})" if ref else "")
    return ""


def sca_machine_overview(tconn: Any, machine_id: int) -> dict[str, Any]:
    ensure_sca_schema(tconn)
    run = tconn.execute(
        "SELECT * FROM sca_runs WHERE machine_id=%s ORDER BY evaluated_at DESC, id DESC LIMIT 1", (int(machine_id),)
    ).fetchone()
    rows = tconn.execute(
        "SELECT * FROM sca_rule_results WHERE machine_id=%s ORDER BY status DESC, rule_id", (int(machine_id),)
    ).fetchall()
    return {"last_run": dict(run) if run else None, "results": [dict(row) for row in rows]}


def sca_machine_scores(tconn: Any, machine_ids: list[int] | None = None) -> dict[int, dict[str, Any]]:
    ensure_sca_schema(tconn)
    sql = (
        "SELECT DISTINCT ON (machine_id) machine_id, evaluated_at, score, pass_count, fail_count, unknown_count, "
        "overall, duration_ms FROM sca_runs"
    )
    params: list[Any] = []
    if machine_ids is not None:
        ids = [int(mid) for mid in machine_ids][:5000]
        if not ids:
            return {}
        sql += " WHERE machine_id IN (" + ",".join("%s" for _ in ids) + ")"
        params.extend(ids)
    sql += " ORDER BY machine_id, evaluated_at DESC, id DESC"
    return {int(row["machine_id"]): dict(row) for row in tconn.execute(sql, params).fetchall()}


_SCA_REPORT_BATCH = 500


def _sca_report_ids(machine_ids: Any) -> list[int]:
    ids: set[int] = set()
    for raw in machine_ids or []:
        try:
            ids.add(int(raw))
        except (TypeError, ValueError):
            continue
    return sorted(ids)[:5000]


def sca_report_bundle(
    tconn: Any,
    machine_ids: list[int],
    *,
    since_iso: str = "",
    history_limit: int = 400,
) -> dict[str, Any]:
    """Dados para os relatórios SCA (PDF/CSV), consultados em lotes limitados.

    Devolve ``latest`` (última avaliação por máquina), ``results`` (resultados atuais
    por máquina), ``exceptions`` (exceções ativas por máquina) e ``history``
    (avaliações do período, mais recentes primeiro, no máximo ``history_limit``).
    """
    ensure_sca_schema(tconn)
    limit = max(1, min(int(history_limit or 1), 5000))
    out: dict[str, Any] = {"latest": {}, "results": {}, "exceptions": {}, "history": []}
    ids = _sca_report_ids(machine_ids)
    if not ids:
        return out
    since = str(since_iso or "")
    for start in range(0, len(ids), _SCA_REPORT_BATCH):
        batch = ids[start:start + _SCA_REPORT_BATCH]
        ph = ",".join("%s" for _ in batch)
        for row in tconn.execute(
            "SELECT DISTINCT ON (machine_id) machine_id, client_id, profile, evaluated_at, received_at, "
            "duration_ms, pass_count, fail_count, unknown_count, score, overall, error FROM sca_runs "
            f"WHERE machine_id IN ({ph}) ORDER BY machine_id, evaluated_at DESC, id DESC",
            batch,
        ):
            out["latest"][int(row["machine_id"])] = dict(row)
        for row in tconn.execute(
            "SELECT machine_id, rule_id, item_name, status, raw_status, severity, summary, "
            "acknowledged_by, acknowledged_at, updated_at FROM sca_rule_results "
            f"WHERE machine_id IN ({ph}) ORDER BY machine_id, rule_id",
            batch,
        ):
            out["results"].setdefault(int(row["machine_id"]), []).append(dict(row))
        for row in tconn.execute(
            "SELECT machine_id, COUNT(*) AS active_count FROM app.sca_exceptions "
            f"WHERE status='active' AND machine_id IN ({ph}) GROUP BY machine_id",
            batch,
        ):
            out["exceptions"][int(row["machine_id"])] = int(row["active_count"] or 0)
        params: list[Any] = list(batch)
        since_sql = ""
        if since:
            since_sql = " AND evaluated_at >= %s"
            params.append(since)
        params.append(limit)
        for row in tconn.execute(
            "SELECT machine_id, evaluated_at, profile, duration_ms, pass_count, fail_count, unknown_count, "
            f"score, overall FROM sca_runs WHERE machine_id IN ({ph}){since_sql} "
            "ORDER BY evaluated_at DESC, id DESC LIMIT %s",
            params,
        ):
            out["history"].append(dict(row))
    out["history"].sort(key=lambda r: (str(r.get("evaluated_at") or ""), int(r.get("machine_id") or 0)), reverse=True)
    out["history"] = out["history"][:limit]
    return out


def sca_observation_rows(tconn: Any, machine_id: int) -> list[dict[str, Any]]:
    ensure_sca_schema(tconn)
    rows = tconn.execute(
        "SELECT * FROM sca_observations WHERE machine_id=%s ORDER BY rule_id, consecutive_runs DESC, label",
        (int(machine_id),),
    ).fetchall()
    return [dict(row) for row in rows]


def acknowledge_sca_result(tconn: Any, machine_id: int, rule_id: str, *, actor: str, now: str) -> bool:
    """Reconhece a falha atual: mantém OK até o detalhe mudar (nova falha gera novo alerta)."""
    rid = valid_rule_id(rule_id)
    if not rid:
        return False
    ensure_sca_schema(tconn)
    cur = tconn.execute(
        "UPDATE sca_rule_results SET status='OK', acknowledged_by=%s, acknowledged_at=%s, ack_summary=summary, "
        "summary='Reconhecido por ' || %s || ' em ' || %s || '; sem alteração desde então.', updated_at=%s "
        "WHERE machine_id=%s AND rule_id=%s",
        (str(actor or "")[:100], now, str(actor or "")[:100], now, now, int(machine_id), rid),
    )
    row = tconn.execute(
        "SELECT item_name FROM sca_rule_results WHERE machine_id=%s AND rule_id=%s", (int(machine_id), rid)
    ).fetchone()
    if row:
        tconn.execute(
            "UPDATE monitoring_service_latest SET status='OK', updated_at=%s WHERE machine_id=%s AND service_name=%s",
            (now, int(machine_id), str(row["item_name"])[:200]),
        )
    return cur.rowcount > 0


def sca_previous_states(
    tconn: Any, machine_id: int, now: str, *, stale_hours: int = 36
) -> tuple[dict[str, str], str]:
    """Itens SCA já avaliados (execuções anteriores não trazem ``sca`` em todo ciclo).

    Devolve ``(estados, aviso)``. O aviso fica preenchido quando a última avaliação
    é mais antiga que ``stale_hours`` (o agente continua enviando telemetria, mas
    sem resultado SCA: agente antigo, SCA recém-ativado ou falha na execução).
    """
    ensure_sca_schema(tconn)
    rows = tconn.execute(
        "SELECT item_name, status FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),)
    ).fetchall()
    states = {str(row["item_name"]): str(row["status"]) for row in rows}
    if states:
        executemany(tconn, 
            """INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,%s,%s,%s)
               ON CONFLICT(machine_id,service_name) DO UPDATE SET status=excluded.status""",
            [(int(machine_id), name, status, now) for name, status in states.items()],
        )
    warning = ""
    last = tconn.execute(
        "SELECT evaluated_at FROM sca_runs WHERE machine_id=%s ORDER BY evaluated_at DESC, id DESC LIMIT 1",
        (int(machine_id),),
    ).fetchone()
    limit = _older_than(now, max(1, int(stale_hours)))
    if last and str(last["evaluated_at"] or "") < limit:
        warning = (
            f"Sem resultado SCA há mais de {int(stale_hours)} h (última avaliação em {last['evaluated_at']}). "
            "Verifique se o agente está na versão 1.3.0 ou superior e se a avaliação SCA está ativa."
        )
    return states, warning


def load_profile_rule_ids() -> list[str]:
    """IDs do perfil Linux padrão (fonte única: sca_catalog)."""
    from sca_catalog import load_profile_rule_ids as _catalog_rule_ids
    return _catalog_rule_ids()


# --------------------------------------------------------------------------- CIS Controls v8

CIS_CONTROLS_V8 = {
    1: "Inventário de ativos corporativos", 2: "Inventário de software", 3: "Proteção de dados",
    4: "Configuração segura de ativos e software", 5: "Gestão de contas", 6: "Gestão de controle de acesso",
    7: "Manutenção contínua de vulnerabilidades", 8: "Gestão de logs de auditoria", 9: "Proteção de e-mail e navegadores",
    10: "Defesas contra malware", 11: "Recuperação de dados", 12: "Gestão da infraestrutura de rede",
    13: "Monitoramento e defesa da rede", 14: "Treinamento de conscientização e habilidades",
    15: "Gestão de fornecedores de serviço", 16: "Segurança de software de aplicação", 17: "Gestão de resposta a incidentes",
    18: "Testes de penetração",
}
# Mapeamento aproximado (referência) por tipo de verificação, usado quando a regra não traz "controls".
CONTROLS_BY_KIND = {
    "file_perm": ["4.1"], "world_writable": ["4.1"], "home_dir_perms": ["3.3", "4.1"],
    "suid_allowlist": ["5.4", "4.1"], "sgid_allowlist": ["5.4", "4.1"], "sysctl": ["4.1"],
    "mac_enabled": ["4.1"], "sshd_value": ["4.2", "5.4"], "auditd_enabled": ["8.1", "8.2"],
    "log_persistent": ["8.1", "8.3", "8.5"], "ntp_sync": ["8.4"], "services_disabled": ["4.8", "12.2"],
    "listen_ports": ["4.8", "13.4"], "login_defs": ["5.2"], "keyfile": ["5.2"], "passwd_uid0": ["5.4"],
    "passwd_dup_uid": ["5.4"], "passwd_empty_password": ["5.2", "5.4"], "passwd_system_shell": ["5.4"],
    "win_defender": ["10.1", "10.7"], "win_firewall": ["4.5"], "win_smb1": ["4.8"], "win_rdp": ["4.8"],
    "win_guest": ["5.2"], "win_password_policy": ["5.2"], "win_uac": ["5.4"], "win_bitlocker": ["3.6", "3.10"],
    "win_local_admins": ["5.4"], "win_null_sessions": ["4.8"], "win_llmnr": ["4.8"],
    "win_legal_notice": ["14.1"], "win_dangerous_services": ["4.8"],
}


def rule_controls(rule: dict[str, Any]) -> list[str]:
    controls = list(rule.get("controls") or [])
    if controls:
        return controls
    return list(CONTROLS_BY_KIND.get(str(rule.get("kind") or ""), []))


def sca_controls_report(tconn: Any, conn: Any, machine_ids: list[int]) -> list[dict[str, Any]]:
    """Conformidade por controle CIS v8 (linhas: máquina × controle)."""
    ensure_sca_schema(tconn)
    rows_out: list[dict[str, Any]] = []
    for machine_id in machine_ids[:2000]:
        run = tconn.execute(
            "SELECT profile FROM sca_runs WHERE machine_id=%s ORDER BY evaluated_at DESC, id DESC LIMIT 1",
            (int(machine_id),),
        ).fetchone()
        if not run:
            continue
        profiles = [p for p in str(run["profile"] or "").split("+") if p]
        rules = catalog_store.rules_by_id(conn, profiles) if profiles else {}
        results = tconn.execute(
            "SELECT rule_id, status FROM sca_rule_results WHERE machine_id=%s", (int(machine_id),)
        ).fetchall()
        per_control: dict[str, dict[str, int]] = {}
        for result in results:
            rule = rules.get(str(result["rule_id"]))
            if not rule:
                continue
            status = str(result["status"] or "UNKNOWN")
            for control in rule_controls(rule):
                bucket = per_control.setdefault(control, {"ok": 0, "warn": 0, "crit": 0, "unknown": 0})
                bucket[{"OK": "ok", "WARN": "warn", "CRIT": "crit"}.get(status, "unknown")] += 1
        for control, counts in sorted(per_control.items(), key=lambda item: [int(x) for x in item[0].split(".")]):
            total = sum(counts.values())
            ok = counts["ok"]
            rows_out.append({
                "machine_id": int(machine_id), "control": control,
                "control_name": CIS_CONTROLS_V8.get(int(control.split(".")[0]), ""),
                **counts, "total": total,
                "score": int(round(100.0 * ok / total)) if total else 0,
            })
    return rows_out
