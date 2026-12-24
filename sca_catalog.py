# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Catálogo da Avaliação de Segurança (SCA · CIS Benchmark Nível 1).

Os catálogos são arquivos JSON declarativos em ``sca/``. O servidor envia ao
agente somente regras deste catálogo (com ajustes de severidade/desativação),
e o agente executa o coletor embutido somente leitura. Nenhum código arbitrário
é gerado ou transmitido por este módulo.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

SCA_DIR = Path(__file__).resolve().parent / "sca"

# Perfil aplicado conforme o sistema operacional reportado pelo agente.
PROFILE_BY_OS = {"linux": "linux-cis-l1", "windows": "windows-cis-l1"}

SEVERITIES = ("high", "medium", "low")
ON_FAIL_VALUES = ("CRIT", "WARN")

UNIX_KINDS = {
    "sshd_value", "file_perm", "login_defs", "keyfile", "sysctl", "passwd_uid0",
    "passwd_dup_uid", "passwd_empty_password", "passwd_system_shell", "suid_allowlist",
    "sgid_allowlist", "listen_ports", "services_disabled", "mac_enabled", "auditd_enabled",
    "ntp_sync", "world_writable", "home_dir_perms", "log_persistent",
}
WINDOWS_KINDS = {
    "win_defender", "win_firewall", "win_smb1", "win_rdp", "win_guest", "win_password_policy",
    "win_uac", "win_bitlocker", "win_local_admins", "win_null_sessions",
    "win_llmnr", "win_legal_notice", "win_dangerous_services",
}
KINDS_BY_OS = {"linux": UNIX_KINDS, "windows": WINDOWS_KINDS}

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MAX_RULES = 200


def valid_rule_id(value: Any) -> str:
    text = str(value or "").strip()
    return text if _RULE_ID_RE.match(text) else ""


def profile_for_os(os_name: Any) -> str | None:
    key = str(os_name or "").strip().lower()
    return PROFILE_BY_OS.get(key)


def _validate_rule(raw: Any, os_key: str, seen: set[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("regra SCA deve ser um objeto")
    rid = valid_rule_id(raw.get("id"))
    if not rid or rid in seen:
        raise ValueError(f"id SCA inválido ou duplicado: {raw.get('id')!r}")
    seen.add(rid)
    kind = str(raw.get("kind") or "").strip()
    if kind not in KINDS_BY_OS[os_key]:
        raise ValueError(f"regra {rid}: kind desconhecido {kind!r}")
    severity = str(raw.get("severity") or "medium").strip().lower()
    if severity not in SEVERITIES:
        raise ValueError(f"regra {rid}: severidade inválida {severity!r}")
    on_fail = str(raw.get("on_fail") or "WARN").strip().upper()
    if on_fail not in ON_FAIL_VALUES:
        raise ValueError(f"regra {rid}: on_fail inválido {on_fail!r}")
    args = raw.get("args") or {}
    if not isinstance(args, dict):
        raise ValueError(f"regra {rid}: args deve ser objeto")
    return {
        "id": rid,
        "cis": str(raw.get("cis") or "")[:24],
        "title": str(raw.get("title") or rid)[:180],
        "description": str(raw.get("description") or raw.get("title") or rid)[:600],
        "severity": severity,
        "on_fail": on_fail,
        "learnable": bool(raw.get("learnable", False)),
        "kind": kind,
        "args": args,
        "remediation": str(raw.get("remediation") or "")[:600],
    }


@lru_cache(maxsize=4)
def load_sca_profile(profile: str) -> dict[str, Any]:
    """Carrega e valida um perfil (cache em memória; catálogo imutável em tempo de execução)."""
    name = str(profile or "").strip()
    if not re.fullmatch(r"[a-z0-9-]{1,40}", name):
        raise ValueError("perfil SCA inválido")
    path = SCA_DIR / f"{name}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    os_key = str(doc.get("os") or "").lower()
    if os_key not in KINDS_BY_OS:
        raise ValueError(f"perfil {name}: os inválido")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules or len(rules) > _MAX_RULES:
        raise ValueError(f"perfil {name}: lista de regras inválida")
    seen: set[str] = set()
    validated = [_validate_rule(rule, os_key, seen) for rule in rules]
    return {
        "profile": name,
        "os": os_key,
        "version": int(doc.get("version") or 1),
        "benchmark": str(doc.get("benchmark") or "CIS Benchmark Nível 1")[:200],
        "description": str(doc.get("description") or "")[:600],
        "rules": validated,
    }


def catalog_rule_map(profile: str) -> dict[str, dict[str, Any]]:
    return {rule["id"]: rule for rule in load_sca_profile(profile)["rules"]}


def all_profiles() -> list[str]:
    if not SCA_DIR.is_dir():
        return []
    return sorted(path.stem for path in SCA_DIR.glob("*-cis-l1.json"))
