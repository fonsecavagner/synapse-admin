# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Catálogo da Avaliação de Segurança (SCA) — perfis declarativos.

Os catálogos são arquivos JSON declarativos em ``sca/`` (perfis embutidos no
pacote). Perfis importados ou atualizados pelo administrador ficam no banco
(``app.sca_catalog_profiles``, ver ``sca_catalog_store``). O servidor envia ao
agente somente regras declarativas (com ajustes de severidade/desativação) e o
agente executa o coletor embutido somente leitura. Nenhum código arbitrário é
gerado ou transmitido por este módulo.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

SCA_DIR = Path(__file__).resolve().parent / "sca"

# Perfil aplicado conforme o sistema operacional reportado pelo agente (padrão/legado).
PROFILE_BY_OS = {"linux": "linux-cis-l1", "windows": "windows-cis-l1"}
# Perfil legado do SO: o nome do item monitorado continua "SCA: <título>" (sem rótulo de perfil).
LEGACY_PROFILE_BY_OS = dict(PROFILE_BY_OS)

SEVERITIES = ("high", "medium", "low")
ON_FAIL_VALUES = ("CRIT", "WARN")

# Categorias de máquina (campo "Tipo" do cadastro de máquinas).
MACHINE_CATEGORIES = ["Servidor", "Desktop", "Notebook", "Firewall", "Roteador", "NAS/Storage", "Máquina virtual", "Outro"]
CATEGORY_KEYS = ["server", "desktop", "notebook", "virtual", "network", "storage", "other"]
CATEGORY_LABELS = {
    "server": "Servidor", "desktop": "Desktop", "notebook": "Notebook", "virtual": "Máquina virtual",
    "network": "Firewall / Roteador", "storage": "NAS / Storage", "other": "Outro / sem categoria",
}
_CATEGORY_MAP = {
    "servidor": ["server"], "server": ["server"],
    "desktop": ["desktop"], "notebook": ["notebook"], "máquina virtual": ["virtual"], "maquina virtual": ["virtual"],
    "firewall": ["network"], "roteador": ["network"], "nas/storage": ["storage"], "outro": ["other"],
}

UNIX_KINDS = {
    "sshd_value", "file_perm", "login_defs", "keyfile", "sysctl", "passwd_uid0",
    "passwd_dup_uid", "passwd_empty_password", "passwd_system_shell", "suid_allowlist",
    "sgid_allowlist", "listen_ports", "services_disabled", "mac_enabled", "auditd_enabled",
    "ntp_sync", "world_writable", "home_dir_perms", "log_persistent", "web_config",
}
WINDOWS_KINDS = {
    "win_defender", "win_firewall", "win_smb1", "win_rdp", "win_guest", "win_password_policy",
    "win_uac", "win_bitlocker", "win_local_admins", "win_null_sessions",
    "win_llmnr", "win_legal_notice", "win_dangerous_services",
}
KINDS_BY_OS = {"linux": UNIX_KINDS, "windows": WINDOWS_KINDS}

FAMILIES = ("cis", "ssg", "stig", "hardeningkitty", "baseline", "custom")

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,60}$")
_CONTROL_RE = re.compile(r"^(?:[1-9]|1[0-8])\.\d{1,2}$")
MAX_RULES_PER_PROFILE = 400


def valid_rule_id(value: Any) -> str:
    text = str(value or "").strip()
    return text if _RULE_ID_RE.match(text) else ""


def valid_profile_name(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if _PROFILE_RE.match(text) else ""


def category_key(category: Any) -> str:
    """'Servidor' -> 'server'; vazio/desconhecido -> 'other'."""
    text = str(category or "").strip().lower()
    keys = _CATEGORY_MAP.get(text)
    return keys[0] if keys else "other"


def category_keys_for_values(values: Any) -> list[str]:
    result: list[str] = []
    if isinstance(values, str):
        values = [values]
    for value in values or []:
        for key in (_CATEGORY_MAP.get(str(value).strip().lower()) or [category_key(value)]):
            if key in CATEGORY_KEYS and key not in result:
                result.append(key)
    return result


def profile_for_os(os_name: Any) -> str | None:
    key = str(os_name or "").strip().lower()
    return PROFILE_BY_OS.get(key)


def _clean_controls(raw: Any) -> list[str]:
    result: list[str] = []
    for item in raw or []:
        text = str(item or "").strip()
        if _CONTROL_RE.match(text) and text not in result:
            result.append(text)
    return result[:20]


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
    if kind == "web_config":
        product = str(args.get("product") or "").lower()
        if product not in {"apache", "nginx"}:
            raise ValueError(f"regra {rid}: produto web_config inválido")
        allowed = {
            "apache": {"TraceEnable": {"off"}, "ServerTokens": {"prod", "productonly"}},
            "nginx": {"server_tokens": {"off"}},
        }[product]
        keys = args.get("keys")
        dirs = args.get("dirs")
        services = args.get("services")
        if os_key != "linux" or not isinstance(keys, dict) or not keys or any(k not in allowed for k in keys):
            raise ValueError(f"regra {rid}: diretivas web_config não permitidas")
        if any(not isinstance(v, list) or not v or any(str(x).lower() not in allowed[k] for x in v) for k, v in keys.items()):
            raise ValueError(f"regra {rid}: valor esperado web_config não permitido")
        product_dirs = {"apache": {"/etc/apache2", "/etc/httpd"}, "nginx": {"/etc/nginx"}}[product]
        product_services = {"apache": {"apache2", "httpd"}, "nginx": {"nginx"}}[product]
        if not isinstance(dirs, list) or not dirs or any(d not in product_dirs for d in dirs):
            raise ValueError(f"regra {rid}: diretórios web_config não permitidos")
        if not isinstance(services, list) or not services or any(s not in product_services for s in services):
            raise ValueError(f"regra {rid}: serviços web_config não permitidos")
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
        "controls": _clean_controls(raw.get("controls")),
    }


def validate_profile_doc(doc: Any, *, expected_name: str | None = None) -> dict[str, Any]:
    """Valida um documento de perfil (arquivo ou importação) e devolve forma normalizada."""
    if not isinstance(doc, dict):
        raise ValueError("perfil SCA deve ser um objeto JSON")
    name = valid_profile_name(doc.get("profile"))
    if not name:
        raise ValueError("perfil sem nome válido (use minúsculas, números e hífen)")
    if expected_name and name != expected_name:
        raise ValueError(f"perfil {name}: nome diferente do esperado {expected_name}")
    os_key = str(doc.get("os") or "").lower()
    if os_key not in KINDS_BY_OS:
        raise ValueError(f"perfil {name}: os inválido")
    categories = category_keys_for_values(doc.get("categories") or ["server", "desktop", "other"])
    if not categories:
        raise ValueError(f"perfil {name}: categorias inválidas")
    family = str(doc.get("family") or ("cis" if name.endswith("-cis-l1") or "-cis-" in name else "custom")).lower()
    if family not in FAMILIES:
        family = "custom"
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules or len(rules) > MAX_RULES_PER_PROFILE:
        raise ValueError(f"perfil {name}: lista de regras inválida (1..{MAX_RULES_PER_PROFILE})")
    seen: set[str] = set()
    validated = [_validate_rule(rule, os_key, seen) for rule in rules]
    source = doc.get("source") if isinstance(doc.get("source"), dict) else {}
    return {
        "profile": name,
        "os": os_key,
        "categories": categories,
        "family": family,
        "version": max(1, int(doc.get("version") or 1)),
        "benchmark": str(doc.get("benchmark") or "Perfil SCA")[:200],
        "description": str(doc.get("description") or "")[:600],
        "upstream_version": str(doc.get("upstream_version") or "")[:60],
        "source": {
            "url": str(source.get("url") or "")[:300],
            "commit": str(source.get("commit") or "")[:60],
            "retrieved_at": str(source.get("retrieved_at") or "")[:40],
        },
        "rules": validated,
    }


def profile_checksum(profile: dict[str, Any]) -> str:
    """SHA-256 estável das regras (ordem do arquivo preservada)."""
    canonical = json.dumps(profile.get("rules") or [], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@lru_cache(maxsize=64)
def builtin_checksum(name: str) -> str:
    """Checksum do perfil embutido (cache por processo)."""
    try:
        return profile_checksum(load_sca_profile(name))
    except (ValueError, FileNotFoundError, json.JSONDecodeError):
        return ""


def builtin_profile_path(name: str) -> Path | None:
    clean = valid_profile_name(name)
    if not clean:
        return None
    path = SCA_DIR / f"{clean}.json"
    return path if path.is_file() else None


@lru_cache(maxsize=32)
def load_sca_profile(profile: str) -> dict[str, Any]:
    """Carrega e valida um perfil embutido (cache em memória)."""
    name = str(profile or "").strip()
    if not valid_profile_name(name):
        raise ValueError("perfil SCA inválido")
    path = SCA_DIR / f"{name}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    return validate_profile_doc(doc, expected_name=name)


def all_profiles() -> list[str]:
    if not SCA_DIR.is_dir():
        return []
    return sorted(valid_profile_name(path.stem) for path in SCA_DIR.glob("*.json") if valid_profile_name(path.stem))


def legacy_profiles() -> list[str]:
    if not SCA_DIR.is_dir():
        return []
    return sorted(path.stem for path in SCA_DIR.glob("*-cis-l1.json") if path.stem in PROFILE_BY_OS.values())


def load_profile_rule_ids() -> list[str]:
    """IDs do perfil Linux padrão (usado em testes e na UI)."""
    return [rule["id"] for rule in load_sca_profile("linux-cis-l1")["rules"]]


_DISTRO_PATTERNS = [
    (re.compile(r"ubuntu[-_]?(\d{2})(\d{2})"), lambda m: f"Ubuntu {m.group(1)}.{m.group(2)}"),
    (re.compile(r"debian[-_]?(\d+)"), lambda m: f"Debian {m.group(1)}"),
    (re.compile(r"(?:rhel|redhat|rocky|alma(?:linux)?)[-_]?(\d+)"), lambda m: f"RHEL {m.group(1)}"),
    (re.compile(r"sles[-_]?(\d+)"), lambda m: f"SUSE {m.group(1)}"),
    (re.compile(r"win(?:dows)?[-_]?(11|10|2019|2022|2025)"), lambda m: f"Windows {m.group(1)}"),
]


def profile_platform(profile: dict[str, Any]) -> str:
    """Distribuição/SO do perfil a partir do nome ('ubuntu2204' → 'Ubuntu 22.04'); senão Linux/Windows."""
    name = str(profile.get("profile") or "").lower()
    for pattern, render in _DISTRO_PATTERNS:
        match = pattern.search(name)
        if match:
            return render(match)
    return {"linux": "Linux", "windows": "Windows"}.get(str(profile.get("os") or ""), "")


def profile_platform_scope(profile: dict[str, Any]) -> str:
    """Retorna a plataforma exata exigida ou ``unsupported`` para baseline versionada sem alvo conhecido.

    SSG/STIG e baselines de terceiros são fail-closed: o nome do perfil precisa
    identificar distribuição e versão; uma baseline sem alvo comprovável não é enviada
    como regra genérica.
    """
    name = str(profile.get("profile") or "").lower()
    match = re.fullmatch(r"ssg-debian(\d+)-.+", name)
    if match:
        return f"linux:debian:{match.group(1)}"
    match = re.fullmatch(r"ssg-ubuntu(\d{2})(\d{2})-.+", name)
    if match:
        return f"linux:ubuntu:{match.group(1)}.{match.group(2)}"
    match = re.fullmatch(r"ssg-rhel(\d+)-.+", name)
    if match:
        return f"linux:rhel:{match.group(1)}"
    if name == "hardeningkitty-disa-stig":
        return "windows:10"
    if name == "hardeningkitty-ms-baseline":
        return "windows:11:22h2"
    family = str(profile.get("family") or "").lower()
    if family in {"ssg", "stig", "hardeningkitty", "baseline"}:
        return "unsupported"
    return ""


def profile_label(profile: dict[str, Any]) -> str:
    """Rótulo curto usado em nomes de itens: 'CIS L1 Linux', 'SSG CIS L1 Ubuntu 22.04', 'STIG Windows 11'…"""
    name = str(profile.get("profile") or "")
    family = str(profile.get("family") or "cis").upper()
    platform = profile_platform(profile)
    if family == "CIS":
        level = "L2" if "l2" in name else ("L1" if "l1" in name else "")
        return " ".join(part for part in ("CIS", level, platform) if part)
    if family == "STIG":
        return ("STIG " + platform).strip()
    if family == "SSG":
        level = "L2" if "l2" in name else ("L1" if "l1" in name else "")
        return " ".join(part for part in ("SSG CIS", level, platform) if part)
    if family == "HARDENINGKITTY":
        return (("HK STIG " if "stig" in name else "HK Baseline ") + platform).strip()
    if family == "BASELINE":
        return ("MS Baseline " + platform).strip()
    return name[:24]
