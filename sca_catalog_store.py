# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Catálogo SCA versionado (schema app) — versões, changelog, importação e feed.

* Perfis embutidos (``sca/*.json``) são registrados como versões ``builtin``;
  quando um novo pacote traz regras alteradas, a nova versão entra como
  ``pending`` (precisa aprovação, salvo ``auto_approve_builtin``).
* Bundles JSON (``synapse-sca-catalog-bundle``) podem ser importados pela tela
  (admin confere o SHA-256) ou baixados de um feed HTTPS. Bundles assinados com
  a chave da instalação (HMAC-SHA256) podem ser aprovados automaticamente se o
  administrador permitir.
* Somente uma versão ``active`` por perfil é enviada aos agentes; aprovar uma
  nova versão marca a anterior como ``superseded``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import threading
from datetime import datetime, timedelta, UTC
from typing import Any
from urllib.parse import urlparse

import sca_catalog as catalog

LOGGER = logging.getLogger("synapse_sca_catalog")

BUNDLE_FORMAT = "synapse-sca-catalog-bundle"
BUNDLE_FORMAT_VERSION = 1
SIGNING_KEY_SETTING = "sca_catalog_signing_key"
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_PROFILES_PER_BUNDLE = 40
_STATUSES = ("active", "superseded", "pending", "rejected", "retired")
_CACHE: dict[tuple, dict[str, Any]] = {}
_CACHE_LOCK = threading.Lock()


def now_stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- schema


def ensure_catalog_schema(conn: Any) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.sca_catalog_profiles (
            profile TEXT NOT NULL,
            version INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','superseded','pending','rejected','retired')),
            os TEXT NOT NULL,
            categories TEXT NOT NULL DEFAULT '[]',
            family TEXT NOT NULL DEFAULT 'custom',
            benchmark TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            upstream_version TEXT NOT NULL DEFAULT '',
            source_json TEXT NOT NULL DEFAULT '{}',
            rules_json TEXT NOT NULL,
            rules_count INTEGER NOT NULL DEFAULT 0,
            checksum TEXT NOT NULL DEFAULT '',
            origin TEXT NOT NULL DEFAULT 'builtin' CHECK(origin IN ('builtin','import','feed')),
            origin_ref TEXT NOT NULL DEFAULT '',
            changelog_json TEXT NOT NULL DEFAULT '{}',
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            approved_by TEXT NOT NULL DEFAULT '',
            approved_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(profile, version)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sca_catalog_status ON app.sca_catalog_profiles(status, profile)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.sca_catalog_events (
            id BIGSERIAL PRIMARY KEY,
            profile TEXT NOT NULL DEFAULT '',
            version INTEGER NOT NULL DEFAULT 0,
            action TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT '',
            detail_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )
        """
    )


def _event(conn: Any, action: str, profile: str, version: int, actor: str, detail: dict | None = None) -> None:
    conn.execute(
        "INSERT INTO app.sca_catalog_events(profile,version,action,actor,detail_json,created_at) VALUES(%s,%s,%s,%s,%s,%s)",
        (str(profile or "")[:80], int(version or 0), str(action)[:60], str(actor or "")[:100],
         json.dumps(detail or {}, ensure_ascii=False)[:2000], now_stamp()),
    )


# --------------------------------------------------------------------------- perfis no banco


_PROFILE_COLUMNS = (
    "profile", "version", "status", "os", "categories", "family", "benchmark", "description",
    "upstream_version", "source_json", "rules_json", "rules_count", "checksum", "origin", "origin_ref",
    "changelog_json", "created_by", "created_at", "approved_by", "approved_at",
)


def _row_to_profile(row: Any) -> dict[str, Any]:
    if not isinstance(row, dict) and not hasattr(row, "keys"):
        row = dict(zip(_PROFILE_COLUMNS, row))
    return {
        "profile": str(row["profile"]),
        "version": int(row["version"]),
        "status": str(row["status"]),
        "os": str(row["os"]),
        "categories": json.loads(row["categories"] or "[]"),
        "family": str(row["family"]),
        "benchmark": str(row["benchmark"] or ""),
        "description": str(row["description"] or ""),
        "upstream_version": str(row["upstream_version"] or ""),
        "source": json.loads(row["source_json"] or "{}"),
        "rules": json.loads(row["rules_json"] or "[]"),
        "checksum": str(row["checksum"] or ""),
        "origin": str(row["origin"] or "builtin"),
        "origin_ref": str(row["origin_ref"] or ""),
        "changelog": json.loads(row["changelog_json"] or "{}"),
        "created_by": str(row["created_by"] or ""),
        "created_at": str(row["created_at"] or ""),
        "approved_by": str(row["approved_by"] or ""),
        "approved_at": str(row["approved_at"] or ""),
    }


def _cache_get(key: tuple) -> dict[str, Any] | None:
    with _CACHE_LOCK:
        value = _CACHE.get(key)
    return json.loads(value) if value else None


def _cache_put(key: tuple, profile: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        if len(_CACHE) > 200:
            _CACHE.clear()
        _CACHE[key] = json.dumps(profile, ensure_ascii=False)


def clear_profile_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def _fetch(conn: Any, profile: str, version: int | None, statuses: tuple[str, ...] | None) -> dict[str, Any] | None:
    name = catalog.valid_profile_name(profile)
    if not name:
        return None
    sql = "SELECT " + ", ".join(_PROFILE_COLUMNS) + " FROM app.sca_catalog_profiles WHERE profile=%s"
    params: list[Any] = [name]
    if version is not None:
        sql += " AND version=%s"
        params.append(int(version))
    if statuses:
        sql += " AND status IN (" + ",".join("%s" for _ in statuses) + ")"
        params.extend(statuses)
    sql += " ORDER BY version DESC LIMIT 1"
    row = conn.execute(sql, params).fetchone()
    return _row_to_profile(row) if row else None


def db_profile(conn: Any, profile: str, *, statuses: tuple[str, ...] | None = None) -> dict[str, Any] | None:
    """Versão do perfil no banco (statuses=None → qualquer status, a maior versão)."""
    name = catalog.valid_profile_name(profile)
    if not name:
        return None
    top = conn.execute(
        "SELECT version, checksum FROM app.sca_catalog_profiles WHERE profile=%s ORDER BY version DESC LIMIT 1",
        (name,),
    ).fetchone()
    if not top:
        return None
    version, checksum = (top["version"], top["checksum"]) if isinstance(top, dict) else (top[0], top[1])
    key = (name, int(version), str(checksum), tuple(statuses or ()))
    cached = _cache_get(key)
    if cached is not None:
        return cached
    found = _fetch(conn, name, None, statuses)
    if found:
        _cache_put(key, found)
    return found


def resolve_profile(conn: Any, profile: str) -> dict[str, Any] | None:
    """Perfil ativo no banco; se o banco não tem (instalação nova) usa o embutido."""
    name = catalog.valid_profile_name(profile)
    if not name:
        return None
    try:
        found = db_profile(conn, name, statuses=("active",))
        if found:
            return found
    except Exception:
        pass
    try:
        builtin = catalog.load_sca_profile(name)
        return {**builtin, "status": "active", "checksum": catalog.profile_checksum(builtin), "origin": "builtin"}
    except (ValueError, FileNotFoundError, json.JSONDecodeError):
        return None


def known_profile(conn: Any, profile: str) -> dict[str, Any] | None:
    """Qualquer versão conhecida (para validar resultados antigos do agente)."""
    name = catalog.valid_profile_name(profile)
    if not name:
        return None
    try:
        found = db_profile(conn, name)
        if found:
            return found
    except Exception:
        pass
    try:
        return catalog.load_sca_profile(name)
    except (ValueError, FileNotFoundError, json.JSONDecodeError):
        return None


def list_profiles(conn: Any) -> list[dict[str, Any]]:
    ensure_catalog_schema(conn)
    """Um registro por perfil: a versão ativa (ou a maior versão, se não houver ativa)."""
    rows = conn.execute(
        "SELECT DISTINCT ON (profile) " + ", ".join(_PROFILE_COLUMNS) + " FROM app.sca_catalog_profiles "
        "ORDER BY profile, (status='active') DESC, version DESC"
    ).fetchall()
    return [_row_to_profile(row) for row in rows]


def profile_versions(conn: Any, profile: str, limit: int = 20) -> list[dict[str, Any]]:
    ensure_catalog_schema(conn)
    rows = conn.execute(
        "SELECT " + ", ".join(_PROFILE_COLUMNS) + " FROM app.sca_catalog_profiles WHERE profile=%s ORDER BY version DESC LIMIT %s",
        (catalog.valid_profile_name(profile), int(limit)),
    ).fetchall()
    return [_row_to_profile(row) for row in rows]


def pending_profiles(conn: Any) -> list[dict[str, Any]]:
    ensure_catalog_schema(conn)
    rows = conn.execute(
        "SELECT " + ", ".join(_PROFILE_COLUMNS) + " FROM app.sca_catalog_profiles WHERE status='pending' ORDER BY profile, version"
    ).fetchall()
    return [_row_to_profile(row) for row in rows]


def catalog_events(conn: Any, limit: int = 50) -> list[dict[str, Any]]:
    ensure_catalog_schema(conn)
    rows = conn.execute(
        "SELECT id, profile, version, action, actor, detail_json, created_at FROM app.sca_catalog_events "
        "ORDER BY id DESC LIMIT %s",
        (int(limit),),
    ).fetchall()
    return [dict(row) for row in rows]


# --------------------------------------------------------------------------- changelog


def diff_profiles(old: dict[str, Any] | None, new: dict[str, Any]) -> dict[str, Any]:
    old_rules = {rule["id"]: rule for rule in (old or {}).get("rules") or []}
    new_rules = {rule["id"]: rule for rule in new.get("rules") or []}
    added = [{"id": rid, "title": rule["title"], "severity": rule["severity"]}
             for rid, rule in new_rules.items() if rid not in old_rules]
    removed = [{"id": rid, "title": rule["title"], "severity": rule["severity"]}
               for rid, rule in old_rules.items() if rid not in new_rules]
    changed = []
    for rid in sorted(set(old_rules) & set(new_rules)):
        before, after = old_rules[rid], new_rules[rid]
        fields = [key for key in ("severity", "on_fail", "kind", "args", "title") if before.get(key) != after.get(key)]
        if fields:
            changed.append({"id": rid, "title": after["title"], "fields": fields,
                            "before": {k: before.get(k) for k in fields},
                            "after": {k: after.get(k) for k in fields}})
    return {
        "base_version": int((old or {}).get("version") or 0),
        "summary": {"added": len(added), "removed": len(removed), "changed": len(changed),
                    "rules": len(new_rules)},
        "added": added[:200], "removed": removed[:200], "changed": changed[:200],
    }


# --------------------------------------------------------------------------- registro/aprovação


def _insert(conn: Any, doc: dict[str, Any], *, status: str, origin: str, origin_ref: str, actor: str,
            changelog: dict[str, Any] | None, approved_by: str = "", approved_at: str = "") -> int:
    stamp = now_stamp()
    cur = conn.execute(
        "SELECT COALESCE(MAX(version),0) AS v FROM app.sca_catalog_profiles WHERE profile=%s",
        (doc["profile"],),
    ).fetchone()
    version = int(cur["v"] if isinstance(cur, dict) else cur[0]) + 1
    checksum = catalog.profile_checksum(doc)
    conn.execute(
        """INSERT INTO app.sca_catalog_profiles(profile,version,status,os,categories,family,benchmark,description,
               upstream_version,source_json,rules_json,rules_count,checksum,origin,origin_ref,changelog_json,
               created_by,created_at,approved_by,approved_at)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (doc["profile"], version, status, doc["os"], json.dumps(doc["categories"]), doc["family"],
         doc["benchmark"], doc["description"], doc.get("upstream_version", ""),
         json.dumps(doc.get("source") or {}, ensure_ascii=False), json.dumps(doc["rules"], ensure_ascii=False),
         len(doc["rules"]), checksum, origin, str(origin_ref or "")[:200],
         json.dumps(changelog or {}, ensure_ascii=False), str(actor or "")[:100], stamp, approved_by, approved_at),
    )
    clear_profile_cache()
    return version


def latest_version(conn: Any, profile: str) -> dict[str, Any] | None:
    return db_profile(conn, profile)


def register_profile(conn: Any, doc: dict[str, Any], *, origin: str, origin_ref: str = "", actor: str,
                     auto_approve: bool = False) -> dict[str, Any]:
    """Registra uma versão nova. Sem versão anterior (ou sem ativa) → ativa direto.

    Com versão ativa e regras diferentes → ``pending`` (ou ativa se ``auto_approve``).
    Regras idênticas à ativa → não cria versão (devolve ``unchanged``).
    """
    ensure_catalog_schema(conn)
    doc = catalog.validate_profile_doc(doc, expected_name=doc.get("profile"))
    checksum = catalog.profile_checksum(doc)
    active = _fetch(conn, doc["profile"], None, ("active",))
    latest = latest_version(conn, doc["profile"])
    if active and active["checksum"] == checksum:
        return {"profile": doc["profile"], "status": "unchanged", "version": active["version"]}
    if latest and latest["status"] == "pending" and latest["checksum"] == checksum:
        if auto_approve:
            approved = approve_profile(conn, doc["profile"], int(latest["version"]), actor=actor)
            return {"profile": doc["profile"], "status": "active" if approved else "pending",
                    "version": int(latest["version"])}
        return {"profile": doc["profile"], "status": "pending", "version": latest["version"]}
    changelog = diff_profiles(active or latest, doc)
    stamp = now_stamp()
    if auto_approve or not active:
        version = _insert(conn, doc, status="active", origin=origin, origin_ref=origin_ref, actor=actor,
                          changelog=changelog, approved_by=actor, approved_at=stamp)
        conn.execute(
            "UPDATE app.sca_catalog_profiles SET status='superseded' WHERE profile=%s AND version<>%s AND status='active'",
            (doc["profile"], version),
        )
        _event(conn, "activate", doc["profile"], version, actor, {"origin": origin, "auto": True, "changelog": changelog["summary"]})
        return {"profile": doc["profile"], "status": "active", "version": version, "changelog": changelog}
    version = _insert(conn, doc, status="pending", origin=origin, origin_ref=origin_ref, actor=actor,
                      changelog=changelog)
    _event(conn, "pending", doc["profile"], version, actor, {"origin": origin, "changelog": changelog["summary"]})
    return {"profile": doc["profile"], "status": "pending", "version": version, "changelog": changelog}


def approve_profile(conn: Any, profile: str, version: int, *, actor: str) -> bool:
    ensure_catalog_schema(conn)
    name = catalog.valid_profile_name(profile)
    cur = conn.execute(
        "UPDATE app.sca_catalog_profiles SET status='active', approved_by=%s, approved_at=%s "
        "WHERE profile=%s AND version=%s AND status IN ('pending','rejected','retired','superseded')",
        (str(actor or "")[:100], now_stamp(), name, int(version)),
    )
    if cur.rowcount <= 0:
        return False
    conn.execute(
        "UPDATE app.sca_catalog_profiles SET status='superseded' WHERE profile=%s AND version<>%s AND status='active'",
        (name, int(version)),
    )
    clear_profile_cache()
    _event(conn, "approve", name, int(version), actor)
    return True


def reject_profile(conn: Any, profile: str, version: int, *, actor: str) -> bool:
    ensure_catalog_schema(conn)
    name = catalog.valid_profile_name(profile)
    cur = conn.execute(
        "UPDATE app.sca_catalog_profiles SET status='rejected', approved_by=%s, approved_at=%s "
        "WHERE profile=%s AND version=%s AND status IN ('pending','active')",
        (str(actor or "")[:100], now_stamp(), name, int(version)),
    )
    if cur.rowcount <= 0:
        return False
    # Rejeitar a versão ativa sem outra ativa é recusado (o perfil precisa de versão ativa).
    remaining = conn.execute(
        "SELECT COUNT(*) AS n FROM app.sca_catalog_profiles WHERE profile=%s AND status='active'", (name,)
    ).fetchone()
    count = int(remaining["n"] if isinstance(remaining, dict) else remaining[0])
    if count == 0:
        conn.execute(
            "UPDATE app.sca_catalog_profiles SET status='active' WHERE profile=%s AND version=%s", (name, int(version))
        )
        raise ValueError("Não é possível rejeitar a única versão ativa; desative o perfil na configuração.")
    clear_profile_cache()
    _event(conn, "reject", name, int(version), actor)
    return True


def restore_version(conn: Any, profile: str, version: int, *, actor: str) -> bool:
    """Volta para uma versão anterior (rollback)."""
    return approve_profile(conn, profile, version, actor=actor)


# --------------------------------------------------------------------------- embutidos


def sync_builtin_profiles(conn: Any, *, actor: str = "synapse-bootstrap", auto_approve: bool = False) -> list[dict[str, Any]]:
    """Registra/atualiza perfis embutidos no pacote (``sca/*.json``)."""
    ensure_catalog_schema(conn)
    results: list[dict[str, Any]] = []
    for name in catalog.all_profiles():
        try:
            doc = catalog.load_sca_profile(name)
        except (ValueError, json.JSONDecodeError) as exc:
            LOGGER.warning("sca_builtin_profile_invalid", extra={"profile": name, "error": str(exc)})
            continue
        try:
            latest = latest_version(conn, name)
            if latest and latest["checksum"] == catalog.builtin_checksum(name):
                continue
            outcome = register_profile(conn, doc, origin="builtin", origin_ref=f"sca/{name}.json",
                                       actor=actor, auto_approve=auto_approve)
            if outcome.get("status") != "unchanged":
                results.append(outcome)
        except Exception:
            LOGGER.exception("sca_builtin_sync_failed", extra={"profile": name})
    return results


# --------------------------------------------------------------------------- assinatura / bundles


def _signing_key(conn: Any, fernet: Any) -> bytes:
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s", (SIGNING_KEY_SETTING,)
    ).fetchone()
    if row:
        try:
            return bytes(fernet.decrypt(bytes(row["value_encrypted"])))
        except Exception:
            pass
    key = os.urandom(32)
    encrypted = fernet.encrypt(key)
    conn.execute(
        "INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s) "
        "ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,updated_at=excluded.updated_at",
        (SIGNING_KEY_SETTING, encrypted, now_stamp(), "synapse-sca-catalog"),
    )
    return key


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _signable(payload: dict[str, Any]) -> dict[str, Any]:
    """Payload canônico sem o próprio campo de assinatura (mesmo cálculo na exportação e na verificação)."""
    return {key: value for key, value in (payload or {}).items() if key != "signature"}


def hmac_signature(key: bytes, payload: dict[str, Any]) -> str:
    return "hmac-sha256:" + hmac.new(key, _canonical(_signable(payload)), hashlib.sha256).hexdigest()


def verify_signature(key: bytes | None, payload: dict[str, Any], signature: str) -> bool:
    if not key or not signature:
        return False
    return hmac.compare_digest(hmac_signature(key, payload), str(signature))


def export_bundle(conn: Any, fernet: Any, profiles: list[str] | None = None, *, actor: str) -> str:
    ensure_catalog_schema(conn)
    names = [catalog.valid_profile_name(name) for name in (profiles or [])]
    names = [name for name in names if name]
    rows = conn.execute(
        "SELECT " + ", ".join(_PROFILE_COLUMNS) + " FROM app.sca_catalog_profiles WHERE status='active' AND (%s = FALSE OR profile = ANY(%s))",
        (bool(names), names or [""]),
    ).fetchall()
    docs = []
    for row in rows:
        profile = _row_to_profile(row)
        docs.append({
            "profile": profile["profile"], "os": profile["os"], "categories": profile["categories"],
            "family": profile["family"], "version": profile["version"], "benchmark": profile["benchmark"],
            "description": profile["description"], "upstream_version": profile["upstream_version"],
            "source": profile["source"], "rules": profile["rules"],
        })
    payload = {
        "format": BUNDLE_FORMAT, "format_version": BUNDLE_FORMAT_VERSION,
        "created_at": now_stamp(), "created_by": str(actor or "")[:100], "profiles": docs,
    }
    payload["sha256"] = hashlib.sha256(_canonical({"profiles": docs})).hexdigest()
    key = _signing_key(conn, fernet)
    payload["signature"] = hmac_signature(key, payload)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def bundle_sha256(bundle: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({"profiles": bundle.get("profiles") or []})).hexdigest()


def parse_bundle(raw: Any) -> dict[str, Any]:
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_BUNDLE_BYTES:
            raise ValueError("Bundle grande demais (máx. 4 MB).")
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict) or raw.get("format") != BUNDLE_FORMAT:
        raise ValueError("Formato de bundle inválido (esperado synapse-sca-catalog-bundle).")
    if int(raw.get("format_version") or 0) != BUNDLE_FORMAT_VERSION:
        raise ValueError("Versão de formato do bundle não suportada.")
    profiles = raw.get("profiles")
    if not isinstance(profiles, list) or not profiles or len(profiles) > MAX_PROFILES_PER_BUNDLE:
        raise ValueError("Bundle sem perfis válidos.")
    computed = bundle_sha256(raw)
    if str(raw.get("sha256") or "") and str(raw.get("sha256")) != computed:
        raise ValueError("SHA-256 do bundle não confere (conteúdo alterado).")
    return raw


def import_bundle(conn: Any, bundle: dict[str, Any], *, actor: str, auto_approve: bool = False,
                  origin: str = "import", origin_ref: str = "") -> list[dict[str, Any]]:
    """Importa todos os perfis do bundle (cada um como pending/active conforme regra)."""
    ensure_catalog_schema(conn)
    results = []
    for doc in bundle.get("profiles") or []:
        results.append(register_profile(conn, doc, origin=origin, origin_ref=origin_ref or bundle_sha256(bundle)[:16],
                                        actor=actor, auto_approve=auto_approve))
    return results


# --------------------------------------------------------------------------- feed


def valid_feed_url(url: Any) -> str:
    text = str(url or "").strip()
    if not text or len(text) > 300:
        return ""
    try:
        parsed = urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        return ""
    host = parsed.hostname or ""
    if re.fullmatch(r"(127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|::1|localhost)", host or ""):
        return ""  # SSRF: feed só para destinos públicos/HTTPS
    return text


def fetch_feed_bytes(url: str, timeout: float = 10.0) -> bytes:
    import urllib.request

    request = urllib.request.Request(url, headers={"User-Agent": "SynapseAdmin-SCA-Feed/1.0", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(MAX_BUNDLE_BYTES + 1)
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("Feed grande demais.")
    return data


def check_feeds(conn: Any, fernet: Any, settings: dict[str, Any], *, actor: str = "synapse-sca-feed",
                fetcher=fetch_feed_bytes) -> dict[str, Any]:
    """Baixa bundles dos feeds HTTPS configurados e registra as novas versões.

    Bundle assinado com a chave da instalação + ``auto_approve_feed`` → ativa direto;
    caso contrário fica ``pending`` para aprovação do administrador.
    """
    ensure_catalog_schema(conn)
    urls = [url for url in (valid_feed_url(u) for u in settings.get("feed_urls") or []) if url]
    report: dict[str, Any] = {"checked_at": now_stamp(), "sources": [], "changes": 0, "pending": 0}
    if not urls:
        _event(conn, "feed_check", "", 0, actor, {"urls": 0})
        return report
    try:
        key = _signing_key(conn, fernet)
    except Exception:
        key = None
    for url in urls:
        entry = {"url": url, "ok": False, "detail": "", "profiles": []}
        try:
            raw = fetcher(url)
            bundle = parse_bundle(raw)
            signed = verify_signature(key, bundle, str(bundle.get("signature") or ""))
            auto = bool(settings.get("auto_approve_feed")) and signed
            results = import_bundle(conn, bundle, actor=actor, auto_approve=auto, origin="feed",
                                    origin_ref=url[:180])
            entry.update({"ok": True, "signed": signed,
                          "profiles": [f"{r['profile']} v{r.get('version')} {r['status']}" for r in results]})
            report["changes"] += sum(1 for r in results if r["status"] in ("active", "pending"))
            report["pending"] += sum(1 for r in results if r["status"] == "pending")
        except Exception as exc:
            entry["detail"] = str(exc)[:200]
            LOGGER.warning("sca_feed_failed", extra={"url": url, "error": str(exc)[:200]})
        report["sources"].append(entry)
    _event(conn, "feed_check", "", 0, actor, {"sources": len(report["sources"]), "changes": report["changes"]})
    return report


def feed_due(last_checked: str, hours: int) -> bool:
    try:
        parsed = datetime.fromisoformat(str(last_checked).replace("Z", "+00:00"))
    except ValueError:
        return True
    return datetime.now(UTC) >= parsed + timedelta(hours=max(1, int(hours)))


def _github_repo(url: Any) -> str:
    """'https://github.com/owner/repo[/...]' → 'owner/repo' ('' quando não for GitHub)."""
    try:
        parsed = urlparse(str(url or ""))
    except ValueError:
        return ""
    if parsed.netloc.lower() not in ("github.com", "www.github.com"):
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", parts[0]) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", parts[1]):
        return ""
    return f"{parts[0]}/{parts[1].removesuffix('.git')}"


def fetch_github_latest_tag(repo: str, timeout: float = 10.0) -> str:
    import urllib.request

    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"User-Agent": "SynapseAdmin-SCA-Catalog/1.0", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read(200_000).decode("utf-8", "replace"))
    return str((data or {}).get("tag_name") or "")[:80]


def check_upstream_updates(conn: Any, *, actor: str = "synapse-sca-upstream",
                           fetcher=fetch_github_latest_tag) -> dict[str, Any]:
    """Consulta (mensalmente) as fontes oficiais dos perfis e avisa quando há versão nova.

    Apenas informa: nenhuma regra muda sem importar um bundle/catálogo e aprovar. Falhas de rede
    são registradas e ignoradas.
    """
    ensure_catalog_schema(conn)
    rows = conn.execute(
        "SELECT profile, upstream_version, source_json FROM app.sca_catalog_profiles WHERE status='active' ORDER BY profile"
    ).fetchall()
    repos: dict[str, list[str]] = {}
    for row in rows:
        try:
            source = json.loads(row["source_json"] or "{}")
        except ValueError:
            source = {}
        repo = _github_repo(source.get("url"))
        if repo:
            repos.setdefault(repo, []).append(f"{row['profile']}@{row['upstream_version'] or '?'}")
    report: dict[str, Any] = {"checked_at": now_stamp(), "sources": []}
    for repo in list(repos)[:10]:
        entry = {"repo": repo, "ok": False, "latest": "", "profiles": repos[repo][:20]}
        try:
            latest = fetcher(repo)
            entry.update({"ok": True, "latest": latest})
        except Exception as exc:
            entry["detail"] = str(exc)[:160]
        report["sources"].append(entry)
    report["update_available"] = [
        source for source in report["sources"]
        if source["ok"] and source["latest"] and any(not spec.endswith("@" + source["latest"]) for spec in source["profiles"])
    ]
    _event(conn, "upstream_check", "", 0, actor,
           {"sources": len(report["sources"]), "update_available": report["update_available"]})
    return report


def last_upstream_report(conn: Any) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT detail_json, created_at FROM app.sca_catalog_events WHERE action='upstream_check' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not row:
        return None
    try:
        detail = json.loads(row["detail_json"] or "{}")
    except ValueError:
        detail = {}
    return {"checked_at": str(row["created_at"]), **detail}


# --------------------------------------------------------------------------- conformidade


def rules_by_id(conn: Any, profiles: list[str]) -> dict[str, dict[str, Any]]:
    """União das regras dos perfis (ativos no banco, senão embutidos)."""
    merged: dict[str, dict[str, Any]] = {}
    for name in profiles:
        profile = known_profile(conn, name)
        if not profile:
            continue
        for rule in profile["rules"]:
            merged.setdefault(rule["id"], rule)
    return merged


def controls_for_rule(conn: Any, profiles: list[str], rule_id: str) -> list[str]:
    rule = rules_by_id(conn, profiles).get(rule_id)
    return list((rule or {}).get("controls") or [])


def bundle_to_base64(bundle_text: str) -> str:
    return base64.b64encode(bundle_text.encode("utf-8")).decode("ascii")


# --------------------------------------------------------------------------- manutenção periódica


def maintenance_tick(conn: Any, fernet: Any, *, actor: str = "synapse-catalog-sync") -> dict[str, Any]:
    """Sincroniza perfis, CIS upstream allowlist e feeds CVE/CISA em intervalos limitados."""
    import security_sca
    import sca_kev
    import sca_upstream

    ensure_catalog_schema(conn)
    settings = security_sca.load_sca_settings(conn, fernet)
    report: dict[str, Any] = {"builtin": [], "feed": None, "upstream": None, "kev": None}
    try:
        report["builtin"] = sync_builtin_profiles(conn, actor=actor, auto_approve=bool(settings["auto_approve_builtin"]))
    except Exception:
        LOGGER.exception("sca_builtin_sync_failed")
    urls = [url for url in (valid_feed_url(entry) for entry in settings["feed_urls"]) if url]
    if urls and feed_due(settings["last_feed_check"], int(settings["feed_check_hours"])):
        try:
            report["feed"] = check_feeds(conn, fernet, settings, actor=actor)
        except Exception:
            LOGGER.exception("sca_feed_check_failed")
        settings["last_feed_check"] = report["feed"]["checked_at"] if report.get("feed") else now_stamp()
        try:
            security_sca.store_sca_settings(conn, fernet, settings, actor=actor)
        except Exception:
            LOGGER.warning("sca_settings_feed_stamp_failed")
    if feed_due(settings.get("last_upstream_check") or "", int(settings["feed_check_hours"])):
        try:
            report["upstream"] = check_upstream_updates(conn, actor=actor)
        except Exception:
            LOGGER.exception("sca_upstream_check_failed")
        if settings.get("auto_update_upstream"):
            try:
                report["cis_update"] = sca_upstream.refresh_profiles(conn, actor=actor)
            except Exception:
                LOGGER.exception("sca_upstream_auto_update_failed")
        settings["last_upstream_check"] = (report.get("upstream") or {}).get("checked_at") or now_stamp()
        try:
            security_sca.store_sca_settings(conn, fernet, settings, actor=actor)
        except Exception:
            LOGGER.warning("sca_settings_upstream_stamp_failed")
    try:
        kev_meta = sca_kev.kev_state(conn)
        if sca_kev.kev_due(str(kev_meta.get("checked_at") or ""), hours=24):
            report["kev"] = sca_kev.refresh_kev_catalog(conn)
    except Exception:
        LOGGER.exception("sca_kev_maintenance_failed")
    conn.commit()
    return report
