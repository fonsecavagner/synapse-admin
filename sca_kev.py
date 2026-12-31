# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Atualização segura do catálogo CISA Known Exploited Vulnerabilities.

O feed só enriquece achados de CVE e sua prioridade. Ele nunca executa correções,
comandos ou ações nos endpoints.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import urllib.request
from datetime import UTC, datetime
from typing import Any, Callable

LOGGER = logging.getLogger("synapse_sca_kev")
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "SynapseAdmin-SCA-KEV/1.0"
MAX_FEED_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 20_000
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def now_stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_kev_catalog(raw: bytes | str) -> tuple[dict[str, dict[str, str]], str]:
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError("Feed CISA KEV maior que o limite permitido")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("JSON do catálogo CISA KEV inválido") from exc
    items = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items or len(items) > MAX_ENTRIES:
        raise ValueError("Estrutura ou quantidade de entradas do catálogo CISA KEV inválida")
    entries: dict[str, dict[str, str]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not CVE_RE.fullmatch(cve_id):
            continue
        entries[cve_id] = {
            "date_added": str(item.get("dateAdded") or "")[:20],
            "due_date": str(item.get("dueDate") or "")[:20],
            "vendor_project": str(item.get("vendorProject") or "")[:160],
            "product": str(item.get("product") or "")[:160],
            "short_description": str(item.get("shortDescription") or "")[:500],
            "required_action": str(item.get("requiredAction") or "")[:1000],
            "ransomware_use": str(item.get("knownRansomwareCampaignUse") or "Unknown")[:20],
        }
    if not entries:
        raise ValueError("O catálogo CISA KEV não contém CVEs válidos")
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return entries, hashlib.sha256(canonical).hexdigest()


def fetch_kev_catalog(timeout: float = 15.0) -> bytes:
    request = urllib.request.Request(
        FEED_URL,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError("Feed CISA KEV maior que o limite permitido")
    return data


def ensure_kev_schema(conn: Any) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS app.vuln_kev_catalog (
            cve_id TEXT PRIMARY KEY,
            date_added TEXT NOT NULL DEFAULT '',
            due_date TEXT NOT NULL DEFAULT '',
            vendor_project TEXT NOT NULL DEFAULT '',
            product TEXT NOT NULL DEFAULT '',
            short_description TEXT NOT NULL DEFAULT '',
            required_action TEXT NOT NULL DEFAULT '',
            ransomware_use TEXT NOT NULL DEFAULT 'Unknown'
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS app.vuln_kev_meta (
            id SMALLINT PRIMARY KEY CHECK(id=1),
            checked_at TEXT NOT NULL DEFAULT '',
            last_success TEXT NOT NULL DEFAULT '',
            revision TEXT NOT NULL DEFAULT '',
            entry_count INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT ''
        )"""
    )
    conn.execute(
        "INSERT INTO app.vuln_kev_meta(id) VALUES(1) ON CONFLICT(id) DO NOTHING"
    )


def kev_state(conn: Any) -> dict[str, Any]:
    ensure_kev_schema(conn)
    row = conn.execute("SELECT * FROM app.vuln_kev_meta WHERE id=1").fetchone()
    return dict(row) if row else {"revision": "", "last_success": "", "entry_count": 0, "last_error": ""}


def kev_due(last_success: str, *, now: datetime | None = None, hours: int = 24) -> bool:
    if not last_success:
        return True
    try:
        parsed = datetime.fromisoformat(str(last_success).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
    except ValueError:
        return True
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    return (current - parsed).total_seconds() >= max(1, int(hours)) * 3600


def refresh_kev_catalog(conn: Any, *, fetcher: Callable[[], bytes] = fetch_kev_catalog,
                        now: str | None = None) -> dict[str, Any]:
    """Baixa e aplica snapshot CISA atomicamente; mantém o último snapshot válido em falha."""
    ensure_kev_schema(conn)
    checked_at = now or now_stamp()
    try:
        entries, revision = parse_kev_catalog(fetcher())
        with conn.transaction():
            current = conn.execute("SELECT revision FROM app.vuln_kev_meta WHERE id=1").fetchone()
            previous_revision = str(current["revision"] or "") if current else ""
            if revision != previous_revision:
                rows = [(
                    cve, item["date_added"], item["due_date"], item["vendor_project"], item["product"],
                    item["short_description"], item["required_action"], item["ransomware_use"],
                ) for cve, item in entries.items()]
                with conn.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO app.vuln_kev_catalog(cve_id,date_added,due_date,vendor_project,product,
                               short_description,required_action,ransomware_use)
                           VALUES(%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT(cve_id) DO UPDATE SET date_added=excluded.date_added,due_date=excluded.due_date,
                               vendor_project=excluded.vendor_project,product=excluded.product,
                               short_description=excluded.short_description,required_action=excluded.required_action,
                               ransomware_use=excluded.ransomware_use""",
                        rows,
                    )
                conn.execute("DELETE FROM app.vuln_kev_catalog WHERE NOT (cve_id = ANY(%s))", (list(entries),))
            conn.execute(
                "UPDATE app.vuln_kev_meta SET checked_at=%s,last_success=%s,revision=%s,entry_count=%s,last_error='' WHERE id=1",
                (checked_at, checked_at, revision, len(entries)),
            )
        return {"ok": True, "changed": revision != previous_revision, "checked_at": checked_at,
                "revision": revision, "entry_count": len(entries), "error": ""}
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:240]}"
        try:
            conn.execute("UPDATE app.vuln_kev_meta SET checked_at=%s,last_error=%s WHERE id=1", (checked_at, error))
        except Exception:
            LOGGER.exception("kev_error_state_write_failed")
        LOGGER.warning("kev_feed_refresh_failed", extra={"error": error})
        return {"ok": False, "changed": False, "checked_at": checked_at,
                "revision": "", "entry_count": 0, "error": error}


def kev_matches(conn: Any, identifiers: list[str]) -> dict[str, dict[str, str]]:
    ids = list(dict.fromkeys(str(item or "").strip().upper() for item in identifiers if CVE_RE.fullmatch(str(item or "").strip().upper())))
    if not ids:
        return {}
    ensure_kev_schema(conn)
    rows = conn.execute(
        "SELECT cve_id,date_added,due_date,vendor_project,product,short_description,required_action,ransomware_use "
        "FROM app.vuln_kev_catalog WHERE cve_id = ANY(%s)", (ids,),
    ).fetchall()
    return {str(row["cve_id"]): dict(row) for row in rows}
