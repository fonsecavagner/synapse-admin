# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Vulnerabilidades conhecidas (CVE) — inventário de pacotes + base OSV.

* O agente envia o inventário de pacotes (nome/versão/origem) no campo ``vuln``
  da telemetria cifrada. Nada é instalado nem executado nas máquinas.
* O servidor consulta a API pública do OSV (https://api.osv.dev) em lote, com
  cache local (12 h por pacote+versão, 24 h por aviso) e limites de tempo/quantidade.
* Cada aviso vira um item monitorado ``VULN [ID] pacote`` (CRIT para crítico/alto,
  WARN para médio/baixo), alimentando notificações e abertura/fechamento de chamados
  pelo mesmo pipeline da monitoração.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import urllib.error
import urllib.request
from datetime import datetime, timedelta, UTC
from typing import Any
from collections.abc import Callable
import sca_kev

LOGGER = logging.getLogger("synapse_sca_vuln")

NAME_PREFIX = "VULN"
SUMMARY_ITEM = "VULN: Vulnerabilidades conhecidas (CVE)"
MAX_PACKAGES = 2500
MAX_ITEMS = 60
MAX_DETAILS_PER_RUN = 25
CACHE_TTL_HOURS = 12
DETAILS_TTL_HOURS = 24
BATCH_SIZE = 500
KEEP_RUNS = 30
OSV_API = "https://api.osv.dev/v1"
_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:@/-]{0,120}$")
_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:^_-]{0,120}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,60}$")

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "negligible": 1, "unknown": 2, "none": 0}
STATUS_FOR = {"critical": "CRIT", "high": "CRIT", "medium": "WARN", "low": "WARN", "negligible": "WARN", "unknown": "WARN"}


# --------------------------------------------------------------------------- OSV client


def osv_query_batch(queries: list[dict[str, Any]], timeout: float = 8.0) -> list[dict[str, Any]]:
    body = json.dumps({"queries": queries}, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        f"{OSV_API}/querybatch", data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "SynapseAdmin-SCA-Vuln/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read(8 << 20).decode("utf-8"))
    results = payload.get("results") if isinstance(payload, dict) else None
    return results if isinstance(results, list) else []


def osv_get_vuln(vuln_id: str, timeout: float = 8.0) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{OSV_API}/vulns/{vuln_id}", headers={"User-Agent": "SynapseAdmin-SCA-Vuln/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read(2 << 20).decode("utf-8"))
    return payload if isinstance(payload, dict) else {}


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.0/3.1 base score (implementação direta da especificação FIRST)."""
    try:
        parts = dict(part.split(":", 1) for part in str(vector).split("/")[1:] if ":" in part)
    except ValueError:
        return None
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    try:
        scope_changed = parts.get("S") == "C"
        if scope_changed:
            pr = {"N": 0.85, "L": 0.68, "H": 0.5}[parts["PR"]]
        else:
            pr = {"N": 0.85, "L": 0.62, "H": 0.27}[parts["PR"]]
        iss = 1 - ((1 - weights["C"][parts["C"]]) * (1 - weights["I"][parts["I"]]) * (1 - weights["A"][parts["A"]]))
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploit = 8.22 * weights["AV"][parts["AV"]] * weights["AC"][parts["AC"]] * pr * weights["UI"][parts["UI"]]
    except (KeyError, TypeError):
        return None
    if impact <= 0:
        return 0.0
    base = min(1.08 * (impact + exploit), 10) if scope_changed else min(impact + exploit, 10)
    return _roundup(base) if base else 0.0


def _roundup(value: float) -> float:
    """Arredondamento do FIRST/CVSS v3.1: sempre para cima com uma casa decimal."""
    scaled = int(math.floor(value * 100000 + 0.5))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (scaled // 10000 + 1) / 10.0


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def summarize_vuln(vuln: dict[str, Any]) -> dict[str, Any]:
    """(severity, cvss, summary, fixed) a partir de um documento OSV."""
    severity = ""
    cvss = None
    db_specific = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    if isinstance(db_specific.get("severity"), str) and db_specific["severity"].lower() in SEVERITY_RANK:
        severity = db_specific["severity"].lower()
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("type") or "")
        value = str(entry.get("score") or "")
        if kind.upper() in ("UBUNTU", "DEBIAN", "SUSE") and value.lower() in SEVERITY_RANK and not severity:
            severity = value.lower()
        elif kind.upper().startswith("CVSS_V3") and value.startswith("CVSS:3"):
            score = cvss3_base_score(value)
            if score is not None and (cvss is None or score > cvss):
                cvss = score
    if cvss is None:
        try:
            cvss = float(db_specific.get("cvss_score"))
        except (TypeError, ValueError):
            cvss = None
    if not severity or severity == "unknown":
        severity = score_to_severity(cvss)
    fixed = ""
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            for event in (rng or {}).get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    fixed = str(event["fixed"])[:80]
                    break
            if fixed:
                break
        if fixed:
            break
    return {
        "severity": severity,
        "cvss": cvss,
        "summary": str(vuln.get("summary") or "")[:200],
        "fixed": fixed,
        "aliases": [str(a)[:40] for a in (vuln.get("aliases") or []) if _ID_RE.match(str(a))][:5],
    }


# --------------------------------------------------------------------------- schema


def ensure_vuln_schema(tconn: Any) -> None:
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS vuln_runs (
            id BIGSERIAL PRIMARY KEY,
            machine_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            collected_at TEXT NOT NULL DEFAULT '',
            received_at TEXT NOT NULL,
            distro TEXT NOT NULL DEFAULT '',
            ecosystem TEXT NOT NULL DEFAULT '',
            package_count INTEGER NOT NULL DEFAULT 0,
            vuln_count INTEGER NOT NULL DEFAULT 0,
            crit_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            query_error TEXT NOT NULL DEFAULT '',
            agent_error TEXT NOT NULL DEFAULT ''
        )
        """
    )
    tconn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_runs_machine ON vuln_runs(machine_id, received_at DESC)")
    tconn.execute(
        """
        CREATE TABLE IF NOT EXISTS vuln_results (
            machine_id INTEGER NOT NULL,
            vuln_id TEXT NOT NULL,
            item_name TEXT NOT NULL,
            package TEXT NOT NULL DEFAULT '',
            package_version TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'unknown',
            cvss REAL NOT NULL DEFAULT 0,
            fixed_version TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'WARN',
            summary TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY(machine_id, vuln_id)
        )
        """
    )


def ensure_vuln_cache_schema(conn: Any) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.vuln_osv_cache (
            qkey TEXT PRIMARY KEY,
            ecosystem TEXT NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            checked_at TEXT NOT NULL,
            findings_json TEXT NOT NULL DEFAULT '[]'
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app.vuln_osv_details (
            vuln_id TEXT PRIMARY KEY,
            checked_at TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'unknown',
            cvss REAL NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '',
            fixed_version TEXT NOT NULL DEFAULT '',
            aliases_json TEXT NOT NULL DEFAULT '[]'
        )
        """
    )


# --------------------------------------------------------------------------- utilitários


def ecosystem_for(distro: str, release: str) -> str:
    distro = str(distro or "").strip().lower()
    release = str(release or "").strip()
    major = release.split(".")[0]
    if not re.fullmatch(r"[0-9A-Za-z.]+", release) and not release.startswith("v"):
        return ""
    table = {
        "ubuntu": lambda: f"Ubuntu:{release}",
        "debian": lambda: f"Debian:{major}",
        "rocky": lambda: f"Rocky Linux:{major}",
        "almalinux": lambda: f"AlmaLinux:{major}",
        "alma": lambda: f"AlmaLinux:{major}",
        "rhel": lambda: f"Red Hat:rhel_{major}",
        "redhat": lambda: f"Red Hat:rhel_{major}",
        "centos": lambda: f"Red Hat:rhel_{major}" if major == "9" else "",
        "alpine": lambda: f"Alpine:{release if release.startswith('v') else 'v' + release}",
        "wolfi": lambda: "Wolfi",
    }
    builder = table.get(distro)
    return builder() if builder else ""


def qkey(ecosystem: str, name: str, version: str) -> str:
    return hashlib.sha256(f"{ecosystem}\n{name}\n{version}".encode()).hexdigest()[:40]


def _fresh(stamp: str, hours: int) -> bool:
    if not stamp:
        return False
    try:
        parsed = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return datetime.now(UTC) - timedelta(hours=hours) < parsed


def _within_window(stamp: str, reference: str, hours: int) -> bool:
    """Compara timestamps de evento entre si (útil em replays e testes históricos)."""
    try:
        old = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        current = datetime.fromisoformat(str(reference).replace("Z", "+00:00"))
    except ValueError:
        return False
    if old.tzinfo is None:
        old = old.replace(tzinfo=UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    age = (current - old).total_seconds()
    return 0 <= age < max(1, int(hours)) * 3600


def _sanitize_inventory(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    packages = []
    seen: set[tuple[str, str]] = set()
    for item in raw.get("packages") or []:
        if len(packages) >= MAX_PACKAGES or not isinstance(item, dict):
            break
        source = str(item.get("src") or item.get("n") or "").strip()
        version = str(item.get("sv") or item.get("v") or "").strip()
        binary = str(item.get("n") or source).strip()
        if not _PKG_RE.match(source) or not _VER_RE.match(version) or (source, version) in seen:
            continue
        seen.add((source, version))
        packages.append({"name": source[:120], "version": version[:120], "binary": binary[:120]})
    return {
        "distro": str(raw.get("distro") or "")[:40].lower(),
        "release": str(raw.get("release") or "")[:20],
        "collected_at": str(raw.get("collected_at") or "")[:40],
        "truncated": bool(raw.get("truncated")),
        "error": str(raw.get("error") or "")[:300],
        "packages": packages,
    }


def _lookup_findings(
    conn: Any, ecosystem: str, packages: list[dict[str, Any]], received_at: str,
    querier: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> tuple[dict[tuple[str, str], list[str]], str]:
    ensure_vuln_cache_schema(conn)
    keys = {(pkg["name"], pkg["version"]) for pkg in packages}
    found: dict[tuple[str, str], list[str]] = {}
    pending: list[tuple[str, str]] = []
    for name, version in sorted(keys):
        key = qkey(ecosystem, name, version)
        row = conn.execute("SELECT checked_at, findings_json FROM app.vuln_osv_cache WHERE qkey=%s", (key,)).fetchone()
        if row and _fresh(str(row["checked_at"]), CACHE_TTL_HOURS):
            found[(name, version)] = [v for v in json.loads(row["findings_json"] or "[]") if _ID_RE.match(str(v))]
        else:
            pending.append((name, version))
    error = ""
    for start in range(0, len(pending), BATCH_SIZE):
        chunk = pending[start:start + BATCH_SIZE]
        queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version} for name, version in chunk]
        try:
            results = querier(queries)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            error = f"consulta OSV falhou: {type(exc).__name__}"
            LOGGER.warning("vuln_osv_query_failed", extra={"error": str(exc)[:200]})
            break
        for index, (name, version) in enumerate(chunk):
            result = results[index] if index < len(results) and isinstance(results[index], dict) else {}
            ids = [str(v.get("id")) for v in result.get("vulns") or [] if isinstance(v, dict) and _ID_RE.match(str(v.get("id")))]
            found[(name, version)] = ids
            conn.execute(
                "INSERT INTO app.vuln_osv_cache(qkey,ecosystem,name,version,checked_at,findings_json) VALUES(%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT(qkey) DO UPDATE SET checked_at=excluded.checked_at, findings_json=excluded.findings_json",
                (qkey(ecosystem, name, version), ecosystem, name, version, received_at, json.dumps(ids)),
            )
    return found, error


def _vuln_details(
    conn: Any, vuln_ids: list[str], received_at: str, getter: Callable[[str], dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    ensure_vuln_cache_schema(conn)
    details: dict[str, dict[str, Any]] = {}
    fetched = 0
    for vuln_id in dict.fromkeys(vuln_ids):
        row = conn.execute("SELECT * FROM app.vuln_osv_details WHERE vuln_id=%s", (vuln_id,)).fetchone()
        if row and _fresh(str(row["checked_at"]), DETAILS_TTL_HOURS):
            details[vuln_id] = {
                "severity": str(row["severity"]), "cvss": float(row["cvss"] or 0), "summary": str(row["summary"]),
                "fixed": str(row["fixed_version"]), "aliases": json.loads(row["aliases_json"] or "[]"),
            }
            continue
        if fetched >= MAX_DETAILS_PER_RUN:
            continue
        fetched += 1
        try:
            info = summarize_vuln(getter(vuln_id))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            if row:
                # Stale-while-error: não rebaixa nem apaga um achado por indisponibilidade externa.
                details[vuln_id] = {
                    "severity": str(row["severity"] or "unknown"),
                    "cvss": float(row["cvss"] or 0),
                    "summary": str(row["summary"] or ""),
                    "fixed": str(row["fixed_version"] or ""),
                    "aliases": json.loads(row["aliases_json"] or "[]"),
                }
            continue
        details[vuln_id] = info
        conn.execute(
            "INSERT INTO app.vuln_osv_details(vuln_id,checked_at,severity,cvss,summary,fixed_version,aliases_json) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(vuln_id) DO UPDATE SET checked_at=excluded.checked_at,"
            "severity=excluded.severity,cvss=excluded.cvss,summary=excluded.summary,fixed_version=excluded.fixed_version,"
            "aliases_json=excluded.aliases_json",
            (vuln_id, received_at, info["severity"], float(info["cvss"] or 0), info["summary"][:200],
             info["fixed"], json.dumps(info["aliases"])),
        )
    return details


def _prune_states(tconn: Any, machine_id: int, keep: list[str]) -> None:
    if keep:
        placeholders = ",".join("%s" for _ in keep)
        tconn.execute(
            f"DELETE FROM monitoring_service_latest WHERE machine_id=%s AND service_name LIKE %s "
            f"AND service_name NOT IN ({placeholders})",
            [int(machine_id), "VULN%", *keep],
        )
        tconn.execute(
            f"DELETE FROM vuln_results WHERE machine_id=%s AND item_name NOT IN ({placeholders})",
            [int(machine_id), *keep],
        )
    else:
        tconn.execute("DELETE FROM monitoring_service_latest WHERE machine_id=%s AND service_name LIKE %s", (int(machine_id), "VULN%"))
        tconn.execute("DELETE FROM vuln_results WHERE machine_id=%s", (int(machine_id),))


# --------------------------------------------------------------------------- ingestão


def process_vuln_inventory(
    tconn: Any,
    conn: Any,
    machine_id: int,
    client_id: int,
    raw: Any,
    received_at: str,
    *,
    settings: dict[str, Any],
    current_is_newer: bool = True,
    querier: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
    getter: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Valida o inventário, consulta o OSV e devolve estados ``VULN ...``, alertas e eventos."""
    result: dict[str, Any] = {
        "states": {}, "alerts": [], "security_events": [], "messages": {}, "overall": "OK", "enabled": False,
        "crit": 0, "high": 0, "medium": 0, "low": 0, "vulns": 0, "packages": 0, "error": "",
    }
    ensure_vuln_schema(tconn)
    if not settings.get("vuln_enabled"):
        if current_is_newer:
            _prune_states(tconn, machine_id, [])
        return result
    inventory = _sanitize_inventory(raw)
    if inventory is None or not inventory["packages"]:
        if inventory is not None and inventory["error"] and current_is_newer:
            tconn.execute(
                "INSERT INTO vuln_runs(machine_id,client_id,received_at,agent_error) VALUES(%s,%s,%s,%s)",
                (int(machine_id), int(client_id), received_at, inventory["error"]),
            )
        return result
    result["enabled"] = True
    result["packages"] = len(inventory["packages"])
    ecosystem = ecosystem_for(inventory["distro"], inventory["release"])
    if not ecosystem:
        result["error"] = f"distribuição {inventory['distro'] or 'desconhecida'} {inventory['release']} sem base OSV"
        if current_is_newer:
            tconn.execute(
                "INSERT INTO vuln_runs(machine_id,client_id,received_at,distro,query_error) VALUES(%s,%s,%s,%s,%s)",
                (int(machine_id), int(client_id), received_at, inventory["distro"], result["error"]),
            )
        return result
    querier = querier or osv_query_batch
    getter = getter or osv_get_vuln
    collected_at = str(inventory["collected_at"] or "")
    duplicate_run = tconn.execute(
        "SELECT received_at FROM vuln_runs WHERE machine_id=%s AND collected_at=%s ORDER BY received_at DESC,id DESC LIMIT 1",
        (int(machine_id), collected_at),
    ).fetchone() if collected_at else None
    if duplicate_run and _within_window(str(duplicate_run["received_at"] or ""), received_at, 12):
        # Reavalia a cada 12h para incorporar novos dados OSV/KEV sem consultar por heartbeat.
        states = vuln_previous_states(tconn, machine_id, now=received_at)
        result["states"] = states
        result["overall"] = states.get(SUMMARY_ITEM, "OK")
        return result
    found, query_error = _lookup_findings(conn, ecosystem, inventory["packages"], received_at, querier)
    result["error"] = query_error
    if query_error:
        # Feed indisponível nunca equivale a inventário limpo: preserve itens e estado anteriores.
        states = vuln_previous_states(tconn, machine_id, now=received_at)
        result["states"] = states
        result["overall"] = states.get(SUMMARY_ITEM, "OK")
        if current_is_newer:
            tconn.execute(
                "INSERT INTO vuln_runs(machine_id,client_id,collected_at,received_at,distro,ecosystem,query_error) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s)",
                (int(machine_id), int(client_id), collected_at, received_at, inventory["distro"], ecosystem, query_error),
            )
        return result
    hits: list[dict[str, Any]] = []
    for pkg in inventory["packages"]:
        for vuln_id in found.get((pkg["name"], pkg["version"]), []):
            hits.append({"id": vuln_id, "package": pkg["name"], "version": pkg["version"]})
    details = _vuln_details(conn, [hit["id"] for hit in hits], received_at, getter)
    for hit in hits:
        info = details.get(hit["id"]) or {"severity": "unknown", "cvss": 0, "summary": "", "fixed": "", "aliases": []}
        hit.update(info)
    kev_ids = [hit["id"] for hit in hits] + [alias for hit in hits for alias in hit.get("aliases", [])]
    kev_matches = sca_kev.kev_matches(conn, kev_ids)
    for hit in hits:
        hit["kev"] = next((kev_matches[key] for key in [hit["id"], *hit.get("aliases", [])] if key in kev_matches), {})
    hits.sort(key=lambda hit: (-SEVERITY_RANK.get(hit["severity"], 2), -float(hit.get("cvss") or 0), hit["package"], hit["id"]))
    max_items = int(settings.get("vuln_max_items") or MAX_ITEMS)
    selected = hits[:min(MAX_ITEMS, max_items)]
    notify = bool(settings.get("notify", True))
    previous = {
        str(row["vuln_id"]): dict(row)
        for row in tconn.execute("SELECT * FROM vuln_results WHERE machine_id=%s", (int(machine_id),)).fetchall()
    }
    states: dict[str, str] = {}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for hit in hits:
        sev = "critical" if hit.get("kev") else (hit["severity"] if hit["severity"] in counts else "medium")
        counts[sev] += 1
    for hit in selected:
        status = "CRIT" if hit.get("kev") else STATUS_FOR.get(str(hit["severity"]), "WARN")
        alias = next((a for a in hit.get("aliases") or [] if str(a).startswith("CVE-")), "")
        label = alias or hit["id"]
        item_name = f"{NAME_PREFIX} [{label}] {hit['package']}"[:200]
        cvss = float(hit.get("cvss") or 0)
        summary = (
            f"{hit['package']} {hit['version']} afetado por {label} ({hit['severity']}, CVSS {cvss:.1f}); "
            f"{('corrigido em ' + hit['fixed']) if hit.get('fixed') else 'sem versão corrigida informada'}"
            f"{'; CISA KEV: exploração conhecida' if hit.get('kev') else ''}"
        )[:300]
        states[item_name] = status
        prev = previous.get(hit["id"])
        if current_is_newer:
            tconn.execute(
                """INSERT INTO vuln_results(machine_id,vuln_id,item_name,package,package_version,severity,cvss,fixed_version,
                       status,summary,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT(machine_id,vuln_id) DO UPDATE SET item_name=excluded.item_name,status=excluded.status,
                     severity=excluded.severity,cvss=excluded.cvss,fixed_version=excluded.fixed_version,
                     summary=excluded.summary,updated_at=excluded.updated_at""",
                (int(machine_id), hit["id"], item_name, hit["package"], hit["version"], hit["severity"], cvss,
                 hit.get("fixed") or "", status, summary, received_at),
            )
        if not notify:
            continue
        # Somente transição de estado gera evento/notificação; mudança de texto não.
        changed = prev is None or str(prev.get("status") or "") != status
        if changed:
            fingerprint = hashlib.sha256(f"vuln|{machine_id}|{hit['id']}|{hit['package']}".encode()).hexdigest()
            cur = tconn.execute(
                "INSERT INTO security_alert_events(machine_id,client_id,event_fingerprint,status,summary,metrics_json,created_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (int(machine_id), int(client_id), fingerprint, status, f"VULN {label} — {summary}"[:500],
                 json.dumps([{"name": "cve", "value": label}, {"name": "pacote", "value": hit["package"]},
                             {"name": "severidade", "value": hit["severity"]}, {"name": "cvss", "value": str(cvss)},
                             {"name": "corrigido_em", "value": hit.get("fixed") or ""}],
                            separators=(",", ":")), received_at),
            )
            row = cur.fetchone()
            result["security_events"].append({
                "id": int(row["id"]), "status": status, "summary": f"VULN {label} — {hit['package']}",
                "fingerprint": fingerprint,
                "item_name": item_name,
            })
            result["alerts"].append({
                "level": status,
                "code": f"sca_vuln_{status.lower()}:{label}",
                "message": summary,
                "category": "Vulnerabilidade (pacotes/CVE)",
                "item": f"{hit['package']} {hit.get('version') or ''} · {label}".strip(),
                "detail": str(summary or "")[:400],
                "suggestion": (f"CISA KEV: priorizar avaliação e atualizar {hit['package']} para {hit['fixed']} ou versão posterior." if hit.get("kev") and hit.get("fixed")
                               else f"CISA KEV: priorizar avaliação de mitigação para {label} e atualização de {hit['package']}." if hit.get("kev")
                               else f"Atualizar o pacote {hit['package']} para {hit['fixed']} ou versão posterior." if hit.get("fixed")
                               else f"Avaliar a correção/mitigação disponível para {label} e atualizar o pacote {hit['package']}."),
            })
        result["messages"][item_name] = summary
    crit_or_high = counts["critical"] + counts["high"]
    overall = "CRIT" if crit_or_high else ("WARN" if (counts["medium"] + counts["low"]) else "OK")
    summary_status = overall
    (
        f"{len(hits)} aviso(s) em {len(inventory['packages'])} pacote(s) · crítico {counts['critical']} · alto {counts['high']} · "
        f"médio {counts['medium']} · baixo {counts['low']}" + (" (lista limitada)" if len(hits) > len(selected) else "")
    )
    states[SUMMARY_ITEM] = summary_status
    if current_is_newer:
        tconn.execute(
            "INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,%s,%s,%s) "
            "ON CONFLICT(machine_id,service_name) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at",
            (int(machine_id), SUMMARY_ITEM, summary_status, received_at),
        )
        _prune_states(tconn, machine_id, list(states))
        tconn.execute(
            """INSERT INTO vuln_runs(machine_id,client_id,collected_at,received_at,distro,ecosystem,package_count,
                   vuln_count,crit_count,high_count,medium_count,low_count,query_error,agent_error)
               VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (int(machine_id), int(client_id), inventory["collected_at"], received_at, inventory["distro"], ecosystem,
             len(inventory["packages"]), len(hits), counts["critical"], counts["high"], counts["medium"],
             counts["low"], query_error, inventory["error"]),
        )
        tconn.execute(
            "DELETE FROM vuln_runs WHERE machine_id=%s AND id NOT IN "
            "(SELECT id FROM vuln_runs WHERE machine_id=%s ORDER BY received_at DESC, id DESC LIMIT %s)",
            (int(machine_id), int(machine_id), KEEP_RUNS),
        )
    result.update({
        "states": states, "overall": overall, "crit": counts["critical"], "high": counts["high"],
        "medium": counts["medium"], "low": counts["low"], "vulns": len(hits),
    })
    return result


# --------------------------------------------------------------------------- consultas (UI)


def vuln_previous_states(tconn: Any, machine_id: int, *, now: str = "") -> dict[str, str]:
    ensure_vuln_schema(tconn)
    rows = tconn.execute(
        "SELECT item_name, status FROM vuln_results WHERE machine_id=%s ORDER BY status DESC, item_name",
        (int(machine_id),),
    ).fetchall()
    states = {str(row["item_name"]): str(row["status"]) for row in rows}
    if states:
        states[SUMMARY_ITEM] = "CRIT" if any(s == "CRIT" for s in states.values()) else "WARN"
    if now and states:
        for name, status in states.items():
            tconn.execute(
                "INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,%s,%s,%s) "
                "ON CONFLICT(machine_id,service_name) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at",
                (int(machine_id), name, status, now),
            )
    return states


def vuln_machine_overview(tconn: Any, machine_id: int) -> dict[str, Any]:
    ensure_vuln_schema(tconn)
    run = tconn.execute(
        "SELECT * FROM vuln_runs WHERE machine_id=%s ORDER BY received_at DESC, id DESC LIMIT 1", (int(machine_id),)
    ).fetchone()
    rows = tconn.execute(
        "SELECT * FROM vuln_results WHERE machine_id=%s ORDER BY "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, "
        "package, vuln_id", (int(machine_id),),
    ).fetchall()
    return {"last_run": dict(run) if run else None, "results": [dict(row) for row in rows]}


def vuln_latest_runs(tconn: Any, machine_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not machine_ids:
        return {}
    ids = [int(mid) for mid in machine_ids][:5000]
    rows = tconn.execute(
        "SELECT DISTINCT ON (machine_id) * FROM vuln_runs WHERE machine_id IN (" + ",".join("%s" for _ in ids) + ") "
        "ORDER BY machine_id, received_at DESC, id DESC", ids,
    ).fetchall()
    return {int(row["machine_id"]): dict(row) for row in rows}


def prune_machine(tconn: Any, machine_id: int) -> None:
    """Remove itens de vulnerabilidades da máquina (quando a verificação é desligada)."""
    ensure_vuln_schema(tconn)
    _prune_states(tconn, machine_id, [])
