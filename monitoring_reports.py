# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Personalized Monitoring Reports (PDF A4) for Synapse Admin.

Supports the custom monitoring report modes:
1. client            — Full monitoring report for a specific client
2. machines          — All monitored machines (all accessible clients or filtered by client)
3. services          — All discovered/monitored services across machines
4. specific_services — Specific selected service(s) across every machine where they exist
5. specific_machines — Specific selected machine(s) with granular sections and period stats
6. sca_client / sca_machines / sca_controls — SCA security assessment (CIS): compliance per machine,
   pending checks with remediation, CIS Controls v8 compliance and assessment history
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from client_scope import client_selector_options
from server_time import format_server_datetime
from typing import Any

from telemetry import (
    effective_machine_status,
    ensure_monitoring_schema,
    format_bytes_human,
    format_hardware_disks_display,
    open_telemetry_db,
    resolve_critical_disk,
)
from monitoring_helpers import format_uptime as _format_uptime_short, proc_mem_pct as _proc_mem_pct

# Bound IN clauses to keep query parameter sets manageable.
_REPORT_QUERY_BATCH_SIZE = 500


def _id_batches(values: list[int], batch_size: int = _REPORT_QUERY_BATCH_SIZE):
    """Yield bounded slices for SQL IN clauses."""
    for start in range(0, len(values), batch_size):
        yield values[start:start + batch_size]


REPORT_WINDOW_OPTIONS = {
    "Última 1 hora": 1,
    "Últimas 6 horas": 6,
    "Últimas 24 horas": 24,
    "Últimos 7 dias": 24 * 7,
    "Últimos 30 dias": 24 * 30,
    "Últimos 60 dias": 24 * 60,
    "Últimos 120 dias": 24 * 120,
    "Últimos 365 dias": 24 * 365,
}

MONITORING_REPORT_MODES = {
    "client": "Por Cliente (visão completa da monitoração)",
    "machines": "Por Máquinas (todas as máquinas monitoradas)",
    "services": "Por Serviços (todos os serviços detectados)",
    "specific_services": "Serviços específicos em todas as máquinas em que existem",
    "specific_machines": "Máquinas específicas (relatório detalhado sob medida)",
}
SCA_REPORT_MODES = {
    "sca_client": "SCA — Avaliação de Segurança por Cliente (CIS)",
    "sca_machines": "SCA — Avaliação de Segurança de todas as máquinas",
    "sca_controls": "SCA — Conformidade por controle CIS Controls v8",
}
MONITORING_REPORT_MODES.update(SCA_REPORT_MODES)


def format_local_datetime(iso_str: str | None) -> str:
    """Format stored timestamps in the server's configured local timezone."""
    return format_server_datetime(iso_str)


def _extract_plugin_summary(payload: dict[str, Any], plugin_name: str) -> tuple[str, str]:
    for pl in (payload.get("local_plugins") or []):
        if isinstance(pl, dict) and str(pl.get("name", "")).strip().casefold() == plugin_name.casefold():
            return str(pl.get("status") or "OK").upper(), str(pl.get("summary") or "—")
    return "—", "Não coletado"


def load_monitoring_snapshot_for_reports(
    db_ctx,
    db_path,
    allowed_client_ids: set[int] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load scoped monitored machines and their latest telemetry in bounded queries."""
    regs: list[dict[str, Any]] = []
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        query = """
            SELECT ar.machine_id, ar.client_id, ar.status, ar.agent_uuid,
                   ar.last_seen_at, ar.interval_seconds, ar.offline_after_seconds,
                   ar.thresholds_json, ar.monitored_services_json, ar.monitoring_rules_json,
                   m.name AS machine_name, m.client_machine_number, m.ip_address,
                   m.operating_system, m.category AS machine_type,
                   COALESCE(NULLIF(c.company,''), c.name) AS client_label
            FROM agent_registrations ar
            JOIN machines m ON m.id = ar.machine_id
            JOIN clients c ON c.id = ar.client_id
        """
        if allowed_client_ids is None:
            regs = [dict(r) for r in conn.execute(
                query + " ORDER BY lower(COALESCE(NULLIF(c.company,''), c.name)), lower(m.name)"
            )]
        else:
            if not allowed_client_ids:
                return [], []
            for client_batch in _id_batches(sorted(allowed_client_ids)):
                ph = ",".join("%s" for _ in client_batch)
                regs.extend(dict(r) for r in conn.execute(
                    query + f" WHERE ar.client_id IN ({ph}) ORDER BY lower(COALESCE(NULLIF(c.company,''), c.name)), lower(m.name)",
                    client_batch,
                ))
            regs.sort(key=lambda r: (str(r["client_label"]).casefold(), str(r["machine_name"]).casefold()))

    machine_ids = [int(r["machine_id"]) for r in regs]
    latest_map: dict[int, dict[str, Any]] = {}
    hw_map: dict[int, dict[str, Any]] = {}
    snmp_rows: list[dict[str, Any]] = []
    if machine_ids:
        with open_telemetry_db(db_path) as tconn:
            for batch in _id_batches(machine_ids):
                ph = ",".join("%s" for _ in batch)
                for row in tconn.execute(
                    f"SELECT machine_id, collected_at, overall_status, cpu_percent, ram_percent, ram_used_bytes, ram_total_bytes, disk_max_percent, tcp_total, uptime_seconds, payload_json FROM telemetry_latest WHERE machine_id IN ({ph})",
                    batch,
                ):
                    latest_map[int(row["machine_id"])] = dict(row)
                for row in tconn.execute(
                    f"SELECT machine_id, manufacturer, model, serial_number, cpu_model, cpu_cores, cpu_threads, ram_total_bytes, os_name, os_version, disks_json FROM hardware_inventory WHERE machine_id IN ({ph})",
                    batch,
                ):
                    hw_map[int(row["machine_id"])] = dict(row)
                snmp_rows.extend(dict(row) for row in tconn.execute(
                    f"SELECT collector_machine_id, client_id, target_name, target_host, status, interfaces_up, interfaces_down, sys_uptime_seconds, collected_at FROM snmp_latest WHERE collector_machine_id IN ({ph}) ORDER BY lower(target_name)",
                    batch,
                ))

    now_dt = datetime.now(timezone.utc)
    enriched: list[dict[str, Any]] = []
    for reg in regs:
        mid = int(reg["machine_id"])
        latest = latest_map.get(mid)
        enriched.append({
            **reg,
            "latest": latest,
            "hardware": hw_map.get(mid),
            "effective_status": effective_machine_status(reg, latest, now_dt=now_dt),
        })
    return enriched, snmp_rows


def _load_period_stats(db_path, machine_ids: list[int], window_hours: int) -> dict[int, dict[str, Any]]:
    if not machine_ids:
        return {}
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=int(window_hours))).strftime("%Y-%m-%dT%H:%M:%SZ")
    out: dict[int, dict[str, Any]] = {}
    with open_telemetry_db(db_path) as tconn:
        for batch in _id_batches(machine_ids):
            ph = ",".join("%s" for _ in batch)
            rows = tconn.execute(
                f"""
                SELECT machine_id, COUNT(*) AS samples,
                       AVG(cpu_percent) AS avg_cpu, MAX(cpu_percent) AS max_cpu,
                       AVG(ram_percent) AS avg_ram, MAX(ram_percent) AS max_ram,
                       AVG(disk_max_percent) AS avg_disk, MAX(disk_max_percent) AS max_disk,
                       MAX(tcp_total) AS max_tcp
                FROM telemetry_samples
                WHERE machine_id IN ({ph}) AND collected_at >= %s
                GROUP BY machine_id
                """,
                [*batch, since_iso],
            )
            for r in rows:
                out[int(r["machine_id"])] = dict(r)
    return out


def _load_recent_events(db_path, machine_ids: list[int], window_hours: int, limit: int = 80) -> list[dict[str, Any]]:
    if not machine_ids or limit <= 0:
        return []
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=int(window_hours))).strftime("%Y-%m-%dT%H:%M:%SZ")
    candidates: list[dict[str, Any]] = []
    with open_telemetry_db(db_path) as tconn:
        for batch in _id_batches(machine_ids):
            ph = ",".join("%s" for _ in batch)
            rows = tconn.execute(
                f"""SELECT machine_id, created_at, previous_status, new_status, summary
                    FROM telemetry_events
                    WHERE machine_id IN ({ph}) AND created_at >= %s
                    ORDER BY created_at DESC LIMIT %s""",
                [*batch, since_iso, int(limit)],
            )
            candidates.extend(dict(r) for r in rows)
    candidates.sort(key=lambda e: str(e.get("created_at") or ""), reverse=True)
    return candidates[:int(limit)]


def collect_available_service_names(enriched: list[dict[str, Any]]) -> list[str]:
    """Return sorted unique service names discovered across all provided machines."""
    names: dict[str, str] = {}
    for m in enriched:
        latest = m.get("latest")
        if not latest:
            continue
        try:
            payload = json.loads(latest.get("payload_json") or "{}")
        except json.JSONDecodeError:
            continue
        for s in (payload.get("services") or []):
            if isinstance(s, dict) and s.get("name"):
                raw_n = str(s["name"]).strip()
                if raw_n and raw_n.casefold() not in names:
                    names[raw_n.casefold()] = raw_n
    return sorted(names.values(), key=str.casefold)


_SCA_STATUS_RANK = {"CRIT": 0, "WARN": 1, "UNKNOWN": 2, "OK": 3}


def sca_pending_rows(scoped_machines: list[dict[str, Any]], bundle: dict[str, Any],
                     guide: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
    """Verificações SCA com pendência (CRIT/WARN/não avaliadas), CRIT primeiro."""
    import security_sca as sca

    by_mid = {int(m["machine_id"]): m for m in scoped_machines}
    pending: list[dict[str, Any]] = []
    for mid, results in (bundle.get("results") or {}).items():
        machine = by_mid.get(int(mid))
        if machine is None:
            continue
        for res in results:
            status = str(res.get("status") or "UNKNOWN").upper()
            if status == "OK":
                continue
            pending.append({
                "machine_id": int(mid),
                "client": machine.get("client_label") or "—",
                "machine": f"ID{int(machine.get('client_machine_number') or 0):04d} · {machine.get('machine_name') or ''}".strip(),
                "rule_id": str(res.get("rule_id") or ""),
                "item": str(res.get("item_name") or res.get("rule_id") or ""),
                "status": status,
                "raw_status": str(res.get("raw_status") or status).upper(),
                "severity": str(res.get("severity") or "medium").lower(),
                "summary": str(res.get("summary") or "—")[:300],
                "recommendation": sca.rule_recommendation(guide, res.get("rule_id")) or "—",
            })
    pending.sort(key=lambda r: (_SCA_STATUS_RANK.get(r["status"], 9), str(r["client"]).casefold(),
                                str(r["machine"]).casefold(), r["rule_id"]))
    return pending


def aggregate_sca_controls(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrega linhas de ``sca_controls_report`` (máquina × controle) por controle CIS v8."""
    aggregate: dict[str, dict[str, Any]] = {}
    for row in rows or []:
        control = str(row.get("control") or "")
        if not control:
            continue
        bucket = aggregate.setdefault(control, {
            "control": control, "control_name": str(row.get("control_name") or ""), "machines": set(),
            "ok": 0, "warn": 0, "crit": 0, "unknown": 0, "total": 0,
        })
        bucket["machines"].add(row.get("machine_id"))
        for key in ("ok", "warn", "crit", "unknown", "total"):
            bucket[key] += int(row.get(key) or 0)

    def _sort_key(item: dict[str, Any]) -> list[int]:
        return [int(part) for part in str(item["control"]).split(".") if part.isdigit()]

    out: list[dict[str, Any]] = []
    for bucket in sorted(aggregate.values(), key=_sort_key):
        total = int(bucket["total"] or 0)
        out.append({
            "Controle": bucket["control"],
            "Controle CIS v8": bucket["control_name"] or "—",
            "Máquinas": len(bucket["machines"]),
            "OK": bucket["ok"],
            "Alerta": bucket["warn"],
            "Crítico": bucket["crit"],
            "Não avaliado": bucket["unknown"],
            "Conformidade": f"{int(round(100.0 * bucket['ok'] / total)) if total else 0}%",
        })
    return out


def _dedupe_sca_history(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Histórico sem repetições: uma linha por avaliação e uma por resultado distinto.

    Reenvios do mesmo resultado (ou duplicatas antigas gravadas antes do índice único)
    aparecem uma única vez; o título do relatório conta apenas as avaliações reais.
    """
    seen: set[tuple] = set()
    out: list[dict[str, Any]] = []
    for run in history:
        eval_key = (int(run.get("machine_id") or 0), str(run.get("evaluated_at") or ""))
        if eval_key in seen:
            continue
        # Resultado idêntico (mesma máquina, perfil e contagens) aparece uma vez só,
        # com a data mais recente: o histórico mostra apenas as avaliações que mudaram algo.
        content = (eval_key[0],) + tuple(
            str(run.get(k) or "") for k in ("profile", "score", "pass_count", "fail_count", "unknown_count", "overall")
        )
        if content in seen:
            continue
        seen.add(eval_key)
        seen.add(content)
        out.append(run)
    return out


def _sca_scope_label(scoped_machines: list[dict[str, Any]], client_id: int | None) -> str:
    if client_id is not None:
        return str(scoped_machines[0].get("client_label") or "Cliente") if scoped_machines else "Cliente (sem máquinas no escopo)"
    return "Todos os clientes acessíveis"


def _build_sca_report(*, mode: str, scoped_machines: list[dict[str, Any]], db_path, window_hours: int,
                      window_label: str, client_id: int | None = None, db_ctx=None) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Relatórios SCA (Avaliação de Segurança CIS) para o gerador de PDFs de monitoração."""
    import security_sca as sca

    mids = [int(m["machine_id"]) for m in scoped_machines]
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=int(window_hours))).strftime("%Y-%m-%dT%H:%M:%SZ")
    bundle: dict[str, Any] = {"latest": {}, "results": {}, "exceptions": {}, "history": []}
    control_rows: list[dict[str, Any]] | None = None
    controls_error = ""
    if mids:
        with open_telemetry_db(db_path) as tconn:
            bundle = sca.sca_report_bundle(tconn, mids, since_iso=since_iso)
            if db_ctx is not None:
                try:
                    with db_ctx() as conn:
                        control_rows = sca.sca_controls_report(tconn, conn, mids)
                except Exception as exc:  # noqa: BLE001 - relatório segue sem a seção de controles
                    control_rows = None
                    controls_error = str(exc)[:160]

    guide = sca.builtin_rule_guidance()
    exclude_map: dict[int, bool] = {}
    if db_ctx is not None and mids:
        try:
            with db_ctx() as conn:
                guide = sca.sca_rule_guidance(conn) or guide
                exclude_map = sca.host_exclude_sca_overall_map(conn, mids)
        except Exception:  # noqa: BLE001 - mantém orientação embutida e sem flag
            exclude_map = {}

    scope_label = _sca_scope_label(scoped_machines, client_id)
    title_suffix = {"sca_client": "Cliente", "sca_machines": "Máquinas", "sca_controls": "Conformidade CIS Controls v8"}.get(mode, "Avaliação")
    title = f"Relatório SCA — Segurança ({title_suffix}) — {scope_label}"

    latest = bundle.get("latest") or {}
    pending = sca_pending_rows(scoped_machines, bundle, guide)
    evaluated = [m for m in scoped_machines if int(m["machine_id"]) in latest]
    not_evaluated = len(scoped_machines) - len(evaluated)
    crit_n = sum(1 for r in pending if r["status"] == "CRIT")
    warn_n = sum(1 for r in pending if r["status"] == "WARN")
    unknown_n = sum(1 for r in pending if r["status"] not in ("CRIT", "WARN"))
    ok_n = sum(int(run.get("pass_count") or 0) for run in latest.values())
    total_n = ok_n + crit_n + warn_n + unknown_n
    avg_score = int(round(100.0 * ok_n / total_n)) if total_n else 0
    active_exceptions = sum(int(v or 0) for v in (bundle.get("exceptions") or {}).values())

    summary: list[str] = [
        f"Janela analisada: {window_label} (horário local do sistema)",
        f"Máquinas no escopo: {len(scoped_machines)} (com resultado SCA: {len(evaluated)} · sem resultado SCA: {not_evaluated})",
        f"Conformidade média (verificações OK ÷ avaliadas): {avg_score}% ({ok_n} OK · {crit_n} crítica{'s' if crit_n != 1 else ''} · {warn_n} alerta{'s' if warn_n != 1 else ''} · "
        f"{unknown_n} não avaliada{'s' if unknown_n != 1 else ''})",
        f"Exceções aprendidas/manuais ativas: {active_exceptions} (reduzem falsos positivos)",
    ]

    sections: list[dict[str, Any]] = []

    if mode != "sca_controls":
        summary_rows: list[list[str]] = []
        for m in sorted(scoped_machines, key=lambda x: (str(x.get("client_label") or "").casefold(), str(x.get("machine_name") or "").casefold())):
            mid = int(m["machine_id"])
            run = latest.get(mid)
            base = [
                m.get("client_label") or "—",
                f"ID{int(m.get('client_machine_number') or 0):04d} · {m.get('machine_name') or ''}",
                f"{m.get('operating_system') or '—'} / {m.get('machine_type') or '—'}",
            ]
            if not run:
                summary_rows.append(base + ["Sem avaliação SCA", "—", "—", "—", "—", "—", "—", "—"])
                continue
            machine_pending = [r for r in pending if r["machine_id"] == mid]
            overall_txt = str(run.get("overall") or "UNKNOWN")
            if str(run.get("error") or "").strip():
                overall_txt += f" (erro: {str(run['error']).strip()[:80]})"
            summary_rows.append(base + [
                format_local_datetime(run.get("evaluated_at")),
                str(run.get("profile") or "—").replace("+", ", "),
                f"{int(run.get('score') or 0)}%",
                str(int(run.get("pass_count") or 0)),
                str(sum(1 for r in machine_pending if r["status"] == "CRIT")),
                str(sum(1 for r in machine_pending if r["status"] == "WARN")),
                str(int(run.get("unknown_count") or 0)),
                overall_txt,
                str(int((bundle.get("exceptions") or {}).get(mid, 0))),
                "Não" if exclude_map.get(mid) else "Sim",
            ])
        sections.append({
            "title": "Resumo SCA por máquina (última avaliação)",
            "headers": ["Cliente", "Máquina", "SO / Tipo", "Última avaliação", "Perfis", "Conformidade", "OK",
                        "Críticas", "Alertas", "Não avaliadas", "Estado geral", "Exceções ativas",
                        "Conta na saúde do host"],
            "rows": summary_rows,
        })

        sections.append({
            "title": f"Verificações com pendência ({len(pending)}) — com recomendação da solução",
            "headers": ["Cliente", "Máquina", "Verificação", "ID da regra", "Severidade", "Estado", "Detalhe",
                        "Recomendação da solução"],
            "rows": [
                [r["client"], r["machine"], r["item"], r["rule_id"], r["severity"], r["status"], r["summary"],
                 r["recommendation"]]
                for r in pending[:1500]
            ],
        })
        if len(pending) > 1500:
            summary.append(f"A lista de pendências foi limitada às 1.500 primeiras (de {len(pending)}).")

    control_table = aggregate_sca_controls(control_rows or [])
    if mode == "sca_controls":
        if not control_table:
            summary.append("Nenhum vínculo regra → controle CIS v8 encontrado para as máquinas do escopo.")
    if control_table:
        names_by_mid = {int(m["machine_id"]): m for m in scoped_machines}
        detail_rows: list[list[str]] = []
        for row in control_rows or []:
            machine = names_by_mid.get(int(row.get("machine_id") or 0), {})
            detail_rows.append([
                machine.get("client_label") or "—",
                machine.get("machine_name") or f"ID {row.get('machine_id')}",
                str(row.get("control") or ""), str(row.get("control_name") or "—"),
                str(int(row.get("ok") or 0)), str(int(row.get("warn") or 0)), str(int(row.get("crit") or 0)),
                str(int(row.get("unknown") or 0)), f"{int(row.get('score') or 0)}%",
            ])
        sections.append({
            "title": "Conformidade por controle CIS Controls v8 (todas as máquinas)",
            "headers": ["Controle", "Controle CIS v8", "Máquinas", "OK", "Alerta", "Crítico", "Não avaliado", "Conformidade"],
            "rows": [[r["Controle"], r["Controle CIS v8"], str(r["Máquinas"]), str(r["OK"]), str(r["Alerta"]),
                      str(r["Crítico"]), str(r["Não avaliado"]), r["Conformidade"]] for r in control_table],
        })
        sections.append({
            "title": "Detalhe de conformidade por máquina × controle",
            "headers": ["Cliente", "Máquina", "Controle", "Controle CIS v8", "OK", "Alerta", "Crítico", "Não avaliado", "Conformidade"],
            "rows": detail_rows,
        })
    elif controls_error:
        summary.append(f"Seção de conformidade CIS indisponível: {controls_error}")

    if mode != "sca_controls":
        history = _dedupe_sca_history(bundle.get("history") or [])
        names_by_mid = {int(m["machine_id"]): m for m in scoped_machines}
        sections.append({
            "title": f"Histórico de avaliações SCA no período ({len(history)})",
            "headers": ["Data/Hora (Sistema)", "Cliente", "Máquina", "Perfis", "Conformidade", "OK", "Falhas",
                        "Não avaliadas", "Estado", "Duração"],
            "rows": [
                [
                    format_local_datetime(run.get("evaluated_at")),
                    (names_by_mid.get(int(run["machine_id"])) or {}).get("client_label", "—"),
                    (names_by_mid.get(int(run["machine_id"])) or {}).get("machine_name", f"ID {run['machine_id']}"),
                    str(run.get("profile") or "—").replace("+", ", "),
                    f"{int(run.get('score') or 0)}%",
                    str(int(run.get("pass_count") or 0)),
                    str(int(run.get("fail_count") or 0)),
                    str(int(run.get("unknown_count") or 0)),
                    str(run.get("overall") or "UNKNOWN"),
                    f"{int(run.get('duration_ms') or 0) / 1000.0:.1f} s",
                ]
                for run in history
            ],
        })

    return title, summary, sections


def build_monitoring_report_data(
    *,
    mode: str,
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    db_path,
    window_hours: int = 24,
    client_id: int | None = None,
    machine_ids: list[int] | None = None,
    service_names: list[str] | None = None,
    include_disks: bool = True,
    include_services: bool = True,
    include_processes: bool = True,
    include_security_updates: bool = True,
    include_hardware: bool = True,
    include_snmp: bool = True,
    include_events: bool = True,
    db_ctx=None,
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Build (title, summary_lines, sections) ready for build_report_artifacts()."""
    mode = str(mode or "machines").strip().lower()
    window_label = next((k for k, v in REPORT_WINDOW_OPTIONS.items() if v == window_hours), f"Últimas {window_hours}h")

    # Scope machines according to mode
    if mode in ("client", "sca_client") and client_id is not None:
        scoped_machines = [m for m in enriched if int(m["client_id"]) == int(client_id)]
        scoped_snmp = [s for s in snmp_rows if int(s["client_id"]) == int(client_id)]
    elif mode == "specific_machines":
        wanted_mids = {int(x) for x in (machine_ids or [])}
        scoped_machines = [m for m in enriched if int(m["machine_id"]) in wanted_mids]
        scoped_snmp = [s for s in snmp_rows if int(s["collector_machine_id"]) in wanted_mids]
    elif client_id is not None:
        scoped_machines = [m for m in enriched if int(m["client_id"]) == int(client_id)]
        scoped_snmp = [s for s in snmp_rows if int(s["client_id"]) == int(client_id)]
    else:
        scoped_machines = list(enriched)
        scoped_snmp = list(snmp_rows)

    scoped_mids = [int(m["machine_id"]) for m in scoped_machines]

    # --- MODES: SCA (avaliação de segurança CIS) ---
    if mode in SCA_REPORT_MODES:
        return _build_sca_report(
            mode=mode, scoped_machines=scoped_machines, db_path=db_path, window_hours=window_hours,
            window_label=window_label, client_id=client_id, db_ctx=db_ctx,
        )

    stats_map = _load_period_stats(db_path, scoped_mids, window_hours)
    by_mid = {int(m["machine_id"]): m for m in scoped_machines}

    status_counts = {"OK": 0, "WARN": 0, "CRIT": 0, "OFFLINE": 0, "PENDING": 0, "REVOKED": 0}
    for m in scoped_machines:
        st_c = m.get("effective_status", "OFFLINE")
        status_counts[st_c] = status_counts.get(st_c, 0) + 1

    sections: list[dict[str, Any]] = []
    summary: list[str] = [
        f"Janela analisada: {window_label} (horário local do sistema)",
        f"Máquinas monitoradas no escopo: {len(scoped_machines)} (OK: {status_counts['OK']} · Atenção: {status_counts['WARN']} · Críticas: {status_counts['CRIT']} · Offline: {status_counts['OFFLINE']})",
    ]

    # --- MODE: SPECIFIC SERVICES ACROSS ALL MACHINES WHERE THEY EXIST ---
    if mode == "specific_services":
        wanted_svcs = [str(s).strip() for s in (service_names or []) if str(s).strip()]
        wanted_cf = {s.casefold() for s in wanted_svcs}
        title = "Relatório de Monitoramento — Serviços Específicos"
        summary.insert(0, f"Serviços selecionados: {', '.join(wanted_svcs) if wanted_svcs else 'Nenhum'}")

        matched_rows: list[list[str]] = []
        per_service_counts: dict[str, dict[str, int]] = {s: {"total": 0, "active": 0, "down": 0} for s in wanted_svcs}
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            crit_d = resolve_critical_disk(latest, m.get("monitoring_rules_json"))
            for svc in (payload.get("services") or []):
                if not isinstance(svc, dict):
                    continue
                sname = str(svc.get("name") or "").strip()
                if not sname or (wanted_cf and sname.casefold() not in wanted_cf):
                    continue
                s_status = str(svc.get("status") or "unknown").lower()
                is_active = s_status in ("running", "active", "ok")
                canon = next((w for w in wanted_svcs if w.casefold() == sname.casefold()), sname)
                bucket = per_service_counts.setdefault(canon, {"total": 0, "active": 0, "down": 0})
                bucket["total"] += 1
                if is_active:
                    bucket["active"] += 1
                else:
                    bucket["down"] += 1
                matched_rows.append([
                    sname,
                    str(svc.get("category") or "Geral"),
                    "ATIVO" if is_active else s_status.upper(),
                    m["client_label"],
                    f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}",
                    m.get("ip_address") or "—",
                    m["effective_status"],
                    f"CPU {latest['cpu_percent']:.1f}% · RAM {latest['ram_percent']:.1f}% · Disco ({crit_d['mountpoint']}) {crit_d['percent']:.1f}%",
                    format_local_datetime(latest.get("collected_at")),
                ])

        summary.append(f"Ocorrências encontradas: {len(matched_rows)} instância(s) em máquinas monitoradas")
        sections.append({
            "title": "Resumo por serviço selecionado",
            "headers": ["Serviço", "Máquinas onde existe", "Ativos", "Parados / com falha", "Disponibilidade"],
            "rows": [
                [
                    svc_k,
                    str(cnt["total"]),
                    str(cnt["active"]),
                    str(cnt["down"]),
                    f"{(cnt['active'] / cnt['total'] * 100.0):.1f}%" if cnt["total"] else "0.0%",
                ]
                for svc_k, cnt in per_service_counts.items()
            ],
        })
        sections.append({
            "title": "Todas as máquinas onde os serviços selecionados existem",
            "headers": ["Serviço", "Categoria", "Estado", "Cliente", "Máquina", "IP", "Saúde Host", "Recursos (Disco crítico)", "Última coleta"],
            "rows": matched_rows,
        })
        return title, summary, sections

    # --- MODE: ALL SERVICES ---
    if mode == "services":
        client_lbl = scoped_machines[0]["client_label"] if (client_id is not None and scoped_machines) else "Todos os clientes acessíveis"
        title = f"Relatório de Monitoramento — Serviços ({client_lbl})"
        svc_rows: list[list[str]] = []
        active_cnt, down_cnt = 0, 0
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            monitored_set = {str(s).casefold() for s in json.loads(m.get("monitored_services_json") or "[]")}
            for svc in (payload.get("services") or []):
                if not isinstance(svc, dict) or not svc.get("name"):
                    continue
                sname = str(svc["name"]).strip()
                s_status = str(svc.get("status") or "unknown").lower()
                is_active = s_status in ("running", "active", "ok")
                if is_active:
                    active_cnt += 1
                else:
                    down_cnt += 1
                svc_rows.append([
                    m["client_label"],
                    f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}",
                    sname,
                    str(svc.get("category") or "Geral"),
                    "Sim" if sname.casefold() in monitored_set else "Auto",
                    "ATIVO" if is_active else s_status.upper(),
                    format_local_datetime(latest.get("collected_at")),
                ])
        summary.append(f"Serviços listados: {len(svc_rows)} (Ativos: {active_cnt} · Inativos/Falha: {down_cnt})")
        sections.append({
            "title": "Serviços monitorados e detectados nas máquinas",
            "headers": ["Cliente", "Máquina", "Serviço", "Categoria", "Crítico", "Estado", "Última coleta"],
            "rows": svc_rows,
        })
        return title, summary, sections

    # --- MODES: CLIENT, MACHINES, SPECIFIC_MACHINES ---
    if mode == "client":
        c_lbl = scoped_machines[0]["client_label"] if scoped_machines else "Cliente"
        title = f"Relatório de Monitoramento — Cliente: {c_lbl}"
    elif mode == "specific_machines":
        title = f"Relatório de Monitoramento — Máquinas Específicas ({len(scoped_machines)})"
    else:
        c_lbl = scoped_machines[0]["client_label"] if (client_id is not None and scoped_machines) else "Todos os clientes"
        title = f"Relatório de Monitoramento — Máquinas ({c_lbl})"

    # Section 1: Machines overview + period averages/peaks + critical disk legend
    overview_rows: list[list[str]] = []
    for m in scoped_machines:
        mid = int(m["machine_id"])
        latest = m.get("latest")
        st_rec = stats_map.get(mid)
        if latest:
            crit_d = resolve_critical_disk(latest, m.get("monitoring_rules_json"))
            avg_txt = (
                f"CPU {st_rec['avg_cpu']:.1f}% (pico {st_rec['max_cpu']:.1f}%) · RAM {st_rec['avg_ram']:.1f}% (pico {st_rec['max_ram']:.1f}%)"
                if st_rec and st_rec.get("samples")
                else "Sem amostras no período"
            )
            overview_rows.append([
                m["client_label"],
                f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}",
                m.get("ip_address") or "—",
                m["effective_status"],
                f"{latest['cpu_percent']:.1f}%",
                f"{latest['ram_percent']:.1f}% ({format_bytes_human(latest.get('ram_used_bytes', 0))}/{format_bytes_human(latest.get('ram_total_bytes', 0))})",
                f"{crit_d['percent']:.1f}% [{crit_d['mountpoint']}]",
                avg_txt,
                _format_uptime_short(latest.get("uptime_seconds")),
                format_local_datetime(latest.get("collected_at")),
            ])
        else:
            overview_rows.append([
                m["client_label"],
                f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}",
                m.get("ip_address") or "—",
                m["effective_status"],
                "—", "—", "—", "Sem telemetria", "—", "—",
            ])
    sections.append({
        "title": "Resumo de Máquinas Monitoradas e Estatísticas do Período",
        "headers": ["Cliente", "Máquina", "IP", "Estado", "CPU Atual", "RAM Atual", "Disco Crítico", f"Média/Pico ({window_label})", "Uptime", "Última coleta"],
        "rows": overview_rows,
    })

    if include_security_updates:
        sec_rows: list[list[str]] = []
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            upd_st, upd_sum = _extract_plugin_summary(payload, "Synapse: OS Updates & Reboot")
            sec_st, sec_sum = _extract_plugin_summary(payload, "Synapse: Security Logs")
            ntp_st, ntp_sum = _extract_plugin_summary(payload, "Synapse: NTP / Clock Sync")
            sec_rows.append([
                m["client_label"],
                m["machine_name"],
                f"[{upd_st}] {upd_sum}",
                f"[{sec_st}] {sec_sum}",
                f"[{ntp_st}] {ntp_sum}",
            ])
        sections.append({
            "title": "Atualizações Pendentes, Logs de Segurança e Saúde Nativa Synapse",
            "headers": ["Cliente", "Máquina", "Atualizações & Reboot", "Logs de Segurança", "NTP / Relógio"],
            "rows": sec_rows,
        })

    if include_disks:
        disk_rows: list[list[str]] = []
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            crit_d = resolve_critical_disk(latest, m.get("monitoring_rules_json"))
            for d in (payload.get("disks") or []):
                if not isinstance(d, dict):
                    continue
                mp = str(d.get("mountpoint") or d.get("device") or "%s")
                is_crit = "Sim" if mp == crit_d["mountpoint"] else "Não"
                disk_rows.append([
                    m["client_label"],
                    m["machine_name"],
                    mp,
                    str(d.get("device") or "—"),
                    str(d.get("fstype") or "—"),
                    format_bytes_human(d.get("used_bytes", 0)),
                    format_bytes_human(d.get("total_bytes", 0)),
                    f"{float(d.get('percent') or 0):.1f}%",
                    is_crit,
                ])
        sections.append({
            "title": "Discos e Partições Monitorados",
            "headers": ["Cliente", "Máquina", "Partição", "Dispositivo", "FS", "Usado", "Total", "Uso %", "Disco Crítico"],
            "rows": disk_rows,
        })

    if include_services:
        svc_rows = []
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            for svc in (payload.get("services") or [])[:40]:
                if not isinstance(svc, dict) or not svc.get("name"):
                    continue
                s_st = str(svc.get("status") or "unknown").lower()
                svc_rows.append([
                    m["client_label"],
                    m["machine_name"],
                    str(svc["name"]),
                    str(svc.get("category") or "Geral"),
                    "ATIVO" if s_st in ("running", "active", "ok") else s_st.upper(),
                ])
        sections.append({
            "title": "Serviços Monitorados por Máquina",
            "headers": ["Cliente", "Máquina", "Serviço", "Categoria", "Estado"],
            "rows": svc_rows,
        })

    if include_processes:
        proc_rows: list[list[str]] = []
        for m in scoped_machines:
            latest = m.get("latest")
            if not latest:
                continue
            payload = json.loads(latest.get("payload_json") or "{}")
            top_mem = ((payload.get("processes") or {}).get("top_memory")) or []
            for p in top_mem[:8]:
                if not isinstance(p, dict):
                    continue
                proc_rows.append([
                    m["client_label"],
                    m["machine_name"],
                    str(p.get("pid") or "—"),
                    str(p.get("name") or "—"),
                    f"{_proc_mem_pct(p):.2f}%",
                    format_bytes_human(p.get("rss_bytes", 0)),
                    f"{float(p.get('cpu_percent') or 0):.2f}%",
                ])
        sections.append({
            "title": "Top Processos por Memória (Snapshot Atual)",
            "headers": ["Cliente", "Máquina", "PID", "Processo", "RAM %", "RAM (RSS)", "CPU %"],
            "rows": proc_rows,
        })

    if include_hardware:
        hw_rows: list[list[str]] = []
        for m in scoped_machines:
            hw = m.get("hardware")
            if not hw:
                continue
            hw_disks = format_hardware_disks_display(json.loads(hw.get("disks_json") or "[]"))
            disks_txt = "; ".join(
                f"{d.get('mountpoint') or d.get('device')}: {d.get('total_bytes')}" for d in hw_disks
            ) or "—"
            hw_rows.append([
                m["client_label"],
                m["machine_name"],
                f"{hw.get('manufacturer', '')} {hw.get('model', '')}".strip() or "—",
                f"{(hw.get('cpu_model') or '—')[:42]} ({hw.get('cpu_cores', 0)}c/{hw.get('cpu_threads', 0)}t)",
                format_bytes_human(hw.get("ram_total_bytes", 0)),
                f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip() or "—",
                disks_txt,
                hw.get("serial_number") or "—",
            ])
        sections.append({
            "title": "Inventário de Hardware e Discos (tamanhos em MB/GB/TB)",
            "headers": ["Cliente", "Máquina", "Modelo", "CPU", "RAM Total", "SO", "Discos (Capacidade)", "Serial"],
            "rows": hw_rows,
        })

    if include_snmp and scoped_snmp:
        snmp_pdf_rows: list[list[str]] = []
        for s in scoped_snmp:
            col = by_mid.get(int(s["collector_machine_id"]), {})
            snmp_pdf_rows.append([
                s["target_name"],
                s["target_host"],
                s["status"],
                col.get("machine_name", "—"),
                f"{s.get('interfaces_up', 0)} UP / {s.get('interfaces_down', 0)} DOWN",
                _format_uptime_short(s.get("sys_uptime_seconds")),
                format_local_datetime(s.get("collected_at")),
            ])
        sections.append({
            "title": "Dispositivos SNMP Monitorados",
            "headers": ["Dispositivo", "Host / IP", "Estado", "Agente Coletor", "Interfaces", "Uptime", "Última coleta"],
            "rows": snmp_pdf_rows,
        })

    if include_events:
        ev_list = _load_recent_events(db_path, scoped_mids, window_hours, limit=60)
        ev_rows = [
            [
                format_local_datetime(e.get("created_at")),
                (by_mid.get(int(e["machine_id"])) or {}).get("client_label", "—"),
                (by_mid.get(int(e["machine_id"])) or {}).get("machine_name", f"#{e['machine_id']}"),
                e.get("previous_status") or "Inicial",
                e.get("new_status") or "—",
                e.get("summary") or "—",
            ]
            for e in ev_list
        ]
        sections.append({
            "title": f"Histórico de Eventos e Alertas ({window_label})",
            "headers": ["Data/Hora (Sistema)", "Cliente", "Máquina", "Anterior", "Novo estado", "Resumo"],
            "rows": ev_rows,
        })

    return title, summary, sections


def render_monitoring_reports_ui(
    st,
    *,
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    clients: list,
    company_label,
    db_path,
    build_report_pdf_fn,
    audit_event,
    report_company_name: str = "",
    report_logo_bytes: bytes | None = None,
    custom_report_title: str = "",
    key_prefix: str = "mon_rep",
    db_ctx=None,
) -> None:
    """Render interactive custom monitoring report builder and PDF download."""
    st.markdown("#### Relatórios Personalizados de Monitoração (PDF A4)")
    st.caption(
        "Gere relatórios em PDF com os dados reais coletados pelos agentes (CPU, RAM, disco crítico com legenda, "
        "serviços, top processos, atualizações pendentes, logs de segurança, inventário de hardware e SNMP). "
        "Inclui também os relatórios de **Avaliação de Segurança (SCA · CIS)**: conformidade por máquina, "
        "verificações com pendência e recomendação da solução, conformidade por controle CIS Controls v8 e "
        "histórico das avaliações no período."
    )
    if not enriched:
        st.info("Nenhuma máquina monitorada disponível no seu escopo para gerar relatório.")
        return

    c1, c2 = st.columns([2.2, 1.4])
    mode = c1.selectbox(
        "Tipo de relatório de monitoração",
        list(MONITORING_REPORT_MODES.keys()),
        format_func=lambda k: MONITORING_REPORT_MODES[k],
        key=f"{key_prefix}_mode", persist_state="page",
    )
    is_sca = mode in SCA_REPORT_MODES
    win_lbl = c2.selectbox(
        "Período de análise (estatísticas e eventos)" if not is_sca else "Período de análise (histórico SCA)",
        list(REPORT_WINDOW_OPTIONS.keys()),
        index=2,
        key=f"{key_prefix}_window", persist_state="page",
    )
    window_hours = REPORT_WINDOW_OPTIONS[win_lbl]

    sel_client_id: int | None = None
    sel_machine_ids: list[int] = []
    sel_services: list[str] = []

    client_map = client_selector_options(clients)

    if mode in ("client", "sca_client"):
        if not client_map:
            st.warning("Nenhum cliente disponível.")
            return
        sel_c_lbl = st.selectbox("Selecione o cliente", list(client_map.keys()), key=f"{key_prefix}_client_req", persist_state="page")
        sel_client_id = client_map[sel_c_lbl]
    elif mode in ("machines", "services", "sca_machines", "sca_controls"):
        opt_clients = {"Todos os clientes acessíveis": None, **client_map}
        sel_c_lbl = st.selectbox("Filtrar por cliente (opcional)", list(opt_clients.keys()), key=f"{key_prefix}_client_opt", persist_state="page")
        sel_client_id = opt_clients[sel_c_lbl]
    elif mode == "specific_services":
        opt_clients = {"Todos os clientes acessíveis": None, **client_map}
        sel_c_lbl = st.selectbox("Escopo de clientes", list(opt_clients.keys()), key=f"{key_prefix}_svc_client_opt", persist_state="page")
        sel_client_id = opt_clients[sel_c_lbl]
        pool = [m for m in enriched if sel_client_id is None or int(m["client_id"]) == sel_client_id]
        avail_svcs = collect_available_service_names(pool)
        if not avail_svcs:
            st.warning("Nenhum serviço foi reportado pelos agentes neste escopo ainda.")
        sel_services = st.multiselect(
            "Selecione um ou mais serviços específicos (lista todas as máquinas onde existem)",
            avail_svcs,
            default=avail_svcs[:1] if avail_svcs else [],
            key=f"{key_prefix}_spec_svcs", persist_state="page",
        )
        manual_svc = st.text_input(
            "Ou informe nomes adicionais de serviços separados por vírgula (opcional)",
            value="",
            placeholder="ex.: postgresql, nginx, sshd",
            key=f"{key_prefix}_spec_svcs_manual", persist_state="page",
        )
        for extra in manual_svc.split(","):
            if extra.strip() and extra.strip() not in sel_services:
                sel_services.append(extra.strip())
    elif mode == "specific_machines":
        mach_map = {
            f"{m['client_label']} · ID{int(m['client_machine_number']):04d} · {m['machine_name']} [{m['effective_status']}]": int(m["machine_id"])
            for m in enriched
        }
        chosen_lbls = st.multiselect(
            "Selecione uma ou mais máquinas específicas",
            list(mach_map.keys()),
            default=list(mach_map.keys())[:1],
            key=f"{key_prefix}_spec_machines", persist_state="page",
        )
        sel_machine_ids = [mach_map[l] for l in chosen_lbls]

    inc_disks = inc_svcs = inc_procs = inc_sec = inc_hw = inc_snmp = inc_ev = True
    if mode in ("client", "machines", "specific_machines") and not is_sca:
        st.markdown("**Seções a incluir no PDF:**")
        o1, o2, o3, o4 = st.columns(4)
        inc_disks = o1.checkbox("Discos e partições", value=True, key=f"{key_prefix}_inc_disks", persist_state="page")
        inc_svcs = o2.checkbox("Serviços", value=True, key=f"{key_prefix}_inc_svcs", persist_state="page")
        inc_procs = o3.checkbox("Top processos (RAM/CPU)", value=True, key=f"{key_prefix}_inc_procs", persist_state="page")
        inc_sec = o4.checkbox("Atualizações e Logs de Segurança", value=True, key=f"{key_prefix}_inc_sec", persist_state="page")
        o5, o6, o7, _ = st.columns(4)
        inc_hw = o5.checkbox("Inventário de hardware", value=True, key=f"{key_prefix}_inc_hw", persist_state="page")
        inc_snmp = o6.checkbox("Dispositivos SNMP", value=True, key=f"{key_prefix}_inc_snmp", persist_state="page")
        inc_ev = o7.checkbox("Histórico de eventos", value=True, key=f"{key_prefix}_inc_ev", persist_state="page")

    title_override = st.text_input(
        "Título personalizado deste relatório (opcional)",
        value=custom_report_title,
        placeholder="Deixe vazio para usar o título automático",
        key=f"{key_prefix}_custom_title", persist_state="page",
    )

    can_build = True
    if mode == "specific_services" and not sel_services:
        can_build = False
        st.info("Selecione ou informe ao menos um serviço para gerar o relatório.")
    elif mode == "specific_machines" and not sel_machine_ids:
        can_build = False
        st.info("Selecione ao menos uma máquina para gerar o relatório.")

    pdf_state_key = f"{key_prefix}_pdf_bytes"
    fname_state_key = f"{key_prefix}_pdf_name"

    gen_label = "Gerar relatório SCA de segurança (PDF)" if is_sca else "Gerar relatório de monitoração (PDF)"
    if st.button(gen_label, type="primary", disabled=not can_build, key=f"{key_prefix}_gen_btn"):
        try:
            auto_title, summary_lines, sections = build_monitoring_report_data(
                mode=mode,
                enriched=enriched,
                snmp_rows=snmp_rows,
                db_path=db_path,
                window_hours=window_hours,
                client_id=sel_client_id,
                machine_ids=sel_machine_ids,
                service_names=sel_services,
                include_disks=inc_disks,
                include_services=inc_svcs,
                include_processes=inc_procs,
                include_security_updates=inc_sec,
                include_hardware=inc_hw,
                include_snmp=inc_snmp,
                include_events=inc_ev,
                db_ctx=db_ctx,
            )
            eff_title = title_override.strip() or auto_title
            if title_override.strip() and title_override.strip() != auto_title:
                summary_lines.insert(0, f"Tipo de relatório: {auto_title}")
            pdf_bytes = build_report_pdf_fn(eff_title, summary_lines, sections, report_company_name, report_logo_bytes)
            safe_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", eff_title).strip("_").lower() or "relatorio_monitoramento"
            st.session_state[pdf_state_key] = pdf_bytes
            st.session_state[fname_state_key] = f"{safe_slug}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            audit_event("GENERATE_MONITORING_REPORT", "report", eff_title, {
                "mode": mode,
                "window_hours": window_hours,
                "client_id": sel_client_id,
                "machines_count": len(sel_machine_ids),
                "services": sel_services[:20],
            })
            st.success("Relatório de monitoração gerado com sucesso.")
        except Exception as exc:
            st.error(f"Erro ao gerar relatório de monitoração: {exc}")

    if st.session_state.get(pdf_state_key):
        st.download_button(
            "Baixar relatório SCA de segurança (PDF)" if is_sca else "Baixar relatório de monitoração (PDF)",
            data=st.session_state[pdf_state_key],
            file_name=st.session_state[fname_state_key],
            mime="application/pdf",
            key=f"{key_prefix}_dl_btn",
        )
