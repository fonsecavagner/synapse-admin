# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Personalized Monitoring Reports (PDF A4) for Synapse Admin.

Supports five custom monitoring report modes:
1. client            — Full monitoring report for a specific client
2. machines          — All monitored machines (all accessible clients or filtered by client)
3. services          — All discovered/monitored services across machines
4. specific_services — Specific selected service(s) across every machine where they exist
5. specific_machines — Specific selected machine(s) with granular sections and period stats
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
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Build (title, summary_lines, sections) ready for build_report_artifacts()."""
    mode = str(mode or "machines").strip().lower()
    window_label = next((k for k, v in REPORT_WINDOW_OPTIONS.items() if v == window_hours), f"Últimas {window_hours}h")

    # Scope machines according to mode
    if mode == "client" and client_id is not None:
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
) -> None:
    """Render interactive custom monitoring report builder and PDF download."""
    st.markdown("#### Relatórios Personalizados de Monitoração (PDF A4)")
    st.caption(
        "Gere relatórios em PDF com os dados reais coletados pelos agentes (CPU, RAM, disco crítico com legenda, "
        "serviços, top processos, atualizações pendentes, logs de segurança, inventário de hardware e SNMP)."
    )
    if not enriched:
        st.info("Nenhuma máquina monitorada disponível no seu escopo para gerar relatório.")
        return

    c1, c2 = st.columns([2.2, 1.4])
    mode = c1.selectbox(
        "Tipo de relatório de monitoração",
        list(MONITORING_REPORT_MODES.keys()),
        format_func=lambda k: MONITORING_REPORT_MODES[k],
        key=f"{key_prefix}_mode",
    )
    win_lbl = c2.selectbox(
        "Período de análise (estatísticas e eventos)",
        list(REPORT_WINDOW_OPTIONS.keys()),
        index=2,
        key=f"{key_prefix}_window",
    )
    window_hours = REPORT_WINDOW_OPTIONS[win_lbl]

    sel_client_id: int | None = None
    sel_machine_ids: list[int] = []
    sel_services: list[str] = []

    client_map = client_selector_options(clients)

    if mode == "client":
        if not client_map:
            st.warning("Nenhum cliente disponível.")
            return
        sel_c_lbl = st.selectbox("Selecione o cliente", list(client_map.keys()), key=f"{key_prefix}_client_req")
        sel_client_id = client_map[sel_c_lbl]
    elif mode in ("machines", "services"):
        opt_clients = {"Todos os clientes acessíveis": None, **client_map}
        sel_c_lbl = st.selectbox("Filtrar por cliente (opcional)", list(opt_clients.keys()), key=f"{key_prefix}_client_opt")
        sel_client_id = opt_clients[sel_c_lbl]
    elif mode == "specific_services":
        opt_clients = {"Todos os clientes acessíveis": None, **client_map}
        sel_c_lbl = st.selectbox("Escopo de clientes", list(opt_clients.keys()), key=f"{key_prefix}_svc_client_opt")
        sel_client_id = opt_clients[sel_c_lbl]
        pool = [m for m in enriched if sel_client_id is None or int(m["client_id"]) == sel_client_id]
        avail_svcs = collect_available_service_names(pool)
        if not avail_svcs:
            st.warning("Nenhum serviço foi reportado pelos agentes neste escopo ainda.")
        sel_services = st.multiselect(
            "Selecione um ou mais serviços específicos (lista todas as máquinas onde existem)",
            avail_svcs,
            default=avail_svcs[:1] if avail_svcs else [],
            key=f"{key_prefix}_spec_svcs",
        )
        manual_svc = st.text_input(
            "Ou informe nomes adicionais de serviços separados por vírgula (opcional)",
            value="",
            placeholder="ex.: postgresql, nginx, sshd",
            key=f"{key_prefix}_spec_svcs_manual",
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
            key=f"{key_prefix}_spec_machines",
        )
        sel_machine_ids = [mach_map[l] for l in chosen_lbls]

    inc_disks = inc_svcs = inc_procs = inc_sec = inc_hw = inc_snmp = inc_ev = True
    if mode in ("client", "machines", "specific_machines"):
        st.markdown("**Seções a incluir no PDF:**")
        o1, o2, o3, o4 = st.columns(4)
        inc_disks = o1.checkbox("Discos e partições", value=True, key=f"{key_prefix}_inc_disks")
        inc_svcs = o2.checkbox("Serviços", value=True, key=f"{key_prefix}_inc_svcs")
        inc_procs = o3.checkbox("Top processos (RAM/CPU)", value=True, key=f"{key_prefix}_inc_procs")
        inc_sec = o4.checkbox("Atualizações e Logs de Segurança", value=True, key=f"{key_prefix}_inc_sec")
        o5, o6, o7, _ = st.columns(4)
        inc_hw = o5.checkbox("Inventário de hardware", value=True, key=f"{key_prefix}_inc_hw")
        inc_snmp = o6.checkbox("Dispositivos SNMP", value=True, key=f"{key_prefix}_inc_snmp")
        inc_ev = o7.checkbox("Histórico de eventos", value=True, key=f"{key_prefix}_inc_ev")

    title_override = st.text_input(
        "Título personalizado deste relatório (opcional)",
        value=custom_report_title,
        placeholder="Deixe vazio para usar o título automático",
        key=f"{key_prefix}_custom_title",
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

    if st.button("Gerar relatório de monitoração (PDF)", type="primary", disabled=not can_build, key=f"{key_prefix}_gen_btn"):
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
            "Baixar relatório de monitoração (PDF)",
            data=st.session_state[pdf_state_key],
            file_name=st.session_state[fname_state_key],
            mime="application/pdf",
            key=f"{key_prefix}_dl_btn",
        )
