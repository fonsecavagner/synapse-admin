# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Interactive Monitoring, Configurable estilo Grade Dashboards, Mapa Maps, SNMP & Asymmetric Agent Keys UI."""
from __future__ import annotations
from ui_labels import (NAV_MONITORING, FILTER_ALL, label_func, DASH_TYPE_GRID, DASH_TYPE_MAP, DASH_TYPE_OPTIONS, DASH_TYPE_LABELS,
                       PAIR_MODE_AGENT, PAIR_MODE_SNMP, PAIR_MODE_OPTIONS, PAIR_MODE_LABELS)

import html
import hashlib
import json
import logging
import re
import time
import uuid
import secrets
from datetime import datetime, timedelta, UTC
from collections.abc import Callable
from typing import Any
from collections.abc import Sequence

import plotly.graph_objects as go

from agent_release import find_agent_release_asset, load_agent_release
from agent_downloads import available_agent_assets, render_agent_downloads_ui
from dashboard_components import get_dashboard_grid_component, get_dashboard_map_component
from client_dashboard import FULLSCREEN_ASPECT_RATIOS
from client_dashboard_ui import render_client_dashboard
from monitoring_filter import (
    ALL_CLIENTS_LABEL,
    GLOBAL_FILTER_KEY,
    STATUS_FILTER_OPTIONS,
    client_filter_options,
    filter_monitoring_snapshot,
    load_user_client_filter,
    monitored_client_labels,
    monitoring_counts_by_client,
    monitoring_status_counts,
    normalize_host_status,
    resolve_client_filter,
    save_user_client_filter,
    status_code,
    status_label,
    unified_monitoring_hosts,
)
from monitoring_reports import render_monitoring_reports_ui
from monitoring_ticket_bridge import apply_monitoring_transition
from monitoring_helpers import format_uptime as _format_uptime, proc_mem_pct as _proc_mem_pct
from client_scope import client_selector_label, client_selector_options
from monitoring_check_ui import render_rest_api_checks_ui
from monitoring_discovery_ui import discovery_host_pairs, filter_discovered_entities, filter_unmonitored_entities
from monitoring_behavior_ui import render_behavior_rules_expander
from monitoring_ops_ui import (
    render_interactive_graph_expander,
    render_maintenance_tab,
    render_my_graphs_tab,
    render_native_checks_catalog_expander,
    render_parameters_expander,
    render_problems_tab,
    render_sla_report,
    render_threshold_rules_expander,
)
from sca_ui import render_sca_admin_panel, render_sca_machine_panel, sca_machine_summary
from server_time import format_server_datetime, parse_timestamp, server_now, server_now_iso
from monitoring_notifications import (
    clear_pending_monitoring_notifications,
    duplicate_pending_notification_ids,
    DEFAULT_MONITORING_ALERT_CONFIG,
    dispatch_monitoring_alerts,
    list_available_telegram_configs,
    load_monitoring_alert_config,
    load_smtp_config,
    resolve_monitoring_alert_config,
    save_monitoring_alert_config,
    snmp_generic_item_rule_key,
)
from telemetry import (
    AGENT_INTERVAL_LABELS,
    AGENT_INTERVAL_OPTIONS,
    BUILTIN_SYNAPSE_PLUGIN_TEMPLATES,
    BUILTIN_MIB_TEMPLATES,
    CUSTOM_CHART_STYLES,
    DEFAULT_INTERVAL_SECONDS,
    DEFAULT_OFFLINE_AFTER_SECONDS,
    RULE_SEVERITIES,
    SNMP_V3_AUTH_PROTOCOLS,
    SNMP_V3_PRIV_PROTOCOLS,
    SNMP_V3_SECURITY_LEVELS,
    SNMP_VERSIONS,
    SNMP_DASHBOARD_FIELDS,
    SNMP_DEVICE_DASHBOARD_PRESETS,
    SNMP_DEVICE_TYPES,
    MACHINE_DASHBOARD_FIELDS,
    MACHINE_DASHBOARD_DEFAULT_FIELDS,
    SYSTEM_METRIC_CATALOG,
    VALID_PLUGIN_INTERPRETERS,
    VALID_PLUGIN_OS,
    WIDGET_TYPES,
    apply_builtin_plugin_thresholds,
    build_default_grid_layout,
    acquire_client_dashboard_edit_lock,
    get_client_dashboard_edit_lock,
    load_client_dashboard_draft,
    release_client_dashboard_edit_lock,
    recompute_latest_overall_status,
    save_client_dashboard_draft,
    acknowledge_security_alert_event,
    cancel_agent_update_request,
    configure_machine_monitoring,
    deactivate_orphan_snmp_targets,
    create_client_dashboard,
    decrypt_snmp_targets,
    delete_agent_plugin,
    delete_client_dashboard,
    delete_mib_profile,
    discover_client_monitoring_items,
    effective_machine_status,
    ensure_monitoring_schema,
    format_bytes_human,
    smart_item_name,
    format_hardware_disks_display,
    get_plugin_machine_ids,
    get_snmp_dashboard_preferences,
    get_machine_dashboard_preferences,
    save_machine_dashboard_preferences,
    list_agent_plugins,
    list_client_dashboards,
    list_discovered_entities,
    list_machines_requiring_agent_pairing,
    list_monitored_machines,
    list_security_alert_events,
    list_snmp_collector_agents,
    list_mib_profiles,
    remove_inactive_snmp_messages,
    prune_discovered_entities,
    resolve_effective_collector_snmp_targets_batch,
    normalize_dashboard_layout,
    normalize_monitoring_rules,
    normalize_snmp_monitoring_policy,
    normalize_map_markers,
    normalize_thresholds,
    limit_breached,
    metric_direction,
    open_telemetry_db,
    ensure_telemetry_schema,
    parse_mib_file,
    provision_agent_registration,
    bulk_request_agent_updates,
    plan_agent_update_targets,
    reissue_agent_enrollment,
    request_agent_update,
    resolve_critical_disk,
    resolve_effective_collector_snmp_targets,
    sanitize_snmp_targets_for_agent,
    revoke_agent_keys,
    set_plugin_machines,
    set_discovered_entity_status,
    save_snmp_dashboard_preferences,
    set_machine_monitoring_panels_visible,
    scan_machines_with_monitoring_flags,
    update_agent_policy,
    update_client_dashboard,
    update_machine_monitoring_preferences,
    upsert_agent_plugin,
    upsert_mib_profile,
    validate_background_image,
    validate_agent_plugin_script,
)
from plugin_security import list_agent_plugin_scan_events, scan_agent_plugin_content

STATUS_META = {
    "OK": ("Saudável", "#22C55E", "#14532D"),
    "WARN": ("Atenção", "#F59E0B", "#78350F"),
    "CRIT": ("Crítico", "#EF4444", "#7F1D1D"),
    "OFFLINE": ("Offline", "#94A3B8", "#334155"),
    "PENDING": ("Aguardando pareamento", "#3B82F6", "#1E3A8A"),
    "REVOKED": ("Chave revogada", "#A855F7", "#581C87"),
}

WINDOW_OPTIONS = {
    "Última 1 hora": 1,
    "Últimas 6 horas": 6,
    "Últimas 24 horas": 24,
    "Últimos 7 dias": 24 * 7,
    "Últimos 30 dias": 24 * 30,
    "Últimos 60 dias": 24 * 60,
    "Últimos 120 dias": 24 * 120,
    "Últimos 365 dias": 24 * 365,
}

ROTATION_OPTIONS = (10, 15, 30, 60, 120, 300)
_MONITORING_LOAD_LOGGER = logging.getLogger(__name__)


def _build_non_ok_cause_rows(
    alerts: Any,
    collected_at: Any,
    previous_alerts: Any = None,
    since_by_code: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Return only current WARN/CRIT causes, describing the specific item that failed.

    ``previous_alerts`` (alerts of the previous collection) marks the items that changed in this
    collection; ``since_by_code`` (code → formatted time) tells since when an unchanged item has
    been in its current state.
    """
    if not isinstance(alerts, list):
        return []
    rank = {"CRIT": 2, "WARN": 1}
    previous_levels: dict[str, str] = {}
    if isinstance(previous_alerts, list):
        previous_levels = {
            str(item.get("code") or item.get("message") or "").casefold(): str(item.get("level") or "").upper()
            for item in previous_alerts if isinstance(item, dict)
        }
    since_by_code = since_by_code or {}
    rows = []
    for alert in alerts:
        if not isinstance(alert, dict) or str(alert.get("level") or "").upper() not in rank:
            continue
        level = str(alert.get("level")).upper()
        code = str(alert.get("code") or "").strip()
        if isinstance(previous_alerts, list):
            key = (code or str(alert.get("message") or "")).casefold()
            old_level = previous_levels.get(key)
            if old_level is None:
                situation = "Mudou nesta coleta (entrou em WARN/CRIT)"
            elif old_level != level:
                situation = f"Mudou nesta coleta ({old_level} → {level})"
            elif key in since_by_code:
                situation = f"Desde {since_by_code[key]}"
            else:
                situation = "Já estava na coleta anterior"
        else:
            situation = ""
        rows.append({
            "Estado": level,
            "Categoria": str(alert.get("category") or "Geral"),
            "Item específico": str(alert.get("item") or code.replace(":", " · ") or "Condição de monitoração"),
            "Detalhe / resultado": str(alert.get("detail") or alert.get("message") or "Resultado sem detalhe informado."),
            "Situação": situation,
            "Ação sugerida": str(alert.get("suggestion") or ""),
            "Coletado em (hora do sistema)": _format_local_datetime(collected_at),
        })
    rows.sort(key=lambda r: (-rank.get(r["Estado"], 0), r["Categoria"].casefold(), r["Item específico"].casefold()))
    return rows[:150]


def machine_state_reasons(
    effective_status: Any,
    latest: dict[str, Any] | None,
    *,
    max_items: int = 8,
) -> dict[str, Any]:
    """Resumo do motivo do estado atual, exibido no topo do detalhe da máquina.

    Usa a mesma última coleta do painel: alertas CRIT antes de WARN, com item
    específico, detalhe e ação sugerida; alertas de SCA ficam contados à parte
    (o detalhe completo está no menu de SCA).
    """
    status = normalize_host_status(effective_status)
    result: dict[str, Any] = {
        "status": status,
        "label": status_label(status),
        "headline": "",
        "last_collection": "",
        "items": [],
        "sca_count": 0,
    }
    if not latest:
        result["headline"] = "Sem telemetria recebida ainda; o motivo aparecerá após a primeira coleta."
        return result
    result["last_collection"] = _format_local_datetime(latest.get("collected_at"))
    alerts = _decode_alerts_json(latest.get("alerts_json"))
    sca = [a for a in alerts if _is_sca_alert(a)]
    main = [a for a in alerts if not _is_sca_alert(a)]
    result["sca_count"] = len(sca)
    rank = {"CRIT": 0, "WARN": 1}
    reasons = [a for a in main if str(a.get("level") or "").upper() in rank]
    reasons.sort(key=lambda a: (rank[str(a.get("level")).upper()], str(a.get("category") or "").casefold(), str(a.get("item") or a.get("code") or "").casefold()))
    for alert in reasons[:max_items]:
        level = str(alert.get("level") or "").upper()
        code = str(alert.get("code") or "").strip()
        result["items"].append({
            "Estado": status_label(level),
            "Item específico": str(alert.get("item") or code.replace(":", " · ") or alert.get("category") or "Condição monitorada"),
            "Detalhe / resultado": str(alert.get("detail") or alert.get("message") or "Sem detalhe informado."),
            "Ação sugerida": str(alert.get("suggestion") or ""),
        })
    crit_count = sum(1 for a in reasons if str(a.get("level")).upper() == "CRIT")
    warn_count = len(reasons) - crit_count
    sca_note = f" · SCA: {len(sca)} achado(s) de segurança no menu de SCA" if sca else ""
    if status == "OFFLINE":
        result["headline"] = f"Máquina offline: sem coleta recente (última em {result['last_collection']}).{sca_note}"
    elif status == "PENDING":
        result["headline"] = "Aguardando pareamento: o agente ainda não concluiu a negociação de chave."
    elif status == "REVOKED":
        result["headline"] = "Chave revogada: gere uma nova negociação para a máquina voltar a enviar telemetria."
    elif crit_count or warn_count:
        parts = []
        if crit_count:
            parts.append(f"{crit_count} item(ns) crítico(s)")
        if warn_count:
            parts.append(f"{warn_count} item(ns) em atenção")
        result["headline"] = "Motivo do estado: " + " e ".join(parts) + f" na última coleta ({result['last_collection']}).{sca_note}"
    else:
        result["headline"] = f"Sem alertas ativos: itens monitorados em OK na última coleta ({result['last_collection']}).{sca_note}"
    return result


def _decode_alerts_json(raw: Any) -> list[dict[str, Any]]:
    try:
        data = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def _state_since_map(samples: list[dict[str, Any]]) -> dict[str, str]:
    """code → formatted time of the first consecutive collection in which it is present.

    ``samples`` is in ascending order (oldest first); the last sample is the current collection.
    """
    since: dict[str, str] = {}
    if not samples:
        return since
    last = samples[-1]
    current_codes = {str(a.get("code") or "").casefold() for a in _decode_alerts_json(last.get("alerts_json"))}
    current_codes.discard("")
    for code in current_codes:
        needle = '"code":"' + code
        start = last
        for sample in reversed(samples[:-1]):
            if needle in str(sample.get("alerts_json") or "").lower():
                start = sample
            else:
                break
        since[code] = _format_local_datetime(start.get("collected_at"))
    return since


def _state_change_rows(events: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Flatten ``changes_json`` of the state transitions into one row per affected item."""
    rows = []
    for event in events:
        changes = _decode_alerts_json(event.get("changes_json"))
        for change in changes:
            rows.append({
                "Data/Hora (Sistema)": _format_local_datetime(event.get("created_at")),
                "Transição": str(change.get("transition") or ""),
                "Estado": str(change.get("level") or ""),
                "Categoria": str(change.get("category") or "Geral"),
                "Item específico": str(change.get("item") or change.get("code") or ""),
                "Detalhe / resultado": str(change.get("detail") or change.get("message") or ""),
                "Ação sugerida": str(change.get("suggestion") or ""),
            })
    return rows[:400]


def _log_monitoring_load_metrics(duration_seconds: float, registration_count: int, snmp_count: int) -> None:
    """Log aggregate load duration and cardinalities only; never include identifiers or payloads."""
    _MONITORING_LOAD_LOGGER.info(
        "monitoring_data_load duration_seconds=%.6f registration_count=%d snmp_count=%d",
        max(0.0, float(duration_seconds)),
        max(0, int(registration_count)),
        max(0, int(snmp_count)),
    )


def _is_sca_alert(alert: Any) -> bool:
    """SCA alerts use codes like ``sca_crit:<rule>`` and live inside the SCA expander."""
    return isinstance(alert, dict) and str(alert.get("code") or "").lower().startswith("sca_")


def _sca_alerts_from_latest(latest: Any) -> list[dict[str, Any]]:
    """Return the SCA alerts stored in the latest telemetry row (never raises)."""
    if not isinstance(latest, dict):
        return []
    try:
        alerts = json.loads(latest.get("alerts_json") or "[]")
    except (TypeError, ValueError):
        return []
    return [alert for alert in alerts if _is_sca_alert(alert)]


def _detail_machine_label(item: dict[str, Any]) -> str:
    """Label used by 'Selecione a máquina' (also used to preselect a collector from SNMP shortcuts)."""
    return (
        f"{item['client_label']} · ID{int(item['client_machine_number']):04d} · "
        f"{item['machine_name']} [{item['effective_status']}]"
    )


def _render_snmp_target_expanders(st_module: Any, kind_entries: dict[str, dict[str, Any]], render_editor) -> None:
    """Modo 'Dispositivos SNMP': um drop/down (expander) por alvo SNMP do cliente filtrado.

    Cada alvo tem o próprio painel e a própria configuração; o administrador abre somente os que
    quiser. As chaves dos widgets são únicas por coletor + alvo. ``snmp_editor_open_entry`` (pedido
    de abertura por outro botão da tela) abre aquele alvo no próximo render.
    """
    open_entry = st_module.session_state.pop("snmp_editor_open_entry", None)
    for entry_key, entry in kind_entries.items():
        digest = hashlib.sha256(str(entry_key).encode("utf-8")).hexdigest()[:12]
        with st_module.expander(entry["label"], expanded=(entry_key == open_entry),
                                key=f"snmp_target_expander_{digest}"):
            render_editor(entry)


def _build_agent_editor_machine_entries(
    management_enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    selected_client: str | None = None,
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Build scoped editor choices for registered agents and their monitored SNMP targets."""
    collector_by_id = {int(machine["machine_id"]): machine for machine in management_enriched}
    client_labels = {str(machine.get("client_label") or "Cliente") for machine in management_enriched}
    for snmp_row in snmp_rows:
        collector = collector_by_id.get(int(snmp_row.get("collector_machine_id") or 0))
        if collector:
            client_labels.add(str(collector.get("client_label") or "Cliente"))

    entries: dict[str, dict[str, Any]] = {}
    for machine in management_enriched:
        client_label = str(machine.get("client_label") or "Cliente")
        if selected_client is not None and client_label != selected_client:
            continue
        machine_id = int(machine["machine_id"])
        entries[f"agent:{machine_id}"] = {
            "kind": "agent", "machine_id": machine_id,
            "label": f"{client_label} · {machine['machine_name']} · Agente · {machine['effective_status']}",
        }
    for snmp_row in snmp_rows:
        collector_id = int(snmp_row.get("collector_machine_id") or 0)
        collector = collector_by_id.get(collector_id)
        if not collector:
            continue
        client_label = str(collector.get("client_label") or "Cliente")
        if selected_client is not None and client_label != selected_client:
            continue
        target_name = str(snmp_row.get("target_name") or snmp_row.get("target_host") or "Dispositivo SNMP")
        target_host = str(snmp_row.get("target_host") or "")
        target_identity = str(snmp_row.get("id") or f"{target_name.casefold()}:{target_host.casefold()}")
        entries[f"snmp:{collector_id}:{target_identity}"] = {
            "kind": "snmp", "machine_id": collector_id, "snmp": snmp_row,
            "label": f"{client_label} · {target_name} ({target_host}) · SNMP via {collector.get('machine_name')} · {str(snmp_row.get('status') or 'UNKNOWN').upper()}",
        }
    return sorted(client_labels, key=str.casefold), entries


_BULK_AGENT_UPDATE_FEEDBACK_KEY = "monitoring_bulk_agent_update_feedback"


def _reset_snmp_target_widgets(state: Any, collector_id: int, target_name: str, target_host: str) -> None:
    """Remove o estado das chaves do editor do alvo SNMP (botão Cancelar): os widgets voltam aos valores salvos."""
    name_digest = hashlib.sha256(target_name.encode()).hexdigest()[:10]
    marker = f"_{int(collector_id)}_"
    for key in list(state.keys()):
        if not isinstance(key, str):
            continue
        if key.startswith("snmp_host_") and key.endswith(name_digest):
            state.pop(key, None)
        elif key.startswith("snmp_item_") and marker in key:
            state.pop(key, None)


def _next_local_machine_number(conn: Any, client_id: int) -> int:
    used = {row[0] for row in conn.execute("SELECT client_machine_number FROM machines WHERE client_id=%s AND client_machine_number IS NOT NULL", (int(client_id),))}
    for number in range(1, 10000):
        if number not in used:
            return number
    raise ValueError("Este cliente já atingiu o limite de 9.999 máquinas cadastradas.")


def _render_snmp_target_registration(st, *, management_enriched, selected_client, fernet, db_ctx, audit_event, user) -> None:
    """Cadastro de um novo alvo SNMP (máquina monitorada via SNMP por um agente coletor)."""
    from sca_catalog import MACHINE_CATEGORIES

    collectors = [m for m in management_enriched if m.get("snmp_enabled")]
    if selected_client:
        scoped = [m for m in collectors if str(m.get("client_label") or "").casefold() == str(selected_client).casefold()]
        collectors = scoped or collectors
    with st.container(border=True):
        st.markdown("**Cadastrar alvo SNMP**")
        st.caption("Cria uma máquina do cliente do agente coletor monitorada via SNMP. Depois de salva, o alvo ganha entrada individual em 'Máquina monitorada' para itens, thresholds, edição e remoção. As credenciais são enviadas cifradas.")
        if not collectors:
            st.warning("Nenhum agente com coleta SNMP habilitada. Habilite a coleta SNMP em um agente antes de cadastrar o alvo.")
            _snmp_new_target_actions(st)
            return
        collector_ids = [int(m["machine_id"]) for m in collectors]
        labels = {int(m["machine_id"]): f"{m.get('client_label') or 'Cliente'} · {m.get('machine_name') or m['machine_id']}" for m in collectors}
        c1, c2 = st.columns([1.3, 1], vertical_alignment="bottom")
        collector_id = c1.selectbox("Agente coletor", collector_ids, format_func=lambda mid: labels[mid], key="snmp_new_collector", persist_state="page")
        name = c2.text_input("Nome do dispositivo", max_chars=100, key="snmp_new_name", persist_state="page")
        c3, c4, c5 = st.columns([3, 1, 1.6], vertical_alignment="bottom")
        host = c3.text_input("IP ou hostname do dispositivo", max_chars=255, key="snmp_new_host", persist_state="page")
        port = c4.number_input("Porta", min_value=1, max_value=65535, value=161, step=1, key="snmp_new_port", persist_state="page")
        default_category = "Outro"
        category = c5.selectbox("Categoria da máquina", MACHINE_CATEGORIES, index=MACHINE_CATEGORIES.index(default_category), key="snmp_new_category", persist_state="page")
        version = st.selectbox("Versão SNMP", list(SNMP_VERSIONS), index=list(SNMP_VERSIONS).index("v2c") if "v2c" in SNMP_VERSIONS else 1, key="snmp_new_version", persist_state="page")
        cfg: dict[str, Any] = {"name": name.strip(), "host": host.strip(), "port": int(port), "version": version}
        if version in ("v1", "v2c"):
            cfg["community"] = st.text_input("Community SNMP", type="password", key="snmp_new_community", persist_state="page")
        else:
            v1, v2 = st.columns(2, vertical_alignment="bottom")
            cfg["v3_username"] = v1.text_input("Usuário SNMPv3", max_chars=64, key="snmp_new_v3_user", persist_state="page")
            sec = v2.selectbox("Nível de segurança", list(SNMP_V3_SECURITY_LEVELS), index=list(SNMP_V3_SECURITY_LEVELS).index("authPriv") if "authPriv" in SNMP_V3_SECURITY_LEVELS else 0, key="snmp_new_v3_sec", persist_state="page")
            cfg["v3_security_level"] = sec
            if sec != "noAuthNoPriv":
                a1, a2, a3 = st.columns(3, vertical_alignment="bottom")
                cfg["v3_auth_protocol"] = a1.selectbox("Protocolo autenticação", list(SNMP_V3_AUTH_PROTOCOLS), key="snmp_new_v3_auth", persist_state="page")
                cfg["v3_auth_password"] = a2.text_input("Senha autenticação", type="password", key="snmp_new_v3_authp", persist_state="page")
                if sec == "authPriv":
                    cfg["v3_priv_protocol"] = a3.selectbox("Protocolo privacidade", list(SNMP_V3_PRIV_PROTOCOLS), index=1 if len(SNMP_V3_PRIV_PROTOCOLS) > 1 else 0, key="snmp_new_v3_priv", persist_state="page")
                    cfg["v3_priv_password"] = st.text_input("Senha privacidade", type="password", key="snmp_new_v3_privp", persist_state="page")
        saved, cancelled = _snmp_new_target_actions(st)
        if cancelled:
            for key in [k for k in st.session_state.keys() if isinstance(k, str) and k.startswith("snmp_new_") and k != "snmp_new_target_open"]:
                st.session_state.pop(key, None)
            st.session_state["snmp_new_target_open"] = False
            st.rerun()
        if saved:
            if not name.strip():
                st.error("Informe o nome do dispositivo.")
            elif not host.strip():
                st.error("Informe o IP ou hostname do dispositivo.")
            else:
                try:
                    with db_ctx() as conn:
                        owner = conn.execute("SELECT client_id FROM machines WHERE id=%s", (int(collector_id),)).fetchone()
                        if not owner:
                            raise ValueError("Agente coletor não encontrado.")
                        machine_number = _next_local_machine_number(conn, int(owner["client_id"]))
                        row = conn.execute(
                            "INSERT INTO machines(client_id,client_machine_number,name,hostname,category,operating_system,ip_address,created_at) "
                            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                            (int(owner["client_id"]), machine_number, name.strip(), "", category, "SNMP", host.strip(), server_now_iso()),
                        ).fetchone()
                        new_machine_id = int(row["id"])
                        configure_machine_monitoring(
                            conn, new_machine_id, monitoring_mode="snmp", fernet=fernet,
                            snmp_collector_machine_id=int(collector_id), snmp_config=cfg,
                            actor_username=str(user.get("username") or ""),
                        )
                    audit_event("CREATE_SNMP_TARGET", "machine", new_machine_id, {"collector_machine_id": int(collector_id), "name": name.strip(), "version": version})
                    for key in [k for k in st.session_state.keys() if isinstance(k, str) and k.startswith("snmp_new_") and k != "snmp_new_target_open"]:
                        st.session_state.pop(key, None)
                    st.session_state["snmp_new_target_open"] = False
                    st.success(f"Alvo SNMP '{name.strip()}' cadastrado. O coletor receberá a configuração no próximo contato.")
                    st.rerun()
                except (ValueError, TypeError, KeyError) as exc:
                    st.error(f"Não foi possível cadastrar o alvo SNMP: {exc}")


def _snmp_new_target_actions(st) -> tuple[bool, bool]:
    b1, b2, _b3 = st.columns([1.4, 1, 3], vertical_alignment="bottom", gap="small")
    saved = b1.button("Cadastrar alvo SNMP", key="snmp_new_target_save", type="primary", width="stretch")
    cancelled = b2.button("Cancelar", key="snmp_new_target_cancel", width="stretch")
    return saved, cancelled


def _render_bulk_agent_update_controls(
    st: Any,
    *,
    management_enriched: list[dict[str, Any]],
    selected_client: str | None,
    agent_release: dict[str, Any],
    db_ctx: Callable[[], Any],
    audit_event: Callable[..., Any],
    user: dict[str, Any],
) -> None:
    """Admin-only bulk request: queues the published release for every eligible agent in scope."""
    scope_label = selected_client or "todos os clientes"
    release_version = str(agent_release.get("version") or "")
    if not agent_release.get("available") or not release_version:
        st.caption("Atualização em lote indisponível: nenhum release de agente publicado no servidor.")
        return
    scoped = [
        machine for machine in management_enriched
        if selected_client is None or str(machine.get("client_label") or "Cliente") == selected_client
    ]
    try:
        plan = plan_agent_update_targets(
            scoped, release_version,
            lambda goos, arch: bool(find_agent_release_asset(goos, arch)),
        )
    except ValueError as exc:
        st.warning(str(exc))
        return
    eligible = plan["eligible"]
    skipped = plan["skipped"]

    feedback = st.session_state.get(_BULK_AGENT_UPDATE_FEEDBACK_KEY)
    if isinstance(feedback, dict) and feedback.get("scope") == scope_label:
        requested_count = len(feedback.get("requested") or [])
        failed_rows = list(feedback.get("failed") or [])
        if requested_count:
            st.success(
                f"{requested_count} pedido(s) de atualização para {feedback.get('version')} registrados em "
                f"{feedback.get('at')} · {scope_label}. Cada agente busca o binário autenticado no próximo contato, "
                "preservando chaves e config.json."
            )
        if failed_rows:
            st.warning(f"{len(failed_rows)} agente(s) não receberam o pedido.")
        detail_rows = [
            {"Máquina": row.get("machine_name"), "Resultado": "Pedido registrado", "Motivo": "—"}
            for row in feedback.get("requested") or []
        ] + [
            {"Máquina": row.get("machine_name"), "Resultado": "Não enviado", "Motivo": row.get("reason") or "—"}
            for row in failed_rows
        ]
        if detail_rows:
            with st.expander(f"Detalhes da última atualização em lote ({len(detail_rows)} agente(s))", expanded=False):
                st.dataframe(detail_rows, width="stretch", hide_index=True)

    btn_col, chk_col = st.columns([1.15, 3.85], vertical_alignment="center")
    confirm_label = (
        f"Confirmo atualizar {len(eligible)} agente(s) de {scope_label} para a versão {release_version} no próximo contato"
    )
    confirm = chk_col.checkbox(
        confirm_label,
        key=f"monitoring_bulk_agent_update_confirm_{release_version}_{len(eligible)}",
        disabled=not eligible,
        help="Somente agentes ativos, conectados, com binário publicado para o SO/arquitetura e sem pedido pendente entram no lote.", persist_state="page",
    )
    clicked = btn_col.button(
        "Atualizar todos os agentes",
        key="monitoring_bulk_agent_update_button",
        type="primary",
        disabled=not (eligible and confirm),
        width="stretch",
    )
    summary = f"{len(eligible)} agente(s) elegível(is) agora"
    if skipped:
        summary += f" · {len(skipped)} fora do lote"
    st.caption(summary + ".")
    if skipped:
        with st.expander(f"Agentes fora do lote ({len(skipped)})", expanded=False):
            st.dataframe(
                [{"Máquina": row["machine_name"], "Motivo": row["reason"]} for row in skipped],
                width="stretch", hide_index=True,
            )
    if not clicked or not eligible:
        return
    try:
        with db_ctx() as conn:
            result = bulk_request_agent_updates(
                conn, eligible, target_version=release_version,
                actor_username=str(user.get("username") or "admin"),
            )
    except Exception:
        logging.getLogger(__name__).exception("bulk_agent_update_failed scope=%s", scope_label)
        st.error("Não foi possível registrar os pedidos de atualização em lote. Nenhum pedido parcial deve ser considerado; verifique o log do servidor.")
        return
    names = {int(row["machine_id"]): row["machine_name"] for row in eligible}
    feedback = {
        "scope": scope_label,
        "version": release_version,
        "at": format_server_datetime(server_now()),
        "requested": [{"machine_name": names.get(int(r["machine_id"]), r["machine_id"])} for r in result["requested"]],
        "failed": list(result["failed"]),
    }
    st.session_state[_BULK_AGENT_UPDATE_FEEDBACK_KEY] = feedback
    try:
        audit_event("REQUEST_AGENT_UPDATE_BULK", "monitoring", scope_label, {
            "scope": scope_label,
            "target_version": release_version,
            "requested_machine_ids": [int(r["machine_id"]) for r in result["requested"]],
            "failed": [{"machine_id": int(r["machine_id"]), "reason": str(r.get("reason") or "")[:200]} for r in result["failed"]],
        })
    except Exception:
        logging.getLogger(__name__).exception("bulk_agent_update_audit_failed scope=%s", scope_label)
    st.rerun()


def _build_notification_rule_item_options(
    discovered_catalog: list[dict[str, Any]],
    scope: str,
    selected_host_id: int,
    snmp_target_lookup: dict[tuple[int, str], dict[str, Any]],
    selected_host_ids: set[int] | None = None,
    selected_snmp_targets: set[tuple[int, str, str]] | None = None,
) -> tuple[dict[str, str], dict[str, list[str]], dict[str, str]]:
    """Build rule choices and stored keys; All-host choices are generic by item name."""
    selected_host_ids = {int(value) for value in (selected_host_ids or set())}
    options: dict[str, str] = {}
    storage_keys: dict[str, list[str]] = {}
    stored_to_option: dict[str, str] = {}
    for entry in discovered_catalog:
        mid = int(entry.get("machine_id") or 0)
        if selected_host_ids and mid not in selected_host_ids:
            continue
        if selected_host_id and mid != int(selected_host_id):
            continue
        category = str(entry.get("category") or "")
        if scope == "item":
            if category.startswith("snmp_") or not mid:
                continue
            source_key = str(entry.get("source_key") or "")
            if category == "system_metric":
                item_key = {
                    "cpu_percent": "metric|cpu", "ram_percent": "metric|ram",
                    "tcp_total": "metric|tcp",
                }.get(source_key, f"metric|{source_key}")
            elif category == "disk":
                item_key = f"disk|{source_key}"
            elif category == "service":
                item_key = f"service|{source_key}"
            elif category == "process":
                item_key = f"process|{source_key.split('|', 1)[0]}"
            elif category == "local_plugin":
                item_key = f"plugin|{source_key}"
            elif category == "local_plugin_metric":
                item_key = f"plugin|{source_key.split('::', 1)[0]}"
            elif category == "net_interface":
                item_key = f"network|{source_key}"
            else:
                continue
            host_scoped = bool(selected_host_id or selected_host_ids)
            option_key = f"host|{mid}|{item_key}" if host_scoped else item_key
            display_parts = [str(entry.get("category_label") or category), str(entry.get("item_name") or source_key)]
            if host_scoped:
                display_parts.insert(0, str(entry.get("target_label") or f"Host {mid}"))
                current_display = str(entry.get("current_display") or "").strip()
                if current_display:
                    display_parts[-1] += f" — {current_display}"
            options.setdefault(option_key, " · ".join(display_parts))
            storage_keys.setdefault(option_key, [option_key])
            stored_to_option[option_key] = option_key
            if host_scoped:
                stored_to_option[item_key] = option_key
            else:
                stored_to_option[f"host|{mid}|{item_key}"] = option_key
            continue

        if scope != "snmp" or not category.startswith("snmp_"):
            continue
        target_name = str(entry.get("snmp_target_name") or "")
        target_row = snmp_target_lookup.get((mid, target_name.casefold()))
        if not target_row:
            continue
        if selected_snmp_targets and mid not in selected_host_ids and (mid, target_name.casefold(), str(target_row.get("target_host") or "").casefold()) not in selected_snmp_targets:
            continue
        target_label = f"{target_name} ({target_row.get('target_host') or ''})"
        target_key = f"snmp|{mid}|{target_label}"
        uid = str(entry.get("uid") or entry.get("source_key") or category)
        stored_key = f"{target_key}::{uid}"
        item_name = str(entry.get("item_name") or entry.get("source_key") or category)
        category_label = str(entry.get("category_label") or category)
        current_display = str(entry.get("current_display") or "").strip()
        host_scoped = bool(selected_host_id or selected_host_ids or selected_snmp_targets)
        if host_scoped and selected_host_id:
            option_key = stored_key
            display = f"{entry.get('target_label') or target_label} · {category_label} · {item_name}"
            if current_display:
                display += f" — {current_display}"
        elif host_scoped and selected_snmp_targets:
            option_key = stored_key
            display = f"{entry.get('target_label') or target_label} · {category_label} · {item_name}"
            if current_display:
                display += f" — {current_display}"
        else:
            option_key = snmp_generic_item_rule_key(category, item_name)
            display = f"{category_label} · {item_name}"
        options.setdefault(option_key, display)
        storage_keys.setdefault(option_key, [option_key] if not host_scoped else [])
        if stored_key not in storage_keys[option_key]:
            storage_keys[option_key].append(stored_key)
        stored_to_option[stored_key] = option_key
        stored_to_option[option_key] = option_key
    return options, storage_keys, stored_to_option


def _pending_notification_duplicate_ids(rows: list[dict[str, Any]]) -> list[int]:
    """Return redundant rows, keeping the newest one per alert identity and state."""
    return duplicate_pending_notification_ids(rows)


def _dashboard_edit_fingerprint(page: dict[str, Any]) -> str:
    """Fingerprint only persisted edit fields for optimistic dashboard commits."""
    snapshot = {
        "name": str(page.get("name") or ""),
        "page_order": int(page.get("page_order") or 0),
        "rotation_enabled": int(page.get("rotation_enabled") or 0),
        "rotation_seconds": int(page.get("rotation_seconds") or 30),
        "layout": normalize_dashboard_layout(page.get("layout_json", "[]")),
        "markers": normalize_map_markers(page.get("markers_json", "[]")),
        "background_image_mime": str(page.get("background_image_mime") or ""),
        "background_image_b64": str(page.get("background_image_b64") or ""),
    }
    encoded = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

PANEL_REFRESH_OPTIONS: dict[str, int | None] = {
    "Desativada": None,
    "15 segundos": 15,
    "30 segundos": 30,
    "1 minuto (padrão)": 60,
    "2 minutos": 120,
    "5 minutos": 300,
    "10 minutos": 600,
}
DEFAULT_PANEL_REFRESH_LABEL = "1 minuto (padrão)"


def _select_panel_refresh_delta(container, key: str, label: str = "Atualização automática") -> tuple[str, timedelta | None]:
    """Render a refresh-interval selectbox (default 1 minute) and return (label, timedelta | None)."""
    opts = list(PANEL_REFRESH_OPTIONS.keys())
    default_idx = opts.index(DEFAULT_PANEL_REFRESH_LABEL)
    chosen = container.selectbox(label, opts, index=default_idx, key=key, persist_state="page")
    sec = PANEL_REFRESH_OPTIONS[chosen]
    return chosen, (timedelta(seconds=int(sec)) if sec else None)


def _format_bytes(num_bytes: int | float) -> str:
    return format_bytes_human(num_bytes)


def _utc_iso_to_local_dt(iso_str: str | None) -> datetime | None:
    dt = parse_timestamp(iso_str)
    return dt.astimezone() if dt else None


def _format_local_time_label(iso_str: str | None, window_hours: int = 24) -> str:
    dt = _utc_iso_to_local_dt(iso_str)
    if dt is None:
        return str(iso_str or "")[:16]
    return dt.strftime("%d/%m %H:%M") if int(window_hours) > 24 else dt.strftime("%H:%M")


def _format_local_datetime(iso_str: str | None) -> str:
    return format_server_datetime(iso_str)


def _render_snmp_device_dashboard(st, snmp: dict[str, Any], db_path, key_prefix: str, can_edit: bool, palette: dict[str, str]) -> None:
    """Render a device-class preset with per-target field selection, scoped to the client and collector."""
    collector_id = int(snmp.get("collector_machine_id") or 0)
    client_id = int(snmp.get("client_id") or 0)
    target_name = str(snmp.get("target_name") or "")
    policy_items = normalize_snmp_monitoring_policy(snmp.get("monitoring_policy"))["items"]

    def item_enabled(key: str) -> bool:
        return policy_items.get(key, {}).get("enabled", True)

    with open_telemetry_db(db_path) as tconn:
        prefs = get_snmp_dashboard_preferences(tconn, client_id, collector_id, target_name)
    type_labels = {
        "machine": "Máquina / servidor", "switch": "Switch", "wifi_router": "Roteador Wi-Fi",
        "router": "Roteador", "printer": "Impressora", "other": "Outros",
    }
    field_labels = {
        "status": "Status SNMP", "sys_name": "Nome do sistema", "sys_descr": "Descrição do sistema",
        "sys_uptime": "Uptime", "cpu_percent": "CPU (%)", "ram_percent": "RAM (%)",
        "interfaces_summary": "Resumo de interfaces UP/DOWN", "interfaces_table": "Tabela de interfaces",
        "extra_oids": "Métricas MIB / OIDs adicionais",
    }
    saved_type = (prefs or {}).get("device_type", "other")
    key_id = f"{collector_id}_{abs(hash(target_name)) % 1000000}"
    if can_edit:
        device_type = st.selectbox(
            "Classe do dispositivo", SNMP_DEVICE_TYPES,
            index=SNMP_DEVICE_TYPES.index(saved_type) if saved_type in SNMP_DEVICE_TYPES else SNMP_DEVICE_TYPES.index("other"),
            format_func=lambda code: type_labels[code], key=f"{key_prefix}_type_{key_id}", persist_state="page",
        )
        defaults = (
            list(prefs.get("visible_fields", []))
            if prefs is not None and device_type == saved_type
            else list(SNMP_DEVICE_DASHBOARD_PRESETS[device_type])
        )
        selected_fields = st.multiselect(
            "Itens visíveis no painel", SNMP_DASHBOARD_FIELDS, default=defaults,
            format_func=lambda field: field_labels[field], key=f"{key_prefix}_fields_{key_id}_{device_type}", persist_state="page",
        )
        if st.button("Salvar painel SNMP", key=f"{key_prefix}_save_{key_id}", type="primary"):
            with open_telemetry_db(db_path) as tconn:
                save_snmp_dashboard_preferences(tconn, client_id, collector_id, target_name, device_type, selected_fields)
            st.success("Preferências do painel salvas para este dispositivo.")
            st.rerun()
    else:
        device_type = saved_type
        selected_fields = (
            list(prefs.get("visible_fields", []))
            if prefs is not None
            else list(SNMP_DEVICE_DASHBOARD_PRESETS[device_type])
        )
        st.caption(f"Modelo: {type_labels.get(device_type, 'Outros')} · campos selecionados pelo administrador")

    # The device summary is a monitoring surface too; do not render values from disabled items.
    field_item_keys = {
        "status": "snmp_metric:status",
        "cpu_percent": "snmp_metric:cpu_percent",
        "ram_percent": "snmp_metric:ram_percent",
        "sys_uptime": "snmp_metric:sys_uptime_seconds",
    }
    selected_fields = [field for field in selected_fields if field not in field_item_keys or item_enabled(field_item_keys[field])]
    try:
        policy_ifaces = json.loads(snmp.get("interfaces_json") or "[]")
    except (TypeError, ValueError):
        policy_ifaces = []
    if isinstance(policy_ifaces, list):
        disabled_interface_item = any(
            isinstance(iface, dict)
            and (name := str(iface.get("name") or f"if{iface.get('index') or ''}").strip())
            and (
                any(not item_enabled(f"snmp_interface:{name}|{suffix}") for suffix in ("status", "in_mb", "out_mb"))
                or not item_enabled(f"snmp_interface_traffic:{name}|ifIndex={iface.get('index') or 0}")
            )
            for iface in policy_ifaces[:128]
        )
        if disabled_interface_item:
            selected_fields = [field for field in selected_fields if field != "interfaces_table"]
    if not selected_fields:
        st.info("Nenhum campo selecionado para exibição neste painel.")
        return
    if "status" in selected_fields:
        st.markdown(_status_badge_html(str(snmp.get("status") or "WARN").upper()), unsafe_allow_html=True)
        if snmp.get("error_message"):
            st.caption(f"Detalhe da coleta: {str(snmp['error_message'])[:300]}")
    for field, label in (("sys_name", "Nome do sistema"), ("sys_descr", "Descrição do sistema")):
        if field in selected_fields:
            val = str(snmp.get("sys_name" if field == "sys_name" else "sys_descr") or "Não informado")
            st.markdown(f"**{label}:** {val[:500]}")
    if "sys_uptime" in selected_fields:
        st.metric("Uptime", _format_uptime(snmp.get("sys_uptime_seconds")))
    metrics = []
    if "cpu_percent" in selected_fields and snmp.get("cpu_percent") is not None:
        metrics.append(("CPU", f"{float(snmp['cpu_percent']):.1f}%"))
    if "ram_percent" in selected_fields and snmp.get("ram_percent") is not None:
        metrics.append(("RAM", f"{float(snmp['ram_percent']):.1f}%"))
    if metrics:
        cols = st.columns(len(metrics))
        for col, (label, value) in zip(cols, metrics):
            col.metric(label, value)
    try:
        ifaces = json.loads(snmp.get("interfaces_json") or "[]")
    except (TypeError, ValueError):
        ifaces = []
    if "interfaces_summary" in selected_fields:
        summary_cols = []
        if item_enabled("snmp_metric:interfaces_up"):
            summary_cols.append(("Interfaces UP", int(snmp.get("interfaces_up") or 0)))
        if item_enabled("snmp_metric:interfaces_down"):
            summary_cols.append(("Interfaces DOWN", int(snmp.get("interfaces_down") or 0)))
        if summary_cols:
            cols = st.columns(len(summary_cols))
            for col, (label, value) in zip(cols, summary_cols):
                col.metric(label, value)
    if "interfaces_table" in selected_fields:
        if ifaces:
            since = (datetime.now(UTC) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
            with open_telemetry_db(db_path) as tconn:
                history = tconn.execute(
                    "SELECT collected_at,interfaces_json FROM snmp_samples "
                    "WHERE collector_machine_id=%s AND target_name=%s AND collected_at>=%s "
                    "ORDER BY collected_at DESC LIMIT 240",
                    (collector_id, target_name, since),
                ).fetchall()
            history = list(reversed(list(history)))
            st.caption("RX/TX em MB/s (base decimal): calculado a partir da variação dos contadores de octetos entre coletas; sem amostra anterior a taxa fica em branco.")
            st.dataframe(_build_snmp_interface_rate_table(ifaces, history)[:100], width="stretch", hide_index=True)
            graphable = [i for i in ifaces if isinstance(i, dict) and i.get("name")]
            if graphable:
                choices = {
                    f"{i['name']} (ifIndex {i.get('index', '%s')})": i
                    for i in graphable
                }
                selected_label = st.selectbox(
                    "Interface para gráfico de tráfego RX + TX",
                    list(choices), key=f"{key_prefix}_traffic_if_{key_id}", persist_state="page",
                )
                selected_iface = choices[selected_label]
                graph_key = f"{selected_iface['name']}|ifIndex={int(selected_iface.get('index') or 0)}"
                labels, rx, tx = _interface_rate_series(
                    history, graph_key, "in_octets", "out_octets", 24, default_counter_bits=32,
                )
                unit, divisor = _select_network_rate_unit(rx + tx)
                fig = go.Figure()
                fig.add_trace(go.Scatter(x=labels, y=[round(v / divisor, 2) for v in rx], name=f"RX ({unit})", mode="lines", fill="tozeroy", line={"color": "#22C55E"}))
                fig.add_trace(go.Scatter(x=labels, y=[round(v / divisor, 2) for v in tx], name=f"TX ({unit})", mode="lines", fill="tozeroy", line={"color": "#38BDF8"}))
                fig.update_layout(**_theme_layout(
                    palette, height=260, title=f"Tráfego da interface · 24 h · {unit}",
                ))
                fig.update_yaxes(title_text=unit)
                st.plotly_chart(fig, theme=None, width="stretch", key=f"{key_prefix}_traffic_plot_{key_id}")
        else:
            st.caption("Sem interfaces informadas na coleta SNMP.")
    if "extra_oids" in selected_fields:
        try:
            extra_vals = json.loads(snmp.get("extra_oids_json") or "{}")
        except (TypeError, ValueError):
            extra_vals = {}
        rows = []
        if isinstance(extra_vals, dict):
            for name, item in list(extra_vals.items())[:100]:
                parent_key = f"snmp_oid:{name}"
                if not item_enabled(parent_key):
                    continue
                if isinstance(item, dict):
                    val = item.get("value", item.get("values", ""))
                    if isinstance(val, dict):
                        val = {
                            suffix: value for suffix, value in list(val.items())[:64]
                            if item_enabled(f"{parent_key}::{suffix}")
                        }
                        if not val:
                            continue
                    rows.append({"Métrica": str(name), "OID": item.get("oid", "-"), "Valor": str(val)[:300], "Unidade": item.get("unit", "")})
                else:
                    rows.append({"Métrica": str(name), "OID": "-", "Valor": str(item)[:300], "Unidade": ""})
        if rows:
            st.dataframe(rows, width="stretch", hide_index=True)
        else:
            st.caption("Nenhum OID/MIB adicional reportado.")


def build_machine_health_checks(item: dict[str, Any]) -> list[dict[str, str]]:
    """Build explicit per-machine health states; missing telemetry is never reported as healthy."""
    latest = item.get("latest")
    agent_state = str(item.get("effective_status") or "PENDING").upper()
    rows: list[dict[str, str]] = [{
        "Função": "Agente / conectividade",
        "Estado": agent_state,
        "Detalhes": "Último contato: " + _format_local_datetime((latest or {}).get("received_at") or (latest or {}).get("collected_at")),
    }]
    if not latest:
        rows.append({"Função": "Telemetria", "Estado": "PENDING", "Detalhes": "Nenhuma amostra recebida; verificar pareamento, conectividade e serviço do agente."})
        return rows
    thresholds = normalize_thresholds(item.get("thresholds_json"))
    try:
        payload = json.loads(latest.get("payload_json") or "{}")
    except (TypeError, ValueError):
        payload = {}

    def threshold_row(label: str, value: float, warn: float, crit: float, details: str) -> None:
        state = "CRIT" if value >= crit else "WARN" if value >= warn else "OK"
        rows.append({"Função": label, "Estado": state, "Detalhes": details})

    cpu_data = payload.get("cpu") if isinstance(payload.get("cpu"), dict) else {}
    if "percent" in cpu_data:
        cpu_value = float(latest.get("cpu_percent") or 0)
        threshold_row("CPU", cpu_value, thresholds["cpu_warn"], thresholds["cpu_crit"], f"{cpu_value:.1f}% · Load 1m {float(latest.get('cpu_load_1m') or 0):.2f}")
    else:
        rows.append({"Função": "CPU", "Estado": "PENDING", "Detalhes": "Métrica CPU ausente nesta coleta."})

    memory_data = payload.get("memory") if isinstance(payload.get("memory"), dict) else {}
    if "percent" in memory_data:
        ram_value = float(latest.get("ram_percent") or 0)
        threshold_row("Memória RAM", ram_value, thresholds["ram_warn"], thresholds["ram_crit"], f"{ram_value:.1f}% · {_format_bytes(latest.get('ram_used_bytes') or 0)} / {_format_bytes(latest.get('ram_total_bytes') or 0)}")
    else:
        rows.append({"Função": "Memória RAM", "Estado": "PENDING", "Detalhes": "Métrica de memória ausente nesta coleta."})

    disks_data = payload.get("disks") if isinstance(payload.get("disks"), list) else None
    if disks_data:
        disk = resolve_critical_disk(latest, item.get("monitoring_rules_json"))
        threshold_row("Disco crítico", float(disk.get("percent") or 0), thresholds["disk_warn"], thresholds["disk_crit"], f"{disk.get('mountpoint') or disk.get('label')}: {float(disk.get('percent') or 0):.1f}%")
    else:
        rows.append({"Função": "Disco crítico", "Estado": "PENDING", "Detalhes": "Sem métricas de disco utilizáveis nesta coleta."})

    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    interfaces = network.get("interfaces") if isinstance(network.get("interfaces"), list) else []
    if interfaces:
        error_count = sum(int(i.get("errin") or 0) + int(i.get("errout") or 0) for i in interfaces if isinstance(i, dict))
        rows.append({"Função": "Interfaces de rede", "Estado": "WARN" if error_count else "OK", "Detalhes": f"{len(interfaces)} interfaces · {error_count} erros reportados"})
    else:
        rows.append({"Função": "Interfaces de rede", "Estado": "PENDING", "Detalhes": "Nenhuma interface reportada na coleta."})

    if isinstance(payload.get("tcp_connections"), dict):
        tcp_total = int(latest.get("tcp_total") or 0)
        threshold_row("Conexões TCP", tcp_total, float(thresholds["tcp_warn"]), float(thresholds["tcp_crit"]), f"{tcp_total} conexões · {int(latest.get('tcp_established') or 0)} estabelecidas")
    else:
        rows.append({"Função": "Conexões TCP", "Estado": "PENDING", "Detalhes": "Contadores TCP não reportados nesta coleta."})

    monitored = item.get("monitored_services_json") or "[]"
    try:
        monitored_services = json.loads(monitored) if isinstance(monitored, str) else monitored
    except (TypeError, ValueError):
        monitored_services = []
    services_reported = isinstance(payload.get("services"), list)
    services = payload.get("services") if services_reported else []
    svc_map = {str(s.get("name", "")).casefold(): s for s in services if isinstance(s, dict)}
    if monitored_services and services_reported:
        failed = [name for name in monitored_services if str((svc_map.get(str(name).casefold()) or {}).get("status", "")).lower() not in ("running", "active", "ok")]
        rows.append({"Função": "Serviços críticos", "Estado": "CRIT" if failed else "OK", "Detalhes": f"Falhas/ausentes: {', '.join(map(str, failed[:8]))}" if failed else f"{len(monitored_services)} serviços verificados"})
    elif monitored_services:
        rows.append({"Função": "Serviços críticos", "Estado": "PENDING", "Detalhes": "A coleta de serviços não foi reportada."})
    else:
        rows.append({"Função": "Serviços críticos", "Estado": "PENDING", "Detalhes": "Nenhum serviço crítico configurado para verificação."})

    plugins = payload.get("local_plugins") if isinstance(payload.get("local_plugins"), list) else []
    for plugin_name, label in (("Synapse: Security Logs", "Logs de segurança"), ("Synapse: OS Updates & Reboot", "Atualizações do sistema")):
        plugin = next((p for p in plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == plugin_name.casefold()), None)
        plugin_state = str(plugin.get("status") or "PENDING").upper() if plugin else "PENDING"
        rows.append({"Função": label, "Estado": plugin_state, "Detalhes": str((plugin or {}).get("summary") or "Aguardando check nativo do agente.")[:300]})
    return rows


def _build_traffic_light_options(
    tl_target: dict[str, Any],
    tl_client_snmp: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build selectable traffic-light item options from agent & SNMP discovered items."""
    discovered_for_m = discover_client_monitoring_items([tl_target], tl_client_snmp)
    tl_options: list[dict[str, Any]] = [
        {
            "display": "Status geral da máquina (padrão)",
            "source_kind": "overall",
            "source_key": "",
            "snmp_target_name": "",
            "label": "Status geral da máquina",
        }
    ]
    for ci in discovered_for_m:
        if not isinstance(ci, dict):
            continue
        cat_name = str(ci.get("category_label") or ci.get("category") or "Item").strip()
        item_name = str(ci.get("item_name") or ci.get("label") or ci.get("source_key") or "Item").strip()
        curr_disp = str(ci.get("current_display") or "").strip()
        display_txt = f"[{cat_name}] {item_name}" + (f" ({curr_disp})" if curr_disp else "")
        tl_options.append({
            "display": display_txt,
            "source_kind": str(ci.get("source_kind") or "system_metric"),
            "source_key": str(ci.get("source_key") or ""),
            "snmp_target_name": str(ci.get("snmp_target_name") or ""),
            "label": item_name,
        })
    return tl_options


def _resolve_additional_traffic_light_item(
    tl: dict[str, Any],
    item: dict[str, Any],
    client_snmp: list[dict[str, Any]],
    db_path,
) -> dict[str, Any]:
    """Resolve one supplemental monitored item for a machine's overview card."""
    eff = str(item.get("effective_status") or "OFFLINE").upper()
    label = str(tl.get("label") or tl.get("source_key") or "Item monitorado")
    if eff in ("OFFLINE", "PENDING", "REVOKED"):
        return {"label": label, "status": eff, "display": STATUS_META.get(eff, (eff, "#94A3B8", ""))[0]}
    fake_widget = {
        "chart_style": "kpi",
        "source_kind": tl.get("source_kind", "system_metric"),
        "source_key": tl.get("source_key", ""),
        "snmp_target_name": tl.get("snmp_target_name", ""),
        "title": label,
        "window_hours": 1,
    }
    resolved = _build_custom_metric_render_data(fake_widget, item, client_snmp, db_path)
    badge = str(resolved.get("badge") or "").upper()
    if badge not in STATUS_META:
        badge = eff
    value = str(resolved.get("display") or "").strip()
    text = f"{STATUS_META.get(badge, (badge, '', ''))[0]} · {value}" if value and value != "-" else STATUS_META.get(badge, (badge, "", ""))[0]
    return {"label": label, "status": badge, "display": text, "value": value}


def _resolve_machine_traffic_light(
    item: dict[str, Any],
    client_snmp: list[dict[str, Any]],
    db_path,
) -> dict[str, Any]:
    """Resolve effective traffic light status, label and display value for a machine."""
    rules = normalize_monitoring_rules(item.get("monitoring_rules_json"))
    tl = rules.get("traffic_light_item") or {"source_kind": "overall"}
    eff = item.get("effective_status", "OFFLINE")
    extra_items = [
        _resolve_additional_traffic_light_item(extra, item, client_snmp, db_path)
        for extra in rules.get("traffic_light_items", [])[:3]
    ]
    source_kind = str(tl.get("source_kind") or "overall")
    if source_kind == "overall" or eff in ("OFFLINE", "PENDING", "REVOKED"):
        base_label = STATUS_META.get(eff, (eff, "#94A3B8", ""))[0]
        item_desc = "Status geral da máquina" if source_kind == "overall" else (tl.get("label") or tl.get("source_key") or "Item personalizado")
        return {
            "status": eff,
            "badge_text": base_label,
            "item_label": item_desc,
            "detail_value": "",
            "is_custom": source_kind != "overall",
            "extra_items": extra_items,
        }

    fake_widget = {
        "chart_style": "kpi",
        "source_kind": source_kind,
        "source_key": tl.get("source_key", ""),
        "snmp_target_name": tl.get("snmp_target_name", ""),
        "title": tl.get("label") or tl.get("source_key") or "Item",
        "window_hours": 1,
    }
    res = _build_custom_metric_render_data(fake_widget, item, client_snmp, db_path)
    badge = str(res.get("badge") or "").upper()
    if badge not in STATUS_META:
        badge = eff
    disp = str(res.get("display") or "").strip()
    item_desc = str(tl.get("label") or tl.get("source_key") or "Item monitorado")
    badge_text = f"{STATUS_META.get(badge, (badge, '', ''))[0]} · {disp}" if disp and disp != "-" else STATUS_META.get(badge, (badge, "", ""))[0]
    return {
        "status": badge,
        "badge_text": badge_text,
        "item_label": item_desc,
        "detail_value": disp,
        "is_custom": True,
        "extra_items": extra_items,
    }


def _select_network_rate_unit(bps_values: list[float | int | None]) -> tuple[str, float]:
    """Select decimal B/s multiples (1000 bytes per unit) from the peak rate."""
    peak = max((abs(float(v or 0.0)) for v in bps_values), default=0.0)
    if peak < 1000.0:
        return "B/s", 1.0
    if peak < 1000.0 ** 2:
        return "KB/s", 1000.0
    if peak < 1000.0 ** 3:
        return "MB/s", 1000.0 ** 2
    if peak < 1000.0 ** 4:
        return "GB/s", 1000.0 ** 3
    return "TB/s", 1000.0 ** 4


def _format_bps(bps: float) -> str:
    val = abs(float(bps or 0.0))
    if val < 1000.0:
        return f"{int(round(val))} B/s"
    unit, div = _select_network_rate_unit([val])
    return f"{val / div:.2f} {unit}"


def _status_badge_html(status: str, label_override: str | None = None) -> str:
    label, dot_color, _ = STATUS_META.get(status, ("Desconhecido", "#94A3B8", "#334155"))
    text = html.escape(label_override or label)
    return (
        f'<span style="display:inline-flex;align-items:center;gap:6px;padding:3px 10px;'
        f'border-radius:999px;font-size:0.82rem;font-weight:600;'
        f'border:1px solid {dot_color};background:{dot_color}22;">'
        f'<span style="width:9px;height:9px;border-radius:50%;background:{dot_color};display:inline-block;"></span>'
        f"{text}</span>"
    )


def _adaptive_kpi_cards_html(
    items: list[tuple[str, str]],
    palette: dict[str, str],
    *,
    compact: bool = False,
) -> str:
    """Build responsive KPI boxes that size proportionally to their content and scale font size to avoid truncation."""
    cards: list[str] = []
    pad = "7px 9px" if compact else "10px 12px"
    gap = "6px" if compact else "10px"
    margin_css = "8px 0 6px 0" if compact else "6px 0 12px 0"
    for raw_label, raw_value in items:
        label_s = str(raw_label or "")
        value_s = str(raw_value or "")
        vlen = len(value_s)
        llen = len(label_s)
        content_len = max(vlen, int(llen * 0.85))
        if compact:
            if vlen <= 6:
                val_font = "clamp(0.92rem, 1.15vw, 1.08rem)"
            elif vlen <= 11:
                val_font = "clamp(0.84rem, 1.0vw, 0.98rem)"
            else:
                val_font = "clamp(0.76rem, 0.88vw, 0.88rem)"
            lbl_font = "clamp(0.66rem, 0.78vw, 0.75rem)" if llen > 12 else "clamp(0.72rem, 0.85vw, 0.80rem)"
            min_w = min(170, max(68, int(content_len * 7.2 + 22)))
            grow = max(10, min(32, content_len + 4))
        else:
            if vlen <= 8:
                val_font = "clamp(1.08rem, 1.55vw, 1.42rem)"
            elif vlen <= 15:
                val_font = "clamp(0.94rem, 1.25vw, 1.18rem)"
            elif vlen <= 22:
                val_font = "clamp(0.84rem, 1.05vw, 1.04rem)"
            else:
                val_font = "clamp(0.76rem, 0.92vw, 0.94rem)"
            lbl_font = "clamp(0.72rem, 0.88vw, 0.84rem)"
            min_w = min(260, max(105, int(content_len * 8.2 + 30)))
            grow = max(10, min(36, content_len + 4))
        cards.append(
            f'<div style="flex:{grow} 1 {min_w}px;min-width:0;box-sizing:border-box;'
            f'background:{palette["surface"]};border:1px solid {palette["border"]};'
            f'border-radius:10px;padding:{pad};display:flex;flex-direction:column;'
            f'justify-content:center;gap:3px;">'
            f'<div style="font-size:{lbl_font};color:{palette["muted"]};line-height:1.2;'
            f'overflow-wrap:anywhere;word-break:break-word;">{html.escape(label_s)}</div>'
            f'<div style="font-size:{val_font};font-weight:700;color:{palette["text"]};'
            f'line-height:1.25;overflow-wrap:anywhere;word-break:break-word;">{html.escape(value_s)}</div>'
            f"</div>"
        )
    return (
        f'<div style="display:flex;flex-wrap:wrap;gap:{gap};align-items:stretch;'
        f'width:100%;margin:{margin_css};">'
        + "".join(cards)
        + "</div>"
    )


def _theme_layout(palette: dict[str, str], height: int = 260, title: str = "") -> dict[str, Any]:
    return {
        "height": height,
        "margin": {"l": 24, "r": 24, "t": 40 if title else 20, "b": 28},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": palette["text"], "size": 12},
        "title": {"text": title, "font": {"size": 14, "color": palette["text"]}, "x": 0.02} if title else None,
        "xaxis": {"gridcolor": palette["border"], "zerolinecolor": palette["border"]},
        "yaxis": {"gridcolor": palette["border"], "zerolinecolor": palette["border"]},
        "legend": {"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1},
        "hoverlabel": {"bgcolor": palette["surface"], "bordercolor": palette["border"], "font": {"color": palette["text"], "size": 12}},
        "modebar": {"bgcolor": "rgba(0,0,0,0)", "color": palette["muted"], "activecolor": palette["text"]},
        "legend": {"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1},
    }


def _make_gauge(title: str, value: float, warn: float, crit: float, palette: dict[str, str]) -> go.Figure:
    bar_color = "#EF4444" if value >= crit else "#F59E0B" if value >= warn else "#22C55E"
    val_f = round(float(value or 0), 1)
    fig = go.Figure(
        go.Indicator(
            mode="gauge",
            value=val_f,
            domain={"x": [0.06, 0.94], "y": [0.08, 0.82]},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": palette["muted"]},
                "bar": {"color": bar_color, "thickness": 0.72},
                "bgcolor": palette["surface"],
                "borderwidth": 1,
                "bordercolor": palette["border"],
                "steps": [
                    {"range": [0, warn], "color": "rgba(34,197,94,0.16)"},
                    {"range": [warn, crit], "color": "rgba(245,158,11,0.20)"},
                    {"range": [crit, 100], "color": "rgba(239,68,68,0.22)"},
                ],
                "threshold": {"line": {"color": "#EF4444", "width": 3}, "thickness": 0.8, "value": crit},
            },
        )
    )
    fig.update_layout(
        height=240,
        margin={"l": 18, "r": 18, "t": 42, "b": 16},
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": palette["text"]},
        title={"text": title, "x": 0.5, "xanchor": "center", "y": 0.96, "yanchor": "top", "font": {"size": 14, "color": palette["text"]}},
        annotations=[
            {
                "text": f"<b>{val_f:.1f}%</b>",
                "x": 0.5,
                "y": 0.24,
                "xref": "paper",
                "yref": "paper",
                "xanchor": "center",
                "yanchor": "middle",
                "showarrow": False,
                "font": {"size": 24, "color": palette["text"]},
            }
        ],
    )
    return fig


def _make_gauge_html(
    title: str,
    value: float,
    warn: float,
    crit: float,
    palette: dict[str, str],
    *,
    unit: str = "%",
    max_val: float | None = None,
    display_text: str | None = None,
    subtitle: str = "",
) -> str:
    """Render a responsive SVG gauge whose value stays centered in the arc and legends never overlap at any zoom."""
    import math

    raw_val = float(value or 0.0)
    max_v = float(max_val) if max_val is not None and float(max_val) > 0 else (100.0 if unit == "%" else max(raw_val * 1.25, float(crit or 100.0), 10.0))
    pct = max(0.0, min(100.0, (raw_val / max_v) * 100.0))
    warn_v = float(warn)
    crit_v = float(crit)
    bar_color = "#EF4444" if raw_val >= crit_v else "#F59E0B" if raw_val >= warn_v else "#22C55E"

    cx, cy, r, sw = 120.0, 110.0, 84.0, 16.0

    def _arc_pt(p: float) -> tuple[float, float]:
        clamped = max(0.0, min(100.0, p))
        ang = math.pi * (1.0 - clamped / 100.0)
        return (cx + r * math.cos(ang), cy - r * math.sin(ang))

    def _arc_path(p0: float, p1: float) -> str:
        x0, y0 = _arc_pt(p0)
        x1, y1 = _arc_pt(p1)
        return f"M {x0:.1f} {y0:.1f} A {r:.0f} {r:.0f} 0 0 1 {x1:.1f} {y1:.1f}"

    warn_pct = max(0.0, min(100.0, (warn_v / max_v) * 100.0))
    crit_pct = max(warn_pct, min(100.0, (crit_v / max_v) * 100.0))

    svg_parts = [
        f'<path d="{_arc_path(0, 100)}" fill="none" stroke="{palette["border"]}" stroke-width="{sw:.0f}" stroke-linecap="round"/>',
    ]
    if warn_pct > 0.5:
        svg_parts.append(f'<path d="{_arc_path(0, warn_pct)}" fill="none" stroke="rgba(34,197,94,0.18)" stroke-width="{sw:.0f}"/>')
    if crit_pct > warn_pct + 0.5:
        svg_parts.append(f'<path d="{_arc_path(warn_pct, crit_pct)}" fill="none" stroke="rgba(245,158,11,0.22)" stroke-width="{sw:.0f}"/>')
    if crit_pct < 99.5:
        svg_parts.append(f'<path d="{_arc_path(crit_pct, 100)}" fill="none" stroke="rgba(239,68,68,0.22)" stroke-width="{sw:.0f}"/>')
    if pct > 0.2:
        svg_parts.append(f'<path d="{_arc_path(0, pct)}" fill="none" stroke="{bar_color}" stroke-width="{sw:.0f}" stroke-linecap="round"/>')
    if 1.0 < crit_pct < 99.0:
        c_ang = math.pi * (1.0 - crit_pct / 100.0)
        x_in = cx + (r - sw / 2.0 - 2.0) * math.cos(c_ang)
        y_in = cy - (r - sw / 2.0 - 2.0) * math.sin(c_ang)
        x_out = cx + (r + sw / 2.0 + 2.0) * math.cos(c_ang)
        y_out = cy - (r + sw / 2.0 + 2.0) * math.sin(c_ang)
        svg_parts.append(
            f'<line x1="{x_in:.1f}" y1="{y_in:.1f}" x2="{x_out:.1f}" y2="{y_out:.1f}" '
            f'stroke="#EF4444" stroke-width="2.4" stroke-linecap="round"/>'
        )

    max_lbl = f"{int(max_v)}%" if unit == "%" and max_v.is_integer() else (f"{max_v:.0f}" if max_v >= 10 else f"{max_v:.1f}")
    svg_parts.append(f'<text x="26" y="127" text-anchor="middle" fill="{palette["muted"]}" font-size="9.5">0</text>')
    svg_parts.append(f'<text x="214" y="127" text-anchor="middle" fill="{palette["muted"]}" font-size="9.5">{html.escape(max_lbl)}</text>')

    if display_text is not None and str(display_text).strip():
        val_str = str(display_text).strip()
    else:
        val_str = f"{raw_val:.1f}%" if unit == "%" else (f"{raw_val:.1f} {unit}".strip() if unit else f"{raw_val:.1f}")
    d_len = len(val_str)
    font_sz = 26 if d_len <= 5 else (22 if d_len <= 7 else (18 if d_len <= 10 else (14.5 if d_len <= 14 else 12)))
    len_attr = ' textLength="124" lengthAdjust="spacingAndGlyphs"' if (d_len * font_sz * 0.62 > 124) else ""
    svg_parts.append(
        f'<text x="{cx:.0f}" y="86" text-anchor="middle" dominant-baseline="middle" '
        f'fill="{palette["text"]}" font-size="{font_sz}" font-weight="800"{len_attr}>{html.escape(val_str)}</text>'
    )

    sub_final = subtitle.strip() or f"Atenção {warn_v:.0f}{unit if unit == '%' else (' ' + unit if unit else '')} · Crítico {crit_v:.0f}{unit if unit == '%' else (' ' + unit if unit else '')}"
    return (
        f'<div style="background:{palette["surface"]};border:1px solid {palette["border"]};'
        f'border-radius:12px;padding:12px 14px;display:flex;flex-direction:column;'
        f'align-items:center;justify-content:space-between;gap:6px;width:100%;'
        f'box-sizing:border-box;min-height:218px;margin:0 0 8px 0;">'
        f'<div style="font-size:13.5px;font-weight:700;color:{palette["text"]};'
        f'text-align:center;line-height:1.25;overflow-wrap:anywhere;width:100%;">{html.escape(title)}</div>'
        f'<div style="flex:1 1 auto;width:100%;display:flex;align-items:center;justify-content:center;min-height:126px;">'
        f'<svg viewBox="0 0 240 132" preserveAspectRatio="xMidYMid meet" '
        f'style="width:100%;max-width:260px;height:auto;display:block;">'
        + "".join(svg_parts)
        + "</svg></div>"
        f'<div style="font-size:11.5px;color:{palette["muted"]};text-align:center;'
        f'line-height:1.3;overflow-wrap:anywhere;width:100%;">{html.escape(sub_final)}</div>'
        f"</div>"
    )


def _build_configured_snmp_rows(
    registrations: list[dict[str, Any]],
    active_by_collector: dict[int, list[dict[str, Any]]],
    observed_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge configured targets with recent telemetry and always attach tenant metadata."""
    collector_meta = {
        int(row.get("machine_id") or 0): {
            "client_id": int(row.get("client_id") or 0),
            "client_label": str(row.get("client_label") or ""),
        }
        for row in registrations
    }
    latest_by_key = {
        (int(row.get("collector_machine_id") or 0), str(row.get("target_name") or "").casefold(), str(row.get("target_host") or "").casefold()): row
        for row in observed_rows
    }
    configured_rows: list[dict[str, Any]] = []
    for collector_id, targets in active_by_collector.items():
        meta = collector_meta.get(int(collector_id), {"client_id": 0, "client_label": ""})
        for target in targets:
            name = str(target.get("name") or "").strip()
            host = str(target.get("host") or "").strip()
            if not name or not host:
                continue
            row = dict(latest_by_key.get((int(collector_id), name.casefold(), host.casefold()), {}))
            row.update({
                "collector_machine_id": int(collector_id),
                "target_machine_id": target.get("target_machine_id"),
                "client_id": meta["client_id"],
                "client_label": meta["client_label"],
                "target_name": name,
                "target_host": host,
                "target_port": int(target.get("port") or 161),
                "target_version": str(target.get("version") or "v2c"),
                "monitoring_policy": target.get("monitoring_policy") or {"items": {}},
            })
            row.setdefault("status", "UNKNOWN")
            row.setdefault("error_message", "Aguardando a primeira coleta SNMP deste alvo.")
            row.setdefault("interfaces_json", "[]")
            row.setdefault("extra_oids_json", "{}")
            configured_rows.append(row)
    return configured_rows


def _load_scoped_registrations(
    db_ctx,
    db_path,
    allowed_client_ids: set[int] | None,
    get_fernet,
) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]], dict[int, dict[str, Any]], list[dict[str, Any]]]:
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        query = """
            SELECT ar.*, m.name AS machine_name, m.client_machine_number, m.ip_address,
                   m.operating_system, m.category AS machine_type,
                   COALESCE(m.monitoring_panels_visible, 1) AS monitoring_panels_visible,
                   COALESCE(NULLIF(c.company,''), c.name) AS client_label
            FROM agent_registrations ar
            JOIN machines m ON m.id = ar.machine_id
            JOIN clients c ON c.id = ar.client_id
        """
        params: list[Any] = []
        if allowed_client_ids is not None:
            if not allowed_client_ids:
                return [], {}, {}, []
            ordered = sorted(allowed_client_ids)
            placeholders = ",".join("%s" for _ in ordered)
            query += f" WHERE ar.client_id IN ({placeholders})"
            params.extend(ordered)
        query += " ORDER BY lower(COALESCE(NULLIF(c.company,''), c.name)), lower(m.name)"
        regs = [dict(r) for r in conn.execute(query, params).fetchall()]

    machine_ids = [int(r["machine_id"]) for r in regs]
    latest_map: dict[int, dict[str, Any]] = {}
    hw_map: dict[int, dict[str, Any]] = {}
    snmp_rows: list[dict[str, Any]] = []
    if machine_ids:
        with open_telemetry_db(db_path) as tconn:
            placeholders = ",".join("%s" for _ in machine_ids)
            for row in tconn.execute(
                f"SELECT * FROM telemetry_latest WHERE machine_id IN ({placeholders})",
                machine_ids,
            ).fetchall():
                latest_map[int(row["machine_id"])] = dict(row)
            for row in tconn.execute(
                f"SELECT * FROM hardware_inventory WHERE machine_id IN ({placeholders})",
                machine_ids,
            ).fetchall():
                hw_map[int(row["machine_id"])] = dict(row)
            for row in tconn.execute(
                f"SELECT * FROM snmp_latest WHERE collector_machine_id IN ({placeholders}) ORDER BY lower(target_name)",
                machine_ids,
            ).fetchall():
                snmp_rows.append(dict(row))
    # Build one inventory row for every configured target, even before its first
    # successful poll; stale telemetry is ignored immediately after removal.
    collectors = {int(r["machine_id"]) for r in regs if bool(r.get("snmp_enabled"))}
    active_by_collector: dict[int, list[dict[str, Any]]] = {}
    if collectors:
        with db_ctx() as conn:
            resolved = resolve_effective_collector_snmp_targets_batch(conn, get_fernet(), collectors)
        active_by_collector = {int(mid): targets for mid, targets in resolved.items()}
    snmp_rows = _build_configured_snmp_rows(regs, active_by_collector, snmp_rows)
    return regs, latest_map, hw_map, snmp_rows


def _hidden_monitoring_panel_machine_ids(db_ctx, allowed_client_ids: set[int] | None) -> set[int]:
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        query = "SELECT id FROM machines WHERE COALESCE(monitoring_panels_visible, 1)=0"
        params: list[int] = []
        if allowed_client_ids is not None:
            ids = sorted({int(client_id) for client_id in allowed_client_ids})
            if not ids:
                return set()
            query += " AND client_id IN (" + ",".join("%s" for _ in ids) + ")"
            params.extend(ids)
        return {int(row[0]) for row in conn.execute(query, params).fetchall()}


def _dashboard_in_allowed_scope(db_ctx, dashboard_id: int, allowed_client_ids: set[int] | None) -> bool:
    """Re-check dashboard ownership at the write boundary; None denotes unrestricted scope."""
    with db_ctx() as conn:
        row = conn.execute("SELECT client_id FROM monitoring_dashboards WHERE id=%s", (int(dashboard_id),)).fetchone()
    return bool(row) and (allowed_client_ids is None or int(row[0]) in {int(cid) for cid in allowed_client_ids})


def _machines_in_allowed_scope(db_ctx, machine_ids: list[int] | set[int], allowed_client_ids: set[int] | None) -> bool:
    """Validate every requested machine against current database ownership and user scope."""
    ids = {int(mid) for mid in machine_ids}
    if not ids:
        return True
    with db_ctx() as conn:
        rows = conn.execute(
            "SELECT id, client_id FROM machines WHERE id IN (" + ",".join("%s" for _ in ids) + ")",
            sorted(ids),
        ).fetchall()
    if len(rows) != len(ids):
        return False
    return allowed_client_ids is None or all(int(row[1]) in {int(cid) for cid in allowed_client_ids} for row in rows)


# Pacote C: abas principais da Monitoração. As abas antigas foram reunidas em
# "Dispositivos" (Painel Geral, Detalhes da Máquina e Dispositivos SNMP) e
# "Administração" (Agentes, chaves e SNMP + Downloads do agente).
MON_MAIN_TAB_OVERVIEW = "Visão Geral"
MON_MAIN_TAB_PROBLEMS = "Problemas ativos"
MON_MAIN_TAB_PREDICTIONS = "Previsões"
MON_MAIN_TAB_DASHBOARDS = "Dashboards"
MON_MAIN_TAB_DEVICES = "Dispositivos"
MON_MAIN_TAB_ADMIN = "Administração"
MON_MAIN_TAB_MAINTENANCE = "Agendas de manutenção"
MON_MAIN_TAB_REPORTS = "Relatórios"
MON_DEVICES_TABS_KEY = "mon_devices_tabs"
MON_DEVICES_TAB_PANEL = "Painel Geral"
MON_DEVICES_TAB_DETAIL = "Detalhes da Máquina"
MON_DEVICES_TAB_SNMP = "Dispositivos SNMP"
MON_DEVICES_TAB_GRAPHS = "Meus gráficos"
MON_DEVICES_TAB_NAMES = (MON_DEVICES_TAB_PANEL, MON_DEVICES_TAB_DETAIL, MON_DEVICES_TAB_SNMP, MON_DEVICES_TAB_GRAPHS)
MON_ADMIN_TABS_KEY = "mon_admin_tabs"
MON_ADMIN_TAB_AGENTS = "Agentes, chaves e SNMP"
MON_ADMIN_TAB_DOWNLOADS = "Downloads do agente"
MON_ADMIN_GROUPS_KEY = "mon_admin_group_tabs"
MON_ADMIN_GROUP_AGENTS = "Agentes e SNMP"
MON_ADMIN_GROUP_COLLECT = "Coleta e descoberta"
MON_ADMIN_GROUP_ALERTS = "Alertas e regras"
MON_ADMIN_GROUP_SECURITY = "Segurança (SCA)"
MON_ADMIN_GROUPS = (MON_ADMIN_GROUP_AGENTS, MON_ADMIN_GROUP_COLLECT, MON_ADMIN_GROUP_ALERTS, MON_ADMIN_GROUP_SECURITY)
# Grupos somente do administrador: regras de limiar/comportamento, notificações e SCA afetam
# todos os clientes do servidor. Operador com edição vê apenas Agentes e Coleta.
MON_ADMIN_GROUPS_ADMIN_ONLY = (MON_ADMIN_GROUP_ALERTS, MON_ADMIN_GROUP_SECURITY)


def admin_group_tabs(is_admin_user: bool) -> tuple[str, ...]:
    """Grupos de Administração visíveis para o perfil (somente admin vê Alertas e SCA)."""
    if is_admin_user:
        return MON_ADMIN_GROUPS
    return tuple(g for g in MON_ADMIN_GROUPS if g not in MON_ADMIN_GROUPS_ADMIN_ONLY)
MON_MAIN_TABS_KEY = "monitoring_main_tabs"
# Resultado da última "Revogar e refazer negociação": exibido no editor do agente até ser ocultado.
MON_REISSUE_RESULT_KEY = "mon_reissue_result"
# Rótulos da organização anterior (1.6.10 e versões anteriores).
_LEGACY_MAIN_TAB_MAP = {
    "Visão Geral de Clientes": MON_MAIN_TAB_OVERVIEW,
    "Dashboards Personalizados": MON_MAIN_TAB_DASHBOARDS,
    "Painel Geral": MON_MAIN_TAB_DEVICES,
    "Detalhes da Máquina": MON_MAIN_TAB_DEVICES,
    "Dispositivos SNMP": MON_MAIN_TAB_DEVICES,
    "Agentes, Chaves e SNMP": MON_MAIN_TAB_ADMIN,
    "Agentes": MON_MAIN_TAB_ADMIN,
    "Relatórios de Monitoração": MON_MAIN_TAB_REPORTS,
}


def _render_enrollment_token_block(st: Any, fresh_token: dict, api_base_hint: str) -> None:
    """Token único de pareamento e comandos de primeira conexão (Linux/macOS e Windows)."""
    int_hint = int(fresh_token.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS)
    st.success(
        f"Token único de pareamento gerado para **{fresh_token['machine_label']}** "
        f"(geração #{fresh_token['key_generation']}, agente de monitoração). "
        f"Válido até `{fresh_token['enrollment_expires_at']}`. Copie agora — ele não será exibido novamente."
    )
    st.code(fresh_token["enrollment_token"], language="text")
    win_cfg = r'"$env:ProgramData\SynapseAgent\config.json"'
    win_exe = r'"$env:ProgramFiles\SynapseAgent\synapse-agent.exe"'
    st.markdown(
        "**Comandos de pareamento (renegociação) — intervalo escolhe entre 60, 120, 180 ou 300 segundos:**"
    )
    st.caption(
        "Primeiro pareamento: rode só `enroll` + `install-service`. Máquina já pareada (chave revogada ou refeita): "
        "**pare o serviço antes do `enroll`** — o serviço mantém a configuração antiga em memória até reiniciar."
    )
    install_instructions = (
        "# Linux / macOS (usuário com sudo)\n"
        f"sudo synapse-agent stop-service\n"
        f"sudo synapse-agent enroll --server {api_base_hint} --token {fresh_token['enrollment_token']} --interval {int_hint}\n"
        f"sudo synapse-agent install-service\n"
        f"sudo synapse-agent start-service\n"
        f"sudo synapse-agent status\n"
        + "\n"
        + "# Windows (PowerShell como Administrador)\n"
        + f"{win_exe} stop-service   --config {win_cfg}\n"
        + f"{win_exe} enroll --server {api_base_hint} --token {fresh_token['enrollment_token']} --interval {int_hint} --config {win_cfg}\n"
        + f"{win_exe} install-service --config {win_cfg}\n"
        + f"{win_exe} start-service   --config {win_cfg}\n"
        + f"{win_exe} status          --config {win_cfg}"
    )
    st.code(install_instructions, language="bash")
    st.caption(
        "No Windows, se o serviço SynapseAgent ainda não existir, o comando `stop-service` pode ser ignorado. "
        "O script `install_windows.ps1` em máquina já pareada só atualiza o binário e nunca faz um novo pareamento."
    )
    st.info(
        "Se o servidor usa certificado autoassinado ou uma CA privada, copie o certificado público confiável para a máquina do agente e acrescente `--ca-cert /caminho/synapse-server-ca.crt` ao comando `enroll` (no Windows, informe o caminho do arquivo PEM). Não use opções para ignorar a verificação TLS."
    )


def _migrate_monitoring_tab_state(st: Any, available_tabs: Sequence[str], admin_tabs: Sequence[str]) -> None:
    """Converte a aba selecionada em sessões antigas para a nova organização.

    Precisa rodar antes de ``st.tabs`` ser criado: o estado só pode ser gravado
    antes da instanciação do widget. Abas que dependem de permissão (relatórios,
    administração) caem para a primeira aba disponível.
    """
    current = st.session_state.get(MON_MAIN_TABS_KEY)
    if not current or current in available_tabs:
        return
    mapped = _LEGACY_MAIN_TAB_MAP.get(current)
    if current in MON_DEVICES_TAB_NAMES and MON_MAIN_TAB_DEVICES in available_tabs:
        st.session_state[MON_DEVICES_TABS_KEY] = current
    elif current == "Agentes, Chaves e SNMP" and MON_ADMIN_TAB_AGENTS in admin_tabs:
        st.session_state[MON_ADMIN_TABS_KEY] = MON_ADMIN_TAB_AGENTS
    elif current == "Agentes" and MON_ADMIN_TAB_DOWNLOADS in admin_tabs:
        st.session_state[MON_ADMIN_TABS_KEY] = MON_ADMIN_TAB_DOWNLOADS
    if mapped and mapped in available_tabs:
        st.session_state[MON_MAIN_TABS_KEY] = mapped
    else:
        st.session_state.pop(MON_MAIN_TABS_KEY, None)


def _open_monitoring_detail_tab(st: Any, machine_label: str | None = None) -> None:
    """Atalho para 'Dispositivos › Detalhes da Máquina' (usado em callbacks)."""
    st.session_state[MON_MAIN_TABS_KEY] = MON_MAIN_TAB_DEVICES
    st.session_state[MON_DEVICES_TABS_KEY] = MON_DEVICES_TAB_DETAIL
    if machine_label is not None:
        st.session_state["mon_detail_machine"] = machine_label


def _tab_is_open(tab: Any) -> bool:
    """Indica se o conteúdo da aba deve ser renderizado.

    Com rastreamento de estado (on_change="rerun"), ``tab.open`` é True apenas na
    aba selecionada. Sem rastreamento, ``open`` é None e todas as abas são
    renderizadas, preservando o comportamento anterior.
    """
    return getattr(tab, "open", None) is not False


def _load_enriched_monitoring_data(
    db_ctx,
    db_path,
    allowed_client_ids: set[int] | None,
    get_fernet,
    *,
    include_hidden: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load fresh scoped data and log aggregates; no cache because current APIs cannot guarantee scope/revocation freshness."""
    started_at = time.perf_counter()
    regs, latest_map, hw_map, snmp_rows = _load_scoped_registrations(db_ctx, db_path, allowed_client_ids, get_fernet)
    now_dt = datetime.now(UTC)
    enriched: list[dict[str, Any]] = []
    for reg in regs:
        mid = int(reg["machine_id"])
        latest = latest_map.get(mid)
        eff_status = effective_machine_status(reg, latest, now_dt=now_dt)
        enriched.append({**reg, "latest": latest, "hardware": hw_map.get(mid), "effective_status": eff_status})
    if not include_hidden:
        hidden_ids = _hidden_monitoring_panel_machine_ids(db_ctx, allowed_client_ids)
        enriched = [row for row in enriched if bool(row.get("monitoring_panels_visible", 1))]
        snmp_rows = [
            row for row in snmp_rows
            if not row.get("target_machine_id") or int(row["target_machine_id"]) not in hidden_ids
        ]
    _log_monitoring_load_metrics(time.perf_counter() - started_at, len(enriched), len(snmp_rows))
    return enriched, snmp_rows


def _extract_numeric(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, dict) and "value" in val:
        return _extract_numeric(val.get("value"))
    if isinstance(val, str):
        try:
            return float(val.strip().split()[0].replace(",", "."))
        except (ValueError, IndexError):
            return None
    return None


def _interface_rate_series(
    rows: list[Any], interface_name: str, rx_key: str, tx_key: str, window_hours: int,
    *, default_counter_bits: int = 64,
) -> tuple[list[str], list[float], list[float]]:
    """Calcula B/s por interface; trata rollover Counter32 IF-MIB e ignora resets."""
    base_name = interface_name
    requested_index: int | None = None
    if "|ifIndex=" in interface_name:
        base_name, raw_index = interface_name.rsplit("|ifIndex=", 1)
        try:
            requested_index = int(raw_index)
        except ValueError:
            requested_index = None
    points: list[tuple[str, int, int, int, int, float]] = []
    for row in rows:
        try:
            interfaces = json.loads(row["interfaces_json"] or "[]")
        except (TypeError, ValueError, KeyError):
            interfaces = []
        iface = None
        if requested_index is not None:
            for candidate in interfaces:
                if not isinstance(candidate, dict):
                    continue
                try:
                    if int(candidate.get("index") or -1) == requested_index:
                        iface = candidate
                        break
                except (TypeError, ValueError):
                    continue
        if iface is None:
            iface = next((i for i in interfaces if isinstance(i, dict)
                          and str(i.get("name", "")).casefold() == base_name.casefold()), None)
        if iface is None:
            continue
        try:
            # Keep cumulative octet counters as integers; Counter64 values above
            # 2**53 cannot be represented exactly by a Python float.
            rx = max(0, int(iface.get(rx_key) or 0))
            tx = max(0, int(iface.get(tx_key) or 0))
        except (TypeError, ValueError):
            continue
        try:
            rx_bits = int(iface.get("in_counter_bits") or default_counter_bits)
            tx_bits = int(iface.get("out_counter_bits") or default_counter_bits)
            speed_mbps = max(0.0, float(iface.get("speed_mbps") or 0))
        except (TypeError, ValueError):
            rx_bits = tx_bits = default_counter_bits
            speed_mbps = 0.0
        points.append((str(row["collected_at"]), rx, tx, rx_bits, tx_bits, speed_mbps))

    labels: list[str] = []
    rx_rates: list[float] = []
    tx_rates: list[float] = []
    previous: tuple[str, int, int, int, int, float] | None = None
    for point in points:
        stamp, rx_total, tx_total, rx_bits, tx_bits, speed_mbps = point
        rx_rate = tx_rate = 0.0
        if previous:
            prev_stamp, prev_rx, prev_tx, prev_rx_bits, prev_tx_bits, prev_speed = previous
            current_dt = _utc_iso_to_local_dt(stamp)
            previous_dt = _utc_iso_to_local_dt(prev_stamp)
            dt = (current_dt - previous_dt).total_seconds() if current_dt and previous_dt else 0.0
            if dt > 0:
                rx_rate = _counter_rate(prev_rx, rx_total, dt, min(rx_bits, prev_rx_bits), max(speed_mbps, prev_speed))
                tx_rate = _counter_rate(prev_tx, tx_total, dt, min(tx_bits, prev_tx_bits), max(speed_mbps, prev_speed))
        labels.append(_format_local_time_label(stamp, window_hours))
        rx_rates.append(round(rx_rate, 3))
        tx_rates.append(round(tx_rate, 3))
        previous = point
    return labels, rx_rates, tx_rates


def _build_snmp_interface_rate_table(
    interfaces: list[dict[str, Any]], history_rows: list[Any]
) -> list[dict[str, Any]]:
    """Add per-interface RX/TX rates in decimal MB/s from SNMP octet-counter deltas."""
    rows: list[dict[str, Any]] = []
    for iface in interfaces[:100]:
        if not isinstance(iface, dict):
            continue
        name = str(iface.get("name") or "").strip()
        if not name:
            continue
        try:
            index = int(iface.get("index") or 0)
        except (TypeError, ValueError):
            index = 0
        graph_key = f"{name}|ifIndex={index}"
        _, rx_rates, tx_rates = _interface_rate_series(
            history_rows, graph_key, "in_octets", "out_octets", 24, default_counter_bits=32,
        )
        # The first sample only establishes the baseline, so rates require two points.
        rx_mbps = round(rx_rates[-1] / 1_000_000, 6) if len(rx_rates) > 1 else None
        tx_mbps = round(tx_rates[-1] / 1_000_000, 6) if len(tx_rates) > 1 else None
        row = dict(iface)
        row["RX (MB/s)"] = rx_mbps
        row["TX (MB/s)"] = tx_mbps
        rows.append(row)
    return rows


def _counter_rate(previous: int, current: int, elapsed: float, counter_bits: int, speed_mbps: float) -> float:
    if elapsed <= 0 or current < 0 or previous < 0:
        return 0.0
    delta = current - previous
    if delta < 0:
        # Only infer a Counter32 rollover when both readings are close to the wrap
        # boundary; ordinary counter resets/reboots must not appear as traffic.
        modulus = 2 ** 32 if counter_bits == 32 else 0
        if not modulus or previous < modulus * 0.90 or current > modulus * 0.10:
            return 0.0
        delta = modulus - previous + current
    rate = delta / elapsed
    if speed_mbps > 0 and rate > speed_mbps * 1_000_000 / 8 * 1.05:
        return 0.0
    return rate


def _dashboard_telemetry_rows(db_path, sql, params=(), *, telemetry_conn=None, query_cache=None):
    """Fetch dashboard history through a shared refresh connection and reuse identical reads."""
    cache_key = (sql, tuple(params))
    if query_cache is not None and cache_key in query_cache:
        return query_cache[cache_key]
    if telemetry_conn is not None:
        rows = telemetry_conn.execute(sql, params).fetchall()
    else:
        with open_telemetry_db(db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
    if query_cache is not None:
        query_cache[cache_key] = rows
    return rows


def _build_custom_metric_render_data(
    widget: dict[str, Any],
    target: dict[str, Any] | None,
    client_snmp: list[dict[str, Any]],
    db_path,
    *,
    telemetry_conn=None,
    query_cache=None,
) -> dict[str, Any]:
    style = str(widget.get("chart_style") or "gauge")
    source_kind = str(widget.get("source_kind") or "system_metric")
    source_key = str(widget.get("source_key") or "").strip()
    snmp_tname = str(widget.get("snmp_target_name") or "").strip()
    unit = str(widget.get("unit") or "").strip()
    warn_th = widget.get("warn_threshold")
    crit_th = widget.get("crit_threshold")
    win_hours = int(widget.get("window_hours") or 24)
    since_iso = (datetime.now(UTC) - timedelta(hours=win_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Resolve value, color, label, status, and optional historical series
    value: float | None = None
    display_text = "-"
    status_color = "#38BDF8"
    subtitle = ""
    status_badge = ""
    max_val = 100.0
    series_labels: list[str] = []
    series_vals: list[float] = []
    bar_items: list[dict[str, Any]] = []

    if source_kind in ("net_interface_traffic", "snmp_interface_traffic"):
        if style != "line":
            style = "line"
        default_counter_bits = 64
        if source_kind == "net_interface_traffic" and not target:
            return {"kind": "lights", "empty_text": "Selecione uma máquina com agente ativo.", "items": []}
        try:
            if source_kind == "net_interface_traffic":
                rows = _dashboard_telemetry_rows(
                    db_path,
                    "SELECT collected_at, network_interfaces_json AS interfaces_json FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240",
                    (int(target["machine_id"]), since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
                ) if target else []
                subtitle = f"{target['machine_name']} · Interface {source_key}"
                rx_key, tx_key = "bytes_recv", "bytes_sent"
                default_counter_bits = 64
            else:
                snmp_obj = next((s for s in client_snmp if str(s.get("target_name", "")).casefold() == snmp_tname.casefold()), None)
                if not snmp_obj:
                    return {"kind": "lights", "empty_text": f"Dispositivo SNMP '{snmp_tname}' sem coleta.", "items": []}
                rows = _dashboard_telemetry_rows(
                    db_path,
                    "SELECT collected_at, interfaces_json FROM snmp_samples WHERE collector_machine_id=%s AND target_name=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240",
                    (int(snmp_obj["collector_machine_id"]), snmp_obj["target_name"], since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
                )
                subtitle = f"SNMP {snmp_obj['target_name']} · Interface {source_key.split('|ifIndex=', 1)[0]}"
                rx_key, tx_key = "in_octets", "out_octets"
                default_counter_bits = 32
        except (Exception, KeyError, TypeError, ValueError):
            rows = []
            subtitle = f"Interface {source_key}"
            rx_key, tx_key = "bytes_recv", "bytes_sent"
        chronological_rows = list(reversed(list(rows)))
        labels, rx_rates, tx_rates = _interface_rate_series(
            chronological_rows, source_key, rx_key, tx_key, win_hours,
            default_counter_bits=default_counter_bits,
        )
        unit, div = _select_network_rate_unit(rx_rates + tx_rates)
        subtitle += " · Taxa calculada por delta dos contadores; reinícios ignorados"
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "y_max": 0,
            "series": [
                {"name": f"RX ({unit})", "color": "#22C55E", "values": [round(v / div, 2) for v in rx_rates]},
                {"name": f"TX ({unit})", "color": "#38BDF8", "values": [round(v / div, 2) for v in tx_rates]},
            ],
            "subtitle": subtitle,
        }

    if source_kind == "system_metric":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem telemetria para a máquina selecionada.", "items": []}
        latest = target["latest"]
        meta = SYSTEM_METRIC_CATALOG.get(source_key, {"label": source_key, "unit": unit, "max": 0.0})
        scale = float(meta.get("scale", 1.0))
        raw = latest.get(source_key)
        rows = []
        if style in ("line", "histogram", "heatmap") and source_key in SYSTEM_METRIC_CATALOG:
            rows = _dashboard_telemetry_rows(
                db_path,
                f"SELECT collected_at, {source_key} AS v FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240",
                (int(target["machine_id"]), since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
            )
            rows = list(reversed(list(rows)))
        if source_key in ("net_rx_bps", "net_tx_bps"):
            bps_pool = [float(r["v"] or 0) for r in rows] + [float(raw or 0)]
            net_unit, net_div = _select_network_rate_unit(bps_pool)
            scale = 1.0 / net_div
            unit = net_unit
            metric_label = f"{'Rede RX' if source_key == 'net_rx_bps' else 'Rede TX'} ({net_unit})"
        else:
            if not unit:
                unit = str(meta.get("unit", ""))
            metric_label = str(meta["label"])
        value = round(float(raw or 0) * scale, 2)
        max_val = float(meta.get("max", 0.0) or 0.0) or max(value * 1.3, float(crit_th or 0), 10.0)
        w_v = float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75)
        c_v = float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90)
        status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
        display_text = f"{value:.1f}{unit}" if unit == "%" else f"{value:.2f} {unit}".strip() if source_key in ("net_rx_bps", "net_tx_bps") else f"{value:.1f} {unit}".strip()
        subtitle = f"{target['machine_name']} · {metric_label}"
        status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
        if style in ("line", "histogram", "heatmap") and source_key in SYSTEM_METRIC_CATALOG:
            series_labels = [_format_local_time_label(r["collected_at"], win_hours) for r in rows]
            series_vals = [round(float(r["v"] or 0) * scale, 2) for r in rows]
        bar_items = [{"label": subtitle, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "disk":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de disco para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        disks = payload.get("disks") or []
        disk_rules = normalize_monitoring_rules(target.get("monitoring_rules_json"))["disk_rules"]
        disabled_mounts = {str(r.get("mountpoint") or "").casefold() for r in disk_rules if not r.get("enabled", True)}
        disks = [d for d in disks if str(d.get("mountpoint") or d.get("device") or "").casefold() not in disabled_mounts]
        chosen = next((d for d in disks if str(d.get("mountpoint") or d.get("device")) == source_key), disks[0] if disks else None)
        if not chosen:
            return {"kind": "lights", "empty_text": f"Disco '{source_key}' não encontrado.", "items": []}
        value = round(float(chosen.get("percent") or 0), 1)
        unit = unit or "%"
        w_v = float(warn_th) if warn_th is not None else 80.0
        c_v = float(crit_th) if crit_th is not None else 90.0
        status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
        display_text = f"{value:.1f}%"
        subtitle = f"{target['machine_name']} · {chosen.get('mountpoint') or chosen.get('device')} ({_format_bytes(chosen.get('used_bytes', 0))}/{_format_bytes(chosen.get('total_bytes', 0))})"
        status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
        bar_items = [{"label": str(chosen.get("mountpoint") or chosen.get("device")), "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "service":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de serviços para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        svcs = payload.get("services") or []
        found = next((s for s in svcs if str(s.get("name", "")).casefold() == source_key.casefold()), None)
        st_txt = str(found.get("status", "unknown")).lower() if found else "ausente"
        is_ok = st_txt in ("running", "active", "ok")
        value = 100.0 if is_ok else 0.0
        unit = ""
        status_color = "#22C55E" if is_ok else "#EF4444"
        display_text = "ATIVO" if is_ok else st_txt.upper()
        status_badge = "OK" if is_ok else "CRIT"
        cat = f" · {found.get('category')}" if (found and found.get("category")) else ""
        subtitle = f"{target['machine_name']} · Serviço {source_key}{cat}"
        bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "process":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de processos para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        procs_obj = payload.get("processes") if isinstance(payload.get("processes"), dict) else {}
        pname, _, pmetric = source_key.partition("|")
        pmetric = (pmetric or "cpu").lower()
        all_procs = list(procs_obj.get("top_cpu") or []) + list(procs_obj.get("top_memory") or [])
        matches = [p for p in all_procs if isinstance(p, dict) and str(p.get("name", "")).casefold() == pname.casefold()]
        if matches:
            if pmetric == "mem":
                value = round(max(float(p.get("mem_percent") or p.get("memory_percent") or 0) for p in matches), 2)
                lbl_m = "RAM"
            else:
                value = round(max(float(p.get("cpu_percent") or 0) for p in matches), 2)
                lbl_m = "CPU"
            unit = unit or "%"
            max_val = 100.0
            w_v = float(warn_th) if warn_th is not None else 70.0
            c_v = float(crit_th) if crit_th is not None else 90.0
            status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
            display_text = f"{value:.1f}%"
            status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
            subtitle = f"{target['machine_name']} · Processo {pname} ({lbl_m})"
            bar_items = [{"label": f"{pname} ({lbl_m})", "value": value, "display": display_text, "color": status_color}]
        else:
            running_names = [str(n).casefold() for n in (procs_obj.get("running_names") or [])]
            is_up = pname.casefold() in running_names
            value = 0.0
            unit = "%" if pmetric in ("cpu", "mem") else ""
            status_color = "#22C55E" if is_up else "#EF4444"
            display_text = "ATIVO (0.0%)" if is_up else "PARADO"
            status_badge = "OK" if is_up else "CRIT"
            subtitle = f"{target['machine_name']} · Processo {pname}"
            bar_items = [{"label": pname, "value": 100.0 if is_up else 0.0, "display": display_text, "color": status_color}]

    elif source_kind == "net_interface":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de rede para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        nifs = ((payload.get("network") or {}).get("interfaces")) or []
        ifname, _, nfield = source_key.partition("|")
        nfield = (nfield or "bytes_recv").lower()
        found = next((i for i in nifs if isinstance(i, dict) and str(i.get("name", "")).casefold() == ifname.casefold()), None)
        if not found:
            return {"kind": "lights", "empty_text": f"Interface '{ifname}' não encontrada na coleta.", "items": []}
        if nfield == "errors":
            value = float(int(found.get("errin") or 0) + int(found.get("errout") or 0))
            unit = unit or "erros"
            display_text = f"{int(value)} erros"
            status_color = "#EF4444" if value > 0 else "#22C55E"
            status_badge = "WARN" if value > 0 else "OK"
        else:
            raw_b = float(found.get(nfield) or 0)
            value = round(raw_b / (1024.0 * 1024.0), 2)
            unit = "MiB acumulados"
            display_text = f"{value:.1f} MiB acumulados"
            status_color = "#38BDF8"
            status_badge = "OK"
        max_val = max(value * 1.3, float(crit_th or 0), 10.0)
        subtitle = f"{target['machine_name']} · Interface {ifname} ({nfield})"
        bar_items = [{"label": f"{ifname} ({nfield})", "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "local_plugin":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de plugins para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        plugins = payload.get("local_plugins") or []
        found = next((p for p in plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == source_key.casefold()), None)
        if not found:
            return {"kind": "lights", "empty_text": f"Plugin '{source_key}' não reportado.", "items": []}
        st_code = str(found.get("status") or "OK").upper()
        status_color = STATUS_META.get(st_code, ("", "#38BDF8", ""))[1]
        value = 100.0 if st_code == "OK" else (50.0 if st_code == "WARN" else 0.0)
        display_text = f"{st_code} · {str(found.get('summary') or '')[:40]}".strip(" ·")
        status_badge = st_code
        subtitle = f"{target['machine_name']} · Plugin {source_key}"
        bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "local_plugin_metric":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de métricas de plugins para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        plugins = payload.get("local_plugins") or []
        pl_name, _, m_name = source_key.partition("::")
        found_pl = next((p for p in plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == pl_name.casefold()), None)
        if not found_pl:
            return {"kind": "lights", "empty_text": f"Plugin '{pl_name}' não reportado.", "items": []}
        found_m = next(
            (m for m in (found_pl.get("metrics") or []) if isinstance(m, dict) and str(m.get("name", "")).casefold() == m_name.casefold()),
            None,
        )
        if not found_m:
            return {"kind": "lights", "empty_text": f"Métrica '{m_name}' não reportada pelo plugin '{pl_name}'.", "items": []}
        value = round(float(found_m.get("value") or 0.0), 2)
        unit = unit or str(found_m.get("unit") or "")
        w_v = float(warn_th) if warn_th is not None else (float(found_m["warn"]) if found_m.get("warn") is not None else None)
        c_v = float(crit_th) if crit_th is not None else (float(found_m["crit"]) if found_m.get("crit") is not None else None)
        max_val = 100.0 if unit == "%" else max(value * 1.35, float(c_v or 0), float(w_v or 0), 10.0)
        _dir = metric_direction({**found_m, "warn": w_v, "crit": c_v})
        if limit_breached(value, c_v, _dir):
            status_color, status_badge = "#EF4444", "CRIT"
        elif limit_breached(value, w_v, _dir):
            status_color, status_badge = "#F59E0B", "WARN"
        else:
            pl_st = str(found_pl.get("status") or "OK").upper()
            status_color = STATUS_META.get(pl_st, ("", "#22C55E", ""))[1]
            status_badge = pl_st
        display_text = f"{value:.1f}%" if unit == "%" else (f"{int(value)} {unit}".strip() if float(value).is_integer() else f"{value:.2f} {unit}".strip())
        subtitle = f"{target['machine_name']} · {pl_name} → {m_name}"
        bar_items = [{"label": m_name, "value": value, "display": display_text, "color": status_color}]

    elif source_kind in ("snmp_metric", "snmp_interface", "snmp_oid"):
        snmp_obj = next((s for s in client_snmp if s["target_name"].casefold() == snmp_tname.casefold()), client_snmp[0] if client_snmp else None)
        if not snmp_obj:
            return {"kind": "lights", "empty_text": f"Dispositivo SNMP '{snmp_tname}' sem coleta.", "items": []}
        if source_kind == "snmp_metric":
            if source_key == "status":
                st_code = snmp_obj.get("status", "OFFLINE")
                status_color = STATUS_META.get(st_code, ("", "#94A3B8", ""))[1]
                value = 100.0 if st_code == "OK" else 50.0 if st_code == "WARN" else 0.0
                display_text = st_code
                status_badge = st_code
                subtitle = f"SNMP {snmp_obj['target_name']} ({snmp_obj['target_host']})"
            elif source_key in ("cpu_percent", "ram_percent", "interfaces_up", "interfaces_down", "sys_uptime_seconds"):
                raw = snmp_obj.get(source_key)
                scale = (1.0 / 3600.0) if source_key == "sys_uptime_seconds" else 1.0
                value = round(float(raw or 0) * scale, 2)
                if not unit:
                    unit = "%" if source_key.endswith("_percent") else ("h" if source_key == "sys_uptime_seconds" else "")
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                w_v = float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75)
                c_v = float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90)
                status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                display_text = f"{value:.1f}{unit}" if unit == "%" else f"{value:.1f} {unit}".strip()
                status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key}"
                if style in ("line", "histogram", "heatmap"):
                    rows = _dashboard_telemetry_rows(
                        db_path,
                        f"SELECT collected_at, {source_key} AS v FROM snmp_samples WHERE collector_machine_id=%s AND target_name=%s AND collected_at>=%s ORDER BY collected_at ASC LIMIT 240",
                        (int(snmp_obj["collector_machine_id"]), snmp_obj["target_name"], since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
                    )
                    series_labels = [_format_local_time_label(r["collected_at"], win_hours) for r in rows]
                    series_vals = [round(float(r["v"] or 0) * scale, 2) for r in rows]
            bar_items = [{"label": subtitle, "value": value or 0.0, "display": display_text, "color": status_color}]
        elif source_kind == "snmp_interface":
            ifaces = json.loads(snmp_obj.get("interfaces_json") or "[]")
            if_name, _, if_field = source_key.partition("|")
            if_field = (if_field or "status").lower()
            found_if = next(
                (i for i in ifaces if isinstance(i, dict) and str(i.get("name", "")).casefold() == if_name.casefold()),
                None,
            )
            if not found_if:
                return {"kind": "lights", "empty_text": f"Interface SNMP '{if_name}' não encontrada em {snmp_obj['target_name']}.", "items": []}
            oper = str(found_if.get("oper_status") or "unknown").lower()
            speed = int(found_if.get("speed_mbps") or 0)
            if if_field == "status":
                is_up = oper == "up"
                value = 100.0 if is_up else 0.0
                unit = ""
                status_color = "#22C55E" if is_up else "#EF4444"
                display_text = f"{oper.upper()}" + (f" ({speed} Mbps)" if speed else "")
                status_badge = "OK" if is_up else "CRIT"
            elif if_field == "speed_mbps":
                value = float(speed)
                unit = unit or "Mbps"
                status_color = "#22C55E" if oper == "up" else "#EF4444"
                display_text = f"{speed} Mbps ({oper.upper()})"
                status_badge = "OK" if oper == "up" else "CRIT"
                max_val = max(value * 1.2, 100.0)
            else:
                raw_oct = float(found_if.get("in_octets" if if_field == "in_mb" else "out_octets") or 0)
                value = round(raw_oct / (1024.0 * 1024.0), 2)
                unit = "MiB acumulados"
                status_color = "#22C55E" if oper == "up" else "#F59E0B"
                display_text = f"{value:.1f} MiB acumulados ({oper.upper()})"
                status_badge = "OK" if oper == "up" else "WARN"
                max_val = max(value * 1.3, float(crit_th or 0), 10.0)
            subtitle = f"SNMP {snmp_obj['target_name']} · Interface {if_name} ({if_field})"
            bar_items = [{"label": f"{if_name} ({if_field})", "value": value, "display": display_text, "color": status_color}]
        else:
            extra_vals = json.loads(snmp_obj.get("extra_oids_json") or "{}")
            base_key, sep_walk, walk_suffix = source_key.partition("::")
            oid_entry = extra_vals.get(base_key if sep_walk else source_key) if isinstance(extra_vals, dict) else None
            if oid_entry is None:
                return {"kind": "lights", "empty_text": f"OID/MIB '{source_key}' ainda não coletado em {snmp_obj['target_name']}.", "items": []}
            if sep_walk and isinstance(oid_entry, dict) and isinstance(oid_entry.get("values"), dict):
                if walk_suffix not in oid_entry["values"]:
                    return {"kind": "lights", "empty_text": f"Índice '{walk_suffix}' de '{base_key}' não encontrado em {snmp_obj['target_name']}.", "items": []}
                raw_v = oid_entry["values"][walk_suffix]
                unit = unit or str(oid_entry.get("unit") or "")
                num = _extract_numeric(raw_v)
                value = num if num is not None else 0.0
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                if warn_th is not None or crit_th is not None:
                    w_v = float(warn_th if warn_th is not None else max_val * 0.75)
                    c_v = float(crit_th if crit_th is not None else max_val * 0.90)
                    status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                    status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                else:
                    status_badge = snmp_obj.get("status", "OK")
                    status_color = STATUS_META.get(status_badge, ("", "#22C55E", ""))[1]
                display_text = f"{raw_v} {unit}".strip()
                subtitle = f"SNMP {snmp_obj['target_name']} · {base_key} [{walk_suffix}]"
                bar_items = [{"label": f"{base_key}[{walk_suffix}]", "value": value, "display": display_text, "color": status_color}]
                oid_entry = None
            if isinstance(oid_entry, dict) and "values" in oid_entry and isinstance(oid_entry["values"], dict):
                # WALK table -> great for bar/lights
                u_walk = unit or str(oid_entry.get("unit") or "")
                for wk, wv in list(oid_entry["values"].items())[:12]:
                    num = _extract_numeric(wv)
                    bar_items.append({
                        "label": f"{source_key}.{wk}",
                        "value": num if num is not None else 1.0,
                        "display": f"{wv} {u_walk}".strip(),
                        "color": "#38BDF8",
                    })
                value = float(len(oid_entry["values"]))
                display_text = f"{len(oid_entry['values'])} itens"
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key} (WALK)"
                status_badge = snmp_obj.get("status", "OK")
                status_color = STATUS_META.get(status_badge, ("", "#38BDF8", ""))[1]
                max_val = max((b["value"] for b in bar_items), default=10.0) or 10.0
            elif oid_entry is not None:
                raw_v = oid_entry.get("value") if isinstance(oid_entry, dict) else oid_entry
                u_get = unit or (str(oid_entry.get("unit") or "") if isinstance(oid_entry, dict) else "")
                unit = u_get
                num = _extract_numeric(raw_v)
                value = num if num is not None else 0.0
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                if warn_th is not None or crit_th is not None:
                    w_v = float(warn_th if warn_th is not None else max_val * 0.75)
                    c_v = float(crit_th if crit_th is not None else max_val * 0.90)
                    status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                    status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                else:
                    status_badge = snmp_obj.get("status", "OK")
                    status_color = STATUS_META.get(status_badge, ("", "#22C55E", ""))[1]
                display_text = f"{raw_v} {unit}".strip()
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key}"
                bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    # Render in whichever chart_style the user picked!
    if style in ("kpi", "stat"):
        return {"kind": "kpi", "value": value, "display": display_text, "badge": status_badge, "color": status_color, "subtitle": subtitle}
    if style == "traffic_light":
        return {
            "kind": "lights",
            "items": [{"label": f"{widget.get('title') or source_key}: {display_text}", "color": status_color, "tooltip": subtitle}],
        }
    if style in ("bar", "bar_gauge"):
        return {"kind": "bars", "max_val": max((b["value"] for b in bar_items), default=max_val) or max_val, "items": bar_items}
    if style == "pie":
        return {"kind": "pie", "items": bar_items, "subtitle": subtitle}
    if style in ("histogram", "heatmap"):
        return {"kind": style, "values": series_vals, "labels": series_labels, "unit": unit, "color": status_color, "bins": 8, "subtitle": subtitle}
    if style == "line":
        if not series_labels and value is not None:
            series_labels = [datetime.now().astimezone().strftime("%H:%M")]
            series_vals = [value]
        line_series_name = widget.get("title") or source_key
        if source_kind == "system_metric" and source_key in ("net_rx_bps", "net_tx_bps") and unit and unit not in line_series_name:
            line_series_name = f"{line_series_name} ({unit})"
        return {
            "kind": "line",
            "labels": series_labels,
            "x_title": "Hora do sistema",
            "y_max": 100 if unit == "%" else 0,
            "series": [{"name": line_series_name, "color": status_color, "values": series_vals}],
        }
    # default: gauge
    return {
        "kind": "gauge",
        "value": value or 0.0,
        "display": display_text,
        "unit": unit,
        "max_val": max_val,
        "warn": float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75),
        "crit": float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90),
        "color": status_color,
        "subtitle": subtitle,
    }


def _build_widget_render_data(
    widget: dict[str, Any],
    client_machines: list[dict[str, Any]],
    client_snmp: list[dict[str, Any]],
    db_path,
    *,
    telemetry_conn=None,
    query_cache=None,
) -> dict[str, Any]:
    wtype = widget["type"]
    by_mid = {int(m["machine_id"]): m for m in client_machines}
    target = by_mid.get(widget.get("machine_id")) if widget.get("machine_id") else (client_machines[0] if client_machines else None)

    if wtype in ("snmp_status_target", "snmp_interfaces_table"):
        snmp = next((s for s in client_snmp if str(s.get("target_name", "")).casefold() == str(widget.get("snmp_target_name") or "").casefold()), None)
        if not snmp:
            return {"kind": "lights", "empty_text": "Selecione um alvo SNMP com coleta ativa.", "items": []}
        if wtype == "snmp_status_target":
            status = str(snmp.get("status") or "UNKNOWN").upper()
            return {"kind": "lights", "items": [{"label": f"{snmp['target_name']} · {status}", "color": STATUS_META.get(status, ("", "#94A3B8", ""))[1], "tooltip": f"{snmp.get('target_host','')} · Interfaces UP {snmp.get('interfaces_up',0)} / DOWN {snmp.get('interfaces_down',0)} · Uptime {_format_uptime(snmp.get('sys_uptime_seconds',0))}"}]}
        try:
            ifaces = json.loads(snmp.get("interfaces_json") or "[]")
        except (TypeError, ValueError):
            ifaces = []
        since = (datetime.now(UTC) - timedelta(hours=int(widget.get("window_hours") or 24))).strftime("%Y-%m-%dT%H:%M:%SZ")
        history = _dashboard_telemetry_rows(
            db_path,
            "SELECT collected_at,interfaces_json FROM snmp_samples WHERE collector_machine_id=%s AND target_name=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240",
            (int(snmp.get("collector_machine_id") or 0), snmp["target_name"], since), telemetry_conn=telemetry_conn, query_cache=query_cache,
        )
        history = list(reversed(list(history)))
        rate_rows = _build_snmp_interface_rate_table(ifaces, history)
        rows = [{"cells": [i.get("name") or i.get("index"), {"text": str(i.get("oper_status") or "unknown").upper(), "status": "OK" if str(i.get("oper_status")).lower() == "up" else "CRIT"}, i.get("speed_mbps") or "—", f"{float(i['RX (MB/s)']):.4f}" if i.get("RX (MB/s)") is not None else "aguardando coleta", f"{float(i['TX (MB/s)']):.4f}" if i.get("TX (MB/s)") is not None else "aguardando coleta"]} for i in rate_rows]
        return {"kind": "table", "columns": ["Interface", "Estado", "Velocidade (Mbps)", "RX (MB/s)", "TX (MB/s)"], "rows": rows, "max_rows": 200}

    if wtype == "custom_metric":
        return _build_custom_metric_render_data(widget, target, client_snmp, db_path, telemetry_conn=telemetry_conn, query_cache=query_cache)

    if wtype == "traffic_light_client":
        tl_items = []
        for m in client_machines:
            tl_res = _resolve_machine_traffic_light(m, client_snmp, db_path)
            crit_d = resolve_critical_disk(m.get("latest"), m.get("monitoring_rules_json"))
            lbl_extra = f" · {tl_res['item_label']}: {tl_res['detail_value']}" if tl_res["is_custom"] and tl_res["detail_value"] else ""
            tl_items.append({
                "label": f"{m['machine_name']} ({tl_res['status']}{lbl_extra})",
                "color": STATUS_META.get(tl_res["status"], ("", "#94A3B8", ""))[1],
                "tooltip": (
                    f"{tl_res['item_label']} · CPU {m['latest']['cpu_percent']:.1f}% · RAM {m['latest']['ram_percent']:.1f}% · "
                    f"Disco ({crit_d['mountpoint']}) {crit_d['percent']:.1f}%"
                    if m["latest"]
                    else m["effective_status"]
                ),
            })
        return {
            "kind": "lights",
            "empty_text": "Nenhuma máquina monitorada neste cliente.",
            "items": tl_items,
        }

    if wtype == "traffic_light_snmp":
        return {
            "kind": "lights",
            "empty_text": "Nenhum dispositivo SNMP reportado para este cliente.",
            "items": [
                {
                    "label": f"{s['target_name']} ({s['status']})",
                    "color": STATUS_META.get(s["status"], ("", "#94A3B8", ""))[1],
                    "tooltip": f"{s['target_host']} · IF UP {s['interfaces_up']} / DOWN {s['interfaces_down']}",
                }
                for s in client_snmp
            ],
        }

    if wtype == "status_table_client":
        rows = []
        for m in client_machines:
            status = str(m.get("effective_status") or "PENDING").upper()
            if status == "OFFLINE":
                status = "CRIT"
            rows.append({"cells": [m.get("machine_name") or "-", {"text": status, "status": status}, "Agente de monitoração"]})
        for s in client_snmp:
            status = str(s.get("status") or "UNKNOWN").upper()
            if status == "OFFLINE":
                status = "CRIT"
            rows.append({"cells": [s.get("target_name") or s.get("target_host") or "-", {"text": status, "status": status}, "SNMP via coletor"]})
        return {"kind": "table", "columns": ["Host / dispositivo", "Status", "Coleta"], "rows": rows, "max_rows": 200}

    if wtype in ("hosts_status_lights", "hosts_status_table"):
        host_filter = {str(k).strip().lower() for k in (widget.get("host_filter") or [])}
        def _picked(machine_key: str, snmp_key: str) -> bool:
            return not host_filter or machine_key in host_filter or snmp_key in host_filter
        host_rows = []
        for m in client_machines:
            if not _picked(f"machine:{int(m.get('machine_id') or 0)}", ""):
                continue
            status = str(m.get("effective_status") or "PENDING").upper()
            status = "CRIT" if status == "OFFLINE" else status
            tl_res = _resolve_machine_traffic_light(m, [], db_path)
            host_rows.append({
                "label": str(m.get("machine_name") or "Máquina"),
                "status": status if status in STATUS_META else "UNKNOWN",
                "kind": "Agente",
                "detail": f"{tl_res['item_label']} · CPU {m['latest']['cpu_percent']:.1f}% · RAM {m['latest']['ram_percent']:.1f}%" if m.get("latest") else status,
                "collected_at": (m.get("latest") or {}).get("collected_at"),
            })
        for s in client_snmp:
            name = str(s.get("target_name") or s.get("target_host") or "-")
            if not _picked("", f"snmp:{name.strip().lower()}"):
                continue
            status = str(s.get("status") or "UNKNOWN").upper()
            status = "CRIT" if status == "OFFLINE" else status
            host_rows.append({
                "label": name,
                "status": status if status in STATUS_META else "UNKNOWN",
                "kind": "SNMP",
                "detail": f"{s.get('target_host') or ''} · IF UP {int(s.get('interfaces_up') or 0)} / DOWN {int(s.get('interfaces_down') or 0)}".strip(" ·"),
                "collected_at": s.get("collected_at"),
            })
        _rank = {"CRIT": 0, "WARN": 1, "UNKNOWN": 2, "PENDING": 3, "REVOKED": 4, "OK": 5}
        host_rows.sort(key=lambda r: (_rank.get(r["status"], 2), r["label"].casefold()))
        if not host_rows:
            return {"kind": "lights", "empty_text": "Nenhum host selecionado ou descoberto neste cliente.", "items": []}
        if wtype == "hosts_status_lights":
            return {
                "kind": "lights",
                "grid": True,
                "column_min_px": 230,
                "items": [
                    {"label": f"{r['label']} · {r['status']}", "color": STATUS_META.get(r["status"], ("", "#94A3B8", ""))[1], "tooltip": f"{r['kind']} · {r['detail']}"}
                    for r in host_rows[:250]
                ],
            }
        return {
            "kind": "table",
            "columns": ["Host", "Coleta", "Status", "Detalhe"],
            "column_widths": [3, 1.1, 1.1, 4],
            "nowrap_columns": [1, 2],
            "rows": [
                {"cells": [r["label"], r["kind"], {"text": r["status"], "status": r["status"]}, str(r["detail"] or "-")]}
                for r in host_rows
            ],
            "max_rows": 300,
        }

    if wtype == "status_distribution_client":
        counts = {"OK": 0, "WARN": 0, "CRIT": 0, "UNKNOWN": 0}
        for item in client_machines:
            status = str(item.get("effective_status") or "UNKNOWN").upper()
            status = "CRIT" if status == "OFFLINE" else status
            counts[status if status in counts else "UNKNOWN"] += 1
        for item in client_snmp:
            status = str(item.get("status") or "UNKNOWN").upper()
            status = "CRIT" if status == "OFFLINE" else status
            counts[status if status in counts else "UNKNOWN"] += 1
        colors = {"OK": "#22C55E", "WARN": "#F59E0B", "CRIT": "#EF4444", "UNKNOWN": "#94A3B8"}
        return {"kind": "pie", "items": [{"label": status, "value": count, "display": str(count), "color": colors[status]} for status, count in counts.items() if count]}

    if not target:
        return {"kind": "lights", "empty_text": "Selecione uma máquina com agente ativo.", "items": []}

    latest = target.get("latest")
    thresholds = normalize_thresholds(target.get("thresholds_json"))
    mid = int(target["machine_id"])

    if wtype in ("state_history_machine", "security_logs_machine"):
        hours = int(widget.get("window_hours") or 24)
        since_iso = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if wtype == "state_history_machine":
            events = _dashboard_telemetry_rows(
                db_path,
                "SELECT previous_status, new_status, summary, created_at FROM telemetry_events WHERE machine_id=%s AND created_at>=%s ORDER BY created_at ASC LIMIT 120",
                (mid, since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
            )
            now_dt = datetime.now(UTC)
            period_start = now_dt - timedelta(hours=hours)
            parsed = []
            for event in events:
                try:
                    when = datetime.fromisoformat(str(event["created_at"]).replace("Z", "+00:00"))
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=UTC)
                except (TypeError, ValueError):
                    continue
                parsed.append((event, when))
            states = []
            if parsed:
                first_event, first_at = parsed[0]
                previous = str(first_event["previous_status"] or "").upper()
                if previous and first_at > period_start:
                    seconds = max(1.0, (first_at - period_start).total_seconds())
                    states.append({"status": previous, "at": _format_local_time_label(period_start.isoformat(), hours), "duration_sec": seconds, "summary": "Estado anterior ao primeiro evento do período"})
                for idx, (event, when) in enumerate(parsed):
                    next_at = parsed[idx + 1][1] if idx + 1 < len(parsed) else now_dt
                    seconds = max(1.0, (next_at - when).total_seconds())
                    minutes = max(1, round(seconds / 60))
                    duration = f"{minutes} min" if minutes < 60 else f"{minutes // 60} h {minutes % 60} min"
                    states.append({"status": str(event["new_status"] or "UNKNOWN").upper(), "at": _format_local_time_label(event["created_at"], hours), "duration_sec": seconds, "duration": duration, "summary": str(event["summary"] or "")[:160]})
            if not states:
                cur = str(target.get("effective_status") or "UNKNOWN").upper()
                states = [{"status": "CRIT" if cur == "OFFLINE" else cur, "at": "Agora", "duration_sec": 1, "summary": "Sem mudança de estado registrada no período; estado atual exibido."}]
            return {"kind": "timeline", "items": [{"label": target.get("machine_name") or "Máquina", "states": states}]}
        events = _dashboard_telemetry_rows(
            db_path,
            "SELECT status, summary, created_at, acknowledgement FROM security_alert_events WHERE machine_id=%s AND created_at>=%s ORDER BY created_at DESC LIMIT 100",
            (mid, since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
        )
        return {"kind": "logs", "rows": [{"status": str(e["status"] or "UNKNOWN").upper(), "summary": ("Reconhecido · " if e["acknowledgement"] else "") + str(e["summary"] or "Evento de segurança"), "at": _format_local_time_label(e["created_at"], hours)} for e in events]}

    if wtype == "availability_machine":
        # Availability is independent of service/CPU health: a reachable host is
        # OK even if its health score is WARN/CRIT; missing/stale contact is CRIT.
        effective = str(target.get("effective_status") or "PENDING").upper()
        online = effective in ("OK", "WARN", "CRIT")
        return {
            "kind": "kpi",
            "value": "OK" if online else "CRIT",
            "display": "OK · ONLINE" if online else "CRIT · OFFLINE",
            "color": "#22C55E" if online else "#EF4444",
            "badge": "Online" if online else "Offline",
            "subtitle": f"{target['machine_name']} · conectividade do agente",
        }

    if wtype == "traffic_light_machine":
        tl_res = _resolve_machine_traffic_light(target, client_snmp, db_path)
        st_code = tl_res["status"]
        return {
            "kind": "lights",
            "items": [
                {
                    "label": f"{target['machine_name']} ({tl_res['item_label']}): {tl_res['badge_text']}",
                    "color": STATUS_META.get(st_code, ("", "#94A3B8", ""))[1],
                    "tooltip": f"Uptime: {_format_uptime(latest['uptime_seconds'])}" if latest else "Sem coleta",
                }
            ],
        }

    if wtype == "hardware_card":
        hw = target.get("hardware") or {}
        if not hw:
            return {"kind": "kv", "rows": [("Status", "Aguardando inventário do agente")]}
        return {
            "kind": "kv",
            "rows": [
                ("Modelo", f"{hw.get('manufacturer', '')} {hw.get('model', '')}".strip() or "-"),
                ("CPU", f"{hw.get('cpu_model', '-')[:48]} ({hw.get('cpu_cores', 0)}c/{hw.get('cpu_threads', 0)}t)"),
                ("RAM", _format_bytes(hw.get("ram_total_bytes", 0))),
                ("SO", f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip() or "-"),
                ("Serial", hw.get("serial_number") or "-"),
            ],
        }

    if not latest:
        return {"kind": "lights", "empty_text": f"Sem telemetria de {target['machine_name']}.", "items": []}

    if wtype == "gauge_cpu":
        return {"kind": "gauge", "value": latest["cpu_percent"], "warn": thresholds["cpu_warn"], "crit": thresholds["cpu_crit"], "subtitle": f"{target['machine_name']} · Load {latest['cpu_load_1m']:.2f}"}
    if wtype == "gauge_ram":
        return {"kind": "gauge", "value": latest["ram_percent"], "warn": thresholds["ram_warn"], "crit": thresholds["ram_crit"], "subtitle": f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])}"}
    if wtype == "gauge_disk":
        crit_d = resolve_critical_disk(latest, target.get("monitoring_rules_json"))
        return {
            "kind": "gauge",
            "value": crit_d["percent"],
            "warn": thresholds["disk_warn"],
            "crit": thresholds["disk_crit"],
            "subtitle": f"{target['machine_name']} · Disco {crit_d['label']}",
        }

    payload = json.loads(latest.get("payload_json") or "{}")
    if wtype == "bar_disks":
        disks = payload.get("disks") or []
        return {
            "kind": "bars",
            "max_val": 100,
            "items": [
                {
                    "label": str(d.get("mountpoint") or d.get("device") or "%s"),
                    "value": round(float(d.get("percent") or 0), 1),
                    "display": f"{float(d.get('percent') or 0):.1f}%",
                    "color": "#EF4444" if float(d.get("percent") or 0) >= thresholds["disk_crit"] else "#F59E0B" if float(d.get("percent") or 0) >= thresholds["disk_warn"] else "#22C55E",
                }
                for d in disks
            ],
        }

    if wtype == "bar_top_processes":
        top_mem = (payload.get("processes") or {}).get("top_memory") or []
        return {
            "kind": "bars",
            "max_val": max((_proc_mem_pct(p) for p in top_mem), default=10.0) or 10.0,
            "items": [
                {
                    "label": f"{p.get('name', '%s')} ({p.get('pid', '')})",
                    "value": _proc_mem_pct(p),
                    "display": f"{_proc_mem_pct(p):.1f}% ({_format_bytes(p.get('rss_bytes', 0))})" if p.get("rss_bytes") else f"{_proc_mem_pct(p):.1f}%",
                    "color": "#A78BFA",
                }
                for p in top_mem[:8]
            ],
        }

    if wtype == "traffic_light_services":
        monitored = json.loads(target.get("monitored_services_json") or "[]")
        svcs = payload.get("services") or []
        svc_map = {str(s.get("name", "")).casefold(): s for s in svcs if isinstance(s, dict)}
        chosen = monitored or [str(s.get("name", "")) for s in svcs[:12] if s.get("name")]
        def service_status(raw: Any) -> str:
            text = str(raw or "").strip().casefold()
            if text in ("running", "active", "ok", "healthy", "up"):
                return "OK"
            if text in ("warn", "warning", "degraded", "starting", "pending"):
                return "WARN"
            if text in ("critical", "crit", "failed", "stopped", "down", "inactive", "error"):
                return "CRIT"
            return "UNKNOWN"
        return {
            "kind": "lights",
            "empty_text": "Nenhum serviço reportado.",
            "items": [
                {
                    "label": f"{name}: {service_status((svc_map.get(name.casefold()) or {}).get('status'))}",
                    "color": STATUS_META.get(service_status((svc_map.get(name.casefold()) or {}).get("status")), ("", "#94A3B8", ""))[1],
                    "tooltip": target["machine_name"],
                }
                for name in chosen
            ],
        }

    if wtype == "table_services_status":
        monitored = json.loads(target.get("monitored_services_json") or "[]")
        svcs = payload.get("services") or []
        svc_map = {str(s.get("name", "")).casefold(): s for s in svcs if isinstance(s, dict)}
        chosen = monitored or [str(s.get("name", "")) for s in svcs[:100] if s.get("name")]
        rows = []
        for name in chosen:
            svc = svc_map.get(str(name).casefold())
            raw = (svc or {}).get("status")
            raw_norm = str(raw or "").strip().casefold()
            status = "OK" if raw_norm in ("running", "active", "ok", "healthy", "up") else "WARN" if raw_norm in ("warn", "warning", "degraded", "starting", "pending") else "CRIT" if raw_norm in ("critical", "crit", "failed", "stopped", "down", "inactive", "error") else "UNKNOWN"
            rows.append({"cells": [str(name), {"text": status, "status": status}, str(raw or "Não reportado")]})
        return {"kind": "table", "columns": ["Serviço", "Status", "Valor reportado"], "rows": rows}

    # Séries temporais
    hours = int(widget.get("window_hours") or 24)
    since_iso = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    samples = [
        dict(r)
        for r in _dashboard_telemetry_rows(
            db_path,
            "SELECT collected_at,cpu_percent,ram_percent,disk_max_percent,tcp_established,tcp_listen,tcp_time_wait,tcp_close_wait,net_rx_bps,net_tx_bps FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240",
            (mid, since_iso), telemetry_conn=telemetry_conn, query_cache=query_cache,
        )
    ]
    samples.reverse()
    labels = [_format_local_time_label(s["collected_at"], hours) for s in samples]
    if wtype == "xy_cpu_ram_machine":
        return {
            "kind": "scatter",
            "x_title": "CPU (%)",
            "y_title": "RAM (%)",
            "points": [
                {"x": float(s.get("cpu_percent") or 0), "y": float(s.get("ram_percent") or 0), "label": labels[idx]}
                for idx, s in enumerate(samples)
            ],
        }
    if wtype == "line_resources":
        crit_d = resolve_critical_disk(latest, target.get("monitoring_rules_json"))
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "y_max": 100,
            "series": [
                {"name": "CPU %", "color": "#38BDF8", "values": [s["cpu_percent"] for s in samples]},
                {"name": "RAM %", "color": "#A78BFA", "values": [s["ram_percent"] for s in samples]},
                {"name": f"Disco ({crit_d['mountpoint']}) %", "color": "#F59E0B", "values": [s["disk_max_percent"] for s in samples]},
            ],
        }
    if wtype == "line_tcp":
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "series": [
                {"name": "ESTABLISHED", "color": "#22C55E", "values": [s["tcp_established"] for s in samples]},
                {"name": "LISTEN", "color": "#38BDF8", "values": [s["tcp_listen"] for s in samples]},
                {"name": "TIME_WAIT", "color": "#F59E0B", "values": [s["tcp_time_wait"] for s in samples]},
                {"name": "CLOSE_WAIT", "color": "#EF4444", "values": [s["tcp_close_wait"] for s in samples]},
            ],
        }
    if wtype == "line_network":
        net_unit, net_div = _select_network_rate_unit(
            [s["net_rx_bps"] for s in samples] + [s["net_tx_bps"] for s in samples]
        )
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "series": [
                {"name": f"RX ({net_unit})", "color": "#22C55E", "values": [round(float(s["net_rx_bps"] or 0) / net_div, 2) for s in samples]},
                {"name": f"TX ({net_unit})", "color": "#38BDF8", "values": [round(float(s["net_tx_bps"] or 0) / net_div, 2) for s in samples]},
            ],
        }
    return {"kind": "lights", "items": []}


def _resolve_map_markers_render(
    markers: list[dict[str, Any]],
    client_machines: list[dict[str, Any]],
    client_snmp: list[dict[str, Any]],
    db_path=None,
    *,
    telemetry_conn=None,
    query_cache=None,
) -> list[dict[str, Any]]:
    by_mid = {int(m["machine_id"]): m for m in client_machines}
    by_snmp = {str(s["target_name"]).casefold(): s for s in client_snmp}
    resolved = []
    for m in markers:
        status = "OFFLINE"
        metric_short = ""
        tooltip = m["label"]
        if m["kind"] == "machine":
            target = by_mid.get(m.get("machine_id"))
            if target:
                status = target["effective_status"]
                if target["latest"]:
                    lt = target["latest"]
                    metric_short = f"CPU {lt['cpu_percent']:.0f}% · RAM {lt['ram_percent']:.0f}%"
                    tooltip = f"{target['machine_name']} ({status}) · CPU {lt['cpu_percent']:.1f}% · RAM {lt['ram_percent']:.1f}% · Disco {lt['disk_max_percent']:.1f}% · Uptime {_format_uptime(lt['uptime_seconds'])}"
                else:
                    tooltip = f"{target['machine_name']} ({status})"
        elif m["kind"] == "service":
            target = by_mid.get(m.get("machine_id"))
            svc_req = str(m.get("service_name") or "").strip()
            if target and target["latest"]:
                payload = json.loads(target["latest"].get("payload_json") or "{}")
                svcs = payload.get("services") or []
                found = next((s for s in svcs if str(s.get("name", "")).casefold() == svc_req.casefold()), None)
                if found and str(found.get("status", "")).lower() in ("running", "active", "ok"):
                    status = "OK"
                    metric_short = "ativo"
                else:
                    status = "CRIT"
                    metric_short = (found.get("status") if found else "ausente")
                tooltip = f"{target['machine_name']} · Serviço {svc_req}: {metric_short}"
            else:
                status = "OFFLINE"
                tooltip = f"Serviço {svc_req}: sem telemetria"
        elif m["kind"] == "snmp":
            snmp = by_snmp.get(str(m.get("snmp_target_name") or "").casefold())
            if snmp:
                status = snmp["status"]
                metric_short = f"UP {snmp['interfaces_up']} / DN {snmp['interfaces_down']}"
                tooltip = f"{snmp['target_name']} ({snmp['target_host']}) · {status} · Uptime {_format_uptime(snmp['sys_uptime_seconds'])}"
        elif m["kind"] == "item":
            catalog = discover_client_monitoring_items(client_machines, client_snmp)
            item = next((it for it in catalog if it.get("source_kind") == m.get("source_kind") and it.get("source_key") == m.get("source_key") and str(it.get("snmp_target_name") or "").casefold() == str(m.get("snmp_target_name") or "").casefold() and (not m.get("machine_id") or int(it.get("machine_id") or 0) == int(m["machine_id"]))), None)
            if item:
                shown = item.get("current_display") or "sem valor"
                item.get("current_value")
                status = "OK"
                if item.get("source_kind") in ("service", "local_plugin"):
                    text = str(shown).upper()
                    status = "OK" if text.startswith(("RUNNING", "ACTIVE", "OK")) else ("WARN" if "WARN" in text else "CRIT")
                elif item.get("source_kind") == "snmp_metric" and item.get("source_key") == "status":
                    status = str(shown).upper()
                elif item.get("source_kind") in ("snmp_interface",) and "|status" in str(item.get("source_key")):
                    status = "OK" if str(shown).upper().startswith("UP") else "CRIT"
                metric_short = str(shown)[:42]
                tooltip = f"{m['label']} · {item.get('item_name')}: {shown}"
                if item.get("source_kind") in ("net_interface_traffic", "snmp_interface_traffic") and db_path:
                    target = by_mid.get(item.get("machine_id"))
                    data = _build_custom_metric_render_data({"source_kind": item["source_kind"], "source_key": item["source_key"], "snmp_target_name": item.get("snmp_target_name"), "window_hours": 24, "chart_style": "line"}, target, client_snmp, db_path, telemetry_conn=telemetry_conn, query_cache=query_cache)
                    series = data.get("series") or []
                    rx = (series[0].get("values") or [])[-1] if len(series) > 0 and series[0].get("values") else None
                    tx = (series[1].get("values") or [])[-1] if len(series) > 1 and series[1].get("values") else None
                    if rx is not None and tx is not None:
                        # Convert the helper's displayed rate unit back to decimal MB/s.
                        unit_name = str(series[0].get("name") or "")
                        factor = {"B/s": 1e-6, "KB/s": 1e-3, "MB/s": 1, "GB/s": 1e3}.get(unit_name.split("(")[-1].rstrip(")"), 1e-6)
                        rx_mb, tx_mb = float(rx) * factor, float(tx) * factor
                        metric_short = f"RX {rx_mb:.3f} · TX {tx_mb:.3f} MB/s"
                        tooltip = f"{m['label']} · {item.get('item_name')} · RX {rx_mb:.3f} MB/s · TX {tx_mb:.3f} MB/s (delta dos contadores)"
        color = STATUS_META.get(status, ("", "#94A3B8", ""))[1]
        resolved.append({**m, "status": status, "color": color, "metric_short": metric_short, "tooltip": tooltip})
    return resolved


class _DashboardFragmentStreamlitProxy:
    """Route dashboard edits and nested-fragment actions to the dashboard region."""

    def __init__(self, streamlit_module):
        self._streamlit_module = streamlit_module

    def __getattr__(self, name):
        return getattr(self._streamlit_module, name)

    def rerun(self, scope="fragment"):
        return self._streamlit_module.rerun(scope=scope)


def _render_custom_dashboards_fragment(st, *args, **kwargs):
    @st.fragment(key="monitoring_custom_dashboards")
    def _dashboard_region():
        _render_custom_dashboards_tab(st, *args, **kwargs)

    _dashboard_region()


def _render_custom_dashboards_tab(
    st,
    db_ctx,
    db_path,
    user: dict[str, Any],
    clients: list,
    company_label,
    get_fernet,
    audit_event,
    palette: dict[str, str],
    can_edit_monitoring: bool,
    is_admin_user: bool,
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    allowed_client_ids: set[int] | None = None,
    fullscreen_mode: bool = False,
) -> None:
    if not fullscreen_mode and not isinstance(st, _DashboardFragmentStreamlitProxy):
        st = _DashboardFragmentStreamlitProxy(st)
    if not clients:
        st.info("Nenhum cliente acessível para configurar dashboards.")
        return

    client_choices = client_selector_options(clients)
    client_label_by_id = {int(c["id"]): str(company_label(c)) for c in clients}

    if fullscreen_mode:
        fs_cid = st.session_state.get("dash_fullscreen_client_id")
        if fs_cid in client_label_by_id:
            client_id = int(fs_cid)
            selected_client_label = client_label_by_id[client_id]
        else:
            selected_client_label = client_label_by_id[next(iter(client_label_by_id))]
            client_id = next(iter(client_label_by_id))
        rotation_active = bool(st.session_state.get("dash_fullscreen_rotation", False))
        rotation_interval = int(st.session_state.get("dash_fullscreen_rot_sec", 30))
        dash_refresh_label = str(st.session_state.get("dash_fullscreen_refresh_label", DEFAULT_PANEL_REFRESH_LABEL))
        _fs_sec = PANEL_REFRESH_OPTIONS.get(dash_refresh_label, 60)
        dash_refresh_delta = timedelta(seconds=int(_fs_sec)) if _fs_sec else None
    else:
        top1, top2, top3, top4, top5 = st.columns([2.0, 1.2, 1.1, 1.3, 1.0], vertical_alignment="bottom")
        if st.session_state.get("dash_selected_client") not in client_choices:
            st.session_state.pop("dash_selected_client", None)
        selected_client_label = top1.selectbox("Cliente do Dashboard", list(client_choices), key="dash_selected_client", persist_state="page")
        client_id = client_choices[selected_client_label]

    client_machines = [m for m in enriched if int(m["client_id"]) == client_id]
    client_snmp = [s for s in snmp_rows if int(s["client_id"]) == client_id]

    with db_ctx() as conn:
        pages = list_client_dashboards(conn, client_id)

    can_edit = bool(can_edit_monitoring or is_admin_user)

    def _exit_dashboard_fullscreen() -> None:
        """Stop rotation and rebuild the route that owns the fullscreen view.

        This callback can run inside the nested rotating fragment. A fragment-
        scoped rerun would only advance that fragment to another dashboard;
        the app rerun is required to remount the normal monitoring route.
        """
        return_page = st.session_state.get("dash_fullscreen_return_page")
        if return_page:
            st.session_state["current_page"] = return_page
        st.session_state["dash_fullscreen_rotation"] = False
        st.session_state[f"dash_rot_active_{client_id}"] = False
        st.session_state[f"dash_rot_idx_{client_id}"] = 0
        st.session_state["dash_fullscreen_active"] = False
        st.session_state["dash_fullscreen_trigger_js"] = "exit"
        st.rerun(scope="app")

    if not fullscreen_mode:
        top2.markdown("<div style='height:27px;font-size:0.875rem;line-height:1.5rem'>Visualização rotativa</div>", unsafe_allow_html=True)
        rotation_active = top2.toggle("Ativar visualização rotativa", value=False, key=f"dash_rot_active_{client_id}", label_visibility="collapsed")
        default_rot = int(pages[0]["rotation_seconds"]) if pages else 30
        rot_idx = ROTATION_OPTIONS.index(default_rot) if default_rot in ROTATION_OPTIONS else 2
        rotation_interval = top3.selectbox(
            "Tempo de rotação (segundos)",
            list(ROTATION_OPTIONS),
            index=rot_idx,
            key=f"dash_rot_sec_{client_id}", persist_state="page",
        )
        dash_refresh_label, dash_refresh_delta = _select_panel_refresh_delta(top4, key=f"dash_refresh_interval_{client_id}")
        top5.markdown("<div aria-hidden='true' style='height:27px'></div>", unsafe_allow_html=True)
        if top5.button(
            "Tela cheia",
            key=f"dash_enter_fs_top_{client_id}",
            type="secondary",
            width="stretch",
            disabled=not pages,
            help="Abrir este painel ou a visualização rotativa em tela cheia",
        ):
            st.session_state["dash_fullscreen_active"] = True
            st.session_state["dash_fullscreen_kind"] = "custom_dashboard"
            st.session_state["dash_fullscreen_return_page"] = st.session_state.get("current_page", NAV_MONITORING)
            st.session_state["dash_fullscreen_return_tab"] = st.session_state.get("monitoring_main_tabs", MON_MAIN_TAB_DASHBOARDS)
            st.session_state["dash_fullscreen_client_id"] = client_id
            st.session_state["dash_fullscreen_rotation"] = bool(rotation_active)
            st.session_state["dash_fullscreen_rot_sec"] = int(rotation_interval)
            st.session_state["dash_fullscreen_refresh_label"] = dash_refresh_label
            st.session_state["dash_fullscreen_trigger_js"] = "enter"
            st.rerun(scope="app")

    if can_edit and not fullscreen_mode:
        with st.expander("Criar nova página de dashboard para este cliente", expanded=not pages):
            with st.form(f"create_dash_form_{client_id}"):
                c1, c2, c3, c4 = st.columns([2.2, 1.4, 1.2, 1.2])
                new_dash_name = c1.text_input("Nome da página", placeholder="Ex.: NOC Geral ou Planta Datacenter")
                new_dash_type_label = c2.selectbox("Tipo de página", list(DASH_TYPE_OPTIONS), format_func=label_func(DASH_TYPE_LABELS))
                new_dash_rot_en = c3.checkbox("Incluir na rotação", value=True)
                new_dash_rot_sec = c4.selectbox("Tempo padrão (s)", list(ROTATION_OPTIONS), index=2)
                if st.form_submit_button("Criar página de dashboard", type="primary"):
                    if not new_dash_name.strip():
                        st.error("Informe um nome para a página.")
                    else:
                        dtype = DASH_TYPE_MAP if new_dash_type_label == DASH_TYPE_MAP else DASH_TYPE_GRID
                        first_mid = int(client_machines[0]["machine_id"]) if client_machines else None
                        init_layout = build_default_grid_layout(first_mid) if dtype == "grid" else []
                        with db_ctx() as conn:
                            new_id = create_client_dashboard(
                                conn,
                                client_id,
                                new_dash_name.strip(),
                                dashboard_type=dtype,
                                rotation_enabled=bool(new_dash_rot_en),
                                rotation_seconds=int(new_dash_rot_sec),
                                layout=init_layout,
                                created_by=user["username"],
                            )
                        audit_event("CREATE_DASHBOARD", "dashboard", new_id, {"client_id": client_id, "type": dtype})
                        st.session_state[f"dash_active_page_{client_id}"] = new_id
                        st.success("Página de dashboard criada.")
                        st.rerun()

    if not pages:
        st.info("Este cliente ainda não possui páginas de dashboard. Consulte um administrador para configurá-las." if not can_edit else "Este cliente ainda não possui páginas de dashboard. Crie uma acima (Grade ou Mapa).")
        return

    # Visualização rotativa automática via st.fragment
    if rotation_active:
        rot_pages = [p for p in pages if p["rotation_enabled"]] or pages
        rot_key = f"dash_rot_idx_{client_id}"
        if rot_key not in st.session_state:
            st.session_state[rot_key] = 0

        @st.fragment(run_every=timedelta(seconds=int(rotation_interval)))
        def _rotating_viewer():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
            live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
            live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
            idx = int(st.session_state.get(rot_key, 0)) % len(rot_pages)
            active_page = rot_pages[idx]
            st.session_state[rot_key] = (idx + 1) % len(rot_pages)
            if fullscreen_mode:
                fs_controls = st.container(key="dash_fullscreen_controls")
                fs_cols = fs_controls.columns([0.9, 1.35, 1.65, 1.0, 1.05, 1.3, 1.25])
                fs_cols[0].markdown("**Synapse Admin**")
                fs_cols[1].markdown(f"**Cliente:** {html.escape(selected_client_label)}")
                fs_cols[2].markdown(f"**Painel:** {html.escape(str(active_page['name']))} · {idx + 1}/{len(rot_pages)}")
                saved_aspect = str(active_page.get("fullscreen_aspect_ratio") or "16:9")
                if saved_aspect not in FULLSCREEN_ASPECT_RATIOS:
                    saved_aspect = "16:9"
                aspect_key = f"dash_fullscreen_aspect_ratio_{int(active_page['id'])}"
                if can_edit:
                    fs_aspect = fs_cols[3].selectbox(
                        "Formato de tela", list(FULLSCREEN_ASPECT_RATIOS),
                        index=list(FULLSCREEN_ASPECT_RATIOS).index(saved_aspect),
                        key=aspect_key, label_visibility="collapsed",
                        help="A proporção é salva somente neste painel. Full usa toda a largura e altura disponíveis da janela.", persist_state="page",
                    )
                    if fs_aspect != saved_aspect:
                        with db_ctx() as conn:
                            update_client_dashboard(conn, int(active_page["id"]), fullscreen_aspect_ratio=fs_aspect)
                        active_page["fullscreen_aspect_ratio"] = fs_aspect
                        st.toast(f"Formato {fs_aspect} salvo para este painel.")
                else:
                    fs_aspect = saved_aspect
                    fs_cols[3].markdown(f"**{html.escape(saved_aspect)}**")
                fs_cols[4].markdown(f"**Atualização:** {html.escape(dash_refresh_label)}")
                if fs_cols[5].button("Pausar Rotação", key=f"dash_fs_pause_{client_id}", width="stretch"):
                    st.session_state["dash_fullscreen_rotation"] = False
                    st.rerun()
                fs_cols[6].button(
                    "Sair da tela cheia", key=f"dash_exit_rot_{client_id}", type="primary",
                    width="stretch", on_click=_exit_dashboard_fullscreen,
                )
            else:
                st.caption(f"Modo rotativo ({rotation_interval}s) · Página {idx + 1}/{len(rot_pages)}: {active_page['name']} · Atualizado em {format_server_datetime(server_now())}")
            if active_page["dashboard_type"] == "grid":
                layout_items = normalize_dashboard_layout(active_page["layout_json"])
                with open_telemetry_db(db_path) as telemetry_conn:
                    query_cache = {}
                    widgets_payload = [
                        {**w, "data": _build_widget_render_data(
                            w, live_cm, live_cs, db_path,
                            telemetry_conn=telemetry_conn, query_cache=query_cache,
                        )}
                        for w in layout_items
                    ]
                get_dashboard_grid_component()(
                    data={"editable": False, "palette": palette, "widgets": widgets_payload, "fullscreen": fullscreen_mode, "fullscreen_full": bool(fullscreen_mode and fs_aspect == "Full"), "fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(fs_aspect, 16 / 9) if fullscreen_mode else 16 / 9},
                    key=f"rot_grid_{active_page['id']}_{idx}_{'fs' if fullscreen_mode else 'norm'}",
                    height="stretch" if fullscreen_mode else "content",
                )
            else:
                bg_url = (
                    f"data:{active_page['background_image_mime']};base64,{active_page['background_image_b64']}"
                    if active_page.get("background_image_b64") and active_page.get("background_image_mime")
                    else ""
                )
                with open_telemetry_db(db_path) as telemetry_conn:
                    query_cache = {}
                    markers_res = _resolve_map_markers_render(
                        normalize_map_markers(active_page["markers_json"]),
                        live_cm,
                        live_cs,
                        db_path,
                        telemetry_conn=telemetry_conn,
                        query_cache=query_cache,
                    )
                get_dashboard_map_component()(
                    data={"editable": False, "palette": palette, "bg_data_url": bg_url, "markers": markers_res, "map_id": active_page["id"], "fullscreen": fullscreen_mode, "fullscreen_full": bool(fullscreen_mode and fs_aspect == "Full"), "fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(fs_aspect, 16 / 9) if fullscreen_mode else 16 / 9},
                    key=f"rot_nv_{active_page['id']}_{idx}_{'fs' if fullscreen_mode else 'norm'}",
                    height="stretch" if fullscreen_mode else "content",
                )

        _rotating_viewer()
        return

    # Seletor de página normal + modo edição
    page_map = {
        f"{p['page_order'] + 1}. {p['name']} ({'Mapa' if p['dashboard_type'] == 'map' else 'Grade'})": p
        for p in pages
    }
    p_labels = list(page_map.keys())
    saved_pid = st.session_state.get(f"dash_active_page_{client_id}")
    default_p_idx = next((i for i, p in enumerate(pages) if p["id"] == saved_pid), 0)
    if fullscreen_mode:
        active_page = pages[default_p_idx]
        did = int(active_page["id"])
        edit_mode = False
        fs_controls = st.container(key="dash_fullscreen_controls")
        fs_cols = fs_controls.columns([0.9, 1.35, 1.65, 1.0, 1.05, 1.3, 1.25])
        fs_cols[0].markdown("**Synapse Admin**")
        fs_cols[1].markdown(f"**Cliente:** {html.escape(selected_client_label)}")
        fs_cols[2].markdown(f"**Painel:** {html.escape(str(active_page['name']))}")
        saved_aspect = str(active_page.get("fullscreen_aspect_ratio") or "16:9")
        if saved_aspect not in FULLSCREEN_ASPECT_RATIOS:
            saved_aspect = "16:9"
        aspect_key = f"dash_fullscreen_aspect_ratio_{did}"
        if can_edit:
            fs_aspect = fs_cols[3].selectbox(
                "Formato de tela", list(FULLSCREEN_ASPECT_RATIOS),
                index=list(FULLSCREEN_ASPECT_RATIOS).index(saved_aspect),
                key=aspect_key, label_visibility="collapsed",
                help="A proporção é salva somente neste painel. Full usa toda a largura e altura disponíveis da janela.", persist_state="page",
            )
            if fs_aspect != saved_aspect:
                with db_ctx() as conn:
                    update_client_dashboard(conn, did, fullscreen_aspect_ratio=fs_aspect)
                active_page["fullscreen_aspect_ratio"] = fs_aspect
                st.toast(f"Formato {fs_aspect} salvo para este painel.")
        else:
            fs_aspect = saved_aspect
            fs_cols[3].markdown(f"**{html.escape(saved_aspect)}**")
        fs_cols[4].markdown(f"**Atualização:** {html.escape(dash_refresh_label)}")
        if fs_cols[5].button("Iniciar Rotação", key=f"dash_fs_start_{client_id}", disabled=len(pages) < 2, width="stretch"):
            st.session_state["dash_fullscreen_rotation"] = True
            st.rerun()
        fs_cols[6].button(
            "Sair da tela cheia", key=f"dash_exit_single_{client_id}", type="primary",
            width="stretch", on_click=_exit_dashboard_fullscreen,
        )
    else:
        sel_col, edit_col, fs_col = st.columns([3.0, 1.3, 1.0], vertical_alignment="bottom")
        selected_page_label = sel_col.selectbox("Página do dashboard", p_labels, index=default_p_idx, key=f"dash_page_sel_{client_id}", persist_state="page")
        active_page = page_map[selected_page_label]
        did = int(active_page["id"])
        st.session_state[f"dash_active_page_{client_id}"] = did
        edit_key = f"dash_edit_mode_{did}"
        if st.session_state.pop(f"dash_force_exit_{did}", False):
            st.session_state[edit_key] = False
        edit_col.markdown("<div style='height:27px;font-size:0.875rem;line-height:1.5rem'>Modo de edição</div>", unsafe_allow_html=True)
        edit_mode = edit_col.toggle("Ativar edição do layout e itens", value=False, key=edit_key, label_visibility="collapsed") if can_edit else False
        fs_col.markdown("<div style='height:27px'></div>", unsafe_allow_html=True)
        if fs_col.button("Painel em tela cheia", key=f"dash_enter_fs_single_{did}", width="stretch"):
            st.session_state["dash_fullscreen_active"] = True
            st.session_state["dash_fullscreen_return_page"] = st.session_state.get("current_page", NAV_MONITORING)
            st.session_state["dash_fullscreen_return_tab"] = st.session_state.get("monitoring_main_tabs", MON_MAIN_TAB_DASHBOARDS)
            st.session_state["dash_fullscreen_client_id"] = client_id
            st.session_state["dash_fullscreen_rotation"] = False
            st.session_state["dash_fullscreen_rot_sec"] = int(rotation_interval)
            st.session_state["dash_fullscreen_refresh_label"] = dash_refresh_label
            st.session_state["dash_fullscreen_trigger_js"] = "enter"
            st.rerun(scope="app")

        token_key = f"dash_edit_token_{did}"
        draft_key = f"dash_edit_draft_{did}"
        previous_lock_did = st.session_state.get("dash_active_edit_lock")
        if previous_lock_did and int(previous_lock_did) != did:
            previous_token_key = f"dash_edit_token_{int(previous_lock_did)}"
            previous_draft_key = f"dash_edit_draft_{int(previous_lock_did)}"
            previous_token = st.session_state.get(previous_token_key)
            if previous_token:
                with db_ctx() as conn:
                    release_client_dashboard_edit_lock(conn, int(previous_lock_did), previous_token, discard_draft=True)
            st.session_state.pop(previous_token_key, None)
            st.session_state.pop(previous_draft_key, None)
            st.session_state.pop("dash_active_edit_lock", None)
        elif st.session_state.get(token_key) and not edit_mode:
            with db_ctx() as conn:
                release_client_dashboard_edit_lock(conn, did, st.session_state[token_key], discard_draft=True)
            st.session_state.pop(token_key, None)
            st.session_state.pop(draft_key, None)
            st.session_state.pop("dash_active_edit_lock", None)
        if edit_mode:
            edit_token = st.session_state.get(token_key) or secrets.token_urlsafe(32)
            st.session_state[token_key] = edit_token
            lock_acquired = False
            current_lock = None
            fresh_page = None
            loaded_draft = None
            with db_ctx() as conn:
                lock_acquired = acquire_client_dashboard_edit_lock(conn, did, edit_token, str(user.get("username") or "usuário"))
                current_lock = get_client_dashboard_edit_lock(conn, did)
                if lock_acquired:
                    fresh_page = next((p for p in list_client_dashboards(conn, client_id) if int(p["id"]) == did), None)
                    if fresh_page:
                        loaded_draft = load_client_dashboard_draft(conn, did, edit_token)
            if not lock_acquired or not fresh_page:
                if lock_acquired:
                    with db_ctx() as conn:
                        release_client_dashboard_edit_lock(conn, did, edit_token, discard_draft=True)
                st.session_state.pop(token_key, None)
                st.session_state.pop("dash_active_edit_lock", None)
                edit_mode = False
                owner = str((current_lock or {}).get("owner") or "outro usuário")
                st.warning(f"Este dashboard está sendo editado por **{html.escape(owner)}**. Somente uma sessão pode editar por vez; tente novamente após a liberação do lock.")
            else:
                st.session_state["dash_active_edit_lock"] = did
                active_page = fresh_page
                base_fingerprint = _dashboard_edit_fingerprint(fresh_page)
                if isinstance(loaded_draft, dict) and loaded_draft.get("base_fingerprint") == base_fingerprint:
                    draft_payload = loaded_draft
                else:
                    draft_payload = {
                        "base_fingerprint": base_fingerprint,
                        "name": str(fresh_page.get("name") or ""),
                        "page_order": int(fresh_page.get("page_order") or 0),
                        "rotation_enabled": bool(fresh_page.get("rotation_enabled")),
                        "rotation_seconds": int(fresh_page.get("rotation_seconds") or 30),
                        "layout": normalize_dashboard_layout(fresh_page.get("layout_json", "[]")),
                        "markers": normalize_map_markers(fresh_page.get("markers_json", "[]")),
                        "background_image_mime": str(fresh_page.get("background_image_mime") or ""),
                        "background_image_b64": str(fresh_page.get("background_image_b64") or ""),
                    }
                with db_ctx() as conn:
                    save_client_dashboard_draft(conn, did, edit_token, draft_payload)
                st.session_state[draft_key] = draft_payload
                active_page.update({
                    "name": draft_payload["name"],
                    "page_order": draft_payload["page_order"],
                    "rotation_enabled": draft_payload["rotation_enabled"],
                    "rotation_seconds": draft_payload["rotation_seconds"],
                    "layout_json": draft_payload["layout"],
                    "markers_json": draft_payload["markers"],
                    "background_image_mime": draft_payload["background_image_mime"],
                    "background_image_b64": draft_payload["background_image_b64"],
                })

                def _save_dashboard_draft_changes(changes: dict[str, Any]) -> dict[str, Any]:
                    updated_draft = dict(st.session_state.get(draft_key) or draft_payload)
                    updated_draft.update(changes)
                    with db_ctx() as draft_conn:
                        save_client_dashboard_draft(draft_conn, did, edit_token, updated_draft)
                    st.session_state[draft_key] = updated_draft
                    return updated_draft

                st.warning("Você está editando uma cópia temporária. As alterações só ficam permanentes ao clicar em **Salvar dashboard**; sair da edição ou abandonar sem salvar descarta o progresso.")
                save_col, discard_col = st.columns([1, 1])
                if save_col.button("Salvar dashboard", key=f"dash_commit_draft_{did}", type="primary", width="stretch"):
                    draft_to_commit = dict(st.session_state.get(draft_key) or draft_payload)
                    layout_to_commit = normalize_dashboard_layout(draft_to_commit.get("layout", []))
                    markers_to_commit = normalize_map_markers(draft_to_commit.get("markers", []))
                    layout_mids = [int(w["machine_id"]) for w in layout_to_commit if isinstance(w, dict) and w.get("machine_id") not in (None, "", 0)]
                    marker_mids = [int(m["machine_id"]) for m in markers_to_commit if m.get("machine_id") not in (None, "", 0)]
                    if not _machines_in_allowed_scope(db_ctx, layout_mids + marker_mids, allowed_client_ids):
                        st.error("O rascunho contém máquinas fora do escopo de clientes autorizado.")
                    else:
                        try:
                            with db_ctx() as conn:
                                current_page = next((p for p in list_client_dashboards(conn, client_id) if int(p["id"]) == did), None)
                                if not current_page or _dashboard_edit_fingerprint(current_page) != draft_to_commit.get("base_fingerprint"):
                                    raise ValueError("O dashboard foi alterado desde o início desta edição. Recarregue a página e reaplique as mudanças para evitar sobrescrever alterações mais recentes.")
                                update_client_dashboard(
                                    conn, did,
                                    name=str(draft_to_commit.get("name") or ""),
                                    page_order=int(draft_to_commit.get("page_order") or 0),
                                    rotation_enabled=bool(draft_to_commit.get("rotation_enabled")),
                                    rotation_seconds=int(draft_to_commit.get("rotation_seconds") or 30),
                                    layout=layout_to_commit,
                                    markers=markers_to_commit,
                                    background_image_mime=str(draft_to_commit.get("background_image_mime") or ""),
                                    background_image_b64=str(draft_to_commit.get("background_image_b64") or ""),
                                )
                                release_client_dashboard_edit_lock(conn, did, edit_token, discard_draft=True)
                            audit_event("SAVE_DASHBOARD_DRAFT", "dashboard", did, {"widgets_count": len(layout_to_commit), "markers_count": len(markers_to_commit)})
                            st.session_state.pop(token_key, None)
                            st.session_state.pop(draft_key, None)
                            st.session_state.pop("dash_active_edit_lock", None)
                            st.session_state[f"dash_force_exit_{did}"] = True
                            st.success("Dashboard salvo permanentemente.")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
                if discard_col.button("Descartar alterações", key=f"dash_discard_draft_{did}", width="stretch"):
                    with db_ctx() as conn:
                        release_client_dashboard_edit_lock(conn, did, edit_token, discard_draft=True)
                    st.session_state.pop(token_key, None)
                    st.session_state.pop(draft_key, None)
                    st.session_state.pop("dash_active_edit_lock", None)
                    st.session_state[f"dash_force_exit_{did}"] = True
                    st.info("Rascunho descartado; o dashboard permanente não foi alterado.")
                    st.rerun()
        elif st.session_state.get(token_key):
            # Turning edit mode off abandons the temporary copy; the warning above
            # tells the editor that this action discards every unsaved change.
            with db_ctx() as conn:
                release_client_dashboard_edit_lock(conn, did, st.session_state[token_key], discard_draft=True)
            st.session_state.pop(token_key, None)
            st.session_state.pop(draft_key, None)
            st.session_state.pop("dash_active_edit_lock", None)

    if can_edit and not fullscreen_mode:
        del_confirm_col, del_button_col = st.columns([3, 1])
        del_confirmed = del_confirm_col.checkbox(
            f"Confirmo excluir permanentemente o dashboard '{active_page['name']}'",
            key=f"dash_delete_confirm_{did}", persist_state="page",
        )
        if del_button_col.button("Excluir dashboard", key=f"del_dash_main_{did}", disabled=not del_confirmed, type="secondary", width="stretch"):
            with db_ctx() as conn:
                delete_client_dashboard(conn, did)
            audit_event("DELETE_DASHBOARD", "dashboard", did, {"client_id": client_id})
            st.session_state.pop(f"dash_delete_confirm_{did}", None)
            st.session_state.pop(f"dash_active_page_{client_id}", None)
            st.success("Dashboard excluído.")
            st.rerun()

    if edit_mode:
        with st.expander("Configurações da página (nome, ordem, rotação)", expanded=False):
            with st.form(f"dash_meta_form_{did}"):
                mc1, mc2, mc3, mc4 = st.columns([2.2, 1, 1.2, 1.2])
                ed_name = mc1.text_input("Nome da página", value=active_page["name"])
                ed_order = mc2.number_input("Ordem", min_value=0, max_value=999, value=int(active_page["page_order"]), step=1)
                ed_rot_en = mc3.checkbox("Participa da rotação", value=bool(active_page["rotation_enabled"]))
                curr_rs = int(active_page["rotation_seconds"] or 30)
                ed_rot_sec = mc4.selectbox("Tempo sugerido (s)", list(ROTATION_OPTIONS), index=ROTATION_OPTIONS.index(curr_rs) if curr_rs in ROTATION_OPTIONS else 2)
                if st.form_submit_button("Guardar configurações no rascunho"):
                    updated_draft = _save_dashboard_draft_changes({"name": ed_name.strip(), "page_order": int(ed_order), "rotation_enabled": bool(ed_rot_en), "rotation_seconds": int(ed_rot_sec)})
                    active_page.update({"name": updated_draft["name"], "page_order": updated_draft["page_order"], "rotation_enabled": updated_draft["rotation_enabled"], "rotation_seconds": updated_draft["rotation_seconds"]})
                    st.success("Configurações adicionadas ao rascunho. Use Salvar dashboard para torná-las permanentes.")
                    st.rerun()
    # Renderização por tipo: Grade Dashboard OU Mapa Mapa
    if active_page["dashboard_type"] == "grid":
        layout_items = normalize_dashboard_layout(active_page["layout_json"])
        if edit_mode:
            with st.expander("Adicionar qualquer item monitorado como gráfico no dashboard", expanded=False):
                st.caption(
                    "Lista alimentada automaticamente com o que os agentes coletaram nas máquinas (sistema, discos, serviços Linux/Windows, processos, interfaces de rede) e nas varreduras SNMP padrão (sistema e interfaces IF-MIB) e personalizada (OIDs/MIBs GET e WALK)."
                )
                with db_ctx() as conn:
                    discovered_items = discover_client_monitoring_items(
                        client_machines,
                        client_snmp,
                        main_conn=conn,
                        fernet=get_fernet(),
                    )
                n_mach_items = sum(1 for it in discovered_items if it["category"] in ("system_metric", "disk", "service", "process", "net_interface", "local_plugin"))
                n_snmp_std = sum(1 for it in discovered_items if it["category"] in ("snmp_metric", "snmp_interface"))
                n_snmp_cust = sum(1 for it in discovered_items if it["category"] == "snmp_oid")
                st.info(
                    f"Itens descobertos pelos agentes neste cliente: **{len(discovered_items)}** no total "
                    f"(**{n_mach_items}** em máquinas · **{n_snmp_std}** em SNMP padrão/interfaces · **{n_snmp_cust}** em SNMP personalizado/MIBs)."
                )

                manual_mode = st.checkbox(
                    "Informar item manualmente (avançado / antes da primeira coleta)",
                    value=not discovered_items,
                    key=f"cm_manual_{did}", persist_state="page",
                )
                cm_mid = None
                cm_snmp_target = ""
                cm_source = "system_metric"
                cm_key = ""
                cm_unit = ""
                suggested_title = "Métrica"
                suggested_style = "gauge"
                selected_uid = "manual"

                if not manual_mode and discovered_items:
                    all_targets = sorted({it["target_label"] for it in discovered_items})
                    cat_order = [
                        ("all", "Todas as categorias descobertas"),
                        ("system_metric", "Máquina · Métricas de Sistema"),
                        ("disk", "Máquina · Discos / Partições"),
                        ("service", "Máquina · Serviços Linux/Windows"),
                        ("process", "Máquina · Processos descobertos"),
                        ("net_interface", "Máquina · Interfaces de Rede"),
                        ("local_plugin", "Máquina · Plugins Locais"),
                        ("snmp_metric", "SNMP Padrão · Sistema / Contadores"),
                        ("snmp_interface", "SNMP Padrão · Interfaces descobertas"),
                        ("snmp_oid", "SNMP Personalizado · OIDs / Perfis MIB"),
                    ]
                    present_cats = {it["category"] for it in discovered_items}
                    avail_cats = [c for c in cat_order if c[0] == "all" or c[0] in present_cats]

                    fc1, fc2, fc3 = st.columns([2, 1.8, 1.6])
                    sel_target_flt = fc1.selectbox(
                        "Filtrar por máquina ou equipamento SNMP",
                        [FILTER_ALL, *all_targets],
                        key=f"cm_flt_target_{did}", persist_state="page",
                        format_func=label_func({}, empty_label="Todos os alvos"),
                    )
                    sel_cat_flt = fc2.selectbox(
                        "Filtrar por origem/categoria",
                        [c[0] for c in avail_cats],
                        format_func=lambda k: dict(avail_cats)[k],
                        key=f"cm_flt_cat_{did}", persist_state="page",
                    )
                    search_txt = fc3.text_input(
                        "Buscar item (serviço, disco, interface, OID...)",
                        value="",
                        placeholder="Ex.: postgres, C:, ether1, toner...",
                        key=f"cm_flt_q_{did}", persist_state="page",
                    ).strip().casefold()

                    filtered_items = [
                        it for it in discovered_items
                        if (not sel_target_flt or it["target_label"] == sel_target_flt)
                        and (sel_cat_flt == "all" or it["category"] == sel_cat_flt)
                        and (
                            not search_txt
                            or search_txt in it["item_name"].casefold()
                            or search_txt in it["target_label"].casefold()
                            or search_txt in it["source_key"].casefold()
                            or search_txt in it["detail"].casefold()
                        )
                    ]

                    if not filtered_items:
                        st.warning("Nenhum item descoberto corresponde aos filtros atuais. Ajuste a busca ou limpe os filtros.")
                    else:
                        item_by_uid = {it["uid"]: it for it in filtered_items}
                        sel_col_it, sel_col_st = st.columns([3.2, 1.6])
                        selected_uid = sel_col_it.selectbox(
                            f"Item monitorado encontrado pelos agentes ({len(filtered_items)} disponíveis)",
                            list(item_by_uid.keys()),
                            format_func=lambda u: (
                                f"[{item_by_uid[u]['target_label']}] {item_by_uid[u]['category_label']} · "
                                f"{item_by_uid[u]['item_name']} — Atual: {item_by_uid[u]['current_display']}"
                            ),
                            key=f"cm_disc_item_{did}", persist_state="page",
                        )
                        chosen_it = item_by_uid[selected_uid]
                        cm_mid = chosen_it["machine_id"]
                        cm_snmp_target = chosen_it["snmp_target_name"]
                        cm_source = chosen_it["source_kind"]
                        cm_key = chosen_it["source_key"]
                        cm_unit = chosen_it["unit"]
                        suggested_title = chosen_it["suggested_title"]
                        suggested_style = chosen_it["suggested_style"]
                        if cm_source in ("net_interface_traffic", "snmp_interface_traffic"):
                            cm_style = "line"
                            sel_col_st.info("Gráfico linear único: RX e TX na mesma interface.")
                        else:
                            style_keys = list(CUSTOM_CHART_STYLES.keys())
                            def_st_idx = style_keys.index(suggested_style) if suggested_style in style_keys else 0
                            cm_style = sel_col_st.selectbox(
                                "Tipo de gráfico no dashboard",
                                style_keys,
                                index=def_st_idx,
                                format_func=lambda k: CUSTOM_CHART_STYLES[k],
                                key=f"cm_style_{did}_{abs(hash(selected_uid)) % 100000}", persist_state="page",
                            )
                        st.caption(
                            f"Valor atual trazido pelo agente: **{chosen_it['current_display']}**"
                            + (f" · {chosen_it['detail']}" if chosen_it.get("detail") else "")
                        )
                else:
                    cm_machines = {f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}": m for m in client_machines}
                    cm_c1, cm_c2, cm_c3 = st.columns([2, 2, 1.5])
                    cm_source = cm_c1.selectbox(
                        "Origem do item monitorado",
                        ["system_metric", "disk", "service", "process", "net_interface", "net_interface_traffic", "snmp_metric", "snmp_interface", "snmp_interface_traffic", "snmp_oid"],
                        format_func=lambda k: {
                            "system_metric": "Métrica de Sistema (CPU/RAM/Rede/TCP/Processos)",
                            "disk": "Disco / Partição específica",
                            "service": "Serviço Linux/Windows específico",
                            "process": "Processo (nome|cpu ou nome|mem)",
                            "net_interface": "Interface de Rede da Máquina",
                            "net_interface_traffic": "Interface da Máquina · RX + TX (gráfico linear)",
                            "snmp_metric": "Métrica SNMP Padrão",
                            "snmp_interface": "Interface SNMP (nome|status, in_mb, out_mb)",
                            "snmp_interface_traffic": "Interface SNMP · RX + TX (gráfico linear)",
                            "snmp_oid": "OID / MIB Personalizado SNMP",
                        }[k],
                        key=f"cm_src_{did}", persist_state="page",
                    )
                    if cm_source in ("net_interface_traffic", "snmp_interface_traffic"):
                        cm_style = "line"
                        cm_c2.info("Gráfico linear com RX/TX combinados")
                    else:
                        cm_style = cm_c2.selectbox(
                            "Tipo de gráfico no dashboard",
                            list(CUSTOM_CHART_STYLES.keys()),
                            format_func=lambda k: CUSTOM_CHART_STYLES[k],
                            key=f"cm_style_man_{did}", persist_state="page",
                        )
                    if cm_source in ("system_metric", "disk", "service", "process", "net_interface", "net_interface_traffic"):
                        if cm_machines:
                            sel_mlbl = cm_c3.selectbox("Máquina", list(cm_machines.keys()), key=f"cm_mach_{did}", persist_state="page")
                            cm_mid = int(cm_machines[sel_mlbl]["machine_id"])
                        else:
                            cm_c3.info("Sem agente neste cliente.")
                        if cm_source == "system_metric":
                            cm_key = st.selectbox("Métrica", list(SYSTEM_METRIC_CATALOG.keys()), format_func=lambda k: SYSTEM_METRIC_CATALOG[k]["label"], key=f"cm_key_sys_{did}", persist_state="page")
                            cm_unit = str(SYSTEM_METRIC_CATALOG[cm_key].get("unit", ""))
                        else:
                            cm_key = st.text_input("Chave do item (ex.: /, postgresql, postgres|cpu, eth0|bytes_recv)", key=f"cm_key_man_{did}", persist_state="page")
                            cm_unit = "%" if cm_source in ("disk", "process") else ""
                    else:
                        snmp_names = [s["target_name"] for s in client_snmp]
                        cm_snmp_target = cm_c3.selectbox("Dispositivo SNMP", snmp_names, key=f"cm_snmp_t_{did}", persist_state="page") if snmp_names else cm_c3.text_input("Nome do dispositivo SNMP", key=f"cm_snmp_t_txt_{did}", persist_state="page")
                        cm_key = st.text_input("Métrica / Interface / Rótulo do OID ou MIB", key=f"cm_key_snmp_man_{did}", persist_state="page")
                    suggested_title = f"{cm_key or 'Métrica'} ({CUSTOM_CHART_STYLES[cm_style].split()[0]})"

                cm_f1, cm_f2, cm_f3, cm_f4, cm_f5 = st.columns([2.2, 1, 1, 1, 1.3])
                cm_title = cm_f1.text_input(
                    "Título do gráfico",
                    value=suggested_title,
                    key=f"cm_title_{did}_{abs(hash(selected_uid)) % 100000}", persist_state="page",
                )
                cm_cols = cm_f2.number_input("Largura (2-12)", 2, 12, 4, key=f"cm_w_{did}", persist_state="page")
                cm_rows = cm_f3.number_input("Altura (1-6)", 1, 6, 2, key=f"cm_h_{did}", persist_state="page")
                cm_warn = cm_f4.text_input("Warn (opc.)", value="", key=f"cm_warn_{did}", persist_state="page")
                cm_crit = cm_f5.text_input("Crit (opc.)", value="", key=f"cm_crit_{did}", persist_state="page")
                if st.button("Adicionar item monitorado ao dashboard", type="primary", key=f"cm_add_btn_{did}"):
                    if not cm_key.strip():
                        st.error("Selecione ou informe o item monitorado.")
                    else:
                        max_y = max((item["y"] + item["h"] for item in layout_items), default=0)
                        try:
                            w_num = float(cm_warn.replace(",", ".")) if cm_warn.strip() else None
                            c_num = float(cm_crit.replace(",", ".")) if cm_crit.strip() else None
                        except ValueError:
                            w_num, c_num = None, None
                        layout_items.append(
                            {
                                "id": f"w_{uuid.uuid4().hex[:8]}",
                                "type": "custom_metric",
                                "title": cm_title.strip() or cm_key.strip(),
                                "machine_id": cm_mid,
                                "window_hours": 24,
                                "x": 0,
                                "y": max_y,
                                "w": int(cm_cols),
                                "h": int(cm_rows),
                                "chart_style": cm_style,
                                "source_kind": cm_source,
                                "source_key": cm_key.strip(),
                                "snmp_target_name": cm_snmp_target.strip(),
                                "unit": cm_unit,
                                "warn_threshold": w_num,
                                "crit_threshold": c_num,
                            }
                        )
                        _save_dashboard_draft_changes({"layout": layout_items})
                        st.success("Gráfico adicionado ao rascunho; ainda não foi salvo permanentemente.")
                        st.rerun()

            with st.expander("Adicionar painel pronto (modelos rápidos)", expanded=False):
                m_choices = {"(Cliente inteiro / 1ª máquina)": None}
                for m in client_machines:
                    m_choices[f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}"] = int(m["machine_id"])
                preset_types = [k for k in WIDGET_TYPES.keys() if k != "custom_metric"]
                host_scope_types = ("hosts_status_lights", "hosts_status_table", "traffic_light_client", "status_table_client", "traffic_light_snmp")
                host_options: dict[str, str] = {}
                for m in client_machines:
                    host_options[f"machine:{int(m['machine_id'])}"] = f"Agente · {m['machine_name']}"
                for s in client_snmp:
                    host_options[f"snmp:{str(s.get('target_name') or '').strip().lower()}"] = f"SNMP · {s.get('target_name')}"
                # O tipo fica fora do formulário: trocá-lo precisa redesenhar a
                # tela para exibir a escolha de hosts (dentro de um formulário
                # nada é reavaliado até o envio).
                st.selectbox("Tipo de visualização", preset_types, format_func=lambda k: WIDGET_TYPES[k], key=f"w_type_{did}", persist_state="page")
                w_type = st.session_state.get(f"w_type_{did}", preset_types[0])
                if w_type not in preset_types:
                    w_type = preset_types[0]
                with st.form(f"add_widget_form_{did}"):
                    wc1, wc2, wc3 = st.columns([2, 2, 1.5])
                    wc1.markdown("<div style='height:68px'></div>", unsafe_allow_html=True)
                    host_scope = w_type in host_scope_types
                    w_machine_lbl = wc2.selectbox("Máquina alvo", list(m_choices.keys()), disabled=host_scope, help="Estes painéis mostram hosts do cliente inteiro." if host_scope else None)
                    w_title = wc3.text_input("Título personalizado (opcional)")
                    snmp_choices = [str(s.get("target_name")) for s in client_snmp]
                    w_snmp_target = st.selectbox("Alvo SNMP (para modelos SNMP)", snmp_choices, disabled=w_type not in ("snmp_status_target", "snmp_interfaces_table")) if snmp_choices else ""
                    w_hosts: list[str] = []
                    if w_type == "hosts_status_lights" or w_type == "hosts_status_table":
                        if host_options:
                            w_hosts = st.multiselect(
                                "Hosts exibidos (agentes e SNMP) — vazio = todos os hosts do cliente",
                                list(host_options), format_func=lambda k: host_options[k], default=[],
                                key=f"w_hosts_sel_{did}_{w_type}",
                            )
                        else:
                            st.caption("Nenhum host com agente ou SNMP descoberto neste cliente ainda.")
                    elif w_type in ("traffic_light_client", "status_table_client", "traffic_light_snmp"):
                        st.caption("Este painel mostra todos os hosts do cliente. Para escolher hosts específicos use “Semáforo — Status de todos os hosts…” ou “Tabela — Status de todos os hosts…”.")
                    wd1, wd2, wd3 = st.columns(3)
                    w_cols = wd1.slider("Largura inicial (colunas de 12)", 2, 12, 6 if w_type == "hosts_status_table" else 4)
                    w_rows = wd2.slider("Altura inicial (linhas)", 1, 6, 3 if w_type == "hosts_status_table" else 2)
                    w_win = wd3.selectbox("Janela histórica (para lineares)", list(WINDOW_OPTIONS.keys()), index=2)
                    if st.form_submit_button("Adicionar painel", type="primary"):
                        max_y = max((item["y"] + item["h"] for item in layout_items), default=0)
                        layout_items.append({"id": f"w_{uuid.uuid4().hex[:8]}", "type": w_type, "title": w_title.strip() or (("Status dos hosts (semáforo)" if w_type == "hosts_status_lights" else "Status dos hosts (tabela)") if w_type in ("hosts_status_lights", "hosts_status_table") else WIDGET_TYPES[w_type]), "machine_id": None if host_scope else m_choices[w_machine_lbl], "snmp_target_name": w_snmp_target if w_type in ("snmp_status_target", "snmp_interfaces_table") else "", "window_hours": WINDOW_OPTIONS[w_win], "x": 0, "y": max_y, "w": int(w_cols), "h": int(w_rows), "host_filter": list(w_hosts) if w_type in ("hosts_status_lights", "hosts_status_table") else []})
                        _save_dashboard_draft_changes({"layout": layout_items})
                        st.success("Painel adicionado ao rascunho; ainda não foi salvo permanentemente.")
                        st.rerun()

        if edit_mode:
            st.caption("Atualização automática pausada durante o modo de edição.")
            widgets_payload = [
                {**w, "data": _build_widget_render_data(w, client_machines, client_snmp, db_path)}
                for w in layout_items
            ]
            grid_result = get_dashboard_grid_component()(
                data={"editable": True, "palette": palette, "widgets": widgets_payload, "dashboard_key": f"dashboard_grid_{did}_edit"},
                key=f"dashboard_grid_{did}_edit",
                on_layout_saved_change=lambda: None,
            )
            if getattr(grid_result, "layout_saved", None) is not None:
                if not (can_edit_monitoring or is_admin_user):
                    st.error("Você não tem permissão para editar dashboards.")
                    st.stop()
                if not _dashboard_in_allowed_scope(db_ctx, did, allowed_client_ids):
                    st.error("O dashboard não pertence ao escopo de clientes autorizado.")
                    st.stop()
                new_layout = normalize_dashboard_layout(grid_result.layout_saved)
                layout_mids = [int(w["machine_id"]) for w in new_layout if isinstance(w, dict) and w.get("machine_id") not in (None, "", 0)]
                if not _machines_in_allowed_scope(db_ctx, layout_mids, allowed_client_ids):
                    st.error("O layout contém máquinas fora do escopo de clientes autorizado.")
                    st.stop()
                # Rascunho em session_state (e no componente, que restaura a grade
                # pelo dashboard_key). Sem st.rerun() e sem gravar o dashboard:
                # nada muda no layout permanente até "Salvar dashboard".
                _save_dashboard_draft_changes({"layout": new_layout})
                # Mantém o render atual em sincronia: o próximo rerun (qualquer
                # widget) recebe o mesmo arranjo e o componente não o desfaz.
                active_page["layout_json"] = new_layout
        else:
            @st.fragment(run_every=dash_refresh_delta)
            def _live_grid_view():
                live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
                live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
                live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
                if not fullscreen_mode:
                    st.caption(f"Última atualização: {format_server_datetime(server_now())} · Intervalo: {dash_refresh_label}")
                with open_telemetry_db(db_path) as telemetry_conn:
                    query_cache = {}
                    widgets_payload = [
                        {**w, "data": _build_widget_render_data(
                            w, live_cm, live_cs, db_path,
                            telemetry_conn=telemetry_conn, query_cache=query_cache,
                        )}
                        for w in layout_items
                    ]
                get_dashboard_grid_component()(
                    data={"editable": False, "palette": palette, "widgets": widgets_payload, "dashboard_key": f"dashboard_grid_{did}_view", "fullscreen": fullscreen_mode, "fullscreen_full": bool(fullscreen_mode and fs_aspect == "Full"), "fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(fs_aspect, 16 / 9) if fullscreen_mode else 16 / 9},
                    key=f"dashboard_grid_{did}_view",
                    height="stretch" if fullscreen_mode else "content",
                )
            _live_grid_view()
    else:
        markers = normalize_map_markers(active_page["markers_json"])
        if edit_mode:
            bg_col, mk_col = st.columns([1.2, 2])
            with bg_col:
                with st.expander("Imagem de fundo (planta / topologia)", expanded=not active_page.get("background_image_b64")):
                    up = st.file_uploader("Enviar imagem PNG, JPEG ou WebP (até 4 MB)", type=["png", "jpg", "jpeg", "webp"], key=f"nv_bg_up_{did}")
                    if up is not None and st.button("Salvar imagem de fundo", key=f"nv_bg_save_{did}", type="primary"):
                        try:
                            mime, b64 = validate_background_image(up.getvalue())
                            updated_draft = _save_dashboard_draft_changes({"background_image_mime": mime, "background_image_b64": b64})
                            active_page.update({"background_image_mime": updated_draft["background_image_mime"], "background_image_b64": updated_draft["background_image_b64"]})
                            st.success("Imagem adicionada ao rascunho; ainda não foi salva permanentemente.")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
            with mk_col:
                with st.expander("Adicionar ou remover serviços monitorados", expanded=False):
                    marker_catalog = discover_client_monitoring_items(client_machines, client_snmp)
                    {str(it["uid"]): it for it in marker_catalog}
                    host_catalog: dict[str, str] = {}
                    for it in marker_catalog:
                        host_key = (f"snmp:{str(it.get('snmp_target_name')).casefold()}" if it.get("snmp_target_name") else f"machine:{int(it.get('machine_id') or 0)}")
                        host_catalog[host_key] = str(it.get("target_label") or host_key)
                    if not marker_catalog:
                        st.info("Não há itens descobertos nas coletas atuais deste cliente.")
                    else:
                        host_key = st.selectbox("1. Host monitorado", list(host_catalog), format_func=lambda key: host_catalog[key], key=f"nv_host_select_{did}", persist_state="page")
                        host_items = [it for it in marker_catalog if (f"snmp:{str(it.get('snmp_target_name')).casefold()}" if it.get("snmp_target_name") else f"machine:{int(it.get('machine_id') or 0)}") == host_key]
                        host_item_map = {str(it["uid"]): it for it in host_items}
                        item_uid = st.selectbox("2. Serviço ou item disponível neste host", list(host_item_map), format_func=lambda uid: f"{host_item_map[uid]['item_name']} — {host_item_map[uid]['current_display']}", key=f"nv_item_select_{did}_{host_key}", persist_state="page")
                        chosen = host_item_map.get(item_uid)
                        if chosen:
                            st.caption(f"Item que será vinculado: **{chosen['target_label']} · {chosen['item_name']}** — {chosen['current_display']}")
                        with st.form(f"nv_marker_title_form_{did}"):
                            m_label = st.text_input("Título visível do marcador", value=(chosen or {}).get("suggested_title", ""), placeholder="Ex.: Link WAN principal")
                            add_marker = st.form_submit_button("Adicionar serviço ao mapa", type="primary")
                        if add_marker:
                            if not chosen or not m_label.strip():
                                st.error("Selecione um item monitorado e informe o título do marcador.")
                            else:
                                markers.append({"id": f"mk_{uuid.uuid4().hex[:8]}", "kind": "item", "label": m_label.strip(), "machine_id": chosen.get("machine_id"), "service_name": "", "snmp_target_name": chosen.get("snmp_target_name", ""), "source_kind": chosen["source_kind"], "source_key": chosen["source_key"], "unit": chosen.get("unit", ""), "x_pct": 50.0, "y_pct": 50.0})
                                _save_dashboard_draft_changes({"markers": markers})
                                st.success("Marcador adicionado ao rascunho. Arraste-o e use Salvar dashboard para aplicar permanentemente.")
                                st.rerun()
                    if markers:
                        del_map = {f"{mk['label']} ({mk['kind']} · {mk['x_pct']}%, {mk['y_pct']}%)": mk["id"] for mk in markers}
                        del_sel = st.selectbox("Remover marcador existente", list(del_map.keys()), key=f"nv_del_sel_{did}", persist_state="page")
                        if st.button("Remover marcador selecionado", key=f"nv_del_btn_{did}"):
                            rem_id = del_map[del_sel]
                            markers = [mk for mk in markers if mk["id"] != rem_id]
                            _save_dashboard_draft_changes({"markers": markers})
                            st.warning("Marcador removido do rascunho. Salve o dashboard para tornar a remoção permanente.")
                            st.rerun()

        bg_url = (
            f"data:{active_page['background_image_mime']};base64,{active_page['background_image_b64']}"
            if active_page.get("background_image_b64") and active_page.get("background_image_mime")
            else ""
        )
        if edit_mode:
            st.caption("Atualização automática pausada durante o modo de edição.")
            markers_resolved = _resolve_map_markers_render(markers, client_machines, client_snmp, db_path)
            nv_result = get_dashboard_map_component()(
                data={"editable": True, "palette": palette, "bg_data_url": bg_url, "markers": markers_resolved, "map_id": active_page["id"]},
                key=f"map_map_{did}_edit",
                on_markers_saved_change=lambda: None,
            )
            if getattr(nv_result, "markers_saved", None) is not None:
                if not (can_edit_monitoring or is_admin_user):
                    st.error("Você não tem permissão para editar dashboards.")
                    st.stop()
                if not _dashboard_in_allowed_scope(db_ctx, did, allowed_client_ids):
                    st.error("O dashboard não pertence ao escopo de clientes autorizado.")
                    st.stop()
                saved_markers = normalize_map_markers(nv_result.markers_saved)
                marker_mids = [int(m["machine_id"]) for m in saved_markers if m.get("machine_id") not in (None, "", 0)]
                if not _machines_in_allowed_scope(db_ctx, marker_mids, allowed_client_ids):
                    st.error("Os marcadores contêm máquinas fora do escopo de clientes autorizado.")
                    st.stop()
                _save_dashboard_draft_changes({"markers": saved_markers})
                active_page["markers_json"] = saved_markers
        else:
            @st.fragment(run_every=dash_refresh_delta)
            def _live_map_view():
                live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
                live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
                live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
                if not fullscreen_mode:
                    st.caption(f"Última atualização: {format_server_datetime(server_now())} · Intervalo: {dash_refresh_label}")
                with open_telemetry_db(db_path) as telemetry_conn:
                    query_cache = {}
                    markers_resolved = _resolve_map_markers_render(
                        markers, live_cm, live_cs, db_path,
                        telemetry_conn=telemetry_conn, query_cache=query_cache,
                    )
                get_dashboard_map_component()(
                    data={"editable": False, "palette": palette, "bg_data_url": bg_url, "markers": markers_resolved, "map_id": active_page["id"], "fullscreen": fullscreen_mode, "fullscreen_full": bool(fullscreen_mode and fs_aspect == "Full"), "fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(fs_aspect, 16 / 9) if fullscreen_mode else 16 / 9},
                    key=f"map_map_{did}_view",
                    height="stretch" if fullscreen_mode else "content",
                )
            _live_map_view()


def _load_smart_last_states(db_path: Any, machine_id: Any) -> dict[str, str]:
    """Último estado dos itens `SMART [disco]` do host (tabela no schema de telemetria).

    Somente informativo para a tela de seleção de discos: qualquer falha (tabela ainda não
    criada, sem acesso) devolve um dicionário vazio e nunca afeta a conexão do painel.
    """
    try:
        with open_telemetry_db(db_path) as tconn:
            has_table = tconn.execute("SELECT to_regclass('monitoring_service_latest')").fetchone()
            if not has_table or not has_table[0]:
                return {}
            rows = tconn.execute(
                "SELECT service_name, status FROM monitoring_service_latest "
                "WHERE machine_id=%s AND service_name LIKE %s ORDER BY service_name",
                (int(machine_id), "SMART [%"),
            ).fetchall()
        return {str(row[0]): str(row[1]) for row in rows}
    except Exception:
        return {}


_GLOBAL_FILTER_DEPENDENT_KEYS = (
    "client_dashboard_selected_client",
    "dash_selected_client",
    "mon_detail_machine",
    "monitoring_agent_editor_machine_v2",
    "monitoring_discovery_client",
    "mon_tab_rep_client_req",
    "mon_tab_rep_client_opt",
    "mon_tab_rep_svc_client_opt",
)


# ---------------------------------------------------------------------------
# Regras por item do agente: habilitar/desabilitar e limiares WARN/CRIT
# ---------------------------------------------------------------------------
AGENT_ITEM_EDITOR_COLUMNS = ("Habilitado", "Item monitorado", "Valor atual", "Atenção (Warn)", "Crítico (Crit)")
AGENT_SYSTEM_ITEM_DEFAULTS = {
    "system:cpu": ("cpu_warn", "cpu_crit"),
    "system:ram": ("ram_warn", "ram_crit"),
    "system:tcp": ("tcp_warn", "tcp_crit"),
}
DEFAULT_SWAP_ITEM_WARN = 50.0
DEFAULT_SWAP_ITEM_CRIT = 80.0
# Itens desligados por padrão: a regra só passa a existir quando o administrador os habilita.
AGENT_ITEM_DEFAULT_DISABLED = ("system:swap",)


def _item_limit_or_none(value: Any) -> float | None:
    """Converte para número finito ou ``None`` (vazio/NaN/inválido)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if value != value:  # NaN
            return None
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if num != num or num in (float("inf"), float("-inf")) or abs(num) > 1e15:
        return None
    return num


def _legacy_zero_limit_artifact(field: str, limit: float | None, rule: dict[str, Any], d_warn: float | None, d_crit: float | None) -> bool:
    """``0`` gravado pela tabela antiga em métricas que não tinham limiar (mesma regra do servidor).

    A tabela mostrava ``0`` em células vazias; ao salvar, esses zeros viravam regras e o
    servidor marcava como CRIT qualquer valor (``reboot_required=0`` → "crítico ≥ 0").
    Um ``0`` que difere do limiar real do check, com o outro limiar igual ao do check, só
    pode ter vindo da tabela antiga; uma configuração intencional de limiar mínimo altera
    os dois limiares e é preservada."""
    if limit is None or limit != 0:
        return False
    if field == "warn" and "crit" not in rule:
        return False  # "warn=0" isolado é um limiar aceito explicitamente
    if (d_warn if field == "warn" else d_crit) == 0:
        return False
    eff_warn = _item_limit_or_none(rule.get("warn")) if "warn" in rule else d_warn
    eff_crit = _item_limit_or_none(rule.get("crit")) if "crit" in rule else d_crit
    if eff_warn is not None and eff_crit is not None and eff_crit < eff_warn:
        new_warn = _item_limit_or_none(rule.get("warn")) if "warn" in rule else None
        if new_warn is not None and new_warn > 0 and new_warn != d_warn:
            return False  # limiar mínimo intencional (Crit menor que Warn, com Warn novo)
    return True


def _clean_item_rule(rule: dict[str, Any], d_warn: float | None, d_crit: float | None) -> dict[str, Any]:
    """Remove de uma regra gravada os zeros que a tabela antiga inventou para limiares vazios."""
    out: dict[str, Any] = {k: v for k, v in (rule or {}).items() if k not in ("warn", "crit")}
    for field, _default in (("warn", d_warn), ("crit", d_crit)):
        if field not in rule:
            continue
        limit = _item_limit_or_none(rule.get(field))
        if _legacy_zero_limit_artifact(field, limit, rule, d_warn, d_crit):
            continue
        out[field] = limit
    return out


def _item_value_text(value: Any, unit: str = "") -> str:
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return "sem valor reportado"
    if num != num or num in (float("inf"), float("-inf")):
        return "sem valor reportado"
    if unit == "B":
        text = format_bytes_human(int(max(0, num)))
    elif unit == "%":
        text = f"{num:.1f}%"
    elif abs(num - round(num)) < 1e-9 and abs(num) >= 1000:
        text = f"{int(round(num)):,}".replace(",", ".")
    else:
        text = f"{num:.2f}".rstrip("0").rstrip(".")
    return (text + (f" {unit}" if unit and unit not in ("%", "B") else "")).strip()


def build_agent_item_rule_rows(
    latest_payload: dict[str, Any],
    plugin_options: dict[str, dict[str, Any]],
    item_rules: dict[str, dict[str, Any]],
    thresholds: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str], list[tuple[float | None, float | None]]]:
    """Monta as linhas do editor por item.

    Retorna (linhas, chaves na mesma ordem, (warn, crit) padrão de cada linha). Os padrões
    servem para gravar apenas o que o administrador realmente alterou.
    """
    payload = latest_payload if isinstance(latest_payload, dict) else {}
    cpu = payload.get("cpu") if isinstance(payload.get("cpu"), dict) else {}
    memory = payload.get("memory") if isinstance(payload.get("memory"), dict) else {}
    tcp = payload.get("tcp_connections") if isinstance(payload.get("tcp_connections"), dict) else {}
    tcp_total = tcp.get("total")
    if tcp_total is None:
        try:
            tcp_total = sum(int(tcp.get(k, 0) or 0) for k in ("established", "listen", "time_wait", "close_wait"))
        except (TypeError, ValueError, OverflowError):
            tcp_total = None
    system_rows = (
        ("system:cpu", "CPU (uso total)", cpu.get("percent"), "%", float(thresholds.get("cpu_warn", 80) or 80), float(thresholds.get("cpu_crit", 95) or 95)),
        ("system:ram", "Memória RAM", memory.get("percent"), "%", float(thresholds.get("ram_warn", 80) or 80), float(thresholds.get("ram_crit", 95) or 95)),
        ("system:tcp", "Conexões TCP (total)", tcp_total, "", float(thresholds.get("tcp_warn", 1000) or 1000), float(thresholds.get("tcp_crit", 5000) or 5000)),
        ("system:swap", "Swap em uso", memory.get("swap_percent"), "%", DEFAULT_SWAP_ITEM_WARN, DEFAULT_SWAP_ITEM_CRIT),
    )
    observed_metrics: dict[str, list[dict[str, Any]]] = {}
    for plugin in payload.get("local_plugins") or []:
        if not isinstance(plugin, dict):
            continue
        name_key = " ".join(str(plugin.get("name") or "").split())[:120].casefold()
        metrics = [m for m in (plugin.get("metrics") or []) if isinstance(m, dict) and str(m.get("name") or "").strip()]
        if name_key and metrics:
            observed_metrics[name_key] = metrics
    rows: list[dict[str, Any]] = []
    keys: list[str] = []
    defaults: list[tuple[float | None, float | None]] = []
    for key, label, value, unit, d_warn, d_crit in system_rows:
        rule = _clean_item_rule(item_rules.get(key, {}), d_warn, d_crit)
        default_enabled = key not in AGENT_ITEM_DEFAULT_DISABLED
        warn = rule.get("warn", d_warn)
        crit = rule.get("crit", d_crit)
        rows.append({
            "Habilitado": bool(rule.get("enabled", default_enabled)),
            "Item monitorado": f"Sistema · {label}",
            "Valor atual": _item_value_text(value, unit),
            "Atenção (Warn)": float("nan") if warn is None else float(warn),
            "Crítico (Crit)": float("nan") if crit is None else float(crit),
        })
        keys.append(key)
        is_default_disabled = key in AGENT_ITEM_DEFAULT_DISABLED
        defaults.append((None if is_default_disabled else d_warn, None if is_default_disabled else d_crit))
    for plugin_key, plugin in sorted(plugin_options.items(), key=lambda pair: str(pair[1].get("name") or "").casefold()):
        plugin_name = str(plugin.get("name") or "").strip()[:120]
        for metric in sorted(observed_metrics.get(plugin_key, []), key=lambda m: str(m.get("name")).casefold()):
            metric_name = " ".join(str(metric.get("name") or "").split())[:120]
            key = f"plugin_metric:{plugin_name}::{metric_name}"
            m_warn = _item_limit_or_none(metric.get("warn"))
            m_crit = _item_limit_or_none(metric.get("crit"))
            rule = _clean_item_rule(item_rules.get(key, {}), m_warn, m_crit)
            unit = str(metric.get("unit") or "").strip()[:16]
            r_warn = rule.get("warn", m_warn)
            r_crit = rule.get("crit", m_crit)
            rows.append({
                "Habilitado": bool(rule.get("enabled", True)),
                "Item monitorado": f"{plugin_name} · {metric_name}",
                "Valor atual": _item_value_text(metric.get("value"), unit),
                # Célula vazia = sem limiar (nunca gravar 0 por engano em métricas sem limiar).
                "Atenção (Warn)": float("nan") if r_warn is None else float(r_warn),
                "Crítico (Crit)": float("nan") if r_crit is None else float(r_crit),
            })
            keys.append(key)
            defaults.append((m_warn, m_crit))
    return rows, keys, defaults


def parse_agent_item_rule_rows(
    edited_rows: Any,
    keys: list[str],
    defaults: list[tuple[float | None, float | None]],
    previous: dict[str, dict[str, Any]],
    default_disabled: Sequence[str] = AGENT_ITEM_DEFAULT_DISABLED,
) -> dict[str, dict[str, Any]]:
    """Converte as linhas editadas em regras; mantém regras de itens fora da lista atual."""
    key_set = set(keys)
    result: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (previous or {}).items()
        if isinstance(v, dict) and str(k) not in key_set
    }
    try:
        records = list(edited_rows.to_dict("records")) if hasattr(edited_rows, "to_dict") else list(edited_rows)
    except Exception:
        return {str(k): dict(v) for k, v in (previous or {}).items() if isinstance(v, dict)}
    for idx, key in enumerate(keys):
        if idx >= len(records):
            break
        record = records[idx] if isinstance(records[idx], dict) else {}
        d_warn, d_crit = defaults[idx] if idx < len(defaults) else (None, None)
        enabled = bool(record.get("Habilitado", True))
        warn = _item_limit_or_none(record.get("Atenção (Warn)"))
        crit = _item_limit_or_none(record.get("Crítico (Crit)"))
        rule: dict[str, Any] = {}
        if key in default_disabled:
            if not enabled:
                continue
            rule["enabled"] = True
            if warn is not None and abs(warn - DEFAULT_SWAP_ITEM_WARN) > 1e-9:
                rule["warn"] = warn
            if crit is not None and abs(crit - DEFAULT_SWAP_ITEM_CRIT) > 1e-9:
                rule["crit"] = crit
            result[key] = rule
            continue
        if not enabled:
            rule["enabled"] = False
        for field, value, default in (("warn", warn, d_warn), ("crit", crit, d_crit)):
            if value is None:
                # Célula apagada: se o check define um limiar, grava "sem limite" (null);
                # se o check não define nada, não grava nada.
                if default is not None:
                    rule[field] = None
                continue
            if _legacy_zero_limit_artifact(field, value, {"warn": warn, "crit": crit}, d_warn, d_crit):
                continue
            if default is None or abs(value - default) > 1e-9:
                rule[field] = value
        if rule:
            result[key] = rule
    return result


ALL_HOST_ITEMS_COLUMNS = ("Habilitado", "Item monitorado", "Estado atual", "Origem")


def _all_host_items_origin(item_name: str) -> str:
    name = str(item_name or "")
    if name.startswith("SCA"):
        return "Avaliação de segurança (SCA)"
    if name.startswith("VULN"):
        return "Inventário de vulnerabilidades (CVE)"
    if name.startswith("SMART ["):
        return "Disco SMART"
    if name.startswith("API REST:"):
        return "Check de API REST"
    if name.startswith("Synapse: "):
        return "Check/plugin local"
    return "Serviço/processo monitorado"


def render_all_host_items_editor(st, conn: Any, machine_id: int, disabled_items: list[str]) -> list[str]:
    """Editor universal: todos os itens monitorados do host com Habilitado/Desabilitado.

    Retorna a lista de nomes desligados (somente leitura no banco; a gravação acontece no
    botão de salvar do formulário do agente)."""
    import pandas as pd

    disabled_keys = {str(n).casefold(): str(n) for n in disabled_items if str(n).strip()}
    records: dict[str, dict[str, Any]] = {}
    try:
        has_table = conn.execute("SELECT to_regclass('monitoring_service_latest')").fetchone()
        rows = conn.execute(
            "SELECT service_name, status FROM monitoring_service_latest WHERE machine_id=%s ORDER BY lower(service_name) LIMIT 400",
            (int(machine_id),),
        ).fetchall() if has_table else []
    except Exception:
        rows = []
    for row in rows:
        name = " ".join(str(row["service_name"] or "").split())[:200]
        if name:
            records[name.casefold()] = {"name": name, "status": str(row["status"] or "UNKNOWN").upper()}
    for key, name in disabled_keys.items():
        records.setdefault(key, {"name": name, "status": "Desabilitado"})
    frame_rows = []
    for key in sorted(records):
        record = records[key]
        frame_rows.append({
            "Habilitado": key not in disabled_keys,
            "Item monitorado": record["name"],
            "Estado atual": record["status"],
            "Origem": _all_host_items_origin(record["name"]),
        })
    if not frame_rows:
        st.caption("Nenhum item monitorado reportado até agora; a lista aparece após a primeira telemetria.")
        return list(disabled_keys.values())
    frame = pd.DataFrame(frame_rows, columns=list(ALL_HOST_ITEMS_COLUMNS))
    edited = st.data_editor(
        frame,
        # A chave acompanha a lista: quando entram/saem itens na coleta, o editor é
        # reconstruído com os valores salvos (sem deslocar marcações entre linhas).
        key=f"agent_all_items_{machine_id}_{hashlib.sha256('|'.join(sorted(records)).encode('utf-8')).hexdigest()[:10]}",
        hide_index=True,
        num_rows="fixed",
        width="stretch",
        height=min(420, 62 + 36 * max(1, len(frame_rows))),
        disabled=["Item monitorado", "Estado atual", "Origem"],
        column_config={
            "Habilitado": st.column_config.CheckboxColumn("Habilitado", default=True,
                                                          help="Desmarcar remove o item da monitoração (alertas, estatísticas, inventário, notificações e chamados)."),
            "Item monitorado": st.column_config.TextColumn("Item monitorado", width="large"),
            "Estado atual": st.column_config.TextColumn("Estado atual", width="small"),
            "Origem": st.column_config.TextColumn("Origem", width="medium"),
        },
    )
    names = [r["Item monitorado"] for r in frame_rows]
    try:
        edited_records = list(edited.to_dict("records")) if hasattr(edited, "to_dict") else list(edited)
    except Exception:
        return list(disabled_keys.values())
    result: list[str] = []
    for idx, name in enumerate(names):
        record = edited_records[idx] if idx < len(edited_records) and isinstance(edited_records[idx], dict) else {}
        if not bool(record.get("Habilitado", True)):
            result.append(name)
    return result


def render_agent_item_rule_editor(st, machine_id: int, rows: list[dict[str, Any]]) -> Any:
    """Tabela editável (Habilitado / Item / Valor atual / Warn / Crit). Retorna as linhas editadas."""
    import pandas as pd

    frame = pd.DataFrame(rows, columns=list(AGENT_ITEM_EDITOR_COLUMNS))
    for column in ("Atenção (Warn)", "Crítico (Crit)"):
        frame[column] = pd.to_numeric(frame[column], errors="coerce").astype("float64")
    return st.data_editor(
        frame,
        key=f"agent_item_rules_{machine_id}",
        hide_index=True,
        num_rows="fixed",
        width="stretch",
        height=min(520, 62 + 36 * max(1, len(rows))),
        disabled=["Item monitorado", "Valor atual"],
        column_config={
            "Habilitado": st.column_config.CheckboxColumn("Habilitado", help="Desmarcar remove o item da monitoração deste host (alertas, estatísticas e inventário).", default=True),
            "Item monitorado": st.column_config.TextColumn("Item monitorado", width="large"),
            "Valor atual": st.column_config.TextColumn("Valor atual", help="Último valor reportado pelo agente.", width="small"),
            "Atenção (Warn)": st.column_config.NumberColumn("Atenção (Warn)", help="Limiar WARN. Vazio = sem limiar. Para alertar quando o valor ficar ABAIXO do limite, informe o Crit menor que o Warn.", format="%g", min_value=-1e15, max_value=1e15),
            "Crítico (Crit)": st.column_config.NumberColumn("Crítico (Crit)", help="Limiar CRIT. Vazio = sem limiar. Para alertar quando o valor ficar ABAIXO do limite, informe o Crit menor que o Warn.", format="%g", min_value=-1e15, max_value=1e15),
        },
    )


def render_monitoring_page(
    st,
    db_ctx,
    db_path,
    user: dict[str, Any],
    clients: list,
    company_label,
    get_fernet,
    audit_event,
    now_fn,
    palette: dict[str, str],
    can_edit_monitoring: bool,
    can_edit_machines: bool,
    is_admin_user: bool,
    allowed_client_ids: set[int] | None,
    public_app_url: str = "",
    can_access_reports: bool = False,
    build_report_pdf_fn=None,
    report_company_name: str = "",
    report_logo_bytes: bytes | None = None,
    custom_report_title: str = "",
    dashboard_viewer: bool = False,
) -> None:
    fs_trigger = st.session_state.pop("dash_fullscreen_trigger_js", None)
    if fs_trigger == "exit":
        # Restore the exact page/tab that launched fullscreen before keyed tabs
        # are instantiated; fall back only for sessions created before this
        # origin state was recorded.
        return_page = st.session_state.pop("dash_fullscreen_return_page", None)
        if return_page:
            st.session_state["current_page"] = return_page
        return_tab = st.session_state.pop("dash_fullscreen_return_tab", None)
        if return_tab:
            st.session_state[MON_MAIN_TABS_KEY] = return_tab
        else:
            st.session_state[MON_MAIN_TABS_KEY] = (
                MON_MAIN_TAB_OVERVIEW
                if st.session_state.get("dash_fullscreen_kind") == "client_overview"
                else MON_MAIN_TAB_DASHBOARDS
            )
        st.session_state["dash_fullscreen_kind"] = ""
    if fs_trigger in ("enter", "exit"):
        try:
            _js_html = (
                "<script>try{const w=window.parent,d=w.document,el=d.documentElement;try{const m=d.querySelector('[data-testid=\"stMain\"]');w.__synapseFsScroll=m?m.scrollTop:0;}catch(e){}const top=()=>{try{w.scrollTo(0,0);el.scrollTop=0;if(d.body)d.body.scrollTop=0;for(const s of ['[data-testid=\"stMain\"]','[data-testid=\"stMainBlockContainer\"]','.main .block-container']){const n=d.querySelector(s);if(n)n.scrollTop=0;}}catch(e){}};top();if(el&&el.requestFullscreen&&!d.fullscreenElement){el.requestFullscreen().then(()=>{top();w.requestAnimationFrame(top);w.setTimeout(top,80);}).catch(top);}}catch(e){}</script>"
                if fs_trigger == "enter"
                else """<script>
                try {
                  const w=window.parent,d=w.document;
                  if (w.__synapseFullscreenControlsObserver) {
                    w.__synapseFullscreenControlsObserver.disconnect();
                    w.__synapseFullscreenControlsObserver=null;
                  }
                  for (const host of d.querySelectorAll('[data-synapse-dashboard-fullscreen-host="1"]')) {
                    for (const p of ["position","left","right","top","width","height","min-height","max-height","z-index","overflow"]) host.style.removeProperty(p);
                    host.removeAttribute("data-synapse-dashboard-fullscreen-host");
                    host.querySelectorAll(":scope > .syn-fullscreen-root").forEach(root=>root.remove());
                  }
                  const row=d.querySelector('[data-testid="stHorizontalBlock"][data-synapse-fullscreen-controls="1"]');
                  if (row) {
                    for (const p of ["position","top","left","right","width","box-sizing","padding","background","z-index"]) row.style.removeProperty(p);
                    row.removeAttribute("data-synapse-fullscreen-controls");
                  }
                  if (w.__synapseDashboardFullscreenEscape) {
                    d.removeEventListener("keydown",w.__synapseDashboardFullscreenEscape,true);
                    w.__synapseDashboardFullscreenEscape=null;
                  }
                  if (w.__synapseDashboardFullscreenChange) {
                    d.removeEventListener("fullscreenchange",w.__synapseDashboardFullscreenChange,true);
                    w.__synapseDashboardFullscreenChange=null;
                  }
                  const recovery=d.getElementById("synapse-dashboard-fullscreen-recovery");
                  if(recovery) recovery.remove();
                  if(d.fullscreenElement&&d.exitFullscreen) d.exitFullscreen().catch(()=>{});
                  // Volta à posição de rolagem de antes da tela cheia (ou à página de monitoração).
                  const back=()=>{try{const m=d.querySelector('[data-testid="stMain"]');if(!m)return false;const y=Number(w.__synapseFsScroll||0);const tabs=d.querySelector('.st-key-monitoring_main_tabs');if(tabs&&tabs.getClientRects().length&&m.scrollTop<10){const r=tabs.getBoundingClientRect();if(r.top>m.getBoundingClientRect().bottom) m.scrollTop=m.scrollTop+r.top-12;else m.scrollTop=y;}else{m.scrollTop=y;}return m.scrollTop>0;}catch(e){return false;}};
                  w.__synapseFsScroll=0;
                  w.setTimeout(()=>{if(!back())w.setTimeout(back,400);},150);
                } catch(e) {}
                </script>"""
            )
            st.iframe(_js_html, height=1, width=1, alt="Controle de tela cheia")
        except Exception:
            pass

    repaired_snmp_targets = 0
    if can_edit_monitoring or is_admin_user:
        with db_ctx() as conn:
            repaired_snmp_targets = deactivate_orphan_snmp_targets(
                conn,
                allowed_client_ids=(sorted(allowed_client_ids) if allowed_client_ids is not None else None),
            )
    has_monitoring_controls = bool(can_edit_monitoring or is_admin_user)
    management_enriched, snmp_rows = _load_enriched_monitoring_data(
        db_ctx, db_path, allowed_client_ids, get_fernet,
        include_hidden=has_monitoring_controls,
    )
    if has_monitoring_controls:
        hidden_ids = _hidden_monitoring_panel_machine_ids(db_ctx, allowed_client_ids)
        enriched = [
            row for row in management_enriched
            if bool(row.get("monitoring_panels_visible", 1))
        ]
        snmp_rows = [
            row for row in snmp_rows
            if not row.get("target_machine_id") or int(row["target_machine_id"]) not in hidden_ids
        ]
    else:
        enriched = management_enriched
    if repaired_snmp_targets:
        st.info(
            f"{repaired_snmp_targets} configuração(ões) SNMP sem coletor válido foi/foram retirada(s) da monitoração. "
            "Os cadastros das máquinas e o histórico de telemetria foram preservados."
        )
    # Reuse the same snapshot for editor controls rather than loading every
    # latest payload and SNMP row a second time in this rerun.

    if st.session_state.get("dash_fullscreen_active"):
        st.markdown(
            """
            <style>
            [data-testid="stSidebar"], [data-testid="collapsedControl"],
            [data-testid="stHeader"], [data-testid="stToolbar"],
            [data-testid="stDecoration"], #MainMenu, footer {
                display: none !important;
            }
            [data-testid="stPopover"] { display:none !important; }
            [data-testid="stMain"] [data-testid="stCaptionContainer"],
            [data-testid="stMain"] [data-testid="stHeading"],
            [data-testid="stMain"] h1 { display:none !important; }
            .main .block-container, [data-testid="stMainBlockContainer"] {
                box-sizing:border-box !important; max-width:none !important; width:100% !important;
                height:100dvh !important; min-height:0 !important; margin:0 !important;
                padding:0.35rem 0.65rem !important; overflow:hidden !important;
                display:flex !important; flex-direction:column !important;
            }
            [data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] {
                display:flex !important; flex:1 1 auto !important; flex-direction:column !important;
                width:100% !important; height:100% !important; min-height:0 !important;
                gap:0.35rem !important; overflow:hidden !important;
            }
            [data-testid="stMainBlockContainer"] [data-testid="stHorizontalBlock"]:not(:has([data-testid="stBidiComponentIsolated"])) {
                position:relative !important; z-index:5 !important; flex:0 0 auto !important;
            }
            /* A stable keyed Streamlit container owns the controls. CSS, rather
               than a one-shot DOM pin, keeps them clickable across fragment reruns. */
            [data-testid="stMainBlockContainer"] [class~="st-key-dash_fullscreen_controls"] {
                position:fixed !important; top:0 !important; left:0 !important; right:0 !important;
                width:100vw !important; box-sizing:border-box !important; padding:5px 10px !important;
                background:var(--syn-surface) !important; border-bottom:1px solid var(--syn-border) !important;
                z-index:2147483646 !important;
                display:block !important; overflow:visible !important;
            }
            [data-testid="stMainBlockContainer"] [class~="st-key-dash_fullscreen_controls"] [data-testid="stHorizontalBlock"] {
                position:relative !important; z-index:inherit !important; flex:0 0 auto !important;
            }
            [data-testid="stMainBlockContainer"] [data-testid="stElementContainer"]:has([data-testid="stBidiComponentIsolated"]) {
                display:flex !important; flex:1 1 0% !important; height:auto !important;
                min-height:0 !important; width:100% !important; overflow:hidden !important;
            }
            [data-testid="stMainBlockContainer"] [data-testid="stBidiComponentIsolated"] {
                position:fixed !important; top:5rem !important; bottom:44px !important;
                left:0 !important; right:0 !important; width:auto !important; height:auto !important;
                box-sizing:border-box !important; min-height:0 !important; max-height:none !important;
                z-index:2 !important; overflow:hidden !important;
            }
            [data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] > [data-testid="stLayoutWrapper"]:has([data-testid="stBidiComponentIsolated"]) {
                display:flex !important; flex:1 1 0% !important; height:auto !important;
                min-height:0 !important; width:100% !important; overflow:hidden !important;
            }
            [data-testid="stLayoutWrapper"]:has([data-testid="stBidiComponentIsolated"]) > [data-testid="stVerticalBlock"] {
                display:flex !important; flex:1 1 auto !important; flex-direction:column !important;
                height:100% !important; min-height:0 !important; overflow:hidden !important;
            }
            [data-testid="stElementContainer"]:has([data-testid="stBidiComponentIsolated"]) .stBidiComponent,
            [data-testid="stElementContainer"]:has([data-testid="stBidiComponentIsolated"]) .stBidiComponentIsolated {
                display:block !important; box-sizing:border-box !important;
                width:100% !important; height:100% !important; min-height:0 !important;
                max-height:none !important; overflow:hidden !important;
            }
            /* Keep utility iframes out of the fullscreen flex layout. */
            [data-testid="stMainBlockContainer"] [data-testid="stElementContainer"]:has(> iframe[title="Acompanhamento seguro de atividade da sessão"]),
            [data-testid="stMainBlockContainer"] [data-testid="stElementContainer"]:has(> iframe[title="Operação segura de sessão"]),
            [data-testid="stMainBlockContainer"] [data-testid="stElementContainer"]:has(> iframe[title="Controle de tela cheia"]) {
                display:none !important; flex:none !important; width:0 !important; height:0 !important;
                min-height:0 !important; max-height:0 !important; margin:0 !important; padding:0 !important;
                overflow:hidden !important;
            }
            [data-testid="stMainBlockContainer"] [data-testid="stElementContainer"]:has(> iframe[title="Recuperação de tela cheia"]) {
                display:none !important; flex:none !important; width:0 !important; height:0 !important;
                min-height:0 !important; max-height:0 !important; margin:0 !important; padding:0 !important;
                overflow:hidden !important;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )
        st.iframe(
            """<script>
            (() => {
              try {
                const w = window.parent, d = w.document;
                const exitLabel = "Sair da tela cheia";
                const findExit = () => Array.from(d.querySelectorAll("button"))
                  .find(button => button.id !== "synapse-dashboard-fullscreen-recovery" &&
                    (button.innerText || button.textContent || "").includes(exitLabel));
                let recovery = d.getElementById("synapse-dashboard-fullscreen-recovery");
                const requestExit = () => {
                  const button = findExit();
                  if (button) {
                    if (recovery) recovery.remove();
                    button.click();
                    return true;
                  }
                  if (recovery) recovery.style.display = "block";
                  w.setTimeout(() => {
                    const retryButton = findExit();
                    if (retryButton) {
                      if (recovery) recovery.remove();
                      retryButton.click();
                    }
                  }, 250);
                  return false;
                };
                if (w.__synapseDashboardFullscreenEscape) {
                  d.removeEventListener("keydown", w.__synapseDashboardFullscreenEscape, true);
                }
                w.__synapseDashboardFullscreenEscape = event => {
                  if (event.key === "Escape") {
                    const button = findExit();
                    if (button && button.getBoundingClientRect().width > 0) {
                      event.preventDefault();
                      event.stopPropagation();
                      requestExit();
                    }
                  }
                };
                d.addEventListener("keydown", w.__synapseDashboardFullscreenEscape, true);
                if (w.__synapseDashboardFullscreenChange) d.removeEventListener("fullscreenchange",w.__synapseDashboardFullscreenChange,true);
                w.__synapseDashboardFullscreenChange = () => {
                  if (d.fullscreenElement) return;
                  const button=findExit();
                  if (button && button.getBoundingClientRect().width > 0) button.click();
                  else if (recovery) recovery.style.display="block";
                };
                d.addEventListener("fullscreenchange",w.__synapseDashboardFullscreenChange,true);
                if (!recovery) {
                  recovery = d.createElement("button");
                  recovery.id = "synapse-dashboard-fullscreen-recovery";
                  recovery.type = "button";
                  recovery.textContent = "Sair da tela cheia";
                  recovery.setAttribute("aria-label", "Sair da tela cheia");
                  recovery.style.cssText = "display:none;position:fixed;top:10px;right:12px;z-index:2147483647;padding:10px 16px;border:1px solid #55c2e8;border-radius:8px;background:#10202b;color:#fff;font:600 14px system-ui;cursor:pointer;box-shadow:0 4px 18px #0008";
                  recovery.addEventListener("click", requestExit);
                  d.body.appendChild(recovery);
                }
                w.setTimeout(() => {
                  const button = findExit();
                  if (!button || button.getBoundingClientRect().width === 0) {
                    recovery.style.display = "block";
                  } else {
                    recovery.remove();
                  }
                }, 900);
              } catch (_) {}
            })();
            </script>""",
            height=1,
            width=1,
            alt="Recuperação de tela cheia",
        )
        if st.session_state.get("dash_fullscreen_kind") == "client_overview":
            fs_client_id = int(st.session_state.get("dash_fullscreen_client_id") or 0)
            fs_client = next((c for c in clients if int(c.get("id") or 0) == fs_client_id), None)
            if fs_client is None or (allowed_client_ids is not None and fs_client_id not in allowed_client_ids):
                st.error("O cliente da visão geral não está disponível no escopo atual.")
            else:
                fs_label = str(fs_client.get("name") or fs_client.get("client_name") or "Cliente")
                render_client_dashboard(
                    st, db_path, fs_client_id, fs_label,
                    [m for m in enriched if int(m.get("client_id") or 0) == fs_client_id],
                    [s for s in snmp_rows if int(s.get("client_id") or 0) == fs_client_id],
                    palette, bool(can_edit_monitoring or is_admin_user), user,
                    allowed_client_ids, fullscreen_mode=True,
                )
        else:
            _render_custom_dashboards_tab(
                st, db_ctx, db_path, user, clients, company_label, get_fernet, audit_event,
                palette, can_edit_monitoring, is_admin_user, enriched, snmp_rows,
                allowed_client_ids=allowed_client_ids,
                fullscreen_mode=True,
            )
        return

    st.subheader("Monitoração — Dashboards, Telemetria e Inventário")
    st.caption(
        "Dashboards configuráveis (Grade/Mapa) com páginas rotativas por cliente, agentes Go multiplataforma com criptografia assimétrica individual, coleta SNMP v1/v2c/v3 e inventário de hardware."
    )

    # Filtro global de cliente: vale para todas as abas e para os relatórios.
    # "Todos os clientes" só aparece (e só é aplicado) quando o usuário escolhe;
    # a primeira visita abre no primeiro cliente acessível e a última escolha fica
    # salva por usuário em telemetry.monitoring_user_preferences.
    global_filter_labels = monitored_client_labels(enriched, snmp_rows)
    global_filter_options = client_filter_options(global_filter_labels)

    def _on_global_client_change() -> None:
        """Executa antes dos widgets: grava a escolha e limpa seleções dependentes."""
        username = str((user or {}).get("username") or "")
        if username:
            try:
                with open_telemetry_db(db_path) as prefs_conn:
                    ensure_telemetry_schema(prefs_conn)
                    save_user_client_filter(prefs_conn, username, st.session_state.get(GLOBAL_FILTER_KEY), server_now_iso())
            except Exception:  # preferência não crítica: a tela segue funcionando
                _MONITORING_LOAD_LOGGER.warning("Falha ao salvar o filtro global de cliente", exc_info=True)
        for dependent_key in _GLOBAL_FILTER_DEPENDENT_KEYS:
            st.session_state.pop(dependent_key, None)

    global_client_label: str | None = None
    if global_filter_options:
        if not st.session_state.get("_mon_global_filter_loaded"):
            stored_choice = None
            username = str((user or {}).get("username") or "")
            if username:
                try:
                    with open_telemetry_db(db_path) as prefs_conn:
                        ensure_telemetry_schema(prefs_conn)
                        stored_choice = load_user_client_filter(prefs_conn, username)
                except Exception:
                    stored_choice = None
            st.session_state[GLOBAL_FILTER_KEY] = stored_choice
            st.session_state["_mon_global_filter_loaded"] = True
        # Atalhos (ex.: "Abrir painel do dispositivo") pedem um coletor de outro cliente.
        pending_detail_collector = st.session_state.pop("mon_detail_open_collector", None)
        if pending_detail_collector is not None:
            collector_item = next(
                (item for item in enriched if int(item.get("machine_id") or 0) == int(pending_detail_collector)), None
            )
            if collector_item is not None:
                collector_label = str(collector_item.get("client_label") or "")
                if collector_label in global_filter_options:
                    st.session_state[GLOBAL_FILTER_KEY] = collector_label
                st.session_state["mon_detail_machine"] = _detail_machine_label(collector_item)
        resolved_choice = resolve_client_filter(st.session_state.get(GLOBAL_FILTER_KEY), global_filter_options)
        st.session_state[GLOBAL_FILTER_KEY] = resolved_choice if resolved_choice is not None else ALL_CLIENTS_LABEL
        gf_col, gf_info_col = st.columns([2.2, 3.8], vertical_alignment="bottom")
        gf_col.selectbox(
            "Cliente (todas as abas e relatórios)",
            global_filter_options,
            key=GLOBAL_FILTER_KEY,
            on_change=_on_global_client_change,
            persist_state="page",
            help=(
                "O filtro vale para Visão Geral, Dashboards, Painel Geral, Detalhes, SNMP, Agentes e Relatórios. "
                "'Todos os clientes' lista tudo que você pode acessar; sua escolha fica salva."
            ),
        )
        global_client_label = None if st.session_state[GLOBAL_FILTER_KEY] == ALL_CLIENTS_LABEL else st.session_state[GLOBAL_FILTER_KEY]
        scoped_enriched, scoped_snmp = filter_monitoring_snapshot(enriched, snmp_rows, global_client_label)
        scope_hosts = unified_monitoring_hosts(scoped_enriched, scoped_snmp)
        scope_counts = monitoring_status_counts(scope_hosts)
        gf_info_col.caption(
            f"{len(scope_hosts)} host(s) monitorado(s): {len(scoped_enriched)} com agente SynapseAgent + {len(scoped_snmp)} via SNMP · "
            f"OK {scope_counts['OK']} · Atenção {scope_counts['WARN']} · Crítico {scope_counts['CRIT']} · Offline {scope_counts['OFFLINE']}"
        )
    else:
        scoped_enriched, scoped_snmp = list(enriched), list(snmp_rows)
    scoped_clients = [
        c for c in clients
        if global_client_label is None or client_selector_label(c) == global_client_label
    ]

    tab_names = [MON_MAIN_TAB_OVERVIEW, MON_MAIN_TAB_PROBLEMS, MON_MAIN_TAB_PREDICTIONS, MON_MAIN_TAB_DASHBOARDS]
    admin_tab_names: list[str] = []
    if not dashboard_viewer:
        tab_names.append(MON_MAIN_TAB_DEVICES)
        if can_edit_monitoring or is_admin_user:
            admin_tab_names.append(MON_ADMIN_TAB_AGENTS)
    show_reports_tab = False
    show_agents_tab = False
    if not dashboard_viewer:
        show_reports_tab = bool(can_access_reports and build_report_pdf_fn is not None)
        show_agents_tab = bool(available_agent_assets().get("available"))
        if show_agents_tab:
            admin_tab_names.append(MON_ADMIN_TAB_DOWNLOADS)
    if admin_tab_names:
        tab_names.append(MON_MAIN_TAB_ADMIN)
    if not dashboard_viewer:
        tab_names.append(MON_MAIN_TAB_MAINTENANCE)
    if show_reports_tab:
        tab_names.append(MON_MAIN_TAB_REPORTS)
    # Sessões da organização anterior guardam rótulos antigos: converter antes de criar as abas.
    _migrate_monitoring_tab_state(st, tab_names, admin_tab_names)
    # A keyed, change-aware tab control retains the selected section on reruns
    # caused by widgets and refreshes; plain st.tabs always reopens tab zero.
    tabs = st.tabs(tab_names, key=MON_MAIN_TABS_KEY, on_change="rerun")
    main_tabs = dict(zip(tab_names, tabs))
    # Carregamento por demanda: só a aba selecionada é executada. Os widgets das
    # abas ocultas usam persist_state="page", então voltam com o valor escolhido.

    # ABA "Visão Geral": DASHBOARD PRINCIPAL PADRÃO, ISOLADO POR CLIENTE
    if _tab_is_open(main_tabs[MON_MAIN_TAB_OVERVIEW]):
        monitored_client_ids = {int(m.get("client_id") or 0) for m in scoped_enriched}
        monitored_client_ids.update(int(item.get("client_id") or 0) for item in scoped_snmp)
        dashboard_clients = [c for c in scoped_clients if int(c.get("id") or 0) in monitored_client_ids]
        if not dashboard_clients:
            st.info("Não há clientes acessíveis com máquinas ou dispositivos monitorados para o filtro atual.")
        else:
            client_choices = client_selector_options(dashboard_clients)
            # Com um cliente filtrado, o seletor já abre nele (antes da instanciação).
            forced_label = next(iter(client_choices)) if len(client_choices) == 1 else None
            if forced_label is not None and st.session_state.get("client_dashboard_selected_client") != forced_label:
                st.session_state["client_dashboard_selected_client"] = forced_label
            elif st.session_state.get("client_dashboard_selected_client") not in client_choices:
                st.session_state.pop("client_dashboard_selected_client", None)
            dashboard_client_label = st.selectbox(
                "Cliente", list(client_choices), key="client_dashboard_selected_client", persist_state="page"
            )
            dashboard_client_id = int(client_choices[dashboard_client_label])
            dashboard_machines = [m for m in scoped_enriched if int(m.get("client_id") or 0) == dashboard_client_id]
            dashboard_snmp = [r for r in scoped_snmp if int(r.get("client_id") or 0) == dashboard_client_id]
            render_client_dashboard(
                st, db_path, dashboard_client_id, dashboard_client_label,
                dashboard_machines, dashboard_snmp, palette,
                bool(can_edit_monitoring or is_admin_user), user, allowed_client_ids,
                fullscreen_mode=False,
            )

    # ABA "Problemas ativos": tudo que está WARN/CRIT/UNKNOWN, com reconhecimento,
    # manutenção, dependências, abertura de chamado e ações em lote.
    if MON_MAIN_TAB_PROBLEMS in main_tabs and _tab_is_open(main_tabs[MON_MAIN_TAB_PROBLEMS]):
        render_problems_tab(
            st, db_ctx=db_ctx, db_path=db_path, enriched=enriched, snmp_rows=snmp_rows,
            scoped_clients=scoped_clients, user=user, can_edit=bool(can_edit_monitoring or is_admin_user),
            palette=palette, can_ticket=not dashboard_viewer,
        )

    # ABA "Previsões": análise preditiva (capacidade, anomalia, SMART, sinais, causa)
    if MON_MAIN_TAB_PREDICTIONS in main_tabs and _tab_is_open(main_tabs[MON_MAIN_TAB_PREDICTIONS]):
        import predictive_ui
        predictive_ui.render_predictions_tab(
            st, db_ctx=db_ctx, db_path=db_path, scoped_clients=scoped_clients, user=user,
            can_edit=bool(can_edit_monitoring or is_admin_user), is_admin_user=is_admin_user,
            audit_event=audit_event,
        )

    # ABA "Dashboards": DASHBOARDS CONFIGURÁVEIS (GRADE / MAPA / ROTAÇÃO)
    if _tab_is_open(main_tabs[MON_MAIN_TAB_DASHBOARDS]):
        # Com o filtro global, só há um cliente nas opções; o callback do filtro global
        # limpa "dash_selected_client" e o seletor do fragmento abre no cliente filtrado.
        _render_custom_dashboards_fragment(
            st, db_ctx, db_path, user, scoped_clients, company_label, get_fernet, audit_event,
            palette, can_edit_monitoring, is_admin_user, scoped_enriched, scoped_snmp,
            allowed_client_ids=allowed_client_ids,
        )

    # ABA "Dispositivos": subabas Painel Geral / Detalhes da Máquina / Dispositivos SNMP.
    # As subabas também são lazy (keyed + on_change="rerun"): só a aberta executa.
    device_tabs: dict[str, Any] = {}
    if MON_MAIN_TAB_DEVICES in main_tabs and _tab_is_open(main_tabs[MON_MAIN_TAB_DEVICES]):
        device_tab_names = list(MON_DEVICES_TAB_NAMES)
        device_tabs = dict(zip(
            device_tab_names,
            st.tabs(device_tab_names, key=MON_DEVICES_TABS_KEY, on_change="rerun", default=MON_DEVICES_TAB_PANEL),
        ))
    # SUBABA "Painel Geral": NOC / SEMÁFOROS
    if MON_DEVICES_TAB_PANEL in device_tabs and _tab_is_open(device_tabs[MON_DEVICES_TAB_PANEL]):
        refresh_col, auto_ref_col, filter_client_col, filter_status_col = st.columns([1.1, 1.5, 1.8, 1.4], vertical_alignment="bottom")
        refresh_col.markdown("<div aria-hidden='true' style='height:27px'></div>", unsafe_allow_html=True)
        if refresh_col.button("Atualizar painel", key="mon_refresh_now", width="stretch"):
            st.rerun()
        ov_refresh_label, ov_refresh_delta = _select_panel_refresh_delta(auto_ref_col, key="mon_refresh_interval_overview")
        selected_client_filter = global_client_label  # None = Todos os clientes
        filter_client_col.markdown(f"**Cliente:** {html.escape(selected_client_filter or ALL_CLIENTS_LABEL)}")
        filter_client_col.caption("Altere no filtro global, acima das abas; ele vale para todas elas.")
        if st.session_state.get("mon_filter_status") not in STATUS_FILTER_OPTIONS:
            st.session_state.pop("mon_filter_status", None)
        selected_status_filter = filter_status_col.selectbox(
            "Filtrar por estado", STATUS_FILTER_OPTIONS, key="mon_filter_status", persist_state="page",
        )
        selected_status_code = status_code(selected_status_filter)

        visible_static = [
            item for item in scoped_enriched
            if not selected_status_code or item["effective_status"] == selected_status_code
        ]
        if (can_edit_monitoring or is_admin_user) and visible_static:
            _exp_18 = st.expander("Escolher qual item monitorado fica no semáforo de cada máquina", expanded=False, key="mon_exp_traffic_light", on_change="rerun")
            if _exp_18.open:
                with _exp_18:
                    st.caption(
                        "O status geral continua sendo exibido por padrão. Além do item principal do semáforo, escolha até "
                        "3 itens monitorados para aparecerem como indicadores adicionais no cartão de cada máquina."
                    )
                    tl_mach_map = {
                        f"{it['client_label']} · ID{int(it['client_machine_number']):04d} · {it['machine_name']}": it
                        for it in visible_static
                    }
                    tl_sel_label = st.selectbox("Máquina", list(tl_mach_map.keys()), key="mon_tl_cfg_machine", persist_state="page")
                    tl_target = tl_mach_map[tl_sel_label]
                    tl_mid = int(tl_target["machine_id"])
                    tl_cid = int(tl_target["client_id"])
                    tl_client_snmp = [s for s in snmp_rows if int(s["client_id"]) == tl_cid]
                    tl_options = _build_traffic_light_options(tl_target, tl_client_snmp)
                    cur_tl = normalize_monitoring_rules(tl_target.get("monitoring_rules_json")).get("traffic_light_item") or {}
                    cur_idx = 0
                    for i_opt, opt in enumerate(tl_options):
                        if (
                            opt["source_kind"] == cur_tl.get("source_kind", "overall")
                            and opt["source_key"] == cur_tl.get("source_key", "")
                            and opt["snmp_target_name"] == cur_tl.get("snmp_target_name", "")
                        ):
                            cur_idx = i_opt
                            break
                    chosen_opt_idx = st.selectbox(
                        "Item principal do semáforo desta máquina",
                        list(range(len(tl_options))),
                        index=cur_idx,
                        format_func=lambda i: tl_options[i]["display"],
                        key=f"mon_tl_cfg_item_{tl_mid}", persist_state="page",
                    )
                    primary_opt = tl_options[chosen_opt_idx]
                    primary_identity = (primary_opt["source_kind"], primary_opt["source_key"], primary_opt["snmp_target_name"])
                    extra_candidates = {
                        idx: opt for idx, opt in enumerate(tl_options)
                        if opt["source_kind"] != "overall"
                        and (opt["source_kind"], opt["source_key"], opt["snmp_target_name"]) != primary_identity
                    }
                    cur_extra_items = normalize_monitoring_rules(tl_target.get("monitoring_rules_json")).get("traffic_light_items", [])
                    cur_extra_identities = {
                        (extra.get("source_kind"), extra.get("source_key"), extra.get("snmp_target_name"))
                        for extra in cur_extra_items
                    }
                    extra_defaults = [
                        idx for idx, opt in extra_candidates.items()
                        if (opt["source_kind"], opt["source_key"], opt["snmp_target_name"]) in cur_extra_identities
                    ]
                    chosen_extra_indices = st.multiselect(
                        "Indicadores adicionais no cartão da máquina (até 3)",
                        options=list(extra_candidates),
                        default=extra_defaults,
                        format_func=lambda idx: extra_candidates[idx]["display"],
                        max_selections=3,
                        key=f"mon_tl_cfg_extras_{tl_mid}", persist_state="page",
                    )
                    if st.button("Salvar configuração dos semáforos", type="primary", key=f"mon_tl_cfg_save_{tl_mid}"):
                        if not (can_edit_monitoring or is_admin_user):
                            st.error("Você não tem permissão para editar a monitoração.")
                            st.stop()
                        if not _machines_in_allowed_scope(db_ctx, [tl_mid], allowed_client_ids):
                            st.error("A máquina não pertence ao escopo de clientes autorizado.")
                            st.stop()
                        chosen_opt = tl_options[chosen_opt_idx]
                        new_tl = {
                            "source_kind": chosen_opt["source_kind"],
                            "source_key": chosen_opt["source_key"],
                            "snmp_target_name": chosen_opt["snmp_target_name"],
                            "label": chosen_opt["label"],
                        }
                        new_extra_items = [
                            {
                                "source_kind": extra_candidates[idx]["source_kind"],
                                "source_key": extra_candidates[idx]["source_key"],
                                "snmp_target_name": extra_candidates[idx]["snmp_target_name"],
                                "label": extra_candidates[idx]["label"],
                            }
                            for idx in chosen_extra_indices[:3]
                        ]
                        with db_ctx() as conn:
                            update_machine_monitoring_preferences(conn, tl_mid, traffic_light_item=new_tl, traffic_light_items=new_extra_items)
                        audit_event("UPDATE_TRAFFIC_LIGHT_ITEMS", "agent_registration", tl_mid, {"primary": new_tl, "additional": new_extra_items})
                        st.success(f"Indicadores do cartão de {tl_target['machine_name']} atualizados ({len(new_extra_items)} adicional(is)).")
                        st.rerun()

        @st.fragment(run_every=ov_refresh_delta)
        def _live_overview_panel():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
            live_agents, live_snmp = filter_monitoring_snapshot(live_enriched, live_snmp, selected_client_filter)
            visible = [
                item for item in live_agents
                if not selected_status_code or item["effective_status"] == selected_status_code
            ]
            unified = unified_monitoring_hosts(live_agents, live_snmp, status_label_filter=selected_status_filter)
            st.caption(
                f"Última atualização do painel: {format_server_datetime(server_now())} · "
                f"Intervalo: {ov_refresh_label}"
            )
            # Mesmo critério de todas as telas: agentes + alvos SNMP.
            counts = monitoring_status_counts(unified)
            no_data = counts["UNKNOWN"] + counts["PENDING"] + counts["REVOKED"]
            k1, k2, k3, k4, k5, k6 = st.columns(6)
            k1.metric("Hosts monitorados", sum(counts.values()))
            k2.metric("OK", counts["OK"])
            k3.metric("Atenção", counts["WARN"])
            k4.metric("Críticos", counts["CRIT"])
            k5.metric("Offline", counts["OFFLINE"])
            k6.metric("Sem dado", no_data)
            st.caption(f"Agentes: {len(live_agents)} · SNMP: {len(live_snmp)}")

            def _open_snmp_device_details(collector_id: int, target_name: str, target_host: str) -> None:
                _open_monitoring_detail_tab(st)
                # The target is rendered in 'Painéis SNMP coletados por esta máquina' of its collector.
                # O filtro global é ajustado para o cliente do coletor antes de ser renderizado.
                st.session_state["mon_detail_open_collector"] = int(collector_id)
                st.rerun(scope="app")

            snmp_visible = [
                s for s in live_snmp
                if not selected_status_code or normalize_host_status(s.get("status")) == selected_status_code
            ]
            if snmp_visible:
                st.markdown("#### Dispositivos SNMP monitorados")
                snmp_cols = st.columns(3)
                for idx, snmp_item in enumerate(snmp_visible):
                    with snmp_cols[idx % 3]:
                        with st.container(border=True):
                            snmp_status = normalize_host_status(snmp_item.get("status"))
                            st.markdown(f"**{html.escape(str(snmp_item.get('target_name') or snmp_item.get('target_host') or 'Alvo SNMP'))}** · `{html.escape(str(snmp_item.get('target_host') or ''))}`<br/>{_status_badge_html(snmp_status)}", unsafe_allow_html=True)
                            st.caption(f"Interfaces UP {snmp_item.get('interfaces_up', 0)} · DOWN {snmp_item.get('interfaces_down', 0)} · Coleta {_format_local_datetime(snmp_item.get('collected_at'))}")
                            if not dashboard_viewer:
                                snmp_collector_id = int(snmp_item.get("collector_machine_id") or 0)
                                snmp_target_name = str(snmp_item.get("target_name") or "Alvo")
                                snmp_target_host = str(snmp_item.get("target_host") or "")
                                snmp_button_id = f"{snmp_collector_id}_{snmp_target_name}_{snmp_target_host}_{idx}"
                                st.button(
                                    "Abrir painel do dispositivo",
                                    key=f"mon_snmp_detail_open_{snmp_button_id}",
                                    on_click=_open_snmp_device_details,
                                    args=(snmp_collector_id, snmp_target_name, snmp_target_host),
                                    width="stretch",
                                )

            if not visible and not snmp_visible:
                st.info("Nenhuma máquina ou dispositivo SNMP monitorado encontrado para o filtro atual.")
                return

            c_left, c_right = st.columns(2)
            with c_left:
                by_client = monitoring_counts_by_client(unified)
                fig_clients = go.Figure()
                c_labels = list(by_client.keys())
                for code in ("OK", "WARN", "CRIT", "OFFLINE", "PENDING", "REVOKED", "UNKNOWN"):
                    vals = [by_client[c][code] for c in c_labels]
                    if any(vals):
                        label, color, _ = STATUS_META.get(code, (status_label(code), "#94A3B8", "#334155"))
                        fig_clients.add_trace(go.Bar(name=label, x=c_labels, y=vals, marker_color=color))
                fig_clients.update_layout(**_theme_layout(palette, height=290, title="Status dos hosts monitorados por cliente (agentes + SNMP)"), barmode="stack")
                st.plotly_chart(fig_clients, theme=None, width="stretch")

            with c_right:
                ranked = sorted(
                    [i for i in visible if i["latest"]],
                    key=lambda x: max(
                        float(x["latest"].get("cpu_percent") or 0),
                        float(x["latest"].get("ram_percent") or 0),
                        float(x["latest"].get("disk_max_percent") or 0),
                    ),
                    reverse=True,
                )[:10]
                if ranked:
                    names = [f"{r['machine_name']} ({r['client_label'][:14]})" for r in ranked]
                    fig_top = go.Figure()
                    fig_top.add_trace(go.Bar(name="CPU %", x=names, y=[r["latest"]["cpu_percent"] for r in ranked], marker_color="#38BDF8"))
                    fig_top.add_trace(go.Bar(name="RAM %", x=names, y=[r["latest"]["ram_percent"] for r in ranked], marker_color="#A78BFA"))
                    fig_top.add_trace(
                        go.Bar(
                            name="Disco crítico %",
                            x=names,
                            y=[resolve_critical_disk(r["latest"], r.get("monitoring_rules_json"))["percent"] for r in ranked],
                            marker_color="#F59E0B",
                        )
                    )
                    fig_top.update_layout(**_theme_layout(palette, height=290, title="Top máquinas por uso de recursos (%)"), barmode="group")
                    fig_top.update_yaxes(range=[0, 100])
                    st.plotly_chart(fig_top, theme=None, width="stretch")
                else:
                    st.info("Aguardando primeiras coletas dos agentes.")

            st.markdown("#### Máquinas monitoradas")
            def _open_machine_details(machine_select_label: str) -> None:
                # This callback runs before widgets are instantiated on rerun,
                # so setting the keyed tab and selectbox values is safe.
                _open_monitoring_detail_tab(st, machine_select_label)
                st.rerun(scope="app")

            cols_per_row = 3
            for idx in range(0, len(visible), cols_per_row):
                row_cols = st.columns(cols_per_row)
                for col, item in zip(row_cols, visible[idx : idx + cols_per_row]):
                    with col:
                        with st.container(border=True):
                            item_client_snmp = [s for s in live_snmp if int(s["client_id"]) == int(item["client_id"])]
                            tl_info = _resolve_machine_traffic_light(item, item_client_snmp, db_path)
                            machine_select_label = (
                                f"{item['client_label']} · ID{int(item['client_machine_number']):04d} · "
                                f"{item['machine_name']} [{status_label(item['effective_status'])}]"
                            )
                            if dashboard_viewer:
                                st.markdown(f"**{html.escape(str(item['machine_name']))}**")
                            else:
                                st.button(
                                    str(item["machine_name"]),
                                    key=f"mon_machine_detail_open_{int(item['machine_id'])}",
                                    on_click=_open_machine_details,
                                    args=(machine_select_label,),
                                    width="stretch",
                                )
                            st.caption(str(item["client_label"]))
                            st.markdown(_status_badge_html(tl_info["status"], tl_info["badge_text"]), unsafe_allow_html=True)
                            if tl_info.get("extra_items"):
                                indicator_html = []
                                for extra in tl_info["extra_items"][:3]:
                                    extra_color = STATUS_META.get(extra["status"], ("", "#94A3B8", ""))[1]
                                    extra_text = f"{extra['label']}: {extra['display']}"
                                    indicator_html.append(
                                        f'<span title="{html.escape(extra_text, quote=True)}" '
                                        f'style="display:inline-block;margin:4px 4px 0 0;padding:3px 8px;'
                                        f'border:1px solid {extra_color};border-radius:999px;color:{extra_color};'
                                        f'font-size:0.78rem;line-height:1.2">{html.escape(extra_text)}</span>'
                                    )
                                st.markdown("<div>" + "".join(indicator_html) + "</div>", unsafe_allow_html=True)
                            if tl_info["is_custom"]:
                                st.caption(f"Semáforo vinculado a: {tl_info['item_label']}")
                            latest = item["latest"]
                            if latest:
                                crit_d = resolve_critical_disk(latest, item.get("monitoring_rules_json"))
                                st.markdown(
                                    _adaptive_kpi_cards_html(
                                        [
                                            ("CPU", f"{latest['cpu_percent']:.1f}%"),
                                            ("RAM", f"{latest['ram_percent']:.1f}%"),
                                            (f"Disco ({crit_d['mountpoint']})", f"{crit_d['percent']:.1f}%"),
                                        ],
                                        palette,
                                        compact=True,
                                    ),
                                    unsafe_allow_html=True,
                                )
                                st.caption(
                                    f"TCP: {latest['tcp_established']} est. / {latest['tcp_listen']} listen · "
                                    f"Proc: {latest['process_count']} · Coleta: {_format_local_datetime(latest.get('collected_at'))}"
                                )
                            else:
                                st.caption(f"Sem telemetria · Geração #{item['key_generation']} · {status_label(normalize_host_status(item['status']))}")

        _live_overview_panel()

    if dashboard_viewer:
        return

    # SUBABA "Detalhes da Máquina"
    if MON_DEVICES_TAB_DETAIL in device_tabs and _tab_is_open(device_tabs[MON_DEVICES_TAB_DETAIL]):
        # SNMP targets are shown in 'Painéis SNMP coletados por esta máquina'; o atalho do coletor
        # é tratado no filtro global (ajusta o cliente antes do seletor global ser criado).
        st.session_state.pop("mon_detail_snmp_identity", None)
        st.session_state.pop("mon_expand_snmp_detail", None)
        st.session_state.pop("mon_detail_open_collector", None)
        detail_machines = list(scoped_enriched)
        if not detail_machines:
            if global_client_label is None:
                st.info("Habilite ao menos uma máquina para monitoramento em Monitoração › Administração › 'Agentes, chaves e SNMP'.")
            else:
                st.info(f"Nenhuma máquina com agente monitorada para {global_client_label}. Ajuste o filtro global de cliente.")
        else:
            machine_options = {
                _detail_machine_label(item): item
                for item in detail_machines
            }
            if machine_options:
                # A previous selection from another client must not leak into this client's list.
                if st.session_state.get("mon_detail_machine") not in machine_options:
                    st.session_state["mon_detail_machine"] = next(iter(machine_options))
            else:
                machine_options = {
                    _detail_machine_label(item): item
                    for item in enriched
                }
                if machine_options and st.session_state.get("mon_detail_machine") not in machine_options:
                    st.session_state["mon_detail_machine"] = next(iter(machine_options))
            sel_col, win_col, det_ref_col = st.columns([2.6, 1.4, 1.4])
            if st.session_state.get("mon_detail_machine") not in machine_options and machine_options:
                st.session_state["mon_detail_machine"] = next(iter(machine_options))
            selected_label = sel_col.selectbox("Selecione a máquina", list(machine_options), key="mon_detail_machine", persist_state="page")
            selected_window_label = win_col.selectbox("Janela histórica", list(WINDOW_OPTIONS), index=2, key="mon_detail_window", persist_state="page")
            det_refresh_label, det_refresh_delta = _select_panel_refresh_delta(det_ref_col, key="mon_refresh_interval_detail")
            selected_item_static = machine_options[selected_label]
            mid = int(selected_item_static["machine_id"])

            # Kept outside the live fragment so a refresh never resets the SCA widgets being edited.
            _exp_17 = st.expander(
                "Resultados da coleta SCA desta máquina · Avaliação de Segurança (CIS Nível 1)",
                expanded=False,
                key=f"mon_exp_sca_{mid}", on_change="rerun")
            if _exp_17.open:
                with _exp_17:
                    st.caption(sca_machine_summary(db_path, mid))
                    render_sca_machine_panel(
                        st, db_ctx=db_ctx, db_path=db_path, machine_id=mid,
                        can_edit=bool(can_edit_monitoring or is_admin_user),
                        audit_event=audit_event, user=user,
                        sca_alerts=_sca_alerts_from_latest(selected_item_static.get("latest")),
                    )

            static_disks = (json.loads((selected_item_static.get("latest") or {}).get("payload_json") or "{}")).get("disks") or []
            if (can_edit_monitoring or is_admin_user) and static_disks:
                saved_notice = st.session_state.pop(f"mon_crit_disk_saved_msg_{mid}", None)
                if saved_notice:
                    st.success(saved_notice)
                cur_pref = normalize_monitoring_rules(selected_item_static.get("monitoring_rules_json")).get("critical_disk_mount", "")
                _exp_16 = st.expander("Escolher qual disco é o disco crítico desta máquina", expanded=False, key=f"mon_exp_crit_disk_{mid}", on_change="rerun")
                if _exp_16.open:
                    with _exp_16:
                        st.caption(
                            f"Configuração salva para esta máquina: **`{cur_pref}`**"
                            if cur_pref
                            else "Configuração salva para esta máquina: **Automático (partição com maior uso %)**"
                        )
                        disk_choices = {"": "Automático (partição com maior uso %)"}
                        for d in static_disks:
                            mp = str(d.get("mountpoint") or d.get("device") or "").strip()
                            if not mp:
                                continue
                            disk_choices[mp] = (
                                f"{mp} ({d.get('device') or '—'} · {float(d.get('percent') or 0):.1f}% · "
                                f"{_format_bytes(d.get('used_bytes', 0))} / {_format_bytes(d.get('total_bytes', 0))})"
                            )
                        if cur_pref and cur_pref not in disk_choices:
                            disk_choices[cur_pref] = f"{cur_pref} (configurado anteriormente)"
                        dc_keys = list(disk_choices.keys())
                        sel_key = f"mon_crit_disk_sel_{mid}"
                        if sel_key in st.session_state and st.session_state[sel_key] not in dc_keys:
                            st.session_state[sel_key] = cur_pref if cur_pref in dc_keys else ""
                        dc_col1, dc_col2 = st.columns([3, 1.2])
                        sel_crit_mp = dc_col1.selectbox(
                            "Partição / disco crítico",
                            dc_keys,
                            index=dc_keys.index(cur_pref) if cur_pref in dc_keys else 0,
                            format_func=lambda k: disk_choices[k],
                            key=sel_key, persist_state="page",
                        )
                        if dc_col2.button("Salvar disco crítico", type="primary", width="stretch", key=f"mon_crit_disk_save_{mid}"):
                            if not _machines_in_allowed_scope(db_ctx, [mid], allowed_client_ids):
                                st.error("A máquina não pertence ao escopo de clientes autorizado.")
                                st.stop()
                            with db_ctx() as conn:
                                updated_rules_pref = update_machine_monitoring_preferences(conn, mid, critical_disk_mount=sel_crit_mp)
                            # Update telemetry_latest.disk_max_percent immediately to reflect the chosen critical disk
                            if selected_item_static.get("latest"):
                                new_cd = resolve_critical_disk(selected_item_static["latest"], updated_rules_pref)
                                with open_telemetry_db(db_path) as tconn:
                                    tconn.execute(
                                        "UPDATE telemetry_latest SET disk_max_percent=%s WHERE machine_id=%s",
                                        (float(new_cd["percent"]), mid),
                                    )
                            audit_event("UPDATE_CRITICAL_DISK", "agent_registration", mid, {"critical_disk_mount": sel_crit_mp or "auto"})
                            st.session_state[f"mon_crit_disk_saved_msg_{mid}"] = (
                                f"Disco crítico salvo e mantido para esta máquina: {sel_crit_mp or 'Automático (maior uso)'}."
                            )
                            st.rerun()

            @st.fragment(run_every=det_refresh_delta)
            def _live_machine_detail_panel():
                live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
                item = next((x for x in live_enriched if int(x["machine_id"]) == mid), selected_item_static)
                latest = item["latest"]
                thresholds = normalize_thresholds(item.get("thresholds_json"))

                st.markdown(
                    f"### {html.escape(item['machine_name'])} — {html.escape(item['client_label'])} "
                    f"{_status_badge_html(item['effective_status'])}",
                    unsafe_allow_html=True,
                )
                st.caption(
                    f"Agent UUID: `{item['agent_uuid']}` · Geração: `#{item['key_generation']}` · "
                    f"Fingerprint: `{item['key_fingerprint'] or 'ainda não pareado'}` · "
                    f"Coleta agente: `{AGENT_INTERVAL_LABELS.get(int(item['interval_seconds']), str(item['interval_seconds']) + 's')}` · "
                    f"Painel atualizado às `{format_server_datetime(server_now())}` ({det_refresh_label})"
                )
                # Motivo do estado atual no topo: o operador vê o item que falhou sem
                # precisar descer até a lista de alertas.
                state_reasons = machine_state_reasons(item["effective_status"], latest)
                if state_reasons["items"] or state_reasons["status"] in ("WARN", "CRIT", "OFFLINE", "PENDING", "REVOKED"):
                    reason_box = st.container(border=True)
                    with reason_box:
                        st.markdown(f"**Estado atual: {state_reasons['label']}**")
                        st.caption(state_reasons["headline"])
                        if state_reasons["items"]:
                            st.dataframe(state_reasons["items"], width="stretch", hide_index=True)
                else:
                    st.caption(f"Estado atual: {state_reasons['label']} · {state_reasons['headline']}")

                dashboard_labels = {
                    "status": "Estado da máquina", "cpu": "CPU (%)", "ram": "RAM (%)",
                    "disk": "Disco (%)", "uptime": "Uptime", "load": "Load 1m",
                    "network": "Rede RX / TX", "tcp": "Conexões TCP", "services": "Serviços com falha",
                    "processes": "Processos", "swap": "Swap (%)",
                }
                with open_telemetry_db(db_path) as tconn:
                    saved_fields = get_machine_dashboard_preferences(tconn, mid)
                if saved_fields is None:
                    saved_fields = list(MACHINE_DASHBOARD_DEFAULT_FIELDS)
                initial_fields = [f for f in saved_fields if f in MACHINE_DASHBOARD_FIELDS]
                with st.expander("Painel personalizável da máquina (Agente)", expanded=True):
                    st.caption("Escolha os itens principais que deseja manter neste painel. A seleção é salva por máquina e não altera cadastro nem modalidade de monitoração.")
                    chosen_field_labels = st.multiselect(
                        "Itens exibidos — adicione ou remova itens",
                        options=[dashboard_labels[f] for f in MACHINE_DASHBOARD_FIELDS],
                        default=[dashboard_labels[f] for f in initial_fields],
                        key=f"agent_detail_fields_{mid}", persist_state="page",
                    )
                    selected_fields = [f for f in MACHINE_DASHBOARD_FIELDS if dashboard_labels[f] in chosen_field_labels]
                    if can_edit_monitoring or is_admin_user:
                        if st.button("Salvar itens do painel", key=f"save_agent_detail_fields_{mid}", type="primary"):
                            with open_telemetry_db(db_path) as tconn:
                                save_machine_dashboard_preferences(tconn, mid, selected_fields)
                            st.success("Itens do painel salvos para esta máquina.")
                            st.rerun()
                    else:
                        st.caption("Somente visualização; é necessária permissão de edição para salvar alterações.")
                    if latest:
                        values = {
                            "status": status_label(item.get("effective_status")),
                            "cpu": f"{float(latest.get('cpu_percent') or 0):.1f}%",
                            "ram": f"{float(latest.get('ram_percent') or 0):.1f}%",
                            "disk": f"{float(latest.get('disk_max_percent') or 0):.1f}%",
                            "uptime": _format_uptime(latest.get("uptime_seconds") or 0),
                            "load": f"{float(latest.get('cpu_load_1m') or 0):.2f}",
                            "network": f"RX {_format_bps(latest.get('net_rx_bps') or 0)} · TX {_format_bps(latest.get('net_tx_bps') or 0)}",
                            "tcp": f"{int(latest.get('tcp_total') or 0)} total · {int(latest.get('tcp_established') or 0)} estabelecidas",
                            "services": str(int(latest.get("services_failed") or 0)),
                            "processes": str(int(latest.get("process_count") or 0)),
                            "swap": f"{float(latest.get('swap_percent') or 0):.1f}%",
                        }
                        for start in range(0, len(selected_fields), 4):
                            cols = st.columns(min(4, len(selected_fields) - start))
                            for col, field in zip(cols, selected_fields[start:start + 4]):
                                col.metric(dashboard_labels[field], values[field])
                    else:
                        st.info("As métricas aparecerão quando a máquina enviar telemetria.")

                _apps_exp = st.expander("Inventário de aplicativos instalados (Windows/macOS)", expanded=False)
                if _apps_exp.open:
                    with _apps_exp:
                        try:
                            _agent_payload = json.loads(str(latest.get("payload_json") or "{}")) if latest else {}
                        except (TypeError, ValueError):
                            _agent_payload = {}
                        _apps = _agent_payload.get("applications") if isinstance(_agent_payload, dict) else None
                        _app_rows = []
                        if isinstance(_apps, list):
                            for _app in _apps[:500]:
                                if not isinstance(_app, dict):
                                    continue
                                _name = str(_app.get("name") or "").strip()[:256]
                                if not _name:
                                    continue
                                _app_rows.append({"Aplicativo": _name, "Versão reportada": str(_app.get("version") or "")[:128]})
                        if _app_rows:
                            st.caption(f"{len(_app_rows)} aplicativos no último snapshot recebido ({_format_local_datetime(latest.get('collected_at'))}). Inventário informacional; não confirma instalação ativa, não verifica vulnerabilidades e não é enviado a SIEM/EDR.")
                            st.dataframe(_app_rows, width="stretch", hide_index=True)
                        else:
                            st.info("Nenhum aplicativo foi reportado neste snapshot. O inventário é coletado pelo agente em Windows/macOS; versões antigas ou sistemas não suportados podem não enviar esta lista.")

                with st.expander("Health check por máquina — funções principais", expanded=True):
                    health_rows = build_machine_health_checks(item)
                    hc1, hc2, hc3, hc4 = st.columns(4)
                    hc1.metric("OK", sum(r["Estado"] == "OK" for r in health_rows))
                    hc2.metric("Atenção", sum(r["Estado"] == "WARN" for r in health_rows))
                    hc3.metric("Crítico", sum(r["Estado"] in ("CRIT", "OFFLINE") for r in health_rows))
                    hc4.metric("Pendente", sum(r["Estado"] in ("PENDING", "REVOKED") for r in health_rows))
                    st.dataframe(health_rows, width="stretch", hide_index=True)

                _exp_ops_params = st.expander(
                    "Parâmetros efetivos, Medidor de uso e previsão de tendência", expanded=False,
                    key=f"mon_exp_ops_params_{mid}", on_change="rerun")
                if _exp_ops_params.open:
                    with _exp_ops_params:
                        render_parameters_expander(st, db_path=db_path, item=item, palette=palette)

                linked_snmp = [s for s in live_snmp if int(s.get("collector_machine_id") or 0) == mid]
                if linked_snmp:
                    _exp_15 = st.expander(f"Painéis SNMP coletados por esta máquina ({len(linked_snmp)})", expanded=False, key=f"mon_exp_linked_snmp_{mid}", on_change="rerun")
                    if _exp_15.open:
                        with _exp_15:
                            st.caption("Modelos por classe: máquina, switch, roteador Wi-Fi, roteador, impressora ou outros. Os campos selecionados são salvos por dispositivo.")
                            for snmp_device in linked_snmp:
                                with st.container(border=True):
                                    st.markdown(f"#### {html.escape(str(snmp_device.get('target_name') or 'Alvo SNMP'))} · {html.escape(str(snmp_device.get('target_host') or ''))}")
                                    st.caption(f"Coleta: {_format_local_datetime(snmp_device.get('collected_at'))}")
                                    _render_snmp_device_dashboard(
                                        st, snmp_device, db_path, f"detail_snmp_{mid}",
                                        bool(can_edit_monitoring or is_admin_user), palette,
                                    )

                if not latest:
                    st.info("Nenhuma telemetria foi recebida ainda para esta máquina.")
                    return

                if can_edit_monitoring or is_admin_user:
                    cleanup_notice = st.session_state.pop(f"inactive_snmp_cleanup_{mid}", None)
                    if cleanup_notice:
                        st.success(cleanup_notice)
                    if st.button(
                        "Remover mensagens SNMP de dispositivos inativos",
                        key=f"remove_inactive_snmp_messages_{mid}",
                        help="Remove do estado atual os alertas de dispositivos SNMP que não estão mais configurados neste coletor. O histórico de coletas não é apagado.",
                    ):
                        with db_ctx() as cleanup_conn:
                            with open_telemetry_db(db_path) as tconn:
                                removed = remove_inactive_snmp_messages(cleanup_conn, tconn, get_fernet(), mid)
                        st.session_state[f"inactive_snmp_cleanup_{mid}"] = (
                            "Limpeza concluída: "
                            f"{removed['alerts_removed']} mensagem(ns), "
                            f"{removed['results_removed']} resultado(s) SNMP e "
                            f"{removed['latest_rows_removed']} linha(s) ativa(s) obsoleta(s) removidos. "
                            "O histórico de amostras foi preservado."
                        )
                        st.rerun()

                detail_alerts = json.loads(latest.get("alerts_json") or "[]")
                for alert in detail_alerts:
                    if not isinstance(alert, dict) or _is_sca_alert(alert):
                        continue  # SCA shown inside 'Resultados da coleta SCA desta máquina'
                    level = str(alert.get("level") or "").upper()
                    (st.error if level == "CRIT" else st.warning if level == "WARN" else st.info)(alert.get("message", ""))
                    if alert.get("item") or alert.get("suggestion"):
                        st.caption(f"Item: {alert.get('item') or '—'} · {alert.get('detail') or ''}"
                                   + (f" · Ação sugerida: {alert.get('suggestion')}" if alert.get("suggestion") else ""))

                payload = json.loads(latest.get("payload_json") or "{}")
                disks = payload.get("disks") or []
                disk_rules = normalize_monitoring_rules(item.get("monitoring_rules_json"))["disk_rules"]
                disabled_mounts = {str(r.get("mountpoint") or "").casefold() for r in disk_rules if not r.get("enabled", True)}
                disks = [d for d in disks if str(d.get("mountpoint") or d.get("device") or "").casefold() not in disabled_mounts]
                processes = payload.get("processes") or {}
                services = payload.get("services") or []
                tcp_info = payload.get("tcp_connections") or {}
                local_plugins = payload.get("local_plugins") or []
                crit_disk = resolve_critical_disk(latest, item.get("monitoring_rules_json"))

                g1, g2, g3 = st.columns(3)
                g1.markdown(
                    _make_gauge_html(
                        "CPU",
                        latest["cpu_percent"],
                        thresholds["cpu_warn"],
                        thresholds["cpu_crit"],
                        palette,
                        subtitle=f"Load 1m: {latest['cpu_load_1m']:.2f} · Atenção {thresholds['cpu_warn']:.0f}% · Crítico {thresholds['cpu_crit']:.0f}%",
                    ),
                    unsafe_allow_html=True,
                )
                g2.markdown(
                    _make_gauge_html(
                        "Memória RAM",
                        latest["ram_percent"],
                        thresholds["ram_warn"],
                        thresholds["ram_crit"],
                        palette,
                        subtitle=f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])} · Crítico {thresholds['ram_crit']:.0f}%",
                    ),
                    unsafe_allow_html=True,
                )
                mode_txt = "selecionado" if crit_disk["is_configured"] else "automático · maior uso"
                g3.markdown(
                    _make_gauge_html(
                        f"Disco crítico · {crit_disk['mountpoint']}",
                        crit_disk["percent"],
                        thresholds["disk_warn"],
                        thresholds["disk_crit"],
                        palette,
                        subtitle=f"{crit_disk['label']} ({mode_txt})",
                    ),
                    unsafe_allow_html=True,
                )

                st.markdown(
                    _adaptive_kpi_cards_html(
                        [
                            ("Uptime", _format_uptime(latest["uptime_seconds"])),
                            ("Load 1m", f"{latest['cpu_load_1m']:.2f}"),
                            ("RAM usada", f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])}"),
                            ("Rede RX / TX", f"{_format_bps(latest['net_rx_bps'])} / {_format_bps(latest['net_tx_bps'])}"),
                            ("Conexões TCP", f"{latest['tcp_total']} ({latest['tcp_established']} est.)"),
                        ],
                        palette,
                        compact=False,
                    ),
                    unsafe_allow_html=True,
                )

                hours = WINDOW_OPTIONS[selected_window_label]
                since_iso = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with open_telemetry_db(db_path) as tconn:
                    samples = [dict(r) for r in tconn.execute("SELECT * FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 240", (mid, since_iso)).fetchall()]
                    events = [dict(r) for r in tconn.execute("SELECT * FROM telemetry_events WHERE machine_id=%s ORDER BY created_at DESC LIMIT 20", (mid,)).fetchall()]
                    security_events = list_security_alert_events(tconn, mid, limit=30)
                samples.reverse()

                if samples:
                    times = [_utc_iso_to_local_dt(s["collected_at"]) or s["collected_at"] for s in samples]
                    line1, line2 = st.columns(2)
                    with line1:
                        fig_res = go.Figure()
                        fig_res.add_trace(go.Scatter(x=times, y=[s["cpu_percent"] for s in samples], name="CPU %", mode="lines", line={"color": "#38BDF8", "width": 2}))
                        fig_res.add_trace(go.Scatter(x=times, y=[s["ram_percent"] for s in samples], name="RAM %", mode="lines", line={"color": "#A78BFA", "width": 2}))
                        fig_res.add_trace(go.Scatter(x=times, y=[s["disk_max_percent"] for s in samples], name=f"Disco ({crit_disk['mountpoint']}) %", mode="lines", line={"color": "#F59E0B", "width": 2}))
                        fig_res.update_layout(**_theme_layout(palette, height=280, title="Histórico de CPU, RAM e Disco (%) — Hora do sistema"))
                        fig_res.update_xaxes(title_text="Hora do sistema")
                        fig_res.update_yaxes(range=[0, 100])
                        st.plotly_chart(fig_res, theme=None, width="stretch")
                    with line2:
                        fig_tcp = go.Figure()
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_established"] for s in samples], name="ESTABLISHED", mode="lines", line={"color": "#22C55E", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_listen"] for s in samples], name="LISTEN", mode="lines", line={"color": "#38BDF8", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_time_wait"] for s in samples], name="TIME_WAIT", mode="lines", line={"color": "#F59E0B", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_close_wait"] for s in samples], name="CLOSE_WAIT", mode="lines", line={"color": "#EF4444", "width": 2}))
                        fig_tcp.update_layout(**_theme_layout(palette, height=280, title="Histórico de Conexões TCP — Hora do sistema"))
                        fig_tcp.update_xaxes(title_text="Hora do sistema")
                        st.plotly_chart(fig_tcp, theme=None, width="stretch")

                    net_unit, net_div = _select_network_rate_unit(
                        [s["net_rx_bps"] for s in samples] + [s["net_tx_bps"] for s in samples]
                    )
                    fig_net = go.Figure()
                    fig_net.add_trace(go.Scatter(x=times, y=[round(float(s["net_rx_bps"] or 0) / net_div, 2) for s in samples], name=f"RX ({net_unit})", mode="lines", fill="tozeroy", line={"color": "#22C55E"}))
                    fig_net.add_trace(go.Scatter(x=times, y=[round(float(s["net_tx_bps"] or 0) / net_div, 2) for s in samples], name=f"TX ({net_unit})", mode="lines", fill="tozeroy", line={"color": "#38BDF8"}))
                    fig_net.update_layout(**_theme_layout(palette, height=240, title=f"Tráfego de Rede ({net_unit}) — Hora do sistema"))
                    fig_net.update_xaxes(title_text="Hora do sistema")
                    fig_net.update_yaxes(title_text=net_unit)
                    st.plotly_chart(fig_net, theme=None, width="stretch")

                    _exp_ops_graph = st.expander(
                        "Gráfico interativo · séries combinadas, mínimo/média/máximo, pausa e pontos fixados",
                        expanded=False, key=f"mon_exp_ops_graph_{mid}", on_change="rerun")
                    if _exp_ops_graph.open:
                        with _exp_ops_graph:
                            render_interactive_graph_expander(
                                st, db_path=db_path, item=item,
                                linked_snmp=[s for s in live_snmp if int(s.get("collector_machine_id") or 0) == mid],
                                hours=hours, palette=palette,
                            )

                b1, b2 = st.columns(2)
                with b1:
                    if disks:
                        fig_disks = go.Figure(
                            go.Bar(
                                x=[d.get("mountpoint") or d.get("device") or "%s" for d in disks],
                                y=[float(d.get("percent") or 0) for d in disks],
                                marker_color=["#EF4444" if float(d.get("percent") or 0) >= thresholds["disk_crit"] else "#F59E0B" if float(d.get("percent") or 0) >= thresholds["disk_warn"] else "#22C55E" for d in disks],
                                text=[f"{float(d.get('percent') or 0):.1f}%" for d in disks],
                                textposition="auto",
                            )
                        )
                        fig_disks.update_layout(**_theme_layout(palette, height=250, title="Uso por partição de disco (%)"))
                        fig_disks.update_yaxes(range=[0, 100])
                        st.plotly_chart(fig_disks, theme=None, width="stretch")
                with b2:
                    top_mem = processes.get("top_memory") or []
                    if top_mem:
                        rev_top = list(reversed(top_mem[:10]))
                        fig_proc = go.Figure(
                            go.Bar(
                                y=[f"{p.get('name', '%s')} ({p.get('pid', '')})" for p in rev_top],
                                x=[_proc_mem_pct(p) for p in rev_top],
                                text=[
                                    f"{_proc_mem_pct(p):.1f}% ({_format_bytes(p.get('rss_bytes', 0))})"
                                    if p.get("rss_bytes")
                                    else f"{_proc_mem_pct(p):.1f}%"
                                    for p in rev_top
                                ],
                                textposition="auto",
                                orientation="h",
                                marker_color="#A78BFA",
                            )
                        )
                        fig_proc.update_layout(**_theme_layout(palette, height=250, title="Top processos por memória (%)"))
                        st.plotly_chart(fig_proc, theme=None, width="stretch")

                svc_tab, proc_tab, sec_tab, tcp_tab, hw_tab, ev_tab = st.tabs([
                    "Serviços",
                    "Processos",
                    "Atualizações, Segurança e Plugins",
                    "Conexões e Portas TCP",
                    "Inventário de Hardware",
                    "Histórico de Eventos",
                ], key="mon_detail_subtabs", on_change="rerun")
                if _tab_is_open(svc_tab):
                    monitored_svcs = json.loads(item.get("monitored_services_json") or "[]")
                    if monitored_svcs:
                        svc_map = {str(s.get("name", "")).casefold(): s for s in services if isinstance(s, dict)}
                        badges = []
                        for req in monitored_svcs:
                            found = svc_map.get(str(req).casefold())
                            st_code = "OK" if found and str(found.get("status", "")).lower() in ("running", "active", "ok") else "CRIT"
                            badges.append(_status_badge_html(st_code, f"{req}: {found.get('status') if found else 'ausente'}"))
                        st.markdown(" ".join(badges), unsafe_allow_html=True)
                    if services:
                        st.dataframe([{"Serviço": s.get("name", ""), "Estado": s.get("status", ""), "Subestado": s.get("sub_status", ""), "Descrição": s.get("description", "")} for s in services[:200]], width="stretch", hide_index=True)
                    else:
                        st.info("Nenhum serviço reportado na última coleta.")
                if _tab_is_open(proc_tab):
                    pc1, pc2 = st.columns(2)
                    pc1.markdown("**Top processos por CPU**")
                    pc1.dataframe(
                        [
                            {
                                "PID": p.get("pid"),
                                "Processo": p.get("name"),
                                "CPU %": round(float(p.get("cpu_percent") or 0), 2),
                                "RAM %": _proc_mem_pct(p),
                                "RAM (RSS)": _format_bytes(p.get("rss_bytes", 0)),
                            }
                            for p in (processes.get("top_cpu") or [])[:15]
                        ],
                        width="stretch",
                        hide_index=True,
                    )
                    pc2.markdown("**Top processos por Memória**")
                    pc2.dataframe(
                        [
                            {
                                "PID": p.get("pid"),
                                "Processo": p.get("name"),
                                "RAM %": _proc_mem_pct(p),
                                "RAM (RSS)": _format_bytes(p.get("rss_bytes", 0)),
                                "CPU %": round(float(p.get("cpu_percent") or 0), 2),
                            }
                            for p in (processes.get("top_memory") or [])[:15]
                        ],
                        width="stretch",
                        hide_index=True,
                    )
                if _tab_is_open(sec_tab):
                    upd_pl = next((p for p in local_plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == "synapse: os updates & reboot"), None)
                    sec_pl = next((p for p in local_plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == "synapse: security logs"), None)
                    sc_a, sc_b = st.columns(2)
                    with sc_a:
                        with st.container(border=True):
                            st.markdown("**Atualizações Pendentes e Reboot**")
                            if upd_pl:
                                st.markdown(_status_badge_html(str(upd_pl.get("status") or "OK").upper()), unsafe_allow_html=True)
                                st.write(upd_pl.get("summary") or "Sem detalhes.")
                            else:
                                st.caption("Aguardando coleta do agente atualizado (`Synapse: OS Updates & Reboot`).")
                    with sc_b:
                        with st.container(border=True):
                            st.markdown("**Logs de Segurança do Sistema**")
                            if sec_pl:
                                st.markdown(_status_badge_html(str(sec_pl.get("status") or "OK").upper()), unsafe_allow_html=True)
                                st.write(sec_pl.get("summary") or "Sem detalhes.")
                                sec_metrics = [m for m in (sec_pl.get("metrics") or []) if isinstance(m, dict)]
                                if sec_metrics:
                                    st.caption("Eventos agregados na janela de coleta; linhas completas, usuários e endereços IP não são enviados pelo agente.")
                                    st.dataframe(
                                        [{"Evento / indicador": m.get("name", ""), "Contagem": m.get("value", ""), "Unidade": m.get("unit", "")} for m in sec_metrics[:50]],
                                        width="stretch", hide_index=True,
                                    )
                            else:
                                st.caption("Aguardando coleta do agente atualizado (`Synapse: Security Logs`).")
                            st.caption("O agente envia contagens agregadas, sem linhas de log, nomes de usuários ou endereços IP. Cada novo aumento de eventos gera uma ocorrência separada.")
                            if security_events:
                                st.markdown("**Ocorrências recentes**")
                                for sec_event in security_events[:15]:
                                    event_id = int(sec_event["id"])
                                    with st.container(border=True):
                                        st.markdown(
                                            f"{_status_badge_html(str(sec_event.get('status') or 'WARN'))} "
                                            f"**Evento #{event_id}** · {_format_local_datetime(sec_event.get('created_at'))}",
                                            unsafe_allow_html=True,
                                        )
                                        st.write(sec_event.get("summary") or "Evento de segurança reportado.")
                                        disposition = str(sec_event.get("acknowledgement") or "")
                                        if disposition:
                                            label = "Resolvido" if disposition == "resolved" else ("Confirmado" if disposition == "confirmed" else "Reconhecido")
                                            st.success(f"{label} por {sec_event.get('acknowledged_by') or 'usuário'} em {_format_local_datetime(sec_event.get('acknowledged_at'))}.")
                                        elif can_edit_monitoring or is_admin_user:
                                            ack_col, confirm_col = st.columns(2)
                                            if ack_col.button("Reconhecido", key=f"security_ack_{event_id}", width="stretch"):
                                                with open_telemetry_db(db_path) as tconn:
                                                    acknowledge_security_alert_event(tconn, event_id, acknowledgement="acknowledged", actor_username=str(user.get("username") or ""))
                                                audit_event("ACK_SECURITY_ALERT_EVENT", "security_alert_event", event_id, {"machine_id": mid, "acknowledgement": "acknowledged"})
                                                st.rerun()
                                            confirm_resolve = confirm_col.checkbox("Confirmo que tratei este evento", key=f"security_resolve_check_{event_id}", persist_state="page")
                                            if confirm_col.button("Resolvido", key=f"security_confirm_{event_id}", width="stretch", disabled=not confirm_resolve):
                                                with open_telemetry_db(db_path) as tconn:
                                                    acknowledge_security_alert_event(tconn, event_id, acknowledgement="resolved", actor_username=str(user.get("username") or ""))
                                                with db_ctx() as conn:
                                                    owner = conn.execute("SELECT m.name,m.client_id FROM machines m WHERE m.id=%s", (int(mid),)).fetchone()
                                                    if owner:
                                                        apply_monitoring_transition(
                                                            conn, machine_id=int(mid), claimed_client_id=int(owner["client_id"]),
                                                            target_kind="security",
                                                            target_name=f"{owner['name']} · Logs de Segurança · Evento #{event_id}",
                                                            previous_status=str(sec_event.get("status") or "WARN"), new_status="OK",
                                                            notification_rule_id="security-event-resolution",
                                                            transition_id=f"security-resolved:{event_id}",
                                                            details=f"Resolvido por {user.get('username') or 'administrador'}.",
                                                        )
                                                audit_event("RESOLVE_SECURITY_ALERT_EVENT", "security_alert_event", event_id, {"machine_id": mid, "acknowledgement": "resolved"})
                                                st.rerun()
                            elif sec_pl:
                                st.caption("Nenhuma ocorrência nova registrada nesta condição. Eventos futuros serão listados e alertados separadamente.")
                    if local_plugins:
                        st.markdown("**Todas as checagens nativas Synapse e plugins reportados**")
                        st.dataframe(
                            [
                                {
                                    "Checagem / Plugin": p.get("name", ""),
                                    "Estado": str(p.get("status") or "OK").upper(),
                                    "Origem": p.get("source") or "local",
                                    "Resumo": p.get("summary") or "",
                                }
                                for p in local_plugins
                                if isinstance(p, dict)
                            ],
                            width="stretch",
                            hide_index=True,
                        )
                    else:
                        st.info("Nenhuma checagem ou plugin reportado na última coleta.")
                if _tab_is_open(tcp_tab):
                    t_bar = go.Figure(go.Bar(x=["ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT"], y=[latest["tcp_established"], latest["tcp_listen"], latest["tcp_time_wait"], latest["tcp_close_wait"]], marker_color=["#22C55E", "#38BDF8", "#F59E0B", "#EF4444"]))
                    t_bar.update_layout(**_theme_layout(palette, height=220, title="Distribuição atual de conexões TCP"))
                    st.plotly_chart(t_bar, theme=None, width="stretch")
                    listen_ports = tcp_info.get("listening_ports") or []
                    if listen_ports:
                        st.dataframe(listen_ports[:100], width="stretch", hide_index=True)
                if _tab_is_open(hw_tab):
                    hw = item.get("hardware")
                    if not hw:
                        st.info("Inventário básico de hardware ainda não recebido deste agente.")
                    else:
                        hw_rows = [
                            ("Hostname", hw.get("hostname")), ("Fabricante", hw.get("manufacturer")),
                            ("Modelo", hw.get("model")), ("Número de série", hw.get("serial_number")),
                            ("BIOS / Firmware", hw.get("bios_version")), ("Processador (CPU)", hw.get("cpu_model")),
                            ("Núcleos físicos / Threads", f"{hw.get('cpu_cores', 0)} / {hw.get('cpu_threads', 0)}"),
                            ("Arquitetura", hw.get("architecture")), ("Memória RAM total", _format_bytes(hw.get("ram_total_bytes", 0))),
                            ("Sistema operacional", f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip()),
                            ("Kernel", hw.get("kernel_version")),
                            ("Virtualização", f"{hw.get('virtualization_system', '')} ({hw.get('virtualization_role', '')})".strip(" ()")),
                            ("Atualizado em (hora do sistema)", _format_local_datetime(hw.get("updated_at"))),
                        ]
                        st.dataframe([{"Campo": k, "Valor": v or "Não informado"} for k, v in hw_rows], width="stretch", hide_index=True)
                        hw_disks = format_hardware_disks_display(json.loads(hw.get("disks_json") or "[]"))
                        if hw_disks:
                            st.markdown("**Discos físicos / partições (inventário)**")
                            st.dataframe(hw_disks, width="stretch", hide_index=True)
                        hw_nics = json.loads(hw.get("nics_json") or "[]")
                        if hw_nics:
                            st.dataframe(hw_nics, width="stretch", hide_index=True)
                        if can_edit_machines:
                            os_detected = f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip()
                            if os_detected and st.button("Aplicar SO detectado ao cadastro da máquina", key=f"apply_hw_os_{mid}"):
                                if not _machines_in_allowed_scope(db_ctx, [mid], allowed_client_ids):
                                    st.error("A máquina não pertence ao escopo de clientes autorizado.")
                                    st.stop()
                                with db_ctx() as conn:
                                    conn.execute("UPDATE machines SET operating_system=%s WHERE id=%s", (os_detected[:120], mid))
                                audit_event("APPLY_HARDWARE_INVENTORY", "machine", mid, {"operating_system": os_detected[:120]})
                                st.success("Sistema operacional atualizado no cadastro da máquina.")
                                st.rerun()
                if _tab_is_open(ev_tab):
                    if events:
                        st.dataframe(
                            [{"Data/Hora (Sistema)": _format_local_datetime(e["created_at"]),
                              "Anterior": e["previous_status"] or "Inicial",
                              "Novo estado": e["new_status"],
                              "Itens que provocaram a mudança": e["summary"]} for e in events],
                            width="stretch", hide_index=True,
                        )
                        change_rows = _state_change_rows(events)
                        if change_rows:
                            _exp_14 = st.expander(f"Itens específicos de cada mudança de estado ({len(change_rows)})", expanded=False, key=f"mon_exp_state_changes_{mid}", on_change="rerun")
                            if _exp_14.open:
                                with _exp_14:
                                    st.caption("Cada linha descreve o item da checagem que mudou de estado, o valor/resultado informado pelo agente e a ação sugerida.")
                                    st.dataframe(change_rows, width="stretch", hide_index=True)
                    else:
                        st.info("Ainda não há transições de estado registradas.")

                previous_alerts = _decode_alerts_json(samples[-2].get("alerts_json")) if len(samples) >= 2 else None
                since_by_code = _state_since_map(samples)
                non_ok_causes = _build_non_ok_cause_rows(
                    detail_alerts, latest.get("collected_at"), previous_alerts, since_by_code
                )
                if non_ok_causes:
                    st.markdown("### Itens que alteraram o estado da máquina")
                    st.caption("Cada linha é o item específico da checagem (partição, serviço, processo, plugin, regra SCA, pacote…) "
                               "que está em WARN/CRIT, com o valor ou resultado informado pelo agente, desde quando e a ação sugerida. "
                               "“Mudou nesta coleta” indica o item que provocou a mudança de estado.")
                    st.dataframe(non_ok_causes, width="stretch", hide_index=True)

            _live_machine_detail_panel()

    # SUBABA "Dispositivos SNMP"
    if MON_DEVICES_TAB_SNMP in device_tabs and _tab_is_open(device_tabs[MON_DEVICES_TAB_SNMP]):
        snmp_bar1, snmp_bar2, _ = st.columns([1.2, 1.8, 3.0], vertical_alignment="bottom")
        snmp_bar1.markdown("<div aria-hidden='true' style='height:27px'></div>", unsafe_allow_html=True)
        if snmp_bar1.button("Atualizar SNMP", key="mon_snmp_refresh_now", width="stretch"):
            st.rerun()
        snmp_refresh_label, snmp_refresh_delta = _select_panel_refresh_delta(snmp_bar2, key="mon_refresh_interval_snmp")

        @st.fragment(run_every=snmp_refresh_delta)
        def _live_snmp_panel():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids, get_fernet)
            _, live_snmp = filter_monitoring_snapshot(live_enriched, live_snmp, global_client_label)
            st.caption(
                f"Última atualização do painel SNMP: {format_server_datetime(server_now())} · "
                f"Intervalo: {snmp_refresh_label}"
            )
            if not live_snmp:
                st.info("Nenhum dispositivo SNMP reportado ainda. Configure os alvos SNMP (v1, v2c ou v3) em Monitoração › Administração › 'Agentes, chaves e SNMP' ou diretamente no agente instalado.")
                return
            reg_by_mid = {int(r["machine_id"]): r for r in management_enriched}
            snmp_codes = [normalize_host_status(s.get("status")) for s in live_snmp]
            sc1, sc2, sc3, sc4 = st.columns(4)
            sc1.metric("Dispositivos SNMP", len(live_snmp))
            sc2.metric("OK", snmp_codes.count("OK"))
            sc3.metric("Atenção", snmp_codes.count("WARN"))
            sc4.metric("Críticos", snmp_codes.count("CRIT"))

            fig_snmp = go.Figure()
            fig_snmp.add_trace(go.Bar(name="Interfaces UP", x=[s["target_name"] for s in live_snmp], y=[s["interfaces_up"] for s in live_snmp], marker_color="#22C55E"))
            fig_snmp.add_trace(go.Bar(name="Interfaces DOWN", x=[s["target_name"] for s in live_snmp], y=[s["interfaces_down"] for s in live_snmp], marker_color="#EF4444"))
            fig_snmp.update_layout(**_theme_layout(palette, height=260, title="Interfaces UP/DOWN por dispositivo SNMP"), barmode="stack")
            st.plotly_chart(fig_snmp, theme=None, width="stretch")

            for idx, snmp in enumerate(live_snmp):
                collector = reg_by_mid.get(int(snmp["collector_machine_id"]), {})
                _exp_13 = st.expander(
                    f"{snmp['target_name']} ({snmp['target_host']}) · {status_label(normalize_host_status(snmp.get('status')))} · "
                    f"Coletor: {collector.get('machine_name', '-')}",
                    key=f"mon_exp_snmp_ov_{idx}", on_change="rerun",
                )
                if _exp_13.open:
                    with _exp_13:
                        st.caption(f"Coleta: {_format_local_datetime(snmp.get('collected_at'))}")
                        _render_snmp_device_dashboard(
                            st, snmp, db_path, "snmp_overview",
                            bool(can_edit_monitoring or is_admin_user), palette,
                        )

        _live_snmp_panel()

    # SUBABA "Meus gráficos": gráficos combinados salvos por cliente/host.
    if MON_DEVICES_TAB_GRAPHS in device_tabs and _tab_is_open(device_tabs[MON_DEVICES_TAB_GRAPHS]):
        render_my_graphs_tab(
            st, db_path=db_path, db_ctx=db_ctx, scoped_enriched=scoped_enriched, scoped_snmp=scoped_snmp,
            scoped_clients=scoped_clients, user=user, can_edit=bool(can_edit_monitoring or is_admin_user),
            get_fernet=get_fernet, palette=palette,
        )

    # ABA "Administração": subabas "Agentes, chaves e SNMP" (configuração, SCA, regras,
    # alertas e segurança) e "Downloads do agente".
    admin_tabs: dict[str, Any] = {}
    if admin_tab_names and MON_MAIN_TAB_ADMIN in main_tabs and _tab_is_open(main_tabs[MON_MAIN_TAB_ADMIN]):
        admin_tabs = dict(zip(
            admin_tab_names,
            st.tabs(admin_tab_names, key=MON_ADMIN_TABS_KEY, on_change="rerun", default=admin_tab_names[0]),
        ))
    has_agents_tab = bool(can_edit_monitoring or is_admin_user)
    if has_agents_tab:
        if MON_ADMIN_TAB_AGENTS in admin_tabs and _tab_is_open(admin_tabs[MON_ADMIN_TAB_AGENTS]):
            api_base_hint = (public_app_url.rstrip("/") if public_app_url else "https://SEU_SERVIDOR_SYNAPSE:8766")
            agent_release = load_agent_release()
            with db_ctx() as conn:
                monitored_inventory = list_monitored_machines(conn, allowed_client_ids=allowed_client_ids)
            # Subabas da Administração: evita renderizar tudo de uma vez e agrupa menus por assunto.
            mon_admin_group_names = admin_group_tabs(bool(is_admin_user))
            mon_adm_groups = dict(zip(
                mon_admin_group_names,
                st.tabs(mon_admin_group_names, key=MON_ADMIN_GROUPS_KEY, on_change="rerun", default=mon_admin_group_names[0]),
            ))
            if _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_AGENTS]):
                st.caption(
                    'Pareamento de agentes e SNMP, MIBs, modelos prontos (plugins, scripts, checks nativos e API REST), visibilidade nos painéis e o editor de cada máquina monitorada.'
                )
                _exp_12 = st.expander("Exibir ou ocultar máquinas nos painéis de monitoração", expanded=False, key="mon_exp_panel_visibility", on_change="rerun")
                if _exp_12.open:
                    with _exp_12:
                        st.caption("Ocultar remove a máquina somente dos painéis e relatórios de monitoração. O cadastro, o tipo configurado (Agente/SNMP), o agente, as credenciais e a coleta continuam inalterados; alvos SNMP dependentes também permanecem coletando. Você pode reexibi-la aqui a qualquer momento.")
                        if not monitored_inventory:
                            st.info("Não há máquinas monitoradas neste escopo.")
                        else:
                            machine_by_id = {int(r["machine_id"]): r for r in monitored_inventory}
                            machine_labels = {
                                mid: f"{r['client_label']} · ID{int(r['client_machine_number']):04d} · {r['machine_name']} · {'Agente' if r['monitoring_mode'] == 'agent' else 'SNMP'}"
                                for mid, r in machine_by_id.items()
                            }
                            selected_machine_id = st.selectbox(
                                "Máquina monitorada", list(machine_by_id),
                                format_func=lambda mid: machine_labels[int(mid)],
                                key="monitoring_panel_visibility_machine_id_v2", persist_state="page",
                            )
                            selected_machine = machine_by_id[int(selected_machine_id)]
                            machine_id = int(selected_machine_id)
                            st.caption("Visibilidade atual nos painéis: " + ("exibida" if selected_machine.get("monitoring_panels_visible", 1) else "oculta"))
                            if selected_machine.get("monitoring_panels_visible", 1):
                                confirm_hide = st.checkbox(
                                    "Confirmo ocultar esta máquina apenas dos painéis; manter cadastro, tipo e coleta",
                                    key=f"confirm_hide_monitoring_panels_{machine_id}", persist_state="page",
                                )
                                if st.button(
                                    "Ocultar dos painéis", type="primary", disabled=not confirm_hide,
                                    key=f"hide_monitoring_panels_{machine_id}",
                                ):
                                    with db_ctx() as conn:
                                        set_machine_monitoring_panels_visible(conn, machine_id, visible=False)
                                    audit_event("HIDE_MACHINE_FROM_MONITORING_PANELS", "machine", machine_id, {
                                        "monitoring_mode_preserved": selected_machine["monitoring_mode"],
                                        "collection_preserved": True,
                                    })
                                    st.success("Máquina ocultada dos painéis. O cadastro, o modo e a coleta foram preservados.")
                                    st.rerun()
                            else:
                                st.info("Esta máquina está oculta dos painéis; a coleta continua ativa.")
                                if st.button(
                                    "Reexibir nos painéis", type="primary",
                                    key=f"show_monitoring_panels_{machine_id}",
                                ):
                                    with db_ctx() as conn:
                                        set_machine_monitoring_panels_visible(conn, machine_id, visible=True)
                                    audit_event("SHOW_MACHINE_IN_MONITORING_PANELS", "machine", machine_id, {
                                        "monitoring_mode_preserved": selected_machine["monitoring_mode"],
                                        "collection_preserved": True,
                                    })
                                    st.success("Máquina reexibida nos painéis.")
                                    st.rerun()

                fresh_token = st.session_state.pop("mon_fresh_enrollment_token", None)
                if fresh_token:
                    _render_enrollment_token_block(st, fresh_token, api_base_hint)

                with db_ctx() as conn:
                    all_pairing_candidates = list_machines_requiring_agent_pairing(
                        conn, allowed_client_ids=allowed_client_ids
                    )
                scanned_machine_ids = {int(mid) for mid in st.session_state.get("mon_monitoring_flag_scan_ids", [])}
                unreg_machines = [
                    row for row in all_pairing_candidates
                    if (
                        (row.get("agent_registration_id") is None and row.get("monitoring_mode") != "snmp")
                        or int(row["id"]) in scanned_machine_ids
                    )
                ]

                _exp_11 = st.expander("Parear agente de monitoração ou snmp em máquina cadastrada", expanded=not management_enriched, key="mon_exp_pair_agent", on_change="rerun")
                if _exp_11.open:
                    with _exp_11:
                        if st.button("Varrer banco por flags de monitoração sem coleta ativa", key="mon_scan_monitoring_flags", type="secondary"):
                            with db_ctx() as conn:
                                scan_results = scan_machines_with_monitoring_flags(conn, allowed_client_ids=allowed_client_ids)
                            st.session_state["mon_monitoring_flag_scan_ids"] = [int(r["id"]) for r in scan_results]
                            st.session_state["mon_monitoring_flag_scan_time"] = datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S")
                            st.session_state["mon_monitoring_flag_scan_count"] = len(scan_results)
                            st.rerun()
                        scan_count = st.session_state.get("mon_monitoring_flag_scan_count")
                        if scan_count is not None:
                            st.info(f"Última varredura: {scan_count} máquina(s) com monitoração configurada, mas sem caminho de coleta funcional — {st.session_state.get('mon_monitoring_flag_scan_time', '')}. Foram adicionadas à lista abaixo; nenhuma configuração foi alterada automaticamente.")
                        st.caption("Alvos SNMP são coletados pelo agente coletor já pareado e não recebem token próprio. A escolha abaixo pode reparar o coletor SNMP ou gerar/reemitir token de agente, conforme o tipo selecionado.")
                        if not unreg_machines:
                            st.info("Não há máquinas aguardando pareamento ou correção de monitoração neste escopo.")
                        else:
                            row_by_label = {
                                f"{r['client_label']} · ID{int(r['client_machine_number']):04d} · {r['name']} [{r.get('repair_reason', 'Não monitorada')}]": r
                                for r in unreg_machines
                            }
                            target_label = st.selectbox("Máquina cadastrada", list(row_by_label), key="mon_pair_target", persist_state="page")
                            target_row = row_by_label[target_label]
                            # Sessões antigas guardavam o rótulo ("Agente"/"SNMP"): converte para o código.
                            if st.session_state.get("mon_pair_mode") not in PAIR_MODE_OPTIONS:
                                st.session_state["mon_pair_mode"] = PAIR_MODE_AGENT if st.session_state.get("mon_pair_mode") == PAIR_MODE_LABELS[PAIR_MODE_AGENT] else None
                            pair_mode = st.radio(
                                "Tipo de monitoração a configurar",
                                list(PAIR_MODE_OPTIONS),
                                format_func=label_func(PAIR_MODE_LABELS),
                                index=1 if target_row.get("monitoring_mode") == "snmp" else 0,
                                horizontal=True,
                                key="mon_pair_mode", persist_state="page",
                            )
                            if pair_mode == PAIR_MODE_AGENT:
                                with st.form("provision_agent_form"):
                                    interval_new = st.selectbox(
                                        "Intervalo de atualização do agente",
                                        list(AGENT_INTERVAL_OPTIONS),
                                        index=list(AGENT_INTERVAL_OPTIONS).index(DEFAULT_INTERVAL_SECONDS),
                                        format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                                    )
                                    pc1, pc2 = st.columns(2)
                                    offline_new = pc1.number_input("Marcar offline após (minutos)", min_value=1, max_value=1440, value=max(1, DEFAULT_OFFLINE_AFTER_SECONDS // 60), step=1)
                                    ttl_new = pc2.number_input("Validade do token inicial (horas)", min_value=1, max_value=168, value=24, step=1)
                                    services_new = st.text_input("Serviços críticos monitorados (vírgula)", placeholder="ex.: postgresql, nginx, ssh")
                                    processes_new = st.text_input("Processos obrigatórios (vírgula)", placeholder="ex.: postgres, dockerd")
                                    snmp_new = st.checkbox("Habilitar esta máquina como coletor SNMP da rede local", value=False)
                                    if st.form_submit_button("Ativar agente e gerar token inicial", type="primary"):
                                        mid_new = int(target_row["id"])
                                        with db_ctx() as conn:
                                            if target_row.get("agent_registration_id"):
                                                if target_row.get("agent_status") == "active":
                                                    configure_machine_monitoring(
                                                        conn, mid_new, monitoring_mode="agent", fernet=get_fernet(),
                                                        is_snmp_collector=bool(snmp_new), interval_seconds=int(interval_new),
                                                        actor_username=str(user.get("username") or ""),
                                                    )
                                                    created = {"agent_uuid": "existing", "key_generation": 0, "enrollment_token": ""}
                                                else:
                                                    created = reissue_agent_enrollment(
                                                        conn, mid_new, actor_username=str(user.get("username") or ""),
                                                        reason="Repareamento solicitado pela varredura de flags de monitoração",
                                                        token_ttl_hours=int(ttl_new),
                                                    )
                                            else:
                                                created = provision_agent_registration(
                                                    conn, mid_new,
                                                    interval_seconds=int(interval_new),
                                                    offline_after_seconds=int(offline_new) * 60,
                                                    monitored_services=[s.strip() for s in services_new.split(",") if s.strip()],
                                                    monitored_processes=[s.strip() for s in processes_new.split(",") if s.strip()],
                                                    snmp_enabled=bool(snmp_new),
                                                    fernet=get_fernet(), token_ttl_hours=int(ttl_new),
                                                )
                                        if created.get("enrollment_token"):
                                            audit_event("PROVISION_AGENT", "machine", mid_new, {"agent_uuid": created["agent_uuid"], "key_generation": created["key_generation"], "interval_seconds": int(interval_new)})
                                            st.session_state["mon_fresh_enrollment_token"] = {**created, "machine_label": target_label, "interval_seconds": int(interval_new)}
                                        else:
                                            audit_event("REACTIVATE_AGENT_MONITORING", "machine", mid_new, {"monitoring_mode": "agent", "snmp_enabled": bool(snmp_new)})
                                            st.success("Monitoramento via agente reativado usando o registro e as chaves existentes.")
                                        st.session_state.pop("mon_pair_target", None)
                                        st.rerun()
                            else:
                                mid_snmp = int(target_row["id"])
                                with db_ctx() as conn:
                                    snmp_collectors = [c for c in list_snmp_collector_agents(conn, client_id=int(target_row["client_id"]), exclude_machine_id=mid_snmp) if c.get("status") == "active"]
                                if not snmp_collectors:
                                    st.warning("Não há agente coletor SNMP ativo para este cliente. Pareie primeiro um agente e habilite nele a coleta SNMP.")
                                else:
                                    old_cfgs = decrypt_snmp_targets(get_fernet(), target_row.get("snmp_config_encrypted"))
                                    old_cfg = old_cfgs[0] if old_cfgs else {}
                                    old_snmp_version = str(old_cfg.get("version") or "v2c").lower()
                                    if old_snmp_version not in SNMP_VERSIONS:
                                        old_snmp_version = "v2c"
                                    collector_map = {
                                        f"{c['machine_name']} · ID{int(c['client_machine_number']):04d} · {_format_local_datetime(c.get('last_seen_at')) if c.get('last_seen_at') else 'sem horário recente'}": int(c["machine_id"])
                                        for c in snmp_collectors
                                    }
                                    with st.form("pair_snmp_machine_form"):
                                        collector_label = st.selectbox("Agente coletor SNMP", list(collector_map))
                                        snmp_c1, snmp_c2 = st.columns(2)
                                        snmp_name = snmp_c1.text_input("Nome do dispositivo", value=str(old_cfg.get("name") or target_row.get("name") or "")[:100])
                                        snmp_host = snmp_c2.text_input("IP ou hostname", value=str(old_cfg.get("host") or target_row.get("ip_address") or "")[:255])
                                        snmp_p1, snmp_p2 = st.columns(2)
                                        snmp_port = snmp_p1.number_input("Porta SNMP", min_value=1, max_value=65535, value=int(old_cfg.get("port") or 161))
                                        snmp_version = snmp_p2.selectbox("Versão SNMP", list(SNMP_VERSIONS), index=list(SNMP_VERSIONS).index(old_snmp_version))
                                        snmp_community = st.text_input("Community (v1/v2c)", value=str(old_cfg.get("community") or ""), type="password")
                                        sv1, sv2, sv3 = st.columns(3)
                                        snmp_v3_user = sv1.text_input("Usuário SNMPv3", value=str(old_cfg.get("v3_username") or ""))
                                        snmp_v3_auth = sv2.text_input("Senha de autenticação v3", value=str(old_cfg.get("v3_auth_password") or ""), type="password")
                                        snmp_v3_priv = sv3.text_input("Senha de privacidade v3", value=str(old_cfg.get("v3_priv_password") or ""), type="password")
                                        if st.form_submit_button("Salvar e ativar monitoração SNMP", type="primary"):
                                            snmp_cfg = {
                                                "name": snmp_name, "host": snmp_host, "port": int(snmp_port), "version": snmp_version,
                                                "community": snmp_community, "v3_username": snmp_v3_user,
                                                "v3_auth_password": snmp_v3_auth, "v3_priv_password": snmp_v3_priv,
                                                "v3_security_level": str(old_cfg.get("v3_security_level") or "authPriv"),
                                                "v3_auth_protocol": str(old_cfg.get("v3_auth_protocol") or "SHA"),
                                                "v3_priv_protocol": str(old_cfg.get("v3_priv_protocol") or "AES"),
                                            }
                                            try:
                                                with db_ctx() as conn:
                                                    configure_machine_monitoring(conn, mid_snmp, monitoring_mode="snmp", fernet=get_fernet(), snmp_collector_machine_id=collector_map[collector_label], snmp_config=snmp_cfg, actor_username=str(user.get("username") or ""))
                                            except ValueError as exc:
                                                st.error(str(exc))
                                            else:
                                                audit_event("REPAIR_SNMP_MONITORING", "machine", mid_snmp, {"collector_machine_id": collector_map[collector_label], "version": snmp_version})
                                                st.success("Configuração SNMP salva criptografada; o equipamento usará o token do agente coletor, sem token próprio.")
                                                st.session_state.pop("mon_pair_target", None)
                                                st.rerun()

                # Biblioteca de MIBs específicas por equipamento (enviadas cifradas aos agentes)
                with db_ctx() as conn:
                    mib_profiles = list_mib_profiles(conn)
                mib_profile_map = {f"{p['name']} ({p['vendor'] or 'Genérico'} · {len(p['oids'])} OIDs)": int(p["id"]) for p in mib_profiles}
                {int(p["id"]): p["name"] for p in mib_profiles}

                _exp_10 = st.expander("Biblioteca de MIBs específicas por equipamento (enviadas aos agentes)", expanded=False, key="mon_exp_mib_library", on_change="rerun")
                if _exp_10.open:
                    with _exp_10:
                        st.caption(
                            "Cadastre perfis de MIB ou envie arquivos .mib/.my para que o servidor distribua OIDs específicos de cada fabricante/modelo aos agentes de forma criptografada."
                        )
                        tpl_col1, tpl_col2 = st.columns([3, 1.4], vertical_alignment="bottom")
                        tpl_choice = tpl_col1.selectbox("Importar perfil de MIB pronto", list(BUILTIN_MIB_TEMPLATES.keys()), key="mib_builtin_tpl_sel", persist_state="page")
                        if tpl_col2.button("Importar modelo pronto", key="mib_builtin_tpl_btn", width="stretch"):
                            tpl = BUILTIN_MIB_TEMPLATES[tpl_choice]
                            with db_ctx() as conn:
                                pid = upsert_mib_profile(
                                    conn,
                                    name=tpl_choice,
                                    vendor=tpl["vendor"],
                                    description=tpl["description"],
                                    oids=tpl["oids"],
                                    actor_username=user["username"],
                                )
                            audit_event("UPSERT_MIB_PROFILE", "mib_profile", pid, {"name": tpl_choice, "source": "builtin"})
                            st.success(f"Perfil de MIB '{tpl_choice}' importado.")
                            st.rerun()

                        with st.form("mib_profile_create_form"):
                            mf1, mf2 = st.columns([2, 1.5])
                            mib_name_in = mf1.text_input("Nome do perfil de MIB", placeholder="Ex.: Switch Dell N2048 ou FortiGate Filial")
                            mib_vendor_in = mf2.text_input("Fabricante / Equipamento", placeholder="Ex.: Dell / Cisco / MikroTik / APC")
                            mib_desc_in = st.text_input("Descrição", placeholder="Sensores e métricas específicas coletadas deste equipamento")
                            mib_file_up = st.file_uploader("Upload opcional de arquivo MIB (.mib, .my, .txt)", type=["mib", "my", "txt"])
                            mib_oids_text = st.text_area(
                                "OIDs adicionais ou manuais (um por linha: nome=oid | modo(get/walk) | unidade)",
                                placeholder="cpu_temp=.1.3.6.1.4.1.14988.1.1.3.10.0 | get | 0.1°C\nfan_table=.1.3.6.1.4.1.9.9.13.1.4.1.3 | walk | rpm",
                                height=95,
                            )
                            if st.form_submit_button("Salvar perfil de MIB", type="primary"):
                                parsed_oids: list[dict[str, str]] = []
                                mib_fname = ""
                                mib_raw = ""
                                if mib_file_up is not None:
                                    mib_fname = mib_file_up.name
                                    mib_raw = mib_file_up.getvalue().decode("utf-8", errors="ignore")
                                    parsed_oids.extend(parse_mib_file(mib_raw))
                                for raw_line in mib_oids_text.splitlines():
                                    line = raw_line.strip()
                                    if not line or "=" not in line:
                                        continue
                                    parts = [p.strip() for p in line.split("|")]
                                    kv = parts[0].split("=", 1)
                                    if len(kv) == 2 and kv[0].strip() and kv[1].strip():
                                        parsed_oids.append(
                                            {
                                                "label": kv[0].strip(),
                                                "oid": kv[1].strip(),
                                                "mode": parts[1].lower() if len(parts) > 1 and parts[1] else "get",
                                                "unit": parts[2] if len(parts) > 2 else "",
                                            }
                                        )
                                try:
                                    with db_ctx() as conn:
                                        pid = upsert_mib_profile(
                                            conn,
                                            name=mib_name_in,
                                            vendor=mib_vendor_in,
                                            description=mib_desc_in,
                                            oids=parsed_oids,
                                            mib_filename=mib_fname,
                                            mib_content=mib_raw,
                                            actor_username=user["username"],
                                        )
                                    audit_event("UPSERT_MIB_PROFILE", "mib_profile", pid, {"name": mib_name_in.strip(), "oids_count": len(parsed_oids)})
                                    st.success(f"Perfil de MIB '{mib_name_in.strip()}' salvo com {len(parsed_oids)} OID(s).")
                                    st.rerun()
                                except ValueError as exc:
                                    st.error(str(exc))

                        if mib_profiles:
                            st.dataframe(
                                [
                                    {
                                        "ID": p["id"],
                                        "Perfil": p["name"],
                                        "Fabricante": p["vendor"] or "-",
                                        "Arquivo": p["mib_filename"] or "-",
                                        "OIDs": len(p["oids"]),
                                        "Descrição": p["description"],
                                    }
                                    for p in mib_profiles
                                ],
                                width="stretch",
                                hide_index=True,
                            )
                            d_col1, d_col2 = st.columns([3, 1.3], vertical_alignment="bottom")
                            del_mib_lbl = d_col1.selectbox("Excluir perfil de MIB", list(mib_profile_map.keys()), key="mib_del_sel", persist_state="page")
                            if d_col2.button("Excluir perfil", key="mib_del_btn", width="stretch"):
                                del_pid = mib_profile_map[del_mib_lbl]
                                with db_ctx() as conn:
                                    delete_mib_profile(conn, del_pid)
                                audit_event("DELETE_MIB_PROFILE", "mib_profile", del_pid, {"label": del_mib_lbl})
                                st.warning("Perfil de MIB excluído.")
                                st.rerun()

                # Catálogo de plugins Synapse e distribuição remota
                with db_ctx() as conn:
                    agent_plugins_list = list_agent_plugins(conn)
                machine_choice_map = {
                    f"{it['client_label']} · ID{int(it['client_machine_number']):04d} · {it['machine_name']} ({it.get('agent_os') or 'SO?'})": int(it["machine_id"])
                    for it in management_enriched
                }
                _exp_9 = st.expander(
                    f"Modelos prontos Synapse — {len(agent_plugins_list)} plugin(s) cadastrado(s)",
                    expanded=False,
                    key="mon_exp_synapse_templates", on_change="rerun")
                if _exp_9.open:
                    with _exp_9:
                        st.caption(
                            "Amplie a monitoração dos agentes com modelos originais do Synapse ou scripts personalizados (.sh, .py, .ps1). "
                            "Os scripts são entregues exclusivamente dentro da resposta criptografada (AES-256-GCM) e assinada (Ed25519), "
                            "validados por SHA-256 no agente. A atribuição explícita a máquinas nesta interface administrativa é a autorização para entrega e execução; "
                            "um bloqueio local de emergência no agente pode impedir a execução. Os scripts rodam diretamente no host, como o usuário do serviço do agente, sem sandbox e com os privilégios desse processo; o timeout, limite de saída, assinatura/hash e triagem não isolam o host nem garantem que o código seja seguro. "
                            "Dispositivos SNMP pertencem ao cliente e aparecem como hosts monitorados, mas não executam plugins locais: as consultas SNMP são realizadas pelo agente coletor associado. "
                            "Somente administradores podem cadastrar, editar ou habilitar scripts. Antes de salvar/ativar e novamente antes de cada envio, o servidor compara modelos prontos e scripts personalizados com indicadores mantidos no banco e usa ClamAV do sistema, se instalado. Correspondência ou falha do scanner bloqueia o envio. Ausência de correspondência não comprova segurança."
                        )
                        st.code("sudo synapse-agent plugins mode --allow-remote=false   # bloqueio local de emergência", language="bash")

                        p_tab_tpl, p_tab_custom, p_tab_native, p_tab_rest, p_tab_assign = st.tabs([
                            "Modelos prontos Synapse",
                            "Criar / editar script",
                            "Checks nativos do agente",
                            "Monitoramento API REST",
                            "Atribuir aos agentes e gerenciar",
                        ], key="synapse_templates_subtabs", on_change="rerun")

                        if _tab_is_open(p_tab_native):
                            st.markdown("### Checks nativos do agente")
                            st.caption(
                                "Checks embutidos no binário do agente (sem script externo), configurados aqui e entregues pela "
                                "política cifrada na próxima telemetria. Resultados aparecem como "
                                "*Synapse: Backup · Certificado · Ping · Serviços: <nome>* e contam como qualquer outro item monitorado."
                            )
                            render_native_checks_catalog_expander(
                                st, db_path=db_path, scoped_enriched=scoped_enriched, user=user, inline=True,
                                can_edit=bool(can_edit_monitoring or is_admin_user), audit_event=audit_event,
                            )

                        if _tab_is_open(p_tab_tpl):
                            st.markdown("### Plugins prontos Synapse")
                            tpl_pl_choice = st.selectbox("Escolher modelo pronto do Synapse", list(BUILTIN_SYNAPSE_PLUGIN_TEMPLATES.keys()), key="synapse_tpl_sel", persist_state="page")
                            tpl_pl = BUILTIN_SYNAPSE_PLUGIN_TEMPLATES[tpl_pl_choice]
                            st.caption(f"{tpl_pl['description']} · SO: `{tpl_pl['target_os']}` · Arquivo: `{tpl_pl['filename']}` · Cache: `{tpl_pl['interval_seconds']}s`. Os modelos Synapse são autorais e executam verificações locais de leitura.")
                            with st.form("synapse_template_review_form"):
                                tp_name = st.text_input("Nome do modelo", value=tpl_pl_choice, max_chars=100)
                                tp_description = st.text_input("Descrição", value=tpl_pl["description"], max_chars=400)
                                tp_file = st.text_input("Arquivo", value=tpl_pl["filename"], max_chars=96)
                                tp_os = st.selectbox("Sistema operacional", list(VALID_PLUGIN_OS), index=list(VALID_PLUGIN_OS).index(tpl_pl["target_os"]))
                                tp_interpreter = st.selectbox("Interpretador", list(VALID_PLUGIN_INTERPRETERS), index=list(VALID_PLUGIN_INTERPRETERS).index(tpl_pl["interpreter"]))
                                tp1, tp2 = st.columns(2)
                                tp_interval = tp1.number_input("Intervalo / cache (s)", min_value=60, max_value=86400, value=max(60, int(tpl_pl["interval_seconds"])), step=60)
                                tp_timeout = tp2.number_input("Timeout (s)", min_value=2, max_value=30, value=int(tpl_pl["timeout_seconds"]), step=1)
                                threshold_values = {}
                                for threshold_idx, threshold in enumerate(tpl_pl.get("threshold_fields") or []):
                                    threshold_col = st.columns(2)[threshold_idx % 2]
                                    threshold_key = f"synapse_tpl_threshold_{threshold_idx}_{threshold.get('label', 'value')}"
                                    threshold_values[threshold_idx] = threshold_col.number_input(
                                        threshold["label"], min_value=0, max_value=1_000_000,
                                        value=int(threshold["default"]), step=1, key=threshold_key,
                                        help="Este limite é gravado no script do plugin. Variáveis de ambiente do agente, se configuradas, têm precedência.", persist_state="page",
                                    )
                                tp_script = st.text_area("Script do modelo", value=tpl_pl["script_content"], height=260)
                                tpl_risk_ack = st.checkbox(
                                    "Sou administrador e estou ciente: este script será executado no host do agente, sem sandbox, com os privilégios do serviço. Revisei o código e aceito os possíveis impactos ao host.",
                                    key="synapse_template_host_risk_ack", persist_state="page",
                                )
                                save_template_plugin = st.form_submit_button("Validar e adicionar modelo ao catálogo", type="primary", disabled=not (is_admin_user and tpl_risk_ack))
                            if save_template_plugin:
                                if not is_admin_user or not tpl_risk_ack or allowed_client_ids is not None:
                                    st.error("Somente administradores com escopo global podem adicionar modelos; marque a ciência dos riscos de execução local.")
                                    st.stop()
                                try:
                                    if tpl_pl.get("threshold_fields"):
                                        tp_script = apply_builtin_plugin_thresholds(
                                            tpl_pl, tp_script,
                                            [int(threshold_values[i]) for i in range(len(tpl_pl["threshold_fields"]))],
                                        )
                                    preflight = validate_agent_plugin_script(tp_file, tp_os, tp_interpreter, tp_script)
                                    if not preflight["ok"]:
                                        raise ValueError("Pré-teste reprovado: " + " ".join(preflight["issues"]))
                                    is_edited = any((
                                        tp_name.strip() != tpl_pl_choice,
                                        tp_description.strip() != tpl_pl["description"],
                                        tp_file.strip() != tpl_pl["filename"],
                                        tp_os != tpl_pl["target_os"],
                                        tp_interpreter != tpl_pl["interpreter"],
                                        int(tp_interval) != int(tpl_pl["interval_seconds"]),
                                        int(tp_timeout) != int(tpl_pl["timeout_seconds"]),
                                        tp_script != tpl_pl["script_content"],
                                    ))
                                    original_name = (tp_name.strip() or tpl_pl_choice).removesuffix(".editado").rstrip(".")
                                    plugin_name = f"{original_name[:91]}.editado" if is_edited else original_name[:100]
                                    with db_ctx() as scan_conn:
                                        ensure_monitoring_schema(scan_conn)
                                        scan_result = scan_agent_plugin_content(
                                            scan_conn, tp_script, plugin_name=plugin_name, filename=tp_file,
                                            phase="catalog_save", actor_username=str(user.get("username") or ""),
                                        )
                                    if not scan_result["ok"]:
                                        findings = "; ".join(match["rule_key"] for match in scan_result.get("matches", [])) or scan_result.get("error") or "scanner indisponível"
                                        st.error(f"Salvamento bloqueado pela triagem de scripts: {findings}. A ocorrência foi registrada para administradores.")
                                        st.stop()
                                    with db_ctx() as conn:
                                        pid_tpl = upsert_agent_plugin(
                                            conn,
                                            name=plugin_name,
                                            filename=tp_file,
                                            script_content=tp_script,
                                            description=tp_description,
                                            source_type="builtin_synapse",
                                            target_os=tp_os,
                                            interpreter=tp_interpreter,
                                            interval_seconds=int(tp_interval),
                                            timeout_seconds=int(tp_timeout),
                                            enabled=not is_edited,
                                            actor_username=user["username"],
                                        )
                                    audit_event("UPSERT_AGENT_PLUGIN", "agent_plugin", pid_tpl, {"name": plugin_name, "source": "builtin_synapse", "edited": is_edited, "host_execution_risk_acknowledged": True})
                                    if is_edited:
                                        st.success(f"Versão editada '{plugin_name}' adicionada inativa. Revise e habilite-a na aba de gerenciamento.")
                                    else:
                                        st.success(f"Modelo '{plugin_name}' adicionado. Vincule-o às máquinas na aba ao lado.")
                                    for warning in preflight["warnings"]:
                                        st.warning(warning)
                                    st.rerun()
                                except ValueError as exc:
                                    st.error(str(exc))

                        if _tab_is_open(p_tab_custom):
                            st.caption(
                                'Formato suportado (Local Check com perfdata): `0|1|2|3|P "Nome do Serviço" metrica=valor[unid];warn;crit|m2=v2 Resumo`. '
                                'Todas as métricas `perfdata` emitidas ficam automaticamente disponíveis para gráficos no dashboard!'
                            )
                            with st.form("synapse_custom_plugin_form"):
                                cp1, cp2, cp3 = st.columns([2.2, 1.4, 1.0])
                                cp_name = cp1.text_input("Nome do plugin *", placeholder="ex.: Synapse: Fila de Backup")
                                cp_file = cp2.text_input("Nome do arquivo *", placeholder="ex.: synapse_backup.sh ou check_app.ps1")
                                cp_os = cp3.selectbox("SO alvo", list(VALID_PLUGIN_OS), index=1)
                                cp4, cp5, cp6, cp7 = st.columns([1.2, 1.1, 1.1, 1.0])
                                cp_interp = cp4.selectbox("Interpretador", list(VALID_PLUGIN_INTERPRETERS), index=0)
                                cp_int = cp5.number_input("Cache / intervalo (s)", 60, 86400, 60, step=60)
                                cp_to = cp6.number_input("Timeout (s)", 2, 30, 10, step=1)
                                cp7.caption("Novo script será salvo inativo")
                                cp_desc = st.text_input("Descrição", placeholder="O que este plugin monitora")
                                cp_code = st.text_area(
                                    "Código do script *",
                                    height=180,
                                    placeholder='#!/bin/sh\necho \'P "Meu Servico" latencia_ms=14.2ms;100;500 Resposta saudavel\'\n',
                                )
                                cp_risk_ack = st.checkbox(
                                    "Sou administrador e estou ciente: este script será executado no host do agente, sem sandbox, com os privilégios do serviço. Revisei o código e aceito os possíveis impactos ao host.",
                                    key="synapse_custom_host_risk_ack", persist_state="page",
                                )
                                if st.form_submit_button("Testar sintaxe e salvar como inativo", type="primary", disabled=not (is_admin_user and cp_risk_ack)):
                                    if not is_admin_user or not cp_risk_ack or allowed_client_ids is not None:
                                        st.error("Somente administradores com escopo global podem cadastrar scripts; marque a ciência dos riscos de execução local.")
                                        st.stop()
                                    try:
                                        preflight = validate_agent_plugin_script(cp_file, cp_os, cp_interp, cp_code)
                                        if not preflight["ok"]:
                                            raise ValueError("Pré-teste reprovado: " + " ".join(preflight["issues"]))
                                        with db_ctx() as scan_conn:
                                            ensure_monitoring_schema(scan_conn)
                                            scan_result = scan_agent_plugin_content(
                                                scan_conn, cp_code, plugin_name=cp_name, filename=cp_file,
                                                phase="catalog_save", actor_username=str(user.get("username") or ""),
                                            )
                                        if not scan_result["ok"]:
                                            findings = "; ".join(match["rule_key"] for match in scan_result.get("matches", [])) or scan_result.get("error") or "scanner indisponível"
                                            st.error(f"Salvamento bloqueado pela triagem de scripts: {findings}. A ocorrência foi registrada para administradores.")
                                            st.stop()
                                        with db_ctx() as conn:
                                            pid_c = upsert_agent_plugin(
                                                conn,
                                                name=cp_name,
                                                filename=cp_file,
                                                script_content=cp_code,
                                                description=cp_desc,
                                                source_type="custom_script",
                                                target_os=cp_os,
                                                interpreter=cp_interp,
                                                interval_seconds=int(cp_int),
                                                timeout_seconds=int(cp_to),
                                                enabled=False,
                                                actor_username=user["username"],
                                            )
                                        audit_event("UPSERT_AGENT_PLUGIN", "agent_plugin", pid_c, {"name": cp_name, "filename": cp_file, "target_os": cp_os, "host_execution_risk_acknowledged": True})
                                        st.success(f"Pré-teste concluído; plugin '{cp_name}' salvo inativo com SHA-256. Revise e habilite na aba de gerenciamento.")
                                        for warning in preflight["warnings"]:
                                            st.warning(warning)
                                        st.rerun()
                                    except ValueError as exc:
                                        st.error(str(exc))

                        if _tab_is_open(p_tab_rest):
                            render_rest_api_checks_ui(
                                st,
                                db_ctx,
                                allowed_client_ids,
                                user,
                                audit_event,
                                get_fernet,
                                can_edit=bool(can_edit_monitoring or is_admin_user),
                            )

                        if _tab_is_open(p_tab_assign):
                            if is_admin_user:
                                st.markdown("#### Triagem de scripts · ocorrências para administradores")
                                with db_ctx() as scan_conn:
                                    ensure_monitoring_schema(scan_conn)
                                    scan_events = list_agent_plugin_scan_events(scan_conn, limit=100)
                                if scan_events:
                                    st.dataframe(
                                        [
                                            {
                                                "Plugin": event["plugin_name"] or "(script não salvo)",
                                                "Resultado": "BLOQUEADO" if event["result"] == "blocked" else "ERRO DE SCANNER",
                                                "Regra": event["rule_key"],
                                                "Motivo": event["description"],
                                                "Fase": event["phase"],
                                                "SHA-256": event["script_sha256"],
                                                "Primeira detecção": _format_local_datetime(event["first_seen_at"]),
                                                "Última detecção": _format_local_datetime(event["last_seen_at"]),
                                                "Ocorrências": event["occurrences"],
                                                "Fonte": event["source_url"],
                                            }
                                            for event in scan_events
                                        ],
                                        width="stretch",
                                        hide_index=True,
                                    )
                                else:
                                    st.info("Nenhuma correspondência bloqueada ou falha de scanner registrada.")
                                st.caption("Os registros persistem no banco. Eles identificam correspondência com padrões conhecidos, não provam intenção; revise falsos positivos antes de qualquer liberação manual.")
                            if not agent_plugins_list:
                                st.info("Nenhum plugin cadastrado ainda. Adicione um modelo pronto ou crie um script nas abas anteriores.")
                            else:
                                st.dataframe(
                                    [
                                        {
                                            "ID": p["id"],
                                            "Plugin": p["name"],
                                            "Origem": p["source_type"],
                                            "SO": p["target_os"],
                                            "Arquivo": p["filename"],
                                            "Cache": f"{p['interval_seconds']}s",
                                            "Máquinas": p["assigned_count"],
                                            "Ativo": "Sim" if p["enabled"] else "Não",
                                            "SHA-256": f"{p['sha256'][:14]}...",
                                        }
                                        for p in agent_plugins_list
                                    ],
                                    width="stretch",
                                    hide_index=True,
                                )
                                pl_sel_map = {f"{p['name']} ({p['target_os']} · {p['filename']})": int(p["id"]) for p in agent_plugins_list}
                                sel_pl_lbl = st.selectbox("Selecionar plugin para atribuir às máquinas ou excluir", list(pl_sel_map.keys()), key="synapse_assign_pl_sel", persist_state="page")
                                sel_pid = pl_sel_map[sel_pl_lbl]
                                selected_plugin = next(p for p in agent_plugins_list if int(p["id"]) == sel_pid)
                                st.code(selected_plugin["script_content"][:6000], language=selected_plugin["interpreter"])
                                st.caption(f"SHA-256 completo: `{selected_plugin['sha256']}` · estado: {'ATIVO' if selected_plugin['enabled'] else 'INATIVO'} · após atribuição, o agente valida assinatura/hash e executa diretamente no host, sem sandbox, como o usuário do serviço.")
                                if selected_plugin["enabled"]:
                                    if st.button("Desativar plugin", key=f"synapse_plugin_disable_{sel_pid}"):
                                        if not is_admin_user or allowed_client_ids is not None:
                                            st.error("Somente administradores com escopo global podem alterar o estado do catálogo de scripts.")
                                            st.stop()
                                        with db_ctx() as conn:
                                            conn.execute("UPDATE agent_plugins SET enabled=0,updated_at=%s WHERE id=%s", (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), sel_pid))
                                        audit_event("DISABLE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"name": selected_plugin["name"], "sha256": selected_plugin["sha256"]})
                                        st.rerun()
                                else:
                                    confirm_plugin_review = st.checkbox(
                                        "Sou administrador, revisei o código e estou ciente de que ele será executado no host selecionado sem sandbox, com os privilégios do serviço do agente.",
                                        key=f"synapse_plugin_review_{sel_pid}", persist_state="page",
                                    )
                                    if st.button("Testar sintaxe e habilitar", key=f"synapse_plugin_enable_{sel_pid}", disabled=not confirm_plugin_review):
                                        if not is_admin_user or not confirm_plugin_review or allowed_client_ids is not None:
                                            st.error("Somente administradores com escopo global podem habilitar scripts; confirme a ciência dos riscos.")
                                            st.stop()
                                        preflight = validate_agent_plugin_script(selected_plugin["filename"], selected_plugin["target_os"], selected_plugin["interpreter"], selected_plugin["script_content"])
                                        if preflight["ok"]:
                                            with db_ctx() as conn:
                                                ensure_monitoring_schema(conn)
                                                scan_result = scan_agent_plugin_content(
                                                    conn, selected_plugin["script_content"], plugin_id=sel_pid,
                                                    plugin_name=selected_plugin["name"], filename=selected_plugin["filename"],
                                                    phase="activation", actor_username=str(user.get("username") or ""),
                                                )
                                            if not scan_result["ok"]:
                                                findings = "; ".join(match["rule_key"] for match in scan_result.get("matches", [])) or scan_result.get("error") or "scanner indisponível"
                                                st.error(f"Ativação bloqueada pela triagem de scripts: {findings}. A ocorrência foi registrada para administradores.")
                                                st.stop()
                                            with db_ctx() as conn:
                                                conn.execute("UPDATE agent_plugins SET enabled=1,updated_at=%s WHERE id=%s", (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), sel_pid))
                                            audit_event("ENABLE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"name": selected_plugin["name"], "sha256": selected_plugin["sha256"], "syntax_checked": preflight["syntax_checked"], "host_execution_risk_acknowledged": True})
                                            for warning in preflight["warnings"]:
                                                st.warning(warning)
                                            st.success("Pré-teste e triagem concluídos; plugin habilitado. Ao ser atribuído, o script executará localmente no host do agente, sem sandbox.")
                                            st.rerun()
                                        else:
                                            st.error("Pré-teste reprovado: " + " ".join(preflight["issues"]))
                                with db_ctx() as conn:
                                    cur_assigned_mids = set(get_plugin_machine_ids(conn, sel_pid))
                                visible_assigned = [label for label, mid in machine_choice_map.items() if mid in cur_assigned_mids]
                                if visible_assigned:
                                    st.caption("Atribuído às máquinas com agente: " + ", ".join(visible_assigned))
                                else:
                                    st.caption("Este plugin ainda não está atribuído a nenhuma máquina com agente no seu escopo.")
                                default_m_lbls = [lbl for lbl, mid_v in machine_choice_map.items() if mid_v in cur_assigned_mids]
                                chosen_m_lbls = st.multiselect(
                                    "Máquinas com agente que receberão este plugin (enviado cifrado e assinado no próximo ciclo)",
                                    list(machine_choice_map.keys()),
                                    default=default_m_lbls,
                                    key=f"synapse_assign_machines_{sel_pid}", persist_state="page",
                                )
                                as_c1, as_c2 = st.columns([2.2, 1.1])
                                if as_c1.button("Salvar atribuição de máquinas", key=f"synapse_assign_save_{sel_pid}", type="primary", width="stretch"):
                                    if not (is_admin_user and allowed_client_ids is None):
                                        st.error("Somente administradores com escopo global podem atribuir scripts aos agentes (o código executa no host sem sandbox).")
                                        st.stop()
                                    chosen_mids = [machine_choice_map[l] for l in chosen_m_lbls]
                                    if not _machines_in_allowed_scope(db_ctx, chosen_mids, allowed_client_ids):
                                        st.error("Uma ou mais máquinas não pertencem ao escopo de clientes autorizado.")
                                        st.stop()
                                    with db_ctx() as conn:
                                        set_plugin_machines(conn, sel_pid, chosen_mids, actor_username=user["username"])
                                    audit_event("ASSIGN_AGENT_PLUGIN", "agent_plugin", sel_pid, {"machines": chosen_mids})
                                    st.success(f"Plugin atribuído a {len(chosen_mids)} máquina(s). Será sincronizado automaticamente na próxima coleta.")
                                    st.rerun()
                                if as_c2.button("Excluir plugin", key=f"synapse_assign_del_{sel_pid}", width="stretch"):
                                    if not is_admin_user or allowed_client_ids is not None:
                                        st.error("Excluir do catálogo global exige perfil administrador e escopo global.")
                                        st.stop()
                                    with db_ctx() as conn:
                                        delete_agent_plugin(conn, sel_pid)
                                    audit_event("DELETE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"label": sel_pl_lbl})
                                    st.warning("Plugin excluído; o agente removerá o arquivo de managed_plugins/ no próximo contato autenticado com o servidor.")
                                    st.rerun()

                st.markdown("#### Agentes configurados, SNMP e chaves assimétricas")
                fernet = get_fernet()
                collector_by_id = {int(machine["machine_id"]): machine for machine in management_enriched}
                # O cliente vem do filtro global (uma única escolha para toda a Monitoração).
                selected_editor_client = global_client_label
                st.caption(f"Cliente: **{selected_editor_client or ALL_CLIENTS_LABEL}** · altere no filtro global, acima das abas.")
                if is_admin_user and management_enriched:
                    _render_bulk_agent_update_controls(
                        st,
                        management_enriched=management_enriched,
                        selected_client=selected_editor_client,
                        agent_release=agent_release,
                        db_ctx=db_ctx,
                        audit_event=audit_event,
                        user=user,
                    )
                _, editor_machine_entries = _build_agent_editor_machine_entries(
                    management_enriched, snmp_rows, selected_editor_client
                )
                # Dois drop/downs: tipo (máquinas com agente ou dispositivos SNMP) e a máquina.
                _editor_kind_labels = {"agent": "Máquinas com agente", "snmp": "Dispositivos SNMP"}
                editor_kinds = [kind for kind in ("agent", "snmp")
                                if any(entry["kind"] == kind for entry in editor_machine_entries.values())]
                editor_cols = [1.45, 2.9, 1.5] if len(editor_kinds) > 1 else [4, 1.5]
                editor_columns = st.columns(editor_cols, vertical_alignment="bottom", gap="small")
                editor_kind = editor_kinds[0] if editor_kinds else "agent"
                if len(editor_kinds) > 1:
                    with editor_columns[0]:
                        editor_kind = st.selectbox(
                            "Tipo de máquina monitorada", editor_kinds,
                            format_func=_editor_kind_labels.get,
                            key="monitoring_agent_editor_kind_v3",
                            help="Máquinas com agente SynapseAgent ou dispositivos monitorados via SNMP por um agente coletor.", persist_state="page",
                        )
                editor_sel_col, editor_new_col = editor_columns[-2], editor_columns[-1]
                kind_entries = {key: entry for key, entry in editor_machine_entries.items() if entry["kind"] == editor_kind}
                current_choice = st.session_state.get("monitoring_agent_editor_machine_v2")
                if current_choice is not None and current_choice not in kind_entries:
                    # Evita "valor fora das opções" ao trocar o tipo ou o cliente.
                    st.session_state.pop("monitoring_agent_editor_machine_v2", None)
                with editor_sel_col:
                    if editor_kind == "snmp" and kind_entries:
                        selected_editor_machine = None
                        st.markdown("**Dispositivos SNMP monitorados**")
                        st.caption(f"{len(kind_entries)} alvo(s) SNMP — abra abaixo o dispositivo que deseja configurar ou visualizar.")
                    elif kind_entries:
                        snmp_count = sum(1 for entry in editor_machine_entries.values() if entry["kind"] == "snmp")
                        selected_editor_machine_key = st.selectbox(
                            "Máquina monitorada (agente)" if editor_kind == "agent" else "Dispositivo SNMP monitorado",
                            options=list(kind_entries),
                            format_func=lambda key: kind_entries[key]["label"],
                            key="monitoring_agent_editor_machine_v2",
                            help=("Máquinas com agente SynapseAgent. Os dispositivos SNMP aparecem no tipo "
                                  f"'Dispositivos SNMP' ({snmp_count}). Escolha um cliente ou Todos os clientes.")
                            if editor_kind == "agent" else
                            "Dispositivos monitorados via SNMP por um agente coletor do mesmo cliente.", persist_state="page",
                        )
                        selected_editor_machine = kind_entries[selected_editor_machine_key]
                    else:
                        selected_editor_machine = None
                        st.info("Nenhuma máquina monitorada por agente ou SNMP encontrada para este cliente."
                                if editor_kind == "agent" and not editor_machine_entries
                                else "Nenhuma máquina deste tipo encontrada para este cliente.")
                new_target_allowed = bool(can_edit_monitoring or is_admin_user)
                if editor_new_col.button(
                    "Cadastrar alvo SNMP", key="snmp_new_target_toggle", disabled=not new_target_allowed,
                    help="Cadastra um novo dispositivo (máquina) monitorado via SNMP, coletado por um agente existente do mesmo cliente.",
                    width="stretch",
                ):
                    st.session_state["snmp_new_target_open"] = not bool(st.session_state.get("snmp_new_target_open"))
                if st.session_state.get("snmp_new_target_open") and new_target_allowed:
                    _render_snmp_target_registration(
                        st, management_enriched=management_enriched, selected_client=selected_editor_client,
                        fernet=fernet, db_ctx=db_ctx, audit_event=audit_event, user=user,
                    )

                def _render_snmp_target_editor(selected_editor_machine: dict[str, Any] | None) -> None:
                    """Painel e configuração individual de um alvo SNMP (dentro do drop/down daquele alvo)."""
                    if not (selected_editor_machine and selected_editor_machine.get("kind") == "snmp"):
                        return
                    selected_snmp_editor_row = selected_editor_machine["snmp"]
                    collector = collector_by_id.get(int(selected_snmp_editor_row.get("collector_machine_id") or 0), {})
                    st.markdown(
                        f"**{selected_snmp_editor_row.get('target_name') or selected_snmp_editor_row.get('target_host')}** · "
                        f"{selected_snmp_editor_row.get('target_host') or ''} · "
                        f"Coletor: {collector.get('machine_name') or 'Agente'} · "
                        f"Status: {str(selected_snmp_editor_row.get('status') or 'UNKNOWN').upper()}"
                    )
                    _render_snmp_device_dashboard(
                        st, selected_snmp_editor_row, db_path,
                        f"agent_editor_snmp_{selected_editor_machine['machine_id']}",
                        bool(can_edit_monitoring or is_admin_user), palette,
                    )
                    if can_edit_monitoring or is_admin_user:
                        target_collector_id = int(selected_snmp_editor_row.get("collector_machine_id") or 0)
                        target_name = str(selected_snmp_editor_row.get("target_name") or "")
                        target_host = str(selected_snmp_editor_row.get("target_host") or "")
                        with db_ctx() as conn:
                            current_targets = resolve_effective_collector_snmp_targets(conn, fernet, target_collector_id)
                        target_config = next(
                            (dict(t) for t in current_targets
                             if str(t.get("name") or "").casefold() == target_name.casefold()
                             and str(t.get("host") or "").casefold() == target_host.casefold()),
                            None,
                        )
                        if target_config:
                            st.markdown("#### Configuração individual do host SNMP")
                            st.caption("Credenciais e política pertencem a este alvo, não ao painel do agente coletor. Os campos de senha ficam vazios e, ao salvar, valores vazios preservam as credenciais existentes.")
                            current_version = str(target_config.get("version") or "v2c")
                            version = st.selectbox(
                                "Versão SNMP", list(SNMP_VERSIONS),
                                index=list(SNMP_VERSIONS).index(current_version) if current_version in SNMP_VERSIONS else 1,
                                key=f"snmp_host_version_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page",
                            )
                            sec = ""
                            if version == "v3":
                                current_sec = str(target_config.get("v3_security_level") or "authPriv")
                                sec = st.selectbox(
                                    "Nível SNMPv3", list(SNMP_V3_SECURITY_LEVELS),
                                    index=list(SNMP_V3_SECURITY_LEVELS).index(current_sec) if current_sec in SNMP_V3_SECURITY_LEVELS else 2,
                                    key=f"snmp_host_sec_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page",
                                )
                            e_name, e_host, e_port = st.columns([2, 2, 1])
                            edited_name = e_name.text_input("Nome do alvo", value=target_name, key=f"snmp_host_name_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                            edited_host = e_host.text_input("IP / hostname", value=target_host, key=f"snmp_host_host_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                            edited_port = e_port.number_input("Porta", 1, 65535, int(target_config.get("port") or 161), key=f"snmp_host_port_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                            community = st.text_input("Community SNMP (v1/v2c; em v3 é apenas administrativa)", type="password", placeholder="Vazia mantém a community atual", key=f"snmp_host_community_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                            v3_user = str(target_config.get("v3_username") or "")
                            v3_auth_proto = str(target_config.get("v3_auth_protocol") or "SHA256")
                            v3_priv_proto = str(target_config.get("v3_priv_protocol") or "AES")
                            v3_auth_pass = v3_priv_pass = ""
                            if version == "v3":
                                v3_user = st.text_input("Usuário SNMPv3", value=v3_user, key=f"snmp_host_user_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                                if sec != "noAuthNoPriv":
                                    ec1, ec2 = st.columns(2)
                                    current_auth = str(target_config.get("v3_auth_protocol") or "SHA256")
                                    v3_auth_proto = ec1.selectbox("Protocolo de autenticação", list(SNMP_V3_AUTH_PROTOCOLS), index=list(SNMP_V3_AUTH_PROTOCOLS).index(current_auth) if current_auth in SNMP_V3_AUTH_PROTOCOLS else 2, key=f"snmp_host_authp_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                                    v3_auth_pass = ec2.text_input("Senha de autenticação", type="password", placeholder="Vazia mantém a atual", key=f"snmp_host_auth_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                                if sec == "authPriv":
                                    ec3, ec4 = st.columns(2)
                                    current_priv = str(target_config.get("v3_priv_protocol") or "AES")
                                    v3_priv_proto = ec3.selectbox("Protocolo de privacidade", list(SNMP_V3_PRIV_PROTOCOLS), index=list(SNMP_V3_PRIV_PROTOCOLS).index(current_priv) if current_priv in SNMP_V3_PRIV_PROTOCOLS else 1, key=f"snmp_host_privp_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                                    v3_priv_pass = ec4.text_input("Senha de privacidade", type="password", placeholder="Vazia mantém a atual", key=f"snmp_host_priv_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")

                            policy = normalize_snmp_monitoring_policy(target_config.get("monitoring_policy"))
                            item_rules = policy["items"]
                            available_items: list[tuple[str, str, Any, str, bool]] = [
                                ("snmp_metric:status", "Disponibilidade do dispositivo", selected_snmp_editor_row.get("status"), "", False),
                                ("snmp_metric:cpu_percent", "CPU SNMP", selected_snmp_editor_row.get("cpu_percent"), "%", True),
                                ("snmp_metric:ram_percent", "RAM SNMP", selected_snmp_editor_row.get("ram_percent"), "%", True),
                                ("snmp_metric:interfaces_up", "Interfaces SNMP UP", selected_snmp_editor_row.get("interfaces_up"), "", False),
                                ("snmp_metric:interfaces_down", "Interfaces SNMP DOWN", selected_snmp_editor_row.get("interfaces_down"), "", True),
                                ("snmp_metric:sys_uptime_seconds", "Uptime SNMP", selected_snmp_editor_row.get("sys_uptime_seconds"), "s", False),
                            ]
                            try:
                                target_interfaces = json.loads(selected_snmp_editor_row.get("interfaces_json") or "[]")
                            except (TypeError, ValueError):
                                target_interfaces = []
                            for iface in target_interfaces[:128] if isinstance(target_interfaces, list) else []:
                                if not isinstance(iface, dict):
                                    continue
                                if_name = str(iface.get("name") or f"if{iface.get('index') or ''}").strip()
                                if not if_name:
                                    continue
                                available_items.extend([
                                    (f"snmp_interface:{if_name}|status", f"Interface {if_name} · status", iface.get("oper_status"), "", False),
                                    (f"snmp_interface:{if_name}|in_mb", f"Interface {if_name} · RX acumulado", iface.get("in_octets"), "octets", False),
                                    (f"snmp_interface:{if_name}|out_mb", f"Interface {if_name} · TX acumulado", iface.get("out_octets"), "octets", False),
                                    (f"snmp_interface_traffic:{if_name}|ifIndex={int(iface.get('index') or 0)}", f"Interface {if_name} · RX + TX (taxa)", None, "B/s", False),
                                ])
                            try:
                                target_extras = json.loads(selected_snmp_editor_row.get("extra_oids_json") or "{}")
                            except (TypeError, ValueError):
                                target_extras = {}
                            if isinstance(target_extras, dict):
                                for oid_label, raw_value in list(target_extras.items())[:128]:
                                    if isinstance(raw_value, dict) and isinstance(raw_value.get("values"), dict):
                                        available_items.append((f"snmp_oid:{oid_label}", f"{oid_label} · conjunto WALK", len(raw_value["values"]), str(raw_value.get("unit") or ""), False))
                                        for suffix, raw_metric in list(raw_value["values"].items())[:24]:
                                            available_items.append((f"snmp_oid:{oid_label}::{suffix}", f"{oid_label} · {suffix}", raw_metric, str(raw_value.get("unit") or ""), True))
                                    else:
                                        value = raw_value.get("value") if isinstance(raw_value, dict) else raw_value
                                        available_items.append((f"snmp_oid:{oid_label}", str(oid_label), value, str(raw_value.get("unit") or "") if isinstance(raw_value, dict) else "", True))
                            present_policy_items = {item[0] for item in available_items}
                            for mib_spec in (target_config.get("mib_oids") or [])[:128]:
                                if not isinstance(mib_spec, dict):
                                    continue
                                mib_label = str(mib_spec.get("label") or mib_spec.get("oid") or "").strip()
                                mib_key = f"snmp_oid:{mib_label}"
                                if mib_label and mib_key not in present_policy_items:
                                    available_items.append((mib_key, f"{mib_label} · MIB configurada (aguardando coleta)", None, str(mib_spec.get("unit") or ""), False))
                                    present_policy_items.add(mib_key)
                            if isinstance(target_config.get("extra_oids"), dict):
                                for oid_label, _oid in list(target_config["extra_oids"].items())[:128]:
                                    mib_key = f"snmp_oid:{str(oid_label).strip()}"
                                    if oid_label and mib_key not in present_policy_items:
                                        available_items.append((mib_key, f"{oid_label} · OID configurado (aguardando coleta)", None, "", False))
                                        present_policy_items.add(mib_key)

                            # Vários alvos do mesmo coletor podem expor itens homônimos (ex.: interfaces "eth0");
                            # remove duplicatas e inclui a identidade do alvo nas chaves dos widgets.
                            target_key_tag = hashlib.sha256(f"{target_name}|{target_host}".encode()).hexdigest()[:10]
                            _unique_items: list[tuple[str, str, Any, str, bool]] = []
                            _seen_items: set[str] = set()
                            for _item in available_items:
                                if _item[0] in _seen_items:
                                    continue
                                _seen_items.add(_item[0])
                                _unique_items.append(_item)
                            available_items = _unique_items
                            # Sem abrir o menu (ou para itens que não aparecem na última coleta), a
                            # política salva é mantida: salvar sem abrir nunca reabilita um item desligado.
                            new_item_rules: dict[str, dict[str, Any]] = {k: dict(v) for k, v in item_rules.items()}
                            _exp_5 = st.expander("Habilitar/desabilitar itens e thresholds", expanded=False, key=f"mon_exp_snmp_items_{target_key_tag}", on_change="rerun")
                            if _exp_5.open:
                                with _exp_5:
                                    st.caption("Os thresholds numéricos atuam no status SNMP calculado pelo servidor. Interfaces/contadores sem threshold seguem disponíveis como itens individuais.")
                                    shown_policy_items: set[str] = set()
                                    for item_index, (item_key, item_label, current_value, unit, supports_threshold) in enumerate(available_items):
                                        shown_policy_items.add(item_key)
                                        old_rule = item_rules.get(item_key, {})
                                        item_tag = f"{target_collector_id}_{target_key_tag}_{item_index}"
                                        row_cols = st.columns([3, 1, 1, 1])
                                        enabled = row_cols[0].checkbox(item_label, value=bool(old_rule.get("enabled", True)), key=f"snmp_item_enabled_{item_tag}", help=f"Atual: {current_value if current_value is not None else 'sem valor reportado'} {unit}".strip(), persist_state="page")
                                        item_rule: dict[str, Any] = {"enabled": enabled}
                                        if supports_threshold:
                                            threshold_on = row_cols[1].checkbox("Threshold", value=old_rule.get("warn") is not None or old_rule.get("crit") is not None, key=f"snmp_item_thresh_on_{item_tag}", persist_state="page")
                                            if threshold_on:
                                                try:
                                                    default_value = float(current_value) if current_value is not None else 0.0
                                                except (TypeError, ValueError, OverflowError):
                                                    default_value = 0.0
                                                default_warn = float(old_rule.get("warn", max(1.0, default_value * 0.75)))
                                                default_crit = float(old_rule.get("crit", max(default_warn + 1.0, default_value * 0.9)))
                                                warn_value = row_cols[2].number_input("Warn", min_value=0.0, max_value=1e15, value=default_warn, step=1.0, key=f"snmp_item_warn_{item_tag}", label_visibility="collapsed", persist_state="page")
                                                crit_value = row_cols[3].number_input("Crit", min_value=0.0, max_value=1e15, value=max(default_warn, default_crit), step=1.0, key=f"snmp_item_crit_{item_tag}", label_visibility="collapsed", persist_state="page")
                                                item_rule.update({"warn": warn_value, "crit": crit_value})
                                        new_item_rules[item_key] = item_rule
                                    for leftover_key in list(new_item_rules):
                                        if leftover_key not in shown_policy_items:
                                            new_item_rules[leftover_key] = dict(item_rules.get(leftover_key, new_item_rules[leftover_key]))

                            st.markdown("""
                            <style>
                            div[class*="st-key-snmp_target_save_"] button {
                                background:#075985 !important; color:#ffffff !important;
                                border:1px solid #38bdf8 !important; font-weight:650 !important;
                            }
                            div[class*="st-key-snmp_target_save_"] button:hover {
                                background:#0c4a6e !important; border-color:#7dd3fc !important;
                            }
                            div[class*="st-key-snmp_target_test_"] button {
                                background:#164e63 !important; color:#f8fafc !important;
                                border:1px solid #22d3ee !important; font-weight:600 !important;
                            }
                            div[class*="st-key-snmp_target_test_"] button:hover {
                                background:#155e75 !important; border-color:#67e8f9 !important;
                            }
                            div[class*="st-key-snmp_target_remove_"] button {
                                background:#7f1d1d !important; color:#ffffff !important;
                                border:1px solid #f87171 !important; font-weight:600 !important;
                            }
                            div[class*="st-key-snmp_target_remove_"] button:hover:not(:disabled) {
                                background:#991b1b !important; border-color:#fca5a5 !important;
                            }
                            div[class*="st-key-snmp_target_remove_"] button:disabled {
                                background:#273449 !important; color:#cbd5e1 !important;
                                border-color:#64748b !important; opacity:1 !important;
                            }
                            </style>
                            """, unsafe_allow_html=True)
                            if is_admin_user:
                                action_cols = st.columns([3.2, 2.2, 1.05, 1.35, 1.5], vertical_alignment="bottom", gap="small")
                            else:
                                action_cols = st.columns([4.3, 1.05, 1.35, 1.5], vertical_alignment="bottom", gap="small")
                            save_target = action_cols[0].button("Salvar configuração e política deste alvo", type="primary", key=f"snmp_target_save_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", width="stretch")
                            test_target = False
                            if is_admin_user:
                                test_target = action_cols[1].button("Testar somente a comunicação via agente", key=f"snmp_target_test_{target_collector_id}_{hashlib.sha256((target_name + target_host).encode()).hexdigest()[:12]}", help="O agente fará uma consulta SNMP curta e retornará somente sucesso/falha, sem armazenar medições.", width="stretch")
                            cancel_col = action_cols[2] if is_admin_user else action_cols[1]
                            confirm_col, remove_button_col = action_cols[-2:]
                            if cancel_col.button("Cancelar", key=f"snmp_target_cancel_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", help="Descarta as alterações não salvas e restaura os valores salvos do alvo.", width="stretch"):
                                _reset_snmp_target_widgets(st.session_state, target_collector_id, target_name, target_host)
                                st.session_state.pop(f"snmp_target_test_id_{target_collector_id}_{hashlib.sha256((target_name + target_host).encode()).hexdigest()[:12]}", None)
                                st.info("Edição cancelada. Os campos foram restaurados com os valores salvos.")
                                st.rerun()
                            confirm_remove = confirm_col.checkbox("Confirmo remover", key=f"snmp_target_rm_confirm_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", persist_state="page")
                            remove_target = remove_button_col.button("Remover alvo", key=f"snmp_target_remove_{target_collector_id}_{hashlib.sha256(target_name.encode()).hexdigest()[:10]}", disabled=not confirm_remove, width="stretch")
                            if is_admin_user:
                                test_id_key = f"snmp_target_test_id_{target_collector_id}_{hashlib.sha256((target_name + target_host).encode()).hexdigest()[:12]}"
                                if test_target:
                                    test_community = community.strip() or str(target_config.get("community") or "")
                                    test_auth = v3_auth_pass.strip() or str(target_config.get("v3_auth_password") or "")
                                    test_priv = v3_priv_pass.strip() or str(target_config.get("v3_priv_password") or "")
                                    if not edited_name.strip() or not edited_host.strip():
                                        st.error("Informe o nome e o endereço do alvo antes do teste.")
                                    elif version in ("v1", "v2c") and not test_community:
                                        st.error("Informe a community SNMP v1/v2c antes do teste.")
                                    elif version == "v3" and not v3_user.strip():
                                        st.error("Informe o usuário SNMPv3 antes do teste.")
                                    elif version == "v3" and sec != "noAuthNoPriv" and not test_auth:
                                        st.error("Informe a senha de autenticação SNMPv3 antes do teste.")
                                    elif version == "v3" and sec == "authPriv" and not test_priv:
                                        st.error("Informe a senha de privacidade SNMPv3 antes do teste.")
                                    else:
                                        test_target = dict(target_config)
                                        test_target.update({
                                            "name": edited_name.strip(), "host": edited_host.strip(),
                                            "port": int(edited_port), "version": version,
                                            "community": test_community,
                                            "v3_username": v3_user.strip() if version == "v3" else "",
                                            "v3_security_level": sec if version == "v3" else "",
                                            "v3_auth_protocol": v3_auth_proto if version == "v3" else "",
                                            "v3_auth_password": test_auth if version == "v3" and sec != "noAuthNoPriv" else "",
                                            "v3_priv_protocol": v3_priv_proto if version == "v3" else "",
                                            "v3_priv_password": test_priv if version == "v3" and sec == "authPriv" else "",
                                        })
                                        agent_test_target = sanitize_snmp_targets_for_agent([test_target])[0]
                                        test_id = str(uuid.uuid4())
                                        requested_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                                        expires_at = (datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
                                        encrypted_target = fernet.encrypt(json.dumps(agent_test_target, separators=(",", ":")).encode("utf-8"))
                                        with db_ctx() as conn:
                                            conn.execute(
                                                "INSERT INTO snmp_test_requests(id,machine_id,requested_by,target_encrypted,status,requested_at,expires_at) VALUES(%s,%s,%s,%s,'pending',%s,%s)",
                                                (test_id, target_collector_id, str(user.get("username") or "")[:120], encrypted_target, requested_at, expires_at),
                                            )
                                        st.session_state[test_id_key] = test_id
                                        audit_event("REQUEST_SNMP_CONNECTIVITY_TEST", "machine", target_collector_id, {"target_name": edited_name.strip(), "version": version})
                                        st.rerun()
                                active_test_id = st.session_state.get(test_id_key)
                                if active_test_id:
                                    @st.fragment(run_every=timedelta(seconds=3))
                                    def _render_target_snmp_test(test_id: str, machine_id: int) -> None:
                                        with db_ctx() as conn:
                                            test_row = conn.execute(
                                                "SELECT status,expires_at FROM snmp_test_requests WHERE id=%s AND machine_id=%s",
                                                (test_id, machine_id),
                                            ).fetchone()
                                            now_stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                                            if test_row and test_row["status"] in ("pending", "sent") and str(test_row["expires_at"]) <= now_stamp:
                                                conn.execute(
                                                    "UPDATE snmp_test_requests SET status='expired',target_encrypted=%s,completed_at=%s WHERE id=%s AND machine_id=%s AND status IN ('pending','sent')",
                                                    (b"", now_stamp, test_id, machine_id),
                                                )
                                                test_row = conn.execute(
                                                    "SELECT status,expires_at FROM snmp_test_requests WHERE id=%s AND machine_id=%s",
                                                    (test_id, machine_id),
                                                ).fetchone()
                                        if not test_row:
                                            st.warning("Não foi possível localizar o teste SNMP.")
                                        elif test_row["status"] == "succeeded":
                                            st.success("Comunicação SNMP realizada com sucesso. Nenhuma medição foi armazenada por este teste.")
                                        elif test_row["status"] == "failed":
                                            st.error("O agente não conseguiu estabelecer comunicação SNMP com este alvo.")
                                        elif test_row["status"] == "expired":
                                            st.warning("O pedido expirou sem confirmação do agente. Verifique se o coletor está ativo.")
                                        else:
                                            st.info("Aguardando o agente buscar o pedido e testar a comunicação...")
                                    _render_target_snmp_test(str(active_test_id), target_collector_id)
                            if save_target:
                                if not edited_name.strip() or not edited_host.strip():
                                    st.error("Informe nome e endereço do alvo SNMP.")
                                elif version in ("v1", "v2c") and not (community.strip() or target_config.get("community")):
                                    st.error("Informe a community SNMP v1/v2c.")
                                elif version == "v3" and not v3_user.strip():
                                    st.error("Informe o usuário SNMPv3.")
                                elif version == "v3" and sec != "noAuthNoPriv" and not (v3_auth_pass.strip() or target_config.get("v3_auth_password")):
                                    st.error("Informe a senha de autenticação exigida pelo nível SNMPv3.")
                                elif version == "v3" and sec == "authPriv" and not (v3_priv_pass.strip() or target_config.get("v3_priv_password")):
                                    st.error("Informe a senha de privacidade exigida pelo nível SNMPv3.")
                                elif any(rule.get("warn") is not None and rule.get("crit") is not None and float(rule["warn"]) >= float(rule["crit"]) for rule in new_item_rules.values()):
                                    st.error("Em cada item, o threshold Warn deve ser menor que Crit.")
                                else:
                                    updated_target = dict(target_config)
                                    updated_target.update({
                                        "name": edited_name.strip(), "host": edited_host.strip(), "port": int(edited_port), "version": version,
                                        "community": community.strip() or str(target_config.get("community") or ""),
                                        "v3_username": v3_user.strip() if version == "v3" else "",
                                        "v3_security_level": sec if version == "v3" else "",
                                        "v3_auth_protocol": v3_auth_proto if version == "v3" else "",
                                        "v3_auth_password": (v3_auth_pass.strip() or str(target_config.get("v3_auth_password") or "")) if version == "v3" and sec != "noAuthNoPriv" else "",
                                        "v3_priv_protocol": v3_priv_proto if version == "v3" else "",
                                        "v3_priv_password": (v3_priv_pass.strip() or str(target_config.get("v3_priv_password") or "")) if version == "v3" and sec == "authPriv" else "",
                                        "monitoring_policy": {"items": new_item_rules},
                                    })
                                    try:
                                        with db_ctx() as conn:
                                            if target_config.get("target_machine_id"):
                                                configure_machine_monitoring(conn, int(target_config["target_machine_id"]), monitoring_mode="snmp", fernet=fernet, snmp_collector_machine_id=target_collector_id, snmp_config=updated_target, actor_username=str(user.get("username") or ""))
                                            else:
                                                owner = collector_by_id.get(target_collector_id, {})
                                                current_manual = decrypt_snmp_targets(fernet, owner.get("snmp_targets_encrypted"))
                                                merged = [t for t in current_manual if not (str(t.get("name") or "").casefold() == target_name.casefold() and str(t.get("host") or "").casefold() == target_host.casefold())]
                                                merged.append(updated_target)
                                                update_agent_policy(conn, target_collector_id, interval_seconds=int(owner.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS), offline_after_seconds=int(owner.get("offline_after_seconds") or DEFAULT_OFFLINE_AFTER_SECONDS), thresholds=normalize_thresholds(owner.get("thresholds_json")), monitored_services=json.loads(owner.get("monitored_services_json") or "[]"), monitored_processes=json.loads(owner.get("monitored_processes_json") or "[]"), snmp_enabled=True, snmp_targets=merged, fernet=fernet)
                                        audit_event("UPDATE_SNMP_TARGET_POLICY", "machine", target_collector_id, {"target_name": updated_target["name"], "item_count": len(new_item_rules)})
                                        st.success("Configuração e política individual do alvo SNMP salvas. O agente receberá a configuração no próximo contato.")
                                        st.rerun()
                                    except (ValueError, TypeError, KeyError) as exc:
                                        st.error(f"Não foi possível salvar o alvo SNMP: {exc}")
                            if remove_target:
                                try:
                                    with db_ctx() as conn:
                                        if target_config.get("target_machine_id"):
                                            configure_machine_monitoring(conn, int(target_config["target_machine_id"]), monitoring_mode="none", fernet=fernet, actor_username=str(user.get("username") or ""))
                                        else:
                                            owner = collector_by_id.get(target_collector_id, {})
                                            current_manual = decrypt_snmp_targets(fernet, owner.get("snmp_targets_encrypted"))
                                            remaining = [t for t in current_manual if not (str(t.get("name") or "").casefold() == target_name.casefold() and str(t.get("host") or "").casefold() == target_host.casefold())]
                                            update_agent_policy(conn, target_collector_id, interval_seconds=int(owner.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS), offline_after_seconds=int(owner.get("offline_after_seconds") or DEFAULT_OFFLINE_AFTER_SECONDS), thresholds=normalize_thresholds(owner.get("thresholds_json")), monitored_services=json.loads(owner.get("monitored_services_json") or "[]"), monitored_processes=json.loads(owner.get("monitored_processes_json") or "[]"), snmp_enabled=True, snmp_targets=remaining, fernet=fernet)
                                    audit_event("REMOVE_SNMP_TARGET", "machine", target_collector_id, {"target_name": target_name})
                                    st.success(f"Alvo '{target_name}' removido da coleta. O histórico permanece preservado.")
                                    st.rerun()
                                except (ValueError, TypeError, KeyError) as exc:
                                    st.error(f"Não foi possível remover o alvo SNMP: {exc}")
                        else:
                            st.warning("O alvo foi removido da política ativa do coletor.")
                if editor_kind == "snmp":
                    _render_snmp_target_expanders(st, kind_entries, _render_snmp_target_editor)
                else:
                    _render_snmp_target_editor(selected_editor_machine)
                selected_agent_machine = (
                    int(selected_editor_machine["machine_id"])
                    if selected_editor_machine and selected_editor_machine.get("kind") == "agent"
                    else None
                )

                def _open_snmp_target_entry(collector_id: int, target_name: str, target_host: str) -> None:
                    for entry_key, entry in editor_machine_entries.items():
                        snmp_row = entry.get("snmp") if entry.get("kind") == "snmp" else None
                        if (snmp_row and int(snmp_row.get("collector_machine_id") or 0) == int(collector_id)
                                and str(snmp_row.get("target_name") or "").casefold() == str(target_name).casefold()
                                and str(snmp_row.get("target_host") or "").casefold() == str(target_host).casefold()):
                            if "monitoring_agent_editor_kind_v3" in st.session_state:
                                st.session_state["monitoring_agent_editor_kind_v3"] = "snmp"
                            st.session_state["monitoring_agent_editor_machine_v2"] = entry_key
                            # Reabre o drop/down daquele alvo no próximo render.
                            digest = hashlib.sha256(entry_key.encode("utf-8")).hexdigest()[:12]
                            st.session_state.pop(f"snmp_target_expander_{digest}", None)
                            st.session_state["snmp_editor_open_entry"] = entry_key
                            return

                for item in management_enriched:
                    mid = int(item["machine_id"])
                    if mid != selected_agent_machine:
                        continue
                    thresholds = normalize_thresholds(item.get("thresholds_json"))
                    svcs_curr = json.loads(item.get("monitored_services_json") or "[]")
                    procs_curr = json.loads(item.get("monitored_processes_json") or "[]")
                    snmp_curr = decrypt_snmp_targets(fernet, item.get("snmp_targets_encrypted"))
                    rules_curr = normalize_monitoring_rules(item.get("monitoring_rules_json"))
                    latest_payload = json.loads((item.get("latest") or {}).get("payload_json") or "{}")
                    discovered_svcs = latest_payload.get("services") or []
                    discovered_disks = latest_payload.get("disks") or []
                    with db_ctx() as conn:
                        effective_snmp_all = resolve_effective_collector_snmp_targets(conn, fernet, mid) if item["snmp_enabled"] else []
                        smart_last_states = _load_smart_last_states(db_path, mid)
                        try:
                            import security_sca as _sca_host
                            sca_excluded_curr = _sca_host.host_excludes_sca_overall(conn, mid)
                        except Exception:
                            _sca_host = None
                            sca_excluded_curr = False
                        assigned_plugin_rows = conn.execute(
                            """SELECT p.id, p.name, p.enabled FROM agent_plugins p
                               JOIN machine_agent_plugins mp ON mp.plugin_id=p.id
                               WHERE mp.machine_id=%s ORDER BY lower(p.name), p.id""",
                            (mid,),
                        ).fetchall()
                    assigned_plugins = [dict(row) for row in assigned_plugin_rows]
                    observed_plugins = [
                        plugin for plugin in latest_payload.get("local_plugins", [])
                        if isinstance(plugin, dict) and str(plugin.get("name") or "").strip()
                    ]
                    assigned_snmp_machines = [t for t in effective_snmp_all if t.get("target_machine_id")]
                    curr_int = int(item["interval_seconds"] or DEFAULT_INTERVAL_SECONDS)
                    if curr_int not in AGENT_INTERVAL_OPTIONS:
                        curr_int = DEFAULT_INTERVAL_SECONDS

                    snmp_badge = f" · Coletor SNMP ({len(effective_snmp_all)} alvo(s))" if item["snmp_enabled"] else ""
                    _exp_4 = st.expander(f"{item['client_label']} · {item['machine_name']} · {item['effective_status']} · Gen #{item['key_generation']}{snmp_badge}", key=f"mon_exp_editor_machine_{item['machine_id']}", on_change="rerun")
                    if _exp_4.open:
                        with _exp_4:
                            st.markdown(
                                f"{_status_badge_html(item['effective_status'])} &nbsp; "
                                f"UUID: `{item['agent_uuid']}` · Fingerprint: `{item['key_fingerprint'] or 'sem chave ativa'}` · "
                                f"Último contato (horário do sistema): `{_format_local_datetime(item.get('last_seen_at')) if item.get('last_seen_at') else 'nunca'}`",
                                unsafe_allow_html=True,
                            )
                            collector_metrics = latest_payload.get("collector_metrics") if isinstance(latest_payload.get("collector_metrics"), dict) else {}
                            if collector_metrics:
                                try:
                                    metric_goroutines = max(0, min(100000, int(collector_metrics.get("goroutines") or 0)))
                                    metric_checks = max(0, min(1000, int(collector_metrics.get("num_checks") or 0)))
                                    metric_duration = max(0, min(3600000, int(collector_metrics.get("duration_ms") or 0)))
                                    st.caption(f"Carga do coletor: {metric_goroutines} goroutines · {metric_checks} checks de rede · coleta em {metric_duration} ms")
                                except (TypeError, ValueError, OverflowError):
                                    st.caption("Métricas de carga do coletor inválidas foram ignoradas.")
                            if item.get("revoked_at"):
                                st.caption(f"Última revogação/rotação em {_format_local_datetime(item.get('revoked_at'))} por {item['revoked_by']}: {item['revoke_reason']}")

                            with st.form(f"agent_policy_form_{mid}"):
                                a1, a2 = st.columns(2)
                                interval_ed = a1.selectbox(
                                    "Intervalo de atualização",
                                    list(AGENT_INTERVAL_OPTIONS),
                                    index=list(AGENT_INTERVAL_OPTIONS).index(curr_int),
                                    format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                                    key=f"ag_int_{mid}", persist_state="page",
                                )
                                offline_ed = a2.number_input("Offline após (minutos)", min_value=1, max_value=1440, value=max(1, int(item["offline_after_seconds"]) // 60), step=1, key=f"ag_off_{mid}", persist_state="page")
                                t1, t2, t3, t4 = st.columns(4)
                                cpu_w = t1.number_input("CPU Warn %", 1.0, 100.0, float(thresholds["cpu_warn"]), key=f"cw_{mid}", persist_state="page")
                                cpu_c = t1.number_input("CPU Crit %", 1.0, 100.0, float(thresholds["cpu_crit"]), key=f"cc_{mid}", persist_state="page")
                                ram_w = t2.number_input("RAM Warn %", 1.0, 100.0, float(thresholds["ram_warn"]), key=f"rw_{mid}", persist_state="page")
                                ram_c = t2.number_input("RAM Crit %", 1.0, 100.0, float(thresholds["ram_crit"]), key=f"rc_{mid}", persist_state="page")
                                dsk_w = t3.number_input("Disco Warn %", 1.0, 100.0, float(thresholds["disk_warn"]), key=f"dw_{mid}", persist_state="page")
                                dsk_c = t3.number_input("Disco Crit %", 1.0, 100.0, float(thresholds["disk_crit"]), key=f"dc_{mid}", persist_state="page")
                                tcp_w = t4.number_input("TCP Warn", 1, 1000000, int(thresholds["tcp_warn"]), key=f"tw_{mid}", persist_state="page")
                                tcp_c = t4.number_input("TCP Crit", 1, 1000000, int(thresholds["tcp_crit"]), key=f"tc_{mid}", persist_state="page")
                                svcs_ed = st.text_input("Serviços críticos adicionais (vírgula)", value=", ".join(svcs_curr), key=f"sv_{mid}", persist_state="page")
                                procs_ed = st.text_input("Processos obrigatórios (vírgula)", value=", ".join(procs_curr), key=f"pr_{mid}", persist_state="page")
                                snmp_en_ed = st.checkbox("Ativar este agente como coletor SNMP (pode coletar várias máquinas)", value=bool(item["snmp_enabled"]), key=f"sn_en_{mid}", persist_state="page")

                                with st.expander("Serviços Linux/Windows detectados automaticamente — escolha o que monitorar e como", expanded=False):
                                    new_svc_rules = list(rules_curr["service_rules"])
                                    if discovered_svcs:
                                        existing_smap = {r["name"].casefold(): r for r in rules_curr["service_rules"]}
                                        known_first = sorted(discovered_svcs, key=lambda s: (not bool(s.get("known")), str(s.get("category") or "ZZZ"), str(s.get("name") or "")))
                                        chosen_svc_rules: list[dict[str, Any]] = []
                                        for s_idx, dsvc in enumerate(known_first[:25]):
                                            sname = str(dsvc.get("name") or "").strip()
                                            if not sname:
                                                continue
                                            cur_r = existing_smap.get(sname.casefold())
                                            is_mon = bool(cur_r["enabled"]) if cur_r else (sname.casefold() in {x.casefold() for x in svcs_curr})
                                            cur_sev = cur_r["severity"] if cur_r else "CRIT"
                                            sc1, sc2, sc3 = st.columns([3.0, 1.1, 1.3])
                                            cat_tag = f"[{dsvc.get('category')}] " if dsvc.get("category") else ""
                                            chk = sc1.checkbox(f"{cat_tag}{sname} ({dsvc.get('status', '%s')})", value=is_mon, key=f"dsvc_chk_{mid}_{s_idx}_{sname}", persist_state="page")
                                            sc2.caption(str(dsvc.get("display_name") or "")[:36])
                                            sev = sc3.selectbox("Como", list(RULE_SEVERITIES), index=RULE_SEVERITIES.index(cur_sev) if cur_sev in RULE_SEVERITIES else 0, key=f"dsvc_sev_{mid}_{s_idx}_{sname}", label_visibility="collapsed", persist_state="page")
                                            if chk:
                                                chosen_svc_rules.append({"name": sname, "severity": sev, "enabled": True})
                                        # Preserve rules for services not in the current top 25 preview
                                        shown_names = {str(s.get("name") or "").strip().casefold() for s in known_first[:25]}
                                        for old_r in rules_curr["service_rules"]:
                                            if old_r["name"].casefold() not in shown_names:
                                                chosen_svc_rules.append(old_r)
                                        new_svc_rules = chosen_svc_rules
                                    if not discovered_svcs:
                                        st.caption("Nenhum serviço foi reportado por este host neste ciclo.")

                                item_rule_rows: list[dict[str, Any]] = []
                                item_rule_keys: list[str] = []
                                item_rule_defaults: list[tuple[float | None, float | None]] = []
                                item_rule_edit: Any = None
                                disabled_plugin_names = {
                                    str(name).strip().casefold()
                                    for name in rules_curr.get("disabled_plugin_names", [])
                                    if str(name).strip()
                                }
                                plugin_options: dict[str, dict[str, Any]] = {}
                                for plugin in observed_plugins:
                                    name = " ".join(str(plugin.get("name") or "").split())[:120]
                                    plugin_options.setdefault(name.casefold(), {
                                        "name": name,
                                        "status": str(plugin.get("status") or "UNKNOWN").upper(),
                                        "summary": " ".join(str(plugin.get("summary") or "").split())[:180],
                                        "assigned": False,
                                    })
                                for plugin in assigned_plugins:
                                    name = " ".join(str(plugin.get("name") or "").split())[:120]
                                    if name:
                                        plugin_options.setdefault(name.casefold(), {
                                            "name": name,
                                            "status": "Sem resultado recente",
                                            "summary": "Plugin atribuído a esta máquina; a próxima política do agente confirma a alteração.",
                                            "assigned": True,
                                        })
                                        plugin_options[name.casefold()]["assigned"] = True
                                for disabled_name in rules_curr.get("disabled_plugin_names", []):
                                    name = " ".join(str(disabled_name or "").split())[:120]
                                    if name:
                                        plugin_options.setdefault(name.casefold(), {
                                            "name": name,
                                            "status": "Desabilitado",
                                            "summary": "Item desabilitado anteriormente; marque para reabilitá-lo.",
                                            "assigned": False,
                                        })
                                with st.expander("Habilitar ou desabilitar itens", expanded=False):
                                    st.caption("As opções abaixo controlam todos os itens monitorados desta máquina: alertas, estatísticas, inventário, notificações e chamados.")
                                    sca_excl_ed = st.checkbox(
                                        "Não considerar resultados SCA na saúde do host",
                                        value=bool(sca_excluded_curr),
                                        key=f"sca_host_excl_{mid}",
                                        help="A Avaliação de Segurança (SCA) continua rodando e monitorando esta máquina, mas os itens "
                                             "SCA/CVE não elevam o estado geral do host (OK/WARN/CRIT) nos painéis, relatórios e "
                                             "histórico. Alertas, notificações e chamados continuam iguais.", persist_state="page",
                                    )
                                    st.markdown("**Itens de sistema (grupos)**")
                                    mc_cols = st.columns(7)
                                    mc2_cols = st.columns(7)
                                    m_cpu = mc_cols[0].checkbox("CPU", value=rules_curr["metrics"]["cpu"], key=f"rm_cpu_{mid}", help="Uso de CPU e alertas de CPU.", persist_state="page")
                                    m_ram = mc_cols[1].checkbox("RAM", value=rules_curr["metrics"]["ram"], help="Uso de memória RAM.", key=f"rm_ram_{mid}", persist_state="page")
                                    m_dsk = mc_cols[2].checkbox("Discos", value=rules_curr["metrics"]["disks"], help="Uso de cada disco/partição.", key=f"rm_dsk_{mid}", persist_state="page")
                                    m_tcp = mc_cols[3].checkbox("TCP", value=rules_curr["metrics"]["tcp"], help="Contadores de conexões TCP.", key=f"rm_tcp_{mid}", persist_state="page")
                                    m_net = mc_cols[4].checkbox("Rede", value=rules_curr["metrics"]["network"], help="Tráfego RX/TX e interfaces.", key=f"rm_net_{mid}", persist_state="page")
                                    m_svc = mc_cols[5].checkbox("Serviços", value=rules_curr["metrics"]["services"], help="Serviços obrigatórios/monitorados.", key=f"rm_svc_{mid}", persist_state="page")
                                    m_prc = mc_cols[6].checkbox("Processos", value=rules_curr["metrics"]["processes"], help="Contagem e processos obrigatórios.", key=f"rm_prc_{mid}", persist_state="page")
                                    m_up = mc2_cols[0].checkbox("Uptime", value=rules_curr["metrics"].get("uptime", True), help="Tempo ligado do host.", key=f"rm_up_{mid}", persist_state="page")
                                    m_load = mc2_cols[1].checkbox("Load average", value=rules_curr["metrics"].get("load", True), help="Carga média de 1 minuto.", key=f"rm_load_{mid}", persist_state="page")
                                    new_rest_checks = [dict(group) for group in rules_curr.get("rest_api_checks", [])]
                                    if new_rest_checks:
                                        st.markdown("**Checks de API REST**")
                                        for check_idx, check in enumerate(new_rest_checks):
                                            item_names = ", ".join(str(value.get("name") or "") for value in check.get("items", []) if isinstance(value, dict))
                                            label = f"{check.get('name') or 'API REST'} · {item_names}" if item_names else str(check.get("name") or "API REST")
                                            check["enabled"] = st.checkbox(
                                                label,
                                                value=bool(check.get("enabled", True)),
                                                key=f"item_rest_{mid}_{check_idx}", persist_state="page",
                                            )
                                    new_enabled_plugins: set[str] = set()
                                    if plugin_options:
                                        st.markdown("**Checks/plugins locais reportados ou atribuídos**")
                                        st.caption("Desmarcar remove o item da monitoração desta máquina. Plugins atribuídos pelo servidor também deixam de ser enviados ao agente e o arquivo gerenciado é removido no próximo contato autenticado.")
                                        for plugin_key, plugin in sorted(plugin_options.items(), key=lambda pair: pair[1]["name"].casefold()):
                                            digest = hashlib.sha256(plugin_key.encode("utf-8")).hexdigest()[:12]
                                            label = f"{plugin['name']} · {plugin['status']}"
                                            enabled = st.checkbox(
                                                label,
                                                value=plugin_key not in disabled_plugin_names,
                                                key=f"item_plugin_{mid}_{digest}",
                                                help=plugin["summary"] or "Sem detalhe de estado no último relatório.", persist_state="page",
                                            )
                                            if enabled:
                                                new_enabled_plugins.add(plugin_key)
                                    new_disabled_plugin_names = [
                                        plugin["name"] for plugin_key, plugin in plugin_options.items()
                                        if plugin_key not in new_enabled_plugins
                                    ]
                                    st.markdown("**Todos os itens monitorados deste host (qualquer origem)**")
                                    st.caption(
                                        "Desmarque qualquer item para ele deixar de ser monitorado: sai dos alertas, das estatísticas, do inventário, "
                                        "das notificações e da abertura de chamados no próximo ciclo. Vale para itens SCA, CVE, SMART, serviços, "
                                        "processos, plugins locais, API REST e qualquer outro item reportado. Reabilitar volta a contar no próximo ciclo."
                                    )
                                    new_disabled_items = render_all_host_items_editor(
                                        st, conn, mid, rules_curr.get("disabled_items") or []
                                    )
                                    st.markdown("**Regras por item monitorado (habilitar/desabilitar e limiares WARN/CRIT)**")
                                    st.caption(
                                        "Cada linha é um item monitorado por este agente. Desmarcar **Habilitado** remove o item dos alertas, "
                                        "das estatísticas e do inventário (o agente continua coletando, mas o item não conta no estado do host). "
                                        "Warn/Crit vazios usam o limiar do próprio check. Se **Crit for menor que Warn**, o alerta dispara quando "
                                        "o valor ficar **abaixo** do limite (ex.: espaço livre)."
                                    )
                                    item_rule_rows, item_rule_keys, item_rule_defaults = build_agent_item_rule_rows(
                                        latest_payload,
                                        plugin_options,
                                        rules_curr.get("item_rules", {}),
                                        {
                                            **thresholds,
                                            "cpu_warn": cpu_w, "cpu_crit": cpu_c,
                                            "ram_warn": ram_w, "ram_crit": ram_c,
                                            "tcp_warn": tcp_w, "tcp_crit": tcp_c,
                                        },
                                    )
                                    if item_rule_rows:
                                        item_rule_edit = render_agent_item_rule_editor(st, mid, item_rule_rows)
                                    else:
                                        st.caption("Nenhum item numérico reportado por este host neste ciclo.")
                                    new_disk_rules = list(rules_curr["disk_rules"])
                                    if discovered_disks:
                                        existing_dmap = {r["mountpoint"]: r for r in rules_curr["disk_rules"]}
                                        chosen_disk_rules: list[dict[str, Any]] = []
                                        for d_idx, dd in enumerate(discovered_disks[:10]):
                                            mp = str(dd.get("mountpoint") or dd.get("device") or "").strip()
                                            if not mp:
                                                continue
                                            dr = existing_dmap.get(mp)
                                            dc1, dc2, dc3, dc4 = st.columns([2.2, 1, 1, 1.1])
                                            d_en = dc1.checkbox(f"{mp} ({float(dd.get('percent') or 0):.1f}%)", value=bool(dr["enabled"]) if dr else True, key=f"dd_en_{mid}_{d_idx}", persist_state="page")
                                            d_w = dc2.number_input("W%", 1.0, 100.0, float(dr["warn"]) if dr else float(thresholds["disk_warn"]), key=f"dd_w_{mid}_{d_idx}", label_visibility="collapsed", persist_state="page")
                                            d_c = dc3.number_input("C%", 1.0, 100.0, float(dr["crit"]) if dr else float(thresholds["disk_crit"]), key=f"dd_c_{mid}_{d_idx}", label_visibility="collapsed", persist_state="page")
                                            d_sev = dc4.selectbox("Modo", list(RULE_SEVERITIES), index=RULE_SEVERITIES.index(dr["severity"]) if dr and dr["severity"] in RULE_SEVERITIES else 0, key=f"dd_sev_{mid}_{d_idx}", label_visibility="collapsed", persist_state="page")
                                            chosen_disk_rules.append({"mountpoint": mp, "warn": d_w, "crit": max(d_w, d_c), "severity": d_sev, "enabled": d_en})
                                        new_disk_rules = chosen_disk_rules
                                    if not discovered_disks:
                                        st.caption("Nenhum disco/partição foi reportado por este host neste ciclo.")

                                with st.expander("Discos monitorados via SMART (saúde, temperatura e setores)", expanded=bool(rules_curr.get("smart_devices"))):
                                    st.caption(
                                        "Marque os discos que o agente deve avaliar via SMART (somente leitura: smartctl no Linux, "
                                        "Storage Reliability no Windows). Cada disco marcado vira o item `SMART [disco]` com estado, "
                                        "temperatura, setores pendentes/realocados e desgaste. Desmarcar remove o item da monitoração. "
                                        "Requer agente 1.5.0 ou superior; no Linux, o pacote smartmontools."
                                    )
                                    smart_curr = [str(x) for x in (rules_curr.get("smart_devices") or [])]
                                    smart_curr_keys = {x.casefold() for x in smart_curr}
                                    chosen_smart: list[str] = []
                                    listed_smart: set[str] = set()
                                    block_devs = [
                                        dev for dev in (latest_payload.get("block_devices") or [])
                                        if isinstance(dev, dict) and smart_item_name(dev.get("id"))
                                    ]
                                    for s_idx, dev in enumerate(block_devs[:32]):
                                        dev_id = str(dev.get("id") or "")
                                        listed_smart.add(dev_id.casefold())
                                        last_state = smart_last_states.get(smart_item_name(dev_id), "")
                                        size_txt = format_bytes_human(int(dev.get("size_bytes") or 0))
                                        label = " · ".join(part for part in (
                                            str(dev.get("name") or dev_id), str(dev.get("model") or "") or "modelo não informado",
                                            size_txt, str(dev.get("type") or "?").upper(),
                                            f"último estado {last_state}" if last_state else "",
                                        ) if part)
                                        dev_digest = hashlib.sha256(dev_id.encode("utf-8")).hexdigest()[:10]
                                        if st.checkbox(label, value=dev_id.casefold() in smart_curr_keys, key=f"smart_dev_{mid}_{dev_digest}",
                                                       help="Disco físico detectado pelo agente." + ("" if dev.get("smart_supported", True) else " Este tipo de disco pode não expor SMART."), persist_state="page"):
                                            chosen_smart.append(dev_id)
                                    for _prev_idx, prev_dev in enumerate(smart_curr):
                                        if prev_dev.casefold() in listed_smart:
                                            continue
                                        listed_smart.add(prev_dev.casefold())
                                        last_state = smart_last_states.get(smart_item_name(prev_dev), "")
                                        dev_digest = hashlib.sha256(prev_dev.encode("utf-8")).hexdigest()[:10]
                                        label = f"{prev_dev} · não listado nesta coleta" + (f" · último estado {last_state}" if last_state else "")
                                        if st.checkbox(label, value=True, key=f"smart_prev_{mid}_{dev_digest}", persist_state="page"):
                                            chosen_smart.append(prev_dev)
                                    if not block_devs:
                                        st.caption("A lista de discos aparece após a primeira telemetria do agente 1.5.0 ou superior "
                                                   "(use 'Atualizar todos os agentes' ou 'Solicitar atualização segura').")
                                    smart_extra_txt = st.text_input(
                                        "Outros discos por identificador (vírgula) — ex.: sda, nvme0n1",
                                        value="", key=f"smart_extra_{mid}", max_chars=500,
                                        help="Use quando o agente ainda não envia a lista de discos. No Windows use o UniqueId do disco.", persist_state="page",
                                    )
                                    sw1, sw2 = st.columns(2)
                                    smart_warn = sw1.number_input(
                                        "SMART · temperatura WARN (°C)", min_value=30.0, max_value=85.0,
                                        value=float(rules_curr.get("smart_temp_warn") or 50.0), step=1.0, key=f"smart_tw_{mid}", persist_state="page",
                                    )
                                    smart_crit = sw2.number_input(
                                        "SMART · temperatura CRIT (°C)", min_value=31.0, max_value=95.0,
                                        value=float(rules_curr.get("smart_temp_crit") or 60.0), step=1.0, key=f"smart_tc_{mid}", persist_state="page",
                                    )
                                    if smart_crit <= smart_warn:
                                        st.caption("O limite CRIT será ajustado para 5 °C acima do WARN ao salvar.")

                                if st.form_submit_button("Salvar política e regras de monitoramento", type="primary"):
                                    updated_rules = {
                                        "metrics": {"cpu": m_cpu, "ram": m_ram, "disks": m_dsk, "tcp": m_tcp, "network": m_net,
                                                    "services": m_svc, "processes": m_prc, "uptime": m_up, "load": m_load},
                                        "disabled_items": new_disabled_items,
                                        "service_rules": new_svc_rules,
                                        "disk_rules": new_disk_rules,
                                        "process_rules": rules_curr["process_rules"],
                                        "critical_disk_mount": rules_curr.get("critical_disk_mount", ""),
                                        "traffic_light_item": rules_curr.get("traffic_light_item"),
                                        "rest_api_checks": new_rest_checks,
                                        "disabled_plugin_names": new_disabled_plugin_names,
                                        "item_rules": (
                                            parse_agent_item_rule_rows(item_rule_edit, item_rule_keys, item_rule_defaults, rules_curr.get("item_rules", {}))
                                            if item_rule_edit is not None
                                            else {str(k): dict(v) for k, v in (rules_curr.get("item_rules") or {}).items() if isinstance(v, dict)}
                                        ),
                                        "smart_devices": list(dict.fromkeys(
                                            chosen_smart + [
                                                str(x) for x in (smart_extra_txt or "").split(",")
                                            ]
                                        )),
                                        "smart_temp_warn": float(smart_warn),
                                        "smart_temp_crit": float(smart_crit),
                                    }
                                    with db_ctx() as conn:
                                        update_agent_policy(
                                            conn, mid,
                                            interval_seconds=int(interval_ed),
                                            offline_after_seconds=int(offline_ed) * 60,
                                            thresholds={"cpu_warn": cpu_w, "cpu_crit": cpu_c, "ram_warn": ram_w, "ram_crit": ram_c, "disk_warn": dsk_w, "disk_crit": dsk_c, "tcp_warn": tcp_w, "tcp_crit": tcp_c},
                                            monitored_services=[s.strip() for s in svcs_ed.split(",") if s.strip()],
                                            monitored_processes=[p.strip() for p in procs_ed.split(",") if p.strip()],
                                            snmp_enabled=bool(snmp_en_ed),
                                            snmp_targets=snmp_curr,
                                            fernet=fernet,
                                            monitoring_rules=updated_rules,
                                        )
                                    sca_flag_changed = bool(sca_excl_ed) != bool(sca_excluded_curr)
                                    if sca_flag_changed and _sca_host is not None:
                                        with db_ctx() as conn:
                                            _sca_host.set_host_exclude_sca_overall(
                                                conn, mid, bool(sca_excl_ed),
                                                actor=str(user.get("username") or ""), now=server_now().isoformat(),
                                            )
                                        audit_event("UPDATE_SCA_HOST_HEALTH_FLAG", "machine", mid, {"exclude_sca_overall": bool(sca_excl_ed)})
                                        if sca_excl_ed:
                                            try:
                                                with open_telemetry_db(db_path) as tconn:
                                                    recompute_latest_overall_status(tconn, dict(item))
                                            except Exception:
                                                pass
                                    audit_event("UPDATE_AGENT_POLICY", "machine", mid, {"interval_seconds": int(interval_ed), "snmp_enabled": bool(snmp_en_ed), "service_rules": len(new_svc_rules)})
                                    st.success("Política e regras atualizadas (enviadas cifradas ao agente no próximo ciclo).")
                                    st.rerun()

                            st.markdown("**Versão e atualização controlada do agente**")
                            current_agent_version = str(item.get("agent_version") or "desconhecida")
                            release_version = str(agent_release.get("version") or "")
                            st.caption(f"Instalada: `{current_agent_version}` · SO/arquitetura: `{item.get('agent_os') or '%s'}/{item.get('agent_arch') or '%s'}` · Release disponível: `{release_version or 'não publicado no servidor'}`")
                            pending_update = str(item.get("update_requested_version") or "")
                            if pending_update:
                                st.info(f"Atualização para **{pending_update}** solicitada por {item.get('update_requested_by') or 'administrador'} em {item.get('update_requested_at') or '—'}; será aplicada após autenticação no próximo ciclo do agente.")
                                if st.button("Cancelar pedido de atualização", key=f"cancel_agent_update_{mid}"):
                                    with db_ctx() as conn:
                                        cancelled = cancel_agent_update_request(conn, mid)
                                    if cancelled:
                                        audit_event("CANCEL_AGENT_UPDATE", "machine", mid, {"requested_version": pending_update})
                                        st.success("Pedido de atualização cancelado.")
                                    st.rerun()
                            elif agent_release.get("available") and current_agent_version != release_version:
                                agent_asset = find_agent_release_asset(str(item.get("agent_os") or ""), str(item.get("agent_arch") or ""))
                                connected = item.get("status") == "active" and item.get("effective_status") != "OFFLINE"
                                if not agent_asset:
                                    st.caption("Não há binário deste release para a plataforma informada pelo agente.")
                                elif not connected:
                                    st.caption("Atualização disponível, mas o agente está offline; somente agentes conectados podem receber o pedido.")
                                else:
                                    confirm_update = st.checkbox(
                                        f"Autorizo atualizar {item['machine_name']} de {current_agent_version} para {release_version} no próximo contato",
                                        key=f"confirm_agent_update_{mid}", persist_state="page",
                                    )
                                    if st.button("Solicitar atualização segura", key=f"request_agent_update_{mid}", type="primary", disabled=not confirm_update):
                                        try:
                                            with db_ctx() as conn:
                                                update_req = request_agent_update(conn, mid, target_version=release_version, actor_username=user["username"])
                                            audit_event("REQUEST_AGENT_UPDATE", "machine", mid, update_req)
                                            st.success("Pedido registrado. O agente buscará o binário autenticado e atualizará somente o executável, preservando chaves e config.json.")
                                            st.rerun()
                                        except ValueError as exc:
                                            st.error(str(exc))
                            elif agent_release.get("available"):
                                st.success("O agente já está na versão publicada.")

                            if assigned_snmp_machines:
                                st.markdown(f"**Máquinas cadastradas monitoradas via SNMP por este agente coletor ({len(assigned_snmp_machines)})**")
                                st.caption("Estas máquinas estão configuradas no cadastro de máquinas para enviar dados SNMP através deste agente. A lista é distribuída cifrada (AES-256-GCM + assinatura Ed25519) automaticamente.")
                                st.dataframe(
                                    [
                                        {
                                            "ID Máquina": t.get("target_machine_id"),
                                            "Nome": t.get("name"),
                                            "IP / Host": f"{t.get('host')}:{t.get('port', 161)}",
                                            "Versão": t.get("version"),
                                            "OIDs MIB": len(t.get("mib_oids") or []),
                                        }
                                        for t in assigned_snmp_machines
                                    ],
                                    width="stretch",
                                    hide_index=True,
                                )

                            if effective_snmp_all:
                                st.markdown(f"**Alvos SNMP coletados por este agente ({len(effective_snmp_all)})**")
                                st.caption("A configuração de cada dispositivo fica em sua entrada individual. Use o atalho para editar/remover o alvo sem alterar a política geral do agente.")
                                for target in effective_snmp_all:
                                    target_name = str(target.get("name") or "Alvo SNMP")
                                    target_host = str(target.get("host") or "")
                                    target_col, action_col = st.columns([4, 1.5], vertical_alignment="center")
                                    target_col.caption(f"{target_name} · {target_host}:{int(target.get('port') or 161)} · {str(target.get('version') or 'v2c').upper()}")
                                    action_col.button(
                                        "Gerenciar alvo",
                                        key=f"snmp_manage_target_{mid}_{hashlib.sha256((target_name + target_host).encode()).hexdigest()[:12]}",
                                        on_click=_open_snmp_target_entry,
                                        args=(mid, target_name, target_host),
                                        disabled=not bool(can_edit_monitoring or is_admin_user),
                                        width="stretch",
                                    )

                            if is_admin_user:
                                current_test_id = st.session_state.get(f"snmp_test_id_{mid}")
                                if not current_test_id:
                                    recent_cutoff = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
                                    with db_ctx() as conn:
                                        recent_test = conn.execute(
                                            "SELECT id FROM snmp_test_requests WHERE machine_id=%s AND requested_at>=%s ORDER BY requested_at DESC LIMIT 1",
                                            (mid, recent_cutoff),
                                        ).fetchone()
                                    if recent_test:
                                        current_test_id = str(recent_test["id"])
                                        st.session_state[f"snmp_test_id_{mid}"] = current_test_id
                                if current_test_id:
                                    st.caption("O resultado é atualizado automaticamente enquanto o agente executa o teste.")

                                    @st.fragment(run_every=timedelta(seconds=3))
                                    def _render_snmp_test_result(test_id: str, machine_id: int) -> None:
                                        with db_ctx() as conn:
                                            test_row = conn.execute(
                                                "SELECT status,expires_at FROM snmp_test_requests WHERE id=%s AND machine_id=%s",
                                                (test_id, machine_id),
                                            ).fetchone()
                                            current_stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                                            if test_row and test_row["status"] in ("pending", "sent") and str(test_row["expires_at"]) <= current_stamp:
                                                conn.execute(
                                                    "UPDATE snmp_test_requests SET status='expired',target_encrypted=%s,completed_at=%s WHERE id=%s AND machine_id=%s AND status IN ('pending','sent')",
                                                    (b"", current_stamp, test_id, machine_id),
                                                )
                                                test_row = conn.execute(
                                                    "SELECT status,expires_at FROM snmp_test_requests WHERE id=%s AND machine_id=%s",
                                                    (test_id, machine_id),
                                                ).fetchone()
                                        if not test_row:
                                            st.warning("Não foi possível localizar o resultado deste teste SNMP.")
                                        elif test_row["status"] == "succeeded":
                                            st.success("Teste SNMP: comunicação realizada com sucesso.")
                                        elif test_row["status"] == "failed":
                                            st.error("Teste SNMP: não foi possível estabelecer comunicação.")
                                        elif test_row["status"] == "expired":
                                            st.warning("Teste SNMP: pedido expirou sem confirmação do agente. Verifique se ele está ativo e aguardando uma nova telemetria.")
                                        else:
                                            st.info("Teste SNMP: aguardando o agente buscar o pedido e confirmar o resultado.")

                                    _render_snmp_test_result(str(current_test_id), int(mid))

                            if is_admin_user:
                                st.markdown("**Controle administrativo de chaves assimétricas**")
                                k_reason = st.text_input("Motivo da revogação / reinstalação", value="Reinstalação da máquina", key=f"k_reason_{mid}", persist_state="page")
                                kc1, kc2 = st.columns(2)
                                if kc1.button("Revogar chave agora", key=f"btn_revoke_{mid}", width="stretch"):
                                    with db_ctx() as conn:
                                        res = revoke_agent_keys(conn, mid, actor_username=user["username"], reason=k_reason)
                                    audit_event("REVOKE_AGENT_KEYS", "machine", mid, {**res, "reason": k_reason[:200]})
                                    st.warning("Chaves revogadas imediatamente.")
                                    st.rerun()
                                if kc2.button("Revogar e refazer negociação (reinstalação)", key=f"btn_reissue_{mid}", type="primary", width="stretch"):
                                    with db_ctx() as conn:
                                        reissued = reissue_agent_enrollment(conn, mid, actor_username=user["username"], reason=k_reason)
                                    audit_event("REISSUE_AGENT_ENROLLMENT", "machine", mid, {"agent_uuid": reissued["agent_uuid"], "key_generation": reissued["key_generation"], "reason": k_reason[:200]})
                                    st.session_state[MON_REISSUE_RESULT_KEY] = {
                                        "machine_id": int(mid),
                                        **reissued,
                                        "machine_label": f"{item['client_label']} · {item['machine_name']}",
                                        "interval_seconds": curr_int,
                                    }
                                    st.rerun()
                                reissue_result = st.session_state.get(MON_REISSUE_RESULT_KEY)
                                if reissue_result and int(reissue_result.get("machine_id") or 0) == int(mid):
                                    # Instruções exibidas junto do botão clicado e mantidas até "Ocultar instruções".
                                    st.caption("Reinstalação: use o comando abaixo na máquina. A chave anterior foi revogada.")
                                    _render_enrollment_token_block(st, reissue_result, api_base_hint)
                                    if st.button("Ocultar instruções do token", key=f"btn_hide_reissue_token_{mid}"):
                                        st.session_state.pop(MON_REISSUE_RESULT_KEY, None)
                                        st.rerun()
            if _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_COLLECT]):
                st.caption(
                    'Aprovação de itens descobertos pelos agentes (serviços, discos, interfaces, alvos SNMP e plugins). Itens monitorados, novos ou desabilitados por máquina ficam em Modelos prontos ou no editor do host.'
                )
                _exp_8 = st.expander("Descoberta de itens · aprovação e retenção", expanded=False, key="mon_exp_discovery", on_change="rerun")
                if _exp_8.open:
                    with _exp_8:
                        st.caption("Novos discos, interfaces, serviços, alvos SNMP e plugins são registrados como pendentes; nada é ativado automaticamente. Entidades ausentes passam a órfãs e depois retidas, sem apagar histórico.")
                        client_machine_names: dict[int, dict[int, str]] = {}
                        client_display_names: dict[int, str] = {}
                        for monitored in management_enriched:
                            cid = int(monitored.get("client_id") or 0)
                            mid = int(monitored.get("machine_id") or 0)
                            if cid and mid:
                                client_machine_names.setdefault(cid, {})[mid] = str(monitored.get("machine_name") or f"Máquina {mid}")
                                client_display_names[cid] = str(monitored.get("client_label") or f"Cliente {cid}")
                        discovery_counts: dict[int, int] = {}
                        with db_ctx() as discovery_conn:
                            ensure_monitoring_schema(discovery_conn)
                            for cid in sorted(client_machine_names):
                                count_row = discovery_conn.execute("SELECT COUNT(*) FROM discovered_entities WHERE client_id=%s", (cid,)).fetchone()
                                count = int(count_row[0] if count_row else 0)
                                if count:
                                    discovery_counts[cid] = count
                        discovery_client_ids = sorted(discovery_counts)
                        if global_client_label is not None:
                            discovery_client_ids = [
                                cid for cid in discovery_client_ids
                                if client_display_names.get(cid, f"Cliente {cid}") == global_client_label
                            ]
                        if not discovery_client_ids and global_client_label is not None:
                            st.caption(f"Nenhum item descoberto aguardando aprovação para {global_client_label}.")
                        if discovery_client_ids:
                            client_choice_map: dict[str, int | None] = (
                                {"Todos os clientes disponíveis": None} if global_client_label is None else {}
                            )
                            for cid in discovery_client_ids:
                                client_label = client_display_names.get(cid, f"Cliente {cid}")
                                if client_label in client_choice_map:
                                    client_label = f"{client_label} · ID {cid}"
                                client_choice_map[client_label] = cid
                            if len(client_choice_map) > 1:
                                if st.session_state.get("monitoring_discovery_client") not in client_choice_map:
                                    st.session_state.pop("monitoring_discovery_client", None)
                                chosen_client_label = st.selectbox(
                                    "Cliente com itens descobertos",
                                    list(client_choice_map),
                                    key="monitoring_discovery_client", persist_state="page",
                                )
                            else:
                                chosen_client_label = next(iter(client_choice_map))
                            chosen_client_id = client_choice_map[chosen_client_label]
                            clients_to_load = discovery_client_ids if chosen_client_id is None else [chosen_client_id]
                            max_count = max(discovery_counts[cid] for cid in clients_to_load)
                            page_count = max(1, (max_count + 499) // 500)
                            page = int(st.selectbox("Página de descobertas (até 500 itens por cliente)", list(range(1, page_count + 1)), key=f"monitoring_discovery_page_{chosen_client_id if chosen_client_id is not None else 'all'}", persist_state="page"))
                            offset = (page - 1) * 500
                            discovered_rows: list[dict[str, Any]] = []
                            with db_ctx() as discovery_conn:
                                for cid in clients_to_load:
                                    discovered_rows.extend(list_discovered_entities(discovery_conn, cid, limit=500, offset=offset))
                            if chosen_client_id is None and max_count > 500:
                                st.caption("No escopo de todos os clientes, a paginação acompanha a maior lista individual; para revisar um cliente por vez, selecione-o no filtro.")
                            accessible_ids = set(client_machine_names)
                            scoped_discoveries = filter_discovered_entities(
                                discovered_rows,
                                accessible_client_ids=accessible_ids,
                                client_id=chosen_client_id,
                            )
                            host_keys = discovery_host_pairs(scoped_discoveries)
                            host_choice_map: dict[str, tuple[int, int]] = {}
                            for cid, mid in host_keys:
                                host_name = client_machine_names.get(cid, {}).get(mid, f"Máquina {mid}")
                                host_label = f"{host_name} · {client_display_names.get(cid, f'Cliente {cid}')}" if chosen_client_id is None else host_name
                                if host_label in host_choice_map:
                                    host_label = f"{host_label} · {mid}"
                                host_choice_map[host_label] = (cid, mid)
                            if host_choice_map:
                                chosen_host_label = st.selectbox(
                                    "Host com itens descobertos",
                                    list(host_choice_map),
                                    key=f"monitoring_discovery_host_{chosen_client_id if chosen_client_id is not None else 'all'}", persist_state="page",
                                )
                                selected_cid, selected_mid = host_choice_map[chosen_host_label]
                                with db_ctx() as discovery_conn:
                                    host_discovery_count = int(discovery_conn.execute(
                                        "SELECT COUNT(*) FROM discovered_entities WHERE client_id=%s AND machine_id=%s",
                                        (selected_cid, selected_mid),
                                    ).fetchone()[0])
                                host_page_count = max(1, (host_discovery_count + 499) // 500)
                                host_page = int(st.selectbox(
                                    "Página de itens descobertos deste host (até 500 itens)",
                                    list(range(1, host_page_count + 1)),
                                    key=f"monitoring_discovery_items_page_{selected_cid}_{selected_mid}", persist_state="page",
                                ))
                                with db_ctx() as discovery_conn:
                                    host_discoveries = list_discovered_entities(
                                        discovery_conn,
                                        selected_cid,
                                        machine_id=selected_mid,
                                        limit=500,
                                        offset=(host_page - 1) * 500,
                                    )
                                selected_discoveries = filter_discovered_entities(
                                    host_discoveries,
                                    accessible_client_ids=accessible_ids,
                                    client_id=selected_cid,
                                    machine_id=selected_mid,
                                )
                                policy_rules: dict[str, Any] = {}
                                policy_services: list[str] = []
                                with db_ctx() as discovery_conn:
                                    policy_row = discovery_conn.execute(
                                        "SELECT monitoring_rules_json,monitored_services_json FROM agent_registrations WHERE machine_id=%s",
                                        (selected_mid,),
                                    ).fetchone()
                                    if policy_row:
                                        policy_rules = normalize_monitoring_rules(policy_row["monitoring_rules_json"])
                                        try:
                                            policy_services = json.loads(policy_row["monitored_services_json"] or "[]")
                                        except (TypeError, json.JSONDecodeError):
                                            policy_services = []
                                active_plugin_ids: set[str] = set()
                                active_snmp_targets: set[str] = set()
                                try:
                                    with open_telemetry_db(db_path) as discovery_telemetry:
                                        payload_row = discovery_telemetry.execute(
                                            "SELECT payload_json FROM telemetry_latest WHERE machine_id=%s", (selected_mid,)
                                        ).fetchone()
                                    latest_host_payload = json.loads(payload_row["payload_json"] or "{}") if payload_row else {}
                                    if isinstance(latest_host_payload, dict):
                                        active_plugin_ids = {
                                            str(value.get("plugin_uid") or value.get("name") or "").casefold()
                                            for value in latest_host_payload.get("local_plugins", []) if isinstance(value, dict)
                                        }
                                        active_snmp_targets = {
                                            str(value.get("name") or "").casefold()
                                            for value in latest_host_payload.get("snmp_results", []) if isinstance(value, dict)
                                        }
                                except Exception:
                                    # Discovery remains scope-safe; if live policy data is unavailable, retain rows for review.
                                    pass
                                selected_discoveries = filter_unmonitored_entities(
                                    selected_discoveries,
                                    monitoring_rules=policy_rules,
                                    monitored_services=policy_services,
                                    active_plugin_ids=active_plugin_ids,
                                    active_snmp_targets=active_snmp_targets,
                                )
                                discovery_table = [{
                                    "Tipo": str(entity.get("kind") or ""),
                                    "Entidade": str(entity.get("identity") or ""),
                                    "Estado": str(entity.get("status") or ""),
                                    "Última observação": _format_local_datetime(entity.get("last_seen_at")) if entity.get("last_seen_at") else "—",
                                } for entity in selected_discoveries]
                                st.dataframe(discovery_table, width="stretch", hide_index=True)
                                actionable: dict[str, dict[str, Any]] = {}
                                for entity in selected_discoveries:
                                    if entity.get("status") == "retained":
                                        continue
                                    item_label = f"{entity.get('kind') or 'Item'} · {entity.get('identity') or 'Sem identificação'} · {entity.get('status') or ''}"
                                    if item_label in actionable:
                                        item_label = f"{item_label} · #{int(entity.get('id') or 0)}"
                                    actionable[item_label] = entity
                                selected_entities = st.multiselect(
                                    "Itens deste host para aprovar ou rejeitar",
                                    list(actionable),
                                    key=f"monitoring_discovery_items_{selected_cid}_{selected_mid}", persist_state="page",
                                )
                                dc_approve, dc_reject = st.columns(2)
                                if dc_approve.button("Aprovar selecionadas", key="monitoring_discovery_approve", disabled=not selected_entities, width="stretch"):
                                    changed = 0
                                    with db_ctx() as discovery_conn:
                                        for label in selected_entities:
                                            entity = actionable[label]
                                            if int(entity.get("client_id") or 0) == selected_cid and int(entity.get("machine_id") or 0) == selected_mid:
                                                changed += int(set_discovered_entity_status(discovery_conn, int(entity["id"]), selected_cid, "approved"))
                                    audit_event("APPROVE_MONITORING_DISCOVERY", "discovered_entity", "batch", {"count": changed, "client_id": selected_cid, "machine_id": selected_mid})
                                    st.success(f"{changed} entidade(s) aprovada(s).")
                                    st.rerun()
                                if dc_reject.button("Rejeitar selecionadas", key="monitoring_discovery_reject", disabled=not selected_entities, width="stretch"):
                                    changed = 0
                                    with db_ctx() as discovery_conn:
                                        for label in selected_entities:
                                            entity = actionable[label]
                                            if int(entity.get("client_id") or 0) == selected_cid and int(entity.get("machine_id") or 0) == selected_mid:
                                                changed += int(set_discovered_entity_status(discovery_conn, int(entity["id"]), selected_cid, "orphaned"))
                                    audit_event("REJECT_MONITORING_DISCOVERY", "discovered_entity", "batch", {"count": changed, "client_id": selected_cid, "machine_id": selected_mid})
                                    st.success(f"{changed} entidade(s) rejeitada(s); permanece retida sem exclusão física.")
                                    st.rerun()
                            else:
                                st.info("O cliente selecionado não tem hosts com itens descobertos para revisar.")
                        else:
                            st.info("Ainda não há entidades descobertas para revisar neste escopo.")
                        if is_admin_user and allowed_client_ids is None:
                            st.caption("Política padrão: entidades órfãs são marcadas como retidas após 30 dias; nenhum registro ou histórico é apagado.")
                            if st.button("Marcar órfãs vencidas como retidas", key="prune_discovery_retention"):
                                with db_ctx() as discovery_conn:
                                    retained_count = prune_discovered_entities(discovery_conn)
                                audit_event("RETAIN_ORPHANED_MONITORING_ENTITIES", "discovered_entity", "retention", {"days": 30, "count": retained_count})
                                st.success(f"{retained_count} entidade(s) marcada(s) como retida(s). Nenhum histórico foi apagado.")
                                st.rerun()

            if is_admin_user and MON_ADMIN_GROUP_ALERTS in mon_adm_groups and _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_ALERTS]):
                st.caption(
                    'Limiares, regras de comportamento, canais de alerta (Telegram/e-mail) e regras de notificação por host ou item.'
                )
                _exp_thresholds = st.expander(
                    "Regras de limiar por cliente, host ou rótulo (padrão < máquina < regra)",
                    expanded=False, key="mon_exp_threshold_rules", on_change="rerun")
                if _exp_thresholds.open:
                    with _exp_thresholds:
                        render_threshold_rules_expander(
                            st, db_path=db_path, scoped_clients=scoped_clients, user=user,
                            can_edit=bool(can_edit_monitoring or is_admin_user),
                        )
                _exp_behavior = st.expander(
                    "Regras de comportamento · severidade, notificações, chamados, SLA e saúde do host",
                    expanded=False, key="mon_exp_behavior_rules", on_change="rerun")
                if _exp_behavior.open:
                    with _exp_behavior:
                        render_behavior_rules_expander(
                            st, db_ctx=db_ctx, db_path=db_path, scoped_clients=scoped_clients,
                            scoped_enriched=scoped_enriched, user=user, scoped_snmp=scoped_snmp,
                            can_edit=bool(can_edit_monitoring or is_admin_user), audit_event=audit_event,
                        )
                # Carregado fora do expander porque o editor de regras de notificação
                # (outro expander com carregamento por demanda) reutiliza a configuração.
                fernet_al = get_fernet()
                with db_ctx() as conn:
                    al_cfg = load_monitoring_alert_config(conn, fernet_al)
                _exp_7 = st.expander("Alertas de monitoramento por Telegram e E-mail (se configurados)", expanded=False, key="mon_exp_alert_channels", on_change="rerun")
                if _exp_7.open:
                    with _exp_7:
                        with db_ctx() as conn:
                            tg_all = list_available_telegram_configs(conn, fernet_al)
                            smtp_info = load_smtp_config(conn, fernet_al)
                        alert_client_rows = [
                            client for client in clients
                            if allowed_client_ids is None or int(client["id"]) in allowed_client_ids
                        ]
                        alert_client_options = client_selector_options(alert_client_rows)
                        alert_client_labels = {int(client["id"]): label for label, cid in alert_client_options.items() for client in alert_client_rows if int(cid) == int(client["id"])}
                        alert_scope_options: dict[str, int | None] = {}
                        if allowed_client_ids is None:
                            alert_scope_options["Todos os clientes (padrão)"] = None
                        saved_client_configs = al_cfg.get("client_configs") or {}
                        for client_label, client_id in alert_client_options.items():
                            alert_scope_options[client_label] = client_id
                        if not alert_scope_options:
                            st.info("Não há clientes disponíveis no escopo deste usuário para configurar alertas.")
                            st.stop()
                        saved_alert_profiles = []
                        if allowed_client_ids is None:
                            saved_alert_profiles.append({
                                "Nome": str(al_cfg.get("name") or "Configuração padrão para todos"),
                                "Escopo": "Todos os clientes (padrão)",
                            })
                        saved_alert_profiles.extend(
                            {"Nome": str(config.get("name") or f"Alertas do cliente {client_id}"), "Escopo": alert_client_labels.get(int(client_id), f"Cliente {client_id}")}
                            for client_id, config in saved_client_configs.items()
                            if isinstance(config, dict) and (allowed_client_ids is None or int(client_id) in allowed_client_ids)
                        )
                        st.caption("Configurações salvas — selecione um escopo abaixo para editar; configurações individuais podem ser removidas.")
                        st.dataframe(saved_alert_profiles, width="stretch", hide_index=True)
                        alert_scope_label = st.selectbox(
                            "Editar ou criar configuração para",
                            list(alert_scope_options),
                            key="monitoring_alert_config_scope", persist_state="page",
                        )
                        alert_scope_client_id = alert_scope_options[alert_scope_label]
                        alert_scope_token = "all" if alert_scope_client_id is None else str(alert_scope_client_id)
                        alert_form_cfg = resolve_monitoring_alert_config(al_cfg, alert_scope_client_id)
                        has_client_override = (
                            alert_scope_client_id is not None
                            and str(alert_scope_client_id) in (al_cfg.get("client_configs") or {})
                        )
                        if alert_scope_client_id is None:
                            st.caption(f"Editando «{alert_form_cfg.get('name') or 'Configuração padrão para todos'}», usada pelos clientes sem configuração individual.")
                            confirm_global_alert_reset = st.checkbox(
                                "Confirmo remover a configuração nomeada e restaurar os valores padrão",
                                key="monitoring_alert_global_reset_confirm", persist_state="page",
                            )
                            if st.button(
                                "Remover configuração global e restaurar padrão",
                                key="monitoring_alert_global_reset",
                                disabled=not confirm_global_alert_reset,
                            ):
                                default_alert_cfg = dict(DEFAULT_MONITORING_ALERT_CONFIG)
                                default_alert_cfg["notification_rules"] = al_cfg.get("notification_rules", [])
                                default_alert_cfg["client_configs"] = al_cfg.get("client_configs", {})
                                with db_ctx() as conn:
                                    save_monitoring_alert_config(conn, fernet_al, default_alert_cfg)
                                audit_event("RESET_GLOBAL_MONITORING_ALERT_CONFIG", "integration", "monitoring_alerts", {})
                                st.success("Configuração global removida e restaurada aos valores padrão.")
                                st.rerun()
                        elif has_client_override:
                            st.caption(f"Editando «{alert_form_cfg.get('name') or 'Configuração própria'}», independente do padrão global.")
                            confirm_alert_override_reset = st.checkbox(
                                "Confirmo remover a configuração própria e voltar a herdar a configuração padrão",
                                key=f"monitoring_alert_reset_confirm_{alert_scope_token}", persist_state="page",
                            )
                            if st.button(
                                "Remover configuração própria deste cliente",
                                key=f"monitoring_alert_reset_{alert_scope_token}",
                                disabled=not confirm_alert_override_reset,
                            ):
                                updated_alert_cfg = dict(al_cfg)
                                updated_client_configs = dict(al_cfg.get("client_configs") or {})
                                updated_client_configs.pop(str(alert_scope_client_id), None)
                                updated_alert_cfg["client_configs"] = updated_client_configs
                                with db_ctx() as conn:
                                    save_monitoring_alert_config(conn, fernet_al, updated_alert_cfg)
                                audit_event("RESET_CLIENT_MONITORING_ALERT_CONFIG", "client", alert_scope_client_id, {})
                                st.success("Configuração individual removida; o cliente voltou a herdar a configuração padrão.")
                                st.rerun()
                        else:
                            st.caption("Ainda sem configuração própria: os valores abaixo partem do padrão global e só serão específicos após salvar.")
                        tg_enabled = [t for t in tg_all if t.get("enabled")]
                        smtp_ready = bool(smtp_info.get("enabled"))
                        st.caption(
                            f"Status dos canais no sistema: Telegram ativo(s) = **{len(tg_enabled)}** · "
                            f"E-mail SMTP = **{'Configurado e ativo' if smtp_ready else 'Não configurado/inativo'}**. "
                            "Destinatários e configurações salvas podem ser editados mesmo quando o transporte está inativo; isso não ativa nem tenta enviar por um canal indisponível."
                        )
                        maintenance_enabled = st.checkbox(
                            "Suprimir notificações durante janela diária de manutenção",
                            value=bool(alert_form_cfg.get("maintenance_enabled", False)),
                            key=f"monitoring_alert_maintenance_enabled_{alert_scope_token}", persist_state="page",
                        )
                        with st.form(f"monitoring_alerts_config_form_{alert_scope_token}"):
                            default_profile_name = str(alert_form_cfg.get("name") or "").strip()
                            if alert_scope_client_id is not None and not has_client_override:
                                default_profile_name = f"Alertas · {alert_client_labels.get(int(alert_scope_client_id), 'Cliente')}"
                            alert_config_name = st.text_input(
                                "Nome da configuração",
                                value=default_profile_name,
                                max_chars=100,
                                key=f"monitoring_alert_name_{alert_scope_token}",
                                help="Nome usado para identificar esta configuração na lista de escopos salvos.", persist_state="page",
                            )
                            al_en = st.checkbox("Habilitar envio automático de alertas de monitoramento", value=bool(alert_form_cfg["enabled"]), key=f"monitoring_alert_enabled_{alert_scope_token}", persist_state="page")
                            ch1, ch2 = st.columns(2)
                            al_tg = ch1.checkbox("Enviar alertas via Telegram", value=bool(alert_form_cfg["send_telegram"]), disabled=not tg_enabled, key=f"monitoring_alert_telegram_{alert_scope_token}", persist_state="page")
                            tg_map = {f"{t['name']} ({t['id']})" + (" · inativo" if not t.get("enabled") else ""): t["id"] for t in tg_all}
                            def_tg_lbls = [lbl for lbl, tid in tg_map.items() if tid in (alert_form_cfg.get("telegram_setting_ids") or [])]
                            if not def_tg_lbls:
                                def_tg_lbls = [lbl for lbl, tid in tg_map.items() if tid in {t["id"] for t in tg_enabled}]
                            sel_tg_lbls = ch1.multiselect("Bots / Grupos Telegram (inclui configurações inativas)", list(tg_map.keys()), default=def_tg_lbls, key=f"monitoring_alert_telegram_ids_{alert_scope_token}", persist_state="page")
                            al_em = ch2.checkbox("Enviar alertas via E-mail (SMTP/OAuth2)", value=bool(alert_form_cfg["send_email"]), disabled=not smtp_ready, key=f"monitoring_alert_email_{alert_scope_token}", persist_state="page")
                            al_em_rec = ch2.text_area(
                                "E-mails destinatários (separados por vírgula ou linha)",
                                value="\n".join(alert_form_cfg.get("email_recipients") or []),
                                height=70,
                                placeholder="noc@empresa.com\nadmin@empresa.com",
                                key=f"monitoring_alert_recipients_{alert_scope_token}", persist_state="page",
                            )
                            ev1, ev2, ev3, ev4, ev5 = st.columns([1, 1, 1.2, 1, 1.3])
                            ev_crit = ev1.checkbox("CRÍTICO", value=bool(alert_form_cfg["notify_crit"]), key=f"monitoring_alert_crit_{alert_scope_token}", persist_state="page")
                            ev_warn = ev2.checkbox("ATENÇÃO", value=bool(alert_form_cfg["notify_warn"]), key=f"monitoring_alert_warn_{alert_scope_token}", persist_state="page")
                            ev_rec = ev3.checkbox("Recuperação (OK)", value=bool(alert_form_cfg["notify_recovery"]), key=f"monitoring_alert_recovery_{alert_scope_token}", persist_state="page")
                            ev_off = ev4.checkbox("Offline", value=bool(alert_form_cfg["notify_offline"]), key=f"monitoring_alert_offline_{alert_scope_token}", persist_state="page")
                            ev_cool = ev5.number_input("Cooldown (min)", 0, 1440, int(alert_form_cfg["cooldown_minutes"]), step=5, key=f"monitoring_alert_cooldown_{alert_scope_token}", persist_state="page")
                            mc1, mc2 = st.columns(2)
                            def _maintenance_time(value: Any):
                                try:
                                    return datetime.strptime(str(value or "00:00"), "%H:%M").time()
                                except ValueError:
                                    return datetime.strptime("00:00", "%H:%M").time()
                            maintenance_start = mc1.time_input(
                                "Início da manutenção (UTC)",
                                value=_maintenance_time(alert_form_cfg.get("maintenance_start")),
                                disabled=not maintenance_enabled,
                                key=f"monitoring_alert_maintenance_start_{alert_scope_token}", persist_state="page",
                            )
                            maintenance_end = mc2.time_input(
                                "Fim da manutenção (UTC)",
                                value=_maintenance_time(alert_form_cfg.get("maintenance_end")),
                                disabled=not maintenance_enabled,
                                key=f"monitoring_alert_maintenance_end_{alert_scope_token}", persist_state="page",
                            )
                            if st.form_submit_button("Salvar configuração de alertas", type="primary"):
                                try:
                                    if not alert_config_name.strip():
                                        raise ValueError("Informe um nome para esta configuração de alertas.")
                                    alert_settings = {
                                        "name": alert_config_name.strip(),
                                        "enabled": al_en,
                                        "send_telegram": bool(al_tg) if tg_enabled else bool(alert_form_cfg["send_telegram"]),
                                        "telegram_setting_ids": [tg_map[label] for label in sel_tg_lbls],
                                        "send_email": bool(al_em) if smtp_ready else bool(alert_form_cfg["send_email"]),
                                        "email_recipients": al_em_rec,
                                        "notify_crit": ev_crit,
                                        "notify_warn": ev_warn,
                                        "notify_recovery": ev_rec,
                                        "notify_offline": ev_off,
                                        "cooldown_minutes": int(ev_cool),
                                        "maintenance_enabled": maintenance_enabled,
                                        "maintenance_start": maintenance_start.strftime("%H:%M"),
                                        "maintenance_end": maintenance_end.strftime("%H:%M"),
                                    }
                                    config_to_save = dict(al_cfg)
                                    if alert_scope_client_id is None:
                                        config_to_save.update(alert_settings)
                                    else:
                                        updated_client_configs = dict(al_cfg.get("client_configs") or {})
                                        updated_client_configs[str(alert_scope_client_id)] = alert_settings
                                        config_to_save["client_configs"] = updated_client_configs
                                    with db_ctx() as conn:
                                        saved_al = save_monitoring_alert_config(
                                            conn,
                                            fernet_al,
                                            config_to_save,
                                        )
                                    saved_effective = resolve_monitoring_alert_config(saved_al, alert_scope_client_id)
                                    audit_event("UPDATE_MONITORING_ALERTS", "integration", "monitoring_alerts", {"client_id": alert_scope_client_id, "enabled": saved_effective["enabled"], "telegram": saved_effective["send_telegram"], "email": saved_effective["send_email"], "recipients": len(saved_effective["email_recipients"])})
                                    st.success("Configuração de alertas salva cifrada no banco para o escopo selecionado.")
                                    st.rerun()
                                except ValueError as exc:
                                    st.error(str(exc))
                        if is_admin_user and allowed_client_ids is None:
                            st.markdown("#### Fila de notificações")
                            st.caption("A limpeza remove as notificações aguardando envio que repetem o mesmo tipo, host/coletor, alvo e estado; a mais recente de cada grupo é mantida. Notificações já enviadas e o histórico de transições não são alterados.")
                            confirm_cleanup = st.checkbox(
                                "Confirmo a remoção das notificações pendentes repetidas",
                                key="confirm_monitoring_notification_duplicates_cleanup", persist_state="page",
                            )
                            if st.button(
                                "Limpar notificações repetidas", key="monitoring_notification_duplicates_cleanup",
                                disabled=not confirm_cleanup,
                            ):
                                with open_telemetry_db(db_path) as notification_conn:
                                    cleanup_result = clear_pending_monitoring_notifications(notification_conn, duplicate_only=True)
                                audit_event("CLEANUP_DUPLICATE_MONITORING_NOTIFICATIONS", "monitoring_notification_queue", "pending", {"removed": cleanup_result["removed"], "pending": cleanup_result["pending"]})
                                if cleanup_result["removed"]:
                                    st.success(f"{cleanup_result['removed']} notificação(ões) repetida(s) removida(s) de {cleanup_result['pending']} aguardando envio. O histórico de transições foi preservado.")
                                else:
                                    st.info(f"Nenhuma notificação repetida aguardando envio ({cleanup_result['pending']} pendente(s)).")
                                st.rerun()
                            st.caption("Remove todas as notificações que ainda não foram enviadas, repetidas ou não. O histórico de transições e os chamados não são alterados.")
                            confirm_clear_all = st.checkbox(
                                "Confirmo a remoção de todas as notificações pendentes",
                                key="confirm_monitoring_notification_clear_all", persist_state="page",
                            )
                            if st.button(
                                "Limpar todas as notificações pendentes (apenas administrador)",
                                key="monitoring_notification_clear_all",
                                type="primary",
                                disabled=not confirm_clear_all,
                            ):
                                with open_telemetry_db(db_path) as notification_conn:
                                    clear_result = clear_pending_monitoring_notifications(notification_conn, duplicate_only=False)
                                audit_event("CLEAR_PENDING_MONITORING_NOTIFICATIONS", "monitoring_notification_queue", "pending", {"removed": clear_result["removed"]})
                                st.success(f"{clear_result['removed']} notificação(ões) pendente(s) removida(s). O histórico de transições e os chamados foram preservados.")
                                st.rerun()
                        st.markdown("#### Integração automática com chamados")
                        if is_admin_user and allowed_client_ids is None:
                            bridge_default = {"enabled": False, "target_kinds": [], "open_states": ["WARN", "CRIT"], "only_from_ok": True}
                            try:
                                with db_ctx() as bridge_conn:
                                    bridge_row = bridge_conn.execute("SELECT value_encrypted FROM integration_settings WHERE setting_key=%s", ("monitoring_ticket_bridge_policy",)).fetchone()
                                if bridge_row:
                                    decoded_bridge = json.loads(fernet_al.decrypt(bytes(bridge_row["value_encrypted"])).decode("utf-8"))
                                    if isinstance(decoded_bridge, dict):
                                        bridge_default.update(decoded_bridge)
                            except Exception:
                                bridge_default = {"enabled": False, "target_kinds": [], "open_states": ["WARN", "CRIT"], "only_from_ok": True}
                            target_kind_labels = {"machine": "Estado geral do host", "service": "Itens monitorados do agente", "snmp": "Alvos SNMP", "security": "Alertas de segurança"}
                            bridge_enabled = st.checkbox(
                                "Habilitar criação automática de chamados",
                                value=bool(bridge_default.get("enabled", False)),
                            )
                            with st.form("monitoring_ticket_bridge_policy_form"):
                                bridge_kinds = st.multiselect("Tipos de alerta que podem abrir chamados", list(target_kind_labels), default=[kind for kind in bridge_default.get("target_kinds", []) if kind in target_kind_labels], format_func=lambda kind: target_kind_labels[kind], disabled=not bridge_enabled)
                                state_col1, state_col2 = st.columns(2)
                                bridge_warn = state_col1.checkbox("Abrir ao mudar para WARN", value="WARN" in bridge_default.get("open_states", ["WARN", "CRIT"]), disabled=not bridge_enabled)
                                bridge_crit = state_col2.checkbox("Abrir ao mudar para CRIT", value="CRIT" in bridge_default.get("open_states", ["WARN", "CRIT"]), disabled=not bridge_enabled)
                                bridge_only_ok = st.checkbox("Criar somente na transição OK → WARN/CRIT", value=bool(bridge_default.get("only_from_ok", True)), disabled=not bridge_enabled)
                                st.caption("O chamado será relacionado ao cliente/host/alvo. Um chamado ativo será fechado automaticamente quando o mesmo alvo voltar a OK. Chamados existentes não são apagados se a política for desabilitada.")
                                save_bridge_policy = st.form_submit_button("Salvar configuração de chamados automáticos", type="primary")
                            if save_bridge_policy:
                                bridge_policy = {"enabled": bool(bridge_enabled), "target_kinds": bridge_kinds, "open_states": [state for state, selected in (("WARN", bridge_warn), ("CRIT", bridge_crit)) if selected], "only_from_ok": bool(bridge_only_ok), "close_on_ok": True}
                                encrypted_bridge = fernet_al.encrypt(json.dumps(bridge_policy, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                                with db_ctx() as bridge_conn:
                                    bridge_conn.execute("INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s) ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=EXCLUDED.value_encrypted,updated_at=EXCLUDED.updated_at,updated_by=EXCLUDED.updated_by", ("monitoring_ticket_bridge_policy", encrypted_bridge, now_fn(), str(user.get("username") or "admin")[:200]))
                                audit_event("UPDATE_MONITORING_TICKET_BRIDGE_POLICY", "integration", "monitoring_ticket_bridge_policy", {"enabled": bridge_policy["enabled"], "target_kinds": bridge_policy["target_kinds"], "open_states": bridge_policy["open_states"], "only_from_ok": bridge_policy["only_from_ok"]})
                                st.success("Política de abertura automática de chamados salva cifrada. O fechamento em OK permanece habilitado para relações já abertas.")
                                st.rerun()
                        else:
                            st.info("Somente um administrador global pode alterar a política de chamados automáticos.")

                        if alert_form_cfg.get("send_telegram") or alert_form_cfg.get("send_email"):
                            if st.button("Enviar alerta de teste agora (Telegram / E-mail)", key=f"mon_alert_test_btn_{alert_scope_token}"):
                                with db_ctx() as conn:
                                    res_t = dispatch_monitoring_alerts(
                                        conn, None, fernet_al,
                                        machine_id=0, client_id=int(alert_scope_client_id or 0),
                                        client_label=(alert_scope_label if alert_scope_client_id is not None else "Todos os clientes"), target_name="Teste",
                                        previous_status="", new_status="OK", force_test=True,
                                    )
                                if res_t["errors"]:
                                    st.error("Erros no teste: " + " | ".join(res_t["errors"]))
                                if res_t["sent_telegram"] or res_t["sent_email"]:
                                    st.success(f"Teste enviado: Telegram={res_t['sent_telegram']} · E-mail={res_t['sent_email']}.")
                                elif not res_t["errors"]:
                                    st.info("Nenhum canal ativo/configurado para envio de teste.")

                _exp_6 = st.expander("Regra de notificação por host ou item monitorado", expanded=False, key="mon_exp_notification_rules", on_change="rerun")
                if _exp_6.open:
                    with _exp_6:
                        st.caption("Defina regras para o estado do host, múltiplos itens monitorados do host ou dispositivos SNMP. Ao selecionar Todos os hosts, a lista reúne itens disponíveis nos hosts autorizados; ao escolher um host, mostra somente os itens coletados por ele. Canais e destinatários Telegram/e-mail continuam independentes.")
                        all_rule_list = list(al_cfg.get("notification_rules") or [])
                        scoped_machine_ids = {int(item["machine_id"]) for item in management_enriched}
                        allowed_client_id_set = {int(cid) for cid in (allowed_client_ids or [])}
                        rule_list = all_rule_list if allowed_client_ids is None else [
                            rule for rule in all_rule_list
                            if int(rule.get("machine_id") or 0) in scoped_machine_ids
                            or bool(scoped_machine_ids.intersection(int(mid) for mid in rule.get("host_ids") or []))
                            or bool(allowed_client_id_set.intersection(int(cid) for cid in rule.get("client_ids") or []))
                        ]
                        hidden_rule_list = [rule for rule in all_rule_list if rule not in rule_list]
                        rule_labels = {"➕ Nova regra": None}
                        for saved_rule in rule_list:
                            label_scope = "item" if saved_rule.get("scope") == "service" else saved_rule.get("scope", "host")
                            rule_labels[f"{saved_rule.get('name') or 'Regra'} · {label_scope} · ID {saved_rule.get('id')}"] = saved_rule
                        selected_rule_label = st.selectbox("Selecionar regra para editar", list(rule_labels), key="mon_notification_rule_select", persist_state="page")
                        selected_rule = rule_labels[selected_rule_label] or {}
                        machine_options = {"Todos os hosts": 0} if allowed_client_ids is None else {}
                        rows_m = []
                        with db_ctx() as conn:
                            machine_scope_sql = ""
                            machine_scope_params = []
                            if allowed_client_ids is not None:
                                if allowed_client_ids:
                                    scoped_ids = sorted({int(cid) for cid in allowed_client_ids})
                                    machine_scope_sql = " WHERE m.client_id IN (" + ",".join("%s" for _ in scoped_ids) + ")"
                                    machine_scope_params.extend(scoped_ids)
                                else:
                                    machine_scope_sql = " WHERE 1=0"
                            rows_m = conn.execute("SELECT m.id,m.client_id,m.name,m.hostname,m.category,m.operating_system,m.monitoring_mode,COALESCE(NULLIF(c.company,''),c.name) AS client_label FROM machines m LEFT JOIN clients c ON c.id=m.client_id" + machine_scope_sql + " ORDER BY client_label,m.name", machine_scope_params).fetchall()
                        snmp_target_by_machine: dict[int, dict[str, Any]] = {}
                        for snmp_row in snmp_rows:
                            try:
                                target_machine_id = int(snmp_row.get("target_machine_id") or 0)
                            except (TypeError, ValueError):
                                target_machine_id = 0
                            if target_machine_id:
                                snmp_target_by_machine[target_machine_id] = snmp_row
                        for row_m in rows_m:
                            target = snmp_target_by_machine.get(int(row_m["id"]))
                            if target:
                                target_label = str(target.get("target_name") or row_m["name"] or "")
                                target_host = str(target.get("target_host") or row_m["hostname"] or "")
                                label = f"{row_m['client_label']} · SNMP · {target_label}" + (f" ({target_host})" if target_host else "")
                            else:
                                label = f"{row_m['client_label']} · {row_m['name']}"
                            machine_options[label] = int(row_m["id"])
                        if not machine_options:
                            machine_options["Nenhum host autorizado"] = 0
                        machine_labels = list(machine_options)
                        current_machine_id = int(selected_rule.get("machine_id") or 0)
                        next((label for label, mid in machine_options.items() if mid == current_machine_id), machine_labels[0])
                        rule_key = f"mon_nr_{selected_rule.get('id') or 'new'}"
                        r_name = st.text_input("Nome da regra", value=str(selected_rule.get("name") or ""), placeholder="Ex.: Servidor financeiro", key=f"{rule_key}_name", persist_state="page")
                        r1, r2, r3 = st.columns([1, 1.5, 1])
                        stored_scope = "item" if selected_rule.get("scope") == "service" else str(selected_rule.get("scope") or "host")
                        scopes = ["host", "item", "snmp"]
                        r_scope = r1.selectbox("Escopo", scopes, index=scopes.index(stored_scope) if stored_scope in scopes else 0, format_func={"host": "Host", "item": "Item monitorado", "snmp": "SNMP"}.get, key=f"{rule_key}_scope", persist_state="page")
                        stored_host_ids = [int(x) for x in selected_rule.get("host_ids") or []]
                        legacy_machine_id = int(selected_rule.get("machine_id") or 0)
                        if stored_scope == "host" and legacy_machine_id and legacy_machine_id not in stored_host_ids:
                            stored_host_ids.append(legacy_machine_id)
                        selected_host_ids: set[int] = set()
                        selected_snmp_targets: set[tuple[int, str, str]] | None = None
                        if r_scope == "host":
                            selected_client_labels = st.multiselect("Clientes (opcional)", sorted({str(row_m["client_label"] or "") for row_m in rows_m if row_m["client_label"]}), default=[str(row_m["client_label"]) for row_m in rows_m if int(row_m["client_id"]) in set(int(x) for x in selected_rule.get("client_ids") or [])], key=f"{rule_key}_client_ids", persist_state="page")
                            selected_client_ids = {int(row_m["client_id"]) for row_m in rows_m if str(row_m["client_label"] or "") in selected_client_labels}
                            scoped_host_options = {
                                label: mid for label, mid in machine_options.items()
                                if mid and (not selected_client_ids or any(int(row_m["id"]) == mid and int(row_m["client_id"]) in selected_client_ids for row_m in rows_m))
                            }
                            host_labels = list(scoped_host_options)
                            default_hosts = [label for label, mid in scoped_host_options.items() if mid in stored_host_ids]
                            host_widget_key = f"{rule_key}_host_ids"
                            if host_widget_key in st.session_state and isinstance(st.session_state[host_widget_key], list):
                                st.session_state[host_widget_key] = [label for label in st.session_state[host_widget_key] if label in scoped_host_options]
                            selected_host_labels = st.multiselect("Hosts específicos (opcional)", host_labels, default=default_hosts, key=host_widget_key, help="Ao escolher cliente, somente hosts desse cliente aparecem. Tags e expressão regular também podem incluir hosts correspondentes.", persist_state="page")
                            host_name_regex = st.text_input("Expressão regular para nome/hostname (opcional)", value=str(selected_rule.get("host_name_regex") or ""), key=f"{rule_key}_regex", help="Regex restrita; padrões inseguros ou inválidos não correspondem a nenhum host.", persist_state="page")
                            with db_ctx() as tags_conn:
                                current_inventory_ids = [int(row_m["id"]) for row_m in rows_m]
                                if current_inventory_ids:
                                    tag_rows = tags_conn.execute("SELECT DISTINCT tag FROM monitoring_host_tags WHERE machine_id IN (" + ",".join("%s" for _ in current_inventory_ids) + ") ORDER BY tag", current_inventory_ids).fetchall()
                                else:
                                    tag_rows = []
                            available_host_tags = [str(x["tag"]) for x in tag_rows]
                            selected_host_tags = st.multiselect("Tags (opcional; também inclui hosts futuros)", available_host_tags, default=[x for x in selected_rule.get("host_tags") or [] if x in available_host_tags], key=f"{rule_key}_tags", persist_state="page")
                            selected_host_id = 0
                            machine_labels[0]
                        else:
                            selected_client_labels = []
                            scoped_host_options = machine_options
                            target_choices: dict[str, tuple[str, int, str, str]] = {}
                            allowed_machine_ids = {int(value) for value in machine_options.values() if int(value)}
                            registered_agent_ids = {int(item.get("machine_id") or 0) for item in management_enriched}
                            for label, mid in machine_options.items():
                                if mid and int(mid) in registered_agent_ids:
                                    target_choices[f"agent:{mid}"] = (label, int(mid), "", "")
                            if r_scope == "snmp":
                                collector_names = {int(row_m["id"]): str(row_m["name"] or "") for row_m in rows_m}
                                for snmp_row in snmp_rows:
                                    collector_id = int(snmp_row.get("collector_machine_id") or 0)
                                    if collector_id not in allowed_machine_ids:
                                        continue
                                    target_name = str(snmp_row.get("target_name") or snmp_row.get("target_host") or "Dispositivo SNMP")
                                    target_host = str(snmp_row.get("target_host") or "")
                                    (collector_id, target_name.casefold(), target_host.casefold())
                                    target_choices[f"snmp:{collector_id}:{target_name.casefold()}:{target_host.casefold()}"] = (
                                        f"{target_name} ({target_host}) · SNMP via {collector_names.get(collector_id, 'coletor')}",
                                        collector_id, target_name, target_host,
                                    )
                            default_target_keys = []
                            old_machine_id = int(selected_rule.get("machine_id") or 0)
                            if old_machine_id:
                                default_target_keys = [key for key, value in target_choices.items() if value[1] == old_machine_id and key.startswith("agent:")]
                            selected_target_keys = r2.multiselect(
                                "Hosts/agentes e alvos SNMP (opcional)", list(target_choices), default=default_target_keys,
                                format_func=lambda key: target_choices[key][0], key=f"{rule_key}_target_hosts",
                                help="Selecione vários alvos. Alvos SNMP aparecem individualmente; o agente coletor não é listado como alvo SNMP.", persist_state="page",
                            )
                            selected_host_ids = {target_choices[key][1] for key in selected_target_keys if key.startswith("agent:")}
                            selected_snmp_targets = {
                                (target_choices[key][1], target_choices[key][2].casefold(), target_choices[key][3].casefold())
                                for key in selected_target_keys if key.startswith("snmp:")
                            }
                            selected_host_id = next(iter(selected_host_ids), 0) if len(selected_host_ids) == 1 and not selected_snmp_targets else 0
                            next((label for label, mid in machine_options.items() if mid == selected_host_id), machine_labels[0])
                            selected_host_labels, selected_client_labels, selected_host_tags, host_name_regex = [], [], [], ""
                        r_enabled = r3.checkbox("Regra ativa", value=bool(selected_rule.get("enabled", True)), key=f"{rule_key}_enabled", persist_state="page")
                        item_options: dict[str, str] = {}
                        if r_scope in ("item", "snmp"):
                            try:
                                # Reuse the exact discovery catalog used by the dashboard
                                # picker, rather than rebuilding a smaller parallel list.
                                with db_ctx() as conn:
                                    discovered_catalog = discover_client_monitoring_items(
                                        management_enriched, snmp_rows,
                                        main_conn=conn, fernet=get_fernet(),
                                    )
                                snmp_target_lookup = {
                                    (int(row.get("collector_machine_id") or 0), str(row.get("target_name") or "").casefold()): row
                                    for row in snmp_rows
                                }
                                item_options, item_storage_keys, stored_to_option = _build_notification_rule_item_options(
                                    discovered_catalog, r_scope, selected_host_id, snmp_target_lookup,
                                    selected_host_ids=selected_host_ids,
                                    selected_snmp_targets=selected_snmp_targets or None,
                                )
                            except Exception:
                                pass
                        saved_items = [str(x) for x in selected_rule.get("selected_items") or []]
                        item_widget_key = f"{rule_key}_{r_scope}_selected_items"
                        default_item_options = list(dict.fromkeys(
                            stored_to_option.get(value, value) for value in saved_items
                            if stored_to_option.get(value, value) in item_options
                        ))
                        if item_widget_key in st.session_state:
                            current_widget_items = st.session_state[item_widget_key]
                            if isinstance(current_widget_items, list):
                                st.session_state[item_widget_key] = list(dict.fromkeys(
                                    stored_to_option.get(value, value) for value in current_widget_items
                                    if stored_to_option.get(value, value) in item_options
                                ))
                        selected_items = st.multiselect(
                            "Itens monitorados incluídos nesta regra" if r_scope == "item" else "Objetos SNMP incluídos nesta regra",
                            options=list(item_options), default=default_item_options,
                            format_func=lambda value: item_options.get(value, value),
                            disabled=r_scope == "host" or not item_options, key=item_widget_key,
                            help="Você pode selecionar vários itens. A opção Todos os hosts combina os itens disponíveis em todos os hosts autorizados.", persist_state="page",
                        )
                        r_muted = st.checkbox("Silenciar os itens desta regra (sem gerar notificações)", value=bool(selected_rule.get("muted", False)), key=f"{rule_key}_muted", persist_state="page")
                        r_auto_ticket = st.checkbox(
                            "Pode abrir/fechar chamados para este host/item quando houver transição de estado",
                            value=bool(selected_rule.get("auto_ticket", False)), key=f"{rule_key}_auto_ticket",
                            help="Exige também que a integração automática global esteja habilitada. Abre em WARN/CRIT permitidos e fecha o chamado correlacionado quando o mesmo alvo volta a OK.", persist_state="page",
                        )
                        dependency_options = {
                            f"{candidate.get('name') or 'Regra'} · ID {candidate.get('id')}": str(candidate.get("id"))
                            for candidate in rule_list
                            if str(candidate.get("id") or "") != str(selected_rule.get("id") or "")
                        }
                        dependency_labels = st.multiselect(
                            "Suprimir esta regra enquanto alguma regra predecessora estiver em alerta",
                            options=list(dependency_options),
                            default=[label for label, dep_id in dependency_options.items() if dep_id in (selected_rule.get("depends_on") or [])],
                            key=f"{rule_key}_depends_on",
                            help="Use para dependências causais, por exemplo: suprima alertas de serviços enquanto o host estiver indisponível. Ciclos são descartados na validação do servidor.", persist_state="page",
                        )
                        modes = ["immediate", "count", "window", "count_window"]
                        mode_labels = {"immediate": "Imediato", "count": "Agrupar por quantidade", "window": "Agrupar durante janela de tempo", "count_window": "Agrupar por quantidade e tempo"}
                        current_mode = selected_rule.get("delivery_mode", "immediate")
                        r_mode = st.selectbox("Política de agrupamento de alertas", modes, index=modes.index(current_mode) if current_mode in modes else 0, format_func=lambda mode: mode_labels[mode], key=f"{rule_key}_mode", persist_state="page")
                        r5, r6 = st.columns(2)
                        r_count = r5.number_input("Quantidade máxima antes de enviar", min_value=2, max_value=500, value=int(selected_rule.get("batch_count", 5)), step=1, disabled=r_mode not in ("count", "count_window"), key=f"{rule_key}_count", persist_state="page")
                        r_window = r6.number_input("Janela (segundos)", min_value=5, max_value=3600, value=int(selected_rule.get("window_seconds", 60)), step=5, disabled=r_mode not in ("window", "count_window"), key=f"{rule_key}_window", persist_state="page")
                        r_flap = st.checkbox("Suprimir alertas enquanto o alvo estiver flapping", value=bool(selected_rule.get("suppress_flapping", False)), key=f"{rule_key}_flap", persist_state="page")
                        r7, r8 = st.columns(2)
                        r_flap_window = r7.number_input("Janela de flapping (s)", 30, 3600, int(selected_rule.get("flapping_window_seconds", 300)), step=30, disabled=not r_flap, key=f"{rule_key}_flap_window", persist_state="page")
                        r_flap_count = r8.number_input("Transições para detectar flapping", 3, 20, int(selected_rule.get("flapping_min_transitions", 4)), step=1, disabled=not r_flap, key=f"{rule_key}_flap_count", persist_state="page")
                        save_rule = st.button("Salvar regra", type="primary", key=f"{rule_key}_save", disabled=allowed_client_ids is not None and not scoped_machine_ids)
                        if save_rule:
                            selected_scope_machine_ids = (
                                [machine_options[label] for label in selected_host_labels]
                                if r_scope == "host"
                                else sorted(selected_host_ids | {mid for mid, _, _ in selected_snmp_targets or set()})
                            )
                            if allowed_client_ids is not None and selected_scope_machine_ids and not _machines_in_allowed_scope(db_ctx, selected_scope_machine_ids, allowed_client_ids):
                                st.error("Selecione um host pertencente ao escopo de clientes autorizado.")
                            elif r_scope in ("item", "snmp") and not selected_items:
                                st.error("Selecione pelo menos um item monitorado para esta regra.")
                            else:
                                updated_rule = {
                                    "id": str(selected_rule.get("id") or ""),
                                    "name": r_name.strip() or ("Regra de notificação por item" if r_scope != "host" else "Regra de notificação por host"),
                                    "enabled": r_enabled, "auto_ticket": r_auto_ticket, "scope": r_scope, "machine_id": selected_host_id,
                                    "host_ids": [machine_options[label] for label in selected_host_labels],
                                    "client_ids": [int(row_m["client_id"]) for row_m in rows_m if str(row_m["client_label"] or "") in selected_client_labels],
                                    "scope_client_ids": sorted({int(cid) for cid in allowed_client_ids or []}) if allowed_client_ids is not None else [],
                                    "client_labels": list(selected_client_labels), "host_tags": list(selected_host_tags),
                                    "host_name_regex": host_name_regex.strip(),
                                    "selected_items": list(dict.fromkeys(
                                        stored_key
                                        for option_key in selected_items
                                        for stored_key in item_storage_keys.get(option_key, [option_key])
                                    )) if r_scope in ("item", "snmp") else [],
                                    "service_name": "", "muted": r_muted, "delivery_mode": r_mode,
                                    "depends_on": [dependency_options[label] for label in dependency_labels],
                                    "batch_count": int(r_count), "window_seconds": int(r_window),
                                    "suppress_flapping": r_flap, "flapping_window_seconds": int(r_flap_window),
                                    "flapping_min_transitions": int(r_flap_count),
                                }
                                existing_short_ids = {str(rule.get("id") or "") for rule in all_rule_list if rule is not selected_rule}
                                if not re.fullmatch(r"\d{5}", updated_rule["id"]) or updated_rule["id"] in existing_short_ids:
                                    candidate_ids = {str(rule.get("id") or "") for rule in all_rule_list}
                                    updated_rule["id"] = ""
                                    for _ in range(1000):
                                        candidate = f"{secrets.randbelow(90000) + 10000:05d}"
                                        if candidate not in candidate_ids:
                                            updated_rule["id"] = candidate
                                            break
                                    if not updated_rule["id"]:
                                        st.error("Não foi possível gerar um ID único para a regra. Tente novamente.")
                                        st.stop()
                                original_rule_id = str(selected_rule.get("id") or "")
                                rules_saved = hidden_rule_list + [r for r in rule_list if str(r.get("id") or "") != original_rule_id] + [updated_rule]
                                with db_ctx() as conn:
                                    save_monitoring_alert_config(conn, fernet_al, {**al_cfg, "notification_rules": rules_saved})
                                audit_event("UPSERT_MONITORING_NOTIFICATION_RULE", "integration", updated_rule["id"], {"scope": r_scope, "machine_id": updated_rule["machine_id"], "selected_items": len(updated_rule["selected_items"]), "delivery_mode": r_mode, "muted": r_muted})
                                st.success("Regra salva cifrada com a configuração de alertas.")
                                st.rerun()
                        if rule_list:
                            delete_options = {f"{r.get('name') or 'Regra'} · ID {r.get('id')}": str(r.get("id")) for r in rule_list}
                            rules_to_delete = st.multiselect("Selecionar regras para exclusão", list(delete_options), key="mon_notification_rules_delete_selection", persist_state="page")
                            confirm_rule_delete = st.checkbox("Confirmo a exclusão permanente das regras selecionadas", key="confirm_mon_notification_rules_delete", persist_state="page")
                            if st.button("Excluir regras selecionadas", key="mon_notification_rules_delete_button", disabled=not (rules_to_delete and confirm_rule_delete)):
                                delete_ids = {delete_options[label] for label in rules_to_delete}
                                rules_saved = hidden_rule_list + [r for r in rule_list if str(r.get("id")) not in delete_ids]
                                with db_ctx() as conn:
                                    save_monitoring_alert_config(conn, fernet_al, {**al_cfg, "notification_rules": rules_saved})
                                audit_event("DELETE_MONITORING_NOTIFICATION_RULES", "integration", ",".join(sorted(delete_ids)), {"count": len(delete_ids)})
                                st.success(f"{len(delete_ids)} regra(s) excluída(s).")
                                st.rerun()
                        if rule_list:
                            host_name_by_id = {int(row_m["id"]): str(row_m["name"] or "") for row_m in rows_m}
                            current_host_tags: dict[int, set[str]] = {}
                            inventory_ids = [int(row_m["id"]) for row_m in rows_m]
                            if inventory_ids:
                                with db_ctx() as tags_conn:
                                    marks = ",".join("%s" for _ in inventory_ids)
                                    for tag_row in tags_conn.execute(f"SELECT machine_id,tag FROM monitoring_host_tags WHERE machine_id IN ({marks})", inventory_ids).fetchall():
                                        current_host_tags.setdefault(int(tag_row["machine_id"]), set()).add(str(tag_row["tag"]).casefold())
                            rule_table_rows = []
                            for r in rule_list:
                                scope = r.get("scope")
                                affected_names: list[str] = []
                                if scope == "host":
                                    selected_host_ids = {int(mid) for mid in r.get("host_ids") or []}
                                    if int(r.get("machine_id") or 0):
                                        selected_host_ids.add(int(r["machine_id"]))
                                    selected_client_ids = {int(cid) for cid in r.get("client_ids") or []}
                                    wanted_tags = {str(tag).casefold() for tag in r.get("host_tags") or []}
                                    regex_text = str(r.get("host_name_regex") or "")
                                    try:
                                        name_regex = re.compile(regex_text, re.IGNORECASE) if regex_text and regex_text != "(?!)" else None
                                    except re.error:
                                        name_regex = None
                                    no_filters = not (selected_host_ids or selected_client_ids or wanted_tags or regex_text)
                                    for row_m in rows_m:
                                        mid = int(row_m["id"])
                                        text = " ".join(str(row_m.get(key) or "") for key in ("name", "hostname", "category", "operating_system"))
                                        if no_filters or mid in selected_host_ids or int(row_m["client_id"]) in selected_client_ids or bool(wanted_tags & current_host_tags.get(mid, set())) or bool(name_regex and name_regex.search(text)):
                                            affected_names.append(str(row_m.get("name") or ""))
                                elif int(r.get("machine_id") or 0) in host_name_by_id:
                                    affected_names = [host_name_by_id[int(r["machine_id"])]]
                                names_display = ", ".join(affected_names[:8]) or "Nenhum host atual"
                                if len(affected_names) > 8:
                                    names_display += f" … (+{len(affected_names) - 8}; detalhes abaixo)"
                                rule_table_rows.append({
                                    "Regra": f"{r.get('name')} · ID {r.get('id')}",
                                    "Escopo": {"host": "Host", "service": "Item monitorado", "item": "Item monitorado", "snmp": "SNMP"}.get(scope, scope),
                                    "Hosts afetados": names_display,
                                    "Itens": ", ".join(r.get("selected_items") or ([f"service|{r.get('service_name')}" ] if r.get("service_name") else [])) or "Todos",
                                    "Agrupamento": {"immediate": "Imediato", "count": f"Por quantidade: {r.get('batch_count')}", "window": f"Janela: {r.get('window_seconds')}s", "count_window": f"{r.get('batch_count')} itens ou {r.get('window_seconds')}s"}.get(r.get("delivery_mode"), "Imediato"),
                                    "Silenciada": "Sim" if r.get("muted") else "Não",
                                    "Flapping": "Suprimir" if r.get("suppress_flapping") else "Não",
                                    "Ativa": "Sim" if r.get("enabled") else "Não",
                                })
                            st.dataframe(rule_table_rows, width="stretch", hide_index=True)
                            for saved_rule in rule_list:
                                if saved_rule.get("scope") != "host":
                                    continue
                                host_ids = {int(x) for x in saved_rule.get("host_ids") or []}
                                legacy_host_id = int(saved_rule.get("machine_id") or 0)
                                if legacy_host_id:
                                    host_ids.add(legacy_host_id)
                                client_ids = {int(x) for x in saved_rule.get("client_ids") or []}
                                wanted_tags = {str(x).casefold() for x in saved_rule.get("host_tags") or []}
                                host_regex = str(saved_rule.get("host_name_regex") or "")
                                has_filter = bool(host_ids or client_ids or wanted_tags or host_regex)
                                if not has_filter:
                                    continue
                                try:
                                    compiled_host_regex = re.compile(host_regex, re.IGNORECASE) if host_regex and host_regex != "(?!)" else None
                                except re.error:
                                    compiled_host_regex = None
                                affected_hosts = []
                                for inventory_row in rows_m:
                                    mid = int(inventory_row["id"])
                                    host_text = " ".join(str(inventory_row.get(key) or "") for key in ("name", "hostname", "category", "operating_system"))
                                    matches = (mid in host_ids or int(inventory_row["client_id"]) in client_ids
                                               or bool(wanted_tags & current_host_tags.get(mid, set()))
                                               or bool(compiled_host_regex and compiled_host_regex.search(host_text)))
                                    if matches:
                                        affected_hosts.append({"Cliente": inventory_row["client_label"], "Host": inventory_row["name"], "Hostname": inventory_row["hostname"] or "—", "Tags": ", ".join(sorted(current_host_tags.get(mid, set()))) or "—"})
                                label = f"Hosts afetados por {saved_rule.get('name') or 'regra'} · {len(affected_hosts)} atualmente"
                                with st.expander(label, expanded=False):
                                    if affected_hosts:
                                        st.dataframe(affected_hosts, width="stretch", hide_index=True)
                                    else:
                                        st.caption("Nenhum host atual corresponde. Hosts futuros serão incluídos quando receberem uma das tags/identidades configuradas.")
                                    if wanted_tags:
                                        st.caption("Regra dinâmica por tags: novos hosts com " + ", ".join(sorted(wanted_tags)) + " também serão afetados.")


            if is_admin_user and MON_ADMIN_GROUP_SECURITY in mon_adm_groups and _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_SECURITY]):
                st.caption(
                    'Varredura SCA (avaliação de segurança) dos agentes: ativação, catálogos e horário de coleta.'
                )
                render_sca_admin_panel(
                    st, db_ctx=db_ctx, db_path=db_path, get_fernet=get_fernet,
                    audit_event=audit_event, user=user, is_admin=bool(is_admin_user),
                    allowed_client_ids=allowed_client_ids,
                )

    if MON_MAIN_TAB_MAINTENANCE in main_tabs and _tab_is_open(main_tabs[MON_MAIN_TAB_MAINTENANCE]):
        render_maintenance_tab(
            st, db_path=db_path, scoped_clients=scoped_clients, scoped_enriched=scoped_enriched,
            user=user, can_edit=bool(can_edit_monitoring or is_admin_user), is_admin=bool(is_admin_user),
            db_ctx=db_ctx, snmp_rows=snmp_rows,
        )

    if show_reports_tab and MON_MAIN_TAB_REPORTS in main_tabs:
        if _tab_is_open(main_tabs[MON_MAIN_TAB_REPORTS]):
            render_monitoring_reports_ui(
                st,
                enriched=scoped_enriched,
                snmp_rows=scoped_snmp,
                clients=scoped_clients,
                company_label=company_label,
                db_path=db_path,
                build_report_pdf_fn=build_report_pdf_fn,
                audit_event=audit_event,
                report_company_name=report_company_name,
                report_logo_bytes=report_logo_bytes,
                custom_report_title=custom_report_title,
                key_prefix="mon_tab_rep",
                db_ctx=db_ctx,
            )
            st.divider()
            render_sla_report(
                st, db_ctx=db_ctx, db_path=db_path, scoped_enriched=scoped_enriched,
                scoped_clients=scoped_clients, palette=palette,
                report_company_name=report_company_name, report_logo_bytes=report_logo_bytes,
            )

    if show_agents_tab and MON_ADMIN_TAB_DOWNLOADS in admin_tabs:
        if _tab_is_open(admin_tabs[MON_ADMIN_TAB_DOWNLOADS]):
            render_agent_downloads_ui(st)
