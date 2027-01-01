# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Interface Streamlit da Avaliação de Segurança (SCA · CIS Benchmark Nível 1)."""

from __future__ import annotations

import json
from datetime import UTC
from typing import Any

import security_sca as sca

from server_time import format_server_datetime, parse_timestamp, server_now

FREQUENCY_LABELS = {
    1: "1 vez por dia (padrão · menor custo)",
    2: "2 vezes por dia (a cada 12 h)",
    3: "3 vezes por dia (a cada 8 h)",
    4: "4 vezes por dia (a cada 6 h)",
    6: "6 vezes por dia (a cada 4 h)",
}
FREQUENCY_COST = {
    1: ("~1 a 2 s de CPU/dia", "~30 s de CPU/mês"),
    2: ("~2 a 4 s de CPU/dia", "~1 min de CPU/mês"),
    3: ("~3 a 6 s de CPU/dia", "~1,5 min de CPU/mês"),
    4: ("~4 a 8 s de CPU/dia", "~2 min de CPU/mês"),
    6: ("~6 a 12 s de CPU/dia", "~3 min de CPU/mês"),
}
FREQUENCY_NOTES = {
    1: "Recomendado: suficiente para CIS Nível 1 e auditoria; quase imperceptível.",
    2: "Bom para máquinas expostas à internet (servidores de borda).",
    3: "Para ambientes com mudanças frequentes de configuração.",
    4: "Intervalos de 6 horas; indicado para servidores críticos (BD/domínio/web).",
    6: "Intervalos de 4 horas; reserve para hosts críticos que precisem de atualização mais frequente.",
}


def _stamp_now() -> str:
    return server_now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt(value: Any) -> str:
    return format_server_datetime(value) if value else "—"


def _short_stamp(value: Any) -> str:
    """Compact DD/MM HH:MM (server timezone) so the Streamlit metric is never truncated."""
    parsed = parse_timestamp(value)
    return parsed.astimezone().strftime("%d/%m %H:%M") if parsed else "—"


def _actor(user: Any) -> str:
    try:
        return str((user or {}).get("username") or "")
    except AttributeError:
        return ""


def _safe_audit(audit_event, action: str, entity: str, entity_id: Any, details: dict | None = None) -> None:
    try:
        if callable(audit_event):
            audit_event(action, entity, entity_id, details or {})
    except Exception:
        pass


def save_sca_settings(db_ctx, get_fernet, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
    settings = sca.normalize_sca_settings(payload)
    encrypted = get_fernet().encrypt(json.dumps(settings, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    with db_ctx() as conn:
        conn.execute(
            "INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s) "
            "ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,"
            "updated_at=excluded.updated_at,updated_by=excluded.updated_by",
            (sca.SCA_SETTING_KEY, encrypted, _stamp_now(), actor[:100]),
        )
    return settings


def save_sca_override(db_ctx, *, scope_type: str, scope_id: int, rule_id: str, disabled: bool, on_fail: str, actor: str) -> bool:
    if scope_type not in ("client", "machine"):
        raise ValueError("Escopo SCA inválido.")
    rid = sca.valid_rule_id(rule_id)
    if not rid:
        raise ValueError("Regra SCA inválida.")
    on_fail = str(on_fail or "").upper()
    if on_fail not in ("", "CRIT", "WARN"):
        raise ValueError("Estado em falha inválido.")
    with db_ctx() as conn:
        if not disabled and not on_fail:
            conn.execute(
                "DELETE FROM sca_overrides WHERE scope_type=%s AND scope_id=%s AND rule_id=%s",
                (scope_type, int(scope_id), rid),
            )
            return True
        conn.execute(
            "INSERT INTO sca_overrides(scope_type,scope_id,rule_id,disabled,on_fail,updated_by,updated_at) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(scope_type,scope_id,rule_id) DO UPDATE SET "
            "disabled=excluded.disabled,on_fail=excluded.on_fail,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (scope_type, int(scope_id), rid, 1 if disabled else 0, on_fail, actor[:100], _stamp_now()),
        )
    return True


def set_sca_exception_status(db_ctx, exception_id: int, status: str, *, actor: str) -> bool:
    if status not in ("active", "disabled", "obsolete"):
        raise ValueError("Situação inválida.")
    with db_ctx() as conn:
        cur = conn.execute(
            "UPDATE sca_exceptions SET status=%s, created_by=CASE WHEN source='manual' THEN created_by ELSE created_by END, "
            "obsolete_at=CASE WHEN %s='obsolete' THEN %s ELSE '' END WHERE id=%s",
            (status, status, _stamp_now(), int(exception_id)),
        )
    return cur.rowcount > 0


def create_manual_exception(db_ctx, *, machine_id: int, rule_id: str, label: str, reason: str, actor: str) -> bool:
    rid = sca.valid_rule_id(rule_id)
    if not rid or not str(label or "").strip():
        raise ValueError("Regra e valor observado são obrigatórios.")
    key = sca._label_key(str(label).strip())
    stamp = _stamp_now()
    with db_ctx() as conn:
        conn.execute(
            "INSERT INTO sca_exceptions(machine_id,rule_id,value_key,label,source,status,reason,created_by,created_at,last_seen_at) "
            "VALUES(%s,%s,%s,%s,'manual','active',%s,%s,%s,%s) ON CONFLICT(machine_id,rule_id,value_key,source) "
            "DO UPDATE SET status='active', reason=excluded.reason, obsolete_at=''",
            (int(machine_id), rid, key, str(label).strip()[:160], str(reason or "")[:300], actor[:100], stamp, stamp),
        )
    return True


def delete_sca_exception(db_ctx, exception_id: int) -> bool:
    with db_ctx() as conn:
        cur = conn.execute("DELETE FROM sca_exceptions WHERE id=%s", (int(exception_id),))
    return cur.rowcount > 0


def _machine_choices(db_ctx, allowed_client_ids) -> dict[int, str]:
    """Máquinas monitoradas no escopo do usuário (agente ou SNMP)."""
    from telemetry import list_monitored_machines
    try:
        with db_ctx() as conn:
            rows = list_monitored_machines(conn, allowed_client_ids=sorted(allowed_client_ids) if allowed_client_ids else None)
    except Exception:
        return {}
    return {
        int(row["machine_id"]): f"{row.get('client_label') or 'Cliente'} · {row['machine_name']}"
        for row in rows if row.get("monitoring_mode") == "agent"
    }


# --------------------------------------------------------------------------- painel administrativo

def render_sca_admin_panel(st, *, db_ctx, db_path, get_fernet, audit_event, user, is_admin: bool, allowed_client_ids=None) -> None:
    """Aba 'Agentes, Chaves e SNMP': configuração global, perfis, catálogos, conformidade, vulnerabilidades e exceções."""
    import sca_ui_catalog as ui_catalog

    with st.expander("Avaliação de Segurança (SCA · CIS, SSG, STIG e vulnerabilidades)", expanded=False):
        try:
            with db_ctx() as conn:
                settings = sca.load_sca_settings(conn, get_fernet())
                profiles = ui_catalog.available_profiles(conn)
        except Exception:
            settings = sca.normalize_sca_settings({})
            profiles = []
        chosen = ui_catalog.selected_profiles(settings, profiles)
        state = "ATIVA" if settings["enabled"] else "DESATIVADA"
        labels = ", ".join(sca.profile_label(profile) for profile in chosen) or "—"
        vuln_state = " · vulnerabilidades (CVE) ativas" if settings["vuln_enabled"] else ""
        window_state = f" · janela {sca.window_label(settings)}" if sca.sca_window(settings) else ""
        st.caption(
            "O agente executa localmente, somente leitura, os catálogos selecionados e envia o resultado pela telemetria "
            f"criptografada. Perfis: **{labels}**{vuln_state}{window_state}. Situação atual: **{state}**."
        )
        tabs = st.tabs([
            "Geral", "Perfis de verificação", "Catálogos e atualizações", "Conformidade (CIS Controls v8)",
            "Vulnerabilidades (CVE)", "Exceções e ajustes",
        ])
        with tabs[0]:
            _render_general_tab(st, db_ctx=db_ctx, db_path=db_path, get_fernet=get_fernet, settings=settings,
                                audit_event=audit_event, user=user, is_admin=is_admin,
                                allowed_client_ids=allowed_client_ids, chosen=chosen)
        with tabs[1]:
            ui_catalog.render_profiles_tab(st, db_ctx=db_ctx, get_fernet=get_fernet, settings=settings, user=user,
                                           audit_event=audit_event, is_admin=is_admin)
        with tabs[2]:
            ui_catalog.render_catalog_tab(st, db_ctx=db_ctx, get_fernet=get_fernet, settings=settings, user=user,
                                          audit_event=audit_event, is_admin=is_admin)
        with tabs[3]:
            ui_catalog.render_compliance_tab(st, db_ctx=db_ctx, db_path=db_path, allowed_client_ids=allowed_client_ids,
                                             is_admin=is_admin)
        with tabs[4]:
            ui_catalog.render_vuln_tab(st, db_ctx=db_ctx, db_path=db_path, get_fernet=get_fernet, settings=settings,
                                       user=user, audit_event=audit_event, is_admin=is_admin,
                                       allowed_client_ids=allowed_client_ids)
        with tabs[5]:
            if is_admin:
                _render_exceptions_admin(st, db_ctx, allowed_client_ids, audit_event, user)
                _render_overrides_admin(st, db_ctx, allowed_client_ids, audit_event, user, get_fernet)
            else:
                st.caption("Exceções e ajustes de regras são administrados pelo administrador.")


def _render_general_tab(st, *, db_ctx, db_path, get_fernet, settings, audit_event, user, is_admin: bool,
                        allowed_client_ids, chosen) -> None:
    import sca_ui_catalog as ui_catalog

    if is_admin:
        # Janela horária fora do formulário: o toggle libera os horários na hora,
        # sem esperar o clique em "Salvar configuração SCA".
        w1, w2, w3 = st.columns([1.6, 1, 1])
        window_enabled = w1.toggle(
            "Definir janela preferida para a primeira execução",
            value=bool(settings.get("window_enabled")),
            key="sca_cfg_window_enabled",
            help="Horário local de cada máquina (fuso do próprio host). Ex.: 01:00 às 05:00 define o horário "
                 "preferido da primeira execução. As execuções seguintes seguem intervalos iguais ao longo de 24 h, "
                 "mesmo que caiam fora da janela. Fim menor que o "
                 "início atravessa a meia-noite (ex.: 22:00 às 06:00). Vale para o SCA e para o inventário de CVE.",
        )
        hour_options = list(range(24))
        window_start = w2.selectbox(
            "Início da janela", hour_options,
            index=hour_options.index(int(settings.get("window_start", 1))),
            format_func=lambda h: f"{h:02d}:00", key="sca_cfg_window_start",
            disabled=not window_enabled, persist_state="page",
        )
        window_end = w3.selectbox(
            "Fim da janela", hour_options,
            index=hour_options.index(int(settings.get("window_end", 5))),
            format_func=lambda h: f"{h:02d}:00", key="sca_cfg_window_end",
            disabled=not window_enabled, persist_state="page",
        )
        if window_enabled and int(window_start) == int(window_end):
            st.warning("Início e fim iguais desligam a janela: a coleta vale para qualquer horário.")
        elif window_enabled:
            st.caption(f"Janela ativa: **{sca.window_label({'window_enabled': True, 'window_start': window_start, 'window_end': window_end})}** "
                       "no horário local de cada máquina. Se ainda não houver coleta, a primeira aguarda a próxima "
                       "abertura da janela. Depois, as execuções seguem "
                       "intervalos iguais e podem ocorrer fora dela. "
                       "Clique em **Salvar configuração SCA** para enviar aos agentes.")
        else:
            st.caption("Janela desligada: cada agente coleta no horário em que completou o intervalo desde a última execução.")

        with st.form("sca_settings_form", clear_on_submit=False):
            c1, c2 = st.columns([1.2, 2])
            enabled = c1.toggle("Ativar a avaliação SCA nos agentes", value=bool(settings["enabled"]), key="sca_cfg_enabled")
            runs = c2.selectbox(
                "Execuções por dia", [1, 2, 3, 4, 6],
                index=[1, 2, 3, 4, 6].index(int(settings["runs_per_day"])),
                format_func=lambda n: FREQUENCY_LABELS[int(n)], key="sca_cfg_runs", persist_state="page",
            )
            cpu_day, cpu_month = FREQUENCY_COST[int(runs)]
            st.caption(f"Custo estimado por máquina: **{cpu_day}** ({cpu_month}) com o CIS Nível 1; "
                       f"{FREQUENCY_NOTES[int(runs)]} Com mais perfis: {ui_catalog.cost_label(chosen, int(runs))}.")
            c3, c4, c5 = st.columns(3)
            learning = c3.toggle("Aprender comportamento (reduzir falsos positivos)", value=bool(settings["learning_enabled"]), key="sca_cfg_learning")
            min_runs = c4.number_input("Execuções consecutivas para aprender", min_value=2, max_value=10, value=int(settings["learning_min_runs"]), step=1, key="sca_cfg_min_runs", persist_state="page")
            max_days = c5.number_input("Manter observação por (dias)", min_value=1, max_value=60, value=int(settings["learning_max_days"]), step=1, key="sca_cfg_max_days", persist_state="page")
            c6, c7, c8, c9 = st.columns(4)
            os_linux = c6.checkbox("Avaliar máquinas Linux", value=bool(settings["os_enabled"]["linux"]), key="sca_cfg_linux", persist_state="page")
            os_windows = c7.checkbox("Avaliar máquinas Windows", value=bool(settings["os_enabled"]["windows"]), key="sca_cfg_windows", persist_state="page")
            elevate = c8.checkbox(
                "Falhas elevam o estado da máquina", value=bool(settings["elevate_overall"]), key="sca_cfg_elevate",
                help="Vale para todas as máquinas. Cada host pode ser excluído individualmente no painel do agente "
                     "('Não considerar resultados SCA na saúde do host').", persist_state="page",
            )
            notify = c9.checkbox("Notificar e abrir chamados", value=bool(settings["notify"]), key="sca_cfg_notify", persist_state="page")
            c10, _c11 = st.columns([1, 3])
            stale = c10.number_input("Resultado desatualizado após (horas)", min_value=6, max_value=168, value=int(settings["stale_hours"]), step=6, key="sca_cfg_stale", persist_state="page")
            saved = st.form_submit_button("Salvar configuração SCA", type="primary", width="content")
        if saved:
            try:
                save_sca_settings(db_ctx, get_fernet, {
                    **settings,
                    "enabled": enabled, "runs_per_day": int(runs), "learning_enabled": learning,
                    "learning_min_runs": int(min_runs), "learning_max_days": int(max_days),
                    "stale_hours": int(stale), "elevate_overall": elevate, "notify": notify,
                    "os_enabled": {"linux": os_linux, "windows": os_windows},
                    "window_enabled": bool(window_enabled), "window_start": int(window_start),
                    "window_end": int(window_end),
                }, actor=_actor(user))
                _safe_audit(audit_event, "UPDATE_SCA_SETTINGS", "integration_settings", "sca_settings",
                            {"enabled": enabled, "runs_per_day": int(runs), "learning": learning,
                             "window": sca.window_label({"window_enabled": window_enabled, "window_start": window_start,
                                                         "window_end": window_end})})
                st.success("Configuração salva. Os agentes recebem a nova política na próxima telemetria.")
                st.rerun()
            except Exception as exc:
                st.error(f"Não foi possível salvar a configuração SCA: {exc}")
    st.markdown("**Pontuação por máquina (última execução)**")
    try:
        from telemetry import open_telemetry_db
        with open_telemetry_db(db_path) as tconn:
            scores = sca.sca_machine_scores(tconn)
    except Exception:
        scores = {}
    if not scores:
        st.info("Nenhuma máquina enviou resultado SCA ainda.")
        return
    names = _machine_choices(db_ctx, allowed_client_ids)
    rows = []
    for mid, row in sorted(scores.items()):
        rows.append({
            "Máquina": names.get(int(mid), f"ID {mid}"),
            "Pontuação": f"{int(row.get('score') or 0)}%",
            "Geral": row.get("overall") or "—",
            "OK": int(row.get("pass_count") or 0),
            "Falhas": int(row.get("fail_count") or 0),
            "Desconhecidas": int(row.get("unknown_count") or 0),
            "Duração": f"{int(row.get('duration_ms') or 0) / 1000:.1f} s",
            "Avaliada em": _fmt(row.get("evaluated_at")),
        })
    st.dataframe(rows, width="stretch", hide_index=True)


def _render_exceptions_admin(st, db_ctx, allowed_client_ids, audit_event, user) -> None:
    with st.expander("Exceções e aprendizado (falsos positivos)", expanded=False):
        st.caption(
            "**Aprendidas**: valores observados em execuções consecutivas (ex.: porta de aplicativo legitimamente "
            "exposta, conta administrativa corporativa). **Manuais**: aceites justificados pelo administrador. "
            "Exceções ativas deixam o item em OK; quando o valor deixa de aparecer, a exceção aprendida é marcada como obsoleta."
        )
        names = _machine_choices(db_ctx, allowed_client_ids)
        scope_ids = sorted(names) or [-1]
        with db_ctx() as conn:
            exc_rows = [dict(r) for r in conn.execute(
                "SELECT id, machine_id, rule_id, label, source, status, reason, created_by, created_at, last_seen_at "
                "FROM sca_exceptions WHERE machine_id IN (" + ",".join("%s" for _ in scope_ids) + ") "
                "ORDER BY status, machine_id, rule_id LIMIT 500", tuple(scope_ids),
            ).fetchall()]
        if not exc_rows:
            st.info("Nenhuma exceção registrada.")
            return
        for row in exc_rows:
            row["Máquina"] = names.get(int(row["machine_id"]), f"ID {row['machine_id']}")
            row["Regra"] = row["rule_id"]
            row["Valor aceito"] = row.get("label") or "—"
            row["Origem"] = "Aprendida" if row["source"] == "learned" else "Manual"
            row["Situação"] = {"active": "Ativa", "disabled": "Desativada", "obsolete": "Obsoleta"}.get(row["status"], row["status"])
            row["Visto por último"] = _fmt(row.get("last_seen_at"))
        st.dataframe(
            [{k: row[k] for k in ("Máquina", "Regra", "Valor aceito", "Origem", "Situação", "Visto por último")} for row in exc_rows],
            width="stretch", hide_index=True,
        )
        options = {int(row["id"]): f"#{row['id']} · {row['Máquina']} · {row['rule_id']} · {row['Valor aceito']}" for row in exc_rows}
        col_sel, col_act, _col_btn = st.columns([3, 1.4, 1], vertical_alignment="bottom")
        exc_id = col_sel.selectbox("Exceção", list(options), format_func=lambda i: options[int(i)], key="sca_exc_select", persist_state="page")
        new_status = col_act.selectbox("Nova situação", ["active", "disabled", "obsolete"], index=1,
                                       format_func=lambda s: {"active": "Reativar", "disabled": "Desativar", "obsolete": "Marcar obsoleta"}[s],
                                       key="sca_exc_status", persist_state="page")
        col_del, _col_gap, col_apply = st.columns([3, 1.4, 1], vertical_alignment="bottom")
        if col_apply.button("Aplicar", key="sca_exc_apply", type="primary", width="stretch"):
            set_sca_exception_status(db_ctx, int(exc_id), new_status, actor=_actor(user))
            _safe_audit(audit_event, "UPDATE_SCA_EXCEPTION", "sca_exceptions", int(exc_id), {"status": new_status})
            st.success("Exceção atualizada.")
            st.rerun()
        if col_del.button("Remover exceção selecionada", key="sca_exc_delete"):
            delete_sca_exception(db_ctx, int(exc_id))
            _safe_audit(audit_event, "DELETE_SCA_EXCEPTION", "sca_exceptions", int(exc_id), {})
            st.success("Exceção removida.")
            st.rerun()


def _load_machine_os(conn: Any, machine_id: int) -> dict[str, str] | None:
    """SO do agente (quando a coluna existe) e SO cadastrado da máquina."""
    has_column = conn.execute(
        "SELECT 1 FROM information_schema.columns WHERE table_schema='app' AND table_name='machines' AND column_name='agent_os'"
    ).fetchone()
    if has_column:
        row = conn.execute("SELECT operating_system, agent_os FROM machines WHERE id=%s", (int(machine_id),)).fetchone()
    else:
        row = conn.execute("SELECT operating_system FROM machines WHERE id=%s", (int(machine_id),)).fetchone()
    if not row:
        return None
    row = dict(row)
    return {"operating_system": str(row.get("operating_system") or ""), "agent_os": str(row.get("agent_os") or "")}


def _machine_os_key(agent_os_value: Any, operating_system: Any = "") -> str:
    """'linux'/'windows' do agente; fallback pelo SO cadastrado na máquina."""
    agent_os = str(agent_os_value or "").strip().lower()
    if agent_os in ("linux", "windows"):
        return agent_os
    text = str(operating_system or "").lower()
    if "win" in text:
        return "windows"
    if text:
        return "linux"
    return ""


def _render_overrides_admin(st, db_ctx, allowed_client_ids, audit_event, user, get_fernet=None) -> None:
    with st.expander("Ajustar regras por máquina (desativar ou trocar o estado em falha)", expanded=False):
        st.caption("Somente as regras dos perfis ativos (CIS, SSG, STIG…) podem ser ajustadas. O ajuste vale para a máquina e é enviado ao agente na próxima telemetria.")
        names = _machine_choices(db_ctx, allowed_client_ids)
        if not names:
            st.info("Nenhuma máquina monitorada com agente.")
            return
        mid = st.selectbox("Máquina", list(names), format_func=lambda m: names[int(m)], key="sca_ov_machine", persist_state="page")
        with db_ctx() as conn:
            machine = _load_machine_os(conn, int(mid))
            if not machine:
                st.warning("Máquina não encontrada.")
                return
            overrides = {
                str(r["rule_id"]): dict(r) for r in conn.execute(
                    "SELECT scope_type, rule_id, disabled, on_fail FROM sca_overrides WHERE scope_type='machine' AND scope_id=%s",
                    (int(mid),),
                ).fetchall()
            }
            os_key = _machine_os_key(machine["agent_os"], machine["operating_system"])
            if not os_key:
                st.info("Máquina sem perfil SCA (SO Linux ou Windows com agente).")
                return
            try:
                cfg = sca.load_sca_settings(conn, get_fernet())
                profiles = sca.effective_profiles(conn, cfg, os_key, sca._machine_category(conn, int(mid)))
            except Exception as exc:
                st.warning(f"Não foi possível carregar os perfis SCA: {exc}")
                return
        if not profiles:
            st.info("Nenhum perfil SCA ativo se aplica a esta máquina (veja 'Perfis de verificação').")
            return
        rows = []
        by_id = {}
        multi = len(profiles) > 1
        for profile in profiles:
            label = sca.profile_label(profile)
            for rule in profile["rules"]:
                if rule["id"] in by_id:
                    continue
                ov = overrides.get(rule["id"]) or {}
                by_id[rule["id"]] = rule
                rows.append({
                    "id": rule["id"], "Perfil": label if multi else "—",
                    "Regra": f"{rule['cis']} · {rule['title']}",
                "Ativa": not int(ov.get("disabled") or 0),
                "Estado em falha": (ov.get("on_fail") or rule["on_fail"]),
                "Aprendível": bool(rule["learnable"]),
            })
        edited = st.data_editor(
            rows, width="stretch", hide_index=True, key=f"sca_ov_editor_{int(mid)}",
            column_config={
                "id": None,
                "Ativa": st.column_config.CheckboxColumn("Ativa"),
                "Estado em falha": st.column_config.SelectboxColumn("Estado em falha", options=["CRIT", "WARN"], required=True),
                "Aprendível": st.column_config.CheckboxColumn("Aprendível", disabled=True),
            },
            disabled=["Regra", "Perfil", "Aprendível"],
        )
        if st.button("Salvar ajustes desta máquina", key="sca_ov_save", type="primary", width="content"):
            changed = 0
            for row in edited:
                rule = by_id.get(row.get("id"))
                if not rule:
                    continue
                active = bool(row.get("Ativa"))
                on_fail = str(row.get("Estado em falha") or "").upper()
                on_fail = "" if on_fail == rule["on_fail"] else on_fail
                before = overrides.get(rule["id"]) or {}
                if active and not on_fail and not before:
                    continue
                if (not active) == bool(before) and int(before.get("disabled") or 0) == (0 if active else 1) and (before.get("on_fail") or "") == on_fail:
                    continue
                save_sca_override(db_ctx, scope_type="machine", scope_id=int(mid), rule_id=rule["id"],
                                  disabled=not active, on_fail=on_fail, actor=_actor(user))
                changed += 1
            _safe_audit(audit_event, "UPDATE_SCA_OVERRIDES", "sca_overrides", int(mid), {"changed": changed})
            st.success(f"{changed} ajuste(s) salvo(s)." if changed else "Nenhuma alteração para salvar.")


# --------------------------------------------------------------------------- painel da máquina

def _render_vuln_section(st, *, db_path, machine_id: int, user=None, can_edit: bool = False, audit_event=None) -> None:
    """Expander com o resultado da varredura de vulnerabilidades (OSV) desta máquina; nunca levanta."""
    try:
        import sca_ui_catalog as ui_catalog
        overview = ui_catalog.vuln_overview_for(db_path, machine_id)
    except Exception:
        overview = None
    if not overview:
        return
    caption = ui_catalog.vuln_summary_caption(overview)
    with st.expander(f"Vulnerabilidades conhecidas (CVE) desta máquina · {caption}", expanded=False):
        ui_catalog.render_vuln_machine_body(st, overview)


def render_sca_machine_panel(
    st, *, db_ctx, db_path, machine_id: int, can_edit: bool, audit_event, user,
    sca_alerts: list[dict[str, Any]] | None = None,
) -> None:
    """Painel dentro de 'Detalhes da Máquina': pontuação, falhas, reconhecimento e exceções."""
    from telemetry import open_telemetry_db
    try:
        with open_telemetry_db(db_path) as tconn:
            overview = sca.sca_machine_overview(tconn, int(machine_id))
            observations = sca.sca_observation_rows(tconn, int(machine_id))
    except Exception as exc:
        st.warning(f"Não foi possível ler os resultados SCA desta máquina: {exc}")
        return
    render_sca_machine_body(
        st, overview=overview, observations=observations, machine_id=int(machine_id),
        db_path=db_path, can_edit=can_edit, audit_event=audit_event, user=user,
        sca_alerts=sca_alerts, db_ctx=db_ctx,
    )


def format_sca_summary(overview: dict[str, Any] | None) -> str:
    """One-line caption for the collapsed SCA expander in 'Detalhes da Máquina'."""
    overview = overview or {}
    last = overview.get("last_run")
    results = overview.get("results") or []
    if not last and not results:
        return "Nenhuma coleta SCA recebida ainda para esta máquina."
    last = last or {}
    if str(last.get("error") or "").startswith("NÃO APLICÁVEL:"):
        return str(last["error"])
    crit = sum(1 for row in results if row.get("status") == "CRIT")
    warn = sum(1 for row in results if row.get("status") == "WARN")
    parts = [
        f"Pontuação {int(last.get('score') or 0)}%",
        f"geral {str(last.get('overall') or '—')}",
        f"{int(last.get('pass_count') or 0)} OK / {int(last.get('fail_count') or 0)} falha(s)",
    ]
    if crit or warn:
        parts.append(f"{crit} crítica(s), {warn} alerta(s)")
    parts.append(f"última coleta {_fmt(last.get('evaluated_at'))}")
    return " · ".join(parts)


def sca_machine_summary(db_path: Any, machine_id: int) -> str:
    """Read-only summary used as the expander caption; never raises."""
    from telemetry import open_telemetry_db
    try:
        with open_telemetry_db(db_path) as tconn:
            overview = sca.sca_machine_overview(tconn, int(machine_id))
    except Exception:
        return "Resultados indisponíveis no momento."
    return format_sca_summary(overview)


def _recommendation_columns(name: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Larguras fixas para as tabelas SCA: a recomendação fica visível sem rolagem horizontal."""
    try:
        import streamlit as st
        cfg: dict[str, Any] = {
            name: st.column_config.TextColumn(name, width=360, help="Como corrigir o item (comandos do benchmark CIS)"),
            "Detalhe": st.column_config.TextColumn("Detalhe", width=220),
            "Motivo": st.column_config.TextColumn("Motivo", width=220),
            "Item monitorado": st.column_config.TextColumn("Item monitorado", width=170),
            "Item": st.column_config.TextColumn("Item", width=170),
            "Valores observados": st.column_config.TextColumn("Valores observados", width=170),
        }
        cfg.update(extra or {})
        return cfg
    except Exception:
        return {}


def render_sca_machine_body(
    st,
    *,
    overview: dict[str, Any],
    observations: list[dict[str, Any]],
    machine_id: int,
    db_path: Any,
    can_edit: bool,
    audit_event,
    user,
    sca_alerts: list[dict[str, Any]] | None = None,
    db_ctx=None,
) -> None:
    """Body of the per-machine SCA panel (shared by 'Detalhes da Máquina' and the admin panel)."""
    from telemetry import open_telemetry_db
    last = overview.get("last_run")
    results = overview.get("results") or []
    if not last and not results:
        st.info(
            "Esta máquina ainda não enviou avaliação SCA. Ative a avaliação em "
            "'Agentes, Chaves e SNMP' › 'Avaliação de Segurança (SCA)' › 'Perfis de verificação' "
            "(é preciso o agente 1.4.1 ou superior)."
        )
        return
    if last and str(last.get("error") or "").startswith("NÃO APLICÁVEL:"):
        st.warning(str(last["error"]))
        if not results:
            return
    if sca_alerts:
        crit_n = sum(1 for a in sca_alerts if str(a.get("level") or "").upper() == "CRIT")
        with st.expander(
            f"Mensagens de alerta da coleta SCA ({len(sca_alerts)} · {crit_n} crítica(s))", expanded=False,
        ):
            st.caption("Mensagens enviadas pelo agente na última telemetria. Itens reconhecidos ou com exceção não aparecem aqui.")
            for alert in sca_alerts:
                (st.error if str(alert.get("level") or "").upper() == "CRIT" else st.warning)(alert.get("message", ""))
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Pontuação", f"{int(last.get('score') or 0)}%" if last else "—")
    c2.metric("Geral", str((last or {}).get("overall") or "—"))
    c3.metric("OK / Falhas", f"{int((last or {}).get('pass_count') or 0)} / {int((last or {}).get('fail_count') or 0)}")
    c4.metric("Duração", f"{int((last or {}).get('duration_ms') or 0) / 1000:.1f} s" if last else "—")
    if last and last.get("error"):
        st.warning(f"O agente reportou um erro na última execução: {last['error']}")
    st.caption(
        f"Perfis: `{', '.join(last.get('profiles') or []) if last and last.get('profiles') else (last or {}).get('profile') or '—'}` · "
        "somente leitura (o agente não altera configurações) · "
        f"avaliada em {_short_stamp((last or {}).get('evaluated_at'))} (hora do servidor)."
    )
    guidance: dict[str, dict[str, str]] = {}
    host_excluded = False
    if db_ctx is not None:
        try:
            with db_ctx() as _guide_conn:
                guidance = sca.sca_rule_guidance(_guide_conn)
                host_excluded = sca.host_excludes_sca_overall(_guide_conn, machine_id)
        except Exception:
            guidance = {}
            try:
                with db_ctx() as _flag_conn:
                    host_excluded = sca.host_excludes_sca_overall(_flag_conn, machine_id)
            except Exception:
                host_excluded = False
    if not guidance:
        try:
            guidance = sca.sca_rule_guidance(None)
        except Exception:
            guidance = {}
    if host_excluded:
        st.info(
            "Este host está configurado para **não considerar os resultados SCA na saúde do host**. "
            "Os itens abaixo continuam sendo monitorados (com alertas, notificações e chamados), mas não elevam o "
            "estado geral da máquina. Altere em Monitoração › Agentes, Chaves e SNMP › painel do agente › "
            "**Habilitar ou desabilitar itens** › *Não considerar resultados SCA na saúde do host*."
        )
    failures = [row for row in results if row.get("status") in ("WARN", "CRIT")]
    oks = [row for row in results if row.get("status") == "OK"]
    unknowns = [row for row in results if row.get("status") == "UNKNOWN"]
    if failures:
        st.markdown(f"**Itens fora dos perfis avaliados ({len(failures)})**")
        table = []
        for row in failures:
            try:
                obs = json.loads(row.get("observed_json") or "[]")
            except Exception:
                obs = []
            table.append({
                "Estado": row.get("status"), "Regra": row.get("rule_id"),
                "Item monitorado": row.get("item_name"), "Severidade": row.get("severity"),
                "Detalhe": row.get("summary"),
                "Recomendação da solução": sca.rule_recommendation(guidance, row.get("rule_id")) or "—",
                "Valores observados": "; ".join(str(o) for o in obs)[:200],
            })
        st.dataframe(table, width="stretch", hide_index=True, column_config=_recommendation_columns("Recomendação da solução"))
        if can_edit:
            options = {str(row.get("rule_id")): f"{row.get('status')} · {row.get('item_name')}" for row in failures}
            col_sel, col_btn, col_exc = st.columns([3, 1.4, 1.4], vertical_alignment="bottom")
            rid = col_sel.selectbox("Reconhecer falha avaliada (mantém OK até o detalhe mudar)", list(options), format_func=lambda r: options[r], key=f"sca_ack_select_{int(machine_id)}", persist_state="page")
            if col_btn.button("Reconhecer", key=f"sca_ack_btn_{int(machine_id)}", type="primary", width="stretch"):
                try:
                    with open_telemetry_db(db_path) as tconn:
                        sca.acknowledge_sca_result(tconn, int(machine_id), rid, actor=_actor(user), now=_stamp_now())
                    _safe_audit(audit_event, "ACK_SCA_RESULT", "sca_rule_results", int(machine_id), {"rule_id": rid})
                    st.success("Falha reconhecida. Se o valor mudar novamente, um novo alerta será gerado.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Não foi possível reconhecer: {exc}")
            with col_exc.popover("Criar exceção manual", width="stretch"):
                row = next(r for r in failures if str(r.get("rule_id")) == rid)
                try:
                    obs = json.loads(row.get("observed_json") or "[]")
                except Exception:
                    obs = []
                label = st.selectbox("Valor aceito", obs or [row.get("summary") or "regra inteira"], key=f"sca_exc_val_{rid}", persist_state="page") if obs else (row.get("summary") or "regra inteira")
                reason = st.text_input("Justificativa", key=f"sca_exc_reason_{rid}", max_chars=300, persist_state="page")
                if st.button("Aceitar como exceção", key=f"sca_exc_create_{rid}", type="primary"):
                    try:
                        create_manual_exception(db_ctx, machine_id=int(machine_id), rule_id=rid, label=str(label), reason=reason, actor=_actor(user))
                        _safe_audit(audit_event, "CREATE_SCA_EXCEPTION", "sca_exceptions", int(machine_id), {"rule_id": rid})
                        st.success("Exceção criada. Ela vale a partir da próxima avaliação.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Não foi possível criar a exceção: {exc}")
    else:
        st.success("Nenhum item fora dos perfis avaliados na última avaliação.")
    if unknowns:
        with st.expander(f"Itens não avaliados ({len(unknowns)})", expanded=False):
            st.caption("Itens não avaliados não são tratados como falha. Ex.: permissão insuficiente para ler um arquivo ou uma configuração (sshd_config, por exemplo) ou ferramenta ausente. Include e blocos Match do sshd são resolvidos: vale o primeiro valor global, fora de Match.")
            st.dataframe([
                {"Regra": r.get("rule_id"), "Item": r.get("item_name"), "Motivo": r.get("summary"),
                 "Recomendação da solução": sca.rule_recommendation(guidance, r.get("rule_id")) or "—"}
                for r in unknowns
            ], width="stretch", hide_index=True, column_config=_recommendation_columns("Recomendação da solução"))
    if oks:
        with st.expander(f"Itens em conformidade ({len(oks)})", expanded=False):
            st.dataframe([{"Regra": r.get("rule_id"), "Item": r.get("item_name"), "Detalhe": r.get("summary")} for r in oks], width="stretch", hide_index=True)
    _render_vuln_section(st, db_path=db_path, machine_id=int(machine_id), user=user, can_edit=can_edit, audit_event=audit_event)
    if observations:
        with st.expander("Comportamento observado (base do aprendizado)", expanded=False):
            st.caption("Valores que o agente vê repetidamente em itens aprendíveis. Ao atingir as execuções consecutivas configuradas, viram exceções aprendidas.")
            st.dataframe([
                {"Regra": o.get("rule_id"), "Valor observado": o.get("label"), "Visto": int(o.get("seen_runs") or 0),
                 "Consecutivas": int(o.get("consecutive_runs") or 0), "Primeira vez": _fmt(o.get("first_seen_at")),
                 "Última vez": _fmt(o.get("last_seen_at"))}
                for o in observations
            ], width="stretch", hide_index=True)
