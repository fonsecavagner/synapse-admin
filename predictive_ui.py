# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Aba "Previsões" da Monitoração: análise preditiva sem IA generativa.

Mostra as previsões de capacidade, anomalias, hardware (SMART), sinais
operacionais, causas prováveis e segurança (SCA), com reconhecimento,
adiamento e descarte. A configuração (limiares e horizontes) fica em um
expander exclusivo do administrador.
"""
from __future__ import annotations

import html
import logging
import traceback
from datetime import datetime, timedelta, UTC
from typing import Any

import predictive
from monitoring_ops_ui import _PROBLEM_ROW_CSS, _client_ids, _fmt_dt, _humanize, _pill, _safe_key, _severity_badge
from server_time import parse_timestamp

PRED_ROW_COLUMNS = [0.45, 1.35, 3.6, 1.25, 1.05, 3.3]
PRED_ROW_CSS = """
<style>
[class*="st-key-pred_row_"] button p { font-size:0.8rem !important; white-space:nowrap; letter-spacing:0; }
[class*="st-key-pred_row_"] [data-testid="stPopover"] button, [class*="st-key-pred_row_"] button { padding-left:0.45rem !important; padding-right:0.45rem !important; }
</style>
"""
LOGGER = logging.getLogger("synapse.predictive")
PRED_SNOOZE_DAYS = (1, 3, 7, 30)
PRED_HORIZON_OPTIONS = {"Todos": 0, "Próximos 7 dias": 7, "Próximos 14 dias": 14, "Próximos 30 dias": 30}
PRED_NOTICE_KEY = "mon_predict_notice"
SEVERITY_FILTER = ("INFO", "WARN", "CRIT")


def _run_now(st: Any, *, db_path: str, db_ctx: Any, user: dict[str, Any] | None, audit_event: Any) -> None:
    from telemetry import open_telemetry_db

    try:
        with db_ctx() as main_conn:
            labels = predictive.load_labels(main_conn)
        with open_telemetry_db(db_path) as tconn:
            settings = predictive.load_settings(tconn)
            result = predictive.run_analysis(tconn, labels=labels, settings=settings, force=True)
        try:
            if audit_event:
                audit_event("RUN_PREDICTIVE_ANALYSIS", "monitoring", "predictive",
                            {"predictions": result.get("predictions", 0), "run_id": result.get("run_id")},
                            actor={"id": (user or {}).get("id"), "username": (user or {}).get("username") or "operador"})
        except Exception:  # a auditoria não pode invalidar uma análise concluída
            LOGGER.exception("Falha ao auditar a análise preditiva")
        st.session_state[PRED_NOTICE_KEY] = f"Análise concluída: {result.get('summary') or result.get('status')}."
    except Exception as exc:  # a tela não pode quebrar por causa da análise
        LOGGER.error("Falha ao executar a análise preditiva\n%s", traceback.format_exc())
        st.session_state[PRED_NOTICE_KEY] = f"Falha ao executar a análise preditiva ({type(exc).__name__}: {str(exc)[:200]})."
    st.rerun()


def _deadline_label(pred: dict[str, Any], now: datetime) -> tuple[str, str]:
    """(texto, cor) do prazo projetado."""
    eta = parse_timestamp(pred.get("eta_at"))
    if not eta:
        return ("sem prazo", "#4B5563")
    delta = (eta - now).total_seconds()
    if delta <= 0:
        return (f"agora · {_fmt_dt(pred.get('eta_at'))}", "#B91C1C")
    if delta < 86400:
        return (f"em {_humanize(delta)}", "#B91C1C")
    return (f"em {int(delta // 86400)} dias · {_fmt_dt(pred.get('eta_at'))}", "#92400E" if delta < 3 * 86400 else "#1F2937")


def _situation_html(pred: dict[str, Any], now: datetime) -> str:
    parts = []
    if pred.get("acked_by"):
        until = parse_timestamp(pred.get("snooze_until"))
        txt = f"Reconhecido por {pred['acked_by']}"
        if until and until > now:
            txt += f" até {_fmt_dt(pred.get('snooze_until'))}"
        parts.append(_pill(txt, "#1E3A8A", "#BFDBFE"))
    if not parts:
        parts.append("<span style='opacity:.6'>Nova</span>")
    return "".join(parts)


def _render_row(st: Any, pred: dict[str, Any], *, db_path: str, user: str, can_edit: bool, now: datetime) -> None:
    from telemetry import open_telemetry_db

    pid = int(pred["id"])
    cols = st.columns(PRED_ROW_COLUMNS, vertical_alignment="top")
    cols[0].markdown(_severity_badge(pred.get("severity")), unsafe_allow_html=True)
    client = html.escape(str(pred.get("client_label") or "—"))
    cols[1].markdown(
        f"**{html.escape(str(pred.get('host_label') or ''))}**<br>"
        f"<span style='font-size:.8rem;opacity:.75'>{client} · {html.escape(predictive.CATEGORY_LABELS.get(str(pred.get('category')), ''))}</span>",
        unsafe_allow_html=True,
    )
    cols[2].markdown(
        f"**{html.escape(str(pred.get('title') or ''))}**<br>"
        f"<span style='font-size:.82rem;opacity:.85'>{html.escape(str(pred.get('detail') or ''))[:240]}</span><br>"
        f"<span style='font-size:.8rem;opacity:.7'>Ação sugerida: {html.escape(str(pred.get('recommendation') or '—'))[:200]}</span>",
        unsafe_allow_html=True,
    )
    text, color = _deadline_label(pred, now)
    cols[3].markdown(f"<span style='color:{color};font-weight:600'>{html.escape(text)}</span>", unsafe_allow_html=True)
    cols[4].markdown(_situation_html(pred, now), unsafe_allow_html=True)
    with cols[5]:
        a1, a2, a3 = st.columns(3, vertical_alignment="top")
        with a1:
            if pred.get("acked_by"):
                if st.button("Rever", key=f"pred_unack_{pid}", width="stretch", help="Remove o reconhecimento/adiamento"):
                    with open_telemetry_db(db_path) as tconn:
                        predictive.clear_prediction_ack(tconn, pid)
                    st.rerun()
            else:
                with st.popover("Reconhecer", key=f"pred_ack_{pid}", width="stretch", disabled=not can_edit):
                    st.caption("O reconhecimento registra quem está tratando; o item continua sendo acompanhado.")
                    days = st.radio("Silenciar por", PRED_SNOOZE_DAYS, index=2, horizontal=True,
                                    format_func=lambda d: f"{d} d", key=f"pred_ack_days_{pid}")
                    if st.button("Confirmar", key=f"pred_ack_ok_{pid}", type="primary", width="stretch"):
                        with open_telemetry_db(db_path) as tconn:
                            predictive.ack_prediction(tconn, pid, user=user, days=days)
                        st.rerun()
        with a2:
            if st.button("Adiar 7 d", key=f"pred_snooze_{pid}", width="stretch", disabled=not can_edit,
                         help="Silencia a previsão por 7 dias mantendo o acompanhamento"):
                with open_telemetry_db(db_path) as tconn:
                    predictive.ack_prediction(tconn, pid, user=user, days=7)
                st.rerun()
        with a3:
            with st.popover("Descartar", key=f"pred_dismiss_{pid}", width="stretch", disabled=not can_edit):
                st.caption("Descarte registra que a previsão não é relevante. Ela só volta se a severidade piorar.")
                if st.button("Confirmar descarte", key=f"pred_dismiss_ok_{pid}", type="secondary", width="stretch"):
                    with open_telemetry_db(db_path) as tconn:
                        predictive.dismiss_prediction(tconn, pid, user=user)
                    st.rerun()


def _render_settings(st: Any, *, db_path: str, settings: dict[str, Any], user: str, audit_event: Any,
                     is_admin: bool) -> None:
    from telemetry import open_telemetry_db

    with st.expander("Configuração da análise preditiva" + ("" if is_admin else " (somente administrador)"), expanded=False):
        st.caption("Tudo é calculado localmente com estatística simples (mediana/MAD e regressão linear); "
                   "nenhum dado sai do servidor e nenhum modelo de IA é usado.")
        if not is_admin:
            st.dataframe([
                {"Configuração": spec[4], "Valor": (str(settings.get(key)).replace("True", "Sim").replace("False", "Não"))}
                for key, spec in predictive.SETTING_SPECS.items()
            ], hide_index=True, width="stretch")
            return
        with st.form("pred_settings_form"):
            st.markdown("**Execução**")
            c1, c2, c3 = st.columns(3, vertical_alignment="bottom")
            enabled = c1.toggle(predictive.SETTING_SPECS["enabled"][4], value=bool(settings["enabled"]),
                                key="pred_set_enabled", help=predictive.SETTING_SPECS["enabled"][5])
            interval = c2.number_input(predictive.SETTING_SPECS["run_interval_minutes"][4], min_value=5, max_value=1440,
                                       value=int(settings["run_interval_minutes"]), step=5, key="pred_set_interval")
            keep_days = c3.number_input(predictive.SETTING_SPECS["keep_days"][4], min_value=7, max_value=400,
                                        value=int(settings["keep_days"]), step=7, key="pred_set_keep")
            st.markdown("**Capacidade**")
            c1, c2, c3, c4 = st.columns(4, vertical_alignment="bottom")
            learning = c1.number_input(predictive.SETTING_SPECS["learning_days"][4], min_value=3, max_value=90,
                                       value=int(settings["learning_days"]), step=1, key="pred_set_learning")
            disk_h = c2.number_input(predictive.SETTING_SPECS["disk_horizon_days"][4], min_value=1, max_value=90,
                                     value=int(settings["disk_horizon_days"]), step=1, key="pred_set_disk_h")
            ram_h = c3.number_input(predictive.SETTING_SPECS["ram_horizon_days"][4], min_value=1, max_value=120,
                                    value=int(settings["ram_horizon_days"]), step=1, key="pred_set_ram_h")
            ceiling = c4.number_input(predictive.SETTING_SPECS["ceiling_percent"][4], min_value=50.0, max_value=100.0,
                                      value=float(settings["ceiling_percent"]), step=1.0, key="pred_set_ceiling")
            c1, c2, c3, c4 = st.columns(4, vertical_alignment="bottom")
            growth = c1.number_input(predictive.SETTING_SPECS["growth_min_pct_per_day"][4], min_value=0.01, max_value=20.0,
                                     value=float(settings["growth_min_pct_per_day"]), step=0.05, format="%.2f",
                                     key="pred_set_growth")
            sens = c2.number_input(predictive.SETTING_SPECS["anomaly_sensitivity"][4], min_value=1.5, max_value=10.0,
                                   value=float(settings["anomaly_sensitivity"]), step=0.5, key="pred_set_sens")
            weeks = c3.number_input(predictive.SETTING_SPECS["anomaly_profile_weeks"][4], min_value=1, max_value=12,
                                    value=int(settings["anomaly_profile_weeks"]), step=1, key="pred_set_weeks")
            min_samples = c4.number_input(predictive.SETTING_SPECS["anomaly_min_samples"][4], min_value=2, max_value=52,
                                          value=int(settings["anomaly_min_samples"]), step=1, key="pred_set_minsamples")
            st.markdown("**Sinais operacionais e hardware**")
            c1, c2, c3, c4 = st.columns(4, vertical_alignment="bottom")
            silent = c1.number_input(predictive.SETTING_SPECS["silent_factor"][4], min_value=1.5, max_value=20.0,
                                     value=float(settings["silent_factor"]), step=0.5, key="pred_set_silent")
            cert_days = c2.number_input(predictive.SETTING_SPECS["cert_warn_days"][4], min_value=1, max_value=90,
                                        value=int(settings["cert_warn_days"]), step=1, key="pred_set_cert")
            wear = c3.number_input(predictive.SETTING_SPECS["smart_wear_warn"][4], min_value=10.0, max_value=100.0,
                                   value=float(settings["smart_wear_warn"]), step=5.0, key="pred_set_wear")
            c1, c2, c3, c4 = st.columns(4, vertical_alignment="bottom")
            flapping = c1.number_input(predictive.SETTING_SPECS["flapping_per_day"][4], min_value=2, max_value=200,
                                       value=int(settings["flapping_per_day"]), step=1, key="pred_set_flapping")
            restarts = c2.number_input(predictive.SETTING_SPECS["restarts_7d"][4], min_value=1, max_value=50,
                                       value=int(settings["restarts_7d"]), step=1, key="pred_set_restarts")
            sla_fc = c3.toggle(predictive.SETTING_SPECS["sla_forecast"][4], value=bool(settings["sla_forecast"]),
                               key="pred_set_sla", help=predictive.SETTING_SPECS["sla_forecast"][5])
            save = c4.form_submit_button("Salvar configuração", type="primary", width="stretch")
        if save:
            values = {
                "enabled": enabled, "run_interval_minutes": interval, "keep_days": keep_days,
                "learning_days": learning, "disk_horizon_days": disk_h, "ram_horizon_days": ram_h,
                "ceiling_percent": ceiling, "growth_min_pct_per_day": growth,
                "anomaly_sensitivity": sens, "anomaly_profile_weeks": weeks, "anomaly_min_samples": min_samples,
                "silent_factor": silent, "cert_warn_days": cert_days, "smart_wear_warn": wear,
                "flapping_per_day": flapping, "restarts_7d": restarts, "sla_forecast": sla_fc,
            }
            with open_telemetry_db(db_path) as tconn:
                saved = predictive.save_settings(tconn, values)
            if audit_event:
                try:
                    audit_event("UPDATE_PREDICTIVE_SETTINGS", "monitoring", "predictive", dict(saved),
                                actor={"id": (user or {}).get("id"), "username": (user or {}).get("username") or "operador"})
                except Exception:  # a configuração já foi salva; a auditoria não deve desfazer
                    LOGGER.exception("Falha ao auditar a configuração preditiva")
            st.session_state[PRED_NOTICE_KEY] = "Configuração da análise preditiva salva."
            st.rerun()


def render_predictions_tab(st: Any, *, db_ctx: Any, db_path: str, scoped_clients: list[dict[str, Any]],
                           user: dict[str, Any], can_edit: bool, is_admin_user: bool,
                           audit_event: Any = None) -> None:
    from telemetry import open_telemetry_db

    st.markdown("#### Previsões · análise preditiva")
    st.markdown(_PROBLEM_ROW_CSS, unsafe_allow_html=True)
    st.markdown(PRED_ROW_CSS, unsafe_allow_html=True)
    st.caption(
        "A análise combina o histórico horário dos agentes e do SNMP com o SMART, os problemas abertos e as "
        "dependências cadastradas. Ela projeta quando discos, memória e CPU atingem o teto, encontra horas fora "
        "do padrão habitual e aponta causas prováveis e ações sugeridas, sem uso de IA generativa."
    )
    notice = st.session_state.pop(PRED_NOTICE_KEY, None)
    if notice:
        st.success(notice)
    username = str(user.get("username") or "operador")
    client_ids = _client_ids(scoped_clients)

    with open_telemetry_db(db_path) as tconn:
        settings = predictive.load_settings(tconn)
        open_preds = predictive.list_predictions(tconn, client_ids, status=predictive.STATUS_OPEN)
        resolved = predictive.list_predictions(tconn, client_ids, status=predictive.STATUS_RESOLVED, limit=100)
        dismissed = predictive.list_predictions(tconn, client_ids, status=predictive.STATUS_DISMISSED, limit=100)
        last = predictive.last_run(tconn)
        runs = predictive.list_runs(tconn, limit=10)

    t1, t2, t3, t4 = st.columns([1.1, 1.5, 2.4, 3.0], vertical_alignment="bottom")
    if t1.button("Atualizar", key="pred_refresh", width="stretch"):
        st.rerun()
    if t2.button("Executar análise agora", key="pred_run_now", type="primary", width="stretch",
                 disabled=not can_edit, help="Roda a análise neste momento (normalmente roda a cada 15 min)"):
        _run_now(st, db_path=db_path, db_ctx=db_ctx, user=user, audit_event=audit_event)
    if last:
        status_txt = "concluída" if last.get("status") == "ok" else ("em execução" if last.get("status") == "running" else "com erro")
        t3.markdown(f"**Última análise:** {status_txt} em {_fmt_dt(last.get('finished_at') or last.get('started_at'))}")
        t3.caption(str(last.get("summary") or last.get("error") or "—")[:220])
    else:
        t3.markdown("**Última análise:** ainda não executada")
    if not settings.get("enabled"):
        t4.warning("A análise preditiva está desativada na configuração.")
    else:
        t4.caption(f"Execução automática a cada {int(settings['run_interval_minutes'])} min · "
                   f"aprendizado de {int(settings['learning_days'])} dias")

    now = datetime.now(UTC)
    counts = {sev: 0 for sev in SEVERITY_FILTER}
    by_cat = {cat: 0 for cat in predictive.CATEGORY_ORDER}
    snoozed = 0
    for pred in open_preds:
        counts[str(pred.get("severity"))] = counts.get(str(pred.get("severity")), 0) + 1
        by_cat[str(pred.get("category"))] = by_cat.get(str(pred.get("category")), 0) + 1
        if predictive.is_snoozed(pred, now):
            snoozed += 1
    k = st.columns(8, vertical_alignment="center")
    k[0].metric("Abertas", len(open_preds))
    k[1].metric("Críticas", counts.get("CRIT", 0))
    k[2].metric("Atenção", counts.get("WARN", 0))
    k[3].metric("Informativas", counts.get("INFO", 0))
    k[4].metric("Capacidade", by_cat.get(predictive.CATEGORY_CAPACITY, 0))
    k[5].metric("Anomalias", by_cat.get(predictive.CATEGORY_ANOMALY, 0))
    k[6].metric("Hardware", by_cat.get(predictive.CATEGORY_HARDWARE, 0))
    k[7].metric("Operacionais", by_cat.get(predictive.CATEGORY_OPERATIONAL, 0) + by_cat.get(predictive.CATEGORY_SECURITY, 0))
    if by_cat.get(predictive.CATEGORY_CAUSE) or snoozed:
        st.caption(f"Causas prováveis apontadas: **{by_cat.get(predictive.CATEGORY_CAUSE, 0)}** · "
                   f"reconhecidas/adiadas agora: **{snoozed}**")

    f1, f2, f3, f4 = st.columns([1.6, 1, 1.4, 2.2], vertical_alignment="bottom")
    category = f1.selectbox("Categoria", ["Todas"] + [predictive.CATEGORY_LABELS[c] for c in predictive.CATEGORY_ORDER],
                            key="pred_filter_cat", persist_state="page")
    min_sev = f2.selectbox("Severidade mínima", ["INFO", "WARN", "CRIT"], index=0, key="pred_filter_sev",
                           persist_state="page")
    horizon = f3.selectbox("Prazo", list(PRED_HORIZON_OPTIONS), index=0, key="pred_filter_horizon",
                           persist_state="page")
    search = f4.text_input("Filtrar host, cliente, título ou ação", key="pred_filter_search", persist_state="page")
    hide_snoozed = st.toggle("Ocultar reconhecidas/adiadas", value=False, key="pred_hide_snoozed", persist_state="page")

    label_to_cat = {v: k for k, v in predictive.CATEGORY_LABELS.items()}
    min_rank = predictive.SEVERITY_RANK.get(min_sev, 1)
    needle = search.strip().casefold()
    horizon_days = PRED_HORIZON_OPTIONS[horizon]
    visible = []
    for pred in open_preds:
        if category != "Todas" and pred.get("category") != label_to_cat[category]:
            continue
        if predictive.SEVERITY_RANK.get(str(pred.get("severity")), 0) < min_rank:
            continue
        if hide_snoozed and predictive.is_snoozed(pred, now):
            continue
        if horizon_days:
            eta = parse_timestamp(pred.get("eta_at"))
            if eta is None or (eta - now) > timedelta(days=horizon_days):
                continue
        if needle:
            hay = " ".join(str(pred.get(f) or "") for f in ("host_label", "client_label", "title", "detail",
                                                            "recommendation", "signal")).casefold()
            if needle not in hay:
                continue
        visible.append(pred)

    if not open_preds:
        st.info("Nenhuma previsão aberta. A primeira análise pode levar alguns minutos após a instalação; "
                "as previsões de tendência exigem pelo menos 3 dias de histórico.")
    elif not visible:
        st.success("Nenhuma previsão para os filtros atuais.")
    else:
        head = st.columns(PRED_ROW_COLUMNS, vertical_alignment="center")
        for col, text in zip(head, ("Sev.", "Host · cliente", "Previsão e ação sugerida", "Prazo", "Situação", "Ações")):
            col.markdown(f"**{text}**")
        limit = 120
        for pred in visible[:limit]:
            with st.container(border=True, key=f"pred_row_{_safe_key(pred.get('dedupe_key'))}"):
                _render_row(st, pred, db_path=db_path, user=username, can_edit=can_edit, now=now)
        if len(visible) > limit:
            st.caption(f"Exibindo as {limit} primeiras de {len(visible)}; refine os filtros para ver as demais.")

    if open_preds:
        names = {int(c.get("id") or 0): str(c.get("company") or c.get("name") or "") for c in scoped_clients}
        summary: dict[int, dict[str, Any]] = {}
        for pred in open_preds:
            cid = int(pred.get("client_id") or 0)
            row = summary.setdefault(cid, {"Cliente": names.get(cid) or pred.get("client_label") or f"Cliente {cid}",
                                           "Críticas": 0, "Atenção": 0, "Informativas": 0,
                                           "Capacidade": 0, "Hardware": 0, "Operacionais": 0, "Causas": 0, "SCA": 0})
            sev = str(pred.get("severity"))
            row[{"CRIT": "Críticas", "WARN": "Atenção", "INFO": "Informativas"}.get(sev, "Informativas")] += 1
            key = {predictive.CATEGORY_CAPACITY: "Capacidade", predictive.CATEGORY_ANOMALY: "Capacidade",
                   predictive.CATEGORY_HARDWARE: "Hardware", predictive.CATEGORY_OPERATIONAL: "Operacionais",
                   predictive.CATEGORY_CAUSE: "Causas", predictive.CATEGORY_SECURITY: "SCA"}.get(str(pred.get("category")), "Operacionais")
            row[key] += 1
        st.markdown("**Resumo por cliente**")
        st.dataframe(sorted(summary.values(), key=lambda r: str(r["Cliente"]).casefold()), hide_index=True, width="stretch")

    with st.expander(f"Resolvidas recentemente ({len(resolved)})", expanded=False):
        if resolved:
            st.dataframe([{"Host": p.get("host_label"), "Previsão": p.get("title"), "Categoria": predictive.CATEGORY_LABELS.get(str(p.get("category")), ""),
                           "Vista pela primeira vez": _fmt_dt(p.get("first_seen")), "Resolvida": _fmt_dt(p.get("resolved_at"))}
                          for p in resolved], hide_index=True, width="stretch")
        else:
            st.caption("Nenhuma previsão resolvida ainda.")
    with st.expander(f"Descartadas ({len(dismissed)})", expanded=False):
        if dismissed:
            for pred in dismissed[:60]:
                c1, c2 = st.columns([6, 1], vertical_alignment="center")
                c1.markdown(f"**{html.escape(str(pred.get('host_label') or ''))}** · {html.escape(str(pred.get('title') or ''))} "
                            f"<span style='font-size:.8rem;opacity:.7'>— descartada por {html.escape(str(pred.get('dismissed_by') or ''))} em {_fmt_dt(pred.get('dismissed_at'))}</span>",
                            unsafe_allow_html=True)
                if c2.button("Reabrir", key=f"pred_reopen_{int(pred['id'])}", width="stretch", disabled=not can_edit):
                    with open_telemetry_db(db_path) as tconn:
                        predictive.reopen_prediction(tconn, int(pred["id"]))
                    st.rerun()
        else:
            st.caption("Nenhuma previsão descartada.")

    _render_settings(st, db_path=db_path, settings=settings, user=username,
                     audit_event=audit_event, is_admin=bool(is_admin_user))
    with st.expander("Histórico de execuções", expanded=False):
        if runs:
            st.dataframe([{"Início": _fmt_dt(r.get("started_at")), "Status": {"ok": "Concluída", "error": "Erro", "running": "Em execução"}.get(str(r.get("status")), r.get("status")),
                           "Duração": _humanize((r.get("duration_ms") or 0) / 1000.0),
                           "Criadas": r.get("created_count"), "Atualizadas": r.get("updated_count"),
                           "Resolvidas": r.get("resolved_count"), "Resumo": r.get("summary") or r.get("error") or ""}
                          for r in runs], hide_index=True, width="stretch")
        else:
            st.caption("Nenhuma execução registrada.")

