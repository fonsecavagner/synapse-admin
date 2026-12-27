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
import prediction_outcomes as outcomes
import ui_labels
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
# Desfecho do operador: (código, botão, cor de fundo, cor do texto, dica)
OUTCOME_BUTTONS = (
    (outcomes.OUTCOME_USEFUL, "Procedeu", "#166534", "#FFFFFF",
     "O problema previsto aconteceu (ou ia acontecer) e foi útil"),
    (outcomes.OUTCOME_FALSE, "Alarme falso", "#B91C1C", "#FFFFFF",
     "O problema não aconteceu e não há evidência de ação humana que o tenha evitado"),
    (outcomes.OUTCOME_MITIGATED, "Mitigado", "#1E3A8A", "#FFFFFF",
     "Alguém agiu e evitou o problema (ex.: limpou o disco). Não conta como alarme falso"),
)
OUTCOME_COLORS = {
    outcomes.OUTCOME_UNRATED: ("#E5E7EB", "#1F2937"),
    outcomes.OUTCOME_USEFUL: ("#DCFCE7", "#166534"),
    outcomes.OUTCOME_FALSE: ("#FEE2E2", "#991B1B"),
    outcomes.OUTCOME_MITIGATED: ("#DBEAFE", "#1E3A8A"),
    outcomes.OUTCOME_DISMISSED: ("#F3F4F6", "#4B5563"),
}


def _run_now(st: Any, *, db_path: str, db_ctx: Any, user: dict[str, Any] | None, audit_event: Any) -> None:
    from telemetry import open_telemetry_db

    try:
        with db_ctx() as main_conn:
            labels = predictive.load_labels(main_conn)
        # Chamado vinculado ao host: conexão própria, fechada por run_analysis no fim.
        lookup = outcomes.TicketLookup(lambda: db_ctx().__enter__())
        with open_telemetry_db(db_path) as tconn:
            settings = predictive.load_settings(tconn)
            result = predictive.run_analysis(tconn, labels=labels, settings=settings, force=True, ticket_lookup=lookup)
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


def _situation_html(pred: dict[str, Any], now: datetime, event: dict[str, Any] | None = None) -> str:
    parts = []
    outcome = str((event or {}).get("outcome") or outcomes.OUTCOME_UNRATED)
    if outcome != outcomes.OUTCOME_UNRATED:
        parts.append(_pill(outcomes.OUTCOME_LABELS.get(outcome, outcome), *OUTCOME_COLORS.get(outcome, OUTCOME_COLORS[outcomes.OUTCOME_UNRATED])))
    if (event or {}).get("ticket_id"):
        # Ligado pelo host, não pelo item: indício, não confirmação
        parts.append(_pill(f"Chamado #{int(event['ticket_id'])} (host · indício)", "#E0E7FF", "#3730A3"))
    if pred.get("acked_by"):
        until = parse_timestamp(pred.get("snooze_until"))
        txt = f"Reconhecido por {pred['acked_by']}"
        if until and until > now:
            txt += f" até {_fmt_dt(pred.get('snooze_until'))}"
        parts.append(_pill(txt, "#1E3A8A", "#BFDBFE"))
    if not parts or not (pred.get("acked_by") or outcome != outcomes.OUTCOME_UNRATED or (event or {}).get("ticket_id")):
        parts.append("<span style='opacity:.6'>Nova</span>")
    return "".join(parts)


def _mark_outcome(db_path: str, *, dedupe_key: str, outcome: str, user: str) -> None:
    from telemetry import open_telemetry_db

    with open_telemetry_db(db_path) as tconn:
        outcomes.mark_outcome(tconn, dedupe_key=dedupe_key, outcome=outcome, actor=user)
        tconn.commit()


def _outcome_buttons(st: Any, *, db_path: str, dedupe_key: str, current: str, user: str, can_edit: bool,
                     key_prefix: str, enabled: bool = True) -> None:
    """Procedeu / Alarme falso / Mitigado. O botão do desfecho atual fica destacado (clicar troca o desfecho)."""
    cols = st.columns(3, vertical_alignment="top")
    for col, (code, label, _bg, _fg, tip) in zip(cols, OUTCOME_BUTTONS):
        active = str(current) == code
        icon = ":material/check_circle:" if active else None
        if col.button(label, key=f"{key_prefix}_{code}", width="stretch", icon=icon,
                      disabled=not (can_edit and enabled), help=tip,
                      type="primary" if active else "secondary"):
            _mark_outcome(db_path, dedupe_key=dedupe_key, outcome=code, user=user)
            st.rerun()


def _render_row(st: Any, pred: dict[str, Any], *, db_path: str, user: str, can_edit: bool, now: datetime,
                event: dict[str, Any] | None = None) -> None:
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
    cols[4].markdown(_situation_html(pred, now, event), unsafe_allow_html=True)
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
        event = event or {}
        st.caption("Retorno do operador (não oculta o alerta)")
        _outcome_buttons(st, db_path=db_path, dedupe_key=str(pred.get("dedupe_key") or ""),
                         current=str(event.get("outcome") or outcomes.OUTCOME_UNRATED), user=user,
                         can_edit=can_edit, key_prefix=f"pred_out_{pid}", enabled=bool(event))


# Família de sinal (prefixo antes de ":") → rótulo legível.
SIGNAL_FAMILY_LABELS = {
    "capacity": "Capacidade (disco, memória e CPU)", "anomaly": "Anomalia de comportamento",
    "smart": "Hardware (SMART)", "cert": "Certificados", "cause": "Causa provável",
    "windows_update": "Windows Update", "snmp_stale": "Coleta SNMP parada", "sca_fail": "Segurança (SCA)",
    "restarts": "Reinícios", "flapping": "Oscilação do host", "backup": "Backup", "agent_late": "Agente atrasado",
}
QUALITY_COLUMNS = {
    "episodes": "Incidentes", "occurrences": "Ocorrências", "open": "Abertos", "useful": "Procedeu",
    "false_positive": "Alarme falso", "mitigated": "Mitigado", "dismissed": "Descartadas",
    "unrated": "Sem avaliação", "with_ticket": "Com chamado no host",
}


def _signal_family(signal: str) -> str:
    return str(signal or "").split(":", 1)[0]


# Rótulos em ui_labels.py (os códigos continuam em prediction_outcomes.MISS_FAMILIES).
MISS_FAMILY_LABELS = ui_labels.MISS_FAMILY_LABELS


def _render_misses(st: Any, *, db_path: str, db_ctx: Any, user: str, can_edit: bool, scoped_clients: list[dict[str, Any]],
                   misses: dict[str, Any] | None, is_admin: bool) -> None:
    """Falhas sem aviso: incidentes que aconteceram sem previsão (o que as regras deixaram passar)."""
    from telemetry import open_telemetry_db

    total = int(((misses or {}).get("totals") or {}).get("total") or 0)
    with st.expander(f"Falhas sem aviso · incidentes sem previsão ({total})", expanded=False):
        st.caption("As avaliações (Procedeu / Alarme falso / Mitigado) dizem se as previsões **que existem** são úteis. "
                   "Elas não mostram o que as regras deixaram passar. Registre aqui cada incidente que aconteceu sem "
                   "aviso: é esse par (aconteceu, não avisou) que falta para qualquer análise futura das regras. "
                   "O registro só guarda dados; nada muda nos alertas.")
        if misses and misses.get("by_family"):
            fam = {row["family"]: row for row in misses["by_family"]}
            st.dataframe([{"Família": MISS_FAMILY_LABELS.get(k, k),
                           "Falhas sem aviso": fam[k]["total"] if k in fam else 0,
                           "Com chamado": fam[k]["with_ticket"] if k in fam else 0,
                           "Com ocorrência da mesma família por perto (24 h)": fam[k]["near_alert"] if k in fam else 0}
                          for k in outcomes.MISS_FAMILIES], hide_index=True, width="stretch")
        clients = [{"id": int(c.get("id") or 0), "label": str(c.get("company") or c.get("name") or c.get("id"))}
                   for c in scoped_clients if int(c.get("id") or 0) > 0]
        c1, c2, c3 = st.columns([1.1, 1.6, 2.0], vertical_alignment="bottom")
        with c1:
            with st.popover("Registrar falha sem aviso", key="pred_miss_add", width="stretch", disabled=not can_edit):
                _miss_form(st, db_path=db_path, db_ctx=db_ctx, user=user, clients=clients)
        if is_admin and c3.button("Baixar falhas sem aviso (CSV)", key="pred_miss_csv", width="stretch",
                                  help="Inclui todos os clientes; somente administrador"):
            with open_telemetry_db(db_path) as tconn:
                data = outcomes.export_misses_csv(outcomes.recent_misses(tconn, None))
            c2.download_button("Salvar arquivo CSV", data=data, key="pred_miss_csv_dl",
                               file_name="previsoes_falhas_sem_aviso.csv", mime="text/csv", width="stretch")
        recent = st.session_state.get("_pred_misses_recent")
        if recent:
            st.dataframe([{"Quando": _fmt_dt(m["occurred_at"]), "Host": m.get("host_label") or m.get("host_key"),
                           "Família": MISS_FAMILY_LABELS.get(str(m["family"]), m["family"]),
                           "Item": m.get("item_key") or "—", "Chamado": f"#{m['ticket_id']}" if m.get("ticket_id") else "—",
                           "Descrição": m.get("description") or ""} for m in recent], hide_index=True, width="stretch")


def _miss_host_options(st: Any, db_ctx: Any, tconn: Any) -> list[dict[str, Any]]:
    """Máquinas com agente e alvos SNMP no escopo, com rótulo e cliente. Cache de 10 min por sessão."""
    import time as _time

    cached = st.session_state.get("_pred_miss_hosts")
    if cached and _time.time() - float(cached[0]) < 600:
        return cached[1]
    try:
        with db_ctx() as main_conn:
            labels = predictive.load_labels(main_conn, tconn)
    except Exception:
        logging.getLogger(__name__).warning("Falha ao carregar hosts para falhas sem aviso", exc_info=True)
        labels = {"machines": {}, "clients": {}, "snmp": {}}
    clients = labels.get("clients") or {}
    options = []
    for mid, info in (labels.get("machines") or {}).items():
        cid = int(info.get("client_id") or 0)
        options.append({"kind": "agent", "key": str(mid), "label": str(info.get("name") or mid), "client_id": cid,
                        "client": str(clients.get(cid) or "")})
    machines = labels.get("machines") or {}
    for skey, name in (labels.get("snmp") or {}).items():
        try:
            cid = int(str(skey).split(":", 1)[0])
        except ValueError:
            cid = 0
        options.append({"kind": "snmp", "key": str(skey), "label": str(name), "client_id": cid,
                        "client": str(clients.get(cid) or "")})
    del machines
    options.sort(key=lambda o: (o["client"].casefold(), o["label"].casefold()))
    st.session_state["_pred_miss_hosts"] = (_time.time(), options)
    return options


def _miss_item_options(st: Any, tconn: Any, host: dict[str, Any], family: str) -> list[str]:
    """Itens já vistos nas ocorrências do host nessa família (lista fechada, sem digitação livre)."""
    key = f"{host['kind']}|{host['key']}|{family}"
    cache = st.session_state.setdefault("_pred_miss_items", {})
    if key not in cache:
        try:
            rows = tconn.execute(
                "SELECT DISTINCT item_key FROM prediction_events WHERE host_kind=%s AND host_key=%s AND category=%s "
                "AND item_key<>'' ORDER BY item_key LIMIT 50", (host["kind"], host["key"], family)).fetchall()
            cache[key] = [str(r["item_key"]) for r in rows]
        except Exception:
            cache[key] = []
    return cache[key]


def _miss_host_label(host: dict[str, Any]) -> str:
    kind = "agente" if host["kind"] == "agent" else "SNMP"
    return f"{host['client']} · {host['label']} ({kind})" if host["client"] else f"{host['label']} ({kind})"


_MISS_DEFAULTS = {"operational": "host", "security": "sca"}


_MISS_OUTER_KEYS = ("pred_miss_family", "pred_miss_host", "pred_miss_item", "pred_miss_item_other")


def _miss_form(st: Any, *, db_path: str, db_ctx: Any, user: str, clients: list[dict[str, Any]]) -> None:
    """Tipo, host e item ficam FORA do formulário: escolher o host atualiza a lista de itens."""
    from telemetry import open_telemetry_db

    if st.session_state.pop("_pred_miss_reset", False):  # limpa as escolhas depois de registrar
        for key in _MISS_OUTER_KEYS:
            st.session_state.pop(key, None)
    st.caption("Registre o incidente que aconteceu e não foi previsto. Nada é enviado ao cliente. "
               "A hora é a do relógio do servidor (confira com `timedatectl`).")
    allowed = {int(c["id"]) for c in clients if int(c.get("id") or 0) > 0}
    with open_telemetry_db(db_path) as tconn:
        hosts = [h for h in _miss_host_options(st, db_ctx, tconn) if h["client_id"] in allowed]
        if not hosts:
            st.caption("Nenhum host no seu escopo de clientes.")
            return
        f1, f2 = st.columns(2, vertical_alignment="bottom")
        family = f1.selectbox("Tipo de falha", list(outcomes.MISS_FAMILIES), key="pred_miss_family",
                              format_func=lambda k: MISS_FAMILY_LABELS.get(k, k))
        host = f2.selectbox("Host", hosts, key="pred_miss_host", index=None, placeholder="Selecione a máquina…",
                            format_func=_miss_host_label)
        items = _miss_item_options(st, tconn, host, family) if host else []
        default = _MISS_DEFAULTS.get(family)
        if default and default not in items:
            items = [default, *items]
        # Valores do seletor são códigos: "" = qualquer item, "__other__" = digitado (nunca o texto da tela).
        item_any_label = ui_labels.MISS_ITEM_LABELS[ui_labels.MISS_ITEM_ANY]
        if st.session_state.get("pred_miss_item") not in ("", *items, None, ui_labels.MISS_ITEM_OTHER):
            st.session_state.pop("pred_miss_item", None)  # valor antigo em texto: volta ao vazio
        f3, f4 = st.columns(2, vertical_alignment="bottom")
        item = f3.selectbox("Item", [ui_labels.MISS_ITEM_ANY, *items, ui_labels.MISS_ITEM_OTHER], key="pred_miss_item",
                            index=None, placeholder=item_any_label,
                            format_func=ui_labels.label_func(ui_labels.MISS_ITEM_LABELS),
                            disabled=not host, help=None if host else "Escolha o host primeiro.")
        is_other = item == ui_labels.MISS_ITEM_OTHER
        other_item = f4.text_input("Item (escrever)", key="pred_miss_item_other", disabled=not is_other,
                                   placeholder="nome do item") if is_other else ""
        with st.form("pred_miss_form", clear_on_submit=True):
            f5, f6, f7, f8 = st.columns(4, vertical_alignment="bottom")
            occurred = f5.date_input("Data da ocorrência", key="pred_miss_date")
            clock = f6.time_input("Hora", key="pred_miss_time")
            severity = f7.selectbox("Severidade observada", ["WARN", "CRIT"], key="pred_miss_sev")
            ticket = f8.number_input("Chamado (opcional)", min_value=0, step=1, value=0, key="pred_miss_ticket")
            description = st.text_area("O que aconteceu", key="pred_miss_desc", height=80)
            ok = st.form_submit_button("Registrar falha sem aviso", type="primary", key="pred_miss_submit",
                                       width="stretch")
    if not ok:
        return
    if not host:
        st.warning("Selecione o host.")
        return
    item_key = (other_item.strip() if is_other else str(item or "")).strip()
    if is_other and not item_key:
        st.warning("Escreva o item ou escolha \"qualquer item\".")
        return
    # Hora digitada é a do relógio do servidor; record_miss converte para UTC.
    occurred_at = datetime.combine(occurred, clock).astimezone()
    if occurred_at > datetime.now().astimezone() + timedelta(hours=1):
        st.warning("A data da ocorrência está no futuro.")
        return
    with open_telemetry_db(db_path) as tconn:
        try:
            outcomes.record_miss(tconn, family=family, occurred_at=occurred_at.isoformat(),
                                 item_key=item_key, host_kind=host["kind"], host_key=host["key"],
                                 host_label=host["label"], client_id=int(host["client_id"] or 0),
                                 severity=severity, ticket_id=int(ticket) or None,
                                 description=description, actor=user)
            tconn.commit()
        except ValueError as exc:
            st.warning(str(exc))
            return
        recent = outcomes.recent_misses(tconn, [c["id"] for c in clients] or None, limit=10)
    st.session_state["_pred_misses_recent"] = recent
    st.session_state["_pred_miss_reset"] = True
    st.session_state[PRED_NOTICE_KEY] = "Falha sem aviso registrada."
    st.rerun()


def _render_history(st: Any, *, db_path: str, db_ctx: Any, user: str, can_edit: bool, unrated: list[dict[str, Any]],
                    quality: dict[str, Any] | None, is_admin: bool, settings: dict[str, Any],
                    scoped_clients: list[dict[str, Any]] | None = None, misses: dict[str, Any] | None = None) -> None:
    """Histórico das ocorrências: qualidade (só contagens) e encerradas sem avaliação."""
    from telemetry import open_telemetry_db

    if quality is not None:
        families: dict[str, dict[str, int]] = {}
        for item in quality.get("by_signal") or []:
            fam = _signal_family(item["signal"])
            row = families.setdefault(fam, {**{k: 0 for k in QUALITY_COLUMNS}, "correct": 0, "rated": 0})
            for k in QUALITY_COLUMNS:
                row[k] += int(item.get(k) or 0)
            row["correct"] += int(item.get("correct") or 0)
            row["rated"] += int(item.get("rated") or 0)
        totals = quality.get("totals") or {}
        with st.expander(f"Qualidade das previsões · últimos {int(quality.get('since_days') or 180)} dias "
                         f"({int(totals.get('rated') or 0)} avaliados)", expanded=False):
            st.caption("Contagem do retorno do operador por tipo de previsão. As regras continuam decidindo o que "
                       "aparece na lista: nada aqui esconde, reordena ou silencia uma previsão, e alertas CRIT "
                       "continuam sempre visíveis. Nenhum modelo de IA é treinado ou usado.")
            st.caption("**Incidente** reúne as ocorrências da mesma previsão separadas por menos que "
                       f"*Reunião de reaparições* ({int(settings.get('episode_gap_hours', 24) or 24)} h): um sinal que "
                       "vai e volta conta uma vez só. **Acerto** = (Procedeu + Mitigado) ÷ (Procedeu + Mitigado + "
                       "Alarme falso): o alerta evitado por ação humana também foi um alerta correto. O desfecho do "
                       "incidente é a última avaliação feita em qualquer das suas ocorrências. **Com chamado no host** "
                       "é indício: o chamado pode ser de outro problema da mesma máquina.")
            if not families:
                st.caption("Nenhuma ocorrência registrada ainda. As ocorrências passam a ser guardadas a partir da "
                           "primeira análise após a atualização para a 1.6.42.")
            else:
                table = []
                for fam, row in sorted(families.items(), key=lambda kv: (-kv[1]["episodes"], -kv[1]["occurrences"])):
                    entry = {"Previsão": SIGNAL_FAMILY_LABELS.get(fam, fam)}
                    entry.update({label: row[k] for k, label in QUALITY_COLUMNS.items()})
                    entry["Acerto (%)"] = (f"{100.0 * row['correct'] / row['rated']:.0f}%"
                                             if row["rated"] >= outcomes.MIN_SAMPLE_FOR_CONCLUSION else "—")
                    table.append(entry)
                st.dataframe(table, hide_index=True, width="stretch")
            rated = int(totals.get("rated") or 0)
            if rated < outcomes.MIN_SAMPLE_FOR_CONCLUSION:
                st.info(f"Amostra pequena: {rated} de {outcomes.MIN_SAMPLE_FOR_CONCLUSION} ocorrências avaliadas como "
                        "Procedeu ou Alarme falso. Até lá os percentuais são só curiosidade, não servem para "
                        "mudar regras. Lembrete: um disco que não encheu porque alguém limpou é **Mitigado**, "
                        "não alarme falso.")
            c1, c2 = st.columns([1.2, 3], vertical_alignment="center")
            if c1.button("Baixar histórico (CSV)", key="pred_history_csv", width="stretch",
                         help="Ocorrências com valores no alerta, desfechos, autor e chamado, para análise externa"):
                with open_telemetry_db(db_path) as tconn:
                    data = outcomes.export_csv(outcomes.recent_events(tconn, None, limit=20000))
                c2.download_button("Salvar arquivo CSV", data=data, key="pred_history_csv_dl",
                                   file_name="previsoes_ocorrencias.csv", mime="text/csv", width="stretch")
            else:
                c2.caption("O arquivo CSV inclui todos os clientes e fica restrito ao administrador.")

    _render_misses(st, db_path=db_path, db_ctx=db_ctx, user=user, can_edit=can_edit,
                   scoped_clients=scoped_clients or [], misses=misses, is_admin=is_admin)
    with st.expander(f"Ocorrências encerradas sem avaliação ({len(unrated)})", expanded=False):
        st.caption("Previsões que deixaram de aparecer e ninguém marcou o desfecho. Avaliar ajuda a saber se as "
                   "regras atuais são úteis; a avaliação nunca altera o alerta atual.")
        if not unrated:
            st.caption("Nenhuma ocorrência pendente de avaliação.")
            return
        cols = st.columns([1.1, 1.3, 2.6, 0.9, 1.5, 2.7], vertical_alignment="center")
        for col, text in zip(cols, ("Severidade", "Host · cliente", "Previsão", "Chamado", "Período", "Desfecho")):
            col.markdown(f"**{text}**")
        for event in unrated[:25]:
            eid = int(event["id"])
            with st.container(border=True, key=f"pred_hist_row_{eid}"):
                c = st.columns([1.1, 1.3, 2.6, 0.9, 1.5, 2.7], vertical_alignment="center")
                c[0].markdown(_severity_badge(event.get("severity_peak")), unsafe_allow_html=True)
                c[1].markdown(f"**{html.escape(str(event.get('host_label') or ''))}**")
                c[2].markdown(f"{html.escape(str(event.get('title') or ''))}<br><span style='font-size:.8rem;opacity:.7'>"
                              f"{html.escape(SIGNAL_FAMILY_LABELS.get(_signal_family(event.get('signal')), _signal_family(event.get('signal'))))}"
                              f" · {html.escape(outcomes.OUTCOME_LABELS.get(str(event.get('outcome')), ''))}</span>",
                              unsafe_allow_html=True)
                c[3].markdown(f"#{int(event['ticket_id'])}" if event.get("ticket_id") else "—")
                c[4].markdown(f"<span style='font-size:.8rem'>{_fmt_dt(event.get('opened_at'))}<br>→ {_fmt_dt(event.get('closed_at'))}</span>",
                              unsafe_allow_html=True)
                with c[5]:
                    _outcome_buttons_event(st, db_path=db_path, event_id=eid, user=user, can_edit=can_edit)
        if len(unrated) > 25:
            st.caption(f"Exibindo as 25 mais recentes de {len(unrated)}.")


def _outcome_buttons_event(st: Any, *, db_path: str, event_id: int, user: str, can_edit: bool) -> None:
    from telemetry import open_telemetry_db

    cols = st.columns(3, vertical_alignment="top")
    for col, (code, label, _bg, _fg, tip) in zip(cols, OUTCOME_BUTTONS):
        if col.button(label, key=f"pred_hist_out_{event_id}_{code}", width="stretch", disabled=not can_edit, help=tip):
            with open_telemetry_db(db_path) as tconn:
                outcomes.mark_outcome(tconn, event_id=event_id, outcome=code, actor=user)
                tconn.commit()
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
            c1, c2, c3, c4, c5 = st.columns(5, vertical_alignment="bottom")
            enabled = c1.toggle(predictive.SETTING_SPECS["enabled"][4], value=bool(settings["enabled"]),
                                key="pred_set_enabled", help=predictive.SETTING_SPECS["enabled"][5])
            interval = c2.number_input(predictive.SETTING_SPECS["run_interval_minutes"][4], min_value=5, max_value=1440,
                                       value=int(settings["run_interval_minutes"]), step=5, key="pred_set_interval")
            keep_days = c3.number_input(predictive.SETTING_SPECS["keep_days"][4], min_value=7, max_value=400,
                                        value=int(settings["keep_days"]), step=7, key="pred_set_keep")
            events_keep = c4.number_input(predictive.SETTING_SPECS["events_keep_days"][4], min_value=0, max_value=3650,
                                          value=int(settings.get("events_keep_days", 0) or 0), step=30,
                                          key="pred_set_events_keep",
                                          help=predictive.SETTING_SPECS["events_keep_days"][5])
            gap = c5.number_input(predictive.SETTING_SPECS["episode_gap_hours"][4], min_value=1, max_value=168,
                                  value=int(settings.get("episode_gap_hours", 24) or 24), step=1,
                                  key="pred_set_episode_gap", help=predictive.SETTING_SPECS["episode_gap_hours"][5])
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
                "events_keep_days": events_keep, "episode_gap_hours": gap,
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
        try:
            open_events = outcomes.open_events_by_key(tconn, [str(p.get("dedupe_key")) for p in open_preds])
            unrated_events = outcomes.recent_events(tconn, client_ids, limit=40, only_unrated=True)
            quality = outcomes.quality_summary(tconn, days=180) if is_admin_user else None
            misses = outcomes.misses_summary(tconn, None if is_admin_user else client_ids, days=180)
        except Exception:  # o histórico não pode impedir a lista de previsões
            LOGGER.exception("Falha ao ler o histórico de ocorrências das previsões")
            open_events, unrated_events, quality, misses = {}, [], None, None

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
                _render_row(st, pred, db_path=db_path, user=username, can_edit=can_edit, now=now,
                            event=open_events.get(str(pred.get("dedupe_key"))))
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

    _render_history(st, db_path=db_path, db_ctx=db_ctx, user=username, can_edit=can_edit, unrated=unrated_events,
                    quality=quality, is_admin=bool(is_admin_user), settings=settings,
                    scoped_clients=scoped_clients, misses=misses)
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
