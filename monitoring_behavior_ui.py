# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Interface das regras de comportamento da monitoração (condições → ações).

Estrutura da tela:
1. tabela resumida das regras (prioridade, quem afeta, o que muda, ativa);
2. edição/duplicação/exclusão da regra escolhida;
3. formulário "Nova regra" em três blocos (Condições | Ações | Exceções) com
   botões Salvar e Cancelar alinhados na mesma linha;
4. simulador: aplica as regras a um host/item escolhido e mostra o resultado.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from client_scope import client_selector_label
import monitoring_behavior_rules as bh

_TAGS_PLACEHOLDER = "Escolha os rótulos (opcional)"
_CAT_PLACEHOLDER = "Escolha as categorias (opcional)"
_KINDS_PLACEHOLDER = "Escolha os tipos de item (opcional)"
_STATES_PLACEHOLDER = "Escolha os estados de origem (opcional)"
_HOSTS_PLACEHOLDER = "Escolha hosts específicos (opcional)"
_CLIENTS_PLACEHOLDER = "Escolha clientes específicos (opcional)"


def _decode(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            return {}
    return raw if isinstance(raw, dict) else {}


def _mode_label(mode: str) -> str:
    return dict(bh.RULE_MODES).get(str(mode or "first"), dict(bh.RULE_MODES)["first"])


def _client_labeler(names: dict[int, str]):
    def labeler(ids: list[int]) -> str:
        labels = [names.get(int(i), f"#{i}") for i in ids]
        return ", ".join(labels[:3]) + (f" +{len(labels) - 3}" if len(labels) > 3 else "")
    return labeler


def _rules_table(rules: list[dict[str, Any]], names: dict[int, str]) -> list[dict[str, Any]]:
    labeler = _client_labeler(names)
    rows = []
    for rule in rules:
        rows.append({
            "Prioridade": int(rule.get("priority") or 100),
            "Regra": str(rule.get("name") or ""),
            "Aplica": _mode_label(rule.get("mode")),
            "Afeta (condições)": bh.summarize_conditions(rule.get("conditions_json"), labeler),
            "Ações": bh.summarize_actions(rule.get("actions_json")),
            "Ativa": "Sim" if int(rule.get("enabled") or 0) else "Não",
        })
    return rows


def _rule_form(
    st: Any, *, form_key: str, rule: dict[str, Any] | None, scoped_clients: list[dict[str, Any]],
    machine_options: dict[int, str], all_tags: list[str], all_categories: list[str],
    submit_label: str, suffix: str, show_cancel: bool = False,
) -> tuple[dict[str, Any], bool] | None:
    """Formulário da regra. Retorna (dados, True) ao salvar; (dados, False) ao cancelar; None."""
    rule = rule or {}
    cond = _decode(rule.get("conditions_json") if "conditions_json" in rule else rule.get("conditions"))
    cond = bh.normalize_conditions(cond) if cond else {}
    act = _decode(rule.get("actions_json") if "actions_json" in rule else rule.get("actions"))
    client_names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
    k = lambda field: f"{form_key}_{field}_{suffix}"  # noqa: E731

    with st.form(form_key, border=False):
        h1, h2, h3 = st.columns([2.6, 1.4, 1], vertical_alignment="bottom")
        name = h1.text_input("Nome da regra", value=str(rule.get("name") or ""), max_chars=120,
                             placeholder="Ex.: Impressoras sem alerta de papel", key=k("name"))
        prio = h2.number_input("Prioridade (menor vence primeiro)", min_value=0, max_value=9999,
                               value=int(rule.get("priority") or 100), step=10, key=k("prio"))
        enabled = h3.checkbox("Ativa", value=bool(int(rule.get("enabled", 1)) if rule else True), key=k("enabled"))
        mode_keys = [key for key, _ in bh.RULE_MODES]
        mode = st.selectbox("Quando mais de uma regra casar", mode_keys, index=mode_keys.index(rule.get("mode") or "first"),
                            format_func=_mode_label, key=k("mode"))
        description = st.text_input("Descrição (opcional)", value=str(rule.get("description") or ""), max_chars=500, key=k("desc"))

        st.markdown("**Condições — quem a regra afeta**")
        c1, c2 = st.columns(2)
        sel_clients = c1.multiselect("Clientes", list(client_names), default=[i for i in cond.get("client_ids", []) if i in client_names],
                                     format_func=lambda i: client_names[i], placeholder=_CLIENTS_PLACEHOLDER, key=k("clients"))
        sel_hosts = c2.multiselect("Hosts (agente ou SNMP)", list(machine_options),
                                   default=[i for i in cond.get("machine_ids", []) if i in machine_options],
                                   format_func=lambda i: machine_options[i], placeholder=_HOSTS_PLACEHOLDER, key=k("hosts"))
        c3, c4 = st.columns(2)
        sel_tags = c3.multiselect("Rótulos (tag)", all_tags, default=[t for t in cond.get("host_tags", []) if t in all_tags],
                                  placeholder=_TAGS_PLACEHOLDER, key=k("tags"))
        sel_cats = c4.multiselect("Categoria da máquina", all_categories,
                                  default=[c for c in cond.get("categories", []) if c in all_categories],
                                  placeholder=_CAT_PLACEHOLDER, key=k("cats"))
        c5, c6, c7 = st.columns(3)
        os_pat = c5.text_input("Sistema operacional (regex)", value=str(cond.get("os_pattern") or ""),
                               placeholder="windows|linux", max_chars=200, key=k("os"))
        host_pat = c6.text_input("Nome do host (regex)", value=str(cond.get("host_pattern") or ""),
                                 placeholder="^PDV-|impress", max_chars=200, key=k("hostpat"))
        item_pat = c7.text_input("Nome do item (regex)", value=str(cond.get("item_pattern") or ""),
                                 placeholder="papel|toner", max_chars=200, key=k("itempat"))
        c8, c9 = st.columns(2)
        sel_kinds = c8.multiselect("Tipo de item", list(bh.ITEM_KIND_KEYS), default=[x for x in cond.get("item_kinds", [])],
                                   format_func=lambda x: bh.ITEM_KIND_LABELS.get(x, x), placeholder=_KINDS_PLACEHOLDER, key=k("kinds"))
        sel_states = c9.multiselect("Estado de origem", list(bh.STATES), default=[x for x in cond.get("states", [])],
                                    placeholder=_STATES_PLACEHOLDER, key=k("states"))

        st.markdown("**Exceções — quem fica de fora**")
        e1, e2 = st.columns(2)
        exc_clients = e1.multiselect("Exceto clientes", list(client_names),
                                     default=[i for i in cond.get("except_client_ids", []) if i in client_names],
                                     format_func=lambda i: client_names[i], placeholder=_CLIENTS_PLACEHOLDER, key=k("excclients"))
        exc_hosts = e2.multiselect("Exceto hosts", list(machine_options),
                                   default=[i for i in cond.get("except_machine_ids", []) if i in machine_options],
                                   format_func=lambda i: machine_options[i], placeholder=_HOSTS_PLACEHOLDER, key=k("exchosts"))
        e3, e4, e5 = st.columns(3)
        exc_tags = e3.multiselect("Exceto rótulos", all_tags, default=[t for t in cond.get("except_host_tags", []) if t in all_tags],
                                  placeholder=_TAGS_PLACEHOLDER, key=k("exctags"))
        exc_host_pat = e4.text_input("Exceto host (regex)", value=str(cond.get("except_host_pattern") or ""), max_chars=200, key=k("exchostpat"))
        exc_item_pat = e5.text_input("Exceto item (regex)", value=str(cond.get("except_item_pattern") or ""), max_chars=200, key=k("excitempat"))

        st.markdown("**Ações — o que muda**")
        a1, a2, a3, a4 = st.columns(4, vertical_alignment="bottom")
        sev_keys = ["", "OK", "WARN", "CRIT"]
        sev_labels = {"": "Manter (padrão do check)", "OK": "Tratar como OK (não conta)",
                      "WARN": "Rebaixar para WARN", "CRIT": "Elevar para CRIT"}
        sev = a1.selectbox("Severidade", sev_keys, index=sev_keys.index(str(act.get("severity") or "")) if str(act.get("severity") or "") in sev_keys else 0,
                           format_func=lambda x: sev_labels[x], key=k("sev"))
        notify = a2.selectbox("Notificações", ["manter", "sim", "nao"], index=["manter", "sim", "nao"].index(
            "manter" if "notify" not in act else ("sim" if act.get("notify") else "nao")),
            format_func=lambda x: {"manter": "Manter", "sim": "Notificar", "nao": "Não notificar"}[x], key=k("notify"))
        tickets = a3.selectbox("Chamados automáticos", ["manter", "sim", "nao"], index=["manter", "sim", "nao"].index(
            "manter" if "open_tickets" not in act else ("sim" if act.get("open_tickets") else "nao")),
            format_func=lambda x: {"manter": "Manter", "sim": "Permitir", "nao": "Não abrir"}[x], key=k("tickets"))
        sla = a4.selectbox("SLA", ["manter", "sim", "nao"], index=["manter", "sim", "nao"].index(
            "manter" if "include_in_sla" not in act else ("sim" if act.get("include_in_sla") else "nao")),
            format_func=lambda x: {"manter": "Manter", "sim": "Contar", "nao": "Fora do SLA"}[x], key=k("sla"))
        health = st.checkbox("Não contar estes itens na saúde do host (estado geral OK/WARN/CRIT)",
                             value=act.get("count_in_host_status") is False, key=k("health"))

        b1, b2, _ = st.columns([1, 1, 3.2], vertical_alignment="bottom")
        saved = b1.form_submit_button(submit_label, type="primary", width="stretch")
        cancelled = b2.form_submit_button("Cancelar", width="stretch") if show_cancel else False

    data: dict[str, Any] = {
        "name": name, "priority": int(prio), "enabled": bool(enabled), "mode": mode, "description": description,
        "conditions": {
            "client_ids": sel_clients, "machine_ids": sel_hosts, "host_tags": sel_tags, "categories": sel_cats,
            "os_pattern": os_pat, "host_pattern": host_pat, "item_pattern": item_pat,
            "item_kinds": sel_kinds, "states": sel_states,
            "except_client_ids": exc_clients, "except_machine_ids": exc_hosts, "except_host_tags": exc_tags,
            "except_host_pattern": exc_host_pat, "except_item_pattern": exc_item_pat,
        },
        "actions": {},
    }
    if sev:
        data["actions"]["severity"] = sev
    if notify != "manter":
        data["actions"]["notify"] = notify == "sim"
    if tickets != "manter":
        data["actions"]["open_tickets"] = tickets == "sim"
    if sla != "manter":
        data["actions"]["include_in_sla"] = sla == "sim"
    if health:
        data["actions"]["count_in_host_status"] = False
    if saved:
        return data, True
    if cancelled:
        return data, False
    return None


def _collect_tags_and_categories(main_conn: Any, machine_ids: list[int]) -> tuple[list[str], list[str]]:
    tags: set[str] = set()
    categories: set[str] = set()
    if main_conn is None or not machine_ids:
        return [], []
    try:
        rows = main_conn.execute("SELECT DISTINCT tag FROM monitoring_host_tags ORDER BY tag").fetchall()
        tags = {str(r["tag"]) for r in rows if str(r["tag"] or "").strip()}
    except Exception:  # noqa: BLE001
        pass
    try:
        placeholders = ",".join("%s" for _ in machine_ids[:500])
        rows = main_conn.execute(
            f"SELECT DISTINCT category FROM machines WHERE id IN ({placeholders}) AND category IS NOT NULL", machine_ids[:500]
        ).fetchall()
        categories = {str(r["category"]) for r in rows if str(r["category"] or "").strip()}
    except Exception:  # noqa: BLE001
        pass
    return sorted(tags, key=str.casefold), sorted(categories, key=str.casefold)


def render_behavior_rules_expander(
    st: Any, *, db_ctx: Any, db_path: str, scoped_clients: list[dict[str, Any]], scoped_enriched: list[dict[str, Any]],
    user: dict[str, Any], can_edit: bool, audit_event: Any = None,
) -> None:
    from telemetry import open_telemetry_db

    st.caption(
        "Regras de comportamento mudam como o sistema trata um item monitorado, sem mexer no agente: severidade "
        "(tratar como OK, rebaixar ou elevar), notificações, abertura de chamados, SLA e contagem na saúde do host. "
        "A regra vale para quem atende **todas** as condições e nenhuma exceção. Com várias regras casando, vence a "
        "de menor prioridade (primeira); o modo escolhido em cada regra define como combinar."
    )
    machine_options: dict[int, str] = {}
    for machine in scoped_enriched:
        mid = int(machine.get("machine_id") or 0)
        if mid:
            machine_options[mid] = (f"{machine.get('client_label') or ''} · {machine.get('machine_name') or mid}"
                                    + (" · SNMP" if str(machine.get("monitor_kind") or "").lower() == "snmp" else ""))
    client_names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
    machine_ids = list(machine_options)
    with db_ctx() as main_conn:
        all_tags, all_categories = _collect_tags_and_categories(main_conn, machine_ids)

    with open_telemetry_db(db_path) as tconn:
        rules = bh.list_rules(tconn)
        if rules:
            st.dataframe(_rules_table(rules, client_names), hide_index=True, width="stretch")
        else:
            st.caption("Nenhuma regra de comportamento cadastrada. Sem regras, o sistema usa o comportamento padrão dos checks.")
        if not can_edit:
            return
        by_id = {int(r["id"]): r for r in rules}
        username = str(user.get("username") or "admin")
        audit = audit_event or (lambda *a, **k: None)

        # --- Editar / duplicar / ativar / excluir ---------------------------
        if rules:
            with st.expander("Gerenciar regras existentes · editar, ativar/desativar, excluir", expanded=False):
                labels = {rid: f"{r['name']} (prioridade {int(r['priority'])})" for rid, r in by_id.items()}
                m1, m2 = st.columns([2.4, 1.6], vertical_alignment="bottom")
                target = m1.selectbox("Regra", list(labels), format_func=lambda i: labels[i], key="mon_bh_manage")
                current = by_id[int(target)]
                is_enabled = bool(int(current.get("enabled") or 0))
                m2.caption("Ativa" if is_enabled else "Inativa")
                e1, e2, e3, e4 = st.columns(4, vertical_alignment="bottom")
                editing = e1.toggle("Editar esta regra", value=False, key=f"mon_bh_edit_{int(target)}")
                duplicating = e2.toggle("Criar cópia", value=False, key=f"mon_bh_dup_{int(target)}")
                toggle_label = "Desativar" if is_enabled else "Ativar"
                if e3.button(toggle_label, key=f"mon_bh_toggle_{int(target)}", width="stretch"):
                    bh.set_enabled(tconn, int(target), not is_enabled)
                    audit("UPDATE_MONITORING_BEHAVIOR_RULE", "monitoring", int(target), {"enabled": not is_enabled})
                    st.rerun()
                confirm_delete = st.checkbox("Confirmo excluir a regra escolhida", key=f"mon_bh_confirm_{int(target)}")
                if e4.button("Excluir regra", key=f"mon_bh_delete_{int(target)}", disabled=not confirm_delete, width="stretch"):
                    bh.delete_rule(tconn, int(target))
                    audit("DELETE_MONITORING_BEHAVIOR_RULE", "monitoring", int(target), {"name": current.get("name")})
                    st.rerun()
                if editing or duplicating:
                    base = dict(current)
                    if duplicating:
                        base = {**base, "id": None, "name": f"{base.get('name')} (cópia)"}
                    result = _rule_form(
                        st, form_key=f"mon_bh_edit_form_{int(target)}", rule=base,
                        scoped_clients=scoped_clients, machine_options=machine_options,
                        all_tags=all_tags, all_categories=all_categories,
                        submit_label="Salvar alterações" if editing else "Salvar cópia",
                        suffix=f"e{int(target)}{'d' if duplicating else ''}", show_cancel=True,
                    )
                    if result is not None:
                        data, submit = result
                        if not submit:
                            st.info("Edição cancelada; nada foi alterado.")
                        else:
                            try:
                                rule_id = bh.save_rule(tconn, data, created_by=username,
                                                       rule_id=None if duplicating else int(target))
                                audit("UPSERT_MONITORING_BEHAVIOR_RULE", "monitoring", rule_id,
                                      {"name": data["name"], "mode": data["mode"]})
                                st.success("Regra salva.")
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))

        # --- Nova regra -------------------------------------------------------
        with st.expander("Criar nova regra de comportamento", expanded=not rules):
            result = _rule_form(
                st, form_key="mon_bh_new_form", rule=None, scoped_clients=scoped_clients,
                machine_options=machine_options, all_tags=all_tags, all_categories=all_categories,
                submit_label="Salvar regra", suffix="new", show_cancel=False,
            )
            if result is not None:
                data, submit = result
                if submit:
                    try:
                        rule_id = bh.save_rule(tconn, data, created_by=username)
                        audit("CREATE_MONITORING_BEHAVIOR_RULE", "monitoring", rule_id,
                              {"name": data["name"], "mode": data["mode"]})
                        st.success("Regra criada.")
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))

        # --- Simulador ----------------------------------------------------------
        with st.expander("Simular regras com um host e um item", expanded=False):
            if not machine_options:
                st.caption("Nenhuma máquina no filtro atual.")
            else:
                s1, s2 = st.columns([1.4, 1.6], vertical_alignment="bottom")
                host_id = s1.selectbox("Host", list(machine_options), format_func=lambda i: machine_options[i],
                                       key="mon_bh_sim_host")
                item_name = s2.text_input("Item (código do alerta ou nome)", placeholder="svc_down:papel ou cpu_high",
                                          key="mon_bh_sim_item")
                state = st.radio("Estado de origem", list(bh.STATES[:3]), horizontal=True, key="mon_bh_sim_state")
                if st.button("Simular", key="mon_bh_sim_run", type="primary"):
                    code = item_name if "_" in item_name or ":" in item_name else ""
                    label = item_name if not code else ""
                    with db_ctx() as main_conn:
                        from monitoring_behavior_rules import host_context
                        ctx = host_context(main_conn, int(host_id), 0)
                    ctx.update({"item_name": code or label, "item_kind": bh.item_kind(code, label, "machine"),
                                "state": state, "target_kind": "machine"})
                    result = bh.resolve_behavior(bh.load_behavior_rules(tconn), ctx)
                    matched = result.get("matched_rules") or []
                    if matched:
                        st.success("Regras que casaram (em ordem de prioridade): " + " → ".join(matched))
                        st.markdown(f"**Resultado:** {bh.summarize_actions(result)}")
                    else:
                        st.info("Nenhuma regra casou para este host/item/estado: vale o comportamento padrão do check.")
