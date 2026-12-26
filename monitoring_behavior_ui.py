# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Interface das regras de comportamento da monitoração (condições → ações).

Estrutura da tela:
1. tabela resumida das regras (prioridade, quem afeta, o que muda, ativa);
2. gerenciamento: editar/duplicar, ativar/desativar e excluir a regra escolhida;
3. formulário "Nova regra" em blocos Condições | Exceções | Ações, com os botões
   Salvar e Cancelar alinhados na mesma linha;
4. simulador: aplica as regras a um host/item escolhido e mostra o resultado.

O formulário não usa ``st.form``: cada escolha recalcula na hora as listas
dependentes — "Hosts (agente ou SNMP)" mostra só os hosts dos clientes
selecionados (com agentes e alvos SNMP) e "Exceto clientes" respeita a
quantidade de clientes escolhida em Clientes.
"""
from __future__ import annotations

import json
from typing import Any

from client_scope import client_selector_label
import monitoring_behavior_rules as bh

_HOST_AGENT = "agente"
_HOST_SNMP = "SNMP"
_TAGS_PLACEHOLDER = "Escolha os rótulos (opcional)"
_CAT_PLACEHOLDER = "Escolha as categorias (opcional)"
_KINDS_PLACEHOLDER = "Escolha os tipos de item (opcional)"
_STATES_PLACEHOLDER = "Escolha os estados de origem (opcional)"
_CLIENTS_PLACEHOLDER = "Todos os clientes (deixe vazio)"
_HOSTS_PLACEHOLDER = "Todos os hosts dos clientes escolhidos"
_EXCEPT_CLIENTS_ALL = "Escolha os clientes que ficam de fora (opcional)"
_EXCEPT_CLIENTS_SOME = "Escolha, entre os clientes selecionados, quem fica de fora"
_EXCEPT_CLIENTS_NONE = "Indisponível com um único cliente selecionado"
_FIELDS = (
    "name", "prio", "enabled", "mode", "desc", "clients", "hosts", "tags", "cats", "os", "hostpat", "itempat",
    "kinds", "states", "excclients", "exchosts", "exctags", "exchostpat", "excitempat", "sev", "notify",
    "tickets", "sla", "health",
)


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
    return [
        {
            "Prioridade": int(rule.get("priority") or 100),
            "Regra": str(rule.get("name") or ""),
            "Aplica": _mode_label(rule.get("mode")),
            "Afeta (condições)": bh.summarize_conditions(rule.get("conditions_json"), labeler),
            "Ações": bh.summarize_actions(rule.get("actions_json")),
            "Ativa": "Sim" if int(rule.get("enabled") or 0) else "Não",
        }
        for rule in rules
    ]


# ---------------------------------------------------------------------------
# Hosts e clientes disponíveis
# ---------------------------------------------------------------------------

def build_host_options(
    scoped_enriched: list[dict[str, Any]] | None, scoped_snmp: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Hosts monitorados do filtro atual: máquinas com agente e alvos SNMP."""
    options: list[dict[str, Any]] = []
    for machine in scoped_enriched or []:
        mid = int(machine.get("machine_id") or 0)
        if not mid:
            continue
        client = str(machine.get("client_label") or "").strip()
        name = str(machine.get("machine_name") or f"Máquina {mid}").strip()
        options.append({
            "key": f"m:{mid}", "kind": _HOST_AGENT, "machine_id": mid, "client_id": int(machine.get("client_id") or 0),
            "client_label": client, "snmp": "", "label": f"{client + ' · ' if client else ''}{name} · agente",
        })
    seen: set[str] = set()
    for target in scoped_snmp or []:
        collector = int(target.get("collector_machine_id") or 0)
        name = str(target.get("target_name") or "").strip()
        snmp_key = bh.snmp_target_key(collector, name)
        if not snmp_key or snmp_key in seen:
            continue
        seen.add(snmp_key)
        client = str(target.get("client_label") or "").strip()
        host = str(target.get("target_host") or "").strip()
        base = f"{client + ' · ' if client else ''}{name}"
        options.append({
            "key": f"s:{snmp_key}", "kind": _HOST_SNMP, "machine_id": collector,
            "client_id": int(target.get("client_id") or 0), "client_label": client, "snmp": snmp_key,
            "label": f"{base} ({host}) · SNMP" if host else f"{base} · SNMP",
        })
    options.sort(key=lambda o: (o["client_label"].casefold(), o["kind"] != _HOST_AGENT, o["label"].casefold()))
    return options


def _hosts_for_clients(hosts: list[dict[str, Any]], client_ids: list[int]) -> list[dict[str, Any]]:
    if not client_ids:
        return list(hosts)
    wanted = {int(c) for c in client_ids}
    return [h for h in hosts if int(h["client_id"]) in wanted]


def _seed_state(st: Any, key: str, value: Any) -> None:
    """Define o valor de um widget antes de ele ser criado (padrão/edição)."""
    st.session_state[key] = value


def clear_rule_form_state(st: Any, form_key: str, suffix: str) -> None:
    """Limpa os campos do formulário (usado por Cancelar e após salvar)."""
    for field in _FIELDS:
        st.session_state.pop(f"{form_key}_{field}_{suffix}", None)
    st.session_state.pop(f"{form_key}_seed_{suffix}", None)


def _rule_form(
    st: Any, *, form_key: str, rule: dict[str, Any] | None, scoped_clients: list[dict[str, Any]],
    hosts: list[dict[str, Any]], all_tags: list[str], all_categories: list[str],
    submit_label: str, suffix: str, show_cancel: bool = False,
) -> tuple[dict[str, Any], bool] | None:
    """Formulário da regra. Retorna (dados, True) ao salvar; (dados, False) ao cancelar; None."""
    rule = rule or {}
    cond = _decode(rule.get("conditions_json") if "conditions_json" in rule else rule.get("conditions"))
    cond = bh.normalize_conditions(cond) if cond else {}
    act = _decode(rule.get("actions_json") if "actions_json" in rule else rule.get("actions"))
    client_names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
    host_by_key = {h["key"]: h for h in hosts}
    k = lambda field: f"{form_key}_{field}_{suffix}"  # noqa: E731
    seed = f"{form_key}_seed_{suffix}"
    if not st.session_state.get(seed):
        client_ids = [i for i in cond.get("client_ids", []) if i in client_names]
        agent_keys = [f"m:{i}" for i in cond.get("machine_ids", []) if f"m:{i}" in host_by_key]
        snmp_keys = [f"s:{key}" for key in cond.get("snmp_targets", []) if f"s:{key}" in host_by_key]
        _seed_state(st, k("clients"), client_ids)
        _seed_state(st, k("hosts"), agent_keys + snmp_keys)
        _seed_state(st, k("excclients"), [i for i in cond.get("except_client_ids", []) if i in client_names])
        exc_keys = ([f"m:{i}" for i in cond.get("except_machine_ids", [])]
                    + [f"s:{key}" for key in cond.get("except_snmp_targets", [])])
        _seed_state(st, k("exchosts"), [key for key in exc_keys if key in host_by_key])
        st.session_state[seed] = True

    # Listas dependentes recalculadas a cada interação (fora de st.form).
    selected_clients = [int(c) for c in st.session_state.get(k("clients"), []) if int(c) in client_names]
    visible_hosts = _hosts_for_clients(hosts, selected_clients)
    visible_host_keys = [h["key"] for h in visible_hosts]
    st.session_state[k("hosts")] = [key for key in st.session_state.get(k("hosts"), []) if key in host_by_key and key in visible_host_keys]
    st.session_state[k("exchosts")] = [key for key in st.session_state.get(k("exchosts"), []) if key in host_by_key and key in visible_host_keys]
    if not selected_clients:
        except_client_options = list(client_names)
        except_help = "Nenhum cliente em Clientes = todos; escolha aqui quem fica de fora."
    elif len(selected_clients) == 1:
        except_client_options = []
        except_help = "Com um único cliente selecionado não há exceção de cliente: escolha mais clientes em Clientes para excluir alguns."
    else:
        except_client_options = [cid for cid in client_names if cid in selected_clients]
        except_help = "Somente os clientes escolhidos em Clientes aparecem aqui."
    st.session_state[k("excclients")] = [cid for cid in st.session_state.get(k("excclients"), []) if cid in except_client_options]

    h1, h2, h3 = st.columns([2.6, 1.4, 1], vertical_alignment="bottom")
    name = h1.text_input("Nome da regra", value=str(rule.get("name") or ""), max_chars=120,
                         placeholder="Ex.: Impressoras sem alerta de papel", key=k("name"))
    prio = h2.number_input("Prioridade (menor vence primeiro)", min_value=0, max_value=9999,
                           value=int(rule.get("priority") or 100), step=10, key=k("prio"))
    enabled = h3.checkbox("Ativa", value=bool(int(rule.get("enabled", 1)) if rule else True), key=k("enabled"))
    m1, m2 = st.columns([1.4, 2.6], vertical_alignment="bottom")
    mode_keys = list(bh.RULE_MODE_KEYS)
    mode = m1.selectbox("Quando mais de uma regra casar", mode_keys, index=mode_keys.index(rule.get("mode") or "first"),
                        format_func=_mode_label, key=k("mode"))
    description = m2.text_input("Descrição (opcional)", value=str(rule.get("description") or ""), max_chars=500, key=k("desc"))

    st.markdown("**Condições — quem a regra afeta**")
    c1, c2 = st.columns(2)
    sel_clients = c1.multiselect("Clientes", list(client_names), format_func=lambda i: client_names[i],
                                 placeholder=_CLIENTS_PLACEHOLDER, key=k("clients"),
                                 help="Vazio = todos os clientes. Escolher clientes limita os hosts abaixo a eles.")
    host_labels = {h["key"]: h["label"] for h in visible_hosts}
    sel_hosts = c2.multiselect(
        "Hosts (agente ou SNMP)", visible_host_keys, format_func=lambda key: host_labels.get(key, key),
        placeholder=_HOSTS_PLACEHOLDER if visible_host_keys else "Nenhum host monitorado para os clientes escolhidos",
        key=k("hosts"), disabled=not visible_host_keys,
    )
    st.caption(f"{len(visible_hosts)} host(s) disponível(is): "
               f"{sum(h['kind'] == _HOST_AGENT for h in visible_hosts)} com agente, "
               f"{sum(h['kind'] == _HOST_SNMP for h in visible_hosts)} SNMP"
               + " · vazio = todos os hosts dos clientes escolhidos.")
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
    exc_clients = e1.multiselect(
        "Exceto clientes", except_client_options, format_func=lambda i: client_names.get(i, str(i)),
        placeholder=(_EXCEPT_CLIENTS_ALL if not selected_clients
                     else (_EXCEPT_CLIENTS_SOME if except_client_options else _EXCEPT_CLIENTS_NONE)),
        disabled=not except_client_options, help=except_help, key=k("excclients"),
    )
    exc_hosts = e2.multiselect("Exceto hosts (agente ou SNMP)", visible_host_keys,
                               format_func=lambda key: host_labels.get(key, key),
                               placeholder="Escolha hosts que ficam de fora (opcional)",
                               disabled=not visible_host_keys, key=k("exchosts"))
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
    saved = b1.button(submit_label, type="primary", width="stretch", key=k("save"))
    cancelled = b2.button("Cancelar", width="stretch", key=k("cancel")) if show_cancel else False

    agent_ids = [host_by_key[key]["machine_id"] for key in sel_hosts if host_by_key[key]["kind"] == _HOST_AGENT]
    snmp_keys = [host_by_key[key]["snmp"] for key in sel_hosts if host_by_key[key]["kind"] == _HOST_SNMP]
    exc_agent_ids = [host_by_key[key]["machine_id"] for key in exc_hosts if host_by_key[key]["kind"] == _HOST_AGENT]
    exc_snmp = [host_by_key[key]["snmp"] for key in exc_hosts if host_by_key[key]["kind"] == _HOST_SNMP]
    data: dict[str, Any] = {
        "name": name, "priority": int(prio), "enabled": bool(enabled), "mode": mode, "description": description,
        "conditions": {
            "client_ids": sel_clients, "machine_ids": agent_ids, "snmp_targets": snmp_keys,
            "host_tags": sel_tags, "categories": sel_cats,
            "os_pattern": os_pat, "host_pattern": host_pat, "item_pattern": item_pat,
            "item_kinds": sel_kinds, "states": sel_states,
            "except_client_ids": exc_clients, "except_machine_ids": exc_agent_ids,
            "except_snmp_targets": exc_snmp, "except_host_tags": exc_tags,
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
    scoped_snmp: list[dict[str, Any]] | None = None,
) -> None:
    from telemetry import open_telemetry_db

    st.caption(
        "Regras de comportamento mudam como o sistema trata um item monitorado, sem mexer no agente: severidade "
        "(tratar como OK, rebaixar ou elevar), notificações, abertura de chamados, SLA e contagem na saúde do host. "
        "A regra vale para quem atende **todas** as condições e nenhuma exceção. Com várias regras casando, vence a "
        "de menor prioridade (primeira); o modo escolhido em cada regra define como combinar."
    )
    hosts = build_host_options(scoped_enriched, scoped_snmp)
    host_labels = {h["key"]: h["label"] for h in hosts}
    client_names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
    machine_ids = sorted({h["machine_id"] for h in hosts})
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
                m2.markdown(f"**Situação:** {'ativa' if is_enabled else 'inativa'}")
                e1, e2, e3, e4 = st.columns(4, vertical_alignment="bottom")
                editing = e1.toggle("Editar esta regra", value=False, key=f"mon_bh_edit_{int(target)}")
                duplicating = e2.toggle("Criar cópia", value=False, key=f"mon_bh_dup_{int(target)}")
                toggle_label = "Desativar" if is_enabled else "Ativar"
                if e3.button(toggle_label, key=f"mon_bh_toggle_{int(target)}", width="stretch"):
                    bh.set_enabled(tconn, int(target), not is_enabled)
                    audit("UPDATE_MONITORING_BEHAVIOR_RULE", "monitoring", int(target), {"enabled": not is_enabled})
                    st.rerun()
                e3.caption("&nbsp;", unsafe_allow_html=True)
                confirm_delete = st.checkbox("Confirmo excluir a regra escolhida", key=f"mon_bh_confirm_{int(target)}")
                if e4.button("Excluir regra", key=f"mon_bh_delete_{int(target)}", disabled=not confirm_delete, width="stretch"):
                    bh.delete_rule(tconn, int(target))
                    audit("DELETE_MONITORING_BEHAVIOR_RULE", "monitoring", int(target), {"name": current.get("name")})
                    st.rerun()
                if editing or duplicating:
                    form_key = f"mon_bh_edit_form_{int(target)}"
                    suffix = f"e{int(target)}{'d' if duplicating else ''}"
                    base = dict(current)
                    if duplicating:
                        base = {**base, "id": None, "name": f"{base.get('name')} (cópia)"}
                    result = _rule_form(
                        st, form_key=form_key, rule=base, scoped_clients=scoped_clients, hosts=hosts,
                        all_tags=all_tags, all_categories=all_categories,
                        submit_label="Salvar alterações" if editing else "Salvar cópia",
                        suffix=suffix, show_cancel=True,
                    )
                    if result is not None:
                        data, submit = result
                        if not submit:
                            clear_rule_form_state(st, form_key, suffix)
                            st.info("Edição cancelada; nada foi alterado.")
                        else:
                            try:
                                rule_id = bh.save_rule(tconn, data, created_by=username,
                                                       rule_id=None if duplicating else int(target))
                                audit("UPSERT_MONITORING_BEHAVIOR_RULE", "monitoring", rule_id,
                                      {"name": data["name"], "mode": data["mode"]})
                                clear_rule_form_state(st, form_key, suffix)
                                st.success("Regra salva.")
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))

        # --- Nova regra -------------------------------------------------------
        with st.expander("Criar nova regra de comportamento", expanded=not rules):
            form_key = "mon_bh_new_form"
            result = _rule_form(
                st, form_key=form_key, rule=None, scoped_clients=scoped_clients, hosts=hosts,
                all_tags=all_tags, all_categories=all_categories,
                submit_label="Salvar regra", suffix="new", show_cancel=False,
            )
            if result is not None:
                data, submit = result
                if submit:
                    try:
                        rule_id = bh.save_rule(tconn, data, created_by=username)
                        audit("CREATE_MONITORING_BEHAVIOR_RULE", "monitoring", rule_id,
                              {"name": data["name"], "mode": data["mode"]})
                        clear_rule_form_state(st, form_key, "new")
                        st.success("Regra criada.")
                        st.rerun()
                    except ValueError as exc:
                        st.error(exc)

        # --- Simulador ----------------------------------------------------------
        with st.expander("Simular regras com um host e um item", expanded=False):
            if not hosts:
                st.caption("Nenhum host no filtro atual.")
            else:
                s1, s2 = st.columns([1.4, 1.6], vertical_alignment="bottom")
                host_keys = list(host_labels)
                if st.session_state.get("mon_bh_sim_host") not in host_labels:
                    st.session_state.pop("mon_bh_sim_host", None)
                host_key = s1.selectbox("Host", host_keys, format_func=lambda key: host_labels[key],
                                        key="mon_bh_sim_host")
                item_name = s2.text_input("Item (código do alerta ou nome)", placeholder="svc_down:papel ou cpu_high",
                                          key="mon_bh_sim_item")
                state = st.radio("Estado de origem", list(bh.STATES[:3]), horizontal=True, key="mon_bh_sim_state")
                if st.button("Simular", key="mon_bh_sim_run", type="primary"):
                    host = hosts[host_keys.index(host_key)]
                    code = item_name if "_" in item_name or ":" in item_name else ""
                    label = item_name if not code else ""
                    with db_ctx() as main_conn:
                        from monitoring_behavior_rules import host_context
                        ctx = host_context(main_conn, int(host["machine_id"]), int(host["client_id"]))
                    ctx.update({"item_name": code or label, "item_kind": bh.item_kind(code, label, host["kind"]),
                                "state": state, "target_kind": host["kind"], "snmp_target": host["snmp"]})
                    result = bh.resolve_behavior(bh.load_behavior_rules(tconn), ctx)
                    matched = result.get("matched_rules") or []
                    if matched:
                        st.success("Regras que casaram (em ordem de prioridade): " + " → ".join(matched))
                        st.markdown(f"**Resultado:** {bh.summarize_actions(result)}")
                    else:
                        st.info("Nenhuma regra casou para este host/item/estado: vale o comportamento padrão do check.")
