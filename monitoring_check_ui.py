# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Streamlit UI for configuring REST API checks by client and agent host."""
from __future__ import annotations

import json
from typing import Any

from monitoring_check_templates import (
    build_rest_api_check, merge_rest_api_check,
)
from server_time import server_now_iso
from telemetry import ensure_monitoring_schema, normalize_monitoring_rules


def _load_active_agent_hosts(db_ctx, allowed_client_ids: set[int] | None) -> list[dict[str, Any]]:
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        sql = """
            SELECT ar.machine_id, ar.client_id, ar.monitoring_rules_json,
                   m.name AS machine_name, m.monitoring_mode,
                   COALESCE(NULLIF(c.company,''), c.name) AS client_label
            FROM agent_registrations ar
            JOIN machines m ON m.id=ar.machine_id
            JOIN clients c ON c.id=ar.client_id
            WHERE ar.status='active' AND m.monitoring_mode='agent'
        """
        params: list[Any] = []
        if allowed_client_ids is not None:
            if not allowed_client_ids:
                return []
            client_ids = sorted({int(value) for value in allowed_client_ids})
            sql += " AND ar.client_id IN (" + ",".join("%s" for _ in client_ids) + ")"
            params.extend(client_ids)
        sql += " ORDER BY lower(COALESCE(NULLIF(c.company,''), c.name)), lower(m.name), ar.machine_id"
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _fresh_registration(conn, machine_id: int, expected_client_id: int, allowed_client_ids: set[int] | None):
    if allowed_client_ids is not None and expected_client_id not in allowed_client_ids:
        raise ValueError("O cliente selecionado está fora do seu escopo de acesso.")
    row = conn.execute(
        """
        SELECT ar.client_id, ar.status, ar.monitoring_rules_json,
               m.monitoring_mode, m.name AS machine_name
        FROM agent_registrations ar
        JOIN machines m ON m.id=ar.machine_id
        WHERE ar.machine_id=%s FOR UPDATE OF ar
        """,
        (int(machine_id),),
    ).fetchone()
    if not row or int(row["client_id"]) != int(expected_client_id):
        raise ValueError("O vínculo cliente/máquina mudou; recarregue a tela e tente novamente.")
    if row["status"] != "active" or row["monitoring_mode"] != "agent":
        raise ValueError(f"A máquina {row['machine_name']} não possui um agente ativo para receber checks.")
    return row


def _client_host_selectors(st, hosts: list[dict[str, Any]], key: str):
    client_names: dict[int, str] = {}
    for row in hosts:
        client_names[int(row["client_id"])] = str(row.get("client_label") or f"Cliente {row['client_id']}")
    client_options: dict[str, int | None] = {"Todos os clientes acessíveis": None}
    for cid, name in sorted(client_names.items(), key=lambda pair: (pair[1].casefold(), pair[0])):
        label = name
        if label in client_options:
            label = f"{name} · ID {cid}"
        client_options[label] = cid
    chosen_client_label = st.selectbox("Cliente", list(client_options), key=f"{key}_client", persist_state="page")
    selected_client_id = client_options[chosen_client_label]
    scoped_hosts = [row for row in hosts if selected_client_id is None or int(row["client_id"]) == selected_client_id]
    host_options: dict[str, tuple[int, int]] = {}
    for row in scoped_hosts:
        cid, mid = int(row["client_id"]), int(row["machine_id"])
        name = str(row.get("machine_name") or f"Máquina {mid}")
        label = f"{client_names.get(cid, f'Cliente {cid}')} · {name}" if selected_client_id is None else name
        if label in host_options:
            label = f"{label} · ID {mid}"
        host_options[label] = (cid, mid)
    selected_labels = st.multiselect(
        "Hosts-agentes que receberão o check (selecione um ou mais)",
        list(host_options),
        key=f"{key}_hosts", persist_state="page",
    )
    return host_options, selected_labels


def _save_rest_api_check_to_hosts(db_ctx, selected_hosts, host_options, check, allowed_client_ids):
    if not selected_hosts:
        raise ValueError("Selecione pelo menos um host-agente.")
    if len(selected_hosts) > 100:
        raise ValueError("A aplicação em lote está limitada a 100 hosts por operação.")
    updated = skipped = 0
    service_names = {f"API REST: {item['name']}".casefold() for item in check.get("items", [])}
    with db_ctx() as conn:
        for label in selected_hosts:
            client_id, machine_id = host_options[label]
            row = _fresh_registration(conn, machine_id, client_id, allowed_client_ids)
            rules = normalize_monitoring_rules(row["monitoring_rules_json"])
            other_names = set()
            for group in rules.get("rest_api_checks", []):
                other_names.update(f"API REST: {item.get('name', '')}".casefold() for item in group.get("items", []) if isinstance(item, dict))
            if service_names & other_names:
                raise ValueError("Um ou mais títulos de item REST já estão em uso neste agente; use títulos exclusivos.")
            checks, added = merge_rest_api_check(rules.get("rest_api_checks"), check)
            if not added:
                skipped += 1
                continue
            rules["rest_api_checks"] = checks
            conn.execute(
                "UPDATE agent_registrations SET monitoring_rules_json=%s, updated_at=%s WHERE machine_id=%s AND client_id=%s AND status='active'",
                (json.dumps(rules, ensure_ascii=False, separators=(",", ":")), server_now_iso(), int(machine_id), int(client_id)),
            )
            updated += 1
    return updated, skipped


def _update_rest_api_check_items(db_ctx, selected_hosts, host_options, group_name, items, allowed_client_ids):
    if not selected_hosts or len(selected_hosts) > 100:
        raise ValueError("Selecione de 1 a 100 hosts-agentes.")
    updated = 0
    with db_ctx() as conn:
        for label in selected_hosts:
            client_id, machine_id = host_options[label]
            row = _fresh_registration(conn, machine_id, client_id, allowed_client_ids)
            rules = normalize_monitoring_rules(row["monitoring_rules_json"])
            group = next((g for g in rules.get("rest_api_checks", []) if str(g.get("name") or "").casefold() == str(group_name).casefold()), None)
            if group is None:
                continue
            auth_type = group.get("auth_type", "none")
            credentials = {"username": "existing", "password": "existing"} if auth_type == "basic" else ({"token": "existing"} if auth_type == "bearer" else {})
            candidate = build_rest_api_check(
                name=group["name"], host=group["host"], port=group["port"], path=group["path"],
                timeout_seconds=group["timeout_seconds"], allow_private=group.get("allow_private", False),
                auth_type=auth_type, items=items, **credentials,
            )
            candidate.pop("credential", None)
            candidate["credential_encrypted"] = group.get("credential_encrypted", "")
            candidate["auth_type"] = auth_type
            rules["rest_api_checks"] = [candidate if str(g.get("name") or "").casefold() == str(group_name).casefold() else g for g in rules.get("rest_api_checks", [])]
            # Re-normalize after mutation so server-side JSON remains within the same strict contract.
            rules["rest_api_checks"] = normalize_monitoring_rules(rules).get("rest_api_checks", [])
            if not any(str(g.get("name") or "").casefold() == str(group_name).casefold() for g in rules["rest_api_checks"]):
                raise ValueError("Os campos REST foram reprovados pela validação; nenhuma alteração foi gravada.")
            conn.execute(
                "UPDATE agent_registrations SET monitoring_rules_json=%s, updated_at=%s WHERE machine_id=%s AND client_id=%s AND status='active'",
                (json.dumps(rules, ensure_ascii=False, separators=(",", ":")), server_now_iso(), int(machine_id), int(client_id)),
            )
            updated += 1
    return updated


def _remove_selected_rest_api_checks(db_ctx, removals, allowed_client_ids):
    if len(removals) > 100:
        raise ValueError("A remoção em lote está limitada a 100 configurações.")
    by_machine: dict[tuple[int, int], set[str]] = {}
    for client_id, machine_id, name in removals:
        by_machine.setdefault((int(client_id), int(machine_id)), set()).add(str(name).casefold())
    removed = 0
    with db_ctx() as conn:
        for (client_id, machine_id), names in by_machine.items():
            row = _fresh_registration(conn, machine_id, client_id, allowed_client_ids)
            rules = normalize_monitoring_rules(row["monitoring_rules_json"])
            previous = rules.get("rest_api_checks", [])
            current = [item for item in previous if str(item.get("name") or "").casefold() not in names]
            removed += len(previous) - len(current)
            rules["rest_api_checks"] = current
            conn.execute(
                "UPDATE agent_registrations SET monitoring_rules_json=%s, updated_at=%s WHERE machine_id=%s AND client_id=%s AND status='active'",
                (json.dumps(rules, ensure_ascii=False, separators=(",", ":")), server_now_iso(), machine_id, client_id),
            )
    return removed


def _rest_editor_rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for item in items:
        rows.append({
            "name": str(item.get("name") or ""),
            "json_pointer": str(item.get("json_pointer") or ""),
            "mode": str(item.get("mode") or "number"),
            "direction": str(item.get("direction") or "higher_is_worse"),
            "warn": float(item.get("warn", 80) or 0),
            "crit": float(item.get("crit", 95) or 0),
            "unit": str(item.get("unit") or ""),
            "ok_values": ", ".join(item.get("ok_values") or []),
            "warn_values": ", ".join(item.get("warn_values") or []),
            "crit_values": ", ".join(item.get("crit_values") or []),
        })
    return rows


def _rest_editor_items(rows) -> list[dict[str, Any]]:
    if hasattr(rows, "to_dict"):
        rows = rows.to_dict("records")
    items = []
    for row in rows or []:
        if not isinstance(row, dict) or not str(row.get("name") or "").strip():
            continue
        item = {
            "name": str(row.get("name") or "").strip(),
            "json_pointer": str(row.get("json_pointer") or "").strip(),
            "mode": str(row.get("mode") or "number").strip().lower(),
        }
        if item["mode"] == "number":
            item.update({
                "direction": str(row.get("direction") or "higher_is_worse").strip().lower(),
                "warn": row.get("warn"), "crit": row.get("crit"),
                "unit": str(row.get("unit") or "").strip(),
            })
        else:
            item.update({
                "ok_values": row.get("ok_values", ""),
                "warn_values": row.get("warn_values", ""),
                "crit_values": row.get("crit_values", ""),
            })
        items.append(item)
    return items


def render_rest_api_checks_ui(st, db_ctx, allowed_client_ids, user, audit_event, get_fernet, can_edit: bool) -> None:
    st.markdown("#### Monitoramento via API REST")
    st.caption("Consulta APIs REST por HTTPS GET; extraia campos JSON como checks independentes. A autenticação opcional pode ser nenhuma, Bearer ou HTTP Basic.")
    st.info("Segurança: TLS/certificado/hostname são sempre validados; redirects, métodos de escrita, corpo de resposta em log e credenciais na URL não são aceitos. Destinos locais/privados só são permitidos com a opção explícita para rede interna. Nunca use endpoints de metadados (169.254.169.254).")
    if not can_edit:
        st.warning("Seu perfil pode consultar as configurações, mas não atribuir ou editar checks REST.")
        return
    try:
        hosts = _load_active_agent_hosts(db_ctx, allowed_client_ids)
    except Exception as exc:
        st.error(f"Não foi possível carregar hosts-agentes acessíveis: {exc}")
        return
    if not hosts:
        st.info("Não há hosts-agentes ativos no seu escopo para receber checks REST.")
        return
    create_tab, assigned_tab = st.tabs(["Configurar API REST", "Checks REST atribuídos / editar"])
    with create_tab:
        host_options, selected_labels = _client_host_selectors(st, hosts, "rest_api_new")
        with st.form("rest_api_check_form"):
            group_name = st.text_input("Nome da configuração da API", max_chars=64, placeholder="ex.: API de pedidos")
            endpoint_col, port_col = st.columns([3, 1])
            endpoint_host = endpoint_col.text_input("Host DNS/FQDN ou IP da API (sem https://)", max_chars=253, placeholder="api.exemplo.com")
            endpoint_port = int(port_col.number_input("Porta HTTPS", min_value=1, max_value=65535, value=443, step=1))
            endpoint_path = st.text_input("Caminho do endpoint (GET)", max_chars=512, value="/v1/health", help="Caminho relativo iniciado por /. Query string não é aceita: use os campos Bearer/Basic para autenticação; não informe segredos na URL.")
            timeout = int(st.number_input("Timeout (segundos)", min_value=1, max_value=10, value=5, step=1))
            allow_private = st.checkbox("Permitir API em endereço privado da rede interna", value=False, help="Opt-in explícito para RFC1918/ULA. Loopback, link-local, multicast, não especificado e IP de metadata continuam bloqueados.")
            auth_label = st.selectbox("Autenticação da API", ["Nenhuma", "Bearer token", "HTTP Basic"])
            auth_type = {"Nenhuma": "none", "Bearer token": "bearer", "HTTP Basic": "basic"}[auth_label]
            api_username = api_password = api_token = ""
            if auth_type == "bearer":
                api_token = st.text_input("Token Bearer", type="password", max_chars=4096, autocomplete="new-password")
            elif auth_type == "basic":
                api_username = st.text_input("Usuário Basic", max_chars=256, autocomplete="username")
                api_password = st.text_input("Senha Basic", type="password", max_chars=4096, autocomplete="new-password")
            st.markdown("**Campos JSON independentes**")
            st.caption("JSON Pointer RFC 6901, por exemplo `/data/health/score`. Métricas numéricas geram valor histórico e check individual; texto/estado mapeia valores exatos para OK/WARN/CRIT, sem transmitir o texto original.")
            starter_rows = [{
                "name": "Disponibilidade API", "json_pointer": "/status", "mode": "state",
                "direction": "higher_is_worse", "warn": 80.0, "crit": 95.0, "unit": "",
                "ok_values": "ok, healthy", "warn_values": "warning, degraded", "crit_values": "critical, error",
            }]
            new_rows = st.data_editor(
                starter_rows, key="rest_api_new_items", num_rows="dynamic", hide_index=True, width="stretch",
                column_config={
                    "name": st.column_config.TextColumn("Título do check", max_chars=64, required=True),
                    "json_pointer": st.column_config.TextColumn("JSON Pointer", max_chars=256, required=True),
                    "mode": st.column_config.SelectboxColumn("Tipo", options=["number", "state"], required=True),
                    "direction": st.column_config.SelectboxColumn("Direção numérica", options=["higher_is_worse", "lower_is_worse"]),
                    "warn": st.column_config.NumberColumn("WARN", format="%.4f"),
                    "crit": st.column_config.NumberColumn("CRIT", format="%.4f"),
                    "unit": st.column_config.TextColumn("Unidade", max_chars=16),
                    "ok_values": st.column_config.TextColumn("Valores OK (texto, separados por vírgula)"),
                    "warn_values": st.column_config.TextColumn("Valores WARN"),
                    "crit_values": st.column_config.TextColumn("Valores CRIT"),
                },
            )
            st.caption("Limites numéricos: direção ‘higher_is_worse’ marca WARN/CRIT ao atingir ou ultrapassar os valores; ‘lower_is_worse’ alerta ao atingir ou ficar abaixo. Valores de estado textual usam correspondência exata sem diferenciar maiúsculas/minúsculas.")
            submitted = st.form_submit_button("Validar e aplicar API REST aos hosts selecionados", type="primary", disabled=not selected_labels)
        if submitted:
            try:
                check = build_rest_api_check(
                    name=group_name, host=endpoint_host, port=endpoint_port, path=endpoint_path,
                    timeout_seconds=timeout, allow_private=allow_private, auth_type=auth_type,
                    username=api_username, password=api_password, token=api_token,
                    items=_rest_editor_items(new_rows),
                )
                credential = check.pop("credential")
                check["credential_encrypted"] = get_fernet().encrypt(json.dumps(credential, ensure_ascii=False, separators=(",", ":")).encode()).decode("ascii") if credential else ""
                updated, skipped = _save_rest_api_check_to_hosts(db_ctx, selected_labels, host_options, check, allowed_client_ids)
                audit_event("APPLY_REST_API_MONITORING_CHECK", "monitoring_check", check["name"], {"host_count": len(selected_labels), "items": len(check["items"]), "updated": updated, "unchanged": skipped, "actor": str(user.get("username") or "")})
                st.success(f"Configuração aplicada a {updated} host(s); {skipped} já tinham a mesma política. Credenciais foram cifradas antes de salvar.")
            except (ValueError, KeyError) as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Falha ao salvar check REST: {exc}")

    with assigned_tab:
        host_options, selected_labels = _client_host_selectors(st, hosts, "rest_api_assigned")
        selected_pairs = {host_options[label] for label in selected_labels}
        group_options: dict[str, tuple[int, int, str]] = {}
        for row in hosts:
            pair = (int(row["client_id"]), int(row["machine_id"]))
            if selected_pairs and pair not in selected_pairs:
                continue
            rules = normalize_monitoring_rules(row.get("monitoring_rules_json"))
            for group in rules.get("rest_api_checks", []):
                label = f"{row.get('client_label')} · {row.get('machine_name')} — {group.get('name')} ({group.get('host')}:{group.get('port')}{group.get('path')})"
                if label in group_options:
                    label = f"{label} · ID {row['machine_id']}"
                group_options[label] = (pair[0], pair[1], str(group.get("name") or ""))
        if not group_options:
            st.info("Não há configurações REST nos hosts selecionados.")
            return
        selected_group_labels = st.multiselect("Configurações REST para remover", list(group_options), key="rest_api_assigned_groups", persist_state="page")
        selection = [group_options[label] for label in selected_group_labels]
        edit_group_label = st.selectbox("Configuração REST para editar campos e limiares", list(group_options), key="rest_api_edit_group", persist_state="page")
        if edit_group_label:
            client_id, machine_id, group_name = group_options[edit_group_label]
            group = next((g for row in hosts if int(row["client_id"]) == client_id and int(row["machine_id"]) == machine_id for g in normalize_monitoring_rules(row.get("monitoring_rules_json")).get("rest_api_checks", []) if g.get("name") == group_name), None)
            if group:
                st.caption(f"Host de destino: {group['host']} · método GET/HTTPS · timeout {group['timeout_seconds']} s · credenciais protegidas: {'sim' if group.get('credential_encrypted') else 'não'}")
                with st.form("rest_api_edit_items_form"):
                    edited_rows = st.data_editor(
                        _rest_editor_rows(group.get("items", [])), key=f"rest_api_edit_items_{machine_id}_{group_name}",
                        num_rows="dynamic", hide_index=True, width="stretch",
                        column_config={
                            "name": st.column_config.TextColumn("Título do check", max_chars=64, required=True),
                            "json_pointer": st.column_config.TextColumn("JSON Pointer", max_chars=256, required=True),
                            "mode": st.column_config.SelectboxColumn("Tipo", options=["number", "state"], required=True),
                            "direction": st.column_config.SelectboxColumn("Direção numérica", options=["higher_is_worse", "lower_is_worse"]),
                            "warn": st.column_config.NumberColumn("WARN", format="%.4f"),
                            "crit": st.column_config.NumberColumn("CRIT", format="%.4f"),
                            "unit": st.column_config.TextColumn("Unidade", max_chars=16),
                            "ok_values": st.column_config.TextColumn("Valores OK"),
                            "warn_values": st.column_config.TextColumn("Valores WARN"),
                            "crit_values": st.column_config.TextColumn("Valores CRIT"),
                        },
                    )
                    save_edited = st.form_submit_button("Salvar campos / limiares", type="primary")
                if save_edited:
                    try:
                        touched = _update_rest_api_check_items(db_ctx, [edit_group_label], {edit_group_label: (client_id, machine_id)}, group_name, _rest_editor_items(edited_rows), allowed_client_ids)
                        audit_event("UPDATE_REST_API_MONITORING_CHECK", "monitoring_check", group_name, {"host_count": touched, "item_count": len(_rest_editor_items(edited_rows)), "actor": str(user.get("username") or "")})
                        st.success("Campos e limiares atualizados; serão usados no próximo ciclo de coleta.")
                        st.rerun()
                    except (ValueError, KeyError) as exc:
                        st.error(str(exc))
                    except Exception as exc:
                        st.error(f"Falha ao atualizar limiares REST: {exc}")
        confirm_remove = st.checkbox("Confirmo remover as configurações REST selecionadas", key="confirm_remove_rest_api", persist_state="page")
        if st.button("Remover configurações REST selecionadas", key="remove_rest_api_selected", disabled=not selection or not confirm_remove):
            try:
                removed = _remove_selected_rest_api_checks(db_ctx, selection, allowed_client_ids)
                audit_event("REMOVE_REST_API_MONITORING_CHECK", "monitoring_check", "batch", {"removed": removed, "count": len(selection), "actor": str(user.get("username") or "")})
                st.success(f"{removed} configuração(ões) REST removida(s); os dados de autenticação deixarão de ser enviados ao agente na próxima política.")
                st.rerun()
            except (ValueError, KeyError) as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Falha ao remover checks REST: {exc}")
