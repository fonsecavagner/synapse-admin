# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from cryptography.fernet import Fernet
from pathlib import Path

from source_guard import squash_source

from telemetry import (
    decrypt_snmp_targets,
    discover_client_monitoring_items,
    encrypt_snmp_targets,
    evaluate_snmp_target_policy,
    normalize_snmp_monitoring_policy,
    sanitize_snmp_targets_for_agent,
    snmp_enabled_monitoring_items,
)


def test_normalize_policy_rejects_invalid_thresholds_and_keeps_safe_values():
    policy = normalize_snmp_monitoring_policy({
        "items": {
            "snmp_metric:cpu_percent": {"enabled": True, "warn": 70, "crit": 90},
            "snmp_metric:ram_percent": {"enabled": True, "warn": 90, "crit": 80},
            "snmp_metric:interfaces_down": {"enabled": False, "warn": float("inf"), "crit": -1},
            "": {"enabled": False},
        }
    })

    assert policy["items"]["snmp_metric:cpu_percent"] == {"enabled": True, "warn": 70.0, "crit": 90.0}
    assert policy["items"]["snmp_metric:ram_percent"] == {"enabled": True}
    assert policy["items"]["snmp_metric:interfaces_down"] == {"enabled": False}
    assert "" not in policy["items"]


def test_evaluation_applies_numeric_thresholds_and_disabled_item_state():
    result = evaluate_snmp_target_policy(
        {"status": "OK", "cpu_percent": 82, "ram_percent": 99},
        {"items": {
            "snmp_metric:cpu_percent": {"enabled": True, "warn": 75, "crit": 95},
            "snmp_metric:ram_percent": {"enabled": False, "warn": 50, "crit": 80},
        }},
    )

    assert result["status"] == "WARN"
    assert "CPU SNMP" in result["error"]
    assert "RAM SNMP" not in result["error"]


def test_disabled_connectivity_and_interface_items_do_not_raise_status():
    result = evaluate_snmp_target_policy(
        {
            "status": "CRIT",
            "error": "request timeout",
            "interfaces": [{"name": "wan0", "oper_status": "down"}],
            "interfaces_down": 1,
        },
        {"items": {
            "snmp_metric:status": {"enabled": False},
            "snmp_interface:wan0|status": {"enabled": False},
            "snmp_metric:interfaces_down": {"enabled": False},
        }},
    )

    assert result["status"] == "OK"
    assert result["error"] == ""


def test_disabled_interfaces_are_excluded_from_an_enabled_down_count_metric():
    result = evaluate_snmp_target_policy(
        {
            "status": "OK",
            "interfaces": [{"name": "wan0", "oper_status": "down"}],
            "interfaces_down": 1,
        },
        {"items": {
            "snmp_metric:status": {"enabled": False},
            "snmp_interface:wan0|status": {"enabled": False},
            "snmp_metric:interfaces_down": {"enabled": True, "crit": 1},
        }},
    )
    assert result["status"] == "OK"


def test_disabled_snmp_items_are_not_countable_and_enabled_items_remain():
    items = snmp_enabled_monitoring_items(
        {
            "name": "switch-a", "status": "CRIT", "cpu_percent": 95,
            "ram_percent": 55, "interfaces": [{"name": "wan0", "oper_status": "down"}],
        },
        {"items": {
            "snmp_metric:status": {"enabled": False},
            "snmp_metric:cpu_percent": {"enabled": False},
            "snmp_interface:wan0|status": {"enabled": False},
        }},
    )
    assert [item["key"] for item in items] == ["snmp_metric:ram_percent"]
    assert items[0]["status"] == "OK"


def test_walk_group_policy_inherits_thresholds_and_can_disable_all_values():
    target = {"status": "OK", "extra_oids": {"temperatures": {"values": {"sensor1": 85}}}}
    warn_policy = {"items": {
        "snmp_oid:temperatures": {"enabled": True, "warn": 75, "crit": 95},
        "snmp_oid:temperatures::sensor1": {"enabled": True},
    }}
    disabled_policy = {"items": {"snmp_oid:temperatures": {"enabled": False}}}

    assert evaluate_snmp_target_policy(target, warn_policy)["status"] == "WARN"
    assert evaluate_snmp_target_policy(target, disabled_policy)["status"] == "OK"


def test_countable_walk_values_inherit_parent_disable_and_thresholds():
    target = {"status": "OK", "extra_oids": {"temperatures": {"values": {"sensor1": 85}}}}
    items = snmp_enabled_monitoring_items(target, {"items": {"snmp_oid:temperatures": {"enabled": False}}})
    assert not any(item["key"].startswith("snmp_oid:temperatures::") for item in items)

    items = snmp_enabled_monitoring_items(target, {"items": {
        "snmp_oid:temperatures": {"enabled": True, "warn": 75, "crit": 95},
        "snmp_oid:temperatures::sensor1": {"enabled": True},
    }})
    sensor = next(item for item in items if item["key"] == "snmp_oid:temperatures::sensor1")
    assert sensor["status"] == "WARN"


def test_snmp_rx_tx_counts_as_individual_items_and_disabled_direction_is_omitted():
    items = snmp_enabled_monitoring_items(
        {"status": "OK", "interfaces": [{"name": "wan0", "in_octets": 1048576, "out_octets": 2097152}]},
        {"items": {"snmp_interface:wan0|out_mb": {"enabled": False}}},
    )
    keyed = {item["key"]: item for item in items}
    assert keyed["snmp_interface:wan0|in_mb"]["status"] == "OK"
    assert "snmp_interface:wan0|out_mb" not in keyed


def test_target_policy_is_encrypted_for_admin_but_removed_from_agent_payload():
    fernet = Fernet(Fernet.generate_key())
    target = {
        "name": "switch-a",
        "host": "192.0.2.10",
        "version": "v3",
        "community": "compat-only",
        "v3_username": "snmp-read",
        "monitoring_policy": {"items": {"snmp_metric:cpu_percent": {"enabled": False, "warn": 80, "crit": 95}}},
    }

    stored = decrypt_snmp_targets(fernet, encrypt_snmp_targets(fernet, [target]))
    sent = sanitize_snmp_targets_for_agent(stored)

    assert stored[0]["monitoring_policy"]["items"]["snmp_metric:cpu_percent"]["enabled"] is False
    assert "monitoring_policy" not in sent[0]
    assert sent[0]["community"] == ""
    assert sent[0]["v3_username"] == "snmp-read"


def test_disabled_snmp_items_are_removed_from_discovered_catalog():
    items = discover_client_monitoring_items(
        [],
        [{
            "collector_machine_id": 12,
            "target_name": "switch-a",
            "target_host": "192.0.2.10",
            "status": "OK",
            "cpu_percent": 15,
            "interfaces_json": '[{"name":"wan0","index":1,"oper_status":"up","in_octets":1024,"out_octets":2048}]',
            "extra_oids_json": "{}",
            "monitoring_policy": {"items": {
                "snmp_metric:cpu_percent": {"enabled": False},
                "snmp_interface:wan0|status": {"enabled": False},
            }},
        }],
    )

    identities = {(item["source_kind"], item["source_key"]) for item in items}
    assert ("snmp_metric", "cpu_percent") not in identities
    assert ("snmp_interface", "wan0|status") not in identities
    assert ("snmp_interface", "wan0|in_mb") in identities


def test_snmp_target_save_and_remove_buttons_share_bottom_aligned_row():
    root = Path(__file__).resolve().parents[1]
    source = squash_source((root / "monitoring_ui.py").read_text(encoding="utf-8"))
    section_start = source.index('if is_admin_user:\naction_cols = st.columns([3.2, 2.2, 1.05, 1.35, 1.5]')
    section = source[section_start:source.index("if save_target:", section_start)]
    assert 'action_cols = st.columns([3.2, 2.2, 1.05, 1.35, 1.5], vertical_alignment="bottom", gap="small")' in section
    assert 'action_cols = st.columns([4.3, 1.05, 1.35, 1.5], vertical_alignment="bottom", gap="small")' in section
    assert 'save_target = action_cols[0].button("Salvar configuração e política deste alvo"' in section
    assert 'test_target = action_cols[1].button("Testar somente a comunicação via agente"' in section
    assert 'cancel_col.button("Cancelar"' in section
    assert '_reset_snmp_target_widgets(st.session_state, target_collector_id, target_name, target_host)' in section
    assert 'confirm_col, remove_button_col = action_cols[-2:]' in section
    assert 'confirm_col.checkbox("Confirmo remover"' in section
    assert 'remove_button_col.button("Remover alvo"' in section
    assert 'background:#075985 !important; color:#ffffff !important' in source
    assert 'background:#164e63 !important; color:#f8fafc !important' in source
    assert 'button:disabled' in source


def test_snmp_new_target_button_next_to_machine_selector():
    root = Path(__file__).resolve().parents[1]
    source = (root / "monitoring_ui.py").read_text(encoding="utf-8")
    start = source.index('editor_columns = st.columns(editor_cols')
    section = source[start:source.index("if selected_editor_machine and selected_editor_machine.get", start)]
    assert '"Tipo de máquina monitorada"' in section
    assert 'key="monitoring_agent_editor_kind_v3"' in section
    assert '"Máquina monitorada (agente)" if editor_kind == "agent" else "Dispositivo SNMP monitorado"' in section
    assert '"Cadastrar alvo SNMP"' in section
    assert "_render_snmp_target_registration(" in section
    # Ao abrir um alvo pela lista de coletores, o tipo muda para Dispositivos SNMP.
    opener = source[source.index("def _open_snmp_target_entry"):]
    opener = opener[:opener.index("for item in management_enriched")]
    assert 'st.session_state["monitoring_agent_editor_kind_v3"] = "snmp"' in opener
    assert '"Cadastrar alvo SNMP"' in section
    assert "_render_snmp_target_registration(" in section


def test_reset_snmp_target_widgets_restores_saved_values():
    import monitoring_ui

    digest = monitoring_ui.hashlib.sha256("Switch1".encode()).hexdigest()[:10]
    state = {
        f"snmp_host_name_{digest}": "alterado",
        f"snmp_host_community_{digest}": "segredo",
        "snmp_item_enabled_9_abc123": False,
        "snmp_item_warn_8_abc123": 5,
        "monitoring_agent_editor_machine_v2": "x",
        "sca_cfg_runs": 2,
    }
    monitoring_ui._reset_snmp_target_widgets(state, 9, "Switch1", "10.0.0.1")
    assert state == {"snmp_item_warn_8_abc123": 5, "monitoring_agent_editor_machine_v2": "x", "sca_cfg_runs": 2}
