# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MONITORING_UI = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
from monitoring_notifications import normalize_monitoring_alert_config, resolve_monitoring_alert_config


def test_maintenance_toggle_is_outside_form_and_time_inputs_follow_it():
    start = MONITORING_UI.index('_exp_7 = st.expander("Alertas de monitoramento por Telegram e E-mail')
    end = MONITORING_UI.index('st.markdown("#### Integração automática com chamados")', start)
    section = MONITORING_UI[start:end]

    toggle = section.index('maintenance_enabled = st.checkbox(')
    form = section.index('with st.form(f"monitoring_alerts_config_form_{alert_scope_token}")')
    start_field = section.index('"Início da manutenção (UTC)"')
    end_field = section.index('"Fim da manutenção (UTC)"')
    assert toggle < form < start_field < end_field
    assert section.count('"Suprimir notificações durante janela diária de manutenção"') == 1
    assert 'disabled=not maintenance_enabled' in section
    assert '"maintenance_start": maintenance_start.strftime("%H:%M")' in section
    assert '"maintenance_end": maintenance_end.strftime("%H:%M")' in section


def test_ticket_bridge_toggle_is_outside_form_and_closing_on_ok_stays_enabled():
    start = MONITORING_UI.index('target_kind_labels = {"machine": "Estado geral do host"')
    end = MONITORING_UI.index('if alert_form_cfg.get("send_telegram") or alert_form_cfg.get("send_email"):', start)
    section = MONITORING_UI[start:end]

    toggle = section.index('bridge_enabled = st.checkbox(')
    form = section.index('with st.form("monitoring_ticket_bridge_policy_form")')
    assert toggle < form
    assert 'disabled=not bridge_enabled' in section
    assert 'bridge_policy = {"enabled": bool(bridge_enabled)' in section
    assert '"close_on_ok": True' in section
    assert '"open_states": [state for state, selected in (("WARN", bridge_warn), ("CRIT", bridge_crit)) if selected]' in section


def test_alert_ui_offers_all_clients_and_individual_client_scopes():
    start = MONITORING_UI.index('_exp_7 = st.expander("Alertas de monitoramento por Telegram e E-mail')
    end = MONITORING_UI.index('st.markdown("#### Integração automática com chamados")', start)
    section = MONITORING_UI[start:end]
    assert '"Todos os clientes (padrão)"' in section
    assert 'alert_client_options = client_selector_options(alert_client_rows)' in section
    assert 'updated_client_configs[str(alert_scope_client_id)] = alert_settings' in section
    assert 'resolve_monitoring_alert_config(al_cfg, alert_scope_client_id)' in section
    assert 'key=f"monitoring_alert_enabled_{alert_scope_token}"' in section
    assert '"Nome da configuração"' in section
    assert '"Editar ou criar configuração para"' in section
    assert '"Remover configuração própria deste cliente"' in section
    assert '"Remover configuração global e restaurar padrão"' in section


def test_client_alert_profile_names_normalize_and_survive_resolution():
    config = normalize_monitoring_alert_config({
        "name": "Operação NOC",
        "client_configs": {
            "42": {
                "name": "Cliente Alfa · plantão",
                "enabled": True,
                "send_email": True,
                "email_recipients": ["noc@example.com"],
            }
        },
    })
    assert config["name"] == "Operação NOC"
    assert config["client_configs"]["42"]["name"] == "Cliente Alfa · plantão"
    assert resolve_monitoring_alert_config(config, 42)["name"] == "Cliente Alfa · plantão"
    assert resolve_monitoring_alert_config(config, 99)["name"] == "Operação NOC"


def test_client_alert_config_overrides_global_delivery_but_keeps_global_rules():
    global_rules = [{"scope": "host", "name": "Regra global"}]
    raw = {
        "enabled": True,
        "send_telegram": True,
        "telegram_setting_ids": ["ticket_telegram"],
        "send_email": True,
        "email_recipients": ["noc@example.com"],
        "notification_rules": global_rules,
        "client_configs": {
            "42": {
                "enabled": True,
                "send_telegram": False,
                "telegram_setting_ids": [],
                "send_email": True,
                "email_recipients": ["cliente@example.com"],
                "notify_crit": True,
                "notify_warn": False,
                "notify_recovery": True,
                "notify_offline": False,
                "cooldown_minutes": 30,
                "maintenance_enabled": False,
                "maintenance_start": "",
                "maintenance_end": "",
            }
        },
    }
    config = normalize_monitoring_alert_config(raw)
    effective = resolve_monitoring_alert_config(config, 42)
    assert effective["email_recipients"] == ["cliente@example.com"]
    assert effective["send_telegram"] is False
    assert effective["notify_warn"] is False
    assert effective["cooldown_minutes"] == 30
    assert effective["notification_rules"] == config["notification_rules"]
    assert resolve_monitoring_alert_config(config, 99)["email_recipients"] == ["noc@example.com"]
