# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Alertas estruturados: item específico, detalhe e itens que provocaram a mudança de estado."""
import telemetry
from telemetry_alerts import build_health_alert, describe_state_changes, state_changes_summary


def _payload(**over):
    payload = {
        "cpu": {"percent": 5, "load_1m": 0.1},
        "memory": {"percent": 20, "used_bytes": 2 * 1024**3, "total_bytes": 8 * 1024**3},
        "disks": [{"device": "/dev/sda1", "mountpoint": "/", "percent": 10}],
        "network": {}, "tcp_connections": {"total": 10},
        "services": [{"name": "sshd", "status": "failed"}],
        "processes": {"total_count": 1}, "local_plugins": [], "uptime_seconds": 100,
    }
    payload.update(over)
    return payload


TH = {"cpu_warn": 70, "cpu_crit": 90, "ram_warn": 80, "ram_crit": 95, "disk_warn": 80, "disk_crit": 90,
      "tcp_warn": 1000, "tcp_crit": 5000}


def test_alerts_describe_specific_item_detail_and_suggestion():
    status, alerts, _ = telemetry.evaluate_telemetry_health(
        _payload(disks=[{"device": "/dev/sda2", "mountpoint": "/var", "percent": 96.4}]),
        TH, ["sshd"], [])
    assert status == "CRIT"
    disk = next(a for a in alerts if a["code"].startswith("disk_high:/var"))
    assert disk["category"] == "Disco"
    assert "Partição /var" in disk["item"] and "/dev/sda2" in disk["item"]
    assert "96.4%" in disk["detail"] and disk["suggestion"]
    svc = next(a for a in alerts if a["code"].startswith("svc_down:sshd"))
    assert svc["item"] == "Serviço 'sshd'" and "failed" in svc["detail"]
    # message continua compatível (notificações/legado)
    assert svc["message"].startswith("Serviço monitorado 'sshd'")


def test_plugin_alert_names_breached_metric():
    status, alerts, _ = telemetry.evaluate_telemetry_health(
        _payload(local_plugins=[{"name": "Synapse: RAID", "status": "CRIT", "summary": "degradado",
                                 "metrics": [{"name": "disks_ok", "value": 1, "warn": 3, "crit": 2}]}]),
        TH, [], [])
    alert = next(a for a in alerts if a["code"].startswith("plugin_crit:"))
    assert status == "CRIT"
    assert alert["item"] == "Synapse: RAID"
    assert "disks_ok=1 (crítico ≤ 2)" in alert["detail"]


def test_describe_state_changes_only_lists_transitions():
    prev = [
        build_health_alert("CRIT", "disk_high:/", "Disco / crítico", item="Partição /", detail="95%"),
        build_health_alert("WARN", "svc_down:nginx", "nginx inativo", item="Serviço 'nginx'"),
        build_health_alert("WARN", "proc_down:backup", "backup parado", item="Processo 'backup'"),
    ]
    cur = [
        dict(prev[0]),  # continua igual → não aparece
        build_health_alert("CRIT", "svc_down:nginx", "nginx inativo", item="Serviço 'nginx'", detail="estado: failed"),
        build_health_alert("CRIT", "ram_high", "RAM crítica", item="Memória RAM", detail="97%", suggestion="Ampliar memória"),
    ]
    changes = describe_state_changes(prev, cur)
    by_code = {c["code"]: c for c in changes}
    assert "disk_high:/" not in by_code
    assert by_code["svc_down:nginx"]["transition"] == "WARN → CRIT" and by_code["svc_down:nginx"]["change"] == "piorou"
    assert by_code["ram_high"]["transition"] == "OK → CRIT" and by_code["ram_high"]["change"] == "novo"
    assert by_code["proc_down:backup"]["change"] == "resolvido" and by_code["proc_down:backup"]["level"] == "OK"
    summary = state_changes_summary(changes)
    assert summary.startswith("[CRIT]")
    assert "Memória RAM" in summary and "Resolvido: Processo 'backup'" in summary


def test_schema_has_changes_json_and_ingest_persists_it():
    import inspect
    src = inspect.getsource(telemetry.ensure_telemetry_schema)
    assert "changes_json TEXT NOT NULL DEFAULT '[]'" in src
    ingest = inspect.getsource(telemetry.ingest_encrypted_telemetry)
    assert "describe_state_changes(previous_alerts, alerts)" in ingest
    assert "changes_json" in ingest
