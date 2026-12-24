# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Discos monitorados via SMART: seleção por disco, limites de temperatura e estados dos itens."""

from __future__ import annotations

import inspect
import json

import pytest

import telemetry
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário


def _disk(**extra):
    base = {
        "id": "sda",
        "name": "sda",
        "model": "WDC WD20EZRZ",
        "serial": "WD-1",
        "health": "PASSED",
        "available": True,
        "temperature_c": 35,
        "power_on_hours": 1200,
    }
    base.update(extra)
    return base


def _rules(*devices, warn=None, crit=None):
    rules = {"smart_devices": list(devices)}
    if warn is not None:
        rules["smart_temp_warn"] = warn
    if crit is not None:
        rules["smart_temp_crit"] = crit
    return rules


# --- validação de identificadores -------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("sda", "sda"),
    ("nvme0n1", "nvme0n1"),
    ("  sdb  ", "sdb"),
    ("{0d4c2f11-1111-2222-3333-444455556666}", "{0d4c2f11-1111-2222-3333-444455556666}"),
    ("", ""),
    ("/dev/sda", ""),
    ("../etc/passwd", ""),
    ("-sda", ""),
    ("sda; rm -rf /", ""),
    ("sda$(id)", ""),
    ("x" * 200, ""),
    (None, ""),
])
def test_valid_smart_device_id(value, expected):
    assert telemetry.valid_smart_device_id(value) == expected


def test_normalize_smart_device_ids_dedupes_and_limits():
    ids = telemetry.normalize_smart_device_ids(["sda", "SDA", "nvme0n1", "", "/dev/sdb", 3])
    assert ids == ["sda", "nvme0n1", "3"]
    assert telemetry.normalize_smart_device_ids("sda") == []
    many = telemetry.normalize_smart_device_ids([f"sd{i}" for i in range(200)])
    assert len(many) == telemetry.MAX_SMART_DEVICES


# --- limites de temperatura --------------------------------------------------------------

def test_temperature_thresholds_defaults_and_bounds():
    assert telemetry.smart_temperature_thresholds(None, None) == (50.0, 60.0)
    assert telemetry.smart_temperature_thresholds("abc", float("nan")) == (50.0, 60.0)
    assert telemetry.smart_temperature_thresholds(10, 300) == (30.0, 95.0)
    # CRIT sempre acima do WARN
    assert telemetry.smart_temperature_thresholds(70, 60) == (70.0, 75.0)
    assert telemetry.smart_temperature_thresholds(30, 31) == (30.0, 31.0)


def test_normalize_monitoring_rules_keeps_smart_selection():
    rules = telemetry.normalize_monitoring_rules({
        "smart_devices": ["sda", "/dev/sdb", "nvme0n1"],
        "smart_temp_warn": 45,
        "smart_temp_crit": 55,
    })
    assert rules["smart_devices"] == ["sda", "nvme0n1"]
    assert (rules["smart_temp_warn"], rules["smart_temp_crit"]) == (45.0, 55.0)
    empty = telemetry.normalize_monitoring_rules({})
    assert empty["smart_devices"] == []
    assert (empty["smart_temp_warn"], empty["smart_temp_crit"]) == (50.0, 60.0)


# --- saneamento do payload --------------------------------------------------------------

def test_sanitize_smart_results_rejects_untrusted_fields():
    clean = telemetry.sanitize_smart_results([
        _disk(temperature_c="hot", pending_sectors=-4, wear_percent=130, health="weird", exit_status=999999),
        "sdb",
        {"id": "/dev/sdc"},
        _disk(id="sdb", health="failed"),
    ])
    assert [r["id"] for r in clean] == ["sda", "sdb"]
    assert clean[0]["temperature_c"] is None
    assert clean[0]["pending_sectors"] is None
    assert clean[0]["wear_percent"] is None
    assert clean[0]["health"] == "UNKNOWN"
    assert clean[0]["exit_status"] == 65535
    assert clean[1]["health"] == "FAILED"
    assert telemetry.sanitize_smart_results({"id": "sda"}) == []


def test_sanitize_block_devices_for_selection_screen():
    devices = telemetry.sanitize_block_devices([
        {"id": "sda", "name": "WDC WD20EZRZ", "size_bytes": 2e12, "rotational": True, "type": "HDD"},
        {"id": "sda", "name": "duplicado"},
        {"id": "../../etc", "name": "x"},
        {"id": "nvme0n1", "type": "nvme", "size_bytes": "?", "smart_supported": False},
    ])
    assert [d["id"] for d in devices] == ["sda", "nvme0n1"]
    assert devices[0]["type"] == "hdd" and devices[0]["size_bytes"] == 2_000_000_000_000
    assert devices[0]["rotational"] is True
    assert devices[1]["size_bytes"] == 0 and devices[1]["smart_supported"] is False


# --- derivação de estados ---------------------------------------------------------------

def test_no_selection_monitors_nothing():
    states, messages, worst, kept = telemetry.derive_smart_disk_states(
        [_disk(health="FAILED"), _disk(id="sdb", temperature_c=90)], telemetry.normalize_monitoring_rules({})
    )
    assert states == {} and messages == {} and worst == "OK" and kept == []


def test_only_selected_disks_are_monitored():
    states, messages, worst, kept = telemetry.derive_smart_disk_states(
        [_disk(), _disk(id="sdb", health="FAILED")], _rules("sda")
    )
    assert list(states) == ["SMART [sda]"]
    assert states["SMART [sda]"] == "OK"
    assert "SMART PASSED" in messages["SMART [sda]"]
    assert worst == "OK"
    assert [r["id"] for r in kept] == ["sda"]


def test_selection_is_case_insensitive():
    states, _, _, _ = telemetry.derive_smart_disk_states([_disk(id="SDA")], _rules("sda"))
    assert states == {"SMART [SDA]": "OK"}


def test_failed_health_is_crit():
    states, messages, worst, _ = telemetry.derive_smart_disk_states([_disk(health="FAILED")], _rules("sda"))
    assert states["SMART [sda]"] == "CRIT"
    assert worst == "CRIT"
    assert "falha na autoavaliação" in messages["SMART [sda]"]


def test_temperature_thresholds():
    states, _, _, _ = telemetry.derive_smart_disk_states([_disk(temperature_c=52)], _rules("sda"))
    assert states["SMART [sda]"] == "WARN"
    states, _, worst, _ = telemetry.derive_smart_disk_states([_disk(temperature_c=61)], _rules("sda"))
    assert states["SMART [sda]"] == "CRIT" and worst == "CRIT"
    # limites personalizados
    states, _, _, _ = telemetry.derive_smart_disk_states([_disk(temperature_c=45)], _rules("sda", warn=40, crit=55))
    assert states["SMART [sda]"] == "WARN"
    states, _, _, _ = telemetry.derive_smart_disk_states([_disk(temperature_c=39)], _rules("sda", warn=40, crit=55))
    assert states["SMART [sda]"] == "OK"


def test_sectors_and_wear():
    cases = [
        ({"pending_sectors": 3}, "WARN", "pendente"),
        ({"uncorrectable_sectors": 1}, "WARN", "não corrigível"),
        ({"reallocated_sectors": 8}, "WARN", "realocado"),
        ({"wear_percent": 92}, "WARN", "desgaste"),
        ({"wear_percent": 96}, "CRIT", "desgaste"),
        ({"critical_warning": 1, "id": "nvme0n1"}, "CRIT", "aviso crítico"),
    ]
    for extra, expected, reason in cases:
        dev_id = extra.get("id", "sda")
        states, messages, _, _ = telemetry.derive_smart_disk_states(
            [_disk(**extra)], _rules(dev_id)
        )
        item = telemetry.smart_item_name(dev_id)
        assert states[item] == expected, extra
        assert reason in messages[item], extra


def test_unavailable_disk_is_unknown():
    states, messages, worst, _ = telemetry.derive_smart_disk_states(
        [_disk(available=False, message="smartctl não instalado")], _rules("sda")
    )
    assert states["SMART [sda]"] == "UNKNOWN"
    assert "smartctl não instalado" in messages["SMART [sda]"]
    assert worst == "OK"


def test_invalid_or_missing_ids_are_ignored():
    states, _, _, _ = telemetry.derive_smart_disk_states(
        [{"id": "/dev/sda", "health": "FAILED"}, {"id": "sda", "health": "PASSED"}], _rules("sda")
    )
    assert states == {"SMART [sda]": "OK"}


def test_worst_state_wins():
    _, _, worst, kept = telemetry.derive_smart_disk_states(
        [_disk(), _disk(id="sdb", temperature_c=52), _disk(id="sdc", health="FAILED")],
        _rules("sda", "sdb", "sdc"),
    )
    assert worst == "CRIT" and len(kept) == 3


def test_long_ids_are_abbreviated():
    uid = "{0d4c2f11-1111-2222-3333-444455556666}"
    assert telemetry.smart_item_name(uid) == "SMART [" + uid[:16] + "…" + uid[-6:] + "]"
    assert len(telemetry.smart_item_name("a" * 300)) <= 200


# --- integração com a ingestão e a resposta de política ------------------------------------

def test_ingest_adds_smart_items_and_escalates_overall():
    src = inspect.getsource(telemetry.ingest_encrypted_telemetry)
    assert "derive_smart_disk_states(" in src
    assert "service_states.update(smart_states)" in src
    assert '"smart_disk", "Disco com problema SMART: "' in src
    assert '"smart_devices": monitoring_rules.get("smart_devices", [])' in src


def test_update_agent_policy_persists_smart_selection(pg, monkeypatch):
    from cryptography.fernet import Fernet

    pg.execute("CREATE SCHEMA IF NOT EXISTS app")
    pg.execute("CREATE TABLE IF NOT EXISTS app.machines (id INTEGER PRIMARY KEY, client_id INTEGER, "
               "monitoring_mode TEXT, snmp_collector_machine_id INTEGER, snmp_config_encrypted BYTEA)")
    pg.execute("CREATE TABLE IF NOT EXISTS agent_registrations ("
               "machine_id INTEGER PRIMARY KEY, agent_uuid TEXT, interval_seconds INTEGER, "
               "offline_after_seconds INTEGER, thresholds_json TEXT, monitored_services_json TEXT, "
               "monitored_processes_json TEXT, snmp_enabled INTEGER, snmp_targets_encrypted BYTEA, "
               "monitoring_rules_json TEXT, updated_at TEXT, enabled BOOLEAN DEFAULT TRUE)")
    pg.execute("DELETE FROM agent_registrations WHERE machine_id=9901")
    pg.execute("INSERT INTO agent_registrations(machine_id, agent_uuid, interval_seconds, offline_after_seconds, "
               "thresholds_json, monitored_services_json, monitored_processes_json, snmp_enabled, updated_at) "
               "VALUES(9901,'uuid-smart',60,300,'{}','[]','[]',0,'t')")

    def fake_ensure(conn):
        return None

    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", fake_ensure)
    fernet = Fernet(Fernet.generate_key())
    telemetry.update_agent_policy(
        pg, 9901, interval_seconds=60, offline_after_seconds=300, thresholds={},
        monitored_services=[], monitored_processes=[], snmp_enabled=False, snmp_targets=[],
        fernet=fernet,
        monitoring_rules={"smart_devices": ["sda", "/dev/sdb", "nvme0n1"], "smart_temp_warn": 45,
                          "smart_temp_crit": 40, "traffic_light_item": "CPU"},
    )
    row = pg.execute("SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=9901").fetchone()
    saved = telemetry.normalize_monitoring_rules(row["monitoring_rules_json"])
    assert saved["smart_devices"] == ["sda", "nvme0n1"]
    assert saved["smart_temp_warn"] == 45.0 and saved["smart_temp_crit"] == 50.0
    assert "traffic_light_item" in saved
    pg.execute("DELETE FROM agent_registrations WHERE machine_id=9901")
    pg.commit() if hasattr(pg, "commit") else None


# --- regressão: leituras opcionais nunca abortam a transação do painel ---------------------

class _FakeCur:
    def __init__(self, one=None, many=None):
        self._one = one
        self._many = many or []

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._many


class _FakeTelemetryConn:
    def __init__(self, has_table, rows=()):
        self.has_table = has_table
        self.rows = list(rows)
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        if "to_regclass" in sql:
            return _FakeCur(one=("telemetry.monitoring_service_latest",) if self.has_table else (None,))
        return _FakeCur(many=self.rows)


class _Ctx:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self.value

    def __exit__(self, *exc):
        return False


def test_smart_last_states_uses_telemetry_schema_and_parses_rows(monkeypatch):
    import monitoring_ui

    tconn = _FakeTelemetryConn(True, [("SMART [sda]", "OK"), ("SMART [nvme0n1]", "CRIT")])
    monkeypatch.setattr(monitoring_ui, "open_telemetry_db", lambda db: _Ctx(tconn))
    assert monitoring_ui._load_smart_last_states("/x", 7) == {"SMART [sda]": "OK", "SMART [nvme0n1]": "CRIT"}
    select = [c for c in tconn.calls if "FROM monitoring_service_latest" in c[0]][0]
    assert "LIKE %s" in select[0] and select[1] == (7, "SMART [%")


def test_smart_last_states_skips_missing_table(monkeypatch):
    import monitoring_ui

    tconn = _FakeTelemetryConn(False)
    monkeypatch.setattr(monitoring_ui, "open_telemetry_db", lambda db: _Ctx(tconn))
    assert monitoring_ui._load_smart_last_states("/x", 7) == {}
    assert not any("FROM monitoring_service_latest" in c[0] for c in tconn.calls)


def test_smart_last_states_never_raises(monkeypatch):
    import monitoring_ui

    def boom(db):
        raise RuntimeError("db indisponível")

    monkeypatch.setattr(monitoring_ui, "open_telemetry_db", boom)
    assert monitoring_ui._load_smart_last_states("/x", 7) == {}


def test_agent_form_never_queries_telemetry_tables_on_app_connection():
    import inspect

    import monitoring_ui

    src = inspect.getsource(monitoring_ui.render_monitoring_page)
    assert "smart_last_states = _load_smart_last_states(db_path, mid)" in src
    assert "monitoring_service_latest" not in src


def test_host_flag_query_never_aborts_caller_transaction(pg):
    """Tabela ausente na conexão do painel: a transação continua utilizável depois da leitura."""
    import psycopg
    from test_sca_catalog_store import ADMIN_DSN

    import security_sca as sca

    pg.execute("DROP TABLE IF EXISTS app.sca_host_settings")
    dsn = ADMIN_DSN.replace("dbname=sca_e2e", f"dbname={pg.info.dbname}")
    conn = psycopg.connect(dsn, autocommit=False, row_factory=psycopg.rows.dict_row)
    try:
        conn.execute("SET search_path TO app, public")
        assert sca.host_excludes_sca_overall(conn, 1) is False
        assert sca.host_exclude_sca_overall_map(conn, [1, 2]) == {}
        # Sem o savepoint, o PostgreSQL abortaria a transação e este SELECT falharia.
        assert conn.execute("SELECT 1 AS ok").fetchone()["ok"] == 1
        conn.commit()
        sca.set_host_exclude_sca_overall(conn, 3, True, actor="admin", now="t")
        conn.commit()
        assert sca.host_excludes_sca_overall(conn, 3) is True
    finally:
        conn.close()
