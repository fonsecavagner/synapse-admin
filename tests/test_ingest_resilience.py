# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Ingestão resiliente: HTTP 500 em agentes Windows (dados e schema)."""
import inspect
import json
import stat

import pytest

import agent_api
import telemetry


def test_sanitize_json_text_removes_nul_and_control_chars():
    payload = {
        "hardware": {"serial_number": "ABC\x00\x00\x00", "model": "Opti\u0000Plex\x1f"},
        "services": [{"display_name": "Spooler de Impress\x07ão\nok"}],
        "nested": {"list": ["a\x00b", 1, None, True]},
    }
    cleaned = telemetry.sanitize_json_text(payload)
    assert cleaned["hardware"]["serial_number"] == "ABC"
    assert cleaned["hardware"]["model"] == "OptiPlex"
    assert cleaned["services"][0]["display_name"] == "Spooler de Impressão\nok"
    assert cleaned["nested"]["list"] == ["ab", 1, None, True]
    # Strings sem caracteres de controle permanecem idênticas (mesmo objeto).
    plain = "ok"
    assert telemetry.sanitize_json_text(plain) is plain


def test_ingest_sanitizes_payload_before_database_writes():
    src = inspect.getsource(telemetry.ingest_encrypted_telemetry)
    assert "payload = sanitize_json_text(payload)" in src


def test_coerce_int_never_raises():
    assert telemetry._coerce_int("12") == 12
    assert telemetry._coerce_int(3.9) == 3
    assert telemetry._coerce_int("8 cores", default=0) == 0
    assert telemetry._coerce_int(None, default=5) == 5
    assert telemetry._coerce_int(-3) == 0
    assert telemetry._coerce_int(10**30) == 2**63 - 1


def test_optional_blocks_use_savepoints():
    src = inspect.getsource(telemetry.ingest_encrypted_telemetry)
    for label in ('"sca"', '"vuln"', '"security_logs"', '"hardware_inventory"', '"snmp_results"', '"retention_prune"'):
        assert label in src, label
    # Nenhum bloco opcional continua com o except genérico que deixava a transação abortada.
    assert "sca_processing_failed" not in src
    assert "vuln_processing_failed" not in src


def test_schema_ensure_adds_missing_columns_and_bigint():
    src = inspect.getsource(telemetry._ensure_telemetry_columns)
    assert "ADD COLUMN IF NOT EXISTS" in src
    assert "TYPE BIGINT" in src
    wanted = set(telemetry._TELEMETRY_BIGINT_COLUMNS)
    for expected in (("telemetry_samples", "ram_total_bytes"), ("telemetry_latest", "ram_used_bytes"),
                     ("hardware_inventory", "ram_total_bytes"), ("snmp_latest", "sys_uptime_seconds")):
        assert expected in wanted
    columns = {(t, c) for t, c, _ in telemetry._TELEMETRY_REQUIRED_COLUMNS}
    assert ("telemetry_samples", "network_interfaces_json") in columns
    assert ("telemetry_latest", "agent_uuid") in columns
    assert "ensure_telemetry_schema" and "_ensure_telemetry_columns(tconn)" in inspect.getsource(telemetry.ensure_telemetry_schema)


class _FakeDiag:
    sqlstate = "23502"
    message_primary = "null value in column \"hostname\" violates not-null constraint"
    table_name = "hardware_inventory"
    column_name = "hostname"
    datatype_name = ""
    constraint_name = ""


class _FakeDbError(Exception):
    diag = _FakeDiag()


def test_ingest_failure_log_writes_private_file_with_ref(tmp_path, monkeypatch):
    monkeypatch.setenv("SYNAPSE_LOG_DIR", str(tmp_path))
    monkeypatch.setattr(agent_api, "_ingest_error_log_path_cache", None)
    try:
        error = _FakeDbError("null value")
        try:
            raise error
        except _FakeDbError as exc:
            ref = agent_api.log_ingest_failure(exc, agent_uuid="d96f52bd", seq=1)
    finally:
        monkeypatch.setattr(agent_api, "_ingest_error_log_path_cache", None)
    path = tmp_path / "agent_ingest_errors.log"
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    text = path.read_text(encoding="utf-8")
    entry = json.loads(text.splitlines()[0])
    assert entry["ref"] == ref and len(ref) == 8
    assert entry["sqlstate"] == "23502"
    assert entry["column_name"] == "hostname"
    assert entry["agent_uuid"] == "d96f52bd" and entry["seq"] == 1
    assert "_FakeDbError" in text


def test_internal_error_response_includes_ref():
    src = inspect.getsource(agent_api)
    assert '"error": "internal_error", "ref": ref' in src
