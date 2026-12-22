# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import logging

from monitoring_ui import _log_monitoring_load_metrics


def test_monitoring_load_metrics_log_only_aggregate_values(caplog):
    caplog.set_level(logging.INFO, logger="monitoring_ui")

    _log_monitoring_load_metrics(1.2345678, 12, 34)

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.name == "monitoring_ui"
    assert record.getMessage() == (
        "monitoring_data_load duration_seconds=1.234568 registration_count=12 snmp_count=34"
    )
    assert not any(value in record.getMessage() for value in ("host", "cliente", "credencial", "payload"))


def test_monitoring_load_metrics_clamps_invalid_negative_cardinality():
    _log_monitoring_load_metrics(-1, -2, -3)

