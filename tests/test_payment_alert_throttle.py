# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Throttle do refresh de alertas financeiros (1.6.33).

app.py roda como script Streamlit (não é importável em teste), então a função é
extraída do arquivo real via AST e executada com dependências falsas. Garante
que o rerun não dispara o N+1 por cliente a cada interação e que falhas são
registradas e liberadas para nova tentativa."""
from __future__ import annotations

import ast
import time
from pathlib import Path

APP_SOURCE = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")


def _load_throttle(monkeypatch_clock=None):
    tree = ast.parse(APP_SOURCE)
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "refresh_payment_notifications_throttled"]
    assert len(funcs) == 1
    node = funcs[0]
    consts = [n for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "_PAYMENT_ALERT_REFRESH_TTL" for t in n.targets)]
    cache_assign = [n for n in tree.body if isinstance(n, ast.AnnAssign)
                    and isinstance(n.target, ast.Name) and n.target.id == "_payment_alert_refresh_cache"]
    assert consts and cache_assign
    module = ast.Module(body=[*consts, *cache_assign, node], type_ignores=[])
    ast.fix_missing_locations(module)
    calls = {"refresh": 0, "audit": []}

    def refresh(user_id):
        calls["refresh"] += 1
        if refresh.fail:
            raise RuntimeError("boom")

    refresh.fail = False
    ns = {"time": time, "refresh_payment_notifications": refresh,
          "audit_event": lambda *a: calls["audit"].append(a)}
    exec(compile(module, "app.py", "exec"), ns)
    return ns["refresh_payment_notifications_throttled"], calls, refresh


def test_throttle_runs_once_per_ttl():
    throttle, calls, _ = _load_throttle()
    assert throttle(7, ttl=600) is True
    assert throttle(7, ttl=600) is False
    assert throttle(7, ttl=600) is False
    assert calls["refresh"] == 1


def test_throttle_is_per_user():
    throttle, calls, _ = _load_throttle()
    throttle(11, ttl=600)
    throttle(12, ttl=600)
    assert calls["refresh"] == 2


def test_throttle_expires_and_retries_after_failure():
    throttle, calls, refresh = _load_throttle()
    throttle(21, ttl=0)
    throttle(21, ttl=0)
    assert calls["refresh"] == 2  # ttl 0 = sempre expira
    refresh.fail = True
    assert throttle(31, ttl=600) is False
    assert calls["audit"] and calls["audit"][-1][0] == "PAYMENT_ALERT_REFRESH_FAILED"
    refresh.fail = False
    assert throttle(31, ttl=600) is True  # falha libera nova tentativa


def test_rerun_call_site_uses_throttled_variant():
    assert "refresh_payment_notifications(active_user_for_alerts" not in APP_SOURCE
    assert "refresh_payment_notifications_throttled(active_user_for_alerts[\"id\"])" in APP_SOURCE
