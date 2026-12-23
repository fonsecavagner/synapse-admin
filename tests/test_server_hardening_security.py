# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes do endurecimento do servidor: limites de JSON, log de segurança e
teto de conexões simultâneas da API de agentes."""

import threading

import agent_api
import security_events


def test_json_depth_limit_rejects_deep_nesting():
    payload = []
    node = payload
    for _ in range(40):
        child = []
        node.append(child)
        node = child
    assert agent_api._json_within_limits(payload, 24, 20000) is False


def test_json_item_budget_rejects_huge_lists():
    assert agent_api._json_within_limits(list(range(20001)), 24, 20000) is False
    assert agent_api._json_within_limits(list(range(100)), 24, 20000) is True


def test_json_limits_accept_normal_telemetry():
    sample = {"agent": {"uuid": "x"}, "metrics": [{"name": "cpu", "value": 1.5}],
              "nested": {"a": {"b": [1, 2, 3]}}}
    assert agent_api._json_within_limits(sample, 24, 20000) is True


def test_security_event_rejects_unknown_event_and_free_text_ip(tmp_path, monkeypatch):
    log = tmp_path / "security.log"
    monkeypatch.setenv("SYNAPSE_SECURITY_LOG", str(log))
    assert security_events.log_security_event("not_an_event", "10.0.0.1") is False
    assert security_events.log_security_event("auth_failure", "evil' OR 1=1") is False
    assert not log.exists()


def test_security_event_pseudonymizes_account(tmp_path, monkeypatch):
    log = tmp_path / "security.log"
    monkeypatch.setenv("SYNAPSE_SECURITY_LOG", str(log))
    assert security_events.log_security_event("auth_failure", "10.0.0.7", username="admin@corp.local")
    text = log.read_text()
    assert "event=auth_failure" in text and "src=10.0.0.7" in text
    assert "admin@corp.local" not in text
    assert (log.stat().st_mode & 0o777) == 0o600


class _FakeSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def test_connection_cap_closes_when_full():
    server = agent_api.AgentHTTPServer.__new__(agent_api.AgentHTTPServer)
    server._conn_slots = threading.BoundedSemaphore(1)
    server._conn_slots.acquire()
    server.socket = type("S", (), {"accept": lambda self: (_FakeSocket(), ("1.2.3.4", 1))})()
    sock, _ = server.socket.accept()
    server.socket.accept = lambda: (sock, ("1.2.3.4", 1))
    try:
        server.get_request()
    except OSError:
        pass
    else:
        raise AssertionError("teto de conexões não aplicado")
    assert sock.closed is True
