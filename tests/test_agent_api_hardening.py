# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import io
import threading

import agent_api


class FakeHandler:
    def __init__(self, length, data=b""):
        self.headers = {"Content-Length": str(length)}
        self.connection = self
        self.rfile = io.BytesIO(data)
        self.close_connection = False
        self.responses = []
    def settimeout(self, value):
        pass
    _read_json_body = agent_api.AgentHandler._read_json_body
    def _respond(self, status, body):
        self.responses.append((status, body))


def test_body_timeout_returns_408_and_closes(monkeypatch):
    handler = FakeHandler(4, b"{")
    clock = iter((0.0, 0.0, 21.0))
    monkeypatch.setattr(agent_api, "REQUEST_BODY_TIMEOUT_SECONDS", 20)
    monkeypatch.setattr(agent_api.time, "monotonic", lambda: next(clock))
    assert handler._read_json_body() is None
    assert handler.responses[-1][0] == 408
    assert handler.close_connection


def test_body_size_limit_rejects_before_read():
    handler = FakeHandler(agent_api.MAX_BODY_BYTES + 1)
    assert handler._read_json_body() is None
    assert handler.responses[-1][0] == 413


def test_rate_limiter_is_bounded_under_concurrent_churn():
    limiter = agent_api._RateLimiter(max_keys=64)
    threads = [threading.Thread(target=lambda n=n: [limiter.allow(f"ip-{n}-{i}", 3) for i in range(100)]) for n in range(8)]
    for thread in threads: thread.start()
    for thread in threads: thread.join(timeout=2)
    assert all(not thread.is_alive() for thread in threads)
    assert sum(len(shard[1]) for shard in limiter._shards) <= 64


def test_database_open_failure_returns_503(monkeypatch):
    handler = object.__new__(agent_api.AgentHandler)
    handler.headers = {"Content-Length": "2"}
    handler.rfile = io.BytesIO(b"{}")
    handler.connection = handler
    handler.settimeout = lambda value: None
    handler.close_connection = False
    handler.path = "/api/agent/v1/enroll"
    handler.client_address = ("127.0.0.1", 1234)
    handler.server = type("Server", (), {"rate_limiter": agent_api._RateLimiter(), "database_path": "offline", "fernet": None})()
    responses = []
    handler._respond = lambda status, body: responses.append((status, body))
    monkeypatch.setattr(agent_api, "_open_main_db", lambda path: (_ for _ in ()).throw(OSError("offline")))
    handler.do_POST()
    assert responses == [(503, {"error": "internal_error"})]
