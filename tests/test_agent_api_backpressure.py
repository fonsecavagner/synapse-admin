# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import threading

import agent_api


class FakeSocket:
    def __init__(self):
        self.timeout = None
        self.data = b""

    def settimeout(self, timeout):
        self.timeout = timeout

    def sendall(self, data):
        self.data += data


class FakeServer(agent_api.AgentHTTPServer):
    def __init__(self, available):
        self._request_slots = threading.BoundedSemaphore(1)
        if not available:
            self._request_slots.acquire()
        self.shutdown = []

    def shutdown_request(self, request):
        self.shutdown.append(request)


def test_full_worker_semaphore_returns_503_with_retry_after():
    server = FakeServer(available=False)
    request = FakeSocket()

    server.process_request(request, ("127.0.0.1", 12345))

    assert request.data.startswith(b"HTTP/1.1 503 Service Unavailable\r\n")
    assert f"Retry-After: {agent_api.REQUEST_OVERLOAD_RETRY_AFTER_SECONDS}\r\n".encode() in request.data
    assert b"Content-Length: 0\r\nConnection: close\r\n\r\n" in request.data
    assert server.shutdown == [request]


def test_available_worker_slot_uses_normal_processing_path(monkeypatch):
    invoked = []

    def normal_processing(server, request, client_address):
        invoked.append((request, client_address))

    monkeypatch.setattr(agent_api.ThreadingHTTPServer, "process_request", normal_processing)
    server = FakeServer(available=True)
    request = FakeSocket()

    server.process_request(request, ("127.0.0.1", 12345))

    assert invoked == [(request, ("127.0.0.1", 12345))]
    assert request.data == b""
    assert server.shutdown == []
