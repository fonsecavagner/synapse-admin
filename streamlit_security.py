# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Endurecimento do servidor web do Streamlit (1.68.x, starlette + uvicorn).

O Streamlit não oferece configuração nativa para cabeçalhos HTTP de
segurança, versão mínima de TLS, limite de conexões por origem nem limite de
requisições por IP. Este módulo aplica esses controles sem alterar o
Streamlit, por meio de dois ganchos pequenos e explícitos:

* ``install()`` envolve a aplicação ASGI criada por
  ``streamlit.web.server.starlette.create_starlette_app`` num middleware que
  adiciona cabeçalhos de segurança e aplica limites por IP;
* ``install()`` também acrescenta ao ``uvicorn.Config`` um contexto TLS
  próprio (TLS 1.2+, ciphers modernos, sem renegociação), limites de
  concorrência, timeouts de keep-alive e cabeçalho ``Server`` desligado.

``run_streamlit_hardened.py`` chama ``install()`` e depois o CLI do Streamlit.
Se a estrutura interna do Streamlit mudar numa versão futura, ``install()``
falha de forma explícita (RuntimeError) em vez de rodar sem proteção.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import ssl
import threading
import time
from typing import Any, Callable, Iterable

SENSITIVE_PATHS_PREFIXES = ("/_stcore/host-config",)


def _env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


def _hsts_enabled() -> bool:
    """HSTS só faz sentido quando todo acesso é HTTPS."""
    return _env_flag("SYNAPSE_HSTS_ENABLED", _env_flag("SESSION_COOKIE_SECURE", True))


def security_headers(https: bool) -> list[tuple[bytes, bytes]]:
    headers = [
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"strict-origin-when-cross-origin"),
        (b"x-frame-options", b"SAMEORIGIN"),
        (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
        (b"cross-origin-opener-policy", b"same-origin"),
        # O frontend do Streamlit usa scripts inline e eval/Function; por isso
        # script-src precisa de 'unsafe-inline'/'unsafe-eval'. Os demais
        # limites (sem plugins/objetos, sem enquadrar por outros sites,
        # formulários e workers restritos) reduzem exfiltração e clickjacking.
        (
            b"content-security-policy",
            b"default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; "
            b"style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; "
            b"font-src 'self' data:; connect-src 'self' ws: wss: blob:; worker-src 'self' blob:; "
            b"object-src 'none'; frame-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; "
            b"form-action 'self'; upgrade-insecure-requests",
        ),
    ]
    if https and _hsts_enabled():
        max_age = _env_int("SYNAPSE_HSTS_MAX_AGE", 15552000, minimum=0)
        headers.append((b"strict-transport-security", f"max-age={max_age}; includeSubDomains".encode()))
    return headers


class _SlidingWindowLimiter:
    """Limite simples por chave (IP) em janela fixa, em memória do processo."""

    def __init__(self, limit: int, window_seconds: float):
        self.limit = limit
        self.window = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}
        self._last_cleanup = time.monotonic()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            if now - self._last_cleanup > self.window * 4:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] < now - self.window * 4]
                for k in stale:
                    del self._buckets[k]
                self._last_cleanup = now
            bucket = [t for t in self._buckets.get(key, []) if t > now - self.window]
            if len(bucket) >= self.limit:
                self._buckets[key] = bucket
                return False
            bucket.append(now)
            self._buckets[key] = bucket
            return True


class _ConnectionCounter:
    def __init__(self, limit: int):
        self.limit = limit
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}

    def acquire(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        with self._lock:
            if self._active.get(key, 0) >= self.limit:
                return False
            self._active[key] = self._active.get(key, 0) + 1
            return True

    def release(self, key: str) -> None:
        with self._lock:
            current = self._active.get(key, 0) - 1
            if current <= 0:
                self._active.pop(key, None)
            else:
                self._active[key] = current


def _client_key(scope: dict) -> str:
    client = scope.get("client")
    if not client:
        return "unknown"
    return str(client[0])


class SecurityHeadersMiddleware:
    """Middleware ASGI puro: cabeçalhos de segurança + limites por IP."""

    def __init__(self, app, *, trusted_proxy: bool, websocket_limit: int,
                 http_limit: int, http_window: float, healthcheck_limit: int):
        self.app = app
        self.trusted_proxy = trusted_proxy
        self.ws_conns = _ConnectionCounter(websocket_limit)
        self.http_limiter = _SlidingWindowLimiter(http_limit, http_window)
        self.health_limiter = _SlidingWindowLimiter(healthcheck_limit, 60.0)

    async def __call__(self, scope, receive, send):
        scope_type = scope.get("type")
        if scope_type not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        https = scope.get("scheme") == "https"
        if not https and self.trusted_proxy:
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            https = headers.get(b"x-forwarded-proto", b"").split(b",")[0].strip() == b"https"
        extra = security_headers(https)
        key = _client_key(scope)

        if scope_type == "http":
            path = scope.get("path", "")
            limiter = self.health_limiter if path.startswith("/_stcore/health") else self.http_limiter
            if not limiter.allow(key):
                await send({
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                (b"retry-after", b"5"),
                                (b"cache-control", b"no-store")] + extra,
                })
                await send({"type": "http.response.body", "body": b"Too many requests\n"})
                return

            async def send_wrapper(message):
                if message["type"] == "http.response.start":
                    message = dict(message)
                    message["headers"] = list(message.get("headers", [])) + extra
                await send(message)

            await self.app(scope, receive, send_wrapper)
            return

        # WebSocket
        if not self.ws_conns.acquire(key):
            await send({"type": "websocket.close", "code": 1013})
            return
        try:
            async def ws_send_wrapper(message):
                if message["type"] == "websocket.accept":
                    message = dict(message)
                    message["headers"] = list(message.get("headers", [])) + extra
                await send(message)

            await self.app(scope, receive, ws_send_wrapper)
        finally:
            self.ws_conns.release(key)


def _make_ssl_context(cert: str | None, key: str | None) -> ssl.SSLContext | None:
    if not cert or not key:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    try:
        ctx.set_ciphers(
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
        )
    except ssl.SSLError:
        pass
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


_INSTALLED = False


def install(*, websocket_limit: int | None = None, http_limit: int | None = None,
            http_window: float = 10.0, trusted_proxy: bool | None = None) -> None:
    """Aplica middleware e configuração do uvicorn no processo atual."""
    global _INSTALLED
    if _INSTALLED:
        return

    try:
        from streamlit.web.server.starlette import starlette_app as _st_app
        from streamlit.web.server.starlette import starlette_server as _st_server
    except ImportError as exc:  # Streamlit antigo (tornado) não é suportado aqui
        raise RuntimeError(
            "Streamlit sem o servidor starlette/uvicorn; atualize para 1.68 ou mais recente."
        ) from exc
    if not hasattr(_st_app, "create_starlette_app") or not hasattr(_st_server, "_get_uvicorn_config_kwargs"):
        raise RuntimeError(
            "Estrutura interna do Streamlit mudou; revise streamlit_security.install() antes de iniciar."
        )

    ws_limit = websocket_limit if websocket_limit is not None else _env_int("SYNAPSE_WS_MAX_CONNECTIONS_PER_IP", 6, minimum=1)
    req_limit = http_limit if http_limit is not None else _env_int("SYNAPSE_HTTP_MAX_REQUESTS_PER_IP", 600, minimum=1)
    proxy = trusted_proxy if trusted_proxy is not None else _env_flag("SYNAPSE_BEHIND_TRUSTED_PROXY", False)
    health_limit = _env_int("SYNAPSE_HEALTH_MAX_REQUESTS_PER_IP", 60, minimum=1)

    original_create = _st_app.create_starlette_app

    def create_with_security(runtime):
        app = original_create(runtime)
        return SecurityHeadersMiddleware(
            app, trusted_proxy=proxy, websocket_limit=ws_limit, http_limit=req_limit,
            http_window=http_window, healthcheck_limit=health_limit,
        )

    _st_app.create_starlette_app = create_with_security
    # starlette_server fez "from ...starlette_app import create_starlette_app"
    # no import; o nome já ligado no módulo dele também precisa ser trocado.
    if hasattr(_st_server, "create_starlette_app"):
        _st_server.create_starlette_app = create_with_security

    original_kwargs: Callable[[], dict[str, Any]] = _st_server._get_uvicorn_config_kwargs

    def hardened_kwargs() -> dict[str, Any]:
        kwargs = original_kwargs()
        cert, key = kwargs.get("ssl_certfile"), kwargs.get("ssl_keyfile")
        ctx = _make_ssl_context(cert, key)
        if ctx is not None:
            kwargs["ssl_context_factory"] = (
                lambda config, default_factory: _make_ssl_context(config.ssl_certfile, config.ssl_keyfile)
            )
        kwargs["server_header"] = False
        kwargs["date_header"] = True
        kwargs["timeout_keep_alive"] = _env_int("SYNAPSE_HTTP_KEEPALIVE_SECONDS", 15, minimum=2)
        kwargs["timeout_graceful_shutdown"] = 10
        kwargs["limit_concurrency"] = _env_int("SYNAPSE_HTTP_MAX_CONCURRENCY", 512, minimum=16)
        kwargs["h11_max_incomplete_event_size"] = 16 * 1024
        kwargs["backlog"] = _env_int("SYNAPSE_HTTP_BACKLOG", 512, minimum=64)
        return kwargs

    _st_server._get_uvicorn_config_kwargs = hardened_kwargs
    _INSTALLED = True


def streamlit_server_options(port: int, *, tls: bool) -> list[str]:
    """Opções de servidor passadas ao CLI do Streamlit pelo launcher.

    ``server.allowedHosts`` é montado de ``SYNAPSE_ALLOWED_HOSTS`` (lista
    separada por vírgulas). Vazio mantém o comportamento anterior, com aviso.
    """
    hosts = [h.strip() for h in os.getenv("SYNAPSE_ALLOWED_HOSTS", "").split(",") if h.strip()]
    max_upload = _env_int("SYNAPSE_MAX_UPLOAD_MB", 25, minimum=1)
    max_message = _env_int("SYNAPSE_MAX_MESSAGE_MB", 50, minimum=1)
    bind = os.getenv("SYNAPSE_STREAMLIT_BIND", "0.0.0.0").strip() or "0.0.0.0"
    options = [
        "--server.address", bind,
        "--server.port", str(port),
        "--server.headless=true",
        "--server.enableCORS=true",
        "--server.enableXsrfProtection=true",
        "--server.fileWatcherType=none",
        f"--server.maxUploadSize={max_upload}",
        f"--server.maxMessageSize={max_message}",
        "--browser.gatherUsageStats=false",
    ]
    if hosts:
        # Opção múltipla: o Streamlit exige uma flag por valor (vírgula vira
        # parte do hostname e não é separador).
        for host in hosts:
            options.append(f"--server.allowedHosts={host}")
    if tls:
        cert, key = os.getenv("TLS_CERT_PATH", ""), os.getenv("TLS_KEY_PATH", "")
        if not cert or not key:
            raise RuntimeError("Modo TLS exige TLS_CERT_PATH e TLS_KEY_PATH.")
        options += [f"--server.sslCertFile={cert}", f"--server.sslKeyFile={key}"]
    return options
