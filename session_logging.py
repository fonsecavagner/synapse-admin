# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Privacy-safe session diagnostics and calendar-month compressed log rotation."""
from __future__ import annotations

import gzip
try:
    import fcntl
except ImportError:  # Windows test/development environments
    fcntl = None
import json
import logging
import os
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path

_DEFAULT_RETENTION_MONTHS = 12
_ALLOWED_ENDPOINTS = {"/session", "/session-browser", "/activity", "/tab", "other"}
_ALLOWED_METHODS = {"POST", "DELETE", "OPTIONS", "HEAD", "PUT", "GET", "OTHER"}
_ALLOWED_RESULTS = {"ok", "denied", "error", "started", "stopped"}
_configure_lock = threading.Lock()
_ALLOWED_REASONS = {
    "invalid_session", "forbidden", "unsupported_media_type", "invalid_request",
    "payload_too_large", "not_found", "method_not_allowed", "listener_started",
    "listener_stopped", "validate_session", "touch_activity", "record_tab_lease",
    "reap_sessions", "session_restored", "session_token_missing", "session_not_found",
    "session_inactive", "session_idle_timeout", "session_db_error",
}
_SAFE_CODE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


def _month_key(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m")


def _month_index(key: str) -> int:
    year, month = (int(part) for part in key.split("-", 1))
    return year * 12 + month - 1


class MonthlyCompressedFileHandler(logging.Handler):
    """Append to one private log, archiving it as .YYYY-MM.gz at month changes."""

    _ARCHIVE_RE_TEMPLATE = r"^{name}\.(\d{{4}}-\d{{2}})(?:-\d+)?\.gz$"

    def __init__(self, filename: str | Path, retention_months: int = _DEFAULT_RETENTION_MONTHS):
        super().__init__(level=logging.INFO)
        self.path = Path(filename).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._process_lock = self.path.with_name(self.path.name + ".lock").open("a+b")
        os.chmod(self._process_lock.name, 0o600)
        self.retention_months = max(1, min(120, int(retention_months)))
        if self.path.exists():
            try:
                os.chmod(self.path, 0o600)
                stamp = self.path.stat().st_mtime
            except OSError:
                stamp = time.time()
        else:
            stamp = time.time()
        self._active_month = _month_key(stamp)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            with self.lock:
                if fcntl is not None:
                    fcntl.flock(self._process_lock.fileno(), fcntl.LOCK_EX)
                try:
                    self._emit_locked(record)
                finally:
                    if fcntl is not None:
                        fcntl.flock(self._process_lock.fileno(), fcntl.LOCK_UN)
        except Exception:
            self.handleError(record)

    def _emit_locked(self, record: logging.LogRecord) -> None:
        record_month = _month_key(record.created)
        if self.path.is_file():
            disk_month = _month_key(self.path.stat().st_mtime)
            if disk_month > self._active_month:
                self._active_month = disk_month
        if record_month > self._active_month:
            self._rotate_active()
            self._active_month = record_month
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(self.format(record) + "\n")
            stream.flush()
        os.chmod(self.path, 0o600)
        self._prune(self._active_month)

    def close(self) -> None:
        with self.lock:
            try:
                if getattr(self, "_process_lock", None) is not None:
                    self._process_lock.close()
                    self._process_lock = None
            finally:
                super().close()

    def _rotate_active(self) -> None:
        if not self.path.is_file() or self.path.stat().st_size == 0:
            return
        base_archive = self.path.with_name(f"{self.path.name}.{self._active_month}.gz")
        archive = base_archive
        part = 1
        while archive.exists():
            part += 1
            archive = self.path.with_name(f"{self.path.name}.{self._active_month}-{part}.gz")
        temporary = archive.with_name(archive.name + ".tmp")
        try:
            with self.path.open("rb") as source, gzip.open(temporary, "wb", compresslevel=9) as target:
                shutil.copyfileobj(source, target)
            os.chmod(temporary, 0o600)
            os.replace(temporary, archive)
            self.path.unlink()
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def _prune(self, current_month: str) -> None:
        cutoff = _month_index(current_month) - self.retention_months + 1
        pattern = re.compile(self._ARCHIVE_RE_TEMPLATE.format(name=re.escape(self.path.name)))
        for archive in self.path.parent.glob(self.path.name + ".*.gz"):
            match = pattern.fullmatch(archive.name)
            if not match:
                continue
            try:
                if _month_index(match.group(1)) < cutoff:
                    archive.unlink()
            except (OSError, ValueError):
                continue


def _retention_from_environment() -> int:
    raw = os.getenv("SESSION_CONTROL_LOG_RETENTION_MONTHS", str(_DEFAULT_RETENTION_MONTHS)).strip()
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return _DEFAULT_RETENTION_MONTHS
    return value if 1 <= value <= 120 else _DEFAULT_RETENTION_MONTHS


def configure_session_logger(log_path: str | Path | None = None) -> Path:
    """Configure the dedicated session log; the default is private and monthly."""
    path = Path(log_path or os.getenv("SESSION_CONTROL_LOG", Path(__file__).resolve().parent / "session_control.log")).expanduser().resolve()
    retention = _retention_from_environment()
    logger = logging.getLogger("synapse.session")
    with _configure_lock:
        config = (str(path), retention)
        if getattr(logger, "_synapse_session_log_config", None) == config and logger.handlers:
            return path
        logger.setLevel(logging.INFO)
        logger.propagate = False
        for handler in tuple(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        handler = MonthlyCompressedFileHandler(path, retention)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger._synapse_session_log_config = config
        return handler.path


_throttle_lock = threading.Lock()
_throttle_last: dict[tuple, float] = {}


def log_session_event(
    event: str,
    result: str,
    *,
    endpoint: str | None = None,
    method: str | None = None,
    status: int | None = None,
    reason: str | None = None,
    error_type: str | None = None,
    duration_ms: int | None = None,
    throttle_seconds: float = 0,
) -> None:
    """Write only fixed, non-identifying diagnostic fields; never pass secrets here."""
    if result not in _ALLOWED_RESULTS:
        result = "error"
    event = event if _SAFE_CODE.fullmatch(str(event)) else "session_event"
    fields: dict[str, object] = {"event": event, "result": result, "time": datetime.now().astimezone().isoformat(timespec="seconds")}
    if endpoint is not None:
        fields["endpoint"] = endpoint if endpoint in _ALLOWED_ENDPOINTS else "other"
    if method is not None:
        method = method.upper()
        fields["method"] = method if method in _ALLOWED_METHODS else "OTHER"
    if isinstance(status, int) and 100 <= status <= 599:
        fields["status"] = status
    if reason in _ALLOWED_REASONS:
        fields["reason"] = reason
    if error_type and _SAFE_CODE.fullmatch(str(error_type)):
        fields["error_type"] = str(error_type)
    if isinstance(duration_ms, int):
        fields["duration_ms"] = max(0, min(duration_ms, 3_600_000))

    key = (event, result, fields.get("endpoint"), fields.get("reason"), fields.get("error_type"))
    now = time.monotonic()
    if throttle_seconds > 0:
        with _throttle_lock:
            previous = _throttle_last.get(key, 0.0)
            if now - previous < throttle_seconds:
                return
            _throttle_last[key] = now

    logging.getLogger("synapse.session").info(json.dumps(fields, ensure_ascii=True, separators=(",", ":")))
