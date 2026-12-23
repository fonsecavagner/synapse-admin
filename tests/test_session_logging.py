# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import gzip
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from session_logging import MonthlyCompressedFileHandler, configure_session_logger, log_session_event


def _month_key(value: datetime) -> str:
    return value.strftime("%Y-%m")


def _month_pair() -> tuple[datetime, datetime]:
    current = datetime.now().astimezone().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    year = current.year + (1 if current.month == 12 else 0)
    month = 1 if current.month == 12 else current.month + 1
    following = current.replace(year=year, month=month)
    return current, following


def _record(message: str, timestamp: float) -> logging.LogRecord:
    record = logging.LogRecord("test", logging.INFO, __file__, 1, message, (), None)
    record.created = timestamp
    return record


def test_month_transition_archives_previous_month_as_gzip(tmp_path):
    path = tmp_path / "session_control.log"
    handler = MonthlyCompressedFileHandler(path, retention_months=12)
    try:
        current, following = _month_pair()
        current_key, next_key = _month_key(current), _month_key(following)
        handler._active_month = current_key
        path.write_text('{"event":"before"}\n', encoding="utf-8")
        os.utime(path, (current.timestamp(), current.timestamp()))
        handler.emit(_record('{"event":"after"}', following.timestamp()))
        archive = tmp_path / f"session_control.log.{current_key}.gz"
        assert gzip.decompress(archive.read_bytes()).decode() == '{"event":"before"}\n'
        assert path.read_text(encoding="utf-8") == '{"event":"after"}\n'
        assert handler._active_month == next_key
    finally:
        handler.close()


def test_retention_keeps_current_and_previous_eleven_months(tmp_path):
    path = tmp_path / "session_control.log"
    handler = MonthlyCompressedFileHandler(path, retention_months=12)
    try:
        current = datetime.now().astimezone()
        current_index = current.year * 12 + current.month - 1
        cutoff_index = current_index - 11
        def month_name(index):
            return f"{index // 12:04d}-{index % 12 + 1:02d}"
        oldest_kept = month_name(cutoff_index)
        expired = month_name(cutoff_index - 1)
        current_key = month_name(current_index)
        for month in (expired, oldest_kept, current_key):
            (tmp_path / f"session_control.log.{month}.gz").write_bytes(b"fixture")
        handler._prune(current_key)
        assert not (tmp_path / f"session_control.log.{expired}.gz").exists()
        assert (tmp_path / f"session_control.log.{oldest_kept}.gz").exists()
        assert (tmp_path / f"session_control.log.{current_key}.gz").exists()
    finally:
        handler.close()


def test_active_and_rotated_logs_have_private_permissions(tmp_path):
    path = tmp_path / "session_control.log"
    handler = MonthlyCompressedFileHandler(path)
    try:
        current, following = _month_pair()
        current_key = _month_key(current)
        handler._active_month = current_key
        handler.emit(_record("safe", current.timestamp()))
        assert path.stat().st_mode & 0o777 == 0o600
        handler.emit(_record("next", following.timestamp()))
        archive = tmp_path / f"session_control.log.{current_key}.gz"
        assert archive.stat().st_mode & 0o777 == 0o600
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        handler.close()


def test_session_event_omits_unapproved_fields(tmp_path):
    log_path = tmp_path / "session_control.log"
    configure_session_logger(log_path)
    try:
        log_session_event(
            "session_http", "denied", endpoint="/activity", method="POST", status=401,
            reason="invalid_session", duration_ms=7, throttle_seconds=0,
        )
        log_session_event(
            "session_http", "denied", endpoint="/activity", method="POST", status=401,
            reason="super-secret-cookie-token", duration_ms=8, throttle_seconds=0,
        )
        text = log_path.read_text(encoding="utf-8")
        assert "invalid_session" in text
        assert "super-secret-cookie-token" not in text
        assert "cookie" not in text.lower()
        assert "token" not in text.lower()
        assert "client_ip" not in text
    finally:
        logger = logging.getLogger("synapse.session")
        for handler in tuple(logger.handlers):
            logger.removeHandler(handler)
            handler.close()


def test_login_cookie_bootstrap_avoids_sandboxed_top_level_navigation():
    app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
    assert "st.html(script, unsafe_allow_javascript=True)" in app_source
    assert "window.location.reload();" in app_source
    assert "form.target='_top'" not in app_source
    assert "form.submit();" not in app_source


def test_auth_cookie_request_marker_is_cleared_before_each_request_read():
    app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
    controller = app_source[app_source.index("class HttpOnlyAuthCookieController"):]
    getter = controller[controller.index("    def get(self, name: str):"):controller.index("    def set(self, name: str, value: str,")]
    assert getter.index('st.session_state.pop("_auth_cookie_read_from_request", None)') < getter.index("self._request_cookies()")
    setter = controller[controller.index("    def set(self, name: str, value: str,"):controller.index("    def remove(self, name: str,")]
    assert 'reload_on_success = st.session_state.get("_auth_cookie_read_from_request") != value' in setter
    login = app_source[app_source.index("def set_login(cookie_controller):"):app_source.index("@st.fragment(run_every=10)")]
    assert 'if st.session_state.get("_auth_cookie_read_from_request") == token:' in login
    assert login.index('if st.session_state.get("_auth_cookie_read_from_request") == token:') < login.index("install_session_activity_monitor()")
