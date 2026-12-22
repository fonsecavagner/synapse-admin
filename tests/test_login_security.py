# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from login_security import next_account_lockout_state


def test_default_policy_blocks_on_fourth_consecutive_failure_for_four_hours():
    now = 1_800_000_000.0
    count, deadline, blocked = 0, 0.0, 0
    for _ in range(3):
        count, deadline, blocked = next_account_lockout_state(count, deadline, now, 4, 4 * 3600)
        assert blocked == 0
    count, deadline, blocked = next_account_lockout_state(count, deadline, now, 4, 4 * 3600)
    assert count == 4
    assert deadline == now + 4 * 3600
    assert blocked == 4 * 3600


def test_configured_threshold_and_duration_are_applied():
    now = 1_800_000_000.0
    state = (0, 0.0, 0)
    for _ in range(2):
        state = next_account_lockout_state(state[0], state[1], now, 2, 90 * 60)
    assert state == (2, now + 90 * 60, 90 * 60)


def test_attempt_after_expired_lock_starts_a_new_sequence():
    now = 1_800_000_000.0
    count, deadline, blocked = next_account_lockout_state(5, now - 1, now, 4, 4 * 3600)
    assert count == 1
    assert deadline == 0
    assert blocked == 0


def test_active_lock_is_not_extended_or_counted_by_helper():
    now = 1_800_000_000.0
    count, deadline, blocked = next_account_lockout_state(4, now + 10_000, now, 4, 4 * 3600)
    assert count == 4
    assert deadline == now + 10_000
    assert blocked == 10_000
