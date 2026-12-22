# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Pure helpers for account login lockout state transitions."""


def next_account_lockout_state(
    failure_count: int,
    blocked_until: float,
    now: float,
    max_attempts: int,
    lockout_seconds: int,
) -> tuple[int, float, int]:
    """Count one failed authentication and return count, deadline, and new block duration.

    A failure after an expired lock starts a fresh consecutive-attempt sequence.
    Calls during an active lock preserve the existing counter and deadline.
    """
    attempts = max(1, int(max_attempts))
    duration = max(1, int(lockout_seconds))
    previous_deadline = float(blocked_until or 0)
    previous_count = max(0, int(failure_count or 0))
    if previous_deadline > float(now):
        return previous_count, previous_deadline, int(previous_deadline - float(now) + 0.999)
    if previous_deadline > 0 and previous_deadline <= float(now):
        previous_count = 0
        previous_deadline = 0.0
    count = previous_count + 1
    if count >= attempts:
        deadline = max(previous_deadline, float(now) + duration)
        return count, deadline, max(0, int(deadline - float(now) + 0.999))
    return count, previous_deadline, 0
