# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Small helpers for keeping paginated views valid when filters change."""


def reset_page_on_signature_change(
    state,
    *,
    page_key: str,
    signature_key: str,
    signature,
    max_page: int | None = None,
) -> int:
    """Reset a page when its filters change, otherwise preserve and clamp it."""
    if state.get(signature_key) != signature:
        state[signature_key] = signature
        state[page_key] = 1

    try:
        page = max(1, int(state.get(page_key, 1) or 1))
    except (TypeError, ValueError):
        page = 1

    if max_page is not None:
        page = min(page, max(1, int(max_page)))
    state[page_key] = page
    return page


def page_input_value(state, page_key: str, page: int) -> dict:
    """number_input kwargs for a page selector backed by session_state.

    reset_page_on_signature_change already stores the clamped page under page_key;
    passing value= again triggers Streamlit's "default value + Session State" warning
    and is ignored, so the value is only sent when the key does not exist yet.
    """
    return {} if page_key in state else {"value": int(page)}
