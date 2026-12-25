# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pagination_state import reset_page_on_signature_change


def test_changed_filter_signature_resets_page_to_first():
    state = {"page": 4, "filters": ("cliente-a", 25)}

    result = reset_page_on_signature_change(
        state,
        page_key="page",
        signature_key="filters",
        signature=("cliente-b", 25),
        max_page=3,
    )

    assert result == 1
    assert state["page"] == 1
    assert state["filters"] == ("cliente-b", 25)


def test_unchanged_filter_signature_preserves_page_within_range():
    state = {"page": 3, "filters": ("cliente-a", 25)}

    result = reset_page_on_signature_change(
        state,
        page_key="page",
        signature_key="filters",
        signature=("cliente-a", 25),
        max_page=5,
    )

    assert result == 3
    assert state["page"] == 3


def test_unchanged_filter_signature_clamps_page_after_results_shrink():
    state = {"page": 8, "filters": ("cliente-a", 25)}

    result = reset_page_on_signature_change(
        state,
        page_key="page",
        signature_key="filters",
        signature=("cliente-a", 25),
        max_page=2,
    )

    assert result == 2
    assert state["page"] == 2


def test_invalid_page_value_falls_back_to_first_page():
    state = {"page": "not-a-page", "filters": ("cliente-a", 25)}

    result = reset_page_on_signature_change(
        state,
        page_key="page",
        signature_key="filters",
        signature=("cliente-a", 25),
    )

    assert result == 1
    assert state["page"] == 1


def test_page_input_value_avoids_streamlit_warning():
    from pagination_state import page_input_value

    assert page_input_value({"p": 1}, "p", 4) == {}
