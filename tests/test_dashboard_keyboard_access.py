# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path


SOURCE = (Path(__file__).resolve().parents[1] / "dashboard_components.py").read_text(encoding="utf-8")


def test_editable_widgets_have_keyboard_move_resize_and_labeled_controls():
    assert 'card.tabIndex = 0' in SOURCE
    assert 'card.setAttribute("role", "group")' in SOURCE
    assert 'card.addEventListener("keydown"' in SOURCE
    assert 'ev.shiftKey' in SOURCE
    assert 'aria-label", `Remover widget ${w.title' in SOURCE
    assert 'aria-label", `Redimensionar widget ${w.title' in SOURCE
    assert 'card.addEventListener("pointerdown", startDrag)' in SOURCE
    assert 'rz.addEventListener("pointerdown", startResize)' in SOURCE


def test_editable_markers_have_keyboard_move_and_labeled_removal():
    assert 'badge.tabIndex = 0' in SOURCE
    assert 'Use as setas para mover.' in SOURCE
    assert 'badge.addEventListener("keydown"' in SOURCE
    assert 'aria-label", `Remover marcador ${m.label' in SOURCE
    assert 'badge.addEventListener("pointerdown", startMarkerDrag)' in SOURCE


def test_focus_visibility_and_reduced_motion_are_declared_in_both_component_styles():
    assert SOURCE.count(':focus-visible') == 6
    assert SOURCE.count('prefers-reduced-motion: reduce') == 4
