# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Guardas estáticas: nomes indefinidos em módulos críticos (erros de NameError em produção).

Reorganizações de blocos longos (subabas da Administração) já deixaram um carregamento
fora do lugar; o pyflakes pega esse tipo de regressão sem precisar executar a tela.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("monitoring_ui.py", "monitoring_ops_ui.py", "monitoring_behavior_ui.py",
           "monitoring_behavior_rules.py", "monitoring_notifications.py", "telemetry.py")


@pytest.mark.parametrize("name", MODULES)
def test_module_has_no_undefined_names(name):
    api = pytest.importorskip("pyflakes.api")
    reporter_mod = pytest.importorskip("pyflakes.reporter")
    out, err = io.StringIO(), io.StringIO()
    count = api.checkPath(str(ROOT / name), reporter_mod.Reporter(out, err))
    problems = [line for line in err.getvalue().splitlines() if "undefined name" in line]
    assert not problems, "\n".join(problems)
    assert count >= 0


def test_all_host_items_editor_call_matches_definition():
    source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    assert "def render_all_host_items_editor(" in source
    assert "_render_all_host_items_editor(" not in source
