"""Guarda de separação valor × rótulo.

A lógica do sistema deve comparar códigos internos (``ui_labels``), nunca o
texto que a pessoa lê. Este teste falha quando uma opção de seletor
(``st.selectbox``, ``st.radio``, ``st.segmented_control``, ``st.multiselect``,
``st.radio``) é também comparada por igualdade, usada como chave ou buscada
com ``in``/``index`` em algum módulo Python do projeto.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELECT_WIDGETS = {"selectbox", "radio", "segmented_control", "multiselect", "pills"}
# Marcadores de português e de rótulo de tela que nunca devem virar valor:
# acentos e palavras comuns do português, reticências ("outro…") e travessão
# ("— qualquer item —"). Assim, sentinelas de seletor em texto são detectadas
# mesmo sem acento, e a regra vale também depois da tradução.
PT = re.compile(r"[ãõçáéíóúâêôàÃÕÇÁÉÍÓÚ…—]|\b(de|do|da|para|com|não|em|uma|os|as|Todos|Todas|Sim|Não|outro|outra|Nenhuma|Nenhum|Mapa|Qualquer)\b", re.I)

# Valores legitimamente comparados e exibidos (rótulos de coluna de tabela,
# status gravados no banco). São chaves canônicas; não são opções de seletor.
ALLOWED = {
    "Atenção (Warn)",
    "Estado em falha",
    "Descrição",
    # valor interno do seletor de regras de comportamento (exibido como
    # "Notificar", "Permitir", "Contar"); não é rótulo de tela.
    "sim",
}


def _project_files():
    for path in sorted(ROOT.glob("*.py")):
        if path.name == "ui_labels.py":
            continue
        yield path, ast.parse(path.read_text(encoding="utf-8"))


def _is_pt(text: str) -> bool:
    return isinstance(text, str) and 2 < len(text) < 120 and bool(PT.search(text))


def _selector_options(tree):
    options = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in SELECT_WIDGETS:
            continue
        args = list(node.args)
        for kw in node.keywords:
            if kw.arg == "options":
                args.append(kw.value)
        if not args:
            continue
        # assinatura: label, options
        first = args[1] if len(args) > 1 else None
        if isinstance(first, (ast.List, ast.Tuple)):
            for elt in first.elts:
                if isinstance(elt, ast.Constant) and _is_pt(elt.value):
                    options.append((elt.value, node.lineno))
    return options


def _compared_literals(tree):
    used = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op, operand in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) and isinstance(operand, ast.Constant):
                    if isinstance(operand.value, str):
                        used.append((operand.value, getattr(node, "lineno", 0)))
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                used.append((node.left.value, node.lineno))
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            used.append((node.slice.value, node.lineno))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("index", "get", "pop", "remove", "count"):
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                used.append((node.args[0].value, node.lineno))
    return used


def test_no_widget_label_is_used_as_value():
    trees = list(_project_files())
    compared = {}
    for path, tree in trees:
        for value, lineno in _compared_literals(tree):
            compared.setdefault(value, []).append(f"{path.name}:{lineno}")
    violations = []
    for path, tree in trees:
        for value, lineno in _selector_options(tree):
            if value in ALLOWED or value not in compared:
                continue
            violations.append(f"{path.name}:{lineno} opção {value!r} também é comparada em {', '.join(compared[value][:3])}")
    assert not violations, "Texto de tela usado como valor:\n" + "\n".join(violations)


def test_navigation_state_holds_codes():
    """current_page e open_menu só recebem códigos de ui_labels."""
    import ui_labels

    codes = set(ui_labels.NAV_LABELS) | {ui_labels.NAV_PROPOSALS}
    groups = set(ui_labels.MENU_GROUP_LABELS)
    for path, tree in _project_files():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
                continue
            target = node.targets[0]
            name = None
            if isinstance(target, ast.Attribute) and target.attr in ("current_page", "open_menu"):
                name = target.attr
            elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value in ("current_page", "open_menu"):
                name = target.slice.value
            if not name or not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                continue
            valid = codes if name == "current_page" else groups
            assert node.value.value in valid, f"{path.name}:{node.lineno} {name} recebeu texto {node.value.value!r}; use um código de ui_labels"


def test_nav_code_maps_legacy_labels():
    import ui_labels

    for code, label in ui_labels.NAV_LABELS.items():
        assert ui_labels.nav_code(label) == code
    assert ui_labels.nav_code("Visão Geral") == ui_labels.NAV_OVERVIEW
    assert ui_labels.nav_code("Propostas") == ui_labels.NAV_CRM
    assert ui_labels.nav_code(None, ui_labels.NAV_TICKETS) == ui_labels.NAV_TICKETS
    assert ui_labels.nav_code("desconhecido", ui_labels.NAV_REPORTS) == ui_labels.NAV_REPORTS
    assert ui_labels.menu_group_code("Configurações") == ui_labels.MENU_GROUP_SETTINGS
    assert ui_labels.menu_group_code(ui_labels.MENU_GROUP_CRM) == ui_labels.MENU_GROUP_CRM
    assert len(set(ui_labels.NAV_LABELS.values())) == len(ui_labels.NAV_LABELS)


def test_value_maps_accept_legacy_labels():
    import ui_labels as u

    assert u.time_mode_code("Início e fim") == u.TIME_MODE_RANGE
    assert u.time_mode_code("Cronômetro") == u.TIME_MODE_STOPWATCH
    assert u.time_mode_code(None) == u.TIME_MODE_NONE
    assert u.role_code("Visualizador de painéis") == u.ROLE_DASHBOARD_VIEWER
    assert u.tg_event_code("Movimentação") == u.TG_EVENT_MOVEMENT
    assert u.maintenance_scope_code("Rótulo (tag)") == u.MAINT_SCOPE_TAG
    assert u.maintenance_snmp_scope_code("Alvos SNMP específicos") == u.MAINT_SNMP_SPECIFIC
    assert u.is_company_all("Todas as empresas") and u.is_company_all(u.FILTER_ALL)
    assert not u.is_company_all("ACME")
    fmt = u.label_func(u.TIME_MODE_LABELS)
    assert fmt(u.TIME_MODE_RANGE) == "Início e fim"


def test_all_modules_compile():
    """Garante que imports e blocos estão bem posicionados em todo o código."""
    import py_compile

    failures = []
    for path in sorted(ROOT.glob("*.py")):
        try:
            py_compile.compile(str(path), cfile=str(Path("/tmp") / (path.name + "c")), doraise=True)
        except py_compile.PyCompileError as exc:
            failures.append(f"{path.name}: {exc.msg.splitlines()[-1]}")
    assert not failures, "\n".join(failures)


def test_activity_time_fields_use_codes():
    from datetime import time as dtime

    from ticket_timeline import activity_time_fields
    import ui_labels as u

    assert activity_time_fields(u.TIME_MODE_RANGE, dtime(9, 0), dtime(10, 30)) == ("09:00", "10:30")
    assert activity_time_fields(u.TIME_MODE_STOPWATCH, "08:15", "08:45") == ("08:15", "08:45")
    assert activity_time_fields(u.TIME_MODE_NONE) == ("", "")
    # rótulos antigos (sessões abertas) continuam aceitos
    assert activity_time_fields("Início e fim", dtime(9, 0), dtime(10, 0)) == ("09:00", "10:00")
