# Copyright (C) 2026 — Synapse Admin Project. Licensed under the GNU AGPL v3.0.
"""Guarda-chuva contra StreamlitDuplicateElementKey.

Analisa o código com ``ast`` e falha quando uma chave literal ``key="..."`` de widget:

* aparece duas vezes na mesma função (ou no nível do módulo), ou
* aparece dentro de um laço ``for``/``while`` (seria recriada a cada iteração).

Chaves dinâmicas (f-strings com variáveis) e ramos ``if/else`` mutuamente exclusivos
continuam permitidos; os casos legítimos de exclusividade ficam na lista ``ALLOWED``.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"tests", ".venv", "venv", "site", "node_modules", "__pycache__", "synapse-agent"}

# Chaves repetidas intencionalmente em ramos exclusivos (if/else ou modos diferentes de tela).
ALLOWED: set[tuple[str, str]] = {
    ("monitoring_ops_ui.py", "mon_nat_target"),          # backup (origem != path) x certificados
    ("monitoring_ui.py", "dash_fullscreen_controls"),    # modo rotação x painel único
}


def _key(node: ast.Call) -> str | None:
    for kw in node.keywords:
        if kw.arg == "key" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _literal_keys(nodes) -> list[tuple[int, str]]:
    out = []
    for stmt in nodes:
        for n in ast.walk(stmt):
            if isinstance(n, ast.Call):
                k = _key(n)
                if k is not None:
                    out.append((n.lineno, k))
    return out


def _loop_keys(nodes) -> list[tuple[int, str]]:
    out = []
    for stmt in nodes:
        for n in ast.walk(stmt):
            if isinstance(n, (ast.For, ast.AsyncFor, ast.While)):
                for inner in n.body:
                    for ln, k in _literal_keys([inner]):
                        out.append((ln, k))
    return out


def _duplicates(keys: list[tuple[int, str]]) -> list[tuple[int, str]]:
    seen: set[str] = set()
    dups = []
    for line, k in keys:
        if k in seen:
            dups.append((line, k))
        seen.add(k)
    return dups


def _scan() -> list[str]:
    problems: list[str] = []
    for path in sorted(ROOT.rglob("*.py")):
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:  # pragma: no cover
            continue

        def check(nodes, scope: str, name: str = rel.name) -> None:
            for line, k in _duplicates(_literal_keys(nodes)):
                if (name, k) not in ALLOWED:
                    problems.append(f"{name}:{line}: chave {k!r} repetida em {scope}")
            for line, k in _loop_keys(nodes):
                problems.append(f"{name}:{line}: chave {k!r} dentro de laço em {scope}")
            for stmt in nodes:
                for n in ast.walk(stmt):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        check(n.body, f"{scope}.{n.name}" if scope else n.name, name)

        check(tree.body, "<módulo>")
    return problems


def test_no_duplicate_widget_keys() -> None:
    problems = _scan()
    assert not problems, "Chaves de widget duplicadas:\n" + "\n".join(problems)
