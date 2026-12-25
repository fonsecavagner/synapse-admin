# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Auditoria dinâmica de UI (manual, não faz parte da suíte).

Roda o app.py real com Streamlit AppTest, faz login como administrador, navega por
todos os menus e troca cada aba (radio/segmented_control), reportando qualquer
exceção com arquivo e linha.

Exemplo:
    DATABASE_URL="host=127.0.0.1 dbname=synapse_admin user=... password=..." \
    ADMIN_PASSWORD="..." APP_ENCRYPTION_KEY="..." \
    python3 tools/ui_smoke_audit.py
"""
import os
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
from streamlit.testing.v1 import AppTest  # noqa: E402

SKIP_PREFIXES = ("Concluir edição", "Sair", "Excluir", "Arquivar", "Enviar", "Registrar", "Salvar", "Revogar", "Apagar", "Limpar")


def logged_in(page_key=None):
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=90)
    at.run()
    if at.exception:
        raise RuntimeError("login: " + str(at.exception[0].value))
    at.text_input[0].input("admin")
    at.text_input[1].input(os.environ.get("ADMIN_PASSWORD", ""))
    at.button[0].click().run()
    if at.exception:
        raise RuntimeError("após login: " + str(at.exception[0].value))
    if page_key:
        target = [b for b in at.button if b.key == page_key]
        if not target:
            raise RuntimeError(f"menu {page_key} ausente")
        target[0].click().run()
        if at.exception:
            raise RuntimeError("menu: " + str(at.exception[0].value))
    return at


def radios(at):
    result = list(at.radio)
    try:
        result += list(at.segmented_control)  # type: ignore[attr-defined]
    except Exception:
        pass
    return result


def describe(exc):
    value = exc.value
    tb = getattr(value, "__traceback__", None)
    where = ""
    if tb:
        frames = traceback.extract_tb(tb)
        if frames:
            last = frames[-1]
            where = f" @ {Path(last.filename).name}:{last.lineno} ({last.line})"
    return f"{type(value).__name__}: {value}{where}"


def main():
    started = time.time()
    base = logged_in()
    menu_keys = [(b.key, b.label) for b in base.button if (b.key or "").startswith("menu_")]
    print("menus:", [label for _, label in menu_keys], flush=True)
    problems = []
    runs = 0
    for menu_key, menu_label in menu_keys:
        at = logged_in(menu_key)
        if at.exception:
            problems.append((menu_label, "menu", describe(at.exception[0])))
            continue
        widgets = radios(at)
        print(f"\n[{menu_label}] {len(widgets)} controles de aba: {[w.label for w in widgets]}", flush=True)
        for widget in widgets:
            label = widget.label
            try:
                options = list(widget.options)
            except Exception:
                continue
            if len(options) > 12:
                options = options[:12]
            for option in options:
                at = logged_in(menu_key)
                runs += 1
                same = [w for w in radios(at) if w.label == label]
                if not same:
                    continue
                try:
                    same[0].set_value(option).run()
                except Exception as error:  # falha do próprio AppTest (valor inválido etc.)
                    problems.append((menu_label, f"{label} → {option}", f"AppTest: {error}"))
                    continue
                if at.exception:
                    problems.append((menu_label, f"{label} → {option}", describe(at.exception[0])))
    print(f"\n{runs} execuções em {time.time() - started:.0f}s")
    print(f"problemas: {len(problems)}")
    seen = set()
    for page, step, problem in problems:
        key = (page, step, problem.split(" @ ")[0])
        if key in seen:
            continue
        seen.add(key)
        print(f"- {page} | {step} | {problem}")


if __name__ == "__main__":
    main()
