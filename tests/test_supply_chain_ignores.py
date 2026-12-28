# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Guarda das isenções temporárias do pip-audit (workflow Supply-chain checks).

Toda isenção precisa estar documentada em docs/DEPENDENCIAS_ISENCOES.md e
precisa continuar justificada: se o pacote isentado for atualizado para uma
versão corrigida no requirements.lock, o teste falha até a isenção ser removida.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "supply-chain.yml"
ISSUES_DOC = ROOT / "docs" / "DEPENDENCIAS_ISENCOES.md"
LOCK = ROOT / "requirements.lock"


def _ignored_ids() -> set[str]:
    text = WORKFLOW.read_text(encoding="utf-8")
    # Comentários do YAML não contam como isenção
    commands = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return set(re.findall(r"--ignore-vuln[ =]([A-Za-z0-9-]+)", commands))


def _locked_version(name: str) -> tuple[int, ...] | None:
    for line in LOCK.read_text(encoding="utf-8").splitlines():
        match = re.match(rf"^{re.escape(name)}==([0-9][0-9A-Za-z.\-]*)\s*\\?$", line, re.IGNORECASE)
        if match:
            return tuple(int(part) for part in re.findall(r"\d+", match.group(1).split("-")[0]))
    return None


def test_audit_is_strict_and_every_ignore_is_documented():
    assert "--strict" in WORKFLOW.read_text(encoding="utf-8")
    documented = ISSUES_DOC.read_text(encoding="utf-8")
    for vuln_id in _ignored_ids():
        assert vuln_id in documented, f"Isenção {vuln_id} sem registro em docs/DEPENDENCIAS_ISENCOES.md"


def test_pillow_imagemath_is_not_used():
    if "GHSA-rr9w-vmjp-9cg9" not in _ignored_ids():
        return
    offenders = [
        path.relative_to(ROOT).as_posix()
        for path in ROOT.rglob("*.py")
        if not any(part in {".venv", "venv", "site", "node_modules"} for part in path.relative_to(ROOT).parts)
        and not path.relative_to(ROOT).parts[0] == "tests"
        and "ImageMath" in path.read_text(encoding="utf-8", errors="ignore")
    ]
    assert not offenders, f"Pillow isentado por CVE no ImageMath, mas o código usa: {offenders}"


def test_pillow_ignore_is_removed_once_a_fixed_version_is_locked():
    if "GHSA-rr9w-vmjp-9cg9" not in _ignored_ids():
        return
    version = _locked_version("pillow")
    assert version is not None, "Pillow não está no requirements.lock"
    # A CVE afeta Pillow até 13.0.0; a partir de 13.0.1 existe correção
    assert version <= (13, 0, 0), (
        f"Pillow {version} corrige GHSA-rr9w-vmjp-9cg9: remova --ignore-vuln do workflow e a linha "
        "de docs/DEPENDENCIAS_ISENCOES.md"
    )
