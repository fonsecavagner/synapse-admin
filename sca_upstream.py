# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Atualiza perfis CIS suportados a partir de dados upstream confiáveis.

Nenhum arquivo/instalador/scripts dos repositórios upstream é executado. O conversor
local transforma somente YAML/CSV declarativos em regras Synapse validadas.
"""
from __future__ import annotations
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

LOG = logging.getLogger("synapse_sca_upstream")
ROOT = Path(__file__).resolve().parent
# Allowlist fixa; URLs e comandos nunca são aceitos de configuração do cliente.
SOURCES = {"content": ("ComplianceAsCode/content", "https://github.com/ComplianceAsCode/content"),
           "hardeningkitty": ("scipag/HardeningKitty", "https://github.com/scipag/HardeningKitty")}
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _latest_commit(repo: str, timeout: float = 12.0) -> str:
    if repo not in {v[0] for v in SOURCES.values()}:
        raise ValueError("repositório fora da allowlist")
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/commits?per_page=1",
        headers={"User-Agent": "SynapseAdmin-SCA/1.0", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read(128_000).decode("utf-8"))
    sha = str(data[0].get("sha") or "") if isinstance(data, list) and data and isinstance(data[0], dict) else ""
    if not _SHA_RE.fullmatch(sha):
        raise ValueError("commit upstream inválido")
    return sha


def refresh_profiles(conn: Any, *, actor: str = "synapse-cis-updater", fetch_commit=_latest_commit) -> dict[str, Any]:
    """Converte revisions oficiais e ativa automaticamente apenas perfis já instalados.

    Cada perfil é registrado via API versionada, diff/auditoria e rollback existente.
    Em erro, o perfil ativo não é alterado.
    """
    import sca_catalog_store as store
    report: dict[str, Any] = {"checked_at": store.now_stamp(), "ok": False, "sources": [], "profiles": [], "error": ""}
    try:
        commits = {name: fetch_commit(repo) for name, (repo, _url) in SOURCES.items()}
        if any(not _SHA_RE.fullmatch(str(sha)) for sha in commits.values()):
            raise ValueError("hash de fonte inválido")
        with tempfile.TemporaryDirectory(prefix="synapse-sca-update-") as tmp:
            root = Path(tmp)
            for rel in ("sca_catalog.py", "winregistry.py"):
                src = ROOT / rel
                if src.exists(): shutil.copy2(src, root / rel)
            tools = root / "tools"
            shutil.copytree(ROOT / "tools", tools, ignore=shutil.ignore_patterns("upstream", "out", "__pycache__"))
            (tools / "source_lock.json").write_text(json.dumps(commits, sort_keys=True), encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONNOUSERSITE"] = "1"
            proc = subprocess.run([os.environ.get("PYTHON", "python3"), "build_sca_catalog.py"], cwd=tools,
                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900, check=False)
            if proc.returncode:
                raise RuntimeError("conversor falhou: " + (proc.stderr or proc.stdout)[-1200:])
            generated = tools / "out"
            if not generated.is_dir():
                raise ValueError("conversor não produziu catálogos")
            active_rows = conn.execute("SELECT DISTINCT profile FROM app.sca_catalog_profiles WHERE status='active'").fetchall()
            active_names = {str(r["profile"] if isinstance(r, dict) or hasattr(r, "keys") else r[0]) for r in active_rows}
            docs = []
            for path in sorted(generated.glob("*.json")):
                if path.stem not in active_names:
                    continue
                if path.stat().st_size > 2_000_000:
                    raise ValueError("perfil gerado excedeu o limite")
                doc = json.loads(path.read_text(encoding="utf-8"))
                doc = store.catalog.validate_profile_doc(doc, expected_name=path.stem)
                docs.append(doc)
            if not docs:
                raise ValueError("nenhum perfil instalado foi gerado pelo conversor")
            # Confirma que a fonte declarada bate com o hash que o updater solicitou.
            for doc in docs:
                source = doc.get("source") or {}
                expected = commits["content"] if source.get("url") == SOURCES["content"][1] else None
                if expected and source.get("commit") != expected:
                    raise ValueError("hash upstream no catálogo diverge do lock consultado")
            for doc in docs:
                outcome = store.register_profile(conn, doc, origin="builtin",
                    origin_ref=str((doc.get("source") or {}).get("commit") or "")[:80], actor=actor, auto_approve=True)
                report["profiles"].append(outcome)
        report["sources"] = [{"repo": repo, "commit": commits[name]} for name, (repo, _url) in SOURCES.items()]
        report["ok"] = True
        store._event(conn, "upstream_auto_update", "", 0, actor,
                     {"sources": report["sources"], "profiles": [{"profile": p["profile"], "version": p.get("version"), "status": p["status"]} for p in report["profiles"]]})
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {str(exc)[:500]}"
        LOG.warning("sca_upstream_auto_update_failed", extra={"error": report["error"]})
        try:
            import sca_catalog_store as store
            store._event(conn, "upstream_auto_update_failed", "", 0, actor, {"error": report["error"]})
        except Exception:
            pass
    return report
