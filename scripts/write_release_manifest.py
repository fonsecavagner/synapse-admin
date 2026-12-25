# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Escreve dist/release-manifest.json com a versão do agente e o SHA-256 de cada binário.

Uso: python3 scripts/write_release_manifest.py synapse-agent/dist
A versão é lida de synapse-agent/internal/config/config.go (const AgentVersion).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

TARGETS = [
    ("linux", "amd64", "synapse-agent-linux-amd64"),
    ("linux", "arm64", "synapse-agent-linux-arm64"),
    ("freebsd", "amd64", "synapse-agent-freebsd-amd64"),
    ("freebsd", "arm64", "synapse-agent-freebsd-arm64"),
    ("openbsd", "amd64", "synapse-agent-openbsd-amd64"),
    ("windows", "amd64", "synapse-agent-windows-amd64.exe"),
    ("windows", "arm64", "synapse-agent-windows-arm64.exe"),
    ("darwin", "amd64", "synapse-agent-darwin-amd64"),
    ("darwin", "arm64", "synapse-agent-darwin-arm64"),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    dist = Path(sys.argv[1] if len(sys.argv) > 1 else "synapse-agent/dist")
    config_go = Path("synapse-agent/internal/config/config.go")
    match = re.search(r'AgentVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', config_go.read_text(encoding="utf-8"))
    if not match:
        print("AgentVersion não encontrada em config.go", file=sys.stderr)
        return 1
    version = match.group(1)
    assets = []
    for goos, arch, name in TARGETS:
        path = dist / name
        if not path.is_file():
            print(f"Binário ausente: {path}", file=sys.stderr)
            return 1
        assets.append({"os": goos, "arch": arch, "name": name, "size": path.stat().st_size, "sha256": sha256(path)})
    manifest = dist / "release-manifest.json"
    manifest.write_text(json.dumps({"version": version, "assets": assets}, indent=2) + "\n", encoding="utf-8")
    print(f"release-manifest.json: versão {version}, {len(assets)} binários")
    return 0


if __name__ == "__main__":
    sys.exit(main())
