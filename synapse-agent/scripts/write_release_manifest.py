#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Generate release-manifest.json for the cross-compiled monitoring agent assets."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_SOURCE = ROOT / "internal" / "config" / "config.go"
VERSION_RE = re.compile(r'const\s+AgentVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)"')
ASSETS = (
    ("linux", "amd64", "synapse-agent-linux-amd64"),
    ("linux", "arm64", "synapse-agent-linux-arm64"),
    ("freebsd", "amd64", "synapse-agent-freebsd-amd64"),
    ("freebsd", "arm64", "synapse-agent-freebsd-arm64"),
    ("openbsd", "amd64", "synapse-agent-openbsd-amd64"),
    ("windows", "amd64", "synapse-agent-windows-amd64.exe"),
    ("windows", "arm64", "synapse-agent-windows-arm64.exe"),
    ("darwin", "amd64", "synapse-agent-darwin-amd64"),
    ("darwin", "arm64", "synapse-agent-darwin-arm64"),
)


def main() -> int:
    out_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist"
    source = VERSION_SOURCE.read_text(encoding="utf-8")
    found = VERSION_RE.search(source)
    if not found:
        raise SystemExit("AgentVersion semver não encontrada em internal/config/config.go")
    assets = []
    for goos, arch, filename in ASSETS:
        path = out_dir / filename
        if not path.is_file():
            continue
        h = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(chunk)
        assets.append({"os": goos, "arch": arch, "name": filename, "size": path.stat().st_size, "sha256": h.hexdigest()})
    if not assets:
        raise SystemExit("Nenhum binário de release encontrado; execute make build-all primeiro")
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "release-manifest.json"
    manifest_path.write_text(json.dumps({"version": found.group(1), "assets": assets}, indent=2) + "\n", encoding="utf-8")
    print(f"Manifesto da versão {found.group(1)}: {len(assets)} assets em {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
