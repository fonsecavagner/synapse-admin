# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import hashlib
import json
import time
from pathlib import Path

import agent_release


def _write_release(root: Path, version: str, content: bytes = b"agent-v1") -> None:
    root.mkdir(parents=True, exist_ok=True)
    name = "synapse-agent-linux-amd64"
    (root / name).write_bytes(content)
    (root / "release-manifest.json").write_text(json.dumps({
        "version": version,
        "assets": [{"name": name, "os": "linux", "arch": "amd64",
                    "sha256": hashlib.sha256(content).hexdigest(), "size": len(content)}],
    }))


def test_cache_invalidates_when_manifest_or_asset_changes(tmp_path):
    root = tmp_path / "dist"
    _write_release(root, "1.0.0")
    assert agent_release.load_agent_release(root)["version"] == "1.0.0"
    _write_release(root, "2.0.0", b"agent-v2")
    updated = agent_release.load_agent_release(root)
    assert updated["version"] == "2.0.0"
    assert updated["assets"][0]["sha256"] == hashlib.sha256(b"agent-v2").hexdigest()


def test_cache_key_includes_verify_files_configuration(tmp_path):
    root = tmp_path / "dist"
    _write_release(root, "1.0.0")
    (root / "synapse-agent-linux-amd64").write_bytes(b"tampered")
    assert agent_release.load_agent_release(root, verify_files=True)["available"] is False
    assert agent_release.load_agent_release(root, verify_files=False)["available"] is True


def test_explicit_cache_invalidation_and_short_ttl(tmp_path, monkeypatch):
    root = tmp_path / "dist"
    _write_release(root, "1.0.0")
    first = agent_release.load_agent_release(root)
    _write_release(root, "2.0.0")
    # Explicit invalidation is available to release/build hooks and signal handlers.
    agent_release.invalidate_agent_release_cache(root)
    assert agent_release.load_agent_release(root)["version"] == "2.0.0"

    _write_release(root, "3.0.0")
    monkeypatch.setattr(agent_release, "_CACHE_TTL_SECONDS", 0)
    assert agent_release.load_agent_release(root)["version"] == "3.0.0"
