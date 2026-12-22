# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Validated release metadata for the Synapse monitoring agent binaries."""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_DIST_DIR = PROJECT_ROOT / "synapse-agent" / "dist"
_CACHE_TTL_SECONDS = 2.0
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_SUPPORTED_AGENT_ARCHES = {
    "linux": {"amd64", "arm64"},
    "freebsd": {"amd64", "arm64"},
    "openbsd": {"amd64"},
    "windows": {"amd64", "arm64"},
    "darwin": {"amd64", "arm64"},
}
_cache_lock = threading.RLock()
_cache: dict[tuple[str, bool], tuple[float, tuple[Any, ...], dict[str, Any]]] = {}


def expected_agent_asset_name(goos: str, arch: str) -> str | None:
    """Return the one canonical distribution filename for a supported platform."""
    if arch not in _SUPPORTED_AGENT_ARCHES.get(goos, set()):
        return None
    suffix = ".exe" if goos == "windows" else ""
    return f"synapse-agent-{goos}-{arch}{suffix}"


def invalidate_agent_release_cache(dist_dir: str | Path | None = None) -> None:
    """Invalidate cached release metadata globally or for one distribution directory."""
    with _cache_lock:
        if dist_dir is None:
            _cache.clear()
            return
        root_name = str(Path(dist_dir).resolve())
        for key in list(_cache):
            if key[0] == root_name:
                _cache.pop(key, None)


def _release_signature(root: Path) -> tuple[Any, ...]:
    """Cheaply detect manifest/assets replacement or modification before cache reuse."""
    manifest = root / "release-manifest.json"
    try:
        raw = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return (("manifest", _stat_signature(manifest)),)
    signature: list[Any] = [("manifest", _stat_signature(manifest))]
    if isinstance(raw, dict) and isinstance(raw.get("assets"), list):
        for asset in raw["assets"]:
            if isinstance(asset, dict) and isinstance(asset.get("name"), str):
                name = asset["name"]
                if name and Path(name).name == name:
                    signature.append((name, _stat_signature(root / name)))
    return tuple(signature)


def _stat_signature(path: Path) -> tuple[Any, ...] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def load_agent_release(dist_dir: str | Path | None = None, *, verify_files: bool = True) -> dict[str, Any]:
    """Load a build-generated manifest and reject unsafe paths or inconsistent hashes."""
    root = Path(dist_dir or DEFAULT_DIST_DIR).resolve()
    key = (str(root), bool(verify_files))
    signature = _release_signature(root)
    now = time.monotonic()
    with _cache_lock:
        cached = _cache.get(key)
        if cached and now - cached[0] < _CACHE_TTL_SECONDS and cached[1] == signature:
            return cached[2]
        result = _load_agent_release_uncached(root, bool(verify_files))
        _cache[key] = (now, signature, result)
        return result


def _load_agent_release_uncached(root: Path, verify_files: bool) -> dict[str, Any]:
    manifest_path = root / "release-manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"available": False, "version": "", "assets": []}
    version = str(manifest.get("version", "")) if isinstance(manifest, dict) else ""
    if not _VERSION_RE.fullmatch(version):
        return {"available": False, "version": "", "assets": []}
    assets: list[dict[str, Any]] = []
    raw_assets = manifest.get("assets")
    if not isinstance(raw_assets, list):
        return {"available": False, "version": "", "assets": []}
    seen: set[tuple[str, str]] = set()
    for raw in raw_assets:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name", ""))
        goos = str(raw.get("os", ""))
        arch = str(raw.get("arch", ""))
        digest = str(raw.get("sha256", "")).lower()
        try:
            size = int(raw.get("size", 0))
        except (TypeError, ValueError):
            continue
        if (not name or Path(name).name != name or name in (".", "..")
                or not re.fullmatch(r"[a-z0-9]+", goos)
                or not re.fullmatch(r"[a-z0-9]+", arch)
                or not _SHA_RE.fullmatch(digest) or size <= 0 or size > 100 * 1024 * 1024):
            continue
        # Hash validity alone is insufficient: reject cross-labelled platform artifacts.
        if name != expected_agent_asset_name(goos, arch):
            continue
        key = (goos, arch)
        if key in seen:
            continue
        seen.add(key)
        path = (root / name).resolve()
        if path.parent != root or not path.is_file():
            continue
        if verify_files:
            h = hashlib.sha256()
            actual_size = 0
            try:
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        h.update(chunk)
                        actual_size += len(chunk)
            except OSError:
                continue
            if actual_size != size or h.hexdigest() != digest:
                continue
        assets.append({"name": name, "os": goos, "arch": arch, "sha256": digest, "size": size, "path": path})
    return {"available": bool(assets), "version": version, "assets": assets}


def find_agent_release_asset(goos: str, arch: str, dist_dir: str | Path | None = None) -> dict[str, Any] | None:
    release = load_agent_release(dist_dir)
    return next((a for a in release["assets"] if a["os"] == goos and a["arch"] == arch), None)
