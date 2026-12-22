#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Validate a fully pinned Python lock and generate its CycloneDX SBOM."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements.lock"


def validate_lock(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    package_lines = [line.rstrip(" \\") for line in text.splitlines() if line and not line.startswith(("#", " ", "\\"))]
    bad = [line for line in package_lines if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[^ ;]+", line)]
    if bad:
        raise SystemExit(f"Lock contains unpinned/invalid requirements: {bad}")
    if not package_lines:
        raise SystemExit("Lock contains no packages")
    if len(re.findall(r"--hash=sha256:[0-9a-f]{64}", text)) < len(package_lines):
        raise SystemExit("Lock is missing SHA-256 hashes")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="sbom.cdx.json")
    args = parser.parse_args()
    validate_lock(LOCK)
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        sys.executable, "-m", "cyclonedx_py", "requirements", str(LOCK),
        "--output-format", "JSON", "--output-file", str(output),
        "--spec-version", "1.5", "--validate",
    ], cwd=ROOT, check=True)
    # Repeating the generation should be byte-for-byte stable apart from tool metadata.
    data = json.loads(output.read_text(encoding="utf-8"))
    if data.get("bomFormat") != "CycloneDX" or not data.get("components"):
        raise SystemExit("Generated document is not a populated CycloneDX SBOM")
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"Valid lock: {len([line for line in LOCK.read_text(encoding='utf-8').splitlines() if re.match(r'^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==', line)])} packages")
    print(f"CycloneDX SBOM: {output} (sha256:{digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
