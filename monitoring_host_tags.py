# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Normalization and persistence helpers for Synapse monitoring host tags."""
from __future__ import annotations

import re
from typing import Any


def normalize_monitoring_host_tags(raw: str | list[str] | None) -> list[str]:
    """Validate normalized monitoring tags (for example os:linux, tipo:server)."""
    values = re.split(r"[,;\n\r]+", raw) if isinstance(raw, str) else (raw or [])
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        tag = str(value or "").strip().casefold()
        if not tag:
            continue
        if len(tag) > 100 or not re.fullmatch(r"[a-z0-9_.-]{1,40}:[a-z0-9_.-]{1,59}", tag):
            raise ValueError(f"Tag inválida: '{tag}'. Use chave:valor (ex.: os:linux, tipo:server).")
        if tag not in seen:
            seen.add(tag)
            result.append(tag)
    return result[:100]


def replace_monitoring_host_tags(conn: Any, machine_id: int, tags: list[str]) -> None:
    """Replace tag assignments inside the caller's existing machine transaction."""
    clean = normalize_monitoring_host_tags(tags)
    conn.execute("DELETE FROM monitoring_host_tags WHERE machine_id=%s", (int(machine_id),))
    for tag in clean:
        conn.execute(
            "INSERT INTO monitoring_host_tags(machine_id, tag) VALUES(%s,%s) ON CONFLICT(machine_id,tag) DO NOTHING",
            (int(machine_id), tag),
        )
