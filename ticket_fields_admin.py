# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regras da administração dos campos encadeados de chamados."""

from __future__ import annotations

from typing import Any
from collections.abc import Mapping


def _field_id(row: Mapping[str, Any]) -> int:
    return int(row["id"])


def _parent_id(row: Mapping[str, Any]) -> int | None:
    parent = row.get("parent_field_id")
    return None if parent is None else int(parent)


def ticket_field_removal_plan(fields: list[Mapping[str, Any]]) -> tuple[list[Mapping[str, Any]], dict[int, list[str]]]:
    """Return removable fields (children first, newest first) and children by parent id.

    A field can be removed only when no other field depends on it. Removable fields are
    ordered by depth (deepest first) and, within the same depth, by newest id first, so the
    removal follows the inverse of the creation order.
    """
    by_id = {_field_id(row): row for row in fields}
    children: dict[int, list[str]] = {}
    for row in fields:
        parent = _parent_id(row)
        if parent is not None:
            children.setdefault(parent, []).append(str(row.get("name", "")))
    depth_cache: dict[int, int] = {}

    def depth(fid: int, path: tuple[int, ...] = ()) -> int:
        if fid in depth_cache:
            return depth_cache[fid]
        row = by_id.get(fid)
        parent = _parent_id(row) if row is not None else None
        value = 0 if parent is None or parent not in by_id or parent in path else depth(parent, path + (fid,)) + 1
        depth_cache[fid] = value
        return value

    removable = [row for row in fields if _field_id(row) not in children]
    removable.sort(key=lambda row: (-depth(_field_id(row)), -_field_id(row)))
    return removable, children
