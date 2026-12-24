# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Dynamic cascade (classification) of administrator-defined ticket fields.

Fields form a tree (`parent_field_id`). Each field is a select whose options may depend on
one option of the parent field (`parent_option_id`). A ticket stores at most one option per
field. The editor shows one level at a time: the next level only appears when every field of
the current level has a valid option, exactly like the reference classification screen.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

PATH_SEPARATOR = " › "


def _row(item: Any) -> dict[str, Any]:
    return dict(item)


def _int_or_none(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def classification_fields(raw_fields: Iterable[Any]) -> list[dict[str, Any]]:
    """Normalize fields ordered by sort_order/id."""
    fields = []
    for raw in raw_fields:
        item = _row(raw)
        item["id"] = int(item["id"])
        item["parent_field_id"] = _int_or_none(item.get("parent_field_id"))
        item["name"] = str(item.get("name") or "")
        item["sort_order"] = int(item.get("sort_order") or 0)
        item["enabled"] = bool(item.get("enabled", True))
        fields.append(item)
    fields.sort(key=lambda item: (item["sort_order"], item["id"]))
    return fields


def classification_options(raw_options: Iterable[Any]) -> list[dict[str, Any]]:
    options = []
    for raw in raw_options:
        item = _row(raw)
        item["id"] = int(item["id"])
        item["field_id"] = int(item["field_id"])
        item["parent_option_id"] = _int_or_none(item.get("parent_option_id"))
        item["label"] = str(item.get("label") or "")
        item["value"] = str(item.get("value") or "")
        item["enabled"] = bool(item.get("enabled", True))
        item["sort_order"] = int(item.get("sort_order") or 0)
        options.append(item)
    options.sort(key=lambda item: (item["sort_order"], item["id"]))
    return options


def classification_levels(
    fields: list[Mapping[str, Any]],
    options: list[Mapping[str, Any]],
    selected: Mapping[int, int],
) -> list[list[dict[str, Any]]]:
    """Return the visible levels. Each entry: {id, name, selected, options:[{id,label,...}]}.

    Level 0 holds root fields. A deeper level is visible only when every field of the previous
    level has a selected option that belongs to it (and matches the parent option, if any).
    """
    by_id = {int(f["id"]): dict(f) for f in fields}
    options_by_field: dict[int, list[dict[str, Any]]] = {}
    option_by_id: dict[int, dict[str, Any]] = {}
    for opt in options:
        item = dict(opt)
        options_by_field.setdefault(int(item["field_id"]), []).append(item)
        option_by_id[int(item["id"])] = item
    selections = {int(k): int(v) for k, v in dict(selected).items() if v is not None}

    levels: list[list[dict[str, Any]]] = []
    current = [f for f in by_id.values() if f["parent_field_id"] is None or f["parent_field_id"] not in by_id]
    seen: set[int] = set()
    while current:
        rendered = []
        complete = True
        for field in current:
            fid = int(field["id"])
            if fid in seen:
                continue
            seen.add(fid)
            parent_option = None
            if field["parent_field_id"] is not None:
                parent_option = selections.get(int(field["parent_field_id"]))
                if parent_option is None:
                    continue
            chosen = selections.get(fid)
            valid = [
                dict(opt) for opt in options_by_field.get(fid, [])
                if (opt["enabled"] or int(opt["id"]) == chosen) and opt["parent_option_id"] == parent_option
            ]
            if field["parent_field_id"] is not None and not valid:
                continue
            if chosen is not None and chosen not in {int(opt["id"]) for opt in valid}:
                chosen = None
            if not field["enabled"]:
                continue
            rendered.append({"id": fid, "name": field["name"], "parent_field_id": field["parent_field_id"], "selected": chosen, "options": valid})
            if chosen is None or not valid:
                complete = False
        if not rendered:
            break
        levels.append(rendered)
        if not complete:
            break
        next_ids = {entry["id"] for entry in rendered}
        current = [f for f in by_id.values() if f["parent_field_id"] in next_ids and f["id"] not in seen]
    return levels


def selected_path(
    fields: list[Mapping[str, Any]],
    options: list[Mapping[str, Any]],
    selected: Mapping[int, int],
) -> list[dict[str, Any]]:
    """Return the chosen chain [{field_id, field_name, option_id, label, value}].

    Follows valid selections level by level; an incomplete level simply ends the chain.
    """
    by_id = {int(f["id"]): dict(f) for f in fields}
    option_by_id = {int(o["id"]): dict(o) for o in options}
    selections = {int(k): int(v) for k, v in dict(selected).items() if v is not None}
    path: list[dict[str, Any]] = []
    current = [f for f in by_id.values() if f["parent_field_id"] is None or f["parent_field_id"] not in by_id]
    seen: set[int] = set()
    while current:
        nxt: list[dict[str, Any]] = []
        progressed = False
        for field in sorted(current, key=lambda item: (item.get("sort_order", 0), int(item["id"]))):
            fid = int(field["id"])
            if fid in seen or not field.get("enabled", True):
                continue
            seen.add(fid)
            chosen = selections.get(fid)
            opt = option_by_id.get(chosen) if chosen is not None else None
            if opt is None or int(opt["field_id"]) != fid:
                continue
            parent = _int_or_none(field.get("parent_field_id"))
            if parent is not None and _int_or_none(opt["parent_option_id"]) != selections.get(parent):
                continue
            path.append({"field_id": fid, "field_name": field["name"], "option_id": chosen, "label": opt["label"], "value": opt["value"]})
            progressed = True
            nxt.extend(f for f in by_id.values() if f["parent_field_id"] == fid)
        if not progressed:
            break
        current = nxt
    return path


def classification_label(path: Iterable[Mapping[str, Any]]) -> str:
    return PATH_SEPARATOR.join(str(item["label"]) for item in path)


def descendant_ids(fields: Iterable[Mapping[str, Any]], field_id: int) -> set[int]:
    """Field ids below `field_id` (children, grandchildren...)."""
    children: dict[int, list[int]] = {}
    for field in fields:
        parent = _int_or_none(field.get("parent_field_id"))
        if parent is not None:
            children.setdefault(parent, []).append(int(field["id"]))
    result: set[int] = set()
    stack = list(children.get(int(field_id), []))
    while stack:
        fid = stack.pop()
        if fid in result:
            continue
        result.add(fid)
        stack.extend(children.get(fid, []))
    return result


def option_belongs(fields: list[Mapping[str, Any]], options: list[Mapping[str, Any]], field_id: int, option_id: int, selected: Mapping[int, int]) -> bool:
    field = next((f for f in fields if int(f["id"]) == int(field_id)), None)
    if field is None:
        return False
    parent = _int_or_none(field.get("parent_field_id"))
    expected_parent_option = None if parent is None else _int_or_none(selected.get(parent)) or _int_or_none(selected.get(str(parent)))
    opt = next((o for o in options if int(o["id"]) == int(option_id)), None)
    if opt is None or int(opt["field_id"]) != int(field_id):
        return False
    return _int_or_none(opt["parent_option_id"]) == expected_parent_option


def validate_classification(fields: list[Mapping[str, Any]], options: list[Mapping[str, Any]], selected: Mapping[int, int]) -> list[dict[str, Any]]:
    """Validate the selection and return the path; raise ValueError on an invalid dependency."""
    normalized = {int(k): int(v) for k, v in dict(selected).items() if v is not None}
    for field_id, option_id in normalized.items():
        if not option_belongs(fields, options, field_id, option_id, normalized):
            field_name = next((f["name"] for f in fields if int(f["id"]) == field_id), str(field_id))
            raise ValueError(f"A opção escolhida em {field_name} não pertence à classificação atual. Revise a hierarquia.")
    return selected_path(fields, options, normalized)
