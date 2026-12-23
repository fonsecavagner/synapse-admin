# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Helpers for ordering machine activity records in reports.

The default order is chronological, oldest activity first. Newest-first is
used only when the user explicitly selects it on the report screen.
"""

ACTIVITY_ORDER_OLDEST_FIRST = "Mais antigas primeiro (padrão)"
ACTIVITY_ORDER_NEWEST_FIRST = "Mais recentes primeiro"
ACTIVITY_ORDER_OPTIONS = (ACTIVITY_ORDER_OLDEST_FIRST, ACTIVITY_ORDER_NEWEST_FIRST)


def activity_report_sort_key(activity):
    """Return a stable chronological key using the raw date and start time."""
    return (
        str(activity.get("activity_date") or ""),
        str(activity.get("start_time") or ""),
        int(activity.get("id") or 0),
    )


def sort_activities_for_report(activities, newest_first=False):
    """Sort activities by date/time regardless of machine iteration order.

    Oldest first by default; ``newest_first=True`` reverses the order.
    """
    return sorted(activities, key=activity_report_sort_key, reverse=bool(newest_first))


def activity_order_label(newest_first):
    """Human-readable label for the chosen order, used in report summaries."""
    return ACTIVITY_ORDER_NEWEST_FIRST if newest_first else ACTIVITY_ORDER_OLDEST_FIRST
