# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Helpers for ordering machine activity records in reports."""


def activity_report_sort_key(activity):
    """Return a stable chronological key using the raw date and start time."""
    return (
        str(activity.get("activity_date") or ""),
        str(activity.get("start_time") or ""),
        int(activity.get("id") or 0),
    )


def sort_activities_for_report(activities):
    """Sort newest activity first, independent of the machine iteration order."""
    return sorted(activities, key=activity_report_sort_key, reverse=True)
