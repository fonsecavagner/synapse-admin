# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from datetime import date, time

from activity_reporting import sort_activities_for_report


def test_activity_report_sorts_globally_by_date_time_not_machine():
    activities = [
        {"id": 20, "machine_id": 2, "activity_date": date(2026, 12, 22), "start_time": time(9, 0)},
        {"id": 10, "machine_id": 1, "activity_date": date(2026, 12, 23), "start_time": time(8, 0)},
        {"id": 30, "machine_id": 3, "activity_date": date(2026, 12, 23), "start_time": time(12, 30)},
        {"id": 40, "machine_id": 4, "activity_date": date(2026, 12, 23), "start_time": time(12, 30)},
    ]

    ordered = sort_activities_for_report(activities)

    assert [row["id"] for row in ordered] == [40, 30, 10, 20]
    assert [row["machine_id"] for row in ordered] == [4, 3, 1, 2]
    assert [row["id"] for row in activities] == [20, 10, 30, 40]
