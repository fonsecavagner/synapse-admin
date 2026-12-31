# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
import pytest

import sca_kev
from test_sca_catalog_store import pg  # noqa: F401


def feed(*cves):
    return json.dumps({"vulnerabilities": [
        {"cveID": cve, "dateAdded": "2026-01-01", "dueDate": "2026-02-01",
         "vendorProject": "Example", "product": "Product", "shortDescription": "known exploit",
         "requiredAction": "Apply vendor patch", "knownRansomwareCampaignUse": "Unknown"}
        for cve in cves
    ]}).encode()


def test_parse_kev_rejects_invalid_and_bounds():
    with pytest.raises(ValueError):
        sca_kev.parse_kev_catalog(b"not json")
    with pytest.raises(ValueError):
        sca_kev.parse_kev_catalog(b'{"vulnerabilities": []}')
    with pytest.raises(ValueError):
        sca_kev.parse_kev_catalog(b'{"vulnerabilities": ["bad"]}')
    with pytest.raises(ValueError):
        sca_kev.parse_kev_catalog(b"x" * (sca_kev.MAX_FEED_BYTES + 1))


def test_parse_kev_validates_ids_and_revision():
    rows, rev = sca_kev.parse_kev_catalog(feed("CVE-2026-12345", "not-cve"))
    assert list(rows) == ["CVE-2026-12345"]
    assert len(rev) == 64
    assert sca_kev.parse_kev_catalog(feed("CVE-2026-12345"))[1] == rev
    assert sca_kev.parse_kev_catalog(feed("CVE-2026-12346"))[1] != rev


def test_refresh_keeps_last_good_snapshot_on_failure(pg):
    first = sca_kev.refresh_kev_catalog(pg, fetcher=lambda: feed("CVE-2026-12345"), now="2026-12-31T00:00:00Z")
    assert first["ok"] and first["changed"] and first["entry_count"] == 1, first.get("error")
    before = sca_kev.kev_state(pg)
    second = sca_kev.refresh_kev_catalog(pg, fetcher=lambda: b"invalid", now="2026-12-31T01:00:00Z")
    after = sca_kev.kev_state(pg)
    assert not second["ok"]
    assert after["revision"] == before["revision"]
    assert after["last_success"] == before["last_success"]
    assert after["last_error"]
    assert sca_kev.kev_matches(pg, ["CVE-2026-12345"])["CVE-2026-12345"]["product"] == "Product"


def test_refresh_revision_replaces_removed_entries_and_noop_same_revision(pg):
    first = sca_kev.refresh_kev_catalog(pg, fetcher=lambda: feed("CVE-2026-12345"), now="2026-12-31T00:00:00Z")
    same = sca_kev.refresh_kev_catalog(pg, fetcher=lambda: feed("CVE-2026-12345"), now="2026-12-31T01:00:00Z")
    assert same["ok"] and not same["changed"], same
    changed = sca_kev.refresh_kev_catalog(pg, fetcher=lambda: feed("CVE-2026-12346"), now="2026-12-31T02:00:00Z")
    assert changed["changed"] and changed["revision"] != first["revision"]
    assert sca_kev.kev_matches(pg, ["CVE-2026-12345"]) == {}
    assert "CVE-2026-12346" in sca_kev.kev_matches(pg, ["CVE-2026-12346"])
