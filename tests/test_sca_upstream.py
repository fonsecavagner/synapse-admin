# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sca_catalog_store as store
import sca_upstream
from test_sca_catalog_store import pg, _profile  # noqa: F401


def test_latest_commit_allowlist_rejects_untrusted_repo():
    try:
        sca_upstream._latest_commit("attacker.example/evil")
    except ValueError as exc:
        assert "allowlist" in str(exc)
    else:
        raise AssertionError("repo arbitrário aceito")


def test_refresh_failure_does_not_change_active_profiles(pg):
    old = store.register_profile(pg, _profile(), origin="builtin", actor="test", auto_approve=True)
    before = store.db_profile(pg, "teste-lab-cis", statuses=("active",))
    def unavailable(_repo):
        raise OSError("network unavailable")
    report = sca_upstream.refresh_profiles(pg, actor="test", fetch_commit=unavailable)
    after = store.db_profile(pg, "teste-lab-cis", statuses=("active",))
    assert not report["ok"]
    assert after["version"] == before["version"] == old["version"]
    assert after["checksum"] == before["checksum"]
