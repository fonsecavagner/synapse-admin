# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes da verificação de vulnerabilidades (inventário do agente → OSV → itens VULN)."""

import pytest

import sca_vuln
import sca_kev
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário


@pytest.mark.parametrize("distro,release,expected", [
    ("ubuntu", "24.04", "Ubuntu:24.04"),
    ("Debian", "12.5", "Debian:12"),
    ("rocky", "9.4", "Rocky Linux:9"),
    ("almalinux", "9", "AlmaLinux:9"),
    ("rhel", "9.3", "Red Hat:rhel_9"),
    ("centos", "9", "Red Hat:rhel_9"),
    ("centos", "7", ""),
    ("alpine", "3.20", "Alpine:v3.20"),
    ("alpine", "v3.18", "Alpine:v3.18"),
    ("", "", ""),
    ("windows", "11", ""),
    ("ubuntu", "24.04; rm -rf /", ""),
])
def test_ecosystem_for(distro, release, expected):
    assert sca_vuln.ecosystem_for(distro, release) == expected


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),          # Log4Shell
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),            # XSS típico
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("lixo", None),
    ("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", None),
])
def test_cvss3_base_score(vector, score):
    assert sca_vuln.cvss3_base_score(vector) == score


def test_score_to_severity():
    assert sca_vuln.score_to_severity(9.8) == "critical"
    assert sca_vuln.score_to_severity(7.0) == "high"
    assert sca_vuln.score_to_severity(5.0) == "medium"
    assert sca_vuln.score_to_severity(0.5) == "low"
    assert sca_vuln.score_to_severity(None) == "unknown"


def test_summarize_vuln_ubuntu_and_cvss():
    ubuntu = sca_vuln.summarize_vuln({
        "id": "USV-1", "summary": "Problema no openssl",
        "severity": [{"type": "Ubuntu", "score": "high"}],
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.15"}]}]}],
        "aliases": ["CVE-2024-0001", "BAD ID!!"],
    })
    assert ubuntu["severity"] == "high"
    assert ubuntu["fixed"] == "3.0.2-0ubuntu1.15"
    assert ubuntu["aliases"] == ["CVE-2024-0001"]

    rhsa = sca_vuln.summarize_vuln({
        "id": "RLSA-2024:1", "summary": "openssl",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
    })
    assert rhsa["cvss"] == 10.0 and rhsa["severity"] == "critical"

    db_specific = sca_vuln.summarize_vuln({"id": "GHSA-1", "database_specific": {"severity": "MODERATE", "cvss_score": 6.5}})
    assert db_specific["severity"] == "medium" and db_specific["cvss"] == 6.5


def test_sanitize_inventory_rejects_bad_entries():
    inv = sca_vuln._sanitize_inventory({
        "distro": "Ubuntu", "release": "24.04", "packages": [
            {"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-0ubuntu1"},
            {"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-0ubuntu1"},  # duplicado
            {"n": "x", "v": "1.0", "src": "x y; rm", "sv": "1.0"},                     # nome inválido
            {"n": "curl", "v": "8.5.0-2", "src": "curl"},
            "texto",
        ],
    })
    assert [pkg["name"] for pkg in inv["packages"]] == ["openssl", "curl"]
    assert inv["distro"] == "ubuntu"
    assert sca_vuln._sanitize_inventory("x") is None


def _fake_osv(queries):
    return [
        {"vulns": [{"id": "USV-2024-0001"}]} if q["package"]["name"] == "openssl" else {}
        for q in queries
    ]


def _fake_detail(vuln_id):
    return {
        "id": vuln_id, "summary": "Buffer overflow no openssl",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
        "aliases": ["CVE-2024-1111"],
        "affected": [{"ranges": [{"events": [{"fixed": "3.0.2-0ubuntu1.99"}]}]}],
    }


def test_process_vuln_inventory_creates_items_and_alerts_once(pg):
    tconn = conn = pg
    raw = {"distro": "ubuntu", "release": "24.04", "collected_at": "2026-12-24T01:00:00Z",
           "packages": [{"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-0ubuntu1"},
                        {"n": "curl", "v": "8.5.0", "src": "curl", "sv": "8.5.0-2"}]}
    settings = {"vuln_enabled": True, "vuln_max_items": 40, "notify": True}
    first = sca_vuln.process_vuln_inventory(tconn, conn, 5, 1, raw, "2026-12-24T01:00:01Z", settings=settings,
                                            querier=_fake_osv, getter=_fake_detail)
    assert first["enabled"] and first["packages"] == 2
    assert first["crit"] == 1 and first["overall"] == "CRIT"
    item = "VULN [CVE-2024-1111] openssl"
    assert first["states"][item] == "CRIT"
    assert first["states"][sca_vuln.SUMMARY_ITEM] == "CRIT"
    assert len(first["security_events"]) == 1
    assert first["alerts"][0]["code"].startswith("sca_vuln_crit:CVE-2024-1111")
    stored = conn.execute("SELECT findings_json FROM app.vuln_osv_cache").fetchall()
    assert any("USV-2024-0001" in row["findings_json"] for row in stored)

    second = sca_vuln.process_vuln_inventory(tconn, conn, 5, 1, raw, "2026-12-24T05:00:01Z", settings=settings,
                                             querier=_fake_osv, getter=_fake_detail)
    assert second["security_events"] == []  # nada mudou: sem alerta repetido
    overview = sca_vuln.vuln_machine_overview(tconn, 5)
    assert overview["last_run"]["vuln_count"] == 1
    assert overview["results"][0]["package"] == "openssl"


def test_process_vuln_inventory_disabled_prunes(pg):
    tconn = conn = pg
    raw = {"distro": "ubuntu", "release": "24.04", "packages": [{"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-1"}]}
    sca_vuln.process_vuln_inventory(tconn, conn, 5, 1, raw, "2026-12-24T01:00:01Z",
                                    settings={"vuln_enabled": True, "notify": True}, querier=_fake_osv, getter=_fake_detail)
    result = sca_vuln.process_vuln_inventory(tconn, conn, 5, 1, raw, "2026-12-24T06:00:00Z",
                                             settings={"vuln_enabled": False})
    assert result["enabled"] is False and result["states"] == {}
    assert conn.execute("SELECT COUNT(*) AS n FROM vuln_results WHERE machine_id=5").fetchone()["n"] == 0


def test_process_vuln_inventory_unsupported_distro_records_error(pg):
    tconn = conn = pg
    raw = {"distro": "windows", "release": "11", "packages": [{"n": "a", "v": "1.0"}]}
    result = sca_vuln.process_vuln_inventory(tconn, conn, 7, 1, raw, "2026-12-24T01:00:01Z", settings={"vuln_enabled": True})
    assert result["enabled"] is True and result["vulns"] == 0
    assert "sem base OSV" in result["error"]


def test_kev_elevates_low_severity_to_critical_without_endpoint_action(pg):
    sca_kev.ensure_kev_schema(pg)
    pg.execute("""INSERT INTO app.vuln_kev_catalog(cve_id,required_action) VALUES('CVE-2024-1111','Apply vendor patch')""")
    def low_detail(_vuln_id):
        return {"id": "USV-2024-0001", "database_specific": {"severity": "low", "cvss_score": 2.0},
                "aliases": ["CVE-2024-1111"], "affected": []}
    raw = {"distro": "ubuntu", "release": "24.04", "collected_at": "2026-12-24T01:00:00Z",
           "packages": [{"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-1"}]}
    result = sca_vuln.process_vuln_inventory(pg, pg, 51, 1, raw, "2026-12-24T01:00:01Z",
        settings={"vuln_enabled": True}, querier=_fake_osv, getter=low_detail)
    assert result["overall"] == "CRIT"
    row = pg.execute("SELECT status,severity,summary FROM vuln_results WHERE machine_id=51").fetchone()
    assert row["status"] == "CRIT" and row["severity"] == "low"
    assert "CISA KEV" in row["summary"]


def test_osv_outage_retains_previous_findings(pg):
    raw = {"distro": "ubuntu", "release": "24.04", "collected_at": "2026-12-24T01:00:00Z",
           "packages": [{"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-1"}]}
    settings = {"vuln_enabled": True}
    sca_vuln.process_vuln_inventory(pg, pg, 52, 1, raw, "2026-12-24T01:00:01Z", settings=settings,
        querier=_fake_osv, getter=_fake_detail)
    pg.execute("UPDATE vuln_runs SET received_at='2026-12-01T00:00:00Z' WHERE machine_id=52")
    pg.execute("UPDATE app.vuln_osv_cache SET checked_at='2026-12-01T00:00:00Z'")
    def offline(_queries):
        raise OSError("offline")
    result = sca_vuln.process_vuln_inventory(pg, pg, 52, 1, raw, "2026-12-24T13:01:00Z", settings=settings,
        querier=offline, getter=_fake_detail)
    assert result["error"]
    assert result["overall"] == "CRIT"
    assert pg.execute("SELECT COUNT(*) AS n FROM vuln_results WHERE machine_id=52").fetchone()["n"] == 1
