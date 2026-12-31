# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes do catálogo SCA versionado (versões, aprovação, bundles assinados, feed e upstream).

Usa um banco PostgreSQL temporário. Sem PostgreSQL acessível (ou sem o pacote psycopg) os
testes são pulados: ``SYNAPSE_TEST_PG_ADMIN_DSN`` (padrão: socket local do PostgreSQL de teste).
"""

import json
import os
import uuid

import pytest

psycopg = pytest.importorskip("psycopg")
cryptography_fernet = pytest.importorskip("cryptography.fernet")

import sca_catalog as catalog
import sca_catalog_store as store
import security_sca as sca

ADMIN_DSN = os.environ.get("SYNAPSE_TEST_PG_ADMIN_DSN", "host=/tmp/pgload port=55432 dbname=sca_e2e user=ubuntu")


def _profile(extra_rule: bool = False, title: str = "SSH: login direto de root restrito") -> dict:
    rules = [{"id": "TST-1", "cis": "1.1", "title": title, "kind": "sshd_value", "severity": "high",
              "on_fail": "CRIT", "args": {"key": "PermitRootLogin", "want": "no"}, "controls": ["4.2", "5.4"]}]
    if extra_rule:
        rules.append({"id": "TST-2", "cis": "1.2", "title": "NTP ativo", "kind": "ntp_sync",
                      "severity": "medium", "on_fail": "WARN", "args": {}})
    return {"profile": "teste-lab-cis", "os": "linux", "categories": ["Servidor", "Desktop"], "family": "cis",
            "benchmark": "Teste", "description": "Perfil de teste", "upstream_version": "v1.0.0",
            "source": {"url": "https://github.com/ComplianceAsCode/content", "commit": "abc"},
            "rules": rules}


@pytest.fixture()
def pg():
    dbname = f"synapse_sca_test_{uuid.uuid4().hex[:10]}"
    try:
        admin = psycopg.connect(ADMIN_DSN, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError:
        pytest.skip("PostgreSQL de teste indisponível")
    admin.execute(f'CREATE DATABASE "{dbname}"')
    dsn = ADMIN_DSN.replace("dbname=sca_e2e", f"dbname={dbname}")
    if "dbname=" not in dsn:
        dsn = f"{dsn} dbname={dbname}"
    conn = psycopg.connect(dsn, autocommit=True, row_factory=psycopg.rows.dict_row)
    conn.execute("CREATE SCHEMA IF NOT EXISTS app")
    conn.execute("SET search_path TO app, public")
    conn.execute("""CREATE TABLE IF NOT EXISTS integration_settings(
        id SERIAL PRIMARY KEY, setting_key TEXT UNIQUE NOT NULL, value_encrypted BYTEA NOT NULL,
        updated_at TEXT, updated_by TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS monitoring_service_latest(
        machine_id INTEGER NOT NULL, service_name TEXT NOT NULL, status TEXT, updated_at TEXT,
        PRIMARY KEY(machine_id, service_name))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS security_alert_events(
        id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER, event_fingerprint TEXT,
        status TEXT, summary TEXT, metrics_json TEXT, created_at TEXT)""")
    store.clear_profile_cache()
    try:
        yield conn
    finally:
        conn.close()
        admin.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        admin.close()


def test_diff_profiles_reports_changes():
    old = catalog.validate_profile_doc(_profile())
    new = catalog.validate_profile_doc(_profile(extra_rule=True, title="Outro título"))
    diff = store.diff_profiles(old, new)
    assert [rule["id"] for rule in diff["added"]] == ["TST-2"]
    assert [rule["id"] for rule in diff["changed"]] == ["TST-1"]
    assert diff["removed"] == []
    assert store.diff_profiles(None, new)["added"]


def test_auto_approve_activates_matching_pending_version(pg):
    store.register_profile(pg, _profile(), origin="builtin", actor="test", auto_approve=True)
    candidate = _profile(title="SSH: nova versão")
    pending = store.register_profile(pg, candidate, origin="builtin", actor="test", auto_approve=False)
    assert pending["status"] == "pending"
    activated = store.register_profile(pg, candidate, origin="builtin", actor="test", auto_approve=True)
    assert activated["status"] == "active"
    assert store.db_profile(pg, "teste-lab-cis", statuses=("active",))["version"] == activated["version"]


def test_register_approve_reject_and_rollback(pg):
    fernet = cryptography_fernet.Fernet(cryptography_fernet.Fernet.generate_key())
    first = store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    assert first["status"] == "active" and first["version"] == 1
    assert store.resolve_profile(pg, "teste-lab-cis")["version"] == 1

    same = store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    assert same["status"] == "unchanged"

    pending = store.register_profile(pg, _profile(extra_rule=True), origin="import", actor="admin")
    assert pending["status"] == "pending" and pending["version"] == 2
    assert pending["changelog"]["added"][0]["id"] == "TST-2"
    assert [row["profile"] for row in store.pending_profiles(pg)] == ["teste-lab-cis"]
    assert store.resolve_profile(pg, "teste-lab-cis")["version"] == 1  # pendente não afeta os agentes

    assert store.reject_profile(pg, "teste-lab-cis", 2, actor="admin") is True
    assert store.pending_profiles(pg) == []
    with pytest.raises(ValueError):
        store.reject_profile(pg, "teste-lab-cis", 1, actor="admin")  # não pode rejeitar a única ativa

    pending = store.register_profile(pg, _profile(extra_rule=True), origin="feed", actor="admin")
    assert pending["version"] == 3 and pending["status"] == "pending"
    assert store.approve_profile(pg, "teste-lab-cis", 3, actor="admin") is True
    active = store.resolve_profile(pg, "teste-lab-cis")
    assert active["version"] == 3 and active["origin"] == "feed"
    statuses = {row["version"]: row["status"] for row in store.profile_versions(pg, "teste-lab-cis")}
    assert statuses == {1: "superseded", 2: "rejected", 3: "active"}

    assert store.restore_version(pg, "teste-lab-cis", 1, actor="admin") is True
    assert store.resolve_profile(pg, "teste-lab-cis")["version"] == 1
    actions = [event["action"] for event in store.catalog_events(pg)]
    assert actions.count("approve") == 2 and "reject" in actions
    assert fernet


def test_bundle_export_import_and_signature(pg):
    fernet = cryptography_fernet.Fernet(cryptography_fernet.Fernet.generate_key())
    store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    text = store.export_bundle(pg, fernet, None, actor="admin")
    bundle = store.parse_bundle(text.encode("utf-8"))
    key = store._signing_key(pg, fernet)
    assert store.verify_signature(key, bundle, bundle["signature"]) is True
    assert store.verify_signature(b"x" * 32, bundle, bundle["signature"]) is False

    tampered = json.loads(text)
    tampered["profiles"][0]["rules"][0]["on_fail"] = "WARN"
    with pytest.raises(ValueError):
        store.parse_bundle(json.dumps(tampered))
    with pytest.raises(ValueError):
        store.parse_bundle('{"format": "outro"}')


def test_feed_import_and_auto_approve(pg):
    fernet = cryptography_fernet.Fernet(cryptography_fernet.Fernet.generate_key())
    store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    newer = _profile(extra_rule=True)
    newer["profile"] = "teste-lab-ssg"
    text = store.export_bundle(pg, fernet, ["teste-lab-cis"], actor="admin")
    bundle_doc = json.loads(text)
    bundle_doc["profiles"][0]["rules"].append(newer["rules"][1])
    bundle_doc["profiles"][0]["profile"] = "teste-lab-ssg"
    payload = {"format": store.BUNDLE_FORMAT, "format_version": 1, "created_at": store.now_stamp(),
               "created_by": "teste", "profiles": bundle_doc["profiles"]}
    payload["sha256"] = store.bundle_sha256(payload)
    payload["signature"] = store.hmac_signature(store._signing_key(pg, fernet), payload)
    raw = json.dumps(payload).encode("utf-8")

    report = store.check_feeds(pg, fernet, {"feed_urls": ["https://example.org/sca.json"], "auto_approve_feed": True},
                               fetcher=lambda url: raw)
    assert report["sources"][0]["ok"] and report["sources"][0]["signed"] is True
    assert store.resolve_profile(pg, "teste-lab-ssg")["version"] == 1

    pending_report = store.check_feeds(pg, fernet, {"feed_urls": ["https://example.org/sca.json"], "auto_approve_feed": False},
                                       fetcher=lambda url: raw)
    assert pending_report["pending"] == 0  # idêntico à versão ativa → nada novo

    failing = store.check_feeds(pg, fernet, {"feed_urls": ["https://example.org/x.json"], "auto_approve_feed": True},
                                fetcher=lambda url: (_ for _ in ()).throw(OSError("down")))
    assert failing["sources"][0]["ok"] is False


def test_valid_feed_url_blocks_private_targets():
    assert store.valid_feed_url("https://example.org/sca.json")
    assert not store.valid_feed_url("http://example.org/sca.json")
    assert not store.valid_feed_url("https://192.168.1.10/sca.json")
    assert not store.valid_feed_url("https://10.0.0.5/sca.json")
    assert not store.valid_feed_url("https://localhost/sca.json")
    assert not store.valid_feed_url("https://user:pw@example.org/x.json")
    assert not store.valid_feed_url("file:///etc/passwd")


def test_feed_due_monthly_default():
    assert sca.SCA_SETTINGS_DEFAULTS["feed_check_hours"] == 720
    assert store.feed_due("", 720) is True
    assert store.feed_due(store.now_stamp(), 720) is False
    assert store.feed_due("2020-01-01T00:00:00Z", 720) is True
    normalized = sca.normalize_sca_settings({"feed_check_hours": 5})
    assert normalized["feed_check_hours"] == 24  # abaixo do mínimo permitido


def test_upstream_check_reports_new_versions(pg):
    store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    report = store.check_upstream_updates(pg, fetcher=lambda repo: "v99.0.0")
    assert report["sources"][0]["repo"] == "ComplianceAsCode/content"
    assert report["update_available"]
    last = store.last_upstream_report(pg)
    assert last and last["update_available"][0]["latest"] == "v99.0.0"
    same = store.check_upstream_updates(pg, fetcher=lambda repo: "v1.0.0")
    assert same["update_available"] == []
    assert store._github_repo("https://gitlab.com/a/b") == ""
    assert store._github_repo("https://github.com/a/b.git") == "a/b"


def test_sync_builtin_profiles_and_effective_profiles(pg):
    fernet = cryptography_fernet.Fernet(cryptography_fernet.Fernet.generate_key())
    results = store.sync_builtin_profiles(pg, actor="bootstrap")
    names = {row["profile"] for row in results}
    assert {"linux-cis-l1", "windows-cis-l1"} <= names
    assert store.sync_builtin_profiles(pg, actor="bootstrap") == []  # idempotente

    settings = {"profiles": {"linux-cis-l1": {"enabled": True}, "windows-cis-l1": {"enabled": True}}}
    linux = sca.effective_profiles(pg, settings, "linux", "server")
    assert [profile["profile"] for profile in linux] == ["linux-cis-l1"]
    legacy = sca.effective_profiles(pg, {"profiles": {}}, "windows", "desktop")
    assert [profile["profile"] for profile in legacy] == ["windows-cis-l1"]

    rules = store.rules_by_id(pg, ["linux-cis-l1"])
    assert store.controls_for_rule(pg, ["linux-cis-l1"], "LNX-5.1.6") == ["4.2", "5.4"]
    assert rules["LNX-2.1.3"]["controls"] == ["8.4"]
    assert fernet
