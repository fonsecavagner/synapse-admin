# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes da Avaliação de Segurança (SCA · CIS Nível 1) — lado servidor."""

from pathlib import Path
import hashlib
import re

import pytest

import sca_catalog
import sca_ui
import security_sca as sca

ROOT = Path(__file__).resolve().parents[1]


class FakeResult:
    def __init__(self, rows=None):
        self._rows = rows or []
        self.rowcount = len(self._rows)

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakeConn:
    def __init__(self, overrides=None):
        self.overrides = overrides or []
        self.calls = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if "FROM app.sca_overrides" in sql:
            return FakeResult(self.overrides)
        return FakeResult([])


def _reg(os_name="linux", client_id=7, machine_id=42):
    return {"agent_os": os_name, "client_id": client_id, "machine_id": machine_id}


# --------------------------------------------------------------------------- catálogo

def test_catalog_profiles_load_and_match_embedded_agent_copy():
    profiles = sca_catalog.all_profiles()
    assert {"linux-cis-l1", "windows-cis-l1"} <= set(profiles)
    for name in profiles:
        profile = sca_catalog.validate_profile_doc(sca_catalog.load_sca_profile(name), expected_name=name)
        assert profile["rules"] and profile["categories"]
        assert profile["rules"]
        ids = [rule["id"] for rule in profile["rules"]]
        assert len(ids) == len(set(ids))
        for rule in profile["rules"]:
            assert sca_catalog.valid_rule_id(rule["id"]) == rule["id"]
            assert rule["on_fail"] in ("CRIT", "WARN")
            assert rule["severity"] in sca_catalog.SEVERITIES
        assert (ROOT / "sca" / f"{name}.json").exists()


def test_catalog_rejects_path_traversal_and_unknown_profiles():
    assert sca_catalog.valid_rule_id("../etc/passwd") == ""
    assert sca_catalog.valid_rule_id("") == ""
    with pytest.raises(ValueError):
        sca_catalog.load_sca_profile("../../etc/passwd")
    with pytest.raises((ValueError, FileNotFoundError)):
        sca_catalog.load_sca_profile("inexistente")


def test_profile_for_os_only_maps_supported_systems():
    assert sca_catalog.profile_for_os("Linux") == "linux-cis-l1"
    assert sca_catalog.profile_for_os("windows") == "windows-cis-l1"
    assert sca_catalog.profile_for_os("freebsd") is None
    assert sca_catalog.profile_for_os(None) is None


def test_versioned_ssg_stig_and_windows_baselines_have_exact_platform_scopes():
    expected = {
        "ssg-debian12-cis-l1": "linux:debian:12",
        "ssg-ubuntu2204-stig": "linux:ubuntu:22.04",
        "ssg-ubuntu2404-cis-l2": "linux:ubuntu:24.04",
        "ssg-rhel9-stig": "linux:rhel:9",
        "hardeningkitty-disa-stig": "windows:10",
        "hardeningkitty-ms-baseline": "windows:11:22h2",
    }
    for name, platform in expected.items():
        profile = sca_catalog.load_sca_profile(name)
        assert sca_catalog.profile_platform_scope(profile) == platform
        rules = sca._policy_rules(FakeConn(), [profile], profile["os"])
        assert rules and all(rule["platforms"] == [platform] for rule in rules)
    assert sca_catalog.profile_platform_scope(sca_catalog.load_sca_profile("linux-cis-l1")) == ""


# --------------------------------------------------------------------------- configurações

def test_settings_defaults_and_bounds():
    defaults = sca.normalize_sca_settings({})
    assert defaults["enabled"] is False
    assert defaults["runs_per_day"] == 1
    assert defaults["learning_enabled"] is True
    assert defaults["learning_min_runs"] == 3
    assert sca.normalize_sca_settings({"runs_per_day": 9})["runs_per_day"] == 6
    assert sca.normalize_sca_settings({"runs_per_day": 5})["runs_per_day"] == 1
    assert sca.normalize_sca_settings({"runs_per_day": 0})["runs_per_day"] == 1
    assert sca.normalize_sca_settings({"runs_per_day": "3"})["runs_per_day"] == 3
    assert sca.normalize_sca_settings({"runs_per_day": True})["runs_per_day"] == 1
    assert sca.normalize_sca_settings({"vuln_runs_per_day": 6})["vuln_runs_per_day"] == 6
    assert sca.normalize_sca_settings({"vuln_runs_per_day": 5})["vuln_runs_per_day"] == 1
    assert sca.normalize_sca_settings({"learning_min_runs": 99})["learning_min_runs"] == 10
    assert sca.normalize_sca_settings(None) == defaults


@pytest.mark.parametrize("runs,expected", [(1, 86400), (2, 43200), (3, 28800), (4, 21600), (6, 14400)])
def test_interval_seconds_for_daily_frequency(runs, expected):
    assert sca.sca_interval_seconds(runs) == expected


# --------------------------------------------------------------------------- política

def test_policy_disabled_or_unsupported_os_returns_none():
    conn = FakeConn()
    assert sca.build_sca_policy(conn, _reg(), sca.normalize_sca_settings({"enabled": False})) is None
    enabled = sca.normalize_sca_settings({"enabled": True})
    assert sca.build_sca_policy(conn, _reg("freebsd"), enabled) is None
    assert sca.build_sca_policy(conn, _reg("linux"), sca.normalize_sca_settings({"enabled": True, "os_enabled": {"linux": False, "windows": True}})) is None


def test_policy_hash_is_stable_and_changes_with_overrides():
    enabled = sca.normalize_sca_settings({"enabled": True, "runs_per_day": 2})
    first = sca.build_sca_policy(FakeConn(), _reg(), enabled)
    second = sca.build_sca_policy(FakeConn(), _reg(), enabled)
    assert first["rules_hash"] == second["rules_hash"]
    assert first["interval_seconds"] == 43200
    assert first["profile"] == "linux-cis-l1"
    assert len(first["rules"]) == len(sca.load_profile_rule_ids())
    canonical = __import__("json").dumps(first["rules"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert first["rules_hash"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    rule_id = first["rules"][0]["id"]
    overridden = sca.build_sca_policy(FakeConn([{"scope_type": "machine", "scope_id": 42, "rule_id": rule_id, "disabled": 1, "on_fail": ""}]), _reg(), enabled)
    assert overridden["rules_hash"] != first["rules_hash"]
    assert rule_id not in {rule["id"] for rule in overridden["rules"]}
    assert first["os"] == "linux"


def test_machine_override_wins_over_client_override():
    enabled = sca.normalize_sca_settings({"enabled": True})
    rid = sca.build_sca_policy(FakeConn(), _reg(), enabled)["rules"][0]["id"]
    policy = sca.build_sca_policy(FakeConn([
        {"scope_type": "client", "scope_id": 7, "rule_id": rid, "disabled": 1, "on_fail": ""},
        {"scope_type": "machine", "scope_id": 42, "rule_id": rid, "disabled": 0, "on_fail": "WARN"},
    ]), _reg(), enabled)
    rule = next(r for r in policy["rules"] if r["id"] == rid)
    assert rule["on_fail"] == "WARN"


def test_versioned_profiles_require_agent_platform_scope_capability(monkeypatch):
    monkeypatch.setattr(sca, "_machine_category", lambda _conn, _mid: "server")
    settings = sca.normalize_sca_settings({
        "enabled": True,
        "profiles": {"ssg-debian12-cis-l1": {"enabled": True}},
    })
    assert sca.build_sca_policy(FakeConn(), _reg("linux"), settings) is None
    policy = sca.build_sca_policy(
        FakeConn(), _reg("linux"), settings, agent_supports_platform_scope=True,
    )
    assert policy["os"] == "linux"
    assert policy["profiles"] == ["ssg-debian12-cis-l1"]
    assert all(rule["platforms"] == ["linux:debian:12"] for rule in policy["rules"])


def test_policy_never_sends_arbitrary_rules_or_python():
    enabled = sca.normalize_sca_settings({"enabled": True})
    payload = __import__("json").dumps(sca.build_sca_policy(FakeConn(), _reg("windows"), enabled))
    assert "subprocess" not in payload and "exec(" not in payload
    for rule in sca_catalog.load_sca_profile("windows-cis-l1")["rules"]:
        assert rule["kind"].startswith("win_")


# --------------------------------------------------------------------------- sanitização

def test_sanitize_run_rejects_unknown_profile_and_bounds_fields():
    assert sca._sanitize_run({"profile": "../x"}) is None
    assert sca._sanitize_run("texto") is None
    run = sca._sanitize_run({
        "profile": "linux-cis-l1", "duration_ms": 10 ** 12, "evaluated_at": "2026-12-23T10:00:00Z\nX",
        "results": [
            {"id": "LNX-1.4.1", "status": "crit", "summary": "a\tb\nc", "observations": ["x" * 400, "", "ok"]},
            {"id": "../evil", "status": "OK"},
            {"id": "LNX-1.4.1", "status": "OK"},
            "lixo",
        ],
    })
    assert run["duration_ms"] == 600_000
    assert "\n" not in run["evaluated_at"]
    assert len(run["results"]) == 1
    assert run["results"][0]["status"] == "CRIT"
    assert run["results"][0]["observations"] == ["x" * 160, "ok"]
    assert "\t" not in run["results"][0]["summary"]


def test_sanitize_not_applicable_platform_report_and_prunes_stale_sca_state():
    conn = FakeConn()
    raw = {
        "profile": "ssg-debian12-cis-l1", "profiles": ["ssg-debian12-cis-l1"],
        "platform": "linux:debian:13", "not_applicable": True,
        "not_applicable_profiles": ["ssg-debian12-cis-l1"], "results": [],
    }
    run = sca._sanitize_run(raw)
    assert run["not_applicable"] is True
    assert run["platform"] == "linux:debian:13"
    assert run["not_applicable_profiles"] == ["ssg-debian12-cis-l1"]
    result = sca.process_sca_run(
        conn, 42, 7, raw, "2027-01-01T00:00:00Z", settings={"enabled": True}, current_is_newer=True,
    )
    assert result["enabled"] and result["not_applicable"]
    assert result["platform"] == "linux:debian:13"
    assert result["error"].startswith("NÃO APLICÁVEL:")
    sql = [stmt for stmt, _ in conn.calls]
    assert any("DELETE FROM sca_rule_results WHERE machine_id=%s" in stmt for stmt in sql)
    assert any("DELETE FROM monitoring_service_latest" in stmt for stmt in sql)
    assert any("INSERT INTO sca_runs" in stmt for stmt in sql)


def test_worst_status_and_label_key():
    assert sca.worst_status("OK", "WARN", "CRIT") == "CRIT"
    assert sca.worst_status("UNKNOWN", "OK") == "OK"
    assert sca.worst_status() == "OK"
    assert sca._label_key("Porta 22") == sca._label_key("porta 22")
    assert len(sca._label_key("x")) == 32


# --------------------------------------------------------------------------- UI

def test_ui_frequency_labels_and_cost_are_complete():
    assert set(sca_ui.FREQUENCY_LABELS) == {1, 2, 3, 4, 6}
    assert set(sca_ui.FREQUENCY_COST) == {1, 2, 3, 4, 6}
    assert "padrão" in sca_ui.FREQUENCY_LABELS[1]
    costs = [sca_ui.FREQUENCY_COST[n][0] for n in (1, 2, 3, 4, 6)]
    assert len(set(costs)) == 5


def test_ui_save_settings_normalizes_and_encrypts():
    from cryptography.fernet import Fernet
    fernet = Fernet(Fernet.generate_key())
    captured = {}

    class Ctx:
        def __enter__(self):
            class C:
                def execute(self, sql, params):
                    captured["sql"] = sql
                    captured["params"] = params
            return C()

        def __exit__(self, *exc):
            return False

    saved = sca_ui.save_sca_settings(lambda: Ctx(), lambda: fernet, {"enabled": True, "runs_per_day": 7}, actor="admin")
    assert saved["runs_per_day"] == 6
    assert b"sca_settings" not in captured["params"][1]
    import json
    assert json.loads(fernet.decrypt(captured["params"][1]))["enabled"] is True


def test_ui_override_validation():
    class Ctx:
        def __enter__(self):
            class C:
                def execute(self, sql, params):
                    class R:
                        rowcount = 1
                    return R()
            return C()

        def __exit__(self, *exc):
            return False

    with pytest.raises(ValueError):
        sca_ui.save_sca_override(lambda: Ctx(), scope_type="todos", scope_id=1, rule_id="LNX-1.4.1", disabled=True, on_fail="", actor="a")
    with pytest.raises(ValueError):
        sca_ui.save_sca_override(lambda: Ctx(), scope_type="machine", scope_id=1, rule_id="bad id", disabled=True, on_fail="", actor="a")
    with pytest.raises(ValueError):
        sca_ui.save_sca_override(lambda: Ctx(), scope_type="machine", scope_id=1, rule_id="LNX-1.4.1", disabled=False, on_fail="OK", actor="a")
    assert sca_ui.save_sca_override(lambda: Ctx(), scope_type="machine", scope_id=1, rule_id="LNX-1.4.1", disabled=True, on_fail="", actor="a")


def test_schema_declared_in_bootstrap_and_telemetry():
    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    telemetry_source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    sca_source = (ROOT / "security_sca.py").read_text(encoding="utf-8")
    for name in ("sca_overrides", "sca_exceptions"):
        assert re.search(rf"CREATE TABLE IF NOT EXISTS {name} \(", app_source)
    for name in ("sca_runs", "sca_rule_results", "sca_observations"):
        assert re.search(rf"CREATE TABLE IF NOT EXISTS {name} \(", sca_source)
    assert "process_sca_run" in telemetry_source and "build_sca_policy" in telemetry_source
    assert '"sca": _build_sca_reply' in telemetry_source


def test_sca_summary_caption_for_machine_details():
    assert "Nenhuma coleta SCA" in sca_ui.format_sca_summary(None)
    assert "Nenhuma coleta SCA" in sca_ui.format_sca_summary({"last_run": None, "results": []})
    summary = sca_ui.format_sca_summary({
        "last_run": {"score": 82, "overall": "CRIT", "pass_count": 40, "fail_count": 9, "evaluated_at": "2026-12-23T22:00:00Z"},
        "results": [{"status": "CRIT"}, {"status": "WARN"}, {"status": "WARN"}, {"status": "OK"}],
    })
    assert summary.startswith("Pontuação 82%")
    assert "40 OK / 9 falha(s)" in summary
    assert "1 crítica(s), 2 alerta(s)" in summary
    assert "última coleta" in summary
    not_applicable = sca_ui.format_sca_summary({
        "last_run": {"error": "NÃO APLICÁVEL: perfil ssg-debian12 em linux:debian:13"}, "results": [],
    })
    assert not_applicable.startswith("NÃO APLICÁVEL:")


def test_machine_details_order_client_machine_sca_rest():
    source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    tab = source.index("    # SUBABA \"Detalhes da Máquina\"")
    # O cliente agora vem do filtro global (uma única escolha para toda a Monitoração).
    client = source.index("key=GLOBAL_FILTER_KEY")
    assert client < tab
    selector = source.index('key="mon_detail_machine"', tab)
    sca = source.index('"Resultados da coleta SCA desta máquina · Avaliação de Segurança (CIS Nível 1)"', tab)
    fragment = source.index("@st.fragment(run_every=det_refresh_delta)", tab)
    cleanup = source.index('"Remover mensagens SNMP de dispositivos inativos"', tab)
    assert client < selector < sca < fragment < cleanup
    tab3 = source[tab:source.index('# SUBABA "Dispositivos SNMP"', tab)]
    assert "Detalhes de equipamentos SNMP" not in tab3
    assert 'st.session_state["mon_detail_open_collector"] = int(collector_id)' in source
    assert "mon_detail_snmp_target" not in source.replace('st.session_state.pop("mon_detail_snmp_identity", None)', '')
    source[sca - 160:sca]
    # Expander com carregamento por demanda; o painel SCA só roda quando aberto.
    assert re.search(r'_exp_\d+ = st\.expander\(\s*"Resultados da coleta SCA', source) is not None
    assert re.search(r'_exp_\d+ = st\.expander\([\s\S]{0,400}?key=f"mon_exp_sca_\{mid\}", on_change="rerun"\)', source) is not None
    assert re.search(r'if _exp_\d+\.open:\s+with _exp_\d+:\s+st\.caption\(sca_machine_summary', source) is not None
    assert "sca_alerts=_sca_alerts_from_latest(selected_item_static.get(\"latest\"))" in source[sca:sca + 800]
    live = source[fragment:fragment + 14000]
    assert "_is_sca_alert(alert):" in live and "continue" in live


def test_sca_alerts_move_from_general_boxes_into_sca_menu():
    import monitoring_ui

    assert monitoring_ui._is_sca_alert({"code": "sca_crit:1.2.3"})
    assert not monitoring_ui._is_sca_alert({"code": "cpu"})
    assert not monitoring_ui._is_sca_alert("sca")
    latest = {"alerts_json": '[{"level":"CRIT","code":"sca_crit:1.2.3","message":"x"},'
                             '{"level":"WARN","code":"disk","message":"y"}]'}
    assert monitoring_ui._sca_alerts_from_latest(latest) == [{"level": "CRIT", "code": "sca_crit:1.2.3", "message": "x"}]
    assert monitoring_ui._sca_alerts_from_latest({"alerts_json": "não é json"}) == []
    assert monitoring_ui._sca_alerts_from_latest(None) == []
    sca_source = (ROOT / "sca_ui.py").read_text(encoding="utf-8")
    assert "Mensagens de alerta da coleta SCA (" in sca_source
    # The "Criar exceção manual" popover inside the machine body needs the db context factory.
    assert "sca_alerts=sca_alerts, db_ctx=db_ctx," in sca_source
    assert "    db_ctx=None,\n" in sca_source


def test_rule_controls_prefers_catalog_and_falls_back_to_kind():
    rule = {"id": "LNX-5.1.6", "kind": "sshd_value", "controls": ["4.2", "5.4"]}
    assert sca.rule_controls(rule) == ["4.2", "5.4"]
    assert sca.rule_controls({"id": "X", "kind": "auditd_enabled"}) == ["8.1", "8.2"]
    assert sca.rule_controls({"id": "Y", "kind": "desconhecido"}) == []


def test_cis_controls_v8_catalog_covers_one_to_eighteen():
    assert sorted(int(key) for key in sca.CIS_CONTROLS_V8) == list(range(1, 19))
    for name in ("linux-cis-l1", "windows-cis-l1"):
        profile = sca_catalog.load_sca_profile(name)
        assert all(rule["controls"] for rule in profile["rules"])
        assert all(sca.rule_controls(rule) for rule in profile["rules"])


def test_every_bundled_profile_validates_and_has_unique_ids():
    files = sorted((ROOT / "sca").glob("*.json"))
    assert len(files) >= 15
    names = set()
    for path in files:
        import json

        doc = json.loads(path.read_text(encoding="utf-8"))
        assert doc["profile"] == path.stem
        validated = sca_catalog.validate_profile_doc(doc, expected_name=path.stem)
        rules = validated.get("rules", validated) if isinstance(validated, dict) else validated
        ids = [rule["id"] for rule in rules]
        assert ids and len(ids) == len(set(ids)), path.stem
        assert path.stem not in names
        names.add(path.stem)
        assert sca_catalog.profile_platform(doc)
    assert {"linux-cis-l1", "windows-cis-l1", "ssg-rhel9-stig", "hardeningkitty-ms-baseline"} <= names


def test_window_settings_and_policy():
    off = sca.normalize_sca_settings({})
    assert off["window_enabled"] is False and sca.sca_window(off) is None
    assert "window_start" not in sca.build_sca_policy(FakeConn(), _reg(), sca.normalize_sca_settings({"enabled": True}))
    on = sca.normalize_sca_settings({"enabled": True, "window_enabled": True, "window_start": 1, "window_end": 5})
    assert sca.sca_window(on) == (1, 5)
    policy = sca.build_sca_policy(FakeConn(), _reg(), on)
    assert (policy["window_start"], policy["window_end"]) == (1, 5)
    assert sca.sca_window(sca.normalize_sca_settings({"window_enabled": True, "window_start": 22, "window_end": 6})) == (22, 6)
    assert sca.sca_window(sca.normalize_sca_settings({"window_enabled": True, "window_start": 4, "window_end": 4})) is None
    clamped = sca.normalize_sca_settings({"window_enabled": True, "window_start": -3, "window_end": 40})
    assert (clamped["window_start"], clamped["window_end"]) == (0, 23)
    assert "atravessa" in sca.window_label({"window_enabled": True, "window_start": 22, "window_end": 6})
    assert sca.window_label(off) == "qualquer horário"


def test_window_controls_are_outside_settings_form():
    """Regressão: dentro de st.form o toggle não libera os horários até salvar."""
    from pathlib import Path

    src = Path(__file__).resolve().parents[1].joinpath("sca_ui.py").read_text(encoding="utf-8")
    general = src[src.index("def _render_general_tab"):]
    before_form = general[: general.index("with st.form(")]
    after_form = general[general.index("with st.form("): general.index("st.form_submit_button")]
    assert 'key="sca_cfg_window_enabled"' in before_form
    assert 'key="sca_cfg_window_start"' in before_form
    assert 'key="sca_cfg_window_end"' in before_form
    assert "sca_cfg_window_" not in after_form
    assert '"window_enabled": bool(window_enabled)' in general
