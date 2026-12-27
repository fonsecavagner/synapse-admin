# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes da análise preditiva (sem IA generativa): estatística, agregação,
previsões, ciclo de vida, SLA e worker."""
from __future__ import annotations

import os
import re
import secrets
from datetime import datetime, timedelta, UTC

import psycopg
import pytest

import monitoring_operations as ops
import predictive as pred


def _stamp(ts: datetime) -> str:
    return ops.utc_stamp(ts)


def _bucket(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime(pred.BUCKET_FORMAT)


# ---------------------------------------------------------------------------
# Estatística pura
# ---------------------------------------------------------------------------

def test_daily_series_uses_local_day_means():
    rows = [
        ("2026-12-01T02:00", 10.0),  # 23h do dia 30 no UTC-3
        ("2026-12-01T03:00", 20.0),  # 00h do dia 01
        ("2026-12-01T04:00", 30.0),
    ]
    series = pred.daily_series(rows, -180)
    assert [d.strftime("%d") for d, _ in series] == ["30", "01"]
    assert series[0][1] == 10.0 and series[1][1] == 25.0


def test_trend_forecast_projects_ceiling_and_ignores_flat_or_noisy():
    now = datetime(2026, 12, 20, 12, tzinfo=UTC)
    growing = [(now - timedelta(days=9 - i), 70.0 + 1.0 * i) for i in range(10)]
    fc = pred.trend_forecast(growing, ceiling=95.0, growth_min_per_day=0.3, horizon_days=30, now=now)
    assert fc and fc["slope_per_day"] == pytest.approx(1.0, abs=0.05)
    assert (fc["eta"] - now).days == pytest.approx(16, abs=2)  # 79% + 1 %/dia até 95%
    flat = [(now - timedelta(days=9 - i), 60.0) for i in range(10)]
    assert pred.trend_forecast(flat, ceiling=95.0, growth_min_per_day=0.3, horizon_days=30, now=now) is None
    falling = [(now - timedelta(days=9 - i), 90.0 - i) for i in range(10)]
    assert pred.trend_forecast(falling, ceiling=95.0, growth_min_per_day=0.3, horizon_days=30, now=now) is None
    # Crescimento além do horizonte não gera previsão
    slow = [(now - timedelta(days=9 - i), 70.0 + 0.4 * i) for i in range(10)]
    assert pred.trend_forecast(slow, ceiling=95.0, growth_min_per_day=0.3, horizon_days=7, now=now) is None
    # Poucos dias não geram previsão
    assert pred.trend_forecast(growing[:2], ceiling=95.0, growth_min_per_day=0.3, horizon_days=30, now=now) is None


def test_robust_anomaly_flags_high_outlier_only():
    history = [20.0, 21.0, 19.5, 20.5, 20.2, 19.8, 20.1, 21.4]
    assert pred.robust_anomaly(history, 20.6, sensitivity=3.0, min_samples=6, min_value=0) is None
    hit = pred.robust_anomaly(history, 80.0, sensitivity=3.0, min_samples=6, min_value=0)
    assert hit and hit["score"] > 10 and hit["direction"] == "alta"
    # abaixo do valor mínimo do item (ruído) ou histórico curto → sem anomalia
    assert pred.robust_anomaly(history, 80.0, sensitivity=3.0, min_samples=6, min_value=90) is None
    assert pred.robust_anomaly(history[:3], 80.0, sensitivity=3.0, min_samples=6, min_value=0) is None


def test_parse_days_left_and_kb():
    assert pred.parse_days_left("Certificado expira em 9 dias") == 9
    assert pred.parse_days_left("expira em 48 horas") == 2
    assert pred.parse_days_left("certificado expirado hoje") == 0
    assert pred.parse_days_left("sem prazo") is None
    assert "Renovar" in pred.suggestion_for_code("cert_expiring:*.dominio")
    assert "backup" in pred.suggestion_for_code("plugin|Synapse: Backup Synology").lower()
    assert "SMART" in pred.kb_for("smart:sda:pending")["recommendation"]


def test_settings_are_validated_and_clamped():
    s = pred.normalize_settings({"run_interval_minutes": 1, "anomaly_sensitivity": 99, "enabled": "0",
                                 "learning_days": "abc", "desconhecido": 1})
    assert s["run_interval_minutes"] == 5
    assert s["anomaly_sensitivity"] == 10.0
    assert s["enabled"] is False
    assert s["learning_days"] == pred.DEFAULT_SETTINGS["learning_days"]
    assert "desconhecido" not in s


def test_sla_forecast_margin_and_risk():
    month = 30 * 86400
    allowed = month * 0.005  # meta 99.5%
    host_ok = {"seconds": {"OK": month, "WARN": 60, "CRIT": 60}}
    fc = pred.sla_forecast(host_ok, period_seconds=month, target=99.5, partial=True,
                           seven_day={"availability": 99.9})
    assert fc["remaining"] == pytest.approx(allowed - 120)
    assert fc["margin_status"] == "ok" and fc["risk_7d"] == "Baixo"
    lost = {"seconds": {"OK": 0, "WARN": allowed + 10, "CRIT": 0}}
    fc2 = pred.sla_forecast(lost, period_seconds=month, target=99.5, partial=True,
                            seven_day={"availability": 99.5 - 0.1})
    assert fc2["margin_status"] == "perdida" and fc2["risk_7d"] == "Alto"
    assert pred.sla_risk_level(99.55, 99.5) == "Médio"
    assert pred.sla_risk_level(None, 99.5) == "sem dados"


# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------

@pytest.fixture()
def tconn():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_pred_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from telemetry import ensure_telemetry_schema, open_telemetry_db

    with open_telemetry_db(dsn) as conn:
        yield conn
    try:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        admin.close()


def _sample(tconn, ts, mid=1, cid=3, cpu=20.0, ram=40.0, disk=70.0, uptime=100000, status="OK", swap=0.0, tcp=50):
    tconn.execute(
        "INSERT INTO telemetry_samples(machine_id,client_id,collected_at,overall_status,cpu_percent,ram_percent,"
        "disk_max_percent,swap_percent,tcp_total,uptime_seconds,services_failed) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,0)",
        (mid, cid, _stamp(ts), status, cpu, ram, disk, swap, tcp, uptime),
    )


def test_aggregate_hourly_unpivots_and_is_idempotent(tconn):
    base = datetime(2026, 12, 20, 10, 5, tzinfo=UTC)
    _sample(tconn, base, disk=70.0, cpu=10.0)
    _sample(tconn, base + timedelta(minutes=20), disk=80.0, cpu=30.0)
    _sample(tconn, base + timedelta(minutes=40), disk=75.0, cpu=20.0)
    tconn.execute(
        "INSERT INTO snmp_samples(collector_machine_id,client_id,target_name,status,cpu_percent,ram_percent,collected_at) "
        "VALUES(1,3,'SW-1','OK',55,40,%s)", (_stamp(base + timedelta(minutes=10)),))
    tconn.commit()
    labels = pred.hourly_labels({"machines": {1: {"name": "Srv", "client_id": 3}}, "snmp": {"1:sw-1": "SW-1"}})
    since, until = datetime(2026, 12, 20, 9, tzinfo=UTC), datetime(2026, 12, 20, 11, tzinfo=UTC)
    assert pred.aggregate_hourly(tconn, since=since, until=until, labels=labels) == 11  # 8 itens do agente + 3 do SNMP
    pred.aggregate_hourly(tconn, since=since, until=until, labels=labels)
    disk = tconn.execute("SELECT * FROM monitoring_hourly_stats WHERE host_kind='agent' AND item_key='disk'").fetchone()
    assert disk["avg_value"] == pytest.approx(75.0) and disk["min_value"] == 70.0 and disk["max_value"] == 80.0
    assert disk["sample_count"] == 3 and disk["host_label"] == "Srv"
    sw = tconn.execute("SELECT * FROM monitoring_hourly_stats WHERE host_kind='snmp' AND item_key='cpu'").fetchone()
    assert sw["host_key"] == "1:sw-1" and sw["host_label"] == "SW-1" and sw["avg_value"] == 55.0
    total = tconn.execute("SELECT count(*) AS n FROM monitoring_hourly_stats").fetchone()["n"]
    assert total == 11  # idempotente: a 2ª execução não duplica


def test_upsert_lifecycle_resolve_keep_dismissed_and_escalate(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)

    def _p(sev):
        return pred.make_prediction(host_kind="agent", host_key="1", host_label="Srv", client_id=3, client_label="C",
                                    signal="capacity:disk", category="capacity", severity=sev, title="Disco",
                                    detail="", item_key="disk")

    counts = pred.upsert_predictions(tconn, [_p("WARN")], now=now)
    assert counts["created"] == 1
    row = pred.list_predictions(tconn)[0]
    pred.dismiss_prediction(tconn, int(row["id"]), user="admin")
    counts = pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(minutes=15))
    assert counts["kept_dismissed"] == 1
    counts = pred.upsert_predictions(tconn, [_p("CRIT")], now=now + timedelta(minutes=30))
    assert counts["updated"] == 1
    row = pred.list_predictions(tconn)[0]
    assert row["status"] == "open" and row["severity"] == "CRIT"
    pred.ack_prediction(tconn, int(row["id"]), user="vagner", days=7)
    counts = pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(hours=1))
    row = pred.list_predictions(tconn)[0]
    assert counts["updated"] == 1 and row["acked_by"] == "vagner" and row["severity"] == "WARN"
    assert pred.is_snoozed(row, now + timedelta(days=3))
    counts = pred.upsert_predictions(tconn, [], now=now + timedelta(hours=2))
    assert counts["resolved"] == 1
    assert pred.list_predictions(tconn) == []
    assert pred.list_predictions(tconn, status="resolved")[0]["resolved_at"]


def test_run_analysis_detects_capacity_anomaly_restarts_and_maintenance(tconn):
    now = datetime(2026, 12, 26, 12, 30, tzinfo=UTC)
    # 45 dias de amostras a cada 2 h: disco crescendo 0,5 %/dia, CPU estável (~20%) e pico hoje às 10 h
    ops.ensure_operations_schema(tconn)
    days = 45
    for day in range(days):
        day_start = (now - timedelta(days=days - 1 - day)).replace(hour=0, minute=0, second=0, microsecond=0)
        for hour in range(0, 24, 2):
            ts = day_start + timedelta(hours=hour)
            if ts >= now:
                break
            uptime = 7200 + hour * 3600  # reinicia no início de cada dia
            cpu = 90.0 if (day == days - 1 and hour == 10) else 20.0 + (0.5 if (day + hour) % 2 else -0.5)
            _sample(tconn, ts, disk=70.0 + 0.5 * day, cpu=cpu, uptime=uptime)
    tconn.execute("INSERT INTO telemetry_latest(machine_id,client_id,collected_at,received_at) VALUES(1,3,%s,%s)",
                  (_stamp(now - timedelta(minutes=2)), _stamp(now - timedelta(minutes=2))))
    tconn.commit()
    labels = {"machines": {1: {"name": "Srv-Arquivos", "client_id": 3}}, "clients": {3: "Cliente Teste"},
              "snmp": {}, "tags": {}, "agents": {}}
    settings = pred.normalize_settings({"learning_days": 14, "anomaly_profile_weeks": 7, "anomaly_min_samples": 5})
    result = pred.run_analysis(tconn, labels=labels, settings=settings, now=now, force=True)
    assert result["status"] == "ok"
    rows = {p["signal"]: p for p in pred.list_predictions(tconn)}
    disk = rows["capacity:disk"]
    assert disk["severity"] in ("WARN", "CRIT") and disk["eta_at"]
    assert disk["client_label"] == "Cliente Teste" and disk["recommendation"]
    assert "restarts" in rows
    assert any(sig.startswith("anomaly:cpu:") for sig in rows)
    assert pred.last_run(tconn)["status"] == "ok"
    # Janela de manutenção cobre o host: nada novo é criado e o anterior resolve
    tconn.execute(
        "INSERT INTO monitoring_maintenance(name,client_id,machine_id,kind,starts_at,ends_at,status,created_by,created_at) "
        "VALUES('Janela',NULL,1,'once',%s,%s,'active','admin',%s)",
        (_stamp(now - timedelta(hours=1)), _stamp(now + timedelta(hours=1)), _stamp(now)),
    )
    tconn.commit()
    pred.run_analysis(tconn, labels=labels, settings=settings, now=now + timedelta(minutes=30), force=True)
    assert pred.list_predictions(tconn) == []


def test_run_analysis_disabled_and_worker_once(tconn, monkeypatch):
    assert pred.run_analysis(tconn, labels={}, settings=pred.normalize_settings({"enabled": False}),
                             now=datetime(2026, 12, 26, tzinfo=UTC))["status"] == "disabled"
    import predictive_worker as worker

    result = worker.run_once(str(tconn.info.dsn), force=True)
    assert result["status"] == "ok" and "interval_minutes" in result
    with worker._worker_lock(tconn.info.dsn):
        with pytest.raises(RuntimeError):
            with worker._worker_lock(tconn.info.dsn):
                pass


def test_load_labels_tolerates_missing_app_tables(tconn):
    labels = pred.load_labels(tconn, tconn)
    assert labels["machines"] == {} and labels["clients"] == {}


def test_run_now_audits_with_user_dict_and_reports_success(monkeypatch):
    """Regressão 1.6.40: o botão 'Executar análise agora' passava o nome (str) como ator
    para audit_event, que usa actor.get(...) → AttributeError depois de a análise concluir."""
    import contextlib
    import predictive_ui
    import telemetry

    class _FakeSt:
        session_state: dict = {}

        def rerun(self):
            raise RuntimeError("rerun")

    audited = []

    def fake_audit(action, entity_type="", entity_id="", details=None, actor=None, connection=None):
        actor.get("id")  # mesma exigência de app.audit_event
        audited.append((action, actor, dict(details or {})))

    @contextlib.contextmanager
    def fake_main():
        yield object()

    @contextlib.contextmanager
    def fake_tel(_path):
        yield object()

    monkeypatch.setattr(telemetry, "open_telemetry_db", fake_tel)
    monkeypatch.setattr(pred, "load_labels", lambda _c: {})
    monkeypatch.setattr(pred, "load_settings", lambda _t: dict(pred.DEFAULT_SETTINGS))
    monkeypatch.setattr(pred, "run_analysis",
                        lambda *_a, **_k: {"status": "ok", "predictions": 3, "run_id": 7, "summary": "3 previsão(ões)"})
    st = _FakeSt()
    with pytest.raises(RuntimeError, match="rerun"):
        predictive_ui._run_now(st, db_path=":memory:", db_ctx=fake_main,
                               user={"id": 5, "username": "admin"}, audit_event=fake_audit)
    assert audited and audited[0][0] == "RUN_PREDICTIVE_ANALYSIS"
    assert audited[0][1] == {"id": 5, "username": "admin"}
    assert st.session_state[predictive_ui.PRED_NOTICE_KEY].startswith("Análise concluída")


def test_run_now_survives_failing_audit(monkeypatch):
    import contextlib
    import predictive_ui
    import telemetry

    class _FakeSt:
        session_state: dict = {}

        def rerun(self):
            raise RuntimeError("rerun")

    @contextlib.contextmanager
    def cm(_x=None):
        yield object()

    def boom(*_a, **_k):
        raise RuntimeError("auditoria indisponível")

    monkeypatch.setattr(telemetry, "open_telemetry_db", cm)
    monkeypatch.setattr(pred, "load_labels", lambda _c: {})
    monkeypatch.setattr(pred, "load_settings", lambda _t: dict(pred.DEFAULT_SETTINGS))
    monkeypatch.setattr(pred, "run_analysis", lambda *_a, **_k: {"status": "ok", "summary": "ok", "run_id": 1})
    st = _FakeSt()
    with pytest.raises(RuntimeError, match="rerun"):
        predictive_ui._run_now(st, db_path=":memory:", db_ctx=cm, user=None, audit_event=boom)
    assert st.session_state[predictive_ui.PRED_NOTICE_KEY].startswith("Análise concluída")
