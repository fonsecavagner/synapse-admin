# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes do histórico das ocorrências e do retorno do operador (1.6.42).

Não há modelo: os testes garantem que cada ciclo da previsão fica guardado,
que o desfecho do operador é registrado, que o chamado vinculado é anotado e
que a retenção padrão (0) nunca apaga o histórico.
"""
from __future__ import annotations

import csv
import io
import os
import re
import secrets
from datetime import datetime, timedelta, UTC

import psycopg
import pytest

import monitoring_operations as ops
import prediction_outcomes as out
import predictive as pred


@pytest.fixture()
def tconn():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_outc_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from telemetry import open_telemetry_db

    with open_telemetry_db(dsn) as conn:
        yield conn
    try:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        admin.close()


def _p(sev="WARN", *, kind="agent", key="1", signal="capacity:disk", item="disk"):
    return pred.make_prediction(host_kind=kind, host_key=key, host_label="Srv", client_id=3, client_label="C",
                                signal=signal, category="capacity", severity=sev, title="Disco", detail="", item_key=item)


def _events(tconn):
    return [dict(r) for r in tconn.execute("SELECT * FROM prediction_events ORDER BY id").fetchall()]


class _FakeMain:
    """Conexão falsa com o banco principal (só a consulta de chamados vinculados)."""

    def __init__(self, ticket_id=None, fail=False):
        self.ticket_id, self.fail, self.calls = ticket_id, fail, []

    def execute(self, sql, params=()):
        assert "monitoring_ticket_links" in sql
        self.calls.append((sql, params))
        if self.fail:
            raise RuntimeError("sem tabela")
        return self

    def fetchone(self):
        return {"ticket_id": self.ticket_id} if self.ticket_id else None

    def rollback(self):
        pass

    def close(self):
        pass


def test_cycles_are_preserved_when_prediction_comes_back(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    pred.upsert_predictions(tconn, [_p("WARN")], now=now)
    pred.upsert_predictions(tconn, [_p("CRIT")], now=now + timedelta(minutes=15))
    pred.upsert_predictions(tconn, [], now=now + timedelta(hours=1))  # resolvida → ocorrência fechada
    pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(hours=5))  # volta → novo ciclo
    events = _events(tconn)
    assert [(e["cycle"], e["status"]) for e in events] == [(1, "closed"), (2, "open")]
    first = events[0]
    assert first["severity_open"] == "WARN" and first["severity_peak"] == "CRIT"
    assert first["closed_at"] and first["outcome"] == "unrated"
    assert events[1]["opened_at"] and events[1]["closed_at"] == ""
    # A previsão em si continua com o comportamento antigo (reaberta, sem resolved_at)
    row = pred.list_predictions(tconn)[0]
    assert row["status"] == "open" and row["resolved_at"] == ""


def test_manual_reopen_or_legacy_row_opens_new_cycle(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    pred.upsert_predictions(tconn, [_p("WARN")], now=now)
    key = str(pred.list_predictions(tconn)[0]["dedupe_key"])
    tconn.execute("DELETE FROM prediction_events")  # simula previsão de versão anterior
    tconn.commit()
    pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(minutes=15))
    events = _events(tconn)
    assert len(events) == 1 and events[0]["status"] == "open" and events[0]["dedupe_key"] == key


def test_dismissal_and_operator_outcomes_are_recorded(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    pred.upsert_predictions(tconn, [_p("WARN")], now=now)
    row = pred.list_predictions(tconn)[0]
    pred.dismiss_prediction(tconn, int(row["id"]), user="admin")
    event = _events(tconn)[0]
    assert event["outcome"] == "dismissed" and event["outcome_by"] == "admin" and event["status"] == "open"
    # Corrige a avaliação: o operador limpou o disco, então não é alarme falso
    out.mark_outcome(tconn, dedupe_key=event["dedupe_key"], outcome="mitigated", actor="vagner", note="disco limpo")
    pred.upsert_predictions(tconn, [], now=now + timedelta(hours=1))
    event = _events(tconn)[0]
    assert event["status"] == "closed" and event["outcome"] == "mitigated" and event["feedback_count"] == 2
    fb = tconn.execute("SELECT outcome, actor, note FROM prediction_feedback ORDER BY id").fetchall()
    assert [(f["outcome"], f["actor"]) for f in fb] == [("dismissed", "admin"), ("mitigated", "vagner")]
    summary = out.quality_summary(tconn, now=now + timedelta(hours=2))
    totals = summary["totals"]
    assert totals["episodes"] == 1 and totals["occurrences"] == 1 and totals["mitigated"] == 1 and totals["dismissed"] == 0
    # Mitigado conta como alerta correto (avaliado), sem passar de Procedeu a alarme falso
    assert totals["rated"] == 1 and totals["correct"] == 1 and totals["precision"] == 1.0
    assert summary["enough_sample"] is False


def test_closed_events_can_be_rated_later_and_precision_needs_sample(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    closed = []
    for i in range(3):
        key = f"capacity:disk{i}"
        stamp = ops.utc_stamp(now + timedelta(minutes=i))
        closed.append(out.open_event(tconn, _p(signal=key, item=key), now_stamp=stamp))
        assert out.close_open_event(tconn, _p(signal=key)["dedupe_key"], closed_at=stamp)
    assert out.mark_outcome(tconn, event_id=closed[0], outcome="useful", actor="op") == closed[0]
    out.mark_outcome(tconn, event_id=closed[1], outcome="false_positive", actor="op")
    assert out.mark_open_outcome(tconn, "inexistente", outcome="useful", actor="op") is None
    with pytest.raises(ValueError):
        out.mark_outcome(tconn, event_id=closed[0], outcome="modelo", actor="op")
    unrated = out.recent_events(tconn, [3], limit=10, only_unrated=True)
    assert [e["id"] for e in unrated] == [closed[2]]
    assert out.recent_events(tconn, [99], limit=10) == []  # escopo de cliente respeitado
    summary = out.quality_summary(tconn, now=now + timedelta(days=1))
    assert summary["totals"]["rated"] == 2 and summary["totals"]["precision"] == pytest.approx(0.5)
    assert summary["enough_sample"] is False and summary["min_sample"] == 200


def test_ticket_link_is_annotated_on_open(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    main = _FakeMain(ticket_id=42)
    lookup = out.TicketLookup(lambda: main)
    pred.upsert_predictions(tconn, [_p()], now=now, ticket_lookup=lookup)
    pred.upsert_predictions(tconn, [_p("CRIT")], now=now + timedelta(minutes=15), ticket_lookup=lookup)
    assert _events(tconn)[0]["ticket_id"] == 42
    # Agente: machine_id = chave do host; SNMP: coletor + alvo canônico
    sql, params = main.calls[0]
    assert params == (1,)
    main2 = _FakeMain(ticket_id=7)
    pred.upsert_predictions(tconn, [_p(kind="snmp", key="9: SW-Core", signal="snmp_stale")], now=now,
                            ticket_lookup=out.TicketLookup(lambda: main2))
    sql, params = main2.calls[0]
    assert "target_kind='snmp'" in sql and params == (9, "sw-core")
    assert {e["ticket_id"] for e in _events(tconn)} == {42, 7}
    # Falha ou ausência do banco principal não impede a previsão
    pred.upsert_predictions(tconn, [_p(signal="flapping")], now=now, ticket_lookup=out.TicketLookup(lambda: _FakeMain(fail=True)))
    pred.upsert_predictions(tconn, [_p(signal="restarts")], now=now, ticket_lookup=out.TicketLookup(None))
    assert tconn.execute("SELECT count(*) AS n FROM prediction_events WHERE ticket_id IS NULL").fetchone()["n"] == 2


def test_retention_zero_never_deletes_and_positive_keeps_open(tconn):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    pred.ensure_predictive_schema(tconn)
    old = ops.utc_stamp(now - timedelta(days=400))
    out.open_event(tconn, _p(signal="capacity:a"), now_stamp=old)
    out.close_open_event(tconn, _p(signal="capacity:a")["dedupe_key"], closed_at=old)
    out.mark_outcome(tconn, dedupe_key=_p(signal="capacity:a")["dedupe_key"], outcome="useful", actor="op")
    out.open_event(tconn, _p(signal="capacity:b"), now_stamp=old)  # continua aberta
    assert pred.normalize_settings({})["events_keep_days"] == 0
    pruned = pred.prune_history(tconn, now=now, keep_days=90)
    assert pruned["events"] == 0 and len(_events(tconn)) == 2
    pruned = pred.prune_history(tconn, now=now, keep_days=90, events_keep_days=365)
    assert pruned["events"] == 1
    left = _events(tconn)
    assert len(left) == 1 and left[0]["status"] == "open" and left[0]["outcome"] == "unrated"
    assert tconn.execute("SELECT count(*) AS n FROM prediction_feedback").fetchone()["n"] == 0  # órfão removido


def test_run_analysis_uses_lookup_and_closes_it(tconn):
    now = datetime(2026, 12, 26, 12, 30, tzinfo=UTC)
    calls = []

    class _Lookup:
        def __call__(self, p):
            calls.append(p["dedupe_key"])
            return None

        def close(self):
            calls.append("closed")

    pred.run_analysis(tconn, labels={"machines": {}, "clients": {}, "snmp": {}, "tags": {}, "agents": {}},
                      settings=pred.normalize_settings({}), now=now, force=True, ticket_lookup=_Lookup())
    assert calls[-1] == "closed"


def test_export_csv_has_values_and_outcome(tconn):
    stamp = ops.utc_stamp(datetime(2026, 12, 20, 8, tzinfo=UTC))
    out.open_event(tconn, _p(), now_stamp=stamp)
    out.mark_outcome(tconn, dedupe_key=_p()["dedupe_key"], outcome="useful", actor="op")
    data = out.export_csv(out.recent_events(tconn, [3]))
    assert data.startswith("\ufeff".encode())
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    assert rows[0]["signal"] == "capacity:disk" and rows[0]["outcome"] == "useful" and rows[0]["outcome_by"] == "op"
    # Valores no alerta (open_json) e indício de chamado por host (ticket_match) vão no arquivo
    assert rows[0]["ticket_match"] == "host_hint" and rows[0]["episode_id"] == rows[0]["id"]
    assert rows[0]["incident_key"] == "agent|1|capacity:disk"
    assert '"severity"' in rows[0]["open_json"] and '"severity"' in rows[0]["peak_json"]


def test_ui_and_worker_wire_the_lookup_and_settings():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    ui = (root / "predictive_ui.py").read_text(encoding="utf-8")
    worker = (root / "predictive_worker.py").read_text(encoding="utf-8")
    assert "ticket_lookup=lookup" in ui and "TicketLookup(lambda: db_ctx().__enter__())" in ui
    assert "ticket_lookup=lookup" in worker and "events_keep_days" in ui
    for label in ("Procedeu", "Alarme falso", "Mitigado", "Qualidade das previsões", "sem avaliação"):
        assert label in ui


def test_dismissed_prediction_that_returns_opens_new_occurrence(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    pred.upsert_predictions(tconn, [_p("WARN")], now=now)
    pred.dismiss_prediction(tconn, int(pred.list_predictions(tconn)[0]["id"]), user="admin")
    pred.upsert_predictions(tconn, [], now=now + timedelta(hours=1))  # sumiu: ocorrência encerrada
    assert [e["status"] for e in _events(tconn)] == ["closed"]
    pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(days=2))  # voltou com a mesma severidade
    events = _events(tconn)
    assert [(e["cycle"], e["status"]) for e in events] == [(1, "closed"), (2, "open")]
    assert pred.list_predictions(tconn, status="dismissed")[0]["status"] == "dismissed"  # o descarte da previsão continua
    # 2 dias depois do fechamento > 24 h: incidente novo
    assert events[0]["episode_id"] == events[0]["id"] and events[1]["episode_id"] == events[1]["id"]


def test_near_reappearances_share_one_episode_and_quality_counts_episodes(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    for i in range(5):  # sinal oscilando: 1 h ligado, 3 h desligado
        pred.upsert_predictions(tconn, [_p("WARN")], now=now + timedelta(hours=4 * i))
        pred.upsert_predictions(tconn, [], now=now + timedelta(hours=4 * i + 1))
    events = _events(tconn)
    assert len(events) == 5 and {e["episode_id"] for e in events} == {events[0]["id"]}
    out.mark_outcome(tconn, event_id=events[0]["id"], outcome="false_positive", actor="op")
    out.mark_outcome(tconn, event_id=events[2]["id"], outcome="mitigated", actor="op")  # limpo depois
    q = out.quality_summary(tconn, now=now + timedelta(days=1))
    t = q["totals"]
    assert t["episodes"] == 1 and t["occurrences"] == 5
    assert t["rated"] == 1 and t["correct"] == 1 and t["precision"] == 1.0  # última avaliação vence
    assert out.recent_events(tconn, [3], only_unrated=True) == []  # incidente já avaliado


def test_mitigated_counts_as_correct_alert(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    for i, oc in enumerate(("useful", "mitigated", "false_positive")):
        stamp = ops.utc_stamp(now + timedelta(hours=i))
        key = f"capacity:d{i}"
        eid = out.open_event(tconn, _p(signal=key, item=key), now_stamp=stamp)
        out.close_open_event(tconn, _p(signal=key, item=key)["dedupe_key"], closed_at=stamp)
        out.mark_outcome(tconn, event_id=eid, outcome=oc, actor="op")
    t = out.quality_summary(tconn, now=now + timedelta(days=1))["totals"]
    assert t["rated"] == 3 and t["correct"] == 2 and t["precision"] == pytest.approx(2 / 3)


def test_unrated_list_shows_one_row_per_episode(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    for i in range(3):
        stamp = ops.utc_stamp(now + timedelta(hours=i))
        out.open_event(tconn, _p(), now_stamp=stamp)
        out.close_open_event(tconn, _p()["dedupe_key"], closed_at=stamp)
    rows = out.recent_events(tconn, [3], only_unrated=True)
    assert len(rows) == 1 and rows[0]["cycle"] == 3


def _anom(item, dow, hour, sev="WARN"):
    return pred.make_prediction(host_kind="agent", host_key="1", host_label="Srv", client_id=3, client_label="C",
                                signal=f"anomaly:{item}:{dow}:{hour}", category="anomaly", severity=sev,
                                title="Anomalia", detail="", item_key=item)


def _mk(signal, category, item, sev="WARN"):
    return pred.make_prediction(host_kind="agent", host_key="1", host_label="Srv", client_id=3, client_label="C",
                                signal=signal, category=category, severity=sev, title=signal, detail="", item_key=item)


def test_anomaly_of_consecutive_hours_is_one_incident(tconn):
    """Worker real: a análise da hora seguinte já traz o sinal novo (sem rodada vazia no meio)."""
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    for h in range(5):
        t = now + timedelta(hours=h)
        pred.upsert_predictions(tconn, [_anom("cpu", t.weekday(), t.hour)], now=t)
    events = _events(tconn)
    assert len(events) == 5 and {e["episode_id"] for e in events} == {events[0]["id"]}
    assert {e["incident_key"] for e in events} == {"agent|1|anomaly:cpu"}
    t = out.quality_summary(tconn, now=now + timedelta(days=1))["totals"]
    assert t["episodes"] == 1 and t["occurrences"] == 5
    # Outro item do mesmo host é outro incidente
    out.open_event(tconn, _anom("ram", 5, 18), now_stamp=ops.utc_stamp(now))
    out.close_open_event(tconn, _anom("ram", 5, 18)["dedupe_key"], closed_at=ops.utc_stamp(now))
    assert out.quality_summary(tconn, now=now + timedelta(days=1))["totals"]["episodes"] == 2


def test_anomaly_alternating_hours_is_one_incident(tconn):
    """Hora sem anomalia entre duas anomalias (dentro da reunião) continua o mesmo incidente."""
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    for h in (0, 2):
        t = now + timedelta(hours=h)
        pred.upsert_predictions(tconn, [_anom("cpu", t.weekday(), t.hour)], now=t)
    events = _events(tconn)
    assert len(events) == 2 and events[0]["episode_id"] == events[1]["episode_id"] == events[0]["id"]


def test_different_causes_are_separate_incidents(tconn):
    """Mesmo disco, checks SMART diferentes; e pressão de memória x cascata: incidentes distintos."""
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    pairs = [("smart:/dev/sda:pending", "hardware", "SMART [/dev/sda]"),
             ("smart:/dev/sda:wear", "hardware", "SMART [/dev/sda]"),
             ("capacity:ram", "capacity", "ram"),
             ("cause:mem_pressure", "cause", "host")]
    for i, (sig, cat, item) in enumerate(pairs):
        t = now + timedelta(minutes=i)
        pred.upsert_predictions(tconn, [_mk(sig, cat, item)], now=t)
    keys = {e["incident_key"] for e in _events(tconn)}
    assert keys == {f"agent|1|{sig}" for sig, _, _ in pairs}


def test_open_json_carries_host_context(tconn):
    now = datetime(2026, 12, 26, 12, 30, tzinfo=UTC)
    from telemetry import ensure_telemetry_schema  # noqa: F401
    pred.ensure_predictive_schema(tconn)
    for hour in (2, 3, 4):  # médias das últimas 24 h
        tconn.execute("INSERT INTO monitoring_hourly_stats(host_kind,host_key,host_label,client_id,item_key,bucket_hour,"
                      "sample_count,avg_value,min_value,max_value) VALUES('agent','1','Srv',3,'cpu',%s,10,30,25,35)",
                      (ops.utc_stamp(now - timedelta(hours=hour)).replace(":", "")[:13] + ":00",))
    tconn.execute("INSERT INTO monitoring_hourly_stats(host_kind,host_key,host_label,client_id,item_key,bucket_hour,"
                  "sample_count,avg_value,min_value,max_value) VALUES('agent','1','Srv',3,'disk',%s,10,72,70,74)",
                  ((now - timedelta(hours=3)).strftime(pred.BUCKET_FORMAT),))
    tconn.commit()
    labels = {"machines": {1: {"name": "Srv", "client_id": 3, "category": "Servidor", "os": "Ubuntu 24.04"}},
              "clients": {3: "C"}, "snmp": {}, "tags": {}, "agents": {}}
    old = _p(signal="capacity:ram", item="ram")  # incidente anterior da RAM (fechado há 1 dia)
    out.open_event(tconn, old, now_stamp=ops.utc_stamp(now - timedelta(days=2)))
    out.close_open_event(tconn, old["dedupe_key"], closed_at=ops.utc_stamp(now - timedelta(days=1)))
    pred.upsert_predictions(tconn, [_p(), _p(signal="capacity:ram", item="ram")], now=now, labels=labels)
    import json
    event = next(e for e in _events(tconn) if e["signal"] == "capacity:disk")
    ram = json.loads([e for e in _events(tconn) if e["signal"] == "capacity:ram"][-1]["open_json"])
    assert ram["host"]["prior_incidents_30d"] == 1
    assert ram["host"]["avg_24h"].get("ram") is None and ram["host"]["os"] == "Ubuntu 24.04"
    data = json.loads(event["open_json"])
    assert data["fmt"] == out.SNAPSHOT_FORMAT and data["signal"] == "capacity:disk"
    assert data["host"]["os"] == "Ubuntu 24.04" and data["host"]["host_category"] == "Servidor"
    assert data["host"]["avg_24h"]["disk"] == pytest.approx(72.0)
    assert data["host"]["prior_incidents_30d"] == 0  # cache por incidente: o disco não herda a RAM
    data = json.loads(event["peak_json"])
    assert data["fmt"] == out.SNAPSHOT_FORMAT


def test_misses_record_incidents_without_alert(tconn):
    now = datetime(2026, 12, 26, 12, tzinfo=UTC)
    stamp = ops.utc_stamp(now)
    out.open_event(tconn, _p(), now_stamp=stamp)  # houve previsão de disco perto da hora
    r1 = out.record_miss(tconn, family="capacity", occurred_at=stamp, item_key="disk", host_label="Srv",
                         client_id=3, ticket_id=10, description="disco encheu sem aviso", actor="op")
    r2 = out.record_miss(tconn, family="security", occurred_at=stamp, item_key="ssh", host_label="Srv", client_id=4,
                         actor="op")
    assert r1["related_event_id"] is not None and r2["related_event_id"] is None
    # Hardware, operacional e segurança: compara com a categoria (não com o prefixo do sinal)
    for sig, cat, item, fam, miss_item in (("smart:/dev/sda:pending", "hardware", "SMART [/dev/sda]", "hardware", "SMART"),
                                           ("agent_late:host", "operational", "host", "operational", "host"),
                                           ("sca_fail:sca", "security", "sca", "security", "sca")):
        out.open_event(tconn, _mk(sig, cat, item), now_stamp=stamp)
        out.close_open_event(tconn, _mk(sig, cat, item)["dedupe_key"], closed_at=stamp)
        r = out.record_miss(tconn, family=fam, occurred_at=stamp, item_key=miss_item, host_kind="agent", host_key="1",
                            host_label="Srv", client_id=3, actor="op")
        assert r["related_event_id"] is not None, sig
    with pytest.raises(ValueError):
        out.record_miss(tconn, family="modelo", occurred_at=stamp)
    with pytest.raises(ValueError):
        out.record_miss(tconn, family="capacity", occurred_at="ontem")
    summary = out.misses_summary(tconn, [3], now=now)
    assert summary["totals"] == {"total": 4, "with_ticket": 1, "near_alert": 4}
    assert out.misses_summary(tconn, None, now=now)["totals"]["total"] == 5
    data = out.export_misses_csv(out.recent_misses(tconn, None))
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    cap = next(r for r in rows if r["family"] == "capacity")
    assert cap["description"] == "disco encheu sem aviso" and cap["ticket_id"] == "10" and cap["client_id"] == "3"


def test_miss_time_is_interpreted_in_server_zone(tconn):
    """14:00 no horário do servidor não vira 11:00: o fuso digitado é respeitado e gravado em UTC."""
    import time

    with time_altzone("-03:00"):
        r = out.record_miss(tconn, family="capacity", occurred_at="2026-12-26T14:00:00-03:00")
        naive = out.record_miss(tconn, family="capacity", occurred_at="2026-12-26T14:00:00")
    rows = {int(x["id"]): x for x in out.recent_misses(tconn, None)}
    assert rows[r["id"]]["occurred_at"].startswith("2026-12-26T17:00:00")
    assert rows[naive["id"]]["occurred_at"].startswith("2026-12-26T17:00:00")


class time_altzone:
    """Troca o fuso do processo (ex.: -03:00 → ``UTC-3``) e restaura ao sair."""

    def __init__(self, offset: str):
        hours = int(offset.split(":")[0])
        self.value = "UTC" + (f"+{-hours}" if hours < 0 else f"-{hours}")

    def __enter__(self):
        import os
        import time
        self.old = os.environ.get("TZ")
        os.environ["TZ"] = self.value
        time.tzset()

    def __exit__(self, *exc):
        import os
        import time
        if self.old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self.old
        time.tzset()


def test_source_headers_are_agpl_only():
    """O LICENSE é AGPL-3.0-only; nenhum arquivo pode dizer "or-later"."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    bad = []
    for path in list(root.glob("*.py")) + list((root / "tests").glob("*.py")):
        if "AGPL-3.0-" + "or-later" in path.read_text(encoding="utf-8"):
            bad.append(path.name)
    assert bad == []
    # check_licenses.py cita "or-later" apenas como lista de identificadores aceitos
    assert "or-later" in (root / "scripts" / "check_licenses.py").read_text(encoding="utf-8")
    for name in ("prediction_outcomes.py", "predictive.py", "predictive_ui.py", "ui_labels.py"):
        assert "AGPL-3.0-only" in (root / name).read_text(encoding="utf-8").splitlines()[1], name
