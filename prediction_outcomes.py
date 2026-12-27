# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Histórico das ocorrências das previsões e retorno do operador (1.6.42).

Problema que este módulo resolve: ``monitoring_predictions`` guarda só o estado
atual; quando uma previsão volta a aparecer, a linha é reaberta e o ciclo
anterior se perde. Aqui cada ocorrência vira um registro **somente inclusão**
em ``prediction_events`` (abertura, pico, fechamento, valores no momento do
alerta e, quando houver, o chamado aberto pela monitoração), e cada avaliação
do operador (Procedeu, Alarme falso, Mitigado, Descartada) vai para
``prediction_feedback``.

Não há modelo nem IA: os dados apenas ficam guardados e somados em contagens
(``quality_summary``). Nada aqui esconde ou reordena previsões; CRIT continua
sempre visível como antes. Os eventos não são apagados pela limpeza padrão
das estatísticas (configurável em ``events_keep_days``; 0 = nunca apagar).

Termos:

* **Ocorrência (ciclo)**: uma linha em ``prediction_events``, da primeira vez
  em que a previsão aparece até deixar de aparecer;
* **Incidente (episódio)**: ocorrências do mesmo **host + item** separadas por
  menos de ``episode_gap_hours`` horas, mesmo que a previsão mude de chave
  (ex.: anomalia de CPU de uma hora para outra muda o sinal, mas é o mesmo
  incidente). ``incident_key`` = host + família do sinal + item;
  ``episode_id`` = id da primeira ocorrência do incidente. Contagens e
  avaliações usam incidentes, para que uma oscilação não infle a amostra;
* **Falha sem aviso** (``prediction_misses``): incidente que aconteceu e as
  regras **não** previram. Só com desfechos das previsões não dá para saber o
  que as regras deixaram passar; este registro fecha esse buraco. Guarda se
  havia alguma ocorrência da mesma família por perto (``related_event_id``);
* **Chamado**: ligado pelo **host**, não pelo item. É um **indício**
  (``ticket_match='host_hint'``), não a confirmação de que aquele chamado
  tratou desta previsão.
"""
from __future__ import annotations

import csv
import io
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Iterable

OUTCOME_UNRATED = "unrated"
OUTCOME_USEFUL = "useful"
OUTCOME_FALSE = "false_positive"
OUTCOME_MITIGATED = "mitigated"
OUTCOME_DISMISSED = "dismissed"
OUTCOME_LABELS = {
    OUTCOME_UNRATED: "Sem avaliação",
    OUTCOME_USEFUL: "Procedeu",
    OUTCOME_FALSE: "Alarme falso",
    OUTCOME_MITIGATED: "Mitigado (ação do operador)",
    OUTCOME_DISMISSED: "Descartada",
}
# Desfechos que entram no cálculo de precisão (útil × falso).
PRECISION_OUTCOMES = (OUTCOME_USEFUL, OUTCOME_FALSE)
# Avaliações marcadas depois de a previsão encerrar também valem.
MARKABLE_OUTCOMES = (OUTCOME_USEFUL, OUTCOME_FALSE, OUTCOME_MITIGATED, OUTCOME_DISMISSED)
STATUS_OPEN = "open"
STATUS_CLOSED = "closed"
TICKET_MATCH_HOST = "host_hint"  # chamado do host: indício, não confirmação
# Desfechos que contam como alerta correto (Procedeu ou evitado por ação humana).
CORRECT_OUTCOMES = (OUTCOME_USEFUL, OUTCOME_MITIGATED)
# Desfechos que entram no percentual de acerto (os demais ficam de fora).
MIN_SAMPLE_FOR_CONCLUSION = 200
DEFAULT_EPISODE_GAP_HOURS = 24
LOGGER = logging.getLogger("synapse.predictive.outcomes")
# Famílias em que uma falha sem aviso pode ser registrada (as mesmas das previsões).
MISS_FAMILIES = ("capacity", "anomaly", "hardware", "operational", "security")
MISS_RELATED_WINDOW_HOURS = 24

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS prediction_events (
        id BIGSERIAL PRIMARY KEY,
        dedupe_key TEXT NOT NULL, cycle INTEGER NOT NULL DEFAULT 1,
        client_id INTEGER NOT NULL DEFAULT 0,
        host_kind TEXT NOT NULL, host_key TEXT NOT NULL, host_label TEXT NOT NULL DEFAULT '',
        signal TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', item_key TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        severity_open TEXT NOT NULL, severity_peak TEXT NOT NULL,
        opened_at TEXT NOT NULL, last_seen TEXT NOT NULL, closed_at TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed')),
        outcome TEXT NOT NULL DEFAULT 'unrated'
            CHECK(outcome IN ('unrated','useful','false_positive','mitigated','dismissed')),
        outcome_by TEXT NOT NULL DEFAULT '', outcome_at TEXT NOT NULL DEFAULT '',
        outcome_note TEXT NOT NULL DEFAULT '', feedback_count INTEGER NOT NULL DEFAULT 0,
        ticket_id BIGINT, ticket_match TEXT NOT NULL DEFAULT 'host_hint',
        episode_id BIGINT, incident_key TEXT NOT NULL DEFAULT '',
        open_json TEXT NOT NULL DEFAULT '{}', peak_json TEXT NOT NULL DEFAULT '{}',
        UNIQUE(dedupe_key, cycle))""",
    # Bancos criados na primeira versão da 1.6.42 recebem as colunas novas aqui.
    "ALTER TABLE prediction_events ADD COLUMN IF NOT EXISTS ticket_match TEXT NOT NULL DEFAULT 'host_hint'",
    "ALTER TABLE prediction_events ADD COLUMN IF NOT EXISTS episode_id BIGINT",
    "ALTER TABLE prediction_events ADD COLUMN IF NOT EXISTS incident_key TEXT NOT NULL DEFAULT ''",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_episode ON prediction_events(episode_id)",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_ikey ON prediction_events(incident_key, status)",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_noikey ON prediction_events(id) WHERE incident_key=''",
    # linhas da primeira versão da 1.6.42: incidente por chave da previsão (no-op depois da 1a vez)
    "UPDATE prediction_events SET incident_key=dedupe_key WHERE incident_key=''",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_open ON prediction_events(status, dedupe_key)",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_opened ON prediction_events(opened_at)",
    "CREATE INDEX IF NOT EXISTS idx_prediction_events_signal ON prediction_events(signal)",
    """CREATE TABLE IF NOT EXISTS prediction_feedback (
        id BIGSERIAL PRIMARY KEY, event_id BIGINT NOT NULL REFERENCES prediction_events(id),
        outcome TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL)""",
)
_MISS_SCHEMA = """CREATE TABLE IF NOT EXISTS prediction_misses (
        id BIGSERIAL PRIMARY KEY, client_id INTEGER NOT NULL DEFAULT 0,
        host_kind TEXT NOT NULL DEFAULT 'agent', host_key TEXT NOT NULL DEFAULT '',
        host_label TEXT NOT NULL DEFAULT '', family TEXT NOT NULL, item_key TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'WARN', occurred_at TEXT NOT NULL, ticket_id BIGINT,
        description TEXT NOT NULL DEFAULT '', reported_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        related_event_id BIGINT)"""
_SEVERITY_RANK = {"INFO": 0, "WARN": 1, "CRIT": 2}


def ensure_events_schema(tconn: Any) -> None:
    for statement in _SCHEMA + (_MISS_SCHEMA, "CREATE INDEX IF NOT EXISTS idx_prediction_misses_at ON "
                                "prediction_misses(occurred_at)"):
        tconn.execute(statement)
    try:
        tconn.commit()
    except Exception:
        pass


SNAPSHOT_FORMAT = 1


def _snapshot(pred: dict[str, Any], context: dict[str, Any] | None = None) -> str:
    data = {"fmt": SNAPSHOT_FORMAT, "host": context or {},
        "severity": pred.get("severity"), "category": pred.get("category"), "item_key": pred.get("item_key"),
        "metric_value": pred.get("metric_value"), "eta_at": pred.get("eta_at") or None,
        "detail": str(pred.get("detail") or "")[:400], "signal": pred.get("signal"),
        "context": _safe_json(pred.get("context_json")),
    }
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)[:4000]


def _safe_json(value: Any) -> Any:
    if isinstance(value, (dict, list)) or value is None:
        return value
    try:
        return json.loads(str(value or "{}"))
    except Exception:
        return {}


def incident_key_for(pred: dict[str, Any]) -> str:
    """Chave do incidente: a mesma coisa que pode ir e voltar.

    Só as anomalias perdem dia e hora (``anomaly:cpu:2:9`` → ``anomaly:cpu``):
    CPU fora do padrão por 5 horas é um incidente. Nos demais sinais entra o sinal
    completo, porque SMART de um disco (setores pendentes, desgaste, temperatura) e
    pressão de memória versus falha em cascata são causas diferentes.
    """
    signal = str(pred.get("signal") or "")
    parts = signal.split(":")
    family = ":".join(parts[:2]) if parts[0] == "anomaly" and len(parts) >= 2 else signal
    return "|".join((str(pred.get("host_kind") or "")[:16], str(pred.get("host_key") or "")[:120], family[:160]))


def _parse_stamp(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return None


def open_event(tconn: Any, pred: dict[str, Any], *, now_stamp: str, ticket_id: int | None = None,
               episode_gap_hours: int = DEFAULT_EPISODE_GAP_HOURS,
               context: dict[str, Any] | None = None) -> int:
    """Abre a próxima ocorrência (ciclo) de uma previsão e devolve o id do evento.

    Se a ocorrência anterior da mesma previsão fechou há menos de
    ``episode_gap_hours`` horas, ela faz parte do mesmo incidente.
    """
    ensure_events_schema(tconn)
    key = str(pred["dedupe_key"])
    ikey = incident_key_for(pred)
    cycle = int(tconn.execute("SELECT coalesce(max(cycle),0) AS c FROM prediction_events WHERE dedupe_key=%s",
                              (key,)).fetchone()["c"] or 0) + 1
    snapshot = _snapshot(pred, context)
    episode_id = None
    gap = max(0, int(episode_gap_hours or 0))
    now_dt = _parse_stamp(now_stamp)
    # O worker abre a hora nova antes de fechar a anterior na mesma análise: um
    # incidente ainda aberto com a mesma incident_key continua aquele incidente.
    prev = tconn.execute(
        "SELECT id, episode_id FROM prediction_events WHERE incident_key=%s AND status='open' "
        "ORDER BY id DESC LIMIT 1", (ikey,)).fetchone()
    if prev is None and gap and now_dt:
        cutoff = (now_dt - timedelta(hours=min(gap, 24 * 365))).strftime("%Y-%m-%dT%H:%M:%SZ")
        prev = tconn.execute(
            "SELECT id, episode_id FROM prediction_events WHERE incident_key=%s AND status='closed' "
            "AND closed_at >= %s ORDER BY id DESC LIMIT 1", (ikey, cutoff)).fetchone()
    if prev:
        episode_id = int(prev["episode_id"] or prev["id"])
    row = tconn.execute(
        "INSERT INTO prediction_events(dedupe_key,cycle,client_id,host_kind,host_key,host_label,signal,category,"
        "item_key,title,severity_open,severity_peak,opened_at,last_seen,status,open_json,peak_json,ticket_id,episode_id,"
        "incident_key) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'open',%s,%s,%s,%s,%s) RETURNING id",
        (key, cycle, int(pred.get("client_id") or 0), str(pred.get("host_kind") or ""), str(pred.get("host_key") or ""),
         str(pred.get("host_label") or "")[:120], str(pred.get("signal") or ""), str(pred.get("category") or ""),
         str(pred.get("item_key") or ""), str(pred.get("title") or "")[:200], str(pred.get("severity") or "WARN"),
         str(pred.get("severity") or "WARN"), now_stamp, now_stamp, snapshot, snapshot,
         int(ticket_id) if ticket_id else None, episode_id, ikey),
    ).fetchone()
    event_id = int(row["id"])
    if episode_id is None:  # incidente novo: o próprio evento é a raiz
        tconn.execute("UPDATE prediction_events SET episode_id=id WHERE id=%s", (event_id,))
    return event_id


def sync_open_event(tconn: Any, pred: dict[str, Any], *, now_stamp: str, ticket_id: int | None = None) -> None:
    """Atualiza o evento aberto: última vez visto, pior severidade e valores no pico."""
    event = open_event_for(tconn, str(pred["dedupe_key"]))
    if not event:
        return
    sev = str(pred.get("severity") or "WARN")
    if _SEVERITY_RANK.get(sev, 1) >= _SEVERITY_RANK.get(str(event["severity_peak"]), 1):
        tconn.execute("UPDATE prediction_events SET severity_peak=%s, peak_json=%s WHERE id=%s",
                      (sev, _snapshot(pred), event["id"]))
    params: list[Any] = [now_stamp, int(event["id"])]
    sql = "UPDATE prediction_events SET last_seen=%s"
    if ticket_id and not event.get("ticket_id"):
        sql += ", ticket_id=%s"
        params.insert(1, int(ticket_id))
    sql += " WHERE id=%s"
    tconn.execute(sql, tuple(params))


def close_open_event(tconn: Any, dedupe_key: str, *, closed_at: str) -> bool:
    row = tconn.execute("UPDATE prediction_events SET status='closed', closed_at=%s, last_seen=GREATEST(last_seen,%s) "
                        "WHERE dedupe_key=%s AND status='open' RETURNING id", (closed_at, closed_at, str(dedupe_key)))
    return row.fetchone() is not None


def open_event_for(tconn: Any, dedupe_key: str) -> dict[str, Any] | None:
    row = tconn.execute("SELECT * FROM prediction_events WHERE dedupe_key=%s AND status='open' ORDER BY id DESC LIMIT 1",
                        (str(dedupe_key),)).fetchone()
    return dict(row) if row else None


def open_events_by_key(tconn: Any, keys: Iterable[str]) -> dict[str, dict[str, Any]]:
    """Eventos abertos das chaves pedidas. Os abertos são poucos (no máximo um por previsão aberta)."""
    wanted = {str(k) for k in keys}
    if not wanted:
        return {}
    rows = tconn.execute("SELECT * FROM prediction_events WHERE status='open' ORDER BY id").fetchall()
    return {str(r["dedupe_key"]): dict(r) for r in rows if str(r["dedupe_key"]) in wanted}  # o último vence


def mark_outcome(tconn: Any, *, event_id: int | None = None, dedupe_key: str | None = None,
                 outcome: str, actor: str, note: str = "", now_stamp: str | None = None) -> int | None:
    """Registra a avaliação do operador no evento (aberto por chave ou por id, mesmo encerrado)."""
    outcome = str(outcome or "").strip()
    if outcome not in MARKABLE_OUTCOMES:
        raise ValueError(f"desfecho inválido: {outcome!r}")
    ensure_events_schema(tconn)
    if event_id is None:
        event = open_event_for(tconn, str(dedupe_key or ""))
        event_id = int(event["id"]) if event else None
    if not event_id:
        return None
    stamp = now_stamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    tconn.execute(
        "UPDATE prediction_events SET outcome=%s, outcome_by=%s, outcome_at=%s, outcome_note=%s, "
        "feedback_count=feedback_count+1 WHERE id=%s",
        (outcome, str(actor or "operador")[:120], stamp, str(note or "")[:500], int(event_id)))
    tconn.execute("INSERT INTO prediction_feedback(event_id,outcome,actor,note,created_at) VALUES(%s,%s,%s,%s,%s)",
                  (int(event_id), outcome, str(actor or "operador")[:120], str(note or "")[:500], stamp))
    return int(event_id)


def mark_open_outcome(tconn: Any, dedupe_key: str, *, outcome: str, actor: str, note: str = "") -> int | None:
    """Avaliação de uma previsão aberta (sem evento aberto, nada é gravado)."""
    if not open_event_for(tconn, dedupe_key):
        return None
    return mark_outcome(tconn, dedupe_key=dedupe_key, outcome=outcome, actor=actor, note=note)


def prune_events(tconn: Any, *, now: datetime, keep_days: int) -> int:
    """Limpeza própria do histórico. ``keep_days <= 0`` = nunca apagar."""
    keep_days = int(keep_days or 0)
    if keep_days <= 0:
        return 0
    ensure_events_schema(tconn)
    cutoff = (now - timedelta(days=min(keep_days, 36500))).strftime("%Y-%m-%dT%H:%M:%SZ")
    removed = tconn.execute("DELETE FROM prediction_events WHERE status='closed' AND closed_at < %s", (cutoff,)).rowcount
    tconn.execute("DELETE FROM prediction_feedback WHERE event_id NOT IN (SELECT id FROM prediction_events)").rowcount
    tconn.execute("DELETE FROM prediction_misses WHERE occurred_at < %s", (cutoff,)).rowcount
    return max(0, int(removed or 0))


_QUALITY_SQL = """
WITH ev AS (
    SELECT signal, category, coalesce(episode_id, id) AS ep, id, status, outcome, ticket_id
    FROM prediction_events WHERE opened_at >= %s
), root AS (
    -- a primeira ocorrência do incidente dá a família (anomalia de CPU segue sendo "anomaly")
    SELECT DISTINCT ON (ep) ep, signal, category FROM ev ORDER BY ep, id
), eps AS (
    SELECT ep FROM root
), last AS (
    -- desfecho do incidente: a última avaliação feita em qualquer das ocorrências
    SELECT DISTINCT ON (ep) ep, outcome FROM ev WHERE outcome <> 'unrated' ORDER BY ep, id DESC
), agg AS (
    SELECT ep, bool_or(status='open') AS is_open, bool_or(ticket_id IS NOT NULL) AS with_ticket,
           count(*) AS occurrences
    FROM ev GROUP BY ep
)
SELECT e2.signal, e2.category, count(*) AS episodes,
       sum(a.occurrences) AS occurrences,
       count(*) FILTER (WHERE a.is_open) AS open,
       count(*) FILTER (WHERE l.outcome='useful') AS useful,
       count(*) FILTER (WHERE l.outcome='false_positive') AS false_positive,
       count(*) FILTER (WHERE l.outcome='mitigated') AS mitigated,
       count(*) FILTER (WHERE l.outcome='dismissed') AS dismissed,
       count(*) FILTER (WHERE l.outcome IS NULL AND NOT a.is_open) AS unrated,
       count(*) FILTER (WHERE a.with_ticket) AS with_ticket
FROM eps e JOIN root e2 USING (ep) JOIN agg a USING (ep) LEFT JOIN last l USING (ep)
GROUP BY e2.signal, e2.category ORDER BY e2.signal
"""
_TOTAL_KEYS = ("episodes", "occurrences", "open", "useful", "false_positive", "mitigated", "dismissed",
               "unrated", "with_ticket")


def quality_summary(tconn: Any, *, days: int = 180, now: datetime | None = None) -> dict[str, Any]:
    """Contagens do retorno do operador por tipo de previsão (sem modelo; só soma).

    A unidade é o **incidente** (reaparições próximas somadas). O desfecho do
    incidente é a última avaliação feita em qualquer das suas ocorrências.
    ``precision`` = (Procedeu + Mitigado) / avaliados: um alerta evitado por
    ação humana também foi um alerta correto.
    """
    ensure_events_schema(tconn)
    since = ((now or datetime.now(UTC)) - timedelta(days=max(1, int(days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = tconn.execute(_QUALITY_SQL, (since,)).fetchall()
    by_signal = []
    totals: dict[str, Any] = {k: 0 for k in _TOTAL_KEYS}
    for row in rows:
        item = {k: int(row[k] or 0) for k in _TOTAL_KEYS}
        item["signal"] = str(row["signal"])
        item["category"] = str(row["category"] or "")
        _finish_quality(item)
        by_signal.append(item)
        for key in _TOTAL_KEYS:
            totals[key] += item[key]
    _finish_quality(totals)
    return {"since_days": int(days), "by_signal": by_signal, "totals": totals,
            "enough_sample": totals["rated"] >= MIN_SAMPLE_FOR_CONCLUSION,
            "min_sample": MIN_SAMPLE_FOR_CONCLUSION}


def _finish_quality(item: dict[str, Any]) -> None:
    item["correct"] = item["useful"] + item["mitigated"]
    item["rated"] = item["correct"] + item["false_positive"]
    item["precision"] = (item["correct"] / item["rated"]) if item["rated"] else None


def recent_events(tconn: Any, client_ids: Iterable[int] | None = None, *, limit: int = 200,
                  only_unrated: bool = False) -> list[dict[str, Any]]:
    ensure_events_schema(tconn)
    sql = "SELECT * FROM prediction_events"
    where, params = [], []
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        where.append("client_id = ANY(%s)")
        params.append(ids)
    if only_unrated:
        # Uma linha por incidente sem avaliação (a ocorrência mais recente dele).
        where.append("outcome='unrated' AND status='closed'")
        scope = (" AND ".join(where)) if where else "TRUE"
        sql = ("SELECT * FROM (SELECT DISTINCT ON (coalesce(episode_id,id)) * FROM prediction_events WHERE "
               f"{scope} ORDER BY coalesce(episode_id,id), id DESC) x WHERE NOT EXISTS (SELECT 1 FROM "
               "prediction_events p WHERE coalesce(p.episode_id,p.id)=coalesce(x.episode_id,x.id) "
               "AND p.outcome<>'unrated') ORDER BY opened_at DESC, id DESC LIMIT %s")
        params.append(max(1, int(limit)))
        return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY opened_at DESC, id DESC LIMIT %s"
    params.append(max(1, int(limit)))
    return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]


def record_miss(tconn: Any, *, family: str, occurred_at: str, item_key: str = "", host_kind: str = "agent",
                host_key: str = "", host_label: str = "", client_id: int = 0, severity: str = "WARN",
                ticket_id: int | None = None, description: str = "", actor: str = "") -> dict[str, Any]:
    """Registra um incidente que aconteceu **sem** previsão das regras."""
    family = str(family or "").strip()
    if family not in MISS_FAMILIES:
        raise ValueError(f"família inválida: {family!r}")
    occurred = _parse_stamp(occurred_at)
    if occurred is None:
        raise ValueError("data da ocorrência inválida")
    if occurred.tzinfo is None:  # sem fuso: hora do servidor
        occurred = occurred.astimezone()
    occurred = occurred.astimezone(UTC)
    ensure_events_schema(tconn)
    stamp = occurred.strftime("%Y-%m-%dT%H:%M:%SZ")
    lo = (occurred - timedelta(hours=MISS_RELATED_WINDOW_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (occurred + timedelta(hours=MISS_RELATED_WINDOW_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    item = str(item_key or "")[:80]
    label = str(host_label or "")
    # Alguma ocorrência da mesma família (coluna category), item e host por perto:
    # indício de que a regra "quase" viu o incidente.
    sql = "SELECT id FROM prediction_events WHERE category=%s AND opened_at BETWEEN %s AND %s"
    params: list[Any] = [family, lo, hi]
    if str(host_kind or "") and str(host_key or ""):
        sql += " AND host_kind=%s AND host_key=%s"
        params += [str(host_kind)[:16], str(host_key)[:120]]
    elif label:
        sql += " AND host_label ILIKE %s"
        params.append(label)
    if item:  # "SMART" casa com "SMART [/dev/sda]"; vazio = qualquer item
        sql += " AND (item_key=%s OR item_key ILIKE %s)"
        params += [item, item + "%"]
    row = tconn.execute(sql + " ORDER BY id DESC LIMIT 1", tuple(params)).fetchone()
    related = int(row["id"]) if row else None
    row = tconn.execute(
        "INSERT INTO prediction_misses(client_id,host_kind,host_key,host_label,family,item_key,severity,occurred_at,"
        "ticket_id,description,reported_by,created_at,related_event_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
        "RETURNING id",
        (int(client_id or 0), str(host_kind or "agent")[:16], str(host_key or "")[:120], str(host_label or "")[:120],
         family, str(item_key or "")[:80], str(severity or "WARN").upper()[:8], stamp,
         int(ticket_id) if ticket_id else None, str(description or "")[:500], str(actor or "")[:120],
         datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), related)).fetchone()
    return {"id": int(row["id"]), "related_event_id": related}


def misses_summary(tconn: Any, client_ids: Iterable[int] | None = None, *, days: int = 180,
                   now: datetime | None = None) -> dict[str, Any]:
    """Falhas sem aviso por família (incidentes que aconteceram sem previsão), no escopo de clientes."""
    ensure_events_schema(tconn)
    since = ((now or datetime.now(UTC)) - timedelta(days=max(1, int(days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    sql = ("SELECT family, count(*) AS total, count(*) FILTER (WHERE ticket_id IS NOT NULL) AS with_ticket, "
           "count(*) FILTER (WHERE related_event_id IS NOT NULL) AS near_alert "
           "FROM prediction_misses WHERE occurred_at>=%s")
    params: list[Any] = [since]
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        sql += " AND client_id = ANY(%s)"
        params.append(ids)
    rows = tconn.execute(sql + " GROUP BY family ORDER BY count(*) DESC", tuple(params)).fetchall()
    by_family = [{"family": str(r["family"]), "total": int(r["total"] or 0),
                  "with_ticket": int(r["with_ticket"] or 0), "near_alert": int(r["near_alert"] or 0)} for r in rows]
    totals = {k: sum(item[k] for item in by_family) for k in ("total", "with_ticket", "near_alert")}
    return {"since_days": int(days), "by_family": by_family, "totals": totals}


def recent_misses(tconn: Any, client_ids: Iterable[int] | None = None, *, limit: int = 5000) -> list[dict[str, Any]]:
    ensure_events_schema(tconn)
    sql, params = "SELECT * FROM prediction_misses", []
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        sql += " WHERE client_id = ANY(%s)"
        params.append(ids)
    sql += " ORDER BY occurred_at DESC, id DESC LIMIT %s"
    params.append(max(1, int(limit)))
    return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]


def export_misses_csv(misses: Iterable[dict[str, Any]]) -> bytes:
    columns = ["id", "client_id", "host_kind", "host_key", "host_label", "family", "item_key", "severity",
               "occurred_at", "ticket_id", "description", "reported_by", "created_at", "related_event_id"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in misses:
        writer.writerow({k: ("" if row.get(k) is None else row.get(k)) for k in columns})
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def export_csv(events: Iterable[dict[str, Any]]) -> bytes:
    """CSV (UTF-8 com BOM) do histórico para análise externa."""
    # open_json = valores no momento do alerta (não contaminados pelo que veio depois);
    # peak_json = valores do pior momento da ocorrência. ticket_match='host_hint' = indício.
    columns = ["id", "dedupe_key", "incident_key", "episode_id", "cycle", "client_id", "host_kind", "host_key", "host_label",
               "signal", "category", "item_key", "title", "severity_open", "severity_peak", "opened_at", "last_seen",
               "closed_at", "status", "outcome", "outcome_by", "outcome_at", "outcome_note", "feedback_count",
               "ticket_id", "ticket_match", "open_json", "peak_json"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in events:
        writer.writerow({k: ("" if row.get(k) is None else row.get(k)) for k in columns})
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


class TicketLookup:
    """Chamado aberto pela monitoração para o host, no banco principal (lido na abertura do evento)."""

    def __init__(self, conn_factory: Callable[[], Any] | None):
        self._factory = conn_factory
        self._conn: Any = None
        self._failed = conn_factory is None

    def _connection(self) -> Any:
        if self._conn is None and not self._failed:
            try:
                self._conn = self._factory()
            except Exception:
                self._failed = True
        return self._conn

    def __call__(self, pred: dict[str, Any]) -> int | None:
        conn = self._connection()
        if conn is None:
            return None
        kind = str(pred.get("host_kind") or "agent")
        key = str(pred.get("host_key") or "")
        try:
            if kind == "snmp" and ":" in key:
                collector, target = key.split(":", 1)
                row = conn.execute(
                    "SELECT ticket_id FROM monitoring_ticket_links WHERE closed_at='' AND machine_id=%s "
                    "AND target_kind='snmp' AND target_key=%s ORDER BY id DESC LIMIT 1",
                    (int(collector), " ".join(target.strip().casefold().split())[:240])).fetchone()
            elif kind == "agent":
                row = conn.execute(
                    "SELECT ticket_id FROM monitoring_ticket_links WHERE closed_at='' AND machine_id=%s "
                    "AND target_kind='machine' ORDER BY id DESC LIMIT 1", (int(key),)).fetchone()
            else:
                return None
        except Exception:  # tabela ausente ou valor inesperado: o evento fica sem chamado
            try:
                conn.rollback()
            except Exception:
                pass
            return None
        return int(row["ticket_id"]) if row else None

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
