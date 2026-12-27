# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Inteligência preditiva da Monitoração sem uso de IA generativa.

Tudo aqui é estatística determinística, auditável e barata de executar:

* **Capacidade** — regressão linear sobre as médias diárias de disco, RAM e CPU
  (agregadas por hora) projeta quando o uso atinge o teto e gera a previsão.
* **Anomalia** — cada hora atual é comparada com a mediana/MAD do mesmo dia da
  semana e hora nas últimas semanas (perfil horário robusto).
* **Hardware (SMART)** — setores realocados/pendentes, desgaste e horas ligado
  do payload do agente, com projeção do desgaste até o limite.
* **Sinais operacionais** — agente sem envios, coleta SNMP parada, certificados
  a vencer, backup sem sucesso, Windows Update pendente, reinícios e oscilação.
* **Causa provável** — correlação dos problemas abertos com disco, memória,
  serviços parados, dependências pai/filho e falhas em vários hosts do cliente.
* **SLA** — margem de indisponibilidade restante no mês e risco dos 7 dias.

O módulo não importa Streamlit; a tela fica em ``predictive_ui.py`` e o worker
daemon em ``predictive_worker.py``.
"""
from __future__ import annotations

import json
import logging
import math
import re
import statistics
from datetime import datetime, timedelta, UTC
from typing import Any, Iterable

import monitoring_operations as ops
import prediction_outcomes as outcomes
from server_time import parse_timestamp

LOGGER = logging.getLogger("synapse.predictive")

MAX_TEXT = 400
BUCKET_FORMAT = "%Y-%m-%dT%H:00"

# Categorias exibidas na tela (código, rótulo).
CATEGORY_CAPACITY = "capacity"
CATEGORY_ANOMALY = "anomaly"
CATEGORY_HARDWARE = "hardware"
CATEGORY_OPERATIONAL = "operational"
CATEGORY_CAUSE = "cause"
CATEGORY_SECURITY = "security"
CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_CAPACITY: "Capacidade (disco, memória e CPU)",
    CATEGORY_ANOMALY: "Anomalias de comportamento",
    CATEGORY_HARDWARE: "Hardware (SMART)",
    CATEGORY_OPERATIONAL: "Sinais operacionais",
    CATEGORY_CAUSE: "Causa provável",
    CATEGORY_SECURITY: "Segurança (SCA)",
}
CATEGORY_ORDER = (CATEGORY_CAPACITY, CATEGORY_ANOMALY, CATEGORY_HARDWARE,
                  CATEGORY_OPERATIONAL, CATEGORY_CAUSE, CATEGORY_SECURITY)
SEVERITY_RANK = {"INFO": 1, "WARN": 2, "CRIT": 3}
STATUS_OPEN = "open"
STATUS_RESOLVED = "resolved"
STATUS_DISMISSED = "dismissed"

# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------

# chave: (valor padrão, tipo, mínimo, máximo, rótulo, ajuda)
SETTING_SPECS: dict[str, tuple[Any, str, float, float, str, str]] = {
    "enabled": ("1", "bool", 0, 1, "Análise preditiva ativa",
                "Quando desativada, o worker para de rodar e a aba mostra apenas o histórico."),
    "run_interval_minutes": ("15", "int", 5, 1440, "Intervalo entre análises (min)",
                             "Entre 5 e 1440 minutos. A agregação é incremental, então 15 min é barato."),
    "learning_days": ("14", "int", 3, 90, "Janela de aprendizado (dias)",
                      "Dias de histórico usados na tendência de capacidade."),
    "disk_horizon_days": ("7", "int", 1, 90, "Horizonte do disco (dias)",
                          "Cria previsão quando o disco atinge o teto nesse prazo."),
    "ram_horizon_days": ("14", "int", 1, 120, "Horizonte de RAM/CPU (dias)",
                         "Cria previsão quando RAM ou CPU atingem o teto nesse prazo."),
    "growth_min_pct_per_day": ("0.3", "float", 0.01, 20.0, "Crescimento mínimo (%/dia)",
                               "Tendências menores que isso são consideradas estáveis."),
    "ceiling_percent": ("95", "float", 50.0, 100.0, "Teto de uso (%)",
                        "Uso projetado que dispara a previsão de capacidade."),
    "anomaly_sensitivity": ("3.0", "float", 1.5, 10.0, "Sensibilidade de anomalia (desvios MAD)",
                            "Valores menores geram mais anomalias. 3.0 é o padrão conservador."),
    "anomaly_profile_weeks": ("6", "int", 1, 12, "Semanas de perfil horário",
                              "Semanas usadas para montar a mediana de cada dia/hora."),
    "anomaly_min_samples": ("6", "int", 2, 52, "Amostras mínimas por perfil",
                            "Quantas semanas com o mesmo dia/hora são necessárias para comparar."),
    "silent_factor": ("2.5", "float", 1.5, 20.0, "Agente silencioso (× intervalo)",
                      "Atraso de telemetria acima de N vezes o intervalo do agente gera aviso."),
    "cert_warn_days": ("14", "int", 1, 90, "Certificado: aviso (dias)",
                       "Certificados que expiram nesse prazo geram previsão (CRIT com ≤ 7 dias)."),
    "smart_wear_warn": ("80", "float", 10.0, 100.0, "Desgaste SMART de aviso (%)",
                        "SSD/NVMe com desgaste acima disso gera previsão de hardware."),
    "flapping_per_day": ("6", "int", 2, 200, "Oscilação: problemas por dia",
                         "Problemas resolvidos em 24 h acima desse número indicam host instável."),
    "restarts_7d": ("3", "int", 1, 50, "Reinícios em 7 dias",
                    "Reinícios acima desse número em 7 dias geram aviso."),
    "sla_forecast": ("1", "bool", 0, 1, "Previsão de SLA nos relatórios",
                     "Mostra margem até a meta e risco dos próximos 7 dias no SLA."),
    "keep_days": ("90", "int", 7, 400, "Retenção das estatísticas (dias)",
                  "Estatísticas horárias e previsões resolvidas mais antigas são apagadas."),
    "events_keep_days": ("0", "int", 0, 3650, "Retenção do histórico de ocorrências (dias)",
                         "Ocorrências encerradas (com desfecho do operador e chamado) acima dessa idade são "
                         "apagadas. 0 = nunca apagar. As estatísticas acima continuam no prazo próprio."),
    "episode_gap_hours": ("24", "int", 1, 168, "Reunião de reaparições (horas)",
                          "Ocorrências da mesma previsão separadas por menos que isso contam como um só "
                          "incidente nas contagens de qualidade."),
}
DEFAULT_SETTINGS: dict[str, Any] = {
    key: (bool(int(spec[0])) if spec[1] == "bool" else (int(spec[0]) if spec[1] == "int" else float(spec[0])))
    for key, spec in SETTING_SPECS.items()
}


def _coerce_setting(key: str, value: Any) -> Any:
    spec = SETTING_SPECS[key]
    kind, lo, hi = spec[1], spec[2], spec[3]
    if kind == "bool":
        if isinstance(value, str):
            return str(value).strip().lower() in ("1", "true", "sim", "on", "yes")
        return bool(value)
    try:
        num = float(value)
    except (TypeError, ValueError):
        return DEFAULT_SETTINGS[key]
    if not math.isfinite(num):
        return DEFAULT_SETTINGS[key]
    num = max(lo, min(hi, num))
    return int(round(num)) if kind == "int" else round(num, 3)


def normalize_settings(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Valida e limita a configuração; chaves desconhecidas são ignoradas."""
    out = dict(DEFAULT_SETTINGS)
    for key, value in (raw or {}).items():
        if key in SETTING_SPECS:
            out[key] = _coerce_setting(key, value)
    return out


def load_settings(tconn: Any) -> dict[str, Any]:
    ensure_predictive_schema(tconn)
    try:
        rows = tconn.execute("SELECT key, value FROM predictive_settings").fetchall()
    except Exception:
        rows = []
    raw = {str(r["key"]): r["value"] for r in rows}
    return normalize_settings(raw)


def save_settings(tconn: Any, values: dict[str, Any]) -> dict[str, Any]:
    merged = normalize_settings(values)
    ensure_predictive_schema(tconn)
    for key, value in merged.items():
        stored = "1" if value is True else ("0" if value is False else str(value))
        tconn.execute(
            "INSERT INTO predictive_settings(key, value) VALUES(%s, %s) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, stored),
        )
    tconn.commit()
    return merged


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS monitoring_hourly_stats (
        host_kind TEXT NOT NULL, host_key TEXT NOT NULL,
        host_label TEXT NOT NULL DEFAULT '', client_id INTEGER NOT NULL DEFAULT 0,
        item_key TEXT NOT NULL, bucket_hour TEXT NOT NULL,
        avg_value DOUBLE PRECISION, min_value DOUBLE PRECISION, max_value DOUBLE PRECISION,
        sample_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(host_kind, host_key, item_key, bucket_hour))""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_hourly_bucket ON monitoring_hourly_stats(bucket_hour)",
    """CREATE TABLE IF NOT EXISTS monitoring_predictions (
        id BIGSERIAL PRIMARY KEY,
        dedupe_key TEXT NOT NULL UNIQUE,
        client_id INTEGER NOT NULL DEFAULT 0,
        host_kind TEXT NOT NULL DEFAULT 'agent', host_key TEXT NOT NULL DEFAULT '',
        host_label TEXT NOT NULL DEFAULT '', client_label TEXT NOT NULL DEFAULT '',
        item_key TEXT NOT NULL DEFAULT '',
        signal TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'WARN',
        title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        recommendation TEXT NOT NULL DEFAULT '',
        eta_at TEXT NOT NULL DEFAULT '', metric_value DOUBLE PRECISION,
        context_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'open',
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT NOT NULL DEFAULT '',
        acked_by TEXT NOT NULL DEFAULT '', acked_at TEXT NOT NULL DEFAULT '',
        snooze_until TEXT NOT NULL DEFAULT '',
        dismissed_by TEXT NOT NULL DEFAULT '', dismissed_at TEXT NOT NULL DEFAULT '',
        dismiss_severity TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_predictions_status ON monitoring_predictions(status, client_id)",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_predictions_host ON monitoring_predictions(host_kind, host_key)",
    "CREATE TABLE IF NOT EXISTS predictive_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS predictive_runs (
        id BIGSERIAL PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'running', summary TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '', created_count INTEGER NOT NULL DEFAULT 0,
        updated_count INTEGER NOT NULL DEFAULT 0, resolved_count INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0)""",
)
_SCHEMA_READY: set[str] = set()


def ensure_predictive_schema(tconn: Any) -> None:
    for statement in _SCHEMA:
        tconn.execute(statement)
    try:
        tconn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Agregação horária
# ---------------------------------------------------------------------------

_AGENT_AGG_SQL = """
WITH src AS (
    SELECT 'agent' AS host_kind, machine_id::text AS host_key, client_id,
           collected_at::timestamptz AS ts,
           cpu_percent::double precision AS cpu, ram_percent::double precision AS ram,
           disk_max_percent::double precision AS disk, swap_percent::double precision AS swap,
           tcp_total::double precision AS tcp, services_failed::double precision AS svcfail,
           uptime_seconds::double precision AS uptime,
           CASE WHEN upper(coalesce(overall_status,'OK'))='OK' THEN 0 ELSE 1 END::double precision AS nonok
      FROM telemetry_samples
     WHERE collected_at::timestamptz >= %s AND collected_at::timestamptz < %s
), unp AS (
    SELECT host_kind, host_key, client_id, ts, u.k, u.v
      FROM src
     CROSS JOIN LATERAL unnest(
           ARRAY['cpu','ram','disk','swap','tcp','svcfail','uptime','nonok'],
           ARRAY[cpu, ram, disk, swap, tcp, svcfail, uptime, nonok]) AS u(k, v)
     WHERE u.v IS NOT NULL
)
SELECT host_kind, host_key, max(client_id) AS client_id, k AS item_key,
       to_char(date_trunc('hour', ts AT TIME ZONE 'UTC'), 'YYYY-MM-DD"T"HH24:00') AS bucket_hour,
       avg(v) AS avg_value, min(v) AS min_value, max(v) AS max_value, count(*) AS sample_count
  FROM unp GROUP BY host_kind, host_key, k, bucket_hour
"""

_SNMP_AGG_SQL = """
WITH src AS (
    SELECT 'snmp' AS host_kind,
           collector_machine_id::text || ':' || lower(target_name) AS host_key,
           client_id, collected_at::timestamptz AS ts,
           cpu_percent::double precision AS cpu, ram_percent::double precision AS ram,
           interfaces_down::double precision AS ifdown
      FROM snmp_samples
     WHERE collected_at::timestamptz >= %s AND collected_at::timestamptz < %s
), unp AS (
    SELECT host_kind, host_key, client_id, ts, u.k, u.v
      FROM src
     CROSS JOIN LATERAL unnest(ARRAY['cpu','ram','ifdown'], ARRAY[cpu, ram, ifdown]) AS u(k, v)
     WHERE u.v IS NOT NULL
)
SELECT host_kind, host_key, max(client_id) AS client_id, k AS item_key,
       to_char(date_trunc('hour', ts AT TIME ZONE 'UTC'), 'YYYY-MM-DD"T"HH24:00') AS bucket_hour,
       avg(v) AS avg_value, min(v) AS min_value, max(v) AS max_value, count(*) AS sample_count
  FROM unp GROUP BY host_kind, host_key, k, bucket_hour
"""

_UPSERT_HOURLY_SQL = (
    "INSERT INTO monitoring_hourly_stats(host_kind,host_key,host_label,client_id,item_key,bucket_hour,"
    "avg_value,min_value,max_value,sample_count) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
    "ON CONFLICT(host_kind,host_key,item_key,bucket_hour) DO UPDATE SET "
    "host_label=excluded.host_label, client_id=excluded.client_id, avg_value=excluded.avg_value, "
    "min_value=excluded.min_value, max_value=excluded.max_value, sample_count=excluded.sample_count"
)


def latest_bucket(tconn: Any) -> str:
    row = tconn.execute("SELECT max(bucket_hour) AS b FROM monitoring_hourly_stats").fetchone()
    return str(row["b"] or "") if row else ""


def aggregation_window(tconn: Any, settings: dict[str, Any], now: datetime) -> tuple[datetime, datetime]:
    """Início da agregação: retoma 2 h antes do último bucket (amostras atrasadas).

    Sem histórico, ou com um buraco maior que a janela de aprendizado, volta a
    agregar desde o início da janela.
    """
    window_days = max(int(settings["learning_days"]), 7 * int(settings["anomaly_profile_weeks"]))
    window_start = now - timedelta(days=window_days)
    last = latest_bucket(tconn)
    parsed = parse_bucket(last) if last else None
    if parsed is None or parsed - timedelta(hours=2) <= window_start:
        return window_start, now
    return max(window_start, parsed - timedelta(hours=2)), now


def aggregate_hourly(tconn: Any, *, since: datetime, until: datetime,
                     labels: dict[str, tuple[str, int]] | None = None, batch: int = 2000) -> int:
    """Grava a agregação horária de agentes e alvos SNMP a partir de ``since``."""
    ensure_predictive_schema(tconn)
    labels = labels or {}
    written = 0
    params = (ops.utc_stamp(since), ops.utc_stamp(until))
    for sql in (_AGENT_AGG_SQL, _SNMP_AGG_SQL):
        for row in tconn.execute(sql, params).fetchall():
            kind, key = str(row["host_kind"]), str(row["host_key"])
            label, cid = labels.get(f"{kind}:{key}", ("", int(row["client_id"] or 0)))
            tconn.execute(_UPSERT_HOURLY_SQL, (
                kind, key, label[:120], int(cid or row["client_id"] or 0), str(row["item_key"]),
                str(row["bucket_hour"]), float(row["avg_value"]), float(row["min_value"]),
                float(row["max_value"]), int(row["sample_count"] or 0),
            ))
            written += 1
            if written % batch == 0:
                tconn.commit()
    tconn.commit()
    return written


def record_smart_snapshots(tconn: Any, observations: Iterable[dict[str, Any]]) -> int:
    """Guarda o último valor SMART de cada disco por hora (base da tendência de desgaste)."""
    written = 0
    for obs in observations:
        for key, value in obs["metrics"].items():
            if value is None:
                continue
            tconn.execute(_UPSERT_HOURLY_SQL, (
                "agent", str(obs["machine_id"]), str(obs.get("host_label") or "")[:120],
                int(obs.get("client_id") or 0), f"smart:{obs['disk']}:{key}", obs["bucket"],
                float(value), float(value), float(value), 1,
            ))
            written += 1
    tconn.commit()
    return written


def prune_history(tconn: Any, *, now: datetime, keep_days: int, events_keep_days: int = 0) -> dict[str, int]:
    cutoff_bucket = (now - timedelta(days=int(keep_days))).strftime(BUCKET_FORMAT)
    cutoff_iso = ops.utc_stamp(now - timedelta(days=int(keep_days)))
    hourly = tconn.execute("DELETE FROM monitoring_hourly_stats WHERE bucket_hour < %s", (cutoff_bucket,)).rowcount
    preds = tconn.execute(
        "DELETE FROM monitoring_predictions WHERE status<>'open' AND last_seen < %s", (cutoff_iso,)).rowcount
    runs = tconn.execute(
        "DELETE FROM predictive_runs WHERE id NOT IN (SELECT id FROM predictive_runs ORDER BY id DESC LIMIT 200)").rowcount
    events = outcomes.prune_events(tconn, now=now, keep_days=int(events_keep_days or 0))
    tconn.commit()
    return {"hourly": max(0, int(hourly or 0)), "predictions": max(0, int(preds or 0)), "runs": max(0, int(runs or 0)),
            "events": max(0, int(events or 0))}


def parse_bucket(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text[:16], BUCKET_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        parsed = parse_timestamp(text)
        return parsed.astimezone(UTC) if parsed else None


# ---------------------------------------------------------------------------
# Funções estatísticas (puras, testáveis)
# ---------------------------------------------------------------------------

def daily_series(rows: Iterable[tuple[str, float]], tz_offset_minutes: int = 0) -> list[tuple[datetime, float]]:
    """Médias diárias (hora local do servidor) a partir das médias horárias."""
    by_day: dict[str, list[float]] = {}
    order: list[str] = []
    for bucket, value in rows:
        ts = parse_bucket(bucket)
        if ts is None or value is None:
            continue
        try:
            val = float(value)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(val):
            continue
        day = (ts + timedelta(minutes=tz_offset_minutes)).strftime("%Y-%m-%d")
        if day not in by_day:
            by_day[day] = []
            order.append(day)
        by_day[day].append(val)
    out = []
    for day in sorted(order):
        mean = sum(by_day[day]) / len(by_day[day])
        out.append((datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=UTC), mean))
    return out


def trend_forecast(series: list[tuple[datetime, float]], *, ceiling: float, growth_min_per_day: float,
                   horizon_days: float, now: datetime, min_r2: float = 0.5,
                   min_days: int = 3, max_days: int | None = None) -> dict[str, Any] | None:
    """Tendência linear sobre as médias diárias e ETA até o teto.

    Retorna ``None`` quando não há crescimento relevante ou o teto fica fora
    do horizonte. ``linear_forecast`` exige 6 pontos; com menos dias, mas pelo
    menos ``min_days``, usamos os pontos repetidos em horas para manter a
    mesma robustez (cada dia contribui proporcionalmente).
    """
    if len(series) < min_days:
        return None
    points = []
    for day, value in series:
        ts = day.astimezone(UTC) + timedelta(hours=12)
        points.append(((ts - now).total_seconds() / 3600.0, value))
    if len(points) < 6:
        # Replica os dias (média de 12 h) até ter 6 pontos sem inventar tendência.
        repeat = math.ceil(6 / len(points))
        expanded = []
        for i, (x, y) in enumerate(points):
            for k in range(repeat):
                expanded.append((x + (k - (repeat - 1) / 2.0) * 0.01, y))
        points = expanded
    fit = ops.linear_forecast(points)
    if not fit:
        return None
    slope = float(fit["slope_per_day"])
    r2 = float(fit["r2"])
    current = float(series[-1][1])
    if current >= ceiling:
        # Já no teto: a tendência recente não importa, o problema é atual.
        return {"slope_per_day": slope, "r2": r2, "current": current, "eta": now}
    if slope < growth_min_per_day or r2 < min_r2:
        return None
    days = (ceiling - current) / slope
    if days > horizon_days or (max_days is not None and days > max_days):
        return None
    eta = now + timedelta(days=days)
    return {"slope_per_day": slope, "r2": r2, "current": current, "eta": eta}


def robust_anomaly(history: list[float], value: float, *, sensitivity: float,
                   min_samples: int, min_value: float) -> dict[str, Any] | None:
    """Desvio robusto (z-score com MAD) do valor atual frente ao perfil histórico."""
    if value is None or not math.isfinite(float(value)) or float(value) < min_value:
        return None
    clean = [float(v) for v in history if v is not None and math.isfinite(float(v))]
    # ``min_samples`` conta o perfil completo (histórico + a hora atual).
    if len(clean) < max(2, int(min_samples) - 1):
        return None
    median = statistics.median(clean)
    mad = statistics.median([abs(v - median) for v in clean])
    sigma = 1.4826 * mad
    # Piso de ruído: sem ele, perfis quase constantes marcariam qualquer variação.
    sigma = max(sigma, 1.0, 0.02 * max(abs(median), 1.0))
    score = (float(value) - median) / sigma
    if abs(score) < sensitivity:
        return None
    return {"score": round(score, 2), "median": round(median, 2), "sigma": round(sigma, 3),
            "direction": "alta" if score > 0 else "baixa", "samples": len(clean)}


def local_slot(ts: datetime, tz_offset_minutes: int) -> tuple[int, int]:
    local = ts.astimezone(UTC) + timedelta(minutes=tz_offset_minutes)
    return local.weekday(), local.hour


def parse_days_left(detail: Any) -> int | None:
    """Extrai "expira em 9 dias" / "em 3 horas" do detalhe do certificado."""
    text = str(detail or "").lower()
    match = re.search(r"(\d+)\s*dia", text)
    if match:
        return int(match.group(1))
    match = re.search(r"(\d+)\s*hora", text)
    if match:
        return int(match.group(1)) // 24
    if "hoje" in text or "expirou" in text:
        return 0
    return None


def _fmt_pct(value: float | None) -> str:
    return f"{value:.1f}%" if value is not None else "—"


def _fmt_date(ts: datetime | None) -> str:
    return ts.astimezone().strftime("%d/%m/%Y %H:%M") if ts else ""


def _fmt_span(seconds: float) -> str:
    seconds = max(0.0, float(seconds or 0))
    if seconds < 90:
        return f"{int(seconds)} s"
    minutes = seconds / 60.0
    if minutes < 90:
        return f"{int(minutes)} min"
    hours = minutes / 60.0
    if hours < 48:
        return f"{hours:.1f} h"
    return f"{hours / 24.0:.1f} dias"


# ---------------------------------------------------------------------------
# Base de conhecimento (código/sinal → causa e recomendação)
# ---------------------------------------------------------------------------

_KB_RULES: tuple[tuple[tuple[str, ...], dict[str, Any]], ...] = (
    (("disk_high", "disk_warn", "disk", "capacity:disk"), {
        "cause": "Ocupação do disco crescendo",
        "recommendation": ("Mapear os diretórios que mais crescem (du, TreeSize ou Explorer com colunas de tamanho), "
                           "limpar caches de atualização, logs e lixeira, e planejar expansão ou migração para o "
                           "volume maior antes de chegar ao teto."),
    }),
    (("capacity:ram", "ram_warn", "ram_high", "swap_warn", "swap_high", "swap"), {
        "cause": "Consumo de memória crescendo",
        "recommendation": ("Identificar os processos com maior memória (top/htop, Get-Process, Monitor de Recursos), "
                           "verificar vazamentos após atualizações, ajustar heap/caches dos serviços e avaliar "
                           "aumento de RAM ou página de swap."),
    }),
    (("capacity:cpu", "cpu_high", "cpu_warn"), {
        "cause": "Consumo de CPU crescendo",
        "recommendation": ("Localizar os processos que mais usam CPU no horário de pico, verificar tarefas "
                           "agendadas sobrepostas, indexação e atualizações automáticas, e distribuir a carga."),
    }),
    (("cert_expiring", "cert"), {
        "cause": "Certificado TLS próximo do vencimento",
        "recommendation": ("Renovar o certificado (Let's Encrypt/ACME ou CA interna), atualizar o serviço que o usa, "
                           "reiniciar o serviço e validar com openssl s_client. Programe a renovação automática."),
    }),
    (("backup",), {
        "cause": "Backup sem sucesso recente",
        "recommendation": ("Verificar a tarefa de backup (agendador, espaço livre no destino, credenciais e rede), "
                           "executar um backup manual e confirmar a restauração de um arquivo de teste."),
    }),
    (("windows update", "updates_pending", "reboot_required"), {
        "cause": "Atualizações do Windows pendentes",
        "recommendation": ("Programar a instalação fora do horário de uso (janela de manutenção), aplicar as "
                           "atualizações de segurança primeiro e reiniciar quando solicitado."),
    }),
    (("smart", "hardware"), {
        "cause": "Disco com sinais de degradação",
        "recommendation": ("Fazer backup imediato dos dados, trocar o cabo/SATA/NVMe e verificar temperatura; "
                           "substituir o disco se houver setores realocados, pendentes ou falha SMART."),
    }),
    (("agent_offline", "agent_late"), {
        "cause": "Agente sem comunicação",
        "recommendation": ("Confirmar que a máquina está ligada e com rede; verificar o serviço do agente "
                           "(systemctl status SynapseAgent ou services.msc), firewall/proxy até a porta 8766 e "
                           "o horário da máquina."),
    }),
    (("snmp",), {
        "cause": "Coleta SNMP interrompida",
        "recommendation": ("Testar a conectividade do host coletor até o alvo (ping e snmpwalk), conferir community/"
                           "usuário SNMP e, em dispositivos com timeout baixo, aumentar o tempo de resposta."),
    }),
    (("svc_down", "svc_missing", "proc_down", "service"), {
        "cause": "Serviço ou processo parado",
        "recommendation": ("Iniciar o serviço e configurar recuperação automática (sc failure / Restart=on-failure), "
                           "checar o log do serviço para encontrar a causa da parada."),
    }),
    (("flapping",), {
        "cause": "Host oscilando entre estados",
        "recommendation": ("Procurar reinícios do agente, perda de rede, limites de limiar muito próximos do uso "
                           "normal ou servidor sobrecarregado; ajustar limiares e investigar o último evento."),
    }),
    (("restart",), {
        "cause": "Reinícios frequentes",
        "recommendation": ("Verificar a causa dos reinícios no log de eventos (Event Viewer / journalctl -b -1), "
                           "temperatura, memória (memtest) e atualizações que reiniciam a máquina."),
    }),
    (("sca",), {
        "cause": "Regras de segurança em falha",
        "recommendation": ("Abrir a aba Segurança (SCA) do host, tratar as regras de maior severidade e reexecutar "
                           "a coleta fora do horário de pico."),
    }),
    (("cascade",), {
        "cause": "Falha em cascata de serviços",
        "recommendation": ("Tratar o item pai primeiro (disco cheio, memória, servidor de autenticação ou banco), "
                           "que normalmente derruba os demais; evite reiniciar tudo antes de corrigir a causa."),
    }),
    (("client_offline",), {
        "cause": "Vários hosts do cliente sem comunicação",
        "recommendation": ("Verificar a rede do cliente, link de internet, energia e o roteador/firewall; uma falha "
                           "comum derruba todos os hosts ao mesmo tempo."),
    }),
)


def kb_for(text: Any) -> dict[str, str]:
    """Causa e recomendação para um código de problema, sinal ou item."""
    low = str(text or "").casefold()
    for keys, info in _KB_RULES:
        if any(key in low for key in keys):
            return dict(info)
    return {"cause": "Ocorrência recorrente", "recommendation": "Investigar o item no detalhe da máquina e agir preventivamente."}


def suggestion_for_code(code: Any) -> str:
    """Recomendação de solução a partir do código (usada em problemas e previsões)."""
    return kb_for(code)["recommendation"]


# ---------------------------------------------------------------------------
# SLA (funções puras)
# ---------------------------------------------------------------------------

def sla_margin(outage_seconds: float, allowed_seconds: float) -> dict[str, Any]:
    """Margem restante de indisponibilidade antes de perder a meta."""
    remaining = float(allowed_seconds) - float(outage_seconds)
    pct = (remaining / allowed_seconds * 100.0) if allowed_seconds > 0 else 0.0
    return {"remaining": remaining, "used_pct": max(0.0, min(100.0, 100.0 - pct)),
            "status": "perdida" if remaining <= 0 else ("critica" if pct < 25 else ("atencao" if pct < 60 else "ok"))}


def sla_risk_level(availability: float | None, target: float) -> str:
    """Risco dos próximos 7 dias pela disponibilidade da última semana."""
    if availability is None:
        return "sem dados"
    diff = float(availability) - float(target)
    if diff < 0:
        return "Alto"
    if diff < 0.2:
        return "Médio"
    return "Baixo"


def host_outage_seconds(host: dict[str, Any] | None) -> float:
    secs = (host or {}).get("seconds") or {}
    return float(secs.get("WARN") or 0) + float(secs.get("CRIT") or 0)


def sla_forecast(host: dict[str, Any] | None, *, period_seconds: float, target: float,
                 partial: bool, seven_day: dict[str, Any] | None = None) -> dict[str, Any]:
    """Margem até a meta no período e risco dos 7 dias para um host.

    ``partial`` indica que o período ainda está em curso (mês atual): a margem
    é o que ainda pode ser perdido sem estourar a meta.
    """
    allowed = max(0.0, float(period_seconds) * (1.0 - float(target) / 100.0))
    outage = host_outage_seconds(host)
    margin = sla_margin(outage, allowed)
    seven_avail = (seven_day or {}).get("availability") if seven_day else None
    return {
        "allowed_seconds": allowed, "outage_seconds": outage, "remaining": margin["remaining"],
        "margin_status": margin["status"], "used_pct": margin["used_pct"], "partial": partial,
        "risk_7d": sla_risk_level(seven_avail, target), "availability_7d": seven_avail,
    }


# ---------------------------------------------------------------------------
# Previsões: criação, ciclo de vida e ações
# ---------------------------------------------------------------------------

def make_prediction(*, host_kind: str, host_key: str, host_label: str, client_id: int, client_label: str,
                    signal: str, category: str, severity: str, title: str, detail: str,
                    recommendation: str = "", eta: datetime | None = None, metric_value: float | None = None,
                    item_key: str = "", context: dict[str, Any] | None = None) -> dict[str, Any]:
    sev = str(severity or "WARN").upper()
    sev = sev if sev in SEVERITY_RANK else "WARN"
    return {
        "dedupe_key": f"{host_kind}:{host_key}|{signal}"[:300],
        "client_id": int(client_id or 0), "host_kind": str(host_kind)[:20], "host_key": str(host_key)[:200],
        "host_label": str(host_label or host_key)[:120], "client_label": str(client_label or "")[:120],
        "item_key": str(item_key or "")[:200],
        "signal": str(signal)[:200], "category": category if category in CATEGORY_LABELS else CATEGORY_OPERATIONAL,
        "severity": sev, "title": str(title)[:200], "detail": str(detail)[:MAX_TEXT],
        "recommendation": str(recommendation or suggestion_for_code(signal))[:MAX_TEXT],
        "eta_at": ops.utc_stamp(eta) if eta else "", "metric_value": metric_value,
        "context_json": json.dumps(context or {}, ensure_ascii=False, separators=(",", ":"), default=str)[:4000],
    }


class _HostContext:
    """Contexto do host guardado no ``open_json`` da ocorrência.

    Uma consulta por host por análise e uma por incidente (``incident_key``). Como as estatísticas horárias são
    apagadas na retenção (90 dias por padrão), sem isto as médias do momento do
    alerta se perderiam. Tudo fica em savepoint: uma consulta que falhe não
    derruba a transação da análise.
    """

    def __init__(self, tconn: Any, labels: dict[str, Any] | None, now: datetime):
        self.tconn, self.labels, self.now, self.cache = tconn, labels or {}, now, {}
        self.ikey_cache: dict[str, int] = {}

    def __call__(self, pred: dict[str, Any]) -> dict[str, Any]:
        kind, key = str(pred.get("host_kind") or ""), str(pred.get("host_key") or "")
        if (kind, key) not in self.cache:
            info: dict[str, Any] = {"os": "", "host_category": ""}
            try:
                if kind == "agent":
                    machine = (self.labels.get("machines") or {}).get(int(key)) or {}
                    info["os"] = str(machine.get("os") or "")[:80]
                    info["host_category"] = str(machine.get("category") or "")[:80]
                elif kind == "snmp":
                    info["host_category"] = "snmp"
                    info["snmp_target"] = str((self.labels.get("snmp") or {}).get(key) or key.split(":", 1)[-1])[:120]
            except (TypeError, ValueError):
                pass
            since_bucket = (self.now - timedelta(hours=24)).strftime(BUCKET_FORMAT)
            try:
                with self.tconn.transaction():
                    rows = self.tconn.execute(
                        "SELECT item_key, avg(avg_value) AS v FROM monitoring_hourly_stats WHERE host_kind=%s "
                        "AND host_key=%s AND item_key IN ('cpu','ram','disk') AND bucket_hour>=%s GROUP BY item_key",
                        (kind, key, since_bucket)).fetchall()
                info["avg_24h"] = {str(r["item_key"]): round(float(r["v"]), 1) for r in rows if r["v"] is not None}
            except Exception:
                info["avg_24h"] = {}
            self.cache[(kind, key)] = info
        info = dict(self.cache[(kind, key)])
        # Incidentes anteriores: por incidente, não por host (a RAM não herda o disco).
        ikey = outcomes.incident_key_for(pred)
        if ikey not in self.ikey_cache:
            try:
                cutoff = ops.utc_stamp(self.now - timedelta(days=30))
                with self.tconn.transaction():
                    row = self.tconn.execute(
                        "SELECT count(DISTINCT coalesce(episode_id, id)) AS n FROM prediction_events "
                        "WHERE incident_key=%s AND opened_at>=%s", (ikey, cutoff)).fetchone()
                self.ikey_cache[ikey] = int(row["n"] or 0) if row else 0
            except Exception:
                LOGGER.debug("Contexto do incidente indisponível (%s)", ikey, exc_info=True)
        if ikey in self.ikey_cache:
            info["prior_incidents_30d"] = self.ikey_cache[ikey]
        return info


def _open(tconn: Any, pred: dict[str, Any], open_events: dict[str, dict[str, Any]], key: str, now_stamp: str,
          ticket_lookup: Any, episode_gap_hours: int, host_context: Any = None) -> None:
    context = host_context(pred) if callable(host_context) else None
    event_id = outcomes.open_event(tconn, pred, now_stamp=now_stamp, ticket_id=_lookup_ticket(ticket_lookup, pred),
                                   episode_gap_hours=episode_gap_hours, context=context)
    episode = tconn.execute("SELECT episode_id FROM prediction_events WHERE id=%s", (event_id,)).fetchone()
    open_events[key] = {"dedupe_key": key, "id": event_id, "severity_peak": pred.get("severity"),
                        "ticket_id": None, "outcome": outcomes.OUTCOME_UNRATED,
                        "episode_id": (episode["episode_id"] if episode else event_id)}


def _lookup_ticket(ticket_lookup: Any, pred: dict[str, Any]) -> int | None:
    if ticket_lookup is None:
        return None
    try:
        value = ticket_lookup(pred)
        return int(value) if value else None
    except Exception:
        return None


def upsert_predictions(tconn: Any, predictions: Iterable[dict[str, Any]], *, now: datetime,
                       ticket_lookup: Any = None,
                       episode_gap_hours: int = outcomes.DEFAULT_EPISODE_GAP_HOURS,
                       labels: dict[str, Any] | None = None) -> dict[str, int]:
    """Cria, atualiza e resolve previsões.

    * Previsão nova → ``open``;
    * Previsão existente → atualiza detalhe/ETA/severidade mantendo início,
      reconhecimento e adiamento;
    * Previsão descartada só volta se piorar além da severidade descartada;
    * Previsão aberta que não foi produzido no ciclo → ``resolved``.

    Desde a 1.6.42 cada ocorrência também vira um registro somente inclusão em
    ``prediction_events`` (abertura → fechamento), com o chamado aberto pela
    monitoração para o host, quando houver. O histórico não altera nenhuma
    decisão deste upsert.
    """
    ensure_predictive_schema(tconn)
    outcomes.ensure_events_schema(tconn)
    now_stamp = ops.utc_stamp(now)
    existing = {str(r["dedupe_key"]): dict(r) for r in tconn.execute("SELECT * FROM monitoring_predictions").fetchall()}
    open_events = outcomes.open_events_by_key(tconn, existing.keys())
    host_ctx: list[Any] = [None]

    def host_context(pred: dict[str, Any]) -> dict[str, Any]:
        if host_ctx[0] is None:
            host_ctx[0] = _HostContext(tconn, labels, now)
        return host_ctx[0](pred)

    counts = {"created": 0, "updated": 0, "resolved": 0, "kept_dismissed": 0}
    seen: set[str] = set()
    for pred in predictions:
        key = pred["dedupe_key"]
        if key in seen:
            continue
        seen.add(key)
        current = existing.get(key)
        if current is None:
            tconn.execute(
                "INSERT INTO monitoring_predictions(dedupe_key,client_id,host_kind,host_key,host_label,client_label,"
                "item_key,signal,category,severity,title,detail,recommendation,eta_at,metric_value,context_json,"
                "status,first_seen,last_seen) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'open',%s,%s)",
                (key, pred["client_id"], pred["host_kind"], pred["host_key"], pred["host_label"],
                 pred["client_label"], pred["item_key"], pred["signal"], pred["category"], pred["severity"],
                 pred["title"], pred["detail"], pred["recommendation"], pred["eta_at"], pred["metric_value"],
                 pred["context_json"], now_stamp, now_stamp),
            )
            if key not in open_events:
                _open(tconn, pred, open_events, key, now_stamp, ticket_lookup, episode_gap_hours, host_context)
            counts["created"] += 1
            continue
        status = str(current.get("status") or STATUS_OPEN)
        if status == STATUS_DISMISSED:
            escalated = SEVERITY_RANK.get(pred["severity"], 0) > SEVERITY_RANK.get(str(current.get("dismiss_severity") or "INFO"), 0)
            if not escalated:
                tconn.execute("UPDATE monitoring_predictions SET last_seen=%s WHERE id=%s", (now_stamp, current["id"]))
                if key in open_events:
                    outcomes.sync_open_event(tconn, pred, now_stamp=now_stamp)
                else:  # descartada que sumiu e voltou: nova ocorrência, o descarte da previsão continua
                    _open(tconn, pred, open_events, key, now_stamp, ticket_lookup, episode_gap_hours, host_context)
                counts["kept_dismissed"] += 1
                continue
            tconn.execute("UPDATE monitoring_predictions SET status='open', dismissed_by='', dismissed_at='', dismiss_severity='' WHERE id=%s",
                          (current["id"],))
        tconn.execute(
            "UPDATE monitoring_predictions SET client_id=%s, host_label=%s, client_label=%s, item_key=%s, "
            "category=%s, severity=%s, title=%s, detail=%s, recommendation=%s, eta_at=%s, metric_value=%s, "
            "context_json=%s, last_seen=%s, status='open', resolved_at='' WHERE id=%s",
            (pred["client_id"], pred["host_label"], pred["client_label"], pred["item_key"], pred["category"],
             pred["severity"], pred["title"], pred["detail"], pred["recommendation"], pred["eta_at"],
             pred["metric_value"], pred["context_json"], now_stamp, current["id"]),
        )
        if key in open_events:
            outcomes.sync_open_event(tconn, pred, now_stamp=now_stamp, ticket_id=_lookup_ticket(ticket_lookup, pred))
        else:  # reaberta à mão ou vinda de versão anterior sem histórico: começa nova ocorrência
            _open(tconn, pred, open_events, key, now_stamp, ticket_lookup, episode_gap_hours, host_context)
        counts["updated"] += 1
    for key, row in existing.items():
        if key in seen:
            continue
        if str(row.get("status")) != STATUS_OPEN:
            # Descartada que deixou de aparecer: a ocorrência encerra (o descarte da previsão fica como está).
            if key in open_events:
                outcomes.close_open_event(tconn, key, closed_at=now_stamp)
            continue
        tconn.execute("UPDATE monitoring_predictions SET status='resolved', resolved_at=%s WHERE id=%s",
                      (now_stamp, row["id"]))
        if key in open_events:
            outcomes.close_open_event(tconn, key, closed_at=now_stamp)
        counts["resolved"] += 1
    for key in open_events:  # previsão removida pela limpeza não deixa ocorrência aberta
        if key not in existing and key not in seen:
            outcomes.close_open_event(tconn, key, closed_at=now_stamp)
    tconn.commit()
    return counts


def ack_prediction(tconn: Any, pred_id: int, *, user: str, days: float = 7.0) -> None:
    now = datetime.now(UTC)
    until = ops.utc_stamp(now + timedelta(days=max(0.0, min(90.0, float(days))))) if days else ""
    tconn.execute("UPDATE monitoring_predictions SET acked_by=%s, acked_at=%s, snooze_until=%s WHERE id=%s",
                  (str(user or "operador")[:120], ops.utc_stamp(now), until, int(pred_id)))
    tconn.commit()


def clear_prediction_ack(tconn: Any, pred_id: int) -> None:
    tconn.execute("UPDATE monitoring_predictions SET acked_by='', acked_at='', snooze_until='' WHERE id=%s", (int(pred_id),))
    tconn.commit()


def dismiss_prediction(tconn: Any, pred_id: int, *, user: str) -> None:
    row = tconn.execute("SELECT severity, dedupe_key FROM monitoring_predictions WHERE id=%s", (int(pred_id),)).fetchone()
    sev = str(row["severity"] if row else "WARN")
    tconn.execute(
        "UPDATE monitoring_predictions SET status='dismissed', dismissed_by=%s, dismissed_at=%s, dismiss_severity=%s, "
        "acked_by='', acked_at='', snooze_until='' WHERE id=%s",
        (str(user or "operador")[:120], ops.utc_stamp(), sev, int(pred_id)),
    )
    if row is not None:
        try:  # o descarte é o retorno do operador ("não é relevante"); a ocorrência continua aberta
            outcomes.mark_open_outcome(tconn, str(row["dedupe_key"]), outcome=outcomes.OUTCOME_DISMISSED,
                                       actor=str(user or "operador"))
        except Exception:
            LOGGER.warning("Falha ao registrar o desfecho de descarte da previsão %s", pred_id, exc_info=True)
    tconn.commit()


def reopen_prediction(tconn: Any, pred_id: int) -> None:
    tconn.execute("UPDATE monitoring_predictions SET status='open', resolved_at='', dismissed_by='', dismissed_at='', "
                  "dismiss_severity='' WHERE id=%s", (int(pred_id),))
    tconn.commit()


def is_snoozed(pred: dict[str, Any], now: datetime) -> bool:
    until = parse_timestamp(pred.get("snooze_until"))
    return bool(until and until > now)


def list_predictions(tconn: Any, client_ids: Iterable[int] | None = None, *, status: str = STATUS_OPEN,
                     limit: int = 500) -> list[dict[str, Any]]:
    ensure_predictive_schema(tconn)
    sql = "SELECT * FROM monitoring_predictions WHERE status=%s"
    params: list[Any] = [status]
    ids = sorted({int(c) for c in (client_ids or [])})
    if ids:
        sql += " AND client_id = ANY(%s)"
        params.append(ids)
    sql += " ORDER BY CASE severity WHEN 'CRIT' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, last_seen DESC LIMIT %s"
    params.append(int(limit))
    return [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]


def start_run(tconn: Any) -> int:
    ensure_predictive_schema(tconn)
    row = tconn.execute("INSERT INTO predictive_runs(started_at) VALUES(%s) RETURNING id",
                        (ops.utc_stamp(),)).fetchone()
    tconn.commit()
    return int(row["id"])


def finish_run(tconn: Any, run_id: int, *, started: datetime, status: str, summary: str = "",
               counts: dict[str, int] | None = None, error: str = "") -> None:
    counts = counts or {}
    tconn.execute(
        "UPDATE predictive_runs SET finished_at=%s, status=%s, summary=%s, error=%s, created_count=%s, "
        "updated_count=%s, resolved_count=%s, duration_ms=%s WHERE id=%s",
        (ops.utc_stamp(), status[:20], str(summary)[:500], str(error)[:500], int(counts.get("created", 0)),
         int(counts.get("updated", 0)), int(counts.get("resolved", 0)),
         int((datetime.now(UTC) - started).total_seconds() * 1000), int(run_id)),
    )
    tconn.commit()


def last_run(tconn: Any) -> dict[str, Any] | None:
    ensure_predictive_schema(tconn)
    row = tconn.execute("SELECT * FROM predictive_runs ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def list_runs(tconn: Any, limit: int = 20) -> list[dict[str, Any]]:
    ensure_predictive_schema(tconn)
    return [dict(r) for r in tconn.execute("SELECT * FROM predictive_runs ORDER BY id DESC LIMIT %s",
                                           (int(limit),)).fetchall()]


# ---------------------------------------------------------------------------
# Carga de contexto
# ---------------------------------------------------------------------------

def load_labels(app_conn: Any, tconn: Any | None = None) -> dict[str, Any]:
    """Rótulos de clientes, máquinas, alvos SNMP e tags a partir do schema app.

    Tabelas ausentes (instalação parcial) resultam em rótulos vazios, nunca em erro.
    """
    from client_scope import client_selector_label

    labels: dict[str, Any] = {"machines": {}, "clients": {}, "snmp": {}, "tags": {}, "agents": {}}

    def _rows(sql: str) -> list[dict[str, Any]]:
        try:
            return [dict(r) for r in app_conn.execute(sql).fetchall()]
        except Exception:
            try:
                app_conn.rollback()
            except Exception:
                pass
            return []

    for row in _rows("SELECT id, name, company FROM clients"):
        labels["clients"][int(row["id"])] = client_selector_label(row)
    for row in _rows("SELECT id, name, hostname, client_id, category, operating_system FROM machines"):
        mid = int(row["id"])
        labels["machines"][mid] = {
            "name": str(row.get("name") or row.get("hostname") or f"máquina {mid}"),
            "hostname": str(row.get("hostname") or ""),
            "client_id": int(row.get("client_id") or 0),
            "category": str(row.get("category") or ""),
            "os": str(row.get("operating_system") or ""),
        }
    for row in _rows("SELECT machine_id, interval_seconds, last_seen_at, status FROM agent_registrations"):
        labels["agents"][int(row["machine_id"] or 0)] = {
            "interval": max(30, int(row.get("interval_seconds") or 60)),
            "last_seen_at": str(row.get("last_seen_at") or ""),
            "status": str(row.get("status") or ""),
        }
    for row in _rows("SELECT machine_id, tag FROM monitoring_host_tags"):
        labels["tags"].setdefault(int(row["machine_id"]), []).append(str(row["tag"]))
    if tconn is not None:
        try:
            for row in tconn.execute("SELECT collector_machine_id, target_name FROM snmp_latest").fetchall():
                labels["snmp"][f"{int(row['collector_machine_id'])}:{str(row['target_name']).casefold()}"] = str(row["target_name"])
        except Exception:
            pass
    return labels


def hourly_labels(labels: dict[str, Any]) -> dict[str, tuple[str, int]]:
    """Mapa ``kind:key`` → (rótulo, cliente) usado na agregação horária."""
    out: dict[str, tuple[str, int]] = {}
    clients = labels.get("clients") or {}
    for mid, info in (labels.get("machines") or {}).items():
        out[f"agent:{mid}"] = (str(info.get("name") or mid), int(info.get("client_id") or 0))
    for key, name in (labels.get("snmp") or {}).items():
        cid = 0
        try:
            cid = int(key.split(":", 1)[0])
        except ValueError:
            pass
        out[f"snmp:{key}"] = (str(name), int((labels.get("machines") or {}).get(cid, {}).get("client_id") or 0))
    del clients
    return out


def _host_label(labels: dict[str, Any], kind: str, key: str) -> tuple[str, int, str]:
    clients = labels.get("clients") or {}
    if kind == "agent":
        try:
            mid = int(key)
        except ValueError:
            return (key, 0, "")
        info = (labels.get("machines") or {}).get(mid) or {}
        cid = int(info.get("client_id") or 0)
        return (str(info.get("name") or f"máquina {mid}"), cid, clients.get(cid, ""))
    if kind == "snmp":
        name = (labels.get("snmp") or {}).get(key) or key.split(":", 1)[-1]
        collector = int(key.split(":", 1)[0] or 0) if key.split(":", 1)[0].isdigit() else 0
        cinfo = (labels.get("machines") or {}).get(collector) or {}
        cid = int(cinfo.get("client_id") or 0)
        return (str(name), cid, clients.get(cid, ""))
    if kind == "client":
        cid = int(key or 0)
        return (clients.get(cid, f"Cliente {cid}"), cid, clients.get(cid, ""))
    return (key, 0, "")


def _load_hourly(tconn: Any, since_bucket: str) -> dict[tuple[str, str], dict[str, list[tuple[str, float]]]]:
    data: dict[tuple[str, str], dict[str, list[tuple[str, float]]]] = {}
    for row in tconn.execute(
        "SELECT host_kind, host_key, item_key, bucket_hour, avg_value FROM monitoring_hourly_stats "
        "WHERE bucket_hour >= %s ORDER BY bucket_hour", (since_bucket,),
    ).fetchall():
        if row["avg_value"] is None:
            continue
        host = data.setdefault((str(row["host_kind"]), str(row["host_key"])), {})
        host.setdefault(str(row["item_key"]), []).append((str(row["bucket_hour"]), float(row["avg_value"])))
    return data


def _recent_avg(series: list[tuple[str, float]], now: datetime, hours: int = 24) -> float | None:
    cutoff = now - timedelta(hours=hours)
    values = [v for b, v in series if (parse_bucket(b) or cutoff) >= cutoff]
    return sum(values) / len(values) if values else None


def _in_maintenance(ctx: dict[str, Any], *, mid: int, cid: int, snmp_target: str = "", snmp_target_mid: int = 0) -> bool:
    maint_list = ctx.get("maintenance") or []
    if not maint_list:
        return False
    tags = (ctx["labels"].get("tags") or {}).get(mid, [])
    problem = {"machine_id": mid, "client_id": cid, "snmp_target_name": snmp_target,
               "snmp_target_machine_id": snmp_target_mid, "tags": tags}
    try:
        return ops.find_maintenance(maint_list, problem, ctx["now"]) is not None
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Sinais
# ---------------------------------------------------------------------------

_CAPACITY_ITEMS = {
    "agent": (("disk", "Disco mais cheio"), ("ram", "Memória RAM"), ("cpu", "CPU")),
    "snmp": (("ram", "Memória RAM"), ("cpu", "CPU")),
}
_ANOMALY_MIN = {"cpu": 40.0, "ram": 60.0, "swap": 20.0, "tcp": 150.0, "svcfail": 1.0, "ifdown": 1.0}
_ANOMALY_UNIT = {"cpu": "%", "ram": "%", "swap": "%", "tcp": " conexões", "svcfail": " serviço(s) falhando", "ifdown": " interface(s) caída(s)"}
_WEEKDAYS = ("segunda", "terça", "quarta", "quinta", "sexta", "sábado", "domingo")


def _capacity_signals(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    s = ctx["settings"]
    ceiling = float(s["ceiling_percent"])
    for (kind, key), items in ctx["hourly"].items():
        if kind not in _CAPACITY_ITEMS:
            continue
        label, cid, clabel = _host_label(ctx["labels"], kind, key)
        mid = int(key) if kind == "agent" and key.isdigit() else 0
        if _in_maintenance(ctx, mid=mid, cid=cid):
            continue
        for item, item_label in _CAPACITY_ITEMS[kind]:
            series = daily_series(items.get(item) or [], ctx["tz_min"])
            if len(series) < 3:
                continue
            horizon = float(s["disk_horizon_days"] if item == "disk" else s["ram_horizon_days"])
            fc = trend_forecast(series, ceiling=ceiling, growth_min_per_day=float(s["growth_min_pct_per_day"]),
                                horizon_days=horizon, now=ctx["now"])
            if not fc:
                continue
            days = max(0.0, (fc["eta"] - ctx["now"]).total_seconds() / 86400.0)
            severity = "CRIT" if (days <= 1 or fc["current"] >= ceiling) else "WARN"
            when = _fmt_date(fc["eta"]) if days > 0 else "agora"
            out.append(make_prediction(
                host_kind=kind, host_key=key, host_label=label, client_id=cid, client_label=clabel,
                signal=f"capacity:{item}", category=CATEGORY_CAPACITY, severity=severity, item_key=item,
                title=f"{item_label} atinge {ceiling:.0f}% em ~{days:.1f} dias" if days > 0 else f"{item_label} já está em {fc['current']:.1f}%",
                detail=(f"Uso atual {fc['current']:.1f}%, tendência {fc['slope_per_day']:+.2f} %/dia "
                        f"(R² {fc['r2']:.2f}, {len(series)} dias de histórico). "
                        + (f"Projeção do teto: {when}." if days > 0 else f"O uso já está acima do teto configurado ({ceiling:.0f}%).")),
                recommendation=suggestion_for_code(f"capacity:{item}"), eta=fc["eta"], metric_value=round(fc["current"], 2),
                context={"slope_per_day": round(fc["slope_per_day"], 3), "r2": round(fc["r2"], 3), "days": round(days, 2)},
            ))
    return out


def _anomaly_signals(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    s = ctx["settings"]
    limit = ctx["now"] - timedelta(minutes=45)
    items_names = {"cpu": "CPU", "ram": "Memória RAM", "swap": "Swap", "tcp": "Conexões TCP",
                   "svcfail": "Serviços falhando", "ifdown": "Interfaces SNMP caídas"}
    for (kind, key), items in ctx["hourly"].items():
        if kind not in ("agent", "snmp"):
            continue
        label, cid, clabel = _host_label(ctx["labels"], kind, key)
        mid = int(key) if kind == "agent" and key.isdigit() else (int(key.split(":", 1)[0]) if kind == "snmp" and key.split(":", 1)[0].isdigit() else 0)
        if _in_maintenance(ctx, mid=mid, cid=cid, snmp_target=key.split(":", 1)[1] if kind == "snmp" else ""):
            continue
        for item in ("cpu", "ram", "swap", "tcp", "svcfail", "ifdown"):
            rows = items.get(item) or []
            if len(rows) < int(s["anomaly_min_samples"]) * 3:
                continue
            complete = [(b, v) for b, v in rows if (parse_bucket(b) or limit) <= limit]
            if not complete:
                continue
            bucket, value = complete[-1]
            ts = parse_bucket(bucket)
            slot = local_slot(ts, ctx["tz_min"])
            history = [v for b, v in rows if b != bucket and local_slot(parse_bucket(b), ctx["tz_min"]) == slot]
            if len({b[:10] for b, _ in rows if local_slot(parse_bucket(b), ctx["tz_min"]) == slot}) < int(s["anomaly_min_samples"]):
                continue
            res = robust_anomaly(history, value, sensitivity=float(s["anomaly_sensitivity"]),
                                 min_samples=int(s["anomaly_min_samples"]), min_value=_ANOMALY_MIN[item])
            if not res:
                continue
            weekday, hour = _WEEKDAYS[slot[0]], slot[1]
            unit = _ANOMALY_UNIT[item]
            sev = "CRIT" if abs(res["score"]) >= 2 * float(s["anomaly_sensitivity"]) else "WARN"
            fmt = (lambda x: f"{x:.0f}") if item in ("tcp", "svcfail", "ifdown") else (lambda x: f"{x:.1f}")
            out.append(make_prediction(
                host_kind=kind, host_key=key, host_label=label, client_id=cid, client_label=clabel,
                signal=f"anomaly:{item}:{slot[0]}:{slot[1]}", category=CATEGORY_ANOMALY, severity=sev, item_key=item,
                title=f"{items_names[item]} fora do padrão ({res['direction']}) em {weekday} {hour:02d}h",
                detail=(f"Valor da hora: {fmt(value)}{unit}; mediana habitual {fmt(res['median'])}{unit} "
                        f"(desvio {res['score']:+.1f} MAD, {res['samples']} amostras do mesmo dia/hora)."),
                recommendation=("Comparar com o que roda nesse horário (backups, atualizações, tarefas agendadas) "
                                "e investigar processos novos ou falhas no período."),
                metric_value=round(float(value), 2),
                context={"score": res["score"], "median": res["median"], "hour": hour, "weekday": slot[0]},
            ))
    return out


def _smart_signals(ctx: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Previsões SMART e as observações horárias gravadas para a tendência de desgaste."""
    out: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    s = ctx["settings"]
    bucket = ctx["now"].strftime(BUCKET_FORMAT)
    for mid, payload in ctx.get("smart") or []:
        info = (ctx["labels"].get("machines") or {}).get(mid) or {}
        label = str(info.get("name") or f"máquina {mid}")
        cid = int(info.get("client_id") or 0)
        clabel = (ctx["labels"].get("clients") or {}).get(cid, "")
        if _in_maintenance(ctx, mid=mid, cid=cid):
            continue
        smart_rows = (ctx["hourly"].get(("agent", str(mid))) or {})
        for disk in payload:
            dev = str(disk.get("id") or "")
            if not dev:
                continue
            name = disk.get("model") or disk.get("name") or dev
            metrics = {"wear": disk.get("wear_percent"), "temp": disk.get("temperature_c"),
                       "realloc": disk.get("reallocated_sectors"), "pending": disk.get("pending_sectors")}
            observations.append({"machine_id": mid, "client_id": cid, "host_label": label,
                                 "disk": dev, "bucket": bucket, "metrics": metrics})

            def _mk(signal: str, severity: str, title: str, detail: str, rec: str = "smart", **kw: Any) -> dict[str, Any]:
                recommendation = kw.pop("recommendation", None) or suggestion_for_code(rec)
                return make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal=f"smart:{dev}:{signal}", category=CATEGORY_HARDWARE,
                                       severity=severity, item_key=f"SMART [{dev}]", title=f"Disco {dev}: {title}",
                                       detail=f"{name}. {detail}", recommendation=recommendation, **kw)

            if str(disk.get("health") or "").upper() == "FAILED" or disk.get("critical_warning"):
                out.append(_mk("health", "CRIT", "falha na autoavaliação SMART",
                               "O disco reportou falha na autoavaliação; troca imediata após o backup."))
            pending = float(disk.get("pending_sectors") or 0)
            if pending > 0:
                out.append(_mk("pending", "CRIT", f"{int(pending)} setor(es) pendente(s)",
                               "Setores pendentes indicam leitura com falha aguardando realocação.", metric_value=pending))
            realloc = float(disk.get("reallocated_sectors") or 0)
            if realloc > 0:
                series = daily_series(smart_rows.get(f"smart:{dev}:realloc") or [], ctx["tz_min"])
                fc = trend_forecast(series, ceiling=max(realloc + 1.0, 50.0), growth_min_per_day=0.01,
                                    horizon_days=90, now=ctx["now"], min_r2=0.3, min_days=2) if len(series) >= 2 else None
                rate = f" Cresce ~{fc['slope_per_day']:.2f}/dia." if fc else ""
                out.append(_mk("realloc", "WARN", f"{int(realloc)} setor(es) realocado(s)",
                               f"Setores realocados não voltam ao normal e indicam desgaste da mídia.{rate}",
                               metric_value=realloc))
            wear = disk.get("wear_percent")
            if wear is not None:
                wear = float(wear)
                if wear >= 95:
                    out.append(_mk("wear", "CRIT", f"desgaste {wear:.0f}%", "Vida útil esgotada; trocar o disco.",
                                   metric_value=wear))
                elif wear >= float(s["smart_wear_warn"]):
                    series = daily_series(smart_rows.get(f"smart:{dev}:wear") or [], ctx["tz_min"])
                    fc = trend_forecast(series, ceiling=100.0, growth_min_per_day=0.01, horizon_days=365,
                                        now=ctx["now"], min_r2=0.3, min_days=2) if len(series) >= 2 else None
                    eta_txt = f" Projeção de 100% em {_fmt_date(fc['eta'])}." if fc else ""
                    out.append(_mk("wear", "WARN", f"desgaste {wear:.0f}%",
                                   f"Acima do limite de aviso de {float(s['smart_wear_warn']):.0f}%.{eta_txt}",
                                   eta=fc["eta"] if fc else None, metric_value=wear))
            temp = disk.get("temperature_c")
            if temp is not None and float(temp) >= 55.0:
                out.append(_mk("temp", "WARN", f"temperatura {float(temp):.0f} °C",
                               "Verificar ventilação do gabinete e cargas de leitura/escrita.",
                               recommendation="Verifique o fluxo de ar e a temperatura do gabinete; discos acima de 55 °C aceleram o desgaste."))
            poh = disk.get("power_on_hours")
            if poh is not None and float(poh) >= 40000.0:
                out.append(_mk("age", "INFO", f"{int(float(poh))} h de uso",
                               "Disco com mais de 4,5 anos ligado: planejar a troca preventiva."))
    return out, observations


def _problem_signals(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Certificados, backup e Windows Update a partir dos problemas abertos."""
    out = []
    cert_days = int(ctx["settings"]["cert_warn_days"])
    for p in ctx["problems"]:
        code = str(p.get("code") or "")
        label = str(p.get("label") or "")
        text = f"{label} {p.get('item_key') or ''}".casefold()
        mid = int(p.get("machine_id") or 0)
        target = str(p.get("snmp_target_name") or "")
        if target:
            kind, key = "snmp", f"{mid}:{target.casefold()}"
        else:
            kind, key = "agent", str(mid)
        hlabel, cid, clabel = _host_label(ctx["labels"], kind, key)
        cid = cid or int(p.get("client_id") or 0)
        if _in_maintenance(ctx, mid=mid, cid=cid, snmp_target=target):
            continue
        common = {"host_kind": kind, "host_key": key, "host_label": hlabel, "client_id": cid, "client_label": clabel}
        if code.startswith("cert_expiring:"):
            days = parse_days_left(p.get("detail"))
            if days is None or days > cert_days:
                continue
            out.append(make_prediction(**common, signal=f"cert:{code.split(':', 1)[1][:120]}", category=CATEGORY_OPERATIONAL,
                                       severity="CRIT" if days <= 7 else "WARN", item_key=str(p.get("item_key") or ""),
                                       title=f"Certificado {code.split(':', 1)[1]} expira em {days} dia(s)",
                                       detail=str(p.get("detail") or ""), recommendation=suggestion_for_code("cert_expiring"),
                                       eta=ctx["now"] + timedelta(days=days), metric_value=float(days)))
        elif "backup" in text:
            out.append(make_prediction(**common, signal="backup", category=CATEGORY_OPERATIONAL,
                                       severity="CRIT" if str(p.get("severity")).upper() == "CRIT" else "WARN",
                                       item_key=str(p.get("item_key") or ""),
                                       title=f"Backup: {label.split(' · ')[-1]}"[:200],
                                       detail=str(p.get("detail") or ""), recommendation=suggestion_for_code("backup")))
        elif "windows update" in text or "updates_pending" in code:
            out.append(make_prediction(**common, signal="windows_update", category=CATEGORY_OPERATIONAL, severity="INFO",
                                       item_key=str(p.get("item_key") or ""), title="Atualizações do Windows pendentes",
                                       detail=str(p.get("detail") or ""), recommendation=suggestion_for_code("windows update")))
    return out


def _agent_late_seconds(ctx: dict[str, Any], mid: int) -> float | None:
    latest = (ctx.get("latest") or {}).get(mid)
    if not latest:
        return None
    received = parse_timestamp(latest.get("received_at"))
    if not received:
        return None
    return (ctx["now"] - received.astimezone(UTC)).total_seconds()


def _operational_signals(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    s = ctx["settings"]
    factor = float(s["silent_factor"])
    machines = ctx["labels"].get("machines") or {}
    for mid, info in machines.items():
        label = str(info.get("name") or mid)
        cid = int(info.get("client_id") or 0)
        clabel = (ctx["labels"].get("clients") or {}).get(cid, "")
        if _in_maintenance(ctx, mid=mid, cid=cid):
            continue
        agent = (ctx["labels"].get("agents") or {}).get(mid) or {}
        interval = int(agent.get("interval") or 60)
        age = _agent_late_seconds(ctx, mid)
        if age is not None and age > max(300.0, factor * interval):
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal="agent_late", category=CATEGORY_OPERATIONAL,
                                       severity="WARN", item_key="host",
                                       title=f"Agente sem envios há {_fmt_span(age)}",
                                       detail=f"Intervalo configurado de {interval} s; o último envio chegou há {_fmt_span(age)}.",
                                       recommendation=suggestion_for_code("agent_offline"), metric_value=round(age)))
        restarts = 0
        uptime = ((ctx["hourly"].get(("agent", str(mid))) or {}).get("uptime")) or []
        for (_, prev), (_, cur) in zip(uptime, uptime[1:]):
            if cur + 600.0 < prev:
                restarts += 1
        if restarts >= int(s["restarts_7d"]):
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal="restarts", category=CATEGORY_OPERATIONAL,
                                       severity="WARN", item_key="host", title=f"{restarts} reinício(s) nos últimos dias",
                                       detail="O tempo de atividade (uptime) voltou a zero várias vezes.",
                                       recommendation=suggestion_for_code("restart"), metric_value=float(restarts)))
        flapping = int((ctx.get("resolved_24h") or {}).get(mid, 0))
        if flapping >= int(s["flapping_per_day"]):
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal="flapping", category=CATEGORY_OPERATIONAL,
                                       severity="WARN", item_key="host", title=f"Host oscilando ({flapping} problemas resolvidos em 24 h)",
                                       detail="Vários itens alternaram entre OK e WARN/CRIT nas últimas 24 horas.",
                                       recommendation=suggestion_for_code("flapping"), metric_value=float(flapping)))
        sca = (ctx.get("sca_fail") or {}).get(mid)
        if sca and sca.get("count"):
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal="sca_fail", category=CATEGORY_SECURITY,
                                       severity="WARN" if sca.get("worst") in ("high", "critical") else "INFO",
                                       item_key="sca", title=f"{sca['count']} regra(s) de segurança SCA em falha",
                                       detail="Regras CIS/além-CIS reprovadas na última varredura (não reconhecidas).",
                                       recommendation=suggestion_for_code("sca"), metric_value=float(sca["count"])))
    # Coleta SNMP parada
    for row in ctx.get("snmp_latest") or []:
        collector = int(row.get("collector_machine_id") or 0)
        target = str(row.get("target_name") or "")
        key = f"{collector}:{target.casefold()}"
        cid = int(row.get("client_id") or 0)
        if _in_maintenance(ctx, mid=collector, cid=cid, snmp_target=target,
                           snmp_target_mid=int(row.get("target_machine_id") or 0)):
            continue
        collected = parse_timestamp(row.get("collected_at"))
        if not collected:
            continue
        age = (ctx["now"] - collected.astimezone(UTC)).total_seconds()
        interval = float((ctx.get("snmp_interval") or {}).get(key) or 60.0)
        if age > max(600.0, 3.0 * interval):
            label, hcid, clabel = _host_label(ctx["labels"], "snmp", key)
            out.append(make_prediction(host_kind="snmp", host_key=key, host_label=label, client_id=hcid or cid,
                                       client_label=clabel, signal="snmp_stale", category=CATEGORY_OPERATIONAL,
                                       severity="WARN", item_key="host", title=f"Coleta SNMP parada há {_fmt_span(age)}",
                                       detail=f"Última coleta do alvo em {_fmt_date(collected)}; intervalo habitual {_fmt_span(interval)}.",
                                       recommendation=suggestion_for_code("snmp"), metric_value=round(age)))
    return out


def _cause_signals(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    problems = ctx["problems"]
    if not problems:
        return out
    by_machine: dict[int, list[dict[str, Any]]] = {}
    failing_clients: dict[int, int] = {}
    for p in problems:
        mid = int(p.get("machine_id") or 0)
        by_machine.setdefault(mid, []).append(p)
        failing_clients[int(p.get("client_id") or 0)] = failing_clients.get(int(p.get("client_id") or 0), 0) + 1
    for mid, plist in by_machine.items():
        info = (ctx["labels"].get("machines") or {}).get(mid) or {}
        label = str(info.get("name") or mid)
        cid = int(info.get("client_id") or plist[0].get("client_id") or 0)
        clabel = (ctx["labels"].get("clients") or {}).get(cid, "")
        if _in_maintenance(ctx, mid=mid, cid=cid):
            continue
        items = ctx["hourly"].get(("agent", str(mid))) or {}
        disk = _recent_avg(items.get("disk") or [], ctx["now"])
        ram = _recent_avg(items.get("ram") or [], ctx["now"])
        swap = _recent_avg(items.get("swap") or [], ctx["now"])
        tcp = _recent_avg(items.get("tcp") or [], ctx["now"])
        cpu = _recent_avg(items.get("cpu") or [], ctx["now"])
        svcfail = _recent_avg(items.get("svcfail") or [], ctx["now"])
        down = sum(1 for p in plist if str(p.get("code") or "").startswith(("svc_down:", "svc_missing:", "proc_down:")))
        other_item_fail = any(str(p.get("code") or "").startswith(("svc_", "proc_", "plugin_")) for p in plist)

        def _cause(signal: str, title: str, detail: str, metric: float | None) -> None:
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=label, client_id=cid,
                                       client_label=clabel, signal=f"cause:{signal}", category=CATEGORY_CAUSE,
                                       severity="WARN", item_key="host", title=title, detail=detail,
                                       recommendation=suggestion_for_code(signal), metric_value=metric))

        if disk is not None and disk >= 90.0 and (other_item_fail or (svcfail or 0) >= 1):
            _cause("cascade", f"Causa provável: falta de espaço no disco ({disk:.0f}%)",
                   "Serviços/itens falhando no host com o disco acima de 90% nas últimas 24 h.", round(disk, 1))
        if ram is not None and ram >= 85.0 and swap is not None and swap >= 40.0:
            _cause("memory_pressure", f"Causa provável: pressão de memória (RAM {ram:.0f}%, swap {swap:.0f}%)",
                   "RAM alta com swap em uso indica falta de memória física.", round(ram, 1))
        if tcp is not None and tcp >= 1000.0 and cpu is not None and cpu >= 85.0:
            _cause("connection_storm", f"Causa provável: excesso de conexões ({int(tcp)} TCP, CPU {cpu:.0f}%)",
                   "Muitas conexões simultâneas com CPU alta; verificar aplicações ou varreduras.", round(tcp))
        if down >= 3:
            _cause("cascade", f"Causa provável: falha em cascata ({down} serviços/processos parados)",
                   "Vários serviços parados ao mesmo tempo normalmente têm uma causa comum (serviço pai, banco ou autenticação).",
                   float(down))
    # Dependências pai/filho
    for dep in ctx.get("dependencies") or []:
        parent_kind = str(dep.get("parent_kind") or "")
        parent_value = int(dep.get("parent_value") or 0)
        if parent_kind == "machine" and parent_value in by_machine:
            parent_name = ((ctx["labels"].get("machines") or {}).get(parent_value) or {}).get("name", f"máquina {parent_value}")
        elif parent_kind == "client" and failing_clients.get(parent_value):
            parent_name = (ctx["labels"].get("clients") or {}).get(parent_value, f"cliente {parent_value}")
        else:
            continue
        child_kind = str(dep.get("child_kind") or "tag")
        child_value = str(dep.get("child_value") or "")
        for mid in by_machine:
            if mid == parent_value and parent_kind == "machine":
                continue
            if child_kind == "machine":
                matches = child_value.isdigit() and int(child_value) == mid
            elif child_kind == "client":
                matches = child_value.isdigit() and int(child_value) == int(((ctx["labels"].get("machines") or {}).get(mid) or {}).get("client_id") or 0)
            else:
                matches = child_value.casefold() in {t.casefold() for t in (ctx["labels"].get("tags") or {}).get(mid, [])}
            if not matches:
                continue
            info = (ctx["labels"].get("machines") or {}).get(mid) or {}
            cid = int(info.get("client_id") or 0)
            out.append(make_prediction(host_kind="agent", host_key=str(mid), host_label=str(info.get("name") or mid),
                                       client_id=cid, client_label=(ctx["labels"].get("clients") or {}).get(cid, ""),
                                       signal=f"cause:dependency:{int(dep.get('id') or 0)}", category=CATEGORY_CAUSE,
                                       severity="INFO", item_key="host",
                                       title=f"Causa provável: depende de {parent_name}",
                                       detail=f"A dependência '{dep.get('name')}' ({parent_name}) está em falha; "
                                              "tratar o item pai antes dos itens filhos.",
                                       recommendation="Corrija o item pai; os itens dependentes devem voltar sozinhos."))
    # Vários hosts do cliente sem comunicação
    late_by_client: dict[int, int] = {}
    for mid, info in (ctx["labels"].get("machines") or {}).items():
        age = _agent_late_seconds(ctx, mid)
        if age is not None and age > 900:
            late_by_client[int(info.get("client_id") or 0)] = late_by_client.get(int(info.get("client_id") or 0), 0) + 1
    for cid, count in late_by_client.items():
        if count >= 2:
            label = (ctx["labels"].get("clients") or {}).get(cid, f"Cliente {cid}")
            out.append(make_prediction(host_kind="client", host_key=str(cid), host_label=label, client_id=cid,
                                       client_label=label, signal="cause:client_offline", category=CATEGORY_CAUSE,
                                       severity="WARN", item_key="host",
                                       title=f"Causa provável: {count} hosts do cliente sem envios há 15+ min",
                                       detail="Falha comum de rede, link, energia ou servidor central do cliente.",
                                       recommendation=suggestion_for_code("client_offline"), metric_value=float(count)))
    return out


# ---------------------------------------------------------------------------
# Ciclo completo
# ---------------------------------------------------------------------------

def build_predictions(ctx: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    predictions = (_capacity_signals(ctx) + _anomaly_signals(ctx) + _operational_signals(ctx)
                   + _problem_signals(ctx) + _cause_signals(ctx))
    smart_preds, observations = _smart_signals(ctx)
    predictions += smart_preds
    return predictions, observations


def load_context(tconn: Any, labels: dict[str, Any], settings: dict[str, Any], now: datetime) -> dict[str, Any]:
    window_days = max(int(settings["learning_days"]), 7 * int(settings["anomaly_profile_weeks"]))
    since = (now - timedelta(days=window_days)).strftime(BUCKET_FORMAT)
    offset = now.astimezone().utcoffset() or timedelta(0)
    ctx: dict[str, Any] = {
        "now": now, "tz_min": int(offset.total_seconds() // 60), "settings": settings, "labels": labels,
        "hourly": _load_hourly(tconn, since), "latest": {}, "snmp_latest": [], "snmp_interval": {},
        "problems": [], "resolved_24h": {}, "maintenance": [], "dependencies": [], "sca_fail": {}, "smart": [],
    }
    for row in tconn.execute("SELECT machine_id, client_id, received_at, payload_json FROM telemetry_latest").fetchall():
        mid = int(row["machine_id"])
        ctx["latest"][mid] = {"client_id": int(row["client_id"] or 0), "received_at": str(row["received_at"] or "")}
        try:
            payload = json.loads(row["payload_json"] or "{}")
        except (TypeError, ValueError):
            continue
        smart = payload.get("smart") if isinstance(payload, dict) else None
        if isinstance(smart, list) and smart:
            ctx["smart"].append((mid, [d for d in smart if isinstance(d, dict)]))
    try:
        ctx["snmp_latest"] = [dict(r) for r in tconn.execute(
            "SELECT collector_machine_id, client_id, target_machine_id, target_name, status, collected_at "
            "FROM snmp_latest").fetchall()]
    except Exception:
        ctx["snmp_latest"] = []
    # Intervalo habitual de coleta SNMP (mediana das diferenças de 24 h).
    try:
        samples: dict[str, list[datetime]] = {}
        for r in tconn.execute(
            "SELECT collector_machine_id, target_name, collected_at::timestamptz AS ts FROM snmp_samples "
            "WHERE collected_at::timestamptz >= %s ORDER BY collected_at::timestamptz",
            (ops.utc_stamp(now - timedelta(hours=24)),),
        ).fetchall():
            key = f"{int(r['collector_machine_id'])}:{str(r['target_name']).casefold()}"
            samples.setdefault(key, []).append(r["ts"])
        for key, stamps in samples.items():
            deltas = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:]) if (b - a).total_seconds() > 0]
            if deltas:
                ctx["snmp_interval"][key] = max(15.0, statistics.median(deltas))
    except Exception:
        pass
    try:
        ctx["problems"] = [dict(r) for r in tconn.execute("SELECT * FROM monitoring_problems WHERE resolved_at=''").fetchall()]
    except Exception:
        ctx["problems"] = []
    try:
        for r in tconn.execute(
            "SELECT machine_id, count(*) AS n FROM monitoring_problems WHERE resolved_at>=%s AND resolved_at<>'' GROUP BY machine_id",
            (ops.utc_stamp(now - timedelta(hours=24)),),
        ).fetchall():
            ctx["resolved_24h"][int(r["machine_id"])] = int(r["n"] or 0)
    except Exception:
        pass
    try:
        ctx["maintenance"] = [dict(r) for r in tconn.execute("SELECT * FROM monitoring_maintenance WHERE status='active'").fetchall()]
    except Exception:
        pass
    try:
        ctx["dependencies"] = [dict(r) for r in tconn.execute(
            "SELECT * FROM monitoring_dependencies WHERE enabled=1").fetchall()]
    except Exception:
        pass
    try:
        for r in tconn.execute(
            "SELECT machine_id, count(*) AS n, max(CASE lower(severity) WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
            "WHEN 'medium' THEN 1 ELSE 0 END) AS worst FROM sca_rule_results WHERE status IN ('WARN','CRIT') "
            "AND acknowledged_by='' AND updated_at >= %s GROUP BY machine_id",
            (ops.utc_stamp(now - timedelta(days=7)),),
        ).fetchall():
            worst = int(r["worst"] or 0)
            ctx["sca_fail"][int(r["machine_id"])] = {
                "count": int(r["n"] or 0), "worst": {3: "critical", 2: "high", 1: "medium"}.get(worst, "low")}
    except Exception:
        pass
    return ctx


def run_analysis(tconn: Any, *, labels: dict[str, Any], settings: dict[str, Any] | None = None,
                 now: datetime | None = None, force: bool = False, ticket_lookup: Any = None) -> dict[str, Any]:
    """Executa um ciclo completo (agregação → previsões → persistência → limpeza)."""
    now = (now or datetime.now(UTC)).astimezone(UTC)
    settings = settings or load_settings(tconn)
    if not settings.get("enabled") and not force:
        return {"status": "disabled", "skipped": True}
    started = datetime.now(UTC)
    run_id = start_run(tconn)
    try:
        since, until = aggregation_window(tconn, settings, now)
        aggregated = aggregate_hourly(tconn, since=since, until=until, labels=hourly_labels(labels))
        ctx = load_context(tconn, labels, settings, now)
        predictions, observations = build_predictions(ctx)
        record_smart_snapshots(tconn, observations)
        counts = upsert_predictions(tconn, predictions, now=now, ticket_lookup=ticket_lookup,
                                    episode_gap_hours=int(settings.get("episode_gap_hours",
                                                                       outcomes.DEFAULT_EPISODE_GAP_HOURS) or 0),
                                    labels=labels)
        pruned = prune_history(tconn, now=now, keep_days=int(settings["keep_days"]),
                               events_keep_days=int(settings.get("events_keep_days", 0) or 0))
        by_cat: dict[str, int] = {}
        for pred in predictions:
            by_cat[pred["category"]] = by_cat.get(pred["category"], 0) + 1
        summary = (f"{len(predictions)} previsão(ões): " +
                   ", ".join(f"{CATEGORY_LABELS.get(c, c).split(' (')[0]} {n}" for c, n in sorted(by_cat.items())) +
                   f" · agregadas {aggregated} linha(s) horária(s)")
        finish_run(tconn, run_id, started=started, status="ok", summary=summary, counts=counts)
        return {"status": "ok", "run_id": run_id, "predictions": len(predictions), "counts": counts,
                "by_category": by_cat, "aggregated": aggregated, "pruned": pruned, "summary": summary}
    except Exception as exc:
        try:
            tconn.rollback()
        except Exception:
            pass
        try:
            finish_run(tconn, run_id, started=started, status="error", error=f"{type(exc).__name__}: {exc}")
        except Exception:
            pass
        raise
    finally:
        closer = getattr(ticket_lookup, "close", None)
        if callable(closer):
            closer()
