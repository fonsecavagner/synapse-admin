# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Worker daemon da análise preditiva da Monitoração.

Segue o mesmo padrão do worker de chamados (``ticket_worker.py``): uma thread
daemon iniciada pelo app direto em Streamlit, protegida por
``pg_try_advisory_lock`` para que só um processo analise cada banco, com
suporte a ``--once`` para execução agendada por cron/systemd.

A análise é barata: a agregação horária é incremental (retoma 2 h antes do
último bucket) e o intervalo padrão é de 15 minutos, configurável na aba
Previsões da Monitoração.
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, UTC
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread

from database import connect, default_database_target
from dotenv import load_dotenv

import predictive
import prediction_outcomes

WORKER_LOCK_KEY = 0x50524544  # "PRED"
DEFAULT_INTERVAL_MINUTES = 15
MIN_INTERVAL_MINUTES = 5
STARTUP_DELAY_SECONDS = 20
_background_thread: Thread | None = None
_background_stop: Event | None = None


def _project_dir() -> Path:
    return Path(__file__).resolve().parent


def _load_environment() -> None:
    load_dotenv(_project_dir() / ".env", override=False)


def _db_path(db_path: str | None = None) -> str:
    _load_environment()
    return str(db_path or default_database_target())


def _telemetry_conn(path: str):
    from telemetry import open_telemetry_db
    return open_telemetry_db(path)


def _app_conn(path: str):
    return connect(path, timeout=10, schema="app")


def run_once(path: str | None = None, *, now: datetime | None = None, force: bool = False) -> dict:
    """Um ciclo: lê a configuração, agrega e grava as previsões."""
    db_path = _db_path(path)
    with _telemetry_conn(db_path) as tconn:
        settings = predictive.load_settings(tconn)
        if not settings.get("enabled") and not force:
            return {"status": "disabled", "skipped": True}
        app_conn = None
        try:
            app_conn = _app_conn(db_path)
            labels = predictive.load_labels(app_conn, tconn)
        except Exception:
            labels = {"machines": {}, "clients": {}, "snmp": {}, "tags": {}, "agents": {}}
        finally:
            if app_conn is not None:
                try:
                    app_conn.close()
                except Exception:
                    pass
        # O chamado vinculado ao host (banco principal) é lido só na abertura de cada ocorrência.
        lookup = prediction_outcomes.TicketLookup(lambda: _app_conn(db_path))
        result = predictive.run_analysis(tconn, labels=labels, settings=settings, now=now, force=force,
                                         ticket_lookup=lookup)
        result["interval_minutes"] = max(MIN_INTERVAL_MINUTES, int(settings.get("run_interval_minutes") or DEFAULT_INTERVAL_MINUTES))
        return result


def run_forever(db_path: str | None = None, *, stop_event: Event | None = None, runner=run_once) -> None:
    """Executa ciclos respeitando o intervalo configurado; ``stop_event`` encerra."""
    stop_event = stop_event or Event()
    path = _db_path(db_path)
    last_run = 0.0
    if stop_event.wait(STARTUP_DELAY_SECONDS):
        return
    while not stop_event.is_set():
        interval = DEFAULT_INTERVAL_MINUTES
        try:
            result = runner(path)
            interval = int(result.get("interval_minutes") or DEFAULT_INTERVAL_MINUTES)
            if not result.get("skipped"):
                print(f"Análise preditiva concluída: {result.get('summary') or result.get('status')}", file=sys.stderr)
        except Exception as exc:  # mantém o daemon vivo sem expor detalhes do banco
            print(f"Análise preditiva falhou ({type(exc).__name__}); nova tentativa no próximo ciclo.", file=sys.stderr)
            interval = MIN_INTERVAL_MINUTES
        last_run = time.monotonic()
        # Recheca a cada minuto para reagir rápido a mudanças de intervalo/ativação.
        while not stop_event.is_set() and time.monotonic() - last_run < max(MIN_INTERVAL_MINUTES, interval) * 60:
            if stop_event.wait(60):
                return


@contextmanager
def _worker_lock(database_path: str):
    conn = _app_conn(database_path)
    try:
        row = conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (WORKER_LOCK_KEY,)).fetchone()
        if not row or not row["locked"]:
            raise RuntimeError("Já existe um worker de análise preditiva ativo para este banco PostgreSQL.")
        yield
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (WORKER_LOCK_KEY,))
        except Exception:
            pass
        conn.close()


def start_background_worker(db_path: str | None = None) -> bool:
    """Inicia uma thread daemon única (app direto); o lock evita um segundo worker."""
    global _background_thread, _background_stop
    if _background_thread is not None and _background_thread.is_alive():
        return False
    path = _db_path(db_path)
    stop_event = Event()

    def worker_target() -> None:
        try:
            with _worker_lock(path):
                run_forever(path, stop_event=stop_event)
        except RuntimeError:
            print("Worker preditivo inline não iniciado; já há um worker supervisionado.", file=sys.stderr)

    thread = Thread(target=worker_target, name="synapse-predictive-worker", daemon=True)
    _background_stop = stop_event
    _background_thread = thread
    thread.start()
    return True


def stop_background_worker(timeout: float = 5.0) -> None:
    if _background_stop is not None:
        _background_stop.set()
    if _background_thread is not None and _background_thread.is_alive():
        _background_thread.join(timeout=max(0.0, float(timeout)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Worker da análise preditiva da Monitoração")
    parser.add_argument("--once", action="store_true", help="executa um ciclo e encerra")
    parser.add_argument("--force", action="store_true", help="executa mesmo com a análise desativada")
    parser.add_argument("--db", dest="db_path", help="PostgreSQL connection string")
    args = parser.parse_args(argv)
    path = _db_path(args.db_path)
    if args.once:
        result = run_once(path, now=datetime.now(UTC), force=bool(args.force))
        print(result.get("summary") or f"status={result.get('status')}")
        return 0
    try:
        with _worker_lock(path):
            run_forever(path)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
