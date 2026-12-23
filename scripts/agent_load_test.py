#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Teste de carga de agentes Synapse (usar SOMENTE em ambiente de laboratório).

Sobe N agentes reais (binário Go ``synapse-agent``) contra uma API de agentes
em um banco PostgreSQL descartável, mede inscrição, ciclos de telemetria,
latência, falhas e recursos (CPU/memória) do processo da API.

Exemplo:

    # 1) preparar 200 máquinas sintéticas e tokens de pareamento
    python scripts/agent_load_test.py prepare --agents 200 --workdir /tmp/load

    # 2) rodar os agentes (com a API já no ar apontando para o mesmo banco)
    python scripts/agent_load_test.py run --workdir /tmp/load --url https://127.0.0.1:8766 \
        --ca tls/server.crt --binary synapse-agent/dist/synapse-agent --cycles 3

Os clientes/máquinas criados usam nomes ``Carga NNNN`` e o e-mail
``carga-nnnn@example.invalid``; nada disso deve ser usado em produção.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import resource
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ.setdefault("DATABASE_URL", "host=/var/run/postgresql dbname=synapse_admin")

import psycopg  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402

from database import connect  # noqa: E402
from telemetry import ensure_monitoring_schema, provision_agent_registration  # noqa: E402


def _fernet() -> Fernet:
    key = os.environ.get("APP_ENCRYPTION_KEY", "").strip()
    if not key:
        raise SystemExit("APP_ENCRYPTION_KEY é obrigatório")
    return Fernet(key)


def cmd_prepare(args: argparse.Namespace) -> None:
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    fernet = _fernet()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    client_id = f"CARGA-{int(time.time())}"
    registrations = []
    with connect() as conn:
        ensure_monitoring_schema(conn)
        cur = conn.execute(
            "INSERT INTO app.clients(name,email,created_at) VALUES(%s,%s,%s) RETURNING id",
            ("Carga de teste (sintético)", "carga@example.invalid", stamp),
        )
        client_pk = cur.fetchone()["id"]
        for i in range(1, args.agents + 1):
            m = conn.execute(
                "INSERT INTO app.machines(client_id,name,hostname,operating_system,created_at) "
                "VALUES(%s,%s,%s,'Linux',%s) RETURNING id",
                (client_pk, f"Carga {i:04d}", f"load-{i:04d}.example.invalid", stamp),
            ).fetchone()
            reg = provision_agent_registration(conn, int(m["id"]), fernet=fernet, interval_seconds=60, thresholds={})
            registrations.append(reg)
        conn.commit()
    reg_file = workdir / "registrations.json"
    existing = json.loads(reg_file.read_text(encoding="utf-8")) if reg_file.exists() else []
    reg_file.write_text(json.dumps(existing + registrations), encoding="utf-8")
    registrations = existing + registrations
    print(f"preparados: {len(registrations)} agentes (cliente {client_id}, id={client_pk})")


def _proc_stats(pid: int) -> dict:
    cpu = mem = rss = 0.0
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().split()
        cpu = (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")
        rss = int(fields[23]) * os.sysconf("SC_PAGE_SIZE") / 1e6
        status = Path(f"/proc/{pid}/status").read_text()
        for line in status.splitlines():
            if line.startswith("VmHWM:"):
                mem = int(line.split()[1]) / 1024
    except (OSError, IndexError, ValueError):
        pass
    return {"cpu_seconds": round(cpu, 1), "rss_mb": round(rss, 1), "rss_peak_mb": round(mem, 1)}


class Sampler(threading.Thread):
    def __init__(self, pid: int | None, interval: float = 2.0):
        super().__init__(daemon=True)
        self.pid = pid
        self.interval = interval
        self.stop_flag = threading.Event()
        self.samples: list[dict] = []

    def run(self) -> None:
        while not self.stop_flag.wait(self.interval):
            if self.pid:
                self.samples.append({"t": time.time(), **_proc_stats(self.pid)})


def _db_stats() -> dict:
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        row = conn.execute(
            "SELECT (SELECT COUNT(*) FROM agent_registrations WHERE status='active'),"
            " (SELECT COUNT(*) FROM app.machines WHERE name LIKE 'Carga %')"
        ).fetchone()
        try:
            conn.execute("SET search_path TO app")
            tele = conn.execute(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='telemetry'"
            ).fetchone()[0]
        except Exception:
            tele = -1
    return {"agents_active": row[0], "machines": row[1], "telemetry_tables": tele}


def _run_cmd(cmd: list[str], timeout: float) -> tuple[bool, float, str]:
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        elapsed = time.perf_counter() - started
        out = (proc.stdout + proc.stderr).strip()
        return proc.returncode == 0, elapsed, out[:600]
    except subprocess.TimeoutExpired:
        return False, time.perf_counter() - started, "timeout"


def _run_cycles(binary: str, cfg: str, cycles: int, timeout: float) -> list[tuple[bool, float, str]]:
    # Ciclos do mesmo agente em sequência (o spool local não é multithread).
    return [_run_cmd([binary, "once", "--config", cfg], timeout) for _ in range(cycles)]


def _enroll_one(binary: str, url: str, ca: str, token: str, cfg: Path, timeout: float) -> dict:
    for attempt in range(1, 8):
        cmd = [binary, "enroll", "--server", url, "--token", token, "--config", str(cfg)]
        if ca:
            cmd += ["--ca-cert", ca]
        ok, elapsed, out = _run_cmd(cmd, timeout)
        if ok or "rate_limited" not in out and "overloaded" not in out and "429" not in out and "503" not in out:
            return {"ok": ok, "seconds": elapsed, "attempts": attempt, "out": out}
        time.sleep(min(30, 2 ** attempt))
    return {"ok": False, "seconds": elapsed, "attempts": attempt, "out": out}


def cmd_run(args: argparse.Namespace) -> None:
    workdir = Path(args.workdir)
    regs = json.loads((workdir / "registrations.json").read_text(encoding="utf-8"))
    regs = regs[args.offset: (args.offset + args.agents) if args.agents else None]
    random.seed(1)
    random.shuffle(regs)
    sampler = Sampler(args.api_pid)
    sampler.start()
    result: dict = {"agents": len(regs), "url": args.url, "started": time.strftime("%FT%T%z")}

    # 1) Inscrição: todos os agentes ao mesmo tempo.
    enroll_t0 = time.perf_counter()
    enrolls = []
    with ThreadPoolExecutor(max_workers=min(len(regs), args.parallel)) as pool:
        futures = []
        for reg in regs:
            cfg = workdir / f"agent-{reg['machine_id']}" / "config.json"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            futures.append(pool.submit(_enroll_one, args.binary, args.url, args.ca, reg["enrollment_token"], cfg, args.timeout))
        for fut in as_completed(futures):
            enrolls.append(fut.result())
    enroll_total = time.perf_counter() - enroll_t0
    enroll_ok = [e for e in enrolls if e["ok"]]
    result["enroll"] = {
        "ok": len(enroll_ok), "failed": len(enrolls) - len(enroll_ok),
        "total_seconds": round(enroll_total, 1),
        "p50_seconds": round(statistics.median([e["seconds"] for e in enrolls]), 2) if enrolls else None,
        "p95_seconds": round(sorted(e["seconds"] for e in enrolls)[int(len(enrolls) * 0.95) - 1], 2) if enrolls else None,
        "attempts_mean": round(statistics.mean([e["attempts"] for e in enrolls]), 2) if enrolls else None,
        "failures": [e["out"] for e in enrolls if not e["ok"]][:5],
    }
    print("enroll:", json.dumps(result["enroll"], ensure_ascii=False))

    # 2) Ciclos de telemetria: cada agente envia `cycles` vezes.
    cycle_rows = []
    cycle_t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(len(regs), args.parallel)) as pool:
        futures = []
        for reg in regs:
            cfg = workdir / f"agent-{reg['machine_id']}" / "config.json"
            if not cfg.exists():
                continue
            futures.append(pool.submit(_run_cycles, args.binary, str(cfg), args.cycles, args.timeout))
        for fut in as_completed(futures):
            cycle_rows.extend(fut.result())
    cycle_total = time.perf_counter() - cycle_t0
    ok_rows = [r for r in cycle_rows if r[0]]
    lat = sorted(r[1] for r in cycle_rows)
    result["ingest"] = {
        "total": len(cycle_rows), "ok": len(ok_rows), "failed": len(cycle_rows) - len(ok_rows),
        "total_seconds": round(cycle_total, 1),
        "throughput_per_s": round(len(ok_rows) / cycle_total, 1) if cycle_total else 0,
        "p50_seconds": round(statistics.median(lat), 2) if lat else None,
        "p95_seconds": round(lat[int(len(lat) * 0.95) - 1], 2) if lat else None,
        "p99_seconds": round(lat[int(len(lat) * 0.99) - 1], 2) if lat else None,
        "max_seconds": round(lat[-1], 2) if lat else None,
        "failures": sorted({r[2] for r in cycle_rows if not r[0]})[:8],
    }
    print("ingest:", json.dumps(result["ingest"], ensure_ascii=False))
    sampler.stop_flag.set()
    sampler.join(timeout=3)
    if sampler.samples:
        peak_rss = max(s["rss_peak_mb"] for s in sampler.samples)
        cpu0, cpu1 = sampler.samples[0]["cpu_seconds"], sampler.samples[-1]["cpu_seconds"]
        span = max(0.1, sampler.samples[-1]["t"] - sampler.samples[0]["t"])
        result["api_process"] = {"rss_peak_mb": peak_rss, "cpu_percent_avg": round(100 * (cpu1 - cpu0) / span, 1)}
        print("api:", result["api_process"])
    try:
        result["db"] = _db_stats()
        print("db:", result["db"])
    except Exception as exc:  # pragma: no cover - diagnóstico
        result["db"] = {"error": str(exc)}
    result["child_maxrss_mb"] = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1)
    out = workdir / f"result-{len(regs)}.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print("resultado salvo em", out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_prep = sub.add_parser("prepare")
    p_prep.add_argument("--agents", type=int, default=200)
    p_prep.add_argument("--workdir", default="/tmp/synapse-load")
    p_run = sub.add_parser("run")
    p_run.add_argument("--workdir", default="/tmp/synapse-load")
    p_run.add_argument("--agents", type=int, default=0, help="usar apenas N registros")
    p_run.add_argument("--offset", type=int, default=0, help="pular os N primeiros registros (lotes distintos)")
    p_run.add_argument("--url", required=True)
    p_run.add_argument("--ca", default="")
    p_run.add_argument("--binary", required=True)
    p_run.add_argument("--cycles", type=int, default=2)
    p_run.add_argument("--parallel", type=int, default=2000)
    p_run.add_argument("--timeout", type=float, default=60)
    p_run.add_argument("--api-pid", type=int, default=0, help="PID da API para amostrar CPU/RSS")
    args = parser.parse_args()
    if args.cmd == "prepare":
        cmd_prepare(args)
    else:
        cmd_run(args)


if __name__ == "__main__":
    main()
