#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Lista e libera bloqueios de login do Synapse Admin (fail2ban fica de fora).

O bloqueio próprio do sistema (tentativas de senha/MFA) fica na tabela
``login_rate_limits`` com chaves HMAC. Este comando é o equivalente ao botão
"Desbloquear" de Configurações → Usuários → Bloqueios ativos.

Exemplos (no servidor, com o mesmo usuário e .env do serviço):

    sudo -u synapse .venv/bin/python scripts/unlock_login.py list
    sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --user maria
    sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --ip 203.0.113.9
    sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --all --yes

Bans do firewall (fail2ban) são outra camada: veja
``sudo fail2ban-client status synapse-security`` e
``sudo fail2ban-client set synapse-security unbanip <IP>``.
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(dotenv_path=ROOT / ".env", override=False)

from database import connect  # noqa: E402
from login_unlock import (  # noqa: E402
    account_key_for_username,
    client_key_for_ip,
    format_remaining,
    list_login_blocks,
    resolve_ip_keys,
    unlock_login_blocks,
)
from security_events import normalize_ip, security_log_path  # noqa: E402


def _log_path() -> str | None:
    try:
        return str(security_log_path())
    except Exception:
        return None


def _when(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).astimezone().strftime("%d/%m/%Y %H:%M")
    except (OverflowError, OSError, ValueError):
        return "-"


def cmd_list(args) -> int:
    with connect() as conn:
        blocks = list_login_blocks(conn, _log_path())
    if not blocks:
        print("Nenhum bloqueio ativo.")
        return 0
    print(f"{len(blocks)} bloqueio(s) ativo(s):")
    print(f"  {'TIPO':<7} {'QUEM':<34} {'RESTANTE':<10} {'FALHAS':>6}  ÚLTIMA FALHA")
    for block in blocks:
        kind = "Conta" if block["kind"] == "account" else "Origem"
        print(f"  {kind:<7} {block['label']:<34} {format_remaining(block['remaining_seconds']):<10} "
              f"{block['failures']:>6}  {_when(block['updated_at'])}")
    return 0


def _keys_for(conn, args) -> tuple[list[str], list[str]]:
    """Chaves a liberar e descrições; informa o que não estava bloqueado."""
    if args.all:
        blocks = list_login_blocks(conn, _log_path())
        return [b["key"] for b in blocks], [b["label"] for b in blocks]
    keys, labels, missing = [], [], []
    if args.user:
        key = account_key_for_username(args.user)
        keys.append(key)
        labels.append(f"conta @{args.user.strip()}")
    if args.ip:
        ip = normalize_ip(args.ip)
        if not ip:
            raise SystemExit(f"IP inválido: {args.ip}")
        keys.append(client_key_for_ip(ip))
        labels.append(f"origem {ip}")
    if keys:
        placeholders = ",".join("%s" for _ in keys)
        found = {row[0] for row in conn.execute(
            f"SELECT client_key FROM login_rate_limits WHERE client_key IN ({placeholders}) AND blocked_until > %s",
            (*keys, time.time()),
        ).fetchall()}
        for key, label in zip(keys, labels):
            if key not in found:
                missing.append(label)
    return keys, missing


def cmd_unlock(args) -> int:
    if not (args.all or args.user or args.ip):
        raise SystemExit("informe --user, --ip ou --all (veja --help).")
    with connect() as conn:
        keys, notes = _keys_for(conn, args)
        if args.all and keys and not args.yes:
            print(f"Serão liberados {len(keys)} bloqueio(s). Use --yes para confirmar.")
            for block in list_login_blocks(conn, _log_path()):
                print(f"  - {block['label']} ({format_remaining(block['remaining_seconds'])})")
            return 1
        for note in notes:
            print(f"Sem bloqueio ativo para {note}.")
        if not keys:
            return 0
        removed = unlock_login_blocks(conn, keys)
    print(f"{removed} bloqueio(s) liberado(s).")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="lista os bloqueios ativos").set_defaults(func=cmd_list)
    unlock = sub.add_parser("unlock", help="libera bloqueios")
    unlock.add_argument("--user", help="nome de usuário (a conta é liberada)")
    unlock.add_argument("--ip", help="IP de origem bloqueado")
    unlock.add_argument("--all", action="store_true", help="libera todos os bloqueios ativos")
    unlock.add_argument("--yes", action="store_true", help="confirma --all sem perguntar")
    unlock.set_defaults(func=cmd_unlock)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
