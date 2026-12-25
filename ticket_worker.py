# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Worker independente de ingestão IMAP contínua para chamados.

O módulo não importa app.py e nunca cria schema. A configuração esperada é
integration_settings(setting_key, value_encrypted), com JSON cifrado por Fernet.
Notificações internas usam as integrações cifradas configuradas pelo administrador.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from database import connect, default_database_target
from smtp_settings import normalize_accounts_payload, pick_active_smtp_account
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Thread
from typing import Any, Callable

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from ticket_retention import delete_expired_tickets, validate_retention_config

# Valores de intervalo aceitos pela caixa de e-mail.
ALLOWED_INTERVALS = {2, 5, 10, 15, 20}
_background_thread: Thread | None = None
_background_stop: Event | None = None


def _project_dir() -> Path:
    return Path(__file__).resolve().parent


def _load_environment() -> None:
    # Lê .env do projeto sem expor seu conteúdo; variáveis já exportadas prevalecem.
    load_dotenv(_project_dir() / ".env", override=False)


def _db_path(db_path=None) -> str:
    _load_environment()
    configured = db_path or default_database_target()
    return str(configured)


def _key() -> Fernet:
    raw = os.environ.get("APP_ENCRYPTION_KEY", "")
    try:
        return Fernet(raw.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        # Mensagem deliberadamente genérica; não propaga valor ambiental.
        raise RuntimeError("Chave de criptografia da integração inválida ou ausente.") from None


def _connect(path: str):
    return connect(path, timeout=10, schema="app")


def _load_mailbox(conn: Any) -> dict | None:
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
        ("ticket_imap",),
    ).fetchone()
    if row is None:
        return None
    try:
        value = row["value_encrypted"]
        raw = value.encode("ascii") if isinstance(value, str) else bytes(value)
        decoded = _key().decrypt(raw)
        config = json.loads(decoded.decode("utf-8"))
        if not isinstance(config, dict):
            raise ValueError
    except (InvalidToken, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        raise RuntimeError("Configuração IMAP cifrada inválida ou ilegível.") from None
    return config


def _load_ticket_retention(conn: Any) -> dict:
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
        ("ticket_retention",),
    ).fetchone()
    if row is None:
        return {"enabled": False, "period": "1_year"}
    try:
        value = row["value_encrypted"]
        raw = value.encode("ascii") if isinstance(value, str) else bytes(value)
        decoded = json.loads(_key().decrypt(raw).decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError
    except (InvalidToken, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        # Fail closed without stopping unrelated mailbox ingestion.
        return {"enabled": False, "period": "1_year"}
    return validate_retention_config(decoded)


def _run_ticket_retention(path: str, retention: dict) -> int:
    """Purge only under an enabled, validated admin policy; logs counts only."""
    policy = validate_retention_config(retention)
    if not policy["enabled"]:
        return 0
    conn = _connect(path)
    try:
        result = delete_expired_tickets(conn, policy["period"])
        _audit(
            conn,
            action="TICKET_RETENTION_PURGE",
            details={"period": result["period"], "cutoff": result["cutoff"], "deleted_count": result["deleted"]},
            timestamp=_now(),
        )
        conn.commit()
        return int(result["deleted"])
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _load_classification_rules(conn: Any) -> list[dict]:
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=%s",
        ("ticket_email_classification_rules",),
    ).fetchone()
    if row is None:
        return []
    try:
        from ticket_email import validate_email_classification_rule
        value = row["value_encrypted"]
        raw = value.encode("ascii") if isinstance(value, str) else bytes(value)
        decoded = json.loads(_key().decrypt(raw).decode("utf-8"))
        if not isinstance(decoded, dict) or not isinstance(decoded.get("rules", []), list):
            raise ValueError
        return [validate_email_classification_rule(rule) for rule in decoded.get("rules", [])]
    except (InvalidToken, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        raise RuntimeError("Regras de classificação de e-mail cifradas inválidas ou ilegíveis.") from None


def _read_clients(conn: Any) -> list[dict]:
    clients = []
    for row in conn.execute("SELECT id, client_domains FROM clients ORDER BY id"):
        domains_value = row["client_domains"]
        try:
            domains = json.loads(domains_value or "[]") if isinstance(domains_value, str) else []
        except (TypeError, ValueError):
            domains = []
        if not isinstance(domains, list):
            domains = []
        clients.append({"id": row["id"], "domains": domains})
    return clients


def _audit(conn: Any, *, action: str, details: dict, timestamp: str) -> None:
    """Insere nos nomes comuns de audit_logs sem incluir dados de mensagem/segredos."""
    columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", ("app", "audit_logs"))}
    values = {
        "username": "ticket-worker",
        "actor": "ticket-worker",
        "action": action,
        "details": json.dumps(details, ensure_ascii=False, sort_keys=True),
        "details_json": json.dumps(details, ensure_ascii=False, sort_keys=True),
        "entity_type": "ticket",
        "entity_id": str(details.get("ticket_id", "")),
        "created_at": timestamp,
        "timestamp": timestamp,
    }
    selected = [(name, value) for name, value in values.items() if name in columns]
    if not selected:
        raise RuntimeError("Tabela de auditoria incompatível.")
    names = ",".join('"' + name.replace('"', '""') + '"' for name, _ in selected)
    placeholders = ",".join("%s" for _ in selected)
    conn.execute(f"INSERT INTO audit_logs ({names}) VALUES ({placeholders})", [v for _, v in selected])


def _mailbox_key(config: dict) -> str:
    # Preserva exatamente a chave usada pelo fluxo manual; não inclui credenciais.
    material = "\0".join((config.get("host", "").casefold(), config.get("username", "").casefold(), config.get("folder", "INBOX")))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _now(clock=None) -> str:
    value = clock() if clock else datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _log_fetch_failure(path: str, error_type: str, clock=None) -> None:
    # A falha de auditoria não substitui o erro original e não vaza seu texto.
    try:
        with _connect(path) as conn:
            conn.execute("BEGIN")
            _audit(conn, action="TICKET_EMAIL_FETCH_FAILURE", details={"exception_type": error_type}, timestamp=_now(clock))
            conn.commit()
    except Exception:
        pass


def poll_once(db_path=None, *, fetcher=None, notifier=None, movement_notifier=None, clock=None) -> dict:
    """Executa uma leitura IMAP e persiste de modo transacional.

    `fetcher(config, limit=100)` pode ser injetado para testes e então nenhuma
    chamada de rede ocorre no worker. O retorno informa created, duplicates,
    fetched e ticket_ids. O callback notifier(ticket_id), se fornecido, roda
    somente depois do commit. Esta função não cria banco nem schema.
    """
    path = _db_path(db_path)
    conn = _connect(path)
    try:
        config = _load_mailbox(conn)
        if not config or not config.get("enabled"):
            return {"enabled": False, "fetched": 0, "created": 0, "duplicates": 0, "empty_replies": 0, "ticket_ids": [], "movements": []}
        classification_rules = _load_classification_rules(conn)
    finally:
        conn.close()

    # Validar estrutura/credenciais localmente antes da chamada IMAP.
    from ticket_email import validate_mailbox_settings, fetch_recent_emails, move_processed_emails, persist_incoming_tickets
    try:
        validate_mailbox_settings(config, require_credentials=True)
    except Exception:
        raise RuntimeError("Configuração da caixa IMAP inválida.") from None

    fetch = fetcher or fetch_recent_emails
    try:
        messages = fetch(config, limit=100)
        if not isinstance(messages, list) or len(messages) > 100:
            raise ValueError("Quantidade de mensagens inválida.")
    except Exception as exc:
        _log_fetch_failure(path, type(exc).__name__, clock)
        raise RuntimeError("Falha ao buscar mensagens da caixa IMAP.") from None

    timestamp = _now(clock)
    mailbox_key = _mailbox_key(config)
    conn = _connect(path)
    try:
        conn.execute("BEGIN")
        clients = _read_clients(conn)

        def audit_created(ticket_id, client_id, categorization, message_hash):
            details = {
                "ticket_id": int(ticket_id),
                "client_id": int(client_id) if client_id is not None else None,
                "categorization": str(categorization),
                "message_id_sha256": str(message_hash),
            }
            _audit(conn, action="CREATE_TICKET_FROM_EMAIL", details=details, timestamp=timestamp)

        def audit_movement(ticket_id, message_hash, body_length):
            _audit(conn, action="ADD_TICKET_EMAIL_MOVEMENT", details={
                "ticket_id": int(ticket_id), "message_id_sha256": str(message_hash),
                "body_length": int(body_length),
            }, timestamp=timestamp)

        result = persist_incoming_tickets(conn, messages, mailbox_key, clients, timestamp, "ticket-worker", audit_created, audit_movement, classification_rules=classification_rules)
        conn.commit()
    except Exception:
        conn.rollback()
        raise RuntimeError("Falha ao persistir mensagens de e-mail.") from None
    finally:
        conn.close()

    try:
        mailbox_processing = move_processed_emails(config, messages)
    except Exception as exc:
        # Ticket persistence is already committed. Leave source messages for a
        # retry and never log addresses, subject, body, or provider error text.
        print(f"Chamados persistidos; organização da caixa IMAP falhou ({type(exc).__name__}).", file=sys.stderr)
        mailbox_processing = {"moved": 0, "copied": 0, "deferred": len(messages)}

    ticket_ids = [int(item["ticket_id"]) for item in result.get("tickets", [])]
    movement_ids = [int(item["ticket_id"]) for item in result.get("movements", [])]
    for ticket_id in ticket_ids:
        if notifier:
            notifier(ticket_id)
        else:
            dispatch_opening_notification(ticket_id, db_path=path)
    # Keep the legacy opening callback unchanged; movement callback is separate.
    for ticket_id in movement_ids:
        if movement_notifier:
            movement_notifier(ticket_id)
        else:
            dispatch_movement_notification(ticket_id, db_path=path)
    return {
        "enabled": True,
        "fetched": len(messages),
        "created": int(result["created"]),
        "duplicates": int(result["duplicates"]),
        "empty_replies": int(result.get("empty_replies", 0)),
        "ticket_ids": ticket_ids,
        "movements": movement_ids,
        "mail_moved": int(mailbox_processing.get("moved", 0)),
        "mail_copied": int(mailbox_processing.get("copied", 0)),
        "mail_deferred": int(mailbox_processing.get("deferred", 0)),
    }


def _interval(config: dict | None) -> int:
    try:
        value = int((config or {}).get("poll_interval_minutes", 5))
    except (TypeError, ValueError):
        return 5
    return value if value in ALLOWED_INTERVALS else 5


def run_forever(db_path=None, *, stop_event=None, poller=poll_once) -> None:
    """Executa ciclos e relê configuração; usa wait para permitir encerramento.

    Quando desabilitado, aguarda 30 s no máximo e não chama o poller/rede.
    `poller` é injetável para testes. Notificações compartilhadas permanecem
    despachadas após commit para os canais internos habilitados.
    """
    stop_event = stop_event or Event()
    path = _db_path(db_path)
    last_retention_run = None
    while not stop_event.is_set():
        try:
            conn = _connect(path)
            try:
                config = _load_mailbox(conn)
                retention = _load_ticket_retention(conn)
            finally:
                conn.close()
        except Exception as exc:
            # The app may be bootstrapping its schema or the DB may be briefly
            # locked during backup/restore. Keep the daemon alive without
            # writing exception text that could include operational details.
            print(f"Worker aguardando configuração do banco ({type(exc).__name__}).", file=sys.stderr)
            stop_event.wait(30)
            continue
        if retention.get("enabled") and (last_retention_run is None or time.monotonic() - last_retention_run >= 24 * 60 * 60):
            try:
                deleted = _run_ticket_retention(path, retention)
                last_retention_run = time.monotonic()
                if deleted:
                    print(f"Retenção de chamados executada; registros removidos: {deleted}.", file=sys.stderr)
            except Exception as exc:
                print(f"Falha temporária no expurgo de chamados ({type(exc).__name__}); nova tentativa no próximo ciclo.", file=sys.stderr)
        if not config or not config.get("enabled"):
            stop_event.wait(30)
            continue
        try:
            poller(db_path=path)
        except Exception as exc:
            print(f"Falha temporária no polling IMAP ({type(exc).__name__}); nova tentativa no próximo ciclo.", file=sys.stderr)
        if stop_event.is_set():
            break
        stop_event.wait(_interval(config) * 60)


def start_background_worker(db_path=None) -> bool:
    """Start one daemon worker for direct Streamlit runs; the lock avoids a second poller."""
    global _background_thread, _background_stop
    if _background_thread is not None and _background_thread.is_alive():
        return False
    path = _db_path(db_path)
    stop_event = Event()

    def worker_target():
        try:
            with _worker_lock(path):
                run_forever(path, stop_event=stop_event)
        except RuntimeError as exc:
            print(f"Worker inline não iniciado ({type(exc).__name__}); já há um worker supervisionado.", file=sys.stderr)

    thread = Thread(target=worker_target, name="synapse-ticket-worker", daemon=True)
    _background_stop = stop_event
    _background_thread = thread
    thread.start()
    return True


def stop_background_worker(timeout: float = 5.0) -> None:
    """Signal the inline worker to stop; process exit also terminates the daemon."""
    if _background_stop is not None:
        _background_stop.set()
    if _background_thread is not None and _background_thread.is_alive():
        _background_thread.join(timeout=max(0.0, float(timeout)))


def _create_internal_ticket_alert(path: str, ticket_id: int, dedupe_key: str, title: str, body: str) -> None:
    """Create a deduplicated in-app alert for accounts allowed to view tickets."""
    conn = None
    try:
        conn = _connect(path)
        tables = {row["table_name"] for row in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=%s AND table_type='BASE TABLE'", ("app",))}
        if not {"users", "user_notifications"}.issubset(tables):
            return
        user_columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", ("app", "users"))}
        if not {"id", "role", "active"}.issubset(user_columns):
            return
        has_module_perms = "module_permissions" in user_columns
        stamp = _now()
        query = "SELECT id,role,module_permissions FROM users WHERE active=1" if has_module_perms else "SELECT id,role FROM users WHERE active=1"
        for account in conn.execute(query):
            allowed = account["role"] == "admin"
            if not allowed and has_module_perms:
                try:
                    permissions = json.loads(account["module_permissions"] or "{}")
                except (TypeError, ValueError):
                    permissions = {}
                allowed = isinstance(permissions, dict) and permissions.get("tickets") in ("view", "edit")
            if allowed:
                conn.execute(
                    "INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                    (account["id"], dedupe_key[:180], title[:200], body[:1000], "Chamados", stamp, stamp[:10]),
                )
        conn.commit()
    except Exception as exc:  # noqa: BLE001 - alerta auxiliar não deve derrubar o worker
        print(f"Alerta interno do chamado #{ticket_id} não foi gravado ({type(exc).__name__}).", file=sys.stderr)
    finally:
        if conn:
            conn.close()


def _dispatch_ticket_notification(ticket_id, event_type: str, details: str, config_loader=None, db_path=None):
    """Load encrypted integrations and notify internal recipients after commit."""
    telegram_configs = []
    if config_loader:
        ticket, telegram, notification, smtp = config_loader(ticket_id)
    else:
        path = _db_path(db_path)
        conn = _connect(path)
        try:
            ticket_columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", ("app", "tickets"))}
            ticket_fields = [name for name in ("id", "subject", "status", "assigned_to") if name in ticket_columns]
            ticket_row = conn.execute(f"SELECT {','.join(ticket_fields)} FROM tickets WHERE id=%s", (ticket_id,)).fetchone()
            if not ticket_row:
                return None
            ticket = dict(ticket_row)
            ticket["assignee_email"] = ""
            ticket["assignee_telegram_chat_id"] = ""
            if ticket.get("assigned_to"):
                user_columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", ("app", "users"))}
                select_cols = [col for col in ("email", "telegram_chat_id") if col in user_columns]
                if select_cols:
                    row = conn.execute(f"SELECT {','.join(select_cols)} FROM users WHERE id=%s AND active=1", (ticket["assigned_to"],)).fetchone()
                    if row:
                        ticket["assignee_email"] = row["email"] if "email" in select_cols else ""
                        ticket["assignee_telegram_chat_id"] = row["telegram_chat_id"] if "telegram_chat_id" in select_cols else ""
            stored_rows = conn.execute(
                "SELECT setting_key,value_encrypted FROM integration_settings WHERE setting_key IN ('ticket_telegram','ticket_notifications','smtp','smtp_accounts') OR setting_key LIKE 'ticket_telegram:%' ORDER BY setting_key"
            ).fetchall()
            stored = {row["setting_key"]: row["value_encrypted"] for row in stored_rows}
        finally:
            conn.close()
        try:
            cipher = _key()
            loaded = {}
            for name, encrypted in stored.items():
                raw = encrypted.encode("ascii") if isinstance(encrypted, str) else bytes(encrypted)
                decoded = json.loads(cipher.decrypt(raw).decode("utf-8"))
                if isinstance(decoded, dict):
                    if name == "ticket_telegram" or name.startswith("ticket_telegram:"):
                        decoded = {**decoded, "id": name}
                        telegram_configs.append(decoded)
                    loaded[name] = decoded
            telegram = next((item for item in telegram_configs if item.get("enabled")), loaded.get("ticket_telegram", {}))
            notification = loaded.get("ticket_notifications", {})
            smtp = pick_active_smtp_account(normalize_accounts_payload(loaded.get("smtp_accounts"), loaded.get("smtp")))
            if not notification:
                notification = {
                    "channels": ["telegram"] if telegram.get("enabled") else [],
                    "email_recipients": [],
                    "notify_opening": telegram.get("notify_opening", True),
                    "notify_movement": telegram.get("notify_movement", True),
                }
        except Exception:
            return None
    from ticket_events import dispatch_internal_ticket_event
    result = dispatch_internal_ticket_event(
        ticket, event_type, details, telegram_config=telegram, telegram_configs=telegram_configs or None,
        notification_config=notification, smtp_config=smtp,
        assignee_email=ticket.get("assignee_email", ""),
        assignee_telegram_chat_id=ticket.get("assignee_telegram_chat_id", ""),
    )
    if result.get("telegram") or result.get("email_count", 0):
        path = _db_path(db_path)
        audit_conn = None
        try:
            audit_conn = _connect(path)
            _audit(audit_conn, action="TICKET_NOTIFICATION_SENT", details={"ticket_id": int(ticket_id), "event": event_type, "telegram": bool(result["telegram"]), "email_count": int(result["email_count"])}, timestamp=_now())
            audit_conn.commit()
        except Exception:
            pass
        finally:
            if audit_conn:
                audit_conn.close()
    return result


def dispatch_opening_notification(ticket_id, config_loader=None, db_path=None):
    """Load encrypted integrations and notify internal recipients after commit."""
    if not config_loader:
        _create_internal_ticket_alert(
            _db_path(db_path),
            int(ticket_id),
            f"ticket-open:{int(ticket_id)}",
            "Novo chamado aberto",
            f"Chamado #{int(ticket_id)} foi criado por e-mail.",
        )
    return _dispatch_ticket_notification(ticket_id, "opening", "Criado por e-mail", config_loader=config_loader, db_path=db_path)


def dispatch_movement_notification(ticket_id, config_loader=None, db_path=None):
    """Dispatch configurable internal movement notification after commit for email replies."""
    if not config_loader:
        _create_internal_ticket_alert(
            _db_path(db_path),
            int(ticket_id),
            f"ticket-email-reply:{int(ticket_id)}:{_now()[:19]}",
            "Nova movimentação em chamado",
            f"Chamado #{int(ticket_id)} recebeu uma resposta por e-mail.",
        )
    return _dispatch_ticket_notification(ticket_id, "movement", "Nova resposta recebida por e-mail", config_loader=config_loader, db_path=db_path)


@contextmanager
def _worker_lock(database_path: str):
    conn = _connect(database_path)
    lock_key = 0x53594E41505345
    try:
        row = conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (lock_key,)).fetchone()
        if not row or not row["locked"]:
            raise RuntimeError("Já existe um worker de chamados ativo para este banco PostgreSQL.")
        yield
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (lock_key,))
        except Exception:
            pass
        conn.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Worker de ingestão de chamados por e-mail")
    parser.add_argument("--once", action="store_true", help="executa uma checagem e encerra")
    parser.add_argument("--db", dest="db_path", help="PostgreSQL connection string")
    args = parser.parse_args(argv)
    path = _db_path(args.db_path)
    try:
        with _worker_lock(path):
            if args.once:
                result = poll_once(path)
                print(json.dumps(result, ensure_ascii=False))
            else:
                run_forever(path)
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        # Não imprimir texto de erro: pode conter detalhe de provedor/configuração.
        print(f"Worker interrompido ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
