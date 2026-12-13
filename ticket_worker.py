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
import sqlite3
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Thread
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

# Valores de intervalo aceitos pela caixa de e-mail.
ALLOWED_INTERVALS = {1, 5, 10, 15, 30}
_background_thread: Thread | None = None
_background_stop: Event | None = None


def _project_dir() -> Path:
    return Path(__file__).resolve().parent


def _load_environment() -> None:
    # Lê .env do projeto sem expor seu conteúdo; variáveis já exportadas prevalecem.
    load_dotenv(_project_dir() / ".env", override=False)


def _db_path(db_path=None) -> str:
    _load_environment()
    configured = db_path or os.environ.get("DATABASE_PATH") or (_project_dir() / "dados_clientes.sqlite3")
    return str(Path(configured).expanduser())


def _key() -> Fernet:
    raw = os.environ.get("APP_ENCRYPTION_KEY", "")
    try:
        return Fernet(raw.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        # Mensagem deliberadamente genérica; não propaga valor ambiental.
        raise RuntimeError("Chave de criptografia da integração inválida ou ausente.") from None


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def _load_mailbox(conn: sqlite3.Connection) -> dict | None:
    row = conn.execute(
        "SELECT value_encrypted FROM integration_settings WHERE setting_key=?",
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


def _read_clients(conn: sqlite3.Connection) -> list[dict]:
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


def _audit(conn: sqlite3.Connection, *, action: str, details: dict, timestamp: str) -> None:
    """Insere nos nomes comuns de audit_logs sem incluir dados de mensagem/segredos."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)")}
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
    placeholders = ",".join("?" for _ in selected)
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
            return {"enabled": False, "fetched": 0, "created": 0, "duplicates": 0, "ticket_ids": [], "movements": []}
    finally:
        conn.close()

    # Validar estrutura/credenciais localmente antes da chamada IMAP.
    from ticket_email import validate_mailbox_settings, fetch_recent_emails, persist_incoming_tickets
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
        conn.execute("BEGIN IMMEDIATE")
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

        result = persist_incoming_tickets(conn, messages, mailbox_key, clients, timestamp, "ticket-worker", audit_created, audit_movement)
        conn.commit()
    except Exception:
        conn.rollback()
        raise RuntimeError("Falha ao persistir mensagens de e-mail.") from None
    finally:
        conn.close()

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
    return {"enabled": True, "fetched": len(messages), "created": int(result["created"]), "duplicates": int(result["duplicates"]), "ticket_ids": ticket_ids, "movements": movement_ids}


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
    while not stop_event.is_set():
        try:
            conn = _connect(path)
            try:
                config = _load_mailbox(conn)
            finally:
                conn.close()
        except Exception as exc:
            # The app may be bootstrapping its schema or the DB may be briefly
            # locked during backup/restore. Keep the daemon alive without
            # writing exception text that could include operational details.
            print(f"Worker aguardando configuração/SQLite ({type(exc).__name__}).", file=sys.stderr)
            stop_event.wait(30)
            continue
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
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"users", "user_notifications"}.issubset(tables):
            return
        user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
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
                    "INSERT OR IGNORE INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(?,?,?,?,?,?,?)",
                    (account["id"], dedupe_key[:180], title[:200], body[:1000], "Chamados", stamp, stamp[:10]),
                )
        conn.commit()
    except Exception:
        pass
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
            ticket_columns = {row["name"] for row in conn.execute("PRAGMA table_info(tickets)")}
            ticket_fields = [name for name in ("id", "subject", "status", "assigned_to") if name in ticket_columns]
            ticket_row = conn.execute(f"SELECT {','.join(ticket_fields)} FROM tickets WHERE id=?", (ticket_id,)).fetchone()
            if not ticket_row:
                return None
            ticket = dict(ticket_row)
            ticket["assignee_email"] = ""
            ticket["assignee_telegram_chat_id"] = ""
            if ticket.get("assigned_to"):
                user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
                select_cols = [col for col in ("email", "telegram_chat_id") if col in user_columns]
                if select_cols:
                    row = conn.execute(f"SELECT {','.join(select_cols)} FROM users WHERE id=? AND active=1", (ticket["assigned_to"],)).fetchone()
                    if row:
                        ticket["assignee_email"] = row["email"] if "email" in select_cols else ""
                        ticket["assignee_telegram_chat_id"] = row["telegram_chat_id"] if "telegram_chat_id" in select_cols else ""
            stored_rows = conn.execute(
                "SELECT setting_key,value_encrypted FROM integration_settings WHERE setting_key IN ('ticket_telegram','ticket_notifications','smtp') OR setting_key LIKE 'ticket_telegram:%' ORDER BY setting_key"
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
            smtp = loaded.get("smtp", {})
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
    lock_path = database_path + ".ticket-worker.lock"
    handle = open(lock_path, "a+b")
    if os.name != "nt":
        os.chmod(lock_path, 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ImportError, OSError):
            raise RuntimeError("Já existe um worker ativo ou o lock de arquivo não está disponível.") from None
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        handle.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Worker de ingestão de chamados por e-mail")
    parser.add_argument("--once", action="store_true", help="executa uma checagem e encerra")
    parser.add_argument("--db", dest="db_path", help="caminho do SQLite (ou DATABASE_PATH)")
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
