import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
import ticket_worker


class TicketWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="synapse_ticket_worker_")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "only-test.sqlite3")
        self.key = Fernet.generate_key().decode("ascii")
        self.previous_key = os.environ.get("APP_ENCRYPTION_KEY")
        os.environ["APP_ENCRYPTION_KEY"] = self.key
        self.addCleanup(self._restore_key)
        with sqlite3.connect(self.db) as conn:
            conn.executescript("""
                CREATE TABLE integration_settings(setting_key TEXT PRIMARY KEY, value_encrypted BLOB NOT NULL);
                CREATE TABLE clients(id INTEGER PRIMARY KEY, client_domains TEXT NOT NULL DEFAULT '[]');
                CREATE TABLE tickets(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INTEGER, requester_name TEXT,
                    requester_email TEXT, subject TEXT, description TEXT, status TEXT, priority TEXT,
                    source TEXT, categorization TEXT, categorization_note TEXT, created_by TEXT,
                    created_at TEXT, updated_at TEXT
                );
                CREATE TABLE ticket_email_messages(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, mailbox_key TEXT, message_id TEXT,
                    ticket_id INTEGER, received_at TEXT, UNIQUE(mailbox_key,message_id)
                );
                CREATE TABLE ticket_history(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id INTEGER,event_type TEXT,
                    old_value TEXT,new_value TEXT,actor TEXT,created_at TEXT
                );
                CREATE TABLE audit_logs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, action TEXT,
                    details TEXT, entity_type TEXT, entity_id TEXT, created_at TEXT
                );
            """)
            conn.execute("INSERT INTO clients(id,client_domains) VALUES(7,?)", (json.dumps(["client.example"]),))

    def _restore_key(self):
        if self.previous_key is None:
            os.environ.pop("APP_ENCRYPTION_KEY", None)
        else:
            os.environ["APP_ENCRYPTION_KEY"] = self.previous_key

    def set_config(self, **overrides):
        config = {
            "enabled": True,
            "poll_interval_minutes": 5,
            "provider": "Conta comum de e-mail",
            "auth_mode": "password",
            "host": "imap.example.test",
            "port": 993,
            "username": "worker@example.test",
            "password": "fake-password-not-to-log",
            "folder": "INBOX",
        }
        config.update(overrides)
        token = Fernet(self.key.encode()).encrypt(json.dumps(config).encode())
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT OR REPLACE INTO integration_settings(setting_key,value_encrypted) VALUES('ticket_imap',?)", (token,))

    def message(self, mid="<id-1@example.test>"):
        return {
            "message_id": mid,
            "sender_name": "Pessoa Teste",
            "sender_email": "help@client.example",
            "subject": "Falha sintética",
            "body": "corpo-falso-super-secreto",
        }

    def test_disabled_returns_without_fetcher_call(self):
        self.set_config(enabled=False)
        fetcher = Mock(side_effect=AssertionError("não deve buscar"))
        result = ticket_worker.poll_once(self.db, fetcher=fetcher)
        self.assertFalse(result["enabled"])
        self.assertEqual(result["created"], 0)
        fetcher.assert_not_called()

    def test_enabled_creates_ticket_audit_and_history_then_notifies_after_commit(self):
        self.set_config()
        fetcher = Mock(return_value=[self.message()])
        observed = []

        def notifier(ticket_id):
            # Uma segunda conexão pode ler o ticket, provando que o commit ocorreu.
            with sqlite3.connect(self.db) as conn:
                observed.append((ticket_id, conn.execute("SELECT COUNT(*) FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0]))

        result = ticket_worker.poll_once(
            self.db, fetcher=fetcher, notifier=notifier,
            clock=lambda: datetime(2026, 1, 2, tzinfo=timezone.utc),
        )
        fetcher.assert_called_once()
        self.assertEqual(fetcher.call_args.kwargs, {"limit": 100})
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["ticket_ids"], [1])
        self.assertEqual(observed, [(1, 1)])
        with sqlite3.connect(self.db) as conn:
            ticket = conn.execute("SELECT client_id,categorization,created_by FROM tickets").fetchone()
            self.assertEqual(ticket, (7, "Automática por domínio", "email"))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ticket_history").fetchone()[0], 1)
            audit = conn.execute("SELECT username,action,details FROM audit_logs").fetchone()
            self.assertEqual(audit[0:2], ("ticket-worker", "CREATE_TICKET_FROM_EMAIL"))
            details = json.loads(audit[2])
            self.assertEqual(details["client_id"], 7)
            self.assertEqual(details["categorization"], "Automática por domínio")
            self.assertEqual(len(details["message_id_sha256"]), 16)
            self.assertNotIn("corpo-falso-super-secreto", audit[2])
            self.assertNotIn("help@client.example", audit[2])
            self.assertNotIn("fake-password-not-to-log", audit[2])

    def test_duplicate_is_not_recreated_or_notified(self):
        self.set_config()
        fetcher = Mock(return_value=[self.message()])
        notifier = Mock()
        first = ticket_worker.poll_once(self.db, fetcher=fetcher)
        second = ticket_worker.poll_once(self.db, fetcher=fetcher, notifier=notifier)
        self.assertEqual(first["created"], 1)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["duplicates"], 1)
        self.assertEqual(second["ticket_ids"], [])
        notifier.assert_not_called()
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ticket_history").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='CREATE_TICKET_FROM_EMAIL'").fetchone()[0], 1)

    def test_reply_has_separate_movement_callback_and_minimal_audit(self):
        self.set_config()
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT INTO tickets(id,status,subject) VALUES(1,'Arquivado','antigo')")
            conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(?,?,?,?)", (ticket_worker._mailbox_key({"host":"imap.example.test","username":"worker@example.test","folder":"INBOX"}), "<parent@example.test>", 1, "old"))
        opening, movement = Mock(), Mock()
        reply = self.message("<reply@example.test>")
        reply.update(in_reply_to="<parent@example.test>", body="conteúdo confidencial")
        result = ticket_worker.poll_once(self.db, fetcher=Mock(return_value=[reply]), notifier=opening, movement_notifier=movement)
        self.assertEqual(result["ticket_ids"], [])
        self.assertEqual(result["movements"], [1])
        opening.assert_not_called()
        movement.assert_called_once_with(1)
        with sqlite3.connect(self.db) as conn:
            details = conn.execute("SELECT action,details FROM audit_logs").fetchone()
            self.assertEqual(details[0], "ADD_TICKET_EMAIL_MOVEMENT")
            self.assertNotIn("conteúdo confidencial", details[1])
            self.assertNotIn("help@client.example", details[1])
            self.assertEqual(conn.execute("SELECT status FROM tickets WHERE id=1").fetchone()[0], "Arquivado")

    def test_default_movement_notification_creates_internal_alert_and_dispatches_telegram_without_sensitive_text(self):
        self.set_config()
        tg_payload = {
            "name": "Operações",
            "enabled": True,
            "bot_token": "123456789:" + "B" * 35,
            "chat_id": "-100999888",
            "notify_opening": True,
            "notify_movement": True,
            "notify_closure": True,
        }
        notif_cfg = {
            "channels": ["telegram"],
            "telegram_setting_ids": ["ticket_telegram:ops"],
            "notify_opening": True,
            "notify_movement": True,
        }
        fernet = Fernet(self.key.encode())
        with sqlite3.connect(self.db) as conn:
            conn.executescript("""
                CREATE TABLE users(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, role TEXT,
                    active INTEGER, can_access_tickets INTEGER DEFAULT 0, module_permissions TEXT DEFAULT '{}'
                );
                CREATE TABLE user_notifications(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, dedupe_key TEXT,
                    title TEXT, body TEXT, target_page TEXT, created_at TEXT, last_reminded_on TEXT,
                    UNIQUE(user_id, dedupe_key)
                );
            """)
            conn.execute("INSERT INTO users(username,role,active,can_access_tickets,module_permissions) VALUES('adm','admin',1,1,'{}'),('op','operator',1,1,'{\"tickets\":\"edit\"}'),('nop','operator',1,0,'{\"tickets\":\"none\"}')")
            conn.execute("INSERT INTO clients(id,client_domains) VALUES(99,'[]')")
            conn.execute("ALTER TABLE clients ADD COLUMN name TEXT DEFAULT 'Cliente'")
            conn.execute("ALTER TABLE clients ADD COLUMN company TEXT DEFAULT 'Empresa'")
            conn.execute("INSERT INTO integration_settings(setting_key,value_encrypted) VALUES('ticket_telegram:ops',?)", (fernet.encrypt(json.dumps(tg_payload).encode()),))
            conn.execute("INSERT INTO integration_settings(setting_key,value_encrypted) VALUES('ticket_notifications',?)", (fernet.encrypt(json.dumps(notif_cfg).encode()),))
            conn.execute("INSERT INTO tickets(id,client_id,status,subject) VALUES(1,7,'Resolvido','Chamado resolvido')")
            conn.execute(
                "INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(?,?,?,?)",
                (ticket_worker._mailbox_key({"host": "imap.example.test", "username": "worker@example.test", "folder": "INBOX"}), "<root@example.test>", 1, "2026-01-01"),
            )
        reply = self.message("<reply-default@example.test>")
        reply.update(in_reply_to="<root@example.test>", body="segredo-do-corpo-nao-vazar")
        sent = []
        with patch("ticket_events.send_telegram_message", side_effect=lambda token, chat_id, text, **kw: sent.append((token, chat_id, text))):
            result = ticket_worker.poll_once(self.db, fetcher=Mock(return_value=[reply]), notifier=Mock())
        self.assertEqual(result["movements"], [1])
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][1], "-100999888")
        self.assertIn("Movimentação", sent[0][2])
        self.assertNotIn("segredo-do-corpo-nao-vazar", sent[0][2])
        self.assertNotIn("help@client.example", sent[0][2])
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT status FROM tickets WHERE id=1").fetchone()[0], "Resolvido")
            alerts = conn.execute("SELECT user_id,title,body FROM user_notifications ORDER BY user_id").fetchall()
            self.assertEqual([a[0] for a in alerts], [1, 2])
            for _, title, body in alerts:
                self.assertIn("movimentação", title.lower())
                self.assertNotIn("segredo-do-corpo-nao-vazar", body)
                self.assertNotIn("help@client.example", body)

    def test_fetch_error_audit_contains_only_exception_type_and_public_error_is_generic(self):
        self.set_config()
        secret_error = RuntimeError("fake-password-not-to-log corpo-falso-super-secreto")
        with self.assertRaisesRegex(RuntimeError, "Falha ao buscar mensagens") as caught:
            ticket_worker.poll_once(self.db, fetcher=Mock(side_effect=secret_error))
        self.assertNotIn("fake-password-not-to-log", str(caught.exception))
        self.assertNotIn("corpo-falso-super-secreto", str(caught.exception))
        with sqlite3.connect(self.db) as conn:
            row = conn.execute("SELECT action,details FROM audit_logs").fetchone()
        self.assertEqual(row[0], "TICKET_EMAIL_FETCH_FAILURE")
        self.assertEqual(json.loads(row[1]), {"exception_type": "RuntimeError"})
        self.assertNotIn("fake-password-not-to-log", row[1])
        self.assertNotIn("corpo-falso-super-secreto", row[1])

    def test_loop_uses_configured_interval_and_disabled_waits_no_more_than_30(self):
        self.set_config(poll_interval_minutes=10)
        waits = []

        class StopAfterWait:
            def __init__(self):
                self.stopped = False

            def is_set(self):
                return self.stopped

            def wait(self, seconds):
                waits.append(seconds)
                self.stopped = True
                return True

        poller = Mock()
        ticket_worker.run_forever(self.db, stop_event=StopAfterWait(), poller=poller)
        poller.assert_called_once_with(db_path=self.db)
        self.assertEqual(waits, [600])

        self.set_config(enabled=False)
        waits.clear()
        poller.reset_mock()
        ticket_worker.run_forever(self.db, stop_event=StopAfterWait(), poller=poller)
        poller.assert_not_called()
        self.assertEqual(waits, [30])

    def test_interval_invalid_falls_back_to_five(self):
        self.assertEqual(ticket_worker._interval({"poll_interval_minutes": 7}), 5)
        self.assertEqual(ticket_worker._interval({"poll_interval_minutes": "bad"}), 5)
        self.assertEqual(ticket_worker._interval({"poll_interval_minutes": 15}), 15)

    def test_worker_mailbox_key_matches_manual_deduplication_key(self):
        config = {"host": "IMAP.Example.test", "username": "Support@Example.test", "folder": "Tickets"}
        manual = hashlib.sha256("\0".join((config["host"].casefold(), config["username"].casefold(), config["folder"])).encode()).hexdigest()
        self.assertEqual(ticket_worker._mailbox_key(config), manual)

    def test_cli_once_disabled_uses_only_temporary_database_and_exits(self):
        self.set_config(enabled=False)
        env = os.environ.copy()
        env["APP_ENCRYPTION_KEY"] = self.key
        # A real subprocess invokes the CLI; the disabled path cannot reach IMAP.
        completed = subprocess.run(
            [sys.executable, str(PROJECT / "ticket_worker.py"), "--once", "--db", self.db],
            cwd=str(PROJECT), env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn('"enabled": false', completed.stdout)
        self.assertNotIn("fake-password-not-to-log", completed.stdout + completed.stderr)

    def test_inline_worker_is_idempotent_and_stoppable(self):
        self.set_config(enabled=False)
        started = ticket_worker.start_background_worker(self.db)
        self.assertTrue(started)
        self.assertFalse(ticket_worker.start_background_worker(self.db))
        ticket_worker.stop_background_worker(timeout=2)
        self.assertFalse(ticket_worker._background_thread.is_alive())


if __name__ == "__main__":
    unittest.main()
