import sys
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import match_client_domain, normalize_client_domains, normalize_domain, parse_email, persist_incoming_tickets, sender_domain, test_mailbox_connection, validate_mailbox_settings


class TicketEmailTests(unittest.TestCase):
    def test_validate_common_password_and_provider_oauth_settings(self):
        validate_mailbox_settings({"provider": "Conta comum de e-mail", "auth_mode": "password", "host": "imap.example.com", "port": 993, "username": "help@example.com", "password": "fake-token"}, require_credentials=True)
        google = {"provider": "Google", "auth_mode": "oauth2", "host": "imap.gmail.com", "port": 993, "username": "help@gmail.com", "token_url": "https://oauth2.googleapis.com/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "https://mail.google.com/"}
        validate_mailbox_settings(google, require_credentials=True)
        microsoft = {"provider": "Microsoft 365", "auth_mode": "oauth2", "host": "outlook.office365.com", "port": 993, "username": "help@example.com", "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"}
        validate_mailbox_settings(microsoft, require_credentials=True)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            validate_mailbox_settings({**google, "token_url": "http://oauth2.googleapis.com/token"}, require_credentials=True)
        with self.assertRaisesRegex(ValueError, "Microsoft"):
            validate_mailbox_settings({**microsoft, "oauth_scope": "offline_access"}, require_credentials=True)

    def test_connection_test_only_authenticates_and_selects_readonly_folder(self):
        calls = []

        class FakeImap:
            def authenticate(self, mechanism, callback):
                calls.append(("authenticate", mechanism, callback(None)))
                return "OK", []

            def select(self, folder, readonly=False):
                calls.append(("select", folder, readonly))
                return "OK", [b"7"]

            def login(self, username, password):
                calls.append(("login", username, password))
                return "OK", []

            def logout(self):
                calls.append(("logout",))
                return "BYE", []

        config = {"provider": "Google", "auth_mode": "oauth2", "host": "imap.gmail.com", "port": 993, "username": "help@gmail.com", "folder": "INBOX", "token_url": "https://oauth2.googleapis.com/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "https://mail.google.com/"}
        with patch("ticket_email._fetch_oauth_access_token", return_value="fake-access"), patch("ticket_email.imaplib.IMAP4_SSL", return_value=FakeImap()):
            test_mailbox_connection(config)
        self.assertIn(("select", "INBOX", True), calls)
        self.assertEqual([call[0] for call in calls], ["authenticate", "select", "logout"])

    def test_normalize_and_deduplicate_client_domains(self):
        self.assertEqual(normalize_domain(" @Exemplo.COM.br. "), "exemplo.com.br")
        self.assertEqual(normalize_client_domains("Exemplo.com.br\nexemplo.com.br, filial.exemplo.com.br"), ["exemplo.com.br", "filial.exemplo.com.br"])
        with self.assertRaises(ValueError):
            normalize_domain("exemplo/ruim")
        with self.assertRaises(ValueError):
            normalize_domain("localhost")

    def test_sender_domain_and_unique_or_ambiguous_matching(self):
        clients = [
            {"id": 1, "domains": ["exemplo.com.br"]},
            {"id": 2, "domains": ["outro.com"]},
        ]
        self.assertEqual(sender_domain("Suporte <ana@ti.exemplo.com.br>"), "ti.exemplo.com.br")
        self.assertEqual(match_client_domain("ana@ti.exemplo.com.br", clients), (1, "Automática por domínio"))
        clients.append({"id": 3, "domains": ["ti.exemplo.com.br"]})
        self.assertEqual(match_client_domain("ana@ti.exemplo.com.br", clients), (None, "Ambígua"))
        self.assertEqual(match_client_domain("ana@desconhecido.test", clients), (None, "Sem categorização"))

    def test_parse_email_decodes_headers_strips_html_and_limits_body(self):
        message = EmailMessage()
        message["From"] = "Suporte <ana@exemplo.com.br>"
        message["Subject"] = "Falha de acesso"
        message["Message-ID"] = "<case-42@example.test>"
        message.set_content("Versão texto simples")
        message.add_alternative("<html><body><p>Falha na máquina</p><script>segredo()</script></body></html>", subtype="html")
        parsed = parse_email(message.as_bytes())
        self.assertEqual(parsed["message_id"], "<case-42@example.test>")
        self.assertEqual(parsed["sender_email"], "ana@exemplo.com.br")
        self.assertIn("Versão texto simples", parsed["body"])
        self.assertNotIn("segredo", parsed["body"])
        self.assertNotIn("<script", parsed["body"])

    def test_parse_email_uses_digest_if_message_id_missing(self):
        message = EmailMessage()
        message["From"] = "ana@example.com"
        message.set_content("Mensagem")
        parsed = parse_email(message.as_bytes())
        self.assertTrue(parsed["message_id"].startswith("sha256:"))

    def test_parse_email_extracts_bounded_safe_thread_headers(self):
        message = EmailMessage()
        message["From"] = "ana@example.test"
        message["Message-ID"] = "<reply@example.test>"
        message["In-Reply-To"] = "<parent@example.test>"
        message["References"] = "<root@example.test> <parent@example.test>"
        message.set_content("reply")
        parsed = parse_email(message.as_bytes())
        self.assertEqual(parsed["in_reply_to"], "<parent@example.test>")
        self.assertEqual(parsed["references"], ["<root@example.test>", "<parent@example.test>"])
        self.assertLessEqual(len(parsed["references"]), 20)

    def test_persist_auto_triage_ambiguity_dedup_history_and_audit(self):
        with tempfile.TemporaryDirectory(prefix="synapse_ticket_store_") as directory:
            conn = sqlite3.connect(f"{directory}/temporary.sqlite3")
            conn.executescript("""
                CREATE TABLE tickets(id INTEGER PRIMARY KEY,client_id INTEGER,requester_name TEXT,requester_email TEXT,subject TEXT,description TEXT,status TEXT,priority TEXT,source TEXT,categorization TEXT,categorization_note TEXT,created_by TEXT,created_at TEXT,updated_at TEXT);
                CREATE TABLE ticket_email_messages(id INTEGER PRIMARY KEY,mailbox_key TEXT,message_id TEXT,ticket_id INTEGER,received_at TEXT,UNIQUE(mailbox_key,message_id));
                CREATE TABLE ticket_history(id INTEGER PRIMARY KEY,ticket_id INTEGER,event_type TEXT,old_value TEXT,new_value TEXT,actor TEXT,created_at TEXT);
            """)
            clients = [{"id": 7, "domains": ["client.example"]}, {"id": 8, "domains": ["shared.example"]}, {"id": 9, "domains": ["shared.example"]}]
            messages = [
                {"message_id": "<one@example>", "sender_email": "ops@sub.client.example", "subject": "Unique", "body": "private body"},
                {"message_id": "<two@example>", "sender_email": "ops@shared.example", "subject": "Ambiguous", "body": ""},
                {"message_id": "<three@example>", "sender_email": "external@other.example", "subject": "Unknown", "body": ""},
            ]
            audit = []
            callback = lambda *args: audit.append(args)
            result = persist_incoming_tickets(conn, messages, "box", clients, "2026-01-01T00:00:00+00:00", "admin", callback)
            self.assertEqual(result["created"], 3)
            self.assertEqual(result["duplicates"], 0)
            self.assertEqual(len(result["tickets"]), 3)
            second = persist_incoming_tickets(conn, messages, "box", clients, "2026-01-02T00:00:00+00:00", "admin", callback)
            self.assertEqual(second["created"], 0)
            self.assertEqual(second["duplicates"], 3)
            self.assertEqual(second["tickets"], [])
            rows = conn.execute("SELECT client_id,subject,categorization FROM tickets ORDER BY id").fetchall()
            self.assertEqual(rows, [(7, "Unique", "Automática por domínio"), (None, "Ambiguous", "Ambígua"), (None, "Unknown", "Sem categorização")])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ticket_history").fetchone()[0], 3)
            self.assertEqual(len(audit), 3)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ticket_email_messages").fetchone()[0], 3)
            self.assertNotIn("private body", str(audit))
            conn.close()

    def test_reply_links_only_indexed_ids_and_never_reopens_closed_ticket(self):
        with tempfile.TemporaryDirectory(prefix="synapse_ticket_store_") as directory:
            conn = sqlite3.connect(f"{directory}/temporary.sqlite3")
            conn.executescript("""
                CREATE TABLE tickets(id INTEGER PRIMARY KEY,client_id INTEGER,requester_name TEXT,requester_email TEXT,subject TEXT,description TEXT,status TEXT,priority TEXT,source TEXT,categorization TEXT,categorization_note TEXT,created_by TEXT,created_at TEXT,updated_at TEXT);
                CREATE TABLE ticket_email_messages(id INTEGER PRIMARY KEY,mailbox_key TEXT,message_id TEXT,ticket_id INTEGER,received_at TEXT,UNIQUE(mailbox_key,message_id));
                CREATE TABLE ticket_history(id INTEGER PRIMARY KEY,ticket_id INTEGER,event_type TEXT,old_value TEXT,new_value TEXT,actor TEXT,created_at TEXT);
            """)
            conn.execute("INSERT INTO tickets VALUES(1,NULL,'x','x@example.test','closed','body','Fechado','Normal','E-mail','x','','x','t','t')")
            conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES('box','<old@example.test>',1,'t')")
            audit = []
            result = persist_incoming_tickets(conn, [{"message_id":"<reply@example.test>","in_reply_to":"<old@example.test>","sender_email":"x@elsewhere.test","subject":"new subject","body":"reply secret"}], "box", [], "now", "worker", lambda *a: audit.append(a), lambda *a: audit.append(a))
            self.assertEqual(result["created"], 0)
            self.assertEqual(result["tickets"], [])
            self.assertEqual(result["movements"], [{"ticket_id": 1}])
            self.assertEqual(conn.execute("SELECT status FROM tickets WHERE id=1").fetchone()[0], "Fechado")
            self.assertEqual(conn.execute("SELECT event_type,new_value FROM ticket_history").fetchone(), ("Comentário", "reply secret"))
            self.assertEqual(conn.execute("SELECT ticket_id FROM ticket_email_messages WHERE message_id='<reply@example.test>'").fetchone()[0], 1)
            conn.close()

    def test_conflicting_ancestry_creates_ambiguous_independent_ticket(self):
        with tempfile.TemporaryDirectory(prefix="synapse_ticket_store_") as directory:
            conn = sqlite3.connect(f"{directory}/temporary.sqlite3")
            conn.executescript("""
                CREATE TABLE tickets(id INTEGER PRIMARY KEY,client_id INTEGER,requester_name TEXT,requester_email TEXT,subject TEXT,description TEXT,status TEXT,priority TEXT,source TEXT,categorization TEXT,categorization_note TEXT,created_by TEXT,created_at TEXT,updated_at TEXT);
                CREATE TABLE ticket_email_messages(id INTEGER PRIMARY KEY,mailbox_key TEXT,message_id TEXT,ticket_id INTEGER,received_at TEXT,UNIQUE(mailbox_key,message_id));
                CREATE TABLE ticket_history(id INTEGER PRIMARY KEY,ticket_id INTEGER,event_type TEXT,old_value TEXT,new_value TEXT,actor TEXT,created_at TEXT);
                INSERT INTO tickets(id,status) VALUES(1,'Resolvido'),(2,'Cancelado');
                INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id) VALUES('box','<a@example.test>',1),('box','<b@example.test>',2);
            """)
            result = persist_incoming_tickets(conn, [{"message_id":"<c@example.test>","in_reply_to":"<a@example.test>","references":["<b@example.test>"],"sender_email":"x@known.test","subject":"c","body":""}], "box", [], "now", "worker", lambda *a: None)
            self.assertEqual(result["created"], 1)
            row = conn.execute("SELECT client_id,categorization FROM tickets WHERE id=3").fetchone()
            self.assertEqual(row, (None, "Ambígua"))
            conn.close()


if __name__ == "__main__":
    unittest.main()
