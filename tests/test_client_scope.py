import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet
from streamlit.testing.v1 import AppTest

from client_scope import (
    ensure_client_scope_schema,
    get_allowed_client_ids,
    get_user_client_scope,
    is_client_allowed,
    set_user_client_scope,
    sql_client_filter,
)


class ClientScopeUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "scope_test.sqlite3"
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)"
        )
        self.conn.execute(
            "CREATE TABLE clients (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)"
        )
        self.conn.execute("INSERT INTO users(username, role, active) VALUES ('admin', 'admin', 1)")
        self.conn.execute("INSERT INTO users(username, role, active) VALUES ('op_restrito', 'operator', 1)")
        self.conn.execute("INSERT INTO users(username, role, active) VALUES ('viewer_global', 'viewer', 1)")
        self.conn.execute("INSERT INTO clients(name) VALUES ('Cliente Alpha')")
        self.conn.execute("INSERT INTO clients(name) VALUES ('Cliente Beta')")
        self.conn.execute("INSERT INTO clients(name) VALUES ('Cliente Gamma')")
        ensure_client_scope_schema(self.conn)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmpdir.cleanup()

    def test_admin_is_never_restricted(self):
        eff_restrict, eff_ids = set_user_client_scope(self.conn, 1, True, [1], "2026-12-12T12:00:00Z")
        self.assertFalse(eff_restrict)
        self.assertEqual(eff_ids, [])
        self.assertIsNone(get_allowed_client_ids(self.conn, {"id": 1, "role": "admin"}))
        self.assertTrue(is_client_allowed(self.conn, {"id": 1, "role": "admin"}, 2))

    def test_operator_restricted_to_selected_clients(self):
        eff_restrict, eff_ids = set_user_client_scope(self.conn, 2, True, [1, 3], "2026-12-12T12:00:00Z")
        self.assertTrue(eff_restrict)
        self.assertEqual(eff_ids, [1, 3])
        r_flag, r_ids = get_user_client_scope(self.conn, 2)
        self.assertTrue(r_flag)
        self.assertEqual(r_ids, [1, 3])

        user = {"id": 2, "role": "operator"}
        allowed = get_allowed_client_ids(self.conn, user)
        self.assertEqual(allowed, {1, 3})
        self.assertTrue(is_client_allowed(self.conn, user, 1))
        self.assertFalse(is_client_allowed(self.conn, user, 2))
        self.assertTrue(is_client_allowed(self.conn, user, 3))
        self.assertFalse(is_client_allowed(self.conn, user, None))

        clause, params = sql_client_filter("c.id", allowed)
        self.assertEqual(clause, "c.id IN (?,?)")
        self.assertEqual(params, [1, 3])

        rows = self.conn.execute(f"SELECT name FROM clients c WHERE {clause} ORDER BY id", params).fetchall()
        self.assertEqual([r["name"] for r in rows], ["Cliente Alpha", "Cliente Gamma"])

    def test_restricted_with_zero_clients_denies_all(self):
        set_user_client_scope(self.conn, 2, True, [], "2026-12-12T12:00:00Z")
        allowed = get_allowed_client_ids(self.conn, {"id": 2, "role": "operator"})
        self.assertEqual(allowed, set())
        clause, params = sql_client_filter("id", allowed)
        self.assertEqual(clause, "1=0")
        self.assertEqual(params, [])
        rows = self.conn.execute(f"SELECT * FROM clients WHERE {clause}", params).fetchall()
        self.assertEqual(rows, [])

    def test_unrestricted_viewer_sees_all(self):
        allowed = get_allowed_client_ids(self.conn, {"id": 3, "role": "viewer"})
        self.assertIsNone(allowed)
        clause, params = sql_client_filter("id", allowed)
        self.assertEqual(clause, "")
        self.assertEqual(params, [])


class ClientScopeAppTestUI(unittest.TestCase):
    def test_restricted_user_sees_only_assigned_client_and_monitoring(self):
        with tempfile.TemporaryDirectory(prefix="synapse_scope_ui_") as tmpdir:
            db_path = Path(tmpdir) / "app_scope.sqlite3"
            tel_path = Path(tmpdir) / "app_scope_telemetry.sqlite3"
            key = Fernet.generate_key().decode("ascii")
            old_env = {
                k: os.environ.get(k)
                for k in (
                    "DATABASE_PATH",
                    "APP_ENCRYPTION_KEY",
                    "TELEMETRY_DB_PATH",
                    "BOOTSTRAP_ADMIN_USERNAME",
                    "ADMIN_PASSWORD",
                    "SYNAPSE_DISABLE_INLINE_TICKET_WORKER",
                )
            }
            os.environ["DATABASE_PATH"] = str(db_path)
            os.environ["APP_ENCRYPTION_KEY"] = key
            os.environ["TELEMETRY_DB_PATH"] = str(tel_path)
            os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "scopeadmin"
            os.environ["ADMIN_PASSWORD"] = "Scope-Pass-123!"
            os.environ["SYNAPSE_DISABLE_INLINE_TICKET_WORKER"] = "1"

            app_file = str(Path(__file__).resolve().parents[1] / "app.py")
            try:
                # 1. Boot once so app.py creates full schema
                at0 = AppTest.from_file(app_file, default_timeout=30).run()
                self.assertFalse(at0.exception, f"Erro inicial: {at0.exception}")

                # 2. Seed two clients, two machines, and one MFA-exempt restricted operator
                salt = b"S" * 16
                pwd = "Scope-User-123!"
                pwd_hash = f"pbkdf2_sha256$600000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', pwd.encode(), salt, 600000).hex()}"
                with sqlite3.connect(db_path) as conn:
                    conn.row_factory = sqlite3.Row
                    c1 = conn.execute(
                        "INSERT INTO clients(name, company, created_at) VALUES ('Contato A','Empresa Alpha','2026-12-12')"
                    ).lastrowid
                    c2 = conn.execute(
                        "INSERT INTO clients(name, company, created_at) VALUES ('Contato B','Empresa Beta','2026-12-12')"
                    ).lastrowid
                    conn.execute(
                        "INSERT INTO machines(client_id, client_machine_number, name, created_at) VALUES (?,1,'SRV-ALPHA-01','2026-12-12')",
                        (c1,),
                    )
                    conn.execute(
                        "INSERT INTO machines(client_id, client_machine_number, name, created_at) VALUES (?,1,'SRV-BETA-01','2026-12-12')",
                        (c2,),
                    )
                    u_id = conn.execute(
                        """
                        INSERT INTO users(username, full_name, role, password_hash, active, mfa_exempt, module_permissions, created_at, created_by)
                        VALUES ('op_alpha', 'Operador Alpha', 'operator', ?, 1, 1, '{"clients":"view","machines":"view","monitoring":"edit"}', '2026-12-12', 'scopeadmin')
                        """,
                        (pwd_hash,),
                    ).lastrowid
                    set_user_client_scope(conn, u_id, True, [c1], "2026-12-12T12:00:00Z")
                    conn.commit()

                # 3. Login as restricted operator and verify overview metrics & monitoring page
                at = AppTest.from_file(app_file, default_timeout=30).run()
                for el in at.text_input:
                    if el.label == "Usuário":
                        el.set_value("op_alpha")
                    elif el.label == "Senha":
                        el.set_value(pwd)
                next(b for b in at.button if b.label == "Entrar").click().run()
                self.assertFalse(at.exception, f"Erro no login restrito: {at.exception}")
                self.assertEqual(at.session_state["user"]["username"], "op_alpha")

                # Overview must show only 1 client and 1 machine (Empresa Alpha only)
                metrics_map = {m.label: m.value for m in at.metric}
                self.assertEqual(metrics_map.get("Clientes"), "1")
                self.assertEqual(metrics_map.get("Máquinas"), "1")

                # Open Monitoramento page and verify only Empresa Alpha is listed
                next(b for b in at.button if b.label == "Monitoramento").click().run()
                self.assertFalse(at.exception, f"Erro na página Monitoramento: {at.exception}")
                client_selects = [s for s in at.selectbox if s.key == "dash_selected_client"]
                self.assertTrue(client_selects, "Seletor de cliente do dashboard ausente")
                self.assertEqual(len(client_selects[0].options), 1)
                self.assertIn("Empresa Alpha", client_selects[0].options[0])
                self.assertNotIn("Empresa Beta", " ".join(client_selects[0].options))
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
