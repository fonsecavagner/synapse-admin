"""Migrações de CHECK testadas contra SQLite temporário, nunca contra dados operacionais."""
import ast
import re
import sqlite3
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_SOURCE = ROOT / "app.py"


def load_migration_functions(db_path: Path):
    source = APP_SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(APP_SOURCE))
    target_names = {
        "_migrate_table_check",
        "migrate_user_idle_timeout_constraint",
        "migrate_proposal_default_intro_constraint",
        "migrate_ticket_activity_schema",
    }
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in target_names]
    assert {node.name for node in functions} == target_names
    namespace = {
        "sqlite3": sqlite3,
        "re": re,
        "DB_PATH": db_path,
        "SESSION_TIMEOUT_OPTIONS": (5, 10, 15, 20, 25, 30, 35),
        "MAX_ACTIVITY_DESCRIPTION": 1000,
    }
    module = ast.Module(body=functions, type_ignores=[])
    exec(compile(module, str(APP_SOURCE), "exec"), namespace)
    return namespace


def run():
    with tempfile.TemporaryDirectory(prefix="synapse_migration_test_") as temp_dir:
        db_path = Path(temp_dir) / "legacy.sqlite3"
        with sqlite3.connect(db_path) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("""CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                idle_timeout_minutes INTEGER NOT NULL DEFAULT 15 CHECK(idle_timeout_minutes IN (3,5,10,15,20)),
                created_at TEXT NOT NULL DEFAULT ''
            )""")
            conn.execute("CREATE TABLE auth_sessions(id INTEGER PRIMARY KEY,session_hash TEXT NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE)")
            conn.execute("CREATE TABLE audit_logs(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,action TEXT NOT NULL)")
            conn.execute("INSERT INTO users(username,idle_timeout_minutes,created_at) VALUES('legacy-three',3,'2026-01-01'),('legacy-twenty',20,'2026-01-02')")
            conn.execute("INSERT INTO auth_sessions(session_hash,user_id) VALUES('session-a',1),('session-b',2)")
            conn.execute("INSERT INTO audit_logs(user_id,action) VALUES(1,'LOGIN'),(2,'UPDATE')")
            conn.execute("""CREATE TABLE proposal_settings(
                id INTEGER PRIMARY KEY,
                default_intro TEXT NOT NULL DEFAULT '' CHECK(length(default_intro)<=1000),
                updated_at TEXT NOT NULL DEFAULT ''
            )""")
            conn.execute("INSERT INTO proposal_settings(id,default_intro,updated_at) VALUES(1,'texto legado','2026-01-01')")
            conn.execute("CREATE TABLE tickets(id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL)")
            conn.execute("INSERT INTO tickets(id,subject) VALUES(1,'Chamado legado')")
            conn.execute("""CREATE TABLE ticket_history(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                old_value TEXT NOT NULL DEFAULT '',
                new_value TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )""")
            conn.execute("""INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES
                (1,'Criação','','manual','admin','2026-01-01'),
                (1,'Comentário','','nota antiga','admin','2026-01-02'),
                (1,'Resposta por e-mail','','retorno cliente','email','2026-01-03'),
                (1,'Atividade registrada','','machine_activity_id=1','admin','2026-01-04')
            """)

        migrations = load_migration_functions(db_path)
        migrations["migrate_user_idle_timeout_constraint"]()
        migrations["migrate_proposal_default_intro_constraint"]()
        with sqlite3.connect(db_path) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            migrations["migrate_ticket_activity_schema"](conn)
            migrations["migrate_ticket_activity_schema"](conn)

        with sqlite3.connect(db_path) as conn:
            timeouts = dict(conn.execute("SELECT username,idle_timeout_minutes FROM users"))
            assert timeouts == {"legacy-three": 5, "legacy-twenty": 20}, timeouts
            assert conn.execute("SELECT session_hash,user_id FROM auth_sessions ORDER BY id").fetchall() == [("session-a", 1), ("session-b", 2)]
            assert conn.execute("SELECT user_id,action FROM audit_logs ORDER BY id").fetchall() == [(1, "LOGIN"), (2, "UPDATE")]
            assert conn.execute("SELECT default_intro,updated_at FROM proposal_settings WHERE id=1").fetchone() == ("texto legado", "2026-01-01")
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            conn.execute("UPDATE proposal_settings SET default_intro=? WHERE id=1", ("x" * 2000,))
            try:
                conn.execute("UPDATE proposal_settings SET default_intro=? WHERE id=1", ("x" * 2001,))
            except sqlite3.IntegrityError:
                pass
            else:
                raise AssertionError("A restrição de 2.000 caracteres foi ultrapassada.")
            conn.execute("UPDATE users SET idle_timeout_minutes=35 WHERE id=2")
            try:
                conn.execute("UPDATE users SET idle_timeout_minutes=36 WHERE id=2")
            except sqlite3.IntegrityError:
                pass
            else:
                raise AssertionError("A migração aceitou timeout fora das opções atuais.")
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            history_kinds = dict(conn.execute("SELECT event_type,entry_kind FROM ticket_history").fetchall())
            assert history_kinds == {
                "Criação": "system",
                "Comentário": "comment",
                "Resposta por e-mail": "comment",
                "Atividade registrada": "activity",
            }, history_kinds
            activity_tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            assert "ticket_activities" in activity_tables
            assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_ticket_activities_ticket_date'").fetchone()
            conn.execute("INSERT INTO ticket_activities(ticket_id,activity_date,start_time,end_time,description,created_by,created_at) VALUES(1,'2026-01-05','09:00','10:00','Diagnóstico estruturado','admin','2026-01-05T10:00:00')")
            assert conn.execute("SELECT COUNT(*) FROM ticket_activities WHERE ticket_id=1").fetchone()[0] == 1
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        print("OK migrações SQLite temporárias: timeout legado 3→5, proposta 2.000 chars, ticket_history.entry_kind e ticket_activities preservando dados e FKs")


if __name__ == "__main__":
    run()
