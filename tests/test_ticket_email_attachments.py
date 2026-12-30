# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Anexos recebidos por e-mail: importação no chamado com a validação do upload manual.

Os testes de integração usam um banco PostgreSQL descartável criado a partir de
``DATABASE_URL`` e são pulados quando o servidor não está disponível.
"""
from __future__ import annotations

import os
import re
import secrets
from email.message import EmailMessage

import psycopg
import pytest

import ticket_attachments as ta
import ticket_email
from ticket_email import MAX_EMAIL_ATTACHMENTS, parse_email, persist_incoming_tickets
from ticket_timeline import timeline_kind
from database import _row_factory


from io import BytesIO

from PIL import Image


def _png() -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (2, 2), (200, 30, 30)).save(buffer, format="PNG")
    return buffer.getvalue()


PNG_1PX = _png()


def _raw_email(body="Segue o relatório do servidor.", attachments=(), inline_image=False, subject="Problema no disco"):
    message = EmailMessage()
    message["From"] = "Cliente <cliente@acme.example>"
    message["To"] = "suporte@empresa.example"
    message["Subject"] = subject
    message["Message-ID"] = f"<{secrets.token_hex(8)}@acme.example>"
    message.set_content(body)
    for name, content, maintype, subtype in attachments:
        message.add_attachment(content, maintype=maintype, subtype=subtype, filename=name)
    if inline_image:
        html_part = EmailMessage()
        html_part.set_content('<p>Segue <img src="cid:img1"></p>', subtype="html")
        html_part.add_related(PNG_1PX, maintype="image", subtype="png", cid="<img1>")
        message.make_alternative()
        message.attach(html_part)
    return message.as_bytes()


# ---------------------------------------------------------------- parse_email
def test_parse_email_extracts_attachments_and_ignores_body_parts():
    parsed = parse_email(_raw_email(attachments=[("relatorio.pdf", b"%PDF-1.4\n%%EOF\n", "application", "pdf")]))
    assert [item["filename"] for item in parsed["attachments"]] == ["relatorio.pdf"]
    assert parsed["attachments"][0]["content"].startswith(b"%PDF-1.4")
    assert "relatório do servidor" in parsed["body"]


def test_parse_email_keeps_inline_cid_image_with_neutral_name():
    parsed = parse_email(_raw_email(inline_image=True))
    assert [item["filename"] for item in parsed["attachments"]] == ["imagem-inline-1.png"]
    assert parsed["attachments"][0]["is_inline"] is True
    assert parsed["attachments"][0]["content"] == PNG_1PX


def test_parse_email_limits_number_of_parts():
    files = [(f"arquivo{i}.txt", f"linha {i}\n".encode(), "text", "plain") for i in range(MAX_EMAIL_ATTACHMENTS + 5)]
    parsed = parse_email(_raw_email(attachments=files))
    assert len(parsed["attachments"]) == MAX_EMAIL_ATTACHMENTS


def test_received_attachment_is_received_in_timeline():
    assert timeline_kind({"event_type": "Anexo recebido do cliente", "category": "attachment"}) == "recv"
    assert timeline_kind({"event_type": "Anexo enviado com resposta", "category": "attachment"}) == "client"
    assert timeline_kind({"event_type": "Anexo interno adicionado", "category": "attachment"}) == "internal"


# ---------------------------------------------------------------- PostgreSQL
@pytest.fixture()
def pg_env(tmp_path, monkeypatch):
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    name = f"synapse_att_{secrets.token_hex(4)}"
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else admin_dsn + f" dbname={name}"
    monkeypatch.setenv("TICKET_ATTACHMENT_DIR", str(tmp_path / "attachments"))
    monkeypatch.setattr(ta, "_SCOPE_CHECK_SUPPORTED", None)
    monkeypatch.setattr(ta, "_SCOPE_COLUMN_SUPPORTED", None)
    try:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("""CREATE TABLE tickets (id BIGSERIAL PRIMARY KEY, client_id BIGINT, requester_name TEXT,
                requester_email TEXT, subject TEXT, description TEXT, status TEXT, priority TEXT, source TEXT,
                categorization TEXT, categorization_note TEXT, created_by TEXT, created_at TEXT, updated_at TEXT)""")
            conn.execute("""CREATE TABLE ticket_history (id BIGSERIAL PRIMARY KEY, ticket_id BIGINT, event_type TEXT,
                old_value TEXT, new_value TEXT, actor TEXT, created_at TEXT, entry_kind TEXT)""")
            conn.execute("""CREATE TABLE ticket_email_messages (mailbox_key TEXT, message_id TEXT, ticket_id BIGINT,
                received_at TEXT, PRIMARY KEY (mailbox_key, message_id))""")
            conn.execute("""CREATE TABLE ticket_attachment_objects (id BIGSERIAL PRIMARY KEY, sha256 TEXT UNIQUE,
                storage_key TEXT, byte_size BIGINT, mime_type TEXT, is_image BOOLEAN)""")
            # Esquema antigo (1.6.21–1.6.41): CHECK sem 'received'
            conn.execute("""CREATE TABLE ticket_attachments (id BIGSERIAL PRIMARY KEY, ticket_id BIGINT,
                object_id BIGINT, original_filename TEXT, uploaded_by TEXT,
                scope TEXT NOT NULL DEFAULT 'internal' CHECK(scope IN ('client','internal')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(ticket_id,object_id))""")
        yield dsn
    finally:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def _ingest(dsn, raw: bytes) -> dict:
    with psycopg.connect(dsn, row_factory=_row_factory) as conn:
        result = persist_incoming_tickets(conn, [parse_email(raw)], "mb", [], "2026-12-28T01:00:00Z", "ticket-worker", lambda *args: None)
        conn.commit()
    return result


def _attachments(dsn):
    with psycopg.connect(dsn, row_factory=_row_factory) as conn:
        return conn.execute("SELECT a.original_filename, a.scope, a.uploaded_by, o.byte_size FROM ticket_attachments a JOIN ticket_attachment_objects o ON o.id=a.object_id").fetchall()


def test_new_ticket_gets_received_attachments_and_note(pg_env):
    result = _ingest(pg_env, _raw_email(attachments=[
        ("relatorio.pdf", b"%PDF-1.4\n%%EOF\n", "application", "pdf"),
        ("tela.png", PNG_1PX, "image", "png"),
        ("setup.exe", b"MZ payload", "application", "octet-stream"),
    ]))
    assert result["created"] == 1 and result["attachments"] == 1
    rows = _attachments(pg_env)
    assert sorted(row["original_filename"] for row in rows) == ["relatorio.pdf", "tela.png"]
    assert {row["scope"] for row in rows} == {"received"}
    assert {row["uploaded_by"] for row in rows} == {"cliente@acme.example"}
    with psycopg.connect(pg_env) as conn:
        description = conn.execute("SELECT description FROM tickets").fetchone()[0]
    assert "Anexos recebidos: relatorio.pdf, tela.png" in description
    assert "setup.exe" in description and "Anexos ignorados" in description


def test_reply_with_attachment_only_is_not_discarded(pg_env):
    first = parse_email(_raw_email())
    raw_reply = EmailMessage()
    raw_reply["From"] = "Cliente <cliente@acme.example>"
    raw_reply["Subject"] = "Re: Problema no disco"
    raw_reply["Message-ID"] = "<resposta@acme.example>"
    raw_reply["In-Reply-To"] = first["message_id"]
    raw_reply.set_content("")
    raw_reply.add_attachment(b"linha 1\nlinha 2\n", maintype="text", subtype="csv", filename="evidencias.csv")
    with psycopg.connect(pg_env, row_factory=_row_factory) as conn:
        persist_incoming_tickets(conn, [first], "mb", [], "2026-12-28T01:00:00Z", "w", lambda *args: None)
        result = persist_incoming_tickets(conn, [parse_email(raw_reply.as_bytes())], "mb", [], "2026-12-28T01:05:00Z", "w", lambda *args: None)
        conn.commit()
        comment = conn.execute("SELECT new_value FROM ticket_history WHERE event_type='Comentário recebido por e-mail'").fetchone()[0]
    assert result["empty_replies"] == 0 and result["moved"] == 1
    assert comment.startswith("(E-mail recebido com anexos, sem texto.)")
    assert "Anexos recebidos: evidencias.csv" in comment
    assert [row["scope"] for row in _attachments(pg_env)] == ["received"]


def test_scope_check_is_migrated_for_received(pg_env):
    with psycopg.connect(pg_env) as conn:
        assert ta.ensure_attachment_scope_values(conn) is True
        conn.commit()
        definitions = [row[0] for row in conn.execute(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid WHERE t.relname='ticket_attachments' AND c.contype='c'"
        ).fetchall()]
    assert any("'received'" in definition for definition in definitions)
    with psycopg.connect(pg_env) as conn:
        assert ta.ensure_attachment_scope_values(conn) is True  # idempotente
        conn.rollback()


PDF_DOC = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def _ticket_id(dsn) -> int:
    with psycopg.connect(dsn) as conn:
        return int(conn.execute("SELECT id FROM tickets ORDER BY id LIMIT 1").fetchone()[0])


def _operator_upload(dsn, ticket_id, name, content, mime, username, scope):
    with psycopg.connect(dsn, row_factory=_row_factory) as conn:
        upload = ta.validate_upload(name, content)
        result = ta.persist_attachment(conn, ticket_id, upload, username, scope=scope)
        conn.commit()
    return result


def test_client_returning_internal_pdf_does_not_change_its_scope(pg_env):
    """PDF Interno do técnico que o cliente devolve por e-mail continua Interno e do técnico."""
    _ingest(pg_env, _raw_email())
    ticket_id = _ticket_id(pg_env)
    assert _operator_upload(pg_env, ticket_id, "laudo.pdf", PDF_DOC, "application/pdf", "tecnico1", "internal")[0] is True
    reply = EmailMessage()
    reply["From"] = "Cliente <cliente@acme.example>"
    reply["Subject"] = "Re: Problema no disco"
    reply["Message-ID"] = "<devolve@acme.example>"
    reply.set_content("Segue o laudo de volta, sem alterações.")
    reply.add_attachment(PDF_DOC, maintype="application", subtype="pdf", filename="laudo.pdf")
    result = _ingest(pg_env, reply.as_bytes())
    rows = _attachments(pg_env)
    assert len(rows) == 1
    assert rows[0]["scope"] == "internal"
    assert rows[0]["uploaded_by"] == "tecnico1"
    assert rows[0]["original_filename"] == "laudo.pdf"
    with psycopg.connect(pg_env) as conn:
        comment = conn.execute("SELECT new_value FROM ticket_history WHERE event_type='Comentário recebido por e-mail'").fetchone()[0]
    assert "Anexos recebidos" not in (comment or "")  # nada novo entrou no chamado
    assert result["moved"] == 1


def test_client_returning_its_own_client_scope_file_keeps_scope(pg_env):
    """Arquivo marcado 'Vai ao cliente' (ex.: anexado a uma resposta) não vira 'Recebido'."""
    _ingest(pg_env, _raw_email())
    ticket_id = _ticket_id(pg_env)
    _operator_upload(pg_env, ticket_id, "manual.pdf", PDF_DOC, "application/pdf", "tecnico2", "client")
    reply = EmailMessage()
    reply["From"] = "Cliente <cliente@acme.example>"
    reply["Subject"] = "Re: Problema no disco"
    reply["Message-ID"] = "<manual@acme.example>"
    reply.set_content("Manual ok, obrigado.")
    reply.add_attachment(PDF_DOC, maintype="application", subtype="pdf", filename="manual.pdf")
    _ingest(pg_env, reply.as_bytes())
    rows = _attachments(pg_env)
    assert len(rows) == 1 and rows[0]["scope"] == "client" and rows[0]["uploaded_by"] == "tecnico2"


def test_new_file_by_email_is_received_and_operator_can_still_change_scope(pg_env):
    _ingest(pg_env, _raw_email())
    ticket_id = _ticket_id(pg_env)
    reply = EmailMessage()
    reply["From"] = "Cliente <cliente@acme.example>"
    reply["Subject"] = "Re: Problema no disco"
    reply["Message-ID"] = "<novo@acme.example>"
    reply.set_content("Segue a foto do erro.")
    reply.add_attachment(b"foto fake", maintype="application", subtype="octet-stream", filename="erro.log")
    _ingest(pg_env, reply.as_bytes())
    rows = _attachments(pg_env)
    assert [(r["scope"], r["uploaded_by"]) for r in rows] == [("received", "cliente@acme.example")]
    # Ação do operador (upload pela tela) continua trocando a marcação.
    _operator_upload(pg_env, ticket_id, "erro.log", b"foto fake", "application/octet-stream", "tecnico3", "internal")
    assert [r["scope"] for r in _attachments(pg_env)] == ["internal"]


def test_duplicate_email_does_not_import_attachments_twice(pg_env):
    raw = _raw_email(attachments=[("a.txt", b"texto\n", "text", "plain")])
    _ingest(pg_env, raw)
    second = _ingest(pg_env, raw)
    assert second["duplicates"] == 1
    assert len(_attachments(pg_env)) == 1


# ---------------------------------------------------------------- sem banco real
class _FakeCursor:
    def __init__(self, rows=None, row=None):
        self.rows, self.row = rows or [], row

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.row

    def __iter__(self):
        return iter(self.rows)


class _FakeConn:
    def __init__(self):
        self.calls = []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "information_schema.columns" in query:
            return _FakeCursor([{"column_name": "entry_kind"} if params[0] == "ticket_history" else {"column_name": "updated_at"}])
        if "INSERT INTO tickets" in query:
            return _FakeCursor(row={"id": 7})
        return _FakeCursor()


def test_attachment_note_limits_sync_budget(monkeypatch, tmp_path):
    monkeypatch.setenv("TICKET_ATTACHMENT_DIR", str(tmp_path))
    conn = _FakeConn()
    note = ticket_email._import_message_attachments(
        conn, 7, {"attachments": [{"filename": "a.txt", "content": b"x" * 10}], "sender_email": "c@acme.example"}, {"bytes": ticket_email.MAX_SYNC_ATTACHMENT_BYTES}
    )
    assert note == "Anexos ignorados: a.txt (limite de anexos por sincronização)"


def _old_attachments_table(conn, *, with_scope: bool) -> None:
    conn.execute("DROP TABLE ticket_attachments")
    if with_scope:
        conn.execute("""CREATE TABLE ticket_attachments (id BIGSERIAL PRIMARY KEY, ticket_id BIGINT, object_id BIGINT,
            original_filename TEXT, uploaded_by TEXT, scope TEXT NOT NULL DEFAULT 'internal' CHECK(scope IN ('client','internal')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(ticket_id,object_id))""")
    else:  # esquema anterior à 1.6.21: sem a coluna scope
        conn.execute("""CREATE TABLE ticket_attachments (id BIGSERIAL PRIMARY KEY, ticket_id BIGINT, object_id BIGINT,
            original_filename TEXT, uploaded_by TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(ticket_id,object_id))""")


def test_scope_column_is_added_on_pre_1621_databases(pg_env, monkeypatch):
    monkeypatch.setattr(ta, "_SCOPE_CHECK_SUPPORTED", None)
    monkeypatch.setattr(ta, "_SCOPE_COLUMN_SUPPORTED", None)
    with psycopg.connect(pg_env, autocommit=True) as conn:
        _old_attachments_table(conn, with_scope=False)
        conn.execute("INSERT INTO ticket_attachment_objects(sha256,storage_key,byte_size,mime_type,is_image) VALUES(%s,'a.blob',1,'text/plain',FALSE)", ("a" * 64,))
        conn.execute("INSERT INTO ticket_attachments(ticket_id,object_id,original_filename,uploaded_by) VALUES(1,1,'antigo.txt','system')")
    _ingest(pg_env, _raw_email(attachments=[("novo.txt", b"texto\n", "text", "plain")]))
    rows = {row["original_filename"]: row["scope"] for row in _attachments(pg_env)}
    assert rows == {"antigo.txt": "internal", "novo.txt": "received"}
    with psycopg.connect(pg_env) as conn:
        assert ta.ensure_attachment_scope_values(conn) is True  # idempotente após a criação
        conn.rollback()


def test_failed_scope_migration_rolls_back_to_savepoint(pg_env):
    """Como no init_db: uma falha na migração não pode abortar a transação principal."""
    with psycopg.connect(pg_env, row_factory=_row_factory) as conn:
        conn.execute("INSERT INTO tickets(subject) VALUES ('antes')")
        try:
            with conn.transaction():
                conn.execute("SELECT * FROM tabela_que_nao_existe")
        except psycopg.errors.UndefinedTable:
            pass
        conn.execute("INSERT INTO tickets(subject) VALUES ('depois')")
        conn.commit()
        assert [row["subject"] for row in conn.execute("SELECT subject FROM tickets ORDER BY id").fetchall()] == ["antes", "depois"]
