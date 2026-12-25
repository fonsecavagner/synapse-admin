# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""1.6.21 · Classificação em duas colunas, escopo de anexos e [cid:] oculto."""

import unittest
from email import policy
from email.message import EmailMessage

import ticket_attachments
from ticket_attachments import normalize_attachment_scope, ticket_attachment_scope_supported
from ticket_classification import classification_fields, classification_grid, classification_options
from ticket_email import _message_body


def _fields():
    return classification_fields([
        {"id": 1, "name": "Tipo de suporte", "parent_field_id": None, "sort_order": 1, "enabled": True},
        {"id": 2, "name": "Monitoração Synapse", "parent_field_id": 1, "sort_order": 2, "enabled": True},
        {"id": 3, "name": "Servidor monitorado", "parent_field_id": 2, "sort_order": 3, "enabled": True},
        {"id": 4, "name": "Impacto", "parent_field_id": None, "sort_order": 4, "enabled": True},
    ])


def _options():
    return classification_options([
        {"id": 10, "field_id": 1, "label": "Suporte técnico", "parent_option_id": None, "sort_order": 1},
        {"id": 11, "field_id": 1, "label": "Comercial", "parent_option_id": None, "sort_order": 2},
        {"id": 20, "field_id": 2, "label": "Alerta de host", "parent_option_id": 10, "sort_order": 1},
        {"id": 30, "field_id": 3, "label": "SRV01", "parent_option_id": 20, "sort_order": 1},
        {"id": 40, "field_id": 4, "label": "Alto", "parent_option_id": None, "sort_order": 1},
    ])


class ClassificationGridTests(unittest.TestCase):
    def test_dependent_chain_is_split_in_two_columns_in_reading_order(self):
        columns, complementary = classification_grid(_fields(), _options(), {1: 10, 2: 20})
        self.assertEqual(len(columns), 2)
        order = [(item["entry"]["name"], item["depth"]) for column in columns for item in column]
        self.assertEqual(order, [("Tipo de suporte", 0), ("Monitoração Synapse", 1), ("Servidor monitorado", 2)])
        self.assertEqual(columns[0][0]["entry"]["name"], "Tipo de suporte")
        self.assertEqual([item["name"] for item in complementary], ["Impacto"])

    def test_child_hidden_until_parent_selected(self):
        columns, _ = classification_grid(_fields(), _options(), {})
        self.assertEqual([item["entry"]["name"] for column in columns for item in column], ["Tipo de suporte"])

    def test_field_without_dependent_is_complementary(self):
        fields = classification_fields([{"id": 4, "name": "Impacto", "parent_field_id": None, "sort_order": 1, "enabled": True}])
        columns, complementary = classification_grid(fields, _options(), {})
        self.assertEqual(columns, [])
        self.assertEqual([item["name"] for item in complementary], ["Impacto"])

    def test_empty(self):
        self.assertEqual(classification_grid([], [], {}), ([], []))


class _FakeConn:
    def __init__(self, has_scope):
        self.has_scope = has_scope
        self.statements = []

    def execute(self, sql, params=None):
        self.statements.append(" ".join(str(sql).split()))
        if "information_schema.columns" in sql:
            return self
        return self

    def fetchone(self):
        return (1,) if self.has_scope else None


class AttachmentScopeTests(unittest.TestCase):
    def setUp(self):
        ticket_attachments._SCOPE_COLUMN_SUPPORTED = None

    def tearDown(self):
        ticket_attachments._SCOPE_COLUMN_SUPPORTED = None

    def test_normalize_scope(self):
        self.assertEqual(normalize_attachment_scope("client"), "client")
        self.assertEqual(normalize_attachment_scope(" CLIENT "), "client")
        self.assertEqual(normalize_attachment_scope("internal"), "internal")
        self.assertEqual(normalize_attachment_scope(None), "internal")
        self.assertEqual(normalize_attachment_scope("public"), "internal")

    def test_detection_is_cached(self):
        conn = _FakeConn(True)
        self.assertTrue(ticket_attachment_scope_supported(conn))
        self.assertTrue(ticket_attachment_scope_supported(conn))
        self.assertEqual(sum("information_schema.columns" in s for s in conn.statements), 1)

    def test_old_database_without_scope_column(self):
        self.assertFalse(ticket_attachment_scope_supported(_FakeConn(False)))


class CidTests(unittest.TestCase):
    def _html(self, body):
        from email.mime.text import MIMEText
        message = EmailMessage()
        message["Subject"] = "Teste"
        message.set_content(MIMEText(body, "html", "utf-8"))
        return message

    def test_inline_image_marker_is_hidden(self):
        message = EmailMessage()
        message.set_content("A impressora travou. [CID:logo001@abc]  Obrigado")
        text = _message_body(message)
        self.assertNotIn("cid:", text.lower())
        self.assertIn("[imagem inline]", text)
        self.assertNotIn("  ", text)

    def test_html_image_tags_do_not_leak_markup(self):
        text = _message_body(self._html("<p>A impressora travou.</p><p><img src='cid:logo001@abc'></p><p>Obrigado</p>"))
        self.assertNotIn("cid:", text)
        self.assertNotIn("<", text)

    def test_plain_text_logs_keep_alignment(self):
        message = EmailMessage()
        message.set_content("LOG   09:00   ok\nLOG   09:05   falha [cid:x]  fim\nLOG   09:10   ok")
        text = _message_body(message)
        self.assertTrue(text.startswith("LOG   09:00   ok"))
        self.assertTrue(text.endswith("LOG   09:10   ok"))


if __name__ == "__main__":
    unittest.main()
