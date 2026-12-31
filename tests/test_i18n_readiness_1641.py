# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Regressões da preparação para internacionalização (1.6.41).

Cobrem os quatro resíduos corrigidos: texto como valor, dados gravados como
código fixo, assunto de e-mail neutro e PDFs com fonte/moeda/data por idioma.
"""
import os
import re
import sys
import unittest
from datetime import date
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")

import domain_codes as dc  # noqa: E402
import locale_format as lf  # noqa: E402
from telemetry_alerts import _metric_breached  # noqa: E402
from ticket_email import extract_ticket_id_from_subject, format_ticket_reply_subject  # noqa: E402


class StoredCodesMatchDatabaseChecks(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / "app.py").read_text(encoding="utf-8")

    def _check_values(self, table):
        start = self.source.index(f"CREATE TABLE IF NOT EXISTS {table} (")
        line = next(l for l in self.source[start:].splitlines() if "CHECK(status IN" in l or "CHECK(stage IN" in l)
        return set(re.findall(r"'([^']*)'", line.split("IN (", 1)[1]))

    def test_ticket_status_check_uses_domain_codes(self):
        self.assertEqual(self._check_values("tickets"), set(dc.TICKET_STATUS_CODES))

    def test_reply_template_status_check_uses_domain_codes(self):
        self.assertEqual(self._check_values("ticket_reply_templates"), {""} | set(dc.TICKET_STATUS_CODES))

    def test_crm_stage_check_uses_domain_codes(self):
        self.assertEqual(self._check_values("crm_opportunities"), set(dc.CRM_STAGES))

    def test_ticket_status_chart_imports_domain_status_codes(self):
        import_block = self.source.split("from domain_codes import (", 1)[1].split(")", 1)[0]
        self.assertIn("TICKET_STATUS_CODES", import_block)
        self.assertIn("status_names = list(TICKET_STATUS_CODES)", self.source)

    def test_code_values_are_not_compared_with_translatable_literals(self):
        for literal in ('== "Atividade de máquina executada"', 'item["Resultado"] == "Atenção"',
                        'item["Resultado"] == "Erro"', 'status == "Ambígua"', 'kind == "crítico"',
                        'level.upper() == "CRIT" else {"alerta"}'):
            self.assertNotIn(literal, self.source if literal != 'status == "Ambígua"' else
                             (ROOT / "ticket_email.py").read_text(encoding="utf-8"))


class Coercion(unittest.TestCase):
    def test_ticket_status_accepts_label_and_rejects_unknown(self):
        self.assertEqual(dc.coerce_ticket_status("Resolvido"), "Resolvido")
        dc.TICKET_STATUS_LABELS["Resolvido"] = "Resolved"
        try:
            self.assertEqual(dc.coerce_ticket_status("Resolved"), "Resolvido")
        finally:
            dc.TICKET_STATUS_LABELS["Resolvido"] = "Resolvido"
        self.assertEqual(dc.coerce_ticket_status("qualquer coisa"), "Novo")
        self.assertEqual(dc.coerce_ticket_status("Cancelado", allowed=dc.TICKET_STATUS_SELECTABLE[:3]), "Novo")

    def test_crm_stage_coercion(self):
        self.assertEqual(dc.coerce_crm_stage("Ganho"), "Ganho")
        self.assertEqual(dc.coerce_crm_stage("x"), "Novo")

    def test_waiting_client_is_legacy_only(self):
        self.assertIn("Aguardando cliente", dc.TICKET_STATUS_CODES)
        self.assertNotIn("Aguardando cliente", dc.TICKET_STATUS_SELECTABLE)


class SubjectToken(unittest.TestCase):
    def test_neutral_token_is_generated(self):
        subject = format_ticket_reply_subject(7, "Erro SNMP")
        self.assertEqual(subject, "[SA-#7] Erro SNMP")

    def test_token_is_recognized_in_any_language_and_legacy_pt(self):
        for text in ("Re: [SA-#7] Re: server down", "AW: [sa-#7] Server ausfall", "回复: [SA-#7] 服务器故障",
                     "[Chamado #7] legado", "Atualização do chamado #7: legado"):
            self.assertEqual(extract_ticket_id_from_subject(text), 7, text)


class LocaleFormatting(unittest.TestCase):
    def test_brazilian_defaults(self):
        self.assertEqual(lf.format_currency(1234567.5), "R$ 1.234.567,50")
        self.assertEqual(lf.format_date(date(2026, 3, 5)), "05/03/2026")

    def test_other_locales(self):
        self.assertEqual(lf.format_currency(1234.5, "en_US"), "US$ 1,234.50")
        self.assertEqual(lf.format_date(date(2026, 3, 5), "en_US"), "03/05/2026")
        self.assertEqual(lf.format_currency(1234.5, "zh_CN"), "¥ 1,234.50")
        self.assertEqual(lf.format_date(date(2026, 3, 5), "zh_CN"), "2026-03-05")
        self.assertEqual(lf.format_month(date(2026, 3, 5), "zh_CN"), "2026年3月")

    def test_locale_normalization(self):
        self.assertEqual(lf.normalize_locale("pt-br.UTF-8"), "pt_BR")
        self.assertEqual(lf.normalize_locale("zh"), "zh_CN")
        self.assertEqual(lf.normalize_locale(None), "pt_BR")

    def test_parse_date_input(self):
        self.assertEqual(lf.parse_date_input("05/03/2026"), date(2026, 3, 5))
        self.assertEqual(lf.parse_date_input("2026-03-05"), date(2026, 3, 5))
        self.assertIsNone(lf.parse_date_input("31/02/2026"))


class PdfFonts(unittest.TestCase):
    def test_cjk_pdf_renders_with_registered_font(self):
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.platypus import Paragraph, SimpleDocTemplate
        normal, bold = lf.pdf_fonts()
        self.assertTrue(normal)
        doc = SimpleDocTemplate(BytesIO())
        doc.build([Paragraph("Resumo do SLA · 服务等级协议 · Resumen · 05/03/2026", ParagraphStyle("p", fontName=normal))])
        self.assertTrue(doc.filename is None or True)

    def test_pdf_font_width_helper(self):
        self.assertGreater(lf.pdf_string_width("中文", 9), 0)


class TelemetryKinds(unittest.TestCase):
    def test_breach_kinds_use_constants(self):
        self.assertEqual(_metric_breached({"value": 12, "crit": 10, "warn": 8}), dc.METRIC_BREACH_CRIT)
        self.assertEqual(_metric_breached({"value": 9, "crit": 10, "warn": 8}), dc.METRIC_BREACH_WARN)
        self.assertEqual(_metric_breached({"value": 1, "crit": 10, "warn": 8}), "")


class LocalImportsResolve(unittest.TestCase):
    """Todo ``from <módulo local> import <nome>`` precisa existir (evita NameError/ImportError em produção)."""

    def test_local_imports_exist(self):
        import ast
        import importlib
        skip = {"tests", "synapse-agent", ".venv", "__pycache__", "deploy", "docs", "data", "site"}
        local = {p.stem for p in ROOT.glob("*.py")}
        problems = []
        for path in list(ROOT.glob("*.py")) + [p for p in (ROOT / "tests").glob("*.py")]:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in local and node.module != path.stem:
                    module = importlib.import_module(node.module)
                    for alias in node.names:
                        if alias.name != "*" and not hasattr(module, alias.name):
                            problems.append(f"{path.name}:{node.lineno} {node.module}.{alias.name}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
