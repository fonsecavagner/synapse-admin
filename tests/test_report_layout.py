# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from report_layout import report_column_widths

HEADERS = ["ID", "Máquina", "Data", "Início", "Fim", "Descrição da Atividade"]
ROWS = [
    ["ID0002", "S04 KVM", "26/11/2026", "18:00", "22:40", "Servidor criado s44-kpmg. Contas: leandroar, leanblahn, mouts. Contas criadas com senha."],
    ["ID0007", "S32 KVM", "02/12/2026", "11:50", "12:50", "Recuperação do SSD da vm s39-mds após desligamento por falta de energia."],
]
AVAILABLE = 763.28  # A4 landscape minus 12 mm margins on both sides


def test_activity_columns_are_compact_and_fill_the_page():
    widths = report_column_widths(HEADERS, ROWS, AVAILABLE)
    assert abs(sum(widths) - AVAILABLE) < 1
    id_w, machine_w, date_w, start_w, end_w, description_w = widths
    assert id_w < 40 and date_w < 60 and start_w < 40 and end_w < 40
    assert description_w > machine_w > 0
    assert description_w > sum(widths[:5]) / 5


def test_tight_columns_do_not_exceed_available_width():
    headers = ["ID", "Data", "Descrição da Atividade", "Observações do técnico", "Notas internas longas"]
    rows = [["ID0001", "01/12/2026", "Texto " * 200, "Mais texto " * 100, "Outro " * 100]]
    widths = report_column_widths(headers, rows, AVAILABLE)
    assert abs(sum(widths) - AVAILABLE) < 1
    assert all(width > 0 for width in widths)


def test_empty_table_uses_header_widths():
    widths = report_column_widths(["Status", "Quantidade"], [], AVAILABLE)
    assert abs(sum(widths) - AVAILABLE) < 1
    assert widths[1] > widths[0]
