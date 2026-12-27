# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regressão do gerador de PDF (LayoutError "too large on page N" com muitos registros)."""

import ast
import json
import subprocess
import sys
import textwrap
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app.py"
_KEEP = {
    "build_report_artifacts",
    "_report_escape",
    "_report_bar_chart",
    "PagedTable",
    "pdf_cell_limits",
    "_pdf_clip",
    "CachedParagraph",
}
_HEAD = textwrap.dedent(
    """
    from io import BytesIO
    from datetime import datetime
    import html as html_lib
    import math
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.graphics.shapes import Drawing, Line, Rect, String
    from reportlab.platypus import Flowable, Image as ReportImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from report_layout import report_column_widths
    from locale_format import pdf_fonts
    """
)


def _pdf_builder():
    """Extrai as funções do gerador de PDF de app.py (que executa Streamlit no import)."""
    src = APP.read_text(encoding="utf-8")
    tree = ast.parse(src)
    parts = [
        ast.get_source_segment(src, node)
        for node in tree.body
        if (isinstance(node, ast.FunctionDef) and node.name in _KEEP)
        or (isinstance(node, ast.ClassDef) and node.name in _KEEP)
    ]
    ns: dict = {}
    exec(compile(_HEAD + "\n\n".join(parts), "<pdf-builder>", "exec"), ns)
    return ns["build_report_artifacts"], ns


def _audit_rows(count: int) -> list[list[str]]:
    rows = []
    for index in range(count):
        details = {"ip": f"10.0.0.{index % 250}", "campo": "valor " * (index % 7)}
        rows.append([
            f"{index + 1}",
            f"2026-12-{(index % 28) + 1:02d}T{(index * 7) % 24:02d}:{index % 60:02d}:00",
            "vagner",
            "LOGIN_SUCCESS" if index % 3 else "EXPORT_AUDIT_PDF",
            "ticket" if index % 2 else "monitor_host",
            str(1000 + index),
            json.dumps(details, ensure_ascii=False),
        ])
    return rows


HEADERS = ["ID", "Data e hora", "Usuário", "Ação", "Entidade", "ID da entidade", "Detalhes"]


def test_large_audit_pdf_builds_without_layout_error():
    build, ns = _pdf_builder()
    rows = _audit_rows(600)
    data = build(
        "Relatório de auditoria",
        ["Eventos incluídos: 600"],
        [{"title": "Registros de auditoria", "headers": HEADERS, "rows": rows}],
        "Synapse Admin",
    )
    assert data[:4] == b"%PDF"
    assert len(data) > 10_000
    assert ns["PagedTable"] is not None


def test_giant_cell_is_clipped_and_pdf_still_builds():
    build, ns = _pdf_builder()
    rows = _audit_rows(40)
    rows[3][6] = "x" * 40000
    rows[20][1] = "data inválida sem formatação e sem espaços para quebrar " * 40
    data = build("R", [], [{"title": "T", "headers": HEADERS, "rows": rows}])
    assert data[:4] == b"%PDF"
    clip = ns["_pdf_clip"]("a" * 5000, 200)
    assert len(clip) < 400 and "4800" in clip


def test_empty_and_single_row_sections_build():
    build, _ = _pdf_builder()
    assert build("Vazio", [], [{"title": "X", "headers": ["A", "B"], "rows": []}])[:4] == b"%PDF"
    single = build("Um", [], [{"title": "X", "headers": ["A"], "rows": [["único"]]}])
    assert single[:4] == b"%PDF"


def test_pdf_generation_is_fast_for_thousands_of_rows():
    script = textwrap.dedent(
        f"""
        import sys, time
        sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})
        from test_report_pdf import _pdf_builder, _audit_rows, HEADERS
        build, _ = _pdf_builder()
        rows = _audit_rows(2500)
        t0 = time.time()
        data = build("A", [], [{{"title": "T", "headers": HEADERS, "rows": rows}}])
        elapsed = time.time() - t0
        assert data[:4] == b"%PDF"
        assert elapsed < 60, elapsed
        print("ok", round(elapsed, 1))
        """
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.startswith("ok")
