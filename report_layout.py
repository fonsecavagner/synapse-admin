# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Content-aware column widths for report (PDF) tables."""

from reportlab.pdfbase.pdfmetrics import stringWidth as _pdf_string_width

from locale_format import pdf_fonts


def _pdf_font_name(bold: bool) -> str:
    """Fonte do PDF (TrueType com glifos CJK quando disponível; senão Helvetica)."""
    return pdf_fonts()[1 if bold else 0]


def report_column_widths(headers, rows, available, font_size=7, padding=8, min_width=36, max_share=0.4):
    """Size PDF table columns from their content and give the remaining space to long text columns.

    Each column starts at the width of its longest single word (header included), so short
    fields such as ID, date and time stay compact. Space left over is distributed in
    proportion to how much each column is referenced by the data, which widens long
    descriptive columns the most. Columns never fall below ``min_width`` or the space
    needed to render the header without breaking it.
    """
    headers = list(headers)
    count = len(headers)
    if count == 0:
        return []
    normalized_rows = [list(row) + [""] * max(0, count - len(row)) for row in (rows or [])]

    def longest_word(text):
        words = str(text or "").split()
        return max((_pdf_string_width(word, _pdf_font_name(False), font_size) for word in words), default=0.0)

    minimums, reference, weight = [], [], []
    for index, head in enumerate(headers):
        header_width = _pdf_string_width(str(head), _pdf_font_name(True), font_size)
        floor = max(min_width, header_width + padding + 2)
        values = [row[index] if index < len(row) else "" for row in normalized_rows]
        word_floor = max([longest_word(value) for value in values[:400]] + [0.0]) + padding
        longest_text = max([_pdf_string_width(str(value or ""), _pdf_font_name(False), font_size) for value in values[:400]] + [0.0]) + padding
        minimums.append(max(floor, min(word_floor, floor * 3)))
        reference.append(max(minimums[-1], longest_text))
        weight.append(sum(len(str(value or "")) for value in values[:400]))
    reference = [min(ref, available * max_share) for ref in reference]

    def weights_of(columns):
        return [max(0.05, columns[index] - minimums[index] + len(headers[index])) for index in range(count)]

    # Shrink over-wide columns proportionally until everything fits.
    widths = reference
    guard = 0
    while sum(widths) > available and guard < 50:
        guard += 1
        excess = sum(widths) - available
        weights = weights_of(widths)
        total_weight = sum(weights)
        widths = [max(minimums[i], w - excess * weights[i] / total_weight) for i, w in enumerate(widths)]
        if sum(widths) <= available + 0.01 or all(abs(w - m) < 0.01 for w, m in zip(widths, minimums)):
            break
    if sum(minimums) > available:
        widths = [w * available / sum(minimums) for w in minimums]
    else:
        # Give the remaining space to the longest-text columns.
        remaining = available - sum(widths)
        if remaining > 0.01:
            content_weights = [weight[i] if reference[i] > minimums[i] + 1 else 0.0 for i in range(count)]
            if sum(content_weights) <= 0:
                content_weights = weights_of(widths)
            total_weight = sum(content_weights) or count
            widths = [w + remaining * (content_weights[i] / total_weight) for i, w in enumerate(widths)]
    return widths




def pdf_page_footer(canvas, doc, page_width, margin=12 * 2.8346456692913385, font_size=8):
    """Rodapé padrão dos PDFs: "Página N" alinhado à direita (``margin`` em pontos)."""
    from reportlab.lib import colors

    canvas.saveState()
    canvas.setFont(_pdf_font_name(False), font_size)
    canvas.setFillColor(colors.HexColor("#52606d"))
    canvas.drawRightString(page_width - margin, 7 * 2.8346456692913385, f"Página {doc.page}")
    canvas.restoreState()
