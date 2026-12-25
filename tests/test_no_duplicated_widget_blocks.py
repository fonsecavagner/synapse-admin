# Copyright (C) 2026 Synapse Admin Project. AGPL-3.0.
"""Regressão: blocos de widget (com ``key=``) não podem aparecer duplicados.

Um script de conversão automática (expanders lazy) já copiou duas vezes o bloco
do botão ``btn_reissue_{mid}`` em monitoring_ui.py, gerando
``StreamlitDuplicateElementKey`` em tempo de execução. Este teste varre o
código-fonte das telas procurando janelas consecutivas de linhas idênticas
(mesmo conteúdo, indentação diferente, até 40 linhas de distância) que
contenham chamadas de widget com ``key=``.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
UI_FILES = sorted(p for p in ROOT.glob("*_ui.py"))

WIDGET_MARKERS = (
    ".button(",
    ".checkbox(",
    ".toggle(",
    ".selectbox(",
    ".multiselect(",
    ".radio(",
    ".text_input(",
    ".text_area(",
    ".number_input(",
    ".slider(",
    ".select_slider(",
    ".color_picker(",
    ".date_input(",
    ".time_input(",
    ".segmented_control(",
    ".pills(",
    ".chat_input(",
    ".file_uploader(",
    ".download_button(",
    ".data_editor(",
    ".expander(",
    ".popover(",
    ".form(",
    ".form_submit_button(",
    ".link_button(",
    ".page_link(",
    ".tabs(",
    ".menu(",
)


def _widget_windows(path: Path, size: int = 4, max_distance: int = 40):
    raw = path.read_text(encoding="utf-8").split("\n")
    rows = [
        (i, line.strip(), len(line) - len(line.lstrip()))
        for i, line in enumerate(raw)
        if line.strip() and not line.strip().startswith("#")
    ]
    seen: dict[str, list[tuple[tuple[int, ...], int]]] = {}
    hits = []
    for k in range(len(rows) - size + 1):
        window = rows[k:k + size]
        text = "\n".join(r[1] for r in window)
        if "key=" not in text or not any(m in text for m in WIDGET_MARKERS):
            continue
        digest = hashlib.sha1(text.encode("utf-8")).hexdigest()
        indent = tuple(r[2] for r in window)
        for prev_indent, prev_line in seen.get(digest, []):
            if 0 < window[0][0] - prev_line <= max_distance and prev_indent != indent:
                hits.append((prev_line + 1, window[0][0] + 1, window[0][1][:120]))
        seen.setdefault(digest, []).append((indent, window[0][0]))
    return hits


@pytest.mark.parametrize("path", UI_FILES, ids=lambda p: p.name)
def test_no_duplicated_widget_blocks(path: Path) -> None:
    assert UI_FILES, "nenhum arquivo *_ui.py encontrado"
    hits = _widget_windows(path)
    assert not hits, f"blocos de widget duplicados em {path.name}: {hits[:5]}"


def test_detector_catches_known_regression(tmp_path: Path) -> None:
    sample = tmp_path / "amostra_ui.py"
    body = """\
    for item in items:
        if is_admin_user:
            kc2 = st.columns(2)
            if kc2[0].button("Revogar", key=f"btn_revoke_{mid}"):
                pass
            if kc2.button("Refazer", key=f"btn_reissue_{mid}"):
                do_it()
                st.rerun()
        if kc2.button("Refazer", key=f"btn_reissue_{mid}"):
            do_it()
            st.rerun()
    done()
    """
    sample.write_text(body, encoding="utf-8")
    assert _widget_windows(sample, size=3)
