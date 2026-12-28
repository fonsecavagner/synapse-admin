# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""O tema nativo do Streamlit (⋮ > Theme: System/Light/Dark) pode divergir do tema do
perfil. Menu ⋮, tooltips, toasts, spinner e barra de ferramentas de elemento do Streamlit
usam cores claras fixas, enquanto o texto herda a paleta do perfil (branco sobre branco no
modo Escuro). Estes testes garantem que o CSS do tema cubra esse chrome nativo."""

from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app.py"


def _theme_css() -> str:
    source = APP.read_text(encoding="utf-8")
    start = source.index("def apply_interface_theme(mode, palette_name):")
    end = source.index("st.markdown(css, unsafe_allow_html=True)", start)
    return source[start:end]


def test_streamlit_native_theme_variables_follow_profile_palette():
    css = _theme_css()
    assert ":root, html:root, body, .stApp {{ --background-color:var(--syn-bg) !important;" in css
    assert "--secondary-background-color:var(--syn-surface) !important;" in css
    assert "--text-color:var(--syn-text) !important;" in css
    assert "--primary-color:var(--syn-accent) !important;" in css


def test_native_streamlit_chrome_uses_profile_palette():
    css = _theme_css()
    for selector in (
        '[data-testid="stMainMenuPopover"]',
        '[data-testid="stElementToolbarButtonContainer"]',
        '[data-testid="stTooltipContent"]',
        '[role="tooltip"]',
        '[data-testid="stToast"]',
        '[data-testid="stStatusWidget"]',
        '[data-testid="stSpinner"]',
        '[data-testid="stCode"]',
    ):
        assert selector in css, selector
    assert '[data-testid="stMainMenuPopover"] [role="menuitem"]:hover' in css
    assert '[data-testid="stElementToolbarButton"] :is(svg,span)' in css


def test_tooltip_text_rules_do_not_erase_tooltip_background():
    css = _theme_css()
    tooltip_text_rules = [
        line for line in css.splitlines()
        if '[data-testid="stTooltipContent"] :is(' in line or '[role="tooltip"] :is(' in line
    ]
    assert tooltip_text_rules
    # Fundo transparente !important depois do fundo da paleta deixava o tooltip sem cor.
    assert all("background-color:transparent !important" not in line for line in tooltip_text_rules)


def test_plotly_charts_do_not_use_streamlit_theme_override():
    """st.plotly_chart(theme="streamlit") pinta eixos/rótulos com o tema do Streamlit; os
    gráficos usam a paleta do perfil via layout (theme=None)."""
    root = Path(__file__).resolve().parents[1]
    for name in ("app.py", "monitoring_ui.py", "monitoring_ops_ui.py"):
        source = (root / name).read_text(encoding="utf-8")
        calls = [line for line in source.splitlines() if "st.plotly_chart(" in line]
        assert calls, name
        assert all("theme=None" in line for line in calls), name
