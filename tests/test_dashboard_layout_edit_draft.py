"""Regressão: no modo "Editar layout" a grade guarda o rascunho no navegador e
só envia ao Python no fim da interação; nada é gravado no banco por movimento.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_grid_component_keeps_local_layout_draft():
    js = _read("dashboard_components.py")
    assert "synapse-dashboard-layout:" in js
    assert 'data.dashboard_key' in js
    assert "clearStoredDraft()" in js
    # nunca envia o rascunho no meio de um arrasto/redimensionamento
    assert "if (activeInteraction) { markDirty(); return; }" in js


def test_client_dashboard_passes_dashboard_key_and_pauses_refresh_while_editing():
    src = _read("client_dashboard_ui.py")
    assert '"dashboard_key": f"client_dashboard_grid_{client_id}"' in src
    assert "if (refresh_seconds and not editing_layout) else None" in src


def test_custom_dashboard_grid_passes_key_and_does_not_rerun_on_drag():
    src = _read("monitoring_ui.py")
    assert '"dashboard_key": f"dashboard_grid_{did}_edit"' in src
    block = src.split('_save_dashboard_draft_changes({"layout": new_layout})', 1)[1]
    assert 'active_page["layout_json"] = new_layout' in block[:400]
    assert block[:400].count("st.rerun()") == 0
    mblock = src.split('_save_dashboard_draft_changes({"markers": saved_markers})', 1)[1]
    assert 'active_page["markers_json"] = saved_markers' in mblock[:200]
    assert mblock[:200].count("st.rerun()") == 0


def test_grid_has_no_auto_arrange_or_draft_buttons():
    js = _read("dashboard_components.py")
    assert "Auto-organizar" not in js
    assert "Guardar rascunho" not in js
    assert "compactLayout" not in js


def test_fullscreen_iframe_rules_do_not_hide_ancestors():
    # ":has(iframe)" casava com todos os ancestrais e escondia a página ao sair.
    for name in ("app.py", "monitoring_ui.py"):
        src = _read(name)
        assert '[data-testid="stLayoutWrapper"]:has(iframe[title="Controle de tela cheia"])' not in src
        assert ':has(> iframe[title="Controle de tela cheia"])' in src
