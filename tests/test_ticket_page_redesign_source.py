# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""1.6.21 · Garantias de código da tela de Chamados redesenhada (sem migração)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "app.py").read_text(encoding="utf-8")
START = APP.index('st.radio("Situação"')
TICKETS = APP[START - 3000: APP.index("def ", APP.index("Histórico completo"))]


def test_single_queue_radio_replaces_status_multiselect():
    assert APP.count('st.radio("Situação"') == 1
    assert 'st.multiselect("Status"' not in TICKETS


def test_client_filter_is_saved_per_user():
    assert "ticket_user_preferences" in APP
    assert "ON CONFLICT(user_id) DO UPDATE SET client_filter" in APP
    assert "CREATE TABLE IF NOT EXISTS ticket_user_preferences" in APP
    assert "_ticket_client_keep" in APP and "_ticket_queue_keep" in APP


def test_pagination_only_when_more_than_one_page():
    assert re.search(r"if page_count\s*>\s*1", TICKETS) or "page_count > 1" in APP


def test_table_rendered_only_without_open_ticket_and_rerun_after_selection():
    assert 'st.session_state["ticket_open_id"] = opened_ticket_id\n' in APP
    assert re.search(r'st\.session_state\["ticket_open_id"\] = opened_ticket_id\s*\n\s*#[^\n]*\n\s*st\.rerun\(scope="fragment"\)', APP)


def test_back_to_list_releases_lock():
    idx = APP.index('if st.button("← Voltar à lista"')
    block = APP[idx: idx + 600]
    assert "release_ui_record_lock" in block
    assert "clear_ticket_selection" in block


def test_three_colored_write_tabs_with_own_buttons():
    assert '"reply": "✉ Responder ao cliente"' in APP
    assert '"note": "🔒 Nota interna"' in APP
    assert '"activity": "⏱ Atividade"' in APP
    assert "st-key-ticket_tab_reply_" in APP and "st-key-ticket_tab_note_" in APP and "st-key-ticket_tab_activity_" in APP
    assert 'Enviar e-mail para {reply_recipient}' in APP
    assert "Salvar nota (não envia ao cliente)" in APP
    assert '"Registrar atividade"' in APP


def test_only_one_client_notification_checkbox_default_false():
    assert APP.count("Notificar o cliente sobre esta atividade") == 1
    checkbox_line = APP[APP.index("Notificar o cliente sobre esta atividade"):][:400]
    assert "value=True" not in checkbox_line
    assert "Desmarcada por padrão" in checkbox_line
    assert "Notificar também o cliente" not in TICKETS
    assert 'placeholder="Selecione os canais"' in APP


def test_activity_time_is_optional_by_default():
    assert 'list(TIME_MODE_OPTIONS)' in APP
    assert 'value=None' in APP
    assert "Hora de início (opcional)" in APP or "Hora de início/fim (opcional)" in APP or "(opcional)" in APP


def test_classification_rendered_as_one_line_with_dialog():
    assert '@st.dialog("Alterar classificação do chamado"' in APP
    assert 'action_col.button("Alterar" if saved_label else "Classificar"' in APP
    assert "classification_grid(" in APP
    assert "Campos adicionais" not in TICKETS


def test_timeline_opening_uses_short_reference_and_badges():
    assert "E-mail de abertura (ver descrição acima)" in APP
    assert "TIMELINE_KIND_LABELS" in APP and "split_signature(" in APP
    assert "Mostrar assinatura de e-mail" in APP
    assert 'ATTACHMENT_SCOPE_DISPLAY = {"client": "Vai ao cliente", "received": "📥 Recebido do cliente", "internal": "🔒 Interno"}' in APP


def test_portuguese_uploader_labels_and_no_technical_texts():
    assert 'content:"Escolher arquivos"' in APP
    assert 'content:"Arraste o arquivo aqui ou use o botão ao lado"' in APP
    assert "blob SHA-256" not in TICKETS
    assert "Aguardando aprovação ainda não existem" not in APP


def test_dialog_and_pills_follow_theme():
    assert '[data-testid="stDialog"] section[role="dialog"]' in APP
    assert '[data-testid="stButtonGroup"] button[aria-pressed="true"]' in APP
    assert '[data-testid="stFileUploaderDropzone"] button::after' in APP


def test_same_user_lock_can_be_resumed_after_reload():
    idx = APP.index("def acquire_ui_record_lock")
    block = APP[idx: idx + 2500]
    assert 'str(result.get("owner_user_id") or "") == str(user.get("id"))' in block
    assert "release_record_lock" in block


def test_attachments_have_scope_column_without_alter_table_migration():
    assert "scope TEXT NOT NULL DEFAULT 'internal' CHECK(scope IN ('client','internal','received'))" in APP
    # Bancos antigos: a migração do CHECK (sem ALTER TABLE no app) fica no módulo de anexos.
    assert "CHECK (scope IN ('client','internal','received'))" in (ROOT / "ticket_attachments.py").read_text(encoding="utf-8")
    assert "ALTER TABLE ticket_attachments" not in APP
    assert 'persist_attachment(conn, tid, item, current_user()["username"], scope="client")' in APP


def test_stopwatch_fragment_exists():
    assert '@st.fragment(run_every=1)' in APP
    assert "def _ticket_stopwatch_fragment(" in APP
    assert '"Iniciar"' in APP and '"Pausar e usar"' in APP


def test_classification_dialog_closes_on_cancel():
    idx = APP.index('key=f"ticket_class_cancel_{ticket_id}"')
    assert re.search(r"if cancel_clicked:\s*\n\s*#[^\n]*\n\s*st\.rerun\(\)", APP[idx: idx + 400])


def test_email_bodies_are_rendered_as_plain_text():
    import html as html_lib

    start = APP.index("def _plain_ticket_text")
    namespace = {"re": re, "html_lib": html_lib}
    exec(APP[start: APP.index("def render_ticket_classification", start)], namespace)
    clean = namespace["_plain_ticket_text"]
    assert clean("<p>Olá,</p><p>Servidor <b>SRV01</b><br>lento</p>") == "Olá,\nServidor SRV01\nlento"
    assert clean("Assunto: Atualização #2\\nTexto") == "Assunto: Atualização #2\nTexto"
    assert 'st.write(_plain_ticket_text(ticket["description"])' in APP
    assert 'description_text = _plain_ticket_text(event["description"])' in APP


def test_timeline_kind_pills_avoid_default_and_session_state_conflict():
    assert "default=None if seeded else list(available_kinds)" in APP
    assert 'st.session_state[kinds_key] = list(available_kinds)' not in APP


def test_activity_notice_defaults_to_email_of_opening_requester():
    assert 'client_channels_selected_default = ["E-mail"]' in APP
    assert '"E-mail de resposta ao cliente"' in APP
    assert '"E-mail cadastrado do cliente"' not in APP
    assert '· abertura do chamado' in APP
    idx = APP.index('selectbox("E-mail de resposta ao cliente"')
    assert "index=0" in APP[idx: idx + 200]


def test_image_attachments_have_preview_button_verified_by_magic_bytes():

    start = APP.index("IMAGE_PREVIEW_MIMES = frozenset(")
    namespace = {}
    exec(APP[start: APP.index("def notify_client_ticket_activity", start)], namespace)
    check = namespace["attachment_is_previewable_image"]
    assert check("image/png", "a.png", b"\x89PNG\r\n\x1a\nrest")
    assert check("image/jpeg", "a.jpg", b"\xff\xd8\xff\xe0")
    assert check("image/webp", "a.webp", b"RIFF\x00\x00\x00\x00WEBPVP8 ")
    assert not check("image/svg+xml", "a.svg")
    assert not check("image/png", "a.png", b"<html>")
    assert not check("application/pdf", "a.pdf", b"%PDF")
    assert APP.count('"Ocultar imagem" if') >= 2


def test_save_situation_reads_every_column_it_uses_and_reports_failures():
    start = APP.index("if save_situation:")
    block = APP[start: APP.index("info_cols = st.columns(2)", start)]
    select = block[block.index("SELECT client_id,machine_id,status,priority,assigned_to,resolved_at,is_archived FROM tickets"):]
    used = set(re.findall(r'fresh\["([a-z_]+)"\]', block))
    columns = set(re.split(r"[,\s]+", select.split(" FROM tickets")[0].replace("SELECT ", "").strip()))
    assert used <= columns, f"colunas usadas sem SELECT: {used - columns}"
    assert "traceback.print_exc()" in block and "A situação não foi salva" in block
    assert "st.stop()" not in block, "validações devem rodar fora da transação de gravação"


def test_page_number_widget_does_not_pass_value_when_session_state_exists():
    from pagination_state import page_input_value

    assert page_input_value({}, "k", 3) == {"value": 3}
    assert page_input_value({"k": 2}, "k", 3) == {}
    assert 'key="view_access_page_number",\n                    **page_input_value(' in APP


def test_timeline_filters_use_the_badge_colors():
    assert "TIMELINE_COLORS = {" in APP and '"Claro": {' in APP
    assert "timeline_color_vars(mode)" in APP
    for kind in ("client", "recv", "internal", "system"):
        assert f"var(--tl-{kind}-fg)" in APP and f"var(--tl-{kind}-bd)" in APP
    styles = APP[APP.index("def timeline_filter_styles"): APP.index("def merge_tickets")]
    assert "st-key-ticket_timeline_kinds_" in styles and 'aria-pressed=\\"true\\"' in styles
    assert "timeline_filter_styles(tid, available_kinds)" in APP
    assert "st.markdown(TIMELINE_LEGEND_HTML, unsafe_allow_html=True)" in APP
    for label in ("syn-badge-client'>Enviado ao cliente", "syn-badge-recv'>Recebido", "syn-badge-internal'>🔒 Interno", "syn-badge-system'>Sistema"):
        assert label in APP


def test_timeline_color_vars_use_css_hyphen_names():
    import ast

    source = APP[APP.index("def timeline_color_vars"): APP.index("st.set_page_config")]
    source = source[: source.index('st.set_page_config')] if "st.set_page_config" in source else source
    func = source
    namespace = {"TIMELINE_COLORS": {}}
    tree = ast.parse(func)
    exec(compile(tree, "<app>", "exec"), namespace)  # type: ignore[arg-type]
    app_namespace = {}
    colors_src = APP[APP.index("TIMELINE_COLORS = {"): APP.index("def timeline_color_vars")]
    exec(colors_src, app_namespace)
    namespace["TIMELINE_COLORS"] = app_namespace["TIMELINE_COLORS"]
    out = namespace["timeline_color_vars"]("Escuro")
    assert "--tl-recv-sel-fg:" in out and "--tl-client-bd:" in out
    assert "_" not in out.split(":")[0] and "sel_fg" not in out
