import os
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet
from streamlit.testing.v1 import AppTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mfa import totp_code
import ticket_email
import ticket_notifications
import finance_integrations
from record_locks import acquire_record_lock, release_record_lock

telegram_calls = []
ticket_notifications.send_telegram_message = lambda token, chat_id, text, **kwargs: telegram_calls.append((token, chat_id, text))
email_calls = []
finance_integrations.send_configured_email = lambda config, recipient, subject, body: email_calls.append((recipient, subject, body))
imap_test_calls = []
ticket_email.test_mailbox_connection = lambda config, timeout=15: imap_test_calls.append((dict(config), timeout))


def find_widget(at, collection, label=None, key=None):
    for element in getattr(at, collection):
        if (label is None or getattr(element, "label", None) == label) and (key is None or getattr(element, "key", None) == key):
            return element
    raise AssertionError(f"Widget não encontrado: {collection=} {label=} {key=}")


def click_form(at, label, form_id):
    for element in at.form_submit_button:
        if getattr(element, "label", None) == label and getattr(element, "form_id", None) == form_id:
            element.click().run()
            return
    raise AssertionError(f"Botão de formulário ausente: {label=} {form_id=}")


with tempfile.TemporaryDirectory(prefix="synapse_ticket_ui_") as temp_dir:
    db_path = str(Path(temp_dir) / "temporary.sqlite3")
    os.environ["DATABASE_PATH"] = db_path
    os.environ["APP_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
    os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "ticketadmin"
    os.environ["ADMIN_PASSWORD"] = "Temporary-Ticket-Admin-123!"
    os.environ["SYNAPSE_DISABLE_INLINE_TICKET_WORKER"] = "1"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE clients(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,company TEXT DEFAULT '',email TEXT DEFAULT '',phone TEXT DEFAULT '',notes TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)")
        conn.execute("INSERT INTO clients(name,company,notes,created_at) VALUES('Cliente legado','Legado S.A.','preservar','2025-01-01')")
        conn.execute("""CREATE TABLE tickets(id INTEGER PRIMARY KEY AUTOINCREMENT,client_id INTEGER,machine_id INTEGER,requester_name TEXT NOT NULL DEFAULT '',requester_email TEXT NOT NULL DEFAULT '',subject TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'Novo',priority TEXT NOT NULL DEFAULT 'Normal',source TEXT NOT NULL DEFAULT 'Manual',assigned_to INTEGER,activity_id INTEGER,created_by TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,resolved_at TEXT NOT NULL DEFAULT '')""")
        conn.execute("INSERT INTO tickets(client_id,subject,status,created_at,updated_at) VALUES(1,'Chamado legado de migração','Fechado','2025-01-01','2025-01-01')")
        conn.execute("CREATE TABLE ticket_history(id INTEGER PRIMARY KEY AUTOINCREMENT,ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,event_type TEXT NOT NULL,old_value TEXT NOT NULL DEFAULT '',new_value TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)")
        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(1,'Legado','','preservado','system','2025-01-01')")
        conn.execute("CREATE TABLE ticket_email_messages(id INTEGER PRIMARY KEY AUTOINCREMENT,mailbox_key TEXT NOT NULL,message_id TEXT NOT NULL,ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,received_at TEXT NOT NULL,UNIQUE(mailbox_key,message_id))")
        conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES('legacy','<legacy@example.test>',1,'2025-01-01')")
    app_path = str(Path(__file__).resolve().parents[1] / "app.py")
    at = AppTest.from_file(app_path, default_timeout=30).run()
    assert not at.exception, f"Inicialização: {at.exception}"
    find_widget(at, "text_input", "Usuário").set_value("ticketadmin")
    find_widget(at, "text_input", "Senha").set_value("Temporary-Ticket-Admin-123!")
    find_widget(at, "form_submit_button", "Entrar").click().run()
    assert not at.exception, f"Solicitação de MFA: {at.exception}"
    assert at.image, "A tela de cadastro MFA não apresentou QR code."
    assert "QR code TOTP" in at.image[0].captions[0]
    secret = at.session_state.get("pending_mfa_secret")
    assert secret
    find_widget(at, "text_input", "Código do autenticador").set_value(totp_code(secret))
    find_widget(at, "form_submit_button", "Ativar MFA e entrar").click().run()
    assert not at.exception, f"Ativação MFA: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        mfa_state = conn.execute("SELECT mfa_enabled,mfa_exempt FROM users WHERE username='ticketadmin'").fetchone()
        assert mfa_state == (1, 0), f"MFA deve ficar ativo sem exceção por padrão: {mfa_state}"
    find_widget(at, "button", "Já guardei os códigos; continuar").click().run()
    assert not at.exception
    assert not any(element.label == "↳ Máquinas" for element in at.button), "Submenus devem iniciar recolhidos."
    find_widget(at, "button", key="toggle_group_Visualizar").click().run()
    assert not at.exception, f"Expandir submenu Visualizar: {at.exception}"
    assert any(element.label == "↳ Máquinas" for element in at.button)
    find_widget(at, "button", key="toggle_group_Visualizar").click().run()
    assert not any(element.label == "↳ Máquinas" for element in at.button)
    find_widget(at, "button", key="toggle_group_Visualizar").click().run()
    assert any(element.label == "↳ Máquinas" for element in at.button)
    with sqlite3.connect(db_path) as conn:
        client_id = conn.execute("SELECT id FROM clients WHERE name='Cliente legado'").fetchone()[0]
        conn.execute("UPDATE clients SET email='cliente@example.test',ticket_notify_channels='[\"E-mail\",\"Telegram\"]',ticket_telegram_chat_id='-200200' WHERE id=?", (client_id,))
        machine_id = conn.execute("INSERT INTO machines(client_id,client_machine_number,name,created_at) VALUES(?,1,'Servidor temporário','2026-01-01')", (client_id,)).lastrowid
        other_client_id = conn.execute("INSERT INTO clients(name,company,created_at) VALUES('Outro cliente teste','Outra Empresa','2026-01-01')").lastrowid
        other_machine_id = conn.execute("INSERT INTO machines(client_id,client_machine_number,name,created_at) VALUES(?,1,'Outra máquina de teste','2026-01-01')", (other_client_id,)).lastrowid
        conn.execute("UPDATE clients SET client_domains=? WHERE id=?", ('["cliente.example"]', client_id))
        client_columns = {row[1] for row in conn.execute("PRAGMA table_info(clients)")}
        ticket_columns = {row[1] for row in conn.execute("PRAGMA table_info(tickets)")}
        assert "client_domains" in client_columns
        assert {"categorization", "categorization_note"}.issubset(ticket_columns)
        assert conn.execute("SELECT notes FROM clients WHERE id=?", (client_id,)).fetchone()[0] == "preservar"
        assigned_user_id = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,can_access_tickets,telegram_chat_id,module_permissions,created_at) VALUES('ticketoperator','Responsável de teste','operator','unused-test-hash',1,1,'-1007654321','{\"tickets\":\"edit\"}','2026-12-10')").lastrowid
    at.session_state["current_page"] = "Configuração do Telegram"
    at.run()
    assert not at.exception, f"Renderização da configuração Telegram: {at.exception}"
    find_widget(at, "text_input", "Nome único da configuração").set_value("Suporte interno")
    find_widget(at, "text_input", "Token do bot").set_value("123456789:" + "A" * 35)
    find_widget(at, "text_input", "ID numérico do chat ou grupo").set_value("-10012345")
    find_widget(at, "form_submit_button", "Salvar nova configuração").click().run()
    assert not at.exception, f"Salvar configuração Telegram: {at.exception}"
    assert telegram_calls == [], "Salvar configuração não deve enviar mensagem."
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT setting_key,value_encrypted FROM integration_settings WHERE setting_key LIKE 'ticket_telegram:%'").fetchone()
        assert row and row[0].startswith("ticket_telegram:")
        decoded = Fernet(os.environ["APP_ENCRYPTION_KEY"].encode()).decrypt(bytes(row[1])).decode()
        assert "123456789:" + "A" * 35 in decoded
        assert "-10012345" in decoded and "Suporte interno" in decoded
    at.session_state["current_page"] = "Chamados"
    at.run()
    assert not at.exception, f"Renderização da rota: {at.exception}"
    client_select = find_widget(at, "selectbox", key="new_ticket_client")
    client_option = next(option for option in client_select.options if f"(#{client_id})" in option)
    client_select.set_value(client_option)
    at.run()
    find_widget(at, "text_input", "Assunto *").set_value("Falha sintética")
    find_widget(at, "text_area", "Descrição").set_value("Chamado temporário para teste.")
    find_widget(at, "button", "Criar chamado").click().run()
    assert not at.exception, f"Criação do chamado: {at.exception}"
    assert len(telegram_calls) == 1 and "Abertura" in telegram_calls[0][2]
    assert "Chamado: #" in telegram_calls[0][2]
    assert "Chamado temporário para teste" not in telegram_calls[0][2]
    with sqlite3.connect(db_path) as conn:
        ticket_id = conn.execute("SELECT id FROM tickets ORDER BY id DESC LIMIT 1").fetchone()[0]
        created = conn.execute("SELECT client_id,subject,source,categorization,status FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        assert created == (client_id, "Falha sintética", "Manual", "Manual", "Novo"), created
        assert conn.execute("SELECT COUNT(*) FROM ticket_history WHERE ticket_id=?", (ticket_id,)).fetchone()[0] == 1
    find_widget(at, "button", key=f"open_edit_ticket_{ticket_id}").click().run()
    assert not at.exception, f"Adquirir lock global do chamado: {at.exception}"
    find_widget(at, "selectbox", key=f"ticket_status_{ticket_id}").set_value("Em triagem")
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Atualização de status: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0] == "Em triagem"
        assert conn.execute("SELECT COUNT(*) FROM ticket_history WHERE ticket_id=?", (ticket_id,)).fetchone()[0] == 2
    assert len(telegram_calls) == 1, "Mera mudança para triagem não deve notificar a equipe."
    assignee_options = find_widget(at, "selectbox", key=f"ticket_assignee_{ticket_id}").options
    assignee_label = next(option for option in assignee_options if "Responsável de teste" in option)
    find_widget(at, "selectbox", key=f"ticket_assignee_{ticket_id}").set_value(assignee_label)
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Atribuir chamado e notificar grupo do responsável: {at.exception}"
    assert len(telegram_calls) == 3, telegram_calls
    assert telegram_calls[-2][1] == "-10012345", "A notificação interna deve continuar no chat global."
    assert telegram_calls[-1][1] == "-1007654321", "A atribuição deve avisar o chat configurado na conta responsável."
    with sqlite3.connect(db_path) as conn:
        dispatch_audit = conn.execute("SELECT details FROM audit_logs WHERE action='TICKET_NOTIFICATION_DISPATCH' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(ticket_id),)).fetchone()
        assert dispatch_audit and json.loads(dispatch_audit[0])["assignee_telegram_sent"] is True
        assert "-1007654321" not in dispatch_audit[0], "O destino Telegram não deve ser copiado para a auditoria."
    find_widget(at, "selectbox", key=f"ticket_priority_{ticket_id}").set_value("Alta")
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Atualização isolada de prioridade: {at.exception}"
    assert len(telegram_calls) == 3, "Mera mudança de prioridade não deve notificar a equipe."
    find_widget(at, "selectbox", key=f"ticket_status_{ticket_id}").set_value("Fechado")
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Fechamento do chamado: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0] == "Fechado"
        assert conn.execute("SELECT COUNT(*) FROM ticket_history WHERE ticket_id=?", (ticket_id,)).fetchone()[0] == 5
    assert len(telegram_calls) == 4 and "Fechamento" in telegram_calls[3][2]
    at.session_state[f"ticket_status_{ticket_id}"] = "Em andamento"
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Validação sem justificativa: {at.exception}"
    assert any("justificativa" in element.value.lower() for element in at.error), "Correção terminal sem justificativa deve ser bloqueada."
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0] == "Fechado"
    find_widget(at, "text_area", key=f"ticket_status_correction_reason_{ticket_id}").set_value("Operador encerrou o chamado antes da conclusão; reaberto para correção.")
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Correção administrativa do chamado fechado: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status,resolved_at FROM tickets WHERE id=?", (ticket_id,)).fetchone() == ("Em andamento", "")
        correction = conn.execute("SELECT details FROM audit_logs WHERE action='CORRECT_TICKET_STATUS' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(ticket_id),)).fetchone()
        assert correction, "Correção deve ter evento de auditoria próprio."
        correction_details = json.loads(correction[0])
        assert correction_details["previous"]["status"] == "Fechado"
        assert correction_details["new"]["status"] == "Em andamento"
        assert "Operador encerrou" in correction_details["reason"]
        history_correction = conn.execute("SELECT old_value,new_value,actor FROM ticket_history WHERE ticket_id=? AND event_type='Correção administrativa de status'", (ticket_id,)).fetchone()
        assert history_correction == ("Fechado", "Em andamento", "ticketadmin")
    assert len(telegram_calls) == 4, "Correção de status terminal não deve enviar notificação comum de fechamento."
    find_widget(at, "selectbox", key=f"ticket_status_{ticket_id}").set_value("Cancelado")
    find_widget(at, "form_submit_button", key=f"update_ticket_state_{ticket_id}").click().run()
    assert not at.exception, f"Cancelamento após reabertura: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0] == "Cancelado"
    assert len(telegram_calls) == 5 and "Cancelamento" in telegram_calls[4][2]
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT status FROM tickets WHERE id=1").fetchone()[0] == "Fechado"
        assert conn.execute("SELECT event_type,new_value FROM ticket_history WHERE ticket_id=1").fetchone() == ("Legado", "preservado")
        assert conn.execute("SELECT message_id FROM ticket_email_messages WHERE ticket_id=1").fetchone()[0] == "<legacy@example.test>"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_ticket_history_ticket'").fetchone()
    find_widget(at, "button", key=f"archive_ticket_{ticket_id}").click().run()
    assert not at.exception, f"Arquivamento do chamado: {at.exception}"
    find_widget(at, "selectbox", key="ticket_archive_filter").set_value("Arquivados")
    at.run()
    find_widget(at, "button", key=f"restore_ticket_{ticket_id}").click().run()
    assert not at.exception, f"Restauração do chamado: {at.exception}"
    find_widget(at, "selectbox", key="ticket_archive_filter").set_value("Ativos")
    at.run()
    find_widget(at, "button", key=f"request_delete_ticket_{ticket_id}").click().run()
    find_widget(at, "checkbox", f"Confirmo a exclusão permanente deste chamado").set_value(True)
    find_widget(at, "form_submit_button", "Excluir chamado permanentemente").click().run()
    assert not at.exception, f"Exclusão auditada do chamado: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE id=?", (ticket_id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='DELETE_TICKET' AND entity_id=?", (str(ticket_id),)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM ticket_history WHERE ticket_id=?", (ticket_id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='ARCHIVE_TICKET' AND entity_id=?", (str(ticket_id),)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='RESTORE_TICKET' AND entity_id=?", (str(ticket_id),)).fetchone()[0] == 1
    find_widget(at, "text_input", "Assunto *").set_value("Atividade confirmada")
    find_widget(at, "text_area", "Descrição").set_value("Teste temporário de aviso ao cliente.")
    find_widget(at, "selectbox", key="new_ticket_machine").set_value("Servidor temporário (ID0001)")
    find_widget(at, "button", "Criar chamado").click().run()
    assert not at.exception, f"Criação de chamado com máquina: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        activity_ticket_id = conn.execute("SELECT id FROM tickets WHERE subject='Atividade confirmada'").fetchone()[0]
    find_widget(at, "button", key=f"open_edit_ticket_{activity_ticket_id}").click().run()
    assert not at.exception, f"Adquirir lock do chamado de atividade: {at.exception}"
    find_widget(at, "text_area", key=f"ticket_activity_desc_{activity_ticket_id}").set_value("Reinicialização confirmada em teste.")
    find_widget(at, "checkbox", "Confirmo que a atividade foi realmente executada").set_value(True)
    find_widget(at, "checkbox", "Notificar também o cliente (opcional)").set_value(True)
    find_widget(at, "multiselect", "Canais para este aviso ao cliente").set_value(["E-mail", "Telegram"])
    client_email_widget = find_widget(at, "selectbox", key=f"ticket_activity_client_email_{activity_ticket_id}")
    client_email_option = next(option for option in client_email_widget.options if "cliente@example.test" in option)
    client_email_widget.set_value(client_email_option)
    with sqlite3.connect(db_path) as conn:
        smtp_config = {"enabled": True, "smtp_host": "smtp.example.test", "smtp_port": "465", "smtp_security": "ssl", "smtp_auth_mode": "password", "smtp_username": "sender@example.test", "from_email": "sender@example.test", "smtp_password": "synthetic-only"}
        encrypted_smtp = Fernet(os.environ["APP_ENCRYPTION_KEY"].encode()).encrypt(__import__("json").dumps(smtp_config).encode())
        conn.execute("INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES('smtp',?,'2026-01-01','test')", (encrypted_smtp,))
    find_widget(at, "form_submit_button", "Registrar atividade e resolver chamado").click().run()
    assert not at.exception, f"Registro e aviso de atividade: {at.exception}"
    assert telegram_calls[-1][1] == "-200200", "O aviso ao cliente deve usar seu chat, não o destino interno."
    assert "Atividade executada" in telegram_calls[-1][2] and "Reinicialização confirmada" in telegram_calls[-1][2]
    assert email_calls and email_calls[-1][0] == "cliente@example.test"
    assert "Reinicialização confirmada" in email_calls[-1][2]
    with sqlite3.connect(db_path) as conn:
        activity_row = conn.execute("SELECT status,activity_id FROM tickets WHERE id=?", (activity_ticket_id,)).fetchone()
        assert activity_row[0] == "Resolvido" and activity_row[1]
        notice_audit = conn.execute("SELECT details FROM audit_logs WHERE action='CLIENT_TICKET_ACTIVITY_NOTIFICATION' AND entity_id=?", (str(activity_ticket_id),)).fetchone()[0]
        assert "Reinicialização confirmada" not in notice_audit
    find_widget(at, "button", key=f"cancel_edit_ticket_{activity_ticket_id}").click().run()
    assert not at.exception, f"Liberar lock do chamado de atividade: {at.exception}"

    with sqlite3.connect(db_path) as conn:
        full_edit_ticket_id = conn.execute("INSERT INTO tickets(client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,created_by,created_at,updated_at) VALUES(?,?,? ,?,'Chamado antes da edição','Descrição anterior','Novo','Normal','Manual','Manual','','ticketadmin','2026-12-11','2026-12-11')", (client_id,machine_id,'Solicitante anterior','antes@example.test')).lastrowid
        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(?,'Criação','','Chamado criado','ticketadmin','2026-12-11')", (full_edit_ticket_id,))
    at.run()
    # Simular outra sessão segurando o lock global do chamado
    other_lock = acquire_record_lock(db_path, "ticket", full_edit_ticket_id, "other-session-hash", 999)
    assert other_lock["acquired"] is True
    find_widget(at, "button", key=f"open_edit_ticket_{full_edit_ticket_id}").click().run()
    assert not at.exception
    assert any("já está em edição" in element.value.lower() for element in at.warning), "Lock de outra sessão deve bloquear edição dupla do chamado."
    release_record_lock(db_path, "ticket", full_edit_ticket_id, "other-session-hash")
    find_widget(at, "button", key=f"open_edit_ticket_{full_edit_ticket_id}").click().run()
    assert not at.exception, f"Adquirir lock após liberação da outra sessão: {at.exception}"
    find_widget(at, "text_input", key=f"ticket_admin_subject_{full_edit_ticket_id}").set_value("Título corrigido pelo administrador")
    find_widget(at, "text_area", key=f"ticket_admin_description_{full_edit_ticket_id}").set_value("Descrição completa atualizada.")
    admin_client = find_widget(at, "selectbox", key=f"ticket_admin_client_{full_edit_ticket_id}")
    admin_client.set_value(next(option for option in admin_client.options if f"(#{other_client_id})" in option))
    admin_machine = find_widget(at, "selectbox", key=f"ticket_admin_machine_{full_edit_ticket_id}")
    admin_machine.set_value(next(option for option in admin_machine.options if f"(cliente #{other_client_id})" in option))
    find_widget(at, "text_input", key=f"ticket_admin_requester_{full_edit_ticket_id}").set_value("Solicitante corrigido")
    find_widget(at, "text_input", key=f"ticket_admin_requester_email_{full_edit_ticket_id}").set_value("depois@example.test")
    find_widget(at, "selectbox", key=f"ticket_admin_priority_{full_edit_ticket_id}").set_value("Urgente")
    find_widget(at, "selectbox", key=f"ticket_admin_status_{full_edit_ticket_id}").set_value("Em andamento")
    assignee = find_widget(at, "selectbox", key=f"ticket_admin_assignee_{full_edit_ticket_id}")
    assignee.set_value(next(option for option in assignee.options if "Responsável de teste" in option))
    find_widget(at, "selectbox", key=f"ticket_admin_categorization_{full_edit_ticket_id}").set_value("Ambígua")
    find_widget(at, "text_input", key=f"ticket_admin_categorization_note_{full_edit_ticket_id}").set_value("Revisada manualmente")
    click_form(at, "Salvar edição completa", f"ticket_admin_edit_{full_edit_ticket_id}")
    assert not at.exception, f"Edição administrativa completa: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        edited_ticket = conn.execute("SELECT subject,description,client_id,machine_id,requester_name,requester_email,priority,status,assigned_to,categorization,categorization_note FROM tickets WHERE id=?", (full_edit_ticket_id,)).fetchone()
        assert edited_ticket == ("Título corrigido pelo administrador", "Descrição completa atualizada.", other_client_id, other_machine_id, "Solicitante corrigido", "depois@example.test", "Urgente", "Em andamento", assigned_user_id, "Ambígua", "Revisada manualmente"), edited_ticket
        admin_audit = conn.execute("SELECT details FROM audit_logs WHERE action='ADMIN_EDIT_TICKET' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(full_edit_ticket_id),)).fetchone()
        assert admin_audit
        admin_details = json.loads(admin_audit[0])
        assert set(admin_details["changed_fields"]) == {"subject", "description", "client_id", "machine_id", "requester_name", "requester_email", "priority", "status", "assigned_to", "categorization", "categorization_note"}
        assert admin_details["previous"]["subject"] == "Chamado antes da edição"
        assert admin_details["new"]["subject"] == "Título corrigido pelo administrador"
        field_history = conn.execute("SELECT old_value,new_value FROM ticket_history WHERE ticket_id=? AND event_type='Edição administrativa'", (full_edit_ticket_id,)).fetchall()
        assert len(field_history) == 11
        history_pairs = [(json.loads(row[0]), json.loads(row[1])) for row in field_history]
        assert ({"subject": "Chamado antes da edição"}, {"subject": "Título corrigido pelo administrador"}) in history_pairs
        assert ({"client_id": client_id}, {"client_id": other_client_id}) in history_pairs
    email_count_before_comment = len(email_calls)
    client_telegram_count_before_comment = sum(1 for _, chat_id, _ in telegram_calls if chat_id == "-200200")
    find_widget(at, "text_area", key=f"ticket_comment_text_{full_edit_ticket_id}").set_value("Nota interna de acompanhamento.")
    click_form(at, "Registrar comentário", f"ticket_comment_{full_edit_ticket_id}")
    assert not at.exception, f"Registro de comentário: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        comment = conn.execute("SELECT new_value,entry_kind FROM ticket_history WHERE ticket_id=? AND event_type='Comentário' ORDER BY id DESC LIMIT 1", (full_edit_ticket_id,)).fetchone()
        comment_audit = conn.execute("SELECT details FROM audit_logs WHERE action='ADD_TICKET_COMMENT' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(full_edit_ticket_id),)).fetchone()
        assert comment == ("Nota interna de acompanhamento.", "comment"), comment
        assert comment_audit and "Nota interna de acompanhamento" not in comment_audit[0]
    assert len(email_calls) == email_count_before_comment, "Comentário interno não pode ser enviado automaticamente por e-mail ao cliente."
    assert sum(1 for _, chat_id, _ in telegram_calls if chat_id == "-200200") == client_telegram_count_before_comment, "Comentário interno não pode ser enviado ao Telegram do cliente."
    find_widget(at, "text_area", key=f"ticket_work_activity_desc_{full_edit_ticket_id}").set_value("Análise de logs e validação de serviço.")
    click_form(at, "Registrar atividade do chamado", f"ticket_work_activity_{full_edit_ticket_id}")
    assert not at.exception, f"Registro de atividade estruturada do chamado: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        work_row = conn.execute("SELECT description,created_by FROM ticket_activities WHERE ticket_id=?", (full_edit_ticket_id,)).fetchone()
        assert work_row == ("Análise de logs e validação de serviço.", "ticketadmin"), work_row
        work_history = conn.execute("SELECT event_type,entry_kind FROM ticket_history WHERE ticket_id=? AND event_type='Atividade do chamado'", (full_edit_ticket_id,)).fetchone()
        assert work_history == ("Atividade do chamado", "activity"), work_history
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='ADD_TICKET_ACTIVITY' AND entity_id=?", (str(full_edit_ticket_id),)).fetchone()[0] == 1
        # Atividade do chamado não se confunde com machine_activities
        assert conn.execute("SELECT COUNT(*) FROM machine_activities WHERE description='Análise de logs e validação de serviço.'").fetchone()[0] == 0
    find_widget(at, "button", key=f"cancel_edit_ticket_{full_edit_ticket_id}").click().run()
    assert not at.exception
    at.session_state["current_page"] = "Backup e restauração"
    at.run()
    assert not at.exception, f"Renderização de Backup e restauração: {at.exception}"
    auto_backup_dir = str(Path(temp_dir) / "auto_backups_ui")
    find_widget(at, "checkbox", key="auto_backup_enabled").set_value(True)
    find_widget(at, "text_input", key="auto_backup_destination").set_value(auto_backup_dir)
    find_widget(at, "form_submit_button", "Salvar configuração de backup automático").click().run()
    assert not at.exception, f"Salvar configuração de backup automático: {at.exception}"
    find_widget(at, "button", key="run_auto_backup_now").click().run()
    assert not at.exception, f"Executar backup automático agora: {at.exception}"
    created_auto_files = list(Path(auto_backup_dir).glob("synapse_auto_backup_*.enc"))
    assert len(created_auto_files) == 1, created_auto_files
    with sqlite3.connect(db_path) as conn:
        conn.execute("INSERT INTO audit_logs(username,action,entity_type,entity_id,details,created_at) VALUES('old','LEGACY_OLD_AUDIT','system','','{}','2019-01-01T00:00:00+00:00')")
    find_widget(at, "button", key="purge_expired_audit_now").click().run()
    assert not at.exception, f"Expurgo de auditoria >5 anos: {at.exception}"
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='LEGACY_OLD_AUDIT'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='AUDIT_RETENTION_PURGE'").fetchone()[0] == 1
    at.session_state["current_page"] = "Auditoria"
    at.run()
    assert not at.exception, f"Renderização da Auditoria: {at.exception}"
    find_widget(at, "button", "Verificar inconsistências do banco").click().run()
    assert not at.exception, f"Verificação de consistência manual: {at.exception}"
    assert any("Ocorrências encontradas: 0" in element.value for element in at.markdown)
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='DATABASE_CONSISTENCY_AUDIT'").fetchone()[0] == 1
    at.session_state["current_page"] = "Configuração do Telegram"
    at.run()
    assert not at.exception, f"Configuração Telegram: {at.exception}"
    at.session_state["current_page"] = "Configuração de chamados por e-mail"
    at.run()
    provider = find_widget(at, "selectbox", "Provedor")
    provider.set_value("Google")
    at.run()
    assert not at.exception, f"Renderização Google: {at.exception}"
    find_widget(at, "text_input", "Endereço/usuário da caixa").set_value("suporte@gmail.com")
    find_widget(at, "form_submit_button", "Salvar configuração").click().run()
    assert not at.exception, f"Salvar configuração Google: {at.exception}"
    assert any("https://mail.google.com/" in element.value for element in at.info)
    provider = find_widget(at, "selectbox", "Provedor")
    provider.set_value("Microsoft 365")
    at.run()
    assert not at.exception, f"Renderização Microsoft 365: {at.exception}"
    find_widget(at, "text_input", "Servidor IMAP").set_value("outlook.office365.com")
    find_widget(at, "text_input", "Endereço/usuário da caixa").set_value("suporte@example.com")
    find_widget(at, "form_submit_button", "Salvar configuração").click().run()
    assert not at.exception, f"Salvar configuração Microsoft 365: {at.exception}"
    assert any("IMAP.AccessAsUser.All" in element.value for element in at.info)
    assert find_widget(at, "button", "Testar conexão IMAP")
    find_widget(at, "button", "Testar conexão IMAP").click().run()
    assert not at.exception, f"Teste IMAP simulado: {at.exception}"
    assert len(imap_test_calls) == 1 and imap_test_calls[0][0]["provider"] == "Microsoft 365"
    assert any("modo somente leitura" in element.value for element in at.success)
    print("OK AppTest migra esquema, corrige status terminal com justificativa e auditoria, preserva vínculos, testa atividade cliente e arquivamento/exclusão")
