import json
import os
import re
import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from streamlit.testing.v1 import AppTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mfa import totp_code
from finance_integrations import send_configured_email
from proposals import (
    build_proposal_pdf,
    create_proposal_revision,
    get_public_proposal_context,
    proposal_public_link,
    proposals_user_can_edit,
    proposals_user_can_view,
    record_proposal_acceptance,
    registered_client_emails,
    send_proposal_email,
    token_digest,
    validate_acceptance,
    validate_proposal_payload,
    validate_proposal_public_url,
)


def find_widget(at, collection, label=None, key=None):
    for element in getattr(at, collection):
        if (label is None or getattr(element, "label", None) == label) and (key is None or getattr(element, "key", None) == key):
            return element
    raise AssertionError(f"Widget não encontrado: {collection=} {label=} {key=}")


def app_audit(at, action, entity_type, entity_id, details=None, connection=None, actor=None):
    import json as json_module
    with sqlite3.connect(os.environ["DATABASE_PATH"]) as conn:
        conn.execute(
            "INSERT INTO audit_logs(username,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?)",
            ("test", action, entity_type, str(entity_id), json_module.dumps(details or {}), datetime.now().astimezone().isoformat(timespec="seconds")),
        )


def test_validators_and_pdf():
    point = validate_proposal_payload({
        "proposal_type": "Pontual",
        "title": "Implantação de serviço",
        "summary": "Objetivo fictício da proposta.",
        "scope": "Executar configuração e testes.",
        "deliverables": "Relatório de conclusão.",
        "fixed_amount": "1350.50",
        "estimated_hours": 12.5,
        "valid_until": (date.today() + timedelta(days=30)).isoformat(),
    })
    assert point["fixed_amount_cents"] == 135050
    assert point["total_amount_cents"] == 135050
    assert point["estimated_hours_hundredths"] == 1250
    assert point["orientation"] == "portrait"

    point_long_summary = validate_proposal_payload({
        "proposal_type": "Pontual", "title": "Resumo máximo", "summary": "x" * 2000,
        "scope": "Escopo", "deliverables": "Entrega", "fixed_amount": 100,
        "valid_until": date.today() + timedelta(days=1),
    })
    assert len(point_long_summary["summary"]) == 2000
    try:
        validate_proposal_payload({
            "proposal_type": "Pontual", "title": "Resumo excedido", "summary": "x" * 2001,
            "scope": "Escopo", "deliverables": "Entrega", "fixed_amount": 100,
            "valid_until": date.today() + timedelta(days=1),
        })
    except ValueError as exc:
        assert "2000" in str(exc)
    else:
        raise AssertionError("Resumo com 2.001 caracteres foi aceito.")

    recurring = validate_proposal_payload({
        "proposal_type": "Recorrente",
        "title": "Suporte mensal",
        "summary": "Acompanhamento técnico.",
        "scope": "Atendimento sob demanda conforme disponibilidade definida.",
        "deliverables": "Resumo mensal das atividades.",
        "monthly_amount": "2500.00",
        "term_months": 12,
        "included_hours": 10,
        "valid_until": date.today() + timedelta(days=20),
        "orientation": "landscape",
    })
    assert recurring["monthly_amount_cents"] == 250000
    assert recurring["total_amount_cents"] == 3000000
    assert recurring["term_months"] == 12
    assert recurring["included_hours_hundredths"] == 1000
    assert recurring["orientation"] == "landscape"

    invalid_payloads = [
        {"proposal_type": "Pontual", "title": "x", "summary": "Objetivo", "scope": "Escopo", "deliverables": "Entrega", "fixed_amount": -1, "valid_until": (date.today() + timedelta(days=1)).isoformat()},
        {"proposal_type": "Recorrente", "title": "x", "summary": "Objetivo", "scope": "Escopo", "deliverables": "Entrega", "monthly_amount": 100, "term_months": 0, "valid_until": (date.today() + timedelta(days=1)).isoformat()},
        {"proposal_type": "Recorrente", "title": "x", "summary": "Objetivo", "scope": "Escopo", "deliverables": "Entrega", "monthly_amount": 100, "term_months": 121, "valid_until": (date.today() + timedelta(days=1)).isoformat()},
        {"proposal_type": "Pontual", "title": "x", "summary": "Objetivo", "scope": "", "deliverables": "Entrega", "fixed_amount": 100, "valid_until": (date.today() + timedelta(days=1)).isoformat()},
        {"proposal_type": "Pontual", "title": "x", "summary": "Objetivo", "scope": "Escopo", "deliverables": "Entrega", "fixed_amount": 100, "valid_until": "31/02/2026"},
    ]
    for invalid in invalid_payloads:
        try:
            validate_proposal_payload(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Payload inválido aceito: {invalid!r}")

    for url in ("http://synapse.example.test", "https://user:pass@synapse.example.test", "https://synapse.example.test/?x=1", "https://synapse.example.test/#frag"):
        try:
            validate_proposal_public_url(url)
        except ValueError:
            pass
        else:
            raise AssertionError(f"URL pública inválida aceita: {url}")
    assert validate_proposal_public_url("https://synapse.example.test/synapse/") == "https://synapse.example.test/synapse"
    link = proposal_public_link("https://synapse.example.test", "synthetic_token_value_1234567890")
    assert "proposal_accept=synthetic_token_value_1234567890" in link

    pdf = build_proposal_pdf(point)
    assert pdf.startswith(b"%PDF-")
    media_box = re.search(rb"/MediaBox\s*\[\s*0\s+0\s+([\d.]+)\s+([\d.]+)\s*\]", pdf)
    assert media_box, "O PDF precisa declarar MediaBox A4."
    width, height = (float(value) for value in media_box.groups())
    assert width < height, (width, height)

    from reportlab.platypus import Paragraph as ReportLabParagraph
    captured_paragraphs = []

    def capture_paragraph(text, style):
        captured_paragraphs.append(text)
        return ReportLabParagraph(text, style)

    branded = dict(point)
    branded.update({
        "provider": {
            "trade_name": "Fantasia Empresa Teste",
            "display_name": "Nome Legal que não deve prevalecer",
            "legal_name": "Razão Legal Teste",
            "email": "privado@example.test",
            "phone": "+55 11 99999-0000",
            "website": "https://site.example.test",
            "street": "Rua Confidencial, 1",
        }
    })
    with patch("proposals.Paragraph", side_effect=capture_paragraph):
        build_proposal_pdf(branded)
    proposal_text = "\n".join(captured_paragraphs)
    assert "<b>Empresa:</b> Fantasia Empresa Teste" in proposal_text
    assert "Prestador:" not in proposal_text
    for private_value in ("privado@example.test", "+55 11 99999-0000", "site.example.test", "Rua Confidencial", "Nome Legal que não deve prevalecer"):
        assert private_value not in proposal_text, f"Contato/razão social apareceu no PDF: {private_value}"

    try:
        validate_acceptance({"signer_name": "A", "signer_title": "B", "signer_email": "invalido", "accepted": True})
    except ValueError:
        pass
    else:
        raise AssertionError("E-mail inválido de signatário aceito.")
    try:
        validate_acceptance({"signer_name": "A", "signer_title": "B", "signer_email": "a@example.test", "accepted": False})
    except ValueError:
        pass
    else:
        raise AssertionError("Aceite sem checkbox obrigatório foi permitido.")


def test_smtp_attachment_and_permission_helpers():
    sent = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def ehlo(self):
            return 250, b"ok"

        def starttls(self, **kwargs):
            return 220, b"ready"

        def login(self, username, password):
            assert username == "sender@example.test" and password == "fake-test-secret"

        def send_message(self, message):
            sent.append(message)

        def quit(self):
            pass

    with patch("finance_integrations.smtplib.SMTP", FakeSMTP):
        send_configured_email(
            {"smtp_host": "smtp.example.test", "smtp_port": "587", "from_email": "sender@example.test", "smtp_username": "sender@example.test", "smtp_password": "fake-test-secret", "smtp_security": "starttls"},
            "client@example.test",
            "Proposta sintética",
            "Mensagem de teste.",
            attachments=[("proposta-1-r1.pdf", "application/pdf", b"%PDF-test-content")],
        )
    assert len(sent) == 1
    assert sent[0]["To"] == "client@example.test"
    attachments = list(sent[0].iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_content_type() == "application/pdf"
    assert attachments[0].get_payload(decode=True) == b"%PDF-test-content"


@contextmanager
def temporary_db(path):
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def test_ui_send_acceptance_and_revisions():
    with tempfile.TemporaryDirectory(prefix="synapse_proposal_ui_") as temp_dir:
        db_path = str(Path(temp_dir) / "temporary.sqlite3")
        os.environ["DATABASE_PATH"] = db_path
        os.environ["APP_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
        os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "proposaladmin"
        os.environ["ADMIN_PASSWORD"] = "Temporary-Proposal-Admin-123!"
        os.environ["PUBLIC_APP_URL"] = "https://synapse.example.test"
        os.environ["SYNAPSE_DISABLE_INLINE_TICKET_WORKER"] = "1"
        app_path = str(Path(__file__).resolve().parents[1] / "app.py")
        at = AppTest.from_file(app_path, default_timeout=45).run()
        assert not at.exception, f"Inicialização: {at.exception}"

        with sqlite3.connect(db_path) as conn:
            client_id = conn.execute(
                "INSERT INTO clients(name,company,email,created_at) VALUES(?,?,?,?)",
                ("Contato Cliente Sintético", "Empresa Proposta Teste", "principal@example.test", "2026-12-10"),
            ).lastrowid
            conn.execute("INSERT INTO client_emails(client_id,description,email,created_at) VALUES(?,?,?,?)", (client_id, "Comercial", "comercial@example.test", "2026-12-10"))

        find_widget(at, "text_input", "Usuário").set_value("proposaladmin")
        find_widget(at, "text_input", "Senha").set_value("Temporary-Proposal-Admin-123!")
        find_widget(at, "form_submit_button", "Entrar").click().run()
        assert not at.exception, f"Solicitação MFA: {at.exception}"
        secret = at.session_state.get("pending_mfa_secret")
        assert secret
        find_widget(at, "text_input", "Código do autenticador").set_value(totp_code(secret))
        find_widget(at, "form_submit_button", "Ativar MFA e entrar").click().run()
        assert not at.exception, f"Ativação MFA: {at.exception}"
        find_widget(at, "button", "Já guardei os códigos; continuar").click().run()
        assert not at.exception, f"Login admin: {at.exception}"

        at.session_state["current_page"] = "Propostas"
        at.session_state["open_menu"] = "CRM"
        at.run()
        assert not at.exception, f"Renderização Propostas: {at.exception}"
        assert any(widget.label == "↳ Propostas" for widget in at.button)

        client_selector = find_widget(at, "selectbox", key="proposal_new_client")
        assert any(f"(#{client_id})" in option for option in client_selector.options)
        find_widget(at, "text_input", key="proposal_new_title").set_value("Diagnóstico de infraestrutura")
        find_widget(at, "text_area", key="proposal_new_summary").set_value("Objetivo comercial sintético.")
        find_widget(at, "text_area", key="proposal_new_scope").set_value("Configuração e validação de ambiente de teste.")
        find_widget(at, "text_area", key="proposal_new_deliverables").set_value("Relatório de validação.")
        find_widget(at, "number_input", key="proposal_new_fixed_amount").set_value(1250.75)
        find_widget(at, "form_submit_button", "Criar proposta e revisão 1").click().run()
        assert not at.exception, f"Criação proposta: {at.exception}"
        assert any(widget.label == "Enviar proposta e link de aceite por e-mail" and widget.disabled for widget in at.form_submit_button)
        assert any("SMTP não habilitado" in element.value for element in at.warning)
        with sqlite3.connect(db_path) as conn:
            proposal = conn.execute("SELECT id,client_id,current_revision_id,status FROM proposals").fetchone()
            assert proposal and proposal[1] == client_id and proposal[3] == "Draft", proposal
            proposal_id, revision_id = proposal[0], proposal[2]
            revision = conn.execute("SELECT payload_json,payload_sha256,logo_png FROM proposal_revisions WHERE id=?", (revision_id,)).fetchone()
            saved_payload = json.loads(revision[0])
            assert saved_payload["fixed_amount_cents"] == 125075
            assert saved_payload["orientation"] == "portrait"
            assert revision[1] and len(revision[1]) == 64
            assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='CREATE_PROPOSAL' AND entity_id=?", (str(proposal_id),)).fetchone()[0] == 1

            other_client_id = conn.execute(
                "INSERT INTO clients(name,company,email,created_at) VALUES(?,?,?,?)",
                ("Outro contato sintético", "Empresa destino teste", "destino@example.test", "2026-12-10"),
            ).lastrowid
            conn.execute("UPDATE proposals SET status='Sent' WHERE id=?", (proposal_id,))

        at.run()
        template_picker = find_widget(at, "selectbox", key="proposal_new_template")
        sent_template_label = next(option for option in template_picker.options if option.startswith(f"#{proposal_id} · Sent"))
        template_picker.set_value(sent_template_label)
        at.run()
        find_widget(at, "selectbox", key="proposal_new_client").set_value(next(option for option in find_widget(at, "selectbox", key="proposal_new_client").options if f"(#{other_client_id})" in option))
        find_widget(at, "text_input", key=f"proposal_new_model_{proposal_id}_title").set_value("Cópia independente para outro cliente")
        find_widget(at, "text_area", key=f"proposal_new_model_{proposal_id}_summary").set_value("Objetivo editado para o cliente de destino.")
        find_widget(at, "form_submit_button", "Criar proposta e revisão 1").click().run()
        assert not at.exception, f"Criação usando proposta-modelo: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            copied = conn.execute("SELECT id,client_id,status,current_revision_id FROM proposals WHERE id<>? ORDER BY id DESC LIMIT 1", (proposal_id,)).fetchone()
            assert copied and copied[1:3] == (other_client_id, "Draft"), copied
            copied_payload = json.loads(conn.execute("SELECT payload_json FROM proposal_revisions WHERE id=?", (copied[3],)).fetchone()[0])
            assert copied_payload["title"] == "Cópia independente para outro cliente"
            assert copied_payload["summary"] == "Objetivo editado para o cliente de destino."
            original_payload = json.loads(conn.execute("SELECT payload_json FROM proposal_revisions WHERE id=?", (revision_id,)).fetchone()[0])
            assert original_payload["title"] == "Diagnóstico de infraestrutura"
            create_audit = conn.execute("SELECT details FROM audit_logs WHERE action='CREATE_PROPOSAL' AND entity_id=?", (str(copied[0]),)).fetchone()
            assert create_audit and json.loads(create_audit[0])["source_template_proposal_id"] == proposal_id

        @contextmanager
        def db():
            with temporary_db(db_path) as conn:
                yield conn

        with sqlite3.connect(db_path) as conn:
            user_id = conn.execute("SELECT id FROM users WHERE username='proposaladmin'").fetchone()[0]
            view_user_id = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,module_permissions,created_at) VALUES('proposalview','Visualizador de propostas','operator','unused-test-hash',1,'{\"proposals\":\"view\"}','2026-12-10')").lastrowid
            no_access_user_id = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,module_permissions,created_at) VALUES('proposalnone','Sem acesso a propostas','operator','unused-test-hash',1,'{\"proposals\":\"none\"}','2026-12-10')").lastrowid
        with temporary_db(db_path) as conn:
            assert proposals_user_can_view(conn, user_id) and proposals_user_can_edit(conn, user_id)
            assert proposals_user_can_view(conn, view_user_id) and not proposals_user_can_edit(conn, view_user_id)
            assert not proposals_user_can_view(conn, no_access_user_id) and not proposals_user_can_edit(conn, no_access_user_id)
            assert [item["email"] for item in registered_client_emails(db, client_id)] == ["principal@example.test", "comercial@example.test"]
        smtp_calls = []

        def fake_sender(config, recipient, subject, body, **kwargs):
            smtp_calls.append((config, recipient, subject, body, kwargs))

        now_stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        audit_events = []

        def capture_audit(action, entity_type, entity_id, details=None, **kwargs):
            audit_events.append((action, entity_type, str(entity_id), details or {}, kwargs))

        try:
            send_proposal_email(db, proposal_id, revision_id, "comercial@example.test", {"enabled": False}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        except PermissionError as exc:
            assert "SMTP" in str(exc)
        else:
            raise AssertionError("Envio foi permitido com SMTP desabilitado.")
        assert smtp_calls == []
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM proposal_acceptance_tokens").fetchone()[0] == 0

        try:
            send_proposal_email(db, proposal_id, revision_id, "not-registered@example.test", {"enabled": True}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        except ValueError as exc:
            assert "cadastrado" in str(exc)
        else:
            raise AssertionError("Destinatário livre não cadastrado foi aceito.")
        assert smtp_calls == []

        hash_one = send_proposal_email(db, proposal_id, revision_id, "comercial@example.test", {"enabled": True}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        assert smtp_calls[-1][1] == "comercial@example.test"
        assert smtp_calls[-1][4]["attachments"][0][1] == "application/pdf"
        assert smtp_calls[-1][4]["attachments"][0][2].startswith(b"%PDF-")
        token_one = re.search(r"proposal_accept=([A-Za-z0-9_-]+)", smtp_calls[-1][3]).group(1)
        assert token_digest(token_one) == hash_one
        hash_two = send_proposal_email(db, proposal_id, revision_id, "principal@example.test", {"enabled": True}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        token_two = re.search(r"proposal_accept=([A-Za-z0-9_-]+)", smtp_calls[-1][3]).group(1)
        assert token_digest(token_two) == hash_two
        with sqlite3.connect(db_path) as conn:
            statuses = dict(conn.execute("SELECT recipient_email,status FROM proposal_acceptance_tokens").fetchall())
            assert statuses["comercial@example.test"] == "invalidated"
            assert statuses["principal@example.test"] == "sent"
            stored_hashes = [row[0] for row in conn.execute("SELECT token_hash FROM proposal_acceptance_tokens")]
            assert token_one not in stored_hashes and token_two not in stored_hashes
            assert conn.execute("SELECT status FROM proposals WHERE id=?", (proposal_id,)).fetchone()[0] == "Sent"

        context = get_public_proposal_context(db, token_two, now_stamp)
        assert context and context["state"] == "available"
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT status FROM proposal_acceptance_tokens WHERE token_hash=?", (hash_two,)).fetchone()[0] == "sent", "GET da tela pública não deve consumir o link."

        public_at = AppTest.from_file(app_path, default_timeout=45)
        public_at.query_params["proposal_accept"] = token_two
        public_at.run()
        assert not public_at.exception, f"Rota pública de aceite: {public_at.exception}"
        assert any("Aceite eletrônico da proposta" in element.value for element in public_at.title)
        assert any(element.label == "Nome completo do signatário *" for element in public_at.text_input)
        assert not any(element.label == "Usuário" for element in public_at.text_input), "A rota pública de aceite não deve exigir login."
        public_at.run()
        assert not public_at.exception
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT status FROM proposal_acceptance_tokens WHERE token_hash=?", (hash_two,)).fetchone()[0] == "sent", "Rerender/GET público não pode consumir o link."

        find_widget(public_at, "text_input", "Nome completo do signatário *").set_value("Maria Teste")
        find_widget(public_at, "text_input", "Cargo / função *").set_value("Diretora")
        find_widget(public_at, "text_input", "E-mail do signatário *").set_value("maria@example.test")
        find_widget(public_at, "checkbox", "Confirmo que li esta revisão da proposta e registro o aceite em nome da organização.").set_value(True)
        find_widget(public_at, "form_submit_button", "Confirmar aceite").click().run()
        assert not public_at.exception, f"Submissão de aceite público: {public_at.exception}"
        assert any("Aceite registrado" in element.value for element in public_at.success)

        with sqlite3.connect(db_path) as conn:
            accepted_audit = conn.execute("SELECT username,details FROM audit_logs WHERE action='ACCEPT_PROPOSAL' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(proposal_id),)).fetchone()
            assert accepted_audit and accepted_audit[0] == "public_acceptance"
            application_audit = json.loads(accepted_audit[1])
            assert application_audit["token_hash"] == hash_two
            assert application_audit["revision_sha256"] == revision[1]
            assert application_audit["recipient_email"] == "principal@example.test"
            assert application_audit["signer_email"] == "maria@example.test"
            assert application_audit["signer_name"] == "Maria Teste" and application_audit["signer_title"] == "Diretora"
            assert token_two not in accepted_audit[1]
            assert not {"ip", "ip_address", "remote_ip"} & {key.lower() for key in application_audit}
            assert conn.execute("SELECT status,signer_name,signer_title,signer_email FROM proposal_acceptance_tokens WHERE token_hash=?", (hash_two,)).fetchone() == ("accepted", "Maria Teste", "Diretora", "maria@example.test")
            assert conn.execute("SELECT status FROM proposals WHERE id=?", (proposal_id,)).fetchone()[0] == "Accepted"
        try:
            record_proposal_acceptance(db, token_two, {"signer_name": "Maria Teste", "signer_title": "Diretora", "signer_email": "maria@example.test", "accepted": True}, now_stamp, capture_audit)
        except ValueError:
            pass
        else:
            raise AssertionError("O token de aceite foi reutilizado.")

        # Após aceite, a revisão permanece histórica; alteração cria uma revisão nova, nunca sobrescreve a anterior.
        revised_payload = dict(saved_payload)
        revised_payload["summary"] = "Objetivo comercial revisado em nova revisão."
        revised_payload["valid_until"] = (date.today() + timedelta(days=35)).isoformat()
        new_revision_id = create_proposal_revision(db, proposal_id, revised_payload, None, "proposaladmin", user_id, now_stamp, capture_audit)
        assert new_revision_id != revision_id
        with sqlite3.connect(db_path) as conn:
            old_after = conn.execute("SELECT payload_json FROM proposal_revisions WHERE id=?", (revision_id,)).fetchone()[0]
            new_after = conn.execute("SELECT payload_json FROM proposal_revisions WHERE id=?", (new_revision_id,)).fetchone()[0]
            assert json.loads(old_after)["summary"] == "Objetivo comercial sintético."
            assert json.loads(new_after)["summary"] == "Objetivo comercial revisado em nova revisão."
            assert conn.execute("SELECT current_revision_id,status FROM proposals WHERE id=?", (proposal_id,)).fetchone() == (new_revision_id, "Draft")
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

        @contextmanager
        def audit_context_db():
            with temporary_db(db_path) as conn:
                yield conn

        # Novo link pode ser emitido na revisão nova; uma revisão posterior invalida o link ainda não utilizado.
        hash_three = send_proposal_email(db, proposal_id, new_revision_id, "comercial@example.test", {"enabled": True}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        token_three = re.search(r"proposal_accept=([A-Za-z0-9_-]+)", smtp_calls[-1][3]).group(1)
        third_payload = dict(revised_payload)
        third_payload["summary"] = "Outra alteração posterior."
        third_payload["valid_until"] = (date.today() + timedelta(days=40)).isoformat()
        revision_three_id = create_proposal_revision(db, proposal_id, third_payload, None, "proposaladmin", user_id, now_stamp, capture_audit)
        assert revision_three_id != new_revision_id
        assert get_public_proposal_context(db, token_three, now_stamp) is None
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT status FROM proposal_acceptance_tokens WHERE token_hash=?", (hash_three,)).fetchone()[0] == "invalidated"

        # Uma validade passada faz o GET informar expiração, sem alterar ou consumir o estado persistido.
        hash_four = send_proposal_email(db, proposal_id, revision_three_id, "comercial@example.test", {"enabled": True}, "https://synapse.example.test", fake_sender, "proposaladmin", user_id, now_stamp, capture_audit)
        token_four = re.search(r"proposal_accept=([A-Za-z0-9_-]+)", smtp_calls[-1][3]).group(1)
        with sqlite3.connect(db_path) as conn:
            conn.execute("UPDATE proposal_acceptance_tokens SET expires_at='2000-01-01T00:00:00+00:00' WHERE token_hash=?", (hash_four,))
        expired_context = get_public_proposal_context(db, token_four, now_stamp)
        assert expired_context and expired_context["state"] == "expired"
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT status FROM proposal_acceptance_tokens WHERE token_hash=?", (hash_four,)).fetchone()[0] == "sent"
        print("OK Propostas AppTest e serviços: PDF A4, envio SMTP condicionado e com anexo, destinatário cadastrado, revisões e aceite único auditado sem token/IP")


def main():
    test_validators_and_pdf()
    print("OK validação de propostas pontuais/recorrentes, datas, preços, validade, URL HTTPS e PDF retrato")
    test_smtp_attachment_and_permission_helpers()
    print("OK anexo SMTP simulado, lista de e-mails cadastrados e permissões none/view/edit")
    test_ui_send_acceptance_and_revisions()


if __name__ == "__main__":
    main()
