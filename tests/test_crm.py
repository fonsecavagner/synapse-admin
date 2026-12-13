import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet
from streamlit.testing.v1 import AppTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crm import crm_user_can_edit, money_to_cents, normalize_email, parse_br_date, validate_activity, validate_opportunity
from mfa import totp_code


def find_widget(at, collection, label=None, key=None):
    for element in getattr(at, collection):
        if (label is None or getattr(element, "label", None) == label) and (key is None or getattr(element, "key", None) == key):
            return element
    raise AssertionError(f"Widget não encontrado: {collection=} {label=} {key=}")


def test_validators():
    assert normalize_email("  Ana.Silva@EXAMPLE.test  ") == "ana.silva@example.test"
    assert normalize_email("") == ""
    for value in ("invalid", "a@@b.test", "x @example.test", "x@y"):
        try:
            normalize_email(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"E-mail inválido aceito: {value!r}")

    assert parse_br_date("09/12/2026") == "2026-12-09"
    for value in ("31/02/2026", "2026-12-09", "1/2/2026"):
        try:
            parse_br_date(value, "Data de teste")
        except ValueError:
            pass
        else:
            raise AssertionError(f"Data inválida aceita: {value!r}")

    assert money_to_cents("1234.565") == 123457
    assert money_to_cents("0") == 0
    for value in ("-1", "NaN", "infinity", "not a number"):
        try:
            money_to_cents(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Valor monetário inválido aceito: {value!r}")

    lead = validate_opportunity({
        "title": "Migração de servidor",
        "company_name": "Prospecto Sintético",
        "contact_email": "CONTATO@EXAMPLE.TEST",
        "stage": "Novo",
        "source": "Indicação",
        "expected_value_cents": 123456,
        "expected_close_date": "2026-12-20",
    })
    assert lead["client_id"] is None
    assert lead["company_name"] == "Prospecto Sintético"
    assert lead["contact_email"] == "contato@example.test"
    assert lead["stage"] == "Novo"
    assert lead["probability"] == 10

    linked = validate_opportunity({
        "title": "Renovação recorrente",
        "company_name": "Cliente cadastrado",
        "client_id": "7",
        "source": "Outro",
        "stage": "Qualificação",
        "expected_value_cents": 500000,
    })
    assert linked["client_id"] == 7
    assert linked["probability"] == 25

    for invalid in (
        {"title": "Sem empresa", "company_name": "", "source": "Outro", "stage": "Novo"},
        {"title": "E-mail inválido", "company_name": "Prospecto", "contact_email": "inválido", "source": "Outro", "stage": "Novo"},
        {"title": "Data inválida", "company_name": "Prospecto", "expected_close_date": "2026-02-30", "source": "Outro", "stage": "Novo"},
        {"title": "Perdida", "company_name": "Prospecto", "source": "Outro", "stage": "Perdido"},
    ):
        try:
            validate_opportunity(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Oportunidade inválida aceita: {invalid!r}")

    lost = validate_opportunity({
        "title": "Concorrente escolhido",
        "company_name": "Prospecto",
        "source": "Outro",
        "stage": "Perdido",
        "lost_reason": "Cliente priorizou outra solução.",
    })
    assert lost["lost_reason"] == "Cliente priorizou outra solução."

    task = validate_activity({
        "activity_type": "Reunião",
        "summary": "Apresentar proposta",
        "details": "Reunião inicial.",
        "due_date": "2026-12-10",
    })
    assert task["summary"] == "Apresentar proposta"
    assert task["due_date"] == "2026-12-10"
    for invalid in (
        {"activity_type": "Reunião", "summary": "", "due_date": ""},
        {"activity_type": "E-mail", "summary": "Contatar", "due_date": "2026-02-30"},
        {"activity_type": "Outro", "summary": "Contatar"},
        {"activity_type": "Nota", "summary": "x" * 201},
    ):
        try:
            validate_activity(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Atividade inválida aceita: {invalid!r}")

    with sqlite3.connect(":memory:") as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, role TEXT, active INTEGER, module_permissions TEXT)")
        conn.executemany(
            "INSERT INTO users(id,role,active,module_permissions) VALUES(?,?,?,?)",
            [
                (1, "admin", 1, "{}"),
                (2, "operator", 1, '{"crm":"edit"}'),
                (3, "operator", 1, '{"crm":"view"}'),
                (4, "operator", 0, '{"crm":"edit"}'),
                (5, "operator", 1, "not-json"),
            ],
        )
        assert crm_user_can_edit(conn, 1)
        assert crm_user_can_edit(conn, 2)
        assert not crm_user_can_edit(conn, 3)
        assert not crm_user_can_edit(conn, 4)
        assert not crm_user_can_edit(conn, 5)


def test_crm_ui_and_audit():
    with tempfile.TemporaryDirectory(prefix="synapse_crm_ui_") as temp_dir:
        db_path = str(Path(temp_dir) / "temporary.sqlite3")
        os.environ["DATABASE_PATH"] = db_path
        os.environ["APP_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
        os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "crmadmin"
        os.environ["ADMIN_PASSWORD"] = "Temporary-CRM-Admin-123!"
        os.environ["SYNAPSE_DISABLE_INLINE_TICKET_WORKER"] = "1"

        app_path = str(Path(__file__).resolve().parents[1] / "app.py")
        at = AppTest.from_file(app_path, default_timeout=45).run()
        assert not at.exception, f"Inicialização: {at.exception}"
        find_widget(at, "text_input", "Usuário").set_value("crmadmin")
        find_widget(at, "text_input", "Senha").set_value("Temporary-CRM-Admin-123!")
        find_widget(at, "form_submit_button", "Entrar").click().run()
        assert not at.exception, f"Solicitação de MFA: {at.exception}"
        secret = at.session_state.get("pending_mfa_secret")
        assert secret, "O administrador de teste precisa cadastrar MFA."
        find_widget(at, "text_input", "Código do autenticador").set_value(totp_code(secret))
        find_widget(at, "form_submit_button", "Ativar MFA e entrar").click().run()
        assert not at.exception, f"Ativação MFA: {at.exception}"
        find_widget(at, "button", "Já guardei os códigos; continuar").click().run()
        assert not at.exception, f"Conclusão do login: {at.exception}"

        with sqlite3.connect(db_path) as conn:
            client_id = conn.execute(
                "INSERT INTO clients(name,company,created_at) VALUES(?,?,?)",
                ("Cliente Sintético", "Empresa de Teste Ltda.", "2026-12-10"),
            ).lastrowid

        at.session_state["current_page"] = "CRM"
        at.run()
        assert not at.exception, f"Renderização CRM: {at.exception}"
        assert any(widget.label == "CRM" for widget in at.button)

        find_widget(at, "text_input", key="crm_new_title").set_value("Diagnóstico de infraestrutura")
        find_widget(at, "text_input", key="crm_new_company").set_value("Prospecto Exemplo")
        find_widget(at, "text_input", key="crm_new_contact_email").set_value("CONTATO@EXAMPLE.TEST")
        find_widget(at, "number_input", key="crm_new_expected_value").set_value(1250.50)
        find_widget(at, "form_submit_button", "Salvar oportunidade").click().run()
        assert not at.exception, f"Criar lead: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            lead = conn.execute(
                "SELECT id,title,client_id,contact_email,stage,expected_value_cents FROM crm_opportunities WHERE title=?",
                ("Diagnóstico de infraestrutura",),
            ).fetchone()
            assert lead == (1, "Diagnóstico de infraestrutura", None, "contato@example.test", "Novo", 125050), lead
            lead_id = lead[0]
            assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='CREATE_CRM_OPPORTUNITY' AND entity_id=?", (str(lead_id),)).fetchone()[0] == 1

        find_widget(at, "text_input", key=f"crm_activity_summary_{lead_id}").set_value("Apresentar proposta técnica")
        find_widget(at, "text_input", key=f"crm_activity_due_{lead_id}").set_value("20/12/2026")
        find_widget(at, "form_submit_button", "Registrar atividade").click().run()
        assert not at.exception, f"Criar atividade: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            activity = conn.execute(
                "SELECT id,summary,due_date,status FROM crm_activities WHERE opportunity_id=?",
                (lead_id,),
            ).fetchone()
            assert activity and activity[1:] == ("Apresentar proposta técnica", "2026-12-20", "Pendente"), activity
            activity_id = activity[0]
        find_widget(at, "button", "Marcar como concluída").click().run()
        assert not at.exception, f"Concluir atividade: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT status,completed_at FROM crm_activities WHERE id=?", (activity_id,)).fetchone()[0] == "Concluída"
            assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='CREATE_CRM_ACTIVITY' AND entity_id=?", (str(lead_id),)).fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='COMPLETE_CRM_ACTIVITY' AND entity_id=?", (str(activity_id),)).fetchone()[0] == 1

        find_widget(at, "selectbox", key=f"crm_stage_{lead_id}").set_value("Perdido")
        find_widget(at, "form_submit_button", "Salvar alterações").click().run()
        assert not at.exception, f"Validação de perda: {at.exception}"
        assert any("motivo" in element.value.lower() for element in at.error), "Deve exigir justificativa para marcar como Perdido."
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT stage FROM crm_opportunities WHERE id=?", (lead_id,)).fetchone()[0] == "Novo"

        find_widget(at, "text_input", key=f"crm_lost_reason_{lead_id}").set_value("Cliente adiou a contratação.")
        find_widget(at, "form_submit_button", "Salvar alterações").click().run()
        assert not at.exception, f"Salvar perda justificada: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT stage,lost_reason FROM crm_opportunities WHERE id=?", (lead_id,)).fetchone() == ("Perdido", "Cliente adiou a contratação.")
            event = conn.execute("SELECT details FROM audit_logs WHERE action='UPDATE_CRM_OPPORTUNITY' AND entity_id=? ORDER BY id DESC LIMIT 1", (str(lead_id),)).fetchone()
            assert event
            details = json.loads(event[0])
            assert details["previous"]["stage"] == "Novo"
            assert details["new"]["stage"] == "Perdido"
            assert details["lost_reason_chars"] > 0

        with sqlite3.connect(db_path) as conn:
            conn.executemany(
                """INSERT INTO crm_opportunities(title,company_name,stage,probability,expected_value_cents,created_at,updated_at,created_by)
                   VALUES(?,?,'Novo',10,10000,'2026-12-10','2026-12-10','test')""",
                [(f"Opportunity Deep {index:04d}", "Volume Teste") for index in range(501)],
            )
        at.run()
        assert not at.exception, f"Renderização com mais de 500 oportunidades: {at.exception}"
        assert any("mostra até 500 oportunidades" in element.value for element in at.info)
        assert any(getattr(element, "label", "") == "Novo" and str(getattr(element, "value", "")) == "501" for element in at.metric), "Métrica de estágio deve incluir registros além do limite da lista."
        find_widget(at, "text_input", key="crm_search").set_value("Opportunity Deep 0000")
        at.run()
        assert not at.exception, f"Busca por oportunidade antiga: {at.exception}"
        selected_options = find_widget(at, "selectbox", key="crm_selected_opportunity").options
        assert len(selected_options) == 1 and "Opportunity Deep 0000" in selected_options[0], selected_options

        at.session_state["current_page"] = "Usuários"
        at.run()
        assert not at.exception, f"Renderização Usuários: {at.exception}"
        find_widget(at, "selectbox", key="new_user_role").set_value("Visualizador").run()
        assert not at.exception, f"Selecionar perfil visualizador: {at.exception}"
        assert all("Criar/editar" not in widget.options for widget in at.selectbox if hasattr(widget, "options")), "Visualizador não deve receber opções de cadastro/edição."
        find_widget(at, "text_input", "Nome de usuário").set_value("crmviewer")
        find_widget(at, "text_input", "Nome completo").set_value("Visualizador CRM")
        find_widget(at, "text_input", "ID numérico do grupo Telegram do usuário (opcional)").set_value("-1007654321")
        find_widget(at, "text_input", "Senha inicial (mínimo 12 caracteres)").set_value("Temporary-CRM-Viewer-123!")
        find_widget(at, "checkbox", key="new_view_module_crm").set_value(True)
        find_widget(at, "button", "Criar conta").click().run()
        assert not at.exception, f"Criar usuário somente leitura do CRM: {at.exception}"
        with sqlite3.connect(db_path) as conn:
            user = conn.execute("SELECT id,module_permissions,telegram_chat_id FROM users WHERE username='crmviewer'").fetchone()
            assert user
            permissions = json.loads(user[1])
            assert permissions["crm"] == "view", permissions
            assert user[2] == "-1007654321"
            viewer_id = user[0]

        find_widget(at, "button", "Sair").click().run()
        assert not at.exception, f"Logout admin: {at.exception}"
        find_widget(at, "text_input", "Usuário").set_value("crmviewer")
        find_widget(at, "text_input", "Senha").set_value("Temporary-CRM-Viewer-123!")
        find_widget(at, "form_submit_button", "Entrar").click().run()
        assert not at.exception, f"Login viewer: {at.exception}"
        at.session_state["current_page"] = "CRM"
        at.run()
        assert not at.exception, f"CRM em modo somente leitura: {at.exception}"
        assert not any(widget.label == "Salvar oportunidade" for widget in at.form_submit_button)
        assert not any(widget.label == "Registrar atividade" for widget in at.form_submit_button)
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM crm_opportunities WHERE id=?", (lead_id,)).fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM users WHERE id=? AND active=1", (viewer_id,)).fetchone()[0] == 1
        print("OK CRM AppTest: lead sem cliente, atividade e conclusão auditadas, perda exige motivo, usuário view sem formulários de escrita")


def main():
    test_validators()
    print("OK validação CRM: e-mail, data, valor monetário, leads/clientes, motivo de perda, atividades e autorização")
    test_crm_ui_and_audit()


if __name__ == "__main__":
    main()
