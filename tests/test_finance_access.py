import os, sqlite3, tempfile, hashlib, time, json
import sys
from pathlib import Path
from datetime import date, timedelta
from cryptography.fernet import Fernet
from streamlit.testing.v1 import AppTest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mfa import totp_code
from record_locks import acquire_record_lock, release_record_lock

root = tempfile.TemporaryDirectory(prefix='synapse_finance_test_')
db_path = str(Path(root.name) / 'temp.sqlite3')
os.environ['DATABASE_PATH'] = db_path
os.environ['APP_ENCRYPTION_KEY'] = Fernet.generate_key().decode()
os.environ['BOOTSTRAP_ADMIN_USERNAME'] = 'testadmin'
os.environ['ADMIN_PASSWORD'] = 'Temporary-Admin-123!'
os.environ['SYNAPSE_DISABLE_INLINE_TICKET_WORKER'] = '1'

salt = b'Z' * 16
password = 'Temporary-Admin-123!'
digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000).hex()
encoded = f'pbkdf2_sha256$600000${salt.hex()}${digest}'
with sqlite3.connect(db_path) as c:
    c.execute('''CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
      password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
      can_delete_clients INTEGER NOT NULL DEFAULT 0, can_delete_machines INTEGER NOT NULL DEFAULT 0,
      can_access_reports INTEGER NOT NULL DEFAULT 0, can_view_access_passwords INTEGER NOT NULL DEFAULT 0,
      email TEXT NOT NULL DEFAULT '', can_receive_payment_alerts INTEGER NOT NULL DEFAULT 0,
      can_access_finance INTEGER NOT NULL DEFAULT 0,
      idle_timeout_minutes INTEGER NOT NULL DEFAULT 15, module_permissions TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, created_by TEXT DEFAULT '' )''')
    c.execute('INSERT INTO users(username,full_name,role,password_hash,can_access_finance,created_at) VALUES(?,?,?,?,?,?)', ('testadmin','Test Admin','admin',encoded,0,'2026-01-01'))
    c.execute('INSERT INTO users(username,full_name,role,password_hash,can_access_finance,created_at) VALUES(?,?,?,?,?,?)', ('viewuser','View User','operator',encoded,1,'2026-01-01'))
    c.execute('INSERT INTO users(username,full_name,role,password_hash,can_access_finance,module_permissions,created_at) VALUES(?,?,?,?,?,?,?)', ('matrixfull','Legacy Matrix Full','operator',encoded,1,'{"finance":"full"}','2026-01-01'))

APP = str(Path(__file__).resolve().parents[1] / 'app.py')
def widget(at, label, collections=('button','form_submit_button','text_input')):
    for coll_name in collections:
        try:
            for el in getattr(at, coll_name):
                if getattr(el,'label',None) == label:
                    return el
        except Exception:
            pass
    raise AssertionError(f'Widget ausente: {label}')

def click(at, label):
    widget(at,label).click().run()

def click_form(at,label,form_id):
    for el in at.form_submit_button:
        if getattr(el,'label',None)==label and getattr(el,'form_id',None)==form_id:
            el.click().run()
            return
    raise AssertionError(f'Botão {label} não encontrado no form {form_id}')

def keyed(at, key, collection='selectbox'):
    for el in getattr(at,collection):
        if getattr(el,'key',None)==key:
            return el
    raise AssertionError(f'Widget sem chave: {key}')

def select_invoice_for_management(at, invoice_id):
    selector=keyed(at,'fin_invoice_manage_select')
    label=next((option for option in selector.options if option.startswith(f'#{invoice_id} ·')),None)
    assert label, f'Fatura {invoice_id} ausente da lista de gestão: {selector.options}'
    selector.set_value(label).run()
    keyed(at, f'open_edit_invoice_{invoice_id}', 'button').click().run()

def login_admin_with_mfa(at):
    widget(at,'Usuário').set_value('testadmin')
    widget(at,'Senha').set_value(password)
    click(at,'Entrar')
    assert not at.exception, f'Início de cadastro MFA: {at.exception}'
    secret=at.session_state.get('pending_mfa_secret')
    assert secret, 'MFA não foi exigido para a conta administrativa'
    widget(at,'Código do autenticador',('text_input',)).set_value(totp_code(secret))
    click_form(at,'Ativar MFA e entrar','mfa_enrollment_form')
    assert not at.exception, f'Ativação MFA: {at.exception}'
    assert at.session_state.get('mfa_recovery_codes_once'), 'Códigos de recuperação não foram apresentados'
    click(at,'Já guardei os códigos; continuar')
    assert not at.exception and at.session_state.get('user'), 'Login não terminou após cadastrar MFA'

try:
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception, f'Inicialização: {at.exception}'
    with sqlite3.connect(db_path) as c:
        cols={r[1] for r in c.execute('PRAGMA table_info(users)')}
        assert 'finance_access_level' in cols
        assert c.execute("SELECT finance_access_level FROM users WHERE username='viewuser'").fetchone()[0] == 'full'
        matrix_permissions=json.loads(c.execute("SELECT module_permissions FROM users WHERE username='matrixfull'").fetchone()[0])
        assert matrix_permissions['finance']=='edit', f"finance=full não normalizado: {matrix_permissions}"
        methods={r[0] for r in c.execute('SELECT name FROM financial_payment_methods WHERE active=1')}
        assert {'Boleto','Transferência','PIX','Outro'} <= methods
        c.execute("INSERT INTO clients(name,company,invoice_name,payment_type,created_at) VALUES('Cliente Teste','Empresa Teste','Tomador Teste','PIX','2026-01-01')")
        client_id=c.execute('SELECT id FROM clients WHERE name=?',('Cliente Teste',)).fetchone()[0]
        c.execute("UPDATE clients SET contract_type='Suporte recorrente',monthly_fee=999.99,contract_expiration='2027-12-31' WHERE id=?", (client_id,))
        c.execute("INSERT INTO financial_invoices(client_id,invoice_type,description,amount_cents,due_date,status,recipient_name,payment_method,bank_provider,bank_reference,charge_url,barcode,pix_copy_paste,created_at) VALUES(?,?,?,?,?,'Emitida','Tomador Teste','PIX','Inter (manual)',?,?,?,?,'2026-01-01')",(client_id,'Fatura','Conta de teste',20000,'2026-12-31',*[Fernet(os.environ['APP_ENCRYPTION_KEY'].encode()).encrypt(value.encode()).decode() for value in ('REF-TESTE-42','https://cobranca.invalid/teste','1234567890','000201PIX-TESTE')]))
        invoice_id=c.execute('SELECT id FROM financial_invoices WHERE client_id=?',(client_id,)).fetchone()[0]
        nfse_id=c.execute("INSERT INTO financial_invoices(client_id,invoice_type,description,amount_cents,due_date,status,recipient_name,created_at) VALUES(?,?,?,?,?,'Rascunho','Tomador Teste','2026-01-01')",(client_id,'NFS-e','NFS-e removível',5000,'2026-12-20')).lastrowid
        c.execute("INSERT INTO financial_entries(client_id,entry_type,description,amount_cents,entry_date,source,created_at) VALUES(?,?,?,?,?,'OFX','2026-01-01')",(client_id,'Entrada','OFX manual equivalente',10000,'2026-01-01'))
        bank_id=c.execute('SELECT id FROM financial_entries WHERE source="OFX"').fetchone()[0]
        c.execute("INSERT INTO financial_entries(client_id,entry_type,description,amount_cents,payment_method,entry_date,source,created_at) VALUES(?,?,?,?,? ,?,'Manual','2026-01-01')",(client_id,'Entrada','Pagamento em dinheiro',10000,'PIX','2026-01-01'))
        manual_id=c.execute('SELECT id FROM financial_entries WHERE source="Manual"').fetchone()[0]
        c.execute("INSERT INTO financial_reconciliations(bank_entry_id,target_entry_id,amount_cents,reconciled_at,reconciled_by) VALUES(?,?,?,'2026-01-01','test')",(bank_id,manual_id,10000))
        c.execute("INSERT INTO financial_entries(client_id,entry_type,description,amount_cents,entry_date,source,created_at) VALUES(?,?,?,?,?,'OFX','2026-01-01')",(client_id,'Entrada','Pagamento fatura',20000,'2026-01-02'))
        bank_invoice_id=c.execute('SELECT id FROM financial_entries WHERE description="Pagamento fatura"').fetchone()[0]
        c.execute("INSERT INTO financial_reconciliations(bank_entry_id,invoice_id,amount_cents,reconciled_at,reconciled_by) VALUES(?,?,?,'2026-01-01','test')",(bank_invoice_id,invoice_id,20000))
        result=c.execute("SELECT COALESCE(SUM(CASE WHEN entry_type='Entrada' THEN amount_cents ELSE 0 END),0) FROM financial_entries e WHERE NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)").fetchone()[0]
        assert result == 30000, f'Saldo duplicado ou incorreto: {result}'
    print('OK migração legacy can_access_finance=1 -> full, catálogo inicial, reconciliação não duplica caixa')

    login_admin_with_mfa(at)
    assert not at.exception, f'Login admin: {at.exception}'
    at.session_state['current_page']='Usuários'
    at.run()
    widget(at,'Nome de usuário',('text_input',)).set_value('created-view')
    widget(at,'Nome completo',('text_input',)).set_value('Usuário Teste View')
    widget(at,'Senha inicial (mínimo 12 caracteres)',('text_input',)).set_value('Temporary-View-123!')
    keyed(at,'new_module_finance').set_value('Visualizar')
    click(at,'Criar conta')
    assert not at.exception, f'Criação de usuário com nível view: {at.exception}'
    with sqlite3.connect(db_path) as c:
        created=c.execute("SELECT finance_access_level,can_access_finance FROM users WHERE username='created-view'").fetchone()
        assert created == ('view',1), f'nivel não persistido: {created}'
        created_user_id=c.execute("SELECT id FROM users WHERE username='created-view'").fetchone()[0]
        created_permissions=json.loads(c.execute("SELECT module_permissions FROM users WHERE id=?",(created_user_id,)).fetchone()[0])
        assert created_permissions=={'clients':'none','machines':'none','accesses':'none','reports':'none','crm':'none','proposals':'none','finance':'view','tickets':'none','monitoring':'none'},created_permissions
        assert c.execute("SELECT can_view_access_passwords,can_log_ticket_activity,can_delete_tickets,can_delete_clients,can_delete_machines FROM users WHERE id=?",(created_user_id,)).fetchone()==(0,0,0,0,0)
        c.execute("INSERT INTO auth_sessions(session_hash,user_id,created_at,last_activity) VALUES(?,?,?,?)",('synthetic-permission-session',created_user_id,'2026-01-01',time.time()))
    print('OK criação de conta persiste nível view e booleano legado sincronizado')
    at.session_state['current_page']='Usuários'
    at.run()
    keyed(at,f'edit_module_{created_user_id}_finance').set_value('Sem acesso')
    click_form(at,'Salvar usuário',f'edit_user_{created_user_id}')
    assert not at.exception, f'Revogação de permissão: {at.exception}'
    with sqlite3.connect(db_path) as c:
        permissions=json.loads(c.execute('SELECT module_permissions FROM users WHERE id=?',(created_user_id,)).fetchone()[0])
        assert permissions['finance']=='none'
        assert c.execute('SELECT COUNT(*) FROM auth_sessions WHERE user_id=?',(created_user_id,)).fetchone()[0]==0
    print('OK alteração de permissão revoga as sessões ativas da conta')
    at.session_state['current_page']='Financeiro'
    at.run()
    assert not at.exception, f'Financeiro admin: {at.exception}'
    assert any('Reconciliação' in getattr(e,'label','') for e in at.tabs), 'aba de reconciliação ausente'
    assert any('Relatórios financeiros' in getattr(e,'label','') for e in at.tabs), 'aba de relatórios financeiros ausente'
    previous_end=date.today().replace(day=1)-timedelta(days=1)
    previous_start=previous_end.replace(day=1)
    click(at,'Gerar relatório financeiro em PDF')
    assert not at.exception, f'Relatório financeiro padrão: {at.exception}'
    default_report=at.session_state.get('financial_report_result')
    assert default_report and default_report['start']==previous_start.isoformat() and default_report['end']==previous_end.isoformat(), default_report
    assert default_report['pdf'].startswith(b'%PDF-')
    reveal=keyed(at,'reveal_financial_contract_values','checkbox')
    assert reveal.value is False, 'Mensalidades devem iniciar ocultas.'
    hidden_contract_table=next(frame.value for frame in at.dataframe if 'Mensalidade (R$)' in frame.value.columns)
    assert 'oculto' in hidden_contract_table.iloc[0]['Mensalidade (R$)']
    keyed(at,'financial_report_start','date_input').set_value(date(2026,12,1))
    keyed(at,'financial_report_end','date_input').set_value(date(2026,12,31))
    click(at,'Gerar relatório financeiro em PDF')
    assert not at.exception, f'Relatório financeiro de período customizado: {at.exception}'
    custom_report=at.session_state['financial_report_result']
    assert custom_report['start']=='2026-12-01' and custom_report['end']=='2026-12-31'
    assert custom_report['invoice_count']==2, custom_report
    keyed(at,'reveal_financial_contract_values','checkbox').set_value(True)
    at.run()
    assert not at.exception, f'Revelar valores de contrato: {at.exception}'
    visible_contract_table=next(frame.value for frame in at.dataframe if 'Mensalidade (R$)' in frame.value.columns)
    assert visible_contract_table.iloc[0]['Mensalidade (R$)']=='R$ 999,99'
    # Validar que lock global do cliente bloqueia edição simultânea do contrato no Financeiro
    contract_selector = keyed(at, 'finance_contract_client')
    contract_option = next(opt for opt in contract_selector.options if f'(#{client_id})' in opt)
    contract_selector.set_value(contract_option).run()
    client_lock = acquire_record_lock(db_path, 'client', client_id, 'other-client-session', 999)
    assert client_lock['acquired'] is True
    keyed(at, f'open_edit_contract_{client_id}', 'button').click().run()
    assert any('já está em edição' in el.value.lower() for el in at.warning), 'Lock do cliente deve bloquear edição simultânea do contrato no Financeiro.'
    release_record_lock(db_path, 'client', client_id, 'other-client-session')
    keyed(at, f'open_edit_contract_{client_id}', 'button').click().run()
    click_form(at, 'Atualizar contrato', 'finance_contract_update_form')
    assert not at.exception, f'Atualização de contrato com lock: {at.exception}'
    admin_form_labels=[getattr(x,'label','') for x in at.form_submit_button]
    assert 'Salvar como rascunho' in admin_form_labels and 'Registrar lançamento' in admin_form_labels, f'controles de edição ausentes: {admin_form_labels}'
    keyed(at,'fin_invoice_client').set_value(keyed(at,'fin_invoice_client').options[1])
    keyed(at,'fin_invoice_description','text_input').set_value('Fatura sintética de teste')
    keyed(at,'fin_invoice_amount','number_input').set_value(123.45)
    click(at,'Salvar como rascunho')
    assert not at.exception, f'Criação de fatura: {at.exception}'
    with sqlite3.connect(db_path) as c:
        draft=c.execute("SELECT amount_cents,recipient_name,payment_method FROM financial_invoices WHERE description='Fatura sintética de teste'").fetchone()
        if draft is None:
            print('DEBUG invoice options', keyed(at,'fin_invoice_client').options, 'value', keyed(at,'fin_invoice_client').value, 'errors', [e.value for e in at.error], 'buttons', [e.label for e in at.form_submit_button])
        assert draft == (12345,'Tomador Teste','PIX'), f'fatura não usou dados fiscais ou método do cliente: {draft}'
        draft_id=c.execute("SELECT id FROM financial_invoices WHERE description='Fatura sintética de teste'").fetchone()[0]
    select_invoice_for_management(at,draft_id)
    keyed(at,f'inv_desc_{draft_id}','text_input').set_value('Fatura sintética editada')
    keyed(at,f'inv_amt_{draft_id}','number_input').set_value(130.00)
    click_form(at,'Salvar alterações da fatura',f'invoice_edit_{draft_id}')
    assert not at.exception, f'Edição de fatura: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT amount_cents,description FROM financial_invoices WHERE id=?',(draft_id,)).fetchone() == (13000,'Fatura sintética editada')
    keyed(at,'fin_entry_description','text_input').set_value('Entrada sintética de teste')
    keyed(at,'fin_entry_amount','number_input').set_value(45.67)
    click(at,'Registrar lançamento')
    assert not at.exception, f'Criação de lançamento: {at.exception}'
    with sqlite3.connect(db_path) as c:
        created_entry=c.execute("SELECT amount_cents,source FROM financial_entries WHERE description='Entrada sintética de teste'").fetchone()
        assert created_entry == (4567,'Manual'), f'lancamento nao salvo: {created_entry}'
        entry_id=c.execute("SELECT id FROM financial_entries WHERE description='Entrada sintética de teste'").fetchone()[0]
    keyed(at, f'open_edit_entry_{entry_id}', 'button').click().run()
    keyed(at,f'entry_desc_{entry_id}','text_input').set_value('Entrada sintética editada')
    click_form(at,'Salvar lançamento',f'finance_entry_edit_{entry_id}')
    assert not at.exception, f'Edição de lançamento: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT description FROM financial_entries WHERE id=?',(entry_id,)).fetchone()[0] == 'Entrada sintética editada'
        invoice_match_id=c.execute("INSERT INTO financial_invoices(client_id,invoice_type,description,amount_cents,due_date,status,recipient_name,created_at) VALUES(?,?,?,?,?,'Emitida','Tomador Teste','2026-01-01')",(client_id,'Fatura','Fatura para conciliar',25000,'2026-12-31')).lastrowid
        bank_match_id=c.execute("INSERT INTO financial_entries(client_id,entry_type,description,amount_cents,entry_date,source,bank_provider,account_fingerprint,external_fitid,created_at) VALUES(?,?,?,?,?,'OFX','Outro','test-fingerprint','FITID-RECON-TEST','2026-01-01')",(client_id,'Entrada','OFX para conciliar',25000,'2026-01-03')).lastrowid
    at.run()
    target_widget=keyed(at,f'reconcile_target_{bank_match_id}')
    invoice_option=next((value for value in target_widget.options if value.startswith(f'Fatura #{invoice_match_id}')),None)
    assert invoice_option, f'fatura não apareceu como opção de conciliação: {target_widget.options}'
    target_widget.set_value(invoice_option)
    click_form(at,'Confirmar conciliação',f'reconcile_bank_{bank_match_id}')
    assert not at.exception, f'Conciliação OFX: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT invoice_id,amount_cents FROM financial_reconciliations WHERE bank_entry_id=?',(bank_match_id,)).fetchone() == (invoice_match_id,25000)
    print('OK conciliação pelo fluxo da interface vincula OFX à fatura e audita o vínculo')
    keyed(at,'fin_payment_method_new','text_input').set_value('PIX Empresarial')
    click(at,'Adicionar forma de pagamento')
    assert not at.exception, f'Criação de forma de pagamento: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT active FROM financial_payment_methods WHERE name='PIX Empresarial'").fetchone()[0] == 1
    print('OK criação de fatura com dados fiscais do cliente, entrada manual e forma de pagamento')
    select_invoice_for_management(at,invoice_id)
    keyed(at,f'confirm_invoice_delete_{invoice_id}','checkbox').set_value(True)
    click_form(at,'Excluir fatura/NFS-e',f'invoice_delete_{invoice_id}')
    assert not at.exception, f'Proteção contra exclusão de fatura conciliada: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT COUNT(*) FROM financial_invoices WHERE id=?',(invoice_id,)).fetchone()[0] == 1
        assert c.execute('SELECT COUNT(*) FROM financial_reconciliations WHERE invoice_id=?',(invoice_id,)).fetchone()[0] == 1
    assert any('Exclusão bloqueada' in element.value for element in at.error), 'Fatura conciliada não mostrou bloqueio de exclusão'
    print('OK exclusão bloqueada para fatura conciliada, mantendo fatura e vínculo')
    keyed(at, f'cancel_edit_invoice_{invoice_id}', 'button').click().run()
    select_invoice_for_management(at,draft_id)
    keyed(at,f'confirm_invoice_delete_{draft_id}','checkbox').set_value(True)
    click_form(at,'Excluir fatura/NFS-e',f'invoice_delete_{draft_id}')
    assert not at.exception, f'Exclusão de fatura: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT COUNT(*) FROM financial_invoices WHERE id=?',(draft_id,)).fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM audit_logs WHERE action='DELETE_FINANCIAL_INVOICE' AND entity_id=?",(str(draft_id),)).fetchone()[0] == 1
    select_invoice_for_management(at,nfse_id)
    keyed(at,f'confirm_invoice_delete_{nfse_id}','checkbox').set_value(True)
    click_form(at,'Excluir fatura/NFS-e',f'invoice_delete_{nfse_id}')
    assert not at.exception, f'Exclusão de NFS-e: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute('SELECT COUNT(*) FROM financial_invoices WHERE id=?',(nfse_id,)).fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM audit_logs WHERE action='DELETE_FINANCIAL_INVOICE' AND entity_id=?",(str(nfse_id),)).fetchone()[0] == 1
    print('OK perfil full exclui fatura e NFS-e sem conciliação e registra ambas em auditoria')
    keyed(at,'fin_payment_method_delete').set_value('PIX')
    keyed(at,'fin_payment_method_delete_confirm','checkbox').set_value(True)
    click_form(at,'Remover forma de pagamento','delete_financial_payment_method')
    assert not at.exception, f'Remoção de forma de pagamento: {at.exception}'
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT COUNT(*) FROM financial_payment_methods WHERE name='PIX'").fetchone()[0] == 0
        assert c.execute("SELECT payment_type FROM clients WHERE id=?",(client_id,)).fetchone()[0] == 'PIX'
        assert c.execute("SELECT payment_method FROM financial_invoices WHERE id=?",(invoice_id,)).fetchone()[0] == 'PIX'
        assert c.execute("SELECT payment_method FROM financial_entries WHERE id=?",(manual_id,)).fetchone()[0] == 'PIX'
        assert c.execute("SELECT COUNT(*) FROM audit_logs WHERE action='DELETE_FINANCIAL_PAYMENT_METHOD' AND entity_type='financial_payment_method'").fetchone()[0] == 1
    print('OK remoção pelo perfil full registra auditoria e preserva valores históricos')
    with sqlite3.connect(db_path) as c:
        permissions=json.loads(c.execute("SELECT module_permissions FROM users WHERE username='viewuser'").fetchone()[0])
        permissions['finance']='view'
        c.execute("UPDATE users SET finance_access_level='view',can_access_finance=1,module_permissions=?,mfa_exempt=1 WHERE username='viewuser'",(json.dumps(permissions,separators=(',',':')),))
    click(at,'Sair')
    widget(at,'Usuário').set_value('viewuser')
    widget(at,'Senha').set_value(password)
    click(at,'Entrar')
    assert not at.exception, f'Login usuário view: {at.exception}'
    at.session_state['current_page']='Financeiro'
    at.run()
    assert not at.exception, f'Financeiro view: {at.exception}'
    labels=[getattr(x,'label','') for x in at.form_submit_button]
    assert 'Registrar lançamento' not in labels, 'view recebeu mutador de lançamento'
    assert 'Remover forma de pagamento' not in labels, 'view recebeu ação de remoção do catálogo'
    assert 'Importar transações marcadas' not in [getattr(x,'label','') for x in at.button], 'view recebeu ação OFX'
    assert at.session_state.current_page == 'Financeiro', f"rota inesperada: {at.session_state.current_page}"
    code_values=[getattr(element,'value','') for element in at.code]
    for tracking_value in ('REF-TESTE-42','https://cobranca.invalid/teste','1234567890','000201PIX-TESTE'):
        assert any(tracking_value in value for value in code_values), f'detalhe de cobrança ausente para view: {tracking_value}'
    with sqlite3.connect(db_path) as c:
        encrypted_values=c.execute('SELECT bank_reference,charge_url,barcode,pix_copy_paste FROM financial_invoices WHERE id=?',(invoice_id,)).fetchone()
        assert all(value and not value.startswith(('REF-TESTE','https://','123456','000201')) for value in encrypted_values), 'campo sensível armazenado em texto claro'
    print('OK perfil view consulta acompanhamento descriptografado sem receber ações de escrita')

    with sqlite3.connect(db_path) as c:
        permissions=json.loads(c.execute("SELECT module_permissions FROM users WHERE username='viewuser'").fetchone()[0])
        permissions['finance']='none'
        c.execute("UPDATE users SET finance_access_level='none',can_access_finance=0,module_permissions=? WHERE username='viewuser'",(json.dumps(permissions,separators=(',',':')),))
    at.session_state['current_page']='Financeiro'
    at.run()
    assert not at.exception, f'Bloqueio sem acesso: {at.exception}'
    assert at.session_state.current_page == 'Visão geral'
    assert 'Financeiro' not in [getattr(x,'label','') for x in at.button]
    print('OK revogação para none remove rota financeira')
finally:
    try:
        at._session_state.clear()
    except Exception:
        pass
    root.cleanup()
