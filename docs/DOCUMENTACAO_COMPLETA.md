# Documentação completa do Synapse Admin

> [!TIP]
> 🍕 **Apoie o projeto.** Se você gostou do projeto, me pague uma pizza. **Pix:** `pix@vagnerfonseca.com.br` *Sua contribuição é bem vinda.*
>
> O Synapse Admin é desenvolvido de forma independente e distribuído gratuitamente sob a AGPL-3.0. Se ele economizou seu tempo ou ajudou a organizar sua empresa, considere uma contribuição. É opcional, sem contrapartida e não dá acesso a suporte ou licença comercial.

## 1. Visão geral do sistema

Synapse Admin é uma aplicação de gestão e monitoração para prestadores de TI. Reúne cadastros de clientes, inventário de máquinas, credenciais de acessos, chamados manuais/importados por e-mail, painéis de monitoração, CRM, propostas, acompanhamento financeiro e relatórios. A interface é Python/Streamlit e o banco é **PostgreSQL**, com schemas `app` e `telemetry` no mesmo banco. O site institucional é mantido separadamente, no repositório `fonsecavagner/fonsecavagner.github.io` (GitHub Pages, https://fonsecavagner.github.io/), e não faz parte do pacote nem deste repositório.

O servidor oferece o aplicativo HTTPS, a API de agentes e o gateway de cookies de autenticação. Agentes Go opcionais iniciam conexões de saída e enviam coletas. Um agente pode consultar alvos SNMP da rede local. A aplicação não inicia conexões para verificar DNS/TCP/TLS/HTTP/SSH de clientes: o antigo menu desses checks foi removido. A aba de API REST existe como verificação local configurável no agente.

Esta distribuição é para **instalação nova**. O bootstrap cria os schemas e tabelas e permite criar o primeiro administrador. Não inclui conversão de bancos legados. Use instância/banco descartável em testes; nunca teste restauração ou recriação em produção.

## 2. Arquitetura e componentes

- `app.py`: autenticação, menu, permissões, telas de cadastro, chamados, financeiro, configurações e coordenação dos workers. Os cartões de clientes usam `company_label`, com empresa ou contato.
- `monitoring_ui.py` e `client_dashboard_ui.py`: painéis de clientes, dashboards por página, grade, mapas, rotação, tela cheia, inventário, agentes, chaves, scripts e regras de notificação.
- `telemetry.py`: negociação de chaves, ingestão, histórico PostgreSQL, avaliação de saúde, retenção e entrega de política aos agentes.
- `agent_api.py`: API HTTPS de pareamento, autenticação dos agentes, ingestão e respostas assinadas/cifradas. `agent_release.py`/`agent_downloads.py` distribuem assets oficiais do manifesto.
- `ticket_*.py`: fila, email/IMAP, worker, anexos, histórico, linha do tempo, SLA, retenção, customização e ponte com monitoração. `ticket_worker.py` roda no processo da aplicação, com lock para evitar duplicação.
- `crm.py` e `proposals.py`: oportunidades, propostas, revisões, modelos, tokens públicos e aceite.
- `finance_integrations.py`: OFX, aritmética monetária e auxiliares SMTP/assinatura. `activity_reporting.py`: ordem cronológica das atividades dos clientes.
- `login_security.py`, `mfa.py`, `session_cookie_gateway.py`, `session_logging.py`: bloqueio de login, TOTP, cookie HttpOnly e diagnósticos privados.
- `record_locks.py`, `client_scope.py`: bloqueios por sessão/registro e filtros de clientes em todas as rotas relevantes.
- `postgres_backup.py`, `backup_worker.py`, `backup_format.py`, `backup_streaming.py`: dump/restauração cifrados, automação e retenção.
- `database.py`, `server_time.py`, `pagination_state.py`, `dashboard_components.py`: conectividade, horários do servidor, paginação e componentes de interface.
- `licensing.py`: catálogo de licença principal/avisos/dependências e link do código-fonte público.

`plugin_security.py` protege os caminhos físicos dos scripts. O servidor não é um executor de plugins: o agente verifica integridade e executa o código na máquina cliente, sem sandbox.

## 3. Instalação nova do servidor

Siga [INSTALACAO_SERVIDOR_E_CONFIGURACAO.md](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md). O guia é escrito para Linux (o servidor de produção) e também roda em Windows ou macOS para avaliação local; o servidor deve ficar atrás de HTTPS (nginx ou o launcher com `run_https.sh`). Os agentes têm guia próprio em [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md).

Requisitos: Python **3.12 ou superior**, `venv`, `pip`, PostgreSQL com acesso permitido, `pg_dump`/`pg_restore` para backup e a extensão **TimescaleDB** (etapa essencial desde a instalação; ver §13.1). No Linux, o launcher exige OpenSSL para validar o par TLS. Capacidade depende da quantidade de agentes, histórico e backups; o guia recomenda como ponto de partida 2 vCPUs, 2 GB de RAM e 10 GB livres. Go **1.27.5+** é necessário somente para recompilar o agente; os clientes recebem binário estático.

```bash
sudo apt install python3-venv python3-pip postgresql postgresql-client unzip
getent passwd synapse >/dev/null || sudo useradd --system --home /opt/Synapse --shell /usr/sbin/nologin synapse
sudo -u postgres createuser --login synapse
sudo -u postgres createdb --owner=synapse synapse_admin

# TimescaleDB (essencial desde o início): ver §13.1 para o repositório oficial e a chave GPG.
PG_MAJOR="$(sudo -u postgres psql -Atqc 'SHOW server_version' | cut -d. -f1)"
sudo apt install "timescaledb-2-postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
# Acrescente timescaledb ao shared_preload_libraries preservando as demais bibliotecas, reinicie
# o PostgreSQL e só então: sudo -u postgres psql -d synapse_admin -c 'CREATE EXTENSION IF NOT EXISTS timescaledb;'

sudo mkdir -p /opt/Synapse
sudo chown -R "$USER":"$USER" /opt/Synapse
cd /opt/Synapse
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
chmod +x run_https.sh
./run_https.sh
```

Copie a distribuição/clone para `/opt/Synapse` antes de instalar as dependências. O role PostgreSQL deve corresponder ao usuário do serviço quando usar autenticação peer no socket Unix. `DATABASE_URL` é obrigatória. Os schemas são criados pela inicialização; `SYNAPSE_SCHEMA_ONLY=1` permite preparar um banco vazio sem iniciar o uso normal, para importação/restauração.

### Variáveis de configuração

| Variável | Função |
|---|---|
| `DATABASE_URL` | Conexão PostgreSQL; backend suportado: `postgresql`. |
| `APP_ENCRYPTION_KEY` | Chave Fernet usada em credenciais, configurações sensíveis e backups cifrados. |
| `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_NAME`, `ADMIN_PASSWORD` | Primeiro admin, somente quando não há usuários; senha mínima de 12 caracteres. |
| `PORT` | Porta do Streamlit, padrão 8501. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | Certificado/chave; padrão em `tls/server.crt` e `tls/server.key`. |
| `PUBLIC_APP_URL` | Origem HTTPS pública para links de aceite de propostas, sem parâmetros/fragmento. |
| `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`, `SESSION_COOKIE_GATEWAY_URL` | Origem exata do navegador e URL do gateway, exigidas ao iniciar HTTPS. |
| `SESSION_COOKIE_GATEWAY_BIND`, `SESSION_COOKIE_GATEWAY_PORT` | Bind e porta do gateway; padrão local 127.0.0.1:8767. |
| `SESSION_COOKIE_SECURE` | Indica HTTPS; usar somente quando todo acesso externo exigir HTTPS, especialmente com proxy. |
| `SYNAPSE_AGENT_API_ENABLED`, `SYNAPSE_AGENT_API_BIND`, `SYNAPSE_AGENT_API_PORT`, `SYNAPSE_AGENT_API_TLS` | API de agentes; padrão HTTPS 8766. Bind 0.0.0.0 para agentes externos/VPN. |
| `SYNAPSE_TELEMETRY_RETENTION_DAYS` | Histórico de telemetria: 30, 60, 120, 365 ou 730 dias; padrão 30. |
| `SYNAPSE_TIMESCALEDB` | `auto` (padrão) usa o TimescaleDB quando a extensão existe no banco (hypertables + compressão); `off` desliga sem consultar a extensão. Crie a extensão antes do primeiro acesso (ver §13.1). |
| `SYNAPSE_TIMESCALEDB_MAX_ROWS` | Linhas por tabela acima das quais a conversão automática para hypertable é adiada (padrão 5 000 000); use `python telemetry_timescale.py --migrate`, que ignora o limite. |
| `SYNAPSE_TIMESCALEDB_COMPRESS_AFTER` | Idade mínima de um chunk para compressão (padrão `1 day`; `0`/`off` desliga só a compressão, não a retenção). |
| `SYNAPSE_SECURITY_EVENT_RETENTION_DAYS` | Histórico de eventos de segurança/alertas: padrão 90 dias; 0 desabilita expurgo. |
| `SYNAPSE_AUTO_BACKUP_KEY` | Chave dedicada opcional para automação sem senha própria configurada na interface. |
| `SYNAPSE_LOG_DIR` | Diretório dos logs do Synapse; padrão `/var/log/synapse-admin` (sem acesso, usa `<pasta do projeto>/logs`). |
| `SYNAPSE_SECURITY_LOG` | Caminho do `security.log` lido pelo fail2ban; padrão `$SYNAPSE_LOG_DIR/security.log`. |
| `AGENT_API_LOG`, `SESSION_CONTROL_LOG`, `SESSION_COOKIE_GATEWAY_LOG` | Caminhos dos logs privados de API, sessão e gateway; padrão em `$SYNAPSE_LOG_DIR`. |
| `SESSION_CONTROL_LOG_RETENTION_MONTHS` | Retenção de diagnósticos de sessão, padrão 12 meses; valor validado de 1 a 120. |
| `TICKET_WORKER_LOG`, `BACKUP_WORKER_LOG` | Caminhos opcionais dos logs dos workers. |

Mantenha `.env` com permissões `0600`, arquivo regular do usuário do serviço, não gravável por grupo/outros, e sem comandos arbitrários. O launcher recusa `.env` com permissões inseguras.

### Primeiro acesso e HTTPS

Sem o par TLS, o launcher mantém o painel acessível localmente via túnel SSH. Para o primeiro uso, `scripts/install_protection.sh` cria um certificado autoassinado de 365 dias (CN = host público, SAN com host, `localhost`, `127.0.0.1`, `::1` e os IPs da máquina) ou prepara o Let's Encrypt; um certificado válido também pode ser enviado pela tela **Configuração de certificado HTTPS**, com reinício depois. O launcher valida certificado/chave, protege a chave e exige as duas variáveis do gateway. Com proxy reverso, encaminhe os portos necessários preservando o protocolo HTTPS até cada serviço; o gateway deve ter a mesma origem pública usada pelo navegador.

A configuração em `SYNAPSE_AGENT_API_BIND` tem prioridade sobre o padrão do launcher. Libere 8766/tcp no servidor somente para as máquinas/VPN autorizadas. Não existe necessidade de abrir portas de entrada no cliente para o agente fazer coletas.

## 4. Esquema PostgreSQL `app`

As tabelas são criadas idempotamente e complementadas por migrações da aplicação. Os principais grupos são:

- Identidade/controle: `users`, `auth_sessions`, `auth_session_tabs`, `login_rate_limits`, `user_interface_preferences`, `audit_logs`, `system_control`.
- Inventário: `clients`, `client_emails`, `machines`, `accesses`, `machine_activities`, `monitoring_host_tags`.
- Atendimento: `tickets`, `ticket_history`, `ticket_activities`, `ticket_attachments`, `ticket_attachment_objects`, `ticket_email_messages`, `ticket_custom_fields`, `ticket_custom_field_options`, `ticket_custom_field_values`, `ticket_reply_templates`, `ticket_reply_template_favorites`, `ticket_reply_suggestion_rules`, `user_notifications`.
- Monitoração/ponte: `agent_registrations`, `snmp_test_requests`, `monitoring_dashboards`, `client_dashboard_edit_locks`, `record_edit_locks`, `monitoring_client_dashboard_preferences`, `monitoring_client_dashboard_fullscreen_preferences`, `machine_dashboard_preferences`, `telemetry_events`, `monitoring_service_latest`, `monitoring_service_count_samples`, `security_alert_events`, `monitoring_ticket_links`, `monitoring_ticket_events`, `discovered_entities`.
- Comercial/financeiro: `crm_opportunities`, `crm_activities`, `proposals`, `proposal_revisions`, `proposal_templates`, `proposal_settings`, `proposal_acceptance_tokens`, `financial_invoices`, `financial_entries`, `financial_reconciliations`, `financial_payment_methods`.
- Configuração: `provider_company`, `report_settings`, `integration_settings`; tabelas auxiliares mantêm escopos e vínculos entre usuários/clientes, incluindo os registros de escopo criados pelo módulo de clientes.

Campos monetários financeiros usam centavos inteiros (`amount_cents`) para evitar erro decimal. Credenciais e integrações sensíveis usam campos cifrados, não texto claro. Senhas de usuário são hashes; tokens de sessão são armazenados como hash, sem cópia do token privado. Não altere registros de produção diretamente para contornar uma tela.

## 5. Esquema `telemetry` e política dos agentes

Telemetria reside no **PostgreSQL, schema `telemetry`**, sem necessidade de outro arquivo/banco. Tabelas incluem `telemetry_samples`/históricos, `telemetry_latest`, registros SNMP, `agent_plugins`, `machine_agent_plugins`, `agent_plugin_scan_rules`, `agent_plugin_scan_events`, eventos de itens descobertos e configuração de alertas. As tabelas administrativas do agente podem estar em `app`, com referências explícitas a `app.machines`/`app.clients`.

`agent_registrations` mantém identidade UUID, chaves públicas, privadas cifradas do servidor, geração, fingerprint, status, token de pareamento hasheado, último contato, sequência, versão/SO/arquitetura, política, limites e pedido de atualização. Geração de chave é incrementada ao revogar/reinstalar. `snmp_test_requests` acompanha pedido, resultado e expiração. `monitoring_dashboards` conserva páginas, ordem, rotação, grade/mapa, proporção de tela cheia e planta/topologia.

A telemetria preserva `collected_at` original e sequência. O histórico é expurgado conforme a retenção configurada; a ficha pode manter o último registro sem nova coleta. Os eventos de segurança têm retenção independente de 90 dias. Descobertas de entidades têm estados pendente/aprovado/rejeitado/órfão/retido; retenção não apaga todo o histórico automaticamente.

## 6. Autenticação, sessão e segurança

### Login, MFA e bloqueio

O primeiro administrador recebe senha configurada no bootstrap; demais usuários precisam de pelo menos 12 caracteres. Contas ativas precisam cadastrar MFA no primeiro login, salvo exceção administrativa. O QR code/chave TOTP é exibido no cadastro; a verificação aceita uma janela de tolerância, mas impede reutilização do mesmo contador. O segredo é cifrado com Fernet. Códigos de recuperação são de uso único, mostrados somente na criação e armazenados como SHA-256. **Redefinir MFA** revoga sessões e exige novo cadastro; admin pode emitir códigos novos ao reconfigurar sua conta.

Há proteção por chave de origem e conta, com janela de 15 minutos. A partir de **10 falhas**, a chave de origem recebe cooldown exponencial de 60 s até o máximo de 15 min. O bloqueio da conta usa a política administrativa de número de tentativas e horas de duração; falhas de MFA também registram a tentativa. Falhas bem-sucedidas limpam os contadores da conta/origem. O cooldown é retornado no login e a conta ativa é revalidada antes da permissão.

**Liberar um bloqueio antes do prazo.** O administrador vê os bloqueios em vigor em Configurações → Usuários → **Bloqueios ativos · liberar manualmente**: cada linha mostra a conta (`@usuário`) ou a origem (o IP, quando ele consta em `security.log`; senão, parte do código interno), o tempo restante, as falhas e um botão **Desbloquear**; **Desbloquear todos** exige confirmação. Pelo terminal, com o usuário e o `.env` do serviço:

```bash
sudo -u synapse .venv/bin/python scripts/unlock_login.py list
sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --user maria
sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --ip 203.0.113.9
sudo -u synapse .venv/bin/python scripts/unlock_login.py unlock --all --yes
```

Cada liberação pelo botão grava `ADMIN_UNLOCK_LOGIN_BLOCK` na auditoria (as chaves são HMAC e aparecem só truncadas). Ban do fail2ban é outra camada, em que o IP nem chega ao sistema: `sudo fail2ban-client status synapse-security` e `sudo fail2ban-client set synapse-security unbanip <IP>`.

Sessões são armazenadas no banco com token criptograficamente aleatório/hash e `last_activity`. As opções ociosas são **5, 10, 15, 20, 25, 30 ou 35 minutos**; o padrão é 15. O modo `dashboard_viewer` pode dispensar ociosidade somente quando `dashboard_viewer_no_idle_expiration` estiver marcado. Desativar a conta ou apagar a sessão invalida a autenticação.

### Cookie HttpOnly e abas

A aplicação usa cookie de autenticação HttpOnly, SameSite Strict e proteção Secure quando configurada, com gateway separado `session_cookie_gateway.py`. O gateway emite/renova/consulta/remove sessão, acompanha atividade e leases por aba, aceita somente origens autorizadas e limita corpo/MIME. Endpoints permitidos são `/session`, `/session-browser`, `/activity` e `/tab`; não é API pública de gestão de contas.

O cookie de autenticação não é um JWT com permissões gravadas para sempre. O servidor confere sessão e usuário no banco. Bloqueios por registro impedem que duas sessões gravem o mesmo item; tempo de abandono é configurável de **1 a 15 minutos**, padrão 15. O lock é renovado durante a edição e não é substituído por outro navegador. Ao expirar, cancelar/reabrir é necessário.

### Criptografia e acesso aos clientes

A criptografia Fernet protege credenciais e configurações sensíveis. A API de agentes usa negociação **X25519 + Ed25519 + HKDF-SHA256 + AES-256-GCM**, com autenticação mútua, chave individual por máquina e geração/revogação. A assinatura protege a resposta de política; TLS protege o transporte. A diferença máxima aceita no relógio cliente/servidor é **±5 minutos**. Em produção, configure CA confiável e valide o certificado; CA interna/autoassinada deve ser explicitamente confiável no cliente.

### Hosts aceitos pelo painel e limites do servidor web

O Streamlit só aceita conexões dos hosts listados em `SYNAPSE_ALLOWED_HOSTS`, sempre mesclados com o host de `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`, `PUBLIC_APP_URL`, `localhost`, `127.0.0.1` e `[::1]` (defesa contra DNS rebinding). Os valores são apenas nomes, sem esquema nem porta. Um host não listado causa painel em branco e o log `Rejecting WebSocket connection with disallowed Origin or Host header`; basta acrescentá-lo à variável e reiniciar. Detalhes em [INSTALACAO_SERVIDOR_E_CONFIGURACAO.md](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md), seção 3.4.

Limites configuráveis por variável de ambiente: `SYNAPSE_MAX_UPLOAD_MB` (25), `SYNAPSE_MAX_MESSAGE_MB` (50), `SYNAPSE_WS_MAX_CONNECTIONS_PER_IP` (6), `SYNAPSE_HTTP_MAX_REQUESTS_PER_IP` (600 por 10 s), `SYNAPSE_HEALTH_MAX_REQUESTS_PER_IP` (60 por minuto), `SYNAPSE_HSTS_MAX_AGE` (180 dias), `SYNAPSE_BEHIND_TRUSTED_PROXY` (usar `X-Forwarded-For`, somente atrás de proxy) e `SYNAPSE_STREAMLIT_BIND`. Na API de agentes: `SYNAPSE_AGENT_API_WORKERS` (32), `SYNAPSE_AGENT_API_MAX_CONNECTIONS` (256), `SYNAPSE_AGENT_API_BACKLOG` (512), `SYNAPSE_AGENT_ENROLL_PER_IP_MIN` (30), `SYNAPSE_AGENT_INGEST_PER_IP_MIN` (300), `SYNAPSE_AGENT_JSON_MAX_DEPTH` (24), `SYNAPSE_AGENT_JSON_MAX_ITEMS` (20000) e `SYNAPSE_AGENT_TRUSTED_PROXIES` (IPs de proxy confiável). A tabela completa está em [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md).

`restrict_clients` e o conjunto autorizado filtram clientes, máquinas, acessos, atividades, chamados, financeiro, dashboards, SNMP e relatórios. O servidor impede gravações fora do escopo. Revelar uma senha exige `can_view_access_passwords` e revalida o vínculo; gera `REVEAL_ACCESS_PASSWORD`. Não logue credenciais nem transmita `config.json`/token para suporte não autorizado.

## 7. Matriz de permissões

A tabela mostra o controle efetivo implementado. Admin tem acesso integral. Operador depende de módulos e flags; visualizador sem dashboard_viewer somente consulta módulos marcados. Um módulo com `none` não é listado/autenticado. `finance` usa também os aliases legados `full`.

| Controle | Efeito e aplicação |
|---|---|
| `module_permissions` / `module_access_level` | `none`, `view` ou `edit` por módulo: clients, machines, accesses, monitoring, reports, crm, proposals, tickets e finance. View não libera gravação. |
| `can_edit_module` | Exige `edit`; cadastro/edição de clientes, máquinas e acessos; configuração/atribuição de monitoração. |
| `can_delete_clients`, `can_delete_machines` | Exclusão para operador; admin também autorizado; não concedem permissão de consulta por si. |
| `can_view_access_passwords` | Revelar/ocultar senha, com verificação do cliente e auditoria; não exige imprimir o segredo no log. |
| `can_access_reports` | Menu Relatórios e exportação/visualizações autorizadas; integrado a `reports=view/edit`. |
| `can_access_finance`, `finance_access_level` | `view` consulta; `full` altera/importa/concilia. `edit` financeiro é normalizado para full. |
| `can_access_tickets` | Consulta do módulo; edição exige permissão de tickets=edit. |
| `can_log_ticket_activity` | Registrar atividade vinculada ao chamado, além de edição; exclusiva admin ou flag de operador. |
| `can_delete_tickets` | Exclusão destrutiva de chamado para operador; admin autorizado. Arquivamento é governado pela edição, não pelo mesmo flag. |
| `can_receive_payment_alerts` | Receber alertas financeiros, exige acesso financeiro autorizado e conta ativa. |
| `dashboard_viewer`, `dashboard_viewer_no_idle_expiration` | Somente painéis para não-admin; exceção ociosa depende da combinação dos dois flags. |
| `restrict_clients`, vínculo usuário/cliente | Limita todo registro consultado/gravado aos clientes selecionados; lista vazia com restrição impede novas operações fora do escopo. |
| `idle_timeout_minutes` | Limite ocioso da conta: 5,10,15,20,25,30,35 minutos; default 15. |
| `role`, `active` | Admin/operator/viewer; conta inativa não autentica nem grava. Reabertura é somente admin. |
| `mfa_exempt`, MFA configurado | Exceção administrativa explícita; padrão exige TOTP; redefinição revoga sessões. |

Módulos não podem ser escolhidos como `edit` no visualizador; a edição de usuários/administração é do admin. Operador não recebe acesso automático a configurações por ter edição em clientes/máquinas. A ficha de usuário controla cadastros, mas não contorna proteções do servidor.

## 8. Módulos e fluxos detalhados

### Clientes, máquinas e acessos

Clientes usa uma entrada com cartões, nome de exibição `company_label`, busca, **Visualizar**, **Editar** e **Cadastrar cliente**. Detalhe/edição usam a área principal e voltam à lista. Campos cobrem contato/empresa, e-mails adicionais, documentos validados, domínios de triagem, canais/Telegram, contrato, SLA, tipo de atendimento VIP/NORMAL/AVULSO, valor mensal, cobrança manual e cadastro fiscal/notas.

Máquinas tem filtro por empresa e paginação 25/50/100. Cadastro inclui tipo, SO, IP IPv4/IPv6, série, serviços, observações e tags. IDs são por cliente. Servidores podem ser virtualizadores; VMs precisam de virtualizador do mesmo cliente. Plataformas de virtualização incluem Hyper-V, ProMox, VMware, Xen, VirtualBox, KVM e Nutanix. Atividades guardam data, início/fim, descrição e classificação.

Acessos lista credenciais por máquina/cliente, com filtro e paginação. Cadastro exige serviço e senha; o formulário mostra somente clientes com máquinas e máquinas do cliente. Senhas são cifradas e reveladas apenas com permissão específica.

### Chamados

A tela tem duas visões (Dashboard e Lista) e a fila abre em **Em aberto** (Novo, Em triagem, Em andamento). Categorias Fechados, Excluídos e Cancelados só para administradores. Filtros: Cliente (salvo por usuário em `ticket_user_preferences`, sem migração em instalações existentes), busca, prioridade e responsável; 100 itens por página e paginação só quando há mais de uma. Clicar na linha abre o chamado em tela própria com **Voltar à lista**; ao voltar, os filtros de Situação e Cliente são preservados. Estados: Novo, Em triagem, Em andamento, Resolvido, Fechado, Cancelado. Prioridades: Baixa, Normal, Alta, Urgente. Os chamados arquivados são separados, não uma fila ativa.

Novo chamado registra cliente, máquina opcional, solicitante/e-mail, título, descrição, prioridade, responsável e campos personalizados. Triagem corrige associação com escopo; mesclagem referencia o destino. Atividade vinculada usa autorização específica. Anexos são armazenados fora do banco com limites **20 MiB/arquivo, 50 MiB/lote, 10 arquivos** e **escopo** por anexo (`scope = 'client' | 'internal'`, coluna criada em instalação nova; sem ALTER TABLE em runtime, com fallback quando a coluna não existe). Cada anexo mostra o rótulo **Vai ao cliente** ou **Interno**.

A linha do tempo reúne edição, estados, atribuições, anexos, atividade e marcos. Cada evento recebe uma etiqueta calculada por `ticket_timeline.timeline_kind`: **Enviado ao cliente**, **Recebido**, **🔒 Interno** ou **Sistema**, filtrável por pills. Códigos `[cid:…]` são trocados por "[imagem inline]" (`ticket_email._message_body`) e assinaturas recolhidas. **Anexos recebidos por e-mail** (abertura ou resposta, inclusive imagens coladas no corpo) são importados no chamado como **📥 Recebido do cliente** (`scope='received'`): passam pela mesma validação do upload manual (`ticket_attachments.validate_upload`: extensão, formato real, ZIP sem travessia/criptografia e tamanho) e ficam disponíveis para download e **Exibir imagem**; nunca são reenviados sozinhos ao cliente. Limites do e-mail: até **20 partes** por mensagem, **20 MiB** por arquivo (mensagem ≤ 16 MiB) e **64 MiB** de anexos por sincronização (o excedente fica só na caixa e é indicado na nota). O texto do chamado recebe uma linha *Anexos recebidos: …* e *Anexos ignorados: nome (motivo)*, e cada anexo aparece na linha do tempo como **Anexo recebido do cliente** (etiqueta **Recebido**). Bancos anteriores à 1.6.42 têm o `CHECK` de `ticket_attachments.scope` ampliado no primeiro boot, sem migração manual. Corpos de e-mail com HTML são exibidos como texto (`_plain_ticket_text`). Resolvidos/Fechados são somente leitura; **somente admin reabre**. Comentário/nota interna não é enviado ao cliente. Resposta externa é envio explícito. Arquivar/desarquivar é distinto de excluir. Exclusão remove dependentes e exige permissão própria.

**Interação (1.6.21–1.6.22):** três abas coloridas com botão próprio — **Responder ao cliente** (destinatário visível; indisponível com aviso sem e-mail do solicitante ou sem conta SMTP), **Nota interna** (**Salvar nota (não envia ao cliente)**; aviso interno por Telegram quando configurado) e **Atividade** (**Registrar atividade**; tempo vazio por padrão, com cronômetro; uma única caixa **Notificar o cliente sobre esta atividade**, desmarcada; marcada, mostra **Canais deste aviso** com **E-mail** sempre selecionado e **E-mail de resposta ao cliente** pré-selecionado com o e-mail do solicitante, seguido dos contatos do cliente e de *Não enviar e-mail*). Anexos de imagem raster (PNG/JPEG/GIF/WebP/BMP) têm **Exibir imagem** na lista e na linha do tempo, com validação de assinatura do arquivo (`attachment_is_previewable_image`; SVG bloqueado). Clicar em Responder assume o bloqueio (`record_edit_locks` com `owner_session_hash`; a mesma conta retoma o bloqueio após recarregar). **Classificação** aparece em uma linha com diálogo de duas colunas (`ticket_classification.classification_grid`), derivados abaixo do pai, botões Salvar/Limpar/Cancelar na mesma linha; Cancelar descarta e restaura.

SLA aceita texto contratual e extrai duração numérica explícita de minutos/horas/dias, em tempo corrido do servidor, sem calendário comercial. Não interpreta SLA 24x7 ou com **úteis** como duração de vencimento. Prazo não muda estado. Limpar a marcação de SLA e arquivar são ações distintas.

### E-mail de chamados e campos encadeados

Configuração IMAP aceita provedor comum, Google, Microsoft 365 ou OAuth2 genérico, host/porta/pasta/usuário/credenciais, intervalo **2/5/10/15/20 min**, validação e estado. Worker roda com o servidor; importa até **100 mensagens recentes por ciclo**, limite de **16 MiB/mensagem**, corpo até **8.000 caracteres**, deduplicação por caixa/Message-ID. Persistência precede marcar lida/mover para **Chamados Processados** quando o servidor oferece operação segura. Sincronização manual acessa caixa real e exige confirmação.

Múltiplas regras de classificação por cliente (1 a 10 critérios cada; `match_mode` **E** `all` ou **OU** `any`, padrão E) combinam critérios exatos, trechos ou regex restrita (até 256 caracteres, um único quantificador, sem grupos/alternância). Todas as regras ativas são avaliadas; conflito entre clientes ou falta de associação segura fica para triagem manual (**Ambígua**/**Sem categorização**). Quando nenhuma regra corresponde, os domínios cadastrados no cliente (até 50 por cliente) são aplicados como fallback, mesmo que existam regras para outros clientes. Assunto com prefixos RE:/FW:/FWD:/ENC:, etiquetas [..] e "Atualização do chamado #N:" também corresponde a regras escritas sem prefixo, e regras de remetente usam o Reply-To quando o From é um formulário/robô. As regras só se aplicam a mensagens que podem abrir novo chamado, não a respostas de threads existentes. O ID do chamado no assunto e sinais de resposta ajudam a associar a thread; não associa remetente diferente ou thread ambígua automaticamente. Referência de preenchimento: [REGRAS_CLASSIFICACAO_CHAMADOS.md](REGRAS_CLASSIFICACAO_CHAMADOS.md).

Campos são do tipo seleção, com nome/chave, rótulo, obrigatoriedade, opções, estado e encadeamento ao pai. Respostas ficam gravadas como snapshot por chamado; alterar opções não reescreve histórico. Respostas prontas podem ser editadas/ativadas e sugeridas por status, forma de atendimento e causa. Sugestão é texto editável, não envio automático.

Retenção de chamados oferece **6 meses, 1 ano, 3 anos, 5 anos e 10 anos**, desabilitada por padrão. Somente remove com política habilitada e criação/última atualização anteriores ao corte, em lotes e com remoção de registros dependentes. Visualizadores podem consultar conforme escopo, sem apagar.

### CRM e propostas

CRM contém Oportunidades e Propostas. Oportunidades mantém cliente/contato, título, valor, etapa, probabilidade, previsão e observações, com histórico comercial. Propostas usam editor, itens/serviços, valores/condições/validade, modelos reutilizáveis e revisões. Ações de criar/gerenciar dependem do módulo autorizado.

Com `PUBLIC_APP_URL`, o link HTTPS permite consulta/aceite público com token; a resposta é persistida com aceite e dados. O CRM recebe o retorno comercial. Gerar link não equivale a enviar e-mail; aceite não gera fatura automaticamente. Não há cobrança financeira a partir da proposta.

### Financeiro

As sete abas são **Faturas e NFS-e**, **Contratos e cobranças**, **Entradas e saídas**, **Importar OFX**, **Reconciliação**, **Meios de pagamento** e **Relatórios financeiros**. Faturas tem subabas de cadastro, visualização e edição/remoção, com estados Rascunho, A emitir manualmente, Emitida, Paga, Cancelada. NFS-e é rascunho/manual, sem emissão fiscal automática.

OFX 1.x/2.x é limitado a **10 MB/50.000 transações únicas**, FITID obrigatório, datas/valores validados e deduplicação. Reconciliação exige **valor exato ao centavo**, saldo restante e registro autorizado. Não ocorre baixa bancária nem cobrança automática. Conciliações precisam ser desfeitas antes de remover/cancelar registro ou diminuir fatura abaixo do conciliado. Lançamentos e meios de pagamento são manuais. Relatórios filtram cliente/período/estado para acompanhamento interno.

### Relatórios e Minha empresa

Relatórios fornece PDFs de clientes, máquinas, contratos, atividades, chamados e monitoração autorizados. Atividades do cliente são ordenadas por data e hora, da mais antiga para a mais nova (opção *Mais recentes primeiro* só se selecionada no relatório), com filtro de período. Saída usa título/empresa/logo, data-hora do servidor e páginas. **Configurações → Minha Empresa** (somente administrador, acima de Usuários) mantém dados cadastrais/endereço/contatos da prestadora e configuração dos PDFs; o admin é quem administra essas configurações.

## 9. Monitoração e dashboards

Abas principais: **Visão Geral** (painel padrão por cliente), **Dashboards** (dashboards personalizados), **Dispositivos** (subabas *Painel Geral*, *Detalhes da Máquina* e *Dispositivos SNMP*), **Administração** (subabas *Agentes, chaves e SNMP* e *Downloads do agente*) e **Relatórios**. A organização anterior (oito abas) é convertida automaticamente ao abrir a tela; só a aba e a subaba abertas são executadas.

**Relatórios SCA de segurança** ficam no mesmo seletor **Tipo de relatório de monitoração** da aba **Relatórios**: *SCA — Avaliação de Segurança por Cliente (CIS)*, *SCA — Avaliação de Segurança de todas as máquinas* (com filtro de cliente opcional) e *SCA — Conformidade por controle CIS Controls v8*. O PDF traz o resumo por máquina da última avaliação (perfil, conformidade, OK, críticas, alertas, não avaliadas, estado geral, exceções ativas e se o resultado conta na saúde do host), as verificações com pendência ordenadas com críticas primeiro e a **Recomendação da solução** de cada regra, a conformidade por controle CIS v8 (todas as máquinas e detalhe por máquina) e o histórico das avaliações do período escolhido. O histórico não repete dados: cada avaliação e cada resultado (mesmo em dias diferentes) aparece uma única vez, e o título mostra apenas a quantidade de registros realmente existentes no período. O escopo respeita os clientes permitidos ao usuário. Conta dashboard_viewer vê somente as três primeiras. A gestão exige edição/admin.

Um **filtro global de cliente** (abaixo do título, salvo por usuário em `telemetry.monitoring_user_preferences`; “Todos os clientes” só quando escolhido) vale para todas as abas e relatórios; só a aba aberta é carregada e os widgets usam `persist_state="page"`. Visão Geral de Clientes apresenta saúde e inventário por cliente (indicadores OK/Atenção/Crítico, grade fixa com **Editar layout → Salvar layout / Descartar alterações** em rascunho). Painel Geral mostra agentes/SNMP e causas atuais de Atenção/Crítico, com contagem unificada de hosts (agentes + SNMP). Detalhes da Máquina abre com o **motivo do estado atual** no topo e apresenta menu SCA, painéis SNMP do agente coletor, métricas, hardware, serviços/processos e eventos. Cada alerta de WARN/CRIT descreve o item específico da checagem (partição, serviço, processo, plugin e métrica fora do limite, regra SCA, CVE, disco SMART), o valor/resultado informado e a ação sugerida; as transições de estado registram apenas os itens que mudaram (`telemetry_events.changes_json`). Dispositivos SNMP mostra alvo/coletor, sistema/interfaces/OIDs e eventos.

A aba Dashboards seleciona cliente, página Grade/Mapa, rotação de **10/15/30/60/120/300 s**, atualização de **15/30 s,1/2/5/10 min** ou desativada. O layout tem rascunho e lock por dashboard. Grade organiza itens descobertos em modelos/gráficos; Mapa usa imagem PNG/JPEG/WebP até **4 MB** e marcadores vinculados ao host/item. Editar posições/tamanhos/marcadores e **Salvar dashboard** torna permanente; descartar conserva o anterior. Exclusão exige confirmação.

**Tela cheia** oculta barra lateral/controles/rodapé do aplicativo e usa área transparente de fundo. Proporções **16:9, 16:10, 21:9 ou Full** são armazenadas por página. Full ocupa a área disponível. Rotação só percorre páginas habilitadas e pode ser pausada. Escape/controle sai da tela cheia. A janela pode estar sujeita às permissões do navegador para tela cheia nativa.

### Política do agente

Agentes são **push**: iniciam conexão de saída ao servidor, sem listener/porta de entrada no cliente. Intervalos configuráveis da política: **1, 2, 3 ou 5 minutos**, padrão 60 s. Offline padrão: 300 s, ajustável em minutos. Limites padrão: CPU/RAM Warn/Crit **80/95%**, disco **80/90%**, TCP **5.000/15.000**. A política controla CPU, RAM, discos, TCP, rede, serviços, processos e itens/plugins habilitados.

Serviços e discos descobertos permitem seleção e limites individuais. A conta do agente deve consultar serviços, logs e hardware com privilégios necessários. O cliente mantém buffer local cifrado de telemetria (`telemetry-spool/`) e envia ordem/sequência original ao reconectar. Não apague `.spool-key`: sem ele amostras pendentes são irrecuperáveis.

**Discos monitorados via SMART (agente 1.5.0).** No painel do agente há o menu **Discos monitorados via SMART (saúde, temperatura e setores)**: o administrador marca ou desmarca cada disco físico que o agente deve avaliar via SMART e define a temperatura WARN (padrão 50 °C) e CRIT (padrão 60 °C). A seleção vai na política (`smart_devices`); o agente lê **somente os discos marcados** e devolve `smart` (saúde, temperatura, setores pendentes/realocados/não corrigíveis, desgaste e aviso crítico NVMe) e `block_devices` (lista para a tela). Cada disco marcado vira o item `SMART [disco]` em `monitoring_service_latest` com as mesmas regras de notificação e de chamados dos demais itens; discos desmarcados não são lidos nem contam para a saúde do host. No Linux exige `smartmontools` (`smartctl`); NVMe precisa de `CAP_SYS_ADMIN` via drop-in. Passo a passo em [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md), seção 6.3.

**Limiares por item e direção do alerta (servidor 1.6.17).** Na tabela **Regras por item monitorado** (agente ou alvo SNMP), célula **vazia** = item sem limiar, Warn preenchido = alerta **WARN quando o valor for ≥**, Warn maior que Crit = limiar **mínimo** (**CRIT quando ≤**, ex.: espaço livre). O agente 1.6.4 envia a direção de cada métrica no performance data (`~` = mínimo) e regras antigas com `0` gravadas por engano (fonte do falso CRIT de Windows Update) são ignoradas e removidas na próxima gravação. O antigo falso "Logs de segurança indisponíveis: falha de leitura ou permissão" no Windows (quando não havia eventos no período) foi corrigido no agente 1.6.5.

**Checagens nativas do Windows.** *OS Updates & Reboot* (WUA: pendentes e de segurança, reboot pendente), *Security Logs* (logons falhos 4625/4771, bloqueios 4740, limpeza do log 1102 e alertas do Defender 1116/1117 na última hora) e o plugin *Synapse: Windows Antivirus*, que desde o agente 1.6.4 reconhece Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike e SentinelOne (ativo, proteção em tempo real e idade das assinaturas; sem produto ativo = CRIT). Detalhes em [AGENTE_CHECKS_PLATAFORMAS.md](AGENTE_CHECKS_PLATAFORMAS.md) e [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md), seção 6.4.

Checks de API REST executam HTTP local conforme a configuração do agente. Não representam acesso do servidor à rede do cliente. Não há menu de checks DNS/TCP/TLS/HTTP/SSH de alvo; referências técnicas de ferramentas de monitoração não alteram esse conjunto.

## 10. Avaliação de Segurança (SCA · CIS, SSG, STIG, HardeningKitty e vulnerabilidades)

O agente 1.4.2 executa, localmente e somente leitura, os catálogos selecionados pelo administrador. Catálogos do pacote em `sca/*.json`: `linux-cis-l1` (52 regras) e `windows-cis-l1` (16 regras) do CIS Benchmark Nível 1, com subcontroles do CIS Controls v8; `ssg-<ubuntu2204|ubuntu2404|debian12|rhel9>-cis-l1/l2` e `ssg-<ubuntu2204|rhel9>-stig` convertidos do SCAP Security Guide (ComplianceAsCode); `hardeningkitty-disa-stig` e `hardeningkitty-ms-baseline` (Windows 10/11/Server). Os verificadores são embutidos no binário (`go:embed`). A política envia somente os perfis ativos aplicáveis ao SO do agente e à categoria da máquina (desktop, servidor, notebook, firewall, roteador, NAS, VM, outro), com hash: se nada mudou o servidor responde `unchanged` (agente 1.4.1). Os resultados retornam no campo `sca` da telemetria cifrada e viram itens `SCA [perfil]: <título>` (ou `SCA: <título>` no modo legado CIS Nível 1) em `monitoring_service_latest`, com transições, notificações e chamados automáticos. A frequência SCA e CVE permite 1, 2, 3, 4 ou 6 execuções diárias, espaçadas igualmente em 24/N horas (24, 12, 8, 6 ou 4 h). A janela local opcional (`window_start`/`window_end`; agente 1.4.1+) define somente o horário preferido da primeira coleta; as execuções seguintes mantêm a cadência mesmo fora da janela — por exemplo, 3 execuções iniciadas às 02:00 ocorrem às 02:00, 10:00 e 18:00. O inventário de pacotes (`dpkg`, `rpm`, `apk`, somente leitura) é consultado no servidor na base OSV e vira itens `VULN [CVE] pacote`. Tabelas: `telemetry.sca_runs`, `telemetry.sca_rule_results`, `telemetry.sca_observations`, `app.sca_overrides`, `app.sca_exceptions`, `app.sca_catalog_profiles`, `app.sca_catalog_events`, `app.vuln_osv_cache`, `app.vuln_osv_details`. Configuração cifrada em `integration_settings.sca_settings` (desligada por padrão, 1 execução/dia, aprendizado ligado, perfis por SO e categoria, CVE, feed mensal). Código: `sca_catalog.py`, `sca_catalog_store.py` (versões, aprovação, bundles HMAC, feed e consulta mensal às fontes oficiais), `sca_vuln.py` (OSV), `security_sca.py`, `sca_ui.py`, `sca_ui_catalog.py`. Referência completa: [AVALIACAO_SEGURANCA_SCA.md](AVALIACAO_SEGURANCA_SCA.md).

**Notificações do SCA (sem repetição).** O agente reenvia o último resultado do SCA e do inventário de CVE em cada telemetria (60 s). O servidor processa cada avaliação uma única vez (identificada por `evaluated_at` + `policy_hash`, ou `collected_at` no inventário), mantém os itens `SCA …`/`VULN …` fora da poda da telemetria comum e notifica **somente mudanças de estado** — nunca a permanência do estado nem alterações apenas no texto do resultado. Cada item segue as mesmas regras de notificação e agrupamento (imediato, quantidade, janela de tempo, quantidade + tempo) dos demais itens monitorados; o evento de Segurança do item é entregue como a transição daquele item, sem mensagem extra. Para limpar mensagens antigas no Telegram: em **Monitoração › Notificações › Fila de notificações** use **Limpar todas as notificações pendentes (apenas administrador)**; no Telegram, o bot só apaga as próprias mensagens com menos de 48 h.

## 10.1 Blindagem do serviço do agente (Linux e Windows)

O agente precisa de privilégio elevado para ler `/etc/shadow`, listar regras de firewall (`nft`/`iptables`), varrer arquivos SUID/SGID, executar scripts locais e atualizar o próprio binário. Para reduzir o impacto caso algum script, plugin ou falha do agente seja explorado, o serviço é instalado **blindado** em todos os caminhos de instalação (script interativo e `install-service` manual).

#### Linux (systemd)

`/etc/systemd/system/SynapseAgent.service` contém, além do `ExecStart` com o caminho real do binário e do `config.json`:

| Diretiva | Efeito |
|---|---|
| `NoNewPrivileges=yes` | Processos e scripts não ganham privilégio extra (setuid/`sudo` interno falha). |
| `CapabilityBoundingSet=...` | Só capacidades necessárias: leitura privilegiada, rede (SNMP, TCP/TLS/HTTP, ping, `nft list`), processos (`ps`/`ss -p`), SMART SATA/SCSI. Sem `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_TIME`. |
| `ProtectSystem=strict` + `ReadWritePaths=/etc/synapse-agent /usr/local/bin /var/log /var/tmp /run` | O resto do sistema de arquivos fica somente leitura; o agente só escreve onde precisa (config, spool, plugins, auto-atualização). |
| `ProtectHome=read-only` | Diretórios de usuários não podem ser alterados. |
| `PrivateTmp=yes` | `/tmp` privado do serviço. |
| `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | Kernel, módulos, `/proc/sys`, cgroups, relógio e hostname protegidos. |
| `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID` | Sem troca de personalidade, tempo real ou criação de arquivos SUID/SGID. |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` | Só sockets usados pelo agente. |
| `SystemCallFilter=@system-service` | Chamadas de sistema de serviço comum; as demais retornam `EPERM`. |

Verificação no host:

```bash
sudo systemd-analyze security SynapseAgent.service   # exposição ~4.8 (OK)
sudo systemctl cat SynapseAgent.service | grep -E 'ProtectSystem|CapabilityBoundingSet|NoNewPrivileges'
```

Ajustes pontuais sem editar o arquivo instalado (sobrevivem a atualizações do agente):

```bash
sudo systemctl edit SynapseAgent.service
# Exemplo — script de cliente que precisa escrever em /opt:
# [Service]
# ReadWritePaths=/opt/meu-script
# Exemplo — SMART de discos NVMe:
# [Service]
# CapabilityBoundingSet=... CAP_SYS_ADMIN
```

Efeitos conhecidos: plugins ou scripts que escrevem fora de `/etc/synapse-agent`, `/var/log`, `/tmp`, `/var/tmp` e `/run` falham (ponto de montagem somente leitura); SMART de NVMe pede `CAP_SYS_ADMIN` via drop-in; scripts com JIT (Node.js) funcionam, pois `MemoryDenyWriteExecute` não é usado; leitura de discos via SMART SATA/SCSI funciona (`CAP_SYS_RAWIO`).

#### Windows (Serviço do Windows)

`install_windows.ps1` protege as pastas antes de copiar o binário:

```powershell
icacls "C:\Program Files\SynapseAgent" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administradores:(OI)(CI)F" "Usuários:(OI)(CI)RX"
icacls "C:\ProgramData\SynapseAgent"     /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administradores:(OI)(CI)F" "Usuários:(OI)(CI)RX"
```

(Nomes dos grupos traduzidos automaticamente pelo SID em cada idioma do Windows.)

Depois da instalação do serviço, o agente aplica (idempotente, também na atualização):

- **DACL restrita do serviço**: somente `SYSTEM` e `Administradores` podem iniciar, parar, reconfigurar ou consultar o serviço; usuários interativos perdem até a leitura.
- **Início automático atrasado** (`SERVICE_CONFIG_DELAYED_AUTO_START_INFO`), reduzindo a janela após o logon.
- **Recuperação por falha**: reinício em 60 s, 2 min e 5 min, com contador reiniciado a cada 24 h (equivale a `sc failure SynapseAgent reset= 86400 actions= restart/60000/restart/120000/restart/300000`).

O `config.json` continua protegido por DACL restrita aplicada pelo próprio agente (SYSTEM + Administradores).

Verificação no host (PowerShell como Administrador):

```powershell
sc.exe sdshow SynapseAgent      # deve conter apenas (A;;...;;;SY) e (A;;...;;;BA)
sc.exe qfailure SynapseAgent
```

## 10. Agentes Go: instalação e operação

Consulte [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md) para os binários e plataformas. Oferece Linux amd64/arm64, Windows amd64/arm64, FreeBSD amd64/arm64, OpenBSD amd64 e macOS amd64/arm64. Binário estático não requer Go/Java/.NET/Node no cliente; scripts podem exigir shell/PowerShell/Python conforme seu conteúdo.

1. Cadastre a máquina no servidor com modo agente, intervalo e coletor SNMP se necessário.
2. Em **Monitoração → Agentes, Chaves e SNMP**, gere token único e copie-o. Ele expira e só pode ser usado na negociação autorizada.
3. Copie binário compatível e instalador, e valide TLS/CA e relógio ±5 min.
4. Instale como serviço privilegiado mínimo e acompanhe primeiro contato, política e telemetria.

### Linux com SynapseAgent

```bash
sudo install -m 0755 ./synapse-agent-linux-amd64 /usr/local/bin/synapse-agent
sudo mkdir -p /etc/synapse-agent
sudo chmod 0700 /etc/synapse-agent
sudo /usr/local/bin/synapse-agent enroll \
  --server "https://SEU_SERVIDOR:8766" \
  --token "SEU_TOKEN_UNICO" --interval 60 \
  --config /etc/synapse-agent/config.json \
  --ca-cert /etc/synapse-agent/server.crt
sudo /usr/local/bin/synapse-agent install-service --config /etc/synapse-agent/config.json
sudo /usr/local/bin/synapse-agent start-service --config /etc/synapse-agent/config.json
sudo systemctl status SynapseAgent.service --no-pager
sudo /usr/local/bin/synapse-agent status --config /etc/synapse-agent/config.json
sudo journalctl -u SynapseAgent.service -n 100 --no-pager
sudo /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json
```

Omita `--ca-cert` quando usar CA pública já confiável. Para CA interna/autoassinada, use a CA/certificado aprovado. Validação TLS não deve ser desativada. O agente valida o nome do certificado e a cadeia até uma CA do sistema; `server_url` deve usar o mesmo nome do certificado (IP não funciona sem SAN de IP). Atrás de proxy reverso (recomendado), o nginx encerra o TLS na porta 443 e encaminha `location /api/agent/` para `https://127.0.0.1:8766` com `client_max_body_size 4m` (a API aceita 2 MiB por envio); o agente usa `https://monitor.suaempresa.com` sem porta. O template `deploy/nginx/synapse-admin.conf` já traz esse bloco, e o `scripts/install_protection.sh` pergunta se os agentes ficam na 443 (e aí fecha a 8766) ou continuam na porta própria. Com `SYNAPSE_AGENT_TRUSTED_PROXIES=127.0.0.1` o servidor registra o IP real do cliente. No modo direto (porta 8766), a API usa `TLS_CERT_PATH`/`TLS_KEY_PATH` (padrão `tls/server.crt`); domínios internos exigem CA interna ou `--ca-cert`. Detalhes e exemplo nginx em [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md). O script interativo `synapse-agent/scripts/install_linux.sh` automatiza pareamento/instalação e pergunta URL, token e certificado. Os binários/distribuição ficam em `synapse-agent/dist/`; recompilar usa `make test` e `make build-all`, gerando manifesto com tamanho/SHA-256.

### `check_policy_pending`: causa e resolução

Siga [CHECK_POLICY_PENDING.md](CHECK_POLICY_PENDING.md). O estado indica que o agente ainda não confirmou o fingerprint da política assinada atual. Não é falha comprovada de um alvo. Resolva na ordem:

1. Confirme cadastro, vínculo correto, modo agente e ausência de duplicidade.
2. Confira último contato e estado online/offline; corrija rede/TLS se estiver antigo.
3. Confira versão/plataforma no manifesto e compatibilidade.
4. Aguarde nova telemetria autenticada e confira política/fingerprint aplicados.
5. Verifique DNS/proxy/firewall, relógio e certificado; correção deve permitir saída, sem abrir entrada no cliente.
6. Leia logs do agente e servidor sem compartilhar segredos. Compare política desejada versus habilitada.
7. Se contato funciona e persiste, reinicie o serviço seguro e execute **uma** coleta `once`.
8. Persistindo, solicite revisão administrativa e atualização oficial compatível.

Resultado esperado: `check_policy_applied: true` e fingerprint correspondente à política atual. Não edite banco de produção para apagar o pendente. `once`/`status` não substituem confirmação autenticada no servidor. Serviço padrão: Linux `SynapseAgent.service`, Windows/FreeBSD/macOS `SynapseAgent`; rc.d OpenBSD documentado como `synapse_agent`.

### SNMP, manutenção e atualização

Um coletor pareado pode consultar SNMP v1/v2c/v3. Credenciais por host/alvo são cifradas e entregues ao coletor; salvar campo vazio preserva o valor existente. Máquina SNMP continua sendo host do cliente e não recebe agente/token nem executa plugin. Teste SNMP acompanha pedido até sucesso/falha/expiração confirmado.

Janela de manutenção desativa envios, mantendo estados visíveis. Notificações de alerta têm regras por host/item/SNMP, IDs únicos de cinco dígitos, seleção de clientes/hosts/tags e escopos autorizados. **Imediato**, **quantidade (2–500)**, **tempo (5–3.600 s)** ou **ambos** agrupam; só a última notificação é mostrada, com primeira/última ocorrência e contagem. Apenas transições de estado geram nova notificação. Regras são editáveis, silenciáveis e excluíveis; dependências/flapping controlam supressão.

Integração de chamados abre em WARN/CRIT permitido e fecha o correlacionado ao retorno OK, com regra global e regra de host/item habilitadas. **Solicitar atualização segura** requer agente conectado e release compatível; agente valida manifesto e integridade, substitui executável preservando chave/`config.json`. Cancelamento antes do contato é suportado. O administrador pode atualizar em lote pelo botão **Atualizar todos os agentes** (abaixo do filtro global de cliente, com caixa de confirmação): o lote respeita cliente selecionado, status, versão, pedido pendente e binário por plataforma, mostra os agentes que ficaram de fora com o motivo e registra `REQUEST_AGENT_UPDATE_BULK` na auditoria; operadores com edição atualizam individualmente. Revogar invalida chaves; revogar/renegociar gera nova identidade/token sem apagar histórico.

## 11. Plugins e triagem antimalware

Modelos prontos e novos scripts personalizados passam por revisão, confirmação explícita de ciência e triagem. Somente admin pode cadastrar/editar/habilitar/desabilitar/excluir catálogo; atribuir depende de edição/admin e escopo. Testar sintaxe e habilitar aplica regras e scanner; a entrega revalida antes de compor política.

Plugins executam **localmente no host cliente, sem sandbox**, com identidade/privilégios do serviço do agente. Não há execução de scripts no servidor. Assinatura Ed25519, SHA-256, TLS e timeout reforçam integridade/controle, não isolamento. Um script pode acessar recursos permitidos ao usuário, alterar arquivos ou comprometer a máquina. O administrador precisa revisar origem/código, testar em ambiente controlado e limitar acesso.

Regras heurísticas do Synapse e ocorrências ficam no banco. ClamAV opcional, quando instalado no servidor, examina arquivo temporário com timeout de 12 s; erro/indisponibilidade/infecção bloqueia entrega. O Synapse não instala/atualiza ClamAV. YARA/AMSI não são mecanismos integrados. Regras, eventos, SHA-256, fase, mecanismo e ocorrências permitem revisão; não há liberação automática. Ver [SEGURANCA_TRIAGEM_SCRIPTS.md](SEGURANCA_TRIAGEM_SCRIPTS.md).

A proteção do servidor (Streamlit endurecido, gateway, API de agentes, nginx opcional, firewall ufw/iptables, fail2ban, sysctl, systemd, AppArmor), o instalador `scripts/install_protection.sh`, a auditoria `scripts/server_security_audit.py` e o teste de carga `scripts/agent_load_test.py` estão descritos em [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md), com resultados de 200, 400, 600 e 800 agentes e o dimensionamento de hardware por quantidade de agentes.

Descoberta mostra itens pendentes para aprovação/rejeição e órfãs/retidas com histórico. Desmarcar item/plugin remove da política; plugin atribuído deixa de ser enviado e arquivo gerenciado é removido no próximo contato. Veto local pode bloquear plugins remotos independentemente da política do servidor:

```bash
sudo /usr/local/bin/synapse-agent plugins mode --allow-remote=false
```

## 12. Logs, retenção e auditoria

**Auditoria da aplicação** fica em `app.audit_logs`, com usuário, ação, entidade, detalhes, horário do servidor. Cobre operações de negócio, login/MFA, segurança e mudanças administrativas. A tela consulta até **5.000 registros** por consulta e exporta PDF. A política preserva **5 anos**; expurgo é explícito e registra `AUDIT_RETENTION_PURGE` transacionalmente. Não é limpeza de logs recentes.

**Logs diagnósticos de sessão/API** são fontes técnicas separadas. `session_logging.py` escreve JSON privado com permissão 0600, apenas campos fixos e códigos seguros (evento/resultado/método/status/rota/reason/duração). Não registra cookie, token, corpo de requisição ou senha. A rotação de sessão é por **mês civil**, arquivo `.YYYY-MM.gz`, compactação gzip e retenção padrão **12 meses**. Variável de retenção aceita 1–120 meses. O log corrente é reiniciado no novo mês; não apagar por simples tamanho.

A API de agentes registra eventos diagnósticos no caminho `AGENT_API_LOG` e o launcher supervisiona reinício com backoff de 5 s. A aplicação e os workers mantêm seus próprios logs; a rotação de diagnóstico de sessão não implica rotacionar todo arquivo da instalação. O launcher protege/cria logs privados, mas não impõe a mesma rotação mensal a todos.

**Eventos de segurança do host** pertencem ao SO e ferramentas nele instaladas. A telemetria de segurança pode mostrar eventos/alertas e reconhecimentos de administradores, com retenção padrão **90 dias**. Não confunda eventos do host com auditoria de negócio ou log diagnóstico da API. A retenção da telemetria/eventos é configurável e independente da auditoria de cinco anos.

## 13. Backup, restauração e manutenção

`postgres_backup.py` produz dump PostgreSQL **custom** com `pg_dump --format=custom --no-owner --no-privileges`, somente schemas Synapse, e cifra o conteúdo. Inclui `app` e `telemetry`. Arquivo criptografado não é SQL aberto nem restauração seletiva. Senha de backup deve ser guardada fora do servidor; chave Fernet não substitui senha dedicada.

Na tela **Backup e Restauração**, defina senha, armazenamento e limite, crie o backup, habilite programação/frequência/retenção e acompanhe última/próxima execução e espaço da pasta. `backup_worker.py` executa automação e retenção; a unidade systemd dedicada pode executá-lo separadamente. A chave opcional `SYNAPSE_AUTO_BACKUP_KEY` permite automação sem senha salva na interface. Teste a leitura e restauração em instalação separada.

Restauração pela aplicação exige **manutenção habilitada**, arquivo `.enc` e senha original. O fluxo usa `pg_restore --exit-on-error --single-transaction --clean --if-exists`, substitui os dados e exige confirmação do administrador. Não restaurar em banco de produção durante ensaio. **Recriar banco** exige digitar `RECRIAR` e é destrutivo; não é operação rotineira de reparo.

**TimescaleDB e backups.** Com `telemetry_samples` e `telemetry_events` como hypertables, um `pg_dump` filtrado por schema não exportaria os dados delas (ficam nos chunks de `_timescaledb_internal`). O backup detecta as hypertables da origem e grava um *bundle portátil* cifrado (`SYNAPSE-PG-BUNDLE-v1`): `base.dump` (pg_dump sem as hypertables), `tables.sql` (DDL delas como tabelas comuns) e `telemetry_samples.copy.gz`/`telemetry_events.copy.gz`. No destino, prepare o PostgreSQL e, para manter a compressão, a extensão TimescaleDB antes de restaurar (ver §13.1); depois da carga, a reconversão em hypertables e a política de compressão são refeitas quando `SYNAPSE_TIMESCALEDB=auto` e a extensão existe. A remoção das hypertables do destino (`DROP TABLE ... CASCADE`) é commit separado do `pg_restore --single-transaction`; se a restauração falhar, o app tenta repor o backup de segurança criado antes e, se isso também falhar, registra `post_restore_safety_restore_failed` e mantém o erro original. Backups antigos (formato único) restauram normalmente.

Backups guardam configurações/segredos cifrados. Sem a senha e chave corretas não há recuperação. A fila do agente e `config.json` são separados do backup do banco: proteja os arquivos do cliente e não os apague em manutenção. O conteúdo da fila e chaves privadas não devem ser compartilhados em suporte.

## 13.1 PostgreSQL com TimescaleDB

**PostgreSQL com a extensão TimescaleDB é etapa essencial de toda instalação nova, antes do primeiro acesso ao Synapse.** A integração é uma extensão do servidor PostgreSQL, não um pacote Python: TimescaleDB não aparece em `requirements.txt`, e PostgreSQL é o único backend suportado. O código não impõe versão mínima; escolha o pacote compatível com a versão do PostgreSQL instalado.

Sem a extensão, o Synapse funciona (tabelas comuns, retenção por `DELETE`), mas sem compressão, com mais disco e mais custo de limpeza. Não trate esse modo como equivalente em desempenho.

### Instalação (Debian/Ubuntu, superusuário do PostgreSQL)

1. Confira a versão do servidor (`pg_lsclusters` ou `SHOW server_version`) e escolha o pacote `timescaledb-2-postgresql-N` com **N igual à versão principal do PostgreSQL**.
2. Configure o repositório oficial (packagecloud) para o codename real da distribuição:

```bash
sudo apt update
sudo apt install -y gnupg postgresql-common apt-transport-https lsb-release wget
# Debian: troque "ubuntu" por "debian" na URL abaixo.
DISTRO_CODENAME="$(lsb_release -c -s)"
echo "deb https://packagecloud.io/timescale/timescaledb/ubuntu/ ${DISTRO_CODENAME} main" \
  | sudo tee /etc/apt/sources.list.d/timescaledb.list
wget --quiet -O - https://packagecloud.io/timescale/timescaledb/gpgkey \
  | sudo gpg --dearmor -o /etc/apt/trusted.gpg.d/timescaledb.gpg
sudo apt update
PG_MAJOR="$(sudo -u postgres psql -Atqc 'SHOW server_version' | cut -d. -f1)"
sudo apt install "timescaledb-2-postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
```

3. Confira `SHOW shared_preload_libraries` e **acrescente** `timescaledb` preservando as outras bibliotecas (ex.: `pg_stat_statements,timescaledb`). Reinicie: `sudo systemctl restart postgresql`.
4. **Depois do reinício**, crie a extensão no banco do Synapse com superusuário (o usuário do app não precisa desse privilégio):

```bash
sudo -u postgres psql -d synapse_admin -c 'CREATE EXTENSION IF NOT EXISTS timescaledb;'
sudo -u postgres psql -d synapse_admin -c "SELECT extversion FROM pg_extension WHERE extname='timescaledb';"
```

5. Inicie o Synapse e confirme o diagnóstico. Só então considere a etapa concluída:

```bash
.venv/bin/python telemetry_timescale.py --status     # mode: ready, hypertable: True nas duas tabelas
```

| Variável | Padrão | Efeito |
|---|---|---|
| `SYNAPSE_TIMESCALEDB` | `auto` | `auto` age só se a extensão existir; `off`/`0`/`false` desliga (sem consulta e sem `drop_chunks`). |
| `SYNAPSE_TIMESCALEDB_MAX_ROWS` | `5000000` | Limite de linhas por tabela para conversão automática; acima disso a conversão é adiada e fica para `--migrate`. |
| `SYNAPSE_TIMESCALEDB_COMPRESS_AFTER` | `1 day` | Idade mínima do chunk para comprimir (`second/minute/hour/day`); `0`/`off` desliga a compressão. |
| `SYNAPSE_TELEMETRY_RETENTION_DAYS` | `30` | Retenção do histórico: 30, 60, 120, 365 ou 730 dias (o servidor da API recusa 0). |

### O que o Synapse faz com a extensão

- Somente `telemetry.telemetry_samples` (eixo `collected_ts`, chunk de **1 dia**) e `telemetry.telemetry_events` (eixo `created_ts`, chunk de **7 dias**) viram hypertables. O estado mais recente, o SNMP, os serviços e os eventos de segurança continuam em tabelas comuns.
- Compressão com `segmentby = machine_id` e `orderby = <eixo de tempo> DESC`, aplicada por política (`add_compression_policy`) a chunks mais velhos que `COMPRESS_AFTER`. Comprimir não apaga dados.
- Retenção por `drop_chunks`, disparada pela ingestão a cada 20 sequências recebidas (não há política nativa nem horário fixo): descarta o **chunk inteiro** vencido, inclusive a parte dentro da janela. Sem agentes enviando, a limpeza é adiada. Se `drop_chunks` falhar (`timescaledb_drop_chunks_failed`), o expurgo tenta `DELETE`, que não funciona em chunk comprimido: corrija a causa e confira o resultado.
- As demais tabelas históricas usam `DELETE` por idade em lotes (`optional_step_failed: retention_prune` no log quando falha).

### Migração e diagnóstico

Habilitar a extensão num banco que já tem dados converte as tabelas na inicialização seguinte, em lotes de 50 000 linhas, sob advisory lock e de forma idempotente; com bases grandes isso pode demorar e segurar a inicialização. Acima de `MAX_ROWS`, a conversão é adiada (`deferred`) e o histórico continua em tabelas comuns até:

```bash
.venv/bin/python telemetry_timescale.py --status     # modo, versão da extensão, chunks e comprimidos
.venv/bin/python telemetry_timescale.py --migrate    # converte sem limite e comprime chunks fechados
.venv/bin/python telemetry_timescale.py --dsn 'host=/var/run/postgresql dbname=synapse_admin'
```

`--migrate` não executa o expurgo por retenção. Rode-o em janela de manutenção para bases grandes e confirme `resultado: ready` (código 0; `absent` = 2; outros não prontos = 1). Os workers não reexecutam o CLI: a inicialização da telemetria chama a mesma rotina.

### Backup e restauração

O bundle cifrado descrito em §13 é decidido pela origem: se houver hypertables, vai `base.dump` + `tables.sql` + `.copy.gz`. No destino, prepare o PostgreSQL e, para manter a compressão, a extensão (passos 1–4 acima) antes de restaurar; sem ela, as duas tabelas ficam como tabelas comuns. Depois da restauração, confira `--status`. O bundle não leva extensão, `shared_preload_libraries` nem parâmetros do servidor.

### Problemas comuns

- `mode: absent`: extensão não criada no banco certo, pacote incompatível ou `shared_preload_libraries` sem `timescaledb` (ou sem reinício). `CREATE EXTENSION` sem preload falha.
- `deferred`: tabela acima do limite; faça backup e rode `--migrate` em janela de manutenção.
- `error` / `timescaledb_ensure_failed`: leia o log; não presuma `ready` nem dados completos.
- Chunks não comprimidos: verifique a janela `COMPRESS_AFTER` e `timescaledb_information.jobs`.
- Dados antigos demais: a retenção depende de ingestão ativa e descarta chunks inteiros.

**Checklist:** pacote e repositório conferidos; preload preservando outras bibliotecas; PostgreSQL reiniciado; extensão criada como superusuário; `pg_dump`/`pg_restore` instalados; `--status` com `ready` e as duas hypertables; retenção escolhida; backup/restauração testados numa instalação isolada. O `install_protection.sh` e a auditoria de segurança não instalam nem verificam o TimescaleDB.

Referência oficial: [Timescale — instalação no Linux](https://docs.timescale.com/self-hosted/latest/install/installation-linux/).

## 14. Limites e responsabilidades operacionais

- Anexos: 20 MiB/arquivo, 50 MiB/lote, 10 arquivos no upload manual; anexos recebidos por e-mail: 20 partes/mensagem, 20 MiB/arquivo e 64 MiB por sincronização; API REST/recebimento de e-mail tem limites próprios, incluindo 16 MiB/IMAP.
- OFX: 10 MB e 50.000 transações únicas; e-mail: 100 mensagens por ciclo/8.000 caracteres de corpo.
- Gráfico personalizado: largura 2–12 colunas, altura 1–6 linhas; imagem de dashboard até 4 MiB; assinatura até 4 MiB e formatos raster.
- Edição: lock de 1–15 minutos; ociosidade da conta: 5–35 minutos, exceto dashboard_viewer configurado para não expirar.
- Telemetria: 30/60/120/365/730 dias; eventos de segurança: padrão 90 dias; auditoria: cinco anos.
- CRM/financeiro não emitem NFS-e nem movimentam dinheiro; relógio/SLA usam tempo corrido do servidor. Uma duração contratual com horário comercial não gera prazo automático.
- A aplicação depende de PostgreSQL, worker/servidor, credenciais e rede disponíveis. O site institucional estático não é backend de negócio nem rastreia visitantes da aplicação.

Não anuncie integração bancária automática, sandbox de plugins ou checks de alvo removidos. Referências de ferramentas conhecidas de painéis/monitoração são apenas contexto técnico; não representam serviços obrigatórios para executar esta distribuição.

## 15. Licença e distribuição

O projeto é **GNU Affero General Public License v3.0 (AGPL-3.0)**. Consulte [`LICENSE`](../LICENSE), [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) e documentos em `THIRD_PARTY_LICENSES/`. A tela Licenças e `licensing.py` expõem a licença e link do repositório público.

Disponibilizar uma versão modificada para interação remota em rede exige cumprir a seção 13 da AGPL, incluindo oferecer acesso ao código-fonte correspondente. Licença livre não elimina obrigações de proteção de dados, autorização, segurança e responsabilidade operacional. Alterações de distribuição devem preservar avisos e licenças aplicáveis.

### Habilitar/desabilitar itens e limiares por item (agentes e SNMP)

Cada host monitorado (agente ou alvo SNMP) permite escolher, item a item, o que conta na saúde, nas estatísticas e no inventário, e ajustar limiares numéricos sem mexer no check original.

- **Agentes**: *Monitoração › Administração › Agentes, chaves e SNMP ›* abrir o drop/down do agente › **Habilitar ou desabilitar itens** › tabela **Regras por item monitorado**. Colunas: **Habilitado**, **Item monitorado**, **Valor atual**, **Atenção (Warn)** e **Crítico (Crit)**.
- **SNMP**: *Monitoração › Dispositivos ›* abrir o alvo SNMP › **Habilitar/desabilitar itens e thresholds** (métricas SNMP, interfaces e OIDs, cada uma com habilitado, Warn e Crit).

Regras de funcionamento:

- Item desmarcado sai dos alertas, do estado geral do host, das estatísticas de hosts/serviços e do inventário já na próxima telemetria; ao ser marcado de novo, volta a contar.
- Desmarcar um plugin desliga a execução local no agente (arquivo gerenciado removido) e os plugins não listados no agente são removidos no próximo contato autenticado.
- Para itens numéricos, **Warn/Crit** em branco mantêm o limiar definido pelo check; valores preenchidos substituem esse limiar (limite máximo).
- **Crit menor que Warn** inverte a regra: o alerta dispara quando o valor fica **abaixo** do Crit (CRIT) ou do Warn (WARN). Útil para espaço livre, percentual de sucesso, dias de certificado, etc.
- Para plugins, o estado é recalculado a partir das métricas após aplicar os limiares; um estado UNKNOWN original só é mantido enquanto as métricas não indicam WARN/CRIT.
- **Swap em uso** é um item novo, desligado por padrão (Warn 50%, Crit 80%); habilite na tabela para monitorá-la.
- As regras ficam em `monitoring_rules.item_rules` do host (limites: 2000 itens; valores finitos até 1e15) e são aplicadas no servidor, antes do cálculo de estado, de forma idempotente.

## Versão 1.6.43 · Defesa por comportamento e dimensionamento para 600 a 2000+ agentes

**Atualização da proteção nas versões seguintes.** `scripts/update_protection.sh` atualiza nginx/fail2ban/sysctl/systemd a partir de `deploy/` sem perguntas, instala o que faltar e preserva domínio, certificado, modo dos agentes, perfil de tuning, rede confiável e `ufw`. Timer diário `synapse-protection-update.timer` (também criado pelo `install_protection.sh`). O anexo recebido por e-mail não troca mais a marcação de um arquivo já presente no chamado.



- **Bloqueio de varreduras por comportamento.** O nginx responde 444 (fecha sem responder) a qualquer pedido com cara de outro produto ou de exploit (`@fs`, `_next`, `__vite`, `.git`, `.svn`, `.env`, `wp-*`, `.php`, `actuator`, `/etc/passwd`, travessia de diretório) nas portas 80, 443 e 443 padrão. O worm React2Shell/Lilith e os scanners da porta 80 passaram a ser cortados antes de chegar ao Streamlit.
- **fail2ban com regras por ação.** `synapse-exploit` (caminho de exploit), `synapse-scan` (TLS na porta 80, `CONNECT`, `MGLNDD_`, `http://` absoluto, métodos que o Synapse não usa) e `synapse-nginx` (volume de erros 400/403/404/405/421/429/444) leem as portas 443 e 80. Não há lista de IPs: quem se comportar assim é banido, venha de onde vier. Uma semana em todas as portas para exploit e scan, 4 h para volume de erro, e `recidive` para quem volta.
- **Desafio ACME corrigido.** Na porta 80, o redirecionamento para HTTPS estava no nível do server e nunca deixava o certbot validar o domínio com `certbot --webroot`. Agora fica em `location /`.
- **`scripts/analyze_access_log.py`.** Separa visitante de ataque pelos logs do nginx, marca o IP de conexão válida (`--trust`) e lista os erros de sistema dele, e sugere ou executa o ban na jail certa.
- **Agentes com limites próprios no nginx.** `location /api/agent/` tem zona de limite própria (600 agentes: 300 conexões e 40 r/s por IP, o que cobre um escritório inteiro atrás de um NAT), upstream com keepalive (um handshake TLS a menos por telemetria) e timeout de 120 s. O limite do navegador (30 conexões por IP) continua igual e não se aplica aos agentes.
- **`scripts/tune_for_agents.sh 600|800|1000|1200|2000|2000+`.** Ajusta nginx, systemd, kernel e PostgreSQL/TimescaleDB com backup e rollback automático. A instalação já sai no perfil 600. `--show`, `--dry-run` e `--bench N` (teste de fila na API).
- **`GET /api/agent/v1/health`.** Saúde da API de agentes sem acesso ao banco (usada pelo `--bench` e por monitoramento).

## Versão 1.6.42 · Histórico das ocorrências e retorno do operador (sem IA)

A aba **Monitoração → Previsões** passa a guardar cada ocorrência, para que a equipe saiba depois se a previsão foi útil. Não há modelo de aprendizado de máquina nem IA: os dados ficam guardados e somados em contagens; as regras atuais continuam decidindo o que aparece.

- **Cada ciclo é guardado.** Quando uma previsão volta a aparecer, antes a linha era reaberta e o ciclo anterior se perdia. Agora cada ocorrência vira uma linha só de inclusão em `prediction_events` (ciclo 1, 2, 3…), inclusive quando a previsão estava descartada e volta com a mesma severidade: valores no momento do alerta (`open_json`, sem influência do que veio depois), valores do pior momento (`peak_json`), abertura, última vez vista e fechamento. O `open_json` guarda também o contexto do host naquela hora (versão do formato `fmt`, sistema operacional, categoria da máquina, médias de CPU, RAM e disco das últimas 24 h e quantos incidentes anteriores aquele host+item teve em 30 dias), porque as estatísticas horárias são apagadas na retenção e não dão para reconstruir depois. Cada host gera no máximo três consultas por análise (com cache). As previsões existentes antes da atualização começam o histórico na próxima análise.
- **Ocorrência × incidente.** Um sinal que vai e volta gera várias ocorrências, mas elas fazem parte do mesmo **incidente** quando o intervalo de retorno é menor que *Reunião de reaparições* (padrão 24 h) e têm o **mesmo sinal**, mesmo que a previsão mude de chave. A chave do incidente (`incident_key`) é host + sinal completo; só nas anomalias o dia e a hora saem da chave. Exemplo: a anomalia de CPU carrega dia e hora no sinal (`anomaly:cpu:2:9`), então cinco horas seguidas de CPU fora do padrão contam **um** incidente, não cinco, e a hora seguinte sem anomalia não o encerra se o sinal voltar dentro do prazo; a anomalia de RAM do mesmo host é outro incidente. Como o sinal completo faz parte da chave, causas diferentes continuam separadas: setores pendentes, desgaste e temperatura do mesmo disco SMART são três incidentes, e pressão de memória e falha em cascata também. As contagens e avaliações usam incidentes, para que uma oscilação não infle a amostra; o desfecho do incidente é a última avaliação feita em qualquer das suas ocorrências.
- **Retorno do operador.** Em cada previsão aberta há três botões ao lado de Reconhecer/Adiar/Descartar: **Procedeu** (o problema aconteceu ou ia acontecer), **Alarme falso** (não aconteceu) e **Mitigado** (alguém agiu e evitou o problema, como limpar o disco). Um disco que não encheu porque foi limpo é **Mitigado**, não alarme falso. Cada clique é registrado em `prediction_feedback` com autor e hora; clicar em outro botão corrige o desfecho. Descartar uma previsão também grava o desfecho "Descartada". A coluna Situação mostra o desfecho e o chamado vinculado.
- **Chamado vinculado (indício).** Se a monitoração abriu chamado para o host (máquina com agente ou alvo SNMP), o número é anotado na ocorrência quando ela abre (tabela `monitoring_ticket_links` do banco principal), com o marcador `host_hint`: o vínculo é pelo host, não pelo item, então o chamado pode ser de outro problema da mesma máquina. É um indício, não a confirmação de que o chamado tratou desta previsão.
- **Falhas sem aviso.** Os desfechos dizem se as previsões que existem são úteis; eles não mostram o que as regras deixaram passar. O bloco **Falhas sem aviso · incidentes sem previsão** (tabela `prediction_misses`) registra, por operador com permissão de edição, cada incidente que aconteceu sem previsão: cliente, host (agente ou SNMP), tipo de falha, item, data e hora, severidade observada, chamado e descrição. Host e item vêm de listas de seleção (máquina com agente ou dispositivo SNMP no escopo do usuário; itens já vistos nas ocorrências daquele host e família, ou "qualquer item"). Tipo, host e item ficam fora do formulário, então a lista de itens muda assim que o host é escolhido, e "outro…" abre o campo para escrever o nome do item (vazio, não grava e avisa). A hora digitada é a do relógio do servidor (confira com `timedatectl`) e é gravada em UTC. Depois de registrar, as escolhas voltam vazias. O sistema anota se havia alguma ocorrência da **mesma categoria** (capacidade, anomalia, hardware, operacional ou segurança), item e host em até 24 h (`related_event_id`, um indício de que a regra "quase" viu o problema). O bloco mostra as contagens por família no escopo de clientes do usuário; o CSV de falhas sem aviso (todos os clientes) fica com o administrador. Nada é enviado ao cliente e nada muda nos alertas. Só com esse par (aconteceu, não avisou) seria possível, no futuro, medir o que as regras perdem; priorizar alertas existentes, sozinho, nunca descobre uma falha que ninguém avisou.
- **Encerradas sem avaliação.** Bloco recolhível lista, uma linha por incidente, os incidentes que terminaram e ainda não têm avaliação (mais recentes primeiro, 25 exibidas), com os mesmos três botões.
- **Qualidade das previsões (somente administrador).** Por tipo de previsão, nos últimos 180 dias: incidentes, ocorrências, abertos, Procedeu, Alarme falso, Mitigado, Descartadas, sem avaliação e com chamado no host (indício). **Acerto** = (Procedeu + Mitigado) ÷ (Procedeu + Mitigado + Alarme falso): o alerta evitado por ação humana também foi um alerta correto; Descartadas e sem avaliação ficam fora. O percentual só aparece por tipo a partir de **200 incidentes avaliados**; abaixo disso a tela mostra um aviso de amostra pequena. O botão **Baixar histórico (CSV)** exporta todas as ocorrências (ciclo, incidente, `open_json`, `peak_json`, desfecho, autor e chamado com `ticket_match`) para análise externa, somente administrador. Quem for analisar os dados deve preferir `open_json` (valores no alerta) a `peak_json` e tratar o chamado como indício.
- **O alerta nunca é escondido.** Nada no histórico altera, esconde, reordena ou silencia previsões: CRIT continua sempre visível como antes.
- **Retenção.** Novo parâmetro **Retenção do histórico de ocorrências (dias)** (`events_keep_days`), de 0 a 3650, **padrão 0 = nunca apagar**. Só remove ocorrências **encerradas** acima da idade escolhida; as abertas e as estatísticas horárias continuam no prazo de *keep_days*. As tabelas novas são criadas automaticamente na conexão de telemetria. Os agentes não mudam (1.6.7).

## Versão 1.6.41 · Pronto para a tradução do sistema (sem traduzir nada ainda)

Preparação para a troca de idioma da interface (pt-BR, en-US, es-419, zh-CN). A interface continua somente em português; o que muda é a forma como o sistema guarda e exibe os valores, para que a tradução possa ser ligada depois sem quebrar regras nem dados. Nenhuma migração e nenhuma ação manual.

- **Texto não é mais usado como valor.** As últimas comparações feitas com texto de tela passaram a usar códigos fixos de `domain_codes.py`: tipo de atividade ("Atividade de máquina executada"), resultado da autoauditoria de segurança ("Atenção"/"Erro"), classificação automática de e-mail ("Ambígua", "Automática por regra", "Automática por domínio", "Sem categorização") e violação de limite de métrica de plugin ("crítico"/"alerta"). O mesmo módulo define o tipo de atividade, os resultados da auditoria e os códigos de faturas.
- **Dados gravados em português viram códigos fixos.** Status de chamados (`Novo`, `Em triagem`, `Em andamento`, `Aguardando cliente`, `Resolvido`, `Fechado`, `Cancelado`) e etapas do CRM (`Novo`, `Qualificação`, `Proposta`, `Negociação`, `Ganho`, `Perdido`) continuam gravados exatamente como antes, mas agora são definidos uma vez em `domain_codes.py`, ao lado do rótulo exibido (`TICKET_STATUS_LABELS`, `CRM_STAGE_LABELS`). Os seletores guardam o código e mostram o rótulo (`format_func`), e funções de conversão (`coerce_ticket_status`, `coerce_crm_stage`) impedem que um rótulo traduzido seja gravado no lugar do código. "Aguardando cliente" segue aceito no banco (chamados antigos) mas não é oferecido nos seletores. O teste `tests/test_i18n_readiness_1641.py` compara os `CHECK` das tabelas `tickets`, `ticket_reply_templates` e `crm_opportunities` com esses códigos.
- **Identificador neutro no assunto de e-mail.** As respostas por e-mail passam a sair com o assunto `[SA-#N] <assunto>`, aceito em qualquer idioma (maiúsculas/minúsculas e espaços variáveis). Os formatos antigos continuam reconhecidos: `[Chamado #N]` e `Atualização do chamado #N:`. O aviso de atualização do chamado (`ticket_events.py`) também usa o identificador. Com dois identificadores diferentes no mesmo assunto, a mensagem não é anexada (fica como novo chamado) para evitar misturar histórico.
- **PDFs, datas e moeda por idioma.** Os PDFs (relatórios, SLA, propostas e gráficos de relatório) passam a usar `locale_format.pdf_fonts()`, que registra uma fonte TrueType com caracteres chineses (Noto Sans CJK, subconjunto simplificado) e usa Helvetica-Bold/Helvetica só se nenhuma fonte estiver disponível no servidor. No Linux instale `fonts-noto-cjk` (Debian/Ubuntu) para garantir o chinês; no Windows o sistema usa a Microsoft YaHei, se presente. Moeda (`format_brl`/`format_currency`) e datas (`format_date`, `format_datetime`, `format_month`) vêm de `locale_format.py`: pt-BR `R$ 1.234,56` e `05/03/2026`; en-US `US$ 1,234.50` e `03/05/2026`; es-419 `$ 1.234,50` e `05/03/2026`; zh-CN `¥ 1,234.50` e `2026-03-05` (mês `2026年3月`). O CRM aceita a data digitada no formato do idioma, ISO ou DD/MM/AAAA.
- **Idioma da empresa.** Enquanto a configuração de idioma por empresa (etapa seguinte) não existir, o idioma vem da variável de ambiente `SYNAPSE_LOCALE` (`pt_BR` padrão, `en_US`, `es_419`, `zh_CN`). Valores como `pt-br`, `en` ou `zh_CN.UTF-8` são normalizados. As mensagens técnicas do agente não são traduzidas.

Os agentes não mudam (1.6.7).

## Versão 1.6.42 · Logs do Synapse em /var/log/synapse-admin

Todos os logs do Synapse passam a ficar em **`/var/log/synapse-admin`**, com o dono do serviço e diretório 0750. O diretório é criado pelo `install_protection.sh` e também pela unidade systemd (`LogsDirectory=synapse-admin`), então sobrevive a reinícios. A variável `SYNAPSE_LOG_DIR` troca o diretório; se ele não puder ser gravado (uso local, Windows, testes), o sistema usa `<pasta do projeto>/logs` e o launcher mostra um aviso.

| Arquivo | Conteúdo | Rotação | Quem lê |
|---|---|---|---|
| `security.log` | eventos de segurança (login, MFA, gateway, limites, agentes) | sozinho, em 5 MiB | fail2ban: jails `synapse-security` e `synapse-agent-auth` |
| `agent_api.log` | API de agentes | logrotate semanal (12) | operador |
| `agent_ingest_errors.log` | erros de ingestão com `ref=` | logrotate semanal (12) | operador |
| `session_cookie_gateway.log` | gateway do cookie de sessão | logrotate semanal (12) | operador |
| `session_control.log` | sessões (anônimo) | `.gz` por mês, 12 meses | operador |

- **Leitores ajustados:** `deploy/fail2ban/jail.d/synapse.local` aponta para `/var/log/synapse-admin/security.log`; o instalador troca esse `logpath` pelo caminho do `.env` quando `SYNAPSE_LOG_DIR`/`SYNAPSE_SECURITY_LOG` estiverem definidos. A auditoria do servidor (`scripts/server_security_audit.py`) confere permissões do novo caminho. Novo `/etc/logrotate.d/synapse-admin` (a partir de `deploy/logrotate/synapse-admin`).
- **Migração:** o instalador copia `security.log`, `agent_api.log`, `session_cookie_gateway.log` e `session_control.log` de `<pasta do projeto>`/`logs` para o novo diretório quando ainda não existem lá.
- **Sem mudança:** logs do nginx (`/var/log/nginx/synapse_access.log` e `synapse_error.log`), do fail2ban (`/var/log/fail2ban.log`) e do journald (`journalctl -u synapse-admin`).

Os agentes não mudam (1.6.7).

## Versão 1.6.42 · Auditoria de prontidão para tradução (Monitoração → Previsões e deploy)

Conferência de tudo o que a 1.6.42 criou (ocorrências históricas, avaliações, retenção, implantação atrás de proxy) contra o padrão da 1.6.41. Nada é traduzido ainda.

- **Conforme desde a criação.** Ocorrências guardam códigos (`category`, `signal`, `item_key`, `severity` WARN/CRIT/INFO), as avaliações guardam `useful`, `false_positive`, `mitigated`, `dismissed`, `unrated` (rótulos em `OUTCOME_LABELS`), as famílias de falhas sem aviso são códigos de `prediction_outcomes.MISS_FAMILIES`, e retenção e janela de incidentes são números. A implantação (nginx, fail2ban, sysctl, systemd, AppArmor e `install_protection.sh`) não tem texto de interface: os prompts são do operador. Os agentes (1.6.7) seguem com mensagens técnicas sem tradução.
- **Seletores passam a guardar códigos.** O formulário de falhas sem aviso usava o texto "— qualquer item —" e "outro…" como valor. Agora o valor é `ui_labels.MISS_ITEM_ANY` (`""`, gravado como item vazio) ou `ui_labels.MISS_ITEM_OTHER` (`__other__`), e o rótulo fica em `ui_labels.MISS_ITEM_LABELS`. Os rótulos das famílias também foram para `ui_labels.MISS_FAMILY_LABELS`.
- **Resíduos antigos corrigidos na mesma revisão.** Seletores que comparavam texto: "Qualquer status/forma/causa" nas regras de resposta (agora `SELECT_ANY = ""`), "Nova conta" em Email do sistema (`SMTP_NEW_ACCOUNT`), a visão de Chamados "Dashboard"/"Lista de chamados" (`TICKET_VIEW_*`, com conversão de sessões antigas), a classificação de virtualização da máquina (`MACHINE_VIRT_*`; o banco continua com `Virtualizador`/`VM` via `VIRTUALIZATION_ROLE_STORED`), o tipo de página de dashboard "Grade"/"Mapa" (`DASH_TYPE_*`) e o tipo de monitoração no pareamento "Agente"/"SNMP" (`PAIR_MODE_*`).
- **Guarda mais rígida.** `tests/test_label_value_separation.py` agora também reconhece reticências, travessão e palavras como "outro", "Nenhuma", "Mapa" e "Qualquer" como rótulo, para que um sentinela em texto seja detectado mesmo sem acento. `tests/test_i18n_readiness_1642.py` fixa os códigos novos e os valores gravados.
- **Pendências conhecidas (anteriores a esta revisão).** (1) Os títulos e detalhes das previsões (`predictive.py`) são gerados em português e gravados em `monitoring_predictions`/`prediction_events`; o código do sinal fica ao lado, então a tradução poderá exibir o título a partir do sinal quando a etapa de Monitoração for traduzida. (2) Datas na tela de Previsões usam `_fmt_dt` (dd/mm), como o restante da Monitoração; passam para `locale_format` na tradução do módulo. (3) Cabeçalhos dos CSV de exportação (inclusive falhas sem aviso) são em português; serão trocados junto com a tradução dos relatórios. (4) Fatura (`Fatura`/`NFS-e`), tipo de atividade (`Entrada`/`Saída`), canais (`E-mail`/`Telegram`), tipo de documento (CPF/CNPJ), forma de atendimento e causa seguem o mesmo padrão da 1.6.41: valor gravado em português como chave canônica, que nunca é traduzida.

Os agentes não mudam (1.6.7).

## Versão 1.6.40 · Monitoração preditiva (estatística, sem IA generativa)

Monitoração ganha a aba **Previsões**, entre **Problemas ativos** e **Dashboards**. Todo o cálculo é feito no próprio servidor com estatística clássica: média de médias diárias e **regressão linear** para tendência, **mediana e MAD** (desvio absoluto mediano) para anomalias, limiares SMART e regras fixas para sinais operacionais. Nenhum dado é enviado para serviços externos e não há modelo de linguagem: as recomendações vêm de uma base de conhecimento estática (código do sinal → causa provável → ações sugeridas).

**O que a aba mostra.** No topo ficam a hora da última análise, o resumo do que foi encontrado por categoria e o intervalo de execução automática. Abaixo, a lista de previsões abertas com Cliente, Host, tipo, severidade, **prazo** (ex.: "esgota em ~4 dias"), situação atual, o detalhe do cálculo e a recomendação. Filtros por cliente, categoria, severidade e host; busca por texto; contagem por cliente; e blocos recolhíveis com previsões **resolvidas** (o problema deixou de existir sozinho), **descartadas** e o **histórico de execuções**.

**Ações em cada previsão.** **Reconhecer** (popover com 1, 3, 7 ou 14 dias) registra quem está tratando e silencia o item por esse prazo, sem deixar de acompanhar; **Rever** remove o reconhecimento; **Adiar 7 d** faz o mesmo atalho; **Descartar** (com confirmação) registra que a previsão não é relevante. Uma previsão descartada só reaparece se a severidade piorar. Ao lado ficam os botões de retorno do operador (**Procedeu**, **Alarme falso**, **Mitigado**), descritos na seção "Versão 1.6.42". Cada análise atualiza as previsões existentes em vez de duplicá-las (mesmo cliente, host, sinal e item) e marca como resolvidas as que deixaram de aparecer.

**Categorias e regras.**

| Categoria | O que detecta | Como |
|---|---|---|
| Capacidade (disco, memória e CPU) | Disco mais cheio, RAM e CPU de agentes (e RAM/CPU de alvos SNMP) com uso subindo | Média diária dos últimos *learning_days* dias; regressão linear → %/dia; projeta quando passa do *ceiling* dentro do horizonte (disco: *disk_horizon_days*; RAM/CPU: *ram_horizon_days*). Só alerta com crescimento ≥ *growth_min_pct_per_day* %/dia e R² informativo no detalhe. |
| Anomalias de comportamento | Valor de um item fora do padrão para o mesmo **dia da semana e hora** | Para cada perfil (host, item, dia da semana, hora) das últimas *anomaly_profile_weeks* semanas, mediana e MAD; desvio > *anomaly_sensitivity* MADs gera previsão, com valor atual, mediana e faixa esperada. Exige *anomaly_min_samples* amostras no perfil (mediana/MAD não distorcem com picos). |
| Hardware (SMART) | Discos com desgaste, setores realocados ou avisos SMART | Lê os discos selecionados em "Discos monitorados via SMART" no último inventário; desgaste ≥ *smart_wear_warn* %, contadores de setores/erros e atributos de aviso do próprio SMART. |
| Sinais operacionais | Agente sem enviar telemetria, coleta SNMP parada, certificados vencendo, reinícios e oscilação | Agente silencioso: último contato > *silent_factor* × intervalo de coleta; SNMP parado: último dado do coletor antigo; certificado: vence em até *cert_warn_days* dias (dias extraídos do próprio check); reinícios: uptime voltando a zero *restarts_7d* ou mais vezes; oscilação: *flapping_per_day* problemas resolvidos em 24 h no mesmo host. |
| Causa provável | Relação entre itens do mesmo host | Regras fixas, por exemplo: disco acima do teto com falhas de escrita → disco; itens em CRIT sem telemetria recente → coleta parada; CPU + RAM + load altos juntos → sobrecarga. Mostra a correlação e as ações sugeridas. |
| Segurança (SCA) | Regras de segurança reprovadas na última varredura | Conta as falhas SCA não reconhecidas; severidade WARN para *high/critical*, INFO para o restante. |

Cada previsão traz uma **recomendação** vinda da base de conhecimento (ex.: `disk_full` → limpar arquivos temporários/logs, mover dados, expandir volume, revisar retenção). A base cobre agente offline, coleta SNMP parada, timeout SNMP, certificado expirando, disco, RAM, CPU, SMART, reinícios, oscilação e SCA.

**Relatório de SLA com previsão.** Relatórios → **SLA · disponibilidade por cliente e host** ganha duas colunas na tela e no **PDF do SLA**: **Margem até a meta** — a indisponibilidade que ainda pode ser gasta no período sem perder a meta (considera o tempo que já decorreu no mês em curso) ou "meta já perdida" — e **Risco 7 dias** — a disponibilidade da última semana comparada à meta (Alto = já abaixo; Médio = margem menor que 0,2 ponto; Baixo). Pode ser desligado em *Previsão de SLA nos relatórios*.

**Configuração (somente administrador).** Monitoração → Previsões → **Configuração da análise preditiva**, com três grupos: **Execução** (*Análise preditiva ativa*, *Intervalo entre análises* 5–1440 min, padrão 15; *Janela de aprendizado* 3–90 dias, padrão 14; *Retenção das estatísticas* 7–400 dias, padrão 90; *Retenção do histórico de ocorrências* 0–3650 dias, padrão 0 = nunca apagar; *Reunião de reaparições* 1–168 h, padrão 24), **Capacidade** (*Horizonte do disco* 1–90 dias, padrão 7; *Horizonte de RAM/CPU* 1–120, padrão 14; *Crescimento mínimo* 0,01–20 %/dia, padrão 0,3; *Teto de uso* 50–100 %, padrão 95) e **Sinais operacionais e hardware** (*Sensibilidade de anomalia* 1,5–10 MADs, padrão 3; *Semanas de perfil horário* 1–12, padrão 6; *Amostras mínimas por perfil* 2–52, padrão 6; *Agente silencioso* 1,5–20 × intervalo, padrão 2,5; *Certificado: aviso* 1–90 dias, padrão 14; *Desgaste SMART de aviso* 10–100 %, padrão 80; *Oscilação: problemas por dia* 2–200, padrão 6; *Reinícios em 7 dias* 1–50, padrão 3; *Previsão de SLA nos relatórios*). Cada campo traz a faixa aceita e uma explicação curta. Para quem não é administrador o painel aparece apenas para leitura.

**Como é executado.** Um worker em segundo plano (`predictive_worker.py`) roda dentro do processo do painel e usa um *advisory lock* do PostgreSQL, então só um processo analisa por vez, mesmo com várias réplicas atrás do proxy. Ele agrega a telemetria bruta em estatísticas horárias (`monitoring_hourly_stats`) de forma incremental — cada execução só processa as coletas novas — e mantém as previsões em `monitoring_predictions`, as configurações em `predictive_settings` e o histórico em `predictive_runs`, todas na mesma conexão do banco de telemetria. A aba **Atualizar** força uma nova análise. Variáveis: `SYNAPSE_DISABLE_INLINE_PREDICTIVE_WORKER=1` desliga o worker dentro do painel (quando ele é supervisionado por fora, ex.: systemd com `python predictive_worker.py`) e `SYNAPSE_PREDICTIVE_WORKER_MANAGED` evita iniciar um segundo worker.

**Privacidade e custo.** Tudo roda localmente, sem rede externa, sem chaves de API e sem custo por consulta. O custo é o mesmo de um relatório: uma consulta agregada por execução (padrão 15 min) sobre as coletas novas, mais a leitura das estatísticas horárias. O histórico de ocorrências (1.6.42) cresce devagar: uma linha curta por ocorrência, sem limpeza por padrão; cada ocorrência ocupa cerca de 2 KB (os dois JSON de contexto), então com cerca de 5 ocorrências por dia por host, 800 hosts geram 1,5 milhão de linhas, uns 3 GB por ano; o valor cresce com hosts, itens e ocorrências, então defina a retenção de ocorrências quando o banco passar de alguns GB. Para 800 hosts com coleta de 1 min, são cerca de 1,1 milhão de linhas agregadas por dia na retenção padrão de 90 dias; se o banco crescer, aumente o intervalo ou reduza a retenção.

**Testes.** `tests/test_predictive.py` cobre regressão linear (crescimento constante e ruído), previsão de esgotamento, mediana/MAD com picos (o pico é anomalia, o vale não), agrupamento por dia da semana e hora, avisos SMART, certificados vencendo, deduplicação e resolução de previsões, reconhecimento/descarte e a previsão de SLA. Os agentes não mudam (1.6.7).

## Versão 1.6.39 · Status dos hosts em dashboard e tela cheia da Visão Geral

No **Adicionar painel pronto** dos dashboards personalizados (Monitoração → Dashboards → Modo de edição) há dois modelos novos, que mostram **todos os hosts do cliente num só painel**, somando máquinas com agente e alvos SNMP:

- **Semáforo — Status de todos os hosts do cliente**: um balão colorido por host, com o estado entre parênteses. Ao passar o mouse aparece a origem (agente ou SNMP) e o detalhe (CPU/RAM da máquina ou interfaces UP/DOWN do alvo SNMP).
- **Semáforo** distribui os hosts em linhas e colunas conforme o tamanho do cartão: um cartão largo mostra várias colunas, um estreito empilha em uma coluna, e redimensionar o cartão reorganiza os balões. Nomes longos são cortados com "…" (o texto completo aparece ao passar o mouse).
- **Tabela — Status de todos os hosts do cliente**: colunas Host, Coleta, Status e Detalhe, com os críticos primeiro e depois atenção, sem dado e OK.

Em ambos, o campo **Hosts exibidos** permite escolher quais hosts entram no painel, um a um (ex.: só "Agente · Desk01" ou só "SNMP · HP-2774"), misturando agente e SNMP. Deixar vazio mostra todos os hosts do cliente; um host cadastrado depois também aparece. O tipo de visualização agora fica fora do formulário, porque dentro dele a tela não se redesenha até o envio e a escolha de hosts não apareceria.

O **PDF do SLA** (Relatórios → SLA → Gerar PDF do SLA) foi refeito: tabela em paisagem A4, com margens de 12 mm, colunas proporcionais à área útil e textos que quebram linha dentro da célula (antes a coluna "Pior item" ultrapassava a margem direita). Cabeçalhos e números centralizados, linhas zebradas e disponibilidade abaixo da meta em vermelho. A nota de rodapé alinhada à tabela.

Na **Visão Geral de Clientes em tela cheia**, os cinco indicadores do topo (OK, Atenção, Crítico/offline, Itens críticos e Notificações) não são mais desenhados: eles ficavam sobre a grade de cartões. Fora da tela cheia continuam iguais.

## Versão 1.6.38 · Edição do layout: segunda correção

Completou a 1.6.37. No **Editar layout** da Visão Geral de Clientes, o cartão solto ficava na posição nova e, cerca de um segundo depois, voltava para a anterior. O aviso de mudança que a grade manda ao servidor chega uma rodada depois: nesse momento o servidor ainda reenviava o arranjo antigo e a grade o aceitava. Agora, enquanto houver mudança local não confirmada, o navegador manda na posição; o servidor só assume o arranjo depois de recebê-lo. Também: **Salvar layout** passa a redesenhar a grade já com o layout salvo (antes mostrava o anterior até recarregar a página) e **Descartar alterações** volta ao que está gravado no banco.

Os botões **Auto-organizar** e **Guardar rascunho** (grade) e **Guardar rascunho de posições** (mapa) foram removidos, a pedido. Fica só a barra do sistema: **Salvar layout**, **Descartar alterações** (painel padrão) e **Salvar dashboard** (dashboards personalizados).

Corrigido também **Sair da tela cheia**, que deixava a área principal em branco até clicar de novo em Monitoração. A regra de estilo que escondia os iframes auxiliares de tela cheia casava também com todos os contêineres pais e escondia a página inteira; agora ela atinge só o iframe. A saída também faz recarga completa da rota, voltando à página e aba de origem, e restaura a posição de rolagem.

Testes: `tests/test_dashboard_layout_edit_draft.py` (6 testes); suíte com 793 testes aprovados. Agentes inalterados (1.6.7).

## Versão 1.6.37 · Edição do layout sem saltos

No **Editar layout** (Monitoração → Visão Geral → painel padrão do cliente, e também nos dashboards personalizados e nos mapas), arrastar ou redimensionar um cartão passou a ser só uma mudança visual até clicar em **Salvar layout** (ou **Salvar dashboard**). Antes, cada movimento voltava para o Python e, quando a tela se redesenhasse (atualização automática ou outro clique), o cartão pulava de volta e podia empurrar outros.

Agora o componente da grade guarda o arranjo em andamento no próprio navegador (por cliente/dashboard) e só devolve ao servidor depois que o arrasto termina, e nunca no meio de outro. A atualização automática fica pausada durante o modo de edição do painel padrão. O banco só muda em **Salvar layout**; **Descartar alterações** devolve a grade salva. Nos dashboards personalizados, a posição continua no rascunho de edição (com o lock de um editor por vez) e só vai para o dashboard em **Salvar dashboard**. Marcadores dos mapas seguem a mesma regra: sem recarga da página a cada movimento.

Testes: `tests/test_dashboard_layout_edit_draft.py`; suíte com 791 testes aprovados. Agentes inalterados (1.6.7).

## Versão 1.6.36 · Alinhamento dos filtros de hosts

Na **Monitoração → Visão Geral**, no painel padrão de cada cliente, o expander **Filtros de hosts** passou a alinhar o seletor **Filtro de hostname** e a caixa **Expressão de hostname** pela base (`st.columns(..., vertical_alignment="bottom")`). Antes, o seletor era desenhado fora da coluna, abaixo da caixa de texto e em largura total. Nenhum comportamento mudou: o código do filtro, a persistência na página e o formato "máquina*" continuam iguais. Os agentes não mudam (1.6.7).

## Versão 1.6.35 · Separação valor × rótulo

Correção preventiva de estabilidade. Até a 1.6.34, alguns trechos comparavam o **texto mostrado na tela** (por exemplo "Todas", "Rótulo (tag)", "Cronômetro", "Visualizador de painéis" ou o nome da página do menu). Se esse texto mudasse, a lógica deixava de funcionar; esse foi o tipo de defeito do botão "Salvar situação", que não alterava o status do chamado. Agora os valores internos ficam em `ui_labels.py` (códigos estáveis) e o texto exibido é resolvido por `format_func`/mapas de rótulo.

O que passou a usar códigos: menu lateral e roteamento de páginas (incluindo o menu expansível Configurações), filtro "Todas as empresas" (Máquinas e Acessos), filtro de prioridade de chamados, perfil da nova conta e perfil na edição de usuário, eventos das configurações do Telegram (Abertura, Movimentação, Fechamento), tipo de tempo da atividade (Não informado, Início e fim, Cronômetro), escopo e conteúdo de relatórios, filtros de Oportunidades e etapa no CRM, filtro de hostname dos dashboards personalizados, escopo (Cliente, Host, Rótulo), tipo (Pontual, Recorrente) e alvos SNMP das janelas de manutenção, e período do relatório de SLA. A página destino das notificações internas também é gravada como código.

Sem migração de dados: os valores já gravados no banco (status, categorias, etapas) continuam iguais. Valores antigos de sessão são convertidos automaticamente.

Testes novos: `tests/test_label_value_separation.py` (guarda AST que falha se uma opção de seletor voltar a ser comparada por texto; navegação só aceita códigos; conversão de rótulos antigos; compilação de todos os módulos). Suíte: 788 testes aprovados.

## Versão 1.6.26 · Microsoft 365 e Google com OAuth2 no Email do sistema

Em **Configurações → Email do sistema**, a autenticação SMTP passa a ter quatro modos: **Senha/token de aplicativo**, **OAuth2 genérico**, **Microsoft 365 (OAuth2)** e **Google (OAuth2)**. Vale tanto para a configuração global de envio quanto para cada **Conta SMTP nomeada**.

- **Microsoft 365 (OAuth2)** preenche `smtp.office365.com`, porta 587, STARTTLS, `https://login.microsoftonline.com/common/oauth2/v2.0/token` e escopo `https://outlook.office.com/SMTP.Send offline_access`.
- **Google (OAuth2)** preenche `smtp.gmail.com`, porta 587, STARTTLS, `https://oauth2.googleapis.com/token` e escopo `https://mail.google.com/ offline_access`.
- O administrador informa apenas client ID, client secret e refresh token. A tela mostra os passos para obter o refresh token em cada provedor e, na configuração global, o botão **Aplicar padrões do provedor** restaura os valores padrão.
- O modo escolhido fica gravado como `smtp_provider` no PostgreSQL (o secret e o refresh token continuam cifrados); contas antigas sem esse campo são reconhecidas como Senha ou OAuth2 genérico.
- Os presets ficam em `finance_integrations.SMTP_AUTH_PRESETS`; o envio e a validação continuam usando XOAUTH2 sobre TLS.

## Versão 1.6.27 · Tela única de e-mail com várias contas ativáveis

Em **Configurações → Email do sistema** havia duas seções de configuração (a global e a de contas nomeadas). A global foi removida: fica só **Contas SMTP e ativação**, com a tabela editável (`st.data_editor`, coluna **Ativa**) onde o administrador liga ou desliga cada conta. A alteração é salva na hora e auditada (`UPDATE_SMTP_ACCOUNTS_ACTIVE`, com quantidade alterada e total ativo); a tela mostra *X de Y conta(s) ativa(s)* e avisa quando nenhuma conta está ativa.

- `smtp_settings.py` centraliza `normalize_accounts_payload` (lê `smtp_accounts`; o setting legado `smtp` só é usado quando `smtp_accounts` nunca foi salvo, de modo que uma lista vazia salva não ressuscita a conta antiga) e `pick_active_smtp_account` (primeira conta ativa atribuída ao usuário, depois a de “Todos”).
- Todas as leituras para envio usam essas funções: `system_smtp_config`, `smtp_ready`, `ticket_reply_smtp_config`, notificações financeiras, `dispatch_internal_ticket_event`, aviso de atividade do cliente, propostas, `monitoring_notifications.load_smtp_config` e `ticket_worker` (que passou a carregar `smtp_accounts` no SELECT).
- O teste de envio escolhe a conta (**Conta para enviar o teste**) e o **Destinatário do teste**; **Validar configuração** testa conexão e autenticação sem enviar.
- Testes: `tests/test_smtp_accounts_selection.py` cobre normalização, escolha por usuário, contas desativadas e ausência de contas ativas.

## Versão 1.6.28 · Motivo visível quando o aviso ao cliente por e-mail falha

- **Aviso de atividade:** quando **Notificar o cliente** falha, a tela mostra *"A atividade foi registrada, mas o aviso ao cliente falhou: <motivo>"* em vez de uma mensagem genérica. O motivo (até 220 caracteres) vai também para a auditoria `CLIENT_TICKET_ACTIVITY_NOTIFICATION` (`error`).
- **E-mail do solicitante aceito:** o endereço que abriu o chamado (`tickets.requester_email`) passa a valer como destinatário permitido, mesmo que ainda não esteja no cadastro do cliente.
- **Sem conta ativa:** se não houver conta SMTP ativa para o usuário, a mensagem indica ativar a conta ou atribuí-la ao usuário ou a “Todos”.
- **Erros SMTP específicos** (`finance_integrations.smtp_failure_detail`): destinatário recusado (código, sem mostrar o endereço), remetente recusado, mensagem recusada, conexão recusada; textos com quebras de linha removidas e senhas/tokens mascarados.
- **Resposta ao cliente:** a aba **Responder ao cliente** mostra o motivo quando fica indisponível (IMAP desativado, conta SMTP diferente da conta IMAP dos chamados, conta desativada, sem conta ativa). A auditoria `TICKET_CUSTOMER_REPLY_FAILED` grava `error`.

## Versão 1.6.29 · Aba Atividade limpa após registro e botão Cancelar

- **Registrar atividade:** depois de salvar, o formulário (tipo, data, tempo/cronômetro, descrição, forma de atendimento, causa, resultado e aviso ao cliente) volta ao padrão e o histórico é atualizado. A mensagem de sucesso permanece.
- **Cancelar:** novo botão ao lado de **Registrar atividade** limpa os campos sem gravar, com o aviso *Formulário limpo. Nada foi registrado.*
- **Concluir edição:** libera o bloqueio, limpa o formulário, fecha o chamado e volta à lista com o aviso *Edição concluída, bloqueio liberado e formulário limpo.*
- **Como funciona:** `reset_ticket_activity_form(tid)` incrementa uma geração (`ticket_activity_gen_{tid}`) usada nas chaves dos widgets. Só apagar as chaves não bastava, porque no rerun do fragmento o navegador reenvia o valor antigo dos campos; com chaves novas os widgets nascem vazios sem o erro `cannot be modified after the widget is instantiated`.

## Versão 1.6.34 · Janelas de manutenção recorrentes (diária, semanal e mensal)

**Formulário "Nova janela de manutenção".** Antes, os campos da janela ficavam dentro de um formulário bloqueado (`st.form`): a tela só redesenhava ao clicar no botão, então trocar **Escopo** (Host ou Rótulo) ou **Tipo** (Recorrente) não abria os campos dependentes. Agora o formulário é dinâmico e cada escolha mostra imediatamente:

- **Escopo · Cliente**: escolhe o cliente e a janela vale para todos os hosts dele.
- **Escopo · Host**: escolhe o cliente e, em seguida, o **Tipo de host**:
  - **Somente os itens do agente do host**: a janela vale só para os itens coletados pelo agente daquele host (CPU, RAM, discos, serviços etc.), sem afetar nenhum alvo SNMP que ele colete.
  - **Dispositivo SNMP (host coletado via SNMP)**: escolhe o dispositivo (ex.: *Switch Teste · 10.0.0.50 · coletado por Srv-Arquivos*). A janela vale só para esse dispositivo; os itens do agente do coletor e os demais alvos SNMP continuam notificando.
  - **Agente + alvos SNMP do host coletor**: escolhe o host coletor e, em seguida, **Alvos SNMP deste host**: *Todos os alvos SNMP coletados* ou *Alvos SNMP específicos* (lista dos alvos). A janela sempre cobre os itens do agente do coletor.
  A lista **Janelas cadastradas** mostra o tipo no Escopo (*Host · X · somente agente*, *Dispositivo SNMP · X* ou *Host · X · SNMP: todos os alvos / lista*).
- **Escopo · Rótulo (tag)**: lista os rótulos já cadastrados nos agentes do filtro atual (ou "Outro rótulo (digitar)") e vale para todos os hosts, de qualquer cliente do filtro, que tiverem aquele rótulo.
- **Tipo · Pontual**: data e hora de início e de fim.
- **Tipo · Recorrente**: escolha da recorrência
  - **Diária**: todos os dias, no intervalo de horas informado;
  - **Semanal**: dias da semana (ex.: sábado e domingo);
  - **Mensal**: dias do mês (1 a 31) e/ou o último dia do mês.

Os botões **Agendar manutenção** (azul, principal) e **Cancelar** ficam lado a lado; cancelar limpa todos os campos. A lista **Janelas cadastradas** mostra o texto da recorrência (ex.: *Semanal: Sáb, Dom · 02:00–04:00*), o estado (Agendada, Em andamento ou Encerrada), se suprime notificações e se conta no SLA, com os botões **Encerrar agora** e **Excluir**.

**Como o servidor respeita a janela.** A avaliação usa o horário local do servidor e cobre a virada da meia-noite: uma janela 22:00–02:00 de sábado também vale nas primeiras horas de domingo. Dias que não existem no mês (ex.: 31 em fevereiro) são ignorados naquele mês; o *último dia do mês* acompanha meses de 28 a 31 dias. Alvos SNMP são comparados pelo nome do alvo (sem diferenciar maiúsculas); a comparação usa o nome puro, não o texto exibido *Alvo (IP)*. Janelas restritas a alguns alvos SNMP ou a um dispositivo SNMP não alteram o SLA do host coletor. Depois de salvar ou cancelar, o formulário volta ao estado inicial (Cliente, Pontual) antes de ser redesenhado. Com **Suprimir notificações** marcado, o alerta de WARN/CRIT/OFFLINE do item dentro da janela é registrado e visível nas telas, mas não é enviado aos canais (Telegram, e-mail etc.) nem abre chamado automático pela regra de integração (o chamado só abre a partir de uma notificação elegível); chamados já abertos continuam sendo fechados quando o item volta a OK. Com **Excluir do SLA** marcado, as ocorrências recorrentes dentro do período do relatório são subtraídas do tempo fora da meta. A opção **Continuar coletando dados** mantém a coleta e os gráficos normalmente.

**Testes.** `tests/test_maintenance_windows.py` cobre diária, semanal, mensal com último dia, virada da meia-noite, validação, migração das colunas `recurrence`, `month_days` e `snmp_targets`, janela por alvo SNMP específico ou todos, ocorrências para SLA, supressão de notificação e rótulos de exibição. `tests/test_widget_key_uniqueness.py` varre todo o código e falha se houver chave de widget duplicada (o erro `StreamlitDuplicateElementKey` que aparecia em "Encerrar agora" × "Fim · data").

## Versão 1.6.33 · Revisão técnica: regras aplicadas na ingestão, desempenho, código limpo e dependências

Esta versão aplica o plano do relatório de revisão técnica (`Revisao-Tecnica-1.6.32.pdf`). Não há mudança de tela; o foco é comportamento das regras, banco, segurança e manutenção.

**Regras de limiar e de comportamento na ingestão.** Até a 1.6.32, os problemas gravados a cada telemetria (`_record_ingest_problems`) e os problemas SNMP (`_record_snmp_problems`) não levavam o nome e os rótulos do host. Por isso, as regras por **host**, por **rótulo (tag)** e por **tipo de item** só valiam na tela de Problemas (snapshot) e não no momento em que o problema era gravado. Agora a ingestão chama `host_context` e grava `host_label`, `tags` e `item_name` (o nome curto do item, sem o prefixo do host, por exemplo *Disco · /*, *CPU*, *Agente* ou o nome do alvo SNMP). Com isso, a ordem **padrão < máquina < regra** vale do mesmo jeito no painel e na ingestão, e as regras de comportamento (severidade, notificação, chamado, SLA e saúde do host) recebem o item curto e a tag que o operador configurou.

**Tipo de item pelo nome (`item_kind`).** O SLA, as regras por tipo e os relatórios dependem de saber se um item é CPU, RAM, disco, rede, processo e assim por diante. Quando o item vem de check nativo, de plugin ou de alvo SNMP, não existe um "tipo" na telemetria, só o rótulo. Agora o rótulo é lido do fim para o começo, segmento por segmento (separador " · "), e a primeira parte reconhecida define o tipo (por exemplo *Desk01 · Disco · /* → disco, *Serviço · sshd* → serviço). Itens que não batem com nenhum nome continuam com o tipo padrão.

**Desempenho.** A atualização de alertas financeiros (`refresh_payment_notifications`) rodava a cada interação da tela, consultando todos os clientes do usuário. Agora ela roda no máximo a cada **10 minutos** por usuário; se falhar, fica registrado na auditoria (`PAYMENT_ALERT_REFRESH_FAILED`) e é tentada de novo na próxima interação. As gravações linha a linha na avaliação SCA (resultados por regra, aprendizado de exceções), na classificação dos chamados (campos encadeados) e na descoberta de itens passaram a usar gravação em lote (`executemany`, novo módulo `db_batch.py`), o que reduz a quantidade de idas ao banco por ciclo.

**Código limpo.** Removidos imports e variáveis sem uso, código morto (`password_key` duplicada), o bloco `if True:` da auditoria de segurança e a captura silenciosa de erro na gravação de problemas SNMP (agora gera log). Exceções levantadas dentro de `except` usam `from None` para não expor o rastreamento interno. Construtores de problema unificados em `monitoring_operations` (`item_problem`, `plugin_problem`, `host_agent_problem`, `snmp_target_problem`), usados pelo painel e pela ingestão. `metric_direction` e `load_profile_rule_ids` têm uma única implementação; o rodapé "Página N" dos PDFs é um helper comum (`report_layout.pdf_page_footer`).

**Segurança.** O nome do schema usado em `database.connect` passa por validação e por `sql.Identifier`. Gráficos salvos (Meus gráficos) só aceitam chaves de série conhecidas: métricas do catálogo do sistema e `cpu_percent`/`ram_percent` para SNMP. Antes, a chave salva virava nome de coluna na consulta.

**Dependências.** Atualizadas para as versões maiores atuais: `cryptography` 51, `pandas` 3, `reportlab` 5 e `plotly` 7 (testadas com a suíte completa e com navegação pelas telas). `requirements.lock` regenerado com hashes. `pip-audit` não aponta vulnerabilidade corrigível; permanece apenas o aviso da Pillow 13.0.0 (CVE-2026-137940), sem versão corrigida publicada; ele está isentado temporariamente no workflow Supply-chain checks com justificativa em [DEPENDENCIAS_ISENCOES.md](DEPENDENCIAS_ISENCOES.md), e o teste `tests/test_supply_chain_ignores.py` exige a remoção da isenção assim que a Pillow corrigida entrar no lock. O agente foi recompilado com Go **1.27.5** (`go.mod` alinhado); a versão do agente continua 1.6.7, porque não houve mudança no código dele. Datas em UTC passam a usar `datetime.UTC`.

**Requisitos.** O servidor exige **Python 3.12+** (antes 3.10+) e o agente exige **Go 1.27.5+** para recompilação.

**Testes.** 763 testes e 44 subtests passam. Novos: `tests/test_ingest_rules_application.py` (regras por host/rótulo aplicadas na ingestão, item curto no comportamento, `item_kind`), `tests/test_payment_alert_throttle.py` (limite de 10 minutos e nova tentativa após falha), `tests/test_db_batch.py` e `tests/test_unified_builders.py` (construtores comuns, validação de schema e de chaves de série).

## Versão 1.6.32 · Regras com SNMP, Administração em subabas e checks nativos em Modelos prontos

**Regras de comportamento: hosts SNMP e filtro por cliente.** O campo **Hosts (agente ou SNMP)** agora lista também os **alvos SNMP** (`s:<id do coletor>|<nome do alvo>`), com rótulo *Cliente · Alvo (IP) · SNMP*. A lista e a legenda (*N host(s) disponível(is): X com agente, Y SNMP*) são limitadas aos clientes escolhidos na regra; ao trocar **Clientes**, hosts fora desses clientes saem das seleções de *Hosts* e *Exceto hosts* antes de os menus serem desenhados (o formulário deixou de usar `st.form`, então as listas dependentes se atualizam a cada interação sem perder o que foi digitado). Novas condições `snmp_targets` e `except_snmp_targets` no motor (`rule_matches`), chave estável via `snmp_target_key`; a ingestão de agentes (`_apply_behavior_to_problems`), os problemas SNMP (`_record_snmp_problems`), os alertas por item (`alert_context`) e o envio de notificações passam o alvo SNMP no contexto, então tratar como OK, rebaixar, silenciar, bloquear chamado, tirar do SLA e da saúde do host funcionam por alvo individual.

**"Exceto clientes" coerente com "Clientes":** sem cliente escolhido (Select all = todos) aparecem todos os clientes; com **um único cliente**, a caixa fica desabilitada com ajuda (*Indisponível com um único cliente selecionado*); com **mais de um**, só os clientes escolhidos aparecem, e exceções de clientes fora da lista são descartadas.

**Checks nativos incorporados a Modelos prontos Synapse.** O menu **Catálogo de checks nativos · backup, certificados, ping e listas de serviços** foi removido da aba. Ele virou a subaba **Checks nativos do agente** em *Modelos prontos Synapse*, ao lado de *Modelos prontos*, *Criar / editar script*, *Monitoramento API REST* e *Atribuir aos agentes e gerenciar*. `render_native_checks_catalog_expander(..., inline=True)` desenha a tela sem expander aninhado: resumo (*N checks · N ativos · limite de 16 por máquina*), tabela, gestão (*Ativo* / *Excluir check* com rótulos alinhados) e o formulário *Adicionar check nativo a esta máquina* direto na página, com **Adicionar check** e **Cancelar** na mesma linha (antes eram 2 botões lado a lado sem alinhamento com os campos). O menu antigo **Descoberta de serviços · aprovação** também foi removido: o conteúdo está em *Descoberta de itens · aprovação e retenção*.

**Aba Administração reorganizada.** A subaba **Agentes, chaves e SNMP** tinha cerca de 15 menus empilhados na mesma página. Agora tem quatro subabas carregadas só quando abertas (`st.tabs(..., key="mon_admin_group_tabs", on_change="rerun")` + `_tab_is_open`), cada uma com uma linha explicando o conteúdo:

| Subaba | Menus |
|---|---|
| **Agentes e SNMP** | Exibir ou ocultar máquinas nos painéis · Parear agente ou SNMP · Biblioteca de MIBs · Modelos prontos Synapse (5 subabas) · Agentes configurados, SNMP e chaves assimétricas |
| **Coleta e descoberta** | Descoberta de itens · aprovação e retenção |
| **Alertas e regras** | Regras de limiar · Regras de comportamento · Alertas por Telegram e E-mail · Regra de notificação por host ou item monitorado |
| **Segurança (SCA)** | Avaliação de Segurança (SCA · CIS, SSG, STIG e vulnerabilidades) |

As subabas **Alertas e regras** e **Segurança (SCA)** aparecem somente para o administrador (regras e SCA valem para todos os clientes do servidor). Operador com edição na monitoração vê apenas **Agentes e SNMP** e **Coleta e descoberta**; o resultado de SCA de cada máquina continua em Dispositivos › Detalhes da Máquina para quem tem acesso à monitoração.

Menos código roda por interação (só a subaba aberta) e a carga de dados de cada grupo (inventário, plugins, MIBs, regras, alertas) acontece apenas quando ele é aberto.

**Banco de dados.** Nova revisão dos índices com a suíte carregada: todos os filtros quentes da monitoração e dos chamados têm índice (`telemetry_samples`/`snmp_samples`/`*_events` por tempo, `(machine_id, collected_at DESC)`, `(client_id, collected_at DESC)`, `monitoring_problems(machine_id|client_id, resolved_at)`, `monitoring_service_latest(machine_id, service_name)`, `monitoring_native_checks(machine_id, enabled)`, `monitoring_behavior_rules(priority, id)`, fila de notificações `(status, created_at)` e `(client_id, created_at)`, chamados `(status|client_id|machine_id, updated_at DESC, id DESC)`). Nenhum índice novo foi necessário nesta versão; a retenção em lotes e o DDL uma vez por processo da 1.6.31 continuam valendo.

**Testes.** `tests/test_monitoring_behavior_rules.py` passou a cobrir `snmp_target_key`, normalização de `snmp_targets`/`except_snmp_targets`, `rule_matches` por alvo SNMP, `alert_context` derivando a chave do coletor, `build_host_options` (agente + SNMP, deduplicação, órfãos ignorados), `_hosts_for_clients` e o formulário no AppTest (hosts filtrados pelo cliente, chaves `_save`/`_cancel`, exceções com 0, 1 e 2 clientes). As guardas de texto que dependiam do recuo antigo passaram a usar `tests/source_guard.py` (`squash_source`), independente de indentação.

## Versão 1.6.31 · Seleção total de itens e regras de comportamento

**Seleção de itens sem exceção.** Todo item monitorado de um host — por agente ou SNMP — pode ser ligado ou desligado. Além dos serviços, processos, discos, plugins, SCA, CVE e SMART, os **switches Uptime** e **Load average** agora entram em "Habilitar ou desabilitar itens", e o novo editor **Todos os itens monitorados deste host** lista tudo o que o host reporta (agentes, plugins, checks nativos, SCA, SNMP), com colunas *Habilitado*, *Item monitorado*, *Estado atual* e *Origem*. Os nomes desligados ficam guardados (`disabled_items`, até 500 por host) mesmo quando o item some da coleta; ao religar, ele volta a contar nas estatísticas e nos alertas no próximo ciclo. Itens desligados saem do estado do host, do estado dos serviços, das notificações, dos chamados, da descoberta e do SLA. Salvar o editor do agente com os menus fechados não reabilita mais itens (o editor SNMP partia da lista vazia).

**Regras de comportamento (Administração → "Regras de comportamento").** Regras do tipo condição → ação mudam como o sistema trata um item, sem mexer no agente:

- **Condições:** clientes, hosts (agente ou SNMP), rótulos, categoria, sistema operacional (regex), nome do host (regex), nome do item (regex), tipo de item (CPU, memória, swap, disco, rede, TCP, uptime, load, serviço, processo, plugin, SCA, CVE, SMART, SNMP, backup, certificado, ping, segurança, host) e estado de origem (WARN, CRIT, UNKNOWN, OFFLINE, OK). A regra vale para quem atende **todas** as condições preenchidas.
- **Exceções:** exceto clientes, hosts, rótulos, host (regex) e item (regex). Qualquer exceção atendida desqualifica a regra.
- **Ações:** tratar como **OK** (o alerta sai da lista e o item volta ao estado anterior), **rebaixar para WARN** ou **elevar para CRIT**; **notificar** / **não notificar**; **permitir** / **não abrir** chamado automático; **contar** / **fora do SLA**; **não contar na saúde do host**. Ação vazia mantém o padrão do check.
- **Prioridade e modo:** menor número vence. Para cada ação, vale a regra de menor prioridade que a define; se alguma dessas regras usa o modo **"última"**, vale a última; se alguma usa **"pior severidade"**, a severidade é a mais grave entre todas as regras que casaram.
- **Efeito:** aplicadas na ingestão (agente e SNMP), mudam a severidade e o estado geral do host (o estado OFFLINE nunca é rebaixado), suprimem notificações (respeitando o agrupamento por tempo/quantidade) e bloqueiam a abertura de chamado automático — o fechamento quando o item volta a OK continua valendo. Itens "Fora do SLA" saem do relatório de disponibilidade.
- **Interface:** tabela resumida, *Gerenciar regras existentes* (editar, criar cópia, ativar/desativar, excluir com confirmação), *Criar nova regra* em blocos Condições | Exceções | Ações e um **simulador** que mostra quais regras casariam para um host/item/estado e o resultado. As regras ficam em `telemetry.monitoring_behavior_rules` (criada automaticamente) e valem em até 10 segundos após salvar.

**Conferência da integração com chamados e do agrupamento.** O chamado automático só é aberto quando a regra de notificação tem "Pode abrir/fechar chamados", o item não está suprimido por manutenção/reconhecimento, o estado subiu (OK → WARN/CRIT) e nenhuma regra de comportamento bloqueia. O fechamento acontece quando o mesmo alvo volta a OK, pelo vínculo ativo em `monitoring_ticket_links`. O agrupamento por quantidade/tempo envia **uma** notificação daquele estado (a mais recente), com data/hora da primeira e da última; se o estado mudar antes, o lote é descartado.

**Banco de dados.** Índices por data de corte para a retenção (`telemetry_samples`, `snmp_samples`, `telemetry_events`, `security_alert_events`, `monitoring_service_count_samples`, `monitoring_service_events`, fila e transições de notificação); exclusão em lotes de 50 mil linhas (transações curtas, sem bloquear a ingestão); criação de tabelas e de regras de comportamento uma vez por processo (sem DDL a cada envio); regras em cache por 10 segundos; relatório de SLA com 2 consultas por página em vez de 2 por máquina. A implementação duplicada de leitura de alertas (`client_dashboard_ui`) passou a usar a de `monitoring_operations`.

## Versão 1.6.30 · Operações de monitoração, SLA e novos modelos (agente 1.6.7)

Esta versão implanta o roadmap de melhorias em checks, plugins e interface da Monitoração.

**Abas da Monitoração (7).** Visão Geral, **Problemas ativos**, Dashboards, Dispositivos (Painel Geral, Detalhes da Máquina, Dispositivos SNMP, **Meus gráficos**), Administração, **Agendas de manutenção** e Relatórios. O filtro global por cliente vale para todas as abas, com "Todos os clientes" apenas por escolha explícita.

**Problemas ativos.** Tabela única de CRIT/WARN/UNKNOWN com severidade, host/item, problema com ação sugerida, duração, início, situação e ações **Reconhecer** (com prazo até a recuperação, 1 h a 30 d), **Manutenção**, **Abrir chamado** e ações em lote (reconhecer, manutenção 1 h, silenciar 8 h). Filtros por severidade, situação e busca; resumo por cliente e lista de resolvidos. Os problemas são persistidos em `monitoring_problems` a cada ciclo de ingestão (agente e SNMP) e resolvidos automaticamente quando o item volta a OK.

**Agendas de manutenção e dependências.** Janelas pontuais ou recorrentes (diária, semanal com dias da semana, mensal com dias do mês ou último dia) por cliente, host ou rótulo, com opções *suprimir notificações*, *excluir do SLA* e *continuar coletando*. Dependências pai→filhos ocultam problemas dos filhos enquanto o pai estiver em WARN/CRIT (sem notificação nem chamado); ciclos são recusados.

**Supressão unificada.** Reconhecimento, manutenção, dependência e silêncio são avaliados antes do envio em `monitoring_notifications.py`; as regras de agrupamento por quantidade/tempo permanecem inalteradas.

**Parâmetros efetivos e Medidor de uso.** No detalhe da máquina: valor, WARN, CRIT, unidade, estado e barra de uso por item numérico (CPU, RAM, swap, TCP, disco crítico e plugins), com previsão linear de 14 dias e data estimada para atingir o CRIT. **Gráfico interativo** com múltiplas séries, zoom, pausa, pontos fixados e estatísticas; **Meus gráficos** salva combinações por cliente.

**SLA.** Em Relatórios: disponibilidade por host (coletas dos itens com fallback nas amostras de telemetria), tempo **fora da meta** (WARN+CRIT), **manutenção excluída**, itens abaixo da meta e pior item; contagem a partir da primeira observação; exportação PDF A4 paisagem.

**Regras de limiar.** Ajuste de severidade por cliente, host ou rótulo, com precedência cliente < host < rótulo < item. O item pode ser escolhido na lista de **itens numéricos monitorados** (CPU, RAM, swap, TCP, todos os discos, além de discos e métricas numéricas de plugins e scripts reportadas pelos agentes), sem regex: a regra vence o limiar da máquina, vale em qualquer host que tenha o item e é ignorada nos hosts que não têm. Detalhes em `docs/REGRAS_LIMIAR_E_COMPORTAMENTO.md`.

**Descoberta de itens.** Itens classificados em monitorados, não decididos (novos, recém-instalados, desligados), desaparecidos e desabilitados; aprovação inclui o item na política.

**Checks nativos (agente 1.6.7).** Backup (idade do último arquivo), Certificados (dias para expirar, SNI), Ping multi-alvo (perda/latência) e Listas de serviços obrigatórios por SO, até 16 por máquina, entregues na política cifrada `server_native_sealed_b64` e sem scripts externos.

**Agente.** Melhorias em Docker, Proxmox, Hyper-V, Libvirt e firewall (nftables e iptables); detecção de antivírus ampliada; `known_services.go` revisado.

**Novos modelos de plugin (38 no total).** FortiGate REST (CPU/memória/sessões), pfSense/OPNsense REST (drops das filas), UniFi (APs offline, logout ao final), DNS autoritativo (SOA/NS/AA/serial estagnado), Exchange Fila (PowerShell), Hyper-V Checkpoints (PowerShell), Proxmox Snapshots (API token) e Licenças M365 (Graph). Credenciais ficam em arquivo protegido referenciado por `SYNAPSE_*_ENV` no próprio host.

**Interface.** Legendas dos gráficos abaixo da área, métricas de descoberta com explicação, textos em português nos campos de seleção, colunas de Problemas dimensionadas, popovers com o tema do sistema, SLA "Fora da meta (WARN+CRIT)" e "Manutenção excluída".

**Migração.** `dashboard_type` passa do valor legado para `'map'` automaticamente (`_ensure_dashboard_type_values`, chamada em `_ensure_telemetry_columns`). Agentes antigos continuam aceitos; sem política de checks nativos o comportamento não muda.

**Sem referências a outros produtos.** Código, rótulos e documentação do sistema não citam ferramentas de monitoração de terceiros.
