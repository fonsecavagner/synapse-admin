# Documentação do Synapse Admin

O **Synapse Admin** é uma plataforma de gestão operacional para prestadores de serviços de TI (MSPs, consultorias e equipes internas). Desenvolvido em **Python + Streamlit** com banco **SQLite** e agente próprio de monitoramento em **Go**, o sistema reúne em uma única interface o controle de clientes, parque de máquinas, cofre de acessos criptografados, CRM, propostas comerciais, gestão financeira, chamados por e-mail e monitoramento contínuo de infraestrutura com dashboards em tempo real.

O projeto é licenciado sob a **GNU Affero General Public License v3.0 (GNU AGPL-3.0)** ([LICENSE](../LICENSE)).

---

## Guias que compõem esta documentação

| Guia | Conteúdo principal |
|---|---|
| **[Documentação Completa (este arquivo)](DOCUMENTACAO_COMPLETA.md)** | Visão geral do projeto, arquitetura técnica, mapa de módulos, integrações externas e funções usadas por múltiplos módulos. |
| **[Instalação do Servidor e Configurações Iniciais](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md)** | Requisitos do servidor, `.env`, chave de criptografia, HTTPS/TLS, portas, `systemd`, backup automático, API de saúde e checklist de primeiro acesso. |
| **[Instalação dos Agentes de Monitoramento](INSTALACAO_AGENTES.md)** | Pré-requisitos de software no cliente, instalação passo a passo em Linux, Windows, FreeBSD, OpenBSD e macOS, SNMP, os 77 checks embarcados por SO, plugins e solução de problemas. |
| **[Manual de Uso do Sistema](MANUAL_DE_USO.md)** | Operação diária de todos os menus, submenus, abas, fluxos de trabalho, permissões por perfil e regras de negócio. |

---

## Arquitetura do sistema

O Synapse Admin opera com um servidor central e, opcionalmente, agentes distribuídos nas redes dos clientes. O launcher `./run_https.sh` inicia e supervisiona todos os processos do servidor em conjunto:

```text
+-------------------------------------------------------------------------+
|                        SERVIDOR SYNAPSE ADMIN                           |
|                                                                         |
|  1. Interface Web (Streamlit — app.py) ............... HTTPS :8501      |
|  2. API de Agentes Go (agent_api.py) ................. HTTPS :8766      |
|  3. API REST de Saúde (health_api.py) ................ HTTP  :8765      |
|  4. Worker IMAP de Chamados (ticket_worker.py) ....... contínuo         |
|  5. Worker de Backup e Retenção (backup_worker.py) ... agendado         |
|                                                                         |
|  Armazenamento SQLite (modo WAL, permissão 0600):                       |
|   - dados_clientes.sqlite3 ............ dados cadastrais, CRM, chamados |
|   - dados_clientes_telemetry.sqlite3 .. séries temporais, SNMP, alertas |
+-------------------------------------------------------------------------+
          ^                                     ^
          | Push HTTPS (X25519+Ed25519+AES-GCM) | Leitura IMAP / Envio SMTP & Telegram
          |                                     v
+----------------------------------+   +----------------------------------+
|     SYNAPSE AGENT (Go estático)  |   |   SERVIÇOS EXTERNOS OPCIONAIS    |
|  Linux | Windows | BSD | macOS   |   |  - IMAP (Comum / Google / M365)  |
|  + 77 checks embarcados por SO   |   |  - SMTP (Senha/App ou OAuth2)    |
|  + Coletor SNMP v1/v2c/v3        |   |  - Telegram Bot API              |
+----------------------------------+   +----------------------------------+
```

### Princípios técnicos adotados

- **Dois bancos SQLite separados:** os dados cadastrais, financeiros, de chamados e de auditoria ficam em `dados_clientes.sqlite3`. A telemetria de alta frequência dos agentes e do SNMP fica em um arquivo separado (`dados_clientes_telemetry.sqlite3`), evitando concorrência de escrita sobre o banco principal.
- **Migração aditiva automática:** ao atualizar o aplicativo sobre um banco já existente, tabelas e colunas novas são adicionadas automaticamente sem apagar dados operacionais.
- **Segurança por padrão:** senhas de usuários usam PBKDF2-HMAC-SHA256; credenciais de máquinas, contas de e-mail, tokens Telegram, comunidades SNMP e dados fiscais sensíveis são cifrados com **Fernet** (`APP_ENCRYPTION_KEY`); MFA TOTP é obrigatório para todas as contas (com exceção controlada pelo administrador).
- **Agentes em modo push:** o `synapse-agent` inicia sempre a conexão de saída para o servidor (porta `8766`). Nenhuma porta de entrada precisa ser aberta nas máquinas dos clientes.

---

## Mapa de módulos do sistema

| Módulo | Menu / Submenu | Arquivos principais | Finalidade |
|---|---|---|---|
| **Visão Geral** | `Visão Geral` | `app.py` | Estatísticas agregadas sem expor dados individuais: total de clientes, distribuição de máquinas, sistemas operacionais, serviços e acessos. |
| **Clientes** | `Clientes → Cadastrar/Editar`, `Visualizar` | `app.py` | Cadastro de clientes com CPF/CNPJ validado, múltiplos e-mails categorizados, domínios de e-mail, contrato, SLA, vencimento de fatura, dados de NFS-e e preferências de notificação. |
| **Máquinas** | `Cadastrar → Máquinas`, `Visualizar → Máquinas` | `app.py` | Inventário de equipamentos com ID único por cliente (`ID0001`–`ID9999`), IPv4/IPv6 validado, classificação de virtualização (Virtualizador e VMs), atividades por máquina e vínculo de monitoramento. |
| **Acessos** | `Cadastrar → Acessos`, `Visualizar → Acessos` | `app.py` | Cofre de credenciais agrupado por cliente e máquina, com senhas cifradas com Fernet, ocultas por padrão e revelação auditada sob demanda. |
| **Relatórios** | `Relatórios` | `app.py` | Geração de PDFs em A4 (paisagem): relatórios gerais, estatísticas da Visão Geral, contratos/projeções anuais e relatórios individuais de máquinas, atividades, SO/serviços e acessos (sempre sem senhas). |
| **CRM** | `CRM → CRM` | `crm.py`, `app.py` | Pipeline comercial de oportunidades (`Novo`, `Qualificação`, `Proposta`, `Negociação`, `Ganho`, `Perdido`), leads pré-cadastro, previsão ponderada e agenda de atividades comerciais. |
| **Propostas** | `CRM → Propostas` | `proposals.py`, `app.py` | Criação de propostas pontuais e recorrentes em PDF A4 vertical, revisões imutáveis com SHA-256, modelos reutilizáveis, envio por SMTP e link público de aceite de uso único. |
| **Financeiro** | `Financeiro` | `app.py`, `finance_integrations.py` | Controle de faturas/NFS-e (rascunho e acompanhamento), contratos e mensalidades, lançamentos de entrada/saída, importação de extratos OFX, reconciliação bancária, meios de pagamento e relatórios financeiros. |
| **Chamados** | `Chamados` | `app.py`, `ticket_email.py`, `ticket_worker.py`, `ticket_events.py`, `ticket_notifications.py` | Help desk com abertura manual ou via IMAP (comum, Google, Microsoft 365, OAuth2 genérico), triagem automática por domínio, threading de respostas, comentários, atividades do chamado e integração com atividades de máquina. |
| **Monitoramento** | `Monitoramento` | `monitoring_ui.py`, `telemetry.py`, `agent_api.py`, `dashboard_components.py`, `monitoring_reports.py`, `monitoring_notifications.py`, `synapse-agent/` | Telemetria em tempo real via agentes Go e SNMP v1/v2c/v3, dashboards configuráveis (Grade e Mapa) com rotação e modo Tela Cheia, semáforos, inventário de hardware, 77 checks embarcados por SO, MIBs, plugins remotos, alertas e relatórios PDF. |
| **Minha Empresa** | `Minha Empresa` | `app.py` | Cadastro da prestadora de serviços (razão social, nome fantasia, CNPJ, contatos e endereço), usado em cabeçalhos de relatórios e propostas. |
| **Configurações** | `Configurações → ...` | `app.py`, `mfa.py`, `backup_worker.py`, `health_api.py`, `record_locks.py`, `client_scope.py` | Certificados HTTPS, Usuários e permissões, Auditoria e autoauditoria, Backup/Restauração/Manutenção/Recriar banco, Chamados por e-mail, Telegram, Notificações internas, E-mail SMTP/OAuth2 e Personalização da interface. |

---

## Funções compartilhadas por mais de um módulo

Vários subsistemas do Synapse Admin foram construídos como serviços transversais. Configurar ou ajustar qualquer um deles impacta diretamente múltiplos módulos.

| Subsistema compartilhado | Arquivo(s) | Módulos que utilizam | Comportamento unificado |
|---|---|---|---|
| **Criptografia de segredos (`APP_ENCRYPTION_KEY`)** | `app.py`, `telemetry.py`, `backup_worker.py` | Acessos, Financeiro, Chamados (IMAP), SMTP, Telegram, Monitoramento (chaves e credenciais SNMP), Backup automático | Todas as credenciais sensíveis armazenadas no SQLite usam Fernet derivado da mesma `APP_ENCRYPTION_KEY`. Trocar ou perder essa chave impede a leitura de todos esses segredos. |
| **Escopo de clientes por usuário** | `client_scope.py` | Visão Geral, Clientes, Máquinas, Acessos, Relatórios, CRM, Propostas, Financeiro, Chamados, Monitoramento, Sino de Alertas | Administradores podem restringir contas `operator` e `viewer` a uma lista fechada de clientes (`user_client_scopes`). O filtro é aplicado automaticamente em todas as consultas e alertas. |
| **Locks globais de edição** | `record_locks.py` | Clientes, Máquinas (e atividades), Acessos, Chamados, Financeiro (faturas, lançamentos e contratos) | Impede que duas sessões editem o mesmo registro simultaneamente. O lock de contrato no Financeiro compartilha a mesma chave `client` da tela de Clientes. Lease renovável de 15 minutos liberado ao salvar, cancelar ou sair. |
| **Trilha de auditoria (`audit_logs`)** | `app.py` | Todos os módulos do sistema | Registra login, MFA, criação/edição/exclusão, revelação de senhas, envio de propostas, movimentação de chamados, revogação de agentes, backups e autoauditorias. Mantido por 5 anos antes do expurgo auditado (`AUDIT_RETENTION_PURGE`). |
| **Sino de alertas na interface** | `app.py`, `backup_worker.py`, `ticket_worker.py`, `monitoring_notifications.py` | Financeiro (faturas em 7 dias, contratos em 30 dias), Chamados (aberturas/respostas), Cadastros, Monitoramento (transições CRIT/WARN/OFFLINE), Auditoria/Backup (inconsistências e cota de 90%) | Centraliza avisos no canto superior direito filtrados rigorosamente pelas permissões e pelo escopo de clientes do usuário logado. |
| **Conta de e-mail de envio (SMTP / OAuth2)** | `app.py`, `finance_integrations.py` | Propostas (envio de PDF + link de aceite), Financeiro (lembretes de vencimento), Chamados (notificação interna, responsável e cliente), Monitoramento (alertas de saúde) | Uma única configuração administrativa em **Configurações → Configuração de e-mail** atende todos os envios de e-mail do sistema. Se desabilitada, os fluxos dependentes bloqueiam o envio com segurança. |
| **Perfis de Bot do Telegram** | `app.py`, `ticket_notifications.py`, `monitoring_notifications.py` | Chamados (avisos internos, aviso ao responsável e aviso ao cliente) e Monitoramento (alertas de severidade e recuperação) | As configurações nomeadas cadastradas em **Configurações → Configuração do Telegram** (token cifrado + chat ID numérico) são reutilizadas tanto pelos chamados quanto pelos alertas de monitoramento. |
| **Personalização visual de PDFs (Logo e Empresa)** | `app.py`, `proposals.py`, `monitoring_reports.py` | Relatórios Gerais/Clientes, Relatórios Financeiros, Propostas Comerciais e Relatórios de Monitoração | O logo (PNG/JPEG até 2 MB), o nome da empresa (`Minha Empresa`) e o título configurados em Relatórios são reaproveitados automaticamente em todos os PDFs gerados no sistema. |
| **Cadastro de Clientes e Máquinas como base mestra** | `app.py`, `telemetry.py`, `crm.py`, `proposals.py` | Todos os módulos operacionais | Clientes fornecem domínios para triagem de chamados, e-mails para propostas/chamados, dados fiscais para faturas e escopo para dashboards. Máquinas vinculam acessos, atividades, chamados e agentes/SNMP. |
| **Personalização de tema por usuário** | `app.py`, `monitoring_ui.py` | Toda a interface web | O tema escuro/claro e a paleta escolhida (6 escuras e 6 claras) ficam salvos no perfil do usuário e ajustam automaticamente cores de formulários, tabelas, badges e gráficos SVG/Plotly. |

---

## Integrações externas suportadas

| Integração | Protocolo / Padrão | Onde configurar | Módulos atendidos |
|---|---|---|---|
| **Caixa IMAP de Chamados** | IMAP sobre TLS implícito (senha/app password ou XOAUTH2 para Google, Microsoft 365 e OAuth2 genérico) | `Configurações → Chamados por Email` | Chamados (abertura automática e anexação de respostas por thread). |
| **Servidor SMTP de Envio** | SMTP TLS/STARTTLS (senha/app password ou OAuth2 com refresh token) | `Configurações → Configuração de e-mail` | Propostas, Financeiro, Chamados e Monitoramento. |
| **Telegram Bot API** | HTTPS (`api.telegram.org`) com token cifrado e Chat ID numérico | `Configurações → Configuração do Telegram` | Chamados e Monitoramento. |
| **Extratos Bancários OFX** | Importação local de arquivos `.ofx` (até 10 MB, deduplicação por FITID) | `Financeiro → Importar OFX` | Financeiro e Reconciliação. |
| **Monitoramento Externo (Health API)** | REST JSON (`GET /health/live` e `GET /health/ready`) com Bearer token opcional/obrigatório fora de loopback | `.env` (`SYNAPSE_HEALTH_*`) | Integração com ferramentas externas (ex.: Zabbix ou Checkmk) para vigiar a saúde do próprio servidor Synapse. |
| **Agentes Go e SNMP** | HTTPS push cifrado (`X25519 + Ed25519 + HKDF-SHA256 + AES-256-GCM`) + SNMP `v1`/`v2c`/`v3` + importação de MIBs (`.mib`/`.my`) | `Monitoramento → Agentes, Chaves e SNMP` | Monitoramento, Dashboards, Semáforos e Relatórios de Monitoração. |
| **Pacotes `.mkp` (`exchange.checkmk.com`)** | Importação **experimental** de pacotes `.mkp` com entrega cifrada/assinada aos agentes | `Monitoramento → Agentes, Chaves e SNMP → Plugins de Monitoração` | Monitoramento (extensão opcional de scripts de agente; pode não funcionar com todos os plugins de terceiros). |
